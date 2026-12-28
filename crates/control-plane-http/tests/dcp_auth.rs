//! DCP authentication of the DSP endpoints. Stand-in servers on loopback
//! play the Consumer (its `did:web` document, a Credential Service that
//! checks the control plane's token the way `ds-identity-hub-rs` does and
//! answers with a signed presentation, and its callback address) and the
//! credential issuers, all through `dcp_core`. The control plane's own
//! participant has a stand-in hub too, whose token service signs for it.

use std::io::Write;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use control_plane_dcp::{DcpConfig, StsConfig};
use control_plane_http::config::{Config, ManagementConfig};
use dcp_core::{
    DcpKeyPair, decode_jws_unverified, find_verifying_key, now_secs, resolve_did, sign_jws,
    verify_jws_signature,
};
use serde_json::{Value, json};

#[cfg(feature = "catalog-access-policy")]
mod catalog_access;
#[cfg(feature = "optional-credentials")]
mod optional_credentials;

const DSP: &str = "/dsp/2025-1";
const MEMBERSHIP: &str = "MembershipCredential";
const VC2: &str = "https://www.w3.org/ns/credentials/v2";

fn did_at(addr: SocketAddr, path: &str) -> String {
    did_on("127.0.0.1", addr, path)
}

fn did_on(host: &str, addr: SocketAddr, path: &str) -> String {
    format!("did:web:{host}%3A{}:{path}", addr.port())
}

async fn listen() -> (tokio::net::TcpListener, SocketAddr) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    (listener, addr)
}

// ---- issuers ----

struct Issuer {
    key: DcpKeyPair,
    list_url: String,
    /// The bits of its revocation list. Its credentials are all number 9.
    revoked: Arc<Mutex<Vec<u8>>>,
    #[cfg_attr(not(feature = "optional-credentials"), allow(dead_code))]
    faults: Faults,
}

/// What goes wrong at an issuer, and how often it was asked.
#[derive(Clone, Default)]
struct Faults {
    /// Its DID document answers 503.
    down: Arc<AtomicBool>,
    /// Its DID document and its list never answer.
    silent_document: Arc<AtomicBool>,
    silent_list: Arc<AtomicBool>,
    document_fetches: Arc<AtomicUsize>,
    list_fetches: Arc<AtomicUsize>,
}

/// Counts a request, and never comes back if the server is `silent`.
async fn asked(fetches: &AtomicUsize, silent: &AtomicBool) {
    fetches.fetch_add(1, Ordering::SeqCst);
    if silent.load(Ordering::SeqCst) {
        std::future::pending::<()>().await;
    }
}

impl Issuer {
    async fn start() -> Self {
        let (listener, addr) = listen().await;
        let key = DcpKeyPair::generate(did_at(addr, "issuer"));
        let doc = key.did_document(&[]);
        let revoked = Arc::new(Mutex::new(vec![0u8; 131_072 / 8]));
        let (did, kid) = (key.own_did.clone(), key.own_key_id.clone());
        let (bits, signing_key) = (revoked.clone(), key.signing_key().clone());
        let faults = Faults::default();
        let (at_document, at_list) = (faults.clone(), faults.clone());
        let list = move || {
            let faults = at_list.clone();
            let mut gzip = flate2::write::GzEncoder::new(vec![], flate2::Compression::default());
            gzip.write_all(&bits.lock().unwrap()).unwrap();
            let encoded = URL_SAFE_NO_PAD.encode(gzip.finish().unwrap());
            let list = json!({
                "@context": [VC2],
                "type": ["VerifiableCredential", "BitstringStatusListCredential"],
                "issuer": did,
                "credentialSubject": {
                    "type": "BitstringStatusList",
                    "statusPurpose": "revocation",
                    "encodedList": format!("u{encoded}"),
                },
            });
            let list = sign_jws(&list, &signing_key, &kid);
            async move {
                asked(&faults.list_fetches, &faults.silent_list).await;
                list
            }
        };
        let router = axum::Router::new()
            .route(
                "/issuer/did.json",
                get(move || {
                    let (doc, faults) = (doc.clone(), at_document.clone());
                    async move {
                        asked(&faults.document_fetches, &faults.silent_document).await;
                        match faults.down.load(Ordering::SeqCst) {
                            true => StatusCode::SERVICE_UNAVAILABLE.into_response(),
                            false => Json(doc).into_response(),
                        }
                    }
                }),
            )
            .route("/issuer/list", get(list));
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        Self {
            key,
            list_url: format!("http://{addr}/issuer/list"),
            revoked,
            faults,
        }
    }

    fn did(&self) -> &str {
        &self.key.own_did
    }

    /// A VC 2.0 credential of `ty` for `subject`, shaped like the identity
    /// hub's.
    fn issue(&self, subject: &str, ty: &str) -> String {
        self.issue_types(subject, &[ty])
    }

    fn issue_types(&self, subject: &str, types: &[&str]) -> String {
        let now = now_secs();
        let all_types = [&["VerifiableCredential"], types].concat();
        let payload = json!({
            "@context": [VC2],
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": all_types,
            "issuer": self.did(),
            // EDC refuses a credential without a date, or whose subject has no
            // claims.
            "validFrom": "2026-12-24T00:00:00Z",
            "credentialSubject": {"id": subject, "memberOf": "test"},
            "credentialStatus": {
                "type": "BitstringStatusListEntry",
                "statusPurpose": "revocation",
                "statusListIndex": "9",
                "statusListCredential": self.list_url,
            },
            "iat": now,
            "exp": now + 3600,
        });
        sign_jws(&payload, &self.key.signing_key(), &self.key.own_key_id)
    }
}

// ---- consumers ----

/// A callback the Consumer received: (path, Authorization header, body).
type Callback = (String, Option<String>, Value);

#[derive(Clone)]
struct Consumer {
    key: DcpKeyPair,
    base: String,
    /// The JWT VCs its Credential Service holds.
    credentials: Arc<Mutex<Vec<String>>>,
    /// The credential types its access tokens let a verifier read.
    granted: Arc<Mutex<Vec<String>>>,
    /// Sent with every presentation, whatever is asked.
    other_presentations: Arc<Mutex<Vec<Value>>>,
    /// In its presentation as they are, whatever is asked.
    other_credentials: Arc<Mutex<Vec<Value>>>,
    /// Every presentation query that passed the token checks.
    queries: Arc<Mutex<Vec<Value>>>,
    /// Every callback: (path, Authorization header, body).
    callbacks: Arc<Mutex<Vec<Callback>>>,
}

impl Consumer {
    async fn start() -> Self {
        Self::start_on("127.0.0.1").await
    }

    /// A consumer whose DID and Credential Service name `host`, which
    /// must resolve to loopback.
    async fn start_on(host: &str) -> Self {
        let (listener, addr) = listen().await;
        let consumer = Self {
            key: DcpKeyPair::generate(did_on(host, addr, "consumer")),
            base: format!("http://{host}:{}", addr.port()),
            credentials: Arc::default(),
            granted: Arc::new(Mutex::new(vec![MEMBERSHIP.to_string()])),
            other_presentations: Arc::default(),
            other_credentials: Arc::default(),
            queries: Arc::default(),
            callbacks: Arc::default(),
        };
        let router = axum::Router::new()
            .route("/consumer/did.json", get(consumer_did))
            .route("/cs/presentations/query", post(presentation_query))
            .route("/sts/token", post(sts_token))
            .route("/cb/negotiations/{pid}/{kind}", post(callback))
            .route("/cb/negotiations/request", post(contract_requested))
            .with_state(consumer.clone());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        consumer
    }

    async fn with_credential(issuer: &Issuer, ty: &str) -> Self {
        let consumer = Self::start().await;
        let vc = issuer.issue(consumer.did(), ty);
        consumer.credentials.lock().unwrap().push(vc);
        consumer
    }

    fn did(&self) -> &str {
        &self.key.own_did
    }

    fn callback_address(&self) -> String {
        format!("{}/cb", self.base)
    }

    /// The claims of a valid Self-Issued ID Token to `audience`, with an
    /// access token (as the Consumer's STS would mint it: to itself, for
    /// the verifier to present) in its `token` claim.
    fn claims(&self, audience: &str) -> Value {
        let now = now_secs();
        let granted = self.granted.lock().unwrap().clone();
        let scopes = granted
            .iter()
            .map(|ty| format!("org.eclipse.dspace.dcp.vc.type:{ty}:read"));
        let access_token = sign_jws(
            &json!({
                "iss": self.did(),
                "sub": audience,
                "aud": self.did(),
                "scope": scopes.collect::<Vec<_>>().join(" "),
                "iat": now,
                "exp": now + 300,
                "jti": uuid::Uuid::new_v4().to_string(),
            }),
            &self.key.signing_key(),
            &self.key.own_key_id,
        );
        json!({
            "iss": self.did(),
            "sub": self.did(),
            "aud": audience,
            "token": access_token,
            "iat": now,
            "nbf": now,
            "exp": now + 300,
            "jti": uuid::Uuid::new_v4().to_string(),
        })
    }

    fn sign(&self, claims: &Value) -> String {
        sign_jws(claims, &self.key.signing_key(), &self.key.own_key_id)
    }

    fn token(&self, audience: &str) -> String {
        self.sign(&self.claims(audience))
    }

    fn callbacks(&self) -> Vec<Callback> {
        self.callbacks.lock().unwrap().clone()
    }
}

async fn consumer_did(State(c): State<Consumer>) -> Json<Value> {
    Json(
        c.key
            .did_document(&[("CredentialService".to_string(), format!("{}/cs", c.base))]),
    )
}

async fn callback(
    State(c): State<Consumer>,
    Path((pid, kind)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> StatusCode {
    let authorization = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(String::from);
    c.callbacks
        .lock()
        .unwrap()
        .push((format!("/negotiations/{pid}/{kind}"), authorization, body));
    StatusCode::OK
}

/// The same server as a provider: takes a contract request.
async fn contract_requested(
    State(c): State<Consumer>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Json<Value> {
    let authorization = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(String::from);
    let ack = json!({"@type": "ContractNegotiation", "providerPid": "urn:uuid:p1",
                     "consumerPid": body["consumerPid"], "state": "REQUESTED"});
    let request = ("/negotiations/request".to_string(), authorization, body);
    c.callbacks.lock().unwrap().push(request);
    Json(ack)
}

const STS_SECRET: &str = "sts-secret";

/// The participant's token service, as the identity hub's: a token for
/// `audience` with either a new access token or the one given.
async fn sts_token(
    State(c): State<Consumer>,
    axum::Form(form): axum::Form<std::collections::HashMap<String, String>>,
) -> axum::response::Response {
    if form["client_secret"] != STS_SECRET || form["grant_type"] != "client_credentials" {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let mut claims = c.claims(&form["audience"]);
    if let Some(token) = form.get("token") {
        claims["token"] = json!(token);
    } else if !form.contains_key("bearer_access_scope") {
        claims.as_object_mut().unwrap().remove("token");
    }
    Json(json!({"access_token": c.sign(&claims), "expires_in": 300})).into_response()
}

/// The Credential Service: checks the verifier's Self-Issued ID Token as
/// the identity hub's `presentation_query` does (signature by a key of the
/// resolved `iss` DID listed for capabilityInvocation, `iss` = `sub`, `aud`
/// this holder, not expired, the nested access token ours and bound to
/// the verifier), then answers with a VP of the credentials of the
/// requested types, signed by the holder, `aud` the verifier. Those the access
/// token doesn't grant are left out, without a word.
async fn presentation_query(
    State(c): State<Consumer>,
    headers: HeaderMap,
    Json(query): Json<Value>,
) -> axum::response::Response {
    let refuse = |why: &str| (StatusCode::UNAUTHORIZED, why.to_string()).into_response();
    let Some(token) = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return refuse("no token");
    };
    let Ok((_, header, claims)) = decode_jws_unverified(token) else {
        return refuse("malformed");
    };
    let verifier = claims["iss"].as_str().unwrap_or_default().to_string();
    let kid = header["kid"].as_str().unwrap_or_default();
    let http = reqwest::Client::new();
    let Ok(doc) = resolve_did(&http, &verifier, true).await else {
        return refuse("cannot resolve the verifier");
    };
    let Ok(key) = find_verifying_key(&doc, kid) else {
        return refuse("unknown kid");
    };
    if verify_jws_signature(token, &key).is_err() {
        return refuse("bad signature");
    }
    if !doc.capability_invocation.iter().any(|k| k == kid) {
        return refuse("kid not for capabilityInvocation");
    }
    if claims["sub"] != claims["iss"] || claims["aud"] != c.did() {
        return refuse("iss/sub/aud");
    }
    if claims["exp"].as_u64().unwrap_or(0) <= now_secs() {
        return refuse("expired");
    }
    let nested = claims["token"].as_str().unwrap_or_default();
    let nested_ok = verify_jws_signature(nested, &c.key.signing_key().verifying_key().clone())
        .is_ok()
        && decode_jws_unverified(nested)
            .map(|(_, _, p)| p["sub"] == verifier.as_str() && p["aud"] == c.did())
            .unwrap_or(false);
    if !nested_ok {
        return refuse("nested access token not ours or not bound to the verifier");
    }
    if query["type"] != "PresentationQueryMessage" {
        return (StatusCode::BAD_REQUEST, "type").into_response();
    }
    let (_, _, access) = decode_jws_unverified(nested).unwrap();
    let granted = access["scope"].as_str().unwrap_or_default().to_string();
    let requested: Vec<String> = query["scope"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|s| s.as_str())
        .filter_map(|s| s.strip_prefix("org.eclipse.dspace.dcp.vc.type:"))
        .map(|s| s.split(':').next().unwrap().to_string())
        .filter(|ty| granted.contains(&format!(":{ty}:")))
        .collect();
    c.queries.lock().unwrap().push(query.clone());
    let held = c.credentials.lock().unwrap().clone();
    let mut matched: Vec<Value> = held
        .into_iter()
        .filter(|vc| {
            let (_, _, p) = decode_jws_unverified(vc).unwrap();
            p["type"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| requested.iter().any(|r| t == r.as_str()))
        })
        .map(|vc| {
            json!({
                "@context": VC2,
                "id": format!("data:application/vc+jwt,{vc}"),
                "type": "EnvelopedVerifiableCredential",
            })
        })
        .collect();
    matched.extend(c.other_credentials.lock().unwrap().clone());
    let now = now_secs();
    let vp = sign_jws(
        &json!({
            "iss": c.did(),
            "sub": c.did(),
            "aud": verifier,
            "@context": [VC2],
            "type": ["VerifiablePresentation"],
            "holder": c.did(),
            "verifiableCredential": matched,
            "iat": now,
            "exp": now + 300,
            "jti": uuid::Uuid::new_v4().to_string(),
        }),
        &c.key.signing_key(),
        &c.key.own_key_id,
    );
    let mut presentations = vec![json!(vp)];
    presentations.extend(c.other_presentations.lock().unwrap().clone());
    Json(json!({
        "@context": ["https://w3id.org/dspace-dcp/v1.0/dcp.jsonld"],
        "type": "PresentationResponseMessage",
        "presentation": presentations,
    }))
    .into_response()
}

// ---- the control plane ----

struct ControlPlane {
    did: String,
    /// Its participant's identity hub.
    hub: Consumer,
    base: String,
    /// The management API, if it is on.
    management: String,
    graph: Arc<control_plane_graph::ControlPlaneGraph>,
    http: reqwest::Client,
}

fn dcp_config(hub: &Consumer, trusted: &[&Issuer]) -> DcpConfig {
    let sts = StsConfig {
        token_url: format!("{}/sts/token", hub.base),
        client_id: hub.did().to_string(),
        client_secret: STS_SECRET.to_string(),
    };
    let mut dcp = DcpConfig::new(hub.did(), sts);
    dcp.trusted_issuers = trusted.iter().map(|i| i.did().to_string()).collect();
    dcp.allowed_hosts = vec!["127.0.0.1".to_string()];
    dcp.insecure_http = true;
    dcp
}

impl ControlPlane {
    /// A control plane with DCP on, trusting `trusted`.
    async fn start(trusted: &[&Issuer]) -> Self {
        Self::start_with(trusted, |_| {}).await
    }

    async fn start_with(trusted: &[&Issuer], tweak: impl FnOnce(&mut Config)) -> Self {
        let (listener, addr) = listen().await;
        let hub = Consumer::start().await;
        let mut config = Config {
            port: 0,
            base_url: format!("http://{addr}"),
            dcp: Some(dcp_config(&hub, trusted)),
            ..Config::default()
        };
        tweak(&mut config);
        Self::serve(config, listener, addr, hub).await
    }

    /// A control plane with DCP off.
    async fn start_unauthenticated() -> Self {
        let (listener, addr) = listen().await;
        let config = Config {
            port: 0,
            base_url: format!("http://{addr}"),
            ..Config::default()
        };
        Self::serve(config, listener, addr, Consumer::start().await).await
    }

    async fn serve(
        config: Config,
        listener: tokio::net::TcpListener,
        addr: SocketAddr,
        hub: Consumer,
    ) -> Self {
        let app = control_plane_http::build_with_listener(config, listener)
            .await
            .unwrap();
        let graph = app.graph.clone();
        // Everyone sees the seed dataset, as without the feature.
        #[cfg(feature = "catalog-access-policy")]
        catalog_access::show_seed_dataset(&graph);
        let management = app.management.as_ref().map_or(String::new(), |(l, _)| {
            format!("http://{}/management/v1", l.local_addr().unwrap())
        });
        tokio::spawn(control_plane_http::serve(app));
        Self {
            did: hub.did().to_string(),
            hub,
            base: format!("http://{addr}"),
            management,
            graph,
            http: reqwest::Client::new(),
        }
    }

    async fn call(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let url = format!("{}{path}", self.base);
        let mut request = match method {
            "GET" => self.http.get(url),
            _ => self.http.post(url),
        };
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        let status = StatusCode::from_u16(response.status().as_u16()).unwrap();
        let body = response.json().await.unwrap_or(Value::Null);
        (status, body)
    }

    /// `method` on the DSP path `path` as `consumer`, with a fresh token.
    async fn dsp(
        &self,
        consumer: &Consumer,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let token = consumer.token(&self.did);
        self.call(method, &format!("{DSP}{path}"), Some(&token), body)
            .await
    }
}

fn catalog_request() -> Value {
    json!({
        "@context": ["https://w3id.org/dspace/2025/1/context.jsonld"],
        "@type": "CatalogRequestMessage",
    })
}

fn contract_request(consumer_pid: &str, callback: Option<String>) -> Value {
    let mut msg = json!({
        "@context": ["https://w3id.org/dspace/2025/1/context.jsonld"],
        "@type": "ContractRequestMessage",
        "consumerPid": consumer_pid,
        "offer": {
            "@id": "urn:uuid:control-plane-rs-seed-offer",
            "@type": "Offer",
            "target": "urn:uuid:control-plane-rs-seed-dataset",
            "permission": [{"action": "use"}]
        }
    });
    if let Some(callback) = callback {
        msg["callbackAddress"] = json!(callback);
    }
    msg
}

fn transfer_request(consumer_pid: &str, agreement_id: &str) -> Value {
    json!({
        "@context": ["https://w3id.org/dspace/2025/1/context.jsonld"],
        "@type": "TransferRequestMessage",
        "consumerPid": consumer_pid,
        "agreementId": agreement_id,
        "format": "HttpData-PULL",
    })
}

/// Waits until `consumer` has received `n` callbacks.
async fn wait_for_callbacks(consumer: &Consumer, n: usize) -> Vec<Callback> {
    for _ in 0..200 {
        let received = consumer.callbacks();
        if received.len() >= n {
            return received;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("expected {n} callbacks, got {:?}", consumer.callbacks());
}

// ---- authentication ----

#[tokio::test]
async fn every_dsp_endpoint_needs_a_token_and_answers_with_its_own_error() {
    let issuer = Issuer::start().await;
    let cp = ControlPlane::start(&[&issuer]).await;

    let (status, body) = cp
        .call(
            "POST",
            &format!("{DSP}/catalog/request"),
            None,
            Some(catalog_request()),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["@type"], "CatalogError");

    let (status, _) = cp
        .call(
            "GET",
            &format!("{DSP}/catalog/datasets/urn:uuid:control-plane-rs-seed-dataset"),
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, body) = cp
        .call(
            "POST",
            &format!("{DSP}/negotiations/request"),
            None,
            Some(contract_request("urn:uuid:c1", None)),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["@type"], "ContractNegotiationError");
    assert_eq!(body["code"], "401");
    assert!(body["providerPid"].is_string());

    let (status, body) = cp
        .call(
            "GET",
            &format!("{DSP}/negotiations/urn:uuid:p1"),
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["@type"], "ContractNegotiationError");
    assert_eq!(body["providerPid"], "urn:uuid:p1");

    let (status, body) = cp
        .call(
            "POST",
            &format!("{DSP}/transfers/request"),
            None,
            Some(transfer_request("urn:uuid:c1", "urn:uuid:a")),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["@type"], "TransferError");

    let (status, body) = cp
        .call(
            "POST",
            &format!("{DSP}/transfers/urn:uuid:t1/start"),
            None,
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["@type"], "TransferError");
    assert_eq!(body["providerPid"], "urn:uuid:t1");
}

#[tokio::test]
async fn the_version_endpoint_needs_no_token() {
    let issuer = Issuer::start().await;
    let cp = ControlPlane::start(&[&issuer]).await;
    let (status, _) = cp
        .call("GET", "/.well-known/dspace-version", None, None)
        .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn a_member_reads_the_catalog() {
    let issuer = Issuer::start().await;
    let cp = ControlPlane::start(&[&issuer]).await;
    let consumer = Consumer::with_credential(&issuer, MEMBERSHIP).await;
    let (status, body) = cp
        .dsp(
            &consumer,
            "POST",
            "/catalog/request",
            Some(catalog_request()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["@type"], "Catalog");
    // The Credential Service was asked for the configured scope.
    let queries = consumer.queries.lock().unwrap().clone();
    assert_eq!(queries.len(), 1);
    assert_eq!(
        queries[0]["scope"],
        json!([format!("org.eclipse.dspace.dcp.vc.type:{MEMBERSHIP}:read")])
    );
}

async fn assert_refused(cp: &ControlPlane, token: &str) {
    let (status, body) = cp
        .call(
            "POST",
            &format!("{DSP}/catalog/request"),
            Some(token),
            Some(catalog_request()),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["@type"], "CatalogError");
}

#[tokio::test]
async fn a_token_signed_by_another_key_is_401() {
    let issuer = Issuer::start().await;
    let cp = ControlPlane::start(&[&issuer]).await;
    let consumer = Consumer::with_credential(&issuer, MEMBERSHIP).await;
    let forger = DcpKeyPair::generate(consumer.did().to_string());
    let token = sign_jws(
        &consumer.claims(&cp.did),
        &forger.signing_key(),
        &consumer.key.own_key_id,
    );
    assert_refused(&cp, &token).await;
}

#[tokio::test]
async fn a_token_for_another_audience_is_401() {
    let issuer = Issuer::start().await;
    let cp = ControlPlane::start(&[&issuer]).await;
    let consumer = Consumer::with_credential(&issuer, MEMBERSHIP).await;
    assert_refused(&cp, &consumer.token("did:web:someone-else.example")).await;
}

#[tokio::test]
async fn an_expired_token_is_401() {
    let issuer = Issuer::start().await;
    let cp = ControlPlane::start(&[&issuer]).await;
    let consumer = Consumer::with_credential(&issuer, MEMBERSHIP).await;
    let mut claims = consumer.claims(&cp.did);
    claims["iat"] = json!(now_secs() - 600);
    claims["nbf"] = json!(now_secs() - 600);
    claims["exp"] = json!(now_secs() - 300);
    assert_refused(&cp, &consumer.sign(&claims)).await;
}

#[tokio::test]
async fn a_replayed_token_is_401() {
    let issuer = Issuer::start().await;
    let cp = ControlPlane::start(&[&issuer]).await;
    let consumer = Consumer::with_credential(&issuer, MEMBERSHIP).await;
    let token = consumer.token(&cp.did);
    let (status, body) = cp
        .call(
            "POST",
            &format!("{DSP}/catalog/request"),
            Some(&token),
            Some(catalog_request()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_refused(&cp, &token).await;
}

#[tokio::test]
async fn a_credential_from_an_untrusted_issuer_is_401() {
    let trusted = Issuer::start().await;
    let untrusted = Issuer::start().await;
    let cp = ControlPlane::start(&[&trusted]).await;
    let consumer = Consumer::with_credential(&untrusted, MEMBERSHIP).await;
    assert_refused(&cp, &consumer.token(&cp.did)).await;
}

/// Checked on each request, so a revocation counts from the next one.
#[tokio::test]
async fn a_member_whose_credential_is_revoked_is_401() {
    let issuer = Issuer::start().await;
    let cp = ControlPlane::start(&[&issuer]).await;
    let consumer = Consumer::with_credential(&issuer, MEMBERSHIP).await;
    let ask = async || {
        let ask = Some(catalog_request());
        cp.dsp(&consumer, "POST", "/catalog/request", ask).await.0
    };
    assert_eq!(ask().await, StatusCode::OK);
    issuer.revoked.lock().unwrap()[1] = 0b0100_0000;
    assert_eq!(ask().await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn no_trusted_issuer_trusts_nobody() {
    let issuer = Issuer::start().await;
    let cp = ControlPlane::start(&[]).await;
    let consumer = Consumer::with_credential(&issuer, MEMBERSHIP).await;
    assert_refused(&cp, &consumer.token(&cp.did)).await;
}

#[tokio::test]
async fn a_participant_without_the_required_credential_type_is_401() {
    let issuer = Issuer::start().await;
    let cp = ControlPlane::start(&[&issuer]).await;
    let consumer = Consumer::with_credential(&issuer, "SomeOtherCredential").await;
    assert_refused(&cp, &consumer.token(&cp.did)).await;
}

#[tokio::test]
async fn a_credential_for_another_subject_is_401() {
    let issuer = Issuer::start().await;
    let cp = ControlPlane::start(&[&issuer]).await;
    let consumer = Consumer::start().await;
    let vc = issuer.issue("did:web:someone-else.example", MEMBERSHIP);
    consumer.credentials.lock().unwrap().push(vc);
    assert_refused(&cp, &consumer.token(&cp.did)).await;
}

/// The issuer runs on 127.0.0.1, which trusting it allows; the consumer
/// runs on `localhost`, allowed only when listed.
#[tokio::test]
async fn a_participant_outside_the_allow_list_is_401() {
    let issuer = Issuer::start().await;
    let consumer = Consumer::start_on("localhost").await;
    let vc = issuer.issue(consumer.did(), MEMBERSHIP);
    consumer.credentials.lock().unwrap().push(vc);

    let cp = ControlPlane::start_with(&[&issuer], |config| {
        config.dcp.as_mut().unwrap().allowed_hosts = vec!["example.com".to_string()];
    })
    .await;
    assert_refused(&cp, &consumer.token(&cp.did)).await;
    assert!(consumer.queries.lock().unwrap().is_empty());

    let cp = ControlPlane::start_with(&[&issuer], |config| {
        config.dcp.as_mut().unwrap().allowed_hosts = vec!["localhost".to_string()];
    })
    .await;
    let (status, body) = cp
        .dsp(
            &consumer,
            "POST",
            "/catalog/request",
            Some(catalog_request()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
#[cfg(not(feature = "catalog-access-policy"))]
async fn with_dcp_off_nothing_changes() {
    let cp = ControlPlane::start_unauthenticated().await;
    let (status, body) = cp
        .call(
            "POST",
            &format!("{DSP}/catalog/request"),
            None,
            Some(catalog_request()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, ack) = cp
        .call(
            "POST",
            &format!("{DSP}/negotiations/request"),
            None,
            Some(contract_request("urn:uuid:c-off", None)),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{ack}");
    let pid = ack["providerPid"].as_str().unwrap();
    let stored = cp.graph.negotiation(pid).unwrap().unwrap();
    assert_eq!(stored.participant_id, None);
    // A token is ignored, not checked.
    let (status, _) = cp
        .call(
            "GET",
            &format!("{DSP}/negotiations/{pid}"),
            Some("not-a-token"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
}

// ---- binding to the authenticated participant ----

/// Negotiates to FINALIZED as `consumer`; returns (providerPid, the
/// Agreement as the Consumer received it).
async fn finalized_agreement(cp: &ControlPlane, consumer: &Consumer) -> (String, Value) {
    let consumer_pid = format!("urn:uuid:{}", uuid::Uuid::new_v4());
    let (status, ack) = cp
        .dsp(
            consumer,
            "POST",
            "/negotiations/request",
            Some(contract_request(
                &consumer_pid,
                Some(consumer.callback_address()),
            )),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{ack}");
    let provider_pid = ack["providerPid"].as_str().unwrap().to_string();
    let received = wait_for_callbacks(consumer, 1).await;
    let (path, _, message) = received.last().unwrap().clone();
    assert_eq!(path, format!("/negotiations/{consumer_pid}/agreement"));
    let agreement = message["agreement"].clone();

    let (status, body) = cp
        .dsp(
            consumer,
            "POST",
            &format!("/negotiations/{provider_pid}/agreement/verification"),
            Some(json!({
                "@context": ["https://w3id.org/dspace/2025/1/context.jsonld"],
                "@type": "ContractAgreementVerificationMessage",
                "providerPid": provider_pid,
                "consumerPid": consumer_pid,
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let received = wait_for_callbacks(consumer, 2).await;
    assert_eq!(received[1].2["eventType"], "FINALIZED");
    (provider_pid, agreement)
}

#[tokio::test]
async fn the_agreement_is_granted_to_the_authenticated_did_and_opens_a_transfer() {
    let issuer = Issuer::start().await;
    let cp = ControlPlane::start(&[&issuer]).await;
    let consumer = Consumer::with_credential(&issuer, MEMBERSHIP).await;

    let (provider_pid, agreement) = finalized_agreement(&cp, &consumer).await;
    assert_eq!(agreement["assignee"], consumer.did());
    // EDC compares it with the DID in the token.
    assert_eq!(agreement["assigner"], cp.did);
    let stored = cp.graph.negotiation(&provider_pid).unwrap().unwrap();
    assert_eq!(stored.participant_id.as_deref(), Some(consumer.did()));
    let (status, ack) = cp
        .dsp(
            &consumer,
            "GET",
            &format!("/negotiations/{provider_pid}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ack["state"], "FINALIZED");

    let agreement_id = agreement["@id"].as_str().unwrap();
    let (status, ack) = cp
        .dsp(
            &consumer,
            "POST",
            "/transfers/request",
            Some(transfer_request("urn:uuid:ct1", agreement_id)),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{ack}");
    let transfer_pid = ack["providerPid"].as_str().unwrap();
    let stored = cp.graph.transfer(transfer_pid).unwrap().unwrap();
    assert_eq!(stored.participant_id.as_deref(), Some(consumer.did()));
    let (status, _) = cp
        .dsp(
            &consumer,
            "GET",
            &format!("/transfers/{transfer_pid}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
}

/// The offer's conditions are tested on what DCP verified.
#[tokio::test]
async fn an_offer_for_some_credentials_needs_one_of_them() {
    let issuer = Issuer::start().await;
    let cp = ControlPlane::start(&[&issuer]).await;
    let member = Consumer::with_credential(&issuer, "MembershipCredential").await;
    let mut dataset = cp
        .graph
        .dataset(control_plane_http::state::SEED_DATASET_ID)
        .unwrap()
        .unwrap();
    let mut offering = |operand: &str, right: String| {
        let permission = json!([{"action": "use", "constraint": [
            {"leftOperand": operand, "operator": "isAnyOf", "rightOperand": right}
        ]}]);
        dataset.has_policy[0].permission = serde_json::from_value(permission.clone()).unwrap();
        cp.graph.put_dataset(&dataset).unwrap();
        let mut request = contract_request("urn:uuid:c1", Some(member.callback_address()));
        request["offer"]["permission"] = permission;
        request
    };
    let ask = |request: Value| cp.dsp(&member, "POST", "/negotiations/request", Some(request));

    for (operand, right) in [
        ("credential", format!("PartnerCredential@{}", issuer.did())),
        ("participant", "did:web:someone-else".to_string()),
    ] {
        let (status, error) = ask(offering(operand, right)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
        assert!(error.to_string().contains("not met"), "{error}");
    }
    for (operand, right) in [
        ("participant", member.did().to_string()),
        (
            "credential",
            format!("MembershipCredential@{}", issuer.did()),
        ),
    ] {
        let (status, ack) = ask(offering(operand, right)).await;
        assert_eq!(status, StatusCode::CREATED, "{ack}");
    }
}

/// A credential that the agreement asks for and that the caller doesn't have,
/// or no longer has, stops its transfers.
#[tokio::test]
async fn a_transfer_needs_the_credentials_its_agreement_asks_for() {
    let issuer = Issuer::start().await;
    let cp = ControlPlane::start(&[&issuer]).await;
    let member = Consumer::with_credential(&issuer, MEMBERSHIP).await;
    let (provider_pid, agreement) = finalized_agreement(&cp, &member).await;
    for (ty, expected) in [
        ("PartnerCredential", StatusCode::FORBIDDEN),
        (MEMBERSHIP, StatusCode::CREATED),
    ] {
        let mut negotiation = cp.graph.negotiation(&provider_pid).unwrap().unwrap();
        let right = format!("{ty}@{}", issuer.did());
        negotiation.agreement.as_mut().unwrap().permission = serde_json::from_value(json!([
            {"action": "use", "constraint": [
                {"leftOperand": "credential", "operator": "eq", "rightOperand": right}
            ]}
        ]))
        .unwrap();
        cp.graph.put_negotiation(&negotiation).unwrap();
        let request = transfer_request("urn:uuid:t1", agreement["@id"].as_str().unwrap());
        let (status, body) = cp
            .dsp(&member, "POST", "/transfers/request", Some(request))
            .await;
        assert_eq!(status, expected, "{ty}: {body}");
    }
}

#[tokio::test]
async fn another_member_cannot_use_someone_elses_agreement_or_transfer() {
    let issuer = Issuer::start().await;
    let cp = ControlPlane::start(&[&issuer]).await;
    let owner = Consumer::with_credential(&issuer, MEMBERSHIP).await;
    let other = Consumer::with_credential(&issuer, MEMBERSHIP).await;

    let (_, agreement) = finalized_agreement(&cp, &owner).await;
    let agreement_id = agreement["@id"].as_str().unwrap();

    let (status, body) = cp
        .dsp(
            &other,
            "POST",
            "/transfers/request",
            Some(transfer_request("urn:uuid:other-t", agreement_id)),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["@type"], "TransferError");
    assert_eq!(cp.graph.transfers().unwrap().len(), 0);

    let (status, ack) = cp
        .dsp(
            &owner,
            "POST",
            "/transfers/request",
            Some(transfer_request("urn:uuid:owner-t", agreement_id)),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{ack}");
    let transfer_pid = ack["providerPid"].as_str().unwrap();
    for (method, path) in [
        ("GET", format!("/transfers/{transfer_pid}")),
        ("POST", format!("/transfers/{transfer_pid}/termination")),
        ("POST", format!("/transfers/{transfer_pid}/suspension")),
        ("POST", format!("/transfers/{transfer_pid}/completion")),
        ("POST", format!("/transfers/{transfer_pid}/start")),
    ] {
        let body = (method == "POST").then(|| {
            json!({
                "@context": ["https://w3id.org/dspace/2025/1/context.jsonld"],
                "@type": "TransferTerminationMessage",
                "providerPid": transfer_pid,
                "consumerPid": "urn:uuid:owner-t",
                "code": "x",
            })
        });
        let (status, body) = cp.dsp(&other, method, &path, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}: {body}");
        assert_eq!(body["@type"], "TransferError");
    }
    let stored = cp.graph.transfer(transfer_pid).unwrap().unwrap();
    assert_eq!(
        serde_json::to_value(stored.state).unwrap(),
        json!("REQUESTED")
    );
}

#[tokio::test]
async fn another_member_cannot_act_on_someone_elses_negotiation() {
    let issuer = Issuer::start().await;
    let cp = ControlPlane::start(&[&issuer]).await;
    let owner = Consumer::with_credential(&issuer, MEMBERSHIP).await;
    let other = Consumer::with_credential(&issuer, MEMBERSHIP).await;

    // No callback: the negotiation stays REQUESTED.
    let (status, ack) = cp
        .dsp(
            &owner,
            "POST",
            "/negotiations/request",
            Some(contract_request("urn:uuid:owner-n", None)),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{ack}");
    let pid = ack["providerPid"].as_str().unwrap();

    let context = json!(["https://w3id.org/dspace/2025/1/context.jsonld"]);
    let attempts = [
        ("GET", format!("/negotiations/{pid}"), None),
        (
            "POST",
            format!("/negotiations/{pid}/events"),
            Some(json!({
                "@context": context, "@type": "ContractNegotiationEventMessage",
                "providerPid": pid, "consumerPid": "urn:uuid:owner-n", "eventType": "ACCEPTED",
            })),
        ),
        (
            "POST",
            format!("/negotiations/{pid}/events"),
            Some(json!({
                "@context": context, "@type": "ContractNegotiationEventMessage",
                "providerPid": pid, "consumerPid": "urn:uuid:owner-n", "eventType": "FINALIZED",
            })),
        ),
        (
            "POST",
            format!("/negotiations/{pid}/agreement/verification"),
            Some(json!({
                "@context": context, "@type": "ContractAgreementVerificationMessage",
                "providerPid": pid, "consumerPid": "urn:uuid:owner-n",
            })),
        ),
        (
            "POST",
            format!("/negotiations/{pid}/request"),
            Some(contract_request("urn:uuid:owner-n", None)),
        ),
        (
            "POST",
            format!("/negotiations/{pid}/termination"),
            Some(json!({
                "@context": context, "@type": "ContractNegotiationTerminationMessage",
                "providerPid": pid, "consumerPid": "urn:uuid:owner-n", "code": "x",
            })),
        ),
    ];
    for (method, path, body) in attempts {
        let (status, body) = cp.dsp(&other, method, &path, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}: {body}");
        assert_eq!(body["@type"], "ContractNegotiationError");
        // The owner's consumerPid is not disclosed.
        assert!(body.get("consumerPid").is_none_or(Value::is_null), "{body}");
    }
    let stored = cp.graph.negotiation(pid).unwrap().unwrap();
    assert_eq!(
        serde_json::to_value(stored.state).unwrap(),
        json!("REQUESTED")
    );
    // The owner still can.
    let (status, _) = cp
        .dsp(&owner, "GET", &format!("/negotiations/{pid}"), None)
        .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn an_agreement_made_without_dcp_grants_nothing_once_dcp_is_on() {
    let issuer = Issuer::start().await;
    let cp = ControlPlane::start(&[&issuer]).await;
    let consumer = Consumer::with_credential(&issuer, MEMBERSHIP).await;
    let mut n = control_plane_core::negotiation::ContractNegotiation::new(
        "urn:uuid:old-n",
        "urn:uuid:old-c",
    );
    n.state = control_plane_core::negotiation::NegotiationState::Finalized;
    n.agreement = Some(control_plane_core::common::Agreement {
        id: "urn:uuid:old-agreement".to_string(),
        type_: "Agreement".to_string(),
        target: "urn:uuid:control-plane-rs-seed-dataset".to_string(),
        timestamp: chrono::Utc::now(),
        assigner: "urn:connector:ds-control-plane-rs".to_string(),
        assignee: "urn:uuid:old-c".to_string(),
        permission: vec![control_plane_core::common::Rule {
            action: "use".to_string(),
            constraint: vec![],
        }],
        prohibition: vec![],
        obligation: vec![],
    });
    cp.graph.put_negotiation(&n).unwrap();
    let (status, _) = cp
        .dsp(
            &consumer,
            "POST",
            "/transfers/request",
            Some(transfer_request("urn:uuid:t", "urn:uuid:old-agreement")),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = cp
        .dsp(&consumer, "GET", "/negotiations/urn:uuid:old-n", None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
#[cfg(not(feature = "catalog-access-policy"))]
async fn with_dcp_off_the_assignee_is_still_the_consumer_pid() {
    let cp = ControlPlane::start_unauthenticated().await;
    let consumer = Consumer::start().await;
    let (status, ack) = cp
        .call(
            "POST",
            &format!("{DSP}/negotiations/request"),
            None,
            Some(contract_request(
                "urn:uuid:c-off",
                Some(consumer.callback_address()),
            )),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{ack}");
    let received = wait_for_callbacks(&consumer, 1).await;
    assert_eq!(received[0].2["agreement"]["assignee"], "urn:uuid:c-off");
    // No token on callbacks without DCP.
    assert_eq!(received[0].1, None);
}

// ---- callbacks ----

/// Checks a callback's `Authorization` header: a Self-Issued ID Token of
/// the control plane (signature by the key its served DID document lists
/// for capabilityInvocation), addressed to `audience`.
async fn assert_control_plane_token(
    cp: &ControlPlane,
    authorization: Option<&str>,
    audience: &str,
) {
    let token = authorization
        .and_then(|h| h.strip_prefix("Bearer "))
        .expect("the callback carries a bearer token");
    let (_, header, claims) = decode_jws_unverified(token).unwrap();
    let kid = header["kid"].as_str().unwrap();
    let doc = resolve_did(&reqwest::Client::new(), &cp.did, true)
        .await
        .unwrap();
    verify_jws_signature(token, &find_verifying_key(&doc, kid).unwrap()).unwrap();
    assert!(doc.capability_invocation.iter().any(|k| k == kid));
    assert_eq!(claims["iss"], cp.did);
    assert_eq!(claims["sub"], cp.did);
    assert_eq!(claims["aud"], audience);
    assert!(claims["exp"].as_u64().unwrap() > now_secs());
    assert!(claims["jti"].is_string());
    // EDC refuses a token without an access token, whatever the message.
    assert!(claims["token"].is_string(), "{claims}");
}

#[tokio::test]
async fn callbacks_carry_a_token_the_consumer_can_verify() {
    let issuer = Issuer::start().await;
    let cp = ControlPlane::start(&[&issuer]).await;
    let consumer = Consumer::with_credential(&issuer, MEMBERSHIP).await;
    finalized_agreement(&cp, &consumer).await;
    let received = consumer.callbacks();
    assert_eq!(received.len(), 2);
    for (_, authorization, _) in &received {
        assert_control_plane_token(&cp, authorization.as_deref(), consumer.did()).await;
    }
    assert_ne!(
        received[0].1, received[1].1,
        "each callback has its own token"
    );
}

/// An AGREED negotiation a restart interrupted is resumed: the Agreement
/// is sent again, still to the authenticated participant and with a token
/// addressed to it.
#[tokio::test]
async fn a_resumed_negotiation_keeps_its_participant() {
    let issuer = Issuer::start().await;
    let consumer = Consumer::start().await;
    let dir = tempfile::tempdir().unwrap();
    {
        let graph = control_plane_graph::ControlPlaneGraph::open(dir.path()).unwrap();
        let mut n = control_plane_core::negotiation::ContractNegotiation::new(
            "urn:uuid:resumed",
            "urn:uuid:resumed-c",
        );
        n.offer = Some(
            serde_json::from_value(json!({
                "@id": "urn:uuid:control-plane-rs-seed-offer",
                "@type": "Offer",
                "target": "urn:uuid:control-plane-rs-seed-dataset",
                "permission": [{"action": "use"}]
            }))
            .unwrap(),
        );
        n.callback_address = Some(consumer.callback_address());
        n.participant_id = Some(consumer.did().to_string());
        graph.put_negotiation(&n).unwrap();
    }
    let store = dir.path().to_path_buf();
    let cp = ControlPlane::start_with(&[&issuer], |config| {
        config.store_path = Some(store);
    })
    .await;
    let received = wait_for_callbacks(&consumer, 1).await;
    assert_eq!(received[0].0, "/negotiations/urn:uuid:resumed-c/agreement");
    assert_eq!(received[0].2["agreement"]["assignee"], consumer.did());
    assert_control_plane_token(&cp, received[0].1.as_deref(), consumer.did()).await;
}

// ---- the consumer role ----

const MANAGEMENT_TOKEN: &str = "management-token";

/// Asks `cp` to negotiate with `provider`; returns the negotiation's id
/// and the token its request carried.
async fn negotiate_with(cp: &ControlPlane, provider: &Consumer) -> (String, String) {
    let request = json!({
        "providerId": provider.did(),
        "providerAddress": provider.callback_address(),
        "offer": contract_request("", None)["offer"],
        "autoVerify": false,
    });
    let answer = cp
        .http
        .post(format!("{}/negotiations", cp.management))
        .bearer_auth(MANAGEMENT_TOKEN)
        .json(&request)
        .send()
        .await
        .unwrap();
    assert_eq!(answer.status().as_u16(), 201);
    let answer: Value = answer.json().await.unwrap();
    let (path, authorization, body) = wait_for_callbacks(provider, 1).await.remove(0);
    assert_eq!(path, "/negotiations/request");
    let id = answer["id"].as_str().unwrap().to_string();
    assert_eq!(body["consumerPid"], id.as_str());
    let token = authorization.expect("the request carries a token");
    (id, token.trim_start_matches("Bearer ").to_string())
}

async fn start_as_consumer(issuer: &Issuer) -> ControlPlane {
    ControlPlane::start_with(&[issuer], |config| {
        config.management = Some(ManagementConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            token: MANAGEMENT_TOKEN.to_string(),
        });
    })
    .await
}

fn agreement_for(id: &str, provider: &Consumer, assignee: &str) -> Value {
    json!({
        "@type": "ContractAgreementMessage",
        "providerPid": "urn:uuid:p1",
        "consumerPid": id,
        "agreement": {
            "@id": "urn:uuid:a1",
            "@type": "Agreement",
            "target": "urn:uuid:control-plane-rs-seed-dataset",
            "timestamp": "2026-12-24T00:00:00Z",
            "assigner": provider.did(),
            "assignee": assignee,
            "permission": [{"action": "use"}]
        }
    })
}

#[tokio::test]
async fn a_request_to_a_provider_carries_a_token_for_it() {
    let issuer = Issuer::start().await;
    let provider = Consumer::start().await;
    let cp = start_as_consumer(&issuer).await;
    let (_, token) = negotiate_with(&cp, &provider).await;
    let (_, _, claims) = decode_jws_unverified(&token).unwrap();
    assert_eq!(claims["iss"], cp.did.as_str());
    assert_eq!(claims["aud"], provider.did());
    // For the provider to read this participant's credentials with.
    assert!(claims["token"].is_string(), "{claims}");
}

/// Only the provider the negotiation was started with moves it; it needs a
/// token, but no credentials.
#[tokio::test]
async fn only_the_provider_itself_may_call_back() {
    let issuer = Issuer::start().await;
    let provider = Consumer::start().await;
    let other = Consumer::with_credential(&issuer, MEMBERSHIP).await;
    let cp = start_as_consumer(&issuer).await;
    let (id, _) = negotiate_with(&cp, &provider).await;
    let path = format!("/callback/negotiations/{id}");
    let agreement = agreement_for(&id, &provider, &cp.did);
    let to = format!("{path}/agreement");

    let url = format!("{DSP}{to}");
    let (status, body) = cp.call("POST", &url, None, Some(agreement.clone())).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["@type"], "ContractNegotiationError");
    for (method, path) in [("POST", &to), ("GET", &path)] {
        let sent = (method == "POST").then(|| agreement.clone());
        let (status, _) = cp.dsp(&other, method, path, sent).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method}");
    }
    let (status, body) = cp.dsp(&provider, "POST", &to, Some(agreement)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = cp.dsp(&provider, "GET", &path, None).await;
    assert_eq!((status, &body["state"]), (StatusCode::OK, &json!("AGREED")));
}

#[tokio::test]
async fn an_agreement_for_another_participant_is_refused() {
    let issuer = Issuer::start().await;
    let provider = Consumer::start().await;
    let cp = start_as_consumer(&issuer).await;
    let (id, _) = negotiate_with(&cp, &provider).await;
    let path = format!("/callback/negotiations/{id}");
    let agreement = agreement_for(&id, &provider, "did:web:someone.example");
    let to = format!("{path}/agreement");
    let (status, _) = cp.dsp(&provider, "POST", &to, Some(agreement)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (_, body) = cp.dsp(&provider, "GET", &path, None).await;
    assert_eq!(body["state"], "TERMINATED");
}

/// Reads the catalog of `provider` and negotiates its offer to FINALIZED,
/// once `join` has made the consumer a member.
async fn negotiate(provider: &ControlPlane, consumer: &ControlPlane, join: impl AsyncFnOnce()) {
    let mut request = json!({
        "providerId": provider.did,
        "providerAddress": format!("{}{DSP}", provider.base),
    });
    let (status, body) = manage(consumer, "POST", "/catalog", request.clone()).await;
    assert_eq!(status, 502, "not a member yet: {body}");

    join().await;
    let (status, catalog) = manage(consumer, "POST", "/catalog", request.clone()).await;
    assert_eq!(status, 200, "{catalog}");
    assert_eq!(catalog["participantId"], provider.did);

    request["offer"] = contract_request("", None)["offer"].clone();
    let (status, body) = manage(consumer, "POST", "/negotiations", request).await;
    assert_eq!(status, 201, "{body}");
    let path = format!("/negotiations/{}", body["id"].as_str().unwrap());
    let mut last = Value::Null;
    for _ in 0..200 {
        last = manage(consumer, "GET", &path, Value::Null).await.1;
        if last["state"] == "FINALIZED" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(last["state"], "FINALIZED", "{last}");
    assert_eq!(last["agreement"]["assigner"], provider.did);
    assert_eq!(last["agreement"]["assignee"], consumer.did);
}

/// Two participants, each a control plane with its own hub.
#[tokio::test]
async fn two_control_planes_negotiate_with_their_credentials() {
    let issuer = Issuer::start().await;
    let provider = ControlPlane::start(&[&issuer]).await;
    let consumer = start_as_consumer(&issuer).await;
    negotiate(&provider, &consumer, async || {
        let vc = issuer.issue(&consumer.did, MEMBERSHIP);
        consumer.hub.credentials.lock().unwrap().push(vc);
    })
    .await;
}

/// A running `identity-hub` of ds-identity-hub-rs.
struct RealHub {
    /// Its settings.
    _directory: tempfile::TempDir,
    process: std::process::Child,
    base: String,
    did: String,
}

impl Drop for RealHub {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl RealHub {
    async fn start(issuer: &Issuer) -> Self {
        let trust = [("IDENTITY_HUB_TRUSTED_ISSUER_DIDS", issuer.did())];
        Self::start_as("credential-service", &trust).await
    }

    /// A hub in `mode`, which is also the last part of its DID.
    async fn start_as(mode: &str, settings: &[(&str, &str)]) -> Self {
        let program = std::env::var("IDENTITY_HUB")
            .expect("IDENTITY_HUB must be the path of ds-identity-hub-rs' identity-hub");
        // The port is part of the DID, so it has to be known beforehand.
        let (listener, addr) = listen().await;
        drop(listener);
        let directory = tempfile::tempdir().unwrap();
        let key = directory.path().join("key");
        std::fs::write(&key, [7; 32]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let addr_and_port = addr.to_string();
        let hub = || {
            let mut hub = std::process::Command::new(&program);
            hub.env("CONFIG_STORE_PATH", directory.path().join("config"))
                .env("CONFIG_STORE_KEY_FILE", &key);
            hub
        };
        let imported = hub()
            .args(["config", "import"])
            .env("IDENTITY_HUB_MODE", mode)
            .env("IDENTITY_HUB_BIND", &addr_and_port)
            .env("IDENTITY_HUB_DID_HOST", &addr_and_port)
            .env("IDENTITY_HUB_STS_CLIENT_ID", "cp")
            .env("IDENTITY_HUB_STS_CLIENT_SECRET", STS_SECRET)
            .envs(settings.iter().copied())
            .status();
        assert!(imported.unwrap().success());
        let process = hub().spawn().unwrap();
        let hub = Self {
            _directory: directory,
            process,
            base: format!("http://{addr}"),
            did: did_at(addr, mode),
        };
        for _ in 0..200 {
            let url = format!("{}/{mode}/did.json", hub.base);
            if let Ok(answer) = reqwest::get(url).await {
                assert_eq!(answer.json::<Value>().await.unwrap()["id"], hub.did);
                return hub;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the hub did not start");
    }

    /// `issuer` delivers a credential, as an issuer service does.
    async fn receive(&self, issuer: &Issuer) {
        let now = now_secs();
        let token = sign_jws(
            &json!({
                "iss": issuer.did(), "sub": issuer.did(), "aud": self.did,
                "iat": now, "exp": now + 300,
                "jti": uuid::Uuid::new_v4().to_string(),
            }),
            &issuer.key.signing_key(),
            &issuer.key.own_key_id,
        );
        let vc = issuer.issue(&self.did, MEMBERSHIP);
        let answer = reqwest::Client::new()
            .post(format!("{}/credentials", self.base))
            .bearer_auth(token)
            .json(&json!({
                "@context": ["https://w3id.org/dspace-dcp/v1.0/dcp.jsonld"],
                "type": "CredentialMessage",
                "issuerPid": "issuer-pid", "holderPid": "holder-pid", "status": "ISSUED",
                "credentials": [{"credentialType": MEMBERSHIP, "payload": vc, "format": "jwt"}],
            }))
            .send()
            .await
            .unwrap();
        assert!(answer.status().is_success(), "{}", answer.status());
    }

    /// Takes the credentials `issuer`, a hub too, offers.
    async fn redeem_from(&self, issuer: &RealHub) {
        let ask = async |url: String, body: Value| {
            let request = reqwest::Client::new().post(url).json(&body);
            let request = request.basic_auth("cp", Some(STS_SECRET));
            let answer = request.send().await.unwrap();
            let status = answer.status();
            let body = answer.text().await.unwrap();
            assert!(status.is_success(), "{status} {body}");
            serde_json::from_str::<Value>(&body).unwrap()
        };
        let offer = ask(format!("{}/oid4vci/offers", issuer.base), json!({})).await;
        let offer = json!({"offer": offer["offer_uri"]});
        ask(format!("{}/oid4vci/wallet/offers", self.base), offer).await;
    }

    /// A control plane of this hub's participant.
    async fn control_plane(&self, issuer: &str) -> ControlPlane {
        let mut cp = ControlPlane::start_with(&[], |config| {
            let dcp = config.dcp.as_mut().unwrap();
            dcp.trusted_issuers = [issuer.to_string()].into();
            dcp.did = self.did.clone();
            dcp.sts.token_url = format!("{}/sts/token", self.base);
            dcp.sts.client_id = "cp".to_string();
            config.management = Some(ManagementConfig {
                bind: "127.0.0.1:0".parse().unwrap(),
                token: MANAGEMENT_TOKEN.to_string(),
            });
        })
        .await;
        cp.did = self.did.clone();
        cp
    }
}

/// The same with two real hubs:
///
/// ```sh
/// IDENTITY_HUB=<ds-identity-hub-rs>/target/debug/identity-hub \
///   cargo test -p control-plane-http --test dcp_auth -- --ignored
/// ```
#[tokio::test]
#[ignore = "needs ds-identity-hub-rs; see this test's doc"]
async fn two_control_planes_negotiate_with_real_hubs() {
    let issuer = Issuer::start().await;
    let (ours, theirs) = (RealHub::start(&issuer).await, RealHub::start(&issuer).await);
    let consumer = ours.control_plane(issuer.did()).await;
    let provider = theirs.control_plane(issuer.did()).await;
    negotiate(&provider, &consumer, async || ours.receive(&issuer).await).await;
}

/// EDC's released control plane with DCP on, whose participant is `hub`'s.
struct Edc {
    process: std::process::Child,
    did: String,
    /// Its DSP base URL.
    dsp: String,
    management: String,
}

impl Drop for Edc {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl Edc {
    async fn start(hub: &RealHub, issuer: &str) -> Self {
        let launcher = std::env::var("EDC_DCP_CONNECTOR")
            .expect("EDC_DCP_CONNECTOR must be the launcher built in edc-dcp-connector");
        let mut listeners = Vec::new();
        for _ in 0..4 {
            listeners.push(listen().await);
        }
        let ports: Vec<u16> = listeners.iter().map(|(_, addr)| addr.port()).collect();
        drop(listeners);
        let dsp = format!("http://127.0.0.1:{}/api/dsp", ports[2]);
        let scope = format!("org.eclipse.dspace.dcp.vc.type:{MEMBERSHIP}:read");
        let settings = [
            ("edc.participant.id", hub.did.clone()),
            ("edc.component.id", "edc-dcp".to_string()),
            ("edc.hostname", "127.0.0.1".to_string()),
            ("web.http.port", ports[0].to_string()),
            ("web.http.path", "/api".to_string()),
            ("web.http.management.port", ports[1].to_string()),
            ("web.http.management.path", "/api/management".to_string()),
            ("web.http.protocol.port", ports[2].to_string()),
            ("web.http.protocol.path", "/api/dsp".to_string()),
            ("web.http.control.port", ports[3].to_string()),
            ("web.http.control.path", "/api/control".to_string()),
            ("edc.dsp.callback.address", dsp.clone()),
            ("edc.iam.did.web.use.https", "false".to_string()),
            (
                "edc.iam.sts.oauth.token.url",
                format!("{}/sts/token", hub.base),
            ),
            ("edc.iam.sts.oauth.client.id", "cp".to_string()),
            (
                "edc.iam.sts.oauth.client.secret.alias",
                "sts-secret".to_string(),
            ),
            ("edc.iam.trustedissuer.test.id", issuer.to_string()),
            ("edc.iam.dcp.scopes.membership.id", "membership".to_string()),
            ("edc.iam.dcp.scopes.membership.type", "DEFAULT".to_string()),
            ("edc.iam.dcp.scopes.membership.value", scope),
        ];
        let options: Vec<String> = settings
            .iter()
            .map(|(key, value)| format!("-D{key}={value}"))
            .collect();
        // `exec`s java, so killing it kills the connector.
        let process = std::process::Command::new(launcher)
            .arg("--log-level=DEBUG")
            .env("JAVA_OPTS", options.join(" "))
            .stdin(std::process::Stdio::null())
            .spawn()
            .expect("failed to start EDC");
        let edc = Self {
            process,
            did: hub.did.clone(),
            dsp: format!("{dsp}/2025-1"),
            management: format!("http://127.0.0.1:{}/api/management/v4", ports[1]),
        };
        for port in [ports[1], ports[2]] {
            for _ in 0..300 {
                if tokio::net::TcpStream::connect(("127.0.0.1", port))
                    .await
                    .is_ok()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        let secret = json!({"@type": "Secret", "@id": "sts-secret", "value": STS_SECRET});
        edc.create("/secrets", secret).await;
        edc
    }

    async fn ask(&self, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let url = format!("{}{path}", self.management);
        let http = reqwest::Client::new();
        let request = match body {
            Some(mut body) => {
                body["@context"] = json!(["https://w3id.org/edc/connector/management/v2"]);
                http.post(url).json(&body)
            }
            None => http.get(url),
        };
        let answer = request.send().await.unwrap();
        let status = answer.status();
        let body = answer.text().await.unwrap();
        (status, serde_json::from_str(&body).unwrap_or(json!(body)))
    }

    async fn create(&self, path: &str, body: Value) -> Value {
        let (status, answer) = self.ask(path, Some(body)).await;
        assert!(status.is_success(), "{path}: {status} {answer}");
        answer
    }

    /// Offers `asset-1` to every participant it lets in.
    async fn offer_an_asset(&self) {
        let asset = json!({
            "@type": "Asset", "@id": "asset-1", "properties": {"name": "one"},
            "dataAddress": {"@type": "DataAddress", "type": "HttpData"}
        });
        self.create("/assets", asset).await;
        let policy = json!({
            "@type": "PolicyDefinition", "@id": "policy-1",
            "policy": {"@type": "Set", "permission": [{"action": "use"}]}
        });
        self.create("/policydefinitions", policy).await;
        let definition = json!({
            "@type": "ContractDefinition", "@id": "definition-1",
            "accessPolicyId": "policy-1", "contractPolicyId": "policy-1",
            "assetsSelector": []
        });
        self.create("/contractdefinitions", definition).await;
    }
}

/// With EDC 1.0.0, DCP on on both sides, a real hub for each and a third as
/// the issuer of their credentials, of the data model `format` (EDC's name):
///
/// ```sh
/// (cd crates/control-plane-http/tests/edc-dcp-connector && gradle installDist)
/// IDENTITY_HUB=<ds-identity-hub-rs>/target/debug/identity-hub \
/// EDC_DCP_CONNECTOR=$PWD/crates/control-plane-http/tests/edc-dcp-connector/build/install/edc-dcp-connector/bin/edc-dcp-connector \
///   cargo test -p control-plane-http --test dcp_auth edc -- --ignored --nocapture
/// ```
async fn edc_and_this_control_plane_negotiate_with_dcp(format: &str) {
    // Two EDC connectors starting at once can take each other's ports.
    static ONE_EDC: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _one_edc = ONE_EDC.lock().await;
    let config = json!({
        "attestations": [{
            "id": "dataspace",
            "attestationType": "static",
            "configuration": {"claims": {"name": "test"}},
        }],
        "credentialDefinitions": [{
            "id": "membership",
            "credentialType": MEMBERSHIP,
            "format": format,
            "attestations": ["dataspace"],
            "mappings": [{"input": "name", "output": "credentialSubject.memberOf"}],
        }],
    });
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("issuer.json");
    std::fs::write(&file, config.to_string()).unwrap();
    let config = [("IDENTITY_HUB_ISSUER_CONFIG", file.to_str().unwrap())];
    let issuer = RealHub::start_as("issuer-service", &config).await;
    let trust = [("IDENTITY_HUB_TRUSTED_ISSUER_DIDS", issuer.did.as_str())];
    let our_hub = RealHub::start_as("credential-service", &trust).await;
    let edc_hub = RealHub::start_as("credential-service", &trust).await;
    let us = our_hub.control_plane(&issuer.did).await;
    let edc = Edc::start(&edc_hub, &issuer.did).await;
    edc.offer_an_asset().await;

    // Without credentials, neither lets the other in.
    let whom = json!({"providerId": edc.did, "providerAddress": edc.dsp});
    let (status, body) = manage(&us, "POST", "/catalog", whom.clone()).await;
    assert_eq!(status, 502, "{body}");
    let ours = json!({
        "@type": "CatalogRequest", "counterPartyId": us.did,
        "counterPartyAddress": format!("{}{DSP}", us.base),
        "protocol": "dataspace-protocol-http:2025-1"
    });
    let (status, body) = edc.ask("/catalog/request", Some(ours.clone())).await;
    assert!(!status.is_success(), "{body}");
    our_hub.redeem_from(&issuer).await;
    edc_hub.redeem_from(&issuer).await;

    // We are the consumer.
    let (status, catalog) = manage(&us, "POST", "/catalog", whom.clone()).await;
    assert_eq!(status, 200, "{catalog}");
    assert_eq!(catalog["participantId"], edc.did, "{catalog}");
    let dataset = &catalog["dataset"][0];
    assert_eq!(dataset["@id"], "asset-1", "{catalog}");
    let mut request = whom;
    request["offer"] = dataset["hasPolicy"][0].clone();
    request["offer"]["target"] = dataset["@id"].clone();
    let (status, body) = manage(&us, "POST", "/negotiations", request).await;
    assert_eq!(status, 201, "{body}");
    let path = format!("/negotiations/{}", body["id"].as_str().unwrap());
    let mut last = Value::Null;
    for _ in 0..200 {
        last = manage(&us, "GET", &path, Value::Null).await.1;
        if last["state"] == "FINALIZED" || last["state"] == "TERMINATED" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(last["state"], "FINALIZED", "{last}");
    assert_eq!(last["agreement"]["assigner"], edc.did);
    assert_eq!(last["agreement"]["assignee"], us.did);

    // EDC is the consumer.
    let catalog = edc.create("/catalog/request", ours.clone()).await;
    assert_eq!(catalog["participantId"], us.did, "{catalog}");
    let offer = contract_request("", None)["offer"].clone();
    let request = json!({
        "@type": "ContractRequest", "protocol": ours["protocol"],
        "counterPartyAddress": ours["counterPartyAddress"],
        "policy": {
            "@id": offer["@id"], "@type": "Offer", "assigner": us.did,
            "target": offer["target"], "permission": offer["permission"]
        }
    });
    let started = edc.create("/contractnegotiations", request).await;
    let path = format!("/contractnegotiations/{}", started["@id"].as_str().unwrap());
    for _ in 0..200 {
        last = edc.ask(&path, None).await.1;
        if last["state"] == "FINALIZED" || last["state"] == "TERMINATED" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(last["state"], "FINALIZED", "{last}");
    let granted = us.graph.negotiations().unwrap();
    let agreement = granted[0].value.agreement.as_ref().unwrap();
    let agreement = serde_json::to_value(agreement).unwrap();
    assert_eq!(agreement["assigner"], us.did, "{agreement}");
    assert_eq!(agreement["assignee"], edc.did, "{agreement}");
}

#[tokio::test]
#[ignore = "needs EDC 1.0.0 and ds-identity-hub-rs; see edc_and_this_control_plane_negotiate_with_dcp"]
async fn edc_and_this_control_plane_negotiate_with_vc_2_0() {
    edc_and_this_control_plane_negotiate_with_dcp("VC2_0_JOSE").await;
}

#[cfg(feature = "vc11")]
#[tokio::test]
#[ignore = "needs EDC 1.0.0 and ds-identity-hub-rs; see edc_and_this_control_plane_negotiate_with_dcp"]
async fn edc_and_this_control_plane_negotiate_with_vc_1_1() {
    edc_and_this_control_plane_negotiate_with_dcp("VC1_0_JWT").await;
}

/// Asks `cp`'s management API.
async fn manage(cp: &ControlPlane, method: &str, path: &str, body: Value) -> (u16, Value) {
    let url = format!("{}{path}", cp.management);
    let request = cp.http.request(method.parse().unwrap(), url);
    let request = request.bearer_auth(MANAGEMENT_TOKEN).json(&body);
    let answer = request.send().await.unwrap();
    let status = answer.status().as_u16();
    // axum refuses a body of another shape in plain text.
    (status, answer.json().await.unwrap_or(Value::Null))
}

/// The caller did nothing wrong: a 401 would end its process.
#[tokio::test]
async fn without_its_own_token_service_a_caller_is_told_to_try_again() {
    let issuer = Issuer::start().await;
    let cp = ControlPlane::start_with(&[&issuer], |config| {
        config.dcp.as_mut().unwrap().sts.client_secret = "wrong".to_string();
    })
    .await;
    let member = Consumer::with_credential(&issuer, MEMBERSHIP).await;
    let (status, body) = cp
        .dsp(&member, "POST", "/catalog/request", Some(catalog_request()))
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["code"], "503");
    assert!(!body.to_string().contains("token service"), "{body}");
}
