//! Unit tests for the verifier side. Token checks run against a stand-in
//! `did:web` server on loopback, so DID resolution, the outbound
//! allow-list and signature checks are the real code paths.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use dcp_core::{DcpKeyPair, now_secs, sign_jws};
use serde_json::{Value, json};

#[cfg(feature = "vc11")]
use crate::check_credential_claims;
use crate::{
    Access, Dcp, DcpConfig, DcpError, OutboundPolicy, SeenJtiCache, StsConfig,
    credential_type_of_scope,
};

// ---- outbound policy ----

#[test]
fn outbound_policy_matches_the_host_only_and_denies_by_default() {
    let policy = OutboundPolicy::new(["Example.com".to_string()]);
    assert!(policy.check_url("https://example.com/x").is_ok());
    assert!(policy.check_url("http://EXAMPLE.com:8443/x").is_ok());
    assert!(policy.check_url("https://evil.example.com/x").is_err());
    assert!(policy.check_url("ftp://example.com/x").is_err());
    assert!(policy.check_url("not a url").is_err());
    assert!(policy.check_did("did:web:example.com:a", false).is_ok());
    assert!(policy.check_did("did:web:other.com", false).is_err());
    assert!(policy.check_did("did:key:z6Mk", false).is_err());

    let empty = OutboundPolicy::new(Vec::<String>::new());
    assert!(empty.check_url("https://example.com/").is_err());
}

// ---- jti cache ----

#[test]
fn the_jti_cache_refuses_a_replay_and_stays_bounded() {
    let mut cache = SeenJtiCache::new(2);
    assert!(cache.insert("a"));
    assert!(!cache.insert("a"));
    assert!(cache.insert("b"));
    assert!(cache.insert("c"));
    assert_eq!(cache.len(), 2);
    // "a" was the oldest and has been forgotten; "c" is still remembered.
    assert!(cache.insert("a"));
    assert!(!cache.insert("c"));
}

// ---- scopes ----

#[test]
fn a_vc_type_scope_names_its_credential_type() {
    assert_eq!(
        credential_type_of_scope("org.eclipse.dspace.dcp.vc.type:MembershipCredential:read"),
        Some("MembershipCredential".to_string())
    );
    assert_eq!(
        credential_type_of_scope("org.eclipse.dspace.dcp.vc.type:Foo"),
        Some("Foo".to_string())
    );
    assert_eq!(credential_type_of_scope("openid"), None);
    assert_eq!(
        credential_type_of_scope("org.eclipse.dspace.dcp.vc.type:"),
        None
    );
}

// ---- configuration ----

fn sts(token_url: &str) -> StsConfig {
    StsConfig {
        token_url: token_url.to_string(),
        client_id: "cp".to_string(),
        client_secret: "s3cret".to_string(),
    }
}

fn config(did: &str) -> DcpConfig {
    DcpConfig::new(did, sts("https://hub.example/sts/token"))
}

#[test]
fn the_configuration_is_checked() {
    let mut config = config("did:web:cp.example");
    assert_eq!(
        config.required_scopes,
        ["org.eclipse.dspace.dcp.vc.type:MembershipCredential:read"]
    );
    assert!(config.trusted_issuers.is_empty());
    assert!(!config.insecure_http);
    assert!(Dcp::new(config.clone()).is_ok());

    config.required_scopes = vec!["openid".to_string()];
    assert!(matches!(Dcp::new(config.clone()), Err(DcpError::Config(_))));
    config.required_scopes = vec![];
    assert!(matches!(Dcp::new(config.clone()), Err(DcpError::Config(_))));

    assert!(matches!(
        Dcp::new(self::config("did:key:z6Mk")),
        Err(DcpError::Config(_))
    ));
    let mut nothing_presented = self::config("did:web:cp.example");
    nothing_presented.presented_scopes = vec![];
    assert!(Dcp::new(nothing_presented).is_err());
    for url in ["hub.example/token", "ftp://hub.example/token"] {
        let config = DcpConfig::new("did:web:cp.example", sts(url));
        assert!(
            matches!(Dcp::new(config), Err(DcpError::Config(_))),
            "{url}"
        );
    }
}

#[test]
fn trusted_issuer_hosts_are_reachable_but_nothing_else_by_default() {
    let mut config = config("did:web:cp.example");
    config.trusted_issuers = vec!["did:web:issuer.example%3A9000:i".to_string()];
    let dcp = Dcp::new(config).unwrap();
    assert!(
        dcp.outbound()
            .check_did("did:web:issuer.example", false)
            .is_ok()
    );
    assert!(
        dcp.outbound()
            .check_did("did:web:consumer.example", false)
            .is_err()
    );
}

// ---- Self-Issued ID Token verification ----

/// A `did:web` server on loopback serving the DID documents of `parties`,
/// counting the requests it gets.
struct DidServer {
    host: String,
    hits: Arc<AtomicUsize>,
}

async fn did_server(documents: Arc<std::sync::Mutex<Vec<(String, Value)>>>) -> DidServer {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = listener.local_addr().unwrap().to_string();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let router = axum::Router::new().route(
        "/{name}/did.json",
        axum::routing::get(
            move |axum::extract::Path(name): axum::extract::Path<String>| {
                let documents = documents.clone();
                let counter = counter.clone();
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    let documents = documents.lock().unwrap();
                    match documents.iter().find(|(n, _)| *n == name) {
                        Some((_, doc)) => axum::Json(doc.clone()).into_response(),
                        None => axum::http::StatusCode::NOT_FOUND.into_response(),
                    }
                }
            },
        ),
    );
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    DidServer { host, hits }
}

use axum::response::IntoResponse;

struct Fixture {
    dcp: Dcp,
    consumer: DcpKeyPair,
    server: DidServer,
    documents: Arc<std::sync::Mutex<Vec<(String, Value)>>>,
}

const OWN_DID: &str = "did:web:cp.example";

async fn fixture() -> Fixture {
    let documents = Arc::new(std::sync::Mutex::new(Vec::new()));
    let server = did_server(documents.clone()).await;
    let did = format!("did:web:{}:consumer", server.host.replace(':', "%3A"));
    let consumer = DcpKeyPair::generate(did);
    documents
        .lock()
        .unwrap()
        .push(("consumer".to_string(), consumer.did_document(&[])));
    let mut config = config(OWN_DID);
    config.allowed_hosts = vec!["127.0.0.1".to_string()];
    config.insecure_http = true;
    Fixture {
        dcp: Dcp::new(config).unwrap(),
        consumer,
        server,
        documents,
    }
}

fn claims(consumer: &DcpKeyPair) -> Value {
    let now = now_secs();
    json!({
        "iss": consumer.own_did,
        "sub": consumer.own_did,
        "aud": OWN_DID,
        "token": "access-token",
        "iat": now,
        "nbf": now,
        "exp": now + 300,
        "jti": uuid::Uuid::new_v4().to_string(),
    })
}

fn bearer(consumer: &DcpKeyPair, claims: &Value) -> String {
    format!(
        "Bearer {}",
        sign_jws(claims, &consumer.signing_key(), &consumer.own_key_id)
    )
}

#[tokio::test]
async fn a_valid_token_names_its_participant_and_access_token() {
    let f = fixture().await;
    let verified = f
        .dcp
        .verify_self_issued_token(Some(&bearer(&f.consumer, &claims(&f.consumer))))
        .await
        .unwrap();
    assert_eq!(verified.participant_did, f.consumer.own_did);
    assert_eq!(verified.access_token.as_deref(), Some("access-token"));
    assert_eq!(verified.claims["aud"], OWN_DID);
}

#[tokio::test]
async fn a_missing_or_malformed_header_is_refused() {
    let f = fixture().await;
    for header in [None, Some("Basic abc"), Some("Bearer "), Some("Bearer a.b")] {
        assert!(
            f.dcp.verify_self_issued_token(header).await.is_err(),
            "{header:?}"
        );
    }
    assert!(matches!(
        f.dcp.verify_self_issued_token(None).await,
        Err(DcpError::MissingToken)
    ));
}

async fn refused(f: &Fixture, claims: Value) -> DcpError {
    f.dcp
        .verify_self_issued_token(Some(&bearer(&f.consumer, &claims)))
        .await
        .expect_err("the token must be refused")
}

#[tokio::test]
async fn each_claim_is_checked() {
    let f = fixture().await;
    let mut c = claims(&f.consumer);
    c["aud"] = json!("did:web:someone.else");
    assert!(matches!(refused(&f, c).await, DcpError::WrongAudience));

    let mut c = claims(&f.consumer);
    c["exp"] = json!(now_secs() - 1);
    assert!(matches!(refused(&f, c).await, DcpError::Expired));

    let mut c = claims(&f.consumer);
    c["nbf"] = json!(now_secs() + 3600);
    assert!(matches!(refused(&f, c).await, DcpError::NotYetValid));

    let mut c = claims(&f.consumer);
    c["iat"] = json!(now_secs() + 3600);
    assert!(matches!(refused(&f, c).await, DcpError::IssuedInFuture));

    let mut c = claims(&f.consumer);
    c["sub"] = json!("did:web:someone.else");
    assert!(matches!(
        refused(&f, c).await,
        DcpError::IssuerSubjectMismatch
    ));

    let mut c = claims(&f.consumer);
    c.as_object_mut().unwrap().remove("jti");
    assert!(matches!(refused(&f, c).await, DcpError::MissingJti));
}

#[tokio::test]
async fn an_audience_list_naming_this_connector_is_accepted() {
    let f = fixture().await;
    let mut c = claims(&f.consumer);
    c["aud"] = json!(["did:web:other", OWN_DID]);
    f.dcp
        .verify_self_issued_token(Some(&bearer(&f.consumer, &c)))
        .await
        .unwrap();
}

#[tokio::test]
async fn a_token_signed_by_another_key_is_refused() {
    let f = fixture().await;
    let forger = DcpKeyPair::generate(f.consumer.own_did.clone());
    let token = sign_jws(
        &claims(&f.consumer),
        &forger.signing_key(),
        &f.consumer.own_key_id,
    );
    assert!(matches!(
        f.dcp
            .verify_self_issued_token(Some(&format!("Bearer {token}")))
            .await,
        Err(DcpError::InvalidSignature(_))
    ));
}

#[tokio::test]
async fn a_replayed_token_is_refused() {
    let f = fixture().await;
    let header = bearer(&f.consumer, &claims(&f.consumer));
    f.dcp.verify_self_issued_token(Some(&header)).await.unwrap();
    assert!(matches!(
        f.dcp.verify_self_issued_token(Some(&header)).await,
        Err(DcpError::TokenReplayed)
    ));
}

#[tokio::test]
async fn a_key_not_listed_for_capability_invocation_is_refused() {
    let f = fixture().await;
    let mut doc = f.consumer.did_document(&[]);
    doc["capabilityInvocation"] = json!([]);
    f.documents.lock().unwrap()[0].1 = doc;
    assert!(matches!(
        refused(&f, claims(&f.consumer)).await,
        DcpError::KeyNotAuthorizedForInvocation(_)
    ));
}

#[tokio::test]
async fn a_did_outside_the_allow_list_is_never_resolved() {
    let f = fixture().await;
    let outsider = DcpKeyPair::generate(format!(
        "did:web:{}:consumer",
        f.server
            .host
            .replace("127.0.0.1", "localhost")
            .replace(':', "%3A")
    ));
    let error = f
        .dcp
        .verify_self_issued_token(Some(&bearer(&outsider, &claims(&outsider))))
        .await
        .unwrap_err();
    assert!(matches!(error, DcpError::OutboundDestinationNotAllowed(_)));
    assert_eq!(f.server.hits.load(Ordering::SeqCst), 0);
}

// ---- credential claims ----

#[cfg(feature = "vc11")]
fn vc(issuer: &str, subject: &str, types: &[&str]) -> Value {
    let mut all = vec!["VerifiableCredential"];
    all.extend_from_slice(types);
    json!({
        "iss": issuer,
        "sub": subject,
        "iat": now_secs(),
        "exp": now_secs() + 3600,
        "vc": {
            "@context": ["https://www.w3.org/2018/credentials/v1"],
            "type": all,
            "issuer": issuer,
            "credentialSubject": {"id": subject},
        }
    })
}

#[cfg(feature = "vc11")]
#[test]
fn credential_claims_name_issuer_and_types() {
    let claims = check_credential_claims(
        &vc("did:web:issuer", "did:web:p", &["MembershipCredential"]),
        "did:web:p",
        now_secs(),
    )
    .unwrap();
    assert_eq!(claims.issuer, "did:web:issuer");
    assert_eq!(
        claims.types,
        ["VerifiableCredential", "MembershipCredential"]
    );
}

#[cfg(feature = "vc11")]
#[test]
fn credential_claims_are_checked() {
    let now = now_secs();
    let check = |payload: Value| check_credential_claims(&payload, "did:web:p", now);

    assert!(matches!(
        check(vc("did:web:issuer", "did:web:other", &["X"])),
        Err(DcpError::CredentialSubjectMismatch)
    ));

    let mut c = vc("did:web:issuer", "did:web:p", &["X"]);
    c["vc"]["credentialSubject"]["id"] = json!("did:web:other");
    assert!(matches!(check(c), Err(DcpError::CredentialSubjectMismatch)));

    let mut c = vc("did:web:issuer", "did:web:p", &["X"]);
    c.as_object_mut().unwrap().remove("sub");
    c["vc"]["credentialSubject"] = json!({});
    assert!(matches!(check(c), Err(DcpError::CredentialSubjectMismatch)));

    let mut c = vc("did:web:issuer", "did:web:p", &["X"]);
    c["exp"] = json!(now - 1);
    assert!(matches!(check(c), Err(DcpError::CredentialExpired)));

    let mut c = vc("did:web:issuer", "did:web:p", &["X"]);
    c["vc"]["expirationDate"] = json!("2001-01-01T00:00:00Z");
    assert!(matches!(check(c), Err(DcpError::CredentialExpired)));

    let mut c = vc("did:web:issuer", "did:web:p", &["X"]);
    c["nbf"] = json!(now + 3600);
    assert!(matches!(check(c), Err(DcpError::InvalidCredential(_))));

    let mut c = vc("did:web:issuer", "did:web:p", &["X"]);
    c["vc"]["issuer"] = json!({"id": "did:web:someone-else"});
    assert!(matches!(check(c), Err(DcpError::InvalidCredential(_))));

    let mut c = vc("did:web:issuer", "did:web:p", &["X"]);
    c["vc"]["issuer"] = json!({"id": "did:web:issuer"});
    assert!(check(c).is_ok());

    let mut c = vc("did:web:issuer", "did:web:p", &["X"]);
    c.as_object_mut().unwrap().remove("vc");
    assert!(matches!(check(c), Err(DcpError::InvalidCredential(_))));
}

// ---- the token service ----

/// A token service that answers `answer`, and the forms it was sent.
async fn token_service(
    answer: Value,
) -> (
    StsConfig,
    Arc<std::sync::Mutex<Vec<std::collections::HashMap<String, String>>>>,
) {
    let forms = Arc::new(std::sync::Mutex::new(Vec::new()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/sts/token", listener.local_addr().unwrap());
    let seen = forms.clone();
    let router = axum::Router::new().route(
        "/sts/token",
        axum::routing::post(move |axum::Form(form)| async move {
            seen.lock().unwrap().push(form);
            axum::Json(answer)
        }),
    );
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (sts(&url), forms)
}

fn token_of(did: &str) -> Value {
    let key = DcpKeyPair::generate(did.to_string());
    let token = sign_jws(&json!({"iss": did}), &key.signing_key(), &key.own_key_id);
    json!({"access_token": token, "expires_in": 300})
}

/// The form is the one EDC's control plane sends.
#[tokio::test]
async fn the_token_service_is_asked_for_this_participants_tokens() {
    let answer = token_of(OWN_DID);
    let (sts, forms) = token_service(answer.clone()).await;
    let dcp = Dcp::new(DcpConfig::new(OWN_DID, sts)).unwrap();
    let to = "did:web:other.example";
    let token = dcp.message_token(to).await.unwrap();
    assert_eq!(token, answer["access_token"]);
    dcp.token(to, Access::Forward("theirs")).await.unwrap();

    let forms = forms.lock().unwrap();
    for form in forms.iter() {
        assert_eq!(form["grant_type"], "client_credentials");
        assert_eq!(form["client_id"], "cp");
        assert_eq!(form["client_secret"], "s3cret");
        assert_eq!(form["audience"], to);
    }
    let scope = "org.eclipse.dspace.dcp.vc.type:MembershipCredential:read";
    assert_eq!(forms[0]["bearer_access_scope"], scope);
    assert_eq!(forms[0].get("token"), None);
    assert_eq!(forms[1]["token"], "theirs");
    assert_eq!(forms[1].get("bearer_access_scope"), None);
}

#[tokio::test]
async fn an_unusable_answer_of_the_token_service_is_an_error() {
    for answer in [
        json!({}),
        json!({"access_token": "not a token"}),
        token_of("did:web:somebody-else.example"),
    ] {
        let (sts, _) = token_service(answer).await;
        let dcp = Dcp::new(DcpConfig::new(OWN_DID, sts)).unwrap();
        let refused = dcp.message_token("did:web:other.example").await;
        assert!(matches!(refused, Err(DcpError::TokenService(_))));
    }
    let dcp = Dcp::new(DcpConfig::new(OWN_DID, sts("http://127.0.0.1:9/"))).unwrap();
    let refused = dcp.message_token("did:web:other.example").await;
    assert!(matches!(refused, Err(DcpError::TokenService(_))));
}
