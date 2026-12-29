//! The consumer role: this participant's own systems ask the connector,
//! through its management API, to negotiate with a provider and to transfer
//! data. Some tests run two of these connectors against each other; the
//! others use a stand-in provider, to answer what a real one wouldn't.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use control_plane_graph::{ControlPlaneGraph, DataPlane};
use control_plane_http::config::{Config, ManagementConfig, SignalingConfig};
use serde_json::{Value, json};

const TOKEN: &str = "management-token";
const SIGNALING_TOKEN: &str = "data-plane-token";
const FORMAT: &str = "HttpData-PULL";
const DATASET: &str = "urn:uuid:control-plane-rs-seed-dataset";

/// One request a stand-in received: method and path, then its body.
type Received = (String, Value);

/// A stand-in for a provider's control plane and for data planes: records
/// every request, and answers as a well-behaved one unless told otherwise.
#[derive(Clone)]
struct Peer {
    base: String,
    received: Arc<Mutex<Vec<Received>>>,
    statuses: Arc<Mutex<Vec<(&'static str, u16)>>>,
    /// The data plane answers `prepare` with 202 `PREPARING`.
    asynchronous: Arc<Mutex<bool>>,
    /// It takes the data at an address of its own.
    push: Arc<Mutex<bool>>,
}

impl Peer {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = Self {
            base: format!("http://{}", listener.local_addr().unwrap()),
            received: Arc::default(),
            statuses: Arc::default(),
            asynchronous: Arc::default(),
            push: Arc::default(),
        };
        let router = Router::new()
            .route("/{*path}", axum::routing::any(answer))
            .with_state(peer.clone());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        peer
    }

    /// Answers `status` to requests whose last path segment is this one.
    fn answers(&self, last_segment: &'static str, status: u16) {
        self.statuses.lock().unwrap().push((last_segment, status));
    }

    fn paths(&self) -> Vec<String> {
        let received = self.received.lock().unwrap();
        received.iter().map(|(path, _)| path.clone()).collect()
    }

    fn count(&self, suffix: &str) -> usize {
        self.paths().iter().filter(|p| p.ends_with(suffix)).count()
    }

    async fn wait_for(&self, suffix: &str) -> Value {
        for _ in 0..200 {
            let received = self.received.lock().unwrap().clone();
            if let Some((_, body)) = received.into_iter().find(|(p, _)| p.ends_with(suffix)) {
                return body;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("no request to …{suffix}; got {:?}", self.paths());
    }
}

async fn answer(
    State(peer): State<Peer>,
    method: Method,
    Path(path): Path<String>,
    body: String,
) -> Response {
    let body: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    let received = (format!("{method} /{path}"), body.clone());
    peer.received.lock().unwrap().push(received);
    let last = path.rsplit('/').next().unwrap();
    let refused = peer
        .statuses
        .lock()
        .unwrap()
        .iter()
        .find(|(s, _)| *s == last)
        .map(|(_, c)| *c);
    if let Some(status) = refused {
        return StatusCode::from_u16(status).unwrap().into_response();
    }
    let ack = |kind: &str| {
        json!({"@type": kind, "providerPid": "urn:uuid:p1",
               "consumerPid": body["consumerPid"], "state": "REQUESTED"})
    };
    let flow = |state: &str| json!({"messageId": "m", "state": state});
    match path.as_str() {
        "dsp/negotiations/request" => {
            (StatusCode::CREATED, Json(ack("ContractNegotiation"))).into_response()
        }
        "dsp/transfers/request" => {
            (StatusCode::CREATED, Json(ack("TransferProcess"))).into_response()
        }
        "dp/dataflows/prepare" if *peer.asynchronous.lock().unwrap() => {
            (StatusCode::ACCEPTED, Json(flow("PREPARING"))).into_response()
        }
        "dp/dataflows/prepare" => {
            let mut status = flow("PREPARED");
            if *peer.push.lock().unwrap() {
                status["dataAddress"] = address("push-1");
            }
            Json(status).into_response()
        }
        "dp/dataflows/start" => {
            let mut status = flow("STARTED");
            status["dataAddress"] = address("access-1");
            Json(status).into_response()
        }
        p if p.ends_with("/resume") => {
            let mut status = flow("STARTED");
            if *peer.push.lock().unwrap() {
                status["dataAddress"] = address("push-2");
            }
            Json(status).into_response()
        }
        _ => StatusCode::OK.into_response(),
    }
}

fn address(token: &str) -> Value {
    json!({
        "@type": "DataAddress",
        "endpointType": "https://w3id.org/idsa/v4.1/HTTP",
        "endpoint": "http://data.example/public",
        "endpointProperties": [
            {"@type": "EndpointProperty", "name": "authorization", "value": token}
        ]
    })
}

/// A running connector.
struct Connector {
    dsp: String,
    management: String,
    signaling: Option<String>,
    graph: Arc<ControlPlaneGraph>,
    http: reqwest::Client,
}

impl Connector {
    async fn start(agent_id: &str) -> Self {
        Self::run(agent_id, None, false).await
    }

    async fn run(agent_id: &str, store_path: Option<PathBuf>, signaling: bool) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let config = Config {
            agent_id: agent_id.to_string(),
            base_url: base_url.clone(),
            store_path,
            management: Some(ManagementConfig {
                bind: "127.0.0.1:0".parse().unwrap(),
                token: TOKEN.to_string(),
            }),
            signaling: signaling.then(|| SignalingConfig {
                bind: "127.0.0.1:0".parse().unwrap(),
                token: SIGNALING_TOKEN.to_string(),
                dataspace_context: "test-dataspace".to_string(),
                insecure_http: true,
            }),
            ..Config::default()
        };
        let app = control_plane_http::build_with_listener(config, listener)
            .await
            .unwrap();
        let url = |api: &Option<(tokio::net::TcpListener, Router)>, path: &str| {
            api.as_ref()
                .map(|(l, _)| format!("http://{}{path}", l.local_addr().unwrap()))
        };
        let connector = Self {
            dsp: format!("{base_url}/dsp/2025-1"),
            management: url(&app.management, "/management/v1").unwrap(),
            signaling: url(&app.signaling, "/signaling/v1"),
            graph: app.graph.clone(),
            http: reqwest::Client::new(),
        };
        tokio::spawn(control_plane_http::serve(app));
        connector
    }

    /// Sends a request to the management API.
    async fn ask(&self, method: Method, path: &str, body: Value) -> (StatusCode, Value) {
        self.send(method, format!("{}{path}", self.management), TOKEN, body)
            .await
    }

    async fn send(
        &self,
        method: Method,
        url: String,
        token: &str,
        body: Value,
    ) -> (StatusCode, Value) {
        let mut request = self.http.request(method, url).bearer_auth(token);
        if !body.is_null() {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    /// Sends, as the provider, a message to this consumer's callback.
    async fn called_back(&self, path: &str, body: Value) -> StatusCode {
        let url = format!("{}/callback{path}", self.dsp);
        self.send(Method::POST, url, "", body).await.0
    }

    /// Waits until the negotiation or transfer at `path` is in `state`.
    async fn wait(&self, path: &str, state: &str) -> Value {
        let mut last = Value::Null;
        for _ in 0..200 {
            last = self.ask(Method::GET, path, Value::Null).await.1;
            if last["state"] == state {
                return last;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("{path} never became {state}; it is {last}");
    }

    /// Asks for `offer` at `provider`; returns the negotiation's path.
    async fn negotiate(&self, provider: &str, extra: Value) -> String {
        let mut body = json!({
            "providerId": "provider",
            "providerAddress": provider,
            "offer": offer("use"),
        });
        for (key, value) in extra.as_object().into_iter().flatten() {
            body[key] = value.clone();
        }
        let (status, body) = self.ask(Method::POST, "/negotiations", body).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        format!("/negotiations/{}", body["id"].as_str().unwrap())
    }

    /// Requests a transfer; returns its path.
    async fn transfer(&self, agreement: &str) -> String {
        let body = json!({"agreementId": agreement, "format": FORMAT});
        let (status, body) = self.ask(Method::POST, "/transfers", body).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        format!("/transfers/{}", body["id"].as_str().unwrap())
    }
}

fn offer(action: &str) -> Value {
    json!({
        "@id": "urn:uuid:control-plane-rs-seed-offer",
        "@type": "Offer",
        "target": DATASET,
        "permission": [{"action": action}],
    })
}

fn pid(path: &str) -> &str {
    path.rsplit('/').next().unwrap()
}

/// A message from the stand-in provider about the process at `path`.
fn message(kind: &str, path: &str, extra: Value) -> Value {
    let mut body = json!({
        "@context": ["https://w3id.org/dspace/2025/1/context.jsonld"],
        "@type": kind,
        "providerPid": "urn:uuid:p1",
        "consumerPid": pid(path),
    });
    for (key, value) in extra.as_object().into_iter().flatten() {
        body[key] = value.clone();
    }
    body
}

fn agreement(path: &str, permission: Value) -> Value {
    message(
        "ContractAgreementMessage",
        path,
        json!({"agreement": {
            "@id": "urn:uuid:a1",
            "@type": "Agreement",
            "target": DATASET,
            "timestamp": "2026-12-24T00:00:00Z",
            "assigner": "provider",
            "assignee": "consumer",
            "permission": permission,
        }}),
    )
}

fn finalized(path: &str) -> Value {
    let event = json!({"eventType": "FINALIZED"});
    message("ContractNegotiationEventMessage", path, event)
}

/// A consumer with a finalized agreement `urn:uuid:a1` from the stand-in.
async fn with_agreement(signaling: bool) -> (Connector, Peer) {
    let provider = Peer::start().await;
    let consumer = Connector::run("consumer", None, signaling).await;
    let path = consumer
        .negotiate(&format!("{}/dsp", provider.base), json!({}))
        .await;
    provider.wait_for("/negotiations/request").await;
    let sent = consumer
        .called_back(
            &format!("{path}/agreement"),
            agreement(&path, json!([{"action": "use"}])),
        )
        .await;
    assert_eq!(sent, StatusCode::OK);
    provider.wait_for("/agreement/verification").await;
    let sent = consumer
        .called_back(&format!("{path}/events"), finalized(&path))
        .await;
    assert_eq!(sent, StatusCode::OK);
    consumer.wait(&path, "FINALIZED").await;
    (consumer, provider)
}

// ---- two connectors ----

#[tokio::test]
#[cfg(not(feature = "catalog-access-policy"))]
async fn two_connectors_go_from_the_catalog_to_the_data() {
    let plane = Peer::start().await;
    let provider = Connector::run("provider", None, true).await;
    let registration = DataPlane {
        id: "dp".to_string(),
        endpoint: format!("{}/dp", plane.base),
        profiles: vec![FORMAT.to_string()],
    };
    provider.graph.put_data_plane(&registration).unwrap();
    let consumer = Connector::start("consumer").await;

    let whom = json!({"providerId": "provider", "providerAddress": provider.dsp});
    let (status, catalog) = consumer.ask(Method::POST, "/catalog", whom).await;
    assert_eq!(status, StatusCode::OK, "{catalog}");
    let dataset = &catalog["dataset"][0];
    let mut wanted = dataset["hasPolicy"][0].clone();
    wanted["target"] = dataset["@id"].clone();

    let path = consumer
        .negotiate(&provider.dsp, json!({"offer": wanted}))
        .await;
    let done = consumer.wait(&path, "FINALIZED").await;
    let agreement_id = done["agreement"]["@id"].as_str().unwrap();
    assert_eq!(done["agreement"]["target"], DATASET);
    assert!(done["providerPid"].is_string(), "{done}");

    let transfer = consumer.transfer(agreement_id).await;
    consumer.wait(&transfer, "STARTED").await;
    let (status, data) = consumer
        .ask(
            Method::GET,
            &format!("{transfer}/data-address"),
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(data["endpointProperties"][0]["value"], "access-1");

    let (status, body) = consumer
        .ask(Method::POST, &format!("{transfer}/complete"), Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    plane.wait_for("/completed").await;
    consumer.wait(&transfer, "COMPLETED").await;
    let (status, _) = consumer
        .ask(
            Method::GET,
            &format!("{transfer}/data-address"),
            Value::Null,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "the address outlived the transfer"
    );
}

// ---- who may use it ----

#[tokio::test]
async fn the_management_api_needs_its_token_and_is_not_on_the_dsp_port() {
    let consumer = Connector::start("consumer").await;
    for token in ["", "wrong"] {
        let url = format!("{}/negotiations", consumer.management);
        let (status, _) = consumer.send(Method::GET, url, token, Value::Null).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, _) = consumer
        .ask(Method::GET, "/negotiations", Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK);
    let dsp_root = consumer.dsp.trim_end_matches("/dsp/2025-1");
    let url = format!("{dsp_root}/management/v1/negotiations");
    let (status, _) = consumer.send(Method::GET, url, TOKEN, Value::Null).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// An agreement a provider granted to this connector says nothing about
/// this connector's own data.
#[tokio::test]
async fn an_agreement_obtained_as_a_consumer_opens_nothing_here() {
    let (consumer, _provider) = with_agreement(false).await;
    let request = json!({
        "@type": "TransferRequestMessage",
        "consumerPid": "urn:uuid:c9",
        "agreementId": "urn:uuid:a1",
        "format": FORMAT,
        "callbackAddress": "http://127.0.0.1:9/cb",
    });
    let url = format!("{}/transfers/request", consumer.dsp);
    let (status, body) = consumer.send(Method::POST, url, "", request).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

// ---- negotiation ----

#[tokio::test]
async fn an_agreement_that_is_not_what_was_asked_for_is_refused() {
    let constraint = json!([{"leftOperand": "purpose", "operator": "eq", "rightOperand": "x"}]);
    let changed = [
        json!([{"action": "distribute"}]),
        json!([{"action": "use", "constraint": constraint}]),
        json!([{"action": "use"}, {"action": "distribute"}]),
    ];
    for permission in changed {
        let provider = Peer::start().await;
        let consumer = Connector::start("consumer").await;
        let path = consumer
            .negotiate(&format!("{}/dsp", provider.base), json!({}))
            .await;
        provider.wait_for("/negotiations/request").await;
        consumer
            .called_back(
                &format!("{path}/agreement"),
                agreement(&path, permission.clone()),
            )
            .await;
        let ended = consumer.wait(&path, "TERMINATED").await;
        assert!(ended["error"].is_string(), "{ended}");
        provider
            .wait_for("/negotiations/urn:uuid:p1/termination")
            .await;
        assert_eq!(provider.count("/verification"), 0, "verified {permission}");
    }
}

/// `odrl:use`, its full IRI and `use` are the same action.
#[tokio::test]
async fn an_agreement_may_write_the_same_action_differently() {
    let provider = Peer::start().await;
    let consumer = Connector::start("consumer").await;
    for action in ["odrl:use", "http://www.w3.org/ns/odrl/2/use"] {
        let path = consumer
            .negotiate(&format!("{}/dsp", provider.base), json!({}))
            .await;
        provider.wait_for("/negotiations/request").await;
        let sent = agreement(&path, json!([{"action": action}]));
        consumer
            .called_back(&format!("{path}/agreement"), sent)
            .await;
        consumer.wait(&path, "VERIFIED").await;
    }
}

#[tokio::test]
async fn a_counter_offer_waits_for_a_decision() {
    let provider = Peer::start().await;
    let consumer = Connector::start("consumer").await;
    let path = consumer
        .negotiate(&format!("{}/dsp", provider.base), json!({}))
        .await;
    provider.wait_for("/negotiations/request").await;
    let counter = message(
        "ContractOfferMessage",
        &path,
        json!({"offer": offer("read")}),
    );
    let status = consumer
        .called_back(&format!("{path}/offers"), counter)
        .await;
    assert_eq!(status, StatusCode::OK);
    let offered = consumer.wait(&path, "OFFERED").await;
    assert_eq!(offered["counterOffer"]["permission"][0]["action"], "read");
    // No agreement before the offer is accepted.
    let early = agreement(&path, json!([{"action": "read"}]));
    let status = consumer
        .called_back(&format!("{path}/agreement"), early.clone())
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(provider.count("/events"), 0);

    let (status, body) = consumer
        .ask(Method::POST, &format!("{path}/accept"), Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let event = provider.wait_for("/negotiations/urn:uuid:p1/events").await;
    assert_eq!(event["eventType"], "ACCEPTED");
    // The agreement is now held against the accepted offer.
    consumer
        .called_back(&format!("{path}/agreement"), early)
        .await;
    consumer.wait(&path, "VERIFIED").await;
}

#[tokio::test]
async fn a_counter_offer_can_be_countered() {
    let provider = Peer::start().await;
    let consumer = Connector::start("consumer").await;
    let path = consumer
        .negotiate(&format!("{}/dsp", provider.base), json!({}))
        .await;
    provider.wait_for("/negotiations/request").await;
    let counter = message(
        "ContractOfferMessage",
        &path,
        json!({"offer": offer("read")}),
    );
    consumer
        .called_back(&format!("{path}/offers"), counter)
        .await;
    let (status, body) = consumer
        .ask(
            Method::POST,
            &format!("{path}/request"),
            json!({"offer": offer("index")}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let request = provider.wait_for("/negotiations/urn:uuid:p1/request").await;
    assert_eq!(request["offer"]["permission"][0]["action"], "index");
    assert_eq!(request["providerPid"], "urn:uuid:p1");
    consumer.wait(&path, "REQUESTED").await;
}

#[tokio::test]
async fn verification_can_be_left_to_the_caller() {
    let provider = Peer::start().await;
    let consumer = Connector::start("consumer").await;
    let path = consumer
        .negotiate(
            &format!("{}/dsp", provider.base),
            json!({"autoVerify": false}),
        )
        .await;
    provider.wait_for("/negotiations/request").await;
    let sent = agreement(&path, json!([{"action": "use"}]));
    consumer
        .called_back(&format!("{path}/agreement"), sent)
        .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    consumer.wait(&path, "AGREED").await;
    assert_eq!(provider.count("/verification"), 0);
    // Not finalized before it is verified.
    let early = consumer
        .called_back(&format!("{path}/events"), finalized(&path))
        .await;
    assert_eq!(early, StatusCode::BAD_REQUEST);
    let (status, body) = consumer
        .ask(Method::POST, &format!("{path}/verify"), Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    provider.wait_for("/agreement/verification").await;
    consumer.wait(&path, "VERIFIED").await;
}

#[tokio::test]
async fn a_command_the_provider_refuses_changes_nothing() {
    let provider = Peer::start().await;
    provider.answers("events", 500);
    let consumer = Connector::start("consumer").await;
    let path = consumer
        .negotiate(&format!("{}/dsp", provider.base), json!({}))
        .await;
    provider.wait_for("/negotiations/request").await;
    let counter = message(
        "ContractOfferMessage",
        &path,
        json!({"offer": offer("read")}),
    );
    consumer
        .called_back(&format!("{path}/offers"), counter)
        .await;
    let accept = format!("{path}/accept");
    let (status, _) = consumer.ask(Method::POST, &accept, Value::Null).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    consumer.wait(&path, "OFFERED").await;
}

/// EDC answers 503 to a message that arrives before it has recorded that its
/// own was delivered: "Cannot process … yet".
#[tokio::test]
async fn a_message_the_provider_can_not_process_yet_is_sent_again() {
    let provider = Peer::start().await;
    provider.answers("events", 503);
    let consumer = Connector::start("consumer").await;
    let path = consumer
        .negotiate(&format!("{}/dsp", provider.base), json!({}))
        .await;
    provider.wait_for("/negotiations/request").await;
    let counter = message(
        "ContractOfferMessage",
        &path,
        json!({"offer": offer("read")}),
    );
    consumer
        .called_back(&format!("{path}/offers"), counter)
        .await;
    let accept = format!("{path}/accept");
    let ready_later = async {
        provider.wait_for("/events").await;
        provider.statuses.lock().unwrap().clear();
    };
    let ((status, body), ()) = tokio::join!(
        consumer.ask(Method::POST, &accept, Value::Null),
        ready_later
    );
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(provider.count("/events"), 2);
    consumer.wait(&path, "ACCEPTED").await;
}

/// EDC reads the negotiation in the answer to its offer; without one it
/// takes the offer for undelivered.
#[tokio::test]
async fn an_offer_is_answered_with_the_negotiation() {
    let provider = Peer::start().await;
    let consumer = Connector::start("consumer").await;
    let path = consumer
        .negotiate(&format!("{}/dsp", provider.base), json!({}))
        .await;
    provider.wait_for("/negotiations/request").await;
    let counter = message(
        "ContractOfferMessage",
        &path,
        json!({"offer": offer("read")}),
    );
    let url = format!("{}/callback{path}/offers", consumer.dsp);
    let answer = consumer.http.post(url).json(&counter).send().await.unwrap();
    assert_eq!(answer.status().as_u16(), 200);
    let answer: Value = answer.json().await.expect("a JSON body");
    assert_eq!(answer["@type"], "ContractNegotiation");
    assert_eq!(answer["state"], "OFFERED");
    assert_eq!(answer["consumerPid"], pid(&path));
    assert_eq!(answer["providerPid"], "urn:uuid:p1");
}

/// The answer to a message can get lost, and the provider then sends it
/// again.
#[tokio::test]
async fn a_message_sent_twice_is_not_an_error() {
    async fn twice(consumer: &Connector, to: &str, body: Value) {
        for time in ["first", "second"] {
            let status = consumer.called_back(to, body.clone()).await;
            assert_eq!(status, StatusCode::OK, "{to}, {time} time");
        }
    }
    let provider = Peer::start().await;
    let consumer = Connector::start("consumer").await;
    let path = consumer
        .negotiate(&format!("{}/dsp", provider.base), json!({}))
        .await;
    provider.wait_for("/negotiations/request").await;
    let offers = format!("{path}/offers");
    let counter = message(
        "ContractOfferMessage",
        &path,
        json!({"@id": "urn:uuid:m1", "offer": offer("read")}),
    );
    twice(&consumer, &offers, counter.clone()).await;
    let accept = format!("{path}/accept");
    let (status, _) = consumer.ask(Method::POST, &accept, Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    // Again once accepted. A new message is refused by then, even with the
    // same offer: the TCK's CN_C:03-05.
    twice(&consumer, &offers, counter).await;
    let other = message(
        "ContractOfferMessage",
        &path,
        json!({"@id": "urn:uuid:m2", "offer": offer("read")}),
    );
    let status = consumer.called_back(&offers, other).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    consumer.wait(&path, "ACCEPTED").await;

    let (consumer, _provider) = with_agreement(false).await;
    let negotiations = consumer
        .ask(Method::GET, "/negotiations", Value::Null)
        .await
        .1;
    let id = negotiations[0]["id"].as_str().unwrap();
    let path = format!("/negotiations/{id}");
    twice(&consumer, &format!("{path}/events"), finalized(&path)).await;

    let agreement = negotiations[0]["agreement"]["@id"].as_str().unwrap();
    let path = consumer.transfer(agreement).await;
    let start = message(
        "TransferStartMessage",
        &path,
        json!({"dataAddress": address("access-1")}),
    );
    twice(&consumer, &format!("{path}/start"), start).await;
    let suspend = message("TransferSuspensionMessage", &path, json!({}));
    twice(&consumer, &format!("{path}/suspension"), suspend).await;
    let start = message(
        "TransferStartMessage",
        &path,
        json!({"dataAddress": address("access-2")}),
    );
    twice(&consumer, &format!("{path}/start"), start).await;
    let complete = message("TransferCompletionMessage", &path, json!({}));
    twice(&consumer, &format!("{path}/completion"), complete).await;
}

#[tokio::test]
async fn a_provider_that_does_not_answer_ends_the_negotiation() {
    let consumer = Connector::start("consumer").await;
    let path = consumer
        .negotiate("http://127.0.0.1:9/dsp", json!({}))
        .await;
    let ended = consumer.wait(&path, "TERMINATED").await;
    assert!(ended["error"].is_string(), "{ended}");
}

#[tokio::test]
async fn messages_about_another_process_are_refused() {
    let provider = Peer::start().await;
    let consumer = Connector::start("consumer").await;
    let path = consumer
        .negotiate(&format!("{}/dsp", provider.base), json!({}))
        .await;
    provider.wait_for("/negotiations/request").await;
    for _ in 0..100 {
        let (_, n) = consumer.ask(Method::GET, &path, Value::Null).await;
        if n["providerPid"].is_string() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut other = agreement(&path, json!([{"action": "use"}]));
    other["providerPid"] = "urn:uuid:other".into();
    let status = consumer
        .called_back(&format!("{path}/agreement"), other)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let mut other = agreement(&path, json!([{"action": "use"}]));
    other["consumerPid"] = "urn:uuid:other".into();
    let status = consumer
        .called_back(&format!("{path}/agreement"), other)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let unknown = "/negotiations/urn:uuid:none";
    let sent = agreement(unknown, json!([{"action": "use"}]));
    let status = consumer
        .called_back(&format!("{unknown}/agreement"), sent)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    consumer.wait(&path, "REQUESTED").await;
}

#[tokio::test]
async fn unusable_requests_are_refused() {
    let consumer = Connector::start("consumer").await;
    let mut no_target = offer("use");
    no_target.as_object_mut().unwrap().remove("target");
    let mut with_duty = offer("use");
    with_duty["permission"][0]["duty"] = json!([{"action": "delete"}]);
    let mut misspelt = offer("use");
    misspelt["prohibitions"] = json!([{"action": "distribute"}]);
    for (address, offer) in [
        ("ftp://p.example", offer("use")),
        ("not a url", offer("use")),
        ("http://p.example", no_target),
        ("http://p.example", with_duty),
        ("http://p.example", misspelt),
    ] {
        let body = json!({"providerId": "p", "providerAddress": address, "offer": offer});
        let (status, body) = consumer.ask(Method::POST, "/negotiations", body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{address}: {body}");
        assert!(body["error"].is_string(), "{body}");
    }
    let body = json!({"agreementId": "urn:uuid:none", "format": FORMAT});
    let (status, _) = consumer.ask(Method::POST, "/transfers", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

// ---- transfer ----

#[tokio::test]
async fn the_provider_drives_a_transfer_and_its_address_follows() {
    let (consumer, provider) = with_agreement(false).await;
    let path = consumer.transfer("urn:uuid:a1").await;
    let request = provider.wait_for("/transfers/request").await;
    assert_eq!(request["agreementId"], "urn:uuid:a1");
    assert_eq!(
        request["callbackAddress"],
        format!("{}/callback", consumer.dsp)
    );
    let data = format!("{path}/data-address");
    let kinds = [
        ("completion", "TransferCompletionMessage", 400, "REQUESTED"),
        ("suspension", "TransferSuspensionMessage", 400, "REQUESTED"),
        ("start", "TransferStartMessage", 200, "STARTED"),
        ("suspension", "TransferSuspensionMessage", 200, "SUSPENDED"),
        ("completion", "TransferCompletionMessage", 400, "SUSPENDED"),
        ("start", "TransferStartMessage", 200, "STARTED"),
        (
            "termination",
            "TransferTerminationMessage",
            200,
            "TERMINATED",
        ),
        ("start", "TransferStartMessage", 400, "TERMINATED"),
    ];
    for (last, kind, expected, state) in kinds {
        let sent = message(kind, &path, json!({"dataAddress": address("t")}));
        let status = consumer.called_back(&format!("{path}/{last}"), sent).await;
        assert_eq!(status.as_u16(), expected, "{last}");
        consumer.wait(&path, state).await;
        let (status, _) = consumer.ask(Method::GET, &data, Value::Null).await;
        assert_eq!(
            status == StatusCode::OK,
            state == "STARTED",
            "{last}: {status}"
        );
    }
}

#[tokio::test]
async fn the_consumer_suspends_resumes_and_ends_a_transfer() {
    let (consumer, provider) = with_agreement(false).await;
    let path = consumer.transfer("urn:uuid:a1").await;
    provider.wait_for("/transfers/request").await;
    let start = message(
        "TransferStartMessage",
        &path,
        json!({"dataAddress": address("t")}),
    );
    consumer.called_back(&format!("{path}/start"), start).await;
    for (command, last, state) in [
        ("suspend", "/transfers/urn:uuid:p1/suspension", "SUSPENDED"),
        ("resume", "/transfers/urn:uuid:p1/start", "STARTED"),
        (
            "terminate",
            "/transfers/urn:uuid:p1/termination",
            "TERMINATED",
        ),
    ] {
        let (status, body) = consumer
            .ask(Method::POST, &format!("{path}/{command}"), Value::Null)
            .await;
        assert_eq!(status, StatusCode::OK, "{command}: {body}");
        provider.wait_for(last).await;
        consumer.wait(&path, state).await;
    }
    let (status, _) = consumer
        .ask(Method::POST, &format!("{path}/complete"), Value::Null)
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

/// The termination stands even if the provider can't be told.
#[tokio::test]
async fn a_transfer_ends_even_if_the_provider_refuses_to_hear_it() {
    let (consumer, provider) = with_agreement(false).await;
    let path = consumer.transfer("urn:uuid:a1").await;
    provider.wait_for("/transfers/request").await;
    provider.answers("termination", 500);
    let (status, _) = consumer
        .ask(Method::POST, &format!("{path}/terminate"), Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK);
    consumer.wait(&path, "TERMINATED").await;
}

// ---- the consumer's data plane ----

fn register(consumer: &Connector, plane: &Peer) {
    let registration = DataPlane {
        id: "dp".to_string(),
        endpoint: format!("{}/dp", plane.base),
        profiles: vec![FORMAT.to_string()],
    };
    consumer.graph.put_data_plane(&registration).unwrap();
}

#[tokio::test]
async fn the_consumers_data_plane_follows_the_transfer() {
    let (consumer, provider) = with_agreement(true).await;
    let plane = Peer::start().await;
    register(&consumer, &plane);
    let path = consumer.transfer("urn:uuid:a1").await;
    let prepare = plane.wait_for("/dataflows/prepare").await;
    assert_eq!(prepare["dataFlowId"], pid(&path));
    assert_eq!(prepare["participantId"], "consumer");
    assert_eq!(prepare["counterPartyId"], "provider");
    assert_eq!(prepare["datasetId"], DATASET);
    assert_eq!(prepare["profile"], FORMAT);
    provider.wait_for("/transfers/request").await;

    let start = message(
        "TransferStartMessage",
        &path,
        json!({"dataAddress": address("t1")}),
    );
    consumer.called_back(&format!("{path}/start"), start).await;
    let started = plane.wait_for("/started").await;
    assert_eq!(
        started["dataAddress"]["endpointProperties"][0]["value"],
        "t1"
    );
    // The data plane has the address; nobody else needs it.
    let (status, _) = consumer
        .ask(Method::GET, &format!("{path}/data-address"), Value::Null)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let suspend = message("TransferSuspensionMessage", &path, json!({}));
    consumer
        .called_back(&format!("{path}/suspension"), suspend)
        .await;
    plane.wait_for("/suspend").await;
    let start = message(
        "TransferStartMessage",
        &path,
        json!({"dataAddress": address("t2")}),
    );
    consumer.called_back(&format!("{path}/start"), start).await;
    let resumed = plane.wait_for("/resume").await;
    assert_eq!(
        resumed["dataAddress"]["endpointProperties"][0]["value"],
        "t2"
    );
    let complete = message("TransferCompletionMessage", &path, json!({}));
    consumer
        .called_back(&format!("{path}/completion"), complete)
        .await;
    plane.wait_for("/completed").await;
}

/// The provider is asked only once the data plane is ready.
#[tokio::test]
async fn an_asynchronous_preparation_is_waited_for() {
    let (consumer, provider) = with_agreement(true).await;
    let plane = Peer::start().await;
    *plane.asynchronous.lock().unwrap() = true;
    register(&consumer, &plane);
    let path = consumer.transfer("urn:uuid:a1").await;
    plane.wait_for("/dataflows/prepare").await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(provider.count("/transfers/request"), 0);
    let url = format!(
        "{}{path}/dataflow/prepared",
        consumer.signaling.as_ref().unwrap()
    );
    let body = json!({"dataFlowId": pid(&path), "state": "PREPARED",
                      "dataAddress": address("push-here")});
    // Twice: the data plane may repeat it, the provider is asked once.
    for _ in 0..2 {
        let (status, answer) = consumer
            .send(Method::POST, url.clone(), SIGNALING_TOKEN, body.clone())
            .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
    }
    let request = provider.wait_for("/transfers/request").await;
    assert_eq!(
        request["dataAddress"]["endpointProperties"][0]["value"],
        "push-here"
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(provider.count("/transfers/request"), 1);
}

/// A pull transfer resumed from this side waits for the provider's new
/// address before the data plane resumes.
#[tokio::test]
async fn a_resumed_pull_waits_for_the_new_address() {
    let (consumer, provider) = with_agreement(true).await;
    let plane = Peer::start().await;
    register(&consumer, &plane);
    let path = consumer.transfer("urn:uuid:a1").await;
    provider.wait_for("/transfers/request").await;
    let start = |token| {
        message(
            "TransferStartMessage",
            &path,
            json!({"dataAddress": address(token)}),
        )
    };
    let at = format!("{path}/start");
    assert_eq!(consumer.called_back(&at, start("t1")).await, 200);
    for command in ["suspend", "resume"] {
        let (status, body) = consumer
            .ask(Method::POST, &format!("{path}/{command}"), Value::Null)
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    assert_eq!((plane.count("/suspend"), plane.count("/resume")), (1, 0));
    assert_eq!(consumer.called_back(&at, start("t2")).await, 200);
    let resumed = plane.wait_for("/resume").await;
    assert_eq!(
        resumed["dataAddress"]["endpointProperties"][0]["value"],
        "t2"
    );
}

/// A push transfer resumed from this side: the data plane resumes first
/// and its new address goes to the provider.
#[tokio::test]
async fn a_resumed_push_sends_the_new_address() {
    let (consumer, provider) = with_agreement(true).await;
    let plane = Peer::start().await;
    *plane.push.lock().unwrap() = true;
    register(&consumer, &plane);
    let path = consumer.transfer("urn:uuid:a1").await;
    let request = provider.wait_for("/transfers/request").await;
    let token = |body: &Value| body["dataAddress"]["endpointProperties"][0]["value"].clone();
    assert_eq!(token(&request), "push-1");
    let start = message("TransferStartMessage", &path, json!({}));
    assert_eq!(
        consumer.called_back(&format!("{path}/start"), start).await,
        200
    );
    for command in ["suspend", "resume"] {
        let (status, body) = consumer
            .ask(Method::POST, &format!("{path}/{command}"), Value::Null)
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let start = provider.wait_for("/transfers/urn:uuid:p1/start").await;
    assert_eq!(token(&start), "push-2");
    consumer.wait(&path, "STARTED").await;
}

#[tokio::test]
async fn without_a_ready_data_plane_the_provider_is_not_asked() {
    let (consumer, provider) = with_agreement(true).await;
    let body = json!({"agreementId": "urn:uuid:a1", "format": FORMAT});
    let (status, _) = consumer.ask(Method::POST, "/transfers", body).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "no data plane is registered"
    );
    let plane = Peer::start().await;
    plane.answers("prepare", 500);
    register(&consumer, &plane);
    let path = consumer.transfer("urn:uuid:a1").await;
    consumer.wait(&path, "TERMINATED").await;
    assert_eq!(provider.count("/transfers/request"), 0);
}

#[tokio::test]
async fn a_data_plane_that_can_not_start_ends_the_transfer() {
    let (consumer, provider) = with_agreement(true).await;
    let plane = Peer::start().await;
    plane.answers("started", 500);
    register(&consumer, &plane);
    let path = consumer.transfer("urn:uuid:a1").await;
    provider.wait_for("/transfers/request").await;
    let start = message(
        "TransferStartMessage",
        &path,
        json!({"dataAddress": address("t1")}),
    );
    consumer.called_back(&format!("{path}/start"), start).await;
    consumer.wait(&path, "TERMINATED").await;
    provider
        .wait_for("/transfers/urn:uuid:p1/termination")
        .await;
    plane.wait_for("/terminate").await;
}

// ---- restarts ----

/// The agreement is verified after a restart, and a request whose answer
/// was never seen is given up.
#[tokio::test]
async fn a_restart_picks_up_what_was_left() {
    use control_plane_core::consumer::ConsumerNegotiation;
    use control_plane_core::negotiation::NegotiationState;

    let provider = Peer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let wanted: control_plane_core::Offer = serde_json::from_value(offer("use")).unwrap();
    let sent = agreement("/negotiations/urn:uuid:agreed", json!([{"action": "use"}]));
    let mut agreed = ConsumerNegotiation::new(
        "urn:uuid:agreed",
        "provider",
        format!("{}/dsp", provider.base),
        wanted,
    );
    let mut asked = agreed.clone();
    asked.consumer_pid = "urn:uuid:asked".to_string();
    agreed.provider_pid = Some("urn:uuid:p1".to_string());
    agreed.state = NegotiationState::Agreed;
    agreed.agreement = Some(serde_json::from_value(sent["agreement"].clone()).unwrap());
    {
        let graph = ControlPlaneGraph::open(dir.path()).unwrap();
        graph.put_consumer_negotiation(&agreed).unwrap();
        graph.put_consumer_negotiation(&asked).unwrap();
    }
    let consumer = Connector::run("consumer", Some(dir.path().to_path_buf()), false).await;
    provider.wait_for("/agreement/verification").await;
    consumer
        .wait("/negotiations/urn:uuid:agreed", "VERIFIED")
        .await;
    consumer
        .wait("/negotiations/urn:uuid:asked", "TERMINATED")
        .await;
}
