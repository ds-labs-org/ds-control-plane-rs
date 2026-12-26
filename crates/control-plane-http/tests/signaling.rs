//! Data Plane Signaling, provider side: a transfer request makes the
//! control plane start a data flow on a registered data plane and hand the
//! consumer its `DataAddress`; the consumer's messages reach the data plane;
//! and access ends when the transfer does. Two small servers stand in for
//! the data plane and the consumer and record what they receive.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use control_plane_core::common::Agreement;
use control_plane_core::negotiation::{ContractNegotiation, NegotiationState};
use control_plane_core::transfer::{FlowProgress, TransferState};
use control_plane_graph::ControlPlaneGraph;
use control_plane_http::App;
use control_plane_http::config::{Config, SignalingConfig};
use serde_json::{Value, json};
use tower::ServiceExt;

const DSP: &str = "/dsp/2025-1";
const API: &str = "/signaling/v1";
const TOKEN: &str = "data-plane-token";
const PROFILE: &str = "HttpData-PULL";
const AGREEMENT: &str = "urn:uuid:agreement-1";
const DATASET: &str = "urn:uuid:control-plane-rs-seed-dataset";

type Received = Vec<(String, Value)>;

/// A stand-in server: records every request, and answers with the status
/// set for its last path segment (200 by default).
#[derive(Clone)]
struct Peer {
    base: String,
    received: Arc<Mutex<Received>>,
    statuses: Arc<Mutex<Vec<(&'static str, u16)>>>,
    /// The data plane answers `start` with 202 `STARTING`.
    asynchronous: Arc<Mutex<bool>>,
    /// How long `start` takes.
    start_delay: Arc<Mutex<Duration>>,
}

impl Peer {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = Self {
            base: format!("http://{}", listener.local_addr().unwrap()),
            received: Arc::default(),
            statuses: Arc::default(),
            asynchronous: Arc::default(),
            start_delay: Arc::default(),
        };
        let router = Router::new()
            .route("/{*path}", axum::routing::any(answer))
            .with_state(peer.clone());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        peer
    }

    fn answers(&self, last_segment: &'static str, status: u16) {
        let mut statuses = self.statuses.lock().unwrap();
        statuses.retain(|(s, _)| *s != last_segment);
        statuses.push((last_segment, status));
    }

    fn received(&self) -> Received {
        self.received.lock().unwrap().clone()
    }

    fn paths(&self) -> Vec<String> {
        self.received().into_iter().map(|(p, _)| p).collect()
    }

    /// Waits for a request whose path ends with `suffix`; returns its body.
    async fn wait_for(&self, suffix: &str) -> Value {
        self.wait_for_nth(suffix, 1).await
    }

    async fn wait_for_nth(&self, suffix: &str, n: usize) -> Value {
        for _ in 0..200 {
            let found = self
                .received()
                .into_iter()
                .filter(|(p, _)| p.ends_with(suffix))
                .nth(n - 1);
            if let Some((_, body)) = found {
                return body;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("no request {n} to …{suffix}; got {:?}", self.paths());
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

async fn answer(State(peer): State<Peer>, Path(path): Path<String>, body: String) -> Response {
    let body: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    peer.received
        .lock()
        .unwrap()
        .push((format!("/{path}"), body.clone()));
    let last = path.rsplit('/').next().unwrap().to_string();
    let delay = *peer.start_delay.lock().unwrap();
    if path == "dp/dataflows/start" {
        tokio::time::sleep(delay).await;
    }
    let status = peer
        .statuses
        .lock()
        .unwrap()
        .iter()
        .find(|(s, _)| *s == last)
        .map_or(200, |(_, s)| *s);
    if status != 200 {
        return StatusCode::from_u16(status).unwrap().into_response();
    }
    let flow =
        |state: &str| json!({"messageId": "m", "dataFlowId": body["dataFlowId"], "state": state});
    match path.strip_prefix("dp/dataflows/") {
        Some("start") if *peer.asynchronous.lock().unwrap() => {
            (StatusCode::ACCEPTED, Json(flow("STARTING"))).into_response()
        }
        Some("start") => {
            let mut status = flow("STARTED");
            status["dataAddress"] = address("access-1");
            Json(status).into_response()
        }
        Some(rest) if rest.ends_with("/resume") => {
            let id = rest.trim_end_matches("/resume");
            Json(
                json!({"messageId": "m", "dataFlowId": id, "state": "STARTED",
                        "dataAddress": address("access-2")}),
            )
            .into_response()
        }
        Some(rest) if rest.ends_with("/status") => {
            let id = rest.trim_end_matches("/status");
            let state = if *peer.asynchronous.lock().unwrap() {
                "STARTING"
            } else {
                "STARTED"
            };
            Json(json!({"dataFlowId": id, "state": state})).into_response()
        }
        _ => StatusCode::OK.into_response(),
    }
}

fn config(store_path: Option<PathBuf>) -> Config {
    Config {
        port: 0,
        store_path,
        signaling: Some(SignalingConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            token: TOKEN.to_string(),
            dataspace_context: "test-dataspace".to_string(),
            insecure_http: true,
        }),
        ..Config::default()
    }
}

/// Stores a finalized negotiation holding [`AGREEMENT`].
fn grant(graph: &ControlPlaneGraph) {
    let mut n = ContractNegotiation::new("urn:uuid:n1", "urn:uuid:cn1");
    n.state = NegotiationState::Finalized;
    n.agreement = Some(
        serde_json::from_value::<Agreement>(json!({
            "@id": AGREEMENT,
            "@type": "Agreement",
            "target": DATASET,
            "timestamp": "2026-12-24T00:00:00Z",
            "assigner": "provider-id",
            "assignee": "consumer-id",
            "permission": [{"action": "use"}]
        }))
        .unwrap(),
    );
    graph.put_negotiation(&n).unwrap();
}

async fn send(
    router: &Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let request = request
        .body(body.map_or(Body::empty(), |b| Body::from(b.to_string())))
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

struct Setup {
    app: App,
    plane: Peer,
    consumer: Peer,
}

impl Setup {
    /// A control plane with an agreement and one registered data plane.
    async fn new() -> Self {
        Self::on(None).await
    }

    async fn on(store: Option<PathBuf>) -> Self {
        let setup = Self {
            app: control_plane_http::build(config(store)).await.unwrap(),
            plane: Peer::start().await,
            consumer: Peer::start().await,
        };
        grant(&setup.app.graph);
        let (status, body) = setup.register().await;
        assert_eq!(status, StatusCode::OK, "{body}");
        setup
    }

    async fn register(&self) -> (StatusCode, Value) {
        self.signal(
            "PUT",
            "/dataplanes",
            Some(json!({
                "dataplaneId": "dp-1",
                "endpoint": format!("{}/dp", self.plane.base),
                "profiles": [PROFILE]
            })),
        )
        .await
    }

    /// A request to the signaling API, with the right token.
    async fn signal(&self, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
        let (_, router) = self.app.signaling.as_ref().expect("signaling is on");
        send(router, method, &format!("{API}{uri}"), Some(TOKEN), body).await
    }

    /// A DSP message from the consumer.
    async fn dsp(&self, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
        send(&self.app.router, method, &format!("{DSP}{uri}"), None, body).await
    }

    fn request(&self) -> Value {
        json!({
            "@type": "TransferRequestMessage",
            "consumerPid": "urn:uuid:ct1",
            "agreementId": AGREEMENT,
            "format": PROFILE,
            "callbackAddress": format!("{}/cb", self.consumer.base),
        })
    }

    /// Requests a transfer; returns its providerPid.
    async fn transfer(&self) -> String {
        let (status, ack) = self
            .dsp("POST", "/transfers/request", Some(self.request()))
            .await;
        assert_eq!(status, StatusCode::CREATED, "{ack}");
        assert_eq!(ack["state"], "REQUESTED");
        ack["providerPid"].as_str().unwrap().to_string()
    }

    /// A transfer whose consumer has its `TransferStartMessage`.
    async fn started(&self) -> String {
        let pid = self.transfer().await;
        self.consumer
            .wait_for("/transfers/urn:uuid:ct1/start")
            .await;
        pid
    }

    async fn message(&self, pid: &str, kind: &str) -> (StatusCode, Value) {
        self.dsp(
            "POST",
            &format!("/transfers/{pid}/{kind}"),
            Some(json!({"providerPid": pid, "consumerPid": "urn:uuid:ct1"})),
        )
        .await
    }

    async fn state(&self, pid: &str) -> String {
        let (_, ack) = self.dsp("GET", &format!("/transfers/{pid}"), None).await;
        ack["state"].as_str().unwrap_or_default().to_string()
    }

    async fn wait_for_state(&self, pid: &str, state: &str) {
        for _ in 0..200 {
            if self.state(pid).await == state {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!(
            "transfer never reached {state}, is {}",
            self.state(pid).await
        );
    }

    /// Waits until nothing is owed to the data plane any more.
    async fn wait_until_closed(&self, pid: &str) {
        self.wait_for_progress(pid, FlowProgress::Closed).await;
    }

    async fn wait_for_progress(&self, pid: &str, progress: FlowProgress) {
        for _ in 0..200 {
            let t = self.app.graph.transfer(pid).unwrap().unwrap();
            if t.progress() == Some(progress) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("the data flow never got to {progress:?}");
    }
}

#[tokio::test]
async fn a_transfer_starts_a_data_flow_and_the_consumer_gets_its_address() {
    let s = Setup::new().await;
    let pid = s.started().await;

    let start = s.plane.wait_for("/dataflows/start").await;
    assert_eq!(start["dataFlowId"], pid);
    assert_eq!(start["agreementId"], AGREEMENT);
    assert_eq!(start["datasetId"], DATASET);
    assert_eq!(start["profile"], PROFILE);
    assert_eq!(start["participantId"], "provider-id");
    assert_eq!(start["counterPartyId"], "consumer-id");
    assert_eq!(start["dataspaceContext"], "test-dataspace");
    assert!(start["messageId"].is_string());
    assert!(start["claims"].is_object());
    assert!(
        start.get("dataAddress").is_none(),
        "a pull transfer has none"
    );

    let (path, message) = s.consumer.received().remove(0);
    assert_eq!(path, "/cb/transfers/urn:uuid:ct1/start");
    assert_eq!(message["@type"], "TransferStartMessage");
    assert_eq!(message["providerPid"], pid);
    assert_eq!(message["consumerPid"], "urn:uuid:ct1");
    assert_eq!(message["dataAddress"], address("access-1"));
    assert_eq!(s.state(&pid).await, "STARTED");
}

#[tokio::test]
async fn a_push_transfer_gives_the_data_plane_the_consumers_address() {
    let s = Setup::new().await;
    let mut request = s.request();
    request["dataAddress"] = address("push-here");
    let (status, _) = s.dsp("POST", "/transfers/request", Some(request)).await;
    assert_eq!(status, StatusCode::CREATED);
    let start = s.plane.wait_for("/dataflows/start").await;
    assert_eq!(start["dataAddress"], address("push-here"));
}

#[tokio::test]
async fn a_data_plane_may_start_later_and_say_so() {
    let s = Setup::new().await;
    *s.plane.asynchronous.lock().unwrap() = true;
    let pid = s.transfer().await;
    s.plane.wait_for("/dataflows/start").await;
    assert_eq!(s.state(&pid).await, "REQUESTED");
    assert!(s.consumer.received().is_empty());

    let started = json!({"messageId": "m", "dataFlowId": pid, "state": "STARTED",
                         "dataAddress": address("late")});
    let uri = format!("/transfers/{pid}/dataflow/started");
    // The state in the body must be the one the path announces.
    let mut wrong = started.clone();
    wrong["state"] = json!("STARTING");
    assert_eq!(
        s.signal("POST", &uri, Some(wrong)).await.0,
        StatusCode::BAD_REQUEST
    );

    assert_eq!(
        s.signal("POST", &uri, Some(started.clone())).await.0,
        StatusCode::OK
    );
    let message = s.consumer.wait_for("/start").await;
    assert_eq!(message["dataAddress"], address("late"));
    assert_eq!(s.state(&pid).await, "STARTED");

    // Repeating it is accepted and sends nothing more.
    assert_eq!(
        s.signal("POST", &uri, Some(started)).await.0,
        StatusCode::OK
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(s.consumer.received().len(), 1);
}

#[tokio::test]
async fn a_refused_start_terminates_the_transfer_and_tells_the_consumer() {
    let s = Setup::new().await;
    s.plane.answers("start", 500);
    let pid = s.transfer().await;
    let message = s
        .consumer
        .wait_for("/transfers/urn:uuid:ct1/termination")
        .await;
    assert_eq!(message["@type"], "TransferTerminationMessage");
    assert_eq!(s.state(&pid).await, "TERMINATED");
    // A refused start may still have created the flow.
    s.plane
        .wait_for(&format!("/dataflows/{pid}/terminate"))
        .await;
    s.wait_until_closed(&pid).await;
    // The consumer may cross it with its own termination.
    assert_eq!(s.message(&pid, "termination").await.0, StatusCode::OK);
}

#[tokio::test]
async fn an_undeliverable_start_ends_the_data_flow() {
    let s = Setup::new().await;
    s.consumer.answers("start", 500);
    let pid = s.transfer().await;
    s.plane
        .wait_for(&format!("/dataflows/{pid}/terminate"))
        .await;
    s.wait_for_state(&pid, "TERMINATED").await;
    s.wait_until_closed(&pid).await;
}

#[tokio::test]
async fn terminating_ends_the_data_flow_even_if_the_data_plane_fails_at_first() {
    let s = Setup::new().await;
    let pid = s.started().await;
    s.plane.answers("terminate", 503);
    assert_eq!(s.message(&pid, "termination").await.0, StatusCode::OK);
    assert_eq!(s.state(&pid).await, "TERMINATED");
    let end = format!("/dataflows/{pid}/terminate");
    s.plane.wait_for_nth(&end, 2).await;
    // It can't be unregistered while it still runs the flow.
    let (status, _) = s.signal("DELETE", "/dataplanes/dp-1", None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    s.plane.answers("terminate", 200);
    s.wait_until_closed(&pid).await;
    let (status, _) = s.signal("DELETE", "/dataplanes/dp-1", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

/// Each termination must not add its own retries, or a consumer could
/// multiply the calls to a data plane that is down.
#[tokio::test]
async fn repeated_terminations_share_one_attempt_to_end_the_flow() {
    let s = Setup::new().await;
    let pid = s.started().await;
    s.plane.answers("terminate", 503);
    for _ in 0..10 {
        assert_eq!(s.message(&pid, "termination").await.0, StatusCode::OK);
    }
    s.plane.wait_for("/terminate").await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let calls = |paths: Vec<String>| paths.iter().filter(|p| p.ends_with("/terminate")).count();
    assert!(calls(s.plane.paths()) <= 2, "{:?}", s.plane.paths());
}

#[tokio::test]
async fn completing_tells_the_data_plane() {
    let s = Setup::new().await;
    let pid = s.started().await;
    assert_eq!(s.message(&pid, "completion").await.0, StatusCode::OK);
    s.plane
        .wait_for(&format!("/dataflows/{pid}/completed"))
        .await;
    s.wait_until_closed(&pid).await;
    assert_eq!(s.state(&pid).await, "COMPLETED");
}

/// A flow the data plane won't complete must still end.
#[tokio::test]
async fn a_refused_completion_falls_back_to_terminating_the_flow() {
    let s = Setup::new().await;
    let pid = s.started().await;
    s.plane.answers("completed", 500);
    assert_eq!(s.message(&pid, "completion").await.0, StatusCode::OK);
    s.plane
        .wait_for(&format!("/dataflows/{pid}/terminate"))
        .await;
    s.wait_until_closed(&pid).await;
    assert_eq!(s.state(&pid).await, "COMPLETED");
}

/// The transfer is terminated while the start signal is still in flight:
/// the flow the data plane then creates must not outlive it.
#[tokio::test]
async fn a_termination_during_the_start_still_ends_the_flow() {
    let s = Setup::new().await;
    *s.plane.start_delay.lock().unwrap() = Duration::from_millis(400);
    let pid = s.transfer().await;
    s.plane.wait_for("/dataflows/start").await;
    assert_eq!(s.message(&pid, "termination").await.0, StatusCode::OK);
    s.plane
        .wait_for(&format!("/dataflows/{pid}/terminate"))
        .await;
    s.wait_until_closed(&pid).await;
    assert_eq!(s.state(&pid).await, "TERMINATED");
    assert!(
        !s.consumer.paths().iter().any(|p| p.ends_with("/start")),
        "no address for a terminated transfer"
    );
}

#[tokio::test]
async fn suspending_and_resuming_go_through_the_data_plane() {
    let s = Setup::new().await;
    let pid = s.started().await;
    assert_eq!(s.message(&pid, "suspension").await.0, StatusCode::OK);
    s.plane.wait_for(&format!("/dataflows/{pid}/suspend")).await;
    assert_eq!(s.state(&pid).await, "SUSPENDED");

    assert_eq!(s.message(&pid, "start").await.0, StatusCode::OK);
    s.plane.wait_for(&format!("/dataflows/{pid}/resume")).await;
    // The consumer gets the new address.
    let message = s.consumer.wait_for_nth("/start", 2).await;
    assert_eq!(message["dataAddress"], address("access-2"));
    assert_eq!(s.state(&pid).await, "STARTED");
}

/// A suspension the data plane refuses has not happened: access is still
/// open, and the state must not say otherwise.
#[tokio::test]
async fn a_refused_suspension_is_an_error_and_changes_nothing() {
    let s = Setup::new().await;
    let pid = s.started().await;
    s.plane.answers("suspend", 500);
    let (status, body) = s.message(&pid, "suspension").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(body["@type"], "TransferError");
    assert_eq!(s.state(&pid).await, "STARTED");
}

/// Without a data plane a consumer's start message moves REQUESTED to
/// STARTED; with one, only the data plane does.
#[tokio::test]
async fn a_consumer_cannot_start_a_flow_the_data_plane_has_not() {
    let s = Setup::new().await;
    *s.plane.asynchronous.lock().unwrap() = true;
    let pid = s.transfer().await;
    s.plane.wait_for("/dataflows/start").await;
    assert_eq!(s.message(&pid, "start").await.0, StatusCode::BAD_REQUEST);
    assert_eq!(s.state(&pid).await, "REQUESTED");
}

#[tokio::test]
async fn the_data_plane_completes_a_push_and_the_consumer_is_told() {
    let s = Setup::new().await;
    let pid = s.started().await;
    let body = json!({"messageId": "m", "dataFlowId": pid, "state": "COMPLETED"});
    let uri = format!("/transfers/{pid}/dataflow/completed");
    assert_eq!(
        s.signal("POST", &uri, Some(body.clone())).await.0,
        StatusCode::OK
    );
    let message = s
        .consumer
        .wait_for("/transfers/urn:uuid:ct1/completion")
        .await;
    assert_eq!(message["@type"], "TransferCompletionMessage");
    assert_eq!(s.state(&pid).await, "COMPLETED");
    s.wait_until_closed(&pid).await;
    assert_eq!(s.signal("POST", &uri, Some(body)).await.0, StatusCode::OK);
}

#[tokio::test]
async fn a_data_plane_error_changes_no_state_and_is_not_passed_on() {
    let s = Setup::new().await;
    let pid = s.started().await;
    let body = json!({"messageId": "m", "dataFlowId": pid, "state": "STARTED", "error": "disk"});
    let uri = format!("/transfers/{pid}/dataflow/errored");
    assert_eq!(s.signal("POST", &uri, Some(body)).await.0, StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(s.state(&pid).await, "STARTED");
    assert_eq!(s.consumer.received().len(), 1, "only the start message");
}

#[tokio::test]
async fn a_data_plane_reads_the_agreement_of_its_transfer() {
    let s = Setup::new().await;
    let pid = s.started().await;
    let (status, body) = s
        .signal("GET", &format!("/transfers/{pid}/agreement"), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["@id"], AGREEMENT);
    assert_eq!(body["target"], DATASET);
    assert!(body["@context"].is_array());
    let (status, _) = s
        .signal("GET", "/transfers/urn:uuid:none/agreement", None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_request_that_cannot_be_served_is_refused() {
    let s = Setup::new().await;
    let mut other_format = s.request();
    other_format["format"] = json!("AmazonS3-PUSH");
    let mut no_callback = s.request();
    no_callback
        .as_object_mut()
        .unwrap()
        .remove("callbackAddress");
    let mut bad_callback = s.request();
    bad_callback["callbackAddress"] = json!("ftp://consumer");
    for request in [other_format, no_callback, bad_callback] {
        let (status, body) = s.dsp("POST", "/transfers/request", Some(request)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["@type"], "TransferError");
    }
    assert!(s.plane.received().is_empty());
}

#[tokio::test]
async fn the_signaling_api_needs_the_token_and_is_not_on_the_dsp_port() {
    let s = Setup::new().await;
    let pid = s.started().await;
    let (_, signaling) = s.app.signaling.as_ref().unwrap();
    let registration =
        json!({"dataplaneId": "evil", "endpoint": "http://evil", "profiles": [PROFILE]});
    for (method, uri, body) in [
        ("PUT", "/dataplanes".to_string(), Some(registration)),
        ("DELETE", "/dataplanes/dp-1".to_string(), None),
        ("GET", format!("/transfers/{pid}/agreement"), None),
        (
            "POST",
            format!("/transfers/{pid}/dataflow/completed"),
            Some(json!({})),
        ),
    ] {
        let uri = format!("{API}{uri}");
        for token in [None, Some("wrong"), Some("")] {
            let (status, _) = send(signaling, method, &uri, token, body.clone()).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {uri} {token:?}");
        }
        let (status, _) = send(&s.app.router, method, &uri, Some(TOKEN), body).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "{method} {uri} on the DSP port"
        );
    }
    assert_eq!(s.state(&pid).await, "STARTED");
}

#[tokio::test]
async fn an_unusable_registration_is_refused() {
    let s = Setup::new().await;
    let valid =
        json!({"dataplaneId": "dp-2", "endpoint": "http://dp.example/api", "profiles": ["p"]});
    let with = |key: &str, value: Value| {
        let mut r = valid.clone();
        r[key] = value;
        r
    };
    for registration in [
        with("dataplaneId", json!("")),
        with("profiles", json!([])),
        with("endpoint", json!("not a url")),
        with("endpoint", json!("ftp://dp.example")),
        with("endpoint", json!("http://dp.example/?q=1")),
        // Credentials this control plane would not present.
        with(
            "authorization",
            json!({"type": "oauth2_client_credentials"}),
        ),
    ] {
        let (status, body) = s
            .signal("PUT", "/dataplanes", Some(registration.clone()))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{registration} {body}");
    }
    assert_eq!(
        s.signal("PUT", "/dataplanes", Some(valid)).await.0,
        StatusCode::OK
    );
    let (status, _) = s.signal("DELETE", "/dataplanes/none", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_plain_http_data_plane_needs_the_insecure_setting() {
    let mut config = config(None);
    config.signaling.as_mut().unwrap().insecure_http = false;
    let app = control_plane_http::build(config).await.unwrap();
    let (_, router) = app.signaling.as_ref().unwrap();
    for (endpoint, expected) in [
        ("http://dp.example", StatusCode::BAD_REQUEST),
        ("https://dp.example", StatusCode::OK),
    ] {
        let body = json!({"dataplaneId": "dp", "endpoint": endpoint, "profiles": ["p"]});
        let uri = format!("{API}/dataplanes");
        let (status, _) = send(router, "PUT", &uri, Some(TOKEN), Some(body)).await;
        assert_eq!(status, expected, "{endpoint}");
    }
}

/// The app on a store that was just dropped, which a background read may still
/// hold for a moment. A process that stops leaves nothing behind.
async fn reopened(config: Config) -> control_plane_http::App {
    for _ in 0..200 {
        match control_plane_http::build(config.clone()).await {
            Err(e) if e.to_string().contains("already opened") => {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            app => return app.unwrap(),
        }
    }
    panic!("the store was never released");
}

/// What a stopped control plane still owed is done at the next start: a flow
/// whose transfer has ended is closed, and a transfer whose consumer never
/// got its address is terminated (the address is not stored).
#[tokio::test]
async fn a_restart_ends_the_flows_left_over() {
    let dir = tempfile::tempdir().unwrap();
    let s = Setup::on(Some(dir.path().join("store"))).await;
    let kept = s.started().await;
    let ended = s.started().await;
    let untold = s.started().await;
    // The last write of each start.
    for pid in [&kept, &ended, &untold] {
        s.wait_for_progress(pid, FlowProgress::Open).await;
    }
    for (pid, state, progress) in [
        (&ended, TransferState::Terminated, FlowProgress::Open),
        (&untold, TransferState::Started, FlowProgress::Accepted),
    ] {
        s.app
            .graph
            .update_transfer(pid, |t| {
                t.state = state;
                t.set_progress(progress);
                Ok::<_, ()>(())
            })
            .unwrap();
    }
    let Setup {
        app,
        plane,
        consumer,
    } = s;
    drop(app);
    let app = reopened(config(Some(dir.path().join("store")))).await;
    let s = Setup {
        app,
        plane,
        consumer,
    };
    s.wait_until_closed(&ended).await;
    s.wait_until_closed(&untold).await;
    s.consumer.wait_for("/termination").await;
    assert_eq!(s.state(&untold).await, "TERMINATED");
    assert_eq!(s.state(&kept).await, "STARTED");
    let paths = s.plane.paths();
    assert!(!paths.contains(&format!("/dp/dataflows/{kept}/terminate")));
    assert!(paths.contains(&format!("/dp/dataflows/{ended}/terminate")));
}
