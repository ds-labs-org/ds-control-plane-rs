//! Exchanges with a real EDC 1.0.0 connector, each side in each role. The
//! TCKs check messages one by one; this checks that the two understand each
//! other.
//!
//! The EDC side is the connector EDC itself runs the DSP TCK against
//! (`system-tests/tck/dsp-tck-connector-under-test`): its control plane as
//! released, with assets and agreements whose ids say what it does with
//! them, and no real authentication. To run this, build it from the
//! `v1.0.0` tag of <https://github.com/eclipse-edc/Connector> (Java 17 or
//! later):
//!
//! ```sh
//! ./gradlew :system-tests:tck:dsp-tck-connector-under-test:installDist
//! EDC_CONNECTOR=<that module>/build/install/dsp-tck-connector-under-test/bin/dsp-tck-connector-under-test \
//!   cargo test -p control-plane-http --test edc_exchange -- --ignored --nocapture
//! ```
//!
//! DCP is off on both sides, so a proxy stands in for two things only DCP
//! gives, on the way to EDC:
//!
//! - an `Authorization` header, without which EDC refuses a request;
//! - the consumer's id as the `assignee` of an agreement. With DCP off this
//!   control plane doesn't know it and writes the `consumerPid`, which EDC
//!   refuses: **with DCP off, EDC can't negotiate with it as a consumer.**
//!
//! It also gives our dataset the id that EDC's connector acts on, which isn't
//! an IRI, as the ids of our datasets are.

use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use control_plane_core::consumer::ConsumerNegotiation;
use control_plane_core::negotiation::{ContractNegotiation, NegotiationState};
use control_plane_core::transfer::TransferState;
use control_plane_graph::{ControlPlaneGraph, DataPlane};
use control_plane_http::config::{Config, ManagementConfig, SignalingConfig};
use control_plane_http::offers::CheckedLater;
use control_plane_http::state::{SEED_DATASET_ID, SEED_OFFER_ID};
use serde_json::{Value, json};

const EDC_DEFAULT_PORT: u16 = 28380;
const EDC_MANAGEMENT_PORT: u16 = 28381;
const EDC_DSP_PORT: u16 = 28382;
/// Where EDC's test extension takes requests to start transfers under the
/// agreements it made up.
const EDC_TRIGGER_PORT: u16 = 28387;
/// What EDC is called.
const EDC: &str = "participantContextId";
/// The asset whose agreements EDC verifies on its own.
const ASSET: &str = "ACNC0104";
const FORMAT: &str = "HttpData-PULL";
const TOKEN: &str = "token";
/// Who EDC's test identity service takes every caller for, so what this
/// control plane has to be called.
const US: &str = "TCK_PARTICIPANT";

struct Edc {
    process: Child,
    /// Its DSP base URL, through the proxy.
    dsp: String,
}

impl Drop for Edc {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl Edc {
    async fn start() -> Self {
        let launcher = std::env::var("EDC_CONNECTOR")
            .expect("EDC_CONNECTOR must be the launcher of EDC's connector; see this file's doc");
        let proxy = proxy(format!("http://127.0.0.1:{EDC_DSP_PORT}")).await;
        let settings = [
            ("edc.participant.id", EDC.to_string()),
            ("edc.component.id", "edc-exchange".to_string()),
            ("edc.hostname", "127.0.0.1".to_string()),
            ("web.http.port", EDC_DEFAULT_PORT.to_string()),
            ("web.http.path", "/api".to_string()),
            ("web.http.management.port", EDC_MANAGEMENT_PORT.to_string()),
            ("web.http.management.path", "/api/management".to_string()),
            ("web.http.protocol.port", EDC_DSP_PORT.to_string()),
            ("web.http.protocol.path", "/api/dsp".to_string()),
            ("web.http.tck.port", EDC_TRIGGER_PORT.to_string()),
            ("web.http.tck.path", "/tck".to_string()),
            ("web.api.auth.key", "password".to_string()),
            ("edc.dsp.callback.address", format!("{proxy}/api/dsp")),
        ];
        let options: Vec<String> = settings
            .iter()
            .map(|(key, value)| format!("-D{key}={value}"))
            .collect();
        // `exec`s java, so killing it kills the connector.
        let process = Command::new(launcher)
            .env("JAVA_OPTS", options.join(" "))
            .stdin(Stdio::null())
            .spawn()
            .expect("failed to start EDC");
        let edc = Self {
            process,
            dsp: format!("{proxy}/api/dsp/2025-1"),
        };
        for port in [EDC_DSP_PORT, EDC_TRIGGER_PORT] {
            eventually("EDC to listen", || async move {
                tokio::net::TcpStream::connect(("127.0.0.1", port))
                    .await
                    .ok()
            })
            .await;
        }
        edc
    }

    /// Asks EDC to act as a consumer.
    async fn ask(&self, port: u16, path: &str, request: Value) {
        let url = format!("http://127.0.0.1:{port}{path}");
        let sent = reqwest::Client::new().post(url).json(&request).send().await;
        let answer = sent.unwrap();
        let status = answer.status();
        let answer = answer.text().await.unwrap();
        assert!(status.is_success(), "{path}: {status} {answer}");
    }
}

/// Polls `f` for up to 20 seconds.
async fn eventually<T, F: Future<Output = Option<T>>>(what: &str, f: impl Fn() -> F) -> T {
    for _ in 0..200 {
        if let Some(found) = f().await {
            return found;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("waited too long for {what}");
}

/// Passes requests on to `target` with what DCP would have added; see this
/// file's doc.
async fn proxy(target: String) -> String {
    async fn forward(
        State((http, target)): State<(reqwest::Client, String)>,
        method: Method,
        uri: Uri,
        body: Bytes,
    ) -> Response {
        let body = match serde_json::from_slice::<Value>(&body) {
            Ok(mut message) if message["@type"] == "ContractAgreementMessage" => {
                message["agreement"]["assignee"] = EDC.into();
                message["agreement"]["target"] = ASSET.into();
                Bytes::from(message.to_string())
            }
            Ok(mut message) if message["offer"]["target"] == ASSET => {
                message["offer"]["target"] = SEED_DATASET_ID.into();
                Bytes::from(message.to_string())
            }
            _ => body,
        };
        let answer = http
            .request(method.clone(), format!("{target}{uri}"))
            .header("authorization", "test")
            .header("content-type", "application/json")
            .body(body.clone())
            .send()
            .await;
        let Ok(answer) = answer else {
            return StatusCode::BAD_GATEWAY.into_response();
        };
        let status = answer.status();
        let answer = answer.bytes().await.unwrap_or_default();
        println!(
            "{method} {uri} {}\n  {status} {}",
            String::from_utf8_lossy(&body),
            String::from_utf8_lossy(&answer)
        );
        (status, [("content-type", "application/json")], answer).into_response()
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let router = Router::new()
        .fallback(forward)
        .with_state((reqwest::Client::new(), target));
    tokio::spawn(async move { axum::serve(listener, router).await });
    base
}

struct Connector {
    dsp: String,
    management: String,
    graph: Arc<ControlPlaneGraph>,
    http: reqwest::Client,
}

impl Connector {
    async fn start(signaling: bool) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let bind = "127.0.0.1:0".parse().unwrap();
        let config = Config {
            agent_id: US.to_string(),
            base_url: base_url.clone(),
            management: Some(ManagementConfig {
                bind,
                token: TOKEN.to_string(),
            }),
            signaling: signaling.then(|| SignalingConfig {
                bind,
                token: TOKEN.to_string(),
                dataspace_context: "test".to_string(),
                insecure_http: true,
            }),
            checked_later: CheckedLater::parse("purpose").unwrap(),
            ..Config::default()
        };
        let app = control_plane_http::build_with_listener(config, listener)
            .await
            .unwrap();
        let management = app.management.as_ref().unwrap().0.local_addr().unwrap();
        let connector = Self {
            // Through a proxy only to log what EDC sends.
            dsp: format!("{}/dsp/2025-1", proxy(base_url).await),
            management: format!("http://{management}/management/v1"),
            graph: app.graph.clone(),
            http: reqwest::Client::new(),
        };
        tokio::spawn(control_plane_http::serve(app));
        connector
    }

    async fn ask(&self, method: Method, path: &str, body: Value) -> Value {
        let url = format!("{}{path}", self.management);
        let mut request = self.http.request(method, url).bearer_auth(TOKEN);
        if !body.is_null() {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        let answer: Value = response.json().await.unwrap();
        assert!(status.is_success(), "{path}: {status} {answer}");
        answer
    }

    async fn wait(&self, path: &str, state: &str) -> Value {
        eventually(&format!("{path} to be {state}"), || async {
            let now = self.ask(Method::GET, path, Value::Null).await;
            let ended = now["state"] == "TERMINATED" && state != "TERMINATED";
            assert!(!ended, "{now}");
            (now["state"] == state).then_some(now)
        })
        .await
    }

    /// Requests a transfer from EDC under `agreement`, one its test data
    /// has as granted, so it is stored here as obtained.
    async fn transfer_from(&self, edc: &Edc, agreement: &str) -> String {
        let offer = json!({"@id": "o", "target": "ATP0101"});
        let mut n = ConsumerNegotiation::new(
            format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            EDC,
            edc.dsp.clone(),
            serde_json::from_value(offer).unwrap(),
        );
        n.state = NegotiationState::Finalized;
        n.agreement = granted(agreement).agreement;
        self.graph.put_consumer_negotiation(&n).unwrap();
        let request = json!({"agreementId": agreement, "format": FORMAT});
        let started = self.ask(Method::POST, "/transfers", request).await;
        format!("/transfers/{}", started["id"].as_str().unwrap())
    }
}

/// A negotiation in which this connector granted `agreement`.
fn granted(agreement: &str) -> ContractNegotiation {
    let mut n = ContractNegotiation::new(
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "urn:uuid:edc-consumer",
    );
    n.state = NegotiationState::Finalized;
    let policy = json!({
        "@id": agreement, "target": "ATP0101", "timestamp": "2026-12-24T00:00:00Z",
        "assigner": US, "assignee": US, "permission": [{"action": "use"}]
    });
    n.agreement = Some(serde_json::from_value(policy).unwrap());
    n
}

/// A data plane that starts every flow and accepts every other signal.
async fn data_plane() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let started = json!({
        "messageId": "m",
        "state": "STARTED",
        "dataAddress": {
            "@type": "DataAddress",
            "endpointType": "https://w3id.org/idsa/v4.1/HTTP",
            "endpoint": "http://data.example/public",
            "endpointProperties": [
                {"@type": "EndpointProperty", "name": "authorization", "value": "access-1"}
            ]
        }
    });
    let router = Router::new().fallback(move || async move { Json(started) });
    tokio::spawn(async move { axum::serve(listener, router).await });
    base
}

#[tokio::test]
#[ignore = "needs EDC 1.0.0; see this file's doc"]
async fn edc_and_this_control_plane_understand_each_other() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .try_init();
    let edc = Edc::start().await;
    we_negotiate_what_is_in_edcs_catalog(&edc).await;
    we_accept_edcs_counter_offer(&edc).await;
    we_transfer_from_edc(&edc).await;
    edc_negotiates_with_us(&edc).await;
    edc_transfers_from_us(&edc).await;
}

async fn we_negotiate_what_is_in_edcs_catalog(edc: &Edc) {
    let us = Connector::start(false).await;
    let whom = json!({"providerId": EDC, "providerAddress": edc.dsp});
    let catalog = us.ask(Method::POST, "/catalog", whom.clone()).await;
    let datasets = catalog["dataset"].as_array().expect("datasets");
    // The asset EDC agrees to at once, and finalizes.
    let dataset = datasets.iter().find(|d| d["@id"] == "ACN0104").unwrap();
    let mut offer = dataset["hasPolicy"][0].clone();
    offer["target"] = dataset["@id"].clone();
    let mut request = whom;
    request["offer"] = offer;
    let started = us.ask(Method::POST, "/negotiations", request).await;
    let path = format!("/negotiations/{}", started["id"].as_str().unwrap());
    let done = us.wait(&path, "FINALIZED").await;
    assert_eq!(done["agreement"]["target"], "ACN0104");
}

/// `ACN0103`: EDC answers with an offer, agrees once it is accepted, and
/// finalizes.
async fn we_accept_edcs_counter_offer(edc: &Edc) {
    let us = Connector::start(false).await;
    let whom = json!({"providerId": EDC, "providerAddress": edc.dsp});
    let catalog = us.ask(Method::POST, "/catalog", whom.clone()).await;
    let datasets = catalog["dataset"].as_array().expect("datasets");
    let dataset = datasets.iter().find(|d| d["@id"] == "ACN0103").unwrap();
    let mut request = whom;
    request["offer"] = dataset["hasPolicy"][0].clone();
    request["offer"]["target"] = dataset["@id"].clone();
    let started = us.ask(Method::POST, "/negotiations", request).await;
    let path = format!("/negotiations/{}", started["id"].as_str().unwrap());
    us.wait(&path, "OFFERED").await;
    us.ask(Method::POST, &format!("{path}/accept"), Value::Null)
        .await;
    us.wait(&path, "FINALIZED").await;
}

async fn we_transfer_from_edc(edc: &Edc) {
    let us = Connector::start(false).await;
    // EDC starts, then completes.
    let path = us.transfer_from(edc, "ATP0102").await;
    us.wait(&path, "COMPLETED").await;
    // EDC starts, and we suspend, then terminate.
    let path = us.transfer_from(edc, "ATP0203").await;
    us.wait(&path, "STARTED").await;
    for command in ["suspend", "terminate"] {
        us.ask(Method::POST, &format!("{path}/{command}"), Value::Null)
            .await;
    }
    us.wait(&path, "TERMINATED").await;
}

/// EDC asks for the offer we publish, and verifies our agreement as soon as it
/// has it. It sends a list of one value back as the value.
async fn edc_negotiates_with_us(edc: &Edc) {
    let us = Connector::start(false).await;
    let permission = json!([{"action": "use", "constraint": [
        {"leftOperand": "purpose", "operator": "isAnyOf", "rightOperand": ["research"]},
        {"leftOperand": "dateTime", "operator": "lt", "rightOperand": "2999-01-01T00:00:00Z"}
    ]}]);
    let mut dataset = us.graph.dataset(SEED_DATASET_ID).unwrap().unwrap();
    dataset.has_policy[0].permission = serde_json::from_value(permission.clone()).unwrap();
    us.graph.put_dataset(&dataset).unwrap();
    let request = json!({
        "@context": ["https://w3id.org/edc/connector/management/v2"],
        "@type": "ContractRequest",
        "counterPartyAddress": proxy(us.dsp.clone()).await,
        "protocol": "dataspace-protocol-http:2025-1",
        "policy": {
            "@id": SEED_OFFER_ID, "@type": "Offer", "assigner": US,
            "target": ASSET, "permission": permission
        }
    });
    let path = "/api/management/v4/contractnegotiations";
    edc.ask(EDC_MANAGEMENT_PORT, path, request).await;
    eventually("EDC's negotiation to be finalized", || async {
        let all = us.graph.negotiations().unwrap();
        all.into_iter()
            .find(|n| n.value.state == NegotiationState::Finalized)
    })
    .await;
}

/// `ATPC0202`: EDC completes a transfer as soon as we start it.
async fn edc_transfers_from_us(edc: &Edc) {
    let us = Connector::start(true).await;
    us.graph.put_negotiation(&granted("ATPC0202")).unwrap();
    let plane = DataPlane {
        id: "dp".to_string(),
        endpoint: data_plane().await,
        profiles: vec![FORMAT.to_string()],
    };
    us.graph.put_data_plane(&plane).unwrap();
    let request = json!({
        "providerId": US, "connectorAddress": us.dsp,
        "agreementId": "ATPC0202", "format": FORMAT
    });
    edc.ask(EDC_TRIGGER_PORT, "/tck/transfers/requests", request)
        .await;
    eventually("EDC to complete its transfer", || async {
        let all = us.graph.transfers().unwrap();
        all.into_iter()
            .find(|t| t.value.state == TransferState::Completed)
    })
    .await;
}
