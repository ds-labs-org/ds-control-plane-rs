//! Runs the control plane tests of the official Data Plane Signaling TCK
//! (`eclipsedataspacetck/dps-tck-runtime`) against a real instance of this
//! control plane, the way `dsp_tck.rs` does for the DSP TCK: every test must
//! pass.
//!
//! One thing is not as in production: the TCK can't present a bearer token
//! on its callbacks to the control plane, so this test adds the token to
//! them. That the API refuses requests without one is tested in
//! `signaling.rs`. As in `dsp_tck.rs`, an adapter turns the request that
//! starts a consumer's transfer, which no protocol defines, into a call to
//! the management API.

use std::collections::BTreeSet;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use axum::extract::Request;
use axum::http::HeaderValue;
use axum::middleware::{self, Next};
use axum::{Json, Router};
use control_plane_core::common::Agreement;
use control_plane_core::consumer::ConsumerNegotiation;
use control_plane_core::negotiation::{ContractNegotiation, NegotiationState};
use control_plane_graph::{ControlPlaneGraph, DataPlane};
use control_plane_http::config::{Config, ManagementConfig, SignalingConfig};
use futures::FutureExt;
use futures::future::BoxFuture;
use regex::Regex;
use serde_json::{Value, json};
use testcontainers::core::logs::LogFrame;
use testcontainers::core::logs::consumer::LogConsumer;
use testcontainers::core::{ContainerPort, Host, IntoContainerPort, Mount, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{GenericImage, ImageExt};

/// Both also in dps.tck.properties, a static file.
const DSP_PORT: u16 = 28180;
const SIGNALING_PORT: u16 = 28181;
const ADAPTER_PORT: u16 = 28182;

const EXPECTED_PASSES: &[&str] = &[
    "CP_P:01-01",
    "CP_P:01-02",
    "CP_P:02-01",
    "CP_P:02-02",
    "CP_P:03-01",
    "CP_C:01-01",
    "CP_C:01-02",
    "CP_C:01-03",
    "CP_C:02-01",
    "CP_C:02-02",
    "CP_C:03-01",
];

/// A finalized negotiation holding the agreement in dps.tck.properties.
fn tck_negotiation() -> ContractNegotiation {
    let mut n = ContractNegotiation::new("urn:uuid:dps-tck-n", "urn:uuid:dps-tck-cn");
    n.state = NegotiationState::Finalized;
    n.agreement = Some(Agreement {
        id: "urn:uuid:control-plane-rs-dps-tck-agreement".to_string(),
        type_: "Agreement".to_string(),
        target: control_plane_http::state::SEED_DATASET_ID.to_string(),
        timestamp: chrono::Utc::now(),
        assigner: "providerId".to_string(),
        assignee: "consumerId".to_string(),
        permission: vec![control_plane_core::common::Rule {
            action: "use".to_string(),
            constraint: vec![],
        }],
        prohibition: vec![],
        obligation: vec![],
    });
    n
}

/// Requests a transfer as this participant's systems would, under an
/// agreement stored first: the TCK does not negotiate it.
async fn trigger_transfer(
    graph: Arc<ControlPlaneGraph>,
    url: String,
    trigger: Value,
) -> Json<Value> {
    let text = |key: &str| trigger[key].as_str().unwrap().to_string();
    let offer = json!({"@id": "urn:uuid:tck-offer", "target": trigger["datasetId"]});
    let mut n = ConsumerNegotiation::new(
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "providerId",
        text("dspUrl"),
        serde_json::from_value(offer).unwrap(),
    );
    n.provider_pid = Some("urn:uuid:tck-negotiation".to_string());
    n.state = NegotiationState::Finalized;
    n.agreement = tck_negotiation().agreement;
    n.agreement.as_mut().unwrap().id = text("agreementId");
    graph.put_consumer_negotiation(&n).unwrap();
    let request = reqwest::Client::new().post(url).bearer_auth("tck");
    let body = json!({"agreementId": trigger["agreementId"], "format": "HttpData-PULL"});
    let response = request.json(&body).send().await.unwrap();
    assert!(response.status().is_success(), "{}", response.status());
    Json(response.json().await.unwrap())
}

async fn add_token(mut request: Request, next: Next) -> axum::response::Response {
    request
        .headers_mut()
        .insert("authorization", HeaderValue::from_static("Bearer tck"));
    next.run(request).await
}

#[tokio::test]
#[ignore = "needs Docker; run explicitly with `cargo test -p control-plane-http --test dps_tck -- --ignored --nocapture`"]
async fn dps_tck_passes_for_the_control_plane() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .try_init();

    let mut app = control_plane_http::build(Config {
        port: DSP_PORT,
        base_url: format!("http://host.docker.internal:{DSP_PORT}"),
        management: Some(ManagementConfig {
            bind: ([127, 0, 0, 1], 0).into(),
            token: "tck".to_string(),
        }),
        signaling: Some(SignalingConfig {
            bind: ([0, 0, 0, 0], SIGNALING_PORT).into(),
            token: "tck".to_string(),
            dataspace_context: "tck".to_string(),
            insecure_http: true,
        }),
        ..Config::default()
    })
    .await
    .expect("failed to build the control plane app");
    app.graph.put_negotiation(&tck_negotiation()).unwrap();
    // The TCK's data plane does not register itself.
    app.graph
        .put_data_plane(&DataPlane {
            id: "tck".to_string(),
            endpoint: "http://localhost:8083".to_string(),
            profiles: vec!["HttpData-PULL".to_string()],
        })
        .unwrap();
    app.signaling = app
        .signaling
        .map(|(listener, router)| (listener, router.layer(middleware::from_fn(add_token))));
    let management = app.management.as_ref().unwrap().0.local_addr().unwrap();
    let (graph, url) = (
        app.graph.clone(),
        format!("http://{management}/management/v1/transfers"),
    );
    let adapter = Router::new().route(
        "/dataflows/trigger",
        axum::routing::post(move |Json(trigger): Json<Value>| {
            trigger_transfer(graph, url, trigger)
        }),
    );
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", ADAPTER_PORT))
        .await
        .unwrap();
    tokio::spawn(async move { axum::serve(listener, adapter).await });
    tokio::spawn(control_plane_http::serve(app));

    let reporter = TckReporter::default();
    let _tck = GenericImage::new("eclipsedataspacetck/dps-tck-runtime", "1.3.3")
        .with_exposed_port(8083.tcp())
        // Printed at the end of the run, so this is the whole run's timeout.
        .with_wait_for(WaitFor::message_on_stdout("Test run complete"))
        .with_startup_timeout(Duration::from_secs(5 * 60))
        .with_mapped_port(8083, ContainerPort::Tcp(8083))
        .with_mount(Mount::bind_mount(
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/dps.tck.properties"),
            "/etc/tck/config.properties",
        ))
        .with_host("host.docker.internal", Host::HostGateway)
        .with_log_consumer(reporter.clone())
        .start()
        .await
        .expect("failed to start the dps-tck-runtime container");

    let set = |ids: &[&str]| ids.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
    let results = reporter.results.lock().unwrap().clone();
    let actual = |outcome: &str| {
        results
            .iter()
            .filter(|(o, _)| o == outcome)
            .map(|(_, id)| id.clone())
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(actual("FAILED"), set(&[]), "failed tests");
    assert_eq!(actual("SUCCESSFUL"), set(EXPECTED_PASSES), "passed tests");
}

/// Collects the outcome of each test from the TCK's output; its container
/// exits 0 whatever they are.
#[derive(Clone, Default)]
struct TckReporter {
    results: Arc<Mutex<Vec<(String, String)>>>,
}

static RESULT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(SUCCESSFUL|FAILED): (\w+:\d+-\d+)").expect("valid regex"));

impl LogConsumer for TckReporter {
    fn accept<'a>(&'a self, record: &'a LogFrame) -> BoxFuture<'a, ()> {
        let log = String::from_utf8_lossy(record.bytes());
        for caps in RESULT.captures_iter(&log) {
            self.results
                .lock()
                .unwrap()
                .push((caps[1].to_string(), caps[2].to_string()));
        }
        print!("{log}");
        futures::future::ready(()).boxed()
    }
}
