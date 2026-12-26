//! Runs the official Eclipse Dataspace TCK's DSP conformance suite (the
//! `eclipsedataspacetck/dsp-tck-runtime` container) against a real,
//! fully-booted instance of this control plane (`control_plane_http::build`)
//! — not a mock, and not a reimplementation of the TCK's own assertions.
//!
//! ## Scope: what this actually proves, and what it doesn't
//!
//! In the Consumer role every test passes. The TCK starts those with a
//! request to a URL of the tested connector, which is not part of the
//! protocol; [`consumer_adapter`] stands behind it and plays this
//! participant's own systems, through the real management API.
//!
//! In the Provider role this control plane agrees to the offers it publishes
//! (`dsp.tck.properties` has the TCK ask for one) and finalizes once
//! verified, but never counter-offers and never starts a transfer without a data plane (see
//! `../../../ARCHITECTURE.md`, "Scope"). So this test asserts the
//! *exact* set of TCK test ids already known to fail for documented,
//! out-of-scope or not-yet-implemented reasons ([`EXPECTED_FAILURES`]):
//!
//! - a regression on any test not in that set also fails this test;
//! - the TCK unexpectedly reporting *fewer* failures than
//!   [`EXPECTED_FAILURES`] also fails this test — a sign the list (and
//!   `../../../ARCHITECTURE.md`'s scope claims) have gone stale, not a
//!   reason to celebrate a silent pass;
//! - an entirely new/different failure fails this test the same way a
//!   missing expected failure does — the assertion is an exact-set
//!   comparison, not a subset check.
//!
//! ## Running this
//!
//! Requires Docker (pulls and runs
//! `eclipsedataspacetck/dsp-tck-runtime:1.0.3`). Not run by plain
//! `cargo test` or the "quality" CI job — `#[ignore]`d so neither needs
//! Docker:
//!
//! ```sh
//! cargo test -p control-plane-http --test dsp_tck -- --ignored --nocapture
//! ```
//!
//! Verified genuinely green against a real, locally running
//! `dsp-tck-runtime:1.0.3` container (not written blind) — see
//! `../../../ARCHITECTURE.md`, "TCK conformance snapshot" for the exact run
//! this was checked against.

// Asks a provider without DCP, which with the feature shows nothing.
#![cfg(not(feature = "catalog-access-policy"))]

use std::collections::BTreeSet;
use std::path::{self, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::routing::post;
use axum::{Json, Router};
use control_plane_core::common::Agreement;
use control_plane_core::consumer::ConsumerNegotiation;
use control_plane_core::negotiation::{ContractNegotiation, NegotiationState};
use control_plane_graph::ControlPlaneGraph;
use control_plane_http::config::{Config, ManagementConfig};
use futures::FutureExt;
use futures::future::BoxFuture;
use regex::Regex;
use serde_json::{Value, json};
use testcontainers::core::logs::LogFrame;
use testcontainers::core::logs::consumer::LogConsumer;
use testcontainers::core::{ContainerPort, Host, IntoContainerPort, Mount, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{GenericImage, ImageExt};

/// Fixed (not OS-assigned) port: `dsp.tck.properties`'
/// `dataspacetck.dsp.connector.http.url`/`.http.base.url` are baked into a
/// static file bind-mounted into the TCK container, so it can't learn a
/// port picked at runtime. Distinct from this project's own documented
/// default (8080, see `../../../README.md`) so this test can't collide
/// with a `cargo run` left running on the same machine.
const SERVER_PORT: u16 = 28080;

/// Where [`consumer_adapter`] listens; also in `dsp.tck.properties`.
const ADAPTER_PORT: u16 = 28082;

const MANAGEMENT_TOKEN: &str = "tck";

/// The exact TCK test ids (`ClassTagPrefix:NN-NN`, as printed by the TCK
/// runtime's own reporting) expected to fail against this control plane, and
/// why. See this file's module doc comment for what asserting an exact set
/// (rather than "no failures") buys.
const EXPECTED_FAILURES: &[&str] = &[
    // Contract negotiation, provider role (`CN`): this provider agrees to
    // the offer it publishes and finalizes once the consumer verifies (see
    // ../../../ARCHITECTURE.md, "Negotiation progression"), so the
    // scenarios built on that path pass (`CN:01-04`, `CN:02-02`,
    // `CN:02-03`, `CN:03-01`). `CN:02-01` passes too, though not by
    // policy: the TCK consumer refuses the Agreement (404), so after its
    // retries the provider terminates and sends a
    // `ContractNegotiationTerminationMessage`, which is what the scenario
    // expects. These remaining ones need the provider to send a
    // counter-offer first, or to terminate on its own a negotiation about
    // that offer, which this one never does.
    "CN:01-01", "CN:01-02", "CN:01-03", "CN:02-04", "CN:02-05", "CN:02-06", "CN:02-07", "CN:03-02",
    "CN:03-03", "CN:03-04",
    // Transfer process, provider role (`TP`): these scenarios need the
    // provider to push a `TransferStartMessage` with no data plane to run
    // the flow (signaling is off here), which it never does (see
    // ../../../ARCHITECTURE.md).
    "TP:01-01", "TP:01-02", "TP:01-03", "TP:01-04", "TP:01-05", "TP:02-01", "TP:02-02", "TP:02-03",
    "TP:03-03", "TP:03-04", "TP:03-05", "TP:03-06",
];

/// Must match every `TP_NN_NN_AGREEMENTID` in dsp.tck.properties.
const TCK_AGREEMENT_ID: &str = "urn:uuid:control-plane-rs-tck-agreement";

/// A finalized negotiation holding [`TCK_AGREEMENT_ID`].
fn tck_agreement_negotiation() -> ContractNegotiation {
    let mut n = ContractNegotiation::new(
        "urn:uuid:control-plane-rs-tck-negotiation",
        "urn:uuid:control-plane-rs-tck-consumer",
    );
    n.state = NegotiationState::Finalized;
    n.agreement = Some(Agreement {
        id: TCK_AGREEMENT_ID.to_string(),
        type_: "Agreement".to_string(),
        target: control_plane_http::state::SEED_DATASET_ID.to_string(),
        timestamp: chrono::Utc::now(),
        assigner: "urn:connector:ds-control-plane-rs".to_string(),
        assignee: "urn:uuid:control-plane-rs-tck-consumer".to_string(),
        permission: vec![control_plane_core::common::Rule {
            action: "use".to_string(),
            constraint: vec![],
        }],
        prohibition: vec![],
        obligation: vec![],
    });
    n
}

fn properties_path() -> PathBuf {
    PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/dsp.tck.properties"
    ))
}

#[tokio::test]
#[ignore = "needs Docker; run explicitly with `cargo test -p control-plane-http --test dsp_tck -- --ignored --nocapture`"]
async fn dsp_tck_matches_the_documented_scope() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .try_init();

    let config = Config {
        port: SERVER_PORT,
        agent_id: "urn:connector:ds-control-plane-rs".to_string(),
        base_url: format!("http://host.docker.internal:{SERVER_PORT}"),
        dsp_path: "/dsp/2025-1".to_string(),
        store_path: None,
        config_store_path: None,
        // The TCK cannot mint DCP tokens: it runs with authentication off.
        dcp: None,
        signaling: None,
        management: Some(ManagementConfig {
            bind: ([127, 0, 0, 1], 0).into(),
            token: MANAGEMENT_TOKEN.to_string(),
        }),
        ..Config::default()
    };

    let app = control_plane_http::build(config)
        .await
        .expect("failed to build the control plane app");
    // The `TP` tests open transfers under `TP_NN_NN_AGREEMENTID` from
    // dsp.tck.properties, and a transfer needs an agreement this connector
    // has finalized, so one is stored before the run.
    app.graph
        .put_negotiation(&tck_agreement_negotiation())
        .expect("failed to store the TCK agreement");
    let management = app.management.as_ref().unwrap().0.local_addr().unwrap();
    let adapter = Adapter {
        management: format!("http://{management}/management/v1"),
        graph: app.graph.clone(),
        http: reqwest::Client::new(),
    };
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", ADAPTER_PORT))
        .await
        .unwrap();
    tokio::spawn(async move { axum::serve(listener, consumer_adapter(adapter)).await });
    tokio::spawn(async move {
        let _ = control_plane_http::serve(app).await;
    });
    wait_for_port(SERVER_PORT).await;

    let reporter = TckReporter::default();
    let properties_path = properties_path();
    let properties_path = path::absolute(&properties_path)
        .expect("dsp.tck.properties path resolves to an absolute path");

    let _tck = GenericImage::new("eclipsedataspacetck/dsp-tck-runtime", "1.0.3")
        .with_exposed_port(8083.tcp())
        .with_wait_for(WaitFor::message_on_stdout("Test run complete"))
        .with_mapped_port(8083, ContainerPort::Tcp(8083))
        // `testcontainers`' default startup timeout (60s) is far shorter
        // than a full TCK run against this bootstrap's scope (the whole
        // `dsp.verification` package, ~65 tests) takes end to end — and
        // the "ready" condition above (`WaitFor::message_on_stdout`) is
        // itself the run's own completion message, not an early "server is
        // up" signal. Without raising this, `.start()` fails with
        // `WaitContainerError::StartupTimeout` long before the TCK is done.
        .with_startup_timeout(Duration::from_secs(15 * 60))
        .with_mount(Mount::bind_mount(
            properties_path
                .to_str()
                .expect("dsp.tck.properties path is valid UTF-8"),
            "/etc/tck/config.properties",
        ))
        // The TCK container calls back into this host's own control plane
        // (`dataspacetck.dsp.connector.http.url` in dsp.tck.properties)
        // over this address, since the control plane runs on the host, not
        // in a container of its own.
        .with_host("host.docker.internal", Host::HostGateway)
        .with_log_consumer(reporter.clone())
        .start()
        .await
        .expect("failed to start the dsp-tck-runtime container");

    let actual: BTreeSet<String> = reporter.failures().into_iter().collect();
    let expected: BTreeSet<String> = EXPECTED_FAILURES.iter().map(|s| s.to_string()).collect();

    assert_eq!(
        actual, expected,
        "TCK failure set no longer matches EXPECTED_FAILURES. Either a real \
         regression, or this control plane now covers more than EXPECTED_FAILURES \
         documents (some entries no longer fail). Update EXPECTED_FAILURES and \
         ../../../ARCHITECTURE.md together with whichever is true — never just \
         to make this test pass again. Actual failures reported by the TCK this \
         run: {actual:?}"
    );
}

/// Plays the systems of this participant that use the connector as a
/// consumer: takes the TCK's triggers and drives the management API.
#[derive(Clone)]
struct Adapter {
    management: String,
    graph: Arc<ControlPlaneGraph>,
    http: reqwest::Client,
}

fn consumer_adapter(adapter: Adapter) -> Router {
    Router::new()
        .route("/negotiate", post(negotiate))
        .route("/transfer", post(transfer))
        .with_state(adapter)
}

/// Long enough for the TCK to be waiting for the message that follows.
const PAUSE: Duration = Duration::from_millis(700);

impl Adapter {
    async fn ask(&self, path: &str, body: Value) -> Value {
        let url = format!("{}{path}", self.management);
        let request = self.http.post(url).bearer_auth(MANAGEMENT_TOKEN);
        let response = request.json(&body).send().await.unwrap();
        let status = response.status();
        let answer: Value = response.json().await.unwrap();
        assert!(status.is_success(), "{path}: {status} {answer}");
        answer
    }

    /// Waits until the process at `path` is in `state` and the provider has
    /// answered.
    async fn wait(&self, path: &str, state: &str) {
        for _ in 0..400 {
            let url = format!("{}{path}", self.management);
            let request = self.http.get(url).bearer_auth(MANAGEMENT_TOKEN);
            let now: Value = request.send().await.unwrap().json().await.unwrap();
            if now["state"] == state && now["providerPid"].is_string() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("{path} never became {state}");
    }

    /// Each step: the state to wait for, then the command to give.
    fn follow(self, path: String, steps: &'static [(&'static str, &'static str)], offer: Value) {
        tokio::spawn(async move {
            for (state, command) in steps {
                self.wait(&path, state).await;
                if matches!(*state, "REQUESTED" | "SUSPENDED") {
                    tokio::time::sleep(PAUSE).await;
                }
                self.ask(&format!("{path}/{command}"), json!({"offer": offer}))
                    .await;
            }
        });
    }
}

/// The dataset ids (dsp.tck.properties) name the test, and so what this
/// consumer decides in it.
async fn negotiate(State(adapter): State<Adapter>, Json(trigger): Json<Value>) {
    let dataset = trigger["datasetId"].as_str().unwrap();
    let steps: &[_] = match dataset {
        "CN_C:01-01" | "CN_C:02-05" | "CN_C:03-04" | "CN_C:03-05" | "CN_C:03-06" => {
            &[("OFFERED", "accept")]
        }
        "CN_C:01-02" => &[("OFFERED", "request")],
        "CN_C:01-03" => &[("OFFERED", "terminate")],
        "CN_C:02-02" => &[("REQUESTED", "terminate")],
        "CN_C:02-03" => &[("AGREED", "terminate")],
        _ => &[],
    };
    let offer = json!({
        "@id": trigger["offerId"],
        "@type": "Offer",
        "target": dataset,
        "permission": [{"action": "use"}],
    });
    let request = json!({
        "providerId": trigger["providerId"],
        "providerAddress": trigger["connectorAddress"],
        "offer": offer,
        "autoVerify": !matches!(dataset, "CN_C:02-03" | "CN_C:03-06"),
    });
    let started = adapter.ask("/negotiations", request).await;
    let path = format!("/negotiations/{}", started["id"].as_str().unwrap());
    adapter.follow(path, steps, offer);
}

/// As [`negotiate`], by agreement id. The TCK has not negotiated the
/// agreement, so it is stored first.
async fn transfer(State(adapter): State<Adapter>, Json(trigger): Json<Value>) {
    let text = |key: &str| trigger[key].as_str().unwrap().to_string();
    let id = text("agreementId");
    let offer = json!({"@id": "urn:uuid:tck-offer", "target": "urn:uuid:tck-dataset"});
    let mut n = ConsumerNegotiation::new(
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        text("providerId"),
        text("connectorAddress"),
        serde_json::from_value(offer).unwrap(),
    );
    n.provider_pid = Some("urn:uuid:tck-negotiation".to_string());
    n.state = NegotiationState::Finalized;
    n.agreement = tck_agreement_negotiation().agreement;
    n.agreement.as_mut().unwrap().id = id.clone();
    adapter.graph.put_consumer_negotiation(&n).unwrap();
    let steps: &[_] = match id.as_str() {
        "TP_C:02-01" => &[("STARTED", "terminate")],
        "TP_C:02-02" => &[("STARTED", "complete")],
        "TP_C:02-03" => &[("STARTED", "suspend"), ("SUSPENDED", "terminate")],
        "TP_C:02-05" => &[("REQUESTED", "terminate")],
        _ => &[],
    };
    let request = json!({"agreementId": id, "format": trigger["format"]});
    let started = adapter.ask("/transfers", request).await;
    let path = format!("/transfers/{}", started["id"].as_str().unwrap());
    adapter.follow(path, steps, Value::Null);
}

/// Polls the server's own port until it accepts a TCP connection, so the
/// TCK container is never started against a server that hasn't finished
/// binding yet.
async fn wait_for_port(port: u16) {
    let addr = format!("127.0.0.1:{port}");
    for _ in 0..200 {
        if tokio::net::TcpStream::connect(&addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("control plane on {addr} never came up");
}

/// Collects `FAILED: <TestId>` lines from the TCK container's own stdout.
/// The container process itself always exits 0 regardless of test
/// outcome — watching its logs is the only way to learn which tests
/// actually failed (same approach `ds-sql-dps-rs`'s `dps_tck.rs` uses for
/// the sibling Data Plane Signaling TCK).
#[derive(Clone, Default)]
struct TckReporter {
    failures: Arc<Mutex<Vec<String>>>,
}

static FAIL_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"FAILED: ([\w.]+:\d+-\d+)").expect("valid regex"));

impl LogConsumer for TckReporter {
    fn accept<'a>(&'a self, record: &'a LogFrame) -> BoxFuture<'a, ()> {
        let log = String::from_utf8_lossy(record.bytes());
        if let Some(caps) = FAIL_REGEX.captures(&log) {
            self.failures
                .lock()
                .expect("failures lock poisoned")
                .push(caps[1].to_string());
        }
        print!("{log}");
        futures::future::ready(()).boxed()
    }
}

impl TckReporter {
    fn failures(&self) -> Vec<String> {
        self.failures
            .lock()
            .expect("failures lock poisoned")
            .clone()
    }
}
