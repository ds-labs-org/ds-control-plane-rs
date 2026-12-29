//! Negotiations, transfers and the catalog survive a restart when
//! `Config::store_path` is set: the whole app is built, driven over its
//! real router, dropped, and built again on the same store directory.

// Asks a provider without DCP, which with the feature shows nothing.
#![cfg(not(feature = "catalog-access-policy"))]

use axum::body::Body;
use axum::http::{Request, StatusCode};
use control_plane_core::common::{Agreement, Rule};
use control_plane_core::negotiation::{ContractNegotiation, NegotiationState};
use control_plane_http::config::Config;
use tower::ServiceExt;

fn config(store: &std::path::Path, base_url: &str) -> Config {
    Config {
        port: 0,
        base_url: base_url.to_string(),
        store_path: Some(store.to_path_buf()),
        ..Config::default()
    }
}

async fn call(
    router: &axum::Router,
    method: &str,
    uri: &str,
    body: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .body(match body {
            Some(b) => Body::from(b.to_string()),
            None => Body::empty(),
        })
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

/// A finalized negotiation holding the agreement `urn:uuid:agreement`.
fn finalized_negotiation() -> ContractNegotiation {
    let mut n = ContractNegotiation::new("urn:uuid:finalized", "urn:uuid:consumer-f");
    n.state = NegotiationState::Finalized;
    n.agreement = Some(Agreement {
        id: "urn:uuid:agreement".to_string(),
        type_: "Agreement".to_string(),
        target: "urn:uuid:control-plane-rs-seed-dataset".to_string(),
        timestamp: chrono::Utc::now(),
        assigner: "urn:connector:ds-control-plane-rs".to_string(),
        assignee: "urn:uuid:consumer-f".to_string(),
        permission: vec![Rule {
            action: "use".to_string(),
            constraint: vec![],
        }],
        prohibition: vec![],
        obligation: vec![],
    });
    n
}

#[tokio::test]
async fn runtime_state_and_catalog_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();

    let (negotiation_pid, transfer_pid) = {
        let app = control_plane_http::build(config(dir.path(), "http://before.example"))
            .await
            .unwrap();
        let (status, ack) = call(
            &app.router,
            "POST",
            "/dsp/2025-1/negotiations/request",
            Some(serde_json::json!({
                "@context": ["https://w3id.org/dspace/2025/1/context.jsonld"],
                "@type": "ContractRequestMessage",
                "consumerPid": "urn:uuid:consumer-n",
                "offer": {
                    "@id": "urn:uuid:control-plane-rs-seed-offer",
                    "@type": "Offer",
                    "target": "urn:uuid:control-plane-rs-seed-dataset",
                    "permission": [{ "action": "use" }],
                },
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let negotiation_pid = ack["providerPid"].as_str().unwrap().to_string();

        let (status, _) = call(
            &app.router,
            "POST",
            &format!("/dsp/2025-1/negotiations/{negotiation_pid}/termination"),
            Some(serde_json::json!({
                "@context": ["https://w3id.org/dspace/2025/1/context.jsonld"],
                "@type": "ContractNegotiationTerminationMessage",
                "providerPid": negotiation_pid,
                "consumerPid": "urn:uuid:consumer-n",
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        // A transfer needs an agreement this connector has finalized.
        app.graph.put_negotiation(&finalized_negotiation()).unwrap();
        let (status, ack) = call(
            &app.router,
            "POST",
            "/dsp/2025-1/transfers/request",
            Some(serde_json::json!({
                "@context": ["https://w3id.org/dspace/2025/1/context.jsonld"],
                "@type": "TransferRequestMessage",
                "consumerPid": "urn:uuid:consumer-t",
                "agreementId": "urn:uuid:agreement",
                "format": "HttpData-PULL",
                "callbackAddress": "http://consumer.example/callback",
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let transfer_pid = ack["providerPid"].as_str().unwrap().to_string();

        let (status, _) = call(
            &app.router,
            "POST",
            &format!("/dsp/2025-1/transfers/{transfer_pid}/start"),
            Some(serde_json::json!({
                "@context": ["https://w3id.org/dspace/2025/1/context.jsonld"],
                "@type": "TransferStartMessage",
                "providerPid": transfer_pid,
                "consumerPid": "urn:uuid:consumer-t",
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        (negotiation_pid, transfer_pid)
        // `app` drops here, releasing the store's lock.
    };

    let app = control_plane_http::build(config(dir.path(), "http://after.example"))
        .await
        .unwrap();

    let (status, ack) = call(
        &app.router,
        "GET",
        &format!("/dsp/2025-1/negotiations/{negotiation_pid}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ack["state"], "TERMINATED");
    assert_eq!(ack["consumerPid"], "urn:uuid:consumer-n");

    let (status, ack) = call(
        &app.router,
        "GET",
        &format!("/dsp/2025-1/transfers/{transfer_pid}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ack["state"], "STARTED");

    // The catalog was seeded once and kept; its endpoint follows the new
    // base URL from the settings written at the second start.
    let (status, catalog) = call(
        &app.router,
        "POST",
        "/dsp/2025-1/catalog/request",
        Some(serde_json::json!({
            "@context": ["https://w3id.org/dspace/2025/1/context.jsonld"],
            "@type": "CatalogRequestMessage",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let datasets = catalog["dataset"].as_array().unwrap();
    assert_eq!(datasets.len(), 1);
    assert_eq!(
        datasets[0]["distribution"][0]["accessService"]["endpointURL"],
        "http://after.example/dsp/2025-1"
    );
}

#[tokio::test]
async fn without_a_store_path_nothing_is_kept() {
    let app = control_plane_http::build(Config {
        port: 0,
        ..Config::default()
    })
    .await
    .unwrap();
    let (status, _) = call(
        &app.router,
        "GET",
        "/dsp/2025-1/catalog/datasets/urn:uuid:control-plane-rs-seed-dataset",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &app.router,
        "GET",
        "/dsp/2025-1/catalog/datasets/urn:uuid:unknown",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// Deletes every `predicate` triple of `subject` straight in the on-disk
/// store, below the graph crate's write checks.
fn corrupt(store: &std::path::Path, subject: &str, predicate: &str) {
    use contreforts_oxdb::model::NamedNode;
    let store = contreforts_oxdb::Store::open(store).unwrap();
    let subject = NamedNode::new(subject).unwrap();
    let predicate = NamedNode::new(predicate).unwrap();
    let quads: Vec<_> = store
        .quads_for_pattern(
            Some(subject.as_ref().into()),
            Some(predicate.as_ref()),
            None,
            None,
        )
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(!quads.is_empty(), "nothing to corrupt");
    for q in quads {
        store.remove(&q).unwrap();
    }
}

#[tokio::test]
async fn one_unreadable_record_neither_stops_startup_nor_hides_the_catalog() {
    use control_plane_core::catalog::{DataService, Dataset, Distribution};
    use control_plane_core::transfer::TransferProcess;
    use control_plane_graph::ControlPlaneGraph;
    use control_plane_graph::vocab::{dcat, dspace};

    let dir = tempfile::tempdir().unwrap();
    drop(
        control_plane_http::build(config(dir.path(), "http://before.example"))
            .await
            .unwrap(),
    );
    {
        let graph = ControlPlaneGraph::open(dir.path()).unwrap();
        graph
            .put_dataset(&Dataset {
                id: "urn:uuid:broken".to_string(),
                type_: "Dataset".to_string(),
                has_policy: vec![],
                distribution: vec![Distribution {
                    type_: "Distribution".to_string(),
                    format: "HttpData-PULL".to_string(),
                    access_service: DataService {
                        id: "urn:uuid:svcx".to_string(),
                        type_: "DataService".to_string(),
                        endpoint_url: "http://x.example/dsp".to_string(),
                    },
                }],
                properties: Default::default(),
            })
            .unwrap();
        graph
            .put_transfer(&TransferProcess::new(
                "urn:uuid:t-bad",
                "c",
                "a",
                "HttpData-PULL",
            ))
            .unwrap();
    }
    corrupt(dir.path(), "urn:uuid:svcx", &dcat("endpointURL"));
    corrupt(dir.path(), "urn:uuid:t-bad", &dspace("state"));

    let app = control_plane_http::build(config(dir.path(), "http://before.example"))
        .await
        .expect("startup must survive one unreadable record");
    let (status, catalog) = call(
        &app.router,
        "POST",
        "/dsp/2025-1/catalog/request",
        Some(serde_json::json!({
            "@context": ["https://w3id.org/dspace/2025/1/context.jsonld"],
            "@type": "CatalogRequestMessage",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let ids: Vec<_> = catalog["dataset"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["@id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["urn:uuid:control-plane-rs-seed-dataset"]);
}

/// A data plane says what it can do in properties of its own.
#[tokio::test]
async fn other_properties_are_published_as_they_were_stored() {
    use control_plane_core::catalog::Dataset;
    use control_plane_graph::ControlPlaneGraph;

    const OPERATIONS: &str = "https://example.org/contreforts/operations";
    const RELATION: &str = "http://purl.org/dc/terms/relation";
    let dir = tempfile::tempdir().unwrap();
    let start = || control_plane_http::build(config(dir.path(), "http://me.example"));
    drop(start().await.unwrap());
    // About 1 MB, with all that a passage through JSON-LD or RDF could change.
    let schema = serde_json::json!({
        "description": "é € 😀 \" \\ \n\t\r \u{1} </script>",
        "maximum": 9_007_199_254_740_993_u64,
        "enum": ["x".repeat(1_000_000)],
    });
    let document = serde_json::json!([{ "name": "matrix.notify", "inputSchema": schema }]);
    let text = document.to_string();
    let id = "urn:uuid:room";
    // The service behind the dataset, as DCAT describes one.
    let service = serde_json::json!({
        "@type": "http://www.w3.org/ns/dcat#DataService",
        "http://www.w3.org/ns/dcat#servesDataset": { "@id": id },
        "http://www.w3.org/ns/dcat#endpointDescription": {
            "http://purl.org/dc/terms/conformsTo": { "@id": "https://spec.openapis.org/oas/v3.1.0" },
            "https://w3id.org/gaia-x/2511#formalDescription": text,
        },
    });
    {
        let graph = ControlPlaneGraph::open(dir.path()).unwrap();
        let mut dataset: Dataset = graph.datasets().unwrap().remove(0);
        dataset.id = id.to_string();
        dataset
            .properties
            .insert(OPERATIONS.into(), text.clone().into());
        dataset.properties.insert(RELATION.into(), service.clone());
        graph.put_dataset(&dataset).unwrap();
    }

    let app = start().await.unwrap();
    let request = serde_json::json!({
        "@context": ["https://w3id.org/dspace/2025/1/context.jsonld"],
        "@type": "CatalogRequestMessage",
    });
    let path = "/dsp/2025-1/catalog/request";
    let (status, catalog) = call(&app.router, "POST", path, Some(request)).await;
    assert_eq!(status, StatusCode::OK);
    let datasets = catalog["dataset"].as_array().unwrap();
    assert_eq!(datasets.len(), 2);
    for dataset in datasets {
        let published = dataset["@id"] == id;
        assert_eq!(dataset[OPERATIONS] == text.as_str(), published);
        assert_eq!(dataset[RELATION] == service, published);
        assert_eq!(
            dataset.as_object().unwrap().len(),
            4 + 2 * usize::from(published)
        );
    }
    let path = format!("/dsp/2025-1/catalog/datasets/{id}");
    let (status, dataset) = call(&app.router, "GET", &path, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(dataset[OPERATIONS] == text.as_str());
    assert!(dataset[RELATION] == service);
    assert!(dataset["@context"].is_array());
}

/// A stand-in Consumer that records the path of every message it receives
/// and answers 200; returns the record and its callback address.
async fn recording_consumer() -> (std::sync::Arc<std::sync::Mutex<Vec<String>>>, String) {
    use axum::extract::{Path, State};
    use std::sync::{Arc, Mutex};
    let received: Arc<Mutex<Vec<String>>> = Arc::default();
    let router = axum::Router::new()
        .route(
            "/callback/negotiations/{pid}/{kind}",
            axum::routing::post(
                |State(r): State<Arc<Mutex<Vec<String>>>>,
                 Path((pid, kind)): Path<(String, String)>| async move {
                    r.lock()
                        .unwrap()
                        .push(format!("/negotiations/{pid}/{kind}"));
                    StatusCode::OK
                },
            ),
        )
        .with_state(received.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (received, format!("http://{addr}/callback"))
}

async fn wait_for_state(router: &axum::Router, provider_pid: &str, state: &str) {
    let mut last = serde_json::Value::Null;
    for _ in 0..100 {
        let (_, ack) = call(
            router,
            "GET",
            &format!("/dsp/2025-1/negotiations/{provider_pid}"),
            None,
        )
        .await;
        if ack["state"] == state {
            return;
        }
        last = ack;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("{provider_pid} never reached {state}; last seen {last}");
}

/// Negotiations a restart (or a crash) caught between two of the
/// Provider's own steps are moved on once the app is built again on the
/// same store: a REQUESTED one is agreed, an AGREED one has its agreement
/// sent again, and a VERIFIED one is finalized.
#[tokio::test]
async fn in_flight_negotiations_are_resumed_after_a_restart() {
    let (received, callback) = recording_consumer().await;
    let dir = tempfile::tempdir().unwrap();
    {
        let app = control_plane_http::build(config(dir.path(), "http://before.example"))
            .await
            .unwrap();
        let offer = control_plane_core::common::Offer {
            id: "urn:uuid:control-plane-rs-seed-offer".to_string(),
            type_: "Offer".to_string(),
            target: Some("urn:uuid:control-plane-rs-seed-dataset".to_string()),
            permission: vec![control_plane_core::common::Rule {
                action: "use".to_string(),
                constraint: vec![],
            }],
            prohibition: vec![],
            obligation: vec![],
        };
        let mut requested = ContractNegotiation::new("urn:uuid:p-req", "urn:uuid:c-req");
        requested.offer = Some(offer);
        requested.callback_address = Some(callback.clone());
        let mut agreed = finalized_negotiation();
        agreed.provider_pid = "urn:uuid:p-agr".to_string();
        agreed.consumer_pid = "urn:uuid:c-agr".to_string();
        agreed.state = NegotiationState::Agreed;
        agreed.agreement.as_mut().unwrap().id = "urn:uuid:agr-agr".to_string();
        agreed.callback_address = Some(callback.clone());
        let mut verified = finalized_negotiation();
        verified.provider_pid = "urn:uuid:p-ver".to_string();
        verified.consumer_pid = "urn:uuid:c-ver".to_string();
        verified.state = NegotiationState::Verified;
        verified.agreement.as_mut().unwrap().id = "urn:uuid:agr-ver".to_string();
        verified.callback_address = Some(callback.clone());
        for n in [&requested, &agreed, &verified] {
            app.graph.put_negotiation(n).unwrap();
        }
    }

    let app = control_plane_http::build(config(dir.path(), "http://after.example"))
        .await
        .unwrap();
    wait_for_state(&app.router, "urn:uuid:p-req", "AGREED").await;
    wait_for_state(&app.router, "urn:uuid:p-agr", "AGREED").await;
    wait_for_state(&app.router, "urn:uuid:p-ver", "FINALIZED").await;
    for _ in 0..100 {
        if received.lock().unwrap().len() >= 3 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let mut paths = received.lock().unwrap().clone();
    paths.sort();
    assert_eq!(
        paths,
        [
            "/negotiations/urn:uuid:c-agr/agreement",
            "/negotiations/urn:uuid:c-req/agreement",
            "/negotiations/urn:uuid:c-ver/events",
        ]
    );
    assert!(app.graph.agreement("urn:uuid:agr-ver").unwrap().is_some());
}

/// Dropping the app releases the store even while an Agreement is still
/// on its way to a Consumer that never answers: the background delivery
/// does not keep the store open, so the app can be built again at once on
/// the same directory.
#[tokio::test]
async fn a_pending_callback_does_not_keep_the_store_locked() {
    // Connections complete in the backlog and are never answered.
    let blackhole = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let callback = format!("http://{}/callback", blackhole.local_addr().unwrap());
    let dir = tempfile::tempdir().unwrap();
    {
        let app = control_plane_http::build(config(dir.path(), "http://before.example"))
            .await
            .unwrap();
        let (status, _) = call(
            &app.router,
            "POST",
            "/dsp/2025-1/negotiations/request",
            Some(serde_json::json!({
                "@context": ["https://w3id.org/dspace/2025/1/context.jsonld"],
                "@type": "ContractRequestMessage",
                "consumerPid": "urn:uuid:consumer-slow",
                "callbackAddress": callback,
                "offer": {
                    "@id": "urn:uuid:control-plane-rs-seed-offer",
                    "@type": "Offer",
                    "target": "urn:uuid:control-plane-rs-seed-dataset",
                    "permission": [{ "action": "use" }],
                },
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        // Let the agreement be stored and its delivery start.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }

    control_plane_http::build(config(dir.path(), "http://after.example"))
        .await
        .expect("the store must be released once the app is dropped");
    drop(blackhole);
}

/// Without the feature the policies would be ignored, and every dataset
/// shown to everyone.
#[tokio::test]
async fn a_store_with_access_policies_needs_the_feature_that_applies_them() {
    use contreforts_oxdb::model::{NamedNode, Quad};
    use control_plane_graph::vocab::{SETTINGS_GRAPH, dscp, rdf};

    let dir = tempfile::tempdir().unwrap();
    let node = |iri: &str| NamedNode::new(iri).unwrap();
    let store = contreforts_oxdb::Store::open(dir.path()).unwrap();
    let policy = Quad::new(
        node("urn:uuid:who"),
        node(&rdf("type")),
        node(&dscp("AccessPolicy")),
        node(SETTINGS_GRAPH),
    );
    store.insert(&policy).unwrap();
    drop(store);

    let started = control_plane_http::build(config(dir.path(), "http://cp.example")).await;
    let error = started.err().expect("it starts").to_string();
    assert!(error.contains("catalog-access-policy"), "{error}");
}
