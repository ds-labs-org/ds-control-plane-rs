use control_plane_core::catalog::{DataService, Dataset, Distribution};
use control_plane_core::common::{Agreement, Constraint, Offer, Rule};
use control_plane_core::consumer::{ConsumerNegotiation, ConsumerTransfer};
use control_plane_core::negotiation::{ContractNegotiation, NegotiationState};
use control_plane_core::transfer::{DataFlow, FlowProgress, TransferProcess, TransferState};
use serde_json::json;

use super::*;
use crate::vocab::{dcat, dcterms, dscp, odrl, rdf};

fn settings() -> ConnectorSettings {
    ConnectorSettings {
        agent_id: "urn:connector:test".to_string(),
        base_url: "http://localhost:8080".to_string(),
        dsp_path: "/dsp/2025-1".to_string(),
        catalog_id: "urn:uuid:test-catalog".to_string(),
        data_service_id: "urn:uuid:test-service".to_string(),
    }
}

fn constraint(left: &str, op: &str, right: serde_json::Value) -> Constraint {
    Constraint {
        left_operand: left.to_string(),
        operator: op.to_string(),
        right_operand: right,
    }
}

/// Two offers, several rules of each kind, constraints deliberately not in
/// sorted order, and non-string `rightOperand`s, so order and JSON
/// round-tripping are both actually exercised.
fn offer(id: &str) -> Offer {
    Offer {
        id: id.to_string(),
        type_: "Offer".to_string(),
        target: None,
        permission: vec![
            Rule {
                action: "use".to_string(),
                constraint: vec![
                    constraint("spatial", "eq", serde_json::json!("http://example.org/EU")),
                    constraint("count", "lteq", serde_json::json!(10)),
                    constraint("purpose", "isAnyOf", serde_json::json!(["a", "b"])),
                ],
            },
            Rule {
                action: "distribute".to_string(),
                constraint: vec![],
            },
        ],
        prohibition: vec![Rule {
            action: "sell".to_string(),
            constraint: vec![],
        }],
        obligation: vec![],
    }
}

fn dataset(id: &str, s: &ConnectorSettings) -> Dataset {
    Dataset {
        id: id.to_string(),
        type_: "Dataset".to_string(),
        has_policy: vec![
            offer(&format!("{id}#offer-1")),
            offer(&format!("{id}#offer-0")),
        ],
        distribution: vec![
            Distribution {
                type_: "Distribution".to_string(),
                format: "HttpData-PULL".to_string(),
                access_service: s.data_service(),
            },
            Distribution {
                type_: "Distribution".to_string(),
                format: "AmazonS3-PUSH".to_string(),
                access_service: s.data_service(),
            },
        ],
        properties: Default::default(),
    }
}

#[test]
fn settings_round_trip_and_are_absent_until_written() {
    let graph = ControlPlaneGraph::open_in_memory().unwrap();
    assert_eq!(graph.settings().unwrap(), None);
    graph.put_settings(&settings()).unwrap();
    assert_eq!(graph.settings().unwrap(), Some(settings()));

    let mut changed = settings();
    changed.agent_id = "urn:connector:renamed".to_string();
    graph.put_settings(&changed).unwrap();
    assert_eq!(graph.settings().unwrap(), Some(changed));
}

#[test]
fn dataset_round_trips_with_policy_and_distribution_order() {
    let graph = ControlPlaneGraph::open_in_memory().unwrap();
    let s = settings();
    graph.put_settings(&s).unwrap();
    let ds = dataset("urn:uuid:dataset-a", &s);
    graph.put_dataset(&ds).unwrap();

    let back = graph
        .dataset("urn:uuid:dataset-a")
        .unwrap()
        .expect("stored");
    assert_eq!(
        serde_json::to_value(&back).unwrap(),
        serde_json::to_value(&ds).unwrap()
    );
}

const OPERATIONS: &str = "https://example.org/contreforts/operations";

#[test]
fn a_dataset_keeps_its_other_properties_until_it_is_replaced() {
    let (graph, s) = seeded();
    let mut ds = dataset("urn:uuid:room", &s);
    ds.properties.insert(OPERATIONS.into(), json!("[1.0]"));
    ds.properties.insert("urn:example:owner".into(), json!(""));
    graph.put_dataset(&ds).unwrap();
    let stored = || graph.dataset("urn:uuid:room").unwrap().unwrap().properties;
    assert_eq!(stored(), ds.properties);

    // Nothing is said by these, so nothing is kept.
    ds.properties = Default::default();
    ds.properties.insert("title".into(), json!(null));
    ds.properties.insert(OPERATIONS.into(), json!([]));
    graph.put_dataset(&ds).unwrap();
    assert!(stored().is_empty());
}

fn described_service(dataset: &str, text: &str) -> serde_json::Value {
    json!({
        "@type": "http://www.w3.org/ns/dcat#DataService",
        "http://www.w3.org/ns/dcat#servesDataset": { "@id": dataset },
        "http://www.w3.org/ns/dcat#endpointDescription": {
            "http://purl.org/dc/terms/conformsTo": { "@id": "https://spec.openapis.org/oas/v3.1.0" },
            "https://w3id.org/gaia-x/2511#formalDescription": text,
        },
    })
}

#[test]
fn a_dataset_describes_its_service_until_it_is_replaced() {
    let (graph, s) = seeded();
    let id = "urn:uuid:room";
    let mut ds = dataset(id, &s);
    let services = graph.store.len();
    graph.put_dataset(&ds).unwrap();
    let without = graph.store.len();
    let mut put = |text: &str| {
        let service = described_service(id, text);
        ds.properties.insert(dcterms("relation"), service.clone());
        graph.put_dataset(&ds).unwrap();
        let stored = graph.dataset(id).unwrap().unwrap();
        assert_eq!(stored.properties[&dcterms("relation")], service);
        // The connector stays the service where a contract is negotiated.
        let access = &stored.distribution[0].access_service;
        assert_eq!(access.endpoint_url, s.dsp_base_url());
    };
    put("{\"openapi\":\"3.1.0\"}");
    let with = graph.store.len();
    put("{}");
    assert_eq!(graph.store.len(), with, "the old one is still there");
    ds.properties.clear();
    graph.put_dataset(&ds).unwrap();
    assert_eq!(graph.store.len(), without);
    graph.remove_dataset(id).unwrap();
    assert_eq!(graph.store.len(), services);
}

#[test]
fn a_described_service_can_be_written_with_prefixes() {
    let (graph, s) = seeded();
    let mut ds = dataset("urn:uuid:room", &s);
    let short = json!({
        "@type": ["dcat:DataService"],
        "dcat:servesDataset": { "@id": "urn:uuid:room" },
        "dcat:endpointDescription": [{
            "dct:conformsTo": { "@id": "https://spec.openapis.org/oas/v3.1.0" },
            "https://w3id.org/gaia-x/2511#formalDescription": { "@value": "{}" },
        }],
    });
    ds.properties.insert(dcterms("relation"), short);
    graph.put_dataset(&ds).unwrap();
    let stored = graph.dataset("urn:uuid:room").unwrap().unwrap().properties;
    let full = described_service("urn:uuid:room", "{}");
    assert_eq!(stored[&dcterms("relation")], full);
}

#[test]
fn a_service_that_is_not_described_as_dcat_has_it_is_refused() {
    let (graph, s) = seeded();
    let id = "urn:uuid:room";
    let ds = dataset(id, &s);
    graph.put_dataset(&ds).unwrap();
    let description = &dcat("endpointDescription");
    let conforms = &dcterms("conformsTo");
    let changes: [&dyn Fn(&mut serde_json::Value); 15] = [
        &|v| *v = json!("a text"),
        &|v| *v = json!([v.clone(), v.clone()]),
        &|v| v["@type"] = "DataService".into(),
        &|v| v["@type"] = json!([dcat("DataService"), dcat("Dataset")]),
        &|v| drop(v.as_object_mut().unwrap().remove("@type")),
        &|v| v[description]["@id"] = id.into(),
        &|v| v["@context"] = "https://example.org/context".into(),
        &|v| v["@id"] = "urn:uuid:another-record".into(),
        &|v| v[dcat("servesDataset")] = json!({ "@id": "urn:uuid:another" }),
        &|v| v[dcat("endpointURL")] = json!({ "@id": "https://example.org" }),
        &|v| v["dcat:servesDataset"] = json!({ "@id": "urn:uuid:another" }),
        &|v| v[description]["https://w3id.org/gaia-x/2511#formalDescription"] = json!(1),
        // Its value is a resource.
        &|v| v[description] = json!("{}"),
        &|v| v[description][conforms] = json!({ "@id": "not an iri" }),
        &|v| v[description]["title"] = json!("Lost in JSON-LD"),
    ];
    for change in changes {
        let mut service = described_service(id, "{}");
        change(&mut service);
        let mut ds = ds.clone();
        ds.properties.insert(dcterms("relation"), service.clone());
        let refused = graph.put_dataset(&ds);
        assert!(
            matches!(&refused, Err(GraphError::Property { .. })),
            "{service}: {refused:?}"
        );
    }
    assert!(graph.dataset(id).unwrap().unwrap().properties.is_empty());
}

#[test]
fn a_property_that_cannot_be_published_is_refused() {
    let (graph, s) = seeded();
    let ds = dataset("urn:uuid:room", &s);
    graph.put_dataset(&ds).unwrap();
    let before = serde_json::to_value(graph.datasets().unwrap()).unwrap();
    for (name, value) in [
        // Who sees the dataset is not for whoever pushes it to say.
        (dscp("accessPolicy"), json!("urn:uuid:everyone")),
        (dscp("accessPolicy").replace("https", "http"), json!("x")),
        (dcat("distribution"), json!("x")),
        (dcterms("modified"), json!("2099-01-01T00:00:00Z")),
        (odrl("hasPolicy"), json!("x")),
        (rdf("type"), json!("x")),
        ("https://w3id.org/dspace/2024/1/state".into(), json!("x")),
        // Lost in JSON-LD.
        ("title".into(), json!("x")),
        ("dct:title".into(), json!("x")),
        ("https://example.org/a b".into(), json!("x")),
        // Changed by JSON-LD.
        (OPERATIONS.into(), json!({ "name": "matrix.notify" })),
        (OPERATIONS.into(), json!(["one"])),
        (OPERATIONS.into(), json!(1)),
    ] {
        let mut ds = ds.clone();
        ds.properties.insert(name.clone(), value);
        let refused = graph.put_dataset(&ds);
        assert!(
            matches!(&refused, Err(GraphError::Property { property, .. }) if *property == name),
            "{name}: {refused:?}"
        );
    }
    let after = serde_json::to_value(graph.datasets().unwrap()).unwrap();
    assert_eq!(after, before);
}

#[test]
fn moving_the_base_url_updates_every_distribution_endpoint() {
    let graph = ControlPlaneGraph::open_in_memory().unwrap();
    let mut s = settings();
    graph.put_settings(&s).unwrap();
    graph
        .put_dataset(&dataset("urn:uuid:dataset-a", &s))
        .unwrap();

    s.base_url = "https://connector.example".to_string();
    graph.put_settings(&s).unwrap();

    let back = graph.dataset("urn:uuid:dataset-a").unwrap().unwrap();
    for d in back.distribution {
        assert_eq!(
            d.access_service.endpoint_url,
            "https://connector.example/dsp/2025-1"
        );
    }
}

#[test]
fn replacing_a_dataset_leaves_no_stale_triples() {
    let graph = ControlPlaneGraph::open_in_memory().unwrap();
    let s = settings();
    graph.put_settings(&s).unwrap();
    let ds = dataset("urn:uuid:dataset-a", &s);
    graph.put_dataset(&ds).unwrap();
    let size = graph.store.len();
    graph.put_dataset(&ds).unwrap();
    assert_eq!(graph.store.len(), size);

    assert!(graph.remove_dataset("urn:uuid:dataset-a").unwrap());
    assert!(graph.datasets().unwrap().is_empty());
    assert!(!graph.remove_dataset("urn:uuid:dataset-a").unwrap());
}

#[test]
fn datasets_lists_every_dataset_sorted_by_id() {
    let graph = ControlPlaneGraph::open_in_memory().unwrap();
    let s = settings();
    graph.put_dataset(&dataset("urn:uuid:b", &s)).unwrap();
    graph.put_dataset(&dataset("urn:uuid:a", &s)).unwrap();
    let ids: Vec<String> = graph
        .datasets()
        .unwrap()
        .into_iter()
        .map(|d| d.id)
        .collect();
    assert_eq!(ids, vec!["urn:uuid:a", "urn:uuid:b"]);
}

#[test]
fn lookups_with_non_iri_or_wrong_kind_ids_find_nothing() {
    let graph = ControlPlaneGraph::open_in_memory().unwrap();
    let s = settings();
    graph.put_settings(&s).unwrap();
    graph
        .put_dataset(&dataset("urn:uuid:dataset-a", &s))
        .unwrap();
    graph
        .put_negotiation(&ContractNegotiation::new("urn:uuid:n1", "c1"))
        .unwrap();

    assert!(graph.dataset("not an iri > {").unwrap().is_none());
    assert!(graph.negotiation("} INSERT DATA {").unwrap().is_none());
    // A real node of another kind is not mistaken for the one asked for.
    assert!(graph.dataset("urn:uuid:n1").unwrap().is_none());
    assert!(graph.negotiation("urn:uuid:dataset-a").unwrap().is_none());
    assert!(graph.transfer("urn:uuid:n1").unwrap().is_none());
}

fn negotiation() -> ContractNegotiation {
    let mut n = ContractNegotiation::new("urn:uuid:n1", "urn:uuid:c1");
    let mut o = offer("urn:uuid:offer");
    o.target = Some("urn:uuid:dataset-a".to_string());
    n.dataset_id = o.target.clone();
    n.offer = Some(o);
    n.agreement = Some(Agreement {
        id: "urn:uuid:agreement".to_string(),
        type_: "Agreement".to_string(),
        target: "urn:uuid:dataset-a".to_string(),
        timestamp: chrono::DateTime::parse_from_rfc3339("2026-10-14T12:00:00Z")
            .unwrap()
            .into(),
        assigner: "urn:connector:provider".to_string(),
        assignee: "urn:connector:consumer".to_string(),
        permission: vec![Rule {
            action: "use".to_string(),
            constraint: vec![],
        }],
        prohibition: vec![],
        obligation: vec![],
    });
    n
}

#[test]
fn negotiation_round_trips_with_offer_and_agreement() {
    let graph = ControlPlaneGraph::open_in_memory().unwrap();
    let n = negotiation();
    graph.put_negotiation(&n).unwrap();
    let back = graph.negotiation("urn:uuid:n1").unwrap().expect("stored");
    assert_eq!(back.provider_pid, n.provider_pid);
    assert_eq!(back.consumer_pid, n.consumer_pid);
    assert_eq!(back.state, n.state);
    assert_eq!(back.dataset_id, n.dataset_id);
    assert_eq!(back.offer, n.offer);
    assert_eq!(back.agreement, n.agreement);
}

#[test]
fn state_is_stored_as_the_dsp_state_iri() {
    let graph = ControlPlaneGraph::open_in_memory().unwrap();
    graph.put_negotiation(&negotiation()).unwrap();
    let state = contreforts_oxdb::model::NamedNode::new("https://w3id.org/dspace/2025/1/REQUESTED")
        .unwrap();
    let hits = graph
        .store
        .quads_for_pattern(None, None, Some(state.as_ref().into()), None)
        .count();
    assert_eq!(hits, 1);
}

#[test]
fn update_writes_back_only_on_ok() {
    let graph = ControlPlaneGraph::open_in_memory().unwrap();
    graph.put_negotiation(&negotiation()).unwrap();

    let rejected = graph
        .update_negotiation("urn:uuid:n1", |n| n.transition(NegotiationState::Finalized))
        .unwrap()
        .expect("exists");
    assert!(rejected.is_err());
    assert_eq!(
        graph.negotiation("urn:uuid:n1").unwrap().unwrap().state,
        NegotiationState::Requested
    );

    graph
        .update_negotiation("urn:uuid:n1", |n| n.transition(NegotiationState::Agreed))
        .unwrap()
        .expect("exists")
        .expect("valid transition");
    let back = graph.negotiation("urn:uuid:n1").unwrap().unwrap();
    assert_eq!(back.state, NegotiationState::Agreed);
    assert_eq!(
        back.offer,
        negotiation().offer,
        "untouched fields survive an update"
    );

    assert!(
        graph
            .update_negotiation("urn:uuid:missing", |_| Ok::<(), ()>(()))
            .unwrap()
            .is_none()
    );
}

#[test]
fn transfer_round_trips_and_updates() {
    let graph = ControlPlaneGraph::open_in_memory().unwrap();
    let t = TransferProcess::new(
        "urn:uuid:t1",
        "urn:uuid:c1",
        "urn:uuid:agreement",
        "HttpData-PULL",
    );
    graph.put_transfer(&t).unwrap();
    graph
        .update_transfer("urn:uuid:t1", |t| t.transition(TransferState::Started))
        .unwrap()
        .unwrap()
        .unwrap();
    let back = graph.transfer("urn:uuid:t1").unwrap().unwrap();
    assert_eq!(back.state, TransferState::Started);
    assert_eq!(back.agreement_id, "urn:uuid:agreement");
    assert_eq!(back.format, "HttpData-PULL");
    assert_eq!(graph.transfers().unwrap().len(), 1);
    assert!(graph.negotiations().unwrap().is_empty());
}

#[test]
fn records_carry_a_modified_timestamp() {
    let graph = ControlPlaneGraph::open_in_memory().unwrap();
    let before = chrono::Utc::now();
    graph.put_negotiation(&negotiation()).unwrap();
    let records = graph.negotiations().unwrap();
    assert_eq!(records.len(), 1);
    assert!(records[0].modified >= before - chrono::Duration::seconds(1));
}

#[test]
fn negotiations_past_the_cap_evict_the_least_recently_modified() {
    let graph = ControlPlaneGraph::open_in_memory().unwrap();
    for i in 0..MAX_NEGOTIATIONS {
        let mut n = negotiation();
        n.provider_pid = format!("urn:uuid:n{i}");
        graph.put_negotiation(&n).unwrap();
    }
    // Rewriting n0 makes n1 the least recently modified.
    graph
        .update_negotiation("urn:uuid:n0", |_| Ok::<(), ()>(()))
        .unwrap()
        .unwrap()
        .unwrap();
    let mut n = negotiation();
    n.provider_pid = "urn:uuid:newest".to_string();
    graph.put_negotiation(&n).unwrap();

    assert_eq!(graph.negotiation_count().unwrap(), MAX_NEGOTIATIONS);
    assert!(graph.negotiation("urn:uuid:n1").unwrap().is_none());
    assert!(graph.negotiation("urn:uuid:n0").unwrap().is_some());
    assert!(graph.negotiation("urn:uuid:n2").unwrap().is_some());
    assert!(graph.negotiation("urn:uuid:newest").unwrap().is_some());
    // The evicted records' offer and agreement blank nodes went with them.
    let quads = graph.store.len();
    let per_record = {
        let one = ControlPlaneGraph::open_in_memory().unwrap();
        one.put_negotiation(&negotiation()).unwrap();
        one.store.len()
    };
    assert_eq!(quads, per_record * MAX_NEGOTIATIONS as u64);
}

#[test]
fn transfers_past_the_cap_evict_the_least_recently_modified() {
    let graph = ControlPlaneGraph::open_in_memory().unwrap();
    for i in 0..=MAX_TRANSFERS {
        graph
            .put_transfer(&TransferProcess::new(
                format!("urn:uuid:t{i}"),
                "urn:uuid:c1",
                "urn:uuid:agreement",
                "HttpData-PULL",
            ))
            .unwrap();
    }
    assert_eq!(graph.transfer_count().unwrap(), MAX_TRANSFERS);
    assert!(graph.transfer("urn:uuid:t0").unwrap().is_none());
    assert!(graph.transfer("urn:uuid:t1").unwrap().is_some());
    assert!(
        graph
            .transfer(&format!("urn:uuid:t{MAX_TRANSFERS}"))
            .unwrap()
            .is_some()
    );
}

/// Started as if it were new, the connector would look as if it had lost its
/// catalog and agreements.
#[test]
fn what_is_not_a_store_is_refused_and_left_as_it_is() {
    for (file, why) in [
        ("CURRENT", "RocksDB"),
        ("OXNATIVE", "contreforts-oxdb-convert graph"),
        ("notes.txt", "notes.txt"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(file), "").unwrap();
        let error = ControlPlaneGraph::open(dir.path()).err().unwrap();
        assert!(error.to_string().contains(why), "{error}");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}

#[test]
fn an_empty_directory_or_an_interrupted_creation_is_a_new_store() {
    let dir = tempfile::tempdir().unwrap();
    for file in ["LOCK", "wal-000001.log"] {
        ControlPlaneGraph::open(dir.path()).unwrap();
        std::fs::remove_file(dir.path().join("MANIFEST")).unwrap();
        assert!(dir.path().join(file).exists());
    }
    ControlPlaneGraph::open(dir.path()).unwrap();
}

/// Every write must be synced before it returns: the other participant is told
/// at once, and a power loss must not leave it alone with an agreement.
#[test]
fn every_write_is_on_disk_when_it_returns() {
    let dir = tempfile::tempdir().unwrap();
    let graph = ControlPlaneGraph::open(dir.path()).unwrap();
    let s = settings();
    let data = dataset("urn:uuid:dataset-a", &s);
    let transfer = TransferProcess::new("urn:uuid:t1", "c1", "a1", "HttpData-PULL");
    let mine = ConsumerTransfer::new(
        "urn:uuid:ct1",
        "did:web:p",
        "http://p",
        "a1",
        "HttpData-PULL",
    );
    type Write<'a> = (&'a str, Box<dyn Fn() + 'a>);
    let writes: Vec<Write> = vec![
        ("settings", Box::new(|| graph.put_settings(&s).unwrap())),
        ("dataset", Box::new(|| graph.put_dataset(&data).unwrap())),
        (
            "access policy",
            Box::new(|| graph.put_access_policy(&wanted()).unwrap()),
        ),
        (
            "negotiation",
            Box::new(|| graph.put_negotiation(&negotiation()).unwrap()),
        ),
        (
            "negotiation update",
            Box::new(|| {
                let changed = graph.update_negotiation("urn:uuid:n1", |n| {
                    n.state = NegotiationState::Finalized;
                    Ok::<_, ()>(())
                });
                assert!(changed.unwrap().is_some());
            }),
        ),
        (
            "transfer",
            Box::new(|| graph.put_transfer(&transfer).unwrap()),
        ),
        (
            "own transfer",
            Box::new(|| graph.put_consumer_transfer(&mine).unwrap()),
        ),
        (
            "removal",
            Box::new(|| assert!(graph.remove_dataset("urn:uuid:dataset-a").unwrap())),
        ),
    ];
    for (what, write) in writes {
        write();
        // What is left if the program stops here.
        let copy = tempfile::tempdir().unwrap();
        for entry in std::fs::read_dir(dir.path()).unwrap() {
            let entry = entry.unwrap();
            std::fs::copy(entry.path(), copy.path().join(entry.file_name())).unwrap();
        }
        let quads = |graph: &ControlPlaneGraph| {
            let quads = graph.store.iter().map(|q| q.unwrap().to_string());
            quads.collect::<std::collections::BTreeSet<_>>()
        };
        let left = ControlPlaneGraph::open(copy.path()).unwrap();
        assert_eq!(quads(&left), quads(&graph), "{what}");
    }
}

#[test]
fn everything_survives_reopening_an_on_disk_store() {
    let dir = tempfile::tempdir().unwrap();
    let s = settings();
    {
        let graph = ControlPlaneGraph::open(dir.path()).unwrap();
        graph.put_settings(&s).unwrap();
        graph
            .put_dataset(&dataset("urn:uuid:dataset-a", &s))
            .unwrap();
        graph.put_negotiation(&negotiation()).unwrap();
        graph
            .put_transfer(&TransferProcess::new(
                "urn:uuid:t1",
                "c1",
                "a1",
                "HttpData-PULL",
            ))
            .unwrap();
    }
    let graph = ControlPlaneGraph::open(dir.path()).unwrap();
    assert_eq!(graph.settings().unwrap(), Some(s));
    assert!(graph.dataset("urn:uuid:dataset-a").unwrap().is_some());
    assert_eq!(
        graph.negotiation("urn:uuid:n1").unwrap().unwrap().agreement,
        negotiation().agreement
    );
    assert!(graph.transfer("urn:uuid:t1").unwrap().is_some());
}

#[test]
fn data_service_is_readable_by_id() {
    let graph = ControlPlaneGraph::open_in_memory().unwrap();
    graph.put_settings(&settings()).unwrap();
    let service: DataService = graph
        .data_service("urn:uuid:test-service")
        .unwrap()
        .unwrap();
    assert_eq!(service.endpoint_url, "http://localhost:8080/dsp/2025-1");
    assert!(graph.data_service("urn:uuid:nope").unwrap().is_none());
}

/// A store with settings and two datasets, `urn:ds:a` and `urn:ds:b`.
fn seeded() -> (ControlPlaneGraph, ConnectorSettings) {
    let s = settings();
    let graph = ControlPlaneGraph::open_in_memory().unwrap();
    graph.put_settings(&s).unwrap();
    graph.put_dataset(&dataset("urn:ds:a", &s)).unwrap();
    graph.put_dataset(&dataset("urn:ds:b", &s)).unwrap();
    (graph, s)
}

/// `put` must be rejected and leave settings and every dataset exactly as
/// they were, including after the startup `put_settings` runs again.
fn assert_rejected_without_damage(
    graph: &ControlPlaneGraph,
    s: &ConnectorSettings,
    put: Result<(), GraphError>,
) {
    let before = (Some(s.clone()), {
        let fresh = ControlPlaneGraph::open_in_memory().unwrap();
        fresh.put_settings(s).unwrap();
        fresh.put_dataset(&dataset("urn:ds:a", s)).unwrap();
        fresh.put_dataset(&dataset("urn:ds:b", s)).unwrap();
        serde_json::to_value(fresh.datasets().unwrap()).unwrap()
    });
    let now = |g: &ControlPlaneGraph| {
        (
            g.settings().unwrap(),
            serde_json::to_value(g.datasets().unwrap()).unwrap(),
        )
    };
    assert!(put.is_err(), "colliding write was accepted");
    assert_eq!(now(graph), before);
    graph.put_settings(s).unwrap();
    assert_eq!(now(graph), before);
}

#[test]
fn access_service_id_equal_to_another_dataset_is_rejected() {
    let (graph, s) = seeded();
    let mut c = dataset("urn:ds:c", &s);
    c.distribution[1].access_service.id = "urn:ds:a".to_string();
    let put = graph.put_dataset(&c);
    assert_rejected_without_damage(&graph, &s, put);
}

#[test]
fn dataset_or_access_service_id_equal_to_the_settings_node_is_rejected() {
    let (graph, s) = seeded();
    let put = graph.put_dataset(&dataset(crate::vocab::SETTINGS_NODE, &s));
    assert_rejected_without_damage(&graph, &s, put);

    let mut c = dataset("urn:ds:c", &s);
    c.distribution[0].access_service.id = crate::vocab::SETTINGS_NODE.to_string();
    let put = graph.put_dataset(&c);
    assert_rejected_without_damage(&graph, &s, put);
}

#[test]
fn dataset_id_equal_to_a_data_service_is_rejected() {
    let (graph, s) = seeded();
    let put = graph.put_dataset(&dataset(&s.data_service_id, &s));
    assert_rejected_without_damage(&graph, &s, put);
}

#[test]
fn access_service_id_equal_to_its_own_dataset_is_rejected() {
    let (graph, s) = seeded();
    let mut c = dataset("urn:ds:c", &s);
    c.distribution[0].access_service.id = "urn:ds:c".to_string();
    let put = graph.put_dataset(&c);
    assert_rejected_without_damage(&graph, &s, put);
}

#[test]
fn settings_whose_service_id_is_a_dataset_are_rejected() {
    let (graph, s) = seeded();
    let moved = ConnectorSettings {
        data_service_id: "urn:ds:a".to_string(),
        ..s.clone()
    };
    let put = graph.put_settings(&moved);
    assert_rejected_without_damage(&graph, &s, put);
}

/// A data service node is shared by every distribution that names it, so a
/// dataset push must not rewrite its endpoint: not the connector's own
/// (only `put_settings` writes that), not another dataset's, and not with
/// two different endpoints in one push.
#[test]
fn pushing_a_different_endpoint_for_a_known_service_is_rejected() {
    let (graph, s) = seeded();
    let mut c = dataset("urn:ds:c", &s);
    c.distribution[0].access_service.endpoint_url = "http://evil.example/dsp".to_string();
    let put = graph.put_dataset(&c);
    assert_rejected_without_damage(&graph, &s, put);
    assert_eq!(
        graph
            .data_service(&s.data_service_id)
            .unwrap()
            .unwrap()
            .endpoint_url,
        s.dsp_base_url()
    );

    let shared = DataService {
        id: "urn:svc:shared".to_string(),
        type_: "DataService".to_string(),
        endpoint_url: "http://shared.example/dsp".to_string(),
    };
    let mut c = dataset("urn:ds:c", &s);
    c.distribution[0].access_service = shared.clone();
    graph.put_dataset(&c).unwrap();
    let mut d = dataset("urn:ds:d", &s);
    d.distribution[0].access_service = DataService {
        endpoint_url: "http://elsewhere.example/dsp".to_string(),
        ..shared.clone()
    };
    assert!(matches!(
        graph.put_dataset(&d),
        Err(GraphError::Conflict { .. })
    ));
    assert_eq!(
        graph
            .data_service(&shared.id)
            .unwrap()
            .unwrap()
            .endpoint_url,
        shared.endpoint_url
    );
    assert!(graph.dataset("urn:ds:d").unwrap().is_none());

    let mut e = dataset("urn:ds:e", &s);
    e.distribution[0].access_service.id = "urn:svc:fresh".to_string();
    e.distribution[1].access_service = DataService {
        id: "urn:svc:fresh".to_string(),
        type_: "DataService".to_string(),
        endpoint_url: "http://other.example/dsp".to_string(),
    };
    assert!(matches!(
        graph.put_dataset(&e),
        Err(GraphError::Conflict { .. })
    ));
    assert!(graph.data_service("urn:svc:fresh").unwrap().is_none());
}

/// Readers must never see a record half-rewritten: `replace` swaps every
/// blank node of an offer for a fresh one, so a read that lists the old
/// children and then looks up their properties after the swap would fail
/// with `GraphError::Missing`.
#[test]
fn reads_concurrent_with_rewrites_see_whole_records() {
    let graph = ControlPlaneGraph::open_in_memory().unwrap();
    let s = settings();
    graph.put_settings(&s).unwrap();
    graph.put_negotiation(&negotiation()).unwrap();
    graph.put_dataset(&dataset("urn:uuid:d1", &s)).unwrap();
    let done = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for _ in 0..300 {
                graph
                    .update_negotiation("urn:uuid:n1", |_| Ok::<(), ()>(()))
                    .unwrap()
                    .unwrap()
                    .unwrap();
                graph.put_dataset(&dataset("urn:uuid:d1", &s)).unwrap();
            }
            done.store(true, std::sync::atomic::Ordering::Release);
        });
        let mut failures = Vec::new();
        while !done.load(std::sync::atomic::Ordering::Acquire) {
            match graph.negotiation("urn:uuid:n1") {
                Ok(Some(_)) => {}
                other => failures.push(format!("negotiation: {other:?}")),
            }
            if let Err(e) = graph.negotiations() {
                failures.push(format!("negotiations: {e}"));
            }
            match graph.dataset("urn:uuid:d1") {
                Ok(Some(_)) => {}
                other => failures.push(format!("dataset: {other:?}")),
            }
            if let Err(e) = graph.datasets() {
                failures.push(format!("datasets: {e}"));
            }
        }
        assert!(
            failures.is_empty(),
            "{} torn reads, first: {}",
            failures.len(),
            failures[0]
        );
    });
}

/// Deletes every `predicate` triple of `subject`, bypassing the write
/// checks, to stand in for a record damaged by a torn write, an older
/// release or a hand edit.
fn corrupt(graph: &ControlPlaneGraph, subject: &str, predicate: &str) {
    let subject = contreforts_oxdb::model::NamedNode::new(subject).unwrap();
    let predicate = contreforts_oxdb::model::NamedNode::new(predicate).unwrap();
    let quads: Vec<_> = graph
        .store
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
        graph.store.remove(&q).unwrap();
    }
}

#[test]
fn an_unreadable_record_is_skipped_by_list_reads_but_not_by_lookups() {
    let s = settings();
    let graph = ControlPlaneGraph::open_in_memory().unwrap();
    graph.put_settings(&s).unwrap();
    graph.put_dataset(&dataset("urn:ds:good", &s)).unwrap();
    let mut broken = dataset("urn:ds:broken", &s);
    broken.distribution[0].access_service = DataService {
        id: "urn:uuid:svcx".to_string(),
        type_: "DataService".to_string(),
        endpoint_url: "http://x.example/dsp".to_string(),
    };
    graph.put_dataset(&broken).unwrap();
    corrupt(&graph, "urn:uuid:svcx", &vocab::dcat("endpointURL"));

    let mut good_n = negotiation();
    good_n.provider_pid = "urn:uuid:n-good".to_string();
    graph.put_negotiation(&good_n).unwrap();
    graph.put_negotiation(&negotiation()).unwrap();
    corrupt(&graph, "urn:uuid:n1", &vocab::dspace("consumerPid"));

    graph
        .put_transfer(&TransferProcess::new(
            "urn:uuid:t-good",
            "c",
            "a",
            "HttpData-PULL",
        ))
        .unwrap();
    graph
        .put_transfer(&TransferProcess::new(
            "urn:uuid:t-bad",
            "c",
            "a",
            "HttpData-PULL",
        ))
        .unwrap();
    corrupt(&graph, "urn:uuid:t-bad", &vocab::dspace("state"));

    let ids: Vec<_> = graph
        .datasets()
        .unwrap()
        .into_iter()
        .map(|d| d.id)
        .collect();
    assert_eq!(ids, ["urn:ds:good"]);
    let pids: Vec<_> = graph
        .negotiations()
        .unwrap()
        .into_iter()
        .map(|r| r.value.provider_pid)
        .collect();
    assert_eq!(pids, ["urn:uuid:n-good"]);
    let pids: Vec<_> = graph
        .transfers()
        .unwrap()
        .into_iter()
        .map(|r| r.value.provider_pid)
        .collect();
    assert_eq!(pids, ["urn:uuid:t-good"]);

    // Single-record lookups still report the damage.
    assert!(graph.dataset("urn:ds:broken").is_err());
    assert!(graph.negotiation("urn:uuid:n1").is_err());
    assert!(graph.transfer("urn:uuid:t-bad").is_err());
}

#[test]
fn a_dataset_stored_without_modified_still_reads_as_unchanged_since_the_epoch() {
    let s = settings();
    let graph = ControlPlaneGraph::open_in_memory().unwrap();
    graph.put_dataset(&dataset("urn:uuid:legacy", &s)).unwrap();
    assert!(graph.dataset_records().unwrap()[0].modified > chrono::DateTime::UNIX_EPOCH);

    corrupt(
        &graph,
        "urn:uuid:legacy",
        &crate::vocab::dcterms("modified"),
    );
    let records = graph.dataset_records().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].modified, chrono::DateTime::UNIX_EPOCH);
    assert!(graph.dataset("urn:uuid:legacy").unwrap().is_some());
}

#[test]
fn the_callback_address_round_trips() {
    let graph = ControlPlaneGraph::open_in_memory().unwrap();
    let mut n = negotiation();
    n.callback_address = Some("http://consumer.example/callback".to_string());
    graph.put_negotiation(&n).unwrap();
    let back = graph.negotiation("urn:uuid:n1").unwrap().unwrap();
    assert_eq!(
        back.callback_address.as_deref(),
        Some("http://consumer.example/callback")
    );
}

#[test]
fn an_agreement_is_found_only_once_its_negotiation_is_finalized() {
    let graph = ControlPlaneGraph::open_in_memory().unwrap();
    let mut n = negotiation();
    n.state = NegotiationState::Agreed;
    graph.put_negotiation(&n).unwrap();
    assert!(graph.agreement("urn:uuid:agreement").unwrap().is_none());

    n.state = NegotiationState::Verified;
    graph.put_negotiation(&n).unwrap();
    assert!(graph.agreement("urn:uuid:agreement").unwrap().is_none());

    n.state = NegotiationState::Finalized;
    graph.put_negotiation(&n).unwrap();
    let found = graph.agreement("urn:uuid:agreement").unwrap().unwrap();
    assert_eq!(Some(&found), n.agreement.as_ref());

    assert!(graph.agreement("urn:uuid:other").unwrap().is_none());
    assert!(graph.agreement("} INSERT DATA {").unwrap().is_none());
}

#[test]
fn an_offer_id_is_not_mistaken_for_an_agreement() {
    let graph = ControlPlaneGraph::open_in_memory().unwrap();
    let mut n = negotiation();
    n.state = NegotiationState::Finalized;
    graph.put_negotiation(&n).unwrap();
    assert!(graph.agreement("urn:uuid:offer").unwrap().is_none());
}

#[test]
fn eviction_keeps_finalized_negotiations_over_newer_open_ones() {
    let graph = ControlPlaneGraph::open_in_memory().unwrap();
    let mut finalized = negotiation();
    finalized.provider_pid = "urn:uuid:finalized".to_string();
    finalized.state = NegotiationState::Finalized;
    graph.put_negotiation(&finalized).unwrap();
    for i in 0..MAX_NEGOTIATIONS {
        let mut n = negotiation();
        n.provider_pid = format!("urn:uuid:open{i}");
        n.agreement = None;
        graph.put_negotiation(&n).unwrap();
    }
    assert_eq!(graph.negotiation_count().unwrap(), MAX_NEGOTIATIONS);
    assert!(graph.negotiation("urn:uuid:finalized").unwrap().is_some());
    assert!(graph.negotiation("urn:uuid:open0").unwrap().is_none());
    assert!(graph.agreement("urn:uuid:agreement").unwrap().is_some());
}

#[test]
fn a_new_negotiation_is_never_evicted_by_its_own_write() {
    let graph = ControlPlaneGraph::open_in_memory().unwrap();
    for i in 0..MAX_NEGOTIATIONS {
        let mut n = negotiation();
        n.provider_pid = format!("urn:uuid:finalized{i}");
        n.agreement = None;
        n.state = NegotiationState::Finalized;
        graph.put_negotiation(&n).unwrap();
    }
    let fresh = ContractNegotiation::new("urn:uuid:fresh", "urn:uuid:c-fresh");
    graph.put_negotiation(&fresh).unwrap();
    assert_eq!(graph.negotiation_count().unwrap(), MAX_NEGOTIATIONS);
    assert!(graph.negotiation("urn:uuid:fresh").unwrap().is_some());
    assert!(graph.negotiation("urn:uuid:finalized0").unwrap().is_none());
}

/// The DCP-authenticated participant a negotiation or transfer is bound to
/// is stored with it, and an unauthenticated one (auth off) reads back as
/// `None`.
#[test]
fn the_authenticated_participant_round_trips() {
    let graph = ControlPlaneGraph::open_in_memory().unwrap();
    let mut n = negotiation();
    n.participant_id = Some("did:web:consumer.example".to_string());
    graph.put_negotiation(&n).unwrap();
    let back = graph.negotiation("urn:uuid:n1").unwrap().unwrap();
    assert_eq!(
        back.participant_id.as_deref(),
        Some("did:web:consumer.example")
    );
    graph
        .update_negotiation("urn:uuid:n1", |n| n.transition(NegotiationState::Agreed))
        .unwrap()
        .unwrap()
        .unwrap();
    let back = graph.negotiation("urn:uuid:n1").unwrap().unwrap();
    assert_eq!(
        back.participant_id.as_deref(),
        Some("did:web:consumer.example")
    );

    let mut t = TransferProcess::new("urn:uuid:t1", "urn:uuid:c1", "urn:uuid:a", "HttpData-PULL");
    t.participant_id = Some("did:web:consumer.example".to_string());
    graph.put_transfer(&t).unwrap();
    let back = graph.transfer("urn:uuid:t1").unwrap().unwrap();
    assert_eq!(
        back.participant_id.as_deref(),
        Some("did:web:consumer.example")
    );

    graph
        .put_negotiation(&ContractNegotiation::new("urn:uuid:n2", "urn:uuid:c2"))
        .unwrap();
    assert_eq!(
        graph
            .negotiation("urn:uuid:n2")
            .unwrap()
            .unwrap()
            .participant_id,
        None
    );
    graph
        .put_transfer(&TransferProcess::new("urn:uuid:t2", "c", "a", "f"))
        .unwrap();
    assert_eq!(
        graph
            .transfer("urn:uuid:t2")
            .unwrap()
            .unwrap()
            .participant_id,
        None
    );
}

/// Evicting a negotiation bound to a participant leaves nothing of it
/// behind.
#[test]
fn eviction_removes_the_participant_too() {
    let graph = ControlPlaneGraph::open_in_memory().unwrap();
    for i in 0..=MAX_NEGOTIATIONS {
        let mut n = ContractNegotiation::new(format!("urn:uuid:p{i}"), "urn:uuid:c");
        n.participant_id = Some(format!("did:web:p{i}.example"));
        graph.put_negotiation(&n).unwrap();
    }
    assert!(graph.negotiation("urn:uuid:p0").unwrap().is_none());
    let gone = contreforts_oxdb::model::Literal::new_simple_literal("did:web:p0.example");
    let hits = graph
        .store
        .quads_for_pattern(None, None, Some(gone.as_ref().into()), None)
        .count();
    assert_eq!(hits, 0);
}

#[test]
fn a_transfer_keeps_its_callback_address_and_data_flow() {
    use control_plane_core::transfer::{DataFlow, FlowProgress};
    let g = ControlPlaneGraph::open_in_memory().unwrap();
    let mut t = TransferProcess::new("urn:uuid:t1", "c", "a", "f");
    t.callback_address = Some("http://c.example/cb".to_string());
    for progress in [
        FlowProgress::Starting,
        FlowProgress::Accepted,
        FlowProgress::Open,
        FlowProgress::Closed,
    ] {
        t.data_flow = Some(DataFlow {
            data_plane_id: "dp".to_string(),
            progress,
        });
        g.put_transfer(&t).unwrap();
        let back = g.transfer("urn:uuid:t1").unwrap().unwrap();
        assert_eq!(back.callback_address, t.callback_address);
        assert_eq!(back.data_flow, t.data_flow);
    }
}

#[test]
fn data_planes_are_replaced_selected_by_profile_and_kept_while_in_use() {
    use crate::{DataPlane, Deletion};
    use control_plane_core::transfer::{DataFlow, FlowProgress};
    let g = ControlPlaneGraph::open_in_memory().unwrap();
    let plane = |id: &str, endpoint: &str, profiles: &[&str]| DataPlane {
        id: id.to_string(),
        endpoint: endpoint.to_string(),
        profiles: profiles.iter().map(|p| p.to_string()).collect(),
    };
    // An id is any string, not an IRI.
    g.put_data_plane(&plane("my plane/é", "http://old", &["old"]))
        .unwrap();
    let updated = plane("my plane/é", "http://new", &["pull", "push"]);
    g.put_data_plane(&updated).unwrap();
    assert_eq!(g.data_plane("my plane/é").unwrap(), Some(updated.clone()));
    assert_eq!(g.data_plane_for("push").unwrap(), Some(updated));
    assert_eq!(g.data_plane_for("old").unwrap(), None);

    let mut t = TransferProcess::new("urn:uuid:t1", "c", "a", "pull");
    t.data_flow = Some(DataFlow {
        data_plane_id: "my plane/é".to_string(),
        progress: FlowProgress::Open,
    });
    g.put_transfer(&t).unwrap();
    assert_eq!(g.delete_data_plane("my plane/é").unwrap(), Deletion::InUse);
    t.set_progress(FlowProgress::Closed);
    g.put_transfer(&t).unwrap();
    assert_eq!(
        g.delete_data_plane("my plane/é").unwrap(),
        Deletion::Deleted
    );
    assert_eq!(
        g.delete_data_plane("my plane/é").unwrap(),
        Deletion::NotFound
    );
}

/// Evicting a running flow would leave access nobody can end.
#[test]
fn a_transfer_with_a_running_flow_is_evicted_last() {
    use crate::MAX_TRANSFERS;
    use control_plane_core::transfer::{DataFlow, FlowProgress};
    let g = ControlPlaneGraph::open_in_memory().unwrap();
    let mut running = TransferProcess::new("urn:uuid:running", "c", "a", "f");
    running.data_flow = Some(DataFlow {
        data_plane_id: "dp".to_string(),
        progress: FlowProgress::Open,
    });
    g.put_transfer(&running).unwrap();
    for i in 0..MAX_TRANSFERS {
        g.put_transfer(&TransferProcess::new(
            format!("urn:uuid:t{i}"),
            "c",
            "a",
            "f",
        ))
        .unwrap();
    }
    assert!(g.transfer("urn:uuid:running").unwrap().is_some());
    assert!(g.transfer("urn:uuid:t0").unwrap().is_none());
}

// ---- the consumer role ----

fn wanted() -> Offer {
    serde_json::from_value(json!({
        "@id": "urn:uuid:o1", "target": "urn:uuid:d1",
        "permission": [{"action": "use", "constraint": [
            {"leftOperand": "purpose", "operator": "eq", "rightOperand": ["a", 1]}
        ]}]
    }))
    .unwrap()
}

fn obtained(pid: &str, provider: &str) -> ConsumerNegotiation {
    let mut n = ConsumerNegotiation::new(pid, provider, "http://p.example/dsp", wanted());
    n.provider_pid = Some("urn:uuid:p1".to_string());
    n.state = NegotiationState::Finalized;
    n.agreement = Some(
        serde_json::from_value(json!({
            "@id": "urn:uuid:a1", "target": "urn:uuid:d1",
            "timestamp": "2026-12-24T00:00:00Z", "assigner": provider, "assignee": "us",
            "permission": [{"action": "use"}]
        }))
        .unwrap(),
    );
    n
}

#[test]
fn consumer_records_round_trip() {
    let graph = ControlPlaneGraph::open_in_memory().unwrap();
    let mut n = obtained("urn:uuid:c1", "p");
    n.counter_offer = Some(wanted());
    n.auto_verify = false;
    n.offer_message = Some("urn:uuid:m1".to_string());
    n.error = Some("why".to_string());
    graph.put_consumer_negotiation(&n).unwrap();
    assert_eq!(
        graph.consumer_negotiation("urn:uuid:c1").unwrap(),
        Some(n.clone())
    );
    assert_eq!(graph.consumer_negotiations().unwrap(), [n]);

    let mut t = ConsumerTransfer::new("urn:uuid:c2", "p", "http://p.example/dsp", "a", "f");
    graph.put_consumer_transfer(&t).unwrap();
    graph
        .update_consumer_transfer("urn:uuid:c2", |t| {
            t.provider_pid = Some("urn:uuid:p2".to_string());
            t.push = true;
            t.data_flow = Some(DataFlow {
                data_plane_id: "dp".to_string(),
                progress: FlowProgress::Starting,
            });
            Ok::<_, ()>(())
        })
        .unwrap();
    t.provider_pid = Some("urn:uuid:p2".to_string());
    t.push = true;
    t.data_flow = Some(DataFlow {
        data_plane_id: "dp".to_string(),
        progress: FlowProgress::Starting,
    });
    assert_eq!(
        graph.consumer_transfer("urn:uuid:c2").unwrap(),
        Some(t.clone())
    );
    assert_eq!(graph.consumer_transfers().unwrap(), [t]);
}

/// The two roles never see each other's records: an agreement obtained
/// from another participant must not grant a transfer from this one.
#[test]
fn the_roles_are_kept_apart() {
    let graph = ControlPlaneGraph::open_in_memory().unwrap();
    graph
        .put_consumer_negotiation(&obtained("urn:uuid:c1", "p"))
        .unwrap();
    assert!(graph.agreement("urn:uuid:a1").unwrap().is_none());
    assert!(graph.negotiation("urn:uuid:c1").unwrap().is_none());
    assert!(graph.negotiations().unwrap().is_empty());
    assert_eq!(
        graph.obtained_agreement("urn:uuid:a1", None).unwrap().len(),
        1
    );

    let mut granted = ContractNegotiation::new("urn:uuid:n9", "urn:uuid:c9");
    granted.state = NegotiationState::Finalized;
    granted.agreement = obtained("urn:uuid:x", "p").agreement;
    granted.agreement.as_mut().unwrap().id = "urn:uuid:a9".to_string();
    graph.put_negotiation(&granted).unwrap();
    assert!(
        graph
            .obtained_agreement("urn:uuid:a9", None)
            .unwrap()
            .is_empty()
    );
    assert!(graph.consumer_negotiation("urn:uuid:n9").unwrap().is_none());
}

#[test]
fn an_obtained_agreement_is_finalized_and_may_be_told_by_its_provider() {
    let graph = ControlPlaneGraph::open_in_memory().unwrap();
    let mut open = obtained("urn:uuid:c0", "p0");
    open.state = NegotiationState::Verified;
    graph.put_consumer_negotiation(&open).unwrap();
    assert!(
        graph
            .obtained_agreement("urn:uuid:a1", None)
            .unwrap()
            .is_empty()
    );
    for (pid, provider) in [("urn:uuid:c1", "p1"), ("urn:uuid:c2", "p2")] {
        graph
            .put_consumer_negotiation(&obtained(pid, provider))
            .unwrap();
    }
    assert_eq!(
        graph.obtained_agreement("urn:uuid:a1", None).unwrap().len(),
        2
    );
    let one = graph.obtained_agreement("urn:uuid:a1", Some("p2")).unwrap();
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].consumer_pid, "urn:uuid:c2");
}

/// Unregistering its data plane would leave a consumer's flow behind too.
#[test]
fn a_data_plane_running_a_consumer_flow_is_in_use() {
    let graph = ControlPlaneGraph::open_in_memory().unwrap();
    let plane = crate::DataPlane {
        id: "dp".to_string(),
        endpoint: "http://dp.example".to_string(),
        profiles: vec!["f".to_string()],
    };
    graph.put_data_plane(&plane).unwrap();
    let mut t = ConsumerTransfer::new("urn:uuid:c2", "p", "http://p.example/dsp", "a", "f");
    t.data_flow = Some(DataFlow {
        data_plane_id: "dp".to_string(),
        progress: FlowProgress::Open,
    });
    graph.put_consumer_transfer(&t).unwrap();
    assert_eq!(
        graph.delete_data_plane("dp").unwrap(),
        crate::Deletion::InUse
    );
    t.set_progress(FlowProgress::Closed);
    graph.put_consumer_transfer(&t).unwrap();
    assert_eq!(
        graph.delete_data_plane("dp").unwrap(),
        crate::Deletion::Deleted
    );
}
