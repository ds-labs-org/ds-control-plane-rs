//! Which contract requests and transfers the Provider agrees to
//! (`control_plane_http::offers`), over its real routes with DCP off. The
//! conditions about the caller are in `dcp_auth.rs`.

// Asks a provider without DCP, which with the feature shows nothing.
#![cfg(not(feature = "catalog-access-policy"))]

use axum::body::Body;
use axum::http::{Request, StatusCode};
use control_plane_core::common::{Agreement, Offer};
use control_plane_core::negotiation::{ContractNegotiation, NegotiationState};
use control_plane_http::App;
use control_plane_http::config::Config;
use control_plane_http::offers::CheckedLater;
use control_plane_http::state::SEED_DATASET_ID;
use serde_json::{Value, json};
use tower::ServiceExt;

const OFFER: &str = "urn:uuid:offer-1";
const PAST: &str = "2020-01-01T00:00:00Z";
const FUTURE: &str = "2999-01-01T00:00:00Z";

/// A control plane whose dataset has one offer, with the rules of `terms`.
async fn publishing(terms: &Value, checked_later: &str) -> App {
    let config = Config {
        port: 0,
        checked_later: CheckedLater::parse(checked_later).unwrap(),
        ..Config::default()
    };
    let app = control_plane_http::build(config).await.unwrap();
    let mut dataset = app.graph.dataset(SEED_DATASET_ID).unwrap().unwrap();
    let mut offer = terms.clone();
    offer["@id"] = json!(OFFER);
    dataset.has_policy = vec![serde_json::from_value::<Offer>(offer).unwrap()];
    app.graph.put_dataset(&dataset).unwrap();
    app
}

async fn post(app: &App, path: &str, body: Value) -> (StatusCode, Value) {
    let request = Request::post(format!("/dsp/2025-1{path}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX);
    (
        status,
        serde_json::from_slice(&bytes.await.unwrap()).unwrap(),
    )
}

/// Asks for `offer` of `dataset` with the rules of `terms`.
async fn ask(app: &App, dataset: &str, offer: &str, terms: &Value) -> (StatusCode, Value) {
    let mut sent = terms.clone();
    sent["@id"] = json!(offer);
    sent["@type"] = json!("Offer");
    sent["target"] = json!(dataset);
    let request = json!({
        "@context": ["https://w3id.org/dspace/2025/1/context.jsonld"],
        "@type": "ContractRequestMessage",
        "consumerPid": "urn:uuid:c1",
        "offer": sent,
    });
    post(app, "/negotiations/request", request).await
}

fn use_until(date: &str) -> Value {
    json!({"permission": [{"action": "use", "constraint": [
        {"leftOperand": "dateTime", "operator": "lt", "rightOperand": date}
    ]}]})
}

fn use_for(purpose: &str) -> Value {
    json!({"permission": [{"action": "use", "constraint": [
        {"leftOperand": "purpose", "operator": "eq", "rightOperand": purpose}
    ]}]})
}

fn stored(app: &App) -> usize {
    app.graph.negotiations().unwrap().len()
}

#[tokio::test]
async fn only_what_is_published_can_be_negotiated() {
    let terms = use_until(FUTURE);
    let app = publishing(&terms, "").await;
    let free = json!({"permission": [{"action": "use"}]});

    let (status, error) = ask(&app, "urn:uuid:nothing", OFFER, &terms).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{error}");
    for (offer, terms) in [("urn:uuid:other", &terms), (OFFER, &free)] {
        let (status, error) = ask(&app, SEED_DATASET_ID, offer, terms).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(error["@type"], "ContractNegotiationError");
        let reason = "the dataset has no such offer with these terms";
        assert!(error.to_string().contains(reason), "{error}");
    }
    assert_eq!(stored(&app), 0);

    let (status, ack) = ask(&app, SEED_DATASET_ID, OFFER, &terms).await;
    assert_eq!(status, StatusCode::CREATED, "{ack}");
    assert_eq!(stored(&app), 1);
}

#[tokio::test]
async fn an_offer_whose_condition_is_not_met_is_refused() {
    let terms = use_until(PAST);
    let app = publishing(&terms, "").await;
    let (status, error) = ask(&app, SEED_DATASET_ID, OFFER, &terms).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let reason = "the conditions are not met";
    assert!(error.to_string().contains(reason), "{error}");
    assert_eq!(stored(&app), 0);
}

#[tokio::test]
async fn a_condition_this_provider_cannot_check_needs_the_operator_to_say_so() {
    let terms = use_for("research");
    let app = publishing(&terms, "").await;
    let (status, error) = ask(&app, SEED_DATASET_ID, OFFER, &terms).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(error.to_string().contains("purpose"), "{error}");

    let app = publishing(&terms, "purpose").await;
    let (status, ack) = ask(&app, SEED_DATASET_ID, OFFER, &terms).await;
    assert_eq!(status, StatusCode::CREATED, "{ack}");
    // What the agreement will be made of still has the condition.
    let offer = app.graph.negotiations().unwrap().remove(0).value.offer;
    let kept = &offer.unwrap().permission[0].constraint[0];
    assert_eq!(kept.left_operand, "purpose");
}

/// An agreement made while its conditions were met gives nothing once they
/// aren't.
#[tokio::test]
async fn a_transfer_needs_the_conditions_of_its_agreement_met() {
    let app = publishing(&use_until(FUTURE), "").await;
    let transfer = |terms: Value| {
        let app = &app;
        async move {
            let agreement = Agreement {
                id: "urn:uuid:agreement".to_string(),
                type_: "Agreement".to_string(),
                target: SEED_DATASET_ID.to_string(),
                timestamp: chrono::Utc::now(),
                assigner: "urn:connector:ds-control-plane-rs".to_string(),
                assignee: "urn:uuid:c1".to_string(),
                permission: serde_json::from_value(terms["permission"].clone()).unwrap(),
                prohibition: vec![],
                obligation: vec![],
            };
            let mut negotiation = ContractNegotiation::new("urn:uuid:p1", "urn:uuid:c1");
            negotiation.state = NegotiationState::Finalized;
            negotiation.agreement = Some(agreement);
            app.graph.put_negotiation(&negotiation).unwrap();
            let request = json!({
                "@context": ["https://w3id.org/dspace/2025/1/context.jsonld"],
                "@type": "TransferRequestMessage",
                "consumerPid": "urn:uuid:t1",
                "agreementId": "urn:uuid:agreement",
                "format": "HttpData-PULL",
                "callbackAddress": "http://consumer.example/callback",
            });
            post(app, "/transfers/request", request).await
        }
    };
    let (status, error) = transfer(use_until(PAST)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{error}");
    assert_eq!(error["@type"], "TransferError");
    let (status, error) = transfer(use_for("research")).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{error}");
    assert!(app.graph.transfers().unwrap().is_empty());
    let (status, ack) = transfer(use_until(FUTURE)).await;
    assert_eq!(status, StatusCode::CREATED, "{ack}");
}

/// This Provider makes no counter-offers, so the `OFFERED` state is set here.
#[tokio::test]
async fn a_counter_request_is_held_to_the_same() {
    let terms = use_until(FUTURE);
    let app = publishing(&terms, "").await;
    let mut negotiation = ContractNegotiation::new("urn:uuid:p1", "urn:uuid:c1");
    negotiation.state = NegotiationState::Offered;
    negotiation.dataset_id = Some(SEED_DATASET_ID.to_string());
    app.graph.put_negotiation(&negotiation).unwrap();
    let counter = |mut offer: Value| {
        offer["@id"] = json!(OFFER);
        offer["@type"] = json!("Offer");
        json!({
            "@context": ["https://w3id.org/dspace/2025/1/context.jsonld"],
            "@type": "ContractRequestMessage",
            "providerPid": "urn:uuid:p1",
            "consumerPid": "urn:uuid:c1",
            "offer": offer,
        })
    };
    let state = || app.graph.negotiation("urn:uuid:p1").unwrap().unwrap().state;
    let request = |offer| {
        let path = "/negotiations/urn:uuid:p1/request";
        let request = Request::post(format!("/dsp/2025-1{path}"))
            .header("content-type", "application/json")
            .body(Body::from(counter(offer).to_string()))
            .unwrap();
        app.router.clone().oneshot(request)
    };
    let free = json!({"permission": [{"action": "use"}]});
    let refused = request(free).await.unwrap().status();
    assert_eq!(refused, StatusCode::BAD_REQUEST);
    assert_eq!(state(), NegotiationState::Offered);
    assert_eq!(request(terms).await.unwrap().status(), StatusCode::OK);
    assert_eq!(state(), NegotiationState::Requested);
}
