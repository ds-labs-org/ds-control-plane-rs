//! Who sees a dataset (feature `catalog-access-policy`): the catalog shows a
//! caller the datasets whose access policy admits it, and nothing tells it
//! that there are others.

use super::*;

pub const ORDERS: &str = "urn:uuid:orders";
const POLICY: &str = "urn:uuid:who-sees-orders";

/// A control plane with the dataset [`ORDERS`], without an access policy.
async fn with_orders(trusted: &[&Issuer]) -> ControlPlane {
    with_orders_and(trusted, |_| {}).await
}

pub async fn with_orders_and(trusted: &[&Issuer], tweak: impl FnOnce(&mut Config)) -> ControlPlane {
    let cp = ControlPlane::start_with(trusted, |config| {
        tweak(config);
        config.management = Some(ManagementConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            token: MANAGEMENT_TOKEN.to_string(),
        });
    })
    .await;
    cp.graph.put_dataset(&orders(&cp)).unwrap();
    cp
}

fn orders(cp: &ControlPlane) -> control_plane_core::catalog::Dataset {
    let service = cp.graph.settings().unwrap().unwrap().data_service();
    let mut dataset = control_plane_http::state::seed_dataset(service);
    dataset.id = ORDERS.to_string();
    dataset
}

pub fn show_seed_dataset(graph: &control_plane_graph::ControlPlaneGraph) {
    let mut everyone = allow_if(json!([]));
    everyone["@id"] = json!("urn:uuid:everyone");
    graph
        .put_access_policy(&serde_json::from_value(everyone).unwrap())
        .unwrap();
    let seed = control_plane_http::state::SEED_DATASET_ID;
    let linked = graph.set_dataset_access_policy(seed, Some("urn:uuid:everyone"));
    assert!(linked.unwrap());
}

/// The policy that lets a caller see a dataset if it meets `constraint`.
pub fn allow_if(constraint: Value) -> Value {
    let mut policy = json!({"@type": "Set", "permission": [{"action": "access"}]});
    // An empty list is refused.
    if constraint != json!([]) {
        policy["permission"][0]["constraint"] = constraint;
    }
    policy
}

pub fn test(operand: &str, operator: &str, right: impl Into<Value>) -> Value {
    json!({"leftOperand": operand, "operator": operator, "rightOperand": right.into()})
}

async fn write_policy(cp: &ControlPlane, policy: Value) -> (u16, Value) {
    manage(cp, "PUT", &format!("/access-policies/{POLICY}"), policy).await
}

pub async fn protect(cp: &ControlPlane, policy: Value) {
    let (status, body) = write_policy(cp, policy).await;
    assert_eq!(status, 200, "{body}");
    let link = format!("/datasets/{ORDERS}/access-policy");
    let (status, body) = manage(cp, "PUT", &link, json!({"policyId": POLICY})).await;
    assert_eq!(status, 200, "{body}");
}

/// Whether `caller` sees [`ORDERS`], which the catalog, the request by id and
/// the negotiation must agree on.
pub async fn sees(cp: &ControlPlane, caller: &Consumer) -> bool {
    let (status, catalog) = cp
        .dsp(caller, "POST", "/catalog/request", Some(catalog_request()))
        .await;
    assert_eq!(status, StatusCode::OK, "{catalog}");
    let ids = catalog["dataset"].as_array().unwrap().iter();
    let listed = ids.filter(|d| d["@id"] == ORDERS).count() == 1;

    let path = format!("/catalog/datasets/{ORDERS}");
    let (status, _) = cp.dsp(caller, "GET", &path, None).await;
    assert_eq!(status == StatusCode::OK, listed, "by id: {status}");

    let (status, _) = negotiate_for(cp, caller, ORDERS).await;
    assert_eq!(
        status == StatusCode::CREATED,
        listed,
        "negotiated: {status}"
    );
    listed
}

async fn negotiate_for(cp: &ControlPlane, caller: &Consumer, id: &str) -> (StatusCode, Value) {
    let mut request = contract_request("urn:uuid:c1", None);
    request["offer"]["target"] = json!(id);
    cp.dsp(caller, "POST", "/negotiations/request", Some(request))
        .await
}

#[tokio::test]
async fn a_dataset_without_an_access_policy_is_hidden() {
    let issuer = Issuer::start().await;
    let cp = with_orders(&[&issuer]).await;
    let member = Consumer::with_credential(&issuer, MEMBERSHIP).await;
    assert!(!sees(&cp, &member).await);
}

#[tokio::test]
async fn only_the_caller_a_policy_names_sees_the_dataset() {
    let issuer = Issuer::start().await;
    let cp = with_orders(&[&issuer]).await;
    let named = Consumer::with_credential(&issuer, MEMBERSHIP).await;
    let other = Consumer::with_credential(&issuer, MEMBERSHIP).await;
    protect(
        &cp,
        allow_if(json!([test("participant", "eq", named.did())])),
    )
    .await;
    assert!(sees(&cp, &named).await);
    assert!(!sees(&cp, &other).await);

    // The next request already follows a changed policy.
    let (status, _) = write_policy(
        &cp,
        allow_if(json!([test(
            "participant",
            "isAnyOf",
            json!([other.did()])
        )])),
    )
    .await;
    assert_eq!(status, 200);
    assert!(!sees(&cp, &named).await);
    assert!(sees(&cp, &other).await);
}

/// A type and an issuer tested apart could come from two credentials.
#[tokio::test]
async fn a_credential_is_tested_with_its_issuer() {
    let (issuer, other) = (Issuer::start().await, Issuer::start().await);
    let cp = with_orders(&[&issuer, &other]).await;
    let member = Consumer::with_credential(&issuer, MEMBERSHIP).await;
    let elsewhere = Consumer::with_credential(&other, MEMBERSHIP).await;
    let credential = format!("{MEMBERSHIP}@{}", issuer.did());
    protect(&cp, allow_if(json!([test("credential", "eq", credential)]))).await;
    assert!(sees(&cp, &member).await);
    assert!(!sees(&cp, &elsewhere).await);

    for (operand, value, expected) in [
        ("credentialType", MEMBERSHIP, true),
        ("credentialType", "AuditorCredential", false),
        ("credentialIssuer", issuer.did(), true),
        ("credentialIssuer", other.did(), false),
    ] {
        let (status, _) = write_policy(&cp, allow_if(json!([test(operand, "eq", value)]))).await;
        assert_eq!(status, 200);
        assert_eq!(sees(&cp, &member).await, expected, "{operand} {value}");
    }
}

#[tokio::test]
async fn a_policy_can_end_and_a_prohibition_wins() {
    let issuer = Issuer::start().await;
    let cp = with_orders(&[&issuer]).await;
    let member = Consumer::with_credential(&issuer, MEMBERSHIP).await;
    protect(
        &cp,
        allow_if(json!([test("dateTime", "lt", "2999-01-01T00:00:00Z")])),
    )
    .await;
    assert!(sees(&cp, &member).await);
    write_policy(
        &cp,
        allow_if(json!([test("dateTime", "lt", "2020-01-01T00:00:00Z")])),
    )
    .await;
    assert!(!sees(&cp, &member).await);

    let mut policy = allow_if(json!([]));
    write_policy(&cp, policy.clone()).await;
    assert!(sees(&cp, &member).await);
    policy["prohibition"] =
        json!([{"action": "access", "constraint": [test("participant", "eq", member.did())]}]);
    write_policy(&cp, policy).await;
    assert!(!sees(&cp, &member).await);
}

#[tokio::test]
async fn a_hidden_dataset_answers_like_one_that_does_not_exist() {
    let issuer = Issuer::start().await;
    let cp = with_orders(&[&issuer]).await;
    let member = Consumer::with_credential(&issuer, MEMBERSHIP).await;
    let missing = "urn:uuid:nothing";

    let (path, none) = (
        format!("/catalog/datasets/{ORDERS}"),
        format!("/catalog/datasets/{missing}"),
    );
    let hidden = cp.dsp(&member, "GET", &path, None).await;
    let absent = cp.dsp(&member, "GET", &none, None).await;
    assert_eq!(hidden.0, StatusCode::NOT_FOUND);
    let same = |a: &Value, b: &Value| {
        assert_eq!(a.to_string().replace(ORDERS, missing), b.to_string());
    };
    same(&hidden.1, &absent.1);
    assert_eq!(hidden.0, absent.0);

    let mut hidden = negotiate_for(&cp, &member, ORDERS).await;
    let mut absent = negotiate_for(&cp, &member, missing).await;
    assert_eq!(hidden.0, StatusCode::NOT_FOUND);
    assert_eq!(hidden.0, absent.0);
    // Each refusal has a providerPid of its own.
    hidden.1["providerPid"] = json!("");
    absent.1["providerPid"] = json!("");
    same(&hidden.1, &absent.1);
}

/// Starting with a dataset one sees must not lead to another.
#[tokio::test]
async fn a_counter_request_cannot_turn_to_a_hidden_dataset() {
    use control_plane_core::negotiation::{ContractNegotiation, NegotiationState};
    let issuer = Issuer::start().await;
    let cp = with_orders(&[&issuer]).await;
    let member = Consumer::with_credential(&issuer, MEMBERSHIP).await;
    let mut negotiation = ContractNegotiation::new("urn:uuid:p1", "urn:uuid:c1");
    negotiation.state = NegotiationState::Offered;
    negotiation.participant_id = Some(member.did().to_string());
    cp.graph.put_negotiation(&negotiation).unwrap();

    let mut request = contract_request("urn:uuid:c1", None);
    request["providerPid"] = json!("urn:uuid:p1");
    let seed = request.clone();
    request["offer"]["target"] = json!(ORDERS);
    let path = "/negotiations/urn:uuid:p1/request";
    let (status, _) = cp.dsp(&member, "POST", path, Some(request)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = cp.dsp(&member, "POST", path, Some(seed)).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn the_access_policy_is_never_published() {
    let issuer = Issuer::start().await;
    let cp = with_orders(&[&issuer]).await;
    let member = Consumer::with_credential(&issuer, MEMBERSHIP).await;
    protect(
        &cp,
        allow_if(json!([test("participant", "eq", member.did())])),
    )
    .await;
    let (_, catalog) = cp
        .dsp(&member, "POST", "/catalog/request", Some(catalog_request()))
        .await;
    let path = format!("/catalog/datasets/{ORDERS}");
    let (_, dataset) = cp.dsp(&member, "GET", &path, None).await;
    for published in [catalog.to_string(), dataset.to_string()] {
        assert!(published.contains(ORDERS));
        assert!(!published.contains(POLICY), "{published}");
        assert!(!published.contains(member.did()), "{published}");
    }
}

/// A prohibition on a misspelt operand would never apply; a term that is
/// dropped would leave a wider policy than the one written.
#[tokio::test]
async fn a_policy_that_cannot_be_applied_as_written_is_refused() {
    let issuer = Issuer::start().await;
    let cp = with_orders(&[&issuer]).await;
    let did = "did:web:a.example";
    let with = |key: &str, value: Value| {
        let mut policy = allow_if(json!([test("participant", "eq", did)]));
        policy[key] = value;
        policy
    };
    let rule = |key: &str, value: Value| {
        let mut policy = allow_if(json!([]));
        policy["permission"][0][key] = value;
        policy
    };
    let refused = [
        (
            "no such operand",
            allow_if(json!([test("particpant", "eq", did)])),
        ),
        (
            "nor in a prohibition",
            with(
                "prohibition",
                json!([{"action": "access", "constraint": [test("role", "eq", "x")]}]),
            ),
        ),
        (
            "no such operator",
            allow_if(json!([test("participant", "is", did)])),
        ),
        ("no such action", rule("action", json!("stream"))),
        // Rights to the data, not to see that there is some.
        ("reading", rule("action", json!("read"))),
        ("using", rule("action", json!("use"))),
        (
            "a date compared as text",
            allow_if(json!([test("dateTime", "eq", "2999-01-01T00:00:00Z")])),
        ),
        (
            "not a date",
            allow_if(json!([test("dateTime", "lt", "tomorrow")])),
        ),
        (
            "text compared as a date",
            allow_if(json!([test("participant", "lt", did)])),
        ),
        ("not text", allow_if(json!([test("participant", "eq", 1)]))),
        (
            "several values to compare with one",
            allow_if(json!([test("participant", "eq", json!([did, did]))])),
        ),
        // It would show the dataset to everyone.
        ("an empty list of conditions", rule("constraint", json!([]))),
        ("a null", with("prohibition", json!(null))),
        ("an assigner", with("assigner", json!(did))),
        ("a way to settle conflicts", with("conflict", json!("perm"))),
        (
            "a context where a word means another",
            with("@context", json!({"prohibition": "odrl:permission"})),
        ),
        (
            "an empty list",
            allow_if(json!([test("participant", "isNoneOf", json!([]))])),
        ),
        (
            "a comma",
            allow_if(json!([test("participant", "isNoneOf", json!(["a,b"]))])),
        ),
        ("another key in a constraint", {
            let mut c = test("participant", "eq", did);
            c["unit"] = json!("x");
            allow_if(json!([c]))
        }),
        (
            "a logical constraint",
            allow_if(json!([{"and": [test("participant", "eq", did)]}])),
        ),
        ("an assignee", rule("assignee", json!(did))),
        ("a duty", rule("duty", json!([{"action": "access"}]))),
        (
            "an obligation",
            with("obligation", json!([{"action": "access"}])),
        ),
        ("a target", with("target", json!(ORDERS))),
        ("an offer", with("@type", json!("Offer"))),
        ("another id", with("@id", json!("urn:uuid:another"))),
        ("a key that means nothing", with("permissions", json!([]))),
        ("no permission", json!({"@type": "Set", "permission": []})),
        ("not a policy", json!("read")),
        // The caller may leave a credential out.
        (
            "having no credential of a type",
            allow_if(json!([test("credentialType", "neq", "X")])),
        ),
        (
            "nor of several",
            allow_if(json!([test(
                "credential",
                "isNoneOf",
                json!(["X@did:web:i"])
            )])),
        ),
        (
            "having one, prohibited",
            with(
                "prohibition",
                json!([{"action": "access", "constraint": [test("credentialType", "eq", "X")]}]),
            ),
        ),
        (
            "an issuer, prohibited",
            with(
                "prohibition",
                json!([{"action": "access", "constraint": [
                    test("credentialIssuer", "isAnyOf", json!(["did:web:i"]))]}]),
            ),
        ),
    ];
    for (why, policy) in refused {
        let (status, body) = write_policy(&cp, policy).await;
        assert_eq!(status, 400, "{why}: {body}");
    }
    let (status, _) = manage(&cp, "GET", &format!("/access-policies/{POLICY}"), json!({})).await;
    assert_eq!(status, 404, "nothing was stored");
}

/// The editor (`ds-prose-rs`) keeps the way a policy was written, and makes lists
/// of its own. They say the same.
#[tokio::test]
async fn a_policy_can_be_written_in_the_other_ways_of_json_ld() {
    let issuer = Issuer::start().await;
    let cp = with_orders(&[&issuer]).await;
    let did = "did:web:a.example";
    let policy = json!({
        "@context": "http://www.w3.org/ns/odrl.jsonld",
        "@type": "Set",
        "uid": POLICY,
        "odrl:permission": {
            "action": ["access"],
            "constraint": {
                "leftOperand": {"@id": "participant"},
                "operator": "odrl:isAnyOf",
                "rightOperand": [{"@value": did}, "did:web:b.example"]
            }
        },
        "prohibition": [{"action": "access", "constraint": [
            {"leftOperand": "participant", "operator": "eq", "rightOperand": ["did:web:c.example"]}]}]
    });
    let (status, body) = write_policy(&cp, policy).await;
    assert_eq!(status, 200, "{body}");
    let mut expected = allow_if(json!([test(
        "participant",
        "isAnyOf",
        json!([did, "did:web:b.example"])
    )]));
    expected["@id"] = json!(POLICY);
    expected["prohibition"] = json!([{"action": "access", "constraint": [
        test("participant", "eq", "did:web:c.example")]}]);
    assert_eq!(body, expected);
}

#[tokio::test]
async fn policies_are_managed_and_a_deleted_one_hides_its_datasets() {
    let issuer = Issuer::start().await;
    let cp = with_orders(&[&issuer]).await;
    let member = Consumer::with_credential(&issuer, MEMBERSHIP).await;
    let policy = format!("/access-policies/{POLICY}");
    let link = format!("/datasets/{ORDERS}/access-policy");

    // A link needs both ends.
    let to = json!({"policyId": POLICY});
    assert_eq!(manage(&cp, "PUT", &link, to.clone()).await.0, 400);
    write_policy(&cp, allow_if(json!([]))).await;
    let nowhere = "/datasets/urn:uuid:nothing/access-policy";
    assert_eq!(manage(&cp, "PUT", nowhere, to.clone()).await.0, 404);
    assert_eq!(manage(&cp, "GET", &link, json!({})).await.0, 404);
    assert_eq!(manage(&cp, "PUT", &link, to.clone()).await.0, 200);
    assert_eq!(manage(&cp, "GET", &link, json!({})).await, (200, to));

    let (status, stored) = manage(&cp, "GET", &policy, json!({})).await;
    assert_eq!(status, 200);
    let mut expected = allow_if(json!([]));
    expected["@id"] = json!(POLICY);
    assert_eq!(stored, expected);
    let (_, all) = manage(&cp, "GET", "/access-policies", json!({})).await;
    let all = all.as_array().unwrap().clone();
    assert!(all.contains(&expected), "{all:?}");

    // Updating the dataset doesn't touch who sees it; removing it does.
    assert!(sees(&cp, &member).await);
    cp.graph.put_dataset(&orders(&cp)).unwrap();
    assert!(sees(&cp, &member).await);
    cp.graph.remove_dataset(ORDERS).unwrap();
    assert!(!sees(&cp, &member).await);
    cp.graph.put_dataset(&orders(&cp)).unwrap();
    assert!(!sees(&cp, &member).await);

    let to = json!({"policyId": POLICY});
    manage(&cp, "PUT", &link, to.clone()).await;
    assert!(sees(&cp, &member).await);
    assert_eq!(manage(&cp, "DELETE", &link, json!({})).await.0, 200);
    assert!(!sees(&cp, &member).await);
    manage(&cp, "PUT", &link, to).await;
    assert_eq!(manage(&cp, "DELETE", &policy, json!({})).await.0, 200);
    assert_eq!(manage(&cp, "DELETE", &policy, json!({})).await.0, 404);
    assert!(!sees(&cp, &member).await);
}

/// Without DCP nobody knows who asks, so nobody sees anything.
#[tokio::test]
async fn with_dcp_off_every_dataset_is_hidden() {
    let cp = ControlPlane::start_unauthenticated().await;
    let (status, catalog) = cp
        .call(
            "POST",
            &format!("{DSP}/catalog/request"),
            None,
            Some(catalog_request()),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(catalog["dataset"], json!([]));
    let request = contract_request("urn:uuid:c1", None);
    let path = format!("{DSP}/negotiations/request");
    let (status, _) = cp.call("POST", &path, None, Some(request)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
