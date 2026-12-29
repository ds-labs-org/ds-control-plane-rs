//! Who sees a dataset: the feature `catalog-access-policy`.
//!
//! With it, a dataset is shown to the callers its access policy admits, and
//! to no one while it has none. `ds-odrl-engine-rs` decides; this module
//! only checks the policy, tells the engine who asks and applies the answer.
//! Everything but "allow" hides the dataset. The policy is not the offer,
//! and is never published. Without the feature, everyone sees everything.

use control_plane_graph::{ControlPlaneGraph, GraphError};

pub use crate::conditions::Caller;

#[cfg(not(feature = "catalog-access-policy"))]
pub fn sees(_: &ControlPlaneGraph, _: &Caller, _: &str) -> Result<bool, GraphError> {
    Ok(true)
}

/// Refuses to start on a store whose access policies would be ignored.
#[cfg(not(feature = "catalog-access-policy"))]
pub fn check_store(state: &crate::state::AppState) -> anyhow::Result<()> {
    let policies = state.graph.access_policy_count()?;
    anyhow::ensure!(
        policies == 0,
        "the store holds {policies} access policies, but this build would ignore them and show every dataset to everyone: build with the feature catalog-access-policy"
    );
    Ok(())
}

#[cfg(feature = "catalog-access-policy")]
pub fn check_store(state: &crate::state::AppState) -> anyhow::Result<()> {
    let policies = state.graph.access_policy_count()?;
    tracing::info!(policies, "catalog access policies on");
    if state.dcp.is_none() {
        tracing::warn!("without DCP no caller is known, so every dataset is hidden");
    }
    // A damaged policy hides its datasets; it must not stop the server.
    match state.graph.access_policies() {
        Ok(policies) => warn_of_unmet(&policies, &asked_types(state)),
        Err(error) => tracing::error!(%error, "unreadable access policies"),
    }
    Ok(())
}

/// The credential types callers are asked for, so the only ones a policy can
/// know of.
#[cfg(feature = "catalog-access-policy")]
pub fn asked_types(state: &crate::state::AppState) -> Vec<String> {
    let required = state.dcp.iter().flat_map(|dcp| dcp.required_types());
    let asked = required.cloned();
    #[cfg(feature = "optional-credentials")]
    let asked = asked.chain(state.optional.types().to_vec());
    asked.collect()
}

#[cfg(feature = "catalog-access-policy")]
pub use policy::{from_json, sees, to_json, warn_of_unmet};

#[cfg(feature = "catalog-access-policy")]
mod policy {
    use chrono::{DateTime, Utc};
    use control_plane_core::common::{Constraint, Offer, Rule};
    use odrl_engine::{
        ConflictStrategy, Operator, Request, RequestConfig, WireDecision, WirePolicy,
        evaluate_request,
    };
    use serde_json::{Value, json};

    use super::{Caller, ControlPlaneGraph, GraphError};
    use crate::conditions::{CREDENTIAL, CREDENTIAL_TYPE, claims};
    use crate::negotiation::invalid_offer;
    use crate::policies::{self, ACCESS, for_engine};

    /// The profile a policy is written in: its operands and its actions.
    const PROFILE: &str = "https://ds42.org/ontologies/ds-control-plane-rs#access-v1";

    /// Its action is included in `use`, as ODRL asks of any that a profile adds.
    fn config() -> RequestConfig {
        policies::config(PROFILE, [ACCESS])
    }

    /// Whether `caller` sees `dataset`: not if there is none, or no policy,
    /// or one that can't be read or applied.
    pub fn sees(
        graph: &ControlPlaneGraph,
        caller: &Caller,
        dataset: &str,
    ) -> Result<bool, GraphError> {
        let Some(did) = &caller.did else {
            return Ok(false);
        };
        let policy = graph
            .dataset_access_policy(dataset)
            .and_then(|id| id.map_or(Ok(None), |id| graph.access_policy(&id)));
        let policy = match policy {
            Ok(Some(policy)) => policy,
            Ok(None) => return Ok(false),
            Err(e @ GraphError::Storage(_)) => return Err(e),
            Err(error) => {
                tracing::error!(%dataset, %error, "unreadable access policy: the dataset is hidden");
                return Ok(false);
            }
        };
        Ok(match admits(&policy, did, caller, dataset, Utc::now()) {
            Ok(admitted) => admitted,
            Err(error) => {
                tracing::error!(%dataset, policy = %policy.id, %error, "unusable access policy: the dataset is hidden");
                false
            }
        })
    }

    fn admits(
        policy: &Offer,
        did: &str,
        caller: &Caller,
        dataset: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, String> {
        let answer = evaluate_request(&Request {
            dataset_id: dataset.to_string(),
            action: ACCESS.to_string(),
            config: config(),
            policies: vec![to_engine(policy)?],
            claims: claims(caller, now),
            asset_collections: vec![],
            party_collections: vec![],
            context: None,
        });
        tracing::debug!(%dataset, caller = %did, reason = %answer.reason, "access policy evaluated");
        match answer.decision {
            WireDecision::Allow => Ok(true),
            WireDecision::Deny => Ok(false),
            WireDecision::Error => Err(answer.reason),
        }
    }

    /// `policy` for the engine, or why it can't be applied as written.
    fn to_engine(policy: &Offer) -> Result<WirePolicy, String> {
        if policy.permission.is_empty() {
            return Err("a policy without a permission shows its datasets to no one".to_string());
        }
        if !policy.obligation.is_empty() || policy.target.is_some() {
            return Err("an access policy has permissions and prohibitions only".to_string());
        }
        for_engine(
            &policy.id,
            &policy.permission,
            &policy.prohibition,
            &config(),
        )
    }

    /// The policy `id` from the JSON-LD it is written in. A term that isn't
    /// known is refused: dropped, it would leave a wider policy. What is kept is
    /// what the reader of the engine understood.
    pub fn from_json(id: &str, mut raw: Value) -> Result<Offer, String> {
        if let Some(object) = raw.as_object_mut()
            && !["@type", "type"]
                .iter()
                .any(|key| object.contains_key(*key))
        {
            object.insert("@type".to_string(), json!("Set"));
        }
        if !only_texts(&raw) {
            return Err("the values of an access policy are texts".to_string());
        }
        let read = policies::read(raw, &config())?;
        if read.kind != "Set" {
            return Err("an access policy is of type Set".to_string());
        }
        if !read.id.is_empty() && read.id != id {
            return Err("its @id is not the one in the path".to_string());
        }
        if !read.assigner.is_empty() || !read.obligations.is_empty() {
            return Err("an access policy has permissions and prohibitions only".to_string());
        }
        if read.conflict == ConflictStrategy::Perm {
            return Err("a prohibition wins in an access policy".to_string());
        }
        let held = |rules: Vec<_>| rules.into_iter().map(held).collect::<Result<_, _>>();
        let policy = Offer {
            id: id.to_string(),
            type_: "Set".to_string(),
            target: None,
            permission: held(read.permissions)?,
            prohibition: held(read.prohibitions)?,
            obligation: vec![],
        };
        if let Some(why) = invalid_offer(&policy) {
            return Err(why);
        }
        to_engine(&policy)?;
        Ok(policy)
    }

    fn only_texts(value: &Value) -> bool {
        match value {
            Value::Bool(_) | Value::Number(_) => false,
            Value::Array(items) => items.iter().all(only_texts),
            Value::Object(object) => object.values().all(only_texts),
            Value::Null | Value::String(_) => true,
        }
    }

    /// `rule` as it is stored: an action and plain conditions, nothing else.
    fn held(rule: odrl_engine::Rule) -> Result<Rule, String> {
        if rule != odrl_engine::Rule::new(&rule.action, rule.constraints.clone()) {
            return Err("a rule has an action and constraints only".to_string());
        }
        let constraint = |c: &odrl_engine::Constraint| {
            if *c != odrl_engine::Constraint::new(&c.left_operand, c.operator, &c.right_operand) {
                return Err("a constraint can't be made of others".to_string());
            }
            let list = [Operator::IsAnyOf, Operator::IsAllOf, Operator::IsNoneOf];
            // The engine has a list as one text; no value has a comma.
            let right = if list.contains(&c.operator) {
                json!(c.right_operand.split(',').collect::<Vec<_>>())
            } else {
                json!(c.right_operand)
            };
            Ok(Constraint {
                left_operand: c.left_operand.clone(),
                operator: name(c.operator)?,
                right_operand: right,
            })
        };
        Ok(Rule {
            constraint: rule
                .constraints
                .iter()
                .map(constraint)
                .collect::<Result<_, _>>()?,
            action: rule.action,
        })
    }

    fn name(operator: Operator) -> Result<String, String> {
        serde_json::from_value(json!(operator)).map_err(|e| e.to_string())
    }

    /// Logs what in `policies` can't be applied, or can't be met because no
    /// caller is `asked` for the credential.
    pub fn warn_of_unmet(policies: &[Offer], asked: &[String]) {
        for policy in policies {
            if let Err(error) = to_engine(policy) {
                tracing::error!(policy = %policy.id, %error, "unusable access policy: its datasets are hidden");
            }
            for ty in never_asked(policy, asked) {
                tracing::warn!(policy = %policy.id, credential_type = %ty, "an access policy tests a credential type no caller is asked for");
            }
        }
    }

    /// The credential types `policy` tests that are not `asked` for.
    fn never_asked(policy: &Offer, asked: &[String]) -> Vec<String> {
        let rules = policy.permission.iter().chain(&policy.prohibition);
        let mut types: Vec<String> = rules
            .flat_map(|rule| &rule.constraint)
            .filter(|c| [CREDENTIAL, CREDENTIAL_TYPE].contains(&c.left_operand.as_str()))
            .flat_map(|c| match &c.right_operand {
                Value::Array(values) => values.as_slice(),
                single => std::slice::from_ref(single),
            })
            .filter_map(Value::as_str)
            .map(|v| v.split('@').next().unwrap_or(v).to_string())
            // Every credential has this one.
            .filter(|ty| ty != "VerifiableCredential" && !asked.contains(ty))
            .collect();
        types.sort();
        types.dedup();
        types
    }

    pub fn to_json(policy: &Offer) -> Value {
        let mut json = json!(policy);
        json["@type"] = json!("Set");
        json
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn admitted(policy: &Offer, credentials: &[(&str, &[&str])]) -> Result<bool, String> {
            let caller = Caller {
                did: Some("did:web:me".to_string()),
                credentials: credentials
                    .iter()
                    .map(|(i, t)| (i.to_string(), t.iter().map(|t| t.to_string()).collect()))
                    .collect(),
            };
            admits(policy, "did:web:me", &caller, "urn:d", Utc::now())
        }

        fn policy(permission: Value, prohibition: Value) -> Offer {
            let raw = json!({"@id": "urn:p", "permission": permission, "prohibition": prohibition});
            serde_json::from_value(raw).unwrap()
        }

        fn test(operand: &str, operator: &str, right: Value) -> Value {
            json!({"action": "access", "constraint": [
                {"leftOperand": operand, "operator": operator, "rightOperand": right}]})
        }

        #[test]
        fn two_credentials_do_not_make_one() {
            let policy = policy(
                json!([test("credential", "eq", json!("Member@did:web:a"))]),
                json!([]),
            );
            assert_eq!(admitted(&policy, &[("did:web:a", &["Member"])]), Ok(true));
            let mixed: &[(&str, &[&str])] =
                &[("did:web:a", &["Other"]), ("did:web:b", &["Member"])];
            assert_eq!(admitted(&policy, mixed), Ok(false));
        }

        /// One stored by other means is checked before it is used too.
        #[test]
        fn a_prohibition_that_could_never_apply_is_an_error() {
            let everyone = json!([{"action": "access"}]);
            for wrong in [
                test("particpant", "eq", json!("did:web:me")),
                test("participant", "equals", json!("did:web:me")),
                json!({"action": "see"}),
            ] {
                let policy = policy(everyone.clone(), json!([wrong]));
                assert!(admitted(&policy, &[]).is_err());
            }
        }

        #[test]
        fn a_caller_without_credentials_has_none_of_any_type() {
            let none = policy(
                json!([test("credentialType", "isAllOf", json!(["A"]))]),
                json!([]),
            );
            assert_eq!(admitted(&none, &[]), Ok(false));
            // To prohibit those without it is another way to ask for it.
            let without = policy(
                json!([{"action": "access"}]),
                json!([test("credentialType", "neq", json!("A"))]),
            );
            assert_eq!(admitted(&without, &[]), Ok(false));
            let types: &[(&str, &[&str])] = &[("did:web:a", &["VerifiableCredential", "A"])];
            assert_eq!(admitted(&without, types), Ok(true));
        }

        #[test]
        fn a_type_no_one_is_asked_for_is_noticed() {
            let policy = policy(
                json!([
                    test("credential", "eq", json!("A@did:web:a")),
                    test(
                        "credentialType",
                        "isAnyOf",
                        json!(["VerifiableCredential", "B"])
                    ),
                    test("credentialIssuer", "eq", json!("did:web:a")),
                    test("participant", "eq", json!("did:web:me")),
                ]),
                json!([test("credentialType", "neq", json!("C"))]),
            );
            assert_eq!(never_asked(&policy, &["B".to_string()]), ["A", "C"]);
        }

        #[test]
        fn a_date_counts_with_its_offset() {
            let now = "2026-06-01T12:30:00Z".parse().unwrap();
            let caller = Caller::default();
            for (until, expected) in [
                ("2026-06-01T14:00:00+02:00", false),
                ("2026-06-01T15:00:00+02:00", true),
            ] {
                let policy = policy(json!([test("dateTime", "lt", json!(until))]), json!([]));
                assert_eq!(
                    admits(&policy, "did:web:me", &caller, "urn:d", now),
                    Ok(expected)
                );
            }
        }
    }
}
