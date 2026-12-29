//! Policies as `ds-odrl-engine-rs` takes them. Its own adapter reads them, and
//! refuses one that the engine would apply otherwise than it is written. What is
//! added here is what this control plane asks of a condition ([`conditions`]).

use control_plane_core::common::Rule;
use control_plane_core::consumer::term;
use dsp_odrl_adapter::{Known, ingest_policy_strict};
use odrl_engine::wire::{WireActionDecl, WireNodeRef};
use odrl_engine::{Behaviour, ConflictStrategy, DutyMode, RequestConfig, WirePolicy};
use serde_json::{Map, Value, json};

use crate::conditions::{self, OPERANDS};

const ODRL: &str = "http://www.w3.org/ns/odrl/2/";
const ODRL_CONTEXT: &str = "http://www.w3.org/ns/odrl.jsonld";
/// To be shown a dataset. Not `read` or `use`, which are rights to its
/// data: an access policy taken for an offer must grant nothing.
pub const ACCESS: &str = "access";

/// What the engine is told to judge with: `actions`, each with the one that ODRL
/// includes it in.
pub fn config<'a>(id: &str, actions: impl IntoIterator<Item = &'a str>) -> RequestConfig {
    let declared = |action: &str| WireActionDecl {
        id: action.to_string(),
        included_in: parent(action).map(|id| WireNodeRef { id: id.to_string() }),
    };
    RequestConfig {
        type_: "odrl:Profile".to_string(),
        id: id.to_string(),
        actions: actions.into_iter().map(declared).collect(),
        duty_mode: DutyMode::Deny,
        // Open, a policy without a permission would allow.
        behaviour: Behaviour::Closed,
        party_identity_claim: None,
        agreement_assignee_claim: None,
    }
}

/// The action that ODRL includes `action` in: a prohibition of `use` is one of
/// `read` too.
pub fn parent(action: &str) -> Option<&'static str> {
    match action {
        "use" | "transfer" => None,
        "sell" | "give" => Some("transfer"),
        "display" => Some("play"),
        "extract" => Some("reproduce"),
        _ => Some("use"),
    }
}

/// These rules for the engine, or why they can't be judged as they are written.
pub fn for_engine(
    id: &str,
    permission: &[Rule],
    prohibition: &[Rule],
    config: &RequestConfig,
) -> Result<WirePolicy, String> {
    for (rules, permits) in [(permission, true), (prohibition, false)] {
        for constraint in rules.iter().flat_map(|r| &r.constraint) {
            conditions::check(constraint, permits)?;
        }
    }
    let written = |rules: &[Rule]| -> Vec<Rule> {
        let rules = rules.iter().map(|rule| Rule {
            action: iri(term(&rule.action)),
            ..rule.clone()
        });
        rules.collect()
    };
    let policy = json!({
        "@type": "Set",
        "permission": written(permission),
        "prohibition": written(prohibition),
    });
    let mut policy = read(policy, config)?;
    policy.id = id.to_string();
    // ODRL's default would make a policy that contradicts itself void.
    policy.conflict = ConflictStrategy::Prohibit;
    Ok(policy)
}

/// A name without a namespace is taken for one of ODRL's, as [`term`] does.
fn iri(name: &str) -> String {
    if name.contains(':') {
        name.to_string()
    } else {
        format!("{ODRL}{name}")
    }
}

/// `policy`, the JSON it is written in, or every reason why the engine would apply
/// it otherwise. It may have a `@context` only to name a published one: the
/// words are those of ODRL and of this control plane in any case.
pub fn read(mut policy: Value, config: &RequestConfig) -> Result<WirePolicy, String> {
    let object = policy.as_object_mut().ok_or("a policy is an object")?;
    let mut contexts = match object.remove("@context") {
        None => vec![],
        Some(Value::Array(contexts)) => contexts,
        Some(context) => vec![context],
    };
    if !contexts.iter().all(Value::is_string) {
        return Err("a @context of its own could change what its words mean".to_string());
    }
    let ours = OPERANDS.iter().chain(&[ACCESS]);
    let ours: Map<String, Value> = ours.map(|w| (w.to_string(), json!(iri(w)))).collect();
    contexts.extend([json!(ODRL_CONTEXT), Value::Object(ours)]);
    object.insert("@context".to_string(), Value::Array(contexts));
    let known = Known {
        config,
        profiles: &[],
        left_operands: &OPERANDS,
    };
    ingest_policy_strict(&policy.to_string(), &known).map_err(|refused| refused.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Not ODRL's default, by which a policy that contradicts itself is void.
    #[test]
    fn a_prohibition_wins() {
        let rule: Rule = serde_json::from_value(json!({"action": "use"})).unwrap();
        let rules = std::slice::from_ref(&rule);
        let policy = for_engine("urn:p", rules, rules, &config("urn:c", ["use"])).unwrap();
        assert_eq!(policy.conflict, ConflictStrategy::Prohibit);
    }
}
