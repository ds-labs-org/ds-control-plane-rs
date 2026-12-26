//! Who sees a dataset: the feature `catalog-access-policy`.
//!
//! With it, a dataset is shown to the callers its access policy admits, and
//! to no one while it has none. `ds-odrl-engine-rs` decides; this module
//! only checks the policy, tells the engine who asks and applies the answer.
//! Everything but "allow" hides the dataset. The policy is not the offer,
//! and is never published. Without the feature, everyone sees everything.

use control_plane_dcp::VerifiedCredential;
use control_plane_graph::{ControlPlaneGraph, GraphError};

/// Who asks for a dataset: what DCP verified, or nothing with DCP off.
#[derive(Debug, Clone, Default)]
#[cfg_attr(not(feature = "catalog-access-policy"), allow(dead_code))]
pub struct Caller {
    did: Option<String>,
    /// The issuer and the types of each of its credentials.
    credentials: Vec<(String, Vec<String>)>,
}

impl Caller {
    pub fn new(did: String, credentials: Vec<VerifiedCredential>) -> Self {
        Self {
            did: Some(did),
            credentials: credentials
                .into_iter()
                .map(|c| (c.issuer, c.types))
                .collect(),
        }
    }
}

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
    use chrono::{DateTime, SecondsFormat, Utc};
    use control_plane_core::common::{Constraint, Offer, Rule};
    use odrl_engine::wire::{WireActionDecl, WireNodeRef};
    use odrl_engine::{
        Behaviour, ClaimValue, Claims, DutyMode, Operator, Request, RequestConfig, WireDecision,
        WirePolicy, evaluate_request,
    };
    use serde_json::{Value, json};

    use super::{Caller, ControlPlaneGraph, GraphError};
    use crate::negotiation::invalid_offer;

    /// The profile a policy is written in: its operands and its actions.
    const PROFILE: &str = "https://ds42.org/ontologies/ds-control-plane-rs#access-v1";
    /// To be shown a dataset. Not `read` or `use`, which are rights to its
    /// data: an access policy taken for an offer must grant nothing.
    const ACTION: &str = "access";
    /// The caller's DID.
    const PARTICIPANT: &str = "participant";
    /// The types of its credentials, and their issuers.
    const CREDENTIAL_TYPE: &str = "credentialType";
    const CREDENTIAL_ISSUER: &str = "credentialIssuer";
    /// Each credential as `<type>@<issuer>`: tested apart, a type and an
    /// issuer may come from two credentials.
    const CREDENTIAL: &str = "credential";
    const DATE_TIME: &str = "dateTime";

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
            action: ACTION.to_string(),
            config: RequestConfig {
                type_: "odrl:Profile".to_string(),
                id: PROFILE.to_string(),
                actions: vec![WireActionDecl {
                    id: ACTION.to_string(),
                    // As ODRL asks of every action a profile adds.
                    included_in: Some(WireNodeRef {
                        id: "use".to_string(),
                    }),
                }],
                duty_mode: DutyMode::Deny,
                // Open, a policy without a permission would allow.
                behaviour: Behaviour::Closed,
                party_identity_claim: None,
                agreement_assignee_claim: None,
            },
            policies: vec![to_engine(policy)?],
            claims: claims(did, caller, now),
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

    /// Every operand of the profile, always: the engine takes a test on one
    /// it isn't given as not met, which would undo a prohibition.
    fn claims(did: &str, caller: &Caller, now: DateTime<Utc>) -> Claims {
        let credentials = || {
            let all = caller.credentials.iter();
            all.flat_map(|(issuer, types)| types.iter().map(move |ty| (issuer, ty)))
        };
        let issuers = caller.credentials.iter().map(|(issuer, _)| issuer.clone());
        [
            (PARTICIPANT, ClaimValue::from(did)),
            (
                CREDENTIAL_TYPE,
                credentials()
                    .map(|(_, ty)| ty.clone())
                    .collect::<Vec<_>>()
                    .into(),
            ),
            (CREDENTIAL_ISSUER, issuers.collect::<Vec<_>>().into()),
            (
                CREDENTIAL,
                credentials()
                    .map(|(issuer, ty)| format!("{ty}@{issuer}"))
                    .collect::<Vec<_>>()
                    .into(),
            ),
            (DATE_TIME, utc(now).into()),
        ]
        .into_iter()
        .map(|(operand, value)| (operand.to_string(), value))
        .collect()
    }

    fn utc(date: DateTime<Utc>) -> String {
        date.to_rfc3339_opts(SecondsFormat::Secs, true)
    }

    /// `policy` for the engine, or why it can't be applied as written.
    fn to_engine(policy: &Offer) -> Result<WirePolicy, String> {
        if policy.permission.is_empty() {
            return Err("a policy without a permission shows its datasets to no one".to_string());
        }
        if !policy.obligation.is_empty() || policy.target.is_some() {
            return Err("an access policy has permissions and prohibitions only".to_string());
        }
        let rules = |rules: &[Rule], permits| {
            let rules = rules.iter().map(|r| rule(r, permits));
            rules.collect::<Result<Vec<_>, _>>()
        };
        Ok(WirePolicy {
            id: policy.id.clone(),
            kind: "Set".to_string(),
            assigner: String::new(),
            assignee: None,
            permissions: rules(&policy.permission, true)?,
            prohibitions: rules(&policy.prohibition, false)?,
            obligations: vec![],
            conflict: odrl_engine::ConflictStrategy::Prohibit,
            inherit_from: None,
            profile: vec![],
        })
    }

    /// `rule` for the engine: a permission if it `permits`, else a prohibition.
    fn rule(rule: &Rule, permits: bool) -> Result<odrl_engine::Rule, String> {
        if rule.action != ACTION {
            return Err(format!(
                "the action of an access policy is '{ACTION}', not '{}'",
                rule.action
            ));
        }
        // A caller chooses which credentials it shows, so lacking one proves
        // nothing: no rule may be to the advantage of who lacks it.
        for c in &rule.constraint {
            let on_credentials =
                [CREDENTIAL, CREDENTIAL_TYPE, CREDENTIAL_ISSUER].contains(&c.left_operand.as_str());
            let negative = ["neq", "isNoneOf"].contains(&c.operator.as_str());
            if on_credentials && negative == permits {
                return Err(format!(
                    "{} {}: a caller may leave a credential out, so {}",
                    c.left_operand,
                    c.operator,
                    if permits {
                        "a permission can't ask that it has none (neq, isNoneOf)"
                    } else {
                        "a prohibition can only be on not having it (neq, isNoneOf)"
                    }
                ));
            }
        }
        let constraints = rule.constraint.iter().map(constraint);
        Ok(odrl_engine::Rule::new(
            &rule.action,
            constraints.collect::<Result<_, _>>()?,
        ))
    }

    fn constraint(c: &Constraint) -> Result<odrl_engine::Constraint, String> {
        let (operand, right) = (c.left_operand.as_str(), &c.right_operand);
        let refuse = |why: &str| Err(format!("{operand} {} {right}: {why}", c.operator));
        let (operator, right) = match operand {
            DATE_TIME => {
                let operator = match c.operator.as_str() {
                    "lt" => Operator::Lt,
                    "lteq" => Operator::Lteq,
                    "gt" => Operator::Gt,
                    "gteq" => Operator::Gteq,
                    _ => return refuse("a date is compared with lt, lteq, gt or gteq"),
                };
                match right.as_str().map(DateTime::parse_from_rfc3339) {
                    Some(Ok(date)) => (operator, utc(date.to_utc())),
                    _ => return refuse("not a date and time with its offset (RFC 3339)"),
                }
            }
            PARTICIPANT | CREDENTIAL_TYPE | CREDENTIAL_ISSUER | CREDENTIAL => {
                let (operator, list) = match c.operator.as_str() {
                    "eq" => (Operator::Eq, false),
                    "neq" => (Operator::Neq, false),
                    "isAnyOf" => (Operator::IsAnyOf, true),
                    "isAllOf" => (Operator::IsAllOf, true),
                    "isNoneOf" => (Operator::IsNoneOf, true),
                    _ => return refuse("use eq, neq, isAnyOf, isAllOf or isNoneOf"),
                };
                let values: Option<Vec<&str>> = match right {
                    Value::Array(values) if list => values.iter().map(Value::as_str).collect(),
                    single => single.as_str().map(|v| vec![v]),
                };
                match values {
                    // The engine takes a list as text, separated by commas.
                    Some(v) if !v.is_empty() && v.iter().all(|v| valid(v)) => {
                        (operator, v.join(","))
                    }
                    _ => return refuse("not a text without commas, or a list of them"),
                }
            }
            _ => {
                return refuse(&format!(
                    "no such operand; there are {PARTICIPANT}, {CREDENTIAL_TYPE}, {CREDENTIAL_ISSUER}, {CREDENTIAL} and {DATE_TIME}"
                ));
            }
        };
        Ok(odrl_engine::Constraint::new(operand, operator, right))
    }

    fn valid(value: &str) -> bool {
        !value.is_empty() && !value.contains(',') && value.trim() == value
    }

    /// The policy `id` from the JSON it is written in. A term that isn't
    /// known is refused: dropped, it would leave a wider policy.
    pub fn from_json(id: &str, mut raw: Value) -> Result<Offer, String> {
        only(
            &raw,
            "an access policy",
            &["@context", "@id", "@type", "permission", "prohibition"],
        )?;
        for kind in ["permission", "prohibition"] {
            for rule in list(&raw, kind)? {
                only(rule, "a rule", &["action", "constraint"])?;
                for constraint in list(rule, "constraint")? {
                    only(
                        constraint,
                        "a constraint",
                        &["leftOperand", "operator", "rightOperand"],
                    )?;
                }
            }
        }
        if raw.get("@type").is_some_and(|t| t != "Set") {
            return Err("an access policy is of type Set".to_string());
        }
        if raw.get("@id").is_some_and(|i| i != id) {
            return Err("its @id is not the one in the path".to_string());
        }
        raw["@id"] = json!(id);
        let policy: Offer = serde_json::from_value(raw).map_err(|e| e.to_string())?;
        if let Some(why) = invalid_offer(&policy) {
            return Err(why);
        }
        to_engine(&policy)?;
        Ok(policy)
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

    fn only(value: &Value, what: &str, keys: &[&str]) -> Result<(), String> {
        let object = value
            .as_object()
            .ok_or_else(|| format!("{what} must be an object"))?;
        match object.keys().find(|key| !keys.contains(&key.as_str())) {
            Some(key) => Err(format!("{what} can't have '{key}'")),
            None => Ok(()),
        }
    }

    fn list<'a>(object: &'a Value, key: &str) -> Result<&'a [Value], String> {
        match object.get(key) {
            None => Ok(&[]),
            Some(Value::Array(items)) => Ok(items),
            Some(_) => Err(format!("'{key}' must be a list")),
        }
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
