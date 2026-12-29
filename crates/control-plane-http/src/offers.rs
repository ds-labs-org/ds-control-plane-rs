//! Which offers this participant agrees to, as a provider: one that the dataset
//! publishes, with the same terms, whose conditions the caller meets.
//!
//! A condition is judged by `ds-odrl-engine-rs`, on the operands of
//! `conditions.rs`. One that can't be judged is refused, unless the
//! operator has named it among the terms that are checked later, by a data
//! plane: the agreement then keeps it, and so says it to that data plane.
//!
//! The conditions are judged again at each transfer request, on its agreement.

use std::collections::BTreeSet;
use std::fmt;

use chrono::{DateTime, Utc};
use control_plane_core::catalog::Dataset;
use control_plane_core::common::{Agreement, Offer, Rule};
use control_plane_core::consumer::{same_terms, term};
use odrl_engine::wire::{WireActionDecl, WireNodeRef};
use odrl_engine::{
    Behaviour, ConflictStrategy, DutyMode, Request, RequestConfig, WireDecision, WirePolicy,
    evaluate_request,
};

use crate::conditions::{self, Caller, claims, constraint};

/// The terms, constraint operands or duty actions, that are checked later.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CheckedLater(BTreeSet<String>);

impl CheckedLater {
    /// From a list separated by commas or spaces. A term that is judged here
    /// can't be put off.
    pub fn parse(list: &str) -> Result<Self, String> {
        let names = list.split([',', ' ']).map(term).filter(|t| !t.is_empty());
        let terms: BTreeSet<String> = names.map(str::to_string).collect();
        match terms.iter().find(|t| conditions::known(t)) {
            Some(judged) => Err(format!("'{judged}' is judged by the control plane itself")),
            None => Ok(Self(terms)),
        }
    }

    fn has(&self, name: &str) -> bool {
        self.0.contains(term(name))
    }
}

/// Why an offer, or a transfer, is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The dataset has no offer with this id and these terms.
    NotPublished,
    /// It has no permission, so there is nothing to agree to.
    PermitsNothing,
    /// It has a condition that can't be judged.
    Unsupported(String),
    /// The caller doesn't meet its conditions, or not now.
    NotMet,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotPublished => f.write_str("the dataset has no such offer with these terms"),
            Self::PermitsNothing => f.write_str("it permits nothing"),
            Self::Unsupported(why) => write!(f, "a condition can't be checked: {why}"),
            Self::NotMet => f.write_str("the conditions are not met"),
        }
    }
}

/// Whether to agree to `offer`, about `dataset`, with `caller`.
pub fn judge(
    dataset: &Dataset,
    offer: &Offer,
    caller: &Caller,
    later: &CheckedLater,
    now: DateTime<Utc>,
) -> Result<(), Refusal> {
    let published = |p: &&Offer| p.id == offer.id && same_terms(p, offer);
    if !dataset.has_policy.iter().any(|p| published(&p)) {
        return Err(Refusal::NotPublished);
    }
    let rules = [&offer.permission, &offer.prohibition, &offer.obligation];
    met(&dataset.id, rules, caller, later, now)
}

/// Whether `caller` still meets the conditions of its `agreement`.
pub fn still_met(
    agreement: &Agreement,
    caller: &Caller,
    later: &CheckedLater,
    now: DateTime<Utc>,
) -> Result<(), Refusal> {
    let rules = [
        &agreement.permission,
        &agreement.prohibition,
        &agreement.obligation,
    ];
    met(&agreement.target, rules, caller, later, now)
}

/// Each action the permissions name must be allowed to `caller`: agreeing
/// gives them all.
fn met(
    dataset: &str,
    [permissions, prohibitions, obligations]: [&Vec<Rule>; 3],
    caller: &Caller,
    later: &CheckedLater,
    now: DateTime<Utc>,
) -> Result<(), Refusal> {
    if permissions.is_empty() {
        return Err(Refusal::PermitsNothing);
    }
    if let Some(duty) = obligations.iter().find(|o| !later.has(&o.action)) {
        return Err(Refusal::Unsupported(format!("the duty '{}'", duty.action)));
    }
    let policy = WirePolicy {
        id: dataset.to_string(),
        kind: "Set".to_string(),
        assigner: String::new(),
        assignee: None,
        // What is checked later is taken as met here.
        permissions: permissions
            .iter()
            .map(|p| rule(p, true, caller, later).map(|(rule, _)| rule))
            .collect::<Result<_, _>>()?,
        // A prohibition that also depends on it is wholly checked later: it
        // can't be said to apply now.
        prohibitions: prohibitions
            .iter()
            .map(|p| rule(p, false, caller, later))
            .filter_map(|p| match p {
                Ok((_, true)) => None,
                Ok((rule, false)) => Some(Ok(rule)),
                Err(e) => Some(Err(e)),
            })
            .collect::<Result<_, _>>()?,
        obligations: vec![],
        conflict: ConflictStrategy::Prohibit,
        inherit_from: None,
        profile: vec![],
    };
    let actions: BTreeSet<&str> = permissions.iter().map(|p| term(&p.action)).collect();
    let named = permissions.iter().chain(prohibitions);
    let named: BTreeSet<&str> = named.flat_map(|r| included_in(term(&r.action))).collect();
    for action in actions {
        let answer = evaluate_request(&Request {
            dataset_id: dataset.to_string(),
            action: action.to_string(),
            config: RequestConfig {
                type_: "odrl:Profile".to_string(),
                id: "https://ds42.org/ontologies/ds-control-plane-rs#offer-v1".to_string(),
                actions: named.iter().map(|a| declared(a)).collect(),
                duty_mode: DutyMode::Deny,
                behaviour: Behaviour::Closed,
                party_identity_claim: None,
                agreement_assignee_claim: None,
            },
            policies: vec![policy.clone()],
            claims: claims(caller, now),
            asset_collections: vec![],
            party_collections: vec![],
            context: None,
        });
        tracing::debug!(%dataset, caller = ?caller.did, %action, reason = %answer.reason, "conditions evaluated");
        match answer.decision {
            WireDecision::Allow => {}
            WireDecision::Deny => return Err(Refusal::NotMet),
            WireDecision::Error => return Err(Refusal::Unsupported(answer.reason)),
        }
    }
    Ok(())
}

/// The action that ODRL includes `action` in: a prohibition of `use` is one of
/// `read` too.
fn parent(action: &str) -> Option<&'static str> {
    match action {
        "use" | "transfer" => None,
        "sell" | "give" => Some("transfer"),
        "display" => Some("play"),
        "extract" => Some("reproduce"),
        _ => Some("use"),
    }
}

/// `action`, then every action it is included in, however far.
fn included_in(action: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(action), |a| parent(a))
}

fn declared(action: &str) -> WireActionDecl {
    WireActionDecl {
        id: action.to_string(),
        included_in: parent(action).map(|id| WireNodeRef { id: id.to_string() }),
    }
}

/// `rule`, a permission if it `permits`, for the engine: without the constraints
/// that are checked later, and whether it had any.
fn rule(
    rule: &Rule,
    permits: bool,
    caller: &Caller,
    later: &CheckedLater,
) -> Result<(odrl_engine::Rule, bool), Refusal> {
    let (put_off, judged): (Vec<_>, Vec<_>) = rule
        .constraint
        .iter()
        .partition(|c| later.has(&c.left_operand));
    let constraints = judged
        .into_iter()
        .map(|c| {
            if caller.did.is_none() && conditions::about_caller(term(&c.left_operand)) {
                let why = format!("'{}' without DCP: no caller is known", c.left_operand);
                return Err(Refusal::Unsupported(why));
            }
            constraint(c, permits).map_err(Refusal::Unsupported)
        })
        .collect::<Result<_, _>>()?;
    let rule = odrl_engine::Rule::new(term(&rule.action), constraints);
    Ok((rule, !put_off.is_empty()))
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    const DATASET: &str = "urn:d";

    fn offer(id: &str, terms: Value) -> Offer {
        let mut offer = terms;
        offer["@id"] = json!(id);
        serde_json::from_value(offer).unwrap()
    }

    fn dataset(offers: Vec<Offer>) -> Dataset {
        Dataset {
            id: DATASET.to_string(),
            type_: "Dataset".to_string(),
            has_policy: offers,
            distribution: vec![],
            properties: Default::default(),
        }
    }

    fn member() -> Caller {
        Caller {
            did: Some("did:web:me".to_string()),
            credentials: vec![("did:web:issuer".to_string(), vec!["Member".to_string()])],
        }
    }

    fn when(operand: &str, operator: &str, right: Value) -> Value {
        json!({"leftOperand": operand, "operator": operator, "rightOperand": right})
    }

    fn may(action: &str, constraint: Value) -> Value {
        json!({"action": action, "constraint": constraint})
    }

    fn now() -> DateTime<Utc> {
        "2026-06-01T12:00:00Z".parse().unwrap()
    }

    fn judged(terms: Value, caller: &Caller, later: &str) -> Result<(), Refusal> {
        let offer = offer("urn:o", terms);
        let later = CheckedLater::parse(later).unwrap();
        judge(&dataset(vec![offer.clone()]), &offer, caller, &later, now())
    }

    fn unsupported(answer: Result<(), Refusal>) -> bool {
        matches!(answer, Err(Refusal::Unsupported(_)))
    }

    #[test]
    fn only_a_published_offer_with_its_terms_is_agreed_to() {
        let read = json!({"permission": [{"action": "read"}, {"action": "use"}]});
        let published = dataset(vec![
            offer("urn:o1", json!({"permission": [{"action": "read"}]})),
            offer("urn:o2", read),
        ]);
        let ask = |id, terms| {
            let later = CheckedLater::default();
            judge(&published, &offer(id, terms), &member(), &later, now())
        };
        let same = json!({"permission": [{"action": "odrl:use"}, {"action": "read"}]});
        assert_eq!(ask("urn:o2", same.clone()), Ok(()));
        // Another's id, one that doesn't exist, more rights, fewer duties.
        assert_eq!(ask("urn:o1", same.clone()), Err(Refusal::NotPublished));
        assert_eq!(ask("urn:o3", same), Err(Refusal::NotPublished));
        let wider =
            json!({"permission": [{"action": "read"}, {"action": "use"}, {"action": "sell"}]});
        assert_eq!(ask("urn:o2", wider), Err(Refusal::NotPublished));
    }

    #[test]
    fn dropping_a_condition_a_prohibition_or_a_duty_is_another_offer() {
        let full = json!({
            "permission": [may("use", json!([when("dateTime", "lt", json!("2027-01-01T00:00:00Z"))]))],
            "prohibition": [{"action": "sell"}],
            "obligation": [{"action": "delete"}]
        });
        let published = dataset(vec![offer("urn:o", full.clone())]);
        let later = CheckedLater::parse("delete").unwrap();
        let ask = |terms| judge(&published, &offer("urn:o", terms), &member(), &later, now());
        assert_eq!(ask(full.clone()), Ok(()));
        for path in ["/permission/0/constraint", "/prohibition", "/obligation"] {
            let mut less = full.clone();
            *less.pointer_mut(path).unwrap() = json!([]);
            assert_eq!(ask(less), Err(Refusal::NotPublished), "{path}");
        }
    }

    #[test]
    fn the_caller_must_meet_the_conditions() {
        let member_of = |issuer: &str| {
            let credential = json!(format!("Member@{issuer}"));
            json!({"permission": [may("use", json!([when("credential", "eq", credential)]))]})
        };
        assert_eq!(judged(member_of("did:web:issuer"), &member(), ""), Ok(()));
        let other = judged(member_of("did:web:other"), &member(), "");
        assert_eq!(other, Err(Refusal::NotMet));
        let until = |date: &str| json!({"permission": [may("use", json!([when("odrl:dateTime", "odrl:lt", json!(date))]))]});
        assert_eq!(judged(until("2026-06-02T00:00:00Z"), &member(), ""), Ok(()));
        let over = judged(until("2026-05-31T00:00:00Z"), &member(), "");
        assert_eq!(over, Err(Refusal::NotMet));
    }

    /// Agreeing gives every permission, so one that isn't met is enough.
    #[test]
    fn every_action_must_be_allowed() {
        let not_me = json!([when("participant", "neq", json!("did:web:me"))]);
        let both = json!({"permission": [{"action": "read"}, may("distribute", not_me.clone())]});
        assert_eq!(judged(both, &member(), ""), Err(Refusal::NotMet));
        // Of two permissions for one action, one is enough.
        let either = json!({"permission": [{"action": "read"}, may("read", not_me)]});
        assert_eq!(judged(either, &member(), ""), Ok(()));
    }

    #[test]
    fn a_prohibition_wins_also_over_the_actions_it_includes() {
        let me = json!([when("participant", "eq", json!("did:web:me"))]);
        let offer = |action: &str, constraint: Value| json!({"permission": [{"action": "read"}], "prohibition": [may(action, constraint)]});
        assert_eq!(
            judged(offer("use", me.clone()), &member(), ""),
            Err(Refusal::NotMet)
        );
        assert_eq!(
            judged(offer("read", me.clone()), &member(), ""),
            Err(Refusal::NotMet)
        );
        // What is forbidden isn't what is given.
        assert_eq!(judged(offer("distribute", me), &member(), ""), Ok(()));
        let others = json!([when("participant", "neq", json!("did:web:me"))]);
        assert_eq!(judged(offer("use", others), &member(), ""), Ok(()));
    }

    /// Through every action between the two.
    #[test]
    fn a_prohibition_includes_what_odrl_says_it_does() {
        for (permitted, prohibited) in [
            ("display", "play"),
            ("extract", "reproduce"),
            ("display", "use"),
            ("extract", "odrl:use"),
            ("sell", "transfer"),
        ] {
            let terms = json!({"permission": [{"action": permitted}], "prohibition": [{"action": prohibited}]});
            let answer = judged(terms, &member(), "");
            assert_eq!(answer, Err(Refusal::NotMet), "{permitted}, {prohibited}");
        }
        let apart = json!({"permission": [{"action": "display"}], "prohibition": [{"action": "reproduce"}]});
        assert_eq!(judged(apart, &member(), ""), Ok(()));
    }

    /// "Use, but don't distribute" can be agreed to: the agreement says so.
    #[test]
    fn a_narrower_prohibition_is_kept_in_the_agreement() {
        let terms =
            json!({"permission": [{"action": "use"}], "prohibition": [{"action": "distribute"}]});
        assert_eq!(judged(terms, &member(), ""), Ok(()));
    }

    #[test]
    fn what_permits_nothing_is_refused() {
        let terms = json!({"prohibition": [{"action": "use"}]});
        assert_eq!(judged(terms, &member(), ""), Err(Refusal::PermitsNothing));
        let agreement = serde_json::from_value(json!({
            "@id": "a", "target": DATASET, "timestamp": "2026-12-24T00:00:00Z",
            "assigner": "p", "assignee": "c", "prohibition": [{"action": "use"}]
        }));
        let later = CheckedLater::default();
        let answer = still_met(&agreement.unwrap(), &member(), &later, now());
        assert_eq!(answer, Err(Refusal::PermitsNothing));
    }

    #[test]
    fn what_cannot_be_judged_is_refused_unless_it_is_checked_later() {
        let purpose = json!([when("purpose", "eq", json!("research"))]);
        let in_permission = json!({"permission": [may("use", purpose.clone())]});
        let in_prohibition =
            json!({"permission": [{"action": "use"}], "prohibition": [may("use", purpose)]});
        let duty = json!({"permission": [{"action": "use"}], "obligation": [{"action": "delete"}]});
        for terms in [in_permission, in_prohibition, duty] {
            assert!(unsupported(judged(terms.clone(), &member(), "")), "{terms}");
            assert_eq!(judged(terms, &member(), "odrl:purpose, delete"), Ok(()));
        }
    }

    /// Putting one condition off doesn't put off those beside it.
    #[test]
    fn the_other_conditions_of_a_rule_are_still_judged() {
        let constraint = json!([
            when("purpose", "eq", json!("research")),
            when("participant", "eq", json!("did:web:other"))
        ]);
        let terms = json!({"permission": [may("use", constraint)]});
        assert_eq!(judged(terms, &member(), "purpose"), Err(Refusal::NotMet));
    }

    #[test]
    fn a_condition_that_is_not_well_written_is_refused() {
        for wrong in [
            when("dateTime", "eq", json!("2026-06-02T00:00:00Z")),
            when("dateTime", "lt", json!("tomorrow")),
            // Dates the engine can't read, which it takes as a condition not met.
            when("dateTime", "lt", json!("9999-12-31T23:59:59-05:00")),
            when("dateTime", "gt", json!("0000-01-01T00:00:00+05:00")),
            when("dateTime", "lt", json!("2030-12-31T23:59:60Z")),
            when("participant", "like", json!("did:web:me")),
        ] {
            let terms = json!({"permission": [{"action": "use"}], "prohibition": [may("use", json!([wrong]))]});
            assert!(unsupported(judged(terms.clone(), &member(), "")), "{terms}");
        }
    }

    /// Connectors write one value in several ways once they have read it.
    #[test]
    fn a_list_of_one_value_is_that_value() {
        let me =
            |right| json!({"permission": [may("use", json!([when("participant", "eq", right)]))]});
        assert_eq!(judged(me(json!(["did:web:me"])), &member(), ""), Ok(()));
        let two = me(json!(["did:web:me", "did:web:other"]));
        assert!(unsupported(judged(two, &member(), "")));
    }

    /// An action of a profile, under its bare name or its IRI.
    #[test]
    fn any_action_can_be_offered() {
        for action in ["start", "https://example.org/actions#start"] {
            let free = json!({"permission": [{"action": action}]});
            assert_eq!(judged(free.clone(), &member(), ""), Ok(()), "{action}");
            let mut forbidden = free;
            forbidden["prohibition"] = json!([{"action": "use"}]);
            let answer = judged(forbidden, &member(), "");
            assert_eq!(answer, Err(Refusal::NotMet), "{action}");
        }
    }

    /// A caller can always leave a credential out.
    #[test]
    fn no_rule_favours_who_lacks_a_credential() {
        let on = |operator| when("odrl:credentialType", operator, json!("Banned"));
        let permission = json!({"permission": [may("use", json!([on("neq")]))]});
        assert!(unsupported(judged(permission, &member(), "")));
        let unless = |operator| json!({"permission": [{"action": "use"}], "prohibition": [may("use", json!([on(operator)]))]});
        assert!(unsupported(judged(unless("eq"), &member(), "")));
        assert_eq!(
            judged(unless("odrl:neq"), &member(), ""),
            Err(Refusal::NotMet)
        );
    }

    /// Without DCP, "not this participant" would be true of everyone.
    #[test]
    fn nothing_is_said_of_an_unknown_caller() {
        let not_them = json!([when("participant", "neq", json!("did:web:bad"))]);
        let terms = json!({"permission": [may("use", not_them)]});
        assert!(unsupported(judged(terms, &Caller::default(), "")));
        let free = json!({"permission": [{"action": "use"}]});
        assert_eq!(judged(free, &Caller::default(), ""), Ok(()));
    }

    #[test]
    fn a_term_judged_here_cannot_be_put_off() {
        assert!(CheckedLater::parse("purpose, odrl:dateTime").is_err());
        assert!(CheckedLater::parse("credential").is_err());
        assert_eq!(CheckedLater::parse(" , "), Ok(CheckedLater::default()));
    }
}
