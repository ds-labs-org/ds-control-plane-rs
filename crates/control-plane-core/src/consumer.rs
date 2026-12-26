//! What this connector keeps when it is the Consumer: the negotiations it
//! asked a Provider for and the transfers it requested under the resulting
//! agreements. Both are keyed by its own `consumerPid`; the Provider's
//! `providerPid` is only known once it has answered. The state machines are
//! the ones of [`crate::negotiation`] and [`crate::transfer`].

use serde_json::Value;

use crate::common::{Agreement, Constraint, Offer, Rule};
use crate::negotiation::{self, NegotiationError, NegotiationState};
use crate::transfer::{self, DataFlow, FlowProgress, TransferError, TransferState};

/// A negotiation this connector started.
#[derive(Debug, Clone, PartialEq)]
pub struct ConsumerNegotiation {
    pub consumer_pid: String,
    pub provider_pid: Option<String>,
    /// The Provider's participant id: its DID with DCP on, and then the
    /// only participant whose messages are accepted.
    pub provider_id: String,
    /// The Provider's DSP base URL.
    pub provider_address: String,
    pub state: NegotiationState,
    /// What this connector asked for or accepted last, which an agreement
    /// must match.
    pub offer: Offer,
    /// The Provider's offer, while it waits for a decision.
    pub counter_offer: Option<Offer>,
    /// The `@id` of the message that brought the last offer, if it had one.
    pub offer_message: Option<String>,
    pub agreement: Option<Agreement>,
    /// Verify a matching agreement without being asked to.
    pub auto_verify: bool,
    /// Why it ended, or why the last step failed.
    pub error: Option<String>,
}

impl ConsumerNegotiation {
    pub fn new(
        consumer_pid: impl Into<String>,
        provider_id: impl Into<String>,
        provider_address: impl Into<String>,
        offer: Offer,
    ) -> Self {
        Self {
            consumer_pid: consumer_pid.into(),
            provider_pid: None,
            provider_id: provider_id.into(),
            provider_address: provider_address.into(),
            state: NegotiationState::Requested,
            offer,
            counter_offer: None,
            offer_message: None,
            agreement: None,
            auto_verify: true,
            error: None,
        }
    }

    /// Moves to `to`, or changes nothing if that is not a valid step.
    pub fn transition(&mut self, to: NegotiationState) -> Result<(), NegotiationError> {
        if !negotiation::is_valid_transition(self.state, to) {
            return Err(NegotiationError::InvalidTransition {
                from: self.state,
                to,
            });
        }
        self.state = to;
        Ok(())
    }

    /// The Provider made a counter-offer, in a message with the `@id`
    /// `message`. The same message again changes nothing: the Provider
    /// repeats it if it did not get the answer.
    pub fn offered(
        &mut self,
        offer: Offer,
        message: Option<String>,
    ) -> Result<(), NegotiationError> {
        if message.is_some() && message == self.offer_message {
            return Ok(());
        }
        self.transition(NegotiationState::Offered)?;
        self.counter_offer = Some(offer);
        self.offer_message = message;
        Ok(())
    }

    /// Accepts the Provider's offer.
    pub fn accept(&mut self) -> Result<(), NegotiationError> {
        if self.counter_offer.is_none() {
            return Err(NegotiationError::NoOffer);
        }
        self.transition(NegotiationState::Accepted)?;
        if let Some(offer) = self.counter_offer.take() {
            self.offer = offer;
        }
        Ok(())
    }

    /// Answers the Provider's offer with another one.
    pub fn request(&mut self, offer: Offer) -> Result<(), NegotiationError> {
        self.transition(NegotiationState::Requested)?;
        self.offer = offer;
        self.counter_offer = None;
        Ok(())
    }

    /// Takes the Provider's `agreement`, which must have no [`mismatch`]
    /// with [`Self::offer`]: that is for the caller to check.
    pub fn agreed(&mut self, agreement: Agreement) -> Result<(), NegotiationError> {
        self.transition(NegotiationState::Agreed)?;
        self.agreement = Some(agreement);
        Ok(())
    }
}

/// How `agreement` differs from `offer`, if it does: the dataset, and every
/// permission, prohibition and obligation, in any order.
pub fn mismatch(offer: &Offer, agreement: &Agreement) -> Option<String> {
    if offer.target.as_deref() != Some(agreement.target.as_str()) {
        return Some(format!(
            "the agreement is about '{}', not what was asked for",
            agreement.target
        ));
    }
    [
        ("permissions", &offer.permission, &agreement.permission),
        ("prohibitions", &offer.prohibition, &agreement.prohibition),
        ("obligations", &offer.obligation, &agreement.obligation),
    ]
    .into_iter()
    .find(|(_, asked, given)| !same_rules(asked, given))
    .map(|(what, _, _)| format!("the agreement's {what} are not those asked for"))
}

/// Whether two offers have the same rules, in any order. Neither their ids nor
/// what they are about are compared.
pub fn same_terms(a: &Offer, b: &Offer) -> bool {
    same_rules(&a.permission, &b.permission)
        && same_rules(&a.prohibition, &b.prohibition)
        && same_rules(&a.obligation, &b.obligation)
}

/// An ODRL term without its namespace: `odrl:use`, its IRI and `use` are
/// the same term.
pub fn term(value: &str) -> &str {
    value
        .strip_prefix("odrl:")
        .or_else(|| value.strip_prefix("http://www.w3.org/ns/odrl/2/"))
        .unwrap_or(value)
}

/// Whether `a` and `b` hold the same items, whatever their order.
fn same_items<T>(a: &[T], b: &[T], same: impl Fn(&T, &T) -> bool) -> bool {
    let mut left: Vec<&T> = b.iter().collect();
    a.len() == b.len()
        && a.iter()
            .all(|x| match left.iter().position(|y| same(x, y)) {
                Some(at) => {
                    left.swap_remove(at);
                    true
                }
                None => false,
            })
}

fn same_constraint(a: &Constraint, b: &Constraint) -> bool {
    term(&a.left_operand) == term(&b.left_operand)
        && term(&a.operator) == term(&b.operator)
        && same_operand(
            &a.right_operand,
            &b.right_operand,
            ["isAnyOf", "isAllOf", "isNoneOf"].contains(&term(&a.operator)),
        )
}

/// Whether `a` and `b` are one value, which connectors write in several ways
/// once they have read it: JSON-LD has `["x"]`, `{"@value": "x"}` and `"x"` mean
/// the same, and EDC sends `true` back as `"true"`. The order counts unless it
/// `is_set`.
fn same_operand(a: &Value, b: &Value, is_set: bool) -> bool {
    match (bare(a), bare(b)) {
        (Value::Array(a), Value::Array(b)) if is_set => {
            same_items(a, b, |x, y| same_operand(x, y, false))
        }
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(x, y)| same_operand(x, y, false))
        }
        (Value::Bool(flag), Value::String(text)) | (Value::String(text), Value::Bool(flag)) => {
            *text == flag.to_string()
        }
        // `5` and `5.0`. Large integers are only equal if they are exactly.
        (Value::Number(x), Value::Number(y)) if x.is_f64() != y.is_f64() => {
            x.as_f64() == y.as_f64()
        }
        (a, b) => a == b,
    }
}

fn bare(value: &Value) -> &Value {
    match value {
        Value::Array(items) if items.len() == 1 => bare(&items[0]),
        Value::Object(fields) if fields.len() == 1 => fields.get("@value").map_or(value, bare),
        _ => value,
    }
}

fn same_rules(a: &[Rule], b: &[Rule]) -> bool {
    same_items(a, b, |x, y| {
        term(&x.action) == term(&y.action)
            && same_items(&x.constraint, &y.constraint, same_constraint)
    })
}

/// A transfer this connector requested.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsumerTransfer {
    pub consumer_pid: String,
    pub provider_pid: Option<String>,
    /// As in [`ConsumerNegotiation::provider_id`].
    pub provider_id: String,
    pub provider_address: String,
    pub agreement_id: String,
    pub format: String,
    pub state: TransferState,
    /// The flow on this connector's own data plane; `None` when there is
    /// none, and the caller reads the data itself. While the transfer is
    /// `REQUESTED`: `Starting`, the data plane is being asked to prepare;
    /// `Accepted`, it is preparing; `Open`, it is ready and the Provider
    /// has been asked.
    pub data_flow: Option<DataFlow>,
    /// The Provider pushes the data to an address of this connector's data
    /// plane, instead of giving one to fetch it from.
    pub push: bool,
    pub error: Option<String>,
}

impl ConsumerTransfer {
    pub fn new(
        consumer_pid: impl Into<String>,
        provider_id: impl Into<String>,
        provider_address: impl Into<String>,
        agreement_id: impl Into<String>,
        format: impl Into<String>,
    ) -> Self {
        Self {
            consumer_pid: consumer_pid.into(),
            provider_pid: None,
            provider_id: provider_id.into(),
            provider_address: provider_address.into(),
            agreement_id: agreement_id.into(),
            format: format.into(),
            state: TransferState::Requested,
            data_flow: None,
            push: false,
            error: None,
        }
    }

    pub fn transition(&mut self, to: TransferState) -> Result<(), TransferError> {
        if !transfer::is_valid_transition(self.state, to) {
            return Err(TransferError::InvalidTransition {
                from: self.state,
                to,
            });
        }
        self.state = to;
        Ok(())
    }

    pub fn progress(&self) -> Option<FlowProgress> {
        self.data_flow.as_ref().map(|f| f.progress)
    }

    pub fn set_progress(&mut self, progress: FlowProgress) {
        if let Some(flow) = &mut self.data_flow {
            flow.progress = progress;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn offer(permission: serde_json::Value) -> Offer {
        serde_json::from_value(json!({"@id": "o", "target": "d", "permission": permission}))
            .unwrap()
    }

    fn agreement(permission: serde_json::Value) -> Agreement {
        serde_json::from_value(json!({
            "@id": "a", "target": "d", "timestamp": "2026-12-24T00:00:00Z",
            "assigner": "p", "assignee": "c", "permission": permission
        }))
        .unwrap()
    }

    #[test]
    fn an_agreement_matches_whatever_the_order_and_the_spelling() {
        let one = json!({"leftOperand": "purpose", "operator": "eq", "rightOperand": "x"});
        let two = json!({"leftOperand": "odrl:count", "operator": "odrl:lteq", "rightOperand": 5});
        let asked = offer(json!([
            {"action": "use", "constraint": [one, two]}, {"action": "read"}
        ]));
        let given = agreement(json!([
            {"action": "odrl:read"},
            {"action": "http://www.w3.org/ns/odrl/2/use", "constraint": [
                {"leftOperand": "count", "operator": "lteq", "rightOperand": 5}, one
            ]}
        ]));
        assert_eq!(mismatch(&asked, &given), None);
    }

    #[test]
    fn an_agreement_with_other_terms_does_not_match() {
        let asked = offer(json!([{"action": "use"}, {"action": "read"}]));
        for permission in [
            json!([{"action": "use"}]),
            json!([{"action": "use"}, {"action": "use"}]),
            json!([{"action": "use"}, {"action": "read"}, {"action": "read"}]),
        ] {
            assert!(mismatch(&asked, &agreement(permission)).is_some());
        }
        let mut stricter = agreement(json!([{"action": "use"}, {"action": "read"}]));
        assert_eq!(mismatch(&asked, &stricter), None);
        stricter.obligation = vec![Rule::default()];
        assert!(mismatch(&asked, &stricter).is_some());
        stricter.obligation.clear();
        stricter.target = "other".to_string();
        assert!(mismatch(&asked, &stricter).is_some());
    }

    #[test]
    fn an_operand_is_the_same_however_it_is_written() {
        let same = |operator: &str, a: &Value, b: &Value| {
            let with = |right: &Value| {
                let constraint =
                    json!({"leftOperand": "x", "operator": operator, "rightOperand": right});
                offer(json!([{"action": "use", "constraint": [constraint]}]))
            };
            same_terms(&with(a), &with(b))
        };
        for (a, b) in [
            (json!(["a"]), json!("a")),
            (json!({"@value": "a"}), json!("a")),
            (json!([{"@value": "a"}, "b"]), json!(["a", "b"])),
            (json!(5.0), json!(5)),
            (json!(true), json!("true")),
        ] {
            assert!(same("isAnyOf", &a, &b) && same("eq", &b, &a), "{a}, {b}");
        }
        let (one, other) = (json!(["a", "b"]), json!(["b", "a"]));
        assert!(same("odrl:isAnyOf", &one, &other));
        assert!(!same("eq", &one, &other));
        for (a, b) in [
            (json!(["a", "b"]), json!("a")),
            (json!(["a", "a"]), json!(["a", "b"])),
            (json!([]), json!("a")),
            (json!(5), json!("5")),
            (json!(5.5), json!(5)),
            (json!(9007199254740993_u64), json!(9007199254740992_u64)),
            (json!({"@value": "a", "@type": "t"}), json!("a")),
            (json!(false), json!("true")),
        ] {
            assert!(!same("isAnyOf", &a, &b) && !same("eq", &b, &a), "{a}, {b}");
        }
    }

    #[test]
    fn the_accepted_offer_is_the_one_an_agreement_is_held_against() {
        let mut n = ConsumerNegotiation::new("c", "p", "http://p", offer(json!([])));
        assert!(n.accept().is_err());
        let counter = offer(json!([{"action": "read"}]));
        n.offered(counter.clone(), None).unwrap();
        assert!(n.agreed(agreement(json!([]))).is_err());
        assert!(n.agreement.is_none());
        n.accept().unwrap();
        assert_eq!((n.offer, n.counter_offer), (counter, None));
    }
}
