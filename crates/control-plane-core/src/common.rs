//! Shared DSP wire types: the JSON-LD context constant, ODRL-flavored
//! rule/constraint/offer/agreement shapes, and the transport-neutral
//! `DataAddress`/`EndpointProperty` pair used by the transfer process
//! protocol. See the spec's
//! [Lower Level Type Definitions](https://eclipse-dataspace-protocol-base.github.io/DataspaceProtocol/HEAD/#lower-level-type-definitions).

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The `2025-1` Dataspace Protocol JSON-LD context, as used verbatim by
/// every example message in the spec's own `artifacts/` fixtures (e.g.
/// `catalog/example/catalog-request-message.json`).
pub const DSP_CONTEXT_URL: &str = "https://w3id.org/dspace/2025/1/context.jsonld";

/// Reads a `@context` that is a single string as an array of one: JSON-LD
/// has them mean the same, and some peers send the string.
pub(crate) fn one_or_many<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    Ok(match OneOrMany::deserialize(deserializer)? {
        OneOrMany::One(context) => vec![context],
        OneOrMany::Many(contexts) => contexts,
    })
}

/// Default value for every message's `@context` field.
pub fn dsp_context() -> Vec<String> {
    vec![DSP_CONTEXT_URL.to_string()]
}

/// An ODRL atomic constraint: `leftOperand operator rightOperand`, e.g.
/// `spatial eq http://example.org/EU`. This bootstrap only models the flat,
/// atomic shape (see the spec's `dataset.json` example) — logical
/// constraint groups (`odrl:and`/`odrl:or`/`odrl:xone`/`odrl:andSequence`)
/// are out of scope for this pass.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Constraint {
    #[serde(rename = "leftOperand")]
    pub left_operand: String,
    pub operator: String,
    #[serde(rename = "rightOperand")]
    pub right_operand: serde_json::Value,
}

/// A single ODRL rule (used as a `permission`, `prohibition`, or
/// `obligation` entry): an `action` plus zero or more `constraint`s.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Rule {
    pub action: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub constraint: Vec<Constraint>,
}

fn offer_type() -> String {
    "Offer".to_string()
}

/// An ODRL `Offer`: the policy shape carried in a `Dataset.hasPolicy`, and
/// as the `offer` property of a `ContractRequestMessage`/
/// `ContractOfferMessage`.
///
/// Per the spec: an `Offer` MUST have a unique `@id`; it MUST NOT carry a
/// `target` when nested in a `Catalog`/`Dataset`, but MUST carry one when
/// used inside a `ContractRequestMessage`/`ContractOfferMessage` — this
/// type does not enforce that distinction itself (both are the same Rust
/// type with an `Option<String>` target), callers are responsible for it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Offer {
    #[serde(rename = "@id")]
    pub id: String,
    #[serde(rename = "@type", default = "offer_type")]
    pub type_: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permission: Vec<Rule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prohibition: Vec<Rule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub obligation: Vec<Rule>,
}

/// The first term of `policy`, an offer or an agreement as it was written, that
/// [`Offer`] and [`Agreement`] can't hold: reading it into them would leave
/// another policy, often a wider one. `also` names the other properties of the
/// policy that the reader keeps, or can do without. `null` and an empty list say
/// nothing, and are let through.
pub fn lost_terms(policy: &Value, also: &[&str]) -> Option<String> {
    let kinds = ["permission", "prohibition", "obligation"];
    let held = ["@id", "@type", "target"].iter().chain(&kinds).chain(also);
    if let Some(why) = lost(policy, "an offer", held) {
        return Some(why);
    }
    for rule in kinds.iter().filter_map(|k| policy.get(k)).flat_map(items) {
        let why = lost(rule, "a rule", &["@type", "action", "constraint"]);
        let constraints = rule.get("constraint").into_iter().flat_map(items);
        let held = ["@type", "leftOperand", "operator", "rightOperand"];
        let mut whys = constraints.filter_map(|c| lost(c, "a constraint", &held));
        if let Some(why) = why.or_else(|| whys.next()) {
            return Some(why);
        }
    }
    None
}

fn items(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().into_iter().flatten()
}

/// Why `object`, which is `what`, would lose something if only `held` were kept.
fn lost<'a>(
    object: &Value,
    what: &str,
    held: impl IntoIterator<Item = &'a &'a str>,
) -> Option<String> {
    let held: Vec<&str> = held.into_iter().copied().collect();
    let empty = |v: &Value| v.is_null() || v.as_array().is_some_and(Vec::is_empty);
    let mut fields = object.as_object()?.iter();
    let (key, _) = fields.find(|(key, value)| !held.contains(&key.as_str()) && !empty(value))?;
    Some(format!("{what} can't have '{key}'"))
}

fn agreement_type() -> String {
    "Agreement".to_string()
}

/// An ODRL `Agreement`, as carried by a `ContractAgreementMessage`. Per the
/// spec, MUST have `target`, `timestamp`, `assigner`, and `assignee`; its
/// rules MUST NOT carry their own `target`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Agreement {
    #[serde(rename = "@id")]
    pub id: String,
    #[serde(rename = "@type", default = "agreement_type")]
    pub type_: String,
    pub target: String,
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub assigner: String,
    pub assignee: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permission: Vec<Rule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prohibition: Vec<Rule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub obligation: Vec<Rule>,
}

fn endpoint_property_type() -> String {
    "EndpointProperty".to_string()
}

/// A single named property of a `DataAddress` (e.g. `authorization`,
/// `authType`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EndpointProperty {
    #[serde(rename = "@type", default = "endpoint_property_type")]
    pub type_: String,
    pub name: String,
    pub value: String,
}

fn data_address_type() -> String {
    "DataAddress".to_string()
}

/// A transport-specific data plane endpoint, carried by a
/// `TransferRequestMessage` (push) or `TransferStartMessage` (pull).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DataAddress {
    #[serde(rename = "@type", default = "data_address_type")]
    pub type_: String,
    #[serde(rename = "endpointType")]
    pub endpoint_type: String,
    pub endpoint: String,
    #[serde(
        rename = "endpointProperties",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub endpoint_properties: Vec<EndpointProperty>,
}

impl DataAddress {
    /// Looks up a named endpoint property's value (e.g. `"authorization"`).
    pub fn property(&self, name: &str) -> Option<&str> {
        self.endpoint_properties
            .iter()
            .find(|p| p.name == name)
            .map(|p| p.value.as_str())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_context_is_a_string_or_an_array_and_always_written_as_an_array() {
        let context = "https://w3id.org/dspace/2025/1/context.jsonld";
        for given in [serde_json::json!(context), serde_json::json!([context])] {
            let message: crate::transfer::TransferStartMessage =
                serde_json::from_value(serde_json::json!({
                    "@context": given,
                    "@type": "TransferStartMessage",
                    "providerPid": "p",
                    "consumerPid": "c"
                }))
                .unwrap();
            let written = serde_json::to_value(&message).unwrap();
            assert_eq!(written["@context"], serde_json::json!([context]));
        }
    }
}
