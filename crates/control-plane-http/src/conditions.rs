//! What a policy can test about a caller, for the access policies
//! ([`crate::access`]) and for the offers ([`crate::offers`]).
//! `ds-odrl-engine-rs` decides; this gives it what it compares.

use chrono::{DateTime, Datelike, SecondsFormat, Timelike, Utc};
use control_plane_core::common::Constraint;
use control_plane_core::consumer::term;
use control_plane_dcp::VerifiedCredential;
use odrl_engine::{ClaimValue, Claims, Operator};
use serde_json::Value;

/// The caller's DID.
pub const PARTICIPANT: &str = "participant";
/// The types of its credentials, and their issuers.
pub const CREDENTIAL_TYPE: &str = "credentialType";
pub const CREDENTIAL_ISSUER: &str = "credentialIssuer";
/// Each credential as `<type>@<issuer>`: tested apart, a type and an issuer may
/// come from two credentials.
pub const CREDENTIAL: &str = "credential";
pub const DATE_TIME: &str = "dateTime";

/// Whether [`constraint`] knows the operand `name`.
pub fn known(name: &str) -> bool {
    name == DATE_TIME || about_caller(name)
}

/// Whether the operand `name` says something of the caller, which is unknown
/// with DCP off.
pub fn about_caller(name: &str) -> bool {
    [PARTICIPANT, CREDENTIAL_TYPE, CREDENTIAL_ISSUER, CREDENTIAL].contains(&name)
}

/// Who asks: what DCP verified, or nothing with DCP off.
#[derive(Debug, Clone, Default)]
pub struct Caller {
    pub did: Option<String>,
    /// The issuer and the types of each of its credentials.
    pub credentials: Vec<(String, Vec<String>)>,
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

/// Every operand, always: the engine takes a test on one it isn't given as not
/// met, which would undo a prohibition.
pub fn claims(caller: &Caller, now: DateTime<Utc>) -> Claims {
    let credentials = || {
        let all = caller.credentials.iter();
        all.flat_map(|(issuer, types)| types.iter().map(move |ty| (issuer, ty)))
    };
    let issuers = caller.credentials.iter().map(|(issuer, _)| issuer.clone());
    [
        (
            PARTICIPANT,
            ClaimValue::from(caller.did.as_deref().unwrap_or_default()),
        ),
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

/// Whether the engine reads `date` once written by [`utc`]: it takes one it
/// can't as a condition that isn't met, which would undo a prohibition.
fn readable(date: DateTime<Utc>) -> bool {
    let leap_second = date.nanosecond() >= 1_000_000_000;
    (0..=9999).contains(&date.year()) && !leap_second
}

/// `c` for the engine, in a permission if it `permits`, else in a prohibition;
/// or why it can't be judged as written.
pub fn constraint(c: &Constraint, permits: bool) -> Result<odrl_engine::Constraint, String> {
    let (operand, right) = (term(&c.left_operand), &c.right_operand);
    let refuse = |why: &str| Err(format!("{operand} {} {right}: {why}", c.operator));
    // A caller chooses which credentials it shows, so lacking one proves
    // nothing: no rule may be to the advantage of who lacks it.
    let on_credentials = [CREDENTIAL, CREDENTIAL_TYPE, CREDENTIAL_ISSUER].contains(&operand);
    let negative = ["neq", "isNoneOf"].contains(&term(&c.operator));
    if on_credentials && negative == permits {
        return refuse(if permits {
            "a caller may leave a credential out, so a permission can't ask that it has none (neq, isNoneOf)"
        } else {
            "a caller may leave a credential out, so a prohibition can only be on not having it (neq, isNoneOf)"
        });
    }
    let (operator, right) = match operand {
        DATE_TIME => {
            let operator = match term(&c.operator) {
                "lt" => Operator::Lt,
                "lteq" => Operator::Lteq,
                "gt" => Operator::Gt,
                "gteq" => Operator::Gteq,
                _ => return refuse("a date is compared with lt, lteq, gt or gteq"),
            };
            match right.as_str().map(DateTime::parse_from_rfc3339) {
                Some(Ok(date)) if readable(date.to_utc()) => (operator, utc(date.to_utc())),
                _ => {
                    return refuse(
                        "not a date and time with its offset (RFC 3339), of the years 0 to 9999",
                    );
                }
            }
        }
        PARTICIPANT | CREDENTIAL_TYPE | CREDENTIAL_ISSUER | CREDENTIAL => {
            let (operator, list) = match term(&c.operator) {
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
                Some(v) if !v.is_empty() && v.iter().all(|v| valid(v)) => (operator, v.join(",")),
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
