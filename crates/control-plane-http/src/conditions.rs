//! What a policy can test about a caller, for the access policies
//! ([`crate::access`]) and for the offers ([`crate::offers`]).
//! `ds-odrl-engine-rs` decides; this gives it what it compares.

use chrono::{DateTime, SecondsFormat, Utc};
use control_plane_core::common::Constraint;
use control_plane_core::consumer::term;
use control_plane_dcp::VerifiedCredential;
use odrl_engine::{ClaimValue, Claims};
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

/// Every operand there is.
pub const OPERANDS: [&str; 5] = [
    PARTICIPANT,
    CREDENTIAL_TYPE,
    CREDENTIAL_ISSUER,
    CREDENTIAL,
    DATE_TIME,
];

/// Whether the operand `name` says something of the caller, which is unknown
/// with DCP off.
pub fn about_caller(name: &str) -> bool {
    name != DATE_TIME && OPERANDS.contains(&name)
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
        (
            DATE_TIME,
            now.to_rfc3339_opts(SecondsFormat::Secs, true).into(),
        ),
    ]
    .into_iter()
    .map(|(operand, value)| (operand.to_string(), value))
    .collect()
}

/// Whether `c` can be a condition of a permission if it `permits`, else of a
/// prohibition; or why not. Only what this control plane asks: the reader of the
/// engine refuses what the engine can't judge ([`crate::policies`]).
pub fn check(c: &Constraint, permits: bool) -> Result<(), String> {
    let (operand, operator) = (term(&c.left_operand), term(&c.operator));
    let right = &c.right_operand;
    let refuse = |why: &str| Err(format!("{operand} {} {right}: {why}", c.operator));
    if !OPERANDS.contains(&operand) {
        let there_are = OPERANDS.join(", ");
        return refuse(&format!("no such operand; there are {there_are}"));
    }
    // A caller chooses which credentials it shows, so lacking one proves
    // nothing: no rule may be to the advantage of who lacks it.
    let on_credentials = about_caller(operand) && operand != PARTICIPANT;
    let negative = ["neq", "isNoneOf"].contains(&operator);
    if on_credentials && negative == permits {
        return refuse(if permits {
            "a caller may leave a credential out, so a permission can't ask that it has none (neq, isNoneOf)"
        } else {
            "a caller may leave a credential out, so a prohibition can only be on not having it (neq, isNoneOf)"
        });
    }
    let values: Vec<Option<&str>> = match right {
        Value::Array(values) => values.iter().map(Value::as_str).collect(),
        single => vec![single.as_str()],
    };
    if operand == DATE_TIME {
        if !["lt", "lteq", "gt", "gteq"].contains(&operator) {
            return refuse("a date is compared with lt, lteq, gt or gteq");
        }
        let dated = |v: &Option<&str>| v.is_some_and(|v| DateTime::parse_from_rfc3339(v).is_ok());
        if !values.iter().all(dated) {
            return refuse("not a date and time with its offset (RFC 3339)");
        }
    } else {
        if !["eq", "neq", "isAnyOf", "isAllOf", "isNoneOf"].contains(&operator) {
            return refuse("use eq, neq, isAnyOf, isAllOf or isNoneOf");
        }
        if !values.iter().all(|v| v.is_some_and(valid)) {
            return refuse("not a text without commas, or a list of them");
        }
    }
    Ok(())
}

fn valid(value: &str) -> bool {
    !value.is_empty() && !value.contains(',') && value.trim() == value
}
