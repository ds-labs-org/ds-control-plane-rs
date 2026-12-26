//! Checking a counterparty: its Self-Issued ID Token, then the presentation
//! its Credential Service returns and the credentials in it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dcp_core::{
    DidDocument, decode_jws_unverified, find_verifying_key, now_secs, resolve_did,
    service_endpoint_url, verify_jws_signature,
};
use futures_util::{StreamExt, stream};
use serde_json::{Value, json};
use tokio::sync::OnceCell;

use crate::{Access, Dcp, DcpError};

/// How far ahead of this clock an `nbf`/`iat` may be (clock skew).
const LEEWAY_SECS: u64 = 30;

/// The largest Credential Service response the verifier reads.
const MAX_PRESENTATION_RESPONSE_BYTES: usize = 1024 * 1024;

/// The DCP JSON-LD context of a `PresentationQueryMessage`.
const DCP_CONTEXT: &str = "https://w3id.org/dspace-dcp/v1.0/dcp.jsonld";

const VC_TYPE_SCOPE_PREFIX: &str = "org.eclipse.dspace.dcp.vc.type:";

/// The most optional credentials checked in one response, how many at once, and
/// how long for all of them: a caller gives up after 10 s.
const MAX_OPTIONAL_CHECKS: usize = 50;
const OPTIONAL_CHECKS_AT_ONCE: usize = 10;
const OPTIONAL_DEADLINE: Duration = Duration::from_secs(3);

/// A `PresentationResponseMessage`. A presentation that isn't a JWT is a JSON
/// object.
#[derive(serde::Deserialize)]
struct PresentationResponse {
    presentation: Vec<Value>,
}

/// What was fetched for one request, each only once, failures included.
#[derive(Default)]
pub(crate) struct Fetched {
    documents: Once<Arc<DidDocument>>,
    pub(crate) lists: Once<Value>,
}

type Cell<T> = Arc<OnceCell<Result<T, String>>>;
pub(crate) type Once<T> = Mutex<HashMap<String, Cell<T>>>;

/// What `fetch` gave the first time `key` was asked for.
pub(crate) async fn once<T: Clone>(
    all: &Once<T>,
    key: &str,
    fetch: impl Future<Output = Result<T, String>>,
) -> Result<T, String> {
    let cell = all
        .lock()
        .expect("fetch cache lock poisoned")
        .entry(key.to_string())
        .or_default()
        .clone();
    cell.get_or_init(|| fetch).await.clone()
}

/// A Self-Issued ID Token that passed every check.
#[derive(Debug, Clone)]
pub struct VerifiedToken {
    /// The caller's DID (`iss` = `sub`).
    pub participant_did: String,
    /// The `token` claim: the access token for the caller's Credential
    /// Service, forwarded as is.
    pub access_token: Option<String>,
    /// The whole verified payload.
    pub claims: Value,
    /// The caller's resolved DID document.
    document: Arc<DidDocument>,
}

/// A credential that passed every check.
#[derive(Debug, Clone)]
pub struct VerifiedCredential {
    pub id: Option<String>,
    pub issuer: String,
    pub types: Vec<String>,
    /// The verified JWT payload.
    pub claims: Value,
}

/// `@context` of VC Data Model 2.0.
const VC2_CONTEXT: &str = "https://www.w3.org/ns/credentials/v2";

/// The data model of a credential or presentation, one per DCP profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataModel {
    /// `vc11-sl2021/jwt`: the object is the JWT's `vc` or `vp` claim.
    #[cfg(feature = "vc11")]
    V1_1,
    /// `vc20-bssl/jwt`: the JWT's payload is the object (VC-JOSE-COSE).
    V2_0,
}

impl DataModel {
    /// The data model of `payload`, whose object VC 1.1 has in `claim`. As in
    /// EDC, one that could be either is neither.
    fn of(payload: &Value, claim: &str) -> Result<Self, String> {
        let is_vc2 = match payload.get("@context") {
            Some(Value::Array(contexts)) => contexts.iter().any(|c| c == VC2_CONTEXT),
            context => context.is_some_and(|c| c == VC2_CONTEXT),
        };
        match (is_vc2, payload.get(claim)) {
            (true, None) => Ok(Self::V2_0),
            #[cfg(feature = "vc11")]
            (false, Some(Value::Object(_))) => Ok(Self::V1_1),
            _ => Err("not of a supported data model".to_string()),
        }
    }

    #[cfg_attr(not(feature = "vc11"), allow(unused_variables))]
    fn object<'a>(self, payload: &'a Value, claim: &str) -> &'a Value {
        match self {
            #[cfg(feature = "vc11")]
            Self::V1_1 => &payload[claim],
            Self::V2_0 => payload,
        }
    }
}

/// The payload of a credential whose signature, issuer and dates are good.
pub(crate) struct IssuedCredential {
    model: DataModel,
    payload: Value,
}

impl IssuedCredential {
    pub(crate) fn vc(&self) -> &Value {
        self.model.object(&self.payload, "vc")
    }
}

/// What [`check_credential_claims`] reads off a JWT VC payload.
#[derive(Debug, Clone)]
pub struct CredentialClaims {
    pub data_model: DataModel,
    pub id: Option<String>,
    pub issuer: String,
    pub types: Vec<String>,
}

/// The credential type a scope `org.eclipse.dspace.dcp.vc.type:<Type>[:<suffix>]`
/// names, the `ds-identity-hub-rs`/dcp-tck default scope alias.
pub fn credential_type_of_scope(scope: &str) -> Option<String> {
    let rest = scope.strip_prefix(VC_TYPE_SCOPE_PREFIX)?;
    let ty = rest.split(':').next()?;
    (!ty.is_empty()).then(|| ty.to_string())
}

/// The types an unverified credential of either data model claims, whether or
/// not this build supports it.
fn claimed_types(jws: &str) -> Vec<String> {
    let Ok((_, _, payload)) = decode_jws_unverified(jws) else {
        return vec![];
    };
    [&payload["type"], &payload["vc"]["type"]]
        .into_iter()
        .flat_map(|ty| match ty {
            Value::Array(types) => types.as_slice(),
            single => std::slice::from_ref(single),
        })
        .filter_map(|ty| ty.as_str().map(String::from))
        .collect()
}

fn str_claim<'a>(payload: &'a Value, name: &str) -> Option<&'a str> {
    payload.get(name).and_then(Value::as_str)
}

/// Whether the JWT `aud` (a string or a list) names `did`.
fn audience_names(payload: &Value, did: &str) -> bool {
    match payload.get("aud") {
        Some(Value::String(aud)) => aud == did,
        Some(Value::Array(auds)) => auds.iter().any(|a| a.as_str() == Some(did)),
        _ => false,
    }
}

/// `exp` (required), `nbf` and `iat` against `now`.
fn check_times(payload: &Value, now: u64) -> Result<(), DcpError> {
    let exp = payload.get("exp").and_then(Value::as_u64).unwrap_or(0);
    if exp <= now {
        return Err(DcpError::Expired);
    }
    if let Some(nbf) = payload.get("nbf").and_then(Value::as_u64)
        && nbf > now + LEEWAY_SECS
    {
        return Err(DcpError::NotYetValid);
    }
    if let Some(iat) = payload.get("iat").and_then(Value::as_u64)
        && iat > now + LEEWAY_SECS
    {
        return Err(DcpError::IssuedInFuture);
    }
    Ok(())
}

/// Checks a JWT VC payload's claims, all but its signature, issuer trust and
/// status: the subject (`sub` and `credentialSubject.id`, every one present,
/// at least one) is `participant`; it has not expired (`exp`, `validUntil`,
/// `expirationDate`) and is already valid (`nbf`, `validFrom`,
/// `issuanceDate`); `iss` and `issuer` agree. Returns its data model, issuer,
/// types and id.
pub fn check_credential_claims(
    payload: &Value,
    participant: &str,
    now: u64,
) -> Result<CredentialClaims, DcpError> {
    let claims = read_credential_claims(payload, now)?;
    check_subject(payload, claims.data_model, participant)?;
    Ok(claims)
}

fn check_subject(payload: &Value, model: DataModel, participant: &str) -> Result<(), DcpError> {
    let vc = model.object(payload, "vc");
    let subject_ids: Vec<Option<&str>> = match vc.get("credentialSubject") {
        Some(Value::Array(subjects)) => subjects
            .iter()
            .map(|s| s.get("id").and_then(Value::as_str))
            .collect(),
        Some(subject) => vec![subject.get("id").and_then(Value::as_str)],
        None => vec![],
    };
    let subjects: Vec<&str> = str_claim(payload, "sub")
        .into_iter()
        .chain(subject_ids.iter().flatten().copied())
        .collect();
    // In VC 2.0 every subject must be the participant, by name.
    let unnamed = model == DataModel::V2_0 && subject_ids.contains(&None);
    if unnamed || subjects.is_empty() || subjects.iter().any(|s| *s != participant) {
        return Err(DcpError::CredentialSubjectMismatch);
    }
    Ok(())
}

fn read_credential_claims(payload: &Value, now: u64) -> Result<CredentialClaims, DcpError> {
    let invalid = |m: &str| DcpError::InvalidCredential(m.to_string());
    let data_model = DataModel::of(payload, "vc").map_err(DcpError::InvalidCredential)?;
    let vc = data_model.object(payload, "vc");

    let vc_issuer = match vc.get("issuer") {
        Some(Value::String(s)) => Some(s.as_str()),
        Some(Value::Object(o)) => o.get("id").and_then(Value::as_str),
        _ => None,
    };
    let issuer = match (str_claim(payload, "iss"), vc_issuer) {
        (Some(a), Some(b)) if a != b => return Err(invalid("`iss` and `issuer` differ")),
        (Some(a), _) => a,
        (None, Some(b)) => b,
        (None, None) => return Err(invalid("the credential names no issuer")),
    };

    if let Some(exp) = payload.get("exp").and_then(Value::as_u64)
        && exp <= now
    {
        return Err(DcpError::CredentialExpired);
    }
    let date = |name: &str| -> Result<Option<u64>, DcpError> {
        let Some(value) = vc.get(name) else {
            return Ok(None);
        };
        let date = value.as_str().unwrap_or_default();
        chrono::DateTime::parse_from_rfc3339(date)
            .map(|d| Some(d.timestamp().max(0) as u64))
            .map_err(|e| DcpError::InvalidCredential(format!("`{name}`: {e}")))
    };
    let ends = [date("expirationDate")?, date("validUntil")?];
    if ends.into_iter().flatten().any(|end| end <= now) {
        return Err(DcpError::CredentialExpired);
    }
    let not_before = [
        payload.get("nbf").and_then(Value::as_u64),
        date("issuanceDate")?,
        date("validFrom")?,
    ];
    if not_before
        .into_iter()
        .flatten()
        .any(|t| t > now + LEEWAY_SECS)
    {
        return Err(invalid("the credential is not valid yet"));
    }

    let types = match vc.get("type") {
        Some(Value::String(t)) => vec![t.clone()],
        Some(Value::Array(ts)) => ts
            .iter()
            .filter_map(Value::as_str)
            .map(String::from)
            .collect(),
        _ => vec![],
    };
    let id = vc
        .get("id")
        .and_then(Value::as_str)
        .or_else(|| str_claim(payload, "jti"))
        .map(String::from);
    Ok(CredentialClaims {
        data_model,
        id,
        issuer: issuer.to_string(),
        types,
    })
}

/// The body of `response`, of at most `max` bytes.
pub(crate) async fn read_limited(
    mut response: reqwest::Response,
    max: usize,
) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
        body.extend_from_slice(&chunk);
        if body.len() > max {
            return Err("the answer is too large".to_string());
        }
    }
    Ok(body)
}

/// The JWT in `object`, a JSON object of type `envelope` whose `id` is a data
/// URL of `media_type` (VC-JOSE-COSE).
fn enveloped<'a>(object: &'a Value, envelope: &str, media_type: &str) -> Option<&'a str> {
    let id = str_claim(object, "id")?;
    let jws = id.strip_prefix("data:")?.strip_prefix(media_type)?;
    has_type(object, envelope)
        .then(|| jws.strip_prefix(','))
        .flatten()
}

fn has_type(object: &Value, name: &str) -> bool {
    match object.get("type") {
        Some(Value::Array(types)) => types.iter().any(|t| t == name),
        single => single.is_some_and(|t| t == name),
    }
}

impl Dcp {
    fn check_did(&self, did: &str) -> Result<(), DcpError> {
        self.outbound
            .check_did(did, self.config.insecure_http)
            .map_err(|e| DcpError::OutboundDestinationNotAllowed(e.to_string()))
    }

    async fn resolve(&self, did: &str) -> Result<DidDocument, DcpError> {
        self.check_did(did)?;
        resolve_did(&self.http, did, self.config.insecure_http)
            .await
            .map_err(DcpError::DidResolution)
    }

    /// Verifies an `Authorization` header carrying a Self-Issued ID Token,
    /// as `ds-identity-hub-rs`'s `verify_bearer_token` does: resolves the
    /// `iss` DID (its host checked against the allow-list first), verifies
    /// the signature with the key the `kid` names, which must be listed
    /// under `capabilityInvocation`, then `sub` = `iss`, `aud` names this
    /// connector, `exp`, `nbf`/`iat` (30 s leeway), and `jti`, which is
    /// required and must not have been seen before.
    pub async fn verify_self_issued_token(
        &self,
        authorization: Option<&str>,
    ) -> Result<VerifiedToken, DcpError> {
        let token = authorization
            .and_then(|h| h.strip_prefix("Bearer "))
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or(DcpError::MissingToken)?;
        let (_, header, payload) = decode_jws_unverified(token).map_err(DcpError::Malformed)?;
        if header.get("alg").and_then(Value::as_str) != Some("ES256") {
            return Err(DcpError::Malformed("alg must be ES256".to_string()));
        }
        let caller = str_claim(&payload, "iss")
            .ok_or_else(|| DcpError::Malformed("token has no iss".to_string()))?
            .to_string();
        let kid = str_claim(&header, "kid")
            .ok_or_else(|| DcpError::Malformed("token has no kid".to_string()))?;

        let document = self.resolve(&caller).await?;
        let key = find_verifying_key(&document, kid).map_err(DcpError::InvalidSignature)?;
        verify_jws_signature(token, &key).map_err(DcpError::InvalidSignature)?;
        if !document.capability_invocation.iter().any(|id| id == kid) {
            return Err(DcpError::KeyNotAuthorizedForInvocation(kid.to_string()));
        }
        if str_claim(&payload, "sub") != Some(caller.as_str()) {
            return Err(DcpError::IssuerSubjectMismatch);
        }
        if !audience_names(&payload, self.did()) {
            return Err(DcpError::WrongAudience);
        }
        check_times(&payload, now_secs())?;
        let jti = str_claim(&payload, "jti").ok_or(DcpError::MissingJti)?;
        if !self
            .seen_jti
            .lock()
            .expect("jti cache lock poisoned")
            .insert(jti)
        {
            return Err(DcpError::TokenReplayed);
        }
        Ok(VerifiedToken {
            participant_did: caller,
            access_token: str_claim(&payload, "token").map(String::from),
            claims: payload,
            document: Arc::new(document),
        })
    }

    /// Fetches and verifies the credentials `verified`'s participant holds
    /// for `required_scopes`: queries `{CredentialService}/presentations/query`
    /// (the endpoint from its DID document, on the allow-list, `https`
    /// unless `insecure_http`) with this connector's own Self-Issued ID
    /// Token (`aud` the participant, the participant's access token as its
    /// `token`), then checks every presentation (signed by a key of the
    /// participant's DID, `iss` the participant, `aud` this connector, not
    /// expired) and every credential in it (signed by a key of its
    /// issuer's DID, the issuer trusted, the subject the participant, not
    /// expired, not revoked). Any credential that fails is a failure of the whole call.
    /// Finally every type the scopes name must be among them.
    pub async fn verify_credentials(
        &self,
        verified: &VerifiedToken,
        required_scopes: &[String],
    ) -> Result<Vec<VerifiedCredential>, DcpError> {
        self.query_credentials(verified, required_scopes, &[]).await
    }

    /// [`Self::verify_credentials`], asking for the `optional` types too (none
    /// without the feature `optional-credentials`). One of those that is
    /// missing or fails a check is left out: only what was asked beyond the
    /// required scopes, never a credential that claims a required type. So is
    /// anything that isn't a JWT, when there are optional types.
    pub(crate) async fn query_credentials(
        &self,
        verified: &VerifiedToken,
        required_scopes: &[String],
        optional: &[String],
    ) -> Result<Vec<VerifiedCredential>, DcpError> {
        let required_types: Vec<String> = required_scopes
            .iter()
            .filter_map(|scope| credential_type_of_scope(scope))
            .collect();
        let optional_scopes = optional
            .iter()
            .map(|ty| format!("{VC_TYPE_SCOPE_PREFIX}{ty}:read"));
        let scopes: Vec<String> = required_scopes
            .iter()
            .cloned()
            .chain(optional_scopes)
            .collect();
        let may_do_without = |jws: &str| {
            let types = claimed_types(jws);
            types.iter().any(|ty| optional.contains(ty))
                && !types.iter().any(|ty| required_types.contains(ty))
        };
        let participant = verified.participant_did.as_str();
        let access_token = verified
            .access_token
            .as_deref()
            .ok_or(DcpError::NoAccessToken)?;
        let endpoint = service_endpoint_url(&verified.document, "CredentialService")
            .map_err(DcpError::CredentialService)?;
        let url = format!("{}/presentations/query", endpoint.trim_end_matches('/'));
        if !self.config.insecure_http && !url.starts_with("https://") {
            return Err(DcpError::OutboundDestinationNotAllowed(format!(
                "Credential Service endpoint '{endpoint}' is not https"
            )));
        }
        self.outbound
            .check_url(&url)
            .map_err(|e| DcpError::OutboundDestinationNotAllowed(e.to_string()))?;

        let bearer = self
            .token(participant, Access::Forward(access_token))
            .await?;
        let query = json!({
            "@context": [DCP_CONTEXT],
            "type": "PresentationQueryMessage",
            "scope": scopes,
        });
        let response = self
            .http
            .post(&url)
            .bearer_auth(bearer)
            .json(&query)
            .send()
            .await
            .map_err(|e| DcpError::CredentialService(e.to_string()))?;
        if !response.status().is_success() {
            return Err(DcpError::CredentialService(format!(
                "{url} answered {}",
                response.status()
            )));
        }
        let body = read_limited(response, MAX_PRESENTATION_RESPONSE_BYTES)
            .await
            .map_err(DcpError::CredentialService)?;
        let unreadable = |e: &dyn std::fmt::Display| {
            DcpError::InvalidPresentation(format!("not a PresentationResponseMessage: {e}"))
        };
        let message: PresentationResponse =
            serde_json::from_slice(&body).map_err(|e| unreadable(&e))?;
        if optional.is_empty() && !message.presentation.iter().all(Value::is_string) {
            return Err(unreadable(&"a presentation is not a JWT"));
        }
        if message.presentation.is_empty() {
            return Err(DcpError::InvalidPresentation(
                "the response holds no presentation".to_string(),
            ));
        }

        let now = now_secs();
        let fetched = Fetched::default();
        let mut credentials = Vec::new();
        // Checked last, as they may be left out.
        let mut spare = Vec::new();
        let lenient = !optional.is_empty();
        for vp in &message.presentation {
            let Some(vp) = vp.as_str() else {
                tracing::info!(%participant, "a presentation that is not a JWT is left out");
                continue;
            };
            let (model, vcs) = match self.verify_presentation(verified, vp, lenient, now)? {
                Some(presentation) => presentation,
                // A hub sends one presentation per data model: this one may
                // only be there because more was asked.
                None if lenient => {
                    tracing::info!(%participant, "a presentation of an unsupported data model is left out");
                    continue;
                }
                None => {
                    return Err(DcpError::InvalidPresentation(
                        "not of a supported data model".to_string(),
                    ));
                }
            };
            for vc in vcs {
                if may_do_without(&vc) {
                    spare.push((model, vc));
                } else {
                    let checked = self.verify_credential(participant, &vc, model, now, &fetched);
                    credentials.push(checked.await?);
                }
            }
        }
        for required in required_types {
            if !credentials.iter().any(|c| c.types.contains(&required)) {
                return Err(DcpError::MissingCredentialType(required));
            }
        }
        let optional = self.verify_optional(participant, spare, now, &fetched);
        credentials.extend(optional.await);
        Ok(credentials)
    }

    /// Those of the credentials that pass every check in time.
    async fn verify_optional(
        &self,
        participant: &str,
        mut spare: Vec<(DataModel, String)>,
        now: u64,
        fetched: &Fetched,
    ) -> Vec<VerifiedCredential> {
        if spare.len() > MAX_OPTIONAL_CHECKS {
            let left_out = spare.len() - MAX_OPTIONAL_CHECKS;
            tracing::info!(%participant, left_out, "too many optional credentials");
            spare.truncate(MAX_OPTIONAL_CHECKS);
        }
        let mut unfinished = spare.len();
        let mut checks = Vec::new();
        for (model, vc) in &spare {
            checks.push(self.verify_credential(participant, vc, *model, now, fetched));
        }
        let mut checks = stream::iter(checks).buffer_unordered(OPTIONAL_CHECKS_AT_ONCE);
        let mut good = Vec::new();
        let all = async {
            while let Some(checked) = checks.next().await {
                unfinished -= 1;
                match checked {
                    Ok(vc) => good.push(vc),
                    Err(error) => {
                        tracing::info!(%participant, %error, "an optional credential is left out")
                    }
                }
            }
        };
        if tokio::time::timeout(OPTIONAL_DEADLINE, all).await.is_err() {
            tracing::info!(%participant, unfinished, "optional credentials not checked in time");
        }
        good
    }

    /// Checks one JWT VP and returns its data model and the JWT VCs it holds,
    /// or `None` if its data model isn't supported.
    /// A VC 2.0 one may come in a second JWT, as EDC's hub sends it by
    /// default; each is checked in full. A credential that is not a JWT is an
    /// error, or left out if `lenient`.
    fn verify_presentation(
        &self,
        verified: &VerifiedToken,
        vp: &str,
        lenient: bool,
        now: u64,
    ) -> Result<Option<(DataModel, Vec<String>)>, DcpError> {
        let mut payload = self.verify_presentation_jwt(verified, vp, now)?;
        let wrapped = enveloped(
            &payload,
            "EnvelopedVerifiablePresentation",
            "application/vp+jwt",
        );
        if let Some(vp) = wrapped {
            payload = self.verify_presentation_jwt(verified, vp, now)?;
        }
        let invalid = |m: &str| DcpError::InvalidPresentation(m.to_string());
        let Ok(model) = DataModel::of(&payload, "vp") else {
            return Ok(None);
        };
        let body = model.object(&payload, "vp");
        if !has_type(body, "VerifiablePresentation") {
            return Err(invalid("not of type VerifiablePresentation"));
        }
        if str_claim(body, "holder").is_some_and(|holder| holder != verified.participant_did) {
            return Err(invalid("the presentation's holder is not the participant"));
        }
        let vcs = match body.get("verifiableCredential") {
            None => &[],
            Some(Value::Array(vcs)) => vcs.as_slice(),
            Some(single) => std::slice::from_ref(single),
        };
        let jws = |vc| match model {
            #[cfg(feature = "vc11")]
            DataModel::V1_1 => Value::as_str(vc),
            DataModel::V2_0 => enveloped(vc, "EnvelopedVerifiableCredential", "application/vc+jwt"),
        };
        let vcs = vcs.iter().filter_map(|vc| match jws(vc) {
            Some(jws) => Some(Ok(jws.to_string())),
            None if lenient => {
                tracing::info!("a credential that is not a JWT is left out");
                None
            }
            None => Some(Err(invalid("only JWT credentials are supported"))),
        });
        Ok(Some((model, vcs.collect::<Result<_, _>>()?)))
    }

    /// The payload of a JWT the participant signed for this connector.
    fn verify_presentation_jwt(
        &self,
        verified: &VerifiedToken,
        jws: &str,
        now: u64,
    ) -> Result<Value, DcpError> {
        let invalid = |m: &str| DcpError::InvalidPresentation(m.to_string());
        let (_, header, payload) =
            decode_jws_unverified(jws).map_err(DcpError::InvalidPresentation)?;
        let kid = str_claim(&header, "kid").ok_or_else(|| invalid("no kid"))?;
        let key =
            find_verifying_key(&verified.document, kid).map_err(DcpError::InvalidPresentation)?;
        verify_jws_signature(jws, &key).map_err(DcpError::InvalidPresentation)?;
        if str_claim(&payload, "iss") != Some(verified.participant_did.as_str()) {
            return Err(invalid("the presentation's iss is not the participant"));
        }
        if !audience_names(&payload, self.did()) {
            return Err(invalid(
                "the presentation's aud does not name this connector",
            ));
        }
        check_times(&payload, now).map_err(|e| invalid(&e.to_string()))?;
        Ok(payload)
    }

    /// Checks one JWT VC, whose data model must be that of its presentation
    /// (`model`): [`Self::verify_issued`], its subject, and its status.
    async fn verify_credential(
        &self,
        participant: &str,
        jws: &str,
        model: DataModel,
        now: u64,
        fetched: &Fetched,
    ) -> Result<VerifiedCredential, DcpError> {
        let (credential, claims) = self.verify_issued(jws, now, fetched).await?;
        if claims.data_model != model {
            return Err(DcpError::InvalidPresentation(
                "a credential is of another data model than its presentation".to_string(),
            ));
        }
        check_subject(&credential.payload, model, participant)?;
        self.check_status(credential.vc(), now, fetched).await?;
        Ok(VerifiedCredential {
            id: claims.id,
            issuer: claims.issuer,
            types: claims.types,
            claims: credential.payload,
        })
    }

    /// Checks that a JWT is a credential valid now, from a trusted issuer
    /// (before anything is fetched), signed by a key of the issuer's DID.
    pub(crate) async fn verify_issued(
        &self,
        jws: &str,
        now: u64,
        fetched: &Fetched,
    ) -> Result<(IssuedCredential, CredentialClaims), DcpError> {
        let (_, header, payload) =
            decode_jws_unverified(jws).map_err(DcpError::InvalidCredential)?;
        let claims = read_credential_claims(&payload, now)?;
        if !self.config.trusted_issuers.contains(&claims.issuer) {
            return Err(DcpError::UntrustedIssuer(claims.issuer));
        }
        let kid = str_claim(&header, "kid")
            .ok_or_else(|| DcpError::InvalidCredential("no kid".to_string()))?;
        self.check_did(&claims.issuer)?;
        let resolve = resolve_did(&self.http, &claims.issuer, self.config.insecure_http);
        let resolve = async { resolve.await.map(Arc::new) };
        let document = once(&fetched.documents, &claims.issuer, resolve)
            .await
            .map_err(DcpError::DidResolution)?;
        let key = find_verifying_key(&document, kid).map_err(DcpError::InvalidCredential)?;
        verify_jws_signature(jws, &key).map_err(DcpError::InvalidCredential)?;
        let model = claims.data_model;
        Ok((IssuedCredential { model, payload }, claims))
    }
}
