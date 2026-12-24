//! This participant's Secure Token Service: the one of its identity hub,
//! which holds the participant's key and signs the tokens this control plane
//! sends. The control plane has no key of its own.
//!
//! The request is EDC's (`RemoteSecureTokenService`): an OAuth2
//! `client_credentials` form with `audience`, and either
//! `bearer_access_scope` or `token`.

use std::fmt;

use dcp_core::decode_jws_unverified;
use serde_json::Value;

use crate::DcpError;

/// The largest answer that is read.
const MAX_ANSWER_BYTES: usize = 64 * 1024;

/// How to reach the token service.
#[derive(Clone)]
pub struct StsConfig {
    /// Its token endpoint, such as `https://hub.example/sts/token`.
    pub token_url: String,
    pub client_id: String,
    /// Whoever has it can act as this participant.
    pub client_secret: String,
}

impl fmt::Debug for StsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StsConfig")
            .field("token_url", &self.token_url)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

/// What the `token` claim of a Self-Issued ID Token is.
#[derive(Debug, Clone, Copy)]
pub enum Access<'a> {
    /// A new access token to this participant's own credentials, for the
    /// audience, with these scopes.
    Grant(&'a [String]),
    /// The access token the audience sent, to read its credentials.
    Forward(&'a str),
}

/// Asks the service at `sts` for a Self-Issued ID Token of the participant
/// `did` to `audience`.
pub(crate) async fn request_token(
    http: &reqwest::Client,
    sts: &StsConfig,
    did: &str,
    audience: &str,
    access: Access<'_>,
) -> Result<String, DcpError> {
    let failed = |why: String| DcpError::TokenService(why);
    let (name, value) = match access {
        Access::Grant(scopes) => ("bearer_access_scope", scopes.join(" ")),
        Access::Forward(token) => ("token", token.to_string()),
    };
    let form = [
        ("grant_type", "client_credentials"),
        ("client_id", &sts.client_id),
        ("client_secret", &sts.client_secret),
        ("audience", audience),
        (name, &value),
    ];
    let mut answer = http
        .post(&sts.token_url)
        .form(&form)
        .send()
        .await
        .map_err(|e| failed(e.to_string()))?;
    if !answer.status().is_success() {
        return Err(failed(format!("it answered {}", answer.status())));
    }
    let mut body = Vec::new();
    while let Some(chunk) = answer.chunk().await.map_err(|e| failed(e.to_string()))? {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_ANSWER_BYTES {
            return Err(failed("its answer is too large".to_string()));
        }
    }
    let answer: Value = serde_json::from_slice(&body)
        .map_err(|e| failed(format!("its answer is not JSON: {e}")))?;
    let token = answer["access_token"]
        .as_str()
        .ok_or_else(|| failed("its answer has no access_token".to_string()))?;
    // The other side would refuse it, without saying why.
    let (_, _, claims) =
        decode_jws_unverified(token).map_err(|e| failed(format!("its token is unusable: {e}")))?;
    if claims["iss"] != did {
        return Err(failed(format!(
            "it issues tokens of {}, but DCP_DID is {did}",
            claims["iss"]
        )));
    }
    Ok(token.to_string())
}
