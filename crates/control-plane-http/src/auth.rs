//! DCP authentication of the DSP endpoints (`control-plane-dcp`).
//!
//! [`authenticate`] runs as a route layer on every catalog, negotiation
//! and transfer route, before the body is read: with DCP configured, the
//! request needs a valid Self-Issued ID Token **and** valid credentials for
//! the required scopes, or it is a 401 with the protocol's own error body
//! (`CatalogError`, `ContractNegotiationError`, `TransferError`). The
//! authenticated DID reaches the handler as [`Participant`]. With DCP off,
//! every request passes as `Participant(None)` and the `Authorization`
//! header is ignored. `/.well-known/dspace-version` is not behind it.
//!
//! [`authenticate_for_access`] does the same where a dataset's access policy, or
//! the conditions of an offer or agreement, are applied, and asks for the optional credentials too, if there are any
//! (feature `optional-credentials`, [`crate::optional`]).
//!
//! If this participant's own token service fails, the caller can't be
//! checked but has done nothing wrong: that is a 503, which tells it to try
//! again.
//!
//! The callback routes of the Consumer role are behind
//! [`authenticate_provider`], which asks for the token only. A message there
//! is about a process this connector started with a Provider it named, and
//! only that participant's messages are taken: who it is, is all there is to
//! check. DCP does not oblige it to present credentials of its own.

use std::sync::Arc;

use axum::Json;
use axum::extract::{RawPathParams, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use control_plane_core::catalog::CatalogError;
use control_plane_core::negotiation::ContractNegotiationError;
use control_plane_core::transfer::TransferErrorMessage;
use control_plane_dcp::{DcpError, VerifiedCredential, VerifiedToken};

use crate::access::Caller;
use crate::state::AppState;

/// Who sent a DSP request: the DID DCP authenticated, or `None` with DCP
/// off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Participant(pub Option<String>);

impl Participant {
    /// Whether this caller may act on a record bound to `owner`: always
    /// with DCP off, otherwise only the participant it is bound to (a
    /// record made with DCP off is bound to no one, so to no caller).
    pub fn may_act_on(&self, owner: Option<&str>) -> bool {
        match &self.0 {
            None => true,
            Some(caller) => owner == Some(caller.as_str()),
        }
    }
}

type PathParams = Result<RawPathParams, axum::extract::rejection::RawPathParamsRejection>;

/// The route layer: see the module doc.
pub async fn authenticate(
    State(state): State<Arc<AppState>>,
    params: PathParams,
    request: Request,
    next: Next,
) -> Response {
    let checked = match &state.dcp {
        None => None,
        Some(dcp) => Some(dcp.authenticate(authorization(&request)).await),
    };
    pass(&state, params, request, next, checked).await
}

/// The route layer where access policies or offers apply: see the module doc.
#[cfg(feature = "optional-credentials")]
pub async fn authenticate_for_access(
    State(state): State<Arc<AppState>>,
    params: PathParams,
    request: Request,
    next: Next,
) -> Response {
    let checked = match &state.dcp {
        None => None,
        Some(dcp) => {
            let optional = state.optional.types();
            Some(
                dcp.authenticate_asking(authorization(&request), &optional)
                    .await,
            )
        }
    };
    pass(&state, params, request, next, checked).await
}

#[cfg(not(feature = "optional-credentials"))]
pub use authenticate as authenticate_for_access;

/// Hands the request on with who sent it (`None`: DCP is off), or refuses it.
async fn pass(
    state: &AppState,
    params: PathParams,
    mut request: Request,
    next: Next,
    checked: Option<Result<(VerifiedToken, Vec<VerifiedCredential>), DcpError>>,
) -> Response {
    let (participant, caller) = match checked {
        None => (Participant(None), Caller::default()),
        Some(checked) => match checked {
            Ok((token, credentials)) => (
                Participant(Some(token.participant_did.clone())),
                Caller::new(token.participant_did, credentials),
            ),
            Err(error) => return unauthenticated(state, params, &request, &error),
        },
    };
    request.extensions_mut().insert(participant);
    request.extensions_mut().insert(caller);
    next.run(request).await
}

/// The route layer of the callback routes: see the module doc.
pub async fn authenticate_provider(
    State(state): State<Arc<AppState>>,
    params: PathParams,
    mut request: Request,
    next: Next,
) -> Response {
    let participant = match &state.dcp {
        None => Participant(None),
        Some(dcp) => match dcp.verify_self_issued_token(authorization(&request)).await {
            Ok(token) => Participant(Some(token.participant_did)),
            Err(error) => return unauthenticated(&state, params, &request, &error),
        },
    };
    request.extensions_mut().insert(participant);
    next.run(request).await
}

fn authorization(request: &Request) -> Option<&str> {
    request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
}

fn unauthenticated(
    state: &AppState,
    params: PathParams,
    request: &Request,
    error: &DcpError,
) -> Response {
    let path = request.uri().path();
    match error {
        DcpError::TokenService(_) => {
            tracing::warn!(%path, %error, "cannot authenticate the caller")
        }
        _ => tracing::info!(%path, %error, "DCP authentication failed"),
    }
    let provider_pid = params.ok().and_then(|p| {
        p.iter()
            .find(|(name, _)| *name == "provider_pid")
            .map(|(_, v)| v.to_string())
    });
    let (status, reason) = match error {
        // The details are this participant's own business.
        DcpError::TokenService(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "the caller cannot be authenticated right now".to_string(),
        ),
        _ => (StatusCode::UNAUTHORIZED, error.to_string()),
    };
    refuse(state, path, provider_pid, status, reason)
}

fn refuse(
    state: &AppState,
    path: &str,
    provider_pid: Option<String>,
    status: StatusCode,
    reason: String,
) -> Response {
    let code = status.as_str();
    let path = path.strip_prefix(&state.config.dsp_path).unwrap_or(path);
    let path = path
        .strip_prefix(crate::consumer::CALLBACK_PATH)
        .unwrap_or(path);
    // The DSP error schemas require a providerPid; a request that names
    // none (an initial request) gets one minted for the error, as a
    // refused initial request already does.
    let pid = || provider_pid.unwrap_or_else(|| format!("urn:uuid:{}", uuid::Uuid::new_v4()));
    let mut response = if path.starts_with("/negotiations") {
        Json(ContractNegotiationError::new(
            Some(pid()),
            None,
            code,
            reason,
        ))
        .into_response()
    } else if path.starts_with("/transfers") {
        Json(TransferErrorMessage::new(Some(pid()), None, code, reason)).into_response()
    } else {
        Json(CatalogError::new(code, reason)).into_response()
    };
    *response.status_mut() = status;
    if status == StatusCode::UNAUTHORIZED {
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_bound_participant_may_act_with_dcp_on() {
        let alice = Participant(Some("did:web:alice".to_string()));
        assert!(alice.may_act_on(Some("did:web:alice")));
        assert!(!alice.may_act_on(Some("did:web:bob")));
        assert!(!alice.may_act_on(None));
        let anyone = Participant(None);
        assert!(anyone.may_act_on(Some("did:web:alice")));
        assert!(anyone.may_act_on(None));
    }
}
