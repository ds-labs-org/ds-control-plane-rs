//! Transfer Process protocol HTTP surface, Provider role only, per the
//! [Transfer Process HTTPS Binding](https://eclipse-dataspace-protocol-base.github.io/DataspaceProtocol/HEAD/#transfer-http)'s
//! "Provider Path Bindings" table. The Consumer role is in
//! [`crate::consumer`].

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::{Extension, Json};
use control_plane_core::common::Agreement;
use control_plane_core::transfer::{
    DataFlow, FlowProgress, TransferCompletionMessage, TransferErrorMessage, TransferProcess,
    TransferRequestMessage, TransferStartMessage, TransferState, TransferSuspensionMessage,
    TransferTerminationMessage,
};

use control_plane_graph::GraphError;

use crate::auth::Participant;
use crate::conditions::Caller;
use crate::flow::{self, Side, SignalError};
use crate::offers::{self, Refusal};
use crate::state::AppState;

fn store_error(
    provider_pid: Option<&str>,
    consumer_pid: Option<&str>,
    e: GraphError,
) -> axum::response::Response {
    tracing::error!(error = %e, "transfer store error");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(TransferErrorMessage::new(
            provider_pid.map(str::to_string),
            consumer_pid.map(str::to_string),
            "500",
            "transfer process store error",
        )),
    )
        .into_response()
}

fn not_found(provider_pid: &str) -> impl IntoResponse {
    (
        StatusCode::NOT_FOUND,
        Json(TransferErrorMessage::new(
            Some(provider_pid.to_string()),
            None,
            "404",
            format!("no transfer process with providerPid '{provider_pid}'"),
        )),
    )
}

/// A 403: the transfer process (or the agreement it names) belongs to
/// another participant.
fn forbidden(provider_pid: &str, reason: &str) -> axum::response::Response {
    (
        StatusCode::FORBIDDEN,
        Json(TransferErrorMessage::new(
            Some(provider_pid.to_string()),
            None,
            "403",
            reason,
        )),
    )
        .into_response()
}

fn bad_transition(
    provider_pid: &str,
    consumer_pid: &str,
    from: TransferState,
    to: TransferState,
) -> impl IntoResponse {
    (
        StatusCode::BAD_REQUEST,
        Json(TransferErrorMessage::new(
            Some(provider_pid.to_string()),
            Some(consumer_pid.to_string()),
            "400",
            format!("cannot transition transfer process from {from:?} to {to:?}"),
        )),
    )
}

/// `GET {dsp}/transfers/:providerPid`.
pub async fn get_transfer(
    State(state): State<Arc<AppState>>,
    Extension(participant): Extension<Participant>,
    Path(provider_pid): Path<String>,
) -> impl IntoResponse {
    let lookup = provider_pid.clone();
    match state.with_graph(move |g| g.transfer(&lookup)).await {
        Ok(Some(t)) if !participant.may_act_on(t.participant_id.as_deref()) => {
            forbidden(&provider_pid, OTHER_PARTICIPANT)
        }
        Ok(Some(t)) => (StatusCode::OK, Json(t.to_ack())).into_response(),
        Ok(None) => not_found(&provider_pid).into_response(),
        Err(e) => store_error(Some(&provider_pid), None, e),
    }
}

const OTHER_PARTICIPANT: &str = "the transfer process belongs to another participant";

/// The data plane failed: the transfer is as it was.
fn data_plane_error(provider_pid: &str, error: &SignalError) -> axum::response::Response {
    tracing::warn!(%provider_pid, %error, "the data plane did not follow");
    (
        StatusCode::BAD_GATEWAY,
        Json(TransferErrorMessage::new(
            Some(provider_pid.to_string()),
            None,
            "502",
            "the data plane could not do this; the transfer is unchanged",
        )),
    )
        .into_response()
}

fn bad_request(transfer: &TransferProcess, reason: String) -> axum::response::Response {
    (
        StatusCode::BAD_REQUEST,
        Json(TransferErrorMessage::new(
            Some(transfer.provider_pid.clone()),
            Some(transfer.consumer_pid.clone()),
            "400",
            reason,
        )),
    )
        .into_response()
}

/// What [`initiate_transfer`] found for the requested agreement.
enum Grant {
    /// Finalized and granted to the caller: the transfer was stored.
    Granted(Box<Agreement>),
    /// No registered data plane serves the requested `format`.
    NoDataPlane,
    /// No finalized agreement with that id.
    NoAgreement,
    /// Finalized, but granted to another participant.
    OtherAssignee,
    /// Its conditions are no longer met, or can't be judged.
    Refused(Refusal),
}

/// `POST {dsp}/transfers/request` — accepted only under an `agreementId`
/// this connector has finalized a negotiation for
/// ([`ControlPlaneGraph::agreement`](control_plane_graph::ControlPlaneGraph::agreement));
/// any other is a `TransferError` 400. With DCP on, the agreement's
/// `assignee` must also be the authenticated participant, or it is a 403;
/// the transfer is then bound to that participant. The conditions of the
/// agreement are judged again ([`offers`]), and not met they are a 403.
///
/// With signaling on, the request also needs a `callbackAddress` and a
/// `format` some registered data plane serves; that data plane is then told
/// to start ([`flow::begin`]), and the consumer gets the
/// `TransferStartMessage` at its callback address.
pub async fn initiate_transfer(
    State(state): State<Arc<AppState>>,
    Extension(participant): Extension<Participant>,
    Extension(caller): Extension<Caller>,
    Json(msg): Json<TransferRequestMessage>,
) -> impl IntoResponse {
    let provider_pid = format!("urn:uuid:{}", uuid::Uuid::new_v4());
    let mut transfer = TransferProcess::new(
        provider_pid,
        msg.consumer_pid.clone(),
        msg.agreement_id,
        msg.format,
    );
    transfer.participant_id = participant.0.clone();
    transfer.callback_address = msg.callback_address;
    let signaling = state.config.signaling.is_some();
    if signaling {
        let usable = match &transfer.callback_address {
            Some(callback) => crate::callback::check(callback, &transfer.consumer_pid),
            None => Err("callbackAddress is needed to send the data address".to_string()),
        };
        if let Err(reason) = usable {
            return bad_request(&transfer, reason);
        }
    }
    let mut stored = transfer.clone();
    let later = state.config.checked_later.clone();
    let result = state
        .with_graph(move |g| match g.agreement(&stored.agreement_id)? {
            Some(a) if !participant.may_act_on(Some(&a.assignee)) => Ok(Grant::OtherAssignee),
            Some(a) => {
                if let Err(refusal) = offers::still_met(&a, &caller, &later, chrono::Utc::now()) {
                    return Ok(Grant::Refused(refusal));
                }
                if signaling {
                    let Some(plane) = g.data_plane_for(&stored.format)? else {
                        return Ok(Grant::NoDataPlane);
                    };
                    stored.data_flow = Some(DataFlow {
                        data_plane_id: plane.id,
                        progress: FlowProgress::Starting,
                    });
                }
                g.put_transfer(&stored)
                    .map(|()| Grant::Granted(Box::new(a)))
            }
            None => Ok(Grant::NoAgreement),
        })
        .await;
    match result {
        Ok(Grant::Granted(agreement)) => {
            if signaling {
                tokio::spawn(flow::begin(
                    Arc::downgrade(&state),
                    transfer.provider_pid.clone(),
                    *agreement,
                    msg.data_address,
                ));
            }
            (StatusCode::CREATED, Json(transfer.to_ack())).into_response()
        }
        Ok(Grant::NoDataPlane) => {
            let reason = format!("no data plane serves the format '{}'", transfer.format);
            bad_request(&transfer, reason)
        }
        Ok(Grant::OtherAssignee) => forbidden(
            &transfer.provider_pid,
            "the contract agreement was granted to another participant",
        ),
        Ok(Grant::Refused(refusal)) => {
            tracing::info!(agreement = %transfer.agreement_id, %refusal, "transfer refused");
            forbidden(&transfer.provider_pid, &refusal.to_string())
        }
        Ok(Grant::NoAgreement) => {
            let reason = format!(
                "no finalized contract agreement '{}'",
                transfer.agreement_id
            );
            bad_request(&transfer, reason)
        }
        Err(e) => store_error(
            Some(&transfer.provider_pid),
            Some(&transfer.consumer_pid),
            e,
        ),
    }
}

/// The transfer `provider_pid` when its data plane must act before it may
/// go from `from` to `to`; `Ok(None)` when it has no data flow. The checks
/// [`transition`] makes come first, so that a refused message never reaches
/// the data plane.
async fn signaled(
    state: &Arc<AppState>,
    participant: &Participant,
    provider_pid: &str,
    from: TransferState,
    to: TransferState,
) -> Result<Option<TransferProcess>, Box<axum::response::Response>> {
    let pid = provider_pid.to_string();
    match state.with_graph(move |g| g.transfer(&pid)).await {
        Ok(Some(t)) if !participant.may_act_on(t.participant_id.as_deref()) => {
            Err(Box::new(forbidden(provider_pid, OTHER_PARTICIPANT)))
        }
        Ok(Some(t)) if t.data_flow.is_none() => Ok(None),
        Ok(Some(t)) if t.state == from => Ok(Some(t)),
        Ok(Some(t)) => Err(Box::new(
            bad_transition(provider_pid, &t.consumer_pid, t.state, to).into_response(),
        )),
        Ok(None) => Err(Box::new(not_found(provider_pid).into_response())),
        Err(e) => Err(Box::new(store_error(Some(provider_pid), None, e))),
    }
}

/// `POST {dsp}/transfers/:providerPid/start`: the consumer resumes a
/// transfer. With a data flow, the data plane resumes first and the
/// consumer is sent the new address.
pub async fn start_transfer(
    State(state): State<Arc<AppState>>,
    Extension(participant): Extension<Participant>,
    Path(provider_pid): Path<String>,
    Json(msg): Json<TransferStartMessage>,
) -> impl IntoResponse {
    let to = TransferState::Started;
    let from = TransferState::Suspended;
    let transfer = match signaled(&state, &participant, &provider_pid, from, to).await {
        Ok(None) => return transition(&state, participant, &provider_pid, to).await,
        Ok(Some(transfer)) => transfer,
        Err(response) => return *response,
    };
    let address = match flow::resume_flow(&state, &provider_pid, msg.data_address).await {
        Ok(address) => address,
        Err(error) => return data_plane_error(&provider_pid, &error),
    };
    let response = transition(&state, participant, &provider_pid, to).await;
    if response.status().is_success() && address.is_some() {
        let weak = Arc::downgrade(&state);
        let resumed = TransferProcess {
            state: to,
            ..transfer
        };
        tokio::spawn(async move { flow::send_start(&weak, resumed, address).await });
    }
    response
}

/// `POST {dsp}/transfers/:providerPid/completion`.
pub async fn complete_transfer(
    State(state): State<Arc<AppState>>,
    Extension(participant): Extension<Participant>,
    Path(provider_pid): Path<String>,
    Json(_msg): Json<TransferCompletionMessage>,
) -> impl IntoResponse {
    transition(&state, participant, &provider_pid, TransferState::Completed).await
}

/// `POST {dsp}/transfers/:providerPid/termination`.
pub async fn terminate_transfer(
    State(state): State<Arc<AppState>>,
    Extension(participant): Extension<Participant>,
    Path(provider_pid): Path<String>,
    Json(_msg): Json<TransferTerminationMessage>,
) -> impl IntoResponse {
    transition(
        &state,
        participant,
        &provider_pid,
        TransferState::Terminated,
    )
    .await
}

/// `POST {dsp}/transfers/:providerPid/suspension`. With a data flow, the
/// data plane suspends first: until it has, access is still open.
pub async fn suspend_transfer(
    State(state): State<Arc<AppState>>,
    Extension(participant): Extension<Participant>,
    Path(provider_pid): Path<String>,
    Json(_msg): Json<TransferSuspensionMessage>,
) -> impl IntoResponse {
    let to = TransferState::Suspended;
    match signaled(
        &state,
        &participant,
        &provider_pid,
        TransferState::Started,
        to,
    )
    .await
    {
        Ok(None) => {}
        Ok(Some(_)) => {
            if let Err(error) = flow::suspend(&state, &provider_pid).await {
                return data_plane_error(&provider_pid, &error);
            }
        }
        Err(response) => return *response,
    }
    transition(&state, participant, &provider_pid, to).await
}

/// Stores the change to `to`. One that ends the transfer also ends its data
/// flow, in the background: the consumer's message stands even while the
/// data plane is unreachable. Terminating a `TERMINATED` transfer that has
/// a data flow succeeds, since the provider terminates those on its own and
/// the consumer may not have heard yet.
async fn transition(
    state: &Arc<AppState>,
    participant: Participant,
    provider_pid: &str,
    to: TransferState,
) -> axum::response::Response {
    let pid = provider_pid.to_string();
    // `Err(None)`: bound to another participant.
    let result = state
        .with_graph(move |g| {
            g.update_transfer(&pid, |t| {
                if !participant.may_act_on(t.participant_id.as_deref()) {
                    return Err(None);
                }
                let from = t.state;
                let repeated = to == TransferState::Terminated && from == to;
                if !(repeated && t.data_flow.is_some()) {
                    t.transition(to)
                        .map_err(|_| Some((from, t.consumer_pid.clone())))?;
                }
                Ok(!repeated && flow::must_close(t.state, t.progress()))
            })
        })
        .await;
    match result {
        Ok(Some(Ok(must_close))) => {
            if must_close && state.config.signaling.is_some() {
                tokio::spawn(flow::close(
                    Arc::downgrade(state),
                    Side::Provider,
                    provider_pid.to_string(),
                ));
            }
            StatusCode::OK.into_response()
        }
        Ok(Some(Err(None))) => forbidden(provider_pid, OTHER_PARTICIPANT),
        Ok(Some(Err(Some((from, consumer_pid))))) => {
            bad_transition(provider_pid, &consumer_pid, from, to).into_response()
        }
        Ok(None) => not_found(provider_pid).into_response(),
        Err(e) => store_error(Some(provider_pid), None, e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A store failure while handling a request whose consumerPid and
    /// providerPid are known reports both, so the consumer can match the
    /// error to its process.
    #[tokio::test]
    async fn store_errors_carry_the_known_pids() {
        let e = GraphError::Missing {
            node: "urn:uuid:p1".to_string(),
            property: "state".to_string(),
        };
        let response = store_error(Some("urn:uuid:p1"), Some("urn:uuid:c1"), e);
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["providerPid"], "urn:uuid:p1");
        assert_eq!(body["consumerPid"], "urn:uuid:c1");
    }
}
