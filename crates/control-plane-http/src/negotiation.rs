//! Contract Negotiation protocol HTTP surface, Provider role only, per the
//! [Contract Negotiation HTTPS Binding](https://eclipse-dataspace-protocol-base.github.io/DataspaceProtocol/HEAD/#negotiation-http)'s
//! "Provider Path Bindings" table. The Consumer role is in
//! [`crate::consumer`].

use std::sync::{Arc, Weak};
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::{Extension, Json};
use control_plane_core::negotiation::{
    ContractAgreementVerificationMessage, ContractNegotiation, ContractNegotiationError,
    ContractNegotiationEventMessage, ContractNegotiationTerminationMessage, ContractRequestMessage,
    NegotiationEventType, NegotiationState,
};

use control_plane_core::common::Offer;
use control_plane_graph::{ControlPlaneGraph, GraphError};

use crate::access::{self, Caller};
use crate::auth::Participant;
use crate::callback::CallbackError;
use crate::offers::{self, CheckedLater, Refusal};
use crate::state::AppState;

/// The most rules (`permission`, `prohibition` and `obligation` together)
/// an offer from a counterparty may carry. Each rule is stored as several
/// triples, so this and the two limits below bound what one request can
/// make the store hold; real offers carry a handful.
pub const MAX_RULES_PER_OFFER: usize = 64;

/// The most constraints one rule of a counterparty's offer may carry.
pub const MAX_CONSTRAINTS_PER_RULE: usize = 32;

/// The largest `rightOperand`, as serialized JSON, a counterparty's offer
/// may carry.
pub const MAX_OPERAND_BYTES: usize = 4096;

/// Why `offer` is too large to store, or has neither a permission nor a
/// prohibition (which the DSP Offer and Agreement schemas require), or
/// `None` if it is acceptable.
pub(crate) fn invalid_offer(offer: &Offer) -> Option<String> {
    if offer.permission.is_empty() && offer.prohibition.is_empty() {
        return Some("an offer must carry a permission or a prohibition".to_string());
    }
    let rules = || {
        offer
            .permission
            .iter()
            .chain(&offer.prohibition)
            .chain(&offer.obligation)
    };
    if rules().count() > MAX_RULES_PER_OFFER {
        return Some(format!(
            "an offer may carry at most {MAX_RULES_PER_OFFER} rules"
        ));
    }
    for rule in rules() {
        if rule.constraint.len() > MAX_CONSTRAINTS_PER_RULE {
            return Some(format!(
                "a rule may carry at most {MAX_CONSTRAINTS_PER_RULE} constraints"
            ));
        }
        for c in &rule.constraint {
            if c.right_operand.to_string().len() > MAX_OPERAND_BYTES {
                return Some(format!(
                    "a rightOperand may be at most {MAX_OPERAND_BYTES} bytes"
                ));
            }
        }
    }
    None
}

/// Offer, rule and constraint keys this bootstrap's model cannot hold:
/// serde would drop them on parsing, and the Provider would then agree to
/// a different, usually weaker, policy than the one offered (e.g. a
/// permission without its duty).
const UNREPRESENTABLE_OFFER_KEYS: &[&str] = &["profile"];
const UNREPRESENTABLE_RULE_KEYS: &[&str] = &["duty", "remedy", "consequence", "constraints"];
const UNREPRESENTABLE_CONSTRAINT_KEYS: &[&str] =
    &["unit", "rightOperandReference", "dataType", "status"];

/// The first of `keys` that `object` carries with something in it: an
/// empty list or `null` loses nothing when dropped.
fn present(object: &serde_json::Value, keys: &[&'static str]) -> Option<&'static str> {
    keys.iter().copied().find(|key| match object.get(*key) {
        None | Some(serde_json::Value::Null) => false,
        Some(serde_json::Value::Array(items)) => !items.is_empty(),
        Some(_) => true,
    })
}

/// The first term of the raw `offer` this bootstrap cannot represent, if
/// any. An empty list or `null` loses nothing and is let through (the TCK
/// sends `constraints: []`).
pub(crate) fn unrepresentable(offer: &serde_json::Value) -> Option<String> {
    let refuse = |key: &str| Some(format!("an offer's `{key}` is not supported"));
    if let Some(key) = present(offer, UNREPRESENTABLE_OFFER_KEYS) {
        return refuse(key);
    }
    let rules = ["permission", "prohibition", "obligation"]
        .into_iter()
        .filter_map(|kind| offer.get(kind)?.as_array())
        .flatten();
    for rule in rules {
        if let Some(key) = present(rule, UNREPRESENTABLE_RULE_KEYS) {
            return refuse(key);
        }
        let constraints = rule.get("constraint").and_then(|c| c.as_array());
        for constraint in constraints.into_iter().flatten() {
            if let Some(key) = present(constraint, UNREPRESENTABLE_CONSTRAINT_KEYS) {
                return refuse(key);
            }
        }
    }
    None
}

/// A `ContractRequestMessage` body, plus whether its raw `offer` carried
/// terms that parsing into [`ContractRequestMessage`] dropped.
pub struct InboundRequest {
    msg: ContractRequestMessage,
    unrepresentable: Option<String>,
}

impl<'de> serde::Deserialize<'de> for InboundRequest {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = serde_json::Value::deserialize(deserializer)?;
        let unrepresentable = raw.get("offer").and_then(unrepresentable);
        let msg = serde_json::from_value(raw).map_err(serde::de::Error::custom)?;
        Ok(Self {
            msg,
            unrepresentable,
        })
    }
}

/// A 400 refusing a request's offer. The DSP `ContractNegotiationError`
/// schema requires a `providerPid`, so a refused initial request carries
/// one minted for it even though nothing is stored under it.
fn rejected_offer(
    provider_pid: &str,
    consumer_pid: &str,
    reason: String,
) -> axum::response::Response {
    (
        StatusCode::BAD_REQUEST,
        Json(ContractNegotiationError::new(
            Some(provider_pid.to_string()),
            Some(consumer_pid.to_string()),
            "400",
            reason,
        )),
    )
        .into_response()
}

fn not_found(provider_pid: &str) -> impl IntoResponse {
    (
        StatusCode::NOT_FOUND,
        Json(ContractNegotiationError::new(
            Some(provider_pid.to_string()),
            None,
            "404",
            format!("no contract negotiation with providerPid '{provider_pid}'"),
        )),
    )
}

/// A 403: the negotiation is bound to another participant. Its
/// consumerPid is not that caller's to learn, so it is left out.
fn forbidden(provider_pid: &str) -> axum::response::Response {
    (
        StatusCode::FORBIDDEN,
        Json(ContractNegotiationError::new(
            Some(provider_pid.to_string()),
            None,
            "403",
            "the contract negotiation belongs to another participant",
        )),
    )
        .into_response()
}

/// Why a message was not applied to a stored negotiation.
enum Refused {
    /// Sent by a participant the negotiation is not bound to.
    Forbidden,
    /// For a dataset the caller doesn't see (with its consumerPid).
    NoDataset(String),
    /// With an offer this Provider doesn't agree to (with its consumerPid).
    Offer(Refusal, String),
    /// Not a valid transition from the current state (with its consumerPid).
    Transition(NegotiationState, String),
}

fn store_error(
    provider_pid: Option<&str>,
    consumer_pid: Option<&str>,
    e: GraphError,
) -> axum::response::Response {
    tracing::error!(error = %e, "negotiation store error");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(ContractNegotiationError::new(
            provider_pid.map(str::to_string),
            consumer_pid.map(str::to_string),
            "500",
            "negotiation store error",
        )),
    )
        .into_response()
}

/// Whether this Provider agrees to `offer` with `caller`. `Err(None)`: there is
/// no such dataset, or the caller doesn't see it.
fn agreeable(
    graph: &ControlPlaneGraph,
    caller: &Caller,
    dataset: Option<&str>,
    offer: &Offer,
    later: &CheckedLater,
) -> Result<Result<(), Option<Refusal>>, GraphError> {
    let id = dataset.unwrap_or_default();
    if !access::sees(graph, caller, id)? {
        return Ok(Err(None));
    }
    let Some(dataset) = graph.dataset(id)? else {
        return Ok(Err(None));
    };
    let judged = offers::judge(&dataset, offer, caller, later, chrono::Utc::now());
    if let Err(refusal @ Refusal::Unsupported(_)) = &judged {
        // Published by this participant, and no one can have it.
        tracing::warn!(dataset = %id, offer = %offer.id, %refusal, "a published offer can't be agreed to");
    }
    Ok(judged.map_err(Some))
}

/// A 400 for an offer this Provider doesn't agree to: the negotiation ends
/// there, or, for a counter-request, stays as it was.
fn refused_offer(
    provider_pid: &str,
    consumer_pid: &str,
    refusal: &Refusal,
) -> axum::response::Response {
    tracing::info!(%provider_pid, %consumer_pid, %refusal, "offer refused");
    rejected_offer(provider_pid, consumer_pid, refusal.to_string())
}

/// A 404 for a dataset that doesn't exist or that the caller doesn't see: it
/// is not told which.
fn no_dataset(provider_pid: &str, consumer_pid: &str) -> axum::response::Response {
    (
        StatusCode::NOT_FOUND,
        Json(ContractNegotiationError::new(
            Some(provider_pid.to_string()),
            Some(consumer_pid.to_string()),
            "404",
            "no such dataset",
        )),
    )
        .into_response()
}

/// Applies `to` to the stored negotiation `provider_pid` and maps the
/// outcome to the HTTP response every state-changing endpoint shares.
async fn transition(
    state: &AppState,
    participant: Participant,
    provider_pid: &str,
    to: NegotiationState,
) -> axum::response::Response {
    let pid = provider_pid.to_string();
    let result = state
        .with_graph(move |g| {
            g.update_negotiation(&pid, |n| {
                if !participant.may_act_on(n.participant_id.as_deref()) {
                    return Err(Refused::Forbidden);
                }
                let from = n.state;
                n.transition(to)
                    .map_err(|_| Refused::Transition(from, n.consumer_pid.clone()))
            })
        })
        .await;
    match result {
        Ok(Some(Ok(()))) => StatusCode::OK.into_response(),
        Ok(Some(Err(Refused::Forbidden))) => forbidden(provider_pid),
        Ok(Some(Err(Refused::NoDataset(consumer_pid)))) => no_dataset(provider_pid, &consumer_pid),
        Ok(Some(Err(Refused::Offer(refusal, consumer_pid)))) => {
            refused_offer(provider_pid, &consumer_pid, &refusal)
        }
        Ok(Some(Err(Refused::Transition(from, consumer_pid)))) => {
            bad_transition(provider_pid, &consumer_pid, from, to).into_response()
        }
        Ok(None) => not_found(provider_pid).into_response(),
        Err(e) => store_error(Some(provider_pid), None, e),
    }
}

fn bad_transition(
    provider_pid: &str,
    consumer_pid: &str,
    from: NegotiationState,
    to: NegotiationState,
) -> impl IntoResponse {
    (
        StatusCode::BAD_REQUEST,
        Json(ContractNegotiationError::new(
            Some(provider_pid.to_string()),
            Some(consumer_pid.to_string()),
            "400",
            format!("cannot transition contract negotiation from {from:?} to {to:?}"),
        )),
    )
}

/// `GET {dsp}/negotiations/:providerPid`.
pub async fn get_negotiation(
    State(state): State<Arc<AppState>>,
    Extension(participant): Extension<Participant>,
    Path(provider_pid): Path<String>,
) -> impl IntoResponse {
    let lookup = provider_pid.clone();
    match state.with_graph(move |g| g.negotiation(&lookup)).await {
        Ok(Some(n)) if !participant.may_act_on(n.participant_id.as_deref()) => {
            forbidden(&provider_pid)
        }
        Ok(Some(n)) => (StatusCode::OK, Json(n.to_ack())).into_response(),
        Ok(None) => not_found(&provider_pid).into_response(),
        Err(e) => store_error(Some(&provider_pid), None, e),
    }
}

/// `POST {dsp}/negotiations/request` — initiates a new negotiation,
/// `REQUESTED`. Refused unless this Provider agrees to the offer
/// ([`offers`]): one the dataset publishes, whose conditions the caller meets.
/// Also refused if it has no permission or prohibition, is past the size limits
/// above, or carries terms the model cannot hold
/// ([`unrepresentable`]), or its `callbackAddress` cannot carry the DSP
/// callback paths ([`crate::callback::check`]), or the caller doesn't see
/// the dataset ([`access`]). With a `callbackAddress`, the
/// Provider then agrees on its own ([`agree`]).
pub async fn initiate_negotiation(
    State(state): State<Arc<AppState>>,
    Extension(participant): Extension<Participant>,
    Extension(caller): Extension<Caller>,
    Json(msg): Json<InboundRequest>,
) -> impl IntoResponse {
    let InboundRequest {
        msg,
        unrepresentable,
    } = msg;
    let provider_pid = format!("urn:uuid:{}", uuid::Uuid::new_v4());
    let unusable_callback = || {
        let callback = msg.callback_address.as_deref()?;
        crate::callback::check(callback, &msg.consumer_pid).err()
    };
    if let Some(reason) = unrepresentable
        .or_else(|| invalid_offer(&msg.offer))
        .or_else(unusable_callback)
    {
        return rejected_offer(&provider_pid, &msg.consumer_pid, reason);
    }
    let mut negotiation = ContractNegotiation::new(provider_pid, msg.consumer_pid.clone());
    negotiation.dataset_id = msg.offer.target.clone();
    negotiation.offer = Some(msg.offer);
    negotiation.callback_address = msg.callback_address;
    negotiation.participant_id = participant.0;
    let stored = negotiation.clone();
    let later = state.config.checked_later.clone();
    let result = state
        .with_graph(move |g| {
            let offer = stored.offer.as_ref().expect("set above");
            if let Err(refused) =
                agreeable(g, &caller, stored.dataset_id.as_deref(), offer, &later)?
            {
                return Ok(Err(refused));
            }
            g.put_negotiation(&stored).map(Ok)
        })
        .await;
    match result {
        Ok(Err(None)) => no_dataset(&negotiation.provider_pid, &negotiation.consumer_pid),
        Ok(Err(Some(refusal))) => refused_offer(
            &negotiation.provider_pid,
            &negotiation.consumer_pid,
            &refusal,
        ),
        Ok(Ok(())) => {
            if negotiation.callback_address.is_some() {
                tokio::spawn(agree(
                    Arc::downgrade(&state),
                    negotiation.provider_pid.clone(),
                ));
            }
            (StatusCode::CREATED, Json(negotiation.to_ack())).into_response()
        }
        Err(e) => store_error(
            Some(&negotiation.provider_pid),
            Some(&negotiation.consumer_pid),
            e,
        ),
    }
}

/// `POST {dsp}/negotiations/:providerPid/request` — a Consumer counter-offer
/// against an existing negotiation. Per the spec a Consumer may counter
/// only a Provider Offer (`OFFERED` -> `REQUESTED`); in any other state the
/// request is a 400 and the stored offer, which an Agreement may already
/// be built from, is left alone. This Provider never sends an Offer, so in
/// practice every counter-request is refused.
pub async fn continue_negotiation(
    State(state): State<Arc<AppState>>,
    Extension(participant): Extension<Participant>,
    Extension(caller): Extension<Caller>,
    Path(provider_pid): Path<String>,
    Json(msg): Json<InboundRequest>,
) -> impl IntoResponse {
    let InboundRequest {
        msg,
        unrepresentable,
    } = msg;
    if let Some(reason) = unrepresentable.or_else(|| invalid_offer(&msg.offer)) {
        return rejected_offer(&provider_pid, &msg.consumer_pid, reason);
    }
    let pid = provider_pid.clone();
    let later = state.config.checked_later.clone();
    let result = state
        .with_graph(move |g| {
            // Another dataset than the negotiation's must be seen too.
            let current = g.negotiation(&pid)?.and_then(|n| n.dataset_id);
            let target = msg.offer.target.as_deref().or(current.as_deref());
            let judged = agreeable(g, &caller, target, &msg.offer, &later)?;
            g.update_negotiation(&pid, |n| {
                if !participant.may_act_on(n.participant_id.as_deref()) {
                    return Err(Refused::Forbidden);
                }
                if let Err(None) = &judged {
                    return Err(Refused::NoDataset(n.consumer_pid.clone()));
                }
                let from = n.state;
                n.transition(NegotiationState::Requested)
                    .map_err(|_| Refused::Transition(from, n.consumer_pid.clone()))?;
                if let Err(Some(refusal)) = judged {
                    return Err(Refused::Offer(refusal, n.consumer_pid.clone()));
                }
                if msg.offer.target.is_some() {
                    n.dataset_id = msg.offer.target.clone();
                }
                n.offer = Some(msg.offer);
                Ok(())
            })
        })
        .await;
    match result {
        Ok(Some(Ok(()))) => StatusCode::OK.into_response(),
        Ok(Some(Err(Refused::Forbidden))) => forbidden(&provider_pid),
        Ok(Some(Err(Refused::NoDataset(consumer_pid)))) => no_dataset(&provider_pid, &consumer_pid),
        Ok(Some(Err(Refused::Offer(refusal, consumer_pid)))) => {
            refused_offer(&provider_pid, &consumer_pid, &refusal)
        }
        Ok(Some(Err(Refused::Transition(from, consumer_pid)))) => bad_transition(
            &provider_pid,
            &consumer_pid,
            from,
            NegotiationState::Requested,
        )
        .into_response(),
        Ok(None) => not_found(&provider_pid).into_response(),
        Err(e) => store_error(Some(&provider_pid), None, e),
    }
}

/// `POST {dsp}/negotiations/:providerPid/events` — a Consumer accepting the
/// current Offer (`eventType: ACCEPTED`). Per the spec it is an error for a
/// Consumer to send `FINALIZED` to a Provider.
pub async fn negotiation_event(
    State(state): State<Arc<AppState>>,
    Extension(participant): Extension<Participant>,
    Path(provider_pid): Path<String>,
    Json(msg): Json<ContractNegotiationEventMessage>,
) -> impl IntoResponse {
    if msg.event_type != NegotiationEventType::Accepted {
        let lookup = provider_pid.clone();
        let consumer_pid = match state.with_graph(move |g| g.negotiation(&lookup)).await {
            Ok(Some(n)) if !participant.may_act_on(n.participant_id.as_deref()) => {
                return forbidden(&provider_pid);
            }
            Ok(Some(n)) => n.consumer_pid,
            Ok(None) => return not_found(&provider_pid).into_response(),
            Err(e) => return store_error(Some(&provider_pid), None, e),
        };
        return (
            StatusCode::BAD_REQUEST,
            Json(ContractNegotiationError::new(
                Some(provider_pid.clone()),
                Some(consumer_pid),
                "400",
                "a Consumer MUST NOT send a ContractNegotiationEventMessage with eventType FINALIZED",
            )),
        )
            .into_response();
    }
    let response = transition(
        &state,
        participant,
        &provider_pid,
        NegotiationState::Accepted,
    )
    .await;
    if response.status() == StatusCode::OK {
        tokio::spawn(agree(Arc::downgrade(&state), provider_pid));
    }
    response
}

/// The Provider agrees to the negotiation `provider_pid`'s current offer,
/// which was judged when it came ([`offers`]): it stores the Agreement,
/// moves to `AGREED`, then sends the `ContractAgreementMessage` to the
/// Consumer's callback address. The negotiation is `AGREED` before the
/// message leaves, so a Consumer that verifies at once finds it there. If
/// the Consumer cannot be reached the Provider terminates the negotiation,
/// since the Consumer would otherwise never learn of the Agreement, and
/// sends it a best-effort `ContractNegotiationTerminationMessage` -- unless
/// the negotiation has left `AGREED` meanwhile (a verification proves the
/// Consumer got the Agreement despite the failed reply).
///
/// It runs as a background task holding only a [`Weak`] handle on the app,
/// so dropping the app releases the store at once; the task then stops at
/// its next store access.
pub async fn agree(state: Weak<AppState>, provider_pid: String) {
    let Some(assigner) = state.upgrade().map(|s| s.settings.agent_id.clone()) else {
        return;
    };
    let pid = provider_pid.clone();
    let agreed = AppState::with_graph_of(&state, move |g| {
        g.update_negotiation(&pid, |n| {
            let callback = n
                .callback_address
                .clone()
                .ok_or_else(|| "no callbackAddress to send the agreement to".to_string())?;
            // The participant DCP authenticated; with DCP off the
            // Consumer has no verified participant id, and its
            // consumerPid is the only name this Provider has for it.
            let assignee = n
                .participant_id
                .clone()
                .unwrap_or_else(|| n.consumer_pid.clone());
            let id = format!("urn:uuid:{}", uuid::Uuid::new_v4());
            let agreement = n
                .agree(id, assigner, assignee, chrono::Utc::now())
                .map_err(|e| e.to_string())?
                .clone();
            Ok::<_, String>((
                agreement,
                n.consumer_pid.clone(),
                callback,
                n.participant_id.clone(),
            ))
        })
    })
    .await;
    let Some(agreed) = agreed else {
        return;
    };
    let (agreement, consumer_pid, callback, participant) = match agreed {
        Ok(Some(Ok(agreed))) => agreed,
        Ok(Some(Err(reason))) => {
            tracing::warn!(%provider_pid, %reason, "not agreeing to negotiation");
            return;
        }
        Ok(None) => return,
        Err(error) => {
            tracing::error!(%provider_pid, %error, "negotiation store error while agreeing");
            return;
        }
    };
    deliver_agreement(
        state,
        provider_pid,
        consumer_pid,
        callback,
        agreement,
        participant,
    )
    .await;
}

/// How long the Provider waits before each new attempt to deliver an
/// Agreement the Consumer did not take. The Agreement can arrive before
/// the Consumer has processed the ACK of its own request, and a Consumer
/// may refuse it until then, so one refusal does not end the negotiation.
pub const AGREEMENT_RETRY_DELAYS: [Duration; 3] = [
    Duration::from_millis(200),
    Duration::from_millis(400),
    Duration::from_millis(800),
];

/// Whether the negotiation `provider_pid` is still `AGREED` with the
/// Agreement `agreement_id`, i.e. still waiting for the Consumer to take it.
/// `false` once the app is dropped.
async fn awaiting_agreement(
    state: &Weak<AppState>,
    provider_pid: &str,
    agreement_id: &str,
) -> bool {
    let pid = provider_pid.to_string();
    let id = agreement_id.to_string();
    matches!(
        AppState::with_graph_of(state, move |g| g.negotiation(&pid)).await,
        Some(Ok(Some(n))) if n.state == NegotiationState::Agreed
            && n.agreement.as_ref().map(|a| &a.id) == Some(&id)
    )
}

/// Sends `agreement` to the Consumer, again after each of
/// [`AGREEMENT_RETRY_DELAYS`] while it fails and the negotiation is still
/// `AGREED` with that Agreement; if every attempt fails terminates the
/// negotiation if it is still `AGREED` with that Agreement, and tells the
/// Consumer so (see [`agree`]).
async fn deliver_agreement(
    state: Weak<AppState>,
    provider_pid: String,
    consumer_pid: String,
    callback: String,
    agreement: control_plane_core::common::Agreement,
    participant: Option<String>,
) {
    // A clone, so that no strong handle on the app is held while waiting
    // on the Consumer.
    let Some(callbacks) = state.upgrade().map(|s| s.callbacks.clone()) else {
        return;
    };
    let agreement_id = agreement.id.clone();
    let mut delays = AGREEMENT_RETRY_DELAYS.iter();
    let sent = loop {
        let sent = callbacks
            .send_agreement(
                participant.as_deref(),
                &callback,
                &provider_pid,
                &consumer_pid,
                agreement.clone(),
            )
            .await;
        let retryable = !matches!(sent, Ok(()) | Err(CallbackError::Unusable(_)));
        match delays.next() {
            Some(delay) if retryable => {
                tracing::info!(%provider_pid, %callback, error = %sent.unwrap_err(), "could not send the agreement; retrying");
                tokio::time::sleep(*delay).await;
                if !awaiting_agreement(&state, &provider_pid, &agreement_id).await {
                    return;
                }
            }
            _ => break sent,
        }
    };
    if let Err(error) = sent {
        tracing::warn!(%provider_pid, %callback, %error, "could not send the agreement; terminating");
        let pid = provider_pid.clone();
        // Terminate only the negotiation as this call left it: a Consumer
        // that has verified meanwhile holds the Agreement after all.
        let terminated = AppState::with_graph_of(&state, move |g| {
            g.update_negotiation(&pid, |n| {
                let unanswered = n.state == NegotiationState::Agreed
                    && n.agreement.as_ref().map(|a| &a.id) == Some(&agreement_id);
                if unanswered {
                    n.transition(NegotiationState::Terminated).map(|()| true)
                } else {
                    Ok(false)
                }
            })
        })
        .await;
        let Some(terminated) = terminated else {
            return;
        };
        match terminated {
            Ok(Some(Ok(true))) => {}
            Ok(Some(Ok(false))) => {
                tracing::info!(%provider_pid, "the consumer verified the agreement anyway; not terminating");
                return;
            }
            Ok(Some(Err(reason))) => {
                tracing::warn!(%provider_pid, %reason, "not terminating negotiation");
                return;
            }
            Ok(None) => return,
            Err(error) => {
                tracing::error!(%provider_pid, %error, "negotiation store error while terminating");
                return;
            }
        }
        // Best effort: the Consumer may have stored the Agreement anyway
        // (a lost response, a timeout), so tell it the negotiation is over.
        if let Err(error) = callbacks
            .send_terminated(
                participant.as_deref(),
                &callback,
                &provider_pid,
                &consumer_pid,
                "agreement-undeliverable",
                format!("the agreement could not be delivered: {error}"),
            )
            .await
        {
            tracing::warn!(%provider_pid, %callback, %error, "could not send the termination");
        }
    }
}

/// The Provider finalizes the verified negotiation `provider_pid`:
/// `FINALIZED`, which is what makes its Agreement grant transfers, then
/// the `FINALIZED` event to the Consumer. The Consumer has already
/// verified, so a failed delivery is logged and the negotiation stays
/// finalized. Like [`agree`], it holds only a [`Weak`] handle on the app.
pub async fn finalize(state: Weak<AppState>, provider_pid: String) {
    let Some(callbacks) = state.upgrade().map(|s| s.callbacks.clone()) else {
        return;
    };
    let pid = provider_pid.clone();
    let finalized = AppState::with_graph_of(&state, move |g| {
        g.update_negotiation(&pid, |n| {
            n.transition(NegotiationState::Finalized)
                .map_err(|e| e.to_string())?;
            Ok::<_, String>((
                n.consumer_pid.clone(),
                n.callback_address.clone(),
                n.participant_id.clone(),
            ))
        })
    })
    .await;
    let Some(finalized) = finalized else {
        return;
    };
    let (consumer_pid, callback, participant) = match finalized {
        Ok(Some(Ok(finalized))) => finalized,
        Ok(Some(Err(reason))) => {
            tracing::warn!(%provider_pid, %reason, "not finalizing negotiation");
            return;
        }
        Ok(None) => return,
        Err(error) => {
            tracing::error!(%provider_pid, %error, "negotiation store error while finalizing");
            return;
        }
    };
    let Some(callback) = callback else {
        tracing::warn!(%provider_pid, "finalized, but no callbackAddress to tell the consumer");
        return;
    };
    if let Err(error) = callbacks
        .send_finalized(
            participant.as_deref(),
            &callback,
            &provider_pid,
            &consumer_pid,
        )
        .await
    {
        tracing::warn!(%provider_pid, %callback, %error, "could not send the finalized event");
    }
}

/// `POST {dsp}/negotiations/:providerPid/agreement/verification` — the
/// Consumer verifies the Agreement, `VERIFIED`; the Provider then
/// finalizes on its own ([`finalize`]). A repeated verification (a retry
/// after a lost reply, or after a restart stopped the Provider before it
/// finalized) is a 200: one still `VERIFIED` is finalized again, one
/// already `FINALIZED` is left as it is.
pub async fn verify_agreement(
    State(state): State<Arc<AppState>>,
    Extension(participant): Extension<Participant>,
    Path(provider_pid): Path<String>,
    Json(_msg): Json<ContractAgreementVerificationMessage>,
) -> impl IntoResponse {
    let pid = provider_pid.clone();
    // `Err(None)`: already verified, nothing to rewrite.
    let result = state
        .with_graph(move |g| {
            g.update_negotiation(&pid, |n| {
                if !participant.may_act_on(n.participant_id.as_deref()) {
                    return Err(Some(Refused::Forbidden));
                }
                let from = n.state;
                if matches!(
                    from,
                    NegotiationState::Verified | NegotiationState::Finalized
                ) {
                    return Err(None);
                }
                n.transition(NegotiationState::Verified)
                    .map_err(|_| Some(Refused::Transition(from, n.consumer_pid.clone())))
            })
        })
        .await;
    match result {
        Ok(Some(Ok(()) | Err(None))) => {
            // finalize() leaves a FINALIZED negotiation as it is.
            tokio::spawn(finalize(Arc::downgrade(&state), provider_pid));
            StatusCode::OK.into_response()
        }
        Ok(Some(Err(Some(Refused::Forbidden)))) => forbidden(&provider_pid),
        Ok(Some(Err(Some(Refused::NoDataset(consumer_pid))))) => {
            no_dataset(&provider_pid, &consumer_pid)
        }
        Ok(Some(Err(Some(Refused::Offer(refusal, consumer_pid))))) => {
            refused_offer(&provider_pid, &consumer_pid, &refusal)
        }
        Ok(Some(Err(Some(Refused::Transition(from, consumer_pid))))) => bad_transition(
            &provider_pid,
            &consumer_pid,
            from,
            NegotiationState::Verified,
        )
        .into_response(),
        Ok(None) => not_found(&provider_pid).into_response(),
        Err(e) => store_error(Some(&provider_pid), None, e),
    }
}

/// Resumes the Provider's own steps that a restart, a crash or a store
/// error left undone: agrees to `REQUESTED` or `ACCEPTED` negotiations
/// that have a `callbackAddress`, sends an `AGREED` negotiation's
/// Agreement again (terminating it if that fails, as [`agree`] does), and
/// finalizes `VERIFIED` ones. [`crate::build`] runs it at startup; an
/// unreadable negotiation is skipped, and a store error is logged rather
/// than stopping startup. The steps themselves run as spawned tasks.
pub async fn resume(state: &Arc<AppState>) {
    let negotiations = match state.with_graph(|g| g.negotiations()).await {
        Ok(negotiations) => negotiations,
        Err(error) => {
            tracing::error!(%error, "could not list negotiations to resume");
            return;
        }
    };
    for n in negotiations.into_iter().map(|r| r.value) {
        let pid = n.provider_pid;
        match (n.state, n.callback_address, n.agreement) {
            (NegotiationState::Requested | NegotiationState::Accepted, Some(_), _) => {
                tokio::spawn(agree(Arc::downgrade(state), pid));
            }
            (NegotiationState::Agreed, Some(callback), Some(agreement)) => {
                tokio::spawn(deliver_agreement(
                    Arc::downgrade(state),
                    pid,
                    n.consumer_pid,
                    callback,
                    agreement,
                    n.participant_id,
                ));
            }
            (NegotiationState::Verified, _, _) => {
                tokio::spawn(finalize(Arc::downgrade(state), pid));
            }
            _ => {}
        }
    }
}

/// `POST {dsp}/negotiations/:providerPid/termination`. Terminating an
/// already `TERMINATED` negotiation succeeds without a change: the
/// Provider terminates on its own when it cannot deliver an agreement
/// ([`agree`]), and the Consumer may not have heard of that yet.
pub async fn terminate_negotiation(
    State(state): State<Arc<AppState>>,
    Extension(participant): Extension<Participant>,
    Path(provider_pid): Path<String>,
    Json(_msg): Json<ContractNegotiationTerminationMessage>,
) -> impl IntoResponse {
    let pid = provider_pid.clone();
    // The check and the write share one write lock, so a termination racing
    // another one (a retry, or the Provider's own) still sees TERMINATED.
    // `Err(None)` means already terminated: nothing to rewrite.
    let result = state
        .with_graph(move |g| {
            g.update_negotiation(&pid, |n| {
                if !participant.may_act_on(n.participant_id.as_deref()) {
                    return Err(Some(Refused::Forbidden));
                }
                let from = n.state;
                if from == NegotiationState::Terminated {
                    return Err(None);
                }
                n.transition(NegotiationState::Terminated)
                    .map_err(|_| Some(Refused::Transition(from, n.consumer_pid.clone())))
            })
        })
        .await;
    match result {
        Ok(Some(Ok(()) | Err(None))) => StatusCode::OK.into_response(),
        Ok(Some(Err(Some(Refused::Forbidden)))) => forbidden(&provider_pid),
        Ok(Some(Err(Some(Refused::NoDataset(consumer_pid))))) => {
            no_dataset(&provider_pid, &consumer_pid)
        }
        Ok(Some(Err(Some(Refused::Offer(refusal, consumer_pid))))) => {
            refused_offer(&provider_pid, &consumer_pid, &refusal)
        }
        Ok(Some(Err(Some(Refused::Transition(from, consumer_pid))))) => bad_transition(
            &provider_pid,
            &consumer_pid,
            from,
            NegotiationState::Terminated,
        )
        .into_response(),
        Ok(None) => not_found(&provider_pid).into_response(),
        Err(e) => store_error(Some(&provider_pid), None, e),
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
