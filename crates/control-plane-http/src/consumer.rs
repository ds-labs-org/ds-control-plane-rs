//! The Consumer role: negotiations and transfers this connector asks other
//! participants for.
//!
//! Two sides meet here. This participant's own systems start and steer
//! them through [`crate::management`]; the Provider answers at this
//! connector's callback address, `{dsp}/callback`
//! ([Consumer Callback Path Bindings](https://eclipse-dataspace-protocol-base.github.io/DataspaceProtocol/HEAD/#negotiation-http)).
//!
//! A command is stored before its message leaves, because the Provider may
//! act on the message before its HTTP response is back, and is undone if
//! the Provider does not take it. Only a termination stands regardless.
//!
//! An agreement is verified only if it is what was asked for
//! ([`control_plane_core::consumer::mismatch`]).
//!
//! A pull transfer's `DataAddress` holds a token. It goes to this
//! connector's data plane when there is one; otherwise it is kept in memory
//! only, while the transfer is `STARTED`, for the caller to fetch.
//!
//! As in [`crate::flow`], background work holds only a [`Weak`] handle.

use std::collections::HashMap;
use std::fmt::Debug;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use control_plane_core::common::{Agreement, DataAddress};
use control_plane_core::consumer::{ConsumerNegotiation, ConsumerTransfer, mismatch};
use control_plane_core::dsp_context;
use control_plane_core::negotiation::{
    ContractAgreementMessage, ContractNegotiationError, ContractOfferMessage, NegotiationAck,
    NegotiationState,
};
use control_plane_core::signaling::{DataFlowPrepareMessage, DataFlowState};
use control_plane_core::transfer::{
    FlowProgress, TransferErrorMessage, TransferProcessAck, TransferStartMessage, TransferState,
};
use control_plane_graph::{ControlPlaneGraph, DataPlane, GraphError, MAX_TRANSFERS};
use serde_json::{Value, json};

use crate::auth::Participant;
use crate::callback::{Callbacks, segment};
use crate::flow::{self, Side};
use crate::negotiation::{invalid_offer, unrepresentable};
use crate::state::AppState;

/// Under the DSP path, where Providers send their messages.
pub const CALLBACK_PATH: &str = "/callback";

/// How long to wait before each new attempt at a message that is safe to
/// repeat.
const RETRY_DELAYS: [Duration; 3] = [
    Duration::from_millis(200),
    Duration::from_millis(400),
    Duration::from_millis(800),
];

/// The largest ACK read from a Provider.
const MAX_ACK_BYTES: usize = 64 * 1024;

/// The longest text kept of a reason a Provider gives.
const MAX_REASON_CHARS: usize = 500;

const INTERRUPTED: &str = "interrupted by a restart before the provider answered";

/// Why something asked for was not done.
#[derive(Debug)]
pub enum Refusal {
    NotFound,
    /// The message comes from another participant.
    Forbidden,
    Invalid(String),
    /// Not possible in the current state.
    State(String),
    /// The Provider did not take it.
    Provider(String),
    Store,
}

impl Refusal {
    fn text(&self) -> &str {
        match self {
            Self::NotFound => "no such process",
            Self::Forbidden => "it belongs to another participant",
            Self::Invalid(why) | Self::State(why) | Self::Provider(why) => why,
            Self::Store => "store error",
        }
    }
}

fn wrong_state(error: impl std::fmt::Display) -> Refusal {
    Refusal::State(error.to_string())
}

/// The data addresses of `STARTED` transfers, by `consumerPid`. Changed
/// only while the graph is locked for the matching state change.
#[derive(Clone, Default)]
pub struct Addresses(Arc<Mutex<HashMap<String, DataAddress>>>);

impl Addresses {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, DataAddress>> {
        self.0.lock().expect("addresses lock poisoned")
    }

    fn put(&self, pid: &str, address: DataAddress) {
        let mut addresses = self.lock();
        // The store may have evicted transfers without telling.
        if addresses.len() >= MAX_TRANSFERS
            && let Some(any) = addresses.keys().next().cloned()
        {
            addresses.remove(&any);
        }
        addresses.insert(pid.to_string(), address);
    }

    fn forget(&self, pid: &str) {
        self.lock().remove(pid);
    }

    pub fn get(&self, pid: &str) -> Option<DataAddress> {
        self.lock().get(pid).cloned()
    }
}

/// What negotiations and transfers have in common.
pub trait Process: Clone + Send + Sync + 'static {
    /// The path segment of their endpoints.
    const PATH: &'static str;
    const TERMINATION: &'static str;
    type State: Copy + PartialEq + Debug + Send;

    fn load(graph: &ControlPlaneGraph, pid: &str) -> Result<Option<Self>, GraphError>;
    fn update<R, E>(
        graph: &ControlPlaneGraph,
        pid: &str,
        f: impl FnOnce(&mut Self) -> Result<R, E>,
    ) -> Result<Option<Result<R, E>>, GraphError>;

    fn consumer_pid(&self) -> &str;
    fn provider_pid(&self) -> Option<&str>;
    fn set_provider_pid(&mut self, pid: String);
    fn provider_id(&self) -> &str;
    fn provider_address(&self) -> &str;
    fn state(&self) -> Self::State;
    fn is_terminated(&self) -> bool;
    fn terminate(&mut self) -> Result<(), Refusal>;
    fn set_error(&mut self, error: Option<String>);
    /// This process as the DSP answers a `GET` with.
    fn ack(&self) -> Response;
    fn error(pid: &str, status: StatusCode, reason: &str) -> Response;
}

macro_rules! common_fields {
    () => {
        fn consumer_pid(&self) -> &str {
            &self.consumer_pid
        }
        fn provider_pid(&self) -> Option<&str> {
            self.provider_pid.as_deref()
        }
        fn set_provider_pid(&mut self, pid: String) {
            self.provider_pid = Some(pid);
        }
        fn provider_id(&self) -> &str {
            &self.provider_id
        }
        fn provider_address(&self) -> &str {
            &self.provider_address
        }
        fn state(&self) -> Self::State {
            self.state
        }
        fn set_error(&mut self, error: Option<String>) {
            self.error = error;
        }
    };
}

impl Process for ConsumerNegotiation {
    const PATH: &'static str = "negotiations";
    const TERMINATION: &'static str = "ContractNegotiationTerminationMessage";
    type State = NegotiationState;

    common_fields!();

    fn load(graph: &ControlPlaneGraph, pid: &str) -> Result<Option<Self>, GraphError> {
        graph.consumer_negotiation(pid)
    }
    fn update<R, E>(
        graph: &ControlPlaneGraph,
        pid: &str,
        f: impl FnOnce(&mut Self) -> Result<R, E>,
    ) -> Result<Option<Result<R, E>>, GraphError> {
        graph.update_consumer_negotiation(pid, f)
    }
    fn is_terminated(&self) -> bool {
        self.state == NegotiationState::Terminated
    }
    fn terminate(&mut self) -> Result<(), Refusal> {
        self.transition(NegotiationState::Terminated)
            .map_err(wrong_state)
    }
    fn ack(&self) -> Response {
        Json(NegotiationAck {
            context: dsp_context(),
            type_: "ContractNegotiation".to_string(),
            provider_pid: self.provider_pid.clone().unwrap_or_default(),
            consumer_pid: self.consumer_pid.clone(),
            state: self.state,
        })
        .into_response()
    }
    fn error(pid: &str, status: StatusCode, reason: &str) -> Response {
        let body = ContractNegotiationError::new(
            None,
            Some(pid.to_string()),
            status.as_str(),
            reason.to_string(),
        );
        (status, Json(body)).into_response()
    }
}

impl Process for ConsumerTransfer {
    const PATH: &'static str = "transfers";
    const TERMINATION: &'static str = "TransferTerminationMessage";
    type State = TransferState;

    common_fields!();

    fn load(graph: &ControlPlaneGraph, pid: &str) -> Result<Option<Self>, GraphError> {
        graph.consumer_transfer(pid)
    }
    fn update<R, E>(
        graph: &ControlPlaneGraph,
        pid: &str,
        f: impl FnOnce(&mut Self) -> Result<R, E>,
    ) -> Result<Option<Result<R, E>>, GraphError> {
        graph.update_consumer_transfer(pid, f)
    }
    fn is_terminated(&self) -> bool {
        self.state == TransferState::Terminated
    }
    fn terminate(&mut self) -> Result<(), Refusal> {
        self.transition(TransferState::Terminated)
            .map_err(wrong_state)
    }
    fn ack(&self) -> Response {
        Json(TransferProcessAck {
            context: dsp_context(),
            type_: "TransferProcess".to_string(),
            provider_pid: self.provider_pid.clone().unwrap_or_default(),
            consumer_pid: self.consumer_pid.clone(),
            state: self.state,
        })
        .into_response()
    }
    fn error(pid: &str, status: StatusCode, reason: &str) -> Response {
        let body = TransferErrorMessage::new(
            None,
            Some(pid.to_string()),
            status.as_str(),
            reason.to_string(),
        );
        (status, Json(body)).into_response()
    }
}

/// Applies `f` to the process `pid`, storing it if `f` succeeds.
async fn change<P: Process, R: Send + 'static>(
    state: &Weak<AppState>,
    pid: &str,
    f: impl FnOnce(&mut P) -> Result<R, Refusal> + Send + 'static,
) -> Result<R, Refusal> {
    let id = pid.to_string();
    let changed = AppState::with_graph_of(state, move |g| P::update(g, &id, f)).await;
    match changed {
        Some(Ok(Some(result))) => result,
        Some(Ok(None)) => Err(Refusal::NotFound),
        Some(Err(error)) => {
            tracing::error!(consumer_pid = %pid, %error, "consumer store error");
            Err(Refusal::Store)
        }
        None => Err(Refusal::Store),
    }
}

/// The process `pid`.
pub async fn load<P: Process>(state: &AppState, pid: &str) -> Result<P, Refusal> {
    let id = pid.to_string();
    match state.with_graph(move |g| P::load(g, &id)).await {
        Ok(Some(process)) => Ok(process),
        Ok(None) => Err(Refusal::NotFound),
        Err(error) => {
            tracing::error!(consumer_pid = %pid, %error, "consumer store error");
            Err(Refusal::Store)
        }
    }
}

// ---- to the Provider ----

/// A DSP message about `process`, with `extra`'s properties.
fn message<P: Process>(kind: &str, process: &P, extra: Value) -> Value {
    let mut body = json!({
        "@context": dsp_context(),
        "@type": kind,
        "consumerPid": process.consumer_pid(),
    });
    if let Some(pid) = process.provider_pid() {
        body["providerPid"] = pid.into();
    }
    if let Value::Object(extra) = extra {
        for (key, value) in extra {
            body[key] = value;
        }
    }
    body
}

fn callbacks(state: &Weak<AppState>) -> Result<Callbacks, Refusal> {
    state
        .upgrade()
        .map(|s| s.callbacks.clone())
        .ok_or(Refusal::Store)
}

/// Sends `body` to `{provider}/{negotiations|transfers}/:providerPid/{last}`.
async fn send<P: Process>(
    callbacks: &Callbacks,
    process: &P,
    last: &str,
    body: &Value,
) -> Result<(), String> {
    let pid = process
        .provider_pid()
        .ok_or("the provider has not answered yet")?;
    let url = format!(
        "{}/{}/{}/{last}",
        process.provider_address(),
        P::PATH,
        segment(pid)
    );
    callbacks
        .post(Some(process.provider_id()), &url, body)
        .await
        .map_err(|e| e.to_string())
}

/// Applies `step` to the process `pid` and sends the Provider the message
/// `kind` about it; if that fails, the process is as it was.
async fn command<P: Process>(
    state: &Weak<AppState>,
    pid: &str,
    step: impl FnOnce(&mut P) -> Result<(), Refusal> + Send + 'static,
    last: &str,
    kind: &str,
    extra: impl FnOnce(&P) -> Value,
) -> Result<P, Refusal> {
    let callbacks = callbacks(state)?;
    let (before, after) = change(state, pid, |p: &mut P| {
        let before = p.clone();
        step(p)?;
        if p.provider_pid().is_none() {
            return Err(Refusal::State(
                "the provider has not answered yet".to_string(),
            ));
        }
        p.set_error(None);
        Ok((before, p.clone()))
    })
    .await?;
    let body = message(kind, &after, extra(&after));
    let Err(why) = send(&callbacks, &after, last, &body).await else {
        return Ok(after);
    };
    tracing::warn!(consumer_pid = %pid, %why, "the provider did not take '{last}'");
    let (then, error) = (after.state(), why.clone());
    change(state, pid, move |p: &mut P| {
        // Unless the Provider moved on, having got the message after all.
        if p.state() == then {
            *p = before;
            p.set_error(Some(error));
        }
        Ok(())
    })
    .await?;
    Err(Refusal::Provider(why))
}

/// Sends the first message of the process `pid`, whose answer carries the
/// Provider's own id for it. Not repeated: the Provider would start another
/// process. A failure ends this one, unless the Provider called back.
async fn ask<P: Process>(state: &Weak<AppState>, pid: &str, kind: &str, extra: Value) {
    let (Ok(callbacks), Some(app)) = (callbacks(state), state.upgrade()) else {
        return;
    };
    let process: P = match load::<P>(&app, pid).await {
        Ok(process) if !process.is_terminated() => process,
        _ => return,
    };
    let callback = format!("{}{CALLBACK_PATH}", app.config.dsp_base_url());
    drop(app);
    let mut body = message(kind, &process, extra);
    body["callbackAddress"] = callback.into();
    let url = format!("{}/{}/request", process.provider_address(), P::PATH);
    let answer = callbacks
        .request(Some(process.provider_id()), &url, &body, MAX_ACK_BYTES)
        .await
        .map_err(|e| e.to_string())
        .and_then(|ack| match ack["providerPid"].as_str() {
            Some(pid) if is_segment(pid) => Ok(pid.to_string()),
            _ => Err("the provider's answer has no usable providerPid".to_string()),
        });
    let outcome = match answer {
        Ok(provider_pid) => {
            change(state, pid, move |p: &mut P| match p.provider_pid() {
                Some(known) if known == provider_pid => Ok(None),
                Some(_) => Err(Refusal::Invalid(
                    "the provider answered with another providerPid than it called back with"
                        .to_string(),
                )),
                None => {
                    p.set_provider_pid(provider_pid);
                    // Terminated here before the Provider could be told.
                    Ok(p.is_terminated().then(|| p.clone()))
                }
            })
            .await
        }
        Err(why) => Err(Refusal::Provider(why)),
    };
    match outcome {
        Ok(None) => {}
        Ok(Some(terminated)) => tell_termination(state.clone(), terminated).await,
        Err(Refusal::Provider(why)) => {
            tracing::warn!(consumer_pid = %pid, %why, "the provider did not take the request");
            let unanswered = change(state, pid, |p: &mut P| Ok(p.provider_pid().is_none())).await;
            if let Ok(true) = unanswered {
                fail::<P>(state, pid, why).await;
            }
        }
        Err(refusal) => fail::<P>(state, pid, refusal.text().to_string()).await,
    }
}

/// Whether `pid` can be one segment of a URL path.
fn is_segment(pid: &str) -> bool {
    !matches!(pid, "" | "." | "..")
}

/// Ends the process `pid` from this side, because of `why`.
async fn fail<P: Process>(state: &Weak<AppState>, pid: &str, why: String) {
    tracing::warn!(consumer_pid = %pid, %why, "terminating");
    let ended = end::<P>(state, pid, Some(why)).await;
    if let Err(refusal) = ended {
        tracing::info!(consumer_pid = %pid, reason = %refusal.text(), "not terminated");
    }
}

/// Terminates the process `pid`; the Provider is told in the background,
/// and the data flow, if any, ended there too.
async fn end<P: Process>(
    state: &Weak<AppState>,
    pid: &str,
    why: Option<String>,
) -> Result<P, Refusal> {
    let addresses = state
        .upgrade()
        .map(|s| s.addresses.clone())
        .ok_or(Refusal::Store)?;
    let id = pid.to_string();
    let ended = change(state, pid, move |p: &mut P| {
        p.terminate()?;
        p.set_error(why);
        addresses.forget(&id);
        Ok(p.clone())
    })
    .await?;
    tokio::spawn(flow::close(state.clone(), Side::Consumer, pid.to_string()));
    if ended.provider_pid().is_some() {
        tokio::spawn(tell_termination(state.clone(), ended.clone()));
    }
    Ok(ended)
}

/// Tells the Provider that `process` is terminated: best effort.
async fn tell_termination<P: Process>(state: Weak<AppState>, process: P) {
    let extra = json!({"code": "terminated", "reason": ["the consumer terminated it"]});
    let body = message(P::TERMINATION, &process, extra);
    tell(&state, &process, "termination", &body).await;
}

/// Sends a message that changes nothing here, again if it fails.
async fn tell<P: Process>(state: &Weak<AppState>, process: &P, last: &str, body: &Value) {
    let Ok(callbacks) = callbacks(state) else {
        return;
    };
    let mut delays = RETRY_DELAYS.iter();
    while let Err(error) = send(&callbacks, process, last, body).await {
        let Some(delay) = delays.next() else {
            tracing::warn!(consumer_pid = %process.consumer_pid(), %error, "could not send '{last}'");
            return;
        };
        tokio::time::sleep(*delay).await;
        if state.strong_count() == 0 {
            return;
        }
    }
}

// ---- negotiation commands ----

/// Starts the stored negotiation `pid`.
pub async fn begin_negotiation(state: Weak<AppState>, negotiation: ConsumerNegotiation) {
    let extra = json!({"offer": negotiation.offer});
    ask::<ConsumerNegotiation>(
        &state,
        &negotiation.consumer_pid,
        "ContractRequestMessage",
        extra,
    )
    .await;
}

const EVENT: &str = "ContractNegotiationEventMessage";
const VERIFICATION: &str = "ContractAgreementVerificationMessage";

pub async fn accept(state: Weak<AppState>, pid: String) -> Result<ConsumerNegotiation, Refusal> {
    command(
        &state,
        &pid,
        |n: &mut ConsumerNegotiation| n.accept().map_err(wrong_state),
        "events",
        EVENT,
        |_| json!({"eventType": "ACCEPTED"}),
    )
    .await
}

/// Answers the Provider's offer with `offer`.
pub async fn counter(
    state: Weak<AppState>,
    pid: String,
    offer: control_plane_core::Offer,
) -> Result<ConsumerNegotiation, Refusal> {
    command(
        &state,
        &pid,
        |n: &mut ConsumerNegotiation| n.request(offer).map_err(wrong_state),
        "request",
        "ContractRequestMessage",
        |n| json!({"offer": n.offer}),
    )
    .await
}

pub async fn verify(state: Weak<AppState>, pid: String) -> Result<ConsumerNegotiation, Refusal> {
    command(
        &state,
        &pid,
        |n: &mut ConsumerNegotiation| {
            n.transition(NegotiationState::Verified)
                .map_err(wrong_state)
        },
        "agreement/verification",
        VERIFICATION,
        |_| Value::Null,
    )
    .await
}

/// [`verify`] without a caller to tell: tried again while the Provider
/// fails. The last failure is on the negotiation, still `AGREED`.
async fn auto_verify(state: Weak<AppState>, pid: String) {
    let mut delays = RETRY_DELAYS.iter();
    while let Err(Refusal::Provider(_)) = verify(state.clone(), pid.clone()).await {
        let Some(delay) = delays.next() else { return };
        tokio::time::sleep(*delay).await;
    }
}

pub async fn terminate<P: Process>(state: Weak<AppState>, pid: String) -> Result<P, Refusal> {
    end(&state, &pid, None).await
}

// ---- transfer commands ----

/// Starts the stored transfer: prepares the flow on this connector's data
/// plane, if there is one, then asks the Provider.
pub async fn begin_transfer(state: Weak<AppState>, transfer: ConsumerTransfer, grant: Agreement) {
    let pid = transfer.consumer_pid.clone();
    if transfer.data_flow.is_none() {
        ask_transfer(&state, &transfer, None).await;
        return;
    }
    let Some(app) = state.upgrade() else { return };
    let mut claims = serde_json::Map::new();
    if app.dcp.is_some() {
        claims.insert("sub".to_string(), transfer.provider_id.clone().into());
    }
    let prepare = DataFlowPrepareMessage {
        message_id: uuid::Uuid::new_v4().to_string(),
        participant_id: grant.assignee,
        counter_party_id: grant.assigner,
        dataspace_context: app
            .config
            .signaling
            .as_ref()
            .map(|c| c.dataspace_context.clone())
            .unwrap_or_default(),
        data_flow_id: pid.clone(),
        agreement_id: grant.id,
        dataset_id: grant.target,
        profile: transfer.format.clone(),
        claims,
    };
    let planes = app.data_planes.clone();
    drop(app);
    let prepared = match plane_of(&state, &transfer).await {
        Ok(plane) => planes
            .prepare(&plane, &prepare)
            .await
            .map_err(|e| e.to_string()),
        Err(why) => Err(why),
    };
    match prepared {
        Ok(status) if status.state == DataFlowState::Prepared => {
            if let Err(refusal) = prepared_flow(&state, &pid, status.data_address).await {
                // Terminated meanwhile: the flow is still to be ended.
                tracing::info!(consumer_pid = %pid, reason = %refusal.text(), "prepared too late");
                close_unasked(&state, &pid).await;
            }
        }
        Ok(status) if status.state == DataFlowState::Preparing => {
            // Its `prepared` callback may already have come.
            close_unasked(&state, &pid).await;
        }
        Ok(status) => {
            let why = format!("the data plane reported the flow {:?}", status.state);
            fail_unasked(&state, &pid, why).await;
        }
        Err(why) => fail_unasked(&state, &pid, why).await,
    }
}

/// The data plane has the flow of `pid`: from `Starting` to `Accepted`, and
/// ended if the transfer has.
async fn close_unasked(state: &Weak<AppState>, pid: &str) {
    let _ = change(state, pid, |t: &mut ConsumerTransfer| {
        if t.progress() == Some(FlowProgress::Starting) {
            t.set_progress(FlowProgress::Accepted);
        }
        Ok(())
    })
    .await;
    tokio::spawn(flow::close(state.clone(), Side::Consumer, pid.to_string()));
}

async fn fail_unasked(state: &Weak<AppState>, pid: &str, why: String) {
    fail::<ConsumerTransfer>(state, pid, why).await;
    close_unasked(state, pid).await;
}

/// The data plane is ready for the flow of `pid`: asks the Provider for
/// the transfer, once.
pub async fn prepared_flow(
    state: &Weak<AppState>,
    pid: &str,
    address: Option<DataAddress>,
) -> Result<(), Refusal> {
    let push = address.is_some();
    let first = change(state, pid, move |t: &mut ConsumerTransfer| {
        match (t.state, t.progress()) {
            (TransferState::Requested, Some(FlowProgress::Starting | FlowProgress::Accepted)) => {
                t.set_progress(FlowProgress::Open);
                t.push = push;
                Ok(Some(t.clone()))
            }
            (state, _) if state.is_terminal() => {
                Err(Refusal::State(format!("the transfer is {state:?}")))
            }
            _ => Ok(None),
        }
    })
    .await?;
    if let Some(transfer) = first {
        let state = state.clone();
        tokio::spawn(async move { ask_transfer(&state, &transfer, address).await });
    }
    Ok(())
}

async fn ask_transfer(
    state: &Weak<AppState>,
    transfer: &ConsumerTransfer,
    address: Option<DataAddress>,
) {
    let mut extra = json!({"agreementId": transfer.agreement_id, "format": transfer.format});
    if let Some(address) = address {
        extra["dataAddress"] = json!(address);
    }
    let kind = "TransferRequestMessage";
    ask::<ConsumerTransfer>(state, &transfer.consumer_pid, kind, extra).await;
}

/// The data plane that runs the flow of `transfer`.
async fn plane_of(
    state: &Weak<AppState>,
    transfer: &ConsumerTransfer,
) -> Result<DataPlane, String> {
    let id = transfer
        .data_flow
        .as_ref()
        .map(|f| f.data_plane_id.clone())
        .ok_or("the transfer has no data flow")?;
    let wanted = id.clone();
    match AppState::with_graph_of(state, move |g| g.data_plane(&wanted)).await {
        Some(Ok(Some(plane))) => Ok(plane),
        Some(Ok(None)) => Err(format!("data plane '{id}' is not registered")),
        Some(Err(error)) => Err(error.to_string()),
        None => Err("shutting down".to_string()),
    }
}

pub async fn suspend(state: Weak<AppState>, pid: String) -> Result<ConsumerTransfer, Refusal> {
    let addresses = state
        .upgrade()
        .map(|s| s.addresses.clone())
        .ok_or(Refusal::Store)?;
    let suspended = command(
        &state,
        &pid,
        |t: &mut ConsumerTransfer| t.transition(TransferState::Suspended).map_err(wrong_state),
        "suspension",
        "TransferSuspensionMessage",
        |_| json!({"code": "suspended", "reason": ["the consumer suspended it"]}),
    )
    .await?;
    let id = pid.clone();
    change(&state, &pid, move |t: &mut ConsumerTransfer| {
        if t.state != TransferState::Started {
            addresses.forget(&id);
        }
        Ok(())
    })
    .await?;
    suspend_flow(&state, &suspended).await;
    Ok(suspended)
}

/// Asks the Provider to go on with a suspended transfer.
///
/// For a pull transfer it answers with a `TransferStartMessage` of its own,
/// with the new address; only then does this side's data plane resume
/// ([`on_start`]). For a push transfer the data plane resumes first, as it
/// says where the data must go now.
pub async fn resume(state: Weak<AppState>, pid: String) -> Result<ConsumerTransfer, Refusal> {
    let app = state.upgrade().ok_or(Refusal::Store)?;
    let transfer: ConsumerTransfer = load(&app, &pid).await?;
    let planes = app.data_planes.clone();
    drop(app);
    let suspended = |t: &ConsumerTransfer| match t.state {
        TransferState::Suspended => Ok(()),
        other => Err(Refusal::State(format!("the transfer is {other:?}"))),
    };
    suspended(&transfer)?;
    let mut extra = Value::Null;
    if transfer.push {
        let failed = |why: String| Refusal::Provider(format!("this side's data plane: {why}"));
        let plane = plane_of(&state, &transfer).await.map_err(failed)?;
        let resumed = planes
            .resume(&plane, &pid, None)
            .await
            .map_err(|e| failed(e.to_string()))?;
        if let Some(address) = resumed.data_address {
            extra = json!({"dataAddress": address});
        }
    }
    let resumed = command(
        &state,
        &pid,
        move |t: &mut ConsumerTransfer| {
            suspended(t)?;
            if !t.push {
                t.set_progress(FlowProgress::Accepted);
            }
            t.transition(TransferState::Started).map_err(wrong_state)
        },
        "start",
        "TransferStartMessage",
        |_| extra,
    )
    .await;
    if resumed.is_err() && transfer.push {
        suspend_flow(&state, &transfer).await;
    }
    resumed
}

const COMPLETION: &str = "TransferCompletionMessage";

pub async fn complete(state: Weak<AppState>, pid: String) -> Result<ConsumerTransfer, Refusal> {
    let addresses = state
        .upgrade()
        .map(|s| s.addresses.clone())
        .ok_or(Refusal::Store)?;
    let completed = command(
        &state,
        &pid,
        |t: &mut ConsumerTransfer| t.transition(TransferState::Completed).map_err(wrong_state),
        "completion",
        COMPLETION,
        |_| Value::Null,
    )
    .await?;
    addresses.forget(&pid);
    tokio::spawn(flow::close(state, Side::Consumer, pid));
    Ok(completed)
}

/// This connector's data plane has all the data of `pid`: the transfer is
/// complete, and the Provider is told in the background.
pub async fn completed_flow(state: &Weak<AppState>, pid: &str) -> Result<(), Refusal> {
    let completed = change(state, pid, |t: &mut ConsumerTransfer| {
        if t.state == TransferState::Completed {
            return Ok(None);
        }
        t.transition(TransferState::Completed)
            .map_err(wrong_state)?;
        t.set_progress(FlowProgress::Closed);
        Ok(Some(t.clone()))
    })
    .await?;
    if let Some(transfer) = completed {
        let state = state.clone();
        tokio::spawn(async move {
            let body = message(COMPLETION, &transfer, Value::Null);
            tell(&state, &transfer, "completion", &body).await;
        });
    }
    Ok(())
}

/// Suspends the flow of `transfer`, if it has one. A failure is only
/// logged: the Provider has closed the access, whatever this side does.
async fn suspend_flow(state: &Weak<AppState>, transfer: &ConsumerTransfer) {
    if transfer.data_flow.is_none() {
        return;
    }
    let Some(planes) = state.upgrade().map(|s| s.data_planes.clone()) else {
        return;
    };
    let suspended = match plane_of(state, transfer).await {
        Ok(plane) => planes
            .suspend(&plane, &transfer.consumer_pid)
            .await
            .map_err(|e| e.to_string()),
        Err(why) => Err(why),
    };
    if let Err(why) = suspended {
        tracing::warn!(consumer_pid = %transfer.consumer_pid, %why, "the data plane did not suspend the flow");
    }
}

// ---- from the Provider ----

type Caller = Extension<Participant>;
type App = State<Arc<AppState>>;

/// The response to a Provider's message about `pid`.
fn answer<P: Process>(pid: &str, result: Result<(), Refusal>) -> Response {
    let refusal = match result {
        Ok(()) => return StatusCode::OK.into_response(),
        Err(refusal) => refusal,
    };
    let status = match refusal {
        Refusal::NotFound => StatusCode::NOT_FOUND,
        Refusal::Forbidden => StatusCode::FORBIDDEN,
        Refusal::Invalid(_) | Refusal::State(_) => StatusCode::BAD_REQUEST,
        Refusal::Provider(_) | Refusal::Store => StatusCode::INTERNAL_SERVER_ERROR,
    };
    P::error(pid, status, refusal.text())
}

/// Applies the Provider's message `body` to the process `pid` with `f`,
/// once it is known to come from that Provider and to be about that
/// process. The Provider can call back before the answer to the request is
/// here, so its first message may be what tells its `providerPid`.
async fn receive<P: Process, R: Send + 'static>(
    state: &Arc<AppState>,
    caller: Participant,
    pid: &str,
    body: &Value,
    f: impl FnOnce(&mut P) -> Result<R, Refusal> + Send + 'static,
) -> Result<R, Refusal> {
    let named = |key: &str| body[key].as_str().unwrap_or_default().to_string();
    let (consumer_pid, provider_pid) = (named("consumerPid"), named("providerPid"));
    let id = pid.to_string();
    change(&Arc::downgrade(state), pid, move |p: &mut P| {
        if !caller.may_act_on(Some(p.provider_id())) {
            return Err(Refusal::Forbidden);
        }
        let about_it = match p.provider_pid() {
            Some(known) => known == provider_pid,
            None => is_segment(&provider_pid),
        };
        if consumer_pid != id || !about_it {
            return Err(Refusal::Invalid(
                "providerPid and consumerPid are not those of this process".to_string(),
            ));
        }
        let result = f(p)?;
        p.set_provider_pid(provider_pid);
        Ok(result)
    })
    .await
}

fn parse<T: serde::de::DeserializeOwned>(body: &Value) -> Result<T, Refusal> {
    serde_json::from_value(body.clone()).map_err(|e| Refusal::Invalid(e.to_string()))
}

/// `GET {callback}/{negotiations|transfers}/:consumerPid`.
pub async fn get<P: Process>(
    State(state): App,
    Extension(caller): Caller,
    Path(pid): Path<String>,
) -> Response {
    match load::<P>(&state, &pid).await {
        Ok(process) if caller.may_act_on(Some(process.provider_id())) => process.ack(),
        Ok(_) => answer::<P>(&pid, Err(Refusal::Forbidden)),
        Err(refusal) => answer::<P>(&pid, Err(refusal)),
    }
}

/// `POST …/negotiations/:consumerPid/offers`: a counter-offer, which waits
/// for a decision. The answer is the negotiation: EDC takes an offer
/// answered without it for undelivered.
pub async fn on_offer(
    State(state): App,
    Extension(caller): Caller,
    Path(pid): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let offer = parse::<ContractOfferMessage>(&body).and_then(|message| {
        match unrepresentable(&body["offer"]).or_else(|| invalid_offer(&message.offer)) {
            Some(why) => Err(Refusal::Invalid(why)),
            None if message.offer.target.is_none() => {
                Err(Refusal::Invalid("the offer has no target".to_string()))
            }
            None => Ok(message.offer),
        }
    });
    let message = body["@id"].as_str().map(String::from);
    let result = match offer {
        Ok(offer) => {
            receive(
                &state,
                caller.clone(),
                &pid,
                &body,
                |n: &mut ConsumerNegotiation| {
                    n.offered(offer, message).map_err(wrong_state)?;
                    Ok(())
                },
            )
            .await
        }
        Err(refusal) => Err(refusal),
    };
    match result {
        Ok(()) => get::<ConsumerNegotiation>(State(state), Extension(caller), Path(pid)).await,
        refused => answer::<ConsumerNegotiation>(&pid, refused),
    }
}

/// What an agreement led to.
enum Agreed {
    Kept {
        verify: bool,
    },
    /// Not what was asked for.
    Refused(Box<ConsumerNegotiation>, String),
}

/// `POST …/negotiations/:consumerPid/agreement`. One that is not what was
/// asked for ends the negotiation.
pub async fn on_agreement(
    State(state): App,
    Extension(caller): Caller,
    Path(pid): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let agreement = match parse::<ContractAgreementMessage>(&body) {
        Ok(message) => message.agreement,
        Err(refusal) => return answer::<ConsumerNegotiation>(&pid, Err(refusal)),
    };
    let dropped = unrepresentable(&body["agreement"]);
    let own_did = state.dcp.as_ref().map(|d| d.did().to_string());
    let provider_pid = body["providerPid"].as_str().unwrap_or_default().to_string();
    let result = receive(
        &state,
        caller,
        &pid,
        &body,
        move |n: &mut ConsumerNegotiation| {
            let repeated = n.agreement.as_ref() == Some(&agreement);
            if repeated && !n.is_terminated() {
                return Ok(Agreed::Kept { verify: false });
            }
            let wrong =
                dropped
                    .or_else(|| mismatch(&n.offer, &agreement))
                    .or_else(|| match own_did {
                        Some(did) if did != agreement.assignee => {
                            Some("the agreement is for another participant".to_string())
                        }
                        _ => None,
                    });
            let mut agreed = n.clone();
            agreed.agreed(agreement).map_err(wrong_state)?;
            match wrong {
                None => {
                    *n = agreed;
                    Ok(Agreed::Kept {
                        verify: n.auto_verify,
                    })
                }
                Some(why) => {
                    n.terminate()?;
                    n.error = Some(why.clone());
                    let mut told = n.clone();
                    told.provider_pid = Some(provider_pid);
                    Ok(Agreed::Refused(Box::new(told), why))
                }
            }
        },
    )
    .await;
    let weak = Arc::downgrade(&state);
    let result = match result {
        Ok(Agreed::Kept { verify }) => {
            if verify {
                tokio::spawn(auto_verify(weak, pid.clone()));
            }
            Ok(())
        }
        Ok(Agreed::Refused(negotiation, why)) => {
            tracing::warn!(consumer_pid = %pid, %why, "refusing the agreement");
            tokio::spawn(tell_termination(weak, *negotiation));
            Err(Refusal::Invalid(why))
        }
        Err(refusal) => Err(refusal),
    };
    answer::<ConsumerNegotiation>(&pid, result)
}

/// `POST …/negotiations/:consumerPid/events`: only `FINALIZED` is the
/// Provider's to send.
pub async fn on_event(
    State(state): App,
    Extension(caller): Caller,
    Path(pid): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let finalized = body["eventType"] == "FINALIZED";
    let result = receive(
        &state,
        caller,
        &pid,
        &body,
        move |n: &mut ConsumerNegotiation| {
            if !finalized {
                return Err(Refusal::Invalid(
                    "a Provider only sends the event FINALIZED".to_string(),
                ));
            }
            // The Provider repeats a message whose answer it did not get.
            if n.state != NegotiationState::Finalized {
                n.transition(NegotiationState::Finalized)
                    .map_err(wrong_state)?;
            }
            n.error = None;
            Ok(())
        },
    )
    .await;
    answer::<ConsumerNegotiation>(&pid, result)
}

/// The Provider's reason for a termination, for the caller to read.
fn reason_of(body: &Value) -> String {
    let mut text = "terminated by the provider".to_string();
    for key in ["code", "reason"] {
        match &body[key] {
            Value::Null => {}
            Value::String(value) => text.push_str(&format!("; {key}: {value}")),
            value => text.push_str(&format!("; {key}: {value}")),
        }
    }
    text.chars().take(MAX_REASON_CHARS).collect()
}

/// `POST …/{negotiations|transfers}/:consumerPid/termination`. One that is
/// already terminated is a success, as on the Provider's side.
pub async fn on_termination<P: Process>(
    State(state): App,
    Extension(caller): Caller,
    Path(pid): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let why = reason_of(&body);
    let (addresses, id) = (state.addresses.clone(), pid.clone());
    let result = receive(&state, caller, &pid, &body, move |p: &mut P| {
        if !p.is_terminated() {
            p.terminate()?;
            p.set_error(Some(why));
            addresses.forget(&id);
        }
        Ok(())
    })
    .await;
    if result.is_ok() {
        let weak = Arc::downgrade(&state);
        tokio::spawn(flow::close(weak, Side::Consumer, pid.clone()));
    }
    answer::<P>(&pid, result)
}

/// `POST …/transfers/:consumerPid/start`: the data can be fetched (pull) or
/// is coming (push). In a `STARTED` transfer it answers this side's own
/// [`resume`], or brings a new address.
///
/// The data plane is signaled before the answer, so that it gets the
/// signals in the order of the Provider's messages.
pub async fn on_start(
    State(state): App,
    Extension(caller): Caller,
    Path(pid): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let address = match parse::<TransferStartMessage>(&body) {
        Ok(message) => message.data_address,
        Err(refusal) => return answer::<ConsumerTransfer>(&pid, Err(refusal)),
    };
    let (addresses, id, new) = (state.addresses.clone(), pid.clone(), address.clone());
    let result = receive(
        &state,
        caller,
        &pid,
        &body,
        move |t: &mut ConsumerTransfer| {
            let first = t.state == TransferState::Requested;
            let answers_resume = t.progress() == Some(FlowProgress::Accepted);
            if t.state != TransferState::Started || (new.is_none() && !answers_resume) {
                t.transition(TransferState::Started).map_err(wrong_state)?;
            }
            t.set_progress(FlowProgress::Open);
            if let (None, Some(address)) = (&t.data_flow, new) {
                addresses.put(&id, address);
            }
            Ok((first, t.clone()))
        },
    )
    .await;
    let result = match result {
        Ok((first, transfer)) => {
            let weak = Arc::downgrade(&state);
            if let Err(why) = start_flow(&weak, &transfer, first, address).await {
                fail::<ConsumerTransfer>(&weak, &pid, why).await;
            }
            Ok(())
        }
        Err(refusal) => Err(refusal),
    };
    answer::<ConsumerTransfer>(&pid, result)
}

/// Tells the data plane, if there is one, that the data can flow.
async fn start_flow(
    state: &Weak<AppState>,
    transfer: &ConsumerTransfer,
    first: bool,
    address: Option<DataAddress>,
) -> Result<(), String> {
    if transfer.data_flow.is_none() {
        return Ok(());
    }
    let Some(planes) = state.upgrade().map(|s| s.data_planes.clone()) else {
        return Ok(());
    };
    let plane = plane_of(state, transfer).await?;
    let flow = &transfer.consumer_pid;
    let signaled = if first {
        planes.started(&plane, flow, address).await
    } else {
        planes.resume(&plane, flow, address).await.map(|_| ())
    };
    signaled.map_err(|e| e.to_string())
}

/// `POST …/transfers/:consumerPid/suspension`.
pub async fn on_suspension(
    State(state): App,
    Extension(caller): Caller,
    Path(pid): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let (addresses, id) = (state.addresses.clone(), pid.clone());
    let result = receive(
        &state,
        caller,
        &pid,
        &body,
        move |t: &mut ConsumerTransfer| {
            if t.state != TransferState::Suspended {
                t.transition(TransferState::Suspended)
                    .map_err(wrong_state)?;
            }
            addresses.forget(&id);
            Ok(t.clone())
        },
    )
    .await;
    let result = match result {
        Ok(transfer) => {
            suspend_flow(&Arc::downgrade(&state), &transfer).await;
            Ok(())
        }
        Err(refusal) => Err(refusal),
    };
    answer::<ConsumerTransfer>(&pid, result)
}

/// `POST …/transfers/:consumerPid/completion`.
pub async fn on_completion(
    State(state): App,
    Extension(caller): Caller,
    Path(pid): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let (addresses, id) = (state.addresses.clone(), pid.clone());
    let result = receive(
        &state,
        caller,
        &pid,
        &body,
        move |t: &mut ConsumerTransfer| {
            if t.state != TransferState::Completed {
                t.transition(TransferState::Completed)
                    .map_err(wrong_state)?;
            }
            addresses.forget(&id);
            Ok(())
        },
    )
    .await;
    if result.is_ok() {
        let weak = Arc::downgrade(&state);
        tokio::spawn(flow::close(weak, Side::Consumer, pid.clone()));
    }
    answer::<ConsumerTransfer>(&pid, result)
}

// ---- restarts ----

/// Picks up, at startup, what a stopped process left. A request without an
/// answer is given up: repeating it could make two. The other messages are
/// sent again: a Provider that has them already refuses them, which
/// changes nothing.
pub async fn resume_all(state: &Arc<AppState>) {
    let stored = state
        .with_graph(|g| Ok::<_, GraphError>((g.consumer_negotiations()?, g.consumer_transfers()?)))
        .await;
    let (negotiations, transfers) = match stored {
        Ok(stored) => stored,
        Err(error) => {
            tracing::error!(%error, "could not list the consumer's processes to resume");
            return;
        }
    };
    let weak = || Arc::downgrade(state);
    for n in negotiations {
        let (state, pid) = (weak(), n.consumer_pid.clone());
        match n.state {
            NegotiationState::Requested if n.provider_pid.is_none() => {
                fail::<ConsumerNegotiation>(&state, &pid, INTERRUPTED.to_string()).await;
            }
            NegotiationState::Accepted => {
                let body = message(EVENT, &n, json!({"eventType": "ACCEPTED"}));
                tokio::spawn(send_again(state, n, "events", body));
            }
            NegotiationState::Agreed if n.auto_verify => {
                tokio::spawn(auto_verify(state, pid));
            }
            NegotiationState::Verified => {
                let body = message(VERIFICATION, &n, Value::Null);
                tokio::spawn(send_again(state, n, "agreement/verification", body));
            }
            _ => {}
        }
    }
    for t in transfers {
        let pid = t.consumer_pid.clone();
        if t.state.is_terminal() {
            if t.data_flow.is_some() && state.config.signaling.is_some() {
                tokio::spawn(resume_unasked(weak(), t));
            }
        } else if t.provider_pid.is_none() {
            if t.data_flow.is_some() {
                tokio::spawn(resume_unasked(weak(), t));
            } else {
                fail::<ConsumerTransfer>(&weak(), &pid, INTERRUPTED.to_string()).await;
            }
        }
    }
}

async fn send_again<P: Process>(state: Weak<AppState>, process: P, last: &str, body: Value) {
    let Ok(callbacks) = callbacks(&state) else {
        return;
    };
    if let Err(why) = send(&callbacks, &process, last, &body).await {
        tracing::info!(consumer_pid = %process.consumer_pid(), %why, "'{last}' sent again after a restart was not taken");
    }
}

/// A transfer whose Provider was never asked, or that has ended: the data
/// plane may still be preparing and will then call back; otherwise its flow
/// is ended.
async fn resume_unasked(state: Weak<AppState>, transfer: ConsumerTransfer) {
    let pid = transfer.consumer_pid.as_str();
    let waiting = transfer.state == TransferState::Requested
        && matches!(
            transfer.progress(),
            Some(FlowProgress::Starting | FlowProgress::Accepted)
        );
    if waiting
        && let Some(planes) = state.upgrade().map(|s| s.data_planes.clone())
        && let Ok(plane) = plane_of(&state, &transfer).await
        && matches!(planes.status(&plane, pid).await, Ok(s) if s.state == DataFlowState::Preparing)
    {
        close_unasked(&state, pid).await;
        return;
    }
    if !transfer.state.is_terminal() {
        fail::<ConsumerTransfer>(&state, pid, INTERRUPTED.to_string()).await;
    }
    close_unasked(&state, pid).await;
}
