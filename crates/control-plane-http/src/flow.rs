//! Runs the data flow behind a transfer: the control plane's side of
//! [Data Plane Signaling](https://eclipse-dataplane-signaling.github.io/dataplane-signaling/HEAD/),
//! provider role. [`crate::consumer`] drives the consumer's flows, with
//! this module's client and its [`close`].
//!
//! A `DataAddress` gives access to data, so the rule throughout is that a
//! flow never outlives its transfer: whatever ends a transfer, [`close`]
//! repeats the signal until the data plane has taken it, and [`resume`]
//! picks up what a stopped process still owed. How far each flow is, is
//! stored with the transfer ([`FlowProgress`]). The address itself is not:
//! it usually holds a token.
//!
//! Background tasks hold only a [`Weak`] handle on the app, as in
//! [`crate::negotiation`].

use std::sync::{Arc, Weak};
use std::time::Duration;

use control_plane_core::common::{Agreement, DataAddress};
use control_plane_core::dsp_context;
use control_plane_core::signaling::{
    DataFlowPrepareMessage, DataFlowReasonMessage, DataFlowResumeMessage, DataFlowStartMessage,
    DataFlowStartedNotificationMessage, DataFlowState, DataFlowStatusMessage,
};
use control_plane_core::transfer::{
    FlowProgress, TransferCompletionMessage, TransferProcess, TransferStartMessage, TransferState,
    TransferTerminationMessage,
};
use control_plane_graph::{ControlPlaneGraph, DataPlane, GraphError};
use reqwest::{Method, StatusCode};

use crate::callback::{CallbackError, Callbacks, TIMEOUT, segment};
use crate::state::AppState;

/// How long to wait before sending the consumer a message again. The first
/// can reach it before it has processed the ACK of its own request.
const CONSUMER_RETRY_DELAYS: [Duration; 3] = [
    Duration::from_millis(200),
    Duration::from_millis(400),
    Duration::from_millis(800),
];

/// The longest wait between two attempts to end a flow.
const MAX_CLOSE_DELAY: Duration = Duration::from_secs(60);

#[derive(Debug, thiserror::Error)]
pub enum SignalError {
    #[error("data plane request failed: {0}")]
    Request(#[from] reqwest::Error),
    #[error("data plane answered {0}")]
    Status(StatusCode),
    #[error("data plane reported the flow {0:?}")]
    State(DataFlowState),
    #[error("data plane answered for another flow, '{0}'")]
    OtherFlow(String),
    #[error("data plane '{0}' is not registered")]
    Unregistered(String),
    #[error("{0}")]
    Store(String),
}

/// The client for data planes' signaling endpoints.
#[derive(Clone)]
pub struct DataPlanes {
    client: reqwest::Client,
}

impl Default for DataPlanes {
    fn default() -> Self {
        let client = reqwest::Client::builder()
            .timeout(TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("a client with only a timeout and no redirects always builds");
        Self { client }
    }
}

impl DataPlanes {
    async fn send(
        &self,
        method: Method,
        plane: &DataPlane,
        path: &str,
        body: Option<&impl serde::Serialize>,
    ) -> Result<reqwest::Response, SignalError> {
        let mut request = self
            .client
            .request(method, format!("{}/dataflows/{path}", plane.endpoint));
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request.send().await?;
        if response.status().is_success() {
            Ok(response)
        } else {
            Err(SignalError::Status(response.status()))
        }
    }

    async fn status_of(
        response: reqwest::Response,
        flow: &str,
    ) -> Result<DataFlowStatusMessage, SignalError> {
        let status: DataFlowStatusMessage = response.json().await?;
        match status.data_flow_id {
            Some(other) if other != flow => Err(SignalError::OtherFlow(other)),
            _ => Ok(status),
        }
    }

    async fn start(
        &self,
        plane: &DataPlane,
        message: &DataFlowStartMessage,
    ) -> Result<DataFlowStatusMessage, SignalError> {
        let response = self
            .send(Method::POST, plane, "start", Some(message))
            .await?;
        Self::status_of(response, &message.data_flow_id).await
    }

    pub(crate) async fn prepare(
        &self,
        plane: &DataPlane,
        message: &DataFlowPrepareMessage,
    ) -> Result<DataFlowStatusMessage, SignalError> {
        let response = self
            .send(Method::POST, plane, "prepare", Some(message))
            .await?;
        Self::status_of(response, &message.data_flow_id).await
    }

    /// Tells a consumer's data plane that the provider has started.
    pub(crate) async fn started(
        &self,
        plane: &DataPlane,
        flow: &str,
        data_address: Option<DataAddress>,
    ) -> Result<(), SignalError> {
        let path = format!("{}/started", segment(flow));
        let body = DataFlowStartedNotificationMessage {
            message_id: message_id(),
            data_address,
        };
        self.send(Method::POST, plane, &path, Some(&body)).await?;
        Ok(())
    }

    pub(crate) async fn status(
        &self,
        plane: &DataPlane,
        flow: &str,
    ) -> Result<DataFlowStatusMessage, SignalError> {
        let path = format!("{}/status", segment(flow));
        let response = self.send(Method::GET, plane, &path, None::<&()>).await?;
        Self::status_of(response, flow).await
    }

    pub(crate) async fn suspend(&self, plane: &DataPlane, flow: &str) -> Result<(), SignalError> {
        let path = format!("{}/suspend", segment(flow));
        let body = reason("the transfer is suspended");
        self.send(Method::POST, plane, &path, Some(&body)).await?;
        Ok(())
    }

    pub(crate) async fn resume(
        &self,
        plane: &DataPlane,
        flow: &str,
        data_address: Option<DataAddress>,
    ) -> Result<DataFlowStatusMessage, SignalError> {
        let path = format!("{}/resume", segment(flow));
        let body = DataFlowResumeMessage {
            message_id: message_id(),
            data_address,
        };
        let response = self.send(Method::POST, plane, &path, Some(&body)).await?;
        let status = Self::status_of(response, flow).await?;
        match status.state {
            DataFlowState::Started => Ok(status),
            other => Err(SignalError::State(other)),
        }
    }

    /// Ends the flow. A completion the data plane refuses (it only takes
    /// one for a started flow) becomes a termination, and a flow it does
    /// not know has ended.
    async fn end(&self, plane: &DataPlane, flow: &str, completed: bool) -> Result<(), SignalError> {
        if completed {
            let path = format!("{}/completed", segment(flow));
            match self.send(Method::POST, plane, &path, None::<&()>).await {
                Ok(_) | Err(SignalError::Status(StatusCode::NOT_FOUND)) => return Ok(()),
                Err(SignalError::Status(status)) => {
                    tracing::info!(%flow, %status, "the data plane refused to complete the flow; terminating it");
                }
                Err(error) => return Err(error),
            }
        }
        let path = format!("{}/terminate", segment(flow));
        let body = reason("the transfer has ended");
        match self.send(Method::POST, plane, &path, Some(&body)).await {
            Ok(_) | Err(SignalError::Status(StatusCode::NOT_FOUND)) => Ok(()),
            Err(error) => Err(error),
        }
    }
}

fn message_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

fn reason(reason: &str) -> DataFlowReasonMessage {
    DataFlowReasonMessage {
        message_id: message_id(),
        reason: Some(reason.to_string()),
    }
}

/// The transfer `pid` with the data plane that runs its flow.
async fn load(
    state: &Weak<AppState>,
    pid: &str,
) -> Option<Result<(TransferProcess, DataPlane), SignalError>> {
    let id = pid.to_string();
    AppState::with_graph_of(state, move |g| {
        let store = |e: control_plane_graph::GraphError| SignalError::Store(e.to_string());
        let transfer = g
            .transfer(&id)
            .map_err(store)?
            .ok_or_else(|| SignalError::Store("the transfer is gone".to_string()))?;
        let plane_id = transfer
            .data_flow
            .as_ref()
            .map(|f| f.data_plane_id.clone())
            .ok_or_else(|| SignalError::Store("the transfer has no data flow".to_string()))?;
        let plane = g
            .data_plane(&plane_id)
            .map_err(store)?
            .ok_or(SignalError::Unregistered(plane_id))?;
        Ok((transfer, plane))
    })
    .await
}

/// Applies `f` to the transfer `pid` and stores it if `f` returns `true`.
/// Returns the transfer then, `None` otherwise (also once the app is gone;
/// a store error is logged).
async fn update(
    state: &Weak<AppState>,
    pid: &str,
    f: impl FnOnce(&mut TransferProcess) -> bool + Send + 'static,
) -> Option<TransferProcess> {
    let id = pid.to_string();
    let updated = AppState::with_graph_of(state, move |g| {
        g.update_transfer(&id, |t| if f(t) { Ok(t.clone()) } else { Err(()) })
    })
    .await?;
    match updated {
        Ok(Some(Ok(transfer))) => Some(transfer),
        Ok(_) => None,
        Err(error) => {
            tracing::error!(provider_pid = %pid, %error, "transfer store error");
            None
        }
    }
}

fn data_planes(state: &Weak<AppState>) -> Option<DataPlanes> {
    state.upgrade().map(|s| s.data_planes.clone())
}

/// Signals the data plane to start the flow of the `REQUESTED` transfer
/// `pid`, just stored as `STARTING`. A synchronous start is passed on to
/// the consumer; an asynchronous one waits for the data plane's `started`
/// callback; a failed one terminates the transfer.
pub async fn begin(
    state: Weak<AppState>,
    pid: String,
    agreement: Agreement,
    data_address: Option<DataAddress>,
) {
    let Some(client) = data_planes(&state) else {
        return;
    };
    let Some(loaded) = load(&state, &pid).await else {
        return;
    };
    let context = state
        .upgrade()
        .and_then(|s| {
            s.config
                .signaling
                .as_ref()
                .map(|c| c.dataspace_context.clone())
        })
        .unwrap_or_default();
    let started = match loaded {
        Ok((transfer, plane)) => {
            let mut claims = serde_json::Map::new();
            if let Some(did) = &transfer.participant_id {
                claims.insert("sub".to_string(), did.clone().into());
            }
            let message = DataFlowStartMessage {
                message_id: message_id(),
                participant_id: agreement.assigner,
                counter_party_id: agreement.assignee,
                dataspace_context: context,
                data_flow_id: pid.clone(),
                agreement_id: agreement.id,
                dataset_id: agreement.target,
                profile: transfer.format,
                claims,
                data_address,
            };
            client.start(&plane, &message).await
        }
        Err(error) => Err(error),
    };
    match started {
        Ok(status) if status.state == DataFlowState::Started => {
            started_flow(&state, &pid, status.data_address).await;
        }
        Ok(status) if status.state == DataFlowState::Starting => {
            // Its `started` callback may already have come.
            update(&state, &pid, |t| {
                let waiting = t.progress() == Some(FlowProgress::Starting);
                t.set_progress(FlowProgress::Accepted);
                waiting
            })
            .await;
            close_if_ended(&state, &pid).await;
        }
        Ok(status) => abort(&state, &pid, SignalError::State(status.state).to_string()).await,
        Err(error) => abort(&state, &pid, error.to_string()).await,
    }
}

/// The data plane has started the flow of `pid`: the transfer is `STARTED`
/// and the consumer gets the address. If the transfer has ended meanwhile,
/// so must the flow.
pub async fn started_flow(state: &Weak<AppState>, pid: &str, address: Option<DataAddress>) {
    let started = update(state, pid, |t| {
        t.set_progress(FlowProgress::Accepted);
        t.state == TransferState::Requested && t.transition(TransferState::Started).is_ok()
    })
    .await;
    match started {
        Some(transfer) => send_start(state, transfer, address).await,
        None => {
            // Leave `STARTING`, so that the flow gets closed.
            update(state, pid, |t| {
                let starting = t.progress() == Some(FlowProgress::Starting);
                t.set_progress(FlowProgress::Accepted);
                starting
            })
            .await;
            close_if_ended(state, pid).await;
        }
    }
}

/// Sends the consumer its `TransferStartMessage`, and terminates the
/// transfer if it can't be delivered.
pub async fn send_start(
    state: &Weak<AppState>,
    transfer: TransferProcess,
    data_address: Option<DataAddress>,
) {
    let pid = transfer.provider_pid.clone();
    let message = TransferStartMessage {
        context: dsp_context(),
        type_: "TransferStartMessage".to_string(),
        provider_pid: pid.clone(),
        consumer_pid: transfer.consumer_pid.clone(),
        data_address,
    };
    match tell_consumer(state, &transfer, "start", &message).await {
        None => {}
        Some(Ok(())) => {
            update(state, &pid, |t| {
                let accepted = t.progress() == Some(FlowProgress::Accepted);
                t.set_progress(FlowProgress::Open);
                accepted
            })
            .await;
        }
        Some(Err(error)) => {
            abort(
                state,
                &pid,
                format!("the start could not be delivered: {error}"),
            )
            .await;
        }
    }
}

/// Sends `message` to `…/transfers/:consumerPid/{last}`, again after each
/// of [`CONSUMER_RETRY_DELAYS`] while the transfer is still in the state it
/// was in. `None` once it isn't, or the app is gone.
async fn tell_consumer(
    state: &Weak<AppState>,
    transfer: &TransferProcess,
    last: &str,
    message: &impl serde::Serialize,
) -> Option<Result<(), CallbackError>> {
    let callbacks: Callbacks = state.upgrade()?.callbacks.clone();
    let mut delays = CONSUMER_RETRY_DELAYS.iter();
    loop {
        let sent = callbacks.send_transfer(transfer, last, message).await;
        let retryable = !matches!(sent, Ok(()) | Err(CallbackError::Unusable(_)));
        match delays.next() {
            Some(delay) if retryable => {
                tokio::time::sleep(*delay).await;
                let id = transfer.provider_pid.clone();
                let now = AppState::with_graph_of(state, move |g| g.transfer(&id)).await?;
                if !matches!(now, Ok(Some(t)) if t.state == transfer.state) {
                    return None;
                }
            }
            _ => return Some(sent),
        }
    }
}

/// Terminates the transfer `pid` from this side: stores it, ends the flow
/// and tells the consumer.
async fn abort(state: &Weak<AppState>, pid: &str, why: String) {
    tracing::warn!(provider_pid = %pid, %why, "terminating the transfer");
    let terminated = update(state, pid, |t| {
        t.set_progress(FlowProgress::Accepted);
        t.transition(TransferState::Terminated).is_ok()
    })
    .await;
    let Some(transfer) = terminated else {
        // It had ended already, perhaps while the flow was starting.
        update(state, pid, |t| {
            let starting = t.progress() == Some(FlowProgress::Starting);
            t.set_progress(FlowProgress::Accepted);
            starting
        })
        .await;
        close_if_ended(state, pid).await;
        return;
    };
    tokio::spawn(close(state.clone(), Side::Provider, pid.to_string()));
    let message = TransferTerminationMessage {
        context: dsp_context(),
        type_: "TransferTerminationMessage".to_string(),
        provider_pid: transfer.provider_pid.clone(),
        consumer_pid: transfer.consumer_pid.clone(),
        code: Some("data-flow-failed".to_string()),
        // `why` may name internal hosts; it is in the log only.
        reason: vec!["the provider could not run the data flow".to_string()],
    };
    if let Some(Err(error)) = tell_consumer(state, &transfer, "termination", &message).await {
        tracing::warn!(provider_pid = %pid, %error, "could not send the termination");
    }
}

/// The data plane has completed the flow of `transfer`, now `COMPLETED`:
/// tells the consumer.
pub async fn send_completion(state: Weak<AppState>, transfer: TransferProcess) {
    let message = TransferCompletionMessage {
        context: dsp_context(),
        type_: "TransferCompletionMessage".to_string(),
        provider_pid: transfer.provider_pid.clone(),
        consumer_pid: transfer.consumer_pid.clone(),
    };
    if let Some(Err(error)) = tell_consumer(&state, &transfer, "completion", &message).await {
        tracing::warn!(provider_pid = %transfer.provider_pid, %error, "could not send the completion");
    }
}

/// Which role this connector plays in a transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The transfer is known by its `providerPid`.
    Provider,
    /// By its `consumerPid`.
    Consumer,
}

/// Whether the flow of a transfer in `state` must be ended now. While its
/// first signal is in flight there may be nothing to end yet: whoever sent
/// it ([`begin`], [`crate::consumer::begin_transfer`]) does it afterwards.
pub fn must_close(state: TransferState, progress: Option<FlowProgress>) -> bool {
    state.is_terminal() && matches!(progress, Some(FlowProgress::Accepted | FlowProgress::Open))
}

async fn close_if_ended(state: &Weak<AppState>, pid: &str) {
    if let Some(Ok((transfer, _))) = load(state, pid).await
        && must_close(transfer.state, transfer.progress())
    {
        tokio::spawn(close(state.clone(), Side::Provider, pid.to_string()));
    }
}

/// The data plane whose flow for the transfer `pid` is to be ended, and
/// whether the transfer is `COMPLETED`; `None` if there is nothing to end.
fn to_close(
    graph: &ControlPlaneGraph,
    side: Side,
    pid: &str,
) -> Result<Option<(DataPlane, bool)>, SignalError> {
    let store = |e: GraphError| SignalError::Store(e.to_string());
    let found = match side {
        Side::Provider => graph
            .transfer(pid)
            .map_err(store)?
            .map(|t| (t.state, t.data_flow)),
        Side::Consumer => graph
            .consumer_transfer(pid)
            .map_err(store)?
            .map(|t| (t.state, t.data_flow)),
    };
    let Some((state, Some(flow))) = found else {
        return Ok(None);
    };
    if !must_close(state, Some(flow.progress)) {
        return Ok(None);
    }
    let plane = graph
        .data_plane(&flow.data_plane_id)
        .map_err(store)?
        .ok_or(SignalError::Unregistered(flow.data_plane_id))?;
    Ok(Some((plane, state == TransferState::Completed)))
}

/// Records that the data plane has ended the flow of `pid`.
async fn closed(state: &Weak<AppState>, side: Side, pid: &str) {
    let id = pid.to_string();
    let stored = AppState::with_graph_of(state, move |g| match side {
        Side::Provider => g
            .update_transfer(&id, |t| {
                t.set_progress(FlowProgress::Closed);
                Ok::<_, ()>(())
            })
            .map(|_| ()),
        Side::Consumer => g
            .update_consumer_transfer(&id, |t| {
                t.set_progress(FlowProgress::Closed);
                Ok::<_, ()>(())
            })
            .map(|_| ()),
    })
    .await;
    if let Some(Err(error)) = stored {
        tracing::error!(%pid, %error, "transfer store error");
    }
}

/// Ends the flow of the ended transfer `pid`, however many attempts it
/// takes: until then, the consumer's access is still open.
pub async fn close(state: Weak<AppState>, side: Side, pid: String) {
    let mut delay = Duration::from_millis(200);
    loop {
        let Some(client) = data_planes(&state) else {
            return;
        };
        let id = pid.clone();
        let ended = match AppState::with_graph_of(&state, move |g| to_close(g, side, &id)).await {
            None | Some(Ok(None)) => return,
            Some(Ok(Some((plane, completed)))) => client.end(&plane, &pid, completed).await,
            Some(Err(error)) => Err(error),
        };
        match ended {
            Ok(()) => return closed(&state, side, &pid).await,
            Err(error) => {
                tracing::warn!(%pid, ?side, %error, retry_in = ?delay, "could not end the data flow: its access may still be open");
            }
        }
        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(MAX_CLOSE_DELAY);
    }
}

/// Suspends the flow of the transfer `pid`.
pub async fn suspend(state: &Arc<AppState>, pid: &str) -> Result<(), SignalError> {
    let (_, plane) = loaded(state, pid).await?;
    state.data_planes.suspend(&plane, pid).await
}

/// Resumes the flow of the transfer `pid`; returns its new address, if the
/// data plane gives one.
pub async fn resume_flow(
    state: &Arc<AppState>,
    pid: &str,
    data_address: Option<DataAddress>,
) -> Result<Option<DataAddress>, SignalError> {
    let (_, plane) = loaded(state, pid).await?;
    let status = state.data_planes.resume(&plane, pid, data_address).await?;
    Ok(status.data_address)
}

async fn loaded(
    state: &Arc<AppState>,
    pid: &str,
) -> Result<(TransferProcess, DataPlane), SignalError> {
    load(&Arc::downgrade(state), pid)
        .await
        .unwrap_or_else(|| Err(SignalError::Store("shutting down".to_string())))
}

/// Picks up, at startup, the flows a stopped process left: ends those whose
/// transfer has ended, and terminates the transfers whose consumer never
/// got its address, except where the data plane is still starting the flow
/// and will call back.
pub async fn resume(state: &Arc<AppState>) {
    let transfers = match state.with_graph(|g| g.transfers()).await {
        Ok(transfers) => transfers,
        Err(error) => {
            tracing::error!(%error, "could not list transfers to resume");
            return;
        }
    };
    let unfinished: Vec<_> = transfers
        .into_iter()
        .map(|r| r.value)
        .filter(|t| match t.progress() {
            None | Some(FlowProgress::Closed) => false,
            Some(FlowProgress::Open) => t.state.is_terminal(),
            Some(FlowProgress::Starting | FlowProgress::Accepted) => true,
        })
        .collect();
    if state.config.signaling.is_none() {
        if !unfinished.is_empty() {
            tracing::warn!(
                flows = unfinished.len(),
                "signaling is off, but data flows of a previous run were never ended"
            );
        }
        return;
    }
    for transfer in unfinished {
        tokio::spawn(resume_one(Arc::downgrade(state), transfer.provider_pid));
    }
}

async fn resume_one(state: Weak<AppState>, pid: String) {
    let Some(client) = data_planes(&state) else {
        return;
    };
    if let Some(Ok((transfer, plane))) = load(&state, &pid).await
        && transfer.state == TransferState::Requested
        && matches!(client.status(&plane, &pid).await, Ok(s) if s.state == DataFlowState::Starting)
    {
        update(&state, &pid, |t| {
            t.set_progress(FlowProgress::Accepted);
            true
        })
        .await;
        return;
    }
    abort(&state, &pid, "interrupted by a restart".to_string()).await;
}
