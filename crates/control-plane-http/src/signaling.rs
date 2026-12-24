//! The control plane endpoints of
//! [Data Plane Signaling](https://eclipse-dataplane-signaling.github.io/dataplane-signaling/HEAD/):
//! data planes register here and report on their flows. Served under
//! [`BASE_PATH`] on a listener of its own, never on the DSP port, and only
//! to callers with the configured token: a registration decides where data
//! flows go. The flows themselves are run by [`crate::flow`].

use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Path, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router, middleware};
use control_plane_core::consumer::ConsumerTransfer;
use control_plane_core::dsp_context;
use control_plane_core::signaling::{
    DataFlowState, DataFlowStatusMessage, DataPlaneRegistrationMessage,
};
use control_plane_core::transfer::{FlowProgress, TransferProcess, TransferState};
use control_plane_graph::{DataPlane, Deletion, GraphError};
use serde_json::json;

use crate::MAX_BODY_BYTES;
use crate::consumer::{self, Refusal};
use crate::flow;
use crate::state::AppState;

/// Where the signaling API is mounted.
pub const BASE_PATH: &str = "/signaling/v1";

pub fn router(state: Arc<AppState>) -> Router {
    let routes = Router::new()
        .route("/dataplanes", put(register))
        .route("/dataplanes/{id}", delete(unregister))
        .route("/transfers/{id}/dataflow/started", post(started))
        .route("/transfers/{id}/dataflow/completed", post(completed))
        .route("/transfers/{id}/dataflow/errored", post(errored))
        .route("/transfers/{id}/dataflow/prepared", post(prepared))
        .route("/transfers/{id}/agreement", get(agreement))
        .route_layer(middleware::from_fn_with_state(state.clone(), authorize));
    Router::new()
        .nest(BASE_PATH, routes)
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(state)
}

async fn authorize(State(state): State<Arc<AppState>>, request: Request, next: Next) -> Response {
    let expected = state.config.signaling.as_ref().map(|c| c.token.as_str());
    if has_token(&request, expected) {
        next.run(request).await
    } else {
        token_needed()
    }
}

/// Whether `request` carries the bearer token `expected` (never when there
/// is none).
pub(crate) fn has_token(request: &Request, expected: Option<&str>) -> bool {
    let given = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    matches!((given, expected), (Some(given), Some(expected)) if same(given.as_bytes(), expected.as_bytes()))
}

pub(crate) fn token_needed() -> Response {
    let mut response = error(StatusCode::UNAUTHORIZED, "a valid bearer token is needed");
    response
        .headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    response
}

/// Compares without stopping at the first difference.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub(crate) fn error(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(json!({"error": message.into()}))).into_response()
}

fn store_error(e: &GraphError) -> Response {
    tracing::error!(error = %e, "signaling store error");
    error(StatusCode::INTERNAL_SERVER_ERROR, "store error")
}

fn no_transfer(id: &str) -> Response {
    error(StatusCode::NOT_FOUND, format!("no data flow '{id}'"))
}

/// The data plane a registration describes, or why it can't be used.
fn data_plane(
    message: DataPlaneRegistrationMessage,
    insecure_http: bool,
) -> Result<DataPlane, String> {
    if message.dataplane_id.is_empty() {
        return Err("dataplaneId is empty".to_string());
    }
    if message.profiles.is_empty() || message.profiles.iter().any(String::is_empty) {
        return Err("profiles must name at least one transfer profile".to_string());
    }
    if message.authorization.is_some() {
        return Err("no authorization profile is supported".to_string());
    }
    let url = reqwest::Url::parse(&message.endpoint)
        .map_err(|e| format!("endpoint is not a URL: {e}"))?;
    match url.scheme() {
        "https" => {}
        "http" if insecure_http => {}
        _ => return Err("endpoint must be an https URL".to_string()),
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("endpoint must not have a query or fragment".to_string());
    }
    Ok(DataPlane {
        id: message.dataplane_id,
        endpoint: message.endpoint.trim_end_matches('/').to_string(),
        profiles: message.profiles,
    })
}

/// `PUT /dataplanes`: registers a data plane or replaces its registration.
async fn register(
    State(state): State<Arc<AppState>>,
    Json(message): Json<DataPlaneRegistrationMessage>,
) -> Response {
    let insecure_http = state
        .config
        .signaling
        .as_ref()
        .is_some_and(|c| c.insecure_http);
    let plane = match data_plane(message, insecure_http) {
        Ok(plane) => plane,
        Err(reason) => return error(StatusCode::BAD_REQUEST, reason),
    };
    tracing::info!(id = %plane.id, endpoint = %plane.endpoint, profiles = ?plane.profiles, "data plane registered");
    match state.with_graph(move |g| g.put_data_plane(&plane)).await {
        Ok(()) => StatusCode::OK.into_response(),
        Err(e) => store_error(&e),
    }
}

/// `DELETE /dataplanes/:id`: refused while the data plane still runs a
/// flow, which nothing could end afterwards.
async fn unregister(State(state): State<Arc<AppState>>, Path(id): Path<String>) -> Response {
    match state.with_graph(move |g| g.delete_data_plane(&id)).await {
        Ok(Deletion::Deleted) => StatusCode::NO_CONTENT.into_response(),
        Ok(Deletion::NotFound) => error(StatusCode::NOT_FOUND, "no such data plane"),
        Ok(Deletion::InUse) => error(StatusCode::CONFLICT, "the data plane still runs data flows"),
        Err(e) => store_error(&e),
    }
}

/// The transfer a data flow is behind, by the role this connector has in it.
enum Flow {
    Provider(TransferProcess),
    Consumer(ConsumerTransfer),
}

/// The transfer a callback is about, once its body matches its path.
async fn transfer_of(
    state: &AppState,
    id: &str,
    body: &DataFlowStatusMessage,
    expected: Option<DataFlowState>,
) -> Result<Flow, Box<Response>> {
    if body.data_flow_id.as_deref() != Some(id) {
        return Err(Box::new(error(
            StatusCode::BAD_REQUEST,
            "dataFlowId is not the one in the path",
        )));
    }
    if expected.is_some_and(|s| s != body.state) {
        return Err(Box::new(error(
            StatusCode::BAD_REQUEST,
            "state is not the one this endpoint reports",
        )));
    }
    flow_of(state, id).await
}

/// The transfer whose data flow is `id`.
async fn flow_of(state: &AppState, id: &str) -> Result<Flow, Box<Response>> {
    let pid = id.to_string();
    let found = state
        .with_graph(move |g| -> Result<Option<Flow>, GraphError> {
            if let Some(t) = g.transfer(&pid)? {
                return Ok(t.data_flow.is_some().then_some(Flow::Provider(t)));
            }
            let transfer = g.consumer_transfer(&pid)?;
            Ok(transfer
                .filter(|t| t.data_flow.is_some())
                .map(Flow::Consumer))
        })
        .await;
    match found {
        Ok(Some(flow)) => Ok(flow),
        Ok(None) => Err(Box::new(no_transfer(id))),
        Err(e) => Err(Box::new(store_error(&e))),
    }
}

/// The answer to a consumer's data plane.
fn consumer_answer(id: &str, result: Result<(), Refusal>) -> Response {
    match result {
        Ok(()) => StatusCode::OK.into_response(),
        Err(Refusal::NotFound) => no_transfer(id),
        Err(Refusal::State(why) | Refusal::Invalid(why)) => error(StatusCode::BAD_REQUEST, why),
        Err(_) => error(StatusCode::INTERNAL_SERVER_ERROR, "store error"),
    }
}

/// `POST /transfers/:id/dataflow/started`: an asynchronous start is done.
async fn started(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(body): Json<DataFlowStatusMessage>,
) -> Response {
    let transfer = match transfer_of(&state, &id, &body, Some(DataFlowState::Started)).await {
        Ok(Flow::Provider(transfer)) => transfer,
        Ok(Flow::Consumer(_)) => {
            return error(
                StatusCode::BAD_REQUEST,
                "the provider starts a consumer's data flow",
            );
        }
        Err(response) => return *response,
    };
    match transfer.state {
        TransferState::Requested => {
            let state = Arc::downgrade(&state);
            tokio::spawn(async move { flow::started_flow(&state, &id, body.data_address).await });
            StatusCode::OK.into_response()
        }
        TransferState::Started => StatusCode::OK.into_response(),
        other => error(
            StatusCode::BAD_REQUEST,
            format!("the transfer is {other:?}"),
        ),
    }
}

/// `POST /transfers/:id/dataflow/completed`: the data plane has sent all
/// the data (a push transfer).
async fn completed(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(body): Json<DataFlowStatusMessage>,
) -> Response {
    match transfer_of(&state, &id, &body, Some(DataFlowState::Completed)).await {
        Ok(Flow::Provider(_)) => {}
        Ok(Flow::Consumer(_)) => {
            let done = consumer::completed_flow(&Arc::downgrade(&state), &id).await;
            return consumer_answer(&id, done);
        }
        Err(response) => return *response,
    }
    let pid = id.clone();
    let updated = state
        .with_graph(move |g| {
            g.update_transfer(&pid, |t| {
                let from = t.state;
                t.transition(TransferState::Completed).map_err(|_| from)?;
                t.set_progress(FlowProgress::Closed);
                Ok(t.clone())
            })
        })
        .await;
    match updated {
        Ok(Some(Ok(transfer))) => {
            tokio::spawn(flow::send_completion(Arc::downgrade(&state), transfer));
            StatusCode::OK.into_response()
        }
        Ok(Some(Err(TransferState::Completed))) => StatusCode::OK.into_response(),
        Ok(Some(Err(from))) => error(StatusCode::BAD_REQUEST, format!("the transfer is {from:?}")),
        Ok(None) => no_transfer(&id),
        Err(e) => store_error(&e),
    }
}

/// `POST /transfers/:id/dataflow/errored`: logged for the operator. The
/// specification forbids both a state change and telling the other side.
async fn errored(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(body): Json<DataFlowStatusMessage>,
) -> Response {
    match transfer_of(&state, &id, &body, None).await {
        Ok(_) => {
            tracing::error!(data_flow = %id, error = ?body.error, "the data plane reports an unrecoverable error");
            StatusCode::OK.into_response()
        }
        Err(response) => *response,
    }
}

/// `POST /transfers/:id/dataflow/prepared`: a consumer's data plane is
/// ready, so the provider can be asked for the data.
async fn prepared(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(body): Json<DataFlowStatusMessage>,
) -> Response {
    match transfer_of(&state, &id, &body, Some(DataFlowState::Prepared)).await {
        Ok(Flow::Provider(_)) => error(
            StatusCode::BAD_REQUEST,
            "a provider's data flow is not prepared",
        ),
        Ok(Flow::Consumer(_)) => {
            let weak = Arc::downgrade(&state);
            let asked = consumer::prepared_flow(&weak, &id, body.data_address).await;
            consumer_answer(&id, asked)
        }
        Err(response) => *response,
    }
}

/// `GET /transfers/:id/agreement`.
async fn agreement(State(state): State<Arc<AppState>>, Path(id): Path<String>) -> Response {
    let flow = match flow_of(&state, &id).await {
        Ok(flow) => flow,
        Err(response) => return *response,
    };
    let found = state
        .with_graph(move |g| match flow {
            Flow::Provider(t) => g.agreement(&t.agreement_id),
            Flow::Consumer(t) => {
                let granted = g.obtained_agreement(&t.agreement_id, Some(&t.provider_id))?;
                Ok(granted.into_iter().find_map(|n| n.agreement))
            }
        })
        .await;
    match found {
        Ok(Some(agreement)) => {
            let mut body = json!(agreement);
            body["@context"] = json!(dsp_context());
            Json(body).into_response()
        }
        Ok(None) => no_transfer(&id),
        Err(e) => store_error(&e),
    }
}
