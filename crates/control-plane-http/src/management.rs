//! The API this participant's own systems use the connector through, as a
//! Consumer: read a Provider's catalog, negotiate, transfer
//! ([`crate::consumer`] does the work). Served under [`BASE_PATH`] on a
//! listener of its own, never on the DSP port, and only to callers with the
//! configured token: they decide what this participant agrees to, and can
//! read the tokens that give access to other participants' data.

use std::future::Future;
use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Path, Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router, middleware};
use control_plane_core::common::{Agreement, Offer};
use control_plane_core::consumer::{ConsumerNegotiation, ConsumerTransfer};
use control_plane_core::dsp_context;
use control_plane_core::transfer::{DataFlow, FlowProgress, TransferState};
use control_plane_graph::GraphError;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::MAX_BODY_BYTES;
use crate::callback::check_base;
use crate::consumer::{self, Refusal};
use crate::negotiation::{invalid_offer, unrepresentable};
use crate::signaling::{error, has_token, token_needed};
use crate::state::AppState;

/// Where the management API is mounted.
pub const BASE_PATH: &str = "/management/v1";

/// The largest catalog passed on.
const MAX_CATALOG_BYTES: usize = 8 * 1024 * 1024;

pub fn router(state: Arc<AppState>) -> Router {
    let negotiation = post(negotiation_command);
    let transfer = post(transfer_command);
    let routes = Router::new()
        .route("/catalog", post(catalog))
        .route("/negotiations", get(negotiations).post(negotiate))
        .route("/negotiations/{id}", get(one_negotiation))
        .route("/negotiations/{id}/request", post(counter))
        .route("/negotiations/{id}/{command}", negotiation)
        .route("/transfers", get(transfers).post(request_transfer))
        .route("/transfers/{id}", get(one_transfer))
        .route("/transfers/{id}/data-address", get(data_address))
        .route("/transfers/{id}/{command}", transfer);
    #[cfg(feature = "catalog-access-policy")]
    let routes = routes.merge(access_policies::routes());
    #[cfg(feature = "optional-credentials")]
    let routes = routes.merge(optional_credentials::routes());
    Router::new()
        .nest(BASE_PATH, routes)
        .fallback(|| async { error(StatusCode::NOT_FOUND, "no such resource") })
        .layer(middleware::from_fn_with_state(state.clone(), authorize))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(state)
}

async fn authorize(State(state): State<Arc<AppState>>, request: Request, next: Next) -> Response {
    let expected = state.config.management.as_ref().map(|c| c.token.as_str());
    if has_token(&request, expected) {
        next.run(request).await
    } else {
        token_needed()
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        match self {
            Self::NotFound => error(StatusCode::NOT_FOUND, "no such process"),
            Self::Forbidden => error(StatusCode::FORBIDDEN, "not allowed"),
            Self::Invalid(why) => error(StatusCode::BAD_REQUEST, why),
            Self::State(why) => error(StatusCode::CONFLICT, why),
            Self::Provider(why) => error(StatusCode::BAD_GATEWAY, why),
            Self::Store => error(StatusCode::INTERNAL_SERVER_ERROR, "store error"),
        }
    }
}

impl From<GraphError> for Refusal {
    fn from(error: GraphError) -> Self {
        tracing::error!(%error, "management store error");
        Self::Store
    }
}

type Reply<T = Json<Value>> = Result<T, Refusal>;

fn negotiation_view(n: &ConsumerNegotiation) -> Value {
    json!({
        "id": n.consumer_pid,
        "providerPid": n.provider_pid,
        "providerId": n.provider_id,
        "providerAddress": n.provider_address,
        "state": n.state,
        "autoVerify": n.auto_verify,
        "offer": n.offer,
        "counterOffer": n.counter_offer,
        "agreement": n.agreement,
        "error": n.error,
    })
}

fn transfer_view(t: &ConsumerTransfer) -> Value {
    json!({
        "id": t.consumer_pid,
        "providerPid": t.provider_pid,
        "providerId": t.provider_id,
        "providerAddress": t.provider_address,
        "agreementId": t.agreement_id,
        "format": t.format,
        "state": t.state,
        "dataPlane": t.data_flow.as_ref().map(|f| &f.data_plane_id),
        "error": t.error,
    })
}

/// Runs `work` to its end even if the caller hangs up: a command changes
/// the store before and after it talks to the Provider.
async fn finish<T: Send + 'static>(
    work: impl Future<Output = Result<T, Refusal>> + Send + 'static,
) -> Result<T, Refusal> {
    tokio::spawn(work).await.unwrap_or(Err(Refusal::Store))
}

/// A Provider to talk to.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Provider {
    /// Its participant id: its DID with DCP on.
    provider_id: String,
    /// Its DSP base URL, version path included.
    provider_address: String,
}

impl Provider {
    /// The id and the address, without a trailing slash.
    fn checked(self) -> Reply<(String, String)> {
        if self.provider_id.is_empty() {
            return Err(Refusal::Invalid("providerId is empty".to_string()));
        }
        check_base("providerAddress", &self.provider_address).map_err(Refusal::Invalid)?;
        let address = self.provider_address.trim_end_matches('/').to_string();
        Ok((self.provider_id, address))
    }
}

/// `POST /catalog`: the Provider's catalog, as it sends it.
async fn catalog(
    State(state): State<Arc<AppState>>,
    Json(provider): Json<Provider>,
) -> Reply<Json<Value>> {
    let (id, address) = provider.checked()?;
    let body = json!({"@context": dsp_context(), "@type": "CatalogRequestMessage"});
    let url = format!("{address}/catalog/request");
    state
        .callbacks
        .request(Some(&id), &url, &body, MAX_CATALOG_BYTES)
        .await
        .map(Json)
        .map_err(|e| Refusal::Provider(e.to_string()))
}

fn offer(raw: Value) -> Reply<Offer> {
    if let Some(why) = unrepresentable(&raw) {
        return Err(Refusal::Invalid(why));
    }
    let offer: Offer =
        serde_json::from_value(raw).map_err(|e| Refusal::Invalid(format!("offer: {e}")))?;
    if offer.target.is_none() {
        return Err(Refusal::Invalid(
            "the offer must have the dataset as its target".to_string(),
        ));
    }
    match invalid_offer(&offer) {
        Some(why) => Err(Refusal::Invalid(why)),
        None => Ok(offer),
    }
}

fn yes() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NegotiationRequest {
    #[serde(flatten)]
    provider: Provider,
    offer: Value,
    /// Verify a matching agreement at once (the default), or leave it
    /// `AGREED` until asked to.
    #[serde(default = "yes")]
    auto_verify: bool,
}

fn new_pid() -> String {
    format!("urn:uuid:{}", uuid::Uuid::new_v4())
}

/// `POST /negotiations`.
async fn negotiate(
    State(state): State<Arc<AppState>>,
    Json(request): Json<NegotiationRequest>,
) -> Reply<Response> {
    let (id, address) = request.provider.checked()?;
    let mut negotiation = ConsumerNegotiation::new(new_pid(), id, address, offer(request.offer)?);
    negotiation.auto_verify = request.auto_verify;
    let stored = negotiation.clone();
    state
        .with_graph(move |g| g.put_consumer_negotiation(&stored))
        .await?;
    let view = negotiation_view(&negotiation);
    tokio::spawn(consumer::begin_negotiation(
        Arc::downgrade(&state),
        negotiation,
    ));
    Ok((StatusCode::CREATED, Json(view)).into_response())
}

async fn negotiations(State(state): State<Arc<AppState>>) -> Reply {
    let all = state.with_graph(|g| g.consumer_negotiations()).await?;
    Ok(Json(all.iter().map(negotiation_view).collect()))
}

async fn one_negotiation(State(state): State<Arc<AppState>>, Path(id): Path<String>) -> Reply {
    Ok(Json(negotiation_view(&consumer::load(&state, &id).await?)))
}

#[derive(Deserialize)]
struct CounterRequest {
    offer: Value,
}

/// `POST /negotiations/:id/request`: another offer in answer to the
/// Provider's.
async fn counter(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(request): Json<CounterRequest>,
) -> Reply {
    let offer = offer(request.offer)?;
    let countered = finish(consumer::counter(Arc::downgrade(&state), id, offer)).await?;
    Ok(Json(negotiation_view(&countered)))
}

/// `POST /negotiations/:id/{accept|verify|terminate}`.
async fn negotiation_command(
    State(state): State<Arc<AppState>>,
    Path((id, command)): Path<(String, String)>,
) -> Reply {
    let weak = Arc::downgrade(&state);
    let done = match command.as_str() {
        "accept" => finish(consumer::accept(weak, id)).await?,
        "verify" => finish(consumer::verify(weak, id)).await?,
        "terminate" => finish(consumer::terminate(weak, id)).await?,
        _ => return Err(Refusal::NotFound),
    };
    Ok(Json(negotiation_view(&done)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TransferRequest {
    agreement_id: String,
    format: String,
    /// Needed only when two Providers use the same agreement id.
    #[serde(default)]
    provider_id: Option<String>,
}

/// `POST /transfers`: under an agreement obtained and finalized here, from
/// the Provider that granted it. With signaling on, a registered data plane
/// must serve the `format`.
async fn request_transfer(
    State(state): State<Arc<AppState>>,
    Json(request): Json<TransferRequest>,
) -> Reply<Response> {
    let signaling = state.config.signaling.is_some();
    let (transfer, agreement) = state
        .with_graph(move |g| -> Reply<(ConsumerTransfer, Agreement)> {
            let id = &request.agreement_id;
            let mut found = g.obtained_agreement(id, request.provider_id.as_deref())?;
            if found.len() > 1 {
                return Err(Refusal::Invalid(format!(
                    "several providers granted an agreement '{id}': give the providerId"
                )));
            }
            let negotiation = found.pop();
            let Some((negotiation, agreement)) =
                negotiation.and_then(|n| n.agreement.clone().map(|a| (n, a)))
            else {
                return Err(Refusal::Invalid(format!("no finalized agreement '{id}'")));
            };
            let mut transfer = ConsumerTransfer::new(
                new_pid(),
                negotiation.provider_id,
                negotiation.provider_address,
                id,
                request.format,
            );
            if signaling {
                let plane = g.data_plane_for(&transfer.format)?.ok_or_else(|| {
                    Refusal::Invalid(format!(
                        "no data plane serves the format '{}'",
                        transfer.format
                    ))
                })?;
                transfer.data_flow = Some(DataFlow {
                    data_plane_id: plane.id,
                    progress: FlowProgress::Starting,
                });
            }
            g.put_consumer_transfer(&transfer)?;
            Ok((transfer, agreement))
        })
        .await?;
    let view = transfer_view(&transfer);
    tokio::spawn(consumer::begin_transfer(
        Arc::downgrade(&state),
        transfer,
        agreement,
    ));
    Ok((StatusCode::CREATED, Json(view)).into_response())
}

async fn transfers(State(state): State<Arc<AppState>>) -> Reply {
    let all = state.with_graph(|g| g.consumer_transfers()).await?;
    Ok(Json(all.iter().map(transfer_view).collect()))
}

async fn one_transfer(State(state): State<Arc<AppState>>, Path(id): Path<String>) -> Reply {
    Ok(Json(transfer_view(&consumer::load(&state, &id).await?)))
}

/// `GET /transfers/:id/data-address`: where to fetch the data, and the
/// token for it. Only while the transfer is `STARTED`, when no data plane
/// has it, and until a restart.
async fn data_address(State(state): State<Arc<AppState>>, Path(id): Path<String>) -> Reply {
    let transfer: ConsumerTransfer = consumer::load(&state, &id).await?;
    match state.addresses.get(&id) {
        Some(address) if transfer.state == TransferState::Started => Ok(Json(json!(address))),
        _ => Err(Refusal::NotFound),
    }
}

/// `POST /transfers/:id/{suspend|resume|complete|terminate}`.
async fn transfer_command(
    State(state): State<Arc<AppState>>,
    Path((id, command)): Path<(String, String)>,
) -> Reply {
    let weak = Arc::downgrade(&state);
    let done = match command.as_str() {
        "suspend" => finish(consumer::suspend(weak, id)).await?,
        "resume" => finish(consumer::resume(weak, id)).await?,
        "complete" => finish(consumer::complete(weak, id)).await?,
        "terminate" => finish(consumer::terminate(weak, id)).await?,
        _ => return Err(Refusal::NotFound),
    };
    Ok(Json(transfer_view(&done)))
}

/// Who sees which dataset ([`crate::access`]). Ids are percent-encoded in
/// paths.
#[cfg(feature = "catalog-access-policy")]
mod access_policies {
    use super::*;
    use crate::access;

    pub fn routes() -> Router<Arc<AppState>> {
        Router::new()
            .route("/access-policies", get(list))
            .route("/access-policies/{id}", get(read).put(write).delete(remove))
            .route(
                "/datasets/{id}/access-policy",
                get(linked).put(link).delete(unlink),
            )
    }

    fn missing(what: &str) -> Response {
        error(StatusCode::NOT_FOUND, format!("no such {what}"))
    }

    async fn list(State(state): State<Arc<AppState>>) -> Reply {
        let all = state.with_graph(|g| g.access_policies()).await?;
        Ok(Json(all.iter().map(access::to_json).collect()))
    }

    async fn read(State(state): State<Arc<AppState>>, Path(id): Path<String>) -> Reply<Response> {
        Ok(
            match state.with_graph(move |g| g.access_policy(&id)).await? {
                Some(policy) => Json(access::to_json(&policy)).into_response(),
                None => missing("access policy"),
            },
        )
    }

    async fn write(
        State(state): State<Arc<AppState>>,
        Path(id): Path<String>,
        Json(raw): Json<Value>,
    ) -> Reply {
        let policy = access::from_json(&id, raw).map_err(Refusal::Invalid)?;
        let view = access::to_json(&policy);
        access::warn_of_unmet(std::slice::from_ref(&policy), &access::asked_types(&state));
        match state
            .with_graph(move |g| g.put_access_policy(&policy))
            .await
        {
            Err(e @ (GraphError::Conflict { .. } | GraphError::Iri(_))) => {
                Err(Refusal::Invalid(e.to_string()))
            }
            stored => {
                stored?;
                Ok(Json(view))
            }
        }
    }

    async fn remove(State(state): State<Arc<AppState>>, Path(id): Path<String>) -> Reply<Response> {
        let removed = state.with_graph(move |g| g.remove_access_policy(&id));
        Ok(match removed.await? {
            true => Json(json!({})).into_response(),
            false => missing("access policy"),
        })
    }

    #[derive(Deserialize, serde::Serialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Link {
        policy_id: String,
    }

    async fn linked(State(state): State<Arc<AppState>>, Path(id): Path<String>) -> Reply<Response> {
        let policy = state.with_graph(move |g| g.dataset_access_policy(&id));
        Ok(match policy.await? {
            Some(policy_id) => Json(Link { policy_id }).into_response(),
            None => missing("dataset, or it has no access policy"),
        })
    }

    async fn link(
        State(state): State<Arc<AppState>>,
        Path(id): Path<String>,
        Json(link): Json<Link>,
    ) -> Reply<Response> {
        let policy = link.policy_id.clone();
        if state
            .with_graph(move |g| g.set_dataset_access_policy(&id, Some(&policy)))
            .await?
        {
            return Ok(Json(link).into_response());
        }
        let policy = link.policy_id;
        match state.with_graph(move |g| g.access_policy(&policy)).await? {
            Some(_) => Ok(missing("dataset")),
            None => Err(Refusal::Invalid("no such access policy".to_string())),
        }
    }

    async fn unlink(State(state): State<Arc<AppState>>, Path(id): Path<String>) -> Reply<Response> {
        let unlinked = state.with_graph(move |g| g.set_dataset_access_policy(&id, None));
        Ok(match unlinked.await? {
            true => Json(json!({})).into_response(),
            false => missing("dataset"),
        })
    }
}

/// The credentials callers are asked for but may do without.
#[cfg(feature = "optional-credentials")]
mod optional_credentials {
    use super::*;
    use crate::access;
    use crate::optional::SetError;

    pub fn routes() -> Router<Arc<AppState>> {
        Router::new().route("/optional-credentials", get(read).put(write))
    }

    #[derive(Deserialize, serde::Serialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Setting {
        credential_types: Vec<String>,
    }

    async fn read(State(state): State<Arc<AppState>>) -> Json<Setting> {
        Json(Setting {
            credential_types: state.optional.types().to_vec(),
        })
    }

    async fn write(
        State(state): State<Arc<AppState>>,
        Json(setting): Json<Setting>,
    ) -> Reply<Json<Setting>> {
        let writer = state.clone();
        let written = tokio::task::spawn_blocking(move || {
            let dcp = writer.dcp.as_ref();
            let required = dcp.map_or(&[][..], |dcp| dcp.required_types());
            writer.optional.set(setting.credential_types, required)
        });
        let types = match written.await {
            Ok(Ok(types)) => types,
            Ok(Err(SetError::Invalid(why))) => return Err(Refusal::Invalid(why)),
            Ok(Err(e @ SetError::NoStore)) => return Err(Refusal::State(e.to_string())),
            Ok(Err(SetError::Store(error))) => {
                tracing::error!(%error, "configuration store error");
                return Err(Refusal::Store);
            }
            Err(e) => std::panic::resume_unwind(e.into_panic()),
        };
        tracing::info!(?types, "optional credentials changed");
        let policies = state.with_graph(|g| g.access_policies()).await;
        // Already changed: the policies are only read to warn about them.
        if let Ok(policies) = policies {
            access::warn_of_unmet(&policies, &access::asked_types(&state));
        }
        Ok(Json(Setting {
            credential_types: types.to_vec(),
        }))
    }
}
