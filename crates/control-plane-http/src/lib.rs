//! Library half of the `control-plane-http` crate: everything `main.rs`
//! needs to assemble and run the DSP connector control plane, minus
//! process bootstrap (tracing init, the "listening on" log line). Split
//! out so tests can build and drive the whole application against an
//! ephemeral port without going through a real `main`.
//!
//! See `../../ARCHITECTURE.md` for what this bootstrap implements,
//! stubs, and leaves out of scope.

pub mod auth;
pub mod callback;
pub mod catalog;
pub mod config;
pub mod consumer;
pub mod flow;
pub mod management;
pub mod metadata;
pub mod negotiation;
pub mod signaling;
pub mod state;
pub mod transfer;

use std::sync::Arc;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{get, post};
use axum::{Json, middleware};

use control_plane_core::consumer::{ConsumerNegotiation, ConsumerTransfer};
use control_plane_graph::ControlPlaneGraph;

use crate::config::Config;
use crate::state::AppState;

/// The largest request body any route accepts. Every DSP message is a
/// small JSON-LD document; axum's own 2 MB default let one request carry
/// an offer large enough to hold the store's write lock for seconds.
pub const MAX_BODY_BYTES: usize = 256 * 1024;

/// The fully assembled application: the listener already bound and the
/// axum router fully built, ready to hand to [`serve`].
pub struct App {
    pub listener: tokio::net::TcpListener,
    pub router: Router,
    /// The Data Plane Signaling API and its own listener, when it is on.
    pub signaling: Option<(tokio::net::TcpListener, Router)>,
    /// The management API and its own listener, when it is on.
    pub management: Option<(tokio::net::TcpListener, Router)>,
    /// The store the router serves. A persistent store holds RocksDB's
    /// exclusive lock, so no other process can open it while the server
    /// runs: in-process code (a Contreforts `ControlPlaneConnector` in
    /// particular) shares this handle instead, and its writes are served
    /// at once.
    pub graph: Arc<ControlPlaneGraph>,
}

/// Builds the whole application from `config` and binds its listener.
/// Binding happens here (not in [`serve`]) so a caller — a test in
/// particular — can read back the OS-assigned port via
/// `TcpListener::local_addr()` when `config.port == 0`.
pub async fn build(config: Config) -> anyhow::Result<App> {
    let addr = format!("0.0.0.0:{}", config.port);
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    build_with_listener(config, listener).await
}

/// [`build`] on an already bound `listener` (`config.port` is then
/// unused): a caller that needs the address before the app exists, e.g.
/// for a `did:web` DID naming its port, binds first.
pub async fn build_with_listener(
    config: Config,
    listener: tokio::net::TcpListener,
) -> anyhow::Result<App> {
    let dsp = &config.dsp_path;
    let state = Arc::new(AppState::open(config.clone())?);
    // Counts by type only: decoding every record here would make startup
    // O(all records) and let one damaged record stop the server. Only
    // negotiations are read, by `resume` below, which skips damaged ones.
    tracing::info!(
        store = ?config.store_path,
        datasets = state.graph.dataset_count()?,
        negotiations = state.graph.negotiation_count()?,
        transfers = state.graph.transfer_count()?,
        "opened control plane graph"
    );

    // Reads every negotiation (at most `MAX_NEGOTIATIONS`, an unreadable
    // one skipped) before serving, so work left undone by the last run is
    // picked up; only negotiations with such work spawn a task.
    negotiation::resume(&state).await;
    flow::resume(&state).await;
    consumer::resume_all(&state).await;

    let signaling = match &config.signaling {
        Some(signaling) => {
            let listener = tokio::net::TcpListener::bind(signaling.bind).await?;
            tracing::info!(addr = %listener.local_addr()?, path = signaling::BASE_PATH, "Data Plane Signaling on");
            if state.dcp.is_none() {
                tracing::warn!(
                    "signaling is on without DCP: anyone who knows a finalized agreement id gets access to its data"
                );
            }
            Some((listener, signaling::router(state.clone())))
        }
        None => None,
    };

    let management = match &config.management {
        Some(management) => {
            let listener = tokio::net::TcpListener::bind(management.bind).await?;
            tracing::info!(addr = %listener.local_addr()?, path = management::BASE_PATH, "management API on");
            Some((listener, management::router(state.clone())))
        }
        None => None,
    };

    let graph = state.graph.clone();
    let dsp_routes = Router::new()
        .route(
            &format!("{dsp}/catalog/request"),
            post(catalog::catalog_request),
        )
        .route(
            &format!("{dsp}/catalog/datasets/{{id}}"),
            get(catalog::dataset_request),
        )
        .route(
            &format!("{dsp}/negotiations/{{provider_pid}}"),
            get(negotiation::get_negotiation),
        )
        .route(
            &format!("{dsp}/negotiations/request"),
            post(negotiation::initiate_negotiation),
        )
        .route(
            &format!("{dsp}/negotiations/{{provider_pid}}/request"),
            post(negotiation::continue_negotiation),
        )
        .route(
            &format!("{dsp}/negotiations/{{provider_pid}}/events"),
            post(negotiation::negotiation_event),
        )
        .route(
            &format!("{dsp}/negotiations/{{provider_pid}}/agreement/verification"),
            post(negotiation::verify_agreement),
        )
        .route(
            &format!("{dsp}/negotiations/{{provider_pid}}/termination"),
            post(negotiation::terminate_negotiation),
        )
        .route(
            &format!("{dsp}/transfers/{{provider_pid}}"),
            get(transfer::get_transfer),
        )
        .route(
            &format!("{dsp}/transfers/request"),
            post(transfer::initiate_transfer),
        )
        .route(
            &format!("{dsp}/transfers/{{provider_pid}}/start"),
            post(transfer::start_transfer),
        )
        .route(
            &format!("{dsp}/transfers/{{provider_pid}}/completion"),
            post(transfer::complete_transfer),
        )
        .route(
            &format!("{dsp}/transfers/{{provider_pid}}/termination"),
            post(transfer::terminate_transfer),
        )
        .route(
            &format!("{dsp}/transfers/{{provider_pid}}/suspension"),
            post(transfer::suspend_transfer),
        )
        // Authenticates before any body is read; see `auth`.
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth::authenticate,
        ));
    let callback = format!("{dsp}{}", consumer::CALLBACK_PATH);
    let negotiations = format!("{callback}/negotiations/{{consumer_pid}}");
    let transfers = format!("{callback}/transfers/{{consumer_pid}}");
    let callback_routes = Router::new()
        .route(&negotiations, get(consumer::get::<ConsumerNegotiation>))
        .route(&format!("{negotiations}/offers"), post(consumer::on_offer))
        .route(
            &format!("{negotiations}/agreement"),
            post(consumer::on_agreement),
        )
        .route(&format!("{negotiations}/events"), post(consumer::on_event))
        .route(
            &format!("{negotiations}/termination"),
            post(consumer::on_termination::<ConsumerNegotiation>),
        )
        .route(&transfers, get(consumer::get::<ConsumerTransfer>))
        .route(&format!("{transfers}/start"), post(consumer::on_start))
        .route(
            &format!("{transfers}/suspension"),
            post(consumer::on_suspension),
        )
        .route(
            &format!("{transfers}/completion"),
            post(consumer::on_completion),
        )
        .route(
            &format!("{transfers}/termination"),
            post(consumer::on_termination::<ConsumerTransfer>),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth::authenticate_provider,
        ));
    let mut public_routes = Router::new().route(
        "/.well-known/dspace-version",
        get(metadata::well_known_version),
    );
    match &state.dcp {
        Some(dcp) => {
            // The path this connector's did:web resolves to.
            let path = control_plane_dcp::did_web_path(dcp.did())
                .map_err(|e| anyhow::anyhow!("DCP_DID: {e}"))?;
            let document = dcp.identity().did_document();
            tracing::info!(did = %dcp.did(), %path, "DCP authentication on: serving the DID document");
            public_routes = public_routes.route(
                &path,
                get(move || {
                    let document = document.clone();
                    async move { Json(document) }
                }),
            );
        }
        None => tracing::warn!(
            "DCP is not configured (no DCP_DID): the DSP catalog, negotiation and transfer endpoints are UNAUTHENTICATED"
        ),
    }
    let router = public_routes
        .merge(dsp_routes)
        .merge(callback_routes)
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(state);

    Ok(App {
        listener,
        router,
        signaling,
        management,
        graph,
    })
}

/// Runs the router (and the signaling and management APIs, when they are
/// on) against its already-bound listener until one exits (an error) or the process
/// receives ctrl-c.
pub async fn serve(app: App) -> anyhow::Result<()> {
    async fn optional(api: Option<(tokio::net::TcpListener, Router)>) -> std::io::Result<()> {
        match api {
            Some((listener, router)) => axum::serve(listener, router).await,
            None => std::future::pending().await,
        }
    }
    tokio::select! {
        result = axum::serve(app.listener, app.router) => result?,
        result = optional(app.signaling) => result?,
        result = optional(app.management) => result?,
        _ = tokio::signal::ctrl_c() => tracing::info!("shutting down"),
    }
    Ok(())
}
