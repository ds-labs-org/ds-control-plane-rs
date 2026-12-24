//! The API this participant's own systems use the connector through, as a
//! consumer. Served under [`BASE_PATH`] on a listener of its own, never on
//! the DSP port, and only to callers with the configured token.

use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::Response;
use axum::{Router, middleware};

use crate::MAX_BODY_BYTES;
use crate::signaling::{error, has_token, token_needed};
use crate::state::AppState;

/// Where the management API is mounted.
pub const BASE_PATH: &str = "/management/v1";

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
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
