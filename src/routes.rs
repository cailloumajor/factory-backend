//! HTTP routes of the backend.

use axum::Router;
use axum::http::header::CACHE_CONTROL;
use axum::http::{HeaderValue, StatusCode};
use axum::routing;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_sessions::cookie::time::Duration;
use tower_sessions::{Expiry, SessionManagerLayer};
use tower_sessions_moka_store::MokaStore;

use crate::auth;

/// Builds the router serving all routes.
pub(crate) fn app() -> Router {
    let moka_store = MokaStore::new(None);
    let session_layer = SessionManagerLayer::new(moka_store)
        .with_expiry(Expiry::OnInactivity(Duration::hours(8)))
        .with_always_save(true);
    // Middleware setting default value of `Cache-Control` header.
    // Overriding this header is always possible in handlers.
    let default_cache_control = SetResponseHeaderLayer::if_not_present(
        CACHE_CONTROL,
        HeaderValue::from_static("no-cache, private"),
    );

    Router::new()
        .route("/health", routing::get(health))
        .nest("/auth", auth::router())
        .layer(session_layer)
        .layer(default_cache_control)
}

/// Liveness probe.
async fn health() -> StatusCode {
    StatusCode::NO_CONTENT
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    use super::*;

    #[tokio::test]
    async fn health_route() {
        let request = Request::get("/").body(Body::empty()).unwrap();

        let response = Router::new()
            .route("/", routing::get(health))
            .oneshot(request)
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NO_CONTENT);
    }
}
