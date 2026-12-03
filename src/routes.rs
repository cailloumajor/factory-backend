//! HTTP routes of the backend.

use axum::extract::Request;
use axum::http::StatusCode;
use axum::http::header::CACHE_CONTROL;
use axum::middleware::Next;
use axum::response::IntoResponse;
use axum::routing;
use axum::{Router, middleware};
use axum_extra::TypedHeader;
use axum_extra::headers::CacheControl;
use tower_sessions::cookie::time::Duration;
use tower_sessions::{Expiry, SessionManagerLayer};
use tower_sessions_moka_store::MokaStore;

use crate::auth;

/// Middleware setting default value of `Cache-Control` header.
///
/// Overriding this header is always possible in handlers.
async fn default_cache_control(req: Request, next: Next) -> impl IntoResponse {
    let resp = next.run(req).await;

    let header_not_set = !resp.headers().contains_key(CACHE_CONTROL);
    let cache_control =
        header_not_set.then(|| TypedHeader(CacheControl::new().with_no_cache().with_private()));

    (cache_control, resp)
}

/// Builds the router serving all routes.
pub(crate) fn app() -> Router {
    let moka_store = MokaStore::new(None);
    let session_layer = SessionManagerLayer::new(moka_store)
        .with_expiry(Expiry::OnInactivity(Duration::hours(8)))
        .with_always_save(true);

    Router::new()
        .route("/health", routing::get(health))
        .nest("/auth", auth::router())
        .layer(session_layer)
        .layer(middleware::from_fn(default_cache_control))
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
