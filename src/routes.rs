//! HTTP routes of the backend.

use axum::Router;
use axum::http::StatusCode;
use axum::routing::get;

/// Builds the router serving all routes.
pub(crate) fn router() -> Router {
    Router::new().route("/health", get(health))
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
        let request = Request::get("/health").body(Body::empty()).unwrap();

        let response = router().oneshot(request).await.unwrap();

        assert_eq!(response.status(), StatusCode::NO_CONTENT);
    }
}
