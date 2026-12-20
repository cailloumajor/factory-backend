//! HTTP routes of the backend.

use axum::Router;
use axum::extract::FromRef;
use axum::http::header::CACHE_CONTROL;
use axum::http::{HeaderValue, StatusCode};
use axum::routing;
use tower_http::csrf::CsrfLayer;
use tower_http::set_header::SetResponseHeaderLayer;

use crate::auth::{self, AuthState};

#[derive(Clone, FromRef)]
pub(crate) struct AppState {
    auth: AuthState,
}

/// Builds the router serving all routes.
pub(crate) fn app(auth_state: AuthState) -> Router {
    // Middleware setting default value of `Cache-Control` header.
    // Overriding this header is always possible in handlers.
    let default_cache_control = SetResponseHeaderLayer::if_not_present(
        CACHE_CONTROL,
        HeaderValue::from_static("no-cache, private"),
    );

    let state = AppState { auth: auth_state };

    Router::new()
        .route("/health", routing::get(health))
        .nest("/auth", auth::router())
        .layer(auth::session_layer())
        .layer(CsrfLayer::new())
        .layer(default_cache_control)
        .with_state(state)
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
    async fn rejects_cross_site_sso_before_negotiation() {
        let app = app(AuthState::for_test());

        for (site, expected) in [
            ("cross-site", StatusCode::FORBIDDEN),
            ("same-origin", StatusCode::UNAUTHORIZED),
        ] {
            let request = Request::post("/auth/sso")
                .header("sec-fetch-site", site)
                .body(Body::empty())
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), expected, "Sec-Fetch-Site: {site}");
        }
    }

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
