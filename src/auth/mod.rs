use std::collections::HashSet;
use std::sync::Arc;

use arc_swap::ArcSwap;
use axum::extract::{FromRef, State};
use axum::http::header::CACHE_CONTROL;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, routing};
use axum::{Json, Router};
use axum_extra::response::InternalServerError;
use serde::{Deserialize, Serialize};
use serde_repr::{Deserialize_repr, Serialize_repr};
use tower_http::set_header::SetResponseHeaderLayer;
use tower_sessions::Session;
use tower_sessions::session::Error as SessionError;
use tracing::instrument;

pub(crate) use self::ldap::{LdapConfig, LdapSnapshot, spawn_ldap_task};
use self::spnego::Principal;

mod db;
mod ldap;
mod spnego;

/// Key for the user in the session.
const USER_KEY: &str = "user";

/// Valid user roles for this application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize_repr, Deserialize_repr)]
#[repr(i8)]
enum Role {
    Operator = 1,
    LineLeader = 2,
    Supervisor = 3,
    AreaManager = 4,
    Maintenance = 5,
    Quality = 6,
    Admin = 7,
}

/// Authentication method.
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum AuthMethod {
    Sso,
    Badge,
}

/// A logged user.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SessionUser {
    name: String,
    auth_method: AuthMethod,
    roles: HashSet<Role>,
}

/// Get the user for the provided session.
async fn current_user(session: &Session) -> Result<Option<SessionUser>, SessionError> {
    session.get(USER_KEY).await
}

/// Current logged user request handler.
#[instrument(name = "auth_me_handler", skip_all)]
async fn me(session: Session) -> Response {
    match current_user(&session).await {
        Ok(Some(user)) => Json(user).into_response(),
        Ok(None) => StatusCode::UNAUTHORIZED.into_response(),
        Err(e) => InternalServerError(e).into_response(),
    }
}

/// SSO with SPNEGO authentication request handler.
#[instrument(name = "auth_sso_handler", skip_all)]
async fn sso(
    // Populated by SPNEGO middleware.
    Extension(Principal(name)): Extension<Principal>,
    State(auth): State<AuthState>,
    _session: Session,
) -> Response {
    let ldap_users = auth.ldap_users.load();

    if ldap_users.is_stale() {
        let response = (
            StatusCode::SERVICE_UNAVAILABLE,
            "SSO auth is temporarily unavailable (stale users snapshot)",
        );
        return response.into_response();
    }

    let Some(ldap_user) = ldap_users.get_user_by_principal(&name) else {
        return StatusCode::FORBIDDEN.into_response();
    };

    // TODO: roles resolution + session
    format!("{ldap_user:?}").into_response()
}

/// Shared state for authentification routes.
#[derive(Clone)]
pub(super) struct AuthState {
    ldap_users: Arc<ArcSwap<LdapSnapshot>>,
}

impl AuthState {
    /// Create new authentication state.
    pub(crate) fn new(ldap_users: Arc<ArcSwap<LdapSnapshot>>) -> Self {
        Self { ldap_users }
    }
}

pub(crate) fn router<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    AuthState: FromRef<S>,
{
    // Middleware setting `Cache-Control` header for authentication routes.
    let auth_cache_control =
        SetResponseHeaderLayer::overriding(CACHE_CONTROL, HeaderValue::from_static("no-store"));

    Router::new()
        .route("/me", routing::get(me))
        .route("/sso", spnego::protect(routing::get(sso)))
        .layer(auth_cache_control)
}

#[cfg(test)]
mod tests {
    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use axum::http::header::COOKIE;
    use serde_json::json;
    use tower::ServiceExt;
    use tower_sessions::cookie::time::{OffsetDateTime, SignedDuration};
    use tower_sessions::session::Record;
    use tower_sessions::{MemoryStore, SessionManagerLayer, SessionStore};

    use super::*;

    mod me_handler {

        use super::*;

        fn test_router() -> Router {
            Router::new().route("/", routing::get(me))
        }

        #[tokio::test]
        async fn logged() {
            let store = MemoryStore::default();
            let user = json!({
                "name": "testuser",
                "authMethod": "badge",
                "roles": [],
            });
            let session_id = Default::default();
            let expiry_date = OffsetDateTime::now_utc() + SignedDuration::DAY;
            let mut record = Record {
                id: session_id,
                data: [("user".into(), user)].into(),
                expiry_date,
            };
            store
                .create(&mut record)
                .await
                .expect("creating user record should not fail");
            let session_layer = SessionManagerLayer::new(store);

            let req = Request::get("/")
                .header(COOKIE, format!("id={session_id}"))
                .body(Body::empty())
                .expect("building the request should not fail");

            let res = test_router()
                .layer(session_layer)
                .oneshot(req)
                .await
                .expect("handler should not fail");

            assert!(res.status().is_success());
            let body = to_bytes(res.into_body(), 1024)
                .await
                .expect("decoding body should not fail");
            assert_eq!(
                body,
                r#"{"name":"testuser","authMethod":"badge","roles":[]}"#
            );
        }

        #[tokio::test]
        async fn no_session() {
            let store = MemoryStore::default();
            let session_layer = SessionManagerLayer::new(store);

            let req = Request::get("/")
                .body(Body::empty())
                .expect("building the request should not fail");

            let res = test_router()
                .layer(session_layer)
                .oneshot(req)
                .await
                .expect("handler should not fail");

            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        }

        #[tokio::test]
        async fn session_load_error() {
            let store = MemoryStore::default();
            let user = json!({
                "name": "testuser",
                "authMethod": "fingerprint", // Will induce a deserialization error.
                "roles": [],
            });
            let session_id = Default::default();
            let expiry_date = OffsetDateTime::now_utc() + SignedDuration::DAY;
            let mut record = Record {
                id: session_id,
                data: [("user".into(), user)].into(),
                expiry_date,
            };
            store
                .create(&mut record)
                .await
                .expect("creating user record should not fail");
            let session_layer = SessionManagerLayer::new(store);

            let req = Request::get("/")
                .header(COOKIE, format!("id={session_id}"))
                .body(Body::empty())
                .expect("building the request should not fail");

            let res = test_router()
                .layer(session_layer)
                .oneshot(req)
                .await
                .expect("handler should not fail");

            assert!(res.status().is_server_error());
        }
    }

    mod sso_handler {
        use super::*;
    }
}
