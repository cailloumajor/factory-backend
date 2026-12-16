use anyhow::Context as _;
use axum::extract::{FromRef, State};
use axum::http::header::CACHE_CONTROL;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, routing};
use axum::{Json, Router};
use axum_extra::response::InternalServerError;
use clap::Args;
use time::Timestamp;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_sessions::Session;
use tracing::field::Empty;
use tracing::{Span, error, info, instrument, warn};

use crate::db::Database;

use self::access::AccessCache;
pub(crate) use self::current_user::CurrentUser;
use self::current_user::check_application_access;
use self::ldap::{LdapConfig, LdapLookup, spawn_ldap_task};
pub(crate) use self::session::session_layer;
use self::session::{AuthMethod, SessionUser};
use self::spnego::Principal;

mod access;
mod current_user;
mod db;
mod ldap;
mod session;
mod spnego;
mod users;

/// Current logged user request handler.
async fn me(user: CurrentUser) -> Json<CurrentUser> {
    Json(user)
}

/// Check directory lookup outcome for SSO, returning the user's employee ID
/// and display name, or the response denying access.
fn check_directory_lookup(lookup: LdapLookup) -> Result<(String, String), Response> {
    match lookup {
        LdapLookup::Stale => {
            error!(msg = "directory snapshots are stale");
            Err(StatusCode::SERVICE_UNAVAILABLE.into_response())
        }
        LdapLookup::NotFound => {
            warn!(msg = "user not found in directory");
            Err((StatusCode::FORBIDDEN, "directory user not found").into_response())
        }
        LdapLookup::Disabled { employee_id } => {
            info!(msg = "user disabled in directory", employee_id);
            Err((StatusCode::FORBIDDEN, "directory user disabled").into_response())
        }
        LdapLookup::Found {
            employee_id,
            display_name,
        } => Ok((employee_id, display_name)),
    }
}

/// SSO with SPNEGO authentication request handler.
///
/// Error responses are built within the handler, rather than returned as
/// [`IntoResponse`] errors, so that their logs are emitted inside its span.
#[instrument(
    name = "auth_sso_handler",
    skip_all,
    fields(principal = Empty, employee_id = Empty),
)]
async fn sso(
    // Populated by SPNEGO middleware.
    Extension(Principal(name)): Extension<Principal>,
    State(auth): State<AuthState>,
    session: Session,
) -> Result<Json<CurrentUser>, Response> {
    Span::current().record("principal", name.as_str());

    let lookup = ldap::lookup_user(&auth.db.client(), &name)
        .await
        .map_err(|err| InternalServerError(err).into_response())?;
    let (employee_id, display_name) = check_directory_lookup(lookup)?;

    Span::current().record("employee_id", employee_id.as_str());

    let access = auth
        .access
        .refresh(&employee_id)
        .await
        .map_err(|err| InternalServerError(err).into_response())?;
    let (role, scope) = check_application_access(access)?;

    let user = SessionUser {
        employee_id,
        display_name,
        auth_method: AuthMethod::Sso,
        logged_at: Timestamp::now(),
    };

    session::login(&session, &user)
        .await
        .map_err(|err| InternalServerError(err).into_response())?;
    info!(msg = "user logged in", auth_method = ?user.auth_method);

    Ok(Json(CurrentUser::new(user, role, scope)))
}

/// Logout request handler.
///
/// Succeeds even without a logged user, so that logging out is idempotent.
/// With SSO, the user is logged in again on the next `/sso` request.
#[instrument(name = "auth_logout_handler", skip_all)]
async fn logout(session: Session) -> Result<StatusCode, Response> {
    // Logging is best effort: an unreadable session must still be deleted.
    match session::logged_user(&session).await {
        Ok(Some(SessionUser { employee_id, .. })) => {
            info!(msg = "user logging out", employee_id);
        }
        Ok(None) => {}
        Err(err) => {
            warn!(msg = "unreadable session on logout", %err);
        }
    }
    session::logout(&session)
        .await
        .map_err(|err| InternalServerError(err).into_response())?;

    Ok(StatusCode::NO_CONTENT)
}

/// Authentication configuration.
#[derive(Args)]
pub(crate) struct AuthConfig {
    #[command(flatten)]
    ldap: LdapConfig,
}

/// Shared state for authentication routes.
#[derive(Clone)]
pub(crate) struct AuthState {
    db: Database,
    access: AccessCache,
}

/// Background tasks of the authentication module.
pub(crate) struct AuthTasks {
    ldap: JoinHandle<anyhow::Result<()>>,
}

impl AuthTasks {
    /// Wait for all tasks to terminate.
    ///
    /// # Errors
    ///
    /// Returns an error if a task panicked or terminated with an error.
    pub(crate) async fn join(self) -> anyhow::Result<()> {
        self.ldap
            .await
            .context("Failed to join LDAP synchronization task")?
    }
}

/// Initialize authentication, provided the database client, configuration and
/// shutdown token.
///
/// Spawns background tasks and returns the shared state for authentication
/// routes, along with the handle to these tasks.
pub(crate) fn init(
    db: Database,
    config: AuthConfig,
    shutdown: CancellationToken,
) -> (AuthState, AuthTasks) {
    let ldap = spawn_ldap_task(config.ldap, db.clone(), shutdown);
    let access = AccessCache::new(db.clone());
    (AuthState { db, access }, AuthTasks { ldap })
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
        .route("/logout", routing::post(logout))
        .layer(auth_cache_control)
}

#[cfg(test)]
mod tests {
    use axum::body::{Body, Bytes, to_bytes};
    use axum::http::Request;
    use axum::http::header::COOKIE;
    use serde_json::{Value, json};
    use tower::ServiceExt;
    use tower_sessions::cookie::time::{OffsetDateTime, SignedDuration};
    use tower_sessions::session::{Id, Record};
    use tower_sessions::{MemoryStore, SessionManagerLayer, SessionStore};

    use super::*;

    /// Read the whole body of a response.
    async fn body(res: Response) -> Bytes {
        to_bytes(res.into_body(), 1024)
            .await
            .expect("decoding body should not fail")
    }

    /// Employee ID of the user stored in test sessions.
    const EMPLOYEE_ID: &str = "12345";

    /// Create a session storing provided user in provided store.
    async fn create_session(store: &MemoryStore, user: Value) -> Id {
        let mut record = Record {
            id: Id::default(),
            data: [("user".into(), user)].into(),
            expiry_date: OffsetDateTime::now_utc() + SignedDuration::DAY,
        };
        store
            .create(&mut record)
            .await
            .expect("creating user record should not fail");
        record.id
    }

    /// Session data of the test user, logged in just now.
    fn session_user() -> Value {
        session_user_logged_at("badge", Timestamp::now())
    }

    /// Session data of the test user, logged in with provided method and time.
    fn session_user_logged_at(auth_method: &str, logged_at: Timestamp) -> Value {
        json!({
            "employee_id": EMPLOYEE_ID,
            "display_name": "John Doe",
            "auth_method": auth_method,
            "logged_at": logged_at.as_milliseconds(),
        })
    }

    mod me_handler {
        use super::*;
        use crate::auth::access::{Role, Scope};
        use crate::auth::users::UserAccess;

        /// Build a router serving the handler, with provided access rights
        /// cached for the test user, so that no database is queried.
        async fn test_router(access: UserAccess) -> Router {
            let db = Database::from_client(Default::default());
            let cache = AccessCache::new(db.clone());
            cache.insert(EMPLOYEE_ID, access).await;
            Router::new()
                .route("/", routing::get(me))
                .with_state(AuthState { db, access: cache })
        }

        /// Send a request to the handler, with provided session ID if any.
        async fn send(store: &MemoryStore, access: UserAccess, session_id: Option<Id>) -> Response {
            let mut req = Request::get("/");
            if let Some(session_id) = session_id {
                req = req.header(COOKIE, format!("id={session_id}"));
            }
            let req = req
                .body(Body::empty())
                .expect("building the request should not fail");

            test_router(access)
                .await
                .layer(SessionManagerLayer::new(store.clone()))
                .oneshot(req)
                .await
                .expect("handler should not fail")
        }

        #[tokio::test]
        async fn logged() {
            let store = MemoryStore::default();
            let session_id = create_session(&store, session_user()).await;
            let access = UserAccess::Granted {
                role: Role::Operator,
                scope: Scope::Lines(vec!["L1".to_owned()]),
            };

            let res = send(&store, access, Some(session_id)).await;

            assert_eq!(res.status(), StatusCode::OK);
            assert_eq!(
                body(res).await,
                concat!(
                    r#"{"employeeId":"12345","displayName":"John Doe","authMethod":"badge","#,
                    r#""role":"operator","scope":{"type":"lines","lineIds":["L1"]}}"#,
                )
            );
        }

        #[tokio::test]
        async fn no_session() {
            let store = MemoryStore::default();

            let res = send(&store, UserAccess::NoAccess, None).await;

            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        }

        #[tokio::test]
        async fn session_load_error() {
            let store = MemoryStore::default();
            let user = json!({
                "employee_id": EMPLOYEE_ID,
                "display_name": "John Doe",
                "auth_method": "fingerprint", // Will induce a deserialization error.
                "logged_at": Timestamp::now().as_milliseconds(),
            });
            let session_id = create_session(&store, user).await;

            let res = send(&store, UserAccess::NoAccess, Some(session_id)).await;

            assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
        }

        #[tokio::test]
        async fn access_revoked() {
            let store = MemoryStore::default();
            let session_id = create_session(&store, session_user()).await;

            let res = send(&store, UserAccess::Disabled, Some(session_id)).await;

            assert_eq!(res.status(), StatusCode::FORBIDDEN);
            let session = store
                .load(&session_id)
                .await
                .expect("loading session should not fail");
            assert!(session.is_none(), "session should be deleted");
        }

        mod session_lifetime {
            use std::time::Duration;

            use super::*;

            /// Age making a session expired whatever its authentication method.
            const EXPIRED_AGE: Duration = Duration::from_hours(30 * 24);

            /// Send a request for an expired session logged in with provided
            /// method, returning the response and whether the session still
            /// exists in the store afterwards.
            async fn send_expired(auth_method: &str) -> (Response, bool) {
                let store = MemoryStore::default();
                let user = session_user_logged_at(auth_method, Timestamp::now() - EXPIRED_AGE);
                let session_id = create_session(&store, user).await;
                let access = UserAccess::Granted {
                    role: Role::Operator,
                    scope: Scope::Global,
                };

                let res = send(&store, access, Some(session_id)).await;

                let session = store
                    .load(&session_id)
                    .await
                    .expect("loading session should not fail");
                (res, session.is_some())
            }

            #[tokio::test]
            async fn expired_sso_session() {
                let (res, kept) = send_expired("sso").await;

                assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
                assert!(!kept, "session should be deleted");
            }

            #[tokio::test]
            async fn expired_badge_session() {
                let (res, kept) = send_expired("badge").await;

                assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
                assert!(!kept, "session should be deleted");
            }
        }
    }

    mod check_directory_lookup {
        use super::*;

        #[test]
        fn stale_is_service_unavailable() {
            let res = check_directory_lookup(LdapLookup::Stale).unwrap_err();

            assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
        }

        #[tokio::test]
        async fn not_found_is_forbidden() {
            let res = check_directory_lookup(LdapLookup::NotFound).unwrap_err();

            assert_eq!(res.status(), StatusCode::FORBIDDEN);
            assert_eq!(body(res).await, "directory user not found");
        }

        #[tokio::test]
        async fn disabled_is_forbidden() {
            let lookup = LdapLookup::Disabled {
                employee_id: "12345".to_owned(),
            };

            let res = check_directory_lookup(lookup).unwrap_err();

            assert_eq!(res.status(), StatusCode::FORBIDDEN);
            assert_eq!(body(res).await, "directory user disabled");
        }

        #[test]
        fn found_returns_user() {
            let lookup = LdapLookup::Found {
                employee_id: "12345".to_owned(),
                display_name: "John Doe".to_owned(),
            };

            let user = check_directory_lookup(lookup)
                .map_err(|res| res.status())
                .expect("found user should be accepted");

            assert_eq!(user, ("12345".to_owned(), "John Doe".to_owned()));
        }
    }

    mod logout_handler {
        use super::*;

        /// Send a logout request, with provided session ID if any.
        async fn send(store: &MemoryStore, session_id: Option<Id>) -> Response {
            let mut req = Request::post("/");
            if let Some(session_id) = session_id {
                req = req.header(COOKIE, format!("id={session_id}"));
            }
            let req = req
                .body(Body::empty())
                .expect("building the request should not fail");

            Router::new()
                .route("/", routing::post(logout))
                .layer(SessionManagerLayer::new(store.clone()))
                .oneshot(req)
                .await
                .expect("handler should not fail")
        }

        #[tokio::test]
        async fn logged() {
            let store = MemoryStore::default();
            let session_id = create_session(&store, session_user()).await;

            let res = send(&store, Some(session_id)).await;

            assert_eq!(res.status(), StatusCode::NO_CONTENT);
            let session = store
                .load(&session_id)
                .await
                .expect("loading session should not fail");
            assert!(session.is_none(), "session should be deleted");
        }

        #[tokio::test]
        async fn no_session() {
            let store = MemoryStore::default();

            let res = send(&store, None).await;

            assert_eq!(res.status(), StatusCode::NO_CONTENT);
        }

        #[tokio::test]
        async fn unreadable_session() {
            let store = MemoryStore::default();
            let user = json!({
                "employee_id": EMPLOYEE_ID,
                "display_name": "John Doe",
                "auth_method": "fingerprint", // Will induce a deserialization error.
                "logged_at": Timestamp::now().as_milliseconds(),
            });
            let session_id = create_session(&store, user).await;

            let res = send(&store, Some(session_id)).await;

            assert_eq!(res.status(), StatusCode::NO_CONTENT);
            let session = store
                .load(&session_id)
                .await
                .expect("loading session should not fail");
            assert!(session.is_none(), "session should be deleted");
        }
    }
}
