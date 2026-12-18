//! Authentication of users, and resolution of their access rights.
//!
//! # Login methods
//!
//! Users log in with either of two methods, each resolving to an employee ID:
//!
//! - **SSO** (`GET /auth/sso`), from domain workstations: the SPNEGO
//!   middleware (see [`spnego`]) authenticates the Kerberos principal, which
//!   is looked up in the Active Directory users snapshot (see [`ldap`]).
//! - **Badge** (`POST /auth/badge`), from line-side stations: the badge UID
//!   sent by the card reader is looked up in the badges snapshot (see
//!   [`badge`](mod@badge)).
//!
//! # Directory snapshots
//!
//! Both sources are synchronized every 5 minutes by background tasks (see
//! [`AuthTasks`]), each run inserting a full snapshot in ClickHouse. Lookups
//! read the latest snapshot only, so that removed users are no longer found.
//! A snapshot older than 24 hours makes logins with its method unavailable
//! (503), rather than denying users because of a stalled synchronization.
//!
//! # Identity and access rights
//!
//! The session stores the user's identity only (see [`session`]). Access
//! rights (role and scope) come from the `users` table (see [`users`]) and
//! are checked again on every request by the [`CurrentUser`] extractor,
//! through a cache bounding revocation delay to one minute (see [`access`]).
//! Denied access ends the session.
//!
//! Sessions have an absolute lifetime, since the directories are only checked
//! at login: 60 minutes for SSO, 15 minutes for badges. The frontend renews
//! expired SSO sessions transparently by calling `/auth/sso` again.
//!
//! # Badge restrictions
//!
//! Badge UIDs can be read or cloned, so badges are weaker than SSO:
//!
//! - badge sessions are restricted to operator and line leader roles, higher
//!   roles must log in with SSO;
//! - users without access rights are registered at their first badge login,
//!   as operators without any line, for an administrator to assign their
//!   scope. Users without access rights are denied SSO login.
//!
//! # Routes
//!
//! | Route | Description |
//! |---|---|
//! | `GET /auth/me` | Current user with their access rights, 401 if not logged |
//! | `GET /auth/sso` | SSO login |
//! | `POST /auth/badge` | Badge login, with `{ "uid": "<14 hexadecimal digits>" }` |
//! | `POST /auth/logout` | Logout, idempotent |

use anyhow::Context as _;
use axum::extract::{FromRef, State};
use axum::http::header::CACHE_CONTROL;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, routing};
use axum::{Json, Router};
use axum_extra::response::InternalServerError;
use clap::Args;
use serde::Deserialize;
use time::Timestamp;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_sessions::Session;
use tracing::field::Empty;
use tracing::{Span, error, info, instrument, warn};

use crate::db::Database;

use self::access::AccessCache;
use self::badge::{BadgeConfig, BadgeLookup, Uid, spawn_badge_task};
pub(crate) use self::current_user::CurrentUser;
use self::current_user::check_application_access;
use self::ldap::{LdapConfig, LdapLookup, spawn_ldap_task};
pub(crate) use self::session::session_layer;
use self::session::{AuthMethod, SessionUser};
use self::spnego::Principal;
use self::users::UserAccess;

mod access;
mod badge;
mod current_user;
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
    let (role, scope) = check_application_access(access, AuthMethod::Sso)?;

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

/// Check badge lookup outcome for login, returning the user's employee ID
/// and display name, or the response denying access.
fn check_badge_lookup(lookup: BadgeLookup) -> Result<(String, String), Response> {
    match lookup {
        BadgeLookup::Stale => {
            error!(msg = "badges snapshots are stale");
            Err(StatusCode::SERVICE_UNAVAILABLE.into_response())
        }
        BadgeLookup::NotFound => {
            warn!(msg = "user badge not found");
            Err((StatusCode::FORBIDDEN, "user badge not found").into_response())
        }
        BadgeLookup::Disabled { employee_id } => {
            info!(msg = "user badge disabled", employee_id);
            Err((StatusCode::FORBIDDEN, "user badge disabled").into_response())
        }
        BadgeLookup::Found {
            employee_id,
            display_name,
        } => Ok((employee_id, display_name)),
    }
}

/// Request object for `badge` handler.
#[derive(Deserialize)]
struct BadgeRequest {
    /// Badge UID in the same order as the card reader.
    uid: String,
}

/// Badge login request handler.
///
/// Error responses are built within the handler, rather than returned as
/// [`IntoResponse`] errors, so that their logs are emitted inside its span.
#[instrument(
    name = "auth_badge_handler",
    skip_all,
    fields(uid = Empty, employee_id = Empty),
)]
async fn badge(
    State(auth): State<AuthState>,
    session: Session,
    Json(req): Json<BadgeRequest>,
) -> Result<Json<CurrentUser>, Response> {
    let uid = Uid::from_iso_hex(&req.uid).map_err(|err| {
        info!(msg = "invalid badge UID", %err);
        (StatusCode::BAD_REQUEST, err.to_string()).into_response()
    })?;
    Span::current().record("uid", tracing::field::display(uid));

    let lookup = badge::lookup_user(&auth.db.client(), uid)
        .await
        .map_err(|err| InternalServerError(err).into_response())?;
    let (employee_id, display_name) = check_badge_lookup(lookup)?;

    Span::current().record("employee_id", employee_id.as_str());

    let access = match auth
        .access
        .refresh(&employee_id)
        .await
        .map_err(|err| InternalServerError(err).into_response())?
    {
        UserAccess::NoAccess => {
            let access = users::register_operator(&auth.db.client(), &employee_id)
                .await
                .map_err(|err| InternalServerError(err).into_response())?;
            auth.access.insert(&employee_id, access.clone()).await;
            info!(msg = "user registered at first badge login");
            access
        }
        access => access,
    };

    let (role, scope) = check_application_access(access, AuthMethod::Badge)?;

    let user = SessionUser {
        employee_id,
        display_name,
        auth_method: AuthMethod::Badge,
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
    #[command(flatten)]
    badges: BadgeConfig,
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
    badges: JoinHandle<anyhow::Result<()>>,
}

impl AuthTasks {
    /// Wait for all tasks to terminate.
    ///
    /// # Errors
    ///
    /// Returns an error if a task panicked or terminated with an error.
    pub(crate) async fn join(self) -> anyhow::Result<()> {
        let (ldap, badges) = tokio::join!(self.ldap, self.badges);
        ldap.context("Failed to join LDAP synchronization task")??;
        badges.context("Failed to join badges synchronization task")??;

        Ok(())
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
    let ldap = spawn_ldap_task(config.ldap, db.clone(), shutdown.clone());
    let badges = spawn_badge_task(config.badges, db.clone(), shutdown);
    let access = AccessCache::new(db.clone());
    (AuthState { db, access }, AuthTasks { ldap, badges })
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
        .route("/badge", routing::post(badge))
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

        /// Rights are checked on every request: a role raised beyond what
        /// badges allow ends the badge session.
        #[tokio::test]
        async fn badge_session_with_higher_role() {
            let store = MemoryStore::default();
            let session_id = create_session(&store, session_user()).await;
            let access = UserAccess::Granted {
                role: Role::Supervisor,
                scope: Scope::Global,
            };

            let res = send(&store, access, Some(session_id)).await;

            assert_eq!(res.status(), StatusCode::FORBIDDEN);
            assert_eq!(body(res).await, "role requires SSO login");
            let session = store
                .load(&session_id)
                .await
                .expect("loading session should not fail");
            assert!(session.is_none(), "session should be deleted");
        }

        #[tokio::test]
        async fn sso_session_with_higher_role() {
            let store = MemoryStore::default();
            let user = session_user_logged_at("sso", Timestamp::now());
            let session_id = create_session(&store, user).await;
            let access = UserAccess::Granted {
                role: Role::Supervisor,
                scope: Scope::Global,
            };

            let res = send(&store, access, Some(session_id)).await;

            assert_eq!(res.status(), StatusCode::OK);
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

    mod check_badge_lookup {
        use super::*;

        #[test]
        fn stale_is_service_unavailable() {
            let res = check_badge_lookup(BadgeLookup::Stale).unwrap_err();

            assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
        }

        #[tokio::test]
        async fn not_found_is_forbidden() {
            let res = check_badge_lookup(BadgeLookup::NotFound).unwrap_err();

            assert_eq!(res.status(), StatusCode::FORBIDDEN);
            assert_eq!(body(res).await, "user badge not found");
        }

        #[tokio::test]
        async fn disabled_is_forbidden() {
            let lookup = BadgeLookup::Disabled {
                employee_id: "12345".to_owned(),
            };

            let res = check_badge_lookup(lookup).unwrap_err();

            assert_eq!(res.status(), StatusCode::FORBIDDEN);
            assert_eq!(body(res).await, "user badge disabled");
        }

        #[test]
        fn found_returns_user() {
            let lookup = BadgeLookup::Found {
                employee_id: "12345".to_owned(),
                display_name: "John Doe".to_owned(),
            };

            let user = check_badge_lookup(lookup)
                .map_err(|res| res.status())
                .expect("found badge should be accepted");

            assert_eq!(user, ("12345".to_owned(), "John Doe".to_owned()));
        }
    }

    mod badge_handler {
        use axum::http::header::{CONTENT_TYPE, SET_COOKIE};

        use super::*;

        /// Send a badge login request with provided UID.
        ///
        /// The database client targets no server: only requests rejected
        /// before any query can succeed.
        async fn send(uid: &str) -> Response {
            let db = Database::from_client(Default::default());
            let access = AccessCache::new(db.clone());
            let req = Request::post("/")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "uid": uid }).to_string()))
                .expect("building the request should not fail");

            Router::new()
                .route("/", routing::post(badge))
                .with_state(AuthState { db, access })
                .layer(SessionManagerLayer::new(MemoryStore::default()))
                .oneshot(req)
                .await
                .expect("handler should not fail")
        }

        /// Assert that the UID is rejected as a bad request, without session.
        async fn assert_bad_request(uid: &str) {
            let res = send(uid).await;

            assert_eq!(res.status(), StatusCode::BAD_REQUEST);
            assert!(
                res.headers().get(SET_COOKIE).is_none(),
                "no session should be created"
            );
            assert_eq!(
                body(res).await,
                format!("invalid badge UID {uid:?} (expected 14 hexadecimal digits)")
            );
        }

        #[tokio::test]
        async fn empty_uid_is_bad_request() {
            assert_bad_request("").await;
        }

        #[tokio::test]
        async fn too_short_uid_is_bad_request() {
            assert_bad_request("04A1B2C3D4E5").await;
        }

        #[tokio::test]
        async fn non_hexadecimal_uid_is_bad_request() {
            assert_bad_request("04A1B2C3D4E5G6").await;
        }

        #[tokio::test]
        async fn uid_with_whitespace_is_bad_request() {
            assert_bad_request(" 4A1B2C3D4E5F6").await;
        }
    }

    mod badge_login {
        use std::assert_matches;

        use axum::http::header::{CONTENT_TYPE, SET_COOKIE};
        use indoc::indoc;

        use super::*;
        use crate::auth::access::{Role, Scope};
        use crate::auth::users::{UserAccess, lookup_access};
        use crate::test_support::TestDb;

        /// Badge UID, in ISO byte order as sent by readers.
        const UID: &str = "04A1B2C3D4E5F6";
        /// Big-endian value of the UID in ISO byte order, as stored.
        const UID_VALUE: u64 = 0x04A1B2C3D4E5F6;

        /// Insert a fresh badges snapshot with the test badge, whose holder
        /// has a raw employee ID matching [`EMPLOYEE_ID`] once normalized.
        async fn insert_badge(db: &TestDb) {
            db.client()
                .query(indoc! {"
                    INSERT INTO badges
                        (uid, badge_number, employee_id, display_name, enabled, synchronized_at)
                    VALUES (?, 1001, ' 0012345 ', 'John Doe', true, now())
                "})
                .bind(UID_VALUE)
                .execute()
                .await
                .expect("inserting badge should not fail");
        }

        /// Insert a `users` row for the test user, with global scope.
        async fn insert_user(db: &TestDb, enabled: bool, role: &str) {
            db.client()
                .query(indoc! {"
                    INSERT INTO users
                        (employee_id, enabled, role, scope_type, line_ids, updated_by)
                    VALUES (?, ?, ?, 'Global', [], 'test')
                "})
                .bind(EMPLOYEE_ID)
                .bind(enabled)
                .bind(role)
                .execute()
                .await
                .expect("inserting user should not fail");
        }

        /// Build the authentication router on the test database.
        fn test_router(db: &TestDb, store: &MemoryStore) -> Router {
            let db = Database::from_client(db.client().clone());
            let access = AccessCache::new(db.clone());
            router()
                .with_state(AuthState { db, access })
                .layer(SessionManagerLayer::new(store.clone()))
        }

        async fn send(router: &Router, req: Request<Body>) -> Response {
            router
                .clone()
                .oneshot(req)
                .await
                .expect("handler should not fail")
        }

        /// Send a badge login request for the test badge.
        async fn login(router: &Router) -> Response {
            let req = Request::post("/badge")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "uid": UID }).to_string()))
                .expect("building the request should not fail");
            send(router, req).await
        }

        /// Session cookie set by a response, as a `Cookie` header value.
        fn session_cookie(res: &Response) -> String {
            let set_cookie = res
                .headers()
                .get(SET_COOKIE)
                .expect("session cookie should be set")
                .to_str()
                .expect("session cookie should be valid text");
            set_cookie
                .split(';')
                .next()
                .expect("session cookie should have a value")
                .to_owned()
        }

        async fn lookup(db: &TestDb) -> UserAccess {
            lookup_access(db.client(), EMPLOYEE_ID)
                .await
                .expect("lookup should not fail")
        }

        /// The registration must also reach the access cache: the request
        /// following the login must not be denied.
        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn first_login_registers_operator() {
            let db = TestDb::new().await;
            insert_badge(&db).await;
            let store = MemoryStore::default();
            let router = test_router(&db, &store);

            let res = login(&router).await;

            assert_eq!(res.status(), StatusCode::OK);
            let cookie = session_cookie(&res);
            assert_eq!(
                body(res).await,
                concat!(
                    r#"{"employeeId":"12345","displayName":"John Doe","authMethod":"badge","#,
                    r#""role":"operator","scope":{"type":"lines","lineIds":[]}}"#,
                )
            );
            assert_matches!(
                lookup(&db).await,
                UserAccess::Granted { role: Role::Operator, scope: Scope::Lines(lines) }
                    if lines.is_empty()
            );

            let req = Request::get("/me")
                .header(COOKIE, cookie)
                .body(Body::empty())
                .expect("building the request should not fail");
            let res = send(&router, req).await;
            assert_eq!(res.status(), StatusCode::OK);
            db.drop().await;
        }

        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn granted_role_is_kept() {
            let db = TestDb::new().await;
            insert_badge(&db).await;
            insert_user(&db, true, "LineLeader").await;
            let store = MemoryStore::default();

            let res = login(&test_router(&db, &store)).await;

            assert_eq!(res.status(), StatusCode::OK);
            assert_matches!(
                lookup(&db).await,
                UserAccess::Granted {
                    role: Role::LineLeader,
                    scope: Scope::Global
                }
            );
            db.drop().await;
        }

        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn higher_role_is_forbidden() {
            let db = TestDb::new().await;
            insert_badge(&db).await;
            insert_user(&db, true, "Supervisor").await;
            let store = MemoryStore::default();

            let res = login(&test_router(&db, &store)).await;

            assert_eq!(res.status(), StatusCode::FORBIDDEN);
            assert!(
                res.headers().get(SET_COOKIE).is_none(),
                "no session should be created"
            );
            assert_eq!(body(res).await, "role requires SSO login");
            assert_matches!(
                lookup(&db).await,
                UserAccess::Granted {
                    role: Role::Supervisor,
                    ..
                }
            );
            db.drop().await;
        }

        /// A disabled user must not be registered again as an operator.
        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn disabled_access_is_forbidden() {
            let db = TestDb::new().await;
            insert_badge(&db).await;
            insert_user(&db, false, "Operator").await;
            let store = MemoryStore::default();

            let res = login(&test_router(&db, &store)).await;

            assert_eq!(res.status(), StatusCode::FORBIDDEN);
            assert_eq!(body(res).await, "no application access");
            assert_matches!(lookup(&db).await, UserAccess::Disabled);
            db.drop().await;
        }
    }

    mod auth_tasks_join {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        use anyhow::anyhow;

        use super::*;

        fn succeeding() -> JoinHandle<anyhow::Result<()>> {
            tokio::spawn(async { Ok(()) })
        }

        fn failing(msg: &'static str) -> JoinHandle<anyhow::Result<()>> {
            tokio::spawn(async move { Err(anyhow!(msg)) })
        }

        fn panicking() -> JoinHandle<anyhow::Result<()>> {
            tokio::spawn(async { panic!("task panicked") })
        }

        #[tokio::test]
        async fn all_tasks_succeed() {
            let tasks = AuthTasks {
                ldap: succeeding(),
                badges: succeeding(),
            };

            tasks.join().await.expect("join should succeed");
        }

        #[tokio::test]
        async fn ldap_task_error_is_returned() {
            let tasks = AuthTasks {
                ldap: failing("LDAP failure"),
                badges: succeeding(),
            };

            let err = tasks.join().await.unwrap_err();

            assert_eq!(err.to_string(), "LDAP failure");
        }

        #[tokio::test]
        async fn badges_task_error_is_returned() {
            let tasks = AuthTasks {
                ldap: succeeding(),
                badges: failing("badges failure"),
            };

            let err = tasks.join().await.unwrap_err();

            assert_eq!(err.to_string(), "badges failure");
        }

        #[tokio::test]
        async fn ldap_task_panic_is_reported() {
            let tasks = AuthTasks {
                ldap: panicking(),
                badges: succeeding(),
            };

            let err = tasks.join().await.unwrap_err();

            assert_eq!(err.to_string(), "Failed to join LDAP synchronization task");
        }

        #[tokio::test]
        async fn badges_task_panic_is_reported() {
            let tasks = AuthTasks {
                ldap: succeeding(),
                badges: panicking(),
            };

            let err = tasks.join().await.unwrap_err();

            assert_eq!(
                err.to_string(),
                "Failed to join badges synchronization task"
            );
        }

        /// A failing task must not leave the other one detached.
        #[tokio::test]
        async fn waits_for_all_tasks_even_if_one_fails() {
            let badges_done = Arc::new(AtomicBool::new(false));
            let badges = tokio::spawn({
                let badges_done = Arc::clone(&badges_done);
                async move {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    badges_done.store(true, Ordering::SeqCst);
                    Ok(())
                }
            });
            let tasks = AuthTasks {
                ldap: failing("LDAP failure"),
                badges,
            };

            tasks.join().await.unwrap_err();

            assert!(
                badges_done.load(Ordering::SeqCst),
                "badges task should have been awaited"
            );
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
