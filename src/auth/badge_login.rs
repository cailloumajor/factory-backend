//! Badge login, from line-side stations.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum_extra::response::InternalServerError;
use serde::Deserialize;
use time::Timestamp;
use tower_sessions::Session;
use tracing::field::{Empty, display};
use tracing::{Span, error, info, instrument, warn};

use super::AuthState;
use super::badge::{self, BadgeLookup, Uid};
use super::current_user::{CurrentUser, check_application_access};
use super::session::{self, AuthMethod, SessionUser};
use super::users::{self, UserAccess};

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
pub(super) struct BadgeRequest {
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
pub(super) async fn handler(
    State(auth): State<AuthState>,
    session: Session,
    Json(req): Json<BadgeRequest>,
) -> Result<Json<CurrentUser>, Response> {
    let uid = Uid::from_iso_hex(&req.uid).map_err(|err| {
        info!(msg = "invalid badge UID", %err);
        (StatusCode::BAD_REQUEST, err.to_string()).into_response()
    })?;
    Span::current().record("uid", display(uid));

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

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::body::Body;
    use axum::http::Request;
    use axum::http::header::COOKIE;
    use axum::routing;
    use serde_json::json;
    use tower::ServiceExt;
    use tower_sessions::{MemoryStore, SessionManagerLayer};

    use super::*;
    use crate::auth::access::AccessCache;
    use crate::auth::router;
    use crate::auth::session::test_fixtures::EMPLOYEE_ID;
    use crate::db::Database;
    use crate::test_support::body;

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

    mod invalid_uid {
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
                .route("/", routing::post(handler))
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

    mod integration {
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
}
