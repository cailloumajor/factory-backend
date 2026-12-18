//! Administration routes, reserved to administrators logged in with SSO.

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
use axum::{Router, middleware, routing};

use crate::auth::{AdminUser, AuthState};
use crate::db::Database;

mod users;

/// Shared state for administration routes.
#[derive(Clone)]
pub(crate) struct AdminState {
    db: Database,
    auth: AuthState,
}

impl AdminState {
    /// Create a new [`AdminState`] from provided [`Database`] and [`AuthState`].
    pub(crate) fn new(db: Database, auth: AuthState) -> Self {
        Self { db, auth }
    }
}

/// Build the administration router, to be nested under `/admin`.
pub(crate) fn router(state: AdminState) -> Router {
    protect(
        Router::new()
            .route("/users", routing::get(users::list))
            .with_state(state.clone()),
        state.auth,
    )
}

/// Protect the provided `router`, requiring administration rights.
///
/// Only the routes already in `router` are protected: routes added to the
/// returned router are not.
fn protect(router: Router, auth: AuthState) -> Router {
    router.route_layer(middleware::from_fn_with_state(auth, require_admin))
}

/// Require administration rights and expose the authenticated administrator to
/// downstream handlers.
async fn require_admin(admin: AdminUser, mut req: Request, next: Next) -> Response {
    req.extensions_mut().insert(admin);
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::header::COOKIE;
    use axum::http::{Request, StatusCode};
    use axum::response::Response;
    use axum::{Router, routing};
    use indoc::indoc;
    use serde_json::{Value, json};
    use time::Timestamp;
    use tower::ServiceExt;
    use tower_sessions::{MemoryStore, SessionManagerLayer};

    use super::*;
    use crate::auth::AuthState;
    use crate::auth::test_support::{EMPLOYEE_ID, create_session, session_user_logged_at};
    use crate::db::Database;
    use crate::test_support::{TestDb, body};

    /// Insert a `users` row.
    async fn insert_user(
        db: &TestDb,
        employee_id: &str,
        enabled: bool,
        role: &str,
        (scope_type, line_ids): (&str, &[&str]),
        updated_at: &str,
    ) {
        db.client()
            .query(indoc! {"
                INSERT INTO users
                    (employee_id, enabled, role, scope_type, line_ids, updated_at, updated_by)
                VALUES (?, ?, ?, ?, ?, ?, 'test')
            "})
            .bind(employee_id)
            .bind(enabled)
            .bind(role)
            .bind(scope_type)
            .bind(line_ids)
            .bind(updated_at)
            .execute()
            .await
            .expect("inserting user should not fail");
    }

    /// Insert a user in a fresh LDAP users snapshot.
    async fn insert_ldap_user(db: &TestDb, employee_id: &str, display_name: &str) {
        db.client()
            .query(indoc! {"
                INSERT INTO ldap_users
                    (employee_id, principal, display_name, enabled, synchronized_at)
                VALUES (?, concat(?, '@EXAMPLE.COM'), ?, true, now())
            "})
            .bind(employee_id)
            .bind(employee_id)
            .bind(display_name)
            .execute()
            .await
            .expect("inserting LDAP user should not fail");
    }

    /// Insert a badge in a fresh badges snapshot.
    async fn insert_badge(db: &TestDb, uid: u64, employee_id: &str, display_name: &str) {
        db.client()
            .query(indoc! {"
                INSERT INTO badges
                    (uid, badge_number, employee_id, display_name, enabled, synchronized_at)
                VALUES (?, 1001, ?, ?, true, now())
            "})
            .bind(uid)
            .bind(employee_id)
            .bind(display_name)
            .execute()
            .await
            .expect("inserting badge should not fail");
    }

    /// Administration state on the test database.
    fn test_state(db: &TestDb) -> AdminState {
        let db = Database::from_client(db.client().clone());
        let auth = AuthState::new(db.clone());
        AdminState::new(db, auth)
    }

    /// Send a `GET` request on provided router, with a session of the test
    /// user logged in with SSO, if any.
    async fn get_with(router: Router, uri: &str, logged: bool) -> Response {
        let store = MemoryStore::default();
        let mut req = Request::get(uri);
        if logged {
            let user = session_user_logged_at("sso", Timestamp::now());
            let session_id = create_session(&store, user).await;
            req = req.header(COOKIE, format!("id={session_id}"));
        }
        let req = req
            .body(Body::empty())
            .expect("building the request should not fail");

        router
            .layer(SessionManagerLayer::new(store))
            .oneshot(req)
            .await
            .expect("handler should not fail")
    }

    /// Send a `GET` request on the administration router.
    async fn get(db: &TestDb, uri: &str, logged: bool) -> Response {
        get_with(router(test_state(db)), uri, logged).await
    }

    /// Read a JSON response body.
    async fn json_body(res: Response) -> Value {
        serde_json::from_slice(&body(res).await).expect("body should be JSON")
    }

    const GLOBAL: (&str, &[&str]) = ("Global", &[]);

    /// The administration routes are protected as a whole, so that a route
    /// whose handler doesn't extract [`AdminUser`] is protected anyway.
    mod protection {
        use super::*;

        /// Send a `GET` request on a protected probe route, whose handler
        /// extracts nothing.
        async fn get_probe(db: &TestDb, logged: bool) -> Response {
            let state = test_state(db);
            let router = Router::new().route("/probe", routing::get(async || "ok"));
            get_with(protect(router, state.auth), "/probe", logged).await
        }

        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn no_session_is_unauthorized() {
            let db = TestDb::new().await;

            let res = get_probe(&db, false).await;

            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
            db.drop().await;
        }

        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn non_admin_is_forbidden() {
            let db = TestDb::new().await;
            insert_user(
                &db,
                EMPLOYEE_ID,
                true,
                "Supervisor",
                GLOBAL,
                "2026-01-01 00:00:00",
            )
            .await;

            let res = get_probe(&db, true).await;

            assert_eq!(res.status(), StatusCode::FORBIDDEN);
            db.drop().await;
        }

        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn admin_is_accepted() {
            let db = TestDb::new().await;
            insert_user(
                &db,
                EMPLOYEE_ID,
                true,
                "Admin",
                GLOBAL,
                "2026-01-01 00:00:00",
            )
            .await;

            let res = get_probe(&db, true).await;

            assert_eq!(res.status(), StatusCode::OK);
            db.drop().await;
        }
    }

    mod list_users {
        use super::*;

        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn no_session_is_unauthorized() {
            let db = TestDb::new().await;

            let res = get(&db, "/users", false).await;

            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
            db.drop().await;
        }

        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn non_admin_is_forbidden() {
            let db = TestDb::new().await;
            insert_user(
                &db,
                EMPLOYEE_ID,
                true,
                "Supervisor",
                GLOBAL,
                "2026-01-01 00:00:00",
            )
            .await;

            let res = get(&db, "/users", true).await;

            assert_eq!(res.status(), StatusCode::FORBIDDEN);
            db.drop().await;
        }

        /// Users are listed with their current rights only, ordered by
        /// employee ID. Display names come from the LDAP snapshot, else from
        /// the badges snapshot, matched on normalized employee IDs.
        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn lists_current_users() {
            let db = TestDb::new().await;
            // The administrator, named in both snapshots: LDAP wins.
            insert_user(
                &db,
                EMPLOYEE_ID,
                true,
                "Admin",
                GLOBAL,
                "2026-01-01 00:00:00",
            )
            .await;
            insert_ldap_user(&db, EMPLOYEE_ID, "John Doe").await;
            insert_badge(&db, 1, " 0012345", "DOE John").await;
            // An operator named by badge only, whose previous row is superseded.
            let lines = ("Lines", &["L1", "L2"][..]);
            insert_user(
                &db,
                "23456",
                true,
                "Supervisor",
                lines,
                "2026-01-01 00:00:00",
            )
            .await;
            insert_user(&db, "23456", true, "Operator", lines, "2026-01-02 00:00:00").await;
            insert_badge(&db, 2, "0023456", "ROE Jane").await;
            // A disabled user, absent from both snapshots.
            insert_user(
                &db,
                "34567",
                false,
                "Quality",
                GLOBAL,
                "2026-01-03 12:30:00",
            )
            .await;

            let res = get(&db, "/users", true).await;

            assert_eq!(res.status(), StatusCode::OK);
            assert_eq!(
                json_body(res).await,
                json!([
                    {
                        "employeeId": "12345",
                        "displayName": "John Doe",
                        "enabled": true,
                        "role": "admin",
                        "scope": { "type": "global" },
                        "updatedAt": "2026-01-01T00:00:00Z",
                        "updatedBy": "test",
                    },
                    {
                        "employeeId": "23456",
                        "displayName": "ROE Jane",
                        "enabled": true,
                        "role": "operator",
                        "scope": { "type": "lines", "lineIds": ["L1", "L2"] },
                        "updatedAt": "2026-01-02T00:00:00Z",
                        "updatedBy": "test",
                    },
                    {
                        "employeeId": "34567",
                        "displayName": null,
                        "enabled": false,
                        "role": "quality",
                        "scope": { "type": "global" },
                        "updatedAt": "2026-01-03T12:30:00Z",
                        "updatedBy": "test",
                    },
                ])
            );
            db.drop().await;
        }
    }
}
