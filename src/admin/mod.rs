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
            .route(
                "/users/{employee_id}",
                routing::get(users::show).put(users::update),
            )
            .route(
                "/users/{employee_id}/history",
                routing::get(users::access_history),
            )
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
    use crate::auth::test_support::{
        EMPLOYEE_ID, create_session, session_of, session_user_logged_at,
    };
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

    mod get_user {
        use super::*;

        /// Employee ID of the user to get.
        const TARGET: &str = "23456";

        /// Only the requested user is returned, with their current rights.
        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn returns_current_rights() {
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
            let lines = ("Lines", &["L1", "L2"][..]);
            insert_user(
                &db,
                TARGET,
                true,
                "Supervisor",
                lines,
                "2026-01-01 00:00:00",
            )
            .await;
            insert_user(&db, TARGET, true, "Operator", lines, "2026-01-02 00:00:00").await;
            insert_badge(&db, 2, "0023456", "ROE Jane").await;

            let res = get(&db, &format!("/users/{TARGET}"), true).await;

            assert_eq!(res.status(), StatusCode::OK);
            assert_eq!(
                json_body(res).await,
                json!({
                    "employeeId": TARGET,
                    "displayName": "ROE Jane",
                    "enabled": true,
                    "role": "operator",
                    "scope": { "type": "lines", "lineIds": ["L1", "L2"] },
                    "updatedAt": "2026-01-02T00:00:00Z",
                    "updatedBy": "test",
                })
            );
            db.drop().await;
        }

        /// A user known from the directory only has no rights yet: they are
        /// not found, rather than returned without rights.
        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn user_without_rights_is_not_found() {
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
            insert_ldap_user(&db, TARGET, "Jane Roe").await;

            let res = get(&db, &format!("/users/{TARGET}"), true).await;

            assert_eq!(res.status(), StatusCode::NOT_FOUND);
            assert_eq!(body(res).await, "user not found");
            db.drop().await;
        }
    }

    mod user_history {
        use super::*;

        /// Employee ID of the user whose history is requested.
        const TARGET: &str = "23456";

        /// Every version of the rights of the requested user is returned,
        /// newest first, whatever the insertion order.
        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn returns_rights_newest_first() {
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
            let lines = ("Lines", &["L1"][..]);
            insert_user(&db, TARGET, false, "Operator", lines, "2026-01-03 12:30:00").await;
            insert_user(&db, TARGET, true, "Operator", lines, "2026-01-02 00:00:00").await;
            // Registration at first badge login, by another author.
            db.client()
                .query(indoc! {"
                    INSERT INTO users
                        (employee_id, enabled, role, scope_type, line_ids, updated_at, updated_by)
                    VALUES (?, true, 'Operator', 'Lines', [], '2026-01-01 08:00:00', 'badge-login')
                "})
                .bind(TARGET)
                .execute()
                .await
                .expect("inserting registration should not fail");

            let res = get(&db, &format!("/users/{TARGET}/history"), true).await;

            assert_eq!(res.status(), StatusCode::OK);
            assert_eq!(
                json_body(res).await,
                json!([
                    {
                        "enabled": false,
                        "role": "operator",
                        "scope": { "type": "lines", "lineIds": ["L1"] },
                        "updatedAt": "2026-01-03T12:30:00Z",
                        "updatedBy": "test",
                    },
                    {
                        "enabled": true,
                        "role": "operator",
                        "scope": { "type": "lines", "lineIds": ["L1"] },
                        "updatedAt": "2026-01-02T00:00:00Z",
                        "updatedBy": "test",
                    },
                    {
                        "enabled": true,
                        "role": "operator",
                        "scope": { "type": "lines", "lineIds": [] },
                        "updatedAt": "2026-01-01T08:00:00Z",
                        "updatedBy": "badge-login",
                    },
                ])
            );
            db.drop().await;
        }

        /// A user who never had rights has no history: they are not found,
        /// as with `GET /admin/users/{employeeId}`.
        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn user_without_rights_is_not_found() {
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
            insert_ldap_user(&db, TARGET, "Jane Roe").await;

            let res = get(&db, &format!("/users/{TARGET}/history"), true).await;

            assert_eq!(res.status(), StatusCode::NOT_FOUND);
            assert_eq!(body(res).await, "user not found");
            db.drop().await;
        }
    }

    mod update_user {
        use axum::http::header::CONTENT_TYPE;

        use super::*;

        /// Employee ID of the user whose rights are updated.
        const TARGET: &str = "23456";

        /// Insert the administrator sending the requests.
        async fn insert_admin(db: &TestDb) {
            insert_user(
                db,
                EMPLOYEE_ID,
                true,
                "Admin",
                GLOBAL,
                "2026-01-01 00:00:00",
            )
            .await;
        }

        /// Build a `PUT` request updating provided user, with a session of
        /// provided user logged in with SSO.
        async fn put_request(
            store: &MemoryStore,
            logged: &str,
            employee_id: &str,
            body: Value,
        ) -> Request<Body> {
            let session_id = create_session(store, session_of(logged, "sso")).await;
            Request::put(format!("/admin/users/{employee_id}"))
                .header(COOKIE, format!("id={session_id}"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .expect("building the request should not fail")
        }

        /// Application router, with the authentication and administration
        /// routes sharing provided state and session store.
        fn app(state: AdminState, store: &MemoryStore) -> Router {
            Router::new()
                .nest("/auth", crate::auth::router(state.auth.clone()))
                .nest("/admin", router(state))
                .layer(SessionManagerLayer::new(store.clone()))
        }

        async fn send(app: &Router, req: Request<Body>) -> Response {
            app.clone()
                .oneshot(req)
                .await
                .expect("handler should not fail")
        }

        /// Update provided user as the administrator.
        async fn put(db: &TestDb, employee_id: &str, body: Value) -> Response {
            let store = MemoryStore::default();
            let req = put_request(&store, EMPLOYEE_ID, employee_id, body).await;
            send(&app(test_state(db), &store), req).await
        }

        /// Number of `users` rows of provided user.
        async fn row_count(db: &TestDb, employee_id: &str) -> u64 {
            db.client()
                .query("SELECT count() FROM users WHERE employee_id = ?")
                .bind(employee_id)
                .fetch_one::<u64>()
                .await
                .expect("counting rows should not fail")
        }

        /// Listed entry of provided user.
        async fn listed(db: &TestDb, employee_id: &str) -> Value {
            let res = get(db, "/users", true).await;
            assert_eq!(res.status(), StatusCode::OK);
            let Value::Array(users) = json_body(res).await else {
                panic!("users list should be an array");
            };
            users
                .into_iter()
                .find(|user| user["employeeId"] == employee_id)
                .expect("user should be listed")
        }

        /// Assert that the response is an unprocessable entity with provided
        /// message, and that no row was inserted for provided user.
        async fn assert_rejected(
            db: &TestDb,
            res: Response,
            employee_id: &str,
            rows: u64,
            msg: &str,
        ) {
            assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(body(res).await, msg);
            assert_eq!(
                row_count(db, employee_id).await,
                rows,
                "no row should be inserted"
            );
        }

        /// A new row is inserted, authored by the administrator: the history
        /// of rights is kept.
        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn updates_rights() {
            let db = TestDb::new().await;
            insert_admin(&db).await;
            insert_user(
                &db,
                TARGET,
                true,
                "Operator",
                ("Lines", &["L1"]),
                "2026-01-01 00:00:00",
            )
            .await;
            insert_badge(&db, 2, TARGET, "ROE Jane").await;
            let body = json!({
                "enabled": true,
                "role": "lineLeader",
                "scope": { "type": "lines", "lineIds": ["L1", "L2"] },
            });

            let res = put(&db, TARGET, body).await;

            assert_eq!(res.status(), StatusCode::OK);
            let mut entry = json_body(res).await;
            assert!(entry["updatedAt"].is_string(), "update time should be set");
            entry["updatedAt"] = Value::Null;
            assert_eq!(
                entry,
                json!({
                    "employeeId": TARGET,
                    "displayName": "ROE Jane",
                    "enabled": true,
                    "role": "lineLeader",
                    "scope": { "type": "lines", "lineIds": ["L1", "L2"] },
                    "updatedAt": null,
                    "updatedBy": EMPLOYEE_ID,
                })
            );
            assert_eq!(listed(&db, TARGET).await["role"], "lineLeader");
            assert_eq!(row_count(&db, TARGET).await, 2);
            db.drop().await;
        }

        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn grants_rights_to_new_user() {
            let db = TestDb::new().await;
            insert_admin(&db).await;
            insert_ldap_user(&db, TARGET, "Jane Roe").await;
            let body =
                json!({ "enabled": true, "role": "supervisor", "scope": { "type": "global" } });

            let res = put(&db, TARGET, body).await;

            assert_eq!(res.status(), StatusCode::OK);
            let entry = listed(&db, TARGET).await;
            assert_eq!(entry["role"], "supervisor");
            assert_eq!(entry["scope"], json!({ "type": "global" }));
            db.drop().await;
        }

        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn disables_user() {
            let db = TestDb::new().await;
            insert_admin(&db).await;
            insert_user(
                &db,
                TARGET,
                true,
                "Operator",
                ("Lines", &["L1"]),
                "2026-01-01 00:00:00",
            )
            .await;
            let body = json!({
                "enabled": false,
                "role": "operator",
                "scope": { "type": "lines", "lineIds": ["L1"] },
            });

            let res = put(&db, TARGET, body).await;

            assert_eq!(res.status(), StatusCode::OK);
            assert_eq!(listed(&db, TARGET).await["enabled"], false);
            db.drop().await;
        }

        /// Users registered at their first badge login wait for their lines
        /// as operators without any line.
        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn operator_may_have_no_line() {
            let db = TestDb::new().await;
            insert_admin(&db).await;
            let body = json!({
                "enabled": true,
                "role": "operator",
                "scope": { "type": "lines", "lineIds": [] },
            });

            let res = put(&db, TARGET, body).await;

            assert_eq!(res.status(), StatusCode::OK);
            db.drop().await;
        }

        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn other_roles_need_lines() {
            let db = TestDb::new().await;
            insert_admin(&db).await;
            let body = json!({
                "enabled": true,
                "role": "lineLeader",
                "scope": { "type": "lines", "lineIds": [] },
            });

            let res = put(&db, TARGET, body).await;

            assert_rejected(
                &db,
                res,
                TARGET,
                0,
                "lines scope requires at least one line",
            )
            .await;
            db.drop().await;
        }

        /// Roles above line leader are denied with badges: they are only
        /// usable with an Active Directory account.
        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn higher_role_requires_directory_account() {
            let db = TestDb::new().await;
            insert_admin(&db).await;
            insert_badge(&db, 2, TARGET, "ROE Jane").await;
            let body =
                json!({ "enabled": true, "role": "supervisor", "scope": { "type": "global" } });

            let res = put(&db, TARGET, body).await;

            assert_rejected(&db, res, TARGET, 0, "role requires a directory account").await;
            db.drop().await;
        }

        /// Directory accounts are matched on normalized employee IDs.
        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn directory_account_is_matched_on_normalized_employee_id() {
            let db = TestDb::new().await;
            insert_admin(&db).await;
            insert_ldap_user(&db, " 0023456", "Jane Roe").await;
            let body =
                json!({ "enabled": true, "role": "supervisor", "scope": { "type": "global" } });

            let res = put(&db, TARGET, body).await;

            assert_eq!(res.status(), StatusCode::OK);
            db.drop().await;
        }

        /// Administrators can't lock themselves out, which also guarantees
        /// that an enabled administrator remains.
        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn own_administration_rights_cannot_be_removed() {
            let db = TestDb::new().await;
            insert_admin(&db).await;
            insert_ldap_user(&db, EMPLOYEE_ID, "John Doe").await;
            let bodies = [
                json!({ "enabled": false, "role": "admin", "scope": { "type": "global" } }),
                json!({ "enabled": true, "role": "supervisor", "scope": { "type": "global" } }),
            ];

            for body in bodies {
                let res = put(&db, EMPLOYEE_ID, body).await;

                assert_rejected(
                    &db,
                    res,
                    EMPLOYEE_ID,
                    1,
                    "cannot remove own administration rights",
                )
                .await;
            }
            db.drop().await;
        }

        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn own_scope_can_be_changed() {
            let db = TestDb::new().await;
            insert_admin(&db).await;
            insert_ldap_user(&db, EMPLOYEE_ID, "John Doe").await;
            let body = json!({
                "enabled": true,
                "role": "admin",
                "scope": { "type": "lines", "lineIds": ["L1"] },
            });

            let res = put(&db, EMPLOYEE_ID, body).await;

            assert_eq!(res.status(), StatusCode::OK);
            db.drop().await;
        }

        /// `users` stores normalized employee IDs: others would create rows
        /// that no lookup matches.
        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn non_normalized_employee_id_is_rejected() {
            let db = TestDb::new().await;
            insert_admin(&db).await;
            let body =
                json!({ "enabled": true, "role": "operator", "scope": { "type": "global" } });

            let res = put(&db, "0023456", body).await;

            assert_rejected(&db, res, "0023456", 0, "employee ID must be normalized").await;
            db.drop().await;
        }

        /// The access cache is updated: the change applies to the next request
        /// of the user, rather than after the cache time-to-live.
        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn change_applies_immediately() {
            let db = TestDb::new().await;
            insert_admin(&db).await;
            insert_user(
                &db,
                TARGET,
                true,
                "Operator",
                ("Lines", &["L1"]),
                "2026-01-01 00:00:00",
            )
            .await;
            let store = MemoryStore::default();
            let app = app(test_state(&db), &store);
            let target_session = create_session(&store, session_of(TARGET, "badge")).await;
            let me = || {
                Request::get("/auth/me")
                    .header(COOKIE, format!("id={target_session}"))
                    .body(Body::empty())
                    .expect("building the request should not fail")
            };
            // Cache the current rights of the user.
            assert_eq!(send(&app, me()).await.status(), StatusCode::OK);
            let body = json!({
                "enabled": false,
                "role": "operator",
                "scope": { "type": "lines", "lineIds": ["L1"] },
            });
            let req = put_request(&store, EMPLOYEE_ID, TARGET, body).await;
            assert_eq!(send(&app, req).await.status(), StatusCode::OK);

            let res = send(&app, me()).await;

            assert_eq!(res.status(), StatusCode::FORBIDDEN);
            db.drop().await;
        }
    }
}
