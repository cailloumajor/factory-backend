use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json, Router, routing};
use axum_extra::response::InternalServerError;
use tracing::field::Empty;
use tracing::{Span, error, info, instrument, warn};

use crate::auth::AdminUser;
use crate::users::{self, AccessChange, AccessUpdate, Role, Scope, UserEntry};

use super::AdminState;

/// Build the users administration router, to be nested under `/users`.
pub(super) fn router() -> Router<AdminState> {
    Router::new()
        .route("/", routing::get(list))
        .route("/{employee_id}", routing::get(show).put(update))
        .route("/{employee_id}/history", routing::get(access_history))
}

/// Users list request handler.
#[instrument(name = "admin_list_users_handler", skip_all)]
async fn list(State(state): State<AdminState>) -> Result<Json<Vec<UserEntry>>, Response> {
    let users = users::list_users(&state.db.client())
        .await
        .map_err(|err| InternalServerError(err).into_response())?;

    Ok(Json(users))
}

/// Get the user with provided employee ID.
#[instrument(name = "admin_show_user_handler", skip_all, fields(employee_id = Empty))]
async fn show(
    State(state): State<AdminState>,
    Path(employee_id): Path<String>,
) -> Result<Json<UserEntry>, Response> {
    Span::current().record("employee_id", employee_id.as_str());

    let user = users::get_user(&state.db.client(), &employee_id)
        .await
        .map_err(|err| InternalServerError(err).into_response())?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "user not found").into_response())?;

    Ok(Json(user))
}

/// Update the access rights of a user.
#[instrument(
    name = "admin_update_user_handler",
    skip_all,
    fields(admin = Empty, employee_id = Empty)
)]
async fn update(
    State(state): State<AdminState>,
    Extension(admin): Extension<AdminUser>,
    Path(employee_id): Path<String>,
    Json(update): Json<AccessUpdate>,
) -> Result<Json<UserEntry>, Response> {
    Span::current().record("admin", admin.employee_id());
    Span::current().record("employee_id", employee_id.as_str());

    // Reject non normalized `employee_id`.
    if employee_id.trim().trim_start_matches('0') != employee_id {
        const MSG: &str = "employee ID must be normalized";
        warn!(msg = MSG);
        return Err((StatusCode::UNPROCESSABLE_ENTITY, MSG).into_response());
    }

    // Reject empty lines scope.
    if update.role != Role::Operator
        && let Scope::Lines(lines) = &update.scope
        && lines.is_empty()
    {
        const MSG: &str = "lines scope requires at least one line";
        info!(msg = MSG);
        return Err((StatusCode::UNPROCESSABLE_ENTITY, MSG).into_response());
    }

    // Reject removing of own administration rights.
    if employee_id == admin.employee_id() && (!update.enabled || !update.role.can_manage_users()) {
        const MSG: &str = "cannot remove own administration rights";
        info!(msg = MSG, enabled = update.enabled, role = ?update.role);
        return Err((StatusCode::UNPROCESSABLE_ENTITY, MSG).into_response());
    }

    // Reject SSO user missing a directory account.
    if !update.role.can_login_with_badge() {
        let is_ldap_user = users::has_directory_account(&state.db.client(), &employee_id)
            .await
            .map_err(|err| InternalServerError(err).into_response())?;
        if !is_ldap_user {
            const MSG: &str = "role requires a directory account";
            info!(msg = MSG, role = ?update.role);
            return Err((StatusCode::UNPROCESSABLE_ENTITY, MSG).into_response());
        }
    }

    users::update_access(
        &state.db.client(),
        &employee_id,
        &update,
        admin.employee_id(),
    )
    .await
    .map_err(|err| InternalServerError(err).into_response())?;

    state.auth.invalidate_access(&employee_id).await;

    let updated = users::get_user(&state.db.client(), &employee_id)
        .await
        .map_err(|err| InternalServerError(err).into_response())?
        .ok_or_else(|| {
            error!(msg = "updated user row missing");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        })?;

    info!(
        msg = "user access updated",
        target = employee_id,
        enabled = update.enabled,
        role = ?update.role,
        scope = ?update.scope,
    );

    Ok(Json(updated))
}

/// Get the access rights history of a user.
#[instrument(name = "admin_user_history_handler", skip_all, fields(employee_id = Empty))]
async fn access_history(
    State(state): State<AdminState>,
    Path(employee_id): Path<String>,
) -> Result<Json<Vec<AccessChange>>, Response> {
    Span::current().record("employee_id", employee_id.as_str());

    let history = users::access_history(&state.db.client(), &employee_id)
        .await
        .map_err(|err| InternalServerError(err).into_response())?;

    if history.is_empty() {
        return Err((StatusCode::NOT_FOUND, "user not found").into_response());
    }

    Ok(Json(history))
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::Request;
    use axum::http::header::COOKIE;
    use indoc::indoc;
    use serde_json::{Value, json};
    use tower::ServiceExt;
    use tower_sessions::{MemoryStore, SessionManagerLayer};

    use super::*;
    use crate::admin::test_support::{
        GLOBAL, get, insert_badge, insert_ldap_user, insert_user, json_body, test_state,
    };
    use crate::auth::test_support::{EMPLOYEE_ID, create_session, session_of};
    use crate::test_support::{TestDb, body};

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
                .nest("/admin", crate::admin::router(state))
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
