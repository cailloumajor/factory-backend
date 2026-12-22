//! Helpers shared by administration routes tests.

use axum::Router;
use axum::body::Body;
use axum::http::Request;
use axum::http::header::COOKIE;
use axum::response::Response;
use indoc::indoc;
use serde_json::Value;
use time::Timestamp;
use tower::ServiceExt;
use tower_sessions::{MemoryStore, SessionManagerLayer};

use super::{AdminState, router};
use crate::auth::AuthState;
use crate::auth::test_support::{create_session, session_user_logged_at};
use crate::db::Database;
use crate::test_support::{TestDb, body};

/// Insert a `users` row.
pub(super) async fn insert_user(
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
pub(super) async fn insert_ldap_user(db: &TestDb, employee_id: &str, display_name: &str) {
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
pub(super) async fn insert_badge(db: &TestDb, uid: u64, employee_id: &str, display_name: &str) {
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
pub(super) fn test_state(db: &TestDb) -> AdminState {
    let db = Database::from_client(db.client().clone());
    let auth = AuthState::new(db.clone());
    AdminState::new(db, auth)
}

/// Send a `GET` request on provided router, with a session of the test
/// user logged in with SSO, if any.
pub(super) async fn get_with(router: Router, uri: &str, logged: bool) -> Response {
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
pub(super) async fn get(db: &TestDb, uri: &str, logged: bool) -> Response {
    get_with(router(test_state(db)), uri, logged).await
}

/// Read a JSON response body.
pub(super) async fn json_body(res: Response) -> Value {
    serde_json::from_slice(&body(res).await).expect("body should be JSON")
}

/// `scope_type` and `line_ids` values of the global scope.
pub(super) const GLOBAL: (&str, &[&str]) = ("Global", &[]);
