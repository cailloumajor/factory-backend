//! Helpers shared by tests involving the authentication module internals.

use serde_json::{Value, json};
use time::Timestamp;
use tower_sessions::cookie::time::{OffsetDateTime, SignedDuration};
use tower_sessions::session::{Id, Record};
use tower_sessions::{MemoryStore, SessionStore};

use super::session::USER_KEY;

/// Employee ID of the user stored in test sessions.
pub(crate) const EMPLOYEE_ID: &str = "12345";

/// Create a session storing provided user in provided store.
pub(crate) async fn create_session(store: &MemoryStore, user: Value) -> Id {
    let mut record = Record {
        id: Id::default(),
        data: [(USER_KEY.into(), user)].into(),
        expiry_date: OffsetDateTime::now_utc() + SignedDuration::DAY,
    };
    store
        .create(&mut record)
        .await
        .expect("creating user record should not fail");
    record.id
}

/// Session data of the test user, logged in just now.
pub(crate) fn session_user() -> Value {
    session_user_logged_at("badge", Timestamp::now())
}

/// Session data of the test user, logged in with provided method and time.
pub(crate) fn session_user_logged_at(auth_method: &str, logged_at: Timestamp) -> Value {
    session_data(EMPLOYEE_ID, auth_method, logged_at)
}

/// Session data of provided user, logged in just now with provided method.
pub(crate) fn session_of(employee_id: &str, auth_method: &str) -> Value {
    session_data(employee_id, auth_method, Timestamp::now())
}

fn session_data(employee_id: &str, auth_method: &str, logged_at: Timestamp) -> Value {
    json!({
        "employee_id": employee_id,
        "display_name": "John Doe",
        "auth_method": auth_method,
        "logged_at": logged_at.as_milliseconds(),
    })
}
