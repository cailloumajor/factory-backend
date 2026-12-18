//! Logout.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum_extra::response::InternalServerError;
use tower_sessions::Session;
use tracing::{info, instrument, warn};

use super::session::{self, SessionUser};

/// Logout request handler.
///
/// Succeeds even without a logged user, so that logging out is idempotent.
/// With SSO, the user is logged in again on the next `/sso` request.
#[instrument(name = "auth_logout_handler", skip_all)]
pub(super) async fn handler(session: Session) -> Result<StatusCode, Response> {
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

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::body::Body;
    use axum::http::Request;
    use axum::http::header::COOKIE;
    use axum::routing;
    use serde_json::json;
    use time::Timestamp;
    use tower::ServiceExt;
    use tower_sessions::session::Id;
    use tower_sessions::{MemoryStore, SessionManagerLayer, SessionStore};

    use super::*;
    use crate::auth::session::test_fixtures::{EMPLOYEE_ID, create_session, session_user};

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
            .route("/", routing::post(handler))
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
