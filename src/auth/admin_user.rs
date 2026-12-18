//! Extractor of the logged user allowed to administer users.

use axum::extract::{FromRef, FromRequestParts};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use tracing::field::Empty;
use tracing::{Span, instrument, warn};

use super::AuthState;
use super::current_user::CurrentUser;
use super::session::AuthMethod;

/// Logged user allowed to administer users.
#[derive(Clone)]
pub(crate) struct AdminUser(CurrentUser);

impl AdminUser {
    /// Employee ID of the administrator, to record as the author of changes.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "used by the upcoming user update route")
    )]
    pub(super) fn employee_id(&self) -> &str {
        self.0.employee_id()
    }
}

impl<S> FromRequestParts<S> for AdminUser
where
    S: Send + Sync,
    AuthState: FromRef<S>,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        // Session, lifetime, current access rights and badge role cap.
        let user = CurrentUser::from_request_parts(parts, state).await?;

        check_admin_user(user)
    }
}

/// Check that the user is allowed to administer users, with SSO.
///
/// A separate function, so that its logs are emitted in its own span:
/// extractors run outside the handler span.
#[instrument(skip_all, fields(employee_id = Empty))]
fn check_admin_user(user: CurrentUser) -> Result<AdminUser, Response> {
    Span::current().record("employee_id", user.employee_id());

    let role = user.role();
    if user.auth_method() != AuthMethod::Sso || !role.can_manage_users() {
        warn!(msg = "administration denied", ?role);
        return Err((StatusCode::FORBIDDEN, "administration denied").into_response());
    }

    Ok(AdminUser(user))
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::body::Body;
    use axum::http::header::COOKIE;
    use axum::http::{Request, StatusCode};
    use axum::response::Response;
    use axum::routing;
    use time::Timestamp;
    use tower::ServiceExt;
    use tower_sessions::session::Id;
    use tower_sessions::{MemoryStore, SessionManagerLayer, SessionStore};

    use super::*;
    use crate::auth::AuthState;
    use crate::auth::access::AccessCache;
    use crate::auth::test_support::{EMPLOYEE_ID, create_session, session_user_logged_at};
    use crate::db::Database;
    use crate::test_support::body;
    use crate::users::{Role, Scope, UserAccess};

    /// Handler answering with the employee ID of the administrator.
    async fn handler(admin: AdminUser) -> String {
        admin.employee_id().to_owned()
    }

    /// Send a request to the handler, with a session of the test user logged
    /// in with provided method, and provided access rights cached for them,
    /// so that no database is queried.
    ///
    /// Returns the response, along with whether the session still exists.
    async fn send(auth_method: &str, access: UserAccess) -> (Response, bool) {
        let store = MemoryStore::default();
        let user = session_user_logged_at(auth_method, Timestamp::now());
        let session_id = create_session(&store, user).await;
        let res = send_with_session(&store, access, Some(session_id)).await;
        let session = store
            .load(&session_id)
            .await
            .expect("loading session should not fail");
        (res, session.is_some())
    }

    async fn send_with_session(
        store: &MemoryStore,
        access: UserAccess,
        session_id: Option<Id>,
    ) -> Response {
        let db = Database::from_client(Default::default());
        let cache = AccessCache::new(db.clone());
        cache.insert(EMPLOYEE_ID, access).await;

        let mut req = Request::get("/");
        if let Some(session_id) = session_id {
            req = req.header(COOKIE, format!("id={session_id}"));
        }
        let req = req
            .body(Body::empty())
            .expect("building the request should not fail");

        Router::new()
            .route("/", routing::get(handler))
            .with_state(AuthState { db, access: cache })
            .layer(SessionManagerLayer::new(store.clone()))
            .oneshot(req)
            .await
            .expect("handler should not fail")
    }

    fn granted(role: Role) -> UserAccess {
        UserAccess::Granted {
            role,
            scope: Scope::Global,
        }
    }

    #[tokio::test]
    async fn admin_with_sso_is_accepted() {
        let (res, _) = send("sso", granted(Role::Admin)).await;

        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(body(res).await, EMPLOYEE_ID);
    }

    /// The user is legitimate, only not an administrator: their session must
    /// be kept, unlike when they lose all access rights.
    #[tokio::test]
    async fn other_roles_are_forbidden_without_logout() {
        let other_roles = (1..=i8::MAX)
            .filter_map(Role::from_repr)
            .filter(|role| *role != Role::Admin);

        for role in other_roles {
            let (res, session_kept) = send("sso", granted(role)).await;

            assert_eq!(res.status(), StatusCode::FORBIDDEN, "{role:?}");
            assert_eq!(body(res).await, "administration denied", "{role:?}");
            assert!(session_kept, "session should be kept for {role:?}");
        }
    }

    // The following cases are handled by `CurrentUser`, on which `AdminUser`
    // is built: they check that its denials are kept.

    #[tokio::test]
    async fn no_session_is_unauthorized() {
        let store = MemoryStore::default();

        let res = send_with_session(&store, granted(Role::Admin), None).await;

        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn revoked_access_is_forbidden_with_logout() {
        let (res, session_kept) = send("sso", UserAccess::Disabled).await;

        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        assert!(!session_kept, "session should be deleted");
    }

    /// Badge sessions can't hold the admin role in the first place.
    #[tokio::test]
    async fn admin_with_badge_is_forbidden() {
        let (res, _) = send("badge", granted(Role::Admin)).await;

        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }
}
