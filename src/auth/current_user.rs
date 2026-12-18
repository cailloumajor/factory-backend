use axum::Json;
use axum::extract::{FromRef, FromRequestParts};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use axum_extra::response::InternalServerError;
use serde::Serialize;
use time::Timestamp;
use tower_sessions::Session;
use tracing::field::Empty;
use tracing::{Span, info, instrument, warn};

use crate::users::{Role, Scope, UserAccess};

use super::AuthState;
use super::session::{AuthMethod, SessionUser, logged_user, logout};

/// Logged user identity along with their current access rights.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CurrentUser {
    employee_id: String,
    display_name: String,
    auth_method: AuthMethod,
    role: Role,
    scope: Scope,
}

impl CurrentUser {
    /// Create a [`CurrentUser`] from provided [`SessionUser`].
    pub(super) fn new(user: SessionUser, role: Role, scope: Scope) -> Self {
        let SessionUser {
            employee_id,
            display_name,
            auth_method,
            ..
        } = user;

        Self {
            employee_id,
            display_name,
            auth_method,
            role,
            scope,
        }
    }

    /// Getter for `employee_id` field.
    pub(super) fn employee_id(&self) -> &str {
        &self.employee_id
    }

    /// Getter for `auth_method` field.
    pub(super) fn auth_method(&self) -> AuthMethod {
        self.auth_method
    }

    /// Getter for the `role` field.
    pub(super) fn role(&self) -> Role {
        self.role
    }
}

impl<S> FromRequestParts<S> for CurrentUser
where
    S: Send + Sync,
    AuthState: FromRef<S>,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let session = Session::from_request_parts(parts, state)
            .await
            .map_err(IntoResponse::into_response)?;
        resolve_current_user(&session, &AuthState::from_ref(state)).await
    }
}

/// Current logged user request handler.
pub(super) async fn me(user: CurrentUser) -> Json<CurrentUser> {
    Json(user)
}

/// Resolve the logged user and their current access rights.
///
/// A separate function, so that its logs are emitted in its own span:
/// extractors run outside the handler span.
#[instrument(skip_all, fields(employee_id = Empty))]
async fn resolve_current_user(
    session: &Session,
    auth: &AuthState,
) -> Result<CurrentUser, Response> {
    let Some(user) = logged_user(session)
        .await
        .map_err(|err| InternalServerError(err).into_response())?
    else {
        return Err(StatusCode::UNAUTHORIZED.into_response());
    };

    Span::current().record("employee_id", user.employee_id.as_str());

    if user.is_expired(Timestamp::now()) {
        let SessionUser {
            auth_method,
            logged_at,
            ..
        } = user;
        info!(msg = "session lifetime exceeded", ?auth_method, %logged_at);
        logout(session)
            .await
            .map_err(|err| InternalServerError(err).into_response())?;
        return Err(StatusCode::UNAUTHORIZED.into_response());
    }

    let access = auth
        .access
        .get(&user.employee_id)
        .await
        .map_err(|err| InternalServerError(err).into_response())?;

    match check_application_access(access, user.auth_method) {
        Ok((role, scope)) => Ok(CurrentUser::new(user, role, scope)),
        Err(resp) => {
            logout(session)
                .await
                .map_err(|err| InternalServerError(err).into_response())?;
            Err(resp)
        }
    }
}

/// Check application access lookup outcome for provided authentication
/// method, returning the user's role and scope, or the response denying
/// access.
///
/// Missing and disabled access share the same response: they make no
/// difference to the user, only logs tell them apart. Badge sessions are
/// restricted to operator and line leader roles, since badge UIDs can be
/// read or cloned: higher roles must log in with SSO.
pub(super) fn check_application_access(
    access: UserAccess,
    auth_method: AuthMethod,
) -> Result<(Role, Scope), Response> {
    const ALLOWED_BADGE_ROLES: &[Role] = &[Role::Operator, Role::LineLeader];

    match access {
        UserAccess::NoAccess => {
            warn!(msg = "no application access granted to user");
            Err((StatusCode::FORBIDDEN, "no application access").into_response())
        }
        UserAccess::Disabled => {
            info!(msg = "application access disabled for user");
            Err((StatusCode::FORBIDDEN, "no application access").into_response())
        }
        UserAccess::Granted { role, scope } => {
            if auth_method == AuthMethod::Badge && !ALLOWED_BADGE_ROLES.contains(&role) {
                info!(msg = "role requires SSO login", ?role);
                Err((StatusCode::FORBIDDEN, "role requires SSO login").into_response())
            } else {
                Ok((role, scope))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use axum::Router;
    use axum::body::Body;
    use axum::http::Request;
    use axum::http::header::COOKIE;
    use axum::routing;
    use serde_json::json;
    use tower::ServiceExt;
    use tower_sessions::session::Id;
    use tower_sessions::{MemoryStore, SessionManagerLayer, SessionStore};

    use super::*;
    use crate::auth::test_support::{
        EMPLOYEE_ID, create_session, session_user, session_user_logged_at,
    };
    use crate::test_support::body;

    mod check_application_access {
        use super::*;

        /// Roles that badge sessions are allowed to hold.
        const BADGE_ROLES: [Role; 2] = [Role::Operator, Role::LineLeader];

        /// All the roles, from their `Enum8` values.
        fn all_roles() -> Vec<Role> {
            let roles: Vec<Role> = (1..=i8::MAX).filter_map(Role::from_repr).collect();
            assert!(!roles.is_empty(), "roles should be found");
            roles
        }

        fn granted(role: Role) -> UserAccess {
            UserAccess::Granted {
                role,
                scope: Scope::Lines(vec!["L1".to_owned(), "L2".to_owned()]),
            }
        }

        #[tokio::test]
        async fn no_access_is_forbidden() {
            for auth_method in [AuthMethod::Sso, AuthMethod::Badge] {
                let res = check_application_access(UserAccess::NoAccess, auth_method).unwrap_err();

                assert_eq!(res.status(), StatusCode::FORBIDDEN, "{auth_method:?}");
                assert_eq!(body(res).await, "no application access", "{auth_method:?}");
            }
        }

        #[tokio::test]
        async fn disabled_is_forbidden() {
            for auth_method in [AuthMethod::Sso, AuthMethod::Badge] {
                let res = check_application_access(UserAccess::Disabled, auth_method).unwrap_err();

                assert_eq!(res.status(), StatusCode::FORBIDDEN, "{auth_method:?}");
                assert_eq!(body(res).await, "no application access", "{auth_method:?}");
            }
        }

        #[test]
        fn granted_returns_role_and_scope() {
            let (role, scope) =
                check_application_access(granted(Role::Supervisor), AuthMethod::Sso)
                    .map_err(|res| res.status())
                    .expect("granted user should be accepted");

            assert_eq!(role, Role::Supervisor);
            assert_matches!(scope, Scope::Lines(lines) if lines == ["L1", "L2"]);
        }

        #[test]
        fn every_role_is_allowed_with_sso() {
            for role in all_roles() {
                let result = check_application_access(granted(role), AuthMethod::Sso);

                assert_matches!(result, Ok((read, _)) if read == role, "{role:?}");
            }
        }

        #[test]
        fn badge_roles_are_allowed_with_badge() {
            for role in BADGE_ROLES {
                let result = check_application_access(granted(role), AuthMethod::Badge);

                assert_matches!(result, Ok((read, _)) if read == role, "{role:?}");
            }
        }

        /// Badge UIDs can be read or cloned: higher roles must use SSO.
        #[tokio::test]
        async fn other_roles_are_forbidden_with_badge() {
            let other_roles = all_roles()
                .into_iter()
                .filter(|role| !BADGE_ROLES.contains(role));

            for role in other_roles {
                let res = check_application_access(granted(role), AuthMethod::Badge).unwrap_err();

                assert_eq!(res.status(), StatusCode::FORBIDDEN, "{role:?}");
                assert_eq!(body(res).await, "role requires SSO login", "{role:?}");
            }
        }
    }

    mod me_handler {
        use super::*;
        use crate::auth::access::AccessCache;
        use crate::db::Database;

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
}
