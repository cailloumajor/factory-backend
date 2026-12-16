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

use super::AuthState;
use super::access::{Role, Scope};
use super::session::{AuthMethod, SessionUser, logged_user, logout};
use super::users::UserAccess;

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

/// Resolve the logged user and their current access rights.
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

    match check_application_access(access) {
        Ok((role, scope)) => Ok(CurrentUser::new(user, role, scope)),
        Err(resp) => {
            logout(session)
                .await
                .map_err(|err| InternalServerError(err).into_response())?;
            Err(resp)
        }
    }
}

/// Check application access lookup outcome, returning the user's role and
/// scope, or the response denying access.
///
/// Both denial cases share the same response: they make no difference to the
/// user, only logs tell them apart.
pub(super) fn check_application_access(access: UserAccess) -> Result<(Role, Scope), Response> {
    match access {
        UserAccess::NoAccess => {
            warn!(msg = "no application access granted to user");
            Err((StatusCode::FORBIDDEN, "no application access").into_response())
        }
        UserAccess::Disabled => {
            info!(msg = "application access disabled for user");
            Err((StatusCode::FORBIDDEN, "no application access").into_response())
        }
        UserAccess::Granted { role, scope } => Ok((role, scope)),
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    mod check_application_access {
        use axum::body::{Bytes, to_bytes};

        use super::*;

        /// Read the whole body of a response.
        async fn body(res: Response) -> Bytes {
            to_bytes(res.into_body(), 1024)
                .await
                .expect("decoding body should not fail")
        }

        #[tokio::test]
        async fn no_access_is_forbidden() {
            let res = check_application_access(UserAccess::NoAccess).unwrap_err();

            assert_eq!(res.status(), StatusCode::FORBIDDEN);
            assert_eq!(body(res).await, "no application access");
        }

        #[tokio::test]
        async fn disabled_is_forbidden() {
            let res = check_application_access(UserAccess::Disabled).unwrap_err();

            assert_eq!(res.status(), StatusCode::FORBIDDEN);
            assert_eq!(body(res).await, "no application access");
        }

        #[test]
        fn granted_returns_role_and_scope() {
            let access = UserAccess::Granted {
                role: Role::Supervisor,
                scope: Scope::Lines(vec!["L1".to_owned(), "L2".to_owned()]),
            };

            let (role, scope) = check_application_access(access)
                .map_err(|res| res.status())
                .expect("granted user should be accepted");

            assert_eq!(role, Role::Supervisor);
            assert_matches!(scope, Scope::Lines(lines) if lines == ["L1", "L2"]);
        }
    }
}
