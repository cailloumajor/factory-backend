//! SSO login, from domain workstations.

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use axum_extra::response::InternalServerError;
use time::Timestamp;
use tower_sessions::Session;
use tracing::field::Empty;
use tracing::{Span, error, info, instrument, warn};

use super::AuthState;
use super::current_user::{CurrentUser, check_application_access};
use super::ldap::{self, LdapLookup};
use super::session::{self, AuthMethod, SessionUser};
use super::spnego::Principal;

/// Check directory lookup outcome for SSO, returning the user's employee ID
/// and display name, or the response denying access.
fn check_directory_lookup(lookup: LdapLookup) -> Result<(String, String), Response> {
    match lookup {
        LdapLookup::Stale => {
            error!(msg = "directory snapshots are stale");
            Err(StatusCode::SERVICE_UNAVAILABLE.into_response())
        }
        LdapLookup::NotFound => {
            warn!(msg = "user not found in directory");
            Err((StatusCode::FORBIDDEN, "directory user not found").into_response())
        }
        LdapLookup::Disabled { employee_id } => {
            info!(msg = "user disabled in directory", employee_id);
            Err((StatusCode::FORBIDDEN, "directory user disabled").into_response())
        }
        LdapLookup::Found {
            employee_id,
            display_name,
        } => Ok((employee_id, display_name)),
    }
}

/// SSO with SPNEGO authentication request handler.
///
/// Error responses are built within the handler, rather than returned as
/// [`IntoResponse`] errors, so that their logs are emitted inside its span.
#[instrument(
    name = "auth_sso_handler",
    skip_all,
    fields(principal = Empty, employee_id = Empty),
)]
pub(super) async fn handler(
    // Populated by SPNEGO middleware.
    Extension(Principal(name)): Extension<Principal>,
    State(auth): State<AuthState>,
    session: Session,
) -> Result<Json<CurrentUser>, Response> {
    Span::current().record("principal", name.as_str());

    let lookup = ldap::lookup_user(&auth.db.client(), &name)
        .await
        .map_err(|err| InternalServerError(err).into_response())?;
    let (employee_id, display_name) = check_directory_lookup(lookup)?;

    Span::current().record("employee_id", employee_id.as_str());

    let access = auth
        .access
        .refresh(&employee_id)
        .await
        .map_err(|err| InternalServerError(err).into_response())?;
    let (role, scope) = check_application_access(access, AuthMethod::Sso)?;

    let user = SessionUser {
        employee_id,
        display_name,
        auth_method: AuthMethod::Sso,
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
    use super::*;
    use crate::test_support::body;

    mod check_directory_lookup {
        use super::*;

        #[test]
        fn stale_is_service_unavailable() {
            let res = check_directory_lookup(LdapLookup::Stale).unwrap_err();

            assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
        }

        #[tokio::test]
        async fn not_found_is_forbidden() {
            let res = check_directory_lookup(LdapLookup::NotFound).unwrap_err();

            assert_eq!(res.status(), StatusCode::FORBIDDEN);
            assert_eq!(body(res).await, "directory user not found");
        }

        #[tokio::test]
        async fn disabled_is_forbidden() {
            let lookup = LdapLookup::Disabled {
                employee_id: "12345".to_owned(),
            };

            let res = check_directory_lookup(lookup).unwrap_err();

            assert_eq!(res.status(), StatusCode::FORBIDDEN);
            assert_eq!(body(res).await, "directory user disabled");
        }

        #[test]
        fn found_returns_user() {
            let lookup = LdapLookup::Found {
                employee_id: "12345".to_owned(),
                display_name: "John Doe".to_owned(),
            };

            let user = check_directory_lookup(lookup)
                .map_err(|res| res.status())
                .expect("found user should be accepted");

            assert_eq!(user, ("12345".to_owned(), "John Doe".to_owned()));
        }
    }
}
