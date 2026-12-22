use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use axum_extra::response::InternalServerError;
use tracing::field::Empty;
use tracing::{Span, error, info, instrument, warn};

use crate::auth::AdminUser;
use crate::users::{self, AccessChange, AccessUpdate, Role, Scope, UserEntry};

use super::AdminState;

/// Users list request handler.
#[instrument(name = "admin_list_users_handler", skip_all)]
pub(super) async fn list(
    State(state): State<AdminState>,
) -> Result<Json<Vec<UserEntry>>, Response> {
    let users = users::list_users(&state.db.client())
        .await
        .map_err(|err| InternalServerError(err).into_response())?;

    Ok(Json(users))
}

/// Get the user with provided employee ID.
#[instrument(name = "admin_show_user_handler", skip_all, fields(employee_id = Empty))]
pub(super) async fn show(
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
pub(super) async fn update(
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
pub(super) async fn access_history(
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
