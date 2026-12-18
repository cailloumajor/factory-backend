use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum_extra::response::InternalServerError;
use serde::Deserialize;
use tracing::field::Empty;
use tracing::{Span, info, instrument, warn};

use crate::auth::AdminUser;
use crate::db::Database;
use crate::users::{Role, Scope, UserEntry, list_users};

/// Users list request handler.
#[instrument(name = "admin_list_users_handler", skip_all)]
pub(super) async fn list(
    // Restricts the route to administrators.
    _admin: AdminUser,
    State(db): State<Database>,
) -> Result<Json<Vec<UserEntry>>, Response> {
    let users = list_users(&db.client())
        .await
        .map_err(|err| InternalServerError(err).into_response())?;

    Ok(Json(users))
}

/// Request object for `update` handler.
#[derive(Deserialize)]
pub(super) struct UpdateRequest {
    enabled: bool,
    role: Role,
    scope: Scope,
}

/// User updating request handler.
#[instrument(name = "admin_update_user_handler", skip_all, fields(admin = Empty))]
pub(super) async fn update(
    admin: AdminUser,
    Path(employee_id): Path<String>,
    Json(req): Json<UpdateRequest>,
) -> Result<Json<UserEntry>, Response> {
    Span::current().record("admin", admin.employee_id());

    let UpdateRequest {
        enabled,
        role,
        scope,
    } = req;

    if employee_id.trim().trim_start_matches('0') != employee_id {
        const MSG: &str = "employee ID must be normalized";
        warn!(msg = MSG, employee_id);
        return Err((StatusCode::UNPROCESSABLE_ENTITY, MSG).into_response());
    }
    if role != Role::Operator
        && let Scope::Lines(ref lines) = scope
        && lines.is_empty()
    {
        const MSG: &str = "lines scope requires at least one line";
        info!(msg = MSG);
        return Err((StatusCode::UNPROCESSABLE_ENTITY, MSG).into_response());
    }
    if employee_id == admin.employee_id() && (!enabled || !role.can_manage_users()) {
        const MSG: &str = "cannot remove own administration rights";
        info!(msg = MSG, enabled, ?role);
        return Err((StatusCode::UNPROCESSABLE_ENTITY, MSG).into_response());
    }
    if !role.can_login_with_badge() {
        // TODO: check the user exists in LDAP.
    }

    info!(
        msg = "user access updated",
        target = employee_id,
        enabled,
        ?role,
        ?scope,
    );

    todo!()
}
