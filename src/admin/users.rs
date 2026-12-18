use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum_extra::response::InternalServerError;
use tracing::instrument;

use crate::users::{UserEntry, list_users};

use super::AdminState;

/// Users list request handler.
#[instrument(name = "admin_list_users_handler", skip_all)]
pub(super) async fn list(
    State(state): State<AdminState>,
) -> Result<Json<Vec<UserEntry>>, Response> {
    let users = list_users(&state.db.client())
        .await
        .map_err(|err| InternalServerError(err).into_response())?;

    Ok(Json(users))
}
