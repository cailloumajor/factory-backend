use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum_extra::response::InternalServerError;
use tracing::instrument;

use crate::auth::AdminUser;
use crate::db::Database;
use crate::users::{UserEntry, list_users};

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
