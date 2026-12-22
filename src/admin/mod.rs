//! Administration routes, reserved to administrators logged in with SSO.

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
use axum::{Router, middleware};

use crate::auth::{AdminUser, AuthState};
use crate::db::Database;

mod directory;
mod users;

/// Shared state for administration routes.
#[derive(Clone)]
pub(crate) struct AdminState {
    db: Database,
    auth: AuthState,
}

impl AdminState {
    /// Create a new [`AdminState`] from provided [`Database`] and [`AuthState`].
    pub(crate) fn new(db: Database, auth: AuthState) -> Self {
        Self { db, auth }
    }
}

/// Build the administration router, to be nested under `/admin`.
pub(crate) fn router(state: AdminState) -> Router {
    protect(
        Router::new()
            .nest("/users", users::router())
            .nest("/directory", directory::router())
            .with_state(state.clone()),
        state.auth,
    )
}

/// Protect the provided `router`, requiring administration rights.
///
/// Only the routes already in `router` are protected: routes added to the
/// returned router are not.
fn protect(router: Router, auth: AuthState) -> Router {
    router.route_layer(middleware::from_fn_with_state(auth, require_admin))
}

/// Require administration rights and expose the authenticated administrator to
/// downstream handlers.
async fn require_admin(admin: AdminUser, mut req: Request, next: Next) -> Response {
    req.extensions_mut().insert(admin);
    next.run(req).await
}

#[cfg(test)]
mod test_support;

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use axum::routing;

    use super::test_support::{GLOBAL, get_with, insert_user, test_state};
    use super::*;
    use crate::auth::test_support::EMPLOYEE_ID;
    use crate::test_support::TestDb;

    /// The administration routes are protected as a whole, so that a route
    /// whose handler doesn't extract [`AdminUser`] is protected anyway.
    mod protection {
        use super::*;

        /// Send a `GET` request on a protected probe route, whose handler
        /// extracts nothing.
        async fn get_probe(db: &TestDb, logged: bool) -> Response {
            let state = test_state(db);
            let router = Router::new().route("/probe", routing::get(async || "ok"));
            get_with(protect(router, state.auth), "/probe", logged).await
        }

        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn no_session_is_unauthorized() {
            let db = TestDb::new().await;

            let res = get_probe(&db, false).await;

            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
            db.drop().await;
        }

        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn non_admin_is_forbidden() {
            let db = TestDb::new().await;
            insert_user(
                &db,
                EMPLOYEE_ID,
                true,
                "Supervisor",
                GLOBAL,
                "2026-01-01 00:00:00",
            )
            .await;

            let res = get_probe(&db, true).await;

            assert_eq!(res.status(), StatusCode::FORBIDDEN);
            db.drop().await;
        }

        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn admin_is_accepted() {
            let db = TestDb::new().await;
            insert_user(
                &db,
                EMPLOYEE_ID,
                true,
                "Admin",
                GLOBAL,
                "2026-01-01 00:00:00",
            )
            .await;

            let res = get_probe(&db, true).await;

            assert_eq!(res.status(), StatusCode::OK);
            db.drop().await;
        }
    }
}
