//! Authentication of users, and resolution of their access rights.
//!
//! # Login methods
//!
//! Users log in with either of two methods, each resolving to an employee ID:
//!
//! - **SSO** (`POST /auth/sso`), from domain workstations: the SPNEGO
//!   middleware (see [`spnego`]) authenticates the Kerberos principal, which
//!   is looked up in the Active Directory users snapshot (see [`ldap`]).
//! - **Badge** (`POST /auth/badge`), from line-side stations: the badge UID
//!   sent by the card reader is looked up in the badges snapshot (see
//!   [`badge`](mod@badge)).
//!
//! # Directory snapshots
//!
//! Both sources are synchronized every 5 minutes by background tasks (see
//! [`AuthTasks`]), each run inserting a full snapshot in ClickHouse. Lookups
//! read the latest snapshot only, so that removed users are no longer found.
//! A snapshot older than 24 hours makes logins with its method unavailable
//! (503), rather than denying users because of a stalled synchronization.
//!
//! # Identity and access rights
//!
//! The session stores the user's identity only (see [`session`]). Access
//! rights (role and scope) come from the `users` table (see [`users`](crate::users))
//! and are checked again on every request by the
//! [`CurrentUser`](current_user::CurrentUser) extractor, through a cache
//! bounding revocation delay to one minute (see [`access`]). Denied access
//! ends the session.
//!
//! Sessions have an absolute lifetime, since the directories are only checked
//! at login: 60 minutes for SSO, 15 minutes for badges. The frontend renews
//! expired SSO sessions transparently by calling `/auth/sso` again.
//!
//! # Badge restrictions
//!
//! Badge UIDs can be read or cloned, so badges are weaker than SSO:
//!
//! - badge sessions are restricted to operator and line leader roles, higher
//!   roles must log in with SSO;
//! - users without access rights are registered at their first badge login,
//!   as operators without any line, for an administrator to assign their
//!   scope. Users without access rights are denied SSO login.
//!
//! # Routes
//!
//! | Route | Description |
//! |---|---|
//! | `GET /auth/me` | Current user with their access rights, 401 if not logged |
//! | `POST /auth/sso` | SSO login |
//! | `POST /auth/badge` | Badge login, with `{ "uid": "<14 hexadecimal digits>" }` |
//! | `POST /auth/logout` | Logout, idempotent |

use anyhow::Context as _;
use axum::http::HeaderValue;
use axum::http::header::CACHE_CONTROL;
use axum::{Router, routing};
use clap::Args;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tower_http::set_header::SetResponseHeaderLayer;

use crate::db::Database;

use self::access::AccessCache;
pub(crate) use self::admin_user::AdminUser;
use self::badge::{BadgeConfig, spawn_badge_task};
use self::ldap::{LdapConfig, spawn_ldap_task};
pub(crate) use self::session::session_layer;

mod access;
mod admin_user;
mod badge;
mod badge_login;
mod current_user;
mod ldap;
mod logout;
mod session;
mod spnego;
mod sso;
mod sync_task;
#[cfg(test)]
pub(crate) mod test_support;

/// Authentication configuration.
#[derive(Args)]
pub(crate) struct AuthConfig {
    #[command(flatten)]
    ldap: LdapConfig,
    #[command(flatten)]
    badges: BadgeConfig,
}

/// Shared state for authentication routes.
#[derive(Clone)]
pub(crate) struct AuthState {
    db: Database,
    access: AccessCache,
}

impl AuthState {
    /// Create a new [`AuthState`] from provided [`Database`].
    pub(crate) fn new(db: Database) -> Self {
        let access = AccessCache::new(db.clone());
        Self { db, access }
    }

    /// Forget the cached access rights of provided user, after they changed,
    /// so that their next request looks them up again.
    pub(crate) async fn invalidate_access(&self, employee_id: &str) {
        self.access.invalidate(employee_id).await;
    }
}

/// Background tasks of the authentication module.
pub(crate) struct AuthTasks {
    ldap: JoinHandle<anyhow::Result<()>>,
    badges: JoinHandle<anyhow::Result<()>>,
}

impl AuthTasks {
    /// Wait for all tasks to terminate.
    ///
    /// # Errors
    ///
    /// Returns an error if a task panicked or terminated with an error.
    pub(crate) async fn join(self) -> anyhow::Result<()> {
        let (ldap, badges) = tokio::join!(self.ldap, self.badges);
        ldap.context("Failed to join LDAP synchronization task")??;
        badges.context("Failed to join badges synchronization task")??;

        Ok(())
    }
}

/// Initialize authentication, provided the database client, configuration and
/// shutdown token.
///
/// Spawns background tasks and returns the shared state for authentication
/// routes, along with the handle to these tasks.
pub(crate) fn init(
    db: Database,
    config: AuthConfig,
    shutdown: CancellationToken,
) -> (AuthState, AuthTasks) {
    let ldap = spawn_ldap_task(config.ldap, db.clone(), shutdown.clone());
    let badges = spawn_badge_task(config.badges, db.clone(), shutdown);
    (AuthState::new(db), AuthTasks { ldap, badges })
}

pub(crate) fn router(state: AuthState) -> Router {
    // Middleware setting `Cache-Control` header for authentication routes.
    let auth_cache_control =
        SetResponseHeaderLayer::overriding(CACHE_CONTROL, HeaderValue::from_static("no-store"));

    Router::new()
        .route("/me", routing::get(current_user::me))
        .route("/sso", spnego::protect(routing::post(sso::handler)))
        .route("/badge", routing::post(badge_login::handler))
        .route("/logout", routing::post(logout::handler))
        .layer(auth_cache_control)
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    mod auth_tasks_join {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        use anyhow::anyhow;

        use super::*;

        fn succeeding() -> JoinHandle<anyhow::Result<()>> {
            tokio::spawn(async { Ok(()) })
        }

        fn failing(msg: &'static str) -> JoinHandle<anyhow::Result<()>> {
            tokio::spawn(async move { Err(anyhow!(msg)) })
        }

        fn panicking() -> JoinHandle<anyhow::Result<()>> {
            tokio::spawn(async { panic!("task panicked") })
        }

        #[tokio::test]
        async fn all_tasks_succeed() {
            let tasks = AuthTasks {
                ldap: succeeding(),
                badges: succeeding(),
            };

            tasks.join().await.expect("join should succeed");
        }

        #[tokio::test]
        async fn ldap_task_error_is_returned() {
            let tasks = AuthTasks {
                ldap: failing("LDAP failure"),
                badges: succeeding(),
            };

            let err = tasks.join().await.unwrap_err();

            assert_eq!(err.to_string(), "LDAP failure");
        }

        #[tokio::test]
        async fn badges_task_error_is_returned() {
            let tasks = AuthTasks {
                ldap: succeeding(),
                badges: failing("badges failure"),
            };

            let err = tasks.join().await.unwrap_err();

            assert_eq!(err.to_string(), "badges failure");
        }

        #[tokio::test]
        async fn ldap_task_panic_is_reported() {
            let tasks = AuthTasks {
                ldap: panicking(),
                badges: succeeding(),
            };

            let err = tasks.join().await.unwrap_err();

            assert_eq!(err.to_string(), "Failed to join LDAP synchronization task");
        }

        #[tokio::test]
        async fn badges_task_panic_is_reported() {
            let tasks = AuthTasks {
                ldap: succeeding(),
                badges: panicking(),
            };

            let err = tasks.join().await.unwrap_err();

            assert_eq!(
                err.to_string(),
                "Failed to join badges synchronization task"
            );
        }

        /// A failing task must not leave the other one detached.
        #[tokio::test]
        async fn waits_for_all_tasks_even_if_one_fails() {
            let badges_done = Arc::new(AtomicBool::new(false));
            let badges = tokio::spawn({
                let badges_done = Arc::clone(&badges_done);
                async move {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    badges_done.store(true, Ordering::SeqCst);
                    Ok(())
                }
            });
            let tasks = AuthTasks {
                ldap: failing("LDAP failure"),
                badges,
            };

            tasks.join().await.unwrap_err();

            assert!(
                badges_done.load(Ordering::SeqCst),
                "badges task should have been awaited"
            );
        }
    }
}
