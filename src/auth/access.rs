use std::sync::Arc;
use std::time::Duration;

use clickhouse::error::Error as DbError;
use moka::future::Cache;

use crate::db::Database;
use crate::users::{UserAccess, lookup_access};

/// Time-to-live of the access cache.
const ACCESS_TTL: Duration = Duration::from_secs(60);

/// Cache of users access rights, bounding revocation delay to its TTL.
#[derive(Clone)]
pub(super) struct AccessCache {
    db: Database,
    cache: Cache<String, UserAccess>,
}

impl AccessCache {
    /// Create a new [`AccessCache`] from provided [`Database`], with opinionated TTL.
    pub(super) fn new(db: Database) -> Self {
        let cache = Cache::builder()
            .max_capacity(10_000)
            .time_to_live(ACCESS_TTL)
            .build();

        Self { db, cache }
    }

    /// Get the user access rights, looking them up on cache miss.
    ///
    /// Concurrent calls for the same employee ID share a single lookup.
    /// Errors are not cached, so that the next call retries the lookup.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails. The error is shared by
    /// all concurrent callers, hence the [`Arc`].
    pub(super) async fn get(&self, employee_id: &str) -> Result<UserAccess, Arc<DbError>> {
        self.cache
            .try_get_with(
                employee_id.to_owned(),
                lookup_access(&self.db.client(), employee_id),
            )
            .await
    }

    /// Look up the user access rights, bypassing and updating the cache.
    ///
    /// Meant for login, which must see current rights: a denial cached from
    /// a previous attempt would otherwise outlive a newly granted access.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails. The cache is then left
    /// unchanged.
    pub(super) async fn refresh(&self, employee_id: &str) -> Result<UserAccess, DbError> {
        let access = lookup_access(&self.db.client(), employee_id).await?;

        self.cache
            .insert(employee_id.to_owned(), access.clone())
            .await;

        Ok(access)
    }

    /// Insert user access rights in cache.
    pub(super) async fn insert(&self, employee_id: &str, access: UserAccess) {
        self.cache.insert(employee_id.to_owned(), access).await;
    }

    /// Remove the cached access rights of a user, if any.
    pub(super) async fn invalidate(&self, employee_id: &str) {
        self.cache.invalidate(employee_id).await;
    }
}
