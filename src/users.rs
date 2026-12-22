//! Users access rights, stored in the `users` table.
//!
//! The table keeps the history of rights: each change inserts a row, and
//! the current rights of a user come from their latest row (`users_current`
//! view). Used by authentication, to check the rights of logged users, and
//! by administration routes, to manage them.

use std::time::Duration;

use clickhouse::error::Result as DbResult;
use clickhouse::{Client, Row};
use indoc::indoc;
use serde::{Deserialize, Serialize};
use serde_repr::{Deserialize_repr, Serialize_repr};
use strum::FromRepr;
use time::OffsetDateTime;

/// Author of the `users` rows inserted by [`register_operator`], telling
/// automatic registrations apart from changes made by a person.
const REGISTRATION_AUTHOR: &str = "badge-login";

/// Valid user roles for this application.
///
/// Discriminants are the `users.role` column `Enum8` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, FromRepr)]
#[serde(rename_all = "camelCase")]
#[repr(i8)]
pub(crate) enum Role {
    Operator = 1,
    LineLeader = 2,
    Supervisor = 3,
    AreaManager = 4,
    Maintenance = 5,
    Quality = 6,
    Admin = 7,
}

impl Role {
    /// Returns whether this role is allowed to log in with a badge.
    pub(crate) fn can_login_with_badge(self) -> bool {
        matches!(self, Self::Operator | Self::LineLeader)
    }

    /// Returns whether this role is allowed to manage users.
    pub(crate) fn can_manage_users(self) -> bool {
        matches!(self, Self::Admin)
    }
}

/// Authorization scope for a user.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "lineIds", rename_all = "camelCase")]
pub(crate) enum Scope {
    /// Specific production lines.
    Lines(Vec<String>),
    /// All the production lines.
    Global,
}

impl Scope {
    /// Build a scope from `scope_type` and `line_ids` columns values.
    ///
    /// [`ScopeType::Global`] takes priority: `line_ids` is then ignored.
    fn from_db_repr(scope_type: ScopeType, lines: Vec<String>) -> Self {
        match scope_type {
            ScopeType::Lines => Self::Lines(lines),
            ScopeType::Global => Self::Global,
        }
    }

    /// Convert this [`Scope`] to values of `scope_type` and `line_ids` columns.
    fn into_db_repr(self) -> (ScopeType, Vec<String>) {
        match self {
            Self::Global => (ScopeType::Global, vec![]),
            Self::Lines(lines) => (ScopeType::Lines, lines),
        }
    }
}

/// Represents `scope_type` column Enum type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize_repr, Deserialize_repr)]
#[repr(i8)]
enum ScopeType {
    Lines = 1,
    Global = 2,
}

/// Outcome of an application user access lookup.
#[derive(Debug, Clone)]
pub(crate) enum UserAccess {
    /// No access rights were ever granted to the user.
    NoAccess,
    /// User access rights are disabled.
    Disabled,
    /// User is granted a role on a scope.
    Granted { role: Role, scope: Scope },
}

/// Interpret the current access rights row of a user, if any.
impl From<Option<UserAccessRow>> for UserAccess {
    fn from(value: Option<UserAccessRow>) -> Self {
        match value {
            None => Self::NoAccess,
            Some(UserAccessRow { enabled: false, .. }) => Self::Disabled,
            Some(UserAccessRow {
                role,
                scope_type,
                line_ids,
                ..
            }) => Self::Granted {
                role,
                scope: Scope::from_db_repr(scope_type, line_ids),
            },
        }
    }
}

/// A row to be inserted into `users` table.
#[derive(Debug, Row, Serialize)]
struct UserInsertRow {
    employee_id: String,
    enabled: bool,
    #[serde(with = "role_enum8")]
    role: Role,
    scope_type: ScopeType,
    line_ids: Vec<String>,
    /// Employee ID of the user who made the change.
    updated_by: String,
}

/// Current access rights of a user, as read from `users_current` view.
#[derive(Debug, Row, Deserialize)]
struct UserAccessRow {
    enabled: bool,
    #[serde(with = "role_enum8")]
    role: Role,
    scope_type: ScopeType,
    line_ids: Vec<String>,
}

/// Current rights of a user, as read from `users_current` view, along with
/// their display name from the latest directory snapshots.
#[derive(Row, Deserialize)]
struct UserEntryRow {
    employee_id: String,
    display_name: Option<String>,
    enabled: bool,
    #[serde(with = "role_enum8")]
    role: Role,
    scope_type: ScopeType,
    line_ids: Vec<String>,
    #[serde(with = "clickhouse::serde::time::datetime64::micros")]
    updated_at: OffsetDateTime,
    updated_by: String,
}

/// A user with their current rights, as listed by administration routes.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UserEntry {
    employee_id: String,
    display_name: Option<String>,
    enabled: bool,
    role: Role,
    scope: Scope,
    #[serde(with = "time::serde::rfc3339")]
    updated_at: OffsetDateTime,
    updated_by: String,
}

impl From<UserEntryRow> for UserEntry {
    fn from(value: UserEntryRow) -> Self {
        Self {
            employee_id: value.employee_id,
            display_name: value.display_name,
            enabled: value.enabled,
            role: value.role,
            scope: Scope::from_db_repr(value.scope_type, value.line_ids),
            updated_at: value.updated_at,
            updated_by: value.updated_by,
        }
    }
}

/// Access rights to set for a user.
#[derive(Deserialize)]
pub(crate) struct AccessUpdate {
    pub(crate) enabled: bool,
    pub(crate) role: Role,
    pub(crate) scope: Scope,
}

/// A version of the rights of a user, as stored in `users` table.
#[derive(Row, Deserialize)]
struct AccessChangeRow {
    enabled: bool,
    #[serde(with = "role_enum8")]
    role: Role,
    scope_type: ScopeType,
    line_ids: Vec<String>,
    #[serde(with = "clickhouse::serde::time::datetime64::micros")]
    updated_at: OffsetDateTime,
    updated_by: String,
}

/// A version of the rights of a user, as returned by the history route.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AccessChange {
    enabled: bool,
    role: Role,
    scope: Scope,
    #[serde(with = "time::serde::rfc3339")]
    updated_at: OffsetDateTime,
    updated_by: String,
}

impl From<AccessChangeRow> for AccessChange {
    fn from(value: AccessChangeRow) -> Self {
        Self {
            enabled: value.enabled,
            role: value.role,
            scope: Scope::from_db_repr(value.scope_type, value.line_ids),
            updated_at: value.updated_at,
            updated_by: value.updated_by,
        }
    }
}

/// Look up the current access rights of a user by employee ID.
///
/// The employee ID must be normalized, as stored in `users` table.
///
/// # Errors
///
/// Returns an error if the database query fails.
pub(crate) async fn lookup_access(client: &Client, employee_id: &str) -> DbResult<UserAccess> {
    const QUERY: &str = "SELECT ?fields FROM users_current WHERE employee_id = ?";

    let fetched = client
        .query(QUERY)
        .bind(employee_id)
        .fetch_optional()
        .await?;

    Ok(fetched.into())
}

/// Insert a row in `users` table, making it the current rights of the user.
async fn insert_row(client: &Client, row: &UserInsertRow) -> DbResult<()> {
    const INSERT_TIMEOUT: Option<Duration> = Some(Duration::from_secs(5));

    let mut insert = client
        .insert::<UserInsertRow>("users")
        .await?
        .with_timeouts(INSERT_TIMEOUT, INSERT_TIMEOUT);
    insert.write(row).await?;
    insert.end().await
}

/// Register a user as an operator without any line, at their first badge
/// login, so that an administrator can then assign their scope.
///
/// # Errors
///
/// Returns an error if the database insert fails.
pub(crate) async fn register_operator(client: &Client, employee_id: &str) -> DbResult<UserAccess> {
    let row = UserInsertRow {
        employee_id: employee_id.into(),
        enabled: true,
        role: Role::Operator,
        scope_type: ScopeType::Lines,
        line_ids: vec![],
        updated_by: REGISTRATION_AUTHOR.into(),
    };

    insert_row(client, &row).await?;

    Ok(UserAccess::Granted {
        role: row.role,
        scope: Scope::from_db_repr(row.scope_type, row.line_ids),
    })
}

/// Set the access rights of a user, recording who changed them.
///
/// The employee ID must be normalized, as stored in `users` table. The user
/// is created if absent.
///
/// # Errors
///
/// Returns an error if the database insert fails.
pub(crate) async fn update_access(
    client: &Client,
    employee_id: &str,
    update: &AccessUpdate,
    updated_by: &str,
) -> DbResult<()> {
    let (scope_type, line_ids) = update.scope.clone().into_db_repr();

    let row = UserInsertRow {
        employee_id: employee_id.into(),
        enabled: update.enabled,
        role: update.role,
        scope_type,
        line_ids,
        updated_by: updated_by.into(),
    };

    insert_row(client, &row).await
}

/// Fetch users with their current rights and display names, all of them or
/// only provided one.
async fn fetch_entries(client: &Client, employee_id: Option<&str>) -> DbResult<Vec<UserEntry>> {
    const QUERY: &str = indoc! {"
        WITH
            ldap AS (
                SELECT trimLeft(trimBoth(employee_id), '0') AS id, any(display_name) AS name
                FROM ldap_users_current
                GROUP BY id
            ),
            badge AS (
                SELECT trimLeft(trimBoth(employee_id), '0') AS id, any(display_name) AS name
                FROM badges_current
                GROUP BY id
            )
        SELECT
            u.employee_id AS employee_id,
            coalesce(ldap.name, badge.name) AS display_name,
            u.enabled AS enabled,
            u.role AS role,
            u.scope_type AS scope_type,
            u.line_ids AS line_ids,
            u.updated_at AS updated_at,
            u.updated_by AS updated_by
        FROM users_current AS u
        LEFT JOIN ldap ON ldap.id = u.employee_id
        LEFT JOIN badge ON badge.id = u.employee_id
        -- A NULL parameter matches every user
        WHERE u.employee_id = ifNull(?, u.employee_id)
        ORDER BY employee_id
        SETTINGS join_use_nulls = 1
    "};

    let fetched = client
        .query(QUERY)
        .bind(employee_id)
        .fetch_all::<UserEntryRow>()
        .await?;

    Ok(fetched.into_iter().map(From::from).collect())
}

/// List users with their current rights, ordered by employee ID.
///
/// Display names come from the latest LDAP users snapshot, else from the
/// latest badges snapshot, matched on normalized employee IDs. Users absent
/// from both have no display name.
///
/// # Errors
///
/// Returns an error if the database query fails.
pub(crate) async fn list_users(client: &Client) -> DbResult<Vec<UserEntry>> {
    fetch_entries(client, None).await
}

/// Get a user with their current rights and display name, as in
/// [`list_users`].
///
/// The employee ID must be normalized, as stored in `users` table. Returns
/// `None` if the user is absent from `users` table.
///
/// # Errors
///
/// Returns an error if the database query fails.
pub(crate) async fn get_user(client: &Client, employee_id: &str) -> DbResult<Option<UserEntry>> {
    let entries = fetch_entries(client, Some(employee_id)).await?;
    Ok(entries.into_iter().next())
}

/// Check whether the user with provided employee ID exists in the last LDAP snapshot.
///
/// # Errors
///
/// Returns an error if the database query fails.
pub(crate) async fn has_directory_account(client: &Client, employee_id: &str) -> DbResult<bool> {
    const QUERY: &str = indoc! {"
        SELECT count()
        FROM ldap_users_current
        WHERE trimLeft(trimBoth(employee_id), '0') = ?
    "};

    let count = client
        .query(QUERY)
        .bind(employee_id)
        .fetch_one::<u64>()
        .await?;

    Ok(count > 0)
}

/// List the versions of the access rights of a user, most recent first.
///
/// The employee ID must be normalized, as stored in `users` table.
///
/// # Errors
///
/// Returns an error if the database query fails.
pub(crate) async fn access_history(
    client: &Client,
    employee_id: &str,
) -> DbResult<Vec<AccessChange>> {
    const QUERY: &str = indoc! {"
        SELECT ?fields
        FROM users
        WHERE employee_id = ?
        ORDER BY updated_at DESC
    "};

    let fetched = client
        .query(QUERY)
        .bind(employee_id)
        .fetch_all::<AccessChangeRow>()
        .await?;

    Ok(fetched.into_iter().map(From::from).collect())
}

/// Storage representation of [`Role`] as `role` column `Enum8` values.
mod role_enum8 {
    use serde::de::{Error as _, Unexpected};
    use serde::{Deserialize, Deserializer, Serializer};

    use super::Role;

    /// Serialize a role as its `Enum8` value.
    pub(super) fn serialize<S: Serializer>(role: &Role, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_i8(*role as i8)
    }

    /// Deserialize a role from its `Enum8` value.
    ///
    /// Fails if the value matches no role.
    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Role, D::Error> {
        let value = i8::deserialize(deserializer)?;
        Role::from_repr(value).ok_or_else(|| {
            D::Error::invalid_value(Unexpected::Signed(value.into()), &"a role Enum8 value")
        })
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    #[test]
    fn only_admins_can_manage_users() {
        let roles = (1..=i8::MAX).filter_map(Role::from_repr);

        for role in roles {
            assert_eq!(role.can_manage_users(), role == Role::Admin, "{role:?}");
        }
    }

    mod row_into_user_access {
        use super::*;

        #[test]
        fn no_row() {
            let user_access: UserAccess = None.into();

            assert_matches!(user_access, UserAccess::NoAccess);
        }

        #[test]
        fn disabled() {
            let user_access = UserAccess::from(Some(UserAccessRow {
                enabled: false,
                role: Role::Admin,
                scope_type: ScopeType::Lines,
                line_ids: vec!["L1".into(), "L2".into()],
            }));

            assert_matches!(user_access, UserAccess::Disabled);
        }

        #[test]
        fn granted_global() {
            let user_access = UserAccess::from(Some(UserAccessRow {
                enabled: true,
                role: Role::Admin,
                scope_type: ScopeType::Global,
                line_ids: vec!["L1".into(), "L2".into()],
            }));

            assert_matches!(
                user_access,
                UserAccess::Granted {
                    role: Role::Admin,
                    scope: Scope::Global
                }
            );
        }

        #[test]
        fn granted_lines() {
            let user_access = UserAccess::from(Some(UserAccessRow {
                enabled: true,
                role: Role::Admin,
                scope_type: ScopeType::Lines,
                line_ids: vec!["L1".into(), "L2".into()],
            }));

            assert_matches!(
                user_access,
                UserAccess::Granted {
                    role: Role::Admin,
                    scope: Scope::Lines(lines)
                } if lines == ["L1", "L2"]
            );
        }
    }

    mod integration {
        use indoc::indoc;

        use super::*;
        use crate::test_support::TestDb;

        /// Insert a `users` row, with enum values given by their SQL names.
        async fn insert_user(
            db: &TestDb,
            employee_id: &str,
            enabled: bool,
            role: &str,
            (scope_type, line_ids): (&str, &[&str]),
            updated_at: &str,
        ) {
            db.client()
                .query(indoc! {"
                    INSERT INTO users
                        (employee_id, enabled, role, scope_type, line_ids, updated_at, updated_by)
                    VALUES (?, ?, ?, ?, ?, ?, 'test')
                "})
                .bind(employee_id)
                .bind(enabled)
                .bind(role)
                .bind(scope_type)
                .bind(line_ids)
                .bind(updated_at)
                .execute()
                .await
                .expect("inserting user should not fail");
        }

        async fn lookup(db: &TestDb, employee_id: &str) -> UserAccess {
            lookup_access(db.client(), employee_id)
                .await
                .expect("lookup should not fail")
        }

        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn no_row() {
            let db = TestDb::new().await;

            assert_matches!(lookup(&db, "1234").await, UserAccess::NoAccess);
            db.drop().await;
        }

        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn latest_row_wins() {
            let db = TestDb::new().await;
            let lines = ("Lines", &["L1"][..]);
            insert_user(&db, "1234", true, "Operator", lines, "2026-01-02 00:00:00").await;
            insert_user(
                &db,
                "1234",
                true,
                "Supervisor",
                lines,
                "2026-01-03 00:00:00",
            )
            .await;
            insert_user(&db, "1234", true, "Quality", lines, "2026-01-01 00:00:00").await;

            assert_matches!(
                lookup(&db, "1234").await,
                UserAccess::Granted {
                    role: Role::Supervisor,
                    ..
                }
            );
            db.drop().await;
        }

        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn latest_row_disabled() {
            let db = TestDb::new().await;
            let global = ("Global", &[][..]);
            insert_user(&db, "1234", true, "Admin", global, "2026-01-01 00:00:00").await;
            insert_user(&db, "1234", false, "Admin", global, "2026-01-02 00:00:00").await;

            assert_matches!(lookup(&db, "1234").await, UserAccess::Disabled);
            db.drop().await;
        }

        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn global_scope_ignores_lines() {
            let db = TestDb::new().await;
            let scope = ("Global", &["L1"][..]);
            insert_user(&db, "1234", true, "Admin", scope, "2026-01-01 00:00:00").await;

            assert_matches!(
                lookup(&db, "1234").await,
                UserAccess::Granted {
                    scope: Scope::Global,
                    ..
                }
            );
            db.drop().await;
        }

        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn lines_scope() {
            let db = TestDb::new().await;
            let scope = ("Lines", &["L1", "L2"][..]);
            insert_user(
                &db,
                "1234",
                true,
                "LineLeader",
                scope,
                "2026-01-01 00:00:00",
            )
            .await;

            assert_matches!(
                lookup(&db, "1234").await,
                UserAccess::Granted { role: Role::LineLeader, scope: Scope::Lines(lines) }
                    if lines == ["L1", "L2"]
            );
            db.drop().await;
        }

        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn registered_operator_has_no_lines() {
            let db = TestDb::new().await;

            let access = register_operator(db.client(), "1234")
                .await
                .expect("registering operator should not fail");

            assert_matches!(
                access,
                UserAccess::Granted { role: Role::Operator, scope: Scope::Lines(lines) }
                    if lines.is_empty()
            );
            assert_matches!(
                lookup(&db, "1234").await,
                UserAccess::Granted { role: Role::Operator, scope: Scope::Lines(lines) }
                    if lines.is_empty()
            );
            db.drop().await;
        }

        /// Automatic registrations must not pass for a human change.
        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn registration_author() {
            let db = TestDb::new().await;

            register_operator(db.client(), "1234")
                .await
                .expect("registering operator should not fail");

            let updated_by = db
                .client()
                .query("SELECT updated_by FROM users_current WHERE employee_id = ?")
                .bind("1234")
                .fetch_one::<String>()
                .await
                .expect("reading author should not fail");
            assert_eq!(updated_by, "badge-login");
            db.drop().await;
        }

        /// Every role inserted by its `Enum8` name in SQL must be read back as
        /// the Rust variant of the same name: catches mismatched values
        /// between [`Role`] and the migration.
        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn every_role_round_trips() {
            let db = TestDb::new().await;
            let roles: Vec<Role> = (1..=i8::MAX).filter_map(Role::from_repr).collect();
            assert!(!roles.is_empty(), "roles should be found");

            for (index, role) in roles.iter().enumerate() {
                let employee_id = index.to_string();
                let scope = ("Global", &[][..]);
                let name = format!("{role:?}");
                insert_user(&db, &employee_id, true, &name, scope, "2026-01-01 00:00:00").await;

                assert_matches!(
                    lookup(&db, &employee_id).await,
                    UserAccess::Granted { role: read, .. } if read == *role,
                    "role {name} should round trip"
                );
            }
            db.drop().await;
        }
    }
}
