use clickhouse::error::Result as DbResult;
use clickhouse::{Client, Row};
use serde::{Deserialize, Serialize};
use serde_repr::{Deserialize_repr, Serialize_repr};

use super::access::{Role, Scope};

/// A row of `users` table.
#[derive(Debug, Row, Serialize)]
#[expect(dead_code, reason = "users administration not implemented yet")]
struct UserRow {
    employee_id: String,
    enabled: bool,
    #[serde(with = "role_enum8")]
    role: Role,
    scope_type: ScopeType,
    line_ids: Vec<String>,
    /// Employee ID of the user who made the change.
    updated_by: String,
}

/// Represents `scope_type` column Enum type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize_repr, Deserialize_repr)]
#[repr(i8)]
enum ScopeType {
    Lines = 1,
    Global = 2,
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

/// Outcome of an application user access lookup.
#[derive(Debug, Clone)]
pub(super) enum UserAccess {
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
                scope: (scope_type, line_ids).into(),
            },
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
pub(super) async fn lookup_access(client: &Client, employee_id: &str) -> DbResult<UserAccess> {
    const QUERY: &str = "SELECT ?fields FROM users_current WHERE employee_id = ?";

    let fetched = client
        .query(QUERY)
        .bind(employee_id)
        .fetch_optional()
        .await?;

    Ok(fetched.into())
}

/// Storage representation of [`Role`] as `role` column `Enum8` values.
mod role_enum8 {
    use serde::de::{Error as _, Unexpected};
    use serde::{Deserialize, Deserializer, Serializer};

    use crate::auth::access::Role;

    /// Serialize a role as its `Enum8` value.
    #[expect(dead_code, reason = "users administration not implemented yet")]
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

/// Build a scope from `scope_type` and `line_ids` columns values.
///
/// [`ScopeType::Global`] takes priority: `line_ids` is then ignored.
impl From<(ScopeType, Vec<String>)> for Scope {
    fn from(value: (ScopeType, Vec<String>)) -> Self {
        match value.0 {
            ScopeType::Lines => Self::Lines(value.1),
            ScopeType::Global => Self::Global,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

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
