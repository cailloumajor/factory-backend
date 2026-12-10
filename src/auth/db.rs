use clickhouse::Row;
use serde::{Deserialize, Serialize};
use serde_repr::{Deserialize_repr, Serialize_repr};
use time::OffsetDateTime;

use super::Role;

/// Represents `scope_type` column Enum type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize_repr, Deserialize_repr)]
#[repr(i8)]
pub(super) enum ScopeType {
    Lines = 1,
    Global = 2,
}

/// A row of `users` table.
#[derive(Debug, Row, Serialize, Deserialize)]
pub(super) struct UserRow {
    pub(super) employee_id: String,
    pub(super) enabled: bool,
    pub(super) role: Role,
    pub(super) scope_type: ScopeType,
    pub(super) line_ids: Vec<String>,
}

/// A row of `ldap_users` table.
#[derive(Debug, Row, Serialize)]
pub(super) struct LdapUserRow {
    pub(super) employee_id: String,
    pub(super) principal: String,
    pub(super) display_name: String,
    pub(super) enabled: bool,
    #[serde(with = "clickhouse::serde::time::datetime")]
    pub(super) synchronized_at: OffsetDateTime,
}

/// A row of `badges` table.
#[derive(Debug, Row, Serialize)]
pub(super) struct BadgeRow {
    pub(super) uid: u64,
    pub(super) badge_number: u64,
    pub(super) employee_id: u64,
    pub(super) display_name: String,
    pub(super) enabled: bool,
    #[serde(with = "clickhouse::serde::time::datetime")]
    pub(super) synchronized_at: OffsetDateTime,
}
