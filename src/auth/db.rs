use clickhouse::Row;
use serde::Serialize;
use time::OffsetDateTime;

/// A row of `badges` table.
#[derive(Debug, Row, Serialize)]
#[expect(dead_code, reason = "badge login not implemented yet")]
pub(super) struct BadgeRow {
    pub(super) uid: u64,
    pub(super) badge_number: u64,
    pub(super) employee_id: String,
    pub(super) display_name: String,
    pub(super) enabled: bool,
    #[serde(with = "clickhouse::serde::time::datetime")]
    pub(super) synchronized_at: OffsetDateTime,
}
