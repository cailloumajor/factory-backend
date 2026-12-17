use std::path::PathBuf;
use std::pin::pin;
use std::time::Duration;
use std::{fmt, mem};

use anyhow::anyhow;
use clap::Args;
use clickhouse::error::Result as DbResult;
use clickhouse::sql::Identifier;
use clickhouse::{Client, Row};
use csv::Reader;
use futures_util::StreamExt;
use indoc::indoc;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::task::{JoinError, JoinHandle, spawn_blocking};
use tokio::time::{MissedTickBehavior, interval};
use tokio_stream::wrappers::IntervalStream;
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, info, info_span, instrument, warn};

use crate::db::Database;

/// The database table this module interacts with.
const TABLE: &str = "badges";

/// Duration between users badges synchronizations.
const SYNCHRONIZE_INTERVAL: Duration = Duration::from_mins(5);
/// Maximum age of the latest snapshot before badge login is reported unavailable.
/// Must be ≤ `badges` table TTL (1 day).
const STALE_THRESHOLD: Duration = Duration::from_hours(24);

/// Badges directory configuration.
#[derive(Args)]
pub(super) struct BadgeConfig {
    /// Path to the badges list CSV file.
    #[arg(env, hide_env_values = true, long)]
    badges_export_path: PathBuf,
}

/// A row of `badges` table.
#[derive(Debug, Row, Serialize)]
struct BadgeRow {
    uid: u64,
    badge_number: u64,
    employee_id: String,
    display_name: String,
    enabled: bool,
    #[serde(with = "clickhouse::serde::time::datetime")]
    synchronized_at: OffsetDateTime,
}

/// Insert badges snapshot.
#[instrument(err(level = "warn"), skip_all)]
async fn insert_snapshot(client: &Client, rows: &[BadgeRow]) -> DbResult<()> {
    const INSERT_TIMEOUT: Option<Duration> = Some(Duration::from_secs(5));

    let mut insert = client
        .insert::<BadgeRow>(TABLE)
        .await?
        .with_timeouts(INSERT_TIMEOUT, INSERT_TIMEOUT);
    for row in rows {
        insert.write(row).await?;
    }
    insert.end().await
}

/// Result of a user lookup by badge UID in latest `badges` snapshot.
#[derive(Debug, Row, Deserialize)]
struct BadgeLookupRow {
    #[serde(with = "clickhouse::serde::time::datetime")]
    snapshot_at: OffsetDateTime,
    #[serde(with = "clickhouse::serde::time::datetime")]
    user_seen_at: OffsetDateTime,
    /// `(employee_id, display_name, enabled)`, defaults if not found.
    user: (String, String, bool),
}

/// Outcome of a user lookup in badges snapshot.
#[derive(Debug)]
pub(super) enum BadgeLookup {
    /// Latest snapshot is too old (or no snapshot at all).
    Stale,
    /// User is absent from latest snapshot.
    NotFound,
    /// User badge is disabled.
    Disabled { employee_id: String },
    /// User badge is enabled in latest snapshot, with the normalized employee
    /// ID (no surrounding whitespace nor leading zeros) of its holder.
    Found {
        employee_id: String,
        display_name: String,
    },
}

impl BadgeLookupRow {
    fn into_lookup(self, now: OffsetDateTime) -> BadgeLookup {
        // Must be checked first: on an empty table both timestamps are the
        // epoch default, so they would compare equal.
        if self.snapshot_at < now - STALE_THRESHOLD {
            return BadgeLookup::Stale;
        }
        if self.user_seen_at != self.snapshot_at {
            return BadgeLookup::NotFound;
        }
        let (employee_id, display_name, enabled) = self.user;
        if !enabled {
            return BadgeLookup::Disabled { employee_id };
        }
        BadgeLookup::Found {
            employee_id,
            display_name,
        }
    }
}

/// Look up a user by badge UID in the latest badges snapshot.
///
/// The outcome tells apart a stale or missing snapshot from a user absent
/// from a fresh one, so that callers can report the directory as unavailable
/// rather than denying access. See [`BadgeLookup`] for each case.
///
/// # Errors
///
/// Returns an error if the database query fails.
pub(super) async fn lookup_user(client: &Client, uid: Uid) -> DbResult<BadgeLookup> {
    const QUERY: &str = indoc! {"
        SELECT
            max(synchronized_at) AS snapshot_at,
            maxIf(synchronized_at, uid = {uid:UInt64}) AS user_seen_at,
            argMaxIf(
                tuple(trimLeft(trimBoth(employee_id), '0'), display_name, enabled),
                synchronized_at,
                uid = {uid:UInt64}
            ) AS user
        FROM ?
    "};

    let row = client
        .query(QUERY)
        .param("uid", uid.0)
        .bind(Identifier(TABLE))
        .fetch_one::<BadgeLookupRow>()
        .await?;

    Ok(row.into_lookup(OffsetDateTime::now_utc()))
}

/// A record of badge in CSV extract file.
#[derive(Deserialize)]
struct BadgeRecord {
    reversed_uid: String,
    badge_number: u64,
    employee_id: String,
    last_name: String,
    first_name: String,
}

/// Errors that can occur when taking badges snapshot.
#[derive(Debug, thiserror::Error)]
enum TakeSnapshotError {
    #[error("error with badges CSV: {0}")]
    Csv(csv::Error),
    #[error("error joining badges list reading task: {0}")]
    ReadTask(JoinError),
}

/// Create a snapshot from badges extract.
#[instrument(err(level = "warn"), skip_all)]
async fn take_snapshot(config: &BadgeConfig) -> Result<Vec<BadgeRow>, TakeSnapshotError> {
    let csv_path = config.badges_export_path.clone();
    let csv_read_task = spawn_blocking(move || {
        Reader::from_path(csv_path).map(|reader| {
            reader
                .into_deserialize()
                .collect::<Vec<Result<BadgeRecord, _>>>()
        })
    });
    let records = csv_read_task
        .await
        .map_err(TakeSnapshotError::ReadTask)?
        .map_err(TakeSnapshotError::Csv)?;

    let synchronized_at = OffsetDateTime::now_utc();

    let rows = records
        .into_iter()
        .filter_map(|record| {
            let record = record
                .inspect_err(|err| {
                    warn!(msg = "error deserializing CSV record", %err);
                })
                .ok()?;
            let uid = Uid::from_reversed_hex(&record.reversed_uid)
                .inspect_err(|err| {
                    warn!(msg = "invalid badge UID", employee_id = record.employee_id, %err);
                })
                .ok()?;
            Some(BadgeRow {
                uid: uid.0,
                badge_number: record.badge_number,
                employee_id: record.employee_id,
                display_name: format!("{} {}", record.first_name, record.last_name),
                // The CSV export has no badge status, until integration with
                // the badge management system.
                enabled: true,
                synchronized_at,
            })
        })
        .collect::<Vec<_>>();

    if rows.is_empty() {
        warn!(msg = "badges snapshot is empty, nothing will be inserted");
    }

    Ok(rows)
}

/// Spawn a task periodically writing badge snapshots to the database.
///
/// Returns a handle to the task.
///
/// If the first run fails, shutdown will be triggered and the task will
/// terminate with the error.
pub(super) fn spawn_badge_task(
    config: BadgeConfig,
    database: Database,
    shutdown: CancellationToken,
) -> JoinHandle<anyhow::Result<()>> {
    tokio::spawn(
        async move {
            info!(msg = "started");

            let mut first_run = true;

            // Build a stream producing periodically until shutdown.
            let mut interval = interval(SYNCHRONIZE_INTERVAL);
            interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
            let stream = IntervalStream::new(interval).take_until(shutdown.cancelled());
            let mut pinned_stream = pin!(stream);

            while pinned_stream.next().await.is_some() {
                // Errors are already logged by the `instrument` attribute of each function.
                let synchronize_fut = async {
                    let rows = take_snapshot(&config).await.ok()?;
                    insert_snapshot(&database.client(), &rows).await.ok()
                };
                let synchronized = synchronize_fut.await.is_some();
                if mem::take(&mut first_run) && !synchronized {
                    shutdown.cancel();
                    return Err(anyhow!("Initial badge synchronization failed"));
                }
            }

            info!(msg = "terminated");

            Ok(())
        }
        .instrument(info_span!("badge_task")),
    )
}

/// Invalid badge UID error.
#[derive(Debug, thiserror::Error)]
#[error("invalid badge UID {0:?} (expected 14 hexadecimal digits)")]
pub(super) struct InvalidUid(String);

/// Badge UID, 7-byte MIFARE, as its big-endian value in ISO byte order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Uid(u64);

impl Uid {
    /// Parse a UID in ISO byte order, as sent by readers.
    pub(super) fn from_iso_hex(hex: &str) -> Result<Self, InvalidUid> {
        parse_bytes(hex).map(Self::from_bytes)
    }

    /// Parse a UID with reversed bytes, as in the CSV export.
    fn from_reversed_hex(hex: &str) -> Result<Self, InvalidUid> {
        parse_bytes(hex).map(|mut bytes| {
            bytes.reverse();
            Self::from_bytes(bytes)
        })
    }

    fn from_bytes(bytes: [u8; 7]) -> Self {
        let mut buf = [0; 8];
        buf[1..].copy_from_slice(&bytes);
        Self(u64::from_be_bytes(buf))
    }
}

impl fmt::Display for Uid {
    /// Format as 14 uppercase hexadecimal digits, in ISO byte order.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:014X}", self.0)
    }
}

/// Parse exactly 7 bytes from 14 hexadecimal digits.
fn parse_bytes(hex: &str) -> Result<[u8; 7], InvalidUid> {
    let mut bytes = [0u8; 7];
    hex::decode_to_slice(hex, &mut bytes).map_err(|_| InvalidUid(hex.into()))?;

    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    /// Badge UID, in ISO byte order as sent by readers.
    const UID: &str = "04A1B2C3D4E5F6";
    /// Same UID, with bytes reversed as in the CSV export.
    const REVERSED_UID: &str = "F6E5D4C3B2A104";
    /// Big-endian value of the UID in ISO byte order.
    const UID_VALUE: u64 = 0x04A1B2C3D4E5F6;

    mod uid {
        use super::*;

        /// Assert that parsing fails in both byte orders, with the input kept
        /// in the error.
        fn assert_invalid(input: &str) {
            assert_matches!(Uid::from_iso_hex(input), Err(InvalidUid(uid)) if uid == input);
            assert_matches!(Uid::from_reversed_hex(input), Err(InvalidUid(uid)) if uid == input);
        }

        #[test]
        fn iso_order_uid() {
            assert_eq!(Uid::from_iso_hex(UID).unwrap(), Uid(UID_VALUE));
        }

        #[test]
        fn reversed_uid() {
            assert_eq!(
                Uid::from_reversed_hex(REVERSED_UID).unwrap(),
                Uid(UID_VALUE)
            );
        }

        #[test]
        fn lowercase_iso_order_uid() {
            assert_eq!(
                Uid::from_iso_hex(&UID.to_lowercase()).unwrap(),
                Uid(UID_VALUE)
            );
        }

        #[test]
        fn lowercase_reversed_uid() {
            assert_eq!(
                Uid::from_reversed_hex(&REVERSED_UID.to_lowercase()).unwrap(),
                Uid(UID_VALUE)
            );
        }

        #[test]
        fn empty_uid() {
            assert_invalid("");
        }

        #[test]
        fn too_short_uid() {
            assert_invalid("04A1B2C3D4E5");
        }

        /// Odd number of digits.
        #[test]
        fn half_byte_uid() {
            assert_invalid("04A1B2C3D4E5F");
        }

        #[test]
        fn too_long_uid() {
            assert_invalid("04A1B2C3D4E5F607");
        }

        #[test]
        fn non_hexadecimal_uid() {
            assert_invalid("04A1B2C3D4E5G6");
        }

        /// `u8::from_str_radix` and `u64::from_str_radix` accept a leading `+`.
        #[test]
        fn signed_uid() {
            assert_invalid("+4A1B2C3D4E5F6");
        }

        /// Sign in a byte other than the first one.
        #[test]
        fn signed_byte_uid() {
            assert_invalid("04A1+2C3D4E5F6");
        }

        #[test]
        fn uid_with_whitespace() {
            assert_invalid(" 4A1B2C3D4E5F6");
        }

        /// 14 bytes long, but not 14 characters.
        #[test]
        fn non_ascii_uid() {
            assert_invalid("04A1B2C3D4E5é");
        }
    }

    mod into_lookup {
        use super::*;

        /// Fixed current time, far enough from the epoch.
        fn now() -> OffsetDateTime {
            OffsetDateTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000)
        }

        fn row(
            snapshot_at: OffsetDateTime,
            user_seen_at: OffsetDateTime,
            enabled: bool,
        ) -> BadgeLookupRow {
            BadgeLookupRow {
                snapshot_at,
                user_seen_at,
                user: ("12345".to_owned(), "John Doe".to_owned(), enabled),
            }
        }

        #[test]
        fn empty_table_is_stale() {
            let row = BadgeLookupRow {
                snapshot_at: OffsetDateTime::UNIX_EPOCH,
                user_seen_at: OffsetDateTime::UNIX_EPOCH,
                user: Default::default(),
            };

            assert_matches!(row.into_lookup(now()), BadgeLookup::Stale);
        }

        #[test]
        fn old_snapshot_is_stale_even_if_badge_found() {
            let snapshot_at = now() - STALE_THRESHOLD - Duration::from_secs(1);

            assert_matches!(
                row(snapshot_at, snapshot_at, true).into_lookup(now()),
                BadgeLookup::Stale
            );
        }

        #[test]
        fn snapshot_at_threshold_is_fresh() {
            let snapshot_at = now() - STALE_THRESHOLD;

            assert_matches!(
                row(snapshot_at, snapshot_at, true).into_lookup(now()),
                BadgeLookup::Found { .. }
            );
        }

        #[test]
        fn badge_only_in_older_snapshot_is_not_found() {
            let snapshot_at = now() - Duration::from_mins(1);
            let user_seen_at = snapshot_at - SYNCHRONIZE_INTERVAL;

            assert_matches!(
                row(snapshot_at, user_seen_at, true).into_lookup(now()),
                BadgeLookup::NotFound
            );
        }

        #[test]
        fn badge_never_seen_is_not_found() {
            let snapshot_at = now() - Duration::from_mins(1);

            assert_matches!(
                row(snapshot_at, OffsetDateTime::UNIX_EPOCH, true).into_lookup(now()),
                BadgeLookup::NotFound
            );
        }

        #[test]
        fn disabled_badge() {
            let snapshot_at = now() - Duration::from_mins(1);

            assert_matches!(
                row(snapshot_at, snapshot_at, false).into_lookup(now()),
                BadgeLookup::Disabled { employee_id } if employee_id == "12345"
            );
        }

        #[test]
        fn found_badge() {
            let snapshot_at = now() - Duration::from_mins(1);

            assert_matches!(
                row(snapshot_at, snapshot_at, true).into_lookup(now()),
                BadgeLookup::Found { employee_id, display_name }
                    if employee_id == "12345" && display_name == "John Doe"
            );
        }
    }

    mod integration {
        use std::{env, fs, process};

        use super::*;
        use crate::test_support::TestDb;

        /// Write a badges CSV export, named after the test, and return its path.
        fn write_export(test_name: &str, records: &[&str]) -> PathBuf {
            let path = env::temp_dir().join(format!("badges_{}_{test_name}.csv", process::id()));
            let mut content =
                "reversed_uid,badge_number,employee_id,last_name,first_name\n".to_owned();
            for record in records {
                content.push_str(record);
                content.push('\n');
            }
            fs::write(&path, content).expect("writing CSV export should not fail");
            path
        }

        /// Import a CSV export into the database, then look up a badge UID.
        async fn lookup_after_import(db: &TestDb, export_path: PathBuf, uid: &str) -> BadgeLookup {
            let config = BadgeConfig {
                badges_export_path: export_path.clone(),
            };
            let rows = take_snapshot(&config)
                .await
                .expect("taking snapshot should not fail");
            fs::remove_file(export_path).expect("removing CSV export should not fail");
            insert_snapshot(db.client(), &rows)
                .await
                .expect("inserting snapshot should not fail");

            let uid = Uid::from_iso_hex(uid).expect("test UID should be valid");
            lookup_user(db.client(), uid)
                .await
                .expect("lookup should not fail")
        }

        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn imported_badge_is_found() {
            let db = TestDb::new().await;
            let export = write_export(
                "imported_badge_is_found",
                &[&format!("{REVERSED_UID},1001, 0012345 ,Doe,John")],
            );

            let lookup = lookup_after_import(&db, export, UID).await;

            assert_matches!(
                lookup,
                BadgeLookup::Found { employee_id, display_name }
                    if employee_id == "12345" && display_name == "John Doe"
            );
            db.drop().await;
        }

        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn unknown_badge_is_not_found() {
            let db = TestDb::new().await;
            let export = write_export(
                "unknown_badge_is_not_found",
                &[&format!("{REVERSED_UID},1001,12345,Doe,John")],
            );

            let lookup = lookup_after_import(&db, export, "04FFFFFFFFFFFF").await;

            assert_matches!(lookup, BadgeLookup::NotFound);
            db.drop().await;
        }
    }
}
