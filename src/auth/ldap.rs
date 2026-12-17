use std::mem;
use std::num::ParseIntError;
use std::pin::pin;
use std::time::Duration;

use anyhow::anyhow;
use clap::Args;
use clickhouse::error::Result as DbResult;
use clickhouse::sql::Identifier;
use clickhouse::{Client, Row};
use futures_util::StreamExt;
use indoc::indoc;
use ldap3::{LdapConnAsync, LdapConnSettings, LdapError, Scope, SearchEntry};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::task::JoinHandle;
use tokio::time::{MissedTickBehavior, interval};
use tokio_stream::wrappers::IntervalStream;
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, info, info_span, instrument, warn};
use url::Host;

use crate::db::Database;

/// The database table this module interacts with.
const TABLE: &str = "ldap_users";

/// Duration between users snapshots synchronizations.
const SYNCHRONIZE_INTERVAL: Duration = Duration::from_mins(5);
/// Maximum age of the latest snapshot before SSO is reported unavailable.
/// Must be ≤ `ldap_users` TTL (1 day).
const STALE_THRESHOLD: Duration = Duration::from_hours(24);
/// Maximum time allowed for each LDAP operation.
const LDAP_TIMEOUT: Duration = Duration::from_secs(5);

/// LDAP directory configuration.
#[derive(Args)]
pub(super) struct LdapConfig {
    /// Hostname of the LDAP server, must be a DNS domain name.
    #[arg(env, hide_env_values = true, long, value_parser = parse_domain_host)]
    ldap_server_host: String,
    /// Base LDAP Distinguished Name for users search.
    #[arg(env, hide_env_values = true, long)]
    ldap_users_base_dn: String,
    /// Kerberos realm used to build users principal.
    #[arg(env, hide_env_values = true, long)]
    ldap_kerberos_realm: String,
}

/// Errors that can occur during parsing DNS domain hostname.
#[derive(Debug, thiserror::Error)]
enum DomainHostParseError {
    #[error(transparent)]
    Parse(#[from] url::ParseError),
    #[error("hostname is not a valid DNS domain name")]
    NotDomain,
}

/// Parse a DNS domain hostname.
fn parse_domain_host(s: &str) -> Result<String, DomainHostParseError> {
    let host = Host::parse(s)?;
    let Host::Domain(domain) = host else {
        return Err(DomainHostParseError::NotDomain);
    };

    Ok(domain)
}

/// A row of `ldap_users` table.
#[derive(Debug, Row, Serialize)]
struct LdapUserRow {
    employee_id: String,
    principal: String,
    display_name: String,
    enabled: bool,
    #[serde(with = "clickhouse::serde::time::datetime")]
    synchronized_at: OffsetDateTime,
}

/// Insert LDAP users snapshot.
#[instrument(err(level = "warn"), skip_all)]
async fn insert_snapshot(client: &Client, rows: &[LdapUserRow]) -> DbResult<()> {
    const INSERT_TIMEOUT: Option<Duration> = Some(Duration::from_secs(5));

    let mut insert = client
        .insert::<LdapUserRow>(TABLE)
        .await?
        .with_timeouts(INSERT_TIMEOUT, INSERT_TIMEOUT);
    for row in rows {
        insert.write(row).await?;
    }
    insert.end().await
}

/// Result of a user lookup by principal in latest `ldap_users` snapshot.
#[derive(Debug, Row, Deserialize)]
struct LdapLookupRow {
    #[serde(with = "clickhouse::serde::time::datetime")]
    snapshot_at: OffsetDateTime,
    #[serde(with = "clickhouse::serde::time::datetime")]
    user_seen_at: OffsetDateTime,
    /// `(employee_id, display_name, enabled)`, defaults if not found.
    user: (String, String, bool),
}

/// Outcome of a user lookup in LDAP users snapshot.
#[derive(Debug)]
pub(super) enum LdapLookup {
    /// Latest snapshot is too old (or no snapshot at all).
    Stale,
    /// User is absent from latest snapshot.
    NotFound,
    /// User account is disabled in directory.
    Disabled { employee_id: String },
    /// User account is enabled in latest snapshot, with its normalized
    /// employee ID (no surrounding whitespace nor leading zeros).
    Found {
        employee_id: String,
        display_name: String,
    },
}

impl LdapLookupRow {
    fn into_lookup(self, now: OffsetDateTime) -> LdapLookup {
        // Must be checked first: on an empty table both timestamps are the
        // epoch default, so they would compare equal.
        if self.snapshot_at < now - STALE_THRESHOLD {
            return LdapLookup::Stale;
        }
        if self.user_seen_at != self.snapshot_at {
            return LdapLookup::NotFound;
        }
        let (employee_id, display_name, enabled) = self.user;
        if !enabled {
            return LdapLookup::Disabled { employee_id };
        }
        LdapLookup::Found {
            employee_id,
            display_name,
        }
    }
}

/// Spawn a task periodically writing LDAP users snapshots to the database.
///
/// Returns a handle to the task.
///
/// If the first run fails, shutdown will be triggered and the task will
/// terminate with the error.
pub(super) fn spawn_ldap_task(
    config: LdapConfig,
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
                    return Err(anyhow!("Initial LDAP synchronization failed"));
                }
            }

            info!(msg = "terminated");

            Ok(())
        }
        .instrument(info_span!("ldap_task")),
    )
}

/// Look up a user by Kerberos principal in the latest LDAP users snapshot.
///
/// The outcome tells apart a stale or missing snapshot from a user absent
/// from a fresh one, so that callers can report the directory as unavailable
/// rather than denying access. See [`LdapLookup`] for each case.
///
/// # Errors
///
/// Returns an error if the database query fails.
pub(super) async fn lookup_user(client: &Client, principal: &str) -> DbResult<LdapLookup> {
    const QUERY: &str = indoc! {"
        SELECT
            max(synchronized_at) AS snapshot_at,
            maxIf(synchronized_at, principal = {principal:String}) AS user_seen_at,
            argMaxIf(
                tuple(trimLeft(trimBoth(employee_id), '0'), display_name, enabled),
                synchronized_at,
                principal = {principal:String}
            ) AS user
        FROM ?
    "};

    let row = client
        .query(QUERY)
        .param("principal", principal)
        .bind(Identifier(TABLE))
        .fetch_one::<LdapLookupRow>()
        .await?;

    Ok(row.into_lookup(OffsetDateTime::now_utc()))
}

/// Errors that can occur when taking LDAP users snapshot.
#[derive(Debug, thiserror::Error)]
enum TakeSnapshotError {
    #[error("error connecting to LDAP server: {0}")]
    Connect(#[source] LdapError),
    #[error("error binding to LDAP server: {0}")]
    Bind(#[source] LdapError),
    #[error("error with LDAP search: {0}")]
    Search(#[source] LdapError),
}

/// Create a users snapshot from LDAP search.
#[instrument(err(level = "warn"), skip_all)]
async fn take_snapshot(config: &LdapConfig) -> Result<Vec<LdapUserRow>, TakeSnapshotError> {
    let url = format!("ldap://{}", config.ldap_server_host);

    let conn_settings = LdapConnSettings::new().set_conn_timeout(LDAP_TIMEOUT);
    let (conn, mut ldap) = LdapConnAsync::with_settings(conn_settings, &url)
        .await
        .map_err(TakeSnapshotError::Connect)?;
    ldap3::drive!(conn);

    ldap.with_timeout(LDAP_TIMEOUT)
        .sasl_gssapi_bind(&config.ldap_server_host)
        .await
        .map_err(TakeSnapshotError::Bind)?;

    let (entries, _) = ldap
        .with_timeout(LDAP_TIMEOUT)
        .search(
            &config.ldap_users_base_dn,
            Scope::Subtree,
            "(&(objectCategory=person)(objectClass=user)(employeeID=*))",
            [
                "employeeID",
                "sAMAccountName",
                "displayName",
                "userAccountControl",
            ],
        )
        .await
        .and_then(|res| res.success())
        .map_err(TakeSnapshotError::Search)?;

    let synchronized_at = OffsetDateTime::now_utc();

    let mut rows = Vec::new();

    for entry in entries {
        let search_entry = SearchEntry::construct(entry);
        match user_from_search_entry(search_entry, &config.ldap_kerberos_realm, synchronized_at) {
            Ok(row) => {
                rows.push(row);
            }
            Err(err) => {
                warn!(msg = "LDAP user search entry error", %err);
            }
        }
    }

    if rows.is_empty() {
        warn!(msg = "LDAP users snapshot is empty, nothing will be inserted");
    }

    Ok(rows)
}

/// Errors that can occur when building LDAP user row from LDAP search entry.
#[derive(Debug, thiserror::Error)]
enum UserSearchEntryError {
    #[error("missing {attr} attribute for {dn}")]
    MissingAttribute { dn: String, attr: String },
    #[error("invalid userAccountControl value {raw} for {dn}: {err}")]
    UacValue {
        dn: String,
        raw: String,
        err: ParseIntError,
    },
}

fn user_from_search_entry(
    entry: SearchEntry,
    kerberos_realm: &str,
    synchronized_at: OffsetDateTime,
) -> Result<LdapUserRow, UserSearchEntryError> {
    let attr = |k: &str| {
        entry.attrs.get(k).and_then(|a| a.first()).ok_or_else(|| {
            UserSearchEntryError::MissingAttribute {
                dn: entry.dn.clone(),
                attr: k.to_owned(),
            }
        })
    };
    let employee_id = attr("employeeID")?;
    let account_name = attr("sAMAccountName")?;
    let display_name = attr("displayName")?;
    let raw_uac = attr("userAccountControl")?;
    let uac = raw_uac
        .parse::<u32>()
        .map_err(|err| UserSearchEntryError::UacValue {
            dn: entry.dn,
            raw: raw_uac.clone(),
            err,
        })?;

    Ok(LdapUserRow {
        employee_id: employee_id.clone(),
        principal: format!("{account_name}@{kerberos_realm}"),
        display_name: display_name.clone(),
        enabled: uac & 0x0002 == 0,
        synchronized_at,
    })
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    mod ldap_user_from_ldap_entry {
        use super::*;

        use std::collections::HashMap;

        fn entry(attrs: &[(&str, &[&str])]) -> SearchEntry {
            SearchEntry {
                dn: "CN=Test,OU=Users,DC=example,DC=com".to_owned(),
                attrs: attrs
                    .iter()
                    .map(|(k, vs)| {
                        (
                            (*k).to_owned(),
                            vs.iter().map(|v| (*v).to_owned()).collect(),
                        )
                    })
                    .collect(),
                bin_attrs: HashMap::new(),
            }
        }

        #[test]
        fn valid_entry() {
            let e = entry(&[
                ("employeeID", &["12345"]),
                ("sAMAccountName", &["jdoe"]),
                ("displayName", &["John Doe"]),
                ("userAccountControl", &["512"]),
            ]);

            let user =
                user_from_search_entry(e, "EXAMPLE.COM", OffsetDateTime::UNIX_EPOCH).unwrap();

            assert_eq!(user.employee_id, "12345");
            assert_eq!(user.principal, "jdoe@EXAMPLE.COM");
            assert_eq!(user.display_name, "John Doe");
            assert!(user.enabled);
            assert_eq!(user.synchronized_at, OffsetDateTime::UNIX_EPOCH);
        }

        #[test]
        fn principal_uses_given_realm() {
            let e = entry(&[
                ("employeeID", &["12345"]),
                ("sAMAccountName", &["jdoe"]),
                ("displayName", &["John Doe"]),
                ("userAccountControl", &["512"]),
            ]);

            let user = user_from_search_entry(e, "CORP.LOCAL", OffsetDateTime::UNIX_EPOCH).unwrap();

            assert_eq!(user.principal, "jdoe@CORP.LOCAL");
        }

        #[test]
        fn only_first_value_of_multivalued_attribute_is_used() {
            let e = entry(&[
                ("employeeID", &["12345"]),
                ("sAMAccountName", &["jdoe"]),
                ("displayName", &["First", "Second"]),
                ("userAccountControl", &["512"]),
            ]);

            let user =
                user_from_search_entry(e, "EXAMPLE.COM", OffsetDateTime::UNIX_EPOCH).unwrap();

            assert_eq!(user.display_name, "First");
        }

        #[test]
        fn missing_employee_id_is_an_error() {
            let e = entry(&[
                ("sAMAccountName", &["jdoe"]),
                ("displayName", &["John Doe"]),
                ("userAccountControl", &["512"]),
            ]);

            let err =
                user_from_search_entry(e, "EXAMPLE.COM", OffsetDateTime::UNIX_EPOCH).unwrap_err();

            assert_matches!(
                err,
                UserSearchEntryError::MissingAttribute { attr, .. } if attr == "employeeID"
            );
        }

        #[test]
        fn missing_account_name_is_an_error() {
            let e = entry(&[
                ("employeeID", &["12345"]),
                ("displayName", &["John Doe"]),
                ("userAccountControl", &["512"]),
            ]);

            let err =
                user_from_search_entry(e, "EXAMPLE.COM", OffsetDateTime::UNIX_EPOCH).unwrap_err();

            assert_matches!(
                err,
                UserSearchEntryError::MissingAttribute { attr, .. } if attr == "sAMAccountName"
            );
        }

        #[test]
        fn missing_display_name_is_an_error() {
            let e = entry(&[
                ("employeeID", &["12345"]),
                ("sAMAccountName", &["jdoe"]),
                ("userAccountControl", &["512"]),
            ]);

            let err =
                user_from_search_entry(e, "EXAMPLE.COM", OffsetDateTime::UNIX_EPOCH).unwrap_err();

            assert_matches!(
                err,
                UserSearchEntryError::MissingAttribute { attr, .. } if attr == "displayName"
            );
        }

        #[test]
        fn missing_user_account_control_is_an_error() {
            let e = entry(&[
                ("employeeID", &["12345"]),
                ("sAMAccountName", &["jdoe"]),
                ("displayName", &["John Doe"]),
            ]);

            let err =
                user_from_search_entry(e, "EXAMPLE.COM", OffsetDateTime::UNIX_EPOCH).unwrap_err();

            assert_matches!(
                err,
                UserSearchEntryError::MissingAttribute { attr, .. } if attr == "userAccountControl"
            );
        }

        #[test]
        fn non_numeric_user_account_control_is_an_error() {
            let e = entry(&[
                ("employeeID", &["12345"]),
                ("sAMAccountName", &["jdoe"]),
                ("displayName", &["John Doe"]),
                ("userAccountControl", &["abc"]),
            ]);

            let err =
                user_from_search_entry(e, "EXAMPLE.COM", OffsetDateTime::UNIX_EPOCH).unwrap_err();

            assert_matches!(
                err,
                UserSearchEntryError::UacValue { raw, .. } if raw == "abc"
            );
        }

        #[test]
        fn negative_user_account_control_is_an_error() {
            let e = entry(&[
                ("employeeID", &["12345"]),
                ("sAMAccountName", &["jdoe"]),
                ("displayName", &["John Doe"]),
                ("userAccountControl", &["-1"]),
            ]);

            let err =
                user_from_search_entry(e, "EXAMPLE.COM", OffsetDateTime::UNIX_EPOCH).unwrap_err();

            assert_matches!(
                err,
                UserSearchEntryError::UacValue { raw, .. } if raw == "-1"
            );
        }

        #[test]
        fn empty_entry_reports_missing_employee_id_first() {
            let e = entry(&[]);

            let err =
                user_from_search_entry(e, "EXAMPLE.COM", OffsetDateTime::UNIX_EPOCH).unwrap_err();

            assert_matches!(
                err,
                UserSearchEntryError::MissingAttribute { attr, .. } if attr == "employeeID"
            );
        }

        #[test]
        fn normal_account_is_enabled() {
            let e = entry(&[
                ("employeeID", &["12345"]),
                ("sAMAccountName", &["jdoe"]),
                ("displayName", &["John Doe"]),
                ("userAccountControl", &["512"]), // NORMAL_ACCOUNT
            ]);

            let user =
                user_from_search_entry(e, "EXAMPLE.COM", OffsetDateTime::UNIX_EPOCH).unwrap();

            assert!(user.enabled);
        }

        #[test]
        fn accountdisable_bit_disables_user() {
            let e = entry(&[
                ("employeeID", &["12345"]),
                ("sAMAccountName", &["jdoe"]),
                ("displayName", &["John Doe"]),
                ("userAccountControl", &["514"]), // NORMAL_ACCOUNT | ACCOUNTDISABLE
            ]);

            let user =
                user_from_search_entry(e, "EXAMPLE.COM", OffsetDateTime::UNIX_EPOCH).unwrap();

            assert!(!user.enabled);
        }

        #[test]
        fn accountdisable_alone_disables_user() {
            let e = entry(&[
                ("employeeID", &["12345"]),
                ("sAMAccountName", &["jdoe"]),
                ("displayName", &["John Doe"]),
                ("userAccountControl", &["2"]), // ACCOUNTDISABLE
            ]);

            let user =
                user_from_search_entry(e, "EXAMPLE.COM", OffsetDateTime::UNIX_EPOCH).unwrap();

            assert!(!user.enabled);
        }

        #[test]
        fn other_flags_without_accountdisable_keep_user_enabled() {
            let e = entry(&[
                ("employeeID", &["12345"]),
                ("sAMAccountName", &["jdoe"]),
                ("displayName", &["John Doe"]),
                // NORMAL_ACCOUNT | DONT_EXPIRE_PASSWORD
                ("userAccountControl", &["66048"]),
            ]);

            let user =
                user_from_search_entry(e, "EXAMPLE.COM", OffsetDateTime::UNIX_EPOCH).unwrap();

            assert!(user.enabled);
        }

        #[test]
        fn other_flags_with_accountdisable_disable_user() {
            let e = entry(&[
                ("employeeID", &["12345"]),
                ("sAMAccountName", &["jdoe"]),
                ("displayName", &["John Doe"]),
                // NORMAL_ACCOUNT | DONT_EXPIRE_PASSWORD | ACCOUNTDISABLE
                ("userAccountControl", &["66050"]),
            ]);

            let user =
                user_from_search_entry(e, "EXAMPLE.COM", OffsetDateTime::UNIX_EPOCH).unwrap();

            assert!(!user.enabled);
        }

        #[test]
        fn zero_user_account_control_is_enabled() {
            let e = entry(&[
                ("employeeID", &["12345"]),
                ("sAMAccountName", &["jdoe"]),
                ("displayName", &["John Doe"]),
                ("userAccountControl", &["0"]),
            ]);

            let user =
                user_from_search_entry(e, "EXAMPLE.COM", OffsetDateTime::UNIX_EPOCH).unwrap();

            assert!(user.enabled);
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
        ) -> LdapLookupRow {
            LdapLookupRow {
                snapshot_at,
                user_seen_at,
                user: ("12345".to_owned(), "John Doe".to_owned(), enabled),
            }
        }

        #[test]
        fn empty_table_is_stale() {
            let row = LdapLookupRow {
                snapshot_at: OffsetDateTime::UNIX_EPOCH,
                user_seen_at: OffsetDateTime::UNIX_EPOCH,
                user: Default::default(),
            };

            assert_matches!(row.into_lookup(now()), LdapLookup::Stale);
        }

        #[test]
        fn old_snapshot_is_stale_even_if_user_found() {
            let snapshot_at = now() - STALE_THRESHOLD - Duration::from_secs(1);

            assert_matches!(
                row(snapshot_at, snapshot_at, true).into_lookup(now()),
                LdapLookup::Stale
            );
        }

        #[test]
        fn snapshot_at_threshold_is_fresh() {
            let snapshot_at = now() - STALE_THRESHOLD;

            assert_matches!(
                row(snapshot_at, snapshot_at, true).into_lookup(now()),
                LdapLookup::Found { .. }
            );
        }

        #[test]
        fn user_only_in_older_snapshot_is_not_found() {
            let snapshot_at = now() - Duration::from_mins(1);
            let user_seen_at = snapshot_at - SYNCHRONIZE_INTERVAL;

            assert_matches!(
                row(snapshot_at, user_seen_at, true).into_lookup(now()),
                LdapLookup::NotFound
            );
        }

        #[test]
        fn user_never_seen_is_not_found() {
            let snapshot_at = now() - Duration::from_mins(1);

            assert_matches!(
                row(snapshot_at, OffsetDateTime::UNIX_EPOCH, true).into_lookup(now()),
                LdapLookup::NotFound
            );
        }

        #[test]
        fn disabled_user() {
            let snapshot_at = now() - Duration::from_mins(1);

            assert_matches!(
                row(snapshot_at, snapshot_at, false).into_lookup(now()),
                LdapLookup::Disabled { employee_id } if employee_id == "12345"
            );
        }

        #[test]
        fn found_user() {
            let snapshot_at = now() - Duration::from_mins(1);

            assert_matches!(
                row(snapshot_at, snapshot_at, true).into_lookup(now()),
                LdapLookup::Found { employee_id, display_name }
                    if employee_id == "12345" && display_name == "John Doe"
            );
        }
    }

    mod integration {
        use super::*;
        use crate::test_support::TestDb;

        const PRINCIPAL: &str = "jdoe@EXAMPLE.COM";

        fn row(
            principal: &str,
            employee_id: &str,
            enabled: bool,
            synchronized_at: OffsetDateTime,
        ) -> LdapUserRow {
            LdapUserRow {
                employee_id: employee_id.to_owned(),
                principal: principal.to_owned(),
                display_name: "John Doe".to_owned(),
                enabled,
                synchronized_at,
            }
        }

        /// Insert a snapshot and look up the test user.
        async fn lookup_after(db: &TestDb, snapshots: &[Vec<LdapUserRow>]) -> LdapLookup {
            for rows in snapshots {
                insert_snapshot(db.client(), rows)
                    .await
                    .expect("inserting snapshot should not fail");
            }
            lookup_user(db.client(), PRINCIPAL)
                .await
                .expect("lookup should not fail")
        }

        fn minutes_ago(minutes: u64) -> OffsetDateTime {
            OffsetDateTime::now_utc() - Duration::from_secs(minutes * 60)
        }

        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn empty_table_is_stale() {
            let db = TestDb::new().await;

            let lookup = lookup_after(&db, &[]).await;

            assert_matches!(lookup, LdapLookup::Stale);
            db.drop().await;
        }

        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn old_snapshot_is_stale() {
            let db = TestDb::new().await;
            let snapshot = vec![row(PRINCIPAL, "1234", true, minutes_ago(25 * 60))];

            let lookup = lookup_after(&db, &[snapshot]).await;

            assert_matches!(lookup, LdapLookup::Stale);
            db.drop().await;
        }

        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn user_in_latest_snapshot_is_found() {
            let db = TestDb::new().await;
            let snapshot = vec![
                row(PRINCIPAL, "1234", true, minutes_ago(1)),
                row("other@EXAMPLE.COM", "5678", true, minutes_ago(1)),
            ];

            let lookup = lookup_after(&db, &[snapshot]).await;

            assert_matches!(
                lookup,
                LdapLookup::Found { employee_id, display_name }
                    if employee_id == "1234" && display_name == "John Doe"
            );
            db.drop().await;
        }

        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn user_only_in_older_snapshot_is_not_found() {
            let db = TestDb::new().await;
            let older = vec![row(PRINCIPAL, "1234", true, minutes_ago(10))];
            let latest = vec![row("other@EXAMPLE.COM", "5678", true, minutes_ago(5))];

            let lookup = lookup_after(&db, &[older, latest]).await;

            assert_matches!(lookup, LdapLookup::NotFound);
            db.drop().await;
        }

        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn disabled_user() {
            let db = TestDb::new().await;
            let snapshot = vec![row(PRINCIPAL, "1234", false, minutes_ago(1))];

            let lookup = lookup_after(&db, &[snapshot]).await;

            assert_matches!(
                lookup,
                LdapLookup::Disabled { employee_id } if employee_id == "1234"
            );
            db.drop().await;
        }

        #[tokio::test]
        #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
        async fn employee_id_is_normalized() {
            let db = TestDb::new().await;
            let snapshot = vec![row(PRINCIPAL, " 001234 ", true, minutes_ago(1))];

            let lookup = lookup_after(&db, &[snapshot]).await;

            assert_matches!(
                lookup,
                LdapLookup::Found { employee_id, .. } if employee_id == "1234"
            );
            db.drop().await;
        }
    }
}
