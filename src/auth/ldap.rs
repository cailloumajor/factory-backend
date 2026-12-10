use std::pin::pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use arc_swap::ArcSwap;
use clap::Args;
use futures_util::StreamExt;
use ldap3::{LdapConnAsync, LdapConnSettings, LdapError, Scope, SearchEntry};
use tokio::task::JoinHandle;
use tokio::time::{MissedTickBehavior, interval};
use tokio_stream::wrappers::IntervalStream;
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, info, info_span, instrument, warn};
use url::Host;

use super::db::LdapUserRow;

/// Duration between users snapshots synchronizations.
const SYNCHRONIZE_INTERVAL: Duration = Duration::from_mins(1);
/// Maximum time allowed for each LDAP opeation.
const LDAP_TIMEOUT: Duration = Duration::from_secs(5);

impl LdapUser {}

/// LDAP directory configuration.
#[derive(Args)]
pub(crate) struct LdapConfig {
    /// Hostname of the LDAP server, must be a DNS domain name.
    #[arg(env, long, value_parser = parse_domain_host)]
    ldap_server_host: String,
    /// Base LDAP Distinguished Name for users search.
    #[arg(env, long)]
    ldap_users_base_dn: String,
    /// Kerberos realm used to build users principal.
    #[arg(env, long)]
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

/// Spawn a task to maintain a list of LDAP users in memory, periodically refreshing.
///
/// Upon success, returns the handle to the task and the users registry from the
/// first synchronization.
pub(crate) async fn spawn_ldap_task(
    config: LdapConfig,
    shutdown: CancellationToken,
) -> anyhow::Result<(JoinHandle<()>, Arc<ArcSwap<LdapSnapshot>>)> {
    info!(msg = "getting initial LDAP users snapshot");
    let before = Instant::now();
    let initial_snapshot = take_snapshot(&config)
        .await
        .context("Failed to create initial users snapshot")?;
    let took = before.elapsed();
    info!(msg = "got initial LDAP users snapshot", ?took);
    let snapshot = Arc::new(ArcSwap::from_pointee(initial_snapshot));
    let sent_snapshot = Arc::clone(&snapshot);

    let task = tokio::spawn(
        async move {
            info!(msg = "started");

            // Build a stream producing periodically until shutdown.
            let mut interval = interval(SYNCHRONIZE_INTERVAL);
            interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
            let stream = IntervalStream::new(interval).take_until(shutdown.cancelled());
            let mut pinned_stream = pin!(stream);

            while pinned_stream.next().await.is_some() {
                // Error path is logged by the function `instrument` attribute.
                if let Ok(new_snapshot) = take_snapshot(&config).await {
                    sent_snapshot.store(Arc::new(new_snapshot));
                }
            }

            info!(msg = "terminated");
        }
        .instrument(info_span!("ldap_task")),
    );

    Ok((task, snapshot))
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
#[instrument(err, skip_all)]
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

    let mut rows = Vec::new();

    for entry in entries {
        let search_entry = SearchEntry::construct(entry);
        match user_row_from_search_entry(search_entry, &config.ldap_kerberos_realm) {
            Ok(row) => {
                rows.push(row);
            }
            Err(err) => {
                warn!(msg = "LDAP user search entry error", %err);
            }
        }
    }

    Ok(rows)
}

/// Errors that can occur when building LDAP user row from LDAP search entry.
#[derive(Debug, thiserror::Error)]
enum UserSearchEntryError {}

fn user_row_from_search_entry(
    entry: SearchEntry,
    kerberos_realm: &str,
) -> Result<LdapUserRow, UserSearchEntryError> {
    let attr = |k: &str| entry.attrs.get(k).and_then(|a| a.first());
    let employee_id =
        attr("employeeID").ok_or_else(|| "missing employeeID attribute".to_owned())?;
    let account_name = attr("sAMAccountName")
        .ok_or_else(|| format!("missing sAMAccountName for employeeID {employee_id}"))?;
    let display_name = attr("displayName").unwrap_or_else(|| {
        warn!(
            msg = "missing displayName attribute",
            sAMAccountName = account_name
        );
        account_name
    });
    let user_account_control = attr("userAccountControl")
        .ok_or_else(|| format!("missing userAccountControl for sAMAccountName {account_name}"))?
        .parse::<u32>()
        .map_err(|err| {
            format!("invalid userAccountControl value for sAMAccountName {account_name}: {err}")
        })?;

    Ok(Self {
        principal: format!("{account_name}@{kerberos_realm}"),
        employee_id: employee_id.clone(),
        display_name: display_name.clone(),
        enabled: user_account_control & 0x0002 == 0,
    })
}

#[cfg(test)]
mod tests {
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

            let user = LdapUser::from_ldap_entry(e, "EXAMPLE.COM").unwrap();

            assert_eq!(
                user,
                LdapUser {
                    principal: "jdoe@EXAMPLE.COM".to_owned(),
                    employee_id: "12345".to_owned(),
                    display_name: "John Doe".to_owned(),
                    enabled: true,
                }
            );
        }

        #[test]
        fn principal_uses_given_realm() {
            let e = entry(&[
                ("employeeID", &["12345"]),
                ("sAMAccountName", &["jdoe"]),
                ("displayName", &["John Doe"]),
                ("userAccountControl", &["512"]),
            ]);

            let user = LdapUser::from_ldap_entry(e, "CORP.LOCAL").unwrap();

            assert_eq!(user.principal, "jdoe@CORP.LOCAL");
        }

        #[test]
        fn missing_display_name_falls_back_to_account_name() {
            let e = entry(&[
                ("employeeID", &["12345"]),
                ("sAMAccountName", &["jdoe"]),
                ("userAccountControl", &["512"]),
            ]);

            let user = LdapUser::from_ldap_entry(e, "EXAMPLE.COM").unwrap();

            assert_eq!(user.display_name, "jdoe");
        }

        #[test]
        fn empty_display_name_list_falls_back_to_account_name() {
            let e = entry(&[
                ("employeeID", &["12345"]),
                ("sAMAccountName", &["jdoe"]),
                ("displayName", &[]),
                ("userAccountControl", &["512"]),
            ]);

            let user = LdapUser::from_ldap_entry(e, "EXAMPLE.COM").unwrap();

            assert_eq!(user.display_name, "jdoe");
        }

        #[test]
        fn only_first_value_of_multivalued_attribute_is_used() {
            let e = entry(&[
                ("employeeID", &["12345"]),
                ("sAMAccountName", &["jdoe"]),
                ("displayName", &["First", "Second"]),
                ("userAccountControl", &["512"]),
            ]);

            let user = LdapUser::from_ldap_entry(e, "EXAMPLE.COM").unwrap();

            assert_eq!(user.display_name, "First");
        }

        #[test]
        fn missing_employee_id_is_an_error() {
            let e = entry(&[
                ("sAMAccountName", &["jdoe"]),
                ("displayName", &["John Doe"]),
                ("userAccountControl", &["512"]),
            ]);

            let err = LdapUser::from_ldap_entry(e, "EXAMPLE.COM").unwrap_err();

            assert_eq!(err, "missing employeeID attribute");
        }

        #[test]
        fn missing_account_name_is_an_error() {
            let e = entry(&[
                ("employeeID", &["12345"]),
                ("displayName", &["John Doe"]),
                ("userAccountControl", &["512"]),
            ]);

            let err = LdapUser::from_ldap_entry(e, "EXAMPLE.COM").unwrap_err();

            assert_eq!(err, "missing sAMAccountName for employeeID 12345");
        }

        #[test]
        fn missing_user_account_control_is_an_error() {
            let e = entry(&[
                ("employeeID", &["12345"]),
                ("sAMAccountName", &["jdoe"]),
                ("displayName", &["John Doe"]),
            ]);

            let err = LdapUser::from_ldap_entry(e, "EXAMPLE.COM").unwrap_err();

            assert_eq!(err, "missing userAccountControl for sAMAccountName jdoe");
        }

        #[test]
        fn non_numeric_user_account_control_is_an_error() {
            let e = entry(&[
                ("employeeID", &["12345"]),
                ("sAMAccountName", &["jdoe"]),
                ("displayName", &["John Doe"]),
                ("userAccountControl", &["abc"]),
            ]);

            let err = LdapUser::from_ldap_entry(e, "EXAMPLE.COM").unwrap_err();

            assert!(
                err.starts_with("invalid userAccountControl value for sAMAccountName jdoe: "),
                "unexpected message: {err}"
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

            let err = LdapUser::from_ldap_entry(e, "EXAMPLE.COM").unwrap_err();

            assert!(
                err.starts_with("invalid userAccountControl value for sAMAccountName jdoe: "),
                "unexpected message: {err}"
            );
        }

        #[test]
        fn empty_entry_reports_missing_employee_id_first() {
            let e = entry(&[]);

            let err = LdapUser::from_ldap_entry(e, "EXAMPLE.COM").unwrap_err();

            assert_eq!(err, "missing employeeID attribute");
        }

        #[test]
        fn normal_account_is_enabled() {
            let e = entry(&[
                ("employeeID", &["12345"]),
                ("sAMAccountName", &["jdoe"]),
                ("displayName", &["John Doe"]),
                ("userAccountControl", &["512"]), // NORMAL_ACCOUNT
            ]);

            let user = LdapUser::from_ldap_entry(e, "EXAMPLE.COM").unwrap();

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

            let user = LdapUser::from_ldap_entry(e, "EXAMPLE.COM").unwrap();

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

            let user = LdapUser::from_ldap_entry(e, "EXAMPLE.COM").unwrap();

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

            let user = LdapUser::from_ldap_entry(e, "EXAMPLE.COM").unwrap();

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

            let user = LdapUser::from_ldap_entry(e, "EXAMPLE.COM").unwrap();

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

            let user = LdapUser::from_ldap_entry(e, "EXAMPLE.COM").unwrap();

            assert!(user.enabled);
        }
    }
}
