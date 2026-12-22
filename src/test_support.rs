//! Helpers shared by tests.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use clickhouse::Client;

/// Environment variable providing the HTTP port of the integration ClickHouse
/// server, set by the `clickhouse-integration` mise daemon.
const HTTP_PORT_VAR: &str = "CLICKHOUSE_INTEGRATION_HTTP_PORT";

/// Directory of the migration files applied to test databases.
const MIGRATIONS_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/migrations");

/// Statement prefixes of access control migrations, which are not applied to
/// test databases: roles are global to the server, and tests run as the
/// default user.
const ACCESS_CONTROL_PREFIXES: [&str; 2] = ["CREATE ROLE", "GRANT"];

/// Uniquely named ClickHouse database with the migrated schema, isolating an
/// integration test from the others.
pub(crate) struct TestDb {
    name: String,
    client: Client,
}

impl TestDb {
    /// Create a test database and apply the migrations to it.
    ///
    /// # Panics
    ///
    /// Panics if the integration server is not configured or reachable, or if
    /// a migration fails.
    pub(crate) async fn new() -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);

        let port = std::env::var(HTTP_PORT_VAR).unwrap_or_else(|_| {
            panic!("{HTTP_PORT_VAR} should be set, run tests with `mise run test:cargo`")
        });
        let server = Client::default().with_url(format!("http://127.0.0.1:{port}"));

        let name = format!(
            "test_{}_{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        server
            .query(&format!("CREATE DATABASE `{name}`"))
            .execute()
            .await
            .expect("creating test database should not fail");

        let client = server.with_database(&name);
        for (file, statement) in migrations() {
            client
                .query(&statement)
                .execute()
                .await
                .unwrap_or_else(|err| panic!("applying migration {file} should not fail: {err}"));
        }

        Self { name, client }
    }

    /// Client bound to the test database.
    pub(crate) fn client(&self) -> &Client {
        &self.client
    }

    /// Drop the test database.
    ///
    /// Must be called at the end of each test, as dropping is asynchronous.
    /// Databases of failed tests are left on the integration server.
    pub(crate) async fn drop(self) {
        self.client
            .query(&format!("DROP DATABASE `{}`", self.name))
            .execute()
            .await
            .expect("dropping test database should not fail");
    }
}

/// Read the schema migrations, in order, as file names and statements.
fn migrations() -> Vec<(String, String)> {
    let mut paths: Vec<PathBuf> = fs::read_dir(MIGRATIONS_DIR)
        .expect("reading migrations directory should not fail")
        .map(|entry| {
            entry
                .expect("reading migration entry should not fail")
                .path()
        })
        .filter(|path| path.to_string_lossy().ends_with(".up.sql"))
        .collect();
    paths.sort();

    paths
        .into_iter()
        .map(|path| {
            let sql = fs::read_to_string(&path).expect("reading migration should not fail");
            let statement = sql.trim().trim_end_matches(';').to_owned();
            let file = path
                .file_name()
                .expect("migration should have a file name")
                .to_string_lossy()
                .into_owned();
            (file, statement)
        })
        .filter(|(_, statement)| {
            !ACCESS_CONTROL_PREFIXES
                .iter()
                .any(|prefix| statement.starts_with(prefix))
        })
        .collect()
}

/// Read the whole body of a response.
pub(crate) async fn body(res: axum::response::Response) -> axum::body::Bytes {
    axum::body::to_bytes(res.into_body(), 64 * 1024)
        .await
        .expect("decoding body should not fail")
}
