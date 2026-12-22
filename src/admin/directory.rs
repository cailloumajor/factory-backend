//! Directory search, to find people to grant access rights to.
//!
//! The directory merges the latest LDAP users and badges snapshots, on
//! normalized employee IDs.

use axum::extract::{Query, State};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router, routing};
use axum_extra::response::InternalServerError;
use clickhouse::error::Result as DbResult;
use clickhouse::{Client, Row};
use indoc::indoc;
use serde::{Deserialize, Serialize};
use tracing::instrument;

use super::AdminState;

/// Build the directory router, to be nested under `/directory`.
pub(super) fn router() -> Router<AdminState> {
    Router::new().route("/", routing::get(search))
}

/// A person found in the latest LDAP users and badges snapshots.
///
/// Columns keep their snake_case names, while JSON uses camelCase.
#[derive(Row, Deserialize, Serialize)]
#[serde(rename_all(serialize = "camelCase"))]
struct DirectoryEntry {
    /// Normalized employee ID.
    employee_id: String,
    /// Display name from the LDAP snapshot, else from the badges snapshot.
    display_name: String,
    /// Whether the person has an LDAP account, required by roles above
    /// line leader.
    directory_account: bool,
    /// Whether the person has a badge.
    badge: bool,
}

/// Query parameters for `search` handler.
#[derive(Deserialize)]
struct SearchQuery {
    /// Text searched in display names, or at the start of employee IDs.
    q: String,
}

/// Directory search request handler.
// The searched text is not recorded: it may contain names.
#[instrument(name = "admin_search_directory_handler", skip_all)]
async fn search(
    State(state): State<AdminState>,
    Query(query): Query<SearchQuery>,
) -> Result<Json<Vec<DirectoryEntry>>, Response> {
    let entries = search_directory(&state.db.client(), &query.q)
        .await
        .map_err(|err| InternalServerError(err).into_response())?;

    Ok(Json(entries))
}

/// Search people in the latest LDAP users and badges snapshots, by display
/// name, case-insensitively, or by employee ID start.
///
/// `query` is matched as plain text, without wildcards. Results are ordered
/// by employee ID, and limited to `MAX_RESULTS`.
///
/// # Errors
///
/// Returns an error if the database query fails.
async fn search_directory(client: &Client, query: &str) -> DbResult<Vec<DirectoryEntry>> {
    /// Maximum number of results, enough for autocompletion.
    const MAX_RESULTS: u32 = 20;
    const QUERY: &str = indoc! {"
        SELECT
            id AS employee_id,
            -- The directory display name takes priority over the badge one
            argMax(name, in_directory) AS display_name,
            max(in_directory) AS directory_account,
            max(has_badge) AS badge
        FROM (
            SELECT
                trimLeft(trimBoth(employee_id), '0') AS id,
                display_name AS name,
                true AS in_directory,
                false AS has_badge
            FROM ldap_users_current
            UNION ALL
            SELECT trimLeft(trimBoth(employee_id), '0'), display_name, false, true
            FROM badges_current
        )
        GROUP BY id
        HAVING positionCaseInsensitiveUTF8(display_name, {query:String}) > 0
            OR startsWith(employee_id, {query:String})
        ORDER BY employee_id
        LIMIT ?
    "};

    client
        .query(QUERY)
        .param("query", query)
        .bind(MAX_RESULTS)
        .fetch_all()
        .await
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use indoc::indoc;
    use serde_json::{Value, json};

    use crate::admin::test_support::{GLOBAL, get, insert_user, json_body};
    use crate::auth::test_support::EMPLOYEE_ID;
    use crate::test_support::TestDb;

    /// Insert the administrator sending the requests.
    async fn insert_admin(db: &TestDb) {
        insert_user(
            db,
            EMPLOYEE_ID,
            true,
            "Admin",
            GLOBAL,
            "2026-01-01 00:00:00",
        )
        .await;
    }

    /// Insert a LDAP users snapshot of provided `(employee_id, display_name)`
    /// users, taken `hours_ago` hours ago, in a single insert so that every
    /// row shares the same synchronization time.
    async fn insert_ldap_snapshot(db: &TestDb, hours_ago: u32, users: &[(&str, &str)]) {
        db.client()
            .query(indoc! {"
                INSERT INTO ldap_users
                    (employee_id, principal, display_name, enabled, synchronized_at)
                SELECT
                    tupleElement(user, 1),
                    concat(tupleElement(user, 1), '@EXAMPLE.COM'),
                    tupleElement(user, 2),
                    true,
                    now() - toIntervalHour(?)
                FROM (SELECT arrayJoin(?) AS user)
            "})
            .bind(hours_ago)
            .bind(users)
            .execute()
            .await
            .expect("inserting LDAP snapshot should not fail");
    }

    /// Insert a badges snapshot of provided `(uid, employee_id, display_name)`
    /// badges, taken now, in a single insert so that every row shares the
    /// same synchronization time.
    async fn insert_badges_snapshot(db: &TestDb, badges: &[(u64, &str, &str)]) {
        db.client()
            .query(indoc! {"
                INSERT INTO badges
                    (uid, badge_number, employee_id, display_name, enabled, synchronized_at)
                SELECT
                    tupleElement(badge, 1),
                    tupleElement(badge, 1),
                    tupleElement(badge, 2),
                    tupleElement(badge, 3),
                    true,
                    now()
                FROM (SELECT arrayJoin(?) AS badge)
            "})
            .bind(badges)
            .execute()
            .await
            .expect("inserting badges snapshot should not fail");
    }

    /// Search the directory with provided URL encoded query, as the
    /// administrator.
    async fn search(db: &TestDb, query: &str) -> Value {
        let res = get(db, &format!("/directory?q={query}"), true).await;
        assert_eq!(res.status(), StatusCode::OK);
        json_body(res).await
    }

    /// Display names are matched case-insensitively, in both snapshots.
    #[tokio::test]
    #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
    async fn matches_display_name_case_insensitively() {
        let db = TestDb::new().await;
        insert_admin(&db).await;
        insert_ldap_snapshot(&db, 0, &[("23456", "Jane Roe"), ("45678", "John Doe")]).await;
        insert_badges_snapshot(&db, &[(3, "34567", "ROE John")]).await;

        let found = search(&db, "roe").await;

        assert_eq!(
            found,
            json!([
                {
                    "employeeId": "23456",
                    "displayName": "Jane Roe",
                    "directoryAccount": true,
                    "badge": false,
                },
                {
                    "employeeId": "34567",
                    "displayName": "ROE John",
                    "directoryAccount": false,
                    "badge": true,
                },
            ])
        );
        db.drop().await;
    }

    /// Employee IDs are matched from their start: typing the beginning of an
    /// employee ID finds it.
    #[tokio::test]
    #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
    async fn matches_employee_id_prefix() {
        let db = TestDb::new().await;
        insert_admin(&db).await;
        insert_ldap_snapshot(
            &db,
            0,
            &[
                ("23456", "Jane Roe"),
                ("23999", "John Doe"),
                ("32345", "Max Mustermann"),
            ],
        )
        .await;

        let found = search(&db, "23").await;

        let ids: Vec<_> = found
            .as_array()
            .expect("results should be an array")
            .iter()
            .map(|entry| entry["employeeId"].clone())
            .collect();
        assert_eq!(ids, [json!("23456"), json!("23999")]);
        db.drop().await;
    }

    /// A person in both snapshots is returned once, under their normalized
    /// employee ID, with their directory display name.
    #[tokio::test]
    #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
    async fn merges_snapshots_on_normalized_employee_id() {
        let db = TestDb::new().await;
        insert_admin(&db).await;
        insert_ldap_snapshot(&db, 0, &[("23456", "Jane Roe")]).await;
        insert_badges_snapshot(&db, &[(2, " 0023456", "ROE Jane")]).await;

        let found = search(&db, "jane").await;

        assert_eq!(
            found,
            json!([
                {
                    "employeeId": "23456",
                    "displayName": "Jane Roe",
                    "directoryAccount": true,
                    "badge": true,
                },
            ])
        );
        db.drop().await;
    }

    /// People who left since an older snapshot are not found anymore.
    #[tokio::test]
    #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
    async fn searches_latest_snapshots_only() {
        let db = TestDb::new().await;
        insert_admin(&db).await;
        insert_ldap_snapshot(&db, 1, &[("23456", "Jane Roe")]).await;
        insert_ldap_snapshot(&db, 0, &[("45678", "John Doe")]).await;

        let found = search(&db, "roe").await;

        assert_eq!(found, json!([]));
        db.drop().await;
    }

    /// The query is matched as plain text: `%` and `_` are not wildcards.
    #[tokio::test]
    #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
    async fn query_is_matched_literally() {
        let db = TestDb::new().await;
        insert_admin(&db).await;
        insert_ldap_snapshot(&db, 0, &[("23456", "Jane Roe")]).await;

        for query in ["%25", "_"] {
            let found = search(&db, query).await;

            assert_eq!(found, json!([]), "query {query:?} should match nothing");
        }
        db.drop().await;
    }

    /// Results are capped for autocompletion, keeping the lowest employee
    /// IDs.
    #[tokio::test]
    #[ignore = "requires ClickHouse, run with `mise run test:cargo`"]
    async fn results_are_limited() {
        let db = TestDb::new().await;
        insert_admin(&db).await;
        let users: Vec<_> = (1..=25)
            .map(|n| (format!("100{n:02}"), format!("User {n:02}")))
            .collect();
        let users: Vec<_> = users
            .iter()
            .map(|(id, name)| (id.as_str(), name.as_str()))
            .collect();
        insert_ldap_snapshot(&db, 0, &users).await;

        let found = search(&db, "user").await;

        let found = found.as_array().expect("results should be an array");
        assert_eq!(found.len(), 20);
        assert_eq!(found[0]["employeeId"], "10001");
        assert_eq!(found[19]["employeeId"], "10020");
        db.drop().await;
    }
}
