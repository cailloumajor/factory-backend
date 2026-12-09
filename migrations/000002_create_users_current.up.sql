CREATE VIEW users_current AS
SELECT
    employee_id,
    state.1 AS enabled,
    state.2 AS role,
    state.3 AS scope_type,
    state.4 AS line_ids,
    last_updated_at AS updated_at
FROM (
    SELECT
        employee_id,
        argMax(
            tuple(enabled, role, scope_type, line_ids),
            updated_at
        ) AS state,
        max(updated_at) AS last_updated_at
    FROM users
    GROUP BY employee_id
) AS latest;
