CREATE TABLE ldap_users
(
    employee_id String,
    principal String,
    display_name String,
    enabled Bool,
    synchronized_at DateTime('UTC')
)
ENGINE = MergeTree
ORDER BY (synchronized_at, principal)
TTL synchronized_at + INTERVAL 1 DAY;
