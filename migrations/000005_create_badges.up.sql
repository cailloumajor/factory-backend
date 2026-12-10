CREATE TABLE badges
(
    uid UInt64 COMMENT 'MIFARE UID, ISO byte order (0x04 first, big-endian)',
    badge_number UInt64,
    employee_id String,
    display_name String,
    enabled Bool,
    synchronized_at DateTime('UTC')
)
ENGINE = MergeTree
ORDER BY (synchronized_at, uid)
TTL synchronized_at + INTERVAL 1 DAY;
