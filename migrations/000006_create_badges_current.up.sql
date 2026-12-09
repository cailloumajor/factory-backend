CREATE VIEW badges_current AS
SELECT *
FROM badges
WHERE synchronized_at = (
    SELECT max(latest.synchronized_at)
    FROM badges AS latest
);
