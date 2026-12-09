CREATE VIEW ldap_users_current AS
SELECT *
FROM ldap_users
WHERE synchronized_at = (
    SELECT max(latest.synchronized_at)
    FROM ldap_users AS latest
);
