# LDAP (Active Directory) users synchronization

The backend periodically takes a snapshot of the Active Directory users and
stores it in ClickHouse (`ldap_users` table). SSO logins are then resolved
against the latest snapshot. This document describes the setup required for
this synchronization.

It reuses the example values and the service account of
[SPNEGO setup](spnego.md), which must be done first.

## How it works

- Every 5 minutes, the backend connects to `ldap://<LDAP_SERVER_HOST>` (port
  389) and binds with SASL `GSSAPI`, authenticating as the service account
  with Kerberos. No password is configured: the credentials come from the
  keytab.
- The connection is not TLS, so the bind negotiates the Kerberos
  confidentiality (encryption) security layer. All the following LDAP traffic
  is encrypted, which also satisfies the "LDAP server signing requirements"
  domain controller policy.
- The backend searches users with an `employeeID` under `LDAP_USERS_BASE_DN`,
  and builds each user principal as `<sAMAccountName>@<LDAP_KERBEROS_REALM>`.
- If the very first synchronization fails, the backend shuts down. Later
  failures are logged, and SSO is reported unavailable once the latest
  snapshot is more than 24 hours old.

## Configuration

| Command-line option     | Environment variable    | Example                         | Description |
| ----------------------- | ----------------------- | ------------------------------- | ----------- |
| `--ldap-server-host`    | `LDAP_SERVER_HOST`      | `dc01.corp.example`             | FQDN of the domain controller. Also used to build the LDAP service principal `ldap/<host>`, so it must be a DNS name matching an SPN of the domain controller, not an IP address. |
| `--ldap-users-base-dn`  | `LDAP_USERS_BASE_DN`    | `OU=Users,DC=corp,DC=example`   | Base DN of the users search (subtree). |
| `--ldap-kerberos-realm` | `LDAP_KERBEROS_REALM`   | `CORP.EXAMPLE`                  | Realm appended to `sAMAccountName` to build user principals. Must match the realm of the principals received by `/auth/sso` (uppercase). |

## GSSAPI library parameters

The LDAP bind uses the default GSSAPI credentials of the process, with no
explicit principal. The MIT Kerberos library is configured with the following
environment variables and `krb5.conf` settings, in addition to the ones of
[SPNEGO setup](spnego.md#backend-host).

### `KRB5_CLIENT_KTNAME`: client keytab

```console
KRB5_CLIENT_KTNAME=FILE:/etc/factory-backend/http.keytab
```

When no ticket is available in the credentials cache, MIT Kerberos obtains one
by itself from the client keytab (AS request to the KDC), and renews it the
same way when it expires. No `kinit` or cron job is needed.

The same keytab as `KRB5_KTNAME` can be used:

- With no principal requested, the library uses the **first entry** of the
  client keytab, e.g. `HTTP/factory.corp.example@CORP.EXAMPLE`.
- The KDC accepts it as a client principal because `ktpass` set it as the UPN
  of the service account (see [SPNEGO setup](spnego.md#4-spn-and-keytab)).

Check the first entry with `klist -k /etc/factory-backend/http.keytab`, and the
account UPN with `Get-ADUser svc-factory | Select UserPrincipalName`. They
must be identical. When the keytab holds several host names, make sure the one
created first (the UPN) stays first.

Without `KRB5_CLIENT_KTNAME`, the library falls back to the default client
keytab (`/var/kerberos/krb5/user/<uid>/client.keytab` on most
distributions), which is usually missing: the bind then fails with
`No Kerberos credentials available`.

### `KRB5CCNAME`: credentials cache

```console
KRB5CCNAME=MEMORY:
```

The tickets obtained from the client keytab are stored in the credentials
cache. Use an in-memory cache, private to the process:

- The default cache, `FILE:/tmp/krb5cc_<uid>`, is shared by all processes
  running as the same user. If it already holds tickets for another principal
  (e.g. after a manual `kinit`), they are used instead of the keytab, and the
  backend binds as the wrong account.
- No writable `/tmp` is needed, which suits read-only containers.
- Tickets are lost on restart, which only costs one AS request at the next
  synchronization.

### `krb5.conf`: realm and KDC

Unlike ticket validation for `/auth/sso`, the LDAP bind **contacts the KDC**,
so the minimal `krb5.conf` of [SPNEGO setup](spnego.md#krb5conf) must allow
the library to find it:

```ini
[libdefaults]
    default_realm = CORP.EXAMPLE
    dns_lookup_kdc = true

[domain_realm]
    .corp.example = CORP.EXAMPLE
    corp.example = CORP.EXAMPLE
```

- `default_realm` (or the `[domain_realm]` mapping) gives the realm of the
  LDAP service principal: the backend requests `ldap/<LDAP_SERVER_HOST>`
  without a realm.

- The service principal is used as is: no DNS canonicalization (CNAME or
  reverse lookup) is applied to `LDAP_SERVER_HOST`. It must be the name under
  which the domain controller registered its `ldap/` SPN, usually its own FQDN
  (`setspn -L <DC name>` lists them).

- `dns_lookup_kdc = true` (the default) locates the domain controllers with
  the `_kerberos._tcp.corp.example` SRV records published by Active
  Directory. When the host does not use the AD DNS servers, list the KDCs
  explicitly instead:

  ```ini
  [realms]
      CORP.EXAMPLE = {
          kdc = dc01.corp.example
          kdc = dc02.corp.example
      }
  ```

### Summary

| Variable             | Used by                      | Value                                        |
| -------------------- | ---------------------------- | -------------------------------------------- |
| `KRB5_KTNAME`        | `/auth/sso` (acceptor)       | `FILE:/etc/factory-backend/http.keytab`      |
| `KRB5_CLIENT_KTNAME` | LDAP bind (initiator)        | `FILE:/etc/factory-backend/http.keytab`      |
| `KRB5CCNAME`         | LDAP bind (initiator)        | `MEMORY:`                                    |
| `KRB5_CONFIG`        | both (optional)              | path to `krb5.conf`, default `/etc/krb5.conf` |
| `KRB5RCACHEDIR`      | `/auth/sso` (optional)       | writable directory for the replay cache      |
| `KRB5_TRACE`         | both (debugging)             | `/dev/stderr`                                |

## Active Directory

- **Read permissions.** The search reads `employeeID`, `sAMAccountName`,
  `displayName` and `userAccountControl`. They are readable by any
  authenticated user with the default AD permissions, so the service account
  needs no extra rights, unless read access has been restricted on the target
  OU.
- **Network.** The backend host must reach the KDCs (TCP/UDP 88) and the
  domain controller `LDAP_SERVER_HOST` (TCP 389).
- **Clock.** As for SPNEGO, the host clock must be within 5 minutes of the
  domain controllers.

## Verification

Check that a ticket can be obtained from the keytab, then that the LDAP search
works, as the backend user (requires `ldap-utils` and
`libsasl2-modules-gssapi-mit` on Debian/Ubuntu).

A `MEMORY:` cache does not survive between commands, so this manual test uses
a temporary file cache, deleted at the end:

```console
export KRB5CCNAME=FILE:/tmp/krb5cc_ldap_test
kinit -k -t /etc/factory-backend/http.keytab HTTP/factory.corp.example@CORP.EXAMPLE
kvno ldap/dc01.corp.example
ldapsearch -Y GSSAPI -H ldap://dc01.corp.example \
  -b 'OU=Users,DC=corp,DC=example' \
  '(&(objectCategory=person)(objectClass=user)(employeeID=*))' \
  employeeID sAMAccountName displayName userAccountControl
kdestroy
```

## Troubleshooting

Enable MIT Kerberos traces with `KRB5_TRACE=/dev/stderr`. Synchronization
errors are logged in the `ldap_task` span.

| Symptom | Likely cause |
| ------- | ------------ |
| `Initial LDAP synchronization failed` at startup | Any of the errors below on the first run: look at the preceding `take_snapshot` warning. |
| `No Kerberos credentials available` | `KRB5_CLIENT_KTNAME` not set or not readable, or `KRB5CCNAME` pointing to an empty or unreadable cache. |
| `Client not found in Kerberos database` | The first keytab entry is not the UPN of the service account. |
| `Preauthentication failed` | The keytab keys do not match the account password (password changed, wrong realm case at generation). |
| `Cannot find KDC for realm` / `Cannot contact any KDC` | Realm not configured or KDC not reachable: see [`krb5.conf`](#krb5conf-realm-and-kdc). |
| `Server not found in Kerberos database` | `LDAP_SERVER_HOST` does not match an `ldap/` SPN of a domain controller (IP address, alias, load-balanced name). |
| `error connecting to LDAP server` | Port 389 not reachable, or DNS resolution failure. |
| `LDAP users snapshot is empty` | Wrong `LDAP_USERS_BASE_DN`, no user with an `employeeID`, or attributes not readable by the service account. |
| `missing <attr> attribute for <dn>` | That user lacks one of the required attributes, it is skipped. |
