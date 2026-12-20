# SPNEGO (Kerberos SSO) setup

The `POST /auth/sso` route authenticates users transparently with their Windows
session, using SPNEGO (`Negotiate` HTTP authentication) against Active
Directory. This document describes the setup required on each side.

Throughout this document, the following example values are used:

| Value                     | Example                         |
| ------------------------- | ------------------------------- |
| AD domain (NetBIOS)       | `CORP`                          |
| Kerberos realm            | `CORP.EXAMPLE` (uppercase)      |
| Backend FQDN (in the URL) | `factory.corp.example`          |
| Service account           | `svc-factory`                   |
| Service principal name    | `HTTP/factory.corp.example`     |

## How it works

- The browser sends `POST /auth/sso` and receives `401` with
  `WWW-Authenticate: Negotiate`.
- The browser asks the KDC (a domain controller) for a service ticket for
  `HTTP/<host in the URL>`, and sends it in `Authorization: Negotiate <token>`.
- The backend decrypts the ticket with the key stored in its keytab, without
  contacting the domain controller, and gets the user principal
  (e.g. `jdoe@CORP.EXAMPLE`).
- The backend replies with a mutual authentication token in
  `WWW-Authenticate`.

## Limitations

- **Single round-trip only.** The backend is stateless: it does not keep the
  GSSAPI context between requests, so it cannot continue a negotiation that
  needs more than one token from the client. When the context is not complete
  after the first token, the backend answers with a bare
  `WWW-Authenticate: Negotiate` challenge, which restarts the authentication
  instead of continuing it (RFC 4559 expects a `401` carrying the server
  token). Kerberos always completes in one round-trip.
- **No NTLM.** NTLM always needs several round-trips, so it is rejected,
  whether wrapped in SPNEGO or sent as a raw NTLMSSP token. Browsers fall back
  to NTLM when they cannot get a Kerberos ticket (workstation not joined to the
  domain, wrong SPN, URL with an IP address or a short name...). Users then get
  a credentials prompt or an error instead of being logged in. See
  [Troubleshooting](#troubleshooting).
- **Dedicated keytab.** The backend does not restrict the accepted service
  principal: a ticket for any principal present in the keytab is accepted. See
  [Keytab](#keytab).

## Active Directory

These steps require a domain administrator (or delegated rights on the target
OU and on SPN registration).

### 1. DNS record

Create an `A` record (not a `CNAME`) for `factory.corp.example` pointing to
the backend host. Browsers build the SPN from the host name they resolve; with
a `CNAME`, depending on the browser and its settings, the SPN may be derived
from the canonical name instead of the alias, which would not match.

### 2. Service account

Create a dedicated **user** account (not a computer account) for the service:

```powershell
New-ADUser -Name "svc-factory" `
  -SamAccountName "svc-factory" `
  -Path "OU=Service Accounts,DC=corp,DC=example" `
  -AccountPassword (Read-Host -AsSecureString "Password") `
  -PasswordNeverExpires $true `
  -CannotChangePassword $true `
  -Enabled $true
```

- The password never needs to be typed again after the keytab is generated, so
  make it long and random.
- `PasswordNeverExpires` avoids a silent breakage when the password expires: a
  password change invalidates the keytab. If the organization policy requires
  rotation, regenerate the keytab each time (see step 4).
- The account does not need any group membership or logon rights.

### 3. Encryption types

Enable AES on the account, and avoid RC4 (deprecated, and disabled by default
on recent domain controllers):

```powershell
Set-ADUser svc-factory -KerberosEncryptionType AES128,AES256
```

This sets `msDS-SupportedEncryptionTypes` to `0x18`. In the account properties
GUI, this corresponds to the "This account supports Kerberos AES 128/256 bit
encryption" checkboxes.

### 4. SPN and keytab

Register the SPN on the account. `-S` checks for duplicates first: when an
SPN is registered on two accounts, the KDC cannot tell which key to use and
refuses to issue the ticket (event 11 on the domain controller), so the client
falls back to NTLM.

```powershell
setspn -S HTTP/factory.corp.example CORP\svc-factory
```

Then generate the keytab:

```powershell
ktpass -out factory.keytab `
  -princ HTTP/factory.corp.example@CORP.EXAMPLE `
  -mapuser CORP\svc-factory `
  -mapop set `
  -crypto AES256-SHA1 `
  -ptype KRB5_NT_PRINCIPAL `
  -pass *
```

- `-pass *` prompts for a password: `ktpass` **resets** the account password
  to this value and increments its key version number (kvno). Any previously
  generated keytab becomes invalid.
- `ktpass` also sets the account UPN to the given principal, which is expected.
- `-crypto AES256-SHA1` must match the encryption types enabled in step 3.
  Use `-crypto ALL` to also include AES128 if some clients require it.
- The realm in `-princ` must be uppercase.

The SPN given to `setspn` has no realm while `-princ` has one, because they
are not stored in the same place:

- `setspn` writes the `servicePrincipalName` attribute of the AD account. AD
  SPNs are always `service/host[:port]`: the realm is implied by the domain.
  The KDC searches this attribute to find which account's key encrypts the
  ticket requested by the browser.
- `ktpass` writes a keytab, a plain Kerberos file read outside of AD. Each
  entry holds the full principal, which must match the server name in the
  ticket (`HTTP/factory.corp.example@CORP.EXAMPLE`). The realm is also part of
  the salt used to derive AES keys from the password: a wrong realm, or one in
  the wrong case, yields wrong keys.

`ktpass -mapuser ... -mapop set` also registers the SPN on the account, so
`setspn` is partly redundant. It is kept for its duplicate check, which
`ktpass` does not do.

If the backend is reachable under several host names, register one SPN per
name (`setspn -S HTTP/<other name> CORP\svc-factory`) and add each principal
to the keytab (`ktpass ... -in factory.keytab -setpass -setupn` for the
additional entries, keeping the same password). Any principal present in the
keytab is accepted by the backend.

Check the registration:

```powershell
setspn -L CORP\svc-factory
```

### 5. Transfer the keytab

The keytab is equivalent to the service account password: transfer it over a
secure channel, and delete the copy on the Windows host afterwards.

## Backend host

### Runtime dependencies

The backend links against the MIT Kerberos GSSAPI library:

- Debian/Ubuntu: `libgssapi-krb5-2`.
- RHEL/Fedora: `krb5-libs`.

If you also build the backend on this host, install the
[GSSAPI build dependencies](../README.md#gssapi-build-dependencies).

### Keytab

Install the keytab with restrictive permissions, readable only by the user
running the backend:

```console
install -o factory -g factory -m 0400 factory.keytab /etc/factory-backend/http.keytab
```

Point the backend to it with the `KRB5_KTNAME` environment variable:

```console
KRB5_KTNAME=FILE:/etc/factory-backend/http.keytab
```

The keytab must be **dedicated** to this service, and only contain its
`HTTP/<host>` principals: the backend accepts tickets for any principal it
contains. In particular, do not point `KRB5_KTNAME` to the host keytab
(`/etc/krb5.keytab`) of a domain-joined Linux machine: it holds `host/...`
and other service principals, whose tickets would then be accepted as well.

Check its content (principals, kvno and encryption types):

```console
klist -kte /etc/factory-backend/http.keytab
```

The kvno must match the one of the AD account
(`Get-ADUser svc-factory -Properties msDS-KeyVersionNumber`).

### Clock synchronization

Kerberos rejects authenticators more than 5 minutes off. Make sure the host
is synchronized with NTP, ideally against the domain controllers.

### Replay cache

MIT Kerberos keeps a replay cache, by default in `/var/tmp`. It must be
writable by the backend user. In a container with a read-only filesystem,
set `KRB5RCACHEDIR` to a writable directory (e.g. a `tmpfs`).

### `krb5.conf`

Validating tickets only requires the keytab: no KDC access is needed from the
backend host. A minimal `/etc/krb5.conf` is enough (or point `KRB5_CONFIG` to
another file):

```ini
[libdefaults]
    default_realm = CORP.EXAMPLE
```

The LDAP users synchronization, however, does contact the KDC: see
[LDAP setup](ldap.md#krb5conf-realm-and-kdc) for the complete configuration.

### TLS

Serve the backend over HTTPS. The Kerberos token itself cannot be replayed,
but the session cookie created after authentication must not travel in clear
text.

## Clients

- The workstation must be joined to the domain, and the user logged in with a
  domain account.
- Access the backend through its FQDN (`https://factory.corp.example`), never
  through an IP address or a short name that does not match the SPN.

### Edge / Chrome (Windows)

The site must be in the **Local intranet** zone, or allowed by policy. Via GPO:

- Internet Explorer zone assignment (`Site to Zone Assignment List`):
  `https://factory.corp.example` → `1` (Intranet zone), **or**
- Edge/Chrome policy `AuthServerAllowlist`: `factory.corp.example`.

### Firefox

Set `network.negotiate-auth.trusted-uris` to `https://factory.corp.example`
(via `about:config` or enterprise policy `Authentication.SPNEGO`).

## Verification

From a Linux host with a domain user:

```console
kinit jdoe@CORP.EXAMPLE
curl -X POST --negotiate -u : -v https://factory.corp.example/auth/sso
```

From a domain-joined Windows workstation, check that a ticket can be obtained
for the service:

```powershell
klist get HTTP/factory.corp.example
```

## Troubleshooting

Enable backend debug logs with `RUST_LOG=factory_backend=debug`, and MIT
Kerberos traces with `KRB5_TRACE=/dev/stderr`.

| Symptom | Likely cause |
| ------- | ------------ |
| Log `multi-round SPNEGO negotiation is not supported`, or `SPNEGO negotiation failed` with a client token starting with `TlRMTVNTUA` (base64 of `NTLMSSP`) | The client fell back to NTLM, which is not supported (see [Limitations](#limitations)): no ticket could be obtained. Check the SPN (`setspn -Q HTTP/factory.corp.example`), the DNS record, and that the URL uses the FQDN. |
| No `Authorization` header sent by the browser | Site not in the Intranet zone / allowlist, or the workstation is not domain-joined. |
| `Key version number for principal in key table is incorrect` | The account password changed after keytab generation: regenerate it. |
| `No key table entry found` / `Wrong principal in request` | The SPN requested by the client does not match a principal of the keytab (other host name, alias, case). |
| `Encryption type not permitted` / `KDC has no support for encryption type` | Encryption types mismatch between the account (step 3) and the keytab (`-crypto`). |
| `Clock skew too great` | Host clock is not synchronized. |
| `Request is a replay` | Replay cache issue, often several instances sharing it or an unwritable directory. |
