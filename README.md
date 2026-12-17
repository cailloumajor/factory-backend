# Factory Backend (factory-backend)

HTTP backend for factory needs, serving among others traceability data stored
in ClickHouse.

## Usage

<!-- rumdl-disable MD013 -->
```console
$ factory-backend --help
HTTP backend for factory needs

Usage: factory-backend [OPTIONS] --database-url <DATABASE_URL> --database-name <DATABASE_NAME> --database-user <DATABASE_USER> --database-ca-file <DATABASE_CA_FILE> --database-cert-file <DATABASE_CERT_FILE> --database-key-file <DATABASE_KEY_FILE> --ldap-server-host <LDAP_SERVER_HOST> --ldap-users-base-dn <LDAP_USERS_BASE_DN> --ldap-kerberos-realm <LDAP_KERBEROS_REALM> --badges-export-path <BADGES_EXPORT_PATH>

Options:
      --listen <LISTEN>
          Socket address to listen on [env: FACTORY_BACKEND_LISTEN] [default: 127.0.0.1:8080]
      --database-url <DATABASE_URL>
          ClickHouse server URL (must use the `https` scheme) [env: DATABASE_URL]
      --database-name <DATABASE_NAME>
          ClickHouse database name [env: DATABASE_NAME]
      --database-user <DATABASE_USER>
          ClickHouse username [env: DATABASE_USER]
      --database-ca-file <DATABASE_CA_FILE>
          Path to the PEM-encoded CA certificate used to verify the ClickHouse server [env: DATABASE_CA_FILE]
      --database-cert-file <DATABASE_CERT_FILE>
          Path to the PEM-encoded client certificate presented to ClickHouse [env: DATABASE_CERT_FILE]
      --database-key-file <DATABASE_KEY_FILE>
          Path to the PEM-encoded private key of the client certificate [env: DATABASE_KEY_FILE]
      --ldap-server-host <LDAP_SERVER_HOST>
          Hostname of the LDAP server, must be a DNS domain name [env: LDAP_SERVER_HOST]
      --ldap-users-base-dn <LDAP_USERS_BASE_DN>
          Base LDAP Distinguished Name for users search [env: LDAP_USERS_BASE_DN]
      --ldap-kerberos-realm <LDAP_KERBEROS_REALM>
          Kerberos realm used to build users principal [env: LDAP_KERBEROS_REALM]
      --badges-export-path <BADGES_EXPORT_PATH>
          Path to the badges list CSV file [env: BADGES_EXPORT_PATH]
  -h, --help
          Print help
  -V, --version
          Print version

```
<!-- rumdl-enable MD013 -->

## Configuration

| Command-line option | Environment variable     | Default          | Description                   |
| ------------------- | ------------------------ | ---------------- | ----------------------------- |
| `--listen`          | `FACTORY_BACKEND_LISTEN` | `127.0.0.1:8080` | Socket address to listen on   |

Logging is configured with the `RUST_LOG` environment variable
(e.g. `RUST_LOG=info`).

Data is stored in ClickHouse, reached over HTTPS with a TLS client
certificate. It is configured with `DATABASE_URL`, `DATABASE_NAME`,
`DATABASE_USER`, `DATABASE_CA_FILE`, `DATABASE_CERT_FILE` and
`DATABASE_KEY_FILE`. See [docs/clickhouse.md](docs/clickhouse.md) for the
preparation of the database, the ClickHouse user, and the migrations.

SSO authentication (`/auth/sso`) uses SPNEGO, with the service keytab read
from the `KRB5_KTNAME` environment variable. See [docs/spnego.md](docs/spnego.md)
for the Active Directory, host and client setup.

SSO users are resolved against a snapshot of Active Directory users,
synchronized over LDAP with a Kerberos (SASL `GSSAPI`) bind. It is configured
with `LDAP_SERVER_HOST`, `LDAP_USERS_BASE_DN` and `LDAP_KERBEROS_REALM`, and
requires the GSSAPI library parameters `KRB5_CLIENT_KTNAME` and
`KRB5CCNAME=MEMORY:`. See [docs/ldap.md](docs/ldap.md).

## Routes

| Method | Path      | Description                         |
| ------ | --------- | ----------------------------------- |
| `GET`  | `/health` | Liveness probe, `204 No Content`    |

## Development

Tools are managed by [mise](https://mise.jdx.dev/), and Git hooks by
[hk](https://hk.jdx.dev/):

```sh
mise install
hk install
```

A local ClickHouse server runs as a mise daemon. Create the local database and
apply the migrations with `mise run db:migrate`, see
[docs/clickhouse.md](docs/clickhouse.md#local-development).

The pre-commit and commit-msg hooks check for terms of a denylist kept outside
the repository, see `scripts/check-denylist`.

### GSSAPI build dependencies

Before running `cargo build` on Linux, install the MIT Kerberos development
files and `libclang`. The `libgssapi-sys` crate uses `bindgen` and `libclang`
to generate Rust bindings from the GSSAPI headers.

Debian/Ubuntu:

```sh
sudo apt install libkrb5-dev libclang-dev
```

RHEL/Fedora:

```sh
sudo dnf install krb5-devel clang-devel
```

For native builds, `libgssapi-sys` can use `pkg-config` to locate GSSAPI.
If detection fails or `pkg-config` is unavailable, the build script
searches for the library itself.
