# ClickHouse

The backend connects to ClickHouse over HTTPS and authenticates with a TLS
client certificate (mutual TLS), without any password. This document describes
the preparation of a ClickHouse environment (database, migrations, and the
ClickHouse user the backend connects as), then the use of the
[migrations](#migrations).

## How it works

- The backend sends its requests to `DATABASE_URL` (`https` only), presenting
  the client certificate `DATABASE_CERT_FILE` and verifying the server against
  `DATABASE_CA_FILE`.
- Each request carries the `X-ClickHouse-User: <DATABASE_USER>` and
  `X-ClickHouse-SSL-Certificate-Auth: on` headers. ClickHouse then
  authenticates the user by matching the client certificate against the
  `ssl_certificate` identification of that user.
- Privileges are not granted to the user directly, but to the
  `factory_backend` role, created and granted by the [migrations](../migrations)
  (`000007_create_backend_role` and the following `grant_backend_*`). The user
  itself is created by hand, once per environment, since its certificate
  identity is environment specific.
- The backend identity is a [SPIFFE ID](https://spiffe.io/docs/latest/spiffe-about/spiffe-concepts/#spiffe-id),
  e.g. `spiffe://corp.example/factory-backend`, carried as a URI subject
  alternative name (SAN) of the client certificate. It names the service
  rather than its host, and cannot be mistaken for a host name certificate
  issued by the same CA.
- The certificate files are checked every minute and reloaded when the CA or
  client certificate changes. Renewing the certificate with the same SAN
  therefore requires no change in ClickHouse, nor any backend restart.

## Configuration

| Command-line option    | Environment variable | Example                                   | Description |
| ---------------------- | -------------------- | ----------------------------------------- | ----------- |
| `--database-url`       | `DATABASE_URL`       | `https://clickhouse.corp.example:8443`    | ClickHouse HTTPS interface URL. |
| `--database-name`      | `DATABASE_NAME`      | `factory`                                 | Database holding the migrated tables. |
| `--database-user`      | `DATABASE_USER`      | `factory_backend_app`                     | ClickHouse user, identified by the client certificate. |
| `--database-ca-file`   | `DATABASE_CA_FILE`   | `/etc/factory-backend/db_ca.crt`          | PEM CA certificate(s) used to verify the ClickHouse server. |
| `--database-cert-file` | `DATABASE_CERT_FILE` | `/etc/factory-backend/db_client.crt`      | PEM client certificate chain, leaf first, then intermediate CA(s). |
| `--database-key-file`  | `DATABASE_KEY_FILE`  | `/etc/factory-backend/db_client.key`      | PEM private key of the client certificate. |

## Server prerequisites

Certificate authentication is only available on the HTTPS interface, which
must request and verify client certificates. In the server configuration:

```xml
<clickhouse>
    <https_port>8443</https_port>
    <openSSL>
        <server>
            <certificateFile>/etc/clickhouse-server/certs/server.crt</certificateFile>
            <privateKeyFile>/etc/clickhouse-server/certs/server.key</privateKeyFile>
            <!-- Root CA of the backend client certificate -->
            <caConfig>/etc/clickhouse-server/certs/ca.crt</caConfig>
            <loadDefaultCAFile>false</loadDefaultCAFile>
            <verificationMode>strict</verificationMode>
        </server>
    </openSSL>
</clickhouse>
```

- `strict` rejects, during the TLS handshake, any connection without a client
  certificate issued by the CA in `caConfig`, on every TLS port.
- The migrations do not go through the TLS ports: an operator applies them
  over the native protocol on the loopback address of the server (see
  [Migrations](#migrations)). Do not expose the clear text ports, `tcp_port`
  (`9000`) and `http_port` (`8123`), outside the server: remove `http_port` if
  unused, and block `tcp_port` in the firewall (`listen_host` applies to all
  the ports, and cannot restrict it alone).

SQL-driven access control must also be enabled (`access_control_path`, and an
administrator with `access_management`), as for the migrations, which create
the `factory_backend` role.

The steps below are done once per environment, in this order, before the first
deployment of the backend.

## 1. Database and migration user

As a ClickHouse administrator, create the database, and the user the
migrations are applied as:

```sql
CREATE DATABASE factory;

CREATE USER factory_migrate
    IDENTIFIED WITH sha256_password BY '<password>'
    HOST LOCAL
    DEFAULT DATABASE factory;

GRANT CREATE TABLE, CREATE VIEW ON factory.* TO factory_migrate;
GRANT SELECT, INSERT ON factory.* TO factory_migrate WITH GRANT OPTION;
GRANT CREATE ROLE ON *.* TO factory_migrate;
```

- The migrations do not create the database, which must exist beforehand.
- `HOST LOCAL` only allows connections from the server itself, including those
  coming through an SSH tunnel. A connection from any other address fails with
  `AUTHENTICATION_FAILED`, even with the right password.
- The password protects the user from the other local accounts of the server.
  Use a long random one (e.g. `openssl rand -base64 32`), kept in the secret
  store of the operators. The user has no client certificate to manage.
- `CREATE TABLE` and `CREATE VIEW` create the tables, views and the
  `schema_migrations` table, and `SELECT, INSERT` read and record the applied
  versions in it.
- `WITH GRANT OPTION` lets the migrations grant `SELECT` and `INSERT` to the
  `factory_backend` role, which they create with `CREATE ROLE`.
- Extend these privileges when a new migration needs more (e.g.
  `ALTER TABLE`, `DROP TABLE`).
- This user is distinct from the backend one: the backend only needs the
  privileges of the `factory_backend` role, and never the right to change the
  schema or the privileges.

## 2. Initial migrations

Apply the migrations, as described in [In production](#in-production), so
that the tables and the `factory_backend` role exist before the backend user
is created.

## 3. Client certificate

Issue a client certificate for the backend from any CA trusted by the server
`caConfig`. The requirements are:

- Its SPIFFE ID as a URI SAN, e.g. `spiffe://corp.example/factory-backend`.
  The subject common name is informative only, as ClickHouse matches the SAN.
- The `clientAuth` extended key usage, if the certificate restricts its
  usages.
- If issued by an intermediate CA, the certificate file holds the leaf
  certificate followed by the intermediate(s), which the backend presents as
  a chain. The server `caConfig` then only needs the root CA.

Check the SAN with:

```console
$ openssl x509 -in /etc/factory-backend/db_client.crt -noout -ext subjectAltName
X509v3 Subject Alternative Name:
    URI:spiffe://corp.example/factory-backend
```

The certificate files can be replaced at any time, e.g. on renewal: the backend
picks them up within a minute, without any signal or restart. Keep the same
SAN, so that no change is needed in ClickHouse.

The private key is a credential: make it readable by the backend service
account (and the renewal tooling, if any) only.

### Example: step-ca

With [step-ca](https://smallstep.com/docs/step-ca/), request the certificate
with the SPIFFE ID as the only SAN:

```console
step ca certificate factory-backend \
    /etc/factory-backend/db_client.crt /etc/factory-backend/db_client.key \
    --san spiffe://corp.example/factory-backend
```

- The written certificate file already holds the leaf certificate followed by
  the step-ca intermediate. The root, for the server `caConfig`, is given by
  `step ca root`.
- The provisioner used must allow URI SANs under `spiffe://corp.example/`
  (no restrictive provisioner policy, or one listing this URI).

step-ca certificates are short-lived (24 hours by default). Renew them
continuously, for instance with a service running:

```console
step ca renew --daemon \
    /etc/factory-backend/db_client.crt /etc/factory-backend/db_client.key
```

## 4. Backend user creation

Once the `factory_backend` role is created by the
[initial migrations](#2-initial-migrations), as a ClickHouse administrator:

```sql
CREATE USER factory_backend_app
    IDENTIFIED WITH ssl_certificate SAN 'URI:spiffe://corp.example/factory-backend'
    HOST IP '10.0.0.10'
    DEFAULT DATABASE factory;

GRANT factory_backend TO factory_backend_app;
```

- The `SAN` value is the type (`URI:`) followed by the SPIFFE ID, exactly as
  in the client certificate.
- Matching the subject common name instead
  (`IDENTIFIED WITH ssl_certificate CN 'factory-backend'`) is possible but not
  recommended: any certificate issued by the CA with that CN, whatever its
  purpose, would then authenticate as the backend.
- `HOST` restricts the addresses the user may connect from, here the backend
  host. Omit it to allow any address.
- The user is named differently from the role, to avoid confusing them.
- Granted roles are enabled by default, so no `DEFAULT ROLE` is needed. The
  role grants `SELECT` and `INSERT` on the backend tables, and `SELECT` on
  the `*_current` views.
- Do not assign a `readonly` settings profile: the backend sets query settings
  (`async_insert`) on its requests, which a read-only user is not allowed to.

When the ClickHouse deployment is a cluster, add `ON CLUSTER <cluster>` to both
statements.

## 5. Verification

From the backend host, with the backend certificate files:

```console
$ echo 'SELECT currentUser(), currentRoles()' \
  | curl https://clickhouse.corp.example:8443 \
    --cacert /etc/factory-backend/db_ca.crt \
    --cert /etc/factory-backend/db_client.crt \
    --key /etc/factory-backend/db_client.key \
    -H 'X-ClickHouse-SSL-Certificate-Auth: on' \
    -H 'X-ClickHouse-User: factory_backend_app' \
    --data-binary @-
factory_backend_app	['factory_backend']
```

And check the privileges of the user:

```sql
SHOW GRANTS FOR factory_backend_app;
SHOW GRANTS FOR factory_backend;
```

The backend can then be deployed.

## Migrations

The schema is managed by the SQL files of [`migrations`](../migrations),
applied with [golang-migrate](https://github.com/golang-migrate/migrate)
(`gomigrate` in `mise.toml`, installed by `mise install`, which provides the
`migrate` command).

The database URL uses the ClickHouse native protocol:

```text
clickhouse://127.0.0.1:<port>?database=<database>&username=<user>
```

- The user password, if any, is given by an additional `password` parameter.
- `<port>` is the native TCP port, `9000` by default, reached on the loopback
  address only. The HTTPS interface used by the backend is not used here.
- `database` is the database holding the tables, as in `DATABASE_NAME`. The
  migrations do not qualify table names, so they apply to this database.
- golang-migrate records the applied versions in a `schema_migrations` table
  of that database.

### Local development

The `clickhouse-dev` daemon of `mise.toml` runs a local ClickHouse server,
whose `default` user has no password and `access_management`. Apply the
migrations to it with:

```console
mise run db:migrate
```

The task starts the daemon if needed, creates the `DATABASE_NAME` database
(`factory_dev`) if it does not exist, then runs `migrate ... up`. Running it
again only applies the migrations not applied yet (`no change` when all are).

The ports of the daemons are named mise ports, exported as environment
variables to the tasks, `mise exec` and `mise env`:

| Daemon                   | Variable                           | Base    |
| ------------------------ | ---------------------------------- | ------- |
| `clickhouse-dev`         | `CLICKHOUSE_DEV_HTTP_PORT`         | `18123` |
| `clickhouse-dev`         | `CLICKHOUSE_DEV_HTTPS_PORT`        | `18443` |
| `clickhouse-dev`         | `CLICKHOUSE_DEV_TCP_PORT`          | `19000` |
| `clickhouse-integration` | `CLICKHOUSE_INTEGRATION_HTTP_PORT` | `28123` |
| `clickhouse-integration` | `CLICKHOUSE_INTEGRATION_TCP_PORT`  | `29000` |

- `DATABASE_URL` is derived from `CLICKHOUSE_DEV_HTTPS_PORT` in `mise.toml`, so
  the backend always targets the local server. Do not set it, nor
  `DATABASE_NAME`, in `mise.local.toml`, which would override them.
- The bases are specific to this project, to avoid colliding with other
  projects running their own ClickHouse. If a port is already in use, the
  daemon fails to start, and mise tells how to declare it again with another
  base in `mise.local.toml`.
For any other `migrate` command (e.g. `version`), use the same URL as the
task, from a shell with the mise environment (`mise exec -- $SHELL`, or an
activated mise):

```console
DB="clickhouse://127.0.0.1:$CLICKHOUSE_DEV_TCP_PORT?username=default"
migrate -path migrations -database "$DB&database=$DATABASE_NAME" version
```

### Writing a migration

Create the files of a new migration with:

```console
migrate create -ext sql -dir migrations -seq -digits 6 <name>
```

This creates `NNNNNN_<name>.up.sql` and `NNNNNN_<name>.down.sql`, numbered
after the last migration. The migrations only go forward: write the
`.up.sql` file, and delete the `.down.sql` one. To revert a change, write a
new migration.

- Keep a single statement per file: golang-migrate sends each file as one
  query.
- Never modify a migration already applied in an environment: golang-migrate
  only compares version numbers, and would not apply the change.
- Grant the privileges the backend needs on a new table or view to the
  `factory_backend` role, in a `grant_backend_*` migration, as for the
  existing tables.

### In production

The migrations are applied by an operator, as a step of the deployment, and
never by the backend or its container. They go through the native protocol on
the loopback address of the ClickHouse server, which keeps the TLS ports in
`strict` mode, and leaves no migration credential to the backend.

From a checkout of the version to deploy, open an SSH tunnel to the native
port of the server, then apply the migrations through it:

```console
ssh -f -N -L 39000:127.0.0.1:9000 clickhouse.corp.example
DB='clickhouse://127.0.0.1:39000?database=factory&username=factory_migrate'
migrate -path migrations -database "$DB&password=<password>" up
```

On the server, the connection comes from the loopback address, as required
by the `HOST LOCAL` of the
[migration user](#1-database-and-migration-user). Running `migrate` on the
server itself, with `127.0.0.1:9000`, works the same.

- Apply the migrations before deploying the backend version that needs them.
  The previous version keeps running meanwhile: write migrations it can live
  with, e.g. add a column before using it, and stop using it before dropping
  it.
- The ClickHouse driver of golang-migrate does not lock the migrations across
  processes: a single operator applies them at a time.
- If a migration fails, golang-migrate marks its version as dirty and refuses
  to apply anything else. After fixing the database by hand, mark the last
  successfully applied version with `migrate ... force <version>`.

## Troubleshooting

- `AUTHENTICATION_FAILED`: the certificate SAN does not match the one of the
  user (check both with `openssl x509 -ext subjectAltName` and
  `SHOW CREATE USER factory_backend_app`), the certificate has expired, the
  user name in `DATABASE_USER` is wrong, or the connection comes from an
  address not allowed by `HOST`. For `migrate`: the password is wrong, or the
  connection does not come from the server itself (`HOST LOCAL`), e.g. the
  tunnel targets the public address of the server instead of `127.0.0.1`.
- TLS handshake failure: the client certificate is not issued by the CA in the
  server `caConfig`, or the server certificate is not issued by the CA in
  `DATABASE_CA_FILE`. The server certificate must also be valid for the host
  name (or IP address) of `DATABASE_URL`.
- `ACCESS_DENIED` on a table: the role is not granted to the user
  (`GRANT factory_backend TO factory_backend_app`), or a migration granting
  privileges to the role has not been applied.
