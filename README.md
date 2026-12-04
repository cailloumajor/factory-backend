# Factory Backend (factory-backend)

HTTP backend for factory needs, serving among others traceability data stored
in ClickHouse.

## Configuration

| Command-line option | Environment variable     | Default          | Description                   |
| ------------------- | ------------------------ | ---------------- | ----------------------------- |
| `--listen`          | `FACTORY_BACKEND_LISTEN` | `127.0.0.1:8080` | Socket address to listen on   |

Logging is configured with the `RUST_LOG` environment variable
(e.g. `RUST_LOG=info`).

SSO authentication (`/auth/sso`) uses SPNEGO, with the service keytab read
from the `KRB5_KTNAME` environment variable. See [docs/spnego.md](docs/spnego.md)
for the Active Directory, host and client setup.

## Routes

| Method | Path      | Description                         |
| ------ | --------- | ----------------------------------- |
| `GET`  | `/health` | Liveness probe, `204 No Content`    |

## Development

Tools are managed by [mise](https://mise.jdx.dev/), and Git hooks by
[hk](https://hk.jdx.dev/):

```console
mise install
hk install
```

The pre-commit and commit-msg hooks check for terms of a denylist kept outside
the repository, see `scripts/check-denylist`.
