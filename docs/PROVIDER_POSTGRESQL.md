# UEP Native PostgreSQL Provider (`pg.*`)

**Independent PostgreSQL v3 wire-protocol UEP provider built on `postgres-protocol` over TCP without MCP, OpenAPI, JSON-RPC, or C `libpq` bindings.**

## Capabilities

| Capability | Effect | Scope | Pushdown / Semantics |
| :--- | :--- | :--- | :--- |
| `pg.schemas` | Read | `pg:read` | `information_schema.schemata` discovery |
| `pg.tables` | Read | `pg:read` | Column schema discovery via `$1` schema parameter |
| `pg.query` | Read | `pg:read` | Parameterized `$1..$N` predicates, projection, `ORDER BY`, `LIMIT`/`OFFSET` |
| `pg.aggregate` | Read | `pg:read` | In-DB `COUNT`/`SUM`/`AVG`/`MIN`/`MAX` + `GROUP BY` |
| `pg.join` | Read | `pg:read` | Validated `INNER JOIN` on allowlisted tables |
| `pg.insert` | Write | `pg:write` | Transactional `BEGIN` -> parameterized `INSERT` -> `COMMIT`/`ROLLBACK` |
| `pg.update` | Write | `pg:write` | Transactional `BEGIN` -> parameterized `UPDATE` -> `COMMIT`/`ROLLBACK` |
| `pg.raw_sql` | Write | `pg:admin` | Disabled by default (`allow_unrestricted_sql = false`) |

## Security Controls
- Strict `[a-zA-Z_][a-zA-Z0-9_]*` identifier validation + `allowed_tables` allowlist policy.
- Read-only mode blocks mutations even if caller scopes allow writes.
- Unrestricted model-generated SQL is rejected with `ErrorCode::PermissionDenied`.
- Supports Trust, Cleartext, MD5, and `SCRAM-SHA-256` PostgreSQL authentication.

## Verification Scope & Honest Limitations
- **Verified**: End-to-end Extended Query Protocol (`Parse`/`Describe`/`Bind`/`Execute`/`Sync`), `SimpleQuery` transactions, pushdown queries/aggregates, SQL-injection rejection, and policy enforcement in `crates/uep-providers/tests/phase4d_providers_tests.rs` against an isolated local PostgreSQL v3 TCP wire harness (`PgWireHarness`).
- **Unverified on Host**: Live external `postgres.exe` daemon execution was not run because no local PostgreSQL server binary is installed on this host. Point `PostgresProviderConfig::new(dsn)` to any live PostgreSQL instance to run against a system daemon.
