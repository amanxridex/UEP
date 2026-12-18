# UEP Live Infrastructure Validation (`LIVE_PROVIDER_VALIDATION.md`)

Updated for **Phase 6B**. This document maintains an explicit verification matrix strictly separating **live real-daemon tests** (real external processes, sockets, filesystems, and cryptographic handshakes) from **wire/HTTP contract tests** and **blocked external integrations**.

---

## 1. Provider Validation Matrix

| Provider / Component | Implementation Status | Wire / Contract Tested | Live External Validation Status | External Target / Blocker |
|---|---|---|---|---|
| `SandboxedFsProvider` (`fs.*`) | Implemented | Yes | **Verified Live** | Native Windows 11 NTFS (`phase5d_live_validation_tests.rs`, `phase6b_app_live_workflow_tests.rs`) |
| Hybrid PQ mTLS Transport (`uep-transport`) | Implemented | Yes | **Verified Live** | Multi-process loopback TCP + `X25519MLKEM768` + `ML-DSA-65` CEA (`native_app_tests.rs`, `phase6b_app_live_workflow_tests.rs`) |
| `IpWorkbenchApp` (`workbench.*`, `uep-app`) | Implemented (Expanded Phase 6B) | Yes | **Verified Live** | Real distributed workflow spanning `workbench.*`, `fs.*`, live PostgreSQL 16.4, and live RustFS S3 over Hybrid PQ mTLS (`phase6b_app_live_workflow_tests.rs`; synthetic IP data only) |
| Python 3.14 & TypeScript Independent Clients/SDKs | Implemented | Yes | **Verified Live** | Executed directly against live Rust `RuntimeServer` (`Phase 4C`) |
| `PostgresProvider` (`pg.*`) | Implemented (Expanded Phase 6B: TLS + Pool + RLS + `pg.tx_insert_all`) | Yes | **Verified Live** | Real **PostgreSQL 16.4** portable daemon (`initdb.exe` + `pg_ctl.exe` + `postgres.exe`, `phase6b_live_infra_tests.rs`) |
| `ObjectStorageProvider` (`obj.*`) | Implemented (Expanded Phase 6B: AWS SigV4 + S3 XML + Versioning + Retry) | Yes | **Verified Live** | Real **RustFS v1.0.7** S3 server (`rustfs.exe`, `phase6b_live_infra_tests.rs`) |
| `SupabaseProvider` (`supabase.*`) | Implemented | Yes (`LocalHttpTestServer` in `phase4d_providers_tests.rs`) | **BLOCKED (Partial)** | Host has no Docker/Podman and no installed WSL2 distro (`wsl -l -v` reports none). Underlying PostgreSQL RLS (`ENABLE ROW LEVEL SECURITY`) is live-verified on PG 16.4, but full PostgREST/GoTrue/Storage container stack remains **unverified live**. |
| `GoogleDriveProvider` (`gdrive.*`) | Implemented | Yes (`LocalHttpTestServer` in `phase4d_providers_tests.rs`) | **BLOCKED (Prepared, `#[ignore]`)** | Live integration test (`test_phase6b_live_google_drive_explicit_auth_required`) is ready; **unexecuted / blocked** until explicit non-production OAuth credentials (`UEP_GDRIVE_TEST_ACCESS_TOKEN`) are supplied. |

---

## 2. Reproducible Unprivileged Host Provisioning

Host inspection confirmed:
- `docker` / `podman`: absent from `PATH`
- `wsl -l -v`: no Linux distribution installed (`Default Version: 2`)
- `winget` / `choco`: present on host (NOT invoked to avoid unrequested privileged OS service changes)

Portable user-space bootstrap script created at [scripts/setup_live_infra.ps1](file:///c:/Users/User/UEP/scripts/setup_live_infra.ps1):
- Provisions official **PostgreSQL 16.4** (`io.zonky.test:embedded-postgres-binaries-windows-amd64:16.4.0`, verified `postgres.exe` `16.4` + `initdb.exe` `16.4`) into `%LOCALAPPDATA%\Temp\uep_infra\pg16\bin` (no administrator rights needed).
- Provisions **RustFS v1.0.7** (`rustfs-windows-x86_64-v1.0.7.zip`, `rustfs.exe` `1.0.7`) S3-compatible server into `%LOCALAPPDATA%\Temp\uep_infra\rustfs`.
- Nothing inside `%LOCALAPPDATA%\Temp\uep_infra` is committed to Git.

---

## 3. Live PostgreSQL 16.4 Verified Capabilities (`phase6b_live_infra_tests.rs`)

Test `test_phase6b_live_postgres_16_4_full_suite` starts an isolated `initdb` cluster on an ephemeral port and verifies:
1. **Encrypted Native PGv3 Wire + Auth:** `SSLRequest` (`ssl = on` in `postgresql.conf`) verified over `rustls` CA-anchored TLS (`used_tls() == true`) with `SCRAM-SHA-256` authentication.
2. **Schema & Metadata Discovery:** `pg.schemas` (`public`) and `pg.tables` (`filings`, `tenants`).
3. **Parameterized Injection Defense:** `pg.query` binds `$1` via PG Extended Query (`' OR '1'='1` returns `0` rows).
4. **Atomic Transaction Rollback (`pg.tx_insert_all`):** Multi-row `BEGIN` ... `COMMIT` / `ROLLBACK` verified when row 2 violates `CHECK (fee > 0)`; row 1 is confirmed rolled back (`0` persisted rows).
5. **Least-Privilege Roles & Row Level Security (RLS):** Non-superuser `uep_app` (`NOSUPERUSER NOBYPASSRLS`) with PostgreSQL `ENABLE ROW LEVEL SECURITY` + `CREATE POLICY filings_tenant_iso` using `current_setting('app.tenant_id', true)` isolates `acme` (2 rows) vs `beta` (1 row) and blocks cross-tenant `WITH CHECK` writes; read-only role `uep_reader` (`GRANT SELECT`) fails UPDATE at PostgreSQL server level.
6. **Join & Aggregation Pushdown at Scale (10k, 100k, 1M Real Rows):**
   - `pg.join` executes `INNER JOIN` inside PostgreSQL (`3` rows).
   - `generate_series` seeded `10,000`, `100,000`, and `1,000,000` real rows into `scale_events`; measured server-side `COUNT(*)` + grouped `SUM(amount)` pushdown latency:
     - `10,000` rows: **5.61 ms**
     - `100,000` rows: **23.97 ms**
     - `1,000,000` rows: **146.32 ms**
7. **Concurrent Connection Pool:** `8` concurrent threads executing `16` queries over `.with_pool_size(4)` (`100,000` filtered rows/bucket each).
8. **Database Restart Recovery:** `pg_ctl restart -m fast` drops live connections; `PostgresProvider` clears stale pooled sockets and transparently reconnects, returning `1,000,000` on next query.

---

## 4. Live RustFS v1.0.7 S3 Verified Capabilities (`phase6b_live_infra_tests.rs`)

Test `test_phase6b_live_rustfs_s3_full_suite` starts an isolated `rustfs.exe server` with ephemeral volume storage and verifies:
1. **AWS SigV4 Authentication & Bucket Lifecycle:** Signed `AWS4-HMAC-SHA256` (`hmac` + `sha2`) requests for `obj.create_bucket` and `obj.enable_versioning` (`VersioningConfiguration`).
2. **S3 XML Discovery (`obj.list` & `obj.list_versions`):** Parses real S3 XML `<ListBucketResult>` and `<ListVersionsResult>`, confirming distinct `x-amz-version-id` entries across v1 & v2 puts.
3. **Scoped Prefix / Bucket / Traversal Enforcement:** Wrong bucket -> `PermissionDenied`, outside `required_prefix("acme/")` -> `PermissionDenied`, `../` traversal -> `SandboxViolation`.
4. **Large File Transfer (> 1.6 MiB), Byte-Range Reads & SHA-384 Integrity:** Uploads `1,680,000` bytes (`48,000` lines), checks `obj.ref_descriptor`/`HEAD` size + `x-amz-meta-uep-sha384` (fixed HTTP `HEAD` body handling bug in `http_wire.rs`), reassembles object via bounded `256 KiB` `obj.get_range` windows, and confirms byte-for-byte + SHA-384 equality.
5. **Credential Rejection & Rotation:** Invalid SigV4 secret rejected (`HTTP 403`); rotated RustFS credentials invalidate old client keys and accept new keys.
6. **Interrupted-Transfer Retry Recovery:** TCP `FaultProxy` truncates/aborts attempt 1 mid-transfer; `ObjectStorageProvider` bounded retry recovers transparently on attempt 2 against live RustFS.
7. **Object Deletion:** `obj.delete` removes `acme/large_corpus.txt` and `obj.list` confirms remaining object count (`1`).

---

## 5. Expanded Native Application Validation (`uep-app`)

`test_phase6b_workbench_live_distributed_db_docs_s3_and_ai_intent` validates `IpWorkbenchApp` (`crates/uep-app`) using synthetic IP portfolio data executing `workbench.compliance_report` via UEP Intent Compiler (`execute_intent`) and bridging across live OS NTFS (`fs.*`), live PostgreSQL 16.4 (`pg.*`), and live RustFS S3 (`obj.*`) over mutual Hybrid PQ TLS 1.3 (`X25519MLKEM768`).

---

## 6. Reproducible Commands

```powershell
# 1. Provision portable PostgreSQL 16.4 & RustFS v1.0.7 (if not already present)
powershell -ExecutionPolicy Bypass -File scripts/setup_live_infra.ps1

# 2. Run live PostgreSQL 16.4 + RustFS S3 integration tests
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
$env:UEP_REQUIRE_LIVE_INFRA = "1"
cargo test -p uep-providers --test phase6b_live_infra_tests -- --nocapture

# 3. Run expanded native UEP Workbench application live distributed workflow suite
cargo test -p uep-app -- --nocapture
```
