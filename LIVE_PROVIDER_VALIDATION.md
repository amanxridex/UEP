# UEP Live Infrastructure Validation (`LIVE_PROVIDER_VALIDATION.md`)

This document strictly distinguishes **live real-infrastructure tests** executed against real OS resources on the host from **protocol/wire contract tests** and **blocked external integrations** where required infrastructure is absent.

---

## 1. Host Environment Infrastructure Audit

| External System / Binary | Host Availability | Status in Phase 5D |
|---|---|---|
| Local OS Filesystem (`SandboxedFsProvider`) | Native OS (`Windows 11 NTFS`) | **Verified Live** ([phase5d_live_validation_tests.rs](file:///c:/Users/User/UEP/crates/uep-app/tests/phase5d_live_validation_tests.rs)) |
| Hybrid PQ mTLS Multi-Process TCP (`rustls` + `uep-transport`) | Native Loopback Sockets | **Verified Live** (`60s` sustained load + `phase5d_live_validation_tests.rs`) |
| Standalone Native UEP App (`uep-app`) | Native Multi-Crate Binary | **Verified Live** ([native_app_tests.rs](file:///c:/Users/User/UEP/crates/uep-app/tests/native_app_tests.rs)) |
| Python & TypeScript Independent Clients & SDKs | `python 3.14`, `node` + TypeScript | **Verified Live** against Rust Runtime (`Phase 4C`) |
| PostgreSQL (`psql` / `postgres` / Docker container) | **Not installed (`MISS`)** | **BLOCKED (Unverified Live)** — v3 wire & Extended Query `$1..$N` tested ONLY against Phase 4D synthetic TCP wire harness ([phase4d_providers_tests.rs](file:///c:/Users/User/UEP/crates/uep-providers/tests/phase4d_providers_tests.rs)) |
| S3 / MinIO Object Store (`minio` / Docker) | **Not installed (`MISS`)** | **BLOCKED (Unverified Live)** — HTTP Range/HEAD/PUT/DELETE tested ONLY against Phase 4D HTTP wire contract harness |
| Supabase (Local Docker Stack / Hosted Auth) | **No Docker & No test JWT** | **BLOCKED (Unverified Live)** — PostgREST RLS header scoping & `service_role` rejection tested ONLY against HTTP contract server |
| Google Drive API (Live OAuth2) | **No user OAuth credentials** | **BLOCKED (Unverified Live)** — OAuth scopes, traversal & pagination tested ONLY against contract harness; explicitly authorized test credentials required before live access |

*(Note: Python built-in `sqlite3 3.50.4` is available on host, but per Phase 5 integrity rules SQLite is **never** substituted or reported as live PostgreSQL verification.)*

---

## 2. Live OS Infrastructure Checks Verified (`phase5d_live_validation_tests.rs`)

1. **`test_phase5d_live_os_filesystem_large_streaming_search_and_confinement`:**
   - Initializes a real OS temporary sandbox directory (`SandboxedFsProvider::new`).
   - Executes `fs.write_text` creating nested directories on NTFS.
   - Executes `fs.index` and `fs.search` returning live indexed document matches (`q4.txt`).
   - Writes a `600 KiB` binary/text artifact on disk and streams bounded slices via `fs.read_chunk(path=..., offset=1024, max_bytes=4096)`.
   - Confirms `../../Windows/win.ini` path traversal fails closed with `ErrorCode::SandboxViolation` (`UEP-E501`).
2. **`test_phase5d_live_multiprocess_pq_mtls_provider_runtime_roundtrip`:**
   - Stands up `UepPkiAuthority`, `RuntimeServer::bind_mtls` (`X25519MLKEM768`, `require_pq_kx = true`), `ProviderServer::bind`, and `UepMtlsClient::connect` over loopback TCP sockets reading live OS files over mutual TLS 1.3.

---

## 3. Unverified Live Requirements (Explicitly Deferred Pending Containers / Auth)
Live verification against external daemon instances of PostgreSQL (`SCRAM-SHA-256` auth + `BEGIN`/`COMMIT` pushdown under concurrent client pools), MinIO (`multipart` / `If-Match` concurrency / `Range`), local Supabase Docker (real Postgres RLS policies with tenant JWTs), and scoped test Google Drive accounts remains **unverified** until container runtime (`Docker` / native binaries) and explicit non-production OAuth test credentials are provisioned.
