# UEP Real-World Evaluation Report (Phase 4)

**Verification of real-world connectivity, Universal Intent Compilation, Native Provider SDKs, UEP Fabric, Data Locality, Context Synchronisation, and Distributed Authority across 10 end-to-end multi-provider scenarios.**

---

## 1. Non-Negotiable Protocol Independence

Zero UEP core crates (`crates/uep-core`, `crates/uep-sdk`, `crates/uep-providers`, `crates/uep-transport`, `crates/uep-app`, `crates/uep-cli`) or language SDKs (`sdk/python`, `sdk/typescript`) import, wrap, or depend on Anthropic MCP, Cloudflare Code Mode, OpenAI Agents SDK, Google A2A, LangChain, OpenAPI, or JSON-RPC. Competitor protocol comparisons live strictly isolated inside `eval-lab/`.

---

## 2. Standardised Hybrid PQ mTLS Security Gate (Phase 4A)

- **Protocol & Ciphers:** Standard RFC 8446 TLS 1.3 mutual authentication (`rustls 0.23.49` + `rustls-rustcrypto`) with IETF hybrid post-quantum **`X25519MLKEM768` (`0x11EC`)** and **`MLKEM1024` (`0x0202`)** key exchange groups (`ml-kem 0.3.8`, `x25519-dalek 3.0`) and Ed25519 leaf/CA identity validation (`rcgen` + `x509-parser`).
- **All 5 Cluster Paths Verified:** Client<->Runtime, Runtime<->Provider, Provider<->Registry, Runtime<->Registry, and Admin control plane (`ControlRevokeCert`, `ControlRotateEpoch`, `ControlHealth`, `ControlAck`) verified with certificate role checking, tenant enforcement, pool epoch flushing, and downgrade rejection (`test_phase4a_pq_mtls_all_five_paths_pool_rotation_and_downgrade_rejection`).
- **Official Formal Verification:** `tla2tools.jar` (`TLC2 Version 2026.12.16.022133`) checked `Inv1`..`Inv15` across `245,903,873` states (`16,180,224` distinct states, depth `16`, `0` violations).
- **External TLS Honesty:** Where external services run classical TLS 1.3 (e.g., Supabase/Google APIs), `HttpEndpoint::transport_security_report()` reports `EXTERNAL_CLASSICAL_TLS_UNVERIFIED_PQ` rather than implying end-to-end PQ transport.

---

## 3. Native Provider SDKs & Real-World Connectors (Phases 4C & 4D)

| Component | Target Stack | Verification Evidence & Honest Boundary |
| :--- | :--- | :--- |
| **Native Provider SDKs** | Rust (`crates/uep-sdk`), Python (`sdk/python`), TypeScript (`sdk/typescript`) | `cargo test -p uep-sdk`, `test_provider_conformance.py` (5/5 + live Rust runtime), `test_provider_conformance.ts` (5/5 + live Rust runtime) |
| **PostgreSQL (`pg.*`)** | Pure-Rust `postgres-protocol` v3 TCP wire | **Verified** against local PGv3 TCP wire harness (`test_phase4d_postgres_provider_over_real_pg_wire`); live `postgres.exe` daemon **unverified** (not installed on host) |
| **Supabase-Compatible (`supa.*`)** | PostgREST + Storage HTTP REST + user JWT | **Verified** `service_role` rejection, RLS headers, & cross-tenant spoof blocking against local `LocalHttpTestServer`; live hosted cloud project **unverified** |
| **Hardened Filesystem (`fs.*`)** | Local root-confined docs & search | **Verified** traversal/reparse blocking, TOCTOU handle check, chunked range reads, index/search, SHA-384 CAS patch (`test_phase4d_hardened_fs_and_document_capabilities`) |
| **Object Storage (`obj.*`)** | S3-compatible HTTP REST (`Range` / `HEAD` / `PUT`) | **Verified** HTTP `206 Partial Content`, ETag/SHA-384, & prefix policy against `LocalHttpTestServer`; live MinIO/S3 **unverified** |
| **Google Drive (`gdrive.*`)** | Drive REST v3 OAuth contract | **Verified** OAuth scopes, folder traversal, pagination, & changes cursors against local Drive simulator (`simulated_endpoint = true`); **no live Google account accessed** |
| **Standalone App (`uep-app`)** | Native IP Portfolio & Compliance Workbench (`workbench.*`) | **Verified** 6/6 SDK checks, ML-DSA-65 `ExecutionAuthority` write enforcement, Hybrid PQ mTLS hosting, & Intent Compiler execution (`native_app_tests`) |

---

## 4. Ten Real-World Scenarios (`crates/uep-app/tests/phase4f_real_world_scenarios.rs`)

All 10 multi-provider scenarios passed in `test_phase4f_all_ten_real_world_scenarios`:
1. Unpaid PostgreSQL invoice aggregation (`pg.aggregate`) + FS invoice search (`fs.search`) executed in `par { ... }`.
2. Document/DB join (`pg.query` joined with relational metadata `memdb.query`).
3. Authorised IP expert lookup & mentorship filtering aggregated by region (`workbench.lookup_attorneys`).
4. 1,000,000-record locality pushdown placement (`128 MB -> < 512 B`, EU residency preserved) + 25,000-row reference aggregation keeping raw rows outside AI context (`approx_tokens < 60`).
5. Reusable parameterised `ExecutionMemory` plan resolved cleanly with swapped input (`jur="US"`).
6. Incremental `ContextSyncStore` delta detection on filesystem snapshot growth.
7. Live Hybrid PQ mTLS `FabricCoordinator` failover from shutdown primary (`p1`) to replica (`p2`).
8. Immediate zero-grace cache eviction upon principal revocation (`ContextSyncStore::revoke_principal`).
9. Cross-tenant `Ref<Table>`, cross-tenant Supabase insert, and out-of-prefix Object Storage rejections (`PermissionDenied`).
10. Intent failure classification (`IntentCompileOutcome::Failed`) and fail-closed non-idempotent write recovery (`RecoveryAction::RequireModelOrApproval`).
