# UEP Architecture Freeze (`ARCHITECTURE_FREEZE.md`)

**Status:** Active Freeze Policy (`Phase 6A`, Protocol `0.1`, Wire Frame `UEP\x02` / `0x02`)  
**Objective:** Lock core protocol wire formats, AST semantics, security boundaries, and 9-layer crate/module separation prior to developer adoption (`phase6-rc2`).

---

## 1. Frozen Nine-Layer Subsystem Boundaries

| Layer | Canonical Implementation Path | Frozen Responsibilities & Invariants |
|---|---|---|
| **1. UEP Core Protocol** | `uep-core::protocol`, `wire`, `codec`, `error`, `value` | Versioned frames (`UCTF`, `UBFv2`), wire bounds (`16 MiB` frame, `32 MiB` decompressed, depth `64`), `UEP-E*` error taxonomy, canonical types (`Null`, `Bool`, `Int`, `Float`, `Text`, `Table`, `Ref`) |
| **2. UEP Runtime** | `uep-core::runtime`, `planner`, `optimiser`, `math_opt`, `locality`, `budget`, `refs`, `capability`, `transforms`, `validator`, `types` | Static AST typing & scope check, DAG scheduling, ready-queue worker pool, budget enforcement (`tokens`/`ops`/`ms`/`bytes`/`rows`), persistent scoped `@ref` vault (`UEPVLT01`) |
| **3. UEP Semantic Compiler** | `uep-core::semantic`, `intent_compiler`, `cognitive` | Deterministic `SemanticPlan`, 14-primitive `UEP-ASG 0.4` lowering, and `Semantic Language vNext` (`CognitiveCompiler`) with zero router LLM dependencies |
| **4. UEP Context & Patterns** | `uep-core::context_engine`, `context_algebra`, `context_sync`, `exec_memory` | `ResultContract`, formal `ContextExpr` relational lattice + non-interference, delta sync, privilege-free `ExecutionMemory` & `PatternIntelligenceStore` |
| **5. UEP Transport** | `uep-transport::{lib, tls, fabric}` | RFC 8446 TLS 1.3 mTLS (`X25519MLKEM768` / `MLKEM1024`), `RevocationRegistry`, `MtlsConnectionPool`, `RegistryServer`, `ProviderServer`, `RuntimeServer`, `FabricCoordinator`, `UepMtlsClient` / `UepTcpClient` |
| **6. UEP Security** | `uep-core::{security, quantum, authority, distributed_authority, receipts}` | `PermissionEngine`, `TokenAuthority`, `SecurityProfile` agility, FIPS 203/204/205 primitives, SHA-384 plan-bound `ExecutionAuthority`, `PersistentReplayLog` (`UEPRPL01`), RFC 6962 `MerkleAuditLog` |
| **7. UEP Provider SDK** | `crates/uep-sdk`, `sdk/python/`, `sdk/typescript/`, `crates/uep-providers`, `crates/uep-app` | Capability builder, R/W scope gates, streaming/cancellation, reference handlers, and externalized native providers & reference app |
| **8. Optional Research Modules** | `uep-core::experimental_privacy` (`cfg(feature = "experimental-privacy")`) | Explicitly gated off in default production builds (`default = []`); zero linkage from `Runtime`, `Transport`, or `Provider` |
| **9. External Evaluation Lab** | `eval-lab/` + `clients/` external interop runners | Strictly excluded from `Cargo.toml` workspace dependencies; optional MCP/Code Mode/HuggingFace/NVIDIA benchmarks |

---

## 2. Semantic & Wire Compatibility Freeze Rules

1. **Breaking vs Non-Breaking Changes:** Existing `UEP\x02` message type IDs (`0x01`..`0x22`), error codes (`UEP-E100`..`UEP-E599`), and `uep 0.1` grammar keywords (`read`, `write`, `par`, `after`, `join`, `compare`, `keep`, `return`, `if/else`, `try/catch`, `budget`, `drop`) are **frozen** for `0.x`.
2. **Additive Extensions Only:** New capabilities, transport cipher profiles, and `VNextIntent` ops may be added *behind feature/capability negotiation* without breaking backward decoding of existing `UBFv2` frames.
3. **Mandatory Security Preservation:** No optimization (`optimiser`, `math_opt`, `context_algebra::simplify`), compiler normalization (`intent_compiler`, `cognitive`), or optional profile extension may weaken `PermissionEngine`, `ExecutionAuthority`, tenant bounds, or write-replay gates.
4. **No New Major Subsystems Without Defect Justification:** During Phase 6, core changes are restricted to consolidation, security hardening, bugfixes, performance optimization, live provider compatibility, and public DX polish.
