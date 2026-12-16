# Changelog

All notable changes to the Universal Execution Protocol (UEP) project will be documented in this file.

## [0.5.0-rc1-phase5] - 2026-12-17
### Added
- **Phase 5A Post-Quantum Identity & Security Assurance (`uep-transport::tls`, `formal/UEPPhase5Extensions.tla`, `tools/audit_hygiene.py`, `SBOM.json`):**
  - Separated classical TLS handshake `Ed25519` authentication (`transport_auth_pq_resistant = false`) from RFC 8446 exporter channel-bound `ML-DSA-65` / `Hybrid-Ed25519+ML-DSA-65` proofs (`PqIdentityProof`), plus emergency `deprecate_algorithm` revocation checks (`PQ_IDENTITY_SECURITY.md`).
  - Official `tlc2.TLC` exhaustive verification of `Inv16`..`Inv20` (`77,798,017` states generated, `5,225,472` distinct states, depth `24`, `0` violations) plus `418.87M`-state depth-15 unified check (`FORMAL_VERIFICATION.md`).
  - Automated SBOM (`6` workspace crates, `155` external deps, `0` forbidden protocol deps) & workspace+Git-history secret scan (`0` hits).
- **Phase 5B/5C Cognitive Efficiency, Context Algebra, Pattern Intelligence & Deterministic Repair:**
  - Formal `ContextExpr` algebra ($\sigma, \pi, \bowtie, \cap, \setminus, \rho$) with equational simplification, TTL lattice meets, and filter-probe secret non-interference (`COGNITIVE_EFFICIENCY.md`, `CONTEXT_ALGEBRA.md`).
  - `CognitiveCompiler` (`Semantic Language vNext`) with compositional `ref_agg`, deterministic schema FK join inference, and auto-bounded large scans (`SEMANTIC_LANGUAGE_VNEXT.md`).
  - Privilege-free `PatternIntelligenceStore` (`EXECUTION_PATTERNS.md`) & `DeterministicRepairEngine` (`REASONING_EFFICIENCY.md`).
- **Phase 5D/5E/5F/5G Live Validation, Enterprise Fabric, 60s Sustained Benchmark & Economics:**
  - Live OS disk confinement/search/chunked-streaming + mTLS multi-process validation (`LIVE_PROVIDER_VALIDATION.md`; Postgres/MinIO/Supabase/GDrive external daemons honestly marked blocked without containers/creds).
  - `FabricCoordinator` per-tenant admission quotas, queueing-weighted placement, and cooldown circuit breaker (`ENTERPRISE_ARCHITECTURE.md`); adversarial injection/Merkle/fuzz tests (`ADVERSARIAL_TESTING.md`).
  - `60.02 s` 8-client sustained Hybrid PQ mTLS (`X25519MLKEM768`) benchmark: `62,998` ops, `1,049.6 req/s`, `0` errors, `p50=0.393 ms`, `p99=38.373 ms` (`ENTERPRISE_BENCHMARKS.md`).
  - `104` fresh Phase 5 held-out tasks (`104/104` CLI verified) + 720-run NIM bootstrap CIs & USD-per-success model (`ECONOMIC_EFFICIENCY.md`; fresh NIM live inference marked blocked awaiting replacement `NVIDIA_API_KEY`).

## [0.4.0-phase4] - 2026-12-16
### Added
- **Phase 4A Hybrid PQ TLS 1.3 mTLS & Expanded TLA+ (`uep-transport::tls`, `formal/UEPQuantumGuard.tla`):**
  - Pure-Rust RFC 8446 TLS 1.3 mTLS across all 5 cluster paths (`Client<->Runtime`, `Runtime<->Provider`, `Provider<->Registry`, `Runtime<->Registry`, `Admin`) using IETF `X25519MLKEM768` (`0x11EC`) & `MLKEM1024` (`0x0202`), Ed25519 PKI certs (`rcgen` + `x509-parser`), revocation epoch pool flushing, and Admin control frames (`0x1F..0x22`).
  - Official TLA+ TLC verification expanded to `Inv1`..`Inv15` (`245,903,873` states generated, `16,180,224` distinct states, depth `16`, `0` violations).
- **Phase 4B Universal Intent Compiler (`uep-core::intent_compiler`, `uep-cli eval-intent`):**
  - 14-primitive Adaptive Semantic Grammar (`UEP-ASG 0.4`), fail-closed `IntentFailureKind` diagnostics, authority-invariant normalization, and fixed AST canonical rendering (`in`, `par`, `if/else`, `try/catch`, `drop`, `&&`/`||`).
- **Phase 4C Native Provider SDKs (`crates/uep-sdk`, `sdk/python/`, `sdk/typescript/`, `NATIVE_PROVIDER_SDK.md`):**
  - Cross-language Provider SDKs enforcing typed params/outputs, R/W scope gating, row/deadline budgets, cancellation, provenance, and `UEP\x02` registration/hosting with automated 5–6-point conformance suites.
- **Phase 4D Real-World Providers & Standalone Native App (`uep-providers`, `crates/uep-app`):**
  - PostgreSQL (`postgres-protocol` PGv3 wire), Supabase PostgREST/Storage RLS (`service_role` blocked), hardened symlink/reparse/TOCTOU Filesystem & Document intelligence, S3 Object Storage HTTP `Range`, Google Drive v3 OAuth contract simulator, and standalone `IpWorkbenchApp` (`workbench.*`) running natively over PQ mTLS + `ExecutionAuthority`.
- **Phase 4E UEP Fabric, Data Locality, Context Sync & Distributed Authority (`uep-core`, `uep-transport`):**
  - Multi-node PQ mTLS failover routing (`fabric.rs`), residency-enforced cost pushdown (`locality.rs`), SHA-384 row/schema delta sync with zero-grace revocation eviction (`context_sync.rs`), and compositional IFC/authority `TransformationCertificate` verification (`distributed_authority.rs`).
- **Phase 4F Scenarios, Benchmarks & Expanded AI Evaluation Lab (`bench-p4`, `eval-lab/`):**
  - All 10 multi-provider scenarios passing; `bench-p4` sustained Hybrid PQ mTLS `34,205 req/s`; `eval-lab` upgraded to `140/140` verified tasks, 3-regime live CPU runs (`Qwen2.5-0.5B-Instruct` reaching `14/14 = 100.0%` syntax & semantic accuracy on `UEP-ASG 0.4`), and isolated MCP/Code Mode E2E comparisons.

## [0.3.0-phase3] - 2026-12-16
### Added
- **Phase 3 Security Gate Hardening (`uep-core`, `uep-transport`, `SECURITY_ASSURANCE.md`):**
  - Default `TransportSecurityMode::RequireStandardPqTls` gating unreviewed custom handshakes behind `ExperimentalCustomHandshake`.
  - Distinct KEM-refreshed post-compromise security ratcheting (`SessionCipher::rekey_pcs`, `MSG_QUANTUM_PCS_REKEY (0x1E)`).
  - Durable binary replay WAL (`PersistentReplayLog`, `UEPRPL01`), durable crash-recoverable reference vault (`ReferenceManager::open_persistent`, `UEPVLT01`), independent provider-side `ExecutionAuthority` enforcement (`MSG_PROVIDER_INVOKE_AUTH (0x1D)`, `ProviderServer::bind_secured`), and canonical RFC 6962 `MTH` Merkle trees with `MerkleConsistencyProof` checkpoints.
- **Official TLA+ TLC Verification (`formal/UEPQuantumGuard.tla`, `FORMAL_VERIFICATION.md`):** Verified invariants `Inv1`..`Inv11` exhaustively using official `tla2tools.jar` (`76,874,753` states generated, `2,653,056` distinct states, depth `15`, zero errors).
- **Phase 3 Intelligent Runtime Subsystems (`uep-core`):**
  - **Semantic Core (`semantic.rs`, `SEMANTIC_CORE.md`):** Outcome-driven `SemanticPlan` lowered deterministically without router LLMs; fails closed with `ClarificationRequired` on ambiguous or write ops.
  - **Adaptive Context Engine (`context_engine.rs`, `CONTEXT_ENGINE.md`):** Explicit `ResultContract` output modes protecting `mandatory_fields`, provenance, and follow-up actions.
  - **Execution Memory (`exec_memory.rs`, `EXECUTION_MEMORY.md`):** Privilege-free parameterised plan caching with live scope, `cap_digest`, `policy_version`, and TTL revalidation.
  - **Authority-Preserving Pareto Optimisation (`math_opt.rs`, `MATHEMATICAL_OPTIMISATION.md`, `AUTHORITY_PRESERVING_EXECUTION.md`):** 5-tuple `CostVector` Pareto frontier gated by `AuthorityProofVerifier` emitting `TransformationProofCertificate`.
  - **Deterministic Execution Recovery (`recovery.rs`, `EXECUTION_RECOVERY.md`):** Read-only recovery/failover vs. fail-closed `RequireModelOrApproval` on uncertain writes.
- **Third-Language Client (`clients/typescript/`):** Independent Node.js TypeScript UEP TCP client verified against wire vectors and 5-process cross-language execution.
- **Controlled Benchmarks & AI Evaluation (`bench-p3`, `eval-lab/`):** Equally zlib-compressed format benchmarks, early-exit ref vs scan tests, planning overhead, sustained 500-req TCP tests (`BENCHMARKS.md`), `108`-task `eval-lab` with `Qwen2.5-0.5B-Instruct` & `SmolLM2-135M-Instruct` tokenizers + CPU runs (`ADAPTIVE_LANGUAGE.md`, `AI_EVALUATION.md`), and literature prior-art assessment (`PRIOR_ART.md`).

## [0.2.1-quantum-guard] - 2026-12-16
### Added
- **UEP Quantum Guard (`uep-core::quantum`):** Cryptographic agility (`SecurityProfile`: `ClassicalBaseline`, `PqStandard`, `PqHybrid`, `PqHighAssurance`, `ResearchExperimental`), NIST FIPS 203 (`ML-KEM-768/1024`), FIPS 204 (`ML-DSA-65/87`), FIPS 205 (`SLH-DSA`), hybrid `X25519+ML-KEM-768` / `Ed25519+ML-DSA-65`, `AES-256-GCM` epoch/sequence nonces with `ZeroizeOnDrop`, `HKDF-SHA384/512`, `SHAKE256`, and downgrade-resistant mutual `QuantumHandshake` integrated over TCP (`uep-transport`).
- **Cryptographic Execution Authority (`uep-core::authority`):** Signed `ExecutionAuthority` binding canonical SHA-384 AST `plan_digest`, providers, capabilities, R/W effects, data/ref scopes, budgets, approvals, expiry, policy version, and single-use write replay nonces.
- **Quantum-Resistant Persistent References (`uep-core::refs`):** Optional AES-256-GCM encrypted-at-rest storage (`ReferencePolicy::quantum_protected()`), per-tenant HKDF subkeys, `rotate_master_key()`, and SHA-384 snapshot commitments.
- **Verifiable Execution Receipts (`uep-core::receipts`):** Post-quantum signed `ExecutionReceipt` records with input/output commitments aggregated into a domain-tagged (`0x00`/`0x01`) SHA-384 `MerkleAuditLog`.
- **Formal Verification & Research Tracks:** TLA+ model (`formal/UEPQuantumGuard.tla`), exhaustive Rust state-space verifier (`formal_invariants.rs`), adversarial tests (`quantum_adversarial_tests.rs`), isolated `uep-core::experimental_privacy` (SHAKE256 commitments + $\epsilon$-DP Laplace), `bench-pqc`, and full security documentation (`QUANTUM_SECURITY.md`, `CRYPTOGRAPHY.md`, `MATHEMATICAL_FOUNDATIONS.md`, `FORMAL_VERIFICATION.md`, `EXECUTION_AUTHORITY.md`, `VERIFIABLE_EXECUTION.md`, `QUANTUM_RESEARCH.md`, `SECURITY_BENCHMARKS.md`).

## [0.2.0-phase2] - 2026-12-16
### Added
- Completed Phase 1 Engineering Audit (`AUDIT.md`) and remediated critical/high defects (`AUD-01`..`AUD-12`) with regression tests (`audit_regressions.rs`).
- Added `uep-transport` crate with `FrameTransport`, `TcpFrameTransport`, `RegistryServer`, `ProviderServer`, `RuntimeServer`, `RemoteProviderProxy`, and `UepTcpClient`, plus 5-process `net-demo`.
- Implemented UEP Wire v0.2 (`wire.rs`) with `UBFv2` (LEB128 varints, ZigZag ints, columnar tables, string dictionary, null bitmaps, bit-packed booleans, optional `flate2` DEFLATE compression).
- Upgraded `CapabilityRegistry` with SHA-256 fingerprints, revision-cached scoped digests, inverted token & hierarchical namespace indexing, progressive disclosure, aliases, dependencies, and delta sync (`DISCOVERY.md`).
- Upgraded `ReferenceManager` with provenance, revocation, snapshots, mutable/immutable refs, lazy chained plans, and zero-copy read-lock scans up to 1,000,000 records (`REFERENCES.md`).
- Added `optimiser.rs` (filter/limit fusion, `memdb.query` predicate/limit pushdown, span-agnostic read CSE) and ready-queue bounded worker-pool scheduling (`OPTIMISER.md`).
- Added HMAC-SHA256 `TokenAuthority`, `RateLimiter`, hash-chained `AuditLogger`, and 1,000-case parser/wire fuzz-property tests (`THREAT_MODEL.md`).
- Created formal conformance vectors (`conformance/vectors.json`) and independent stdlib Python 3 client (`clients/python/uep_client.py`, `test_conformance.py`).

## [0.1.0-phase1] - 2026-12-16
### Added
- Initial project research synthesis in `CONTEXT.md`.
- Architectural Decision Records (`DECISIONS.md`) establishing zero MCP/OpenAPI dependency, capability-typed dataflow language, layer separation, pure-std Rust core, and opaque scope-tainted data references.
- Technical architecture (`ARCHITECTURE.md`), protocol specification v0.1 (`SPECIFICATION.md`), EBNF grammar (`GRAMMAR.md`), security & threat model (`SECURITY.md`), and roadmap (`ROADMAP.md`).
- Phase 1 Rust workspace (`uep-core`, `uep-providers`, `uep-cli`), automated test suite (13 passing tests), CLI demo, and measured local benchmarks (`BENCHMARKS.md`).
