# Changelog

All notable changes to the Universal Execution Protocol (UEP) project will be documented in this file.

## [0.8.0-beta.1-phase8] - 2026-12-17
### Added & Verified
- **Phase 8A Evaluation Audit (`PHASE8A_EVALUATION_AUDIT.md`, `eval-lab/phase7e_corrected_audit.json`):**
  - Preserved raw `phase7e_results.json`, fixed `p7e_simple_03` oracle under deterministic `primary_key_id_asc_stable` ordering (`48/48` UEP GT), audited multi-turn MCP (`36 -> 48/48`) and real `node -e` Code Mode (`48/48`), and exposed loose Phase 7 simulator artifacts.
- **Phase 8B Adaptive Interface & Dynamic Contracts (`crates/uep-core/src/adaptive.rs`, `ADAPTIVE_INTERFACE.md`, `NATIVE_OPERATION_CONTRACTS.md`):**
  - Implemented 4-mode `AdaptiveInterface` (`Direct`, `Semantic`, `Pattern`, `Graph`), `RepresentationSelector`, selective `NativeContractGenerator` (`0.23ms` @ 100 -> `92.25ms` @ 100k capabilities, zero scope leaks), `CognitiveSchemaGraph::infer_unique_partner`, and CLI `contracts` / `eval-adaptive`.
- **Phase 8C Constrained Generation & Memory Retention (`crates/uep-host/src/grammar.rs`, `CONSTRAINED_GENERATION.md`, `MEMORY_PROFILING.md`):**
  - Implemented incremental JSON pushdown automaton token masking (`IncrementalJsonGrammar` / `IncrementalJsonAutomaton`) rejecting malformed syntax & disallowed ops token-by-token outside `uep-core`.
  - Bounded `AuditLogger` (`16,384` hash-chained ring), `idempotency_cache` (`4,096` + session close purge), `async_jobs` (`2,048`), and `sessions` (`4,096`), verifying `180.76s` soak final RSS drop to `161.14 MiB` and `301.28s` zero-error stability (`188,915` ops).
- **Phase 8D/8E/8G Official npm Release (`packages/*`, `NPM_DISTRIBUTION.md`, `NPM_RELEASE_REPORT.md`, `NPM_PUBLICATION_MANIFEST.json`):**
  - Built and publicly published zero-dependency dual ESM+CJS+`.d.ts` experimental developer-preview packages (`@ueprotocol/sdk`, `@ueprotocol/provider`, `@ueprotocol/runtime`, `@ueprotocol/host`, `@ueprotocol/cli`, `@ueprotocol/conformance` at `0.8.0-beta.1`, `--tag beta`, `MIT OR Apache-2.0`), verified live via `npm view`, `npm dist-tag ls`, clean-dir `npm install @ueprotocol/*@beta`, `npx @ueprotocol/cli@beta init`, and `runNpmConformance()`.
- **Phase 8F Fresh Evaluation & Controlled Ablation (`PHASE8_EVALUATION.md`, `eval-lab/phase8f_results.json`, `eval-lab/phase8f_ablation.json`):**
  - Verified `10/10` canonical GT; on `Qwen2.5-0.5B-Instruct`, `uep_vnext` achieved `70.0%` (`multi_provider` `0% -> 50%`) ahead of strict `direct_native` / `mcp` / real Node `codemode_node` (`60.0%`), on `SmolLM2-135M`, `uep_pattern` led (`50.0%` vs `0.0%` real Node `codemode_node`), and scoped+CFG ablation reduced total tokens by `-71.2%` (`289.6` tok) with `70.0%` 1st-attempt syntax validity.

## [0.7.0-rc3-phase7] - 2026-12-17
### Added & Verified
- **Phase 7A Native AI Host & Canonical Configuration (`crates/uep-host`, `NATIVE_AI_HOST.md`):**
  - Built standalone `UepNativeHost` managing capability context budgets, `SemanticLanguageVNext` lowering, deterministic error recovery, `ExecutionPattern` reuse, persistent `@ref` retention, human approval gating (`DenyWritesGate` / `CallbackApprovalGate`), and local `Qwen/Qwen2.5-0.5B-Instruct` & HTTP inference adapters (`uep-cli host` / `config-validate`).
- **Phase 7B Multi-Language Adoption & Full Live E2E Workbench (`INTEGRATION_GUIDE.md`, `END_TO_END_EVALUATION.md`, `examples/adoption/`):**
  - Verified minimal native providers in Rust (`29` lines), Python (`29` lines), TypeScript (`24` lines), and zero-SDK raw `UEP\x02` wire client (`83` lines) via `python examples/adoption/verify_adoption.py`.
  - Validated `IpWorkbenchApp` live across **PostgreSQL 16.4**, **RustFS S3 v1.0.7**, Windows NTFS, `DatasetProvider` (`events_10k`), transient fault recovery, write approval/denial, and live `Qwen2.5-0.5B-Instruct` (`phase7b_e2e_workbench_tests`).
- **Phase 7C Sustained Endurance Soaks (`ENDURANCE_TESTING.md`, `uep-cli endurance-soak`, `tools/run_endurance.py`):**
  - Executed real `10m` (`600.52s`, `350,887` ops, `0` err, `584.3 req/s`, RSS `1.78 -> 990.43 -> 620.62 MiB`) and `30m` (`1800.74s`, `1,088,778` ops, `0` err, `604.6 req/s`, RSS `1.79 -> 1033.19 -> 706.64 MiB`) 16-client PQ-mTLS+`PqIdentityBind` endurance runs with runtime restarts, provider cycles, and `active_refs_after_gc=0`.
- **Phase 7D Security Review & Hygiene Remediation (`INDEPENDENT_SECURITY_REVIEW.md`):**
  - Remediated synthetic secret test literal across git history and re-verified `0` secrets / `0` forbidden protocol deps across `216` files and all commits (`tools/audit_hygiene.py`).
- **Phase 7E Fresh 48-Task Comparative Evaluation (`FINAL_COMPARATIVE_EVALUATION.md`, `eval-lab/phase7e_results.json`):**
  - Built 48 unseen held-out tasks and executed `216` live CPU trials across `9` protocols on `SmolLM2-135M-Instruct` and `Qwen2.5-0.5B-Instruct` (`uep_vnext`/`uep_native_host` `75.0%` at `293.7` tok beat `mcp_trad` `58.3%` at `347.0` tok on Qwen2.5-0.5B, while `direct_native` DTO reached `100%` at `170.0` tok; NIM marked `BLOCKED_NO_REPLACEMENT_KEY`).
- **Phase 7F/7G Private Beta Distribution & Consolidated Specifications (`DISTRIBUTION.md`, `RELEASE_PROVENANCE.md`, `PRIVATE_BETA_GUIDE.md`, `PROTOCOL_VERSIONING.md`, `IMPLEMENTER_GUIDE.md`, `TECHNICAL_DISCLOSURES.md`):**
  - Packaged offline `dist/uep-0.7.0-rc3-windows-amd64.zip` (`32` artifacts + `CHECKSUMS.sha256` + `PROVENANCE.json`), passed clean-dir `@dist_verify`, and synchronized `0.7.0-rc3` (`phase7-rc3`).

## [0.6.0-rc2-phase6] - 2026-12-17
### Added & Refined
- **Phase 6A Architecture Freeze & Audit (`ARCHITECTURE_FREEZE.md`, `PHASE6_AUDIT.md`):**
  - Locked `9`-layer workspace boundaries and `UEP\x02` wire semantics; removed unused `sha3` dependency and gated `experimental-privacy` off by default.
- **Phase 6B Live Infrastructure Validation (`LIVE_PROVIDER_VALIDATION.md`, `scripts/setup_live_infra.ps1`, `phase6b_live_infra_tests`, `phase6b_app_live_workflow_tests`):**
  - Validated `PostgresProvider` live against **PostgreSQL 16.4** (TLS 1.3 `SSLRequest`, SCRAM-SHA-256, `ENABLE ROW LEVEL SECURITY`, `pg.tx_insert_all` atomic rollback, bounded pool, `pg_ctl restart` recovery, pushdown at `10k` `5.61ms` / `100k` `23.97ms` / `1M` `146.32ms`) and `ObjectStorageProvider` live against **RustFS S3 v1.0.7** (AWS SigV4, S3 XML bucket/version listing, range+SHA-384, retries). Blocked status for Supabase container stack and Google Drive OAuth preserved openly.
- **Phase 6C Complete Security Assurance (`FORMAL_VERIFICATION.md`, `SECURITY_AUDIT_PACKAGE.md`, `phase6c_security_assurance_tests`):**
  - Wired mandatory bidirectional exporter-bound `PqIdentityBind` (`0x23`/`0x24`, `ML-DSA-65`) gate blocking all pre-auth ops on `RuntimeServer`.
  - Official `tlc2.TLC` verified all `21` invariants simultaneously on `formal/UEPCombinedReduced.tla` (`38,480,681` states, `2,476,800` distinct, `0` violations) plus temporal liveness on `formal/UEPCompositionalLiveness.tla` (`29` states).
- **Phase 6D Extreme Performance Refinement (`PERFORMANCE_PROFILING.md`, `ENTERPRISE_BENCHMARKS.md`):**
  - Added pre-warmed `RuntimeWorkerPool`, `CompiledPlanCache`, lock-free AEAD ref sealing/opening (`AtomicU64`), and single-mutex `AuditLogger`; 60s PQ-mTLS throughput increased `+61.9%` (`1,049.6 -> 1,699.8 req/s`, `102,125` ok, `0` err, `p50=0.229ms`, `p99=24.207ms`); `W2_CrossJoinAgg` improved `9.06x` (`3,864.7 -> 35,010.2 req/s`).
- **Phase 6E Fresh Comparative AI Evaluation (`COMPARATIVE_EVALUATION.md`, `eval-lab/run_phase6e_eval.py`, `eval-lab/phase6e_results.json`):**
  - Fixed `CognitiveCompiler` boolean literal & `fs_read`/`write_insert` security lowering (`104/104` ground truth on all `4` UEP representations), measured HF tokenizer CIs, and evaluated live `Qwen2.5-0.5B-Instruct` & `SmolLM2-135M-Instruct` CPU inference (`uep_pattern` tied top `66.7%` Qwen2.5 with `-11.1%` fewer tokens & led `44.4%` SmolLM2; fresh NIM marked `BLOCKED_NO_REPLACEMENT_KEY`).
- **Phase 6F/6G Developer Ecosystem, Conformance & RC2 (`DEVELOPER_GUIDE.md`, `SDK_REFERENCE.md`, `CLI_REFERENCE.md`, `CONFORMANCE_PROFILES.md`, `COMPATIBILITY.md`, `KNOWN_LIMITATIONS.md`, `RELEASE_CANDIDATE.md`):**
  - Added canonical `uep-cli` subcommands (`init`, `runtime`, `provider`, `discover`, `execute`, `validate`, `conformance`, `security`), TextMate `.uep` grammar (`editor/uep.tmLanguage.json`), external polyglot `< 35`-line Python + TS provider example (`examples/standalone_inventory/`), and 6-profile cross-language conformance runner (`conformance/run_conformance.py`).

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
