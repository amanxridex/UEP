# Architectural Decisions Record (UEP)

This document records the foundational architectural decisions for the **Universal Execution Protocol (UEP)**, including where initial research assumptions in [CONTEXT.md](CONTEXT.md) were challenged and refined.

---

## ADR-001: First-Principles Independence from MCP, JSON-RPC, and OpenAPI

- **Status:** Accepted
- **Context:** Initial explorations considered building an orchestration layer (IEP) with built-in MCP and OpenAPI compatibility adapters.
- **Decision:** UEP has **zero dependency** on MCP, JSON-RPC 2.0, JSON Schema, or OpenAPI. Capabilities, requests, execution plans, data references, and responses are defined natively by UEP.
- **Rationale:**
  - Wrapping MCP inherits MCP's schema verbosity, tool-call mental model, and protocol constraints.
  - Keeping the protocol self-contained forces clean abstractions for capability identity, static effect checking (`read`/`write`), dataflow dependencies, and persistent references.
  - External legacy integrations (e.g., Google Drive, Supabase) can be implemented as native UEP providers in later phases without polluting the core specification.

---

## ADR-002: Capability-Typed Dataflow Language Instead of SQL-Like or JS Syntax

- **Status:** Accepted (challenges `CONTEXT.md` §4 SQL-like sketch)
- **Context:** [CONTEXT.md](CONTEXT.md) sketched SQL-like examples (`FROM database.users WHERE ... COUNT RETURN scalar`) and `FIND`/`MATCH` pseudo-keywords. Cloudflare Code Mode uses imperative JavaScript.
- **Critique of Alternatives:**
  - **SQL-like syntax** encourages LLMs to hallucinate full SQL dialects (`ILIKE`, window functions, arbitrary subqueries) that cross-source runtimes cannot support, and hides which provider or side effect (`read` vs `write`) is invoked.
  - **Imperative JavaScript** requires an embedded JS engine/sandbox (V8/QuickJS), obscures static data-dependency graphs, and prevents pre-execution permission/effect verification without dynamic instrumentation.
- **Decision:** Design **UEP Language v0.1** as a compact, strongly typed, declarative **capability-dataflow language** with:
  - Mandatory effect keywords (`read` vs `write`) on every provider invocation.
  - Pipeline transforms (`| filter`, `| select`, `| sort`, `| group`, `| agg`, `| limit`, `| keep`) executed deterministically by the UEP runtime.
  - Explicit cross-source operators (`join`, `compare`).
  - Explicit DAG parallelism (`par { ... }`) alongside automatic dependency-driven parallel waves, plus explicit ordering (`after`).
  - Native `budget`, `if/else`, and `try/catch` / `?` fallback constructs.
- **Trade-offs:** LLMs have zero pre-training exposure to UEP v0.1 syntax compared to SQL or JS, so empirical instruction-generation reliability and token counts must be measured in benchmarks rather than assumed.

---

## ADR-003: Separation of Semantic Layer from Wire Encoding and Transport

- **Status:** Accepted
- **Context:** [CONTEXT.md](CONTEXT.md) proposed HTTP/3, QUIC, and a custom binary encoding evaluated against CBOR.
- **Critique:** Binary wire encodings and QUIC reduce network framing overhead and transport latency, **not** LLM context token consumption. Implementing HTTP/3 + QUIC networking in Phase 1 before validating the semantic layer adds complexity without testing the core thesis.
- **Decision:** Separate UEP into three strict layers:
  1. **Semantic & Execution Layer:** UEP instruction language, AST, type system, capability contracts, execution graph, permissions, budgets, and reference lifecycle.
  2. **Wire Codec Layer:** Abstract `WireCodec` interface with two Phase 1 implementations:
     - **UEP Canonical Text Frame (UCTF):** Human- and LLM-readable compact textual envelope.
     - **UEP Binary Frame (UBF):** Compact, length-prefixed Tag-Length-Value (TLV) binary format for machine-to-machine IPC/network transport, enabling direct byte-size benchmarking against JSON.
  3. **Transport Layer:** Abstracted behind a transport boundary; Phase 1 uses in-process dispatch and framed local STDIO/CLI, while Phase 2 adds Unix sockets / named pipes and HTTP/3 / QUIC.

---

## ADR-004: Pragmatic Multi-Language & Audited Dependency Policy (Supersedes Pure-Std Constraint)

- **Status:** Accepted (supersedes original Phase 1 zero-dependency rule)
- **Context:** Phase 1 used pure Rust `std` to avoid external dependency churn while proving the initial prototype. In Phase 2, production-oriented requirements—cryptographic random generation, audited TLS/HMAC/hashing, network I/O, compression, and independent cross-language conformance—make strict zero-dependency an unnecessary liability.
- **Decision:**
  - Retain **Rust** for `uep-core`, `uep-providers`, `uep-transport`, and `uep-cli` due to memory safety, deterministic performance, and strong type guarantees.
  - Permit **established, audited general-purpose crates** (e.g., `getrandom` / OS CSPRNG, standard cryptography/TLS, compression) wherever they improve security, correctness, or maintainability. Never invent proprietary cryptography.
  - Implement at least one **independent second-language client (Python)** communicating exclusively over the published UEP wire specification—never sharing Rust FFI or internal structs—to prove protocol independence.
  - Maintain strict **zero dependency** on MCP, Cloudflare Code Mode, OpenAI Agents SDK, Google A2A, LangChain/LangGraph, OpenAPI, and JSON-RPC in all UEP core crates.

---

## ADR-009: Length-Prefixed TCP + Framed Streaming Transport for Phase 2 Multi-Process Architecture

- **Status:** Accepted
- **Context:** Phase 2 evaluates TCP/TLS, QUIC, HTTP/3, and local IPC for independent Client, Runtime, Registry, and Provider processes.
- **Decision:** Standardize Phase 2 transport on a **transport-agnostic framed duplex message channel** with a concrete **TCP (+ optional TLS / authenticated session handshake)** implementation and local IPC parity.
- **Rationale:**
  - TCP with explicit length-prefixed framing, backpressure (bounded channels / frame caps), request correlation IDs, heartbeats, cancellation frames, and streaming chunks gives 100% deterministic cross-platform Windows/Linux support and trivial second-language client interoperability (e.g. Python `socket`) without dragging in HTTP/3 framing or QUIC congestion-control complexity before the wire protocol stabilizes.
  - QUIC/HTTP/3 remains a clean drop-in transport adapter in Phase 3 because UEP's semantic layer is strictly isolated from transport.

---

## ADR-010: Four-Way Encoding Separation & Adaptive Wire Selection

- **Status:** Accepted
- **Decision:** Separate encoding into four distinct planes:
  1. **Model-facing instructions:** UEP Language v0.1/v0.2 (token-optimized declarative syntax).
  2. **Model-facing results:** Compact bounded text / reference handles (`@ref(...)`).
  3. **Machine-to-machine wire encoding:** Adaptive selection between **UCTF** (canonical text), **UBF v2** (varint/zigzag, columnar tables, string dictionary, null bitmaps, optional RLE/LZ-style compression), and negotiated compatibility.
  4. **Internal execution representation:** Typed Rust `Value` / columnar `TableData` / lazy `RefPlan`.
- **Rationale:** Phase 1 measured that naive per-cell TLV binary encoding (`UBF v1`: `5,760 B`) lost to compact text (`UCTF`: `4,469 B`) on small tabular values. Separating the four planes prevents confusing network bandwidth reduction with LLM token savings.

---

## ADR-005: No Arbitrary Code Execution in Phase 1

- **Status:** Accepted
- **Context:** Cloudflare Code Mode executes arbitrary LLM-generated JavaScript inside an isolate.
- **Decision:** UEP Phase 1 prohibits arbitrary code execution, Turing-complete loops, and dynamic `eval`. All operations are bounded, typed DAG nodes over registered capabilities and deterministic runtime relational/math operators.
- **Rationale:** Eliminates code-injection and infinite-loop classes by construction, guarantees deterministic termination under `budget` constraints, and enables complete static permission checking before execution begins.

---

## ADR-006: Two-Tier Selective Capability Discovery with Permission Filtering

- **Status:** Accepted
- **Context:** Loading full tool schemas upfront bloats LLM context; naive `search()` adds mandatory round-trips and can leak unauthorized capability names.
- **Decision:**
  - **Tier 0 (Digest & Index):** Capabilities carry a deterministic content-addressed digest (`cap_digest`). Clients with a matching digest skip re-fetching definitions (zero discovery token overhead on cached sessions).
  - **Tier 1 (Scoped Selective Query):** `DISCOVER` queries filter capabilities by namespace/keyword/effect **and** caller permission scopes before returning compact capability signatures (`cap_id`, `effect`, concise parameter/return types).
- **Rationale:** Prevents capability enumeration of privileged operations while keeping discovery compact.

---

## ADR-007: Opaque, Ownership-Bound, Taint-Inheriting Data References

- **Status:** Accepted
- **Context:** [CONTEXT.md](CONTEXT.md) used sequential labels like `REF: D42`.
- **Critique:** Predictable sequential IDs (`D42`, `D43`) invite Insecure Direct Object Reference (IDOR) guessing across sessions or prompt injections.
- **Decision:**
  - Reference IDs are high-entropy opaque tokens (e.g., `ref_a9f3...`) generated per creation.
  - Every reference stores: `owner` (principal), `session_id`, `inherited_scopes` (derived from source capabilities), `created_at`, `expires_at` (TTL), and `byte_size`.
  - Accessing, transforming, or dropping a reference requires matching ownership (or explicit share grant) **and** holding all `inherited_scopes` of the underlying data.
  - References obey per-principal memory/count quotas with TTL expiration and explicit `drop`.

---

## ADR-008: Honest, Reproducible Benchmarking Without Extrapolation

- **Status:** Accepted
- **Decision:** Phase 1 benchmarks must report **measured local metrics** (instruction byte sizes, token-proxy / whitespace & BPE-style counts, parse latency, DAG execution latency, parallel speedup, memory/payload framing sizes vs. equivalent JSON-RPC MCP and JS Code Mode payloads) using reproducible harnesses.
- **Guardrail:** Targets (e.g., "99% reduction") are never reported as measured results; cross-LLM token counts are explicitly labeled with the exact tokenization/measurement method used.

---

## ADR-011: Post-Quantum Cryptographic Agility via Versioned Security Profiles (`UEP Quantum Guard`)

- **Status:** Accepted
- **Context:** Classical `X25519`/`Ed25519` authentication and key exchange are broken by Shor's algorithm, while Harvest-Now-Decrypt-Later (HNDL) threatens recorded UEP transcripts and persistent dataset references today. Conversely, relying on a single hardcoded PQ algorithm prevents rapid migration if cryptanalytic advances occur.
- **Decision:** Introduce `SecurityProfile` agility in `uep-core::quantum`:
  - `PqStandard` (`ML-KEM-768` + `ML-DSA-65` + `AES-256-GCM` + `SHA-384` / `HKDF-SHA384`).
  - `PqHighAssurance` (`ML-KEM-1024` + `ML-DSA-87` / optional `SLH-DSA` + `AES-256-GCM` + `SHA-512` / `SHAKE256` / `HKDF-SHA512`).
  - `PqHybrid` (`X25519 + ML-KEM-768` dual KEM + `Ed25519 + ML-DSA-65` dual signature + `AES-256-GCM` + `SHA-384`).
  - `ClassicalBaseline` (`X25519` + `Ed25519` + `AES-256-GCM` + `SHA-384`) — restricted exclusively to non-PQ policy comparisons and benchmarks; **strictly forbidden** (`DowngradeRejected`) when PQ policy is active.
  - `ResearchExperimental` — isolated module gate for Track B privacy experiments.
- **Rationale:** Combines NIST FIPS 203/204/205 pure-Rust implementations from RustCrypto with downgrade-resistant profile negotiation and zero custom cryptographic primitives.

---

## ADR-012: Deterministic Epoch-Counter Nonces & Forward-Secret Session Ratcheting

- **Status:** Accepted
- **Context:** AES-256-GCM suffers catastrophic confidentiality and integrity failure (`Joux` GHASH key recovery) if a 96-bit `(key, nonce)` pair is ever repeated.
- **Decision:** Construct AES-256-GCM session nonces deterministically from `[epoch: u32 BE || seq: u64 BE]` with explicit overflow guards forcing rekey or teardown before exhaustion, and implement forward-secret `Rekey` ratcheting that advances `epoch`, derives fresh directional traffic keys via `HKDF`, resets `seq = 0`, and wipes prior keys using `zeroize::ZeroizeOnDrop`.
- **Rationale:** Eliminates birthday-bound collision risk of random 96-bit nonces at high wire throughput and bounds key compromise blast radius across epochs.

---

## ADR-013: Cryptographic Execution Authority Binding Compiled Plan Digests

- **Status:** Accepted
- **Context:** Even with encrypted transport, a compromised client proxy or prompt-injected payload could alter the compiled DAG or widen capability permissions unless the exact execution plan is bound to signed authorization metadata.
- **Decision:** Define `ExecutionAuthority` signed by a trusted `ML-DSA-65/87` (or `SLH-DSA` / hybrid) authority key over canonical length-prefixed fields binding `request_id`, `client_id`, `tenant_id`, `plan_digest` (SHA-384 of canonical parsed UEP AST), `authorized_providers`, `permitted_capabilities`, `allow_read`/`allow_write` flags, `data_scopes`, `ref_scopes`, `budget`, `requires_approval`, `policy_version`, `issued_at`, `expires_at`, and single-use `replay_nonce`. Both `UepRuntime` and `ProviderServer` independently validate the token before dispatch.
- **Rationale:** Untrusted model text or tampered transport requests cannot expand capability scope, switch read-only plans to writes, bypass budgets, or replay write operations.

---

## ADR-014: Encrypted-at-Rest Persistent References & Verifiable Merkle Execution Receipts

- **Status:** Accepted
- **Context:** Large datasets retained across steps via `@ref(...)` can expose sensitive tenant data in runtime heap/disk stores, while audit logs need compact cryptographic verification.
- **Decision:**
  1. Encrypt stored reference payloads at rest using `AES-256-GCM` under tenant-isolated, HKDF-rotatable keys (`RefEncryptionKey`), paired with domain-separated SHA-384 snapshot/provenance commitments that prevent cross-tenant reuse and reference substitution.
  2. Emit ML-DSA signed `ExecutionReceipt` attestations containing canonical SHA-384/512 commitments to plan digest, capability IDs/versions, auth decision, inputs, outputs, provider identity, outcome, resource usage, timestamps, and policy version, aggregated in a domain-tagged (`0x00`/`0x01`) SHA-384 Merkle log.
- **Guardrail:** Explicitly document that receipts prove attestation origin and audit log integrity—**not** external computational correctness of remote third-party providers.

---

## ADR-015: Hybrid Formal Verification Strategy (TLA+ Specification + Exhaustive Rust State-Space Prover)

- **Status:** Accepted
- **Decision:** Specify the core protocol state machine and 10 safety invariants formally in TLA+ (`formal/UEPQuantumGuard.tla`) AND pair it with an automated, deterministic exhaustive finite-state & symbolic property verifier inside `crates/uep-core/tests/formal_invariants.rs` that runs in standard CI (`cargo test`) without requiring external proprietary provers.
- **Rationale:** Ensures formal invariants are continuously machine-checked on every code change under explicitly documented cryptographic assumptions.

---

## ADR-016: Official TLA+ TLC Execution & Standardised PQ Transport Gate

- **Status:** Accepted
- **Context:** Phase 2 Addendum built a custom `QuantumHandshake` and checked invariants using a Rust finite-state verifier alongside `UEPQuantumGuard.tla`, leaving custom transport unreviewed by external cryptographers and leaving `proverif`/`tamarin-prover` unexecuted locally.
- **Decision:**
  1. Run the official TLA+ TLC model checker (`tla2tools.jar`) directly against `formal/UEPQuantumGuard.tla` and `formal/UEPQuantumGuard.cfg` (`Inv1`..`Inv11`).
  2. Introduce `TransportSecurityMode` with `RequireStandardPqTls` as the production default (`CryptoPolicy::production_standard_tls_required()`), gating `ExperimentalCustomHandshake` behind explicit non-production opt-in.
  3. Separate deterministic epoch `rekey()` (forward secrecy only) from KEM-refreshed `rekey_pcs()` (post-compromise security) across wire (`MSG_QUANTUM_PCS_REKEY`) and TCP transport, and persist write replay nonces (`UEPRPL01`), reference vaults (`UEPVLT01` + `SHA-384`), and RFC 6962 `MerkleAuditLog` consistency checkpoints atomically to survive crashes/restarts.
- **Rejected Alternative:** Treating in-process Rust tests alone as formal model checking, or deploying custom cryptographic handshakes without external audit.

---

## ADR-017: Deterministic Semantic Core (`uep-core::semantic`) Without Auxiliary Router LLMs

- **Status:** Accepted
- **Context:** Tool-driven agents depend on memorizing provider-specific capability IDs, whereas heuristic router LLMs re-introduce latency, non-determinism, and prompt-injection exposure inside the control plane.
- **Decision:** Represent high-level outcomes as `SemanticPlan` / `SemanticOp` (`Effect`, `SemanticCapabilityKind`, preconditions, postconditions, constraints) and compile them deterministically via `SemanticResolver` against scoped `CapabilityRegistry` metadata into canonical `Program` ASTs. If capability selection is ambiguous or involves a `Write`/destructive side effect without unambiguous unique match, return structured `ClarificationRequired` rather than guessing.
- **Rationale:** Zero auxiliary LLM dependency, deterministic lowered execution, and fail-closed safety on mutating actions.

---

## ADR-018: Contract-Bound Adaptive Context (`uep-core::context_engine`)

- **Status:** Accepted
- **Context:** Returning raw datasets blows up LLM context windows, yet silently truncating fields degrades accuracy and hides missing information from model reasoning.
- **Decision:** Route final values through `AdaptiveContextEngine` to produce explicit `ResultContract` metadata (`ExactComplete`, `ProjectedSubset`, `OffloadedReference`, `LossySummary`, `UnchangedFingerprint`), tracking `provenance`, `completeness`, `omitted_fields`, and `permitted_followups`, while refusing to drop `mandatory_fields` even under tight token budgets.
- **Rejected Alternative:** Silent string truncation or returning opaque server-side IDs without schema/provenance/follow-up contracts.

---

## ADR-019: Authority-Preserving Query Optimisation & Proof Certificates (`uep-core::math_opt`)

- **Status:** Accepted
- **Context:** Cross-provider rewriting (CSE, predicate/limit pushdown, strategy selection) could accidentally expand scopes, turn a read into a write, weaken provenance, or drop mandatory outputs if left unchecked.
- **Decision:** Formalize security/authority as hard constraints in `AuthorityProofVerifier::verify_transformation(original, optimised, policy)`: any transformation must satisfy capability subset inclusion, `Effect` monotonicity (`Write` cannot replace `Read`/`Pure`), reference scope preservation, budget non-expansion, and explicit non-empty output guarantees before issuing a compact `TransformationProofCertificate`. Rank compliant candidate plans on a 5-tuple Pareto frontier (`CostVector`: latency µs, model tokens, payload bytes, external requests, memory bytes).
- **Rationale:** Separates untrusted algebraic rewriting from fail-closed mathematical verification (translation-validation / PCC pattern).

---

## ADR-020: Privilege-Free Execution Memory (`uep-core::exec_memory`)

- **Status:** Accepted
- **Context:** Re-parsing and re-planning identical recurring workflows wastes tokens and latency, but cached execution plans must never become ambient bearer capabilities across policy updates, capability upgrades, or tenant boundaries.
- **Decision:** Cache validated, parameterised AST plans in tenant-isolated `ExecutionMemory` entries containing **zero** stored privileges. Every `resolve_for_reuse` call revalidates live caller principal scopes, live `cap_digest` hashes, minimum `policy_version`, entry TTL freshness, and static parameter types.

---

## ADR-021: Grammar Preservation & Optional External Constraint Experiments (`ADAPTIVE_LANGUAGE.md`)

- **Status:** Accepted
- **Context:** Pretrained LLMs are overwhelmingly biased toward JSON and JavaScript/Python syntax, causing small open models to emit trailing semicolons or omit `return` on UEP Language v0.1 without grammar-constrained decoding.
- **Decision:** Keep the UEP Language v0.1 wire semantics unified and model-agnostic inside `crates/*` without adding model-specific syntax branches or mandatory LLM wrappers. Evaluate compact shorthand, Semantic Core IR, and external bounded syntax-repair/constrained-decoding inside the strictly isolated `eval-lab/` workspace.

---

## ADR-022: Third-Language Wire Interoperability (`clients/typescript`)

- **Status:** Accepted
- **Context:** Relying only on Rust and Python clients risks overfitting wire framing to two implementations.
- **Decision:** Implement a third independent TypeScript client (`clients/typescript/uep_client.ts`) targeting Node.js using zero UEP Rust imports and verified against shared conformance fixtures (`conformance/vectors.json`) plus a live 5-process TCP cross-language session.

---

## ADR-023: Pure-Rust RFC 8446 Hybrid PQ TLS 1.3 mTLS (`rustls` + `ml-kem`) Over Custom Handshakes

- **Status:** Accepted (Phase 4A)
- **Context:** Unreviewed custom handshakes cannot stand in for audited TLS 1.3 transport, and C/NASM-dependent TLS crates (`aws-lc-sys`, `ring`) fail on Windows-GNU hosts lacking `gcc`/`nasm`.
- **Decision:** Implement standard RFC 8446 TLS 1.3 mutual authentication on `rustls 0.23.49` + `rustls-rustcrypto` paired with IETF `X25519MLKEM768 (0x11EC)` and `MLKEM1024 (0x0202)` `SupportedKxGroup`s (`ml-kem 0.3.8`, `x25519-dalek 3.0`), `rcgen`, and `x509-parser` across all 5 UEP cluster paths. External classical HTTPS endpoints explicitly report `EXTERNAL_CLASSICAL_TLS_UNVERIFIED_PQ`.

---

## ADR-024: Pure-Rust `postgres-protocol` PGv3 Wire Driver Over C `libpq` or `tokio`/`windows-sys`

- **Status:** Accepted (Phase 4D)
- **Context:** Full async `postgres` / `tokio` crates transitively require `windows-sys` import library linking (`dlltool.exe`), which fails on Windows-GNU toolchains without MinGW binutils.
- **Decision:** Build `PostgresProvider` directly atop official `postgres-protocol` + `std::net::TcpStream` (`MD5` + `SCRAM-SHA-256` auth, `Parse`/`Describe`/`Bind`/`Execute`/`Sync`, explicit `BEGIN`/`COMMIT`/`ROLLBACK`), preserving 100% PGv3 wire fidelity with fast C-free builds.

---

## ADR-025: 14-Primitive Universal Intent Compiler & Grammar-Constrained Inference Research (`UEP-ASG 0.4`)

- **Status:** Accepted (Phase 4B / 4F)
- **Context:** Tiny open-weight models (`135M`–`0.5B`) scored only `40%`–`60%` on unconstrained `UEP v0.1` in Phase 3 (`64`-token truncation + pipe keyword hallucination).
- **Decision:** Introduce `UniversalIntentCompiler` (`UEP-ASG 0.4`) to deterministically normalize benign aliases and lower high-level semantic pipelines into canonical UEP ASTs without expanding authority or using an extra LLM. In `eval-lab`, `Qwen2.5-0.5B-Instruct` reached `14/14` (`100.0%`) syntax & semantic accuracy with `max_new_tokens=128`.

---

## ADR-026: Context Algebra Non-Interference & Filter-Probe Prevention (Phase 5B)

- **Status:** Accepted
- **Decision:** Formalize context compositions (`Source`, `Select`, `Project`, `RefBind`, `ComposeJoin`, `Intersect`, `Diff`) in [context_algebra.rs](file:///c:/Users/User/UEP/crates/uep-core/src/context_algebra.rs) with conservative TTL lattice meets, cross-tenant rejection, and pre-evaluation blocking of any `Select` predicate targeting non-declassified `secret_fields`.
- **Rationale:** Preventing existence/count probing via filter side-channels closes an information-flow gap left unaddressed by pure projection masking.

---

## ADR-027: Cognitive Efficiency & Semantic Language vNext (`ref_agg` + Schema FK Inference) (Phase 5B)

- **Status:** Accepted
- **Decision:** Build deterministic `CognitiveCompiler` (`VNextIntent` -> canonical UEP AST) inside `uep-core::cognitive` supporting compositional `ref_agg`, unique foreign-key join inference via `CognitiveSchemaGraph`, and context-budget auto-bounding (`limit(50)`).
- **Rationale:** Phase 4 NIM evaluations showed cross-provider joins (`1,012.5` reasoning tokens) and ref+aggregate composition (`1,095.1` reasoning tokens, failed across Qwen4/Nano/Ultra on `p4_events_10k_ref_agg`) were the highest reasoning bottlenecks.

---

## ADR-028: Honest Separation of TLS 1.3 Classical Handshake Auth vs. Channel-Bound App PQ Auth (Phase 5A)

- **Status:** Accepted
- **Decision:** Keep RFC 8446 TLS 1.3 peer handshakes standard via `rustls` (`X25519MLKEM768` + `Ed25519`, reporting `transport_auth_pq_resistant = false`), while layering optional application-layer `ML-DSA-65` / `Hybrid-Ed25519+ML-DSA-65` identity proofs bound to TLS 1.3 `export_keying_material`.
- **Rationale:** Upholds zero custom TLS extensions while adding verifiable FIPS 204 identity proof-of-possession prior to upstream `rustls-webpki` ML-DSA X.509 OID standardization.

---

## ADR-029: Architecture Freeze, Pre-Auth `PqIdentityBind` Gate & State-Space Reduction (Phase 6)

- **Status:** Accepted
- **Decision:** Lock the 9-layer crate/module architecture and `UEP\x02` wire compatibility for `0.x` ([ARCHITECTURE_FREEZE.md](file:///c:/Users/User/UEP/ARCHITECTURE_FREEZE.md)); promote `PqIdentityBind` (`0x23`/`0x24`) into a strict pre-auth gate in `uep-transport` blocking all protocol frames before exporter proof succeeds; replace unreduced monolithic TLC configurations with bounded combined (`UEPCombinedReduced.tla`) and compositional liveness (`UEPCompositionalLiveness.tla`) specifications; and standardize conformance into six independently testable profiles ([CONFORMANCE_PROFILES.md](file:///c:/Users/User/UEP/CONFORMANCE_PROFILES.md)).
- **Rationale:** Fixes pre-auth protocol sequencing before GA, achieves exhaustive 21-invariant TLC termination without unverified abstractions, and gives external adopters clear `0.x` compatibility contracts and modular conformance testing.
