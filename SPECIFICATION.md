# UEP Protocol Specification v0.1

- **Protocol Name:** Universal Execution Protocol (UEP)
- **Version:** `0.1`
- **Status:** Draft Reference Specification (Phase 1)
- **Dependencies:** Zero dependency on MCP, JSON-RPC 2.0, JSON Schema, or OpenAPI.

---

## 1. Layer Separation

UEP strictly separates **Protocol Semantics** from **Wire Encoding** and **Network/IPC Transport**:

1. **Semantic Layer:** Version negotiation, principal authentication, capability registration/discovery, declarative instruction execution, budget enforcement, persistent reference lifecycle, and structured error codes.
2. **Wire Codec Layer:** Encodes `ProtocolMessage` envelopes into:
   - **UCTF (UEP Canonical Text Frame):** Human-readable compact line/block framing for CLI, debugging, and direct LLM text channels.
   - **UBF (UEP Binary Frame):** Self-describing Tag-Length-Value (TLV) binary framing with `UEP\x01` magic header, version, message type, and payload checksum/length for machine-to-machine IPC and future network transports.
3. **Transport Layer:** In-process direct channel and framed local STDIO/IPC in Phase 1; extensible to Unix domain sockets, Windows named pipes, and HTTP/3 / QUIC in Phase 2.

---

## 2. Protocol Versioning

- Every envelope carries `protocol_version = "0.1"` (`major.minor`).
- Scripts may declare `uep 0.1` in their header.
- **Compatibility Rule:**
  - `major` mismatch -> Runtime rejects with `UEP-E101` (`UnsupportedProtocolVersion`).
  - `minor` higher than runtime -> Reject unless `allow_downgrade` is negotiated during `Handshake`.

---

## 3. Connection & Session Lifecycle

1. **`Handshake` (`Client -> Runtime`):**
   - Fields: `client_id`, `supported_versions`, `auth_token` (scoped credential), `requested_codec` (`UCTF` | `UBF`), `session_id` (optional resume).
2. **`HandshakeAck` (`Runtime -> Client`):**
   - Fields: `session_id`, `negotiated_version`, `negotiated_codec`, `principal_id`, `granted_scopes`, `manifest_digest` (content-addressed hash of capabilities visible to this principal).
3. **Active Session Operations:**
   - `Discover` — Scoped selective capability query.
   - `Execute` — Submit UEP v0.1 script + typed `inputs` + `budget` + `idempotency_key` + `mode` (`sync` | `async`).
   - `Status` / `Cancel` — Poll or cancel asynchronous/streaming execution by `execution_id`.
   - `RefInspect` / `RefDrop` — Inspect metadata or explicitly destroy a persistent data reference.
4. **`Close`:** Releases ephemeral session handles while honoring explicit TTL rules or revoking session-scoped references.

---

## 4. Capability Identifiers, Registration & Discovery

### 4.1 Capability Identifiers
- Format: `<provider_namespace>.<capability_name>` (e.g., `memdb.query`, `fs.read_text`, `ds.load`, `math.stats`).
- Characters: `[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+`.

### 4.2 Capability Contract (`CapabilitySpec`)
Every registered capability declares:
- `id`: Canonical capability identifier.
- `version`: Capability contract version (e.g., `"0.1"`).
- `effect`: `Read` or `Write` (must match the `read` / `write` keyword in UEP scripts).
- `required_scope`: Scoped permission string (e.g., `"memdb:read"`, `"fs:write"`).
- `params`: Ordered list of `{ name, param_type, required, default }`.
- `return_type`: UEP static type (`Table`, `Record`, `Int`, `Float`, `Text`, `Bool`, `List<T>`, etc.).
- `idempotent`: Boolean indicating safe automatic retry semantics.
- `summary`: Short single-line human/AI description.
- `digest`: Deterministic 64-bit/128-bit content hash of the signature.

### 4.3 Two-Tier Scoped Discovery
- **`DiscoverRequest`:** `{ namespace?, query?, effect?, known_digest? }`
- **Behaviour:**
  1. Runtime filters all registered capabilities to those permitted by the caller's `granted_scopes`.
  2. Computes `scoped_digest` across those visible capabilities.
  3. If `known_digest == scoped_digest`, returns `unchanged = true` with an empty capability list (zero schema payload).
  4. Otherwise applies `namespace` / `query` / `effect` filters and returns compact `CapabilitySummary` records.

---

## 5. Request & Response Structures

### `ExecuteRequest`
- `request_id`: Unique request identifier.
- `session_id`: Active authenticated session ID.
- `idempotency_key`: Optional caller key for safe deduplication of `write` operations.
- `script`: UEP Language v0.1 source text.
- `inputs`: Map of typed input parameter overrides (`Map<String, Value>`).
- `budget_override`: Optional tighter `BudgetSpec` (runtime takes `min(script_budget, override, tenant_ceiling)`).
- `async_mode`: `false` (default synchronous) or `true` (returns `ExecutionAccepted` handle).

### `ExecuteResponse`
- `request_id`: Matching request ID.
- `execution_id`: Unique execution trace ID.
- `status`: `Completed` | `Failed` | `Cancelled` | `Accepted`.
- `value`: Encoded return `Value` (or `null` on failure).
- `created_refs`: List of `RefHandle` metadata created or returned during execution.
- `error`: Optional `UepError` (`code`, `category`, `message`, `node_id`, `span`, `retryable`).
- `metrics`: `{ ops_executed, parallel_waves, elapsed_ms, bytes_out, approx_tokens, cache_hit }`.

---

## 6. Execution Lifecycle

```text
[Submitted] -> [Lexed & Parsed] -> [Type-Checked] -> [Policy & Effect Validated]
    -> [DAG Planned (Topological Waves)] -> [Wave Execution (Parallel / Budgeted)]
    -> [Result Bounded & Encoded] -> [Completed | Failed | Cancelled]
```

- Validation and permission checks happen **100% before** Wave 0 executes.
- Cancellation signals set an atomic flag checked before every DAG node and during long operations (`UEP-E402`).
- Timeouts enforced via `budget.ms` check both between waves and within node execution guards (`UEP-E403`).

---

## 7. Data Types & Serialization

| UEP Type | Description | UBF Tag |
| :--- | :--- | :--- |
| `Null` | Absence of value | `0x00` |
| `Bool` | Boolean (`true` / `false`) | `0x01` |
| `Int` | Signed 64-bit integer (`i64`) | `0x02` |
| `Float` | IEEE-754 64-bit float (`f64`) | `0x03` |
| `Text` | UTF-8 string | `0x04` |
| `Bytes` | Raw byte buffer | `0x05` |
| `List<T>` | Ordered homogeneous/heterogeneous array | `0x06` |
| `Record` | Ordered string-keyed map | `0x07` |
| `Table` | Typed columnar/row dataset (`columns`, `rows`) | `0x08` |
| `Ref<T>` | Opaque persistent reference handle | `0x09` |

---

## 8. Stateful Reference Lifecycle

1. **Creation:** Explicit via `| keep(ttl=...)`, `return ... as_ref`, or automatic runtime offloading when a `Table` exceeds the inline row/byte budget threshold.
2. **Handle Format:** `{ id: "ref_<hex>", inner_type, row_count, byte_size, expires_in_ms }`.
3. **Validation on Access:** Runtime verifies:
   - Reference exists and is not expired.
   - Caller `principal_id` owns the reference (or matches session policy).
   - Caller's current `granted_scopes` are a superset of the reference's `inherited_scopes`.
4. **Mutation / Deletion:**
   - References are immutable values in Phase 1 (derived transforms create new values or new refs).
   - Explicit `drop <ref>` or `RefDrop` immediately frees memory.
   - Expired or quota-exceeded refs are evicted deterministically.

---

## 9. Error Codes

| Code | Name | Retryable | Meaning |
| :--- | :--- | :--- | :--- |
| `UEP-E100` | `MalformedFrame` | No | Wire codec failed to decode frame |
| `UEP-E101` | `UnsupportedVersion` | No | Incompatible UEP protocol version |
| `UEP-E200` | `LexError` | No | Invalid token or unterminated literal |
| `UEP-E201` | `ParseError` | No | Syntax violation in UEP script |
| `UEP-E202` | `TypeError` | No | Static type mismatch or missing required arg |
| `UEP-E203` | `ValidationError` | No | Cycle, unknown capability, or effect mismatch |
| `UEP-E300` | `Unauthenticated` | No | Missing or invalid principal credential |
| `UEP-E301` | `PermissionDenied` | No | Missing required capability or ref scope |
| `UEP-E302` | `ReferenceNotFound` | No | Unknown, expired, or dropped reference |
| `UEP-E303` | `DowngradeRejected` | No | Peer/policy security profile below required minimum |
| `UEP-E304` | `CryptographicError` | No | Signature, AEAD, KEM, or key-schedule validation failure |
| `UEP-E305` | `ReplayDetected` | No | Replayed handshake nonce, AEAD sequence, or write nonce |
| `UEP-E401` | `BudgetExceeded` | No | Exceeded `ops`, `rows`, `bytes`, or `tokens` budget |
| `UEP-E402` | `Cancelled` | Yes | Execution cancelled by client/runtime |
| `UEP-E403` | `Timeout` | Yes | Exceeded `ms` execution time budget |
| `UEP-E500` | `ProviderError` | Context | Provider execution failure |
| `UEP-E501` | `SandboxViolation` | No | Provider rejected out-of-bounds path/resource |

---

## 10. Authentication, Authorization & Scopes

- Principals authenticate via scoped tokens mapped to a `Principal` (`id`, `tenant`, `scopes: Set<String>`, `budget_ceiling`).
- Scopes follow `<namespace>:<action>` (e.g., `memdb:read`, `memdb:write`, `fs:read`, `fs:write`, `ds:read`, `math:read`, `ref:manage`, or wildcard `<namespace>:*`).
- Read-only principals (`*:read`) cannot pass static validation for any `write` statement.

---

## 11. Budgets, Streaming/Async, Idempotency & Retries

- **Execution Budgets:** Every request runs under the tightest bound of `(script_budget, request_override, tenant_ceiling)`. Limits apply to: `ops`, `ms`, `rows`, `bytes`, `tokens`.
- **Streaming & Async:** Requests with `async_mode=true` return `ExecutionAccepted { execution_id }` and emit chunked `StreamEvent` items (`WaveStarted`, `NodeCompleted`, `Chunk`, `Completed` / `Failed`) consumable via `Status`/polling or stream subscription.
- **Idempotency & Retries:**
  - Read-only operations and `idempotent=true` capabilities may be safely retried on transient failures (`UEP-E500` with `retryable=true`, `UEP-E403`).
  - Mutating (`write`) requests supplying an `idempotency_key` are deduplicated within the session idempotency cache so retries return the original `ExecuteResponse` without re-applying side effects.

---

## 12. UEP Quantum Guard Protocol Extensions (`v0.2-pq` & Phase 3 Security Gate)

See [QUANTUM_SECURITY.md](QUANTUM_SECURITY.md), [CRYPTOGRAPHY.md](CRYPTOGRAPHY.md), [EXECUTION_AUTHORITY.md](EXECUTION_AUTHORITY.md), [VERIFIABLE_EXECUTION.md](VERIFIABLE_EXECUTION.md), and [SECURITY_ASSURANCE.md](SECURITY_ASSURANCE.md) for normative specifications covering:

- **Wire Frames:** `MSG_QUANTUM_HELLO (0x18)`, `MSG_QUANTUM_SERVER_AUTH (0x19)`, `MSG_QUANTUM_CONFIRM (0x1A)`, `MSG_QUANTUM_REKEY (0x1B)`, `MSG_SEALED_ENVELOPE (0x1C)`, `MSG_PROVIDER_INVOKE_AUTH (0x1D)`, and `MSG_QUANTUM_PCS_REKEY (0x1E)` (`FLAG_ENCRYPTED = 0x10`).
- **Transport Security Policy (`TransportSecurityMode`):** `RequireStandardPqTls` is the production default (`CryptoPolicy::production_standard_tls_required()`); `ExperimentalCustomHandshake` requires explicit non-production opt-in.
- **Mutual Quantum Handshake & PCS:** Establishes AES-256-GCM traffic keys via `ML-KEM-768/1024` (or `X25519 + ML-KEM-768`), mutually authenticated via `ML-DSA-65/87`, `SLH-DSA`, or dual hybrid signatures with strict `SecurityProfile` anti-downgrade negotiation, epoch/sequence nonces, and separate KEM-refreshed post-compromise security ratcheting (`rekey_pcs`).
- **Dual-Enforced Cryptographic Execution Authority (`ExecutionAuthority`):** Signed plan-digest-bound authorization enforced independently by runtime and remote providers (`ProviderServer::bind_secured`), surviving process restarts via persistent `PersistentReplayLog` (`UEPRPL01`).
- **Encrypted Persistent References & RFC 6962 Receipts:** Durable `UEPVLT01` AES-256-GCM encrypted reference vault + signed `ExecutionReceipt` records aggregated into RFC 6962 `MTH` `SHA-384` Merkle audit logs with `MerkleConsistencyProof` checkpoints.

---

## 13. Phase 3 Intelligence, Optimisation & Recovery Subsystems

See [SEMANTIC_CORE.md](SEMANTIC_CORE.md), [CONTEXT_ENGINE.md](CONTEXT_ENGINE.md), [EXECUTION_MEMORY.md](EXECUTION_MEMORY.md), [MATHEMATICAL_OPTIMISATION.md](MATHEMATICAL_OPTIMISATION.md), [AUTHORITY_PRESERVING_EXECUTION.md](AUTHORITY_PRESERVING_EXECUTION.md), and [EXECUTION_RECOVERY.md](EXECUTION_RECOVERY.md) for detailed specifications:

- **Semantic Core (`uep-core::semantic`):** Outcome-based `SemanticPlan` IR compiled deterministically into UEP Language v0.1 ASTs without requiring auxiliary LLMs, failing closed (`ClarificationRequired`) on ambiguous or sensitive/write capabilities.
- **Adaptive Context Engine (`uep-core::context_engine`):** Returns explicit `ResultContract` shapes (`ExactComplete`, `ProjectedSubset`, `OffloadedReference`, `LossySummary`, `UnchangedFingerprint`) preserving `mandatory_fields`, provenance, and permitted follow-up actions.
- **Privilege-Free Execution Memory (`uep-core::exec_memory`):** Tenant-isolated parameterised plan cache requiring live revalidation of caller scopes, `cap_digest`, `policy_version`, TTL freshness, and parameter types on every reuse.
- **Authority-Preserving Pareto Optimisation (`uep-core::math_opt`):** Hard security/authority monotonicity verifier (`AuthorityProofVerifier::verify_transformation` issuing `TransformationProofCertificate`) gating 5-tuple `CostVector` Pareto plan selection.
- **Deterministic Execution Recovery (`uep-core::recovery`):** Typed recovery classification enabling read-only failover or reference reacquisition while refusing automatic retries for non-idempotent write failures (`RequireModelOrApproval`).

---

## 14. Phase 4 Protocol, Control Plane, Compiler & Fabric Additions (`v0.4-p4`)

- **Control-Plane Wire Opcodes (`uep-core::wire`):** `ControlRevokeCert (0x1F)`, `ControlRotateEpoch (0x20)`, `ControlHealth (0x21)`, and `ControlAck (0x22)` enforcing `UepCertRole::Admin` + tenant isolation on revocation and policy rotation.
- **Standardised Hybrid PQ TLS 1.3 mTLS (`uep-transport::tls`):** RFC 8446 mTLS using `X25519MLKEM768 (0x11EC)` and `MLKEM1024 (0x0202)` across all 5 cluster paths (`Client<->Runtime`, `Runtime<->Provider`, `Provider<->Registry`, `Runtime<->Registry`, `Admin`).
- **Universal Intent Compiler & Adaptive Semantic Grammar (`UEP-ASG 0.4`):** Deterministic 14-primitive normalization and lowering (`UNIVERSAL_INTENT_COMPILER.md`, `SEMANTIC_GRAMMAR.md`) translating compact model-facing intent pipelines into canonical UEP ASTs without a router LLM.
- **Distributed Fabric, Locality & Context Synchronisation:** Multi-node health probing, `DataResidencyPolicy` enforcement, idempotent read failover (`UEP_FABRIC.md`), cost-based source pushdown (`DATA_LOCALITY.md`), SHA-384 row/schema delta sync with zero-grace revocation eviction (`CONTEXT_SYNCHRONISATION.md`), and compositional `TransformationCertificate` verification (`DISTRIBUTED_AUTHORITY.md`).

---

## 15. Phase 6 Freeze, PQ App Identity Gate & Conformance Profiles (`v0.6.0-rc2`)

- **Frozen Wire Framing & Opcodes (`COMPATIBILITY.md`):** Adds bidirectional `PqIdentityBind (0x23)` and `PqIdentityAck (0x24)` bound to RFC 8446 TLS 1.3 `export_keying_material`, enforced on every session prior to `Handshake`, `Discover`, `Execute`, or `ControlHealth` when `PqAppIdentityPolicy` is enabled (`uep-transport`).
- **Modular Conformance Profiles (`CONFORMANCE_PROFILES.md`):** Standardizes conformance verification into six composable profiles (`UEP Core`, `UEP Semantic`, `UEP Distributed`, `UEP Secure`, `UEP Context`, `UEP Provider`), executable via `uep-cli conformance --profile <name>` and `python conformance/run_conformance.py`.

---

## 16. Phase 7 Native AI Host, Canonical Configuration & Private Beta Spec (`0.7.0-rc3`)

- **Native AI Host (`crates/uep-host`, [NATIVE_AI_HOST.md](NATIVE_AI_HOST.md)):** Independent conversational UEP host managing capability context budgets, `SemanticLanguageVNext` instruction lowering, deterministic error-feedback repair, `ExecutionPattern` reuse, persistent `@ref` retention, and `ApprovalGate` enforcement (`DenyWritesGate` by default) over loopback/PQ-secured runtime execution without external agent frameworks.
- **Canonical Project Configuration (`uep.toml`):** Structured configuration verified via `uep-cli config-validate` rejecting plaintext `secret_key`/`api_key`/`password`/`token` literals at validation time (`UEP-E301`-aligned secret hygiene).
- **Independent Protocol & Implementer Guides:** Consolidated feature stability matrix and non-Rust raw wire specification published in [PROTOCOL_VERSIONING.md](PROTOCOL_VERSIONING.md) and [IMPLEMENTER_GUIDE.md](IMPLEMENTER_GUIDE.md).
