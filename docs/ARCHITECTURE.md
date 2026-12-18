# UEP Technical Architecture (Phases 1 – 4)

## 1. Architectural Overview

The **Universal Execution Protocol (UEP)** decouples AI intent expression from backend orchestration and transport mechanics. Rather than treating software as a flat list of RPC tools (MCP) or requiring the AI to author imperative sandboxed programs (Code Mode), UEP defines a **three-layer architecture**:

```text
+-------------------------------------------------------------------+
|                     AI Client / Host / CLI                        |
|   - Sends UEP Instruction Script + Principal Auth + Budget        |
|   - Performs Scoped Selective Discovery (Tier 0 / Tier 1)         |
+---------------------------------+---------------------------------+
                                  |
                     Wire Codec (UCTF / UBF)
                                  |
+---------------------------------v---------------------------------+
|                      UEP Runtime Core (Rust)                      |
|                                                                   |
|  1. Front-End Compiler                                            |
|     Lexer -> Parser -> AST -> Type Checker -> Effect/Validator    |
|                                                                   |
|  2. Control Plane (Security & Governance)                         |
|     Principal Auth -> Permission Engine -> Budget Controller      |
|                                                                   |
|  3. Planning & Graph Layer                                        |
|     Capability Registry -> Execution Graph Builder -> Planner     |
|                                                                   |
|  4. Deterministic Execution Engine                                |
|     Dependency Scheduler -> Parallel Wave Executor (std::thread)  |
|     -> Deterministic Relational/Math Transforms                   |
|     -> Secure Reference Manager (TTL, Owner, Scope Taint)         |
|     -> Structured Error Handler & Result Encoder                  |
+---------------------------------+---------------------------------+
                                  |
                     Native Provider Interface
                                  |
+---------------------------------v---------------------------------+
|                     Native UEP Providers (Phase 1)                |
|  - memdb : In-memory relational table provider                    |
|  - fs    : Sandboxed local directory file provider                |
|  - ds    : Structured dataset provider (records/tables)           |
|  - math  : Deterministic mathematical & statistical provider      |
+-------------------------------------------------------------------+
```

---

## 2. Workspace & Crate Layout

```text
UEP/
├── Cargo.toml                  # Rust workspace definition
├── crates/
│   ├── uep-core/               # Protocol types, compiler, planner, runtime, codecs
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── ast.rs          # Strongly-typed AST nodes (with Ord on Effect for verification)
│   │       ├── authority.rs    # Cryptographic Execution Authority binding AST SHA-384 plan digests
│   │       ├── budget.rs       # Atomic BudgetController (ops, ms, rows, bytes, tokens)
│   │       ├── capability.rs   # Native Provider trait, Indexed CapabilityRegistry, Deltas
│   │       ├── codec.rs        # Legacy/diagnostic text+JSON wire helpers
│   │       ├── context_engine.rs # Phase 3 AdaptiveContextEngine & ResultContract negotiation
│   │       ├── context_sync.rs # Phase 4E Snapshot fingerprints, row/schema deltas, revocation eviction
│   │       ├── distributed_authority.rs # Phase 4E Hop attenuation, residency, IFC lattice, TransformationCertificate
│   │       ├── error.rs        # Structured UEP-E* error system
│   │       ├── exec_memory.rs  # Phase 3 Privilege-free ExecutionMemory plan cache & revalidation
│   │       ├── experimental_privacy.rs # Isolated Research Track B (SHAKE256 commitments + DP)
│   │       ├── intent_compiler.rs # Phase 4B Universal Intent Compiler & UEP-ASG 0.4 lowering
│   │       ├── lexer.rs        # Bounded Tokenizer with source spans
│   │       ├── locality.rs     # Phase 4E DataResidencyPolicy & cost-based locality optimiser
│   │       ├── math_opt.rs     # Phase 3 5-tuple Pareto CostVector & AuthorityProofVerifier
│   │       ├── optimiser.rs    # Phase 2 AST Optimiser (fusion, pushdown, read CSE)
│   │       ├── parser.rs       # Bounded Recursive-descent parser
│   │       ├── planner.rs      # Execution Graph (DAG) builder & ready-queue scheduler
│   │       ├── protocol.rs     # Request/Response envelopes, Discovery, Auth, Budgets
│   │       ├── quantum.rs      # UEP Quantum Guard + TransportSecurityMode + PCS Rekey + Replay WAL
│   │       ├── receipts.rs     # Signed ExecutionReceipt + RFC 6962 MerkleAuditLog & ConsistencyProof
│   │       ├── recovery.rs     # Phase 3 Deterministic ExecutionRecoveryPlanner
│   │       ├── refs.rs         # ReferenceManager (encrypted persistent UEPVLT01 vault, lazy plans, scans)
│   │       ├── runtime.rs      # Top-level UepRuntime orchestrator, Quantum Guard verifier & executor
│   │       ├── security.rs     # Principal identity, scopes, PermissionEngine, HMAC TokenAuthority
│   │       ├── semantic.rs     # Phase 3 Deterministic Semantic Core & SemanticResolver
│   │       ├── transforms.rs   # Deterministic pipe/join/compare engine
│   │       ├── types.rs        # Static type checker & inference
│   │       ├── validator.rs    # Effect (read/write), budget, & graph safety validator
│   │       ├── value.rs        # Typed runtime values (Scalar, Record, Table, Ref)
│   │       └── wire.rs         # Adaptive UEP\x02 / UBFv2 columnar binary TLV + Zlib + PQ frames
│   ├── uep-sdk/                # Phase 4C Rust Native Provider SDK + conformance verifier
│   ├── uep-transport/          # TCP/IPC + Phase 4A Hybrid PQ mTLS 1.3 + Phase 4E Fabric routing
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── tls.rs          # Standard RFC 8446 TLS 1.3 mTLS (`X25519MLKEM768` / `MLKEM1024`)
│   │       └── fabric.rs       # Multi-node health probing, residency routing, & idempotent failover
│   ├── uep-providers/          # Phase 1 test providers + Phase 4D real-world connectors
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── memdb.rs        # In-memory database provider
│   │       ├── fs.rs           # Hardened symlink/TOCTOU-checked document & search provider
│   │       ├── dataset.rs      # Structured dataset provider
│   │       ├── math.rs         # Mathematical & statistical aggregation provider
│   │       ├── postgres.rs     # PostgreSQL v3 wire (`postgres-protocol`) parameterized provider
│   │       ├── supabase.rs     # Supabase PostgREST/Storage RLS provider (zero service_role)
│   │       ├── object_store.rs # S3-compatible HTTP REST Range/ETag object storage provider
│   │       ├── google_drive.rs # Native Google Drive v3 OAuth REST provider contract
│   │       └── http_wire.rs    # Pure-Rust HTTP/1.1 client/test server & RFC 8259 JSON parser
│   ├── uep-app/                # Phase 4D Standalone Native UEP Application (`workbench.*`)
│   ├── uep-cli/                # CLI demo, `eval`, `eval-intent`, servers, & `bench..bench-p4`
│   │       └── src/
│   │           └── main.rs
├── sdk/
│   ├── python/                 # Phase 4C Python Native Provider SDK + conformance suite
│   └── typescript/             # Phase 4C TypeScript Native Provider SDK + conformance suite
├── clients/
│   ├── python/                 # Independent stdlib Python 3 UEP TCP client & conformance tests
│   └── typescript/             # Independent Node.js TypeScript UEP TCP client & conformance tests
├── eval-lab/                   # Isolated AI tokenizer, live LLM (3-regime), & E2E MCP/Code Mode lab
├── formal/
│   ├── UEPQuantumGuard.tla     # TLA+ spec verified by official TLC (`Inv1`..`Inv15`)
│   └── UEPQuantumGuard.cfg
└── tests / examples / docs
```

---

## 3. Data & Execution Flow

### Step 1: Capability Registration & Discovery
1. Native providers register `CapabilitySpec` entries into `CapabilityRegistry`, specifying:
   - `id` (e.g., `memdb.query`)
   - `effect` (`Read` or `Write`)
   - `required_scope` (e.g., `memdb:read`)
   - Typed parameters and return type
   - Content-addressed `digest`
2. Clients query `DiscoverRequest` with optional `namespace`, `query`, `effect` filter, and `known_digest`.
3. `PermissionEngine` filters capabilities to only those permitted for the authenticated `Principal`. If `known_digest` matches the scoped manifest digest, discovery returns `unchanged=true` with zero capability definitions.

### Step 2: Compilation & Static Validation
1. `Lexer` converts the UEP instruction string into positioned tokens.
2. `Parser` builds the `Program` AST (`budget`, `in` parameters, statements, `return`).
3. `TypeChecker` resolves variable types, capability parameter/return types, pipeline schemas, and `join`/`compare` compatibility.
4. `Validator` enforces:
   - Explicit `read` keyword matches `Effect::Read` capabilities; `write` matches `Effect::Write`.
   - Principal holds all required scopes for every referenced capability **before execution starts**.
   - Acyclic variable/`after` dependencies and valid `budget` bounds.

### Step 3: DAG Planning & Parallel Wave Execution
1. `Planner` lowers linear/nested statements into a Directed Acyclic Graph (`ExecutionGraph`) with explicit data edges and `after` ordering edges.
2. Independent nodes in the same topological wave (including explicit `par { ... }` blocks and independent top-level bindings) are dispatched concurrently across worker threads via `std::thread::scope`.
3. `BudgetController` atomically tracks operations executed, elapsed wall-clock milliseconds, returned rows, serialized bytes, and estimated output tokens—aborting cleanly with `UEP-E401` (`BudgetExceeded`) if any limit is crossed.

### Step 4: Persistent Reference Lifecycle
1. Large datasets produced by providers or explicitly marked with `| keep(ttl=...)` (or automatic threshold offloading) are stored in `ReferenceManager` instead of being serialized to the caller.
2. The caller receives a compact `RefHandle` (`ref_...`, row count, byte size, TTL).
3. Subsequent requests pass the `RefHandle` into `| filter(...)`, `| agg(...)`, `join(...)`, `compare(...)`, or `drop(...)`.
4. `ReferenceManager` validates `principal_id`, `expires_at`, and `inherited_scopes` on every access.

### Step 5: Result Encoding, Adaptive Context & Verifiable Receipts
1. Final return values are bounded by `budget.rows`, `budget.bytes`, and `budget.tokens`, and shaped by `AdaptiveContextEngine` (`context_engine.rs`) into explicit `ResultContract` representations (`ExactComplete`, `ProjectedSubset`, `OffloadedReference`, `LossySummary`, `UnchangedFingerprint`) preserving `mandatory_fields` and provenance.
2. `ResultEncoder` formats the response envelope into UCTF (compact text), UBFv2 (columnar binary TLV), or diagnostic JSON, attaching execution metrics (`ops_executed`, `waves`, `elapsed_ms`, `bytes_out`, `approx_tokens`).
3. Under Quantum Guard execution (`execute_with_quantum_guard`), `UepRuntime` verifies the signed `ExecutionAuthority` AST digest (and any `TransformationProofCertificate`), enforces provider-side `MSG_PROVIDER_INVOKE_AUTH`, signs an `ExecutionReceipt`, and appends it to the RFC 6962 `SHA-384` `MerkleAuditLog` with persistent consistency checkpoints.
