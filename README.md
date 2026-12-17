# UEP — Universal Execution Protocol

**An independent, AI-native communication and deterministic execution protocol designed from first principles.**

> **Release Status (`0.8.0-beta.1`):** **Experimental Developer Preview** published on npm under `--tag beta` (`MIT OR Apache-2.0`). Not production-certified or externally audited — see [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) and [NPM_RELEASE_REPORT.md](NPM_RELEASE_REPORT.md).  
> **Zero External AI-Framework Dependencies:** UEP's core protocol, language, planner, security engine, and wire specification have zero dependency on Anthropic MCP, Cloudflare Code Mode, OpenAI Agents SDK, Google A2A, LangChain/LangGraph, JSON-RPC, or OpenAPI.

---

## Install from npm (`@ueprotocol/*@beta`)

All six packages are published on `https://registry.npmjs.org/` under `MIT OR Apache-2.0` with **zero third-party npm runtime dependencies**:

```bash
npm install @ueprotocol/sdk@beta @ueprotocol/provider@beta @ueprotocol/runtime@beta @ueprotocol/host@beta @ueprotocol/conformance@beta
npx @ueprotocol/cli@beta init my-project
```

| Package | Version | Purpose | Live npm |
| --- | --- | --- | --- |
| `@ueprotocol/sdk` | `0.8.0-beta.1` | Pure Node.js (`>= 20`) ESM/CJS client, `UEP\x02` wire codec, `dev_loopback` & `tls_classical` | https://www.npmjs.com/package/@ueprotocol/sdk |
| `@ueprotocol/provider` | `0.8.0-beta.1` | Native TypeScript provider SDK (`defineProvider`, `UepTable`, conformance self-test) | https://www.npmjs.com/package/@ueprotocol/provider |
| `@ueprotocol/runtime` | `0.8.0-beta.1` | Bundled `win32-x64` UEP runtime binary (`CHECKSUMS.sha256` verified) + `UEP_RUNTIME_BIN` hook | https://www.npmjs.com/package/@ueprotocol/runtime |
| `@ueprotocol/host` | `0.8.0-beta.1` | `AdaptiveHost`, `RepresentationSelector` (`Direct`/`Semantic`/`Pattern`/`Graph`), PDA grammar | https://www.npmjs.com/package/@ueprotocol/host |
| `@ueprotocol/cli` | `0.8.0-beta.1` | `uep init`, `uep execute`, `uep discover`, `uep conformance` | https://www.npmjs.com/package/@ueprotocol/cli |
| `@ueprotocol/conformance` | `0.8.0-beta.1` | Cross-package wire, provider, and adaptive-host conformance suite (`runNpmConformance`) | https://www.npmjs.com/package/@ueprotocol/conformance |

> **Platform & Security Notes:**
> - `@ueprotocol/runtime` (and transitive dependents `@ueprotocol/host`, `@ueprotocol/cli`) bundles a verified `win32-x64` binary; on Linux/macOS, build `uep-cli` from source and set `UEP_RUNTIME_BIN=/path/to/uep-cli`.
> - Pure Node.js `@ueprotocol/sdk` supports `dev_loopback` and `tls_classical`, and **fails closed (`UEP-E303`)** if `UEP-PQ-Standard` or `UEP-PQ-High` is requested (use `@ueprotocol/runtime` for native Rust PQ-mTLS + `PqIdentityBind`).

### Quick Working Example (Node.js ESM)

```js
import { defineProvider, verifyTsProviderConformance } from "@ueprotocol/provider";
import { runRuntimeCommand } from "@ueprotocol/runtime";
import { AdaptiveHost, RepresentationSelector } from "@ueprotocol/host";
import { runNpmConformance } from "@ueprotocol/conformance";

const provider = defineProvider({
  namespace: "demo.math",
  capabilities: [{
    id: "demo.math.add",
    effect: "read",
    requiredScope: "math.read",
    params: [{ name: "a", ty: "number" }, { name: "b", ty: "number" }],
    returnType: "number",
    summary: "Add two numbers",
    handler: async (_ctx, args) => Number(args.a) + Number(args.b),
  }],
});

console.log("Provider checks:", await verifyTsProviderConformance(provider));
console.log("Runtime run:", runRuntimeCommand(["run", "my-project/pipeline.uep"]).status);
console.log("Adaptive mode:", RepresentationSelector.select({ relevantCapCount: 1 }));
console.log("Conformance:", await runNpmConformance());
```

---

## Security & Mathematical Foundations (UEP Quantum Guard)

UEP is engineered so that **every capability call, data reference, optimisation pass, and audit record is cryptographically and mathematically bounded outside the AI model**:

| Layer | Mechanism | Mathematical / Cryptographic Foundation | Implementation |
| --- | --- | --- | --- |
| **Hybrid PQ Transport** | `X25519MLKEM768` TLS 1.3 mTLS (`rustls` + `aws-lc-rs`) | Classical ECDHE + FIPS 203 **Module-LWE** (`ML-KEM-768`), forward secrecy + KEM-refreshed PCS (`rekey_pcs`) | [`crates/uep-transport`](crates/uep-transport), [`QUANTUM_SECURITY.md`](QUANTUM_SECURITY.md) |
| **Channel-Bound PQ Identity** | `PqIdentityBind` | FIPS 204 **Module-LWE / Module-SIS** (`ML-DSA-65`) signature over RFC 5705 TLS exporter (`EXPORTER-UEP-IDENTITY-BIND-v1`) preventing identity substitution & downgrade | [`crates/uep-core/src/quantum.rs`](crates/uep-core/src/quantum.rs), [`PQ_IDENTITY_SECURITY.md`](PQ_IDENTITY_SECURITY.md) |
| **Plan-Bound Execution Authority** | `ExecutionAuthority` + `UEPRPL01` WAL | Canonical `SHA-384` parsed-AST `plan_digest` signed with `ML-DSA-65`/`SLH-DSA`, monotonic authority lattice ($\text{caps}' \subseteq \text{caps}, \text{eff}' \le \text{eff}, \text{budget}' \le \text{budget}$), persistent single-use write nonces | [`crates/uep-core/src/authority.rs`](crates/uep-core/src/authority.rs), [`EXECUTION_AUTHORITY.md`](EXECUTION_AUTHORITY.md) |
| **Encrypted Persistent `@ref`** | `UEPVLT01` + `SHA-384` Provenance | `AES-256-GCM` with deterministic `[epoch \|\| seq]` nonces, per-tenant `HKDF-SHA384` key derivation, and `SHA-384` snapshot commitments | [`crates/uep-core/src/refs.rs`](crates/uep-core/src/refs.rs), [`REFERENCES.md`](REFERENCES.md) |
| **Verifiable Merkle Receipts** | `MerkleAuditLog` + `ExecutionReceipt` | Domain-separated `SHA-384` (`0x00` leaf / `0x01` internal) Merkle trees, RFC 6962 consistency proofs, and `ML-DSA-65` signed receipts | [`crates/uep-core/src/receipts.rs`](crates/uep-core/src/receipts.rs), [`VERIFIABLE_EXECUTION.md`](VERIFIABLE_EXECUTION.md) |
| **Formal Model Checking** | Official TLA+ `tlc2.TLC` | [`formal/UEPCombinedReduced.tla`](formal/UEPCombinedReduced.tla): **`38.48M` states** covering `Inv1`–`Inv21` (**0 violations**); [`formal/UEPQuantumGuard.tla`](formal/UEPQuantumGuard.tla): **`76.87M` states** covering `Inv1`–`Inv11` (**0 violations**) | [`FORMAL_VERIFICATION.md`](FORMAL_VERIFICATION.md), [`SECURITY_AUDIT_PACKAGE.md`](SECURITY_AUDIT_PACKAGE.md) |
| **Cognitive & Context Algebra** | `AuthorityProofVerifier`, `ContextAlgebra`, PDA Grammar | 5-tuple Pareto `CostVector` ranking gated by AST monotonicity proofs; non-interference context algebra; incremental JSON pushdown automaton (`IncrementalJsonAutomaton`) | [`MATHEMATICAL_FOUNDATIONS.md`](MATHEMATICAL_FOUNDATIONS.md), [`CONTEXT_ALGEBRA.md`](CONTEXT_ALGEBRA.md) |

> **Honest Scope:** Security profile names (`PqStandard`, `PqHybrid`, `PqHighAssurance`) describe internal protocol configurations over NIST-standardized algorithms (`ML-KEM`, `ML-DSA`, `SLH-DSA`, `AES-256-GCM`, `SHA-384/512`, `SHAKE256`). Independent third-party human cryptographic review, symbolic `ProVerif`/`Tamarin` verification, and upstream `rustls-webpki` ML-DSA X.509 handshake OID standardization remain pre-GA prerequisites ([KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md)).

---

UEP replaces tool-driven RPC wrappers (MCP), JSON-RPC/OpenAPI boilerplate, and imperative JS sandboxes (Code Mode) with a compact, capability-typed dataflow language, a deterministic runtime engine, opaque persistent data references, adaptive binary/text wire framing, and multi-process network execution.

---

## Why UEP?

| Dimension | Traditional Tool RPC (MCP) | Code Mode (Sandboxed JS) | **UEP (Universal Execution Protocol)** |
| :--- | :--- | :--- | :--- |
| **Execution Paradigm** | Model-driven individual tool calls | Model writes imperative JavaScript | **Engine-driven declarative dataflow DAG** |
| **Capability Discovery** | Full JSON Schemas upfront | `search()` + `execute()` stubs | **Indexed scoped discovery + SHA-256 digests + progressive disclosure** |
| **Side-Effect Safety** | Opaque tool names | Runtime JS sandbox only | **Mandatory `read`/`write` keywords verified statically before execution** |
| **Parallelism** | Sequential model round-trips | `Promise.all` inside JS | **Ready-queue bounded worker pool + automatic DAG dependency resolution** |
| **Large Datasets** | Raw payloads enter LLM context | Filtered in JS per call | **CSPRNG `Ref` handles with scope taint, provenance, TTL, lazy plans, & zero-copy scans** |
| **Wire Format** | JSON-RPC 2.0 text | JSON-RPC + JS text | **Adaptive `UEP\x02` (`UBFv2` columnar/varint/dict/Zlib & `UCTF`)** |
| **Cost & Resource Bounds** | Implementation-dependent | Implementation-dependent | **First-class `budget` (`tokens`, `ops`, `ms`, `bytes`, `rows`) enforced at runtime** |
| **Security & Verifiability** | Optional OAuth / transport TLS | Host isolate only | **UEP Quantum Guard: FIPS 203/204/205 PQ transport, plan-bound CEA, encrypted refs, & Merkle receipts** |

---

## Architecture Overview

UEP cleanly separates its **Semantic Layer**, **Wire Codec Layer (`UEP\x02`)**, and **Transport Layer**, supporting both embedded execution and distributed multi-process deployments over TCP:

```text
+------------------+       UEP Wire v0.2 (TCP)       +-------------------+
|   UEP Client     | <=============================> |    UEP Runtime    |
| (Rust/Py/TS)     |   Handshake, Discover, Execute  |  Semantic, Context, |
+------------------+   StreamChunk, Cancel, RefDrop  |  ExecMem, DAG,      |
                                                     |  MathOpt, Auth, Refs|
                                                     +---------+-----------+
                                                               |
                     +-----------------------------------------+
                     |                                         |
                     v (RegistrySync)                          v (ProviderInvoke)
          +--------------------+                    +-----------------------+
          |   UEP Registry     | <=== Register ===  |  UEP Provider(s)      |
          | (HMAC Auth, Specs) |   (HMAC Auth)      |  (memdb, ds, fs, ...) |
          +--------------------+                    +-----------------------+
```

---

## UEP Language v0.1 at a Glance

A compact, typed capability-dataflow script expresses multi-source parallel execution, cross-source joins, persistent references, deterministic pipelines, error recovery, and strict budgets in a single request:

```text
uep 0.1
budget tokens=300 ops=12 ms=1000 rows=25

par {
  unpaid   = read memdb.query(table="customers") | filter(status == "unpaid")
  invoices = read ds.load(name="invoices_2026")
}

joined = join(unpaid, invoices, on=(unpaid.invoice_id == invoices.id), kind="inner")
saved  = joined | keep(ttl=300)
report = joined | group(by=[region]) | agg(cnt=count(), due=sum(amount)) | sort(due desc)

return { ref_handle: saved, summary: report }
```

### Language Features
- **Explicit Side Effects:** Mandatory `read` vs. `write` prefixes statically verified against capability contracts and caller scopes (`UEP-E203` / `UEP-E301`).
- **Deterministic Runtime Pipelines:** `filter`, `select`, `sort`, `group`, `agg` (`count`, `sum`, `avg`, `min`, `max`), `limit`, `offset`, `count`, `keep`.
- **Cross-Source Operations:** `join(..., kind="inner"|"left")` and `compare(..., by=col)` across independent providers or stored references.
- **Native Parallelism & Ordering:** Automatic DAG dataflow parallelism, explicit `par { ... }` blocks, and explicit `after` ordering edges for side effects.
- **Structured Error Handling & Control Flow:** `if ... { ... } else { ... }`, `try { ... } catch err { ... }`, and inline `?` fallbacks (security, permission, budget, timeout, and cancellation errors cannot be swallowed).
- **Persistent References:** `| keep(ttl=...)`, `return ... as_ref`, `ref("...")`, and `drop <ref>`.

---

## Core Capabilities Implemented (Phase 1 & Phase 2)

1. **Front-End Compiler & Execution Optimiser (`uep-core`)**
   - Bounded lexer (`MAX_SCRIPT_BYTES = 1 MiB`), recursive-descent parser (`MAX_PARSE_DEPTH = 48`), static type checker, and security/effect/contract validator.
   - AST optimiser performing **filter fusion**, **limit fusion**, **predicate & limit pushdown** into `memdb.query`, and **span-agnostic read CSE** (with write/rebinding invalidation).
   - Ready-queue bounded worker-pool executor (`std::thread`) dispatching DAG nodes immediately upon dependency satisfaction without wave-barrier stalls.
2. **Adaptive Wire Encoding (`UEP\x02` / `UBFv2` & `UCTF`)**
   - `UBFv2` features LEB128 varints, ZigZag signed integers, column-oriented tables with shared string dictionaries, bit-packed boolean columns, null bitmaps, and optional `zlib` (`flate2`) compression.
   - Strict pre-allocation bounds (`MAX_WIRE_FRAME_BYTES = 16 MiB`, `MAX_DECOMPRESSED_BYTES = 32 MiB`, `MAX_WIRE_DEPTH = 64`) block OOM, trailing-byte, and decompression-bomb attacks.
3. **Adaptive Capability Discovery**
   - Hierarchical namespace prefix index + inverted keyword index tested from `100` to `100,000` capabilities.
   - SHA-256 capability fingerprints, revision-cached scoped manifest digests, progressive disclosure (`Minimal` / `Signature` / `Full`), aliases, dependency resolution, and delta updates (`discover_delta`).
4. **Reference Intelligence**
   - 128-bit OS CSPRNG (`getrandom`) identifiers bound to `owner_principal` + `tenant`, inheriting source capability scopes.
   - Supports TTL expiration, per-principal quotas with LRU eviction, provenance tracking, immediate revocation, immutable snapshots, explicit mutable references, lazy chained `LazyPlan` composition, and zero-copy read-lock scans.
5. **Native Multi-Process Network Layer (`uep-transport`)**
   - Independent `RegistryServer`, `ProviderServer`, `RuntimeServer`, `RemoteProviderProxy`, and `UepTcpClient` communicating over framed duplex TCP with credit-based backpressure, correlation IDs, streaming chunks, async execution, remote cancellation, and idempotent retry.
6. **Security & Auditability**
   - `TokenAuthority` using `HMAC-SHA256` with expiration, sliding-window `RateLimiter`, SHA-256 hash-chained `AuditLogger`, and component-wise sandbox path canonicalization (`SandboxedFsProvider`).
7. **Cross-Language Conformance (`clients/python`)**
   - Pure Python 3 standard-library client ([uep_client.py](clients/python/uep_client.py)) and conformance suite ([test_conformance.py](clients/python/test_conformance.py)) verifying exact binary wire compatibility and live 5-process TCP execution against the Rust servers.

---

## UEP Phase 3: Intelligence, Optimisation, Verification & Cross-Language Interop

1. **Deterministic Semantic Core & Adaptive Context (`uep-core::semantic`, `uep-core::context_engine`)**
   - `SemanticPlan` intermediate representation compiles outcomes deterministically against `CapabilityRegistry` without an auxiliary router LLM, returning `ClarificationRequired` on ambiguous or write operations.
   - `AdaptiveContextEngine` shapes responses into explicit `ResultContract` representations (`ExactComplete`, `ProjectedSubset`, `OffloadedReference`, `LossySummary`, `UnchangedFingerprint`) while refusing to drop `mandatory_fields`.
2. **Authority-Preserving Pareto Optimisation & Execution Memory (`uep-core::math_opt`, `uep-core::exec_memory`, `uep-core::recovery`)**
   - `AuthorityProofVerifier` verifies every optimised AST rewrite as authority-monotone (capabilities ⊆, effects ≤, ref scopes ⊆, budget ≤) and issues `TransformationProofCertificate`, gating 5-tuple `CostVector` Pareto ranking.
   - Privilege-free `ExecutionMemory` revalidates caller scopes, `cap_digest`, `policy_version`, and TTL live on every parameterised plan reuse; `ExecutionRecoveryPlanner` refuses blind retries of uncertain writes.
3. **Security Gate Hardening & Official TLA+ TLC Model Checking (`SECURITY_ASSURANCE.md`, `FORMAL_VERIFICATION.md`)**
   - Production default `TransportSecurityMode::RequireStandardPqTls`, KEM-refreshed post-compromise security (`rekey_pcs`), persistent replay WAL (`UEPRPL01`), durable `UEPVLT01` AES-256-GCM reference persistence, provider-side `ExecutionAuthority` enforcement (`MSG_PROVIDER_INVOKE_AUTH`), and RFC 6962 `MerkleConsistencyProof` checkpoints.
   - Verified `formal/UEPQuantumGuard.tla` (`Inv1`..`Inv11`) with the official TLA+ TLC model checker (`76,874,753` states generated, `2,653,056` distinct states, depth `15`, zero errors).
4. **Independent TypeScript Client & Isolated AI Eval Lab (`clients/typescript/`, `eval-lab/`)**
   - Third independent wire client in TypeScript (Node.js) passing conformance vectors and live 5-process cross-language TCP interoperability.
   - Isolated `eval-lab/` measuring `108` tasks (`108/108` ground truth passed) against real `Qwen2.5-0.5B-Instruct` & `SmolLM2-135M-Instruct` tokenizers (`Semantic IR` cuts total cold context tokens by `~91%` vs JSON-Schema MCP) plus honest live CPU failure taxonomy in [AI_EVALUATION.md](AI_EVALUATION.md).

---

## UEP Quantum Guard (Phase 2 Security Addendum)

> **Security Note:** Security profile names (`PqStandard`, `PqHybrid`, `PqHighAssurance`) describe internal protocol configurations over NIST-standardized algorithms (`ML-KEM`, `ML-DSA`, `SLH-DSA`, `AES-256-GCM`, `SHA-384/512`, `SHAKE256`). They do not imply external certifications; independent third-party cryptographic review is required before production deployment.

1. **Post-Quantum Agility & UEP Quantum Handshake (`uep-core::quantum`, `uep-transport`)**
   - Mutual authentication & forward-secret key establishment via FIPS 203 (`ML-KEM-768/1024`), FIPS 204 (`ML-DSA-65/87`), FIPS 205 (`SLH-DSA`), optional hybrid `X25519 + ML-KEM-768` / `Ed25519 + ML-DSA-65`, and `HKDF-SHA384/512`.
   - Strict `SecurityProfile` downgrade rejection (`DowngradeRejected`), emergency algorithm revocation, deterministic `[epoch || seq]` `AES-256-GCM` nonces, `ZeroizeOnDrop` key hygiene, and mid-session epoch `rekey()` rotation over TCP.
2. **Cryptographic Execution Authority (`uep-core::authority`)**
   - Signs `ExecutionAuthority` tokens binding client/tenant identity, canonical `SHA-384` parsed AST `plan_digest`, authorized providers/capabilities, explicit `read`/`write` separation, data/ref scopes, budget limits, expiry, policy version, and single-use write replay nonces—enforced independently by runtime and providers.
3. **Encrypted Persistent References & Verifiable Receipts (`uep-core::refs`, `uep-core::receipts`)**
   - `ReferencePolicy::quantum_protected()` encrypts stored reference payloads at rest using `AES-256-GCM` with per-tenant HKDF subkeys, key rotation (`rotate_master_key`), and `SHA-384` snapshot commitments.
   - Emits post-quantum signed `ExecutionReceipt` attestations with input/output commitments aggregated in domain-tagged (`0x00`/`0x01`) `SHA-384` `MerkleAuditLog` trees.
4. **Formal Verification & Adversarial Suite**
   - Formal TLA+ safety specification ([formal/UEPQuantumGuard.tla](formal/UEPQuantumGuard.tla)) paired with an automated exhaustive state-space + runtime correspondence verifier ([formal_invariants.rs](crates/uep-core/tests/formal_invariants.rs)) validating 10 mandatory security invariants, plus adversarial regression tests ([quantum_adversarial_tests.rs](crates/uep-core/tests/quantum_adversarial_tests.rs)).

---

## Repository Structure

```text
UEP/
├── crates/
│   ├── uep-core/         # Compiler, optimiser, DAG, runtime, refs, UBFv2/UCTF, Quantum Guard (quantum, authority, receipts)
│   ├── uep-providers/    # Native providers: memdb, sandboxed fs, ds (datasets), math
│   ├── uep-transport/    # FrameTransport, TCP transport + QuantumGuard TCP sessions, Registry/Provider/Runtime/Client
│   └── uep-cli/          # CLI runner, demo, net-demo, and benchmarks (bench, bench-p2, bench-pqc)
├── formal/               # TLA+ safety model (UEPQuantumGuard.tla / UEPQuantumGuard.cfg)
├── clients/
│   ├── python/           # Independent stdlib Python 3 UEP client & live conformance runner
│   └── typescript/       # Independent Node.js TypeScript UEP client & live conformance runner
├── eval-lab/             # Strictly isolated AI tokenizer & local open-weight model eval suite
├── conformance/          # Language-agnostic wire vectors and script conformance fixtures (vectors.json)
├── examples/             # Example UEP v0.1 scripts
└── *.md                  # Architecture, spec, quantum security, cryptography, formal verification & benchmarks docs
```

---

## Quick Start

### Prerequisites
- **Rust toolchain** (`rustc` & `cargo` 1.80+ / tested on `1.100.1`)
- **Python 3.10+** (optional, for running the independent Python client & isolated `eval-lab`)
- **Node.js 22.6+ / 24+** (optional, for running the independent TypeScript client natively)

### Build & Run Tests

```bash
# Run the full Rust workspace test suite (core, Phase 3 intelligence, formal invariants, adversarial PQC, conformance, fuzz, providers, network)
cargo test --workspace

# Run local single-process demonstration
cargo run -p uep-cli -- demo

# Run 5-process distributed network demonstration (Registry + 2 Providers + Runtime + Client)
cargo run -p uep-cli -- net-demo

# Evaluate an example script
cargo run -p uep-cli -- run examples/cross_source_demo.uep
```

### Run Independent Python & TypeScript Conformance Suites

```bash
cargo build -p uep-cli
python clients/python/test_conformance.py
node clients/typescript/test_conformance.ts
```

### Run Reproducible Local Benchmarks

```bash
# Phase 1 baseline benchmarks
cargo run -p uep-cli --release -- bench

# Phase 2 scale benchmarks (100k discovery, UBFv2 vs CBOR/JSON, 1M refs, TCP p50/p95/p99)
cargo run -p uep-cli --release -- bench-p2

# UEP Quantum Guard security & post-quantum cryptographic benchmarks
cargo run -p uep-cli --release -- bench-pqc

# Phase 3 controlled benchmarks
cargo run -p uep-cli --release -- bench-p3

# Phase 4 real-world, Intent Compiler, 1M locality, Context Sync & PQ mTLS benchmarks
cargo run -p uep-cli --release -- bench-p4
```

### Run Cross-Language Native Provider SDK Conformance Suites (`Phase 4C`)

```bash
cargo test -p uep-sdk
python sdk/python/test_provider_conformance.py
node sdk/typescript/test_provider_conformance.ts
```

---

## Measured Benchmark Highlights (`--release`)

All metrics below are directly measured locally via `uep-cli bench-p2`, `bench-p3`, `bench-p4`, and `eval-lab/run_eval.py` (detailed methodology, caveats, and external credential boundaries are documented in [BENCHMARKS.md](BENCHMARKS.md), [REAL_WORLD_EVALUATION.md](REAL_WORLD_EVALUATION.md), and [AI_EVALUATION.md](AI_EVALUATION.md)):

- **Phase 4 Hybrid PQ mTLS & Fabric (`bench-p4`):**
  - Sustained `500` requests over Hybrid `X25519MLKEM768` TLS 1.3 mTLS across `5` pooled sockets: **`14.62 ms`** total (**`34,205 req/s`**, `p50 = 0.09 ms`, `p95 = 0.20 ms`, `p99 = 0.31 ms`) vs `5.51 ms` `p50` for fresh cold PQ mTLS handshakes.
  - Universal Intent Compiler (`UEP-ASG 0.4`): `p50 = 12.8 µs`; `1M`-row residency-enforced locality pushdown planning: `p50 = 0.50 µs` (`128,000,000 B -> 768 B`, `99.9994%` wire savings); `ContextSyncStore` 1% delta on 10k rows: `2,044 B` vs `237,844 B` (`99.1%` saved).
- **Phase 4 Live Local AI Evaluation (`eval-lab`, CPU FP32):**
  - `140 / 140` tasks verified against both `uep-cli eval` (`UEP v0.1`) and `uep-cli eval-intent` (`UEP-ASG 0.4`).
  - `Qwen/Qwen2.5-0.5B-Instruct` (`14` held-out tasks across `7` categories): improved from `85.7%` syntax / `78.6%` semantic (`UEP v0.1`) to **`100.0%` (`14/14`) syntax & semantic accuracy** on `UEP-ASG 0.4` (`26.21` mean output tokens). `SmolLM2-135M-Instruct` improved from `57.1%` -> `78.6%` semantic accuracy.
  - Isolated E2E 10k-row aggregation (`Qwen2.5` tokens / wire): MCP `487,393 B` (`262,652` tok) vs Code Mode `504 B` (`83` tok) vs Native UEP `187 B` (`112` tok).

- **Adaptive Discovery (`N=100,000` capabilities):** Cold cache `147.51 ms`; warm cache `p50 = 8.20 ms` (`p95 = 12.60 ms`, `p99 = 33.19 ms`), returning 10 matched capabilities in `490 B` (cached digest ack: `47 B`).
- **Adaptive Wire Encoding (5,000-row sparse/dictionary table):**
  - `JSON`: `322,222 B` | `CBOR`: `219,720 B` | `UCTF`: `162,261 B` | `UBFv1`: `163,428 B` | **`UBFv2`: `18,974 B`** | **`UBFv2 + Zlib`: `9,225 B`**.
- **Reference Intelligence (`1,000,000` records):** Stored in `44.75 ms` (`105.14 MiB` retained); zero-copy selective `filter + limit(50)` completed in `0.20 ms` (`240 B` wire output).
- **Sustained Cross-Process TCP Throughput:** `200` requests across `8` concurrent client sockets completed in `140.50 ms` (`1,423 req/s`, `0` errors; `p50 = 5.60 ms`, `p95 = 6.83 ms`, `p99 = 7.83 ms`).
- **UEP Quantum Guard (`bench-pqc`):**
  - `ML-KEM-768` roundtrip `p50 = 54.8 µs` (vs `X25519` `142.9 µs`); `PqHybrid` handshake `p50 = 3.61 ms` (`13,360 B`), `AES-256-GCM` 4 KiB frame seal `p50 = 2.9 µs`.
  - Session reuse over TCP `PqHybrid`: `p50 = 0.09 ms` (`p95 = 0.15 ms`, `p99 = 0.22 ms`) vs `17.64 ms` fresh handshake per request; **0 bytes** of cryptographic keys or receipts enter LLM context.
  - See [SECURITY_BENCHMARKS.md](SECURITY_BENCHMARKS.md) for complete PQC primitive, Execution Authority, Merkle receipt, and encrypted reference metrics.

---

## Documentation Index

| Document | Contents |
| :--- | :--- |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Crate layout, runtime components, and execution lifecycle |
| [SPECIFICATION.md](SPECIFICATION.md) | UEP Protocol Specification v0.1 & error codes |
| [GRAMMAR.md](GRAMMAR.md) | Formal EBNF grammar for UEP Language v0.1 |
| [TRANSPORT.md](TRANSPORT.md) | Multi-process TCP network protocol, flow control, streaming, and retries |
| [ENCODING.md](ENCODING.md) | `UEP\x02` / `UBFv2` columnar, varint, dictionary, & compression specification |
| [DISCOVERY.md](DISCOVERY.md) | Scoped adaptive discovery, fingerprints, progressive disclosure, & deltas |
| [REFERENCES.md](REFERENCES.md) | Reference Intelligence: provenance, snapshots, revocation, & lazy plans |
| [OPTIMISER.md](OPTIMISER.md) | Query fusion, pushdown, CSE, & ready-queue bounded scheduling |
| [CONFORMANCE.md](CONFORMANCE.md) | Cross-language conformance suite & Python client |
| [AUDIT.md](AUDIT.md) | Phase 1 engineering audit findings & verified remediations |
| [SECURITY.md](SECURITY.md) & [THREAT_MODEL.md](THREAT_MODEL.md) | Threat model, HMAC/CSPRNG controls, & trust boundaries |
| [QUANTUM_SECURITY.md](QUANTUM_SECURITY.md) & [CRYPTOGRAPHY.md](CRYPTOGRAPHY.md) | UEP Quantum Guard architecture, FIPS 203/204/205 profiles, & handshake |
| [MATHEMATICAL_FOUNDATIONS.md](MATHEMATICAL_FOUNDATIONS.md) | First-principles LWE/MLWE/MSIS, Shor/Grover, HKDF, AEAD, & Merkle math |
| [EXECUTION_AUTHORITY.md](EXECUTION_AUTHORITY.md) | Cryptographic Execution Authority binding SHA-384 AST plan digests |
| [VERIFIABLE_EXECUTION.md](VERIFIABLE_EXECUTION.md) | Signed Execution Receipts & domain-tagged SHA-384 Merkle audit logs |
| [FORMAL_VERIFICATION.md](FORMAL_VERIFICATION.md) & [UEPQuantumGuard.tla](formal/UEPQuantumGuard.tla) | Formal TLA+ model & exhaustive verifier for 10 mandatory safety invariants |
| [QUANTUM_RESEARCH.md](QUANTUM_RESEARCH.md) | Physical quantum track (QKD/QRNG) & isolated experimental privacy research |
| [PRIOR_ART.md](PRIOR_ART.md) | Literature & prior-art comparison isolating established art vs. UEP contributions |
| [SEMANTIC_CORE.md](SEMANTIC_CORE.md) & [CONTEXT_ENGINE.md](CONTEXT_ENGINE.md) | Outcome-driven semantic planning & contract-bound adaptive context |
| [ADAPTIVE_LANGUAGE.md](ADAPTIVE_LANGUAGE.md) & [AI_EVALUATION.md](AI_EVALUATION.md) | Tokeniser efficiency & local open-weight CPU evaluation report (`eval-lab`) |
| [EXECUTION_MEMORY.md](EXECUTION_MEMORY.md) & [EXECUTION_RECOVERY.md](EXECUTION_RECOVERY.md) | Privilege-free parameterised plan caching & deterministic recovery |
| [MATHEMATICAL_OPTIMISATION.md](MATHEMATICAL_OPTIMISATION.md) & [AUTHORITY_PRESERVING_EXECUTION.md](AUTHORITY_PRESERVING_EXECUTION.md) | 5-tuple Pareto query planning & AST monotonicity proof certificates |
| [SECURITY_ASSURANCE.md](SECURITY_ASSURANCE.md) | Phase 3 security gate hardening, PCS rekey, WALs, & unresolved assumptions |
| [PHASE3_COMPLETION_REPORT.md](PHASE3_COMPLETION_REPORT.md) | Consolidated 15-section Phase 3 verification, eval-lab, dependency, & gap report |
| [BENCHMARKS.md](BENCHMARKS.md) & [SECURITY_BENCHMARKS.md](SECURITY_BENCHMARKS.md) | Phase 1/2/3 controlled benchmarks, p50/p95/p99 results, & Quantum Guard costs |
| [DECISIONS.md](DECISIONS.md) | Architectural Decision Records (ADRs) |
| [CONTEXT.md](CONTEXT.md) | Background research and design evolution |
| [ROADMAP.md](ROADMAP.md) & [CHANGELOG.md](CHANGELOG.md) | Phased roadmap and release history |
| [UNIVERSAL_INTENT_COMPILER.md](UNIVERSAL_INTENT_COMPILER.md) & [SEMANTIC_GRAMMAR.md](SEMANTIC_GRAMMAR.md) | Phase 4B Universal Intent Compiler & 14-primitive UEP-ASG 0.4 EBNF |
| [NATIVE_PROVIDER_SDK.md](NATIVE_PROVIDER_SDK.md) & [NATIVE_UEP_APPLICATION.md](NATIVE_UEP_APPLICATION.md) | Phase 4C Rust/Python/TypeScript Provider SDKs & `uep-app` workbench |
| `PROVIDER_*.md` | Phase 4D Postgres, Supabase, Hardened FS, Object Storage, & Google Drive specs |
| [UEP_FABRIC.md](UEP_FABRIC.md), [DATA_LOCALITY.md](DATA_LOCALITY.md), [CONTEXT_SYNCHRONISATION.md](CONTEXT_SYNCHRONISATION.md), [DISTRIBUTED_AUTHORITY.md](DISTRIBUTED_AUTHORITY.md) | Phase 4E distributed Fabric failover, locality pushdown, deltas, & certificates |
| [REAL_WORLD_EVALUATION.md](REAL_WORLD_EVALUATION.md) & [NVIDIA_EVALUATION.md](NVIDIA_EVALUATION.md) | Phase 4 consolidated 10-scenario verification & 720-run NVIDIA NIM evaluation |
| [COGNITIVE_EFFICIENCY.md](COGNITIVE_EFFICIENCY.md), [CONTEXT_ALGEBRA.md](CONTEXT_ALGEBRA.md), [SEMANTIC_LANGUAGE_VNEXT.md](SEMANTIC_LANGUAGE_VNEXT.md) | Phase 5B Cognitive Efficiency, Context Algebra non-interference, & Semantic Language vNext |
| [EXECUTION_PATTERNS.md](EXECUTION_PATTERNS.md), [REASONING_EFFICIENCY.md](REASONING_EFFICIENCY.md), [ECONOMIC_EFFICIENCY.md](ECONOMIC_EFFICIENCY.md) | Phase 5C/5F pattern reuse, reasoning-token analysis, & cost-per-success model |
| [PQ_IDENTITY_SECURITY.md](PQ_IDENTITY_SECURITY.md), [ADVERSARIAL_TESTING.md](ADVERSARIAL_TESTING.md), [LIVE_PROVIDER_VALIDATION.md](LIVE_PROVIDER_VALIDATION.md) | Phase 5A/5D/5E channel-bound PQ auth, adversarial tests, SBOM (`SBOM.json`), & infra boundaries |
| [ENTERPRISE_ARCHITECTURE.md](ENTERPRISE_ARCHITECTURE.md) & [ENTERPRISE_BENCHMARKS.md](ENTERPRISE_BENCHMARKS.md) | Phase 5E/6D tenant quotas, circuit breaker, & `1,699.8 req/s` 60s PQ mTLS throughput |
| [ARCHITECTURE_FREEZE.md](ARCHITECTURE_FREEZE.md) & [PHASE6_AUDIT.md](PHASE6_AUDIT.md) | Phase 6A frozen 9-layer crate boundaries & dependency/security consolidation |
| [SECURITY_AUDIT_PACKAGE.md](SECURITY_AUDIT_PACKAGE.md) | Phase 6C external cryptographic audit bundle (`Inv1`–`Inv21` combined TLC proof) |
| [PERFORMANCE_PROFILING.md](PERFORMANCE_PROFILING.md) & [COMPARATIVE_EVALUATION.md](COMPARATIVE_EVALUATION.md) | Phase 6D 12-stage runtime profiling & Phase 6E 104-task / CPU AI evaluation |
| [DEVELOPER_GUIDE.md](DEVELOPER_GUIDE.md), [SDK_REFERENCE.md](SDK_REFERENCE.md), [CLI_REFERENCE.md](CLI_REFERENCE.md) | Phase 6F developer workflows, `< 50`-line Rust/Python/TS SDK guides, & CLI docs |
| [CONFORMANCE_PROFILES.md](CONFORMANCE_PROFILES.md), [COMPATIBILITY.md](COMPATIBILITY.md), [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md), [RELEASE_CANDIDATE.md](RELEASE_CANDIDATE.md) | Phase 6G/7G conformance profiles, wire/ABI stability, transparent blockers, & `0.7.0-rc3` summary |
| [NATIVE_AI_HOST.md](NATIVE_AI_HOST.md), [INTEGRATION_GUIDE.md](INTEGRATION_GUIDE.md), [END_TO_END_EVALUATION.md](END_TO_END_EVALUATION.md) | Phase 7A/7B Native AI Host (`uep-host`), `< 30`-line 4-language adoption, & live PG+S3+Qwen E2E |
| [ENDURANCE_TESTING.md](ENDURANCE_TESTING.md), [INDEPENDENT_SECURITY_REVIEW.md](INDEPENDENT_SECURITY_REVIEW.md), [FINAL_COMPARATIVE_EVALUATION.md](FINAL_COMPARATIVE_EVALUATION.md) | Phase 7C `10m`/`30m` PQ-mTLS soaks, Phase 7D security triage, & Phase 7E 48-task AI eval |
| [DISTRIBUTION.md](DISTRIBUTION.md), [RELEASE_PROVENANCE.md](RELEASE_PROVENANCE.md), [PRIVATE_BETA_GUIDE.md](PRIVATE_BETA_GUIDE.md) | Phase 7F local private-beta archive, `CHECKSUMS.sha256`, `PROVENANCE.json`, & clean install verify |
| [PROTOCOL_VERSIONING.md](PROTOCOL_VERSIONING.md), [IMPLEMENTER_GUIDE.md](IMPLEMENTER_GUIDE.md), [TECHNICAL_DISCLOSURES.md](TECHNICAL_DISCLOSURES.md) | Phase 7G consolidated spec map, non-Rust `UEP\x02` wire guide, & confidential technical disclosures |
| [PHASE8A_EVALUATION_AUDIT.md](PHASE8A_EVALUATION_AUDIT.md), [ADAPTIVE_INTERFACE.md](ADAPTIVE_INTERFACE.md), [NATIVE_OPERATION_CONTRACTS.md](NATIVE_OPERATION_CONTRACTS.md) | Phase 8A audit & Phase 8B 4-mode `AdaptiveInterface` + dynamic `100k`-scale operation contracts |
| [CONSTRAINED_GENERATION.md](CONSTRAINED_GENERATION.md), [MEMORY_PROFILING.md](MEMORY_PROFILING.md), [PHASE8_EVALUATION.md](PHASE8_EVALUATION.md) | Phase 8C incremental CFG automaton + bounded memory retention & Phase 8F comparative eval |
| [NPM_DISTRIBUTION.md](NPM_DISTRIBUTION.md), [NPM_RELEASE_REPORT.md](NPM_RELEASE_REPORT.md), [PACKAGE_COMPATIBILITY.md](PACKAGE_COMPATIBILITY.md) | Phase 8D/8E/8G `0.8.0-beta.1` live `@ueprotocol/*` npm release (`--tag beta`) & compatibility |

---

## Compatibility & Operational Verification Matrix (`0.8.0-beta.1`)

| Component | Language / Artifact | Verified Offline & Live Check |
|---|---|---|
| Core Runtime, Adaptive Interface & Bounded Memory | Rust (`uep-core`, `uep-host`) | `cargo test --workspace --quiet` & `cargo test -p uep-core --all-features --quiet`; `phase8b_adaptive_tests` (`10`–`100k` contracts) & `phase8c_grammar_and_memory_tests`; `180.76s` soak final RSS `161.14 MiB` |
| Official npm Developer Preview (`@ueprotocol/*@0.8.0-beta.1`) | TypeScript / Node.js `>= 20` (`packages/*`) | Published to `https://registry.npmjs.org/` (`--tag beta`, `MIT OR Apache-2.0`); verified live via `npm view`, `npm install @ueprotocol/*@beta`, `npx @ueprotocol/cli@beta init`, ESM/CJS tests, & `runNpmConformance()` |
| Live Daemons, E2E Workbench & Endurance | Rust (`uep-providers`, `uep-transport`, `uep-app`) | Live **PostgreSQL 16.4** + **RustFS S3 v1.0.7** + **NTFS** + `Qwen2.5-0.5B` (`phase7b_e2e_workbench_tests`); `30m` (`1800.74s`) PQ-mTLS soak (`1,088,778` ok, `0` err) |
| Formal Assurance & Supply Chain | TLA+ (`formal/UEPCombinedReduced.tla`), `SBOM.json` | Official `tlc2.TLC` (`38.48M` states covering `Inv1`–`Inv21`, `0` violations) & `python tools/audit_hygiene.py` (`0` secrets, `0` forbidden deps) |

---

## License

Dual-licensed under `MIT OR Apache-2.0`. See [Cargo.toml](Cargo.toml).
