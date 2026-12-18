<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/brand/uep-logo-dark-tight.png" />
  <source media="(prefers-color-scheme: light)" srcset="assets/brand/uep-logo-light-tight.png" />
  <img src="assets/brand/uep-logo-light-tight.png" alt="UEP — Universal Execution Protocol" width="220" />
</picture>

# UEP — Universal Execution Protocol

**Simple for AI. Intelligent in execution.**

An independent, AI-native communication and deterministic execution protocol designed to reduce the complexity, context, and computational overhead of connecting artificial intelligence to digital systems.

[![npm @ueprotocol/sdk](https://img.shields.io/npm/v/%40ueprotocol%2Fsdk/beta?label=%40ueprotocol%2Fsdk&color=f59e0b)](https://www.npmjs.com/package/@ueprotocol/sdk)
[![Release Status](https://img.shields.io/badge/status-Experimental_Developer_Preview-f59e0b)](NPM_RELEASE_REPORT.md)
[![License](https://img.shields.io/badge/license-MIT_OR_Apache--2.0-0f172a)](Cargo.toml)
[![Rust](https://img.shields.io/badge/Rust-1.80%2B-0f172a?logo=rust)](Cargo.toml)
[![TypeScript](https://img.shields.io/badge/Node.js-%3E%3D20-0f172a?logo=nodedotjs)](packages/sdk/package.json)
[![Python](https://img.shields.io/badge/Python-3.10%2B-0f172a?logo=python)](clients/python/uep_client.py)
[![Protocol](https://img.shields.io/badge/UEP_Protocol-v0.1-10b981)](SPECIFICATION.md)
[![Wire](https://img.shields.io/badge/Wire-UEP%5Cx02_v0.2-10b981)](ENCODING.md)
[![Conformance](https://img.shields.io/badge/Conformance-6_Profiles-10b981)](CONFORMANCE_PROFILES.md)

[Quick Install](#3-quick-installation) · [Architecture](#7-architecture) · [npm Ecosystem](#10-official-npm-ecosystem) · [Security & Math](#12-security-and-mathematical-foundations) · [Benchmarks](#13-performance-and-benchmark-evidence) · [Docs](#16-documentation)

</div>

---

## 2. What is UEP?

**UEP (Universal Execution Protocol)** is an independent, AI-native communication and execution protocol designed to reduce the complexity, context, and computational overhead of connecting artificial intelligence to digital systems.

Instead of pushing schema discovery, multi-step orchestration, join logic, and raw dataset filtering into the language model's context window, UEP moves predictable execution complexity from the AI model into a deterministic runtime—combining adaptive interfaces, typed dataflow execution, persistent opaque context references, distributed multi-process routing, and cryptographically bound execution authority.

> **Technological Independence:** UEP's core protocol, instruction language, planner, security engine, and `UEP\x02` wire specification have **zero dependency** on Anthropic MCP, Cloudflare Code Mode, OpenAI Agents SDK, Google A2A, LangChain/LangGraph, JSON-RPC, or OpenAPI.

---

## 3. Quick Installation

Install the client SDK or scaffold a workspace directly from the [official `ueprotocol` npm organisation](https://www.npmjs.com/org/ueprotocol):

```bash
npm install @ueprotocol/sdk@beta
```

```bash
npx @ueprotocol/cli@beta init my-project
```

To install the complete TypeScript/Node.js ecosystem (`>= 20`, zero third-party npm runtime dependencies):

```bash
npm install @ueprotocol/sdk@beta @ueprotocol/provider@beta @ueprotocol/runtime@beta @ueprotocol/host@beta @ueprotocol/conformance@beta
```

> **Platform & Security Requirements Before Native Execution:**
> - **Runtime Binary (`win32-x64` bundled):** `@ueprotocol/runtime` (and transitive dependents `@ueprotocol/host` and `@ueprotocol/cli`) bundles a SHA-256 verified `win32-x64` binary (`uep-cli.exe`). On Linux or macOS, build `uep-cli` from the Rust workspace (`cargo build --release -p uep-cli`) and set `UEP_RUNTIME_BIN=/path/to/uep-cli`.
> - **Pure Node.js Security Profiles:** `@ueprotocol/sdk` supports `dev_loopback` (loopback-only) and `tls_classical`, and **fails closed (`UEP-E303`)** if `UEP-PQ-Standard` or `UEP-PQ-High` is requested (use `@ueprotocol/runtime` for native Rust hybrid PQ-mTLS + `PqIdentityBind`).

### Minimal Verified Working Example (`0.8.0-beta.1`)

```js
import { defineProvider, verifyTsProviderConformance } from "@ueprotocol/provider";
import { runRuntimeCommand } from "@ueprotocol/runtime";
import { RepresentationSelector } from "@ueprotocol/host";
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
console.log("Runtime exit:", runRuntimeCommand(["run", "my-project/pipeline.uep"]).status);
console.log("Adaptive mode:", RepresentationSelector.select({ relevantCapCount: 1 }));
console.log("Conformance:", await runNpmConformance());
```

---

## 4. Why UEP?

Different AI integration protocols make different architectural trade-offs. UEP is designed specifically around deterministic runtime execution, bounded budgets, and cryptographically bound plan authority rather than general-purpose RPC or general-purpose JavaScript sandboxing:

| Architectural Dimension | Tool-Driven RPC (e.g., MCP) | Code-Execution Sandboxes (e.g., Code Mode) | Direct Native Typed Interfaces | **UEP (Universal Execution Protocol)** |
| :--- | :--- | :--- | :--- | :--- |
| **Primary Unit of Interaction** | Tool/resource calls (typically JSON-RPC; supports pagination, dynamic discovery, & server filtering where implemented) | Model writes imperative JS against discovered API stubs inside an isolated runtime | Direct typed endpoint/function calls | **Adaptive typed intent or declarative dataflow DAG compiled into canonical UEP AST** |
| **Multi-Step & Cross-Source Joins** | Coordinated by client/agent across tool turns | Expressed imperatively in generated JS (`Promise.all`, loops) | Coordinated by caller/host | **Single-request declarative DAG with native `par {}` and cross-provider `join`** |
| **Large Dataset Handling** | Server-side filtering/pagination if tool exposes it | Filtered inside sandbox isolate before returning to model | Caller/server dependent | **CSPRNG `@ref` handles (`AES-256-GCM` at rest) + zero-copy pushdown** |
| **Wire & Payload Encoding** | JSON-RPC text | JSON + JS source text | JSON / REST / gRPC | **Adaptive `UEP\x02` (`UBFv2` columnar/varint/dict/Zlib & `UCTF`)** |
| **Execution & Side-Effect Governance** | Host/server auth & OAuth scopes | Sandbox isolate + host capability bindings & API auth | Endpoint/IAM auth | **Static `read`/`write` AST checks + `SHA-384` plan-bound `ExecutionAuthority` + budgets** |

*See [COMPARATIVE_EVALUATION.md](docs/COMPARATIVE_EVALUATION.md), [PHASE8_EVALUATION.md](docs/PHASE8_EVALUATION.md), and [BENCHMARK_METHODOLOGY.md](docs/BENCHMARK_METHODOLOGY.md) for controlled methodology and cases where simpler direct interfaces or Code Mode tie or outperform specific UEP variants.*

---

## 5. Key Capabilities

- **Adaptive Semantic Execution:** Selects `Direct`, `Semantic`, `Pattern`, or `Graph` mode deterministically based on task complexity, capability count, and cross-provider dependencies without requiring a second router LLM.
- **Native Typed Instruction Language:** Compact `UEP v0.1` dataflow syntax with mandatory `read`/`write` effect prefixes, explicit `budget` bounds, `par {}` concurrency, and structured `try`/`catch` recovery.
- **Deterministic Execution Engine:** Compiles instructions into a validated DAG with filter/limit fusion, predicate pushdown, span-agnostic read CSE, and ready-queue bounded worker scheduling.
- **Dynamic Capability Discovery:** Scoped namespace + keyword indexing tested from `10` to `100,000` capabilities with progressive disclosure, SHA-256 capability digests, and delta updates (`discover_delta`).
- **Persistent Contextual References:** Keeps 10k–1M+ row datasets inside the runtime via tenant-bound CSPRNG `@ref` handles (`AES-256-GCM` encrypted at rest) with TTLs, quotas, and provenance commitments.
- **Privilege-Free Execution Patterns:** Caches validated parameterised execution structures while revalidating live caller scopes, `cap_digest`, policy version, and budgets on every reuse.
- **Multi-Provider Execution:** Joins and compares records across heterogeneous providers (`memdb`, `ds`, PostgreSQL, RustFS S3, sandboxed FS) in a single runtime plan.
- **Mathematical Optimisation:** Pareto `CostVector` ranking gated by `AuthorityProofVerifier`, ensuring rewrites never widen capabilities, effects, scopes, or budgets.
- **Post-Quantum Security Mechanisms:** Hybrid `X25519MLKEM768` TLS 1.3 mTLS (`rustls` + `aws-lc-rs`) and `ML-DSA-65` channel-bound `PqIdentityBind` over RFC 5705 TLS exporters.
- **Cryptographically Bound Execution Authority:** `ExecutionAuthority` binds client/tenant identity, canonical `SHA-384` AST `plan_digest`, scopes, budgets, and single-use write nonces (`UEPRPL01` WAL).
- **Native Distributed Communication:** Independent `RegistryServer`, `ProviderServer`, `RuntimeServer`, `RemoteProviderProxy`, and `UepNativeHost` over framed `UEP\x02` TCP with credit backpressure and failover.
- **Cross-Language Interoperability:** Rust core + SDK, TypeScript/Node.js `@ueprotocol/*` npm packages, pure Python stdlib client/provider SDK, and raw `UEP\x02` wire vectors.

---

## 6. How UEP Works

Every request follows a deterministic pipeline from natural-language intent to verified compact output:

```mermaid
flowchart LR
    AI["AI Model"] -->|"Compact Intent / Contract"| AIface["Adaptive Interface"]
    AIface -->|"Normalized Plan"| Comp["Semantic & AST Compiler"]
    Comp -->|"SHA-384 plan_digest"| Auth["Authority & Budget Validation"]
    Auth -->|"Signed ExecutionAuthority"| RT["Deterministic DAG Runtime"]
    RT -->|"Scoped Pushdown"| Prov["Native Providers (PG / S3 / FS / App)"]
    Prov -->|"UBFv2 Stream"| RT
    RT -->|"Compact Aggregate or @ref"| AI
```

---

## 7. Architecture

### Distributed Architecture

```mermaid
flowchart TB
    Host["UEP Native AI Host (uep-host / @ueprotocol/host)"] --> Client["UEP Client (@ueprotocol/sdk / Rust / Python)"]
    Client <-->|"UEP\x02 over Hybrid PQ-mTLS"| Runtime["UEP Runtime & Fabric (uep-core / uep-transport)"]
    Runtime <-->|"RegistrySync (Signed Specs)"| Registry["UEP Registry"]
    Runtime <-->|"ProviderInvoke + ExecutionAuthority"| P1["PostgreSQL / Dataset Provider"]
    Runtime <-->|"ProviderInvoke + ExecutionAuthority"| P2["RustFS S3 / Sandboxed FS / App Provider"]
    Registry <-->|"Register & Health"| P1
    Registry <-->|"Register & Health"| P2
```

### Context Management

UEP keeps bulk payloads inside the runtime and returns compact aggregates, projections, or opaque `@ref` handles to the model:

<div align="center">
  <img src="assets/diagrams/uep-context-offload.svg" alt="UEP Persistent Context Offload Architecture" width="820" />
</div>

### Repository Structure

```text
UEP/
├── crates/
│   ├── uep-core/        # Lexer, parser, AST/cost optimiser, DAG runtime, UBFv2/UCTF, Quantum Guard
│   ├── uep-providers/   # Native memdb, sandboxed fs, ds, math, PostgreSQL, S3/object storage providers
│   ├── uep-transport/   # Framed TCP, Hybrid PQ-mTLS, Registry/Provider/Runtime/Client servers
│   ├── uep-sdk/         # Native Rust provider & client SDK
│   ├── uep-host/        # UepNativeHost, AdaptiveHost, incremental PDA grammar, inference adapters
│   ├── uep-cli/         # uep-cli binary (demo, net-demo, eval, eval-adaptive, contracts, benchmarks)
│   └── uep-app/         # Reference IpWorkbenchApp multi-provider application
├── packages/            # Official @ueprotocol/* npm workspace (sdk, provider, runtime, host, cli, conformance)
├── clients/             # Independent Python & TypeScript wire clients + conformance runners
├── sdk/                 # Cross-language Python & TypeScript provider SDKs
├── formal/              # Official TLA+ specifications (UEPQuantumGuard.tla, UEPCombinedReduced.tla)
├── conformance/         # Language-agnostic wire & script conformance vectors (vectors.json)
├── eval-lab/            # Isolated AI tokeniser, local CPU, & NVIDIA NIM comparative eval harness
├── examples/            # UEP v0.1 example scripts and 4-language adoption samples
├── assets/
│   ├── brand/           # Official UEP logos and amber/gold hero banner
│   └── diagrams/        # Technical SVG architecture & security illustrations
└── docs/                # Specifications, security audits, formal proofs, & benchmark reports
```

---

## 8. UEP Language

A compact, typed capability-dataflow script expresses parallel retrieval, cross-provider joins, persistent references, server-side aggregation, and strict resource budgets in one request:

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

See [GRAMMAR.md](docs/GRAMMAR.md) for the formal EBNF grammar and [SPECIFICATION.md](docs/SPECIFICATION.md) for protocol semantics.

---

## 9. Adaptive Interface

`RepresentationSelector` routes each request deterministically to the simplest sufficient representation, compiling all four modes into the same canonical UEP execution graph:

```mermaid
flowchart TD
    Req["Authorised Request + Context Signals"] --> CheckJoin{"Cross-provider join<br/>or DAG dependency?"}
    CheckJoin -->|"Yes"| Graph["Graph Mode<br/>(Typed join / multi-step DAG)"]
    CheckJoin -->|"No"| CheckPat{"Clean validated<br/>ExecutionPattern match?"}
    CheckPat -->|"Yes"| Pattern["Pattern Mode<br/>(Parameterised template + live scope check)"]
    CheckPat -->|"No"| CheckSimple{"Single read-only op<br/>& scoped contract?"}
    CheckSimple -->|"Yes"| Direct["Direct Mode<br/>(Minimal typed contract call)"]
    CheckSimple -->|"No"| Semantic["Semantic Mode<br/>(UEP Semantic IR / vNext)"]
```

---

## 10. Official npm Ecosystem

Published under the [`ueprotocol`](https://www.npmjs.com/org/ueprotocol) npm organisation (`0.8.0-beta.1`, `--tag beta`, `MIT OR Apache-2.0`):

| Package | Version | Purpose | Install Command | Platform Compatibility | Link |
| --- | --- | --- | --- | --- | --- |
| `@ueprotocol/sdk` | `0.8.0-beta.1` | Node.js ESM/CJS client & `UEP\x02` wire codec | `npm install @ueprotocol/sdk@beta` | Any Node `>= 20` (`dev_loopback` / `tls_classical`; fails closed `UEP-E303` on PQ profiles) | [npm](https://www.npmjs.com/package/@ueprotocol/sdk) |
| `@ueprotocol/provider` | `0.8.0-beta.1` | Native TypeScript provider SDK & conformance test | `npm install @ueprotocol/provider@beta` | Any Node `>= 20` | [npm](https://www.npmjs.com/package/@ueprotocol/provider) |
| `@ueprotocol/runtime` | `0.8.0-beta.1` | SHA-256 verified runtime bridge (`uep-cli`) | `npm install @ueprotocol/runtime@beta` | `win32-x64` bundled; Linux/macOS via `UEP_RUNTIME_BIN` | [npm](https://www.npmjs.com/package/@ueprotocol/runtime) |
| `@ueprotocol/host` | `0.8.0-beta.1` | `AdaptiveHost`, `RepresentationSelector`, PDA grammar | `npm install @ueprotocol/host@beta` | `win32-x64` bundled; others via `UEP_RUNTIME_BIN` | [npm](https://www.npmjs.com/package/@ueprotocol/host) |
| `@ueprotocol/cli` | `0.8.0-beta.1` | `uep init`, `execute`, `discover`, `conformance` | `npx @ueprotocol/cli@beta init my-project` | `win32-x64` bundled; others via `UEP_RUNTIME_BIN` | [npm](https://www.npmjs.com/package/@ueprotocol/cli) |
| `@ueprotocol/conformance` | `0.8.0-beta.1` | Cross-package wire, provider & host suite | `npm install @ueprotocol/conformance@beta` | Any Node `>= 20` | [npm](https://www.npmjs.com/package/@ueprotocol/conformance) |

---

## 11. Developer Examples

### Build a Native Provider (TypeScript)

```ts
import { defineProvider, UepTable, verifyTsProviderConformance } from "@ueprotocol/provider";

const fxProvider = defineProvider({
  namespace: "fx",
  capabilities: [{
    id: "fx.rate",
    effect: "read",
    requiredScope: "fx:read",
    params: [{ name: "pair", ty: "Text", required: true }],
    returnType: "Table",
    summary: "FX spot lookup",
    handler: (_ctx, args) => new UepTable(["pair", "rate"], [[String(args.pair), 1.09]]),
  }],
});

await verifyTsProviderConformance(fxProvider);
```

### Connect an Adaptive Host & Select Mode

```ts
import { RepresentationSelector } from "@ueprotocol/host";

const direct = RepresentationSelector.select({ relevantCapCount: 1 });
const graph = RepresentationSelector.select({
  relevantCapCount: 4,
  providerCount: 2,
  needsCrossProviderJoin: true,
});
console.log(direct, graph);
```

### Run Local Rust Runtime & Conformance

```bash
cargo test --workspace
cargo run -p uep-cli -- demo
cargo run -p uep-cli -- net-demo
cargo run -p uep-cli -- run examples/cross_source_demo.uep
```

---

## 12. Security and Mathematical Foundations

UEP Quantum Guard enforces five independent runtime and provider verification gates:

<div align="center">
  <img src="assets/diagrams/uep-security-layers.svg" alt="UEP Quantum Guard Five Security Gates" width="820" />
</div>

- **Hybrid Post-Quantum Key Establishment:** `X25519MLKEM768` over TLS 1.3 mTLS (`rustls` + `aws-lc-rs`) with `rekey_pcs` forward/post-compromise refresh and strict downgrade rejection.
- **Channel-Bound Application Identity:** `PqIdentityBind` signs the RFC 5705 TLS exporter (`EXPORTER-UEP-IDENTITY-BIND-v1`) using `ML-DSA-65` (FIPS 204), binding application identity to the active TLS session.
- **Plan-Bound Execution Authority:** `ExecutionAuthority` signs the canonical `SHA-384` parsed AST `plan_digest`, scopes, budgets, and single-use persistent write replay nonces (`UEPRPL01` WAL), validated independently by both runtime and providers.
- **Encrypted Persistent References & Verifiable Receipts:** `UEPVLT01` encrypts stored references with `AES-256-GCM` + per-tenant `HKDF-SHA384` subkeys and `SHA-384` provenance commitments; `MerkleAuditLog` emits domain-tagged (`0x00`/`0x01`) `SHA-384` trees and RFC 6962 consistency proofs.
- **Authority-Preserving Optimisation & Formal Verification:** `AuthorityProofVerifier` guarantees optimised AST rewrites are authority-monotone ($\text{caps}' \subseteq \text{caps}, \text{eff}' \le \text{eff}, \text{budget}' \le \text{budget}$). Official TLA+ `tlc2.TLC` verified `38,480,000+` states on [`formal/UEPCombinedReduced.tla`](formal/UEPCombinedReduced.tla) (`Inv1`–`Inv21`, `0` violations) and `76,874,753` states on [`formal/UEPQuantumGuard.tla`](formal/UEPQuantumGuard.tla) (`Inv1`–`Inv11`, `0` violations).

### Explicit Security Limitations
1. **Classical TLS Certificate Authentication:** Transport X.509 certificates remain classical (`ECDSA P-256`) pending upstream `rustls-webpki` ML-DSA X.509 OID standardisation; post-quantum identity is enforced at the application layer via `PqIdentityBind`.
2. **Pure Node.js SDK Scope:** `@ueprotocol/sdk` does not yet implement native `ML-DSA-65` exporter-bound `PqIdentityBind` and fails closed (`UEP-E303`) if `UEP-PQ-Standard`/`UEP-PQ-High` is requested.
3. **Bounded Formal Verification:** TLA+ `tlc2.TLC` proofs cover bounded finite state spaces, not unbounded symbolic Dolev-Yao proofs (`ProVerif`/`Tamarin` remains a pre-GA prerequisite).
4. **No External Audit Yet:** UEP has not yet undergone an independent third-party human cryptographic security audit and must **not** be described as quantum-proof, unbreakable, or externally certified.
5. **Experimental Privacy Research:** QKD/QRNG/privacy modules in [QUANTUM_RESEARCH.md](docs/QUANTUM_RESEARCH.md) are isolated research tracks and disabled for production use.

---

## 13. Performance and Benchmark Evidence

All measurements below are from controlled local runs in this repository, explicitly separated by workload type and release phase:

| Workload / Metric | Scope & Provenance | Measured Result | Source |
| --- | --- | --- | --- |
| **Hybrid PQ mTLS Pooled Fabric** | Phase 4 microbenchmark (`--release`, `500` req, `5` pooled sockets, `X25519MLKEM768`) | `14.62 ms` (`34,205 req/s`, `p50 = 0.09 ms`) vs `5.51 ms` cold handshake | [BENCHMARKS.md](docs/BENCHMARKS.md) |
| **Sustained PQ-mTLS + `PqIdentityBind` Soak** | Phase 7C 16-client endurance with restarts/faults (`30m` / `1800.74s`) | `1,088,778` ops, `0` errors, `604.6 req/s`; Phase 8C bounded `180.76s` RSS `161.14 MiB` | [ENDURANCE_TESTING.md](docs/ENDURANCE_TESTING.md), [MEMORY_PROFILING.md](docs/MEMORY_PROFILING.md) |
| **Adaptive Capability Discovery** | Phase 2 (`N=100,000` caps) & Phase 8B `NativeContractGenerator` (`100`–`100k` caps) | Warm `p50 = 8.20 ms` (`490 B` payload); contract gen `0.232 ms` (`100`) to `92.253 ms` (`100k`) | [DISCOVERY.md](docs/DISCOVERY.md), [NATIVE_OPERATION_CONTRACTS.md](docs/NATIVE_OPERATION_CONTRACTS.md) |
| **Adaptive Wire Encoding (`UBFv2`)** | Phase 2 5,000-row sparse/dict table (wire bytes, not LLM tokens) | `JSON: 322,222 B` · `CBOR: 219,720 B` · `UBFv2: 18,974 B` · `UBFv2+Zlib: 9,225 B` | [ENCODING.md](docs/ENCODING.md) |
| **Persistent `@ref` (`1M` rows)** | Phase 2 in-memory reference store + selective `filter + limit(50)` | Stored in `44.75 ms` (`105.14 MiB`); filtered query in `0.20 ms` (`240 B` wire) | [REFERENCES.md](docs/REFERENCES.md) |
| **Formal Verification (`tlc2.TLC`)** | Official TLA+ model checker (`UEPCombinedReduced.tla` / `UEPQuantumGuard.tla`) | `38.48M` states (`Inv1`–`Inv21`, `0` violations) / `76.87M` states (`Inv1`–`Inv11`, `0` violations) | [FORMAL_VERIFICATION.md](docs/FORMAL_VERIFICATION.md) |
| **Historical Phase 4 NVIDIA Eval** | `720` runs across `5` NIM models × `8` protocols × `18` tasks (pre-Phase 8) | `729,140` tokens (`373,461` reasoning); `Semantic IR` `88.9%` on `laguna-xs-2.1` | [NVIDIA_EVALUATION.md](docs/NVIDIA_EVALUATION.md) |
| **Phase 8F Live CPU Eval (`n=10`)** | `Qwen2.5-0.5B` & `SmolLM2-135M` vs strict `direct_native`, multi-turn `mcp`, & real `node -e` `codemode_node` | `10/10` GT; Qwen: `uep_vnext` `70.0%` (`279.5` tok) vs `60.0%` competitors; SmolLM2: `uep_pattern` `50.0%` vs `0.0%` `codemode_node`; scoped+CFG ablation `-71.2%` tokens | [PHASE8_EVALUATION.md](docs/PHASE8_EVALUATION.md) |

### Phase 9A NVIDIA NIM Evaluation (`0.8.0-beta.1` Published Baseline)

- **Stage A Pilot (Completed):** `60` series (`89` requests, `55,766` tokens, `max_tokens=4096`) across `3` NIM models (`uep_adaptive` `14/15 = 93.3%`, `6,521` tokens vs `codemode_node` `12/15 = 80.0%`, `13,869` tokens and `mcp_trad`/`mcp_opt` `7/15 = 46.7%`).
- **Stage B Confirmatory (Completed — `2,500` Series across `5` Models × `5` Strategies × `100` Frozen Held-Out Tasks, `max_tokens=4096`, `timeout=90s`):**
  - **`uep_adaptive` (`0.8.0-beta.1`):** **`77.8%` exact (`389/500`, 95% CI `[74.0%, 81.2%]`; `84.7%` infra-adjusted)**, **`66.4%` 1st-attempt**, **`1.26` mean interactions**, **`1,180.2` tok/success**, **`553.4` reasoning tok/success** (paired McNemar `p < 1e-23` vs all 4 baselines).
  - **Baselines (`n=500` each):** `direct_native` `54.4%` (`59.3%` adj, `1,625.3` t/ok), `mcp_opt` `53.8%` (`58.7%` adj, `1,513.1` t/ok), `mcp_trad` `53.6%` (`58.5%` adj, `1,595.8` t/ok), `codemode_node` local Node.js simulation `38.4%` (`41.8%` adj, `3,219.6` t/ok).
  - **Where UEP Wins vs Loses:** UEP leads in `persistent_ref` (`92%` vs `2–20%`), `failure_recovery` (`92%` vs `0%`), and `complex_aggregation` (`78%` vs `26–36%`), and enables compact `poolside/laguna-xs-2.1` (`85%`, `582.3` t/ok) to beat 550B `direct_native` (`59%`); `codemode_node` wins `multi_provider_join` (`66%` vs `18%`, where `0.8.0-beta.1` `eval-adaptive` lacks range predicates in `join_agg`) and `conditional_execution` (`64%` vs `44%`). See [PHASE9A_NVIDIA_EVALUATION.md](docs/PHASE9A_NVIDIA_EVALUATION.md), [REASONING_EFFICIENCY_REPORT.md](docs/REASONING_EFFICIENCY_REPORT.md), and [ECONOMIC_BENCHMARKS.md](docs/ECONOMIC_BENCHMARKS.md).

---

## 14. Supported Integrations

| Integration | Status | Notes |
| --- | --- | --- |
| **PostgreSQL (`16.4`)** | Live-verified | TLS connectivity, parameterised queries, RLS, `1M`-row pushdown, & `IpWorkbenchApp` |
| **RustFS S3 (`v1.0.7`)** | Live-verified | Scoped object discovery, streaming read/write, range requests, & SHA-384 integrity |
| **Sandboxed Filesystem** | Live-verified | Component-wise path canonicalization blocking traversal (`UEP-E501`) & TOCTOU guards |
| **`DatasetProvider` & `MathProvider`** | Live-verified | In-memory `events_10k` / `invoices_2026` datasets & deterministic vector/scalar ops |
| **Supabase & Google Drive** | Scoped / Conditional | Local multi-container Supabase requires Docker/WSL2; Drive requires OAuth test credentials ([LIVE_PROVIDER_VALIDATION.md](docs/LIVE_PROVIDER_VALIDATION.md)) |

---

## 15. Compatibility and Conformance

UEP defines six composable conformance profiles (`Core`, `Wire`, `Transport`, `Security`, `Context`, `Semantic`) validated across Rust, Python, TypeScript, and `conformance/vectors.json`:

```bash
cargo run -p uep-cli -- conformance
python clients/python/test_conformance.py
node -e "import('@ueprotocol/conformance').then(async m => console.log(await m.runNpmConformance()))"
```

See [CONFORMANCE_PROFILES.md](docs/CONFORMANCE_PROFILES.md) and [PACKAGE_COMPATIBILITY.md](docs/PACKAGE_COMPATIBILITY.md) for frozen `0.x` wire/ABI rules.

---

## 16. Documentation

### Getting Started
- [GETTING_STARTED.md](docs/GETTING_STARTED.md) · [DEVELOPER_GUIDE.md](docs/DEVELOPER_GUIDE.md) · [SDK_REFERENCE.md](docs/SDK_REFERENCE.md) · [CLI_REFERENCE.md](docs/CLI_REFERENCE.md) · [INTEGRATION_GUIDE.md](docs/INTEGRATION_GUIDE.md) · [BRAND.md](docs/BRAND.md)

### Protocol Specification
- [SPECIFICATION.md](docs/SPECIFICATION.md) · [GRAMMAR.md](docs/GRAMMAR.md) · [ENCODING.md](docs/ENCODING.md) · [TRANSPORT.md](docs/TRANSPORT.md) · [DISCOVERY.md](docs/DISCOVERY.md) · [PROTOCOL_VERSIONING.md](docs/PROTOCOL_VERSIONING.md) · [IMPLEMENTER_GUIDE.md](docs/IMPLEMENTER_GUIDE.md)

### Architecture
- [ARCHITECTURE.md](docs/ARCHITECTURE.md) · [ARCHITECTURE_FREEZE.md](docs/ARCHITECTURE_FREEZE.md) · [ADAPTIVE_INTERFACE.md](docs/ADAPTIVE_INTERFACE.md) · [NATIVE_OPERATION_CONTRACTS.md](docs/NATIVE_OPERATION_CONTRACTS.md) · [SEMANTIC_CORE.md](docs/SEMANTIC_CORE.md) · [CONTEXT_ALGEBRA.md](docs/CONTEXT_ALGEBRA.md) · [REFERENCES.md](docs/REFERENCES.md) · [UEP_FABRIC.md](docs/UEP_FABRIC.md)

### Security
- [SECURITY.md](SECURITY.md) · [THREAT_MODEL.md](docs/THREAT_MODEL.md) · [QUANTUM_SECURITY.md](docs/QUANTUM_SECURITY.md) · [CRYPTOGRAPHY.md](docs/CRYPTOGRAPHY.md) · [MATHEMATICAL_FOUNDATIONS.md](docs/MATHEMATICAL_FOUNDATIONS.md) · [EXECUTION_AUTHORITY.md](docs/EXECUTION_AUTHORITY.md) · [VERIFIABLE_EXECUTION.md](docs/VERIFIABLE_EXECUTION.md) · [FORMAL_VERIFICATION.md](docs/FORMAL_VERIFICATION.md) · [SECURITY_AUDIT_PACKAGE.md](docs/SECURITY_AUDIT_PACKAGE.md)

### Integrations
- [LIVE_PROVIDER_VALIDATION.md](docs/LIVE_PROVIDER_VALIDATION.md) · [NATIVE_UEP_APPLICATION.md](docs/NATIVE_UEP_APPLICATION.md) · [NATIVE_PROVIDER_SDK.md](docs/NATIVE_PROVIDER_SDK.md) · [PROVIDER_POSTGRESQL.md](docs/PROVIDER_POSTGRESQL.md) · [PROVIDER_OBJECT_STORAGE.md](docs/PROVIDER_OBJECT_STORAGE.md) · [PROVIDER_FILESYSTEM.md](docs/PROVIDER_FILESYSTEM.md) · [PROVIDER_SUPABASE.md](docs/PROVIDER_SUPABASE.md) · [PROVIDER_GOOGLE_DRIVE.md](docs/PROVIDER_GOOGLE_DRIVE.md)

### Research and Performance
- [PHASE9A_NVIDIA_EVALUATION.md](docs/PHASE9A_NVIDIA_EVALUATION.md) · [REASONING_EFFICIENCY_REPORT.md](docs/REASONING_EFFICIENCY_REPORT.md) · [ECONOMIC_BENCHMARKS.md](docs/ECONOMIC_BENCHMARKS.md) · [BENCHMARK_METHODOLOGY.md](docs/BENCHMARK_METHODOLOGY.md) · [MODEL_COMPATIBILITY.md](docs/MODEL_COMPATIBILITY.md) · [BENCHMARKS.md](docs/BENCHMARKS.md) · [SECURITY_BENCHMARKS.md](docs/SECURITY_BENCHMARKS.md) · [NVIDIA_EVALUATION.md](docs/NVIDIA_EVALUATION.md) · [PHASE8_EVALUATION.md](docs/PHASE8_EVALUATION.md) · [COGNITIVE_EFFICIENCY.md](docs/COGNITIVE_EFFICIENCY.md) · [MATHEMATICAL_OPTIMISATION.md](docs/MATHEMATICAL_OPTIMISATION.md) · [ECONOMIC_EFFICIENCY.md](docs/ECONOMIC_EFFICIENCY.md)

### Development
- [CONFORMANCE_PROFILES.md](docs/CONFORMANCE_PROFILES.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [ROADMAP.md](docs/ROADMAP.md) · [CHANGELOG.md](CHANGELOG.md) · [NPM_RELEASE_REPORT.md](docs/NPM_RELEASE_REPORT.md)

<details>
<summary>Extended Technical & Audit Document Index</summary>

- [AUDIT.md](docs/AUDIT.md) · [PHASE6_AUDIT.md](docs/PHASE6_AUDIT.md) · [PHASE8A_EVALUATION_AUDIT.md](docs/PHASE8A_EVALUATION_AUDIT.md) · [INDEPENDENT_SECURITY_REVIEW.md](docs/INDEPENDENT_SECURITY_REVIEW.md)
- [PQ_IDENTITY_SECURITY.md](docs/PQ_IDENTITY_SECURITY.md) · [SECURITY_ASSURANCE.md](docs/SECURITY_ASSURANCE.md) · [ADVERSARIAL_TESTING.md](docs/ADVERSARIAL_TESTING.md) · [AUTHORITY_PRESERVING_EXECUTION.md](docs/AUTHORITY_PRESERVING_EXECUTION.md)
- [OPTIMISER.md](docs/OPTIMISER.md) · [CONTEXT_ENGINE.md](docs/CONTEXT_ENGINE.md) · [EXECUTION_MEMORY.md](docs/EXECUTION_MEMORY.md) · [EXECUTION_PATTERNS.md](docs/EXECUTION_PATTERNS.md) · [EXECUTION_RECOVERY.md](docs/EXECUTION_RECOVERY.md)
- [UNIVERSAL_INTENT_COMPILER.md](docs/UNIVERSAL_INTENT_COMPILER.md) · [SEMANTIC_GRAMMAR.md](docs/SEMANTIC_GRAMMAR.md) · [SEMANTIC_LANGUAGE_VNEXT.md](docs/SEMANTIC_LANGUAGE_VNEXT.md) · [CONSTRAINED_GENERATION.md](docs/CONSTRAINED_GENERATION.md)
- [NATIVE_AI_HOST.md](docs/NATIVE_AI_HOST.md) · [ENDURANCE_TESTING.md](docs/ENDURANCE_TESTING.md) · [MEMORY_PROFILING.md](docs/MEMORY_PROFILING.md) · [PERFORMANCE_PROFILING.md](docs/PERFORMANCE_PROFILING.md)
- [END_TO_END_EVALUATION.md](docs/END_TO_END_EVALUATION.md) · [FINAL_COMPARATIVE_EVALUATION.md](docs/FINAL_COMPARATIVE_EVALUATION.md) · [REAL_WORLD_EVALUATION.md](docs/REAL_WORLD_EVALUATION.md) · [PRIOR_ART.md](docs/PRIOR_ART.md) · [DECISIONS.md](docs/DECISIONS.md)

</details>

---

## 17. Development Roadmap

Phases 1–8 (protocol core, `UEP\x02` wire codec, Quantum Guard, Semantic/Adaptive Interface, live PostgreSQL/RustFS S3 E2E, `30m` endurance soaks, and `0.8.0-beta.1` official npm publication) are complete. Phase 9A (published-baseline NVIDIA NIM multi-model evaluation) is in progress, followed by pre-GA cryptographic review, symbolic `ProVerif`/`Tamarin` verification, and multi-OS binary builds. See [ROADMAP.md](docs/ROADMAP.md).

---

## 18. Known Limitations

`0.8.0-beta.1` is an **Experimental Developer Preview**. Bundled runtime binaries target `win32-x64` (`UEP_RUNTIME_BIN` required elsewhere), pure Node.js `@ueprotocol/sdk` does not implement native `PqIdentityBind` (failing closed with `UEP-E303`), and independent third-party cryptographic review and symbolic `ProVerif`/`Tamarin` proofs remain open. See [KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md) for the complete transparency matrix.

---

## 19. Security Disclosure

Please report suspected vulnerabilities responsibly following [SECURITY.md](SECURITY.md). Do not open public issues with exploit payloads, credentials, or private keys. Note that parts of the broader development repository remain private/unreleased beyond the published `@ueprotocol/*` npm packages.

---

## 20. Licence

Dual-licensed under **`MIT OR Apache-2.0`**. See [Cargo.toml](Cargo.toml) and [BRAND.md](docs/BRAND.md) for licensing and brand asset guidelines.

---

<div align="center">
  <img src="assets/brand/uep-banner-gold.jpg" alt="UEP — Universal Execution Protocol Banner" width="520" />
</div>
