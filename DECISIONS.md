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
