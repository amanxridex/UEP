# UEP — Universal Execution Protocol

**An independent, AI-native communication and deterministic execution protocol designed from first principles.**

UEP replaces tool-driven RPC wrappers (MCP), JSON-RPC/OpenAPI boilerplate, and imperative JS sandboxes (Code Mode) with a compact, capability-typed dataflow language, a deterministic runtime engine, opaque persistent data references, adaptive binary/text wire framing, and multi-process network execution.

> **Zero External AI-Framework Dependencies:** UEP's core protocol, language, planner, security engine, and wire specification have zero dependency on Anthropic MCP, Cloudflare Code Mode, OpenAI Agents SDK, Google A2A, LangChain/LangGraph, JSON-RPC, or OpenAPI.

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

---

## Architecture Overview

UEP cleanly separates its **Semantic Layer**, **Wire Codec Layer (`UEP\x02`)**, and **Transport Layer**, supporting both embedded execution and distributed multi-process deployments over TCP:

```text
+------------------+       UEP Wire v0.2 (TCP)       +-------------------+
|   UEP Client     | <=============================> |    UEP Runtime    |
| (Rust / Python)  |   Handshake, Discover, Execute  |  Compiler, DAG,   |
+------------------+   StreamChunk, Cancel, RefDrop  |  Optimiser, Refs, |
                                                     |  Auth & Budgets   |
                                                     +---------+---------+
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

## Repository Structure

```text
UEP/
├── crates/
│   ├── uep-core/         # Compiler, optimiser, DAG planner, ready-queue runtime, refs, security, UBFv2/UCTF
│   ├── uep-providers/    # Native Phase 1/2 providers: memdb, sandboxed fs, ds (datasets), math
│   ├── uep-transport/    # FrameTransport, TCP transport, RegistryServer, ProviderServer, RuntimeServer, Client
│   └── uep-cli/          # CLI runner, local demo, 5-process net-demo, and reproducible benchmark suites
├── clients/
│   └── python/           # Independent stdlib Python 3 UEP client & live conformance runner
├── conformance/          # Language-agnostic wire vectors and script conformance fixtures (vectors.json)
├── examples/             # Example UEP v0.1 scripts
└── *.md                  # Full architecture, audit, specification, grammar, encoding, & benchmark docs
```

---

## Quick Start

### Prerequisites
- **Rust toolchain** (`rustc` & `cargo` 1.80+ / tested on `1.100.1`)
- **Python 3.10+** (optional, for running the independent Python client & cross-language conformance suite)

### Build & Run Tests

```bash
# Run all 30 Rust tests (core, audit regressions, conformance, fuzz/property, providers, network)
cargo test --workspace

# Run local single-process demonstration
cargo run -p uep-cli -- demo

# Run 5-process distributed network demonstration (Registry + 2 Providers + Runtime + Client)
cargo run -p uep-cli -- net-demo

# Evaluate an example script
cargo run -p uep-cli -- run examples/cross_source_demo.uep
```

### Run Independent Python Conformance Suite

```bash
cargo build -p uep-cli
python clients/python/test_conformance.py
```

### Run Reproducible Local Benchmarks

```bash
# Phase 1 baseline benchmarks
cargo run -p uep-cli --release -- bench

# Phase 2 scale benchmarks (100k discovery, UBFv2 vs CBOR/JSON, 1M refs, TCP p50/p95/p99)
cargo run -p uep-cli --release -- bench-p2
```

---

## Measured Benchmark Highlights (`--release`)

All metrics below are directly measured locally via `uep-cli bench-p2` (detailed methodology, caveats, and unverified LLM-API items are documented in [BENCHMARKS.md](BENCHMARKS.md)):

- **Adaptive Discovery (`N=100,000` capabilities):** Cold cache `147.51 ms`; warm cache `p50 = 8.20 ms` (`p95 = 12.60 ms`, `p99 = 33.19 ms`), returning 10 matched capabilities in `490 B` (cached digest ack: `47 B`).
- **Adaptive Wire Encoding (5,000-row sparse/dictionary table):**
  - `JSON`: `322,222 B` | `CBOR`: `219,720 B` | `UCTF`: `162,261 B` | `UBFv1`: `163,428 B` | **`UBFv2`: `18,974 B`** | **`UBFv2 + Zlib`: `9,225 B`**.
- **Reference Intelligence (`1,000,000` records):** Stored in `44.75 ms` (`105.14 MiB` retained); zero-copy selective `filter + limit(50)` completed in `0.20 ms` (`240 B` wire output).
- **Sustained Cross-Process TCP Throughput:** `200` requests across `8` concurrent client sockets completed in `140.50 ms` (`1,423 req/s`, `0` errors; `p50 = 5.60 ms`, `p95 = 6.83 ms`, `p99 = 7.83 ms`).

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
| [BENCHMARKS.md](BENCHMARKS.md) | Full benchmark methodology, results, & scope caveats |
| [DECISIONS.md](DECISIONS.md) | Architectural Decision Records (ADRs) |
| [CONTEXT.md](CONTEXT.md) | Background research and design evolution |
| [ROADMAP.md](ROADMAP.md) & [CHANGELOG.md](CHANGELOG.md) | Phased roadmap and release history |

---

## License

Dual-licensed under `MIT OR Apache-2.0`. See [Cargo.toml](Cargo.toml).
