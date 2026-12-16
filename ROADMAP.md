# UEP Development Roadmap

## Phase 1: Protocol Foundation & Reference Implementation (Complete)
- [x] Research synthesis and architectural decision records (`CONTEXT.md`, `DECISIONS.md`)
- [x] Protocol specification v0.1, formal grammar, and security model (`SPECIFICATION.md`, `GRAMMAR.md`, `SECURITY.md`)
- [x] Pure-Rust core runtime (`uep-core`): lexer, parser, AST, type checker, validator, DAG planner, parallel executor, reference manager, permission engine, budget controller, UCTF/UBF codecs
- [x] Native test providers (`uep-providers`): `memdb`, sandboxed `fs`, `ds` (structured datasets), `math`
- [x] CLI demo & reproducible local benchmark harness (`uep-cli`)
- [x] Phase 1 verification & measured local benchmarks (`BENCHMARKS.md`)

## Phase 2: Native Protocol Engineering, Optimisation and Independence (Complete)
- [x] Phase 1 Engineering Audit & critical/high remediation (`AUDIT.md`, `audit_regressions.rs`)
- [x] Native TCP network transport, backpressure, streaming, cancellation, Registry/Provider/Runtime servers, and 5-process live demo (`uep-transport`, `TRANSPORT.md`)
- [x] Adaptive Wire Encoding `UBFv2` (LEB128 varint, ZigZag, columnar tables, string dictionary, null bitmaps, bit-packed bools, optional DEFLATE) (`ENCODING.md`)
- [x] Adaptive Capability Discovery tested at 100–100,000 capabilities with progressive disclosure, aliases, dependencies, and delta updates (`DISCOVERY.md`)
- [x] Reference Intelligence with lazy chained plans, provenance, snapshots, immutable/mutable semantics, revocation, and zero-copy 1M-record scans (`REFERENCES.md`)
- [x] Execution Optimiser (fusion, predicate/limit pushdown, read CSE) & ready-queue bounded worker-pool scheduling (`OPTIMISER.md`)
- [x] Formal conformance suite (`conformance/vectors.json`) & independent Python 3 TCP client (`clients/python/uep_client.py`, `CONFORMANCE.md`)
- [x] Cryptographic HMAC-SHA256 tokens, SHA-256 fingerprints, hash-chained audit logs, rate limiting, and property/fuzz testing (`THREAT_MODEL.md`, `BENCHMARKS.md`)

## Phase 3: Production Evaluation & Ecosystem Connectors
- Multi-model live LLM evaluation harness (OpenAI, Claude, Gemini, local LLMs) comparing task accuracy and real BPE token counts against MCP (`2026-07-28`) and Cloudflare Code Mode
- TLS 1.3 / QUIC / HTTP/3 transport bindings over `FrameTransport`
- Native external connectors (PostgreSQL/Supabase with RLS, object storage, domain ecosystems)
