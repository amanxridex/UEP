# Changelog

All notable changes to the Universal Execution Protocol (UEP) project will be documented in this file.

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
