# Changelog

All notable changes to the Universal Execution Protocol (UEP) project will be documented in this file.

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
