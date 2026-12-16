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

## Phase 2 Addendum: UEP Quantum Guard Security & Mathematical Assurance (Complete)
- [x] Threat modeling & mathematical foundations (`QUANTUM_SECURITY.md`, `CRYPTOGRAPHY.md`, `MATHEMATICAL_FOUNDATIONS.md`, updated `THREAT_MODEL.md` & `DECISIONS.md`)
- [x] Post-quantum agility & `UEP Quantum Handshake` using FIPS 203 ML-KEM-768/1024, FIPS 204 ML-DSA-65/87, FIPS 205 SLH-DSA, X25519/Ed25519 Hybrid, AES-256-GCM, SHA-384/512, SHAKE256, HKDF (`uep-core::quantum`, `uep-transport`)
- [x] Cryptographic Execution Authority binding canonical SHA-384 AST plan digests (`uep-core::authority`, `EXECUTION_AUTHORITY.md`)
- [x] Quantum-resistant encrypted persistent references (`AES-256-GCM` at rest, HKDF subkeys, key rotation, snapshot commitments) (`uep-core::refs`)
- [x] Verifiable execution receipts & domain-tagged SHA-384 `MerkleAuditLog` (`uep-core::receipts`, `VERIFIABLE_EXECUTION.md`)
- [x] TLA+ specification & exhaustive state-space + runtime correspondence verifier checking all 10 safety invariants (`formal/UEPQuantumGuard.tla`, `FORMAL_VERIFICATION.md`, `formal_invariants.rs`)
- [x] Adversarial PQC regression suite (`quantum_adversarial_tests.rs`, `network_tests.rs`)
- [x] PQC security benchmarks (`bench-pqc`, `SECURITY_BENCHMARKS.md`) & separated quantum/privacy research track (`QUANTUM_RESEARCH.md`, `uep-core::experimental_privacy`)

## Phase 3: AI-Native Intelligence, Mathematical Optimisation & Security Assurance (In Verification / Finalising)
- [x] Phase 3 Security Gate: `TransportSecurityMode::RequireStandardPqTls`, `rekey_pcs()`, durable replay WAL (`UEPRPL01`), durable `UEPVLT01` ref persistence, provider-side `ExecutionAuthority` enforcement (`MSG_PROVIDER_INVOKE_AUTH`), RFC 6962 consistency proofs (`SECURITY_ASSURANCE.md`)
- [x] Official TLA+ TLC model checker run over `formal/UEPQuantumGuard.tla` (`Inv1`..`Inv11`, `76,874,753` states generated, `2,653,056` distinct states, depth `15`, zero errors) (`FORMAL_VERIFICATION.md`)
- [x] UEP Semantic Core: deterministic intent IR & `SemanticResolver` with zero router LLM (`SEMANTIC_CORE.md`)
- [x] Adaptive Context Engine: `ResultContract` representations with mandatory-field, provenance, and follow-up preservation (`CONTEXT_ENGINE.md`)
- [x] Privilege-free `ExecutionMemory` parameterised plan caching with live security revalidation (`EXECUTION_MEMORY.md`)
- [x] Mathematical Pareto `CostVector` planner & `AuthorityProofVerifier` (`MATHEMATICAL_OPTIMISATION.md`, `AUTHORITY_PRESERVING_EXECUTION.md`)
- [x] Deterministic `ExecutionRecoveryPlanner` refusing blind uncertain-write retries (`EXECUTION_RECOVERY.md`)
- [x] Third-language client: independent Node.js TypeScript UEP TCP client & conformance suite (`clients/typescript/`)
- [x] Controlled Phase 3 benchmarks (`bench-p3`) comparing equally zlib-compressed formats, early-exit vs full scans, planning overhead, and sustained 500-req TCP (`BENCHMARKS.md`)
- [x] Literature & patent prior-art comparison (`PRIOR_ART.md`)
- [x] Isolated multi-model AI evaluation (`eval-lab/`): `108` tasks (`108/108` ground truth verified), real open-weight BPE tokenizers + live CPU inference (`SmolLM2-135M-Instruct` & `Qwen2.5-0.5B-Instruct`), documented in `ADAPTIVE_LANGUAGE.md` & `AI_EVALUATION.md`

## Phase 4 (Future Ecosystem & External Transport/Connectors)
- External audited hybrid PQ TLS 1.3 (`rustls` + PQ KEM) / QUIC / HTTP/3 bindings over `FrameTransport`
- Symbolic wire protocol proof verification using `ProVerif` / `Tamarin`
- External native data connectors (PostgreSQL/Supabase with RLS, object storage, domain ecosystems) with independent security audit prior to production deployment
