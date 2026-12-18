# UEP Independent Security Review & Formal Assurance Assessment (`INDEPENDENT_SECURITY_REVIEW.md`)

**Companion Package:** [SECURITY_AUDIT_PACKAGE.md](file:///c:/Users/User/UEP/SECURITY_AUDIT_PACKAGE.md)  
**Target Version:** `0.7.0-rc3` (`UEP\x02` wire / `0.1` protocol)  
**Mandatory Disclosure:** Internal testing, TLA+ TLC verification, and coding-agent self-reviews do **not** constitute an independent third-party cryptographic or application security audit. **UEP must NOT be classified as production-secure until an independent qualified specialist completes the audit checklist below.**

---

## 1. Security Architecture & Layer Separation

1. **Key Establishment (`uep-transport::tls`):** Standardized RFC 8446 TLS 1.3 via `rustls 0.23` + `rustls-rustcrypto` (`X25519MLKEM768` / `MLKEM1024`), with classical KX groups (`X25519`, `secp256r1`) excluded whenever `require_pq_kx = true`.
2. **Transport X.509 Authentication (`Ed25519` Distinction Retained):**
   - Maintained upstream `rustls-webpki 0.103` / `rcgen 0.13` do **not** support native FIPS 204 ML-DSA X.509 OIDs during the TLS CertificateVerify handshake (`transport_auth_pq_resistant = false`).
   - UEP retains this honest separation rather than inventing proprietary TLS extensions.
3. **Mandatory Application-Layer ML-DSA Identity Gate (`PqIdentityBind 0x23` / `0x24`):**
   - When `RuntimeServer::with_pq_app_identity_gate` is enabled, **all** application operations (`Handshake`, `Discover`, `Execute`, `Status`, `Cancel`, `RefInspect`, `RefDrop`, `ControlHealth`) fail closed until mutual `ML-DSA-65` proofs bound to live RFC 8446 TLS 1.3 `export_keying_material("uep-pq-id")` and pinned leaf fingerprints verify.
4. **Plan-Bound Cryptographic Execution Authority (`ExecutionAuthority`) + Human Approval:**
   - Binds SHA-384 `plan_digest`, providers, capabilities, R/W effects, data/ref scopes, budgets, `requires_approval`, write replay nonces, TTL, and `policy_version`, validated at **both** runtime (`execute_with_quantum_guard`) and remote providers (`ProviderSecurityConfig`).

---

## 2. Formal Assurance Analysis (`UEPCombinedReduced.tla` & `UEPCompositionalLiveness.tla`)

### 2.1 State-Space Reduction & Abstraction Mapping
| Formal Concept (`UEPCombinedReduced.tla`) | Rust Implementation Correspondence | Bound / Reduction Assumption |
|---|---|---|
| `authorities` (`Cardinality <= 2`) | `ExecutionAuthority` issued & restricted delegation (`uep-core::authority`) | Bounded to 1 root + 1 restricted child simultaneously; assumes multi-delegation reduces pointwise |
| `refs` (`Cardinality <= 1`) + `revokedRefs` | `ReferenceManager` + `UEPVLT01` AES-256-GCM vault (`uep-core::refs`) | Single representative ref with owner/tenant checks; assumes cross-ref interference is independent |
| `pqBoundPeers` (`Inv21`) | `RuntimeServer` `PqAppIdentityPolicy` + RFC 8446 exporter (`uep-transport`) | Models successful exporter-bound `ML-DSA-65` completion prior to `execLog`/`providerExecLog` append |
| `walSnapshot` (`Inv14`) | `PersistentReplayLog` (`UEPRPL01`) + durable revocation registries | Models atomic persistence of write nonces, revoked certs, principals, and refs across crash |
| `cachedPatterns` (`Inv16`) | `PatternIntelligenceStore` (`uep-core::exec_memory`) | Explicitly enforces `hasPrivilege = FALSE` and live tenant/cap check on every instantiation |
| `ctxViews` (`Inv17`) | `ContextAlgebra` + `ResultContract` (`uep-core::context_algebra`) | Prevents cross-tenant view derivation without originating ref tenant match |

### 2.2 Verification Results vs. Explicit Gaps
- **Official `tlc2.TLC` Safety Proof (`UEPCombinedReduced`):** Exhaustively explored **`38,480,681` generated states (`2,476,800` distinct)** at depth `22`, `0` left on queue, **`0` violations across `Inv1`–`Inv21`** ([tlc_phase6_combined_output.txt](file:///c:/Users/User/UEP/formal/tlc_phase6_combined_output.txt)).
- **Official `tlc2.TLC` Temporal Liveness Proof (`UEPCompositionalLiveness`):** `29` states (`16` distinct, `0` left on queue) verifying `ExecutedRequiresPqBind`, `EventualTermination`, and `RevokedNeverExecutes` under weak fairness `WF_vars` ([tlc_phase6_liveness_output.txt](file:///c:/Users/User/UEP/formal/tlc_phase6_liveness_output.txt)).
- **Symbolic Protocol Gap (`ProVerif` / `Tamarin`):** **NOT RUN** — `proverif` and `tamarin-prover` binaries are absent on the Windows host (`Get-Command` confirmed missing). Cryptographic primitives (`ML-KEM`, `ML-DSA`, TLS exporters) remain abstracted as Dolev-Yao / atomic axioms in TLC; symbolic equational-theory modeling over the concrete wire frames (`0x01..0x24`) remains unverified.
- **Unmodeled Concurrent Interactions:** Multi-client concurrent interleaving with arbitrary unbounded delegation chains (`> 2`), partial TCP frame fragmentation races under simultaneous key rotation, and `uep-providers` SQL/S3 driver protocol edge cases lie outside finite TLA+ state bounds and rely on integration tests + fuzzing.

---

## 3. Prioritised External Specialist Security Audit Checklist

| Priority | Domain | Specific Audit Focus | Key Source Files |
|---|---|---|---|
| **P0** | Channel Binding & Auth | Audit RFC 8446 exporter context `uep-pq-id`, leaf fingerprint pinning, classical downgrade resistance, and `PqIdentityBind` (`0x23`/`0x24`) pre-auth state machine | [tls.rs](file:///c:/Users/User/UEP/crates/uep-transport/src/tls.rs), [lib.rs](file:///c:/Users/User/UEP/crates/uep-transport/src/lib.rs) |
| **P0** | ExecutionAuthority & Replay | Audit SHA-384 AST `canonical_plan_digest`, restricted delegation monotonicity (`AuthorityProofVerifier`), remote provider verification, and `UEPRPL01` WAL crash atomicity | [authority.rs](file:///c:/Users/User/UEP/crates/uep-core/src/authority.rs), [quantum.rs](file:///c:/Users/User/UEP/crates/uep-core/src/quantum.rs) |
| **P0** | Tenant & Reference Isolation | Audit `ReferenceManager` HKDF key derivation, AES-256-GCM nonce monotonicity (`AtomicU64`), vault `UEPVLT01` revocation persistence, and `ContextExpr` secret non-interference | [refs.rs](file:///c:/Users/User/UEP/crates/uep-core/src/refs.rs), [context_algebra.rs](file:///c:/Users/User/UEP/crates/uep-core/src/context_algebra.rs) |
| **P1** | Wire Parser & DoS Bounds | Fuzz-audit `UEP\x02` frame bounds (`16 MiB` frame / `32 MiB` zlib / depth `64`), decompression allocation limits, and `http_wire.rs` parser edge cases | [wire.rs](file:///c:/Users/User/UEP/crates/uep-core/src/wire.rs), [http_wire.rs](file:///c:/Users/User/UEP/crates/uep-providers/src/http_wire.rs) |
| **P1** | FS Sandbox & Provider Escapes | Audit canonical path TOCTOU protections, NTFS junction/symlink handling, PGv3 Extended Query binding, and SigV4 header signing | [fs.rs](file:///c:/Users/User/UEP/crates/uep-providers/src/fs.rs), [postgres.rs](file:///c:/Users/User/UEP/crates/uep-providers/src/postgres.rs) |
| **P1** | Host & Prompt Injection | Audit `UepNativeHost` `ApprovalGate`, AST-only write detection, and data-plane prompt injection isolation | [crates/uep-host/src/lib.rs](file:///c:/Users/User/UEP/crates/uep-host/src/lib.rs) |
| **P2** | Symbolic & Supply Chain | Execute `ProVerif` / `Tamarin` models on concrete wire state transitions and verify `SBOM.json` (`155` crates) + zero-secret hygiene | [tools/audit_hygiene.py](file:///c:/Users/User/UEP/tools/audit_hygiene.py), [SBOM.json](file:///c:/Users/User/UEP/SBOM.json) |
