# UEP External Security Review Package (`SECURITY_AUDIT_PACKAGE.md`)

Prepared for independent assessment by a qualified external cryptography and protocol security specialist (**Phase 6C**). Internal automated tests and coding-agent checks are **not** equivalent to an independent external security audit.

---

## 1. Security Architecture Summary (Quantum Guard + Transport Distinction)

UEP explicitly separates three cryptographic layers so reviewers can inspect exact assurances without conflation:

1. **Post-Quantum Key Establishment (Active Transport Confidentiality):**
   - Standardised RFC 8446 TLS 1.3 via `rustls 0.23` + `rustls-rustcrypto` (`X25519MLKEM768` hybrid and `MLKEM1024` FIPS 203 ML-KEM).
   - Classical-only KX groups (`X25519`, `secp256r1`) are stripped from `uep_pq_tls13_provider()` so negotiation cannot silently downgrade when `require_pq_kx = true`.
2. **Classical TLS X.509 Handshake Authentication (Current Limitation):**
   - Standard WebPKI X.509 certificate chain verification (`Ed25519`, `rcgen`, `rustls-webpki 0.103`) authenticates TLS peers while awaiting IETF/ecosystem standardization and `rustls-webpki` support for pure ML-DSA X.509 certificates.
3. **Post-Quantum Application-Layer Identity & Authority Binding:**
   - **Mandatory PQ Identity Gate (`PqAppIdentityPolicy`, added Phase 6C):** When enabled on `RuntimeServer::with_pq_app_identity_gate`, NO application operation (`Handshake`, `Discover`, `Execute`, `StatusRequest`, `CancelRequest`, `RefInspect`, `RefDrop`, `Control*`) is permitted until bidirectional `WireMessage::PqIdentityBind` / `PqIdentityAck` completes with `ML-DSA-65` / `Hybrid-Ed25519+ML-DSA-65` signatures bound to the live connection's **RFC 8446 TLS 1.3 exporter transcript** (`uep-pq-id`) and leaf certificate SHA-256 fingerprint.
   - **Cryptographic Execution Authority (`ExecutionAuthority`):** Signed capability, tenant, provider, `plan_digest` (SHA-384), read/write effect, approval, budget, TTL, and policy-version grants verified independently by runtime and remote providers (`ProviderSecurityConfig`).

---

## 2. Primary Package Index for External Reviewers

| Artifact Category | Files to Review | Purpose |
|---|---|---|
| **Protocol & Security Specifications** | [SPECIFICATION.md](file:///c:/Users/User/UEP/SPECIFICATION.md), [SECURITY.md](file:///c:/Users/User/UEP/SECURITY.md), [QUANTUM_SECURITY.md](file:///c:/Users/User/UEP/QUANTUM_SECURITY.md), [PQ_IDENTITY_SECURITY.md](file:///c:/Users/User/UEP/PQ_IDENTITY_SECURITY.md), [SECURITY_ASSURANCE.md](file:///c:/Users/User/UEP/SECURITY_ASSURANCE.md), [THREAT_MODEL.md](file:///c:/Users/User/UEP/THREAT_MODEL.md) | Protocol state machines, Quantum Guard profiles, identity binding, threat actors, trust boundaries |
| **Cryptographic Core Implementation** | [crates/uep-core/src/quantum.rs](file:///c:/Users/User/UEP/crates/uep-core/src/quantum.rs), [authority.rs](file:///c:/Users/User/UEP/crates/uep-core/src/authority.rs), [security.rs](file:///c:/Users/User/UEP/crates/uep-core/src/security.rs), [refs.rs](file:///c:/Users/User/UEP/crates/uep-core/src/refs.rs), [receipts.rs](file:///c:/Users/User/UEP/crates/uep-core/src/receipts.rs) | ML-KEM, ML-DSA, SLH-DSA, AES-256-GCM, SHA-384 commitments, CEA tokens, encrypted tenant refs, RFC 6962 Merkle audit logs |
| **Transport & PQ App Identity Gate** | [crates/uep-transport/src/tls.rs](file:///c:/Users/User/UEP/crates/uep-transport/src/tls.rs), [crates/uep-transport/src/lib.rs](file:///c:/Users/User/UEP/crates/uep-transport/src/lib.rs) | `rustls` PQ KEX, X.509 SAN/role/tenant/revocation verification, TLS 1.3 exporter `PqIdentityProof`, pre-auth wire gating |
| **Formal Models & Raw TLC Logs** | [FORMAL_VERIFICATION.md](file:///c:/Users/User/UEP/FORMAL_VERIFICATION.md), [UEPCombinedReduced.tla](file:///c:/Users/User/UEP/formal/UEPCombinedReduced.tla), [UEPCompositionalLiveness.tla](file:///c:/Users/User/UEP/formal/UEPCompositionalLiveness.tla), [tlc_phase6_combined_output.txt](file:///c:/Users/User/UEP/formal/tlc_phase6_combined_output.txt) | Official `tlc2.TLC` proofs (`Inv1`–`Inv21` combined exhaustive `38.48M` states, `0` left on queue; temporal liveness `WF_vars`) |
| **Reproducible Adversarial Suites** | [phase6c_security_assurance_tests.rs](file:///c:/Users/User/UEP/crates/uep-transport/tests/phase6c_security_assurance_tests.rs), [quantum_adversarial_tests.rs](file:///c:/Users/User/UEP/crates/uep-core/tests/quantum_adversarial_tests.rs), [phase5e_adversarial_security_tests.rs](file:///c:/Users/User/UEP/crates/uep-core/tests/phase5e_adversarial_security_tests.rs), [network_tests.rs](file:///c:/Users/User/UEP/crates/uep-transport/tests/network_tests.rs), [formal_invariants.rs](file:///c:/Users/User/UEP/crates/uep-core/tests/formal_invariants.rs) | Pre-auth blocking, exporter replay, key substitution, classical downgrade, revocation/rotation, Merkle truncation, cross-tenant ref, failover hijacking, prompt injection |
| **Dependency & Supply Chain Manifest** | [SBOM.json](file:///c:/Users/User/UEP/SBOM.json), [PHASE6_AUDIT.md](file:///c:/Users/User/UEP/PHASE6_AUDIT.md), [tools/audit_hygiene.py](file:///c:/Users/User/UEP/tools/audit_hygiene.py) | `155` external crates audited; `0` forbidden protocol dependencies; experimental privacy gated behind `experimental-privacy` feature |

---

## 3. Explicit Known Limitations & Unresolved Verification Items

1. **No External Human Security Audit Yet:** UEP has not undergone third-party cryptographic review; do not treat automated verification as certification.
2. **X.509 Certificate Authentication Dependency:** Initial TLS 1.3 CertificateVerify remains `Ed25519` until maintained X.509 PQ PKI (`ML-DSA` certs in `rcgen` / `rustls-webpki`) standardizes; UEP mitigates active impersonation once `PqAppIdentityPolicy` + `ExecutionAuthority` are enabled.
3. **Experimental Custom Handshake Disabled for Production:** `ExperimentalCustomHandshake` remains blocked when `RequireStandardPqTls` is active (`ErrorCode::DowngradeRejected`).
4. **Symbolic Protocol Provers Absent on Host:** `ProVerif` and `Tamarin` models were not executed (`proverif` and `tamarin-prover` binaries absent on host).
5. **Side-Channel Assurance Inherits Upstream Dependencies:** UEP relies on RustCrypto (`ml-kem`, `ml-dsa`, `aes-gcm`, `ed25519-dalek`, `sha2`) for constant-time primitives rather than custom assembly or hardware TEE attestation.
6. **Receipts Attest Integrity, Not External Computation Correctness:** Signed `ExecutionReceipt` + RFC 6962 `MerkleAuditLog` prove tamper-evident history and authorization decisions, not that an untrusted third-party SQL/SaaS backend faithfully computed its answer.

---

## 4. Reproducible Audit Verification Commands

```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
cargo test -p uep-transport --test phase6c_security_assurance_tests --test network_tests -- --nocapture
cargo test -p uep-core --test quantum_adversarial_tests --test phase5e_adversarial_security_tests --test formal_invariants -- --nocapture
python tools/audit_hygiene.py
```
