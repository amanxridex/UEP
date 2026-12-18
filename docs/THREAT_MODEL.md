# UEP Threat Model (`THREAT_MODEL.md`)

> Supplements [SECURITY.md](../SECURITY.md) and [QUANTUM_SECURITY.md](QUANTUM_SECURITY.md) with classical, post-quantum, network, cryptographic, and adversarial guarantees.

---

## 1. Threat Assumptions

1. **Untrusted Instructions:** Scripts may originate from a prompt-injected or compromised LLM; LLM outputs hold zero implicit authority.
2. **Untrusted Network Peers & HNDL Adversaries:** TCP wire frames, client credentials, provider responses, and reference handles may be malformed, oversized, replayed, or recorded today for future quantum decryption (*Harvest Now, Decrypt Later*).
3. **Active Quantum & Classical Forgery Threats:** Future fault-tolerant quantum computers running Shor's algorithm invalidate classical ECDH (`X25519`) and ECDSA/EdDSA (`Ed25519`), while Grover's algorithm halves symmetric/hash preimage margins.
4. **Malicious Providers & Compromised Proxies:** A compromised provider may return oversized responses, attempt authority elevation, inject forged references, or spoof execution outcomes; a compromised proxy may attempt protocol downgrade or replay write requests.
5. **Hostile Path & Resource Inputs:** Arguments may attempt path traversal, symlink/junction escapes, integer overflow, deep recursion, malformed PQ keys/ciphertexts, nonce reuse, or decompression bombs.

---

## 2. Cryptographic & Protocol Controls

| Threat / Attack Class | UEP Quantum Guard Control |
| :--- | :--- |
| **HNDL / Quantum Key Exchange Break** | `UEP Quantum Handshake` with **ML-KEM-768 / ML-KEM-1024** (FIPS 203) or hybrid **X25519 + ML-KEM-768**, plus **HKDF-SHA384/512** transcript binding |
| **Quantum Signature Forgery** | Mutual peer auth, `ExecutionAuthority`, and `ExecutionReceipt` signed via **ML-DSA-65 / ML-DSA-87** (FIPS 204), optional **SLH-DSA** (FIPS 205), or dual hybrid `Ed25519 + ML-DSA-65` |
| **Protocol Downgrade Attack** | Mandatory `min_profile` lattice enforcement (`PqStandard`/`PqHybrid`/`PqHighAssurance` reject `ClassicalBaseline` with `DowngradeRejected`) + full transcript binding in HKDF salt and signed challenge |
| **Nonce Reuse / AEAD Forgery** | `AES-256-GCM` deterministic `[epoch: u32 || seq: u64]` nonces with overflow checks forcing key rotation; `ZeroizeOnDrop` key hygiene |
| **Privilege Escalation / Prompt Injection** | Cryptographically signed `ExecutionAuthority` binding SHA-384 AST plan digest, client/tenant IDs, permitted providers/caps, R/W separation, budget, and expiry—validated independently by runtime and providers |
| **Write Replay Attacks** | Single-use `replay_nonce` + `request_id` tracking inside `ExecutionAuthority` and handshake transcripts |
| **Cross-Tenant & Reference Substitution** | OS CSPRNG `getrandom` 128-bit IDs + `AES-256-GCM` encrypted storage + tenant/owner HKDF subkeys + SHA-384 dataset provenance & snapshot commitments |
| **Tampered Audit History** | Signed `ExecutionReceipt` records with domain-separated I/O commitments aggregated in a leaf/node-tagged (`0x00`/`0x01`) SHA-384 Merkle tree |
| **Timing & Constant-Time Side Channels** | Constant-time RustCrypto implementations (`subtle::ConstantTimeEq`), constant-time HMAC/signature/AEAD tag verification, no secret material in logs or model context |
| **Rate Limiting, Bounds & Sandbox** | Sliding-window `RateLimiter`, credit-based backpressure, `MAX_WIRE_FRAME_BYTES = 16 MiB`, `MAX_DECOMPRESSED_BYTES = 32 MiB`, component-wise canonicalized FS sandbox, uncatchable security faults |

---

## 3. Out-of-Scope / Residual Risks

- Physical optical/electromagnetic side-channels, speculative CPU microarchitectural leaks, OS swap compromise, and compromised host kernels/HSMs remain outside the pure-software Rust protocol trust boundary.
- External third-party provider computation integrity is *attested* (origin/integrity verified via receipts), not mathematically proved without trusted execution hardware or external ZK computation proofs.

---

## 4. Adversarial Regression & Verification Coverage

Verified continuously by:
- [audit_regressions.rs](../crates/uep-core/tests/audit_regressions.rs) (OOM frames, trailing bytes, deep nesting, integer overflow, ragged tables, WAW races, CSPRNG ref IDs)
- [property_fuzz_tests.rs](../crates/uep-core/tests/property_fuzz_tests.rs) (1,000+ mutated scripts & corrupted binary frames without panics)
- [phase2_subsystem_tests.rs](../crates/uep-core/tests/phase2_subsystem_tests.rs) (expired tokens, rate limiting, cross-tenant ref isolation, immediate revocation)
- [quantum_adversarial_tests.rs](../crates/uep-core/tests/quantum_adversarial_tests.rs) (downgrade rejection, forged/replayed ExecutionAuthority & receipts, corrupted ML-KEM/ML-DSA artifacts, cross-tenant encrypted ref tampering, nonce rotation, malicious provider responses)
- [formal_invariants.rs](../crates/uep-core/tests/formal_invariants.rs) (exhaustive state-space verification of the 10 Quantum Guard security invariants)
- [network_tests.rs](../crates/uep-transport/tests/network_tests.rs) (multi-process auth, unprivileged provider rejection, zero-credit backpressure, remote cancel, PQ handshake over TCP).
