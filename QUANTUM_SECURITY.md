# UEP Quantum Guard Architecture (`QUANTUM_SECURITY.md`)

**UEP Quantum Guard** is the security subsystem of the Universal Execution Protocol. Rather than bolting transport TLS onto an otherwise unauthenticated tool layer, Quantum Guard integrates **post-quantum transport security**, **cryptographic execution authority**, **encrypted persistent references**, **verifiable execution receipts**, and **formal safety invariants** directly into UEP's core protocol semantics.

---

## 1. Layered Security Architecture

```text
+-------------------------------------------------------------------+
|  UEP Quantum Handshake & Agile Session Layer                      |
|  - ML-KEM-768/1024 (+ X25519 Hybrid) Ephemeral Key Establishment  |
|  - Mutual ML-DSA-65/87 (+ Ed25519 / SLH-DSA) Identity Auth        |
|  - Strict Anti-Downgrade Policy & Transcript Binding (HKDF-SHA384)|
|  - AES-256-GCM AEAD + Epoch/Counter Nonces + Key Rotation         |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|  Cryptographic Execution Authority (CEA)                          |
|  - Canonical SHA-384 Execution Plan Digest Verification           |
|  - Signed Binding: Client, Tenant, Provider, Caps, R/W, Budget    |
|  - Request ID, Expiry, Policy Version, Single-Use Replay Nonce    |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|  Quantum-Resistant Persistent References                          |
|  - AES-256-GCM Encrypted-at-Rest Storage + Key Rotation           |
|  - Tenant + Owner + Scope Binding & SHA-384 Snapshot Commitments  |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|  Verifiable Execution Receipts & Merkle Audit Log                 |
|  - ML-DSA Signed Execution Receipts (Inputs, Outputs, Outcome)    |
|  - Domain-Separated SHA-384 Merkle Inclusion Proofs               |
+-------------------------------------------------------------------+
```

---

## 2. UEP Quantum Handshake Lifecycle

1. **ClientHello (`QuantumHello`):**
   - Sends `client_id`, `tenant_id`, supported protocol versions, `offered_profiles`, `required_min_profile`, client's ephemeral KEM public key(s) (`ML-KEM` and optionally `X25519`), client long-term verifying key / fingerprint, 32-byte fresh CSPRNG `client_nonce`, timestamp, and `signature` over the ClientHello transcript.
2. **Profile Negotiation & Anti-Downgrade:**
   - Server evaluates `offered_profiles ∩ policy.allowed_profiles`.
   - If the highest mutually supported profile ranks below either peer's `required_min_profile`, or an unrecognized/deprecated algorithm is selected when prohibited, both peers abort immediately (`UEP-E405 DowngradeRejected`).
3. **ServerChallenge / Key Encapsulation (`QuantumServerAuth`):**
   - Server verifies client signature and replay nonce window.
   - Server runs `KEM.Encapsulate(client_ephemeral_ek)` (plus X25519 ECDH in `PqHybrid`).
   - Server derives session transcript hash `H(ClientHello || selected_profile || server_nonce || encaps_ct || server_ephemeral_pk)` and signs it with its long-term identity key (`ML-DSA-65/87`, or dual `Ed25519 + ML-DSA-65`).
4. **ClientVerify & Mutual Key Confirmation (`QuantumClientConfirm`):**
   - Client verifies server's identity signature against pinned/trusted authority registry.
   - Client decapsulates `ML-KEM` ciphertext (and computes `X25519` shared secret if hybrid) and verifies identical transcript derivation.
   - Both sides derive directional traffic keys (`client_to_server`, `server_to_client`), `rekey_root`, and `ref_master_seed` via `HKDF-SHA384` / `HKDF-SHA512`.
   - Client sends an AES-256-GCM encrypted confirmation MAC (`KeyConfirm`) proving possession of the derived traffic key before any `Execute` or `Discover` frame is accepted.
5. **Key Rotation & Session Expiration:**
   - Sessions enforce both **wall-clock TTL** and **maximum message/byte thresholds**.
   - `Rekey` advances `epoch += 1`, ratchets traffic keys forward via `HKDF(rekey_root, epoch || transcript_mac)`, resets `frame_seq = 0`, and **zeroizes** previous epoch keys (`Forward Secrecy` across epochs).
   - Graceful `SessionClose` explicitly tears down state and wipes traffic keys from memory.

---

## 3. Distinguishing Confidentiality vs Authentication

- **Post-Quantum Confidentiality** protects encrypted wire payloads and persistent references against HNDL attacks via **ML-KEM** + **AES-256-GCM**.
- **Post-Quantum Authentication** guarantees peer identity, execution authority non-forgery, and receipt origin against active quantum adversaries using **ML-DSA** / **SLH-DSA** signatures.
- An adversary breaking classical `X25519` after recording a `PqHybrid` session still cannot recover the session key without breaking `ML-KEM-768`. An active adversary who fails to forge `ML-DSA-65` during the live handshake cannot impersonate a peer even if `Ed25519` falls.

---

## 4. What UEP Invents vs Established Standards

| Aspect | Origin | Notes |
| :--- | :--- | :--- |
| ML-KEM, ML-DSA, SLH-DSA, X25519, AES-256-GCM, SHA-384/512, SHAKE256, HKDF | **Established Standards** | NIST FIPS 202/203/204/205, SP 800-38D, RFC 5869/7748/8032 via RustCrypto crates. |
| UEP Quantum Handshake & Profile Downgrade Policy | **UEP Protocol Design** | Protocol-level profile lattice, dual KEM/Sig hybrid combiners, and runtime enforcement. |
| Cryptographic Execution Authority (CEA) | **Original UEP Innovation** | Binds SHA-384 compiled AST/DAG plan digests, capability effects (`read`/`write`), scopes, and execution budgets directly into runtime & provider enforcement. |
| Encrypted Provenance-Committed References | **Original UEP Innovation** | Keeps large datasets out of LLM context while enforcing cryptographic tenant isolation, key rotation, and snapshot integrity commitments. |
| Verifiable Execution Receipts + Merkle Log | **Original UEP Innovation** | Standardized domain-separated attestations linking plan digest, capability versions, I/O commitments, resource usage, and policy version. |

---

## 5. Honest Security Claims & Limitations

- UEP **does not claim** to be unbreakable, unconditionally secure, or immune to undiscovered cryptanalytic breaks against MLWE/MSIS or implementation-level microarchitectural side channels.
- Security guarantees hold **under the assumption** that:
  1. OS entropy (`getrandom`) is uncompromised at key generation time.
  2. Signing keys for `ExecutionAuthority` and peer identities are securely provisioned outside untrusted LLM context.
  3. AES-256-GCM keys and nonces follow quantum guard rotation limits.
- **External cryptographic audit** of `uep-core::quantum`, `uep-core::authority`, `uep-core::receipts`, and `uep-transport` is mandatory prior to production use.
