# UEP Cryptography & Security Profiles (`CRYPTOGRAPHY.md`)

> **Disclaimer:** Security profile identifiers in UEP specify internal protocol configurations and standard algorithm selections. They do **not** claim or imply FIPS 140-3, Common Criteria, FedRAMP, or any external regulatory certification. Independent third-party cryptographic review is required before production deployment.

---

## 1. Design Principles

1. **No Custom Primitives:** All cryptographic operations delegate to audited pure-Rust implementations from the RustCrypto / dalek ecosystem (`ml-kem`, `ml-dsa`, `slh-dsa`, `x25519-dalek`, `ed25519-dalek`, `aes-gcm`, `sha2`, `sha3`, `hmac`, `hkdf`, `subtle`, `zeroize`, `getrandom`).
2. **Cryptographic Agility:** Algorithms are addressed via explicit versioned `AlgorithmId` enums and grouped into `SecurityProfile` descriptors. Deprecation or emergency revocation of a cipher suite requires updating policy configuration rather than redesigning UEP framing.
3. **Strict Downgrade Prevention:** When a client or runtime mandates a post-quantum (`PqStandard`, `PqHighAssurance`, `PqHybrid`) profile, offering or negotiating `ClassicalBaseline` fails closed with `UEP-E405 (DowngradeRejected)`.
4. **Key Separation & Zeroization:** Secret keys, raw shared secrets, and unwrapped master keys implement `zeroize::ZeroizeOnDrop` and never appear in logs, error strings, or LLM context.

---

## 2. Standardised Algorithm Catalog

| Primitive Class | Algorithm | Standard | Quantum Security Target | Typical Key / Artifact Sizes (Bytes) | Rust Crate |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **KEM (Lattice)** | `ML-KEM-768` | NIST FIPS 203 | Category 3 (~AES-192) | EK: 1,184 / CT: 1,088 / SS: 32 | `ml-kem` |
| **KEM (Lattice)** | `ML-KEM-1024` | NIST FIPS 203 | Category 5 (~AES-256) | EK: 1,568 / CT: 1,568 / SS: 32 | `ml-kem` |
| **KEM (Classical)** | `X25519` | RFC 7748 | Broken by Shor (Hybrid & Benchmark only) | PK: 32 / SS: 32 | `x25519-dalek` |
| **Signature (Lattice)** | `ML-DSA-65` | NIST FIPS 204 | Category 3 | VK: 1,952 / Sig: 3,309 | `ml-dsa` |
| **Signature (Lattice)** | `ML-DSA-87` | NIST FIPS 204 | Category 5 | VK: 2,592 / Sig: 4,627 | `ml-dsa` |
| **Signature (Hash)** | `SLH-DSA-SHAKE-128f` / `256f` | NIST FIPS 205 | Category 1 / Category 5 (Hash-only assumption) | VK: 32–64 / Sig: 17,088–49,856 | `slh-dsa` |
| **Signature (Classical)** | `Ed25519` | RFC 8032 | Broken by Shor (Hybrid & Benchmark only) | VK: 32 / Sig: 64 | `ed25519-dalek` |
| **AEAD** | `AES-256-GCM` | NIST SP 800-38D | ~128-bit quantum (Grover) | Key: 32 / Nonce: 12 / Tag: 16 | `aes-gcm` |
| **Hash / XOF** | `SHA-384`, `SHA-512` | FIPS 180-4 | >=192 / 256-bit preimage; >=128-bit BHT collision | Digest: 48 / 64 | `sha2` |
| **Hash / XOF** | `SHAKE256` | FIPS 202 | 256-bit preimage (512-bit output) | Variable (64 used) | `sha3` |
| **KDF** | `HKDF-SHA384` / `HKDF-SHA512` | RFC 5869 | Hash-security equivalent | Arbitrary | `hkdf` |
| **Entropy** | OS CSPRNG (`getrandom`) | OS kernel CSPRNG | Requires unpredictable OS seed | Arbitrary | `getrandom` |

---

## 3. UEP Security Profiles

| Profile ID | Enum Variant | Key Exchange (KEM) | Identity / Authority Signature | Hash & KDF | AEAD | Intended Role |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `UEP-CL-1` | `ClassicalBaseline` | `X25519` | `Ed25519` | `SHA-384` / `HKDF-SHA384` | `AES-256-GCM` | **Benchmark comparison & legacy test baseline only.** Rejected if PQ policy required. |
| `UEP-PQ-STD-1` | `PqStandard` | `ML-KEM-768` | `ML-DSA-65` | `SHA-384` / `HKDF-SHA384` | `AES-256-GCM` | Default pure post-quantum production profile balancing latency & size. |
| `UEP-PQ-HIGH-1` | `PqHighAssurance` | `ML-KEM-1024` | `ML-DSA-87` + optional `SLH-DSA-SHAKE-256f` anchor | `SHA-512` + `SHAKE256` / `HKDF-SHA512` | `AES-256-GCM` | High-security margin for multi-tenant roots, long-lived receipts, and sensitive refs. |
| `UEP-PQ-HYB-1` | `PqHybrid` | `X25519 + ML-KEM-768` | `Ed25519 + ML-DSA-65` (Dual) | `SHA-384` / `HKDF-SHA384` | `AES-256-GCM` | Defense-in-depth: secure if *either* ECDH/Ed25519 *or* ML-KEM/ML-DSA holds. |
| `UEP-RES-EXP-1` | `ResearchExperimental` | `ML-KEM-768` | `ML-DSA-65` + Experimental Privacy Module | `SHAKE256` / `HKDF-SHA512` | `AES-256-GCM` | Isolated research profile for commitments & differential privacy; disabled by default. |

---

## 4. Assumptions & Limitations

1. **Standard Hardness Assumptions:** Lattice profiles assume worst-case/average-case hardness of **MLWE** and **MSIS** over $R_q = \mathbb{Z}_q[X]/(X^{256}+1)$ under known classical and quantum lattice sieving/enumeration algorithms (BKZ + Core-SVP models).
2. **Side-Channel Assumptions:** While RustCrypto crates use `subtle` constant-time traits and integer-only NTT arithmetic, compiler codegen on arbitrary target CPUs, cache-timing microarchitecture (e.g., Spectre), and OS swap/core-dump leakage remain system-level concerns outside the pure Rust library boundary.
3. **Key Management:** UEP provides in-memory zeroization (`ZeroizeOnDrop`) and HKDF key hierarchy, but production deployments should back root signing keys with an OS keystore, TPM, or HSM rather than flat files or environment variables.
4. **Legacy Token Compatibility:** UEP's initial `TokenAuthority` (`HMAC-SHA256`) remains available solely for non-PQ local compatibility tests and **cannot** substitute for asymmetric `ExecutionAuthority` in `QuantumGuard` mode.
