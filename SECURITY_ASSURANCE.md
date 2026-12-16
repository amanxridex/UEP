# UEP Phase 3 Security Assurance & Audit (`SECURITY_ASSURANCE.md`)

> **Disclaimer:** UEP does not claim unbreakability or external certification. Independent specialist cryptographic audit is mandatory prior to any production deployment handling sensitive credentials or multi-tenant customer data.

---

## 1. Security Gate Findings & Remediations (Phase 2 -> Phase 3)

| Area Audited | Initial Gap Identified | Phase 3 Resolution | Residual Limitation |
| :--- | :--- | :--- | :--- |
| **Custom `QuantumHandshake` vs Standard PQ TLS** | Custom `QuantumHandshake` lacked external cryptographer proof and enabled by default in `pq_default()` | Added `TransportSecurityMode::RequireStandardPqTls` (`production_standard_tls_required()`); unreviewed custom handshake fails closed (`DowngradeRejected`) when production TLS mode is enforced | Standard Hybrid PQ TLS 1.3 (`X25519MLKEM768` over `rustls-post-quantum` / OpenSSL 3.5+) should terminate external internet connections in production |
| **Forward Secrecy (FS) vs Post-Compromise Security (PCS)** | Deterministic `SessionCipher::rekey()` ratcheted `HKDF(rekey_root)` without fresh entropy—compromising `rekey_root` exposed all future keys | Separated deterministic `rekey()` (nonce/key rotation only) from **`rekey_pcs()`** + `QuantumPcsRekey` exchanging fresh `ML-KEM` / Hybrid secrets over TCP | Requires interactive KEM exchange; compromise of long-lived identity signing keys still allows active MITM |
| **Replay Protection Across Restarts** | `ReplayCache` held nonces solely in memory; server restart wiped consumed write/handshake nonces | Implemented durable **`PersistentReplayLog`** (`UEPRPL01` WAL + `sync_data()` + atomic compaction) surviving restarts | Local filesystem crash guarantees depend on OS/disk honoring `sync_data` |
| **Provider-Side Independent Authorization** | `RemoteProviderProxy` sent `ProviderInvoke` without `ExecutionAuthority`; compromised runtime could invoke unauthorized provider ops | Added `MSG_PROVIDER_INVOKE_AUTH` + **`ProviderSecurityConfig`** verifying pinned authority issuer, signature, policy version, expiry, capability, effect, scopes, and write nonces inside `ProviderServer` | Requires secure provisioning of pinned `IdentityPublicKey` to provider processes |
| **Encrypted Reference Persistence & Crash Recovery** | `ReferenceManager` kept encrypted blobs and revocations strictly in RAM | Implemented **`ReferenceManager::open_persistent`** (`UEPVLT01` + `SHA-384` integrity tag + atomic temp-rename sync) recovering ciphertexts, rotated master epochs, and revocation tombstones | On-disk master key unwrap currently trusts host OS process file protection; HSM/KMS envelope wrapping recommended in production |
| **Audit Log Truncation & History Equivocation** | Phase 2 Merkle tree lacked cross-checkpoint consistency proofs and used duplicate-node balancing | Migrated `MerkleAuditLog` to canonical **RFC 6962 binary MTH**, added **`MerkleConsistencyProof`** (`consistency_proof` / `verify_consistency`) and **`PersistedAuditCheckpoint`** | External auditors must pin periodic checkpoints out-of-band to detect full-state rollbacks |
| **Symbolic Protocol Provers** | `proverif` and `tamarin-prover` not installed on build host | Documented cleanly as unresolved external symbolic Dolev-Yao proof gap | Must be completed using Tamarin/ProVerif alongside TLS migration for internet exposure |

---

## 2. Official TLA+ TLC Verification Results

Verified using the official TLA+ model checker (**`TLC2 Version 2026.12.16.022133`**, 6 workers on 6 CPU cores, JDK 21) against [formal/UEPQuantumGuard.tla](formal/UEPQuantumGuard.tla) and [formal/UEPQuantumGuard.cfg](formal/UEPQuantumGuard.cfg):

- **Bounded Model Instantiation:** `Clients = {"c1", "c2"}`, `Tenants = {"tenant_a", "tenant_b"}`, `Capabilities = {"read_db", "write_db"}`, `Profiles = {0, 2, 4}`, `MaxBudget = 2`, `WriteNonces = {"n1", "n2"}`, `RefIds = {"r1"}`, `MaxLogLen = 2`, `Cardinality(authorities) <= 2`.
- **Explored State Space:** **`76,874,753` states generated**, **`2,653,056` distinct states found**, **`0` states left on queue** (graph diameter **15**, fingerprint collision estimate `5.1E-7`, wall time `01min 19s`).
- **Counterexamples Found:** **`0`** across `TypeOK` and all 11 invariants (`Inv1`–`Inv11`, including `Inv11_OptimisationPreservesAuthority`).
- **Unresolved Formal Model Assumptions:** Bounded cardinality & symbolic Dolev-Yao unforgeability (assumes FIPS 203/204/205 & SHA-384 hardness hold without side-channel leakage).
