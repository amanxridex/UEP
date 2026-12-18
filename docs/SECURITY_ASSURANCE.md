# UEP Phase 3 Security Assurance & Audit (`SECURITY_ASSURANCE.md`)

> **Disclaimer:** UEP does not claim unbreakability or external certification. Independent specialist cryptographic audit is mandatory prior to any production deployment handling sensitive credentials or multi-tenant customer data.

---

## 1. Security Gate Findings & Remediations (Phase 2 -> Phase 3)

| Area Audited | Initial Gap Identified | Phase 3 Resolution | Residual Limitation |
| :--- | :--- | :--- | :--- |
| **Custom `QuantumHandshake` vs Standard PQ TLS** | Custom `QuantumHandshake` lacked external cryptographer proof and enabled by default in `pq_default()` | **Phase 4A Resolved:** Implemented genuine pure-Rust **RFC 8446 TLS 1.3 + IETF `X25519MLKEM768` / `MLKEM1024` mTLS** (`uep-transport::tls`) across all 5 cluster paths (Client<->Runtime, Runtime<->Provider, Provider<->Registry, Runtime<->Registry, Admin Control Plane), with X.509 role/tenant/entity SAN binding, live `RevocationRegistry`, hot cert rotation, and pooling (`MtlsConnectionPool`). `ExperimentalCustomHandshake` stays gated off in production. | External third-party services lacking PQ TLS 1.3 are explicitly reported as `ThirdPartyExternalNonPq` rather than misrepresented as PQ; production edge deployment still requires external specialist security audit. |
| **Forward Secrecy (FS) vs Post-Compromise Security (PCS)** | Deterministic `SessionCipher::rekey()` ratcheted `HKDF(rekey_root)` without fresh entropy—compromising `rekey_root` exposed all future keys | Separated deterministic `rekey()` (nonce/key rotation only) from **`rekey_pcs()`** + `QuantumPcsRekey` exchanging fresh `ML-KEM` / Hybrid secrets over TCP | Requires interactive KEM exchange; compromise of long-lived identity signing keys still allows active MITM |
| **Replay Protection Across Restarts** | `ReplayCache` held nonces solely in memory; server restart wiped consumed write/handshake nonces | Implemented durable **`PersistentReplayLog`** (`UEPRPL01` WAL + `sync_data()` + atomic compaction) surviving restarts | Local filesystem crash guarantees depend on OS/disk honoring `sync_data` |
| **Provider-Side Independent Authorization** | `RemoteProviderProxy` sent `ProviderInvoke` without `ExecutionAuthority`; compromised runtime could invoke unauthorized provider ops | Added `MSG_PROVIDER_INVOKE_AUTH` + **`ProviderSecurityConfig`** verifying pinned authority issuer, signature, policy version, expiry, capability, effect, scopes, and write nonces inside `ProviderServer` | Requires secure provisioning of pinned `IdentityPublicKey` to provider processes |
| **Encrypted Reference Persistence & Crash Recovery** | `ReferenceManager` kept encrypted blobs and revocations strictly in RAM | Implemented **`ReferenceManager::open_persistent`** (`UEPVLT01` + `SHA-384` integrity tag + atomic temp-rename sync) recovering ciphertexts, rotated master epochs, and revocation tombstones | On-disk master key unwrap currently trusts host OS process file protection; HSM/KMS envelope wrapping recommended in production |
| **Audit Log Truncation & History Equivocation** | Phase 2 Merkle tree lacked cross-checkpoint consistency proofs and used duplicate-node balancing | Migrated `MerkleAuditLog` to canonical **RFC 6962 binary MTH**, added **`MerkleConsistencyProof`** (`consistency_proof` / `verify_consistency`) and **`PersistedAuditCheckpoint`** | External auditors must pin periodic checkpoints out-of-band to detect full-state rollbacks |
| **Symbolic Protocol Provers** | `proverif` and `tamarin-prover` not installed on build host | Documented cleanly as unresolved external symbolic Dolev-Yao proof gap | Must be completed using Tamarin/ProVerif alongside TLS migration for internet exposure |

---

## 2. Official TLA+ TLC Verification Results (Phase 4A Expanded Model)

Verified using the official TLA+ model checker (**`TLC2 Version 2026.12.16.022133`**, 6 workers on 6 CPU cores, JDK 21) against [formal/UEPQuantumGuard.tla](../formal/UEPQuantumGuard.tla) and [formal/UEPQuantumGuard.cfg](../formal/UEPQuantumGuard.cfg):

- **Bounded Model Instantiation:** `Clients = {"c1", "c2"}`, `Tenants = {"tenant_a", "tenant_b"}`, `Capabilities = {"read_db", "write_db"}`, `Profiles = {0, 2}`, `MaxBudget = 2`, `WriteNonces = {"n1"}`, `RefIds = {"r1"}`, `Providers = {"p1", "p2"}`, `CertSerials = {"s1"}`, `MaxLogLen = 2`, `Cardinality(authorities) <= 2`.
- **Explored State Space:** **`245,903,873` states generated**, **`16,180,224` distinct states found**, **`0` states left on queue** (graph diameter **16**, fingerprint collision estimate `2.0E-6`, wall time `09min 24s`).
- **Counterexamples Found:** **`0`** across `TypeOK` and all **15 invariants** (`Inv1`–`Inv15`, covering distributed provider authorization, cert/policy revocation & rotation, crash WAL recovery, and mTLS PQ downgrade resistance).
- **Phase 5 Exhaustive Extensions (`formal/UEPPhase5Extensions.tla`, `TLC2 Version 2026.12.16.022133`, `01min 42s`):** **`77,798,017` states generated**, **`5,225,472` distinct states**, **depth `24`**, **`0` states left on queue**, **`0` counterexamples** across `TypeOK` and `Inv16`–`Inv20` (plus `418,874,831` bounded depth-15 scan of combined `Inv1`–`Inv20` with `0` errors).
- **Phase 5 Channel-Bound PQ Identity & SBOM:** `PqIdentityProof` binds FIPS 204 `ML-DSA-65` / `Hybrid-Ed25519+ML-DSA-65` to RFC 8446 TLS 1.3 exporters ([PQ_IDENTITY_SECURITY.md](file:///c:/Users/User/UEP/PQ_IDENTITY_SECURITY.md)) while keeping `transport_auth_pq_resistant = false` for Ed25519 handshake certs; `tools/audit_hygiene.py` verified `0` forbidden protocol deps (`SBOM.json`: `6` workspace crates, `155` external crates) and `0` secrets across `146` files and all Git commits.
- **Unresolved Formal Model Assumptions:** Bounded cardinality & symbolic Dolev-Yao unforgeability (assumes FIPS 203/204/205 & SHA-384 hardness hold without side-channel leakage); `proverif` and `tamarin-prover` remain unexecuted on this host.
