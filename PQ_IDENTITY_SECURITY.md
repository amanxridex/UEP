# UEP Post-Quantum Identity Security (`PQ_IDENTITY_SECURITY.md`)

**Status:** Implemented & verified in [tls.rs](file:///c:/Users/User/UEP/crates/uep-transport/src/tls.rs) and [network_tests.rs](file:///c:/Users/User/UEP/crates/uep-transport/tests/network_tests.rs) (`test_phase5a_channel_bound_pq_identity_and_alg_deprecation`).

---

## 1. Post-Quantum Confidentiality vs. Transport Authentication

UEP strictly distinguishes two security properties across its network transport (`uep-transport::tls`):

| Layer / Mechanism | Standard / Algorithm | Post-Quantum Status | Enforcement Location |
|---|---|---|---|
| **TLS 1.3 Key Exchange (Confidentiality)** | RFC 8446 TLS 1.3 + IETF `X25519MLKEM768` (`0x11EC`) and `MLKEM1024` (`0x0202`) | **Post-Quantum / Hybrid PQ** (NIST FIPS 203 ML-KEM) | `UepServerCertVerifier` / `inspect_server_conn` / `inspect_client_conn` (rejects classical KX when `require_pq_kx = true`) |
| **TLS 1.3 Handshake `CertificateVerify` (Transport Auth)** | X.509 PKI with `Ed25519` (`PKCS_ED25519`) via `rustls` / `rustls-webpki 0.103` | **Classical Only** (`transport_auth_pq_resistant = false`) | Explicitly reported in `TransportSecurityReport` |
| **Application-Layer Channel-Bound Identity Auth** | `PqIdentityProof` using NIST FIPS 204 `ML-DSA-65` / `ML-DSA-87` / `Hybrid-Ed25519+ML-DSA-65` bound to RFC 8446 TLS 1.3 `export_keying_material` (`EXPORTER-uep-pq-identity-v1`) | **Post-Quantum Application Identity** (`app_pq_auth_verified = true` when verified) | `MtlsFrameTransport::sign_channel_bound_pq_identity` & `verify_channel_bound_pq_identity` |
| **Execution Authority & Audit Binding** | Signed `ExecutionAuthority` (CEA) with `ML-DSA-65` / `ML-DSA-87` / `Hybrid` + `SHA-384` plan commitment | **Post-Quantum Application Authorization** | `uep-core::authority` & `ProviderServer` independent verification |

### Explicit Classical Dependency Notice
- `rustls 0.23` + `rustls-webpki 0.103` standard `SignatureScheme` tables verify `ECDSA`, `RSA`, and `Ed25519`/`Ed448`, and do not yet provide standardized IETF ML-DSA X.509 OIDs.
- UEP **does not invent custom TLS extensions** to fabricate handshake PQ authentication. Instead, `TransportSecurityReport` sets `transport_auth_scheme = "Ed25519"` and `transport_auth_pq_resistant = false`, while guaranteeing **post-handshake channel-bound PQ entity authentication** via `PqIdentityProof` bound to the negotiated TLS 1.3 transcript exporter (`32` bytes).

---

## 2. Channel-Bound PQ Identity Proof Construction

`MtlsFrameTransport::sign_channel_bound_pq_identity` and `verify_channel_bound_pq_identity` enforce:
1. **Live TLS Transcript Binding:** Derives 32 bytes from `conn.export_keying_material(&mut out, b"EXPORTER-uep-pq-identity-v1", Some(b"uep-pq-id"))`. A proxied/MITM TLS termination produces a distinct exporter value, causing deterministic signature rejection.
2. **Canonical Identity & Certificate Binding:** Signs `UEP-PQ-ID-BIND-V1\0 || tls_exporter_32 || role || entity_id || tenant_id || cert_sha256_fp || policy_version_be` with `IdentityKeyPair` (`MlDsa65`, `MlDsa87`, or `HybridEd25519MlDsa65`), rejecting non-PQ signature schemes.
3. **Trust Store & Policy Verification:** Checks pinned `IdentityPublicKey`, non-revoked leaf cert serial & SHA-256 fingerprint in `RevocationRegistry`, `policy_version >= min_policy_version`, and active algorithm deprecation.

---

## 3. Revocation, Rotation & Emergency Algorithm Deprecation

`RevocationRegistry` supports live mid-session invalidation across both fresh handshakes and `MtlsConnectionPool` checkouts/checkins:
- `revoke_serial(&str)` and `revoke_fingerprint(&str)` immediately invalidate pooled TCP sockets via `verify_not_revoked_mid_session()`.
- `set_min_policy_version(u32)` rejects stale PQ identity proofs (`Unauthenticated`).
- `deprecate_algorithm(&str)` bumps `revocation_epoch`, blocks signing/verification using deprecated schemes (`DowngradeRejected`), and invalidates active `MtlsFrameTransport` sessions relying on the deprecated algorithm.

---

## 4. Residual Threat Model Boundaries

- While `X25519MLKEM768` protects TLS 1.3 traffic against harvest-now-decrypt-later attacks immediately, an active cryptanalytically relevant quantum adversary capable of forging `Ed25519` during handshake establishment *before* channel-bound `ML-DSA-65` exchange could disrupt unauthenticated handshake negotiation (causing handshake abort unless both ends pin `IdentityPublicKey`).
- Full wire-level post-quantum TLS `CertificateVerify` awaits upstream `rustls` / `rustls-webpki` standardization of IETF ML-DSA X.509 certificates.
