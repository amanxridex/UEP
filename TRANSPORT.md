# UEP Native Network Transport (`TRANSPORT.md`)

## 1. Architecture Overview

Phase 2 separates UEP into five independent, network-communicable components:

```text
+------------------+       UEP Wire v0.2 (TCP)       +-------------------+
|   UEP Client     | <=============================> |    UEP Runtime    |
| (Rust / Python)  |   Handshake, Discover, Execute  |  (Compiler, DAG,  |
+------------------+   StreamChunk, Cancel, RefDrop  |   Refs, Auth)     |
                                                     +---------+---------+
                                                               |
                     +-----------------------------------------+
                     |                                         |
                     v (RegistrySync)                          v (ProviderInvoke)
          +--------------------+                    +-----------------------+
          |   UEP Registry     | <=== Register ===  |  UEP Provider(s)      |
          | (HMAC Auth, Specs) |   (HMAC Auth)      |  (memdb, ds, etc.)    |
          +--------------------+                    +-----------------------+
```

- **Protocol Independence:** Zero MCP, JSON-RPC, or OpenAPI usage. All messages use UEP's native `WireEnvelope` (`crates/uep-core/src/wire.rs`).
- **Transport Isolation:** `FrameTransport` (`crates/uep-transport/src/lib.rs`) decouples semantic protocol handling from socket mechanics so TLS, Unix domain sockets, or QUIC can be swapped without modifying `uep-core`.

---

## 2. Transport Choice & Evaluation

| Option | Decision | Rationale |
| :--- | :--- | :--- |
| **TCP (+ framed duplex + HMAC auth)** | **Adopted for Phase 2** | Deterministic cross-platform support (Windows/Linux), exact framing via 10-byte header, simple second-language interoperability (Python stdlib `socket`). |
| **QUIC / HTTP/3** | Deferred to Phase 3 | Adds heavy congestion/TLS state-machine dependencies before multi-process semantics stabilize. |
| **Custom Crypto** | **Explicitly Rejected** | Uses standard OS CSPRNG (`getrandom`) and `hmac`/`sha2`; TLS 1.3 wraps TCP sockets cleanly in production deployments. |

---

## 3. Connection, Flow Control, Correlation & Recovery

- **Connection Lifecycle:** `Handshake` (version + codec negotiation + HMAC token + initial credits) -> `HandshakeAck` (session ID, granted scopes, manifest digest & revision, credit grant) -> Active operations -> `Close`.
- **Request Correlation:** Every `WireEnvelope` carries a `correlation_id: u64` LEB128 varint enabling multiplexed or out-of-order correlation.
- **Credit-Based Backpressure:** `TcpFrameTransport` tracks `credits_available`; sending data-bearing frames consumes 1 credit and rejects at `0` (`UEP-E401` retryable). `FlowCredit` replenishes windows dynamically.
- **Streaming & Cancellation:** `Execute { stream_chunks: true }` emits `StreamChunk` frames incrementally before `ExecuteResponse`. `CancelRequest` sets the shared `AtomicBool` in `BudgetController`, halting remote execution (`UEP-E402`).
- **Idempotency & Retries:** `RemoteProviderProxy` retries only capabilities marked `idempotent: true` on `retryable: true` transient failures using linear/exponential backoff. Mutating requests supply `idempotency_key` for session-level deduplication.

---

## 4. Phase 4A Standardised Post-Quantum / Hybrid TLS 1.3 Mutual Authentication (`uep-transport::tls`)

In Phase 4A, UEP resolves the Phase 3 unverified-transport gap by implementing genuine **RFC 8446 TLS 1.3 mutual authentication (`mTLS`)** with pure-Rust **`rustls` + `rustls-rustcrypto`** and IETF **`X25519MLKEM768` (`0x11EC`) / `MLKEM1024` (`0x0202`)** hybrid/post-quantum key exchange (`SupportedKxGroup` backed by FIPS 203 `ml-kem` + `x25519-dalek`), eliminating external C compiler dependencies while preserving UEP's `UEP\x02` application framing.

### Security Controls Enforced Across All 5 Communication Paths

| Communication Path | Transport & Auth Binding | Verified Mutual Identity Checks |
| :--- | :--- | :--- |
| **1. Client <-> Runtime** | `RuntimeServer::bind_mtls` / `UepMtlsClient::connect` | Verifies client X.509 CA chain, revocation, `UepCertRole::Client \| Admin`, and tenant isolation. |
| **2. Runtime <-> Provider** | `MtlsProviderProxy` / `invoke_remote_authorized_mtls` <-> `ProviderServer::bind_mtls` | Provider verifies caller holds `UepCertRole::Runtime \| Admin` AND validates signed `ExecutionAuthority`; caller verifies `Provider` role, SAN, tenant, & entity ID. |
| **3. Provider <-> Registry** | `ProviderServer::register_with_registry_mtls` <-> `RegistryServer::bind_mtls` | Registry verifies X.509 `UepCertRole::Provider` AND enforces `peer.entity_id == provider_id`. |
| **4. Runtime <-> Registry** | `RuntimeServer::sync_from_registry_mtls` <-> `RegistryServer::bind_mtls` | Only `UepCertRole::Runtime \| Admin` may enumerate cluster topology (`RegistrySync`). |
| **5. Admin / Control Plane** | `ControlRevokeCert`, `ControlRotateEpoch`, `ControlHealth` | Strictly requires `UepCertRole::Admin` SAN (`ControlHealth` also permits `Runtime`) within matching tenant scope. |

### Key Lifecycle, Downgrade Rejection, Pooling & Honesty Guarantees
- **Downgrade Prevention:** `uep_pq_tls13_provider()` omits TLS 1.2 and classical-only key exchange groups (`X25519`, `secp256r1`) so classical or plaintext clients fail TLS negotiation (`DowngradeRejected`), and `RequireStandardPqTls` keeps unreviewed `ExperimentalCustomHandshake` disabled.
- **Hot Rotation & Live Revocation:** `UepPkiAuthority::rotate_leaf` mints replacement X.509 certs and bumps `RevocationRegistry::epoch()`, immediately failing revoked serials in mid-session AND flushing `MtlsConnectionPool` buckets.
- **Transparent External Reporting (`SecurityGuaranteeLevel`):** Connections report `StandardHybridPqMtls13` when `X25519MLKEM768`/`MLKEM1024` TLS 1.3 mTLS is negotiated, or explicitly classify non-PQ external links as `ThirdPartyExternalNonPq { service, negotiated_tls }` rather than overstating end-to-end PQ guarantees.
