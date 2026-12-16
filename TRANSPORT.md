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
