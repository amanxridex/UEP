# `@ueprotocol/sdk` (`0.8.0-beta.1` — Experimental Developer Preview)

> **Experimental Preview Notice:** `@ueprotocol/sdk` is an experimental developer preview. It is **not** production-certified, and an independent third-party cryptographic audit is still pending. See **Security Limitations** below before connecting to sensitive environments.

Official zero-dependency Node.js / TypeScript client for the **Universal Execution Protocol (UEP)** over native `UEP\x02` (`v0.2`) framing and `UBFv2` columnar binary encoding—completely independent of MCP, OpenAPI, JSON-RPC, or third-party agent frameworks.

---

## Installation

```bash
npm install @ueprotocol/sdk@0.8.0-beta.1
```

Requires **Node.js `>= 20.0.0`**. Supports ESM (`import`), CommonJS (`require`), and full TypeScript declarations (`index.d.ts`).

---

## Quick Start

```ts
import { UepSdkClient } from '@ueprotocol/sdk';

const client = new UepSdkClient({
  securityMode: 'dev_loopback', // Use 'tls' for encrypted non-loopback connections
});
await client.connect('127.0.0.1', 9443);

const ack = await client.handshake('demo-app', 'tok_readonly');
const contracts = await client.discoverContracts('users');
console.log('Contracts:', contracts.map((c) => c.id));

const res = await client.execute(
  'return read memdb.query(table="users") | filter(country == "India") | limit(2)'
);
console.log('Rows:', res.value);
client.close();
```

---

## Core API

- `new UepSdkClient(options?)` (`'dev_loopback'` or `'tls'` with `ca`, `cert`, `key`, `servername`)
- `connect(host, port)` — Fails closed if `'dev_loopback'` targets a non-loopback host or `'tls'` lacks TLS config.
- `handshake(clientId, authToken)` -> `HandshakeAck`
- `discover(query?)` -> `DiscoverResponse`
- `discoverContracts(query?)` -> `DirectOperationContract[]`
- `execute(script, stream?, onChunk?)` -> `ExecuteResponse`
- `executeAdaptive(payload)` — Submits `Direct` (`{"op":"..."}`), `Semantic` (`ref_agg`), `Pattern` (`{"op":"pattern",...}`), or `Graph` (`join_agg`) requests compiled deterministically by the UEP runtime.
- `cancel(executionId, reason?)` -> `boolean`
- `inspectRef(refId)` / `dropRef(refId)` / `ping(nonce)` / `close()`

---

## Security Limitations

- Plaintext TCP is restricted strictly to `127.0.0.1` / `localhost` (`securityMode: 'dev_loopback'`) and rejected for remote hosts.
- Pure Node.js TLS (`securityMode: 'tls'`) provides TLS 1.3 transport confidentiality, **not** native Rust `ML-DSA-65` RFC 8446 exporter identity binding (`PqIdentityBind` `0x23`/`0x24`). For full Quantum Guard enforcement (`X25519MLKEM768` + `ML-DSA-65`), connect through the native runtime bridge in `@ueprotocol/runtime`.
