# `@ueprotocol/provider` (`0.8.0-beta.1` — Experimental Developer Preview)

> **Experimental Preview Notice:** `@ueprotocol/provider` is an experimental developer preview and has not undergone an independent external security audit.

Build standalone **Universal Execution Protocol (UEP)** providers in Node.js or TypeScript without copying runtime internals or installing MCP/OpenAPI/JSON-RPC dependencies.

---

## Installation

```bash
npm install @ueprotocol/provider@0.8.0-beta.1
```

---

## `< 25`-Line Quick Start

```ts
import { defineProvider, UepTable, verifyTsProviderConformance } from '@ueprotocol/provider';

const provider = defineProvider({
  namespace: 'tax',
  capabilities: [
    {
      id: 'tax.rate',
      version: '1.0.0',
      effect: 'read',
      requiredScope: 'tax:read',
      params: [{ name: 'country', ty: 'Text', required: true }],
      returnType: 'Table',
      idempotent: true,
      summary: 'Lookup regional VAT rate',
      handler: (_ctx, args) => new UepTable(['country', 'vat'], [[String(args.country), 0.19]]),
    },
  ],
});

await verifyTsProviderConformance(provider);
// Serve over loopback or TLS: const addr = await provider.bindAndStart('127.0.0.1', 0);
```

---

## Capabilities & Security Boundaries

- Validates required/typed parameters (`UEP-E202`), capability IDs (`UEP-E203`), declared scopes (`UEP-E301`), deadlines/budgets, and cancellation (`UEP-E402`).
- Supports native `bindAndStart(host, port, tlsOpts)` / `stop()` wire hosting and `registerWithRegistry()`.
- For full post-quantum `ExecutionAuthority` & `PqIdentityBind` transport enforcement, bridge or peer with `@ueprotocol/runtime`.
