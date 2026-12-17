# `@ueprotocol/host` (`0.8.0-beta.1` — Experimental Developer Preview)

Model-agnostic **UEP Adaptive Host** implementing deterministic representation selection (`Direct`, `Semantic`, `Pattern`, `Graph`), incremental JSON/contract grammar validation (`IncrementalJsonGrammar`), and fail-closed write approval gating (`DenyWritesGate`). Zero dependency on proprietary model SDKs or MCP.

---

## Quick Start

```ts
import { RepresentationSelector, IncrementalJsonGrammar, AdaptiveHost } from '@ueprotocol/host';

const choice = RepresentationSelector.select({ relevantCapCount: 2, providerCount: 1 });
console.log(choice); // { status: 'selected', mode: 'direct', ... }

const host = new AdaptiveHost({ readonly: true });
const out = host.executeAdaptive('{"op":"memdb.query","table":"users","where":{"country":"India"},"limit":2}');
console.log(out);
```
