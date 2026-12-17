# `@ueprotocol/conformance` (`0.8.0-beta.1` — Experimental Developer Preview)

Verifies protocol compliance across installed UEP npm packages (`@ueprotocol/sdk`, `@ueprotocol/provider`, `@ueprotocol/host`) and the `UEP\x02` wire vector specification (`vectors.json`).

---

## Quick Start

```ts
import { runNpmConformance } from '@ueprotocol/conformance';

const report = await runNpmConformance();
console.log(report); // { passed: true, checks: ... }
```
