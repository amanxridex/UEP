# Getting Started with UEP (`GETTING_STARTED.md`)

**UEP — Universal Execution Protocol**  
**Simple for AI. Intelligent in execution. Secure by design.**

> **Release Classification (`0.8.0-beta.1`):** Experimental Developer Preview. Not production-certified or externally audited. See [KNOWN_LIMITATIONS.md](file:///c:/Users/User/UEP/KNOWN_LIMITATIONS.md) and [PACKAGE_COMPATIBILITY.md](file:///c:/Users/User/UEP/PACKAGE_COMPATIBILITY.md).

---

## 1. Install Published Developer-Preview Packages (`@ueprotocol`)

```bash
npm install @ueprotocol/sdk@beta
npm install @ueprotocol/provider@beta
npm install @ueprotocol/runtime@beta
npm install @ueprotocol/host@beta
npm install @ueprotocol/conformance@beta
npx @ueprotocol/cli@beta init my-project
```

*(Published to `https://registry.npmjs.org/` under `--tag beta` as an **Experimental Developer Preview**. See [`NPM_RELEASE_REPORT.md`](file:///c:/Users/User/UEP/NPM_RELEASE_REPORT.md) for live checksums and platform/security disclosures.)*

---

## 2. Quick Examples

### Client (`@ueprotocol/sdk`)

```ts
import { UepSdkClient } from '@ueprotocol/sdk';

const client = new UepSdkClient({ securityMode: 'dev_loopback' });
await client.connect('127.0.0.1', 9443);
await client.handshake('app-1', 'tok_readonly');
const contracts = await client.discoverContracts('users');
const res = await client.executeAdaptive({
  op: 'memdb.query',
  table: 'users',
  where: { country: 'India' },
  limit: 2,
});
console.log(contracts.length, res.value);
client.close();
```

### Native Provider (`@ueprotocol/provider`)

```ts
import { defineProvider, UepTable, verifyTsProviderConformance } from '@ueprotocol/provider';

const provider = defineProvider({
  namespace: 'fx',
  capabilities: [
    {
      id: 'fx.rate',
      effect: 'read',
      requiredScope: 'fx:read',
      params: [{ name: 'pair', ty: 'Text', required: true }],
      returnType: 'Table',
      summary: 'FX spot lookup',
      handler: (_ctx, args) => new UepTable(['pair', 'rate'], [[String(args.pair), 1.09]]),
    },
  ],
});
await verifyTsProviderConformance(provider);
```

### Adaptive Host (`@ueprotocol/host`)

```ts
import { RepresentationSelector, AdaptiveHost } from '@ueprotocol/host';

const choice = RepresentationSelector.select({ relevantCapCount: 2, providerCount: 1 });
const host = new AdaptiveHost({ readonly: true });
const out = host.executeAdaptive({ op: 'memdb.query', table: 'users', where: { country: 'India' }, limit: 1 });
console.log(choice, out);
```
