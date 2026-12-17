const assert = require('node:assert/strict');
const { defineProvider, UepTable, verifyTsProviderConformance } = require('../dist/index.cjs');

(async () => {
  const p = defineProvider({
    namespace: 'tax',
    capabilities: [
      {
        id: 'tax.rate',
        effect: 'read',
        requiredScope: 'tax:read',
        params: [{ name: 'country', ty: 'Text', required: true }],
        returnType: 'Table',
        summary: 'VAT lookup',
        handler: (_ctx, args) => new UepTable(['country', 'vat'], [[String(args.country), 0.19]]),
      },
    ],
  });
  const checks = await verifyTsProviderConformance(p);
  assert.equal(checks, 5);
  console.log('@ueprotocol/provider smoke.cjs PASS checks=' + checks);
})();
