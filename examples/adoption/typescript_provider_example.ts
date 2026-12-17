/**
 * Minimal (<28 lines) Standalone UEP Provider in TypeScript using packaged SDK only.
 */
import { UepProviderSdk, UepTable, verifyTsProviderConformance } from './uep_provider_sdk.ts';

const prov = new UepProviderSdk('tax', '1.0.0', 'eu').capability({
  id: 'tax.rate',
  effect: 'read',
  requiredScope: 'tax:read',
  params: [{ name: 'country', ty: 'Text', required: true }],
  returnType: 'Table',
  summary: 'Return statutory VAT rate by country code',
  handler: async (ctx, args) => {
    ctx.checkCancelled();
    ctx.recordProvenance('external://tax/table', 'read_only', args);
    const rates: Record<string, number> = { DE: 0.19, FR: 0.20, UK: 0.20 };
    const code = String(args.country ?? 'DE');
    return new UepTable(['country', 'vat'], [[code, rates[code] ?? 0.0]]);
  },
});

const checks = await verifyTsProviderConformance(prov);
const res = (await prov.invoke('tax.rate', { country: 'DE' }, { grantedScopes: ['tax:read'] })) as UepTable;
console.log(`@ts-provider checks=${checks} rows=${JSON.stringify(res.rows)}`);
