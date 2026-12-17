/**
 * Minimal (<30 lines) UEP Native TypeScript Provider using ONLY public SDK exports.
 */
import { UepProviderSdk, UepTable } from '../../sdk/typescript/uep_provider_sdk.ts';

export function buildPricingProvider(): UepProviderSdk {
  return new UepProviderSdk('pricing', '1.0.0', 'us-east').capability({
    id: 'pricing.list',
    effect: 'read',
    requiredScope: 'pricing:read',
    params: [],
    returnType: 'Table',
    summary: 'Return unit prices keyed by SKU',
    handler: async (ctx) => {
      ctx.checkCancelled();
      ctx.recordProvenance('standalone://catalog/pricing', 'read_only', {});
      return new UepTable(['sku', 'unit_usd'], [['SKU-10', 25.0], ['SKU-20', 40.0], ['SKU-30', 12.5]]);
    },
  });
}

if (process.argv[2] && process.argv[3]) {
  const sdk = buildPricingProvider();
  const addr = await sdk.bindAndStart('127.0.0.1', 0);
  const rev = await sdk.registerWithRegistry(process.argv[2], 'ts_pricing_1', addr, process.argv[3]);
  console.log(`READY_TS ${addr} rev=${rev}`);
  // Keep alive cleanly until terminated
  process.stdin.resume();
}
