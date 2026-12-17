import assert from 'node:assert/strict';
import { UepSdkClient, UepProtocolError, WIRE_MAGIC_V2, encodeValue, decodeValue } from '../dist/index.mjs';

assert.equal(WIRE_MAGIC_V2.toString('binary'), 'UEP\x02');
const [v] = decodeValue(encodeValue({ ok: true, n: 42 }), 0);
assert.equal(v.ok, true);
assert.equal(v.n, 42);

const cli = new UepSdkClient({ securityMode: 'dev_loopback' });
await assert.rejects(
  () => cli.connect('example.com', 9443),
  (e) => e instanceof UepProtocolError && e.code === 'UEP-E303',
);
const pqCli = new UepSdkClient({ securityProfile: 'UEP-PQ-Standard' });
await assert.rejects(
  () => pqCli.connect('127.0.0.1', 9443),
  (e) => e instanceof UepProtocolError && e.code === 'UEP-E303',
);
console.log('@ueprotocol/sdk smoke.mjs PASS');
