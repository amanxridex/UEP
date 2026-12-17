const assert = require('node:assert/strict');
const { UepClient, encodeEnvelope, decodeValue, encodeValue } = require('../dist/index.cjs');

assert.equal(typeof UepClient, 'function');
assert.equal(typeof encodeEnvelope, 'function');
const [decoded] = decodeValue(encodeValue([1, 'uep']), 0);
assert.deepEqual(decoded, [1, 'uep']);
console.log('@ueprotocol/sdk smoke.cjs PASS');
