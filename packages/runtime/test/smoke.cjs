const assert = require('node:assert/strict');
const { resolveRuntimeBinary, runRuntimeCommand } = require('../dist/index.cjs');

const info = resolveRuntimeBinary();
assert.equal(info.sha256.length, 64);
const res = runRuntimeCommand(['config-validate', '--nonexistent-check-skip']);
assert.equal(typeof res.status, 'number');
console.log('@ueprotocol/runtime smoke.cjs PASS');
