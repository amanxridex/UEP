const assert = require('node:assert/strict');
const { mapCliArgs, runUepCli } = require('../dist/index.cjs');

assert.deepEqual(mapCliArgs([]), ['help']);
assert.equal(runUepCli(['conformance', '--profile', 'core']), 0);
console.log('@ueprotocol/cli smoke.cjs PASS');
