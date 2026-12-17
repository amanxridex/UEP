const assert = require('node:assert/strict');
const { RepresentationSelector, IncrementalJsonGrammar, AdaptiveHost } = require('../dist/index.cjs');

assert.equal(RepresentationSelector.select({ relevantCapCount: 1, needsRefOffload: true }).mode, 'semantic');
const g = new IncrementalJsonGrammar({ allowedOps: ['memdb.query'], requiredTopKeys: ['op'] });
assert.equal(g.validateComplete('{"table":"users"}').valid, false);

const host = new AdaptiveHost({ readonly: true });
assert.match(host.discoverContracts('query'), /@contracts count=/);
console.log('@ueprotocol/host smoke.cjs PASS');
