import assert from 'node:assert/strict';
import { RepresentationSelector, IncrementalJsonGrammar, AdaptiveHost } from '../dist/index.mjs';

assert.equal(RepresentationSelector.select({ relevantCapCount: 2 }).mode, 'direct');
assert.equal(RepresentationSelector.select({ relevantCapCount: 2, needsCrossProviderJoin: true }).mode, 'graph');
assert.equal(RepresentationSelector.select({ relevantCapCount: 0 }).status, 'clarify');

const g = new IncrementalJsonGrammar({ allowedOps: ['memdb.query'], requiredTopKeys: ['op'] });
assert.equal(g.validateComplete('{"op":"memdb.query","table":"users"}').valid, true);
assert.equal(g.validateComplete('{"op":"memdb.insert","table":"users"}').valid, false);

const host = new AdaptiveHost({ readonly: true });
const out = host.executeAdaptive({ op: 'memdb.query', table: 'users', where: { country: 'India' }, limit: 1 });
assert.equal(out.status, 0);
assert.match(out.output, /Asha/);
console.log('@ueprotocol/host smoke.mjs PASS');
