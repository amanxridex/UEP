import assert from 'node:assert/strict';
import { resolveRuntimeBinary, runRuntimeCommand, UepRuntimeIntegrityError } from '../dist/index.mjs';

const info = resolveRuntimeBinary();
assert.equal(info.sha256.length, 64);
const res = runRuntimeCommand(['conformance', '--profile', 'core']);
assert.equal(res.status, 0);
assert.match(res.stdout, /@conformance PASS/);
assert.equal(typeof UepRuntimeIntegrityError, 'function');
console.log('@ueprotocol/runtime smoke.mjs PASS sha256=' + info.sha256.slice(0, 12));
