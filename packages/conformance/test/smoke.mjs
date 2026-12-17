import assert from 'node:assert/strict';
import { runNpmConformance } from '../dist/index.mjs';

const rep = await runNpmConformance();
assert.equal(rep.passed, true);
console.log('@uep/conformance smoke.mjs PASS', rep.details.join(' '));
