const assert = require('node:assert/strict');
const { runNpmConformance } = require('../dist/index.cjs');

(async () => {
  const rep = await runNpmConformance();
  assert.equal(rep.passed, true);
  console.log('@ueprotocol/conformance smoke.cjs PASS', rep.details.join(' '));
})();
