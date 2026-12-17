import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { mapCliArgs, runUepCli } from '../dist/index.mjs';

assert.deepEqual(mapCliArgs(['discover', '--readonly', 'users']), ['contracts', '--readonly', 'users']);
assert.equal(runUepCli(['--version']), 0);

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'uep_cli_pkg_'));
try {
  const proj = path.join(tmp, 'my-project');
  const outInit = execFileSync(process.execPath, ['dist/bin.mjs', 'init', proj], { encoding: 'utf8' });
  assert.match(outInit, /@init OK/);
  const outCfg = execFileSync(process.execPath, ['dist/bin.mjs', 'config-validate', path.join(proj, 'uep.toml')], { encoding: 'utf8' });
  assert.match(outCfg, /@config OK/);
  const outExec = execFileSync(process.execPath, ['dist/bin.mjs', 'execute', path.join(proj, 'pipeline.uep')], { encoding: 'utf8' });
  assert.match(outExec, /@uep 0\.1 OK/);
  console.log('@ueprotocol/cli smoke.mjs PASS');
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
