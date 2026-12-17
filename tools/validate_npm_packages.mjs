#!/usr/bin/env node
/**
 * Phase 8E Independent npm Package Validation, Clean-Dir Installation & Security Tarball Audit.
 *
 * 1. Packs all 6 packages into an isolated temporary staging dir via `npm pack`
 * 2. Audits every `.tgz` file list (via tar/npm pack --json) for forbidden private paths & secret patterns
 * 3. Computes deterministic SHA-256 & byte sizes for every package tarball
 * 4. Installs all 6 packed tarballs into a completely clean outside-workspace directory
 * 5. Tests ESM, CJS, live TCP provider/SDK wire framing, adaptive host, CLI execution, conformance, and uninstall
 * 6. Records `NPM_PUBLICATION_MANIFEST.json` for owner review before any `npm publish`
 */

import assert from 'node:assert/strict';
import cp from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const PACKAGES = ['sdk', 'provider', 'runtime', 'host', 'cli', 'conformance'];

const FORBIDDEN_PATH_TOKENS = [
  '.git', '.env', '.pem', '.key', '.p12', '.vlt', 'TECHNICAL_DISCLOSURES',
  'eval-lab', 'crates/', 'scripts/', 'formal/', 'SECURITY_AUDIT_PACKAGE',
  'NVIDIA_EVALUATION', 'src/',
];
const SECRET_PATTERNS = [
  /nvapi-[A-Za-z0-9_-]{12,}/,
  /ghp_[A-Za-z0-9]{12,}/,
  /npm_[A-Za-z0-9]{12,}/,
  /AKIA[0-9A-Z]{16}/,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
];
const FORBIDDEN_DEPS = [
  '@modelcontextprotocol', 'mcp', 'codemode', '@cloudflare/codemode',
  'openai', '@langchain', 'langchain', 'json-rpc', 'openapi',
];

function run(cmd, args, cwd) {
  const useShell = process.platform === 'win32' && (cmd === 'npm' || cmd.endsWith('.cmd'));
  const res = cp.spawnSync(cmd, args, { cwd, encoding: 'utf8', shell: useShell });
  if (res.status !== 0) {
    throw new Error(`Command failed (${cmd} ${args.join(' ')}) in ${cwd}:\n${res.stdout}\n${res.stderr}`);
  }
  return res.stdout;
}

function inspectTarball(tgzPath) {
  const py = `
import json, tarfile, sys
out = []
with tarfile.open(sys.argv[1], 'r:gz') as tf:
    for m in tf.getmembers():
        if m.isfile():
            raw = tf.extractfile(m).read()
            text = None if m.name.endswith('.exe') else raw.decode('utf-8', errors='replace')
            out.append({'path': m.name.removeprefix('package/'), 'bytes': m.size, 'text': text})
print(json.dumps(out))
`;
  const res = cp.spawnSync('python', ['-c', py, tgzPath], { encoding: 'utf8' });
  if (res.status !== 0) {
    throw new Error(`Failed to inspect tarball ${tgzPath}: ${res.stderr}`);
  }
  return JSON.parse(res.stdout);
}

function main() {
  const skipPack = process.argv.includes('--no-pack');
  if (skipPack) {
    run('npm', ['test', '--workspaces'], ROOT);
    console.log('@npm-validate workspace tests PASS');
    return;
  }

  const stageDir = fs.mkdtempSync(path.join(os.tmpdir(), 'uep_npm_pack_stage_'));
  const cleanAppDir = fs.mkdtempSync(path.join(os.tmpdir(), 'uep_npm_clean_consumer_'));
  const tarballs = [];
  const manifestPackages = [];

  try {
    for (const pkg of PACKAGES) {
      const pDir = path.join(ROOT, 'packages', pkg);
      const pj = JSON.parse(fs.readFileSync(path.join(pDir, 'package.json'), 'utf8'));

      // Verify zero forbidden dependencies
      for (const sec of ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies']) {
        const deps = Object.keys(pj[sec] ?? {});
        for (const d of deps) {
          assert(!FORBIDDEN_DEPS.some((f) => d.toLowerCase().includes(f)), `Forbidden dep ${d} in ${pj.name}`);
        }
      }

      const tgzName = run('npm', ['pack', '--pack-destination', stageDir], pDir).trim().split(/\r?\n/).pop();
      const tgzPath = path.join(stageDir, tgzName);
      const tgzBytes = fs.readFileSync(tgzPath);
      const tgzSha = crypto.createHash('sha256').update(tgzBytes).digest('hex');
      const members = inspectTarball(tgzPath);
      const fileList = members.map((m) => m.path);
      const unpackedSize = members.reduce((s, m) => s + m.bytes, 0);
      assert(fileList.length > 0, `Empty tarball for ${pj.name}`);

      // Assert zero disallowed paths and zero secret patterns inside the actual packed tarball!
      for (const m of members) {
        const f = m.path;
        assert(!FORBIDDEN_PATH_TOKENS.some((bad) => f.startsWith(bad) || f.includes(`/${bad}`)), `Disallowed file ${f} in ${pj.name}`);
        if (m.text !== null) {
          for (const rx of SECRET_PATTERNS) {
            assert(!rx.test(m.text), `Secret match in packed archive ${pj.name}:${f}`);
          }
        }
      }
      tarballs.push({ name: pj.name, tgzPath });

      manifestPackages.push({
        name: pj.name,
        version: pj.version,
        private_in_repo: Boolean(pj.private),
        license: pj.license,
        dependencies: Object.keys(pj.dependencies ?? {}),
        file_count: fileList.length,
        files: fileList,
        tarball_filename: tgzName,
        tarball_bytes: tgzBytes.length,
        tarball_sha256: tgzSha,
        unpacked_size_bytes: unpackedSize,
        supported_platforms: pkg === 'runtime' || pkg === 'cli' || pkg === 'host'
          ? ['win32-x64 (verified binary)', 'other OS via UEP_RUNTIME_BIN']
          : ['any Node >= 20 OS (pure ESM/CJS)'],
        public_tag_when_approved: 'beta',
      });
      // Run npm publish --dry-run inside an isolated temp copy (preserving private:true in repo until owner approval!)
      const pubDryDir = fs.mkdtempSync(path.join(os.tmpdir(), 'uep_pub_dry_'));
      try {
        cp.spawnSync('tar', ['-xzf', tgzPath, '-C', pubDryDir], { encoding: 'utf8' });
        const unpk = path.join(pubDryDir, 'package');
        const upj = JSON.parse(fs.readFileSync(path.join(unpk, 'package.json'), 'utf8'));
        delete upj.private;
        fs.writeFileSync(path.join(unpk, 'package.json'), JSON.stringify(upj, null, 2) + '\n', 'utf8');
        run('npm', ['publish', '--dry-run', '--access', 'public', '--tag', 'beta'], unpk);
      } finally {
        fs.rmSync(pubDryDir, { recursive: true, force: true });
      }
      console.log(`[npm-pack] ${pj.name}@${pj.version}: ${fileList.length} files, ${tgzBytes.length}B tgz, sha256=${tgzSha.slice(0, 12)}... (publish --dry-run OK)`);
    }

    // Install all 6 tarballs into a completely clean outside-workspace directory!
    fs.writeFileSync(
      path.join(cleanAppDir, 'package.json'),
      JSON.stringify({ name: 'clean-consumer-verify', private: true, type: 'module' }, null, 2),
      'utf8',
    );
    run('npm', ['install', '--offline', '--no-audit', '--no-fund', ...tarballs.map((t) => t.tgzPath)], cleanAppDir);

    // Run clean consumer ESM verification inside isolated directory
    const esmConsumer = `
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { UepSdkClient, encodeValue, decodeValue } from '@ueprotocol/sdk';
import { defineProvider, UepTable, verifyTsProviderConformance } from '@ueprotocol/provider';
import { resolveRuntimeBinary } from '@ueprotocol/runtime';
import { AdaptiveHost, RepresentationSelector, IncrementalJsonGrammar } from '@ueprotocol/host';
import { runNpmConformance } from '@ueprotocol/conformance';

const bin = resolveRuntimeBinary();
assert.equal(bin.sha256.length, 64);

const conf = await runNpmConformance();
assert.equal(conf.passed, true);

// Live TCP provider + SDK malformed/valid loopback frame sanity check
const prov = defineProvider({
  namespace: 'beta',
  capabilities: [{
    id: 'beta.echo',
    effect: 'read',
    requiredScope: 'beta:read',
    params: [{ name: 'q', ty: 'Text', required: true }],
    returnType: 'Table',
    summary: 'Beta echo',
    handler: (_ctx, a) => new UepTable(['q'], [[String(a.q)]]),
  }],
});
assert.equal(await verifyTsProviderConformance(prov), 5);
const addr = await prov.bindAndStart('127.0.0.1', 0);
assert.match(addr, /^127\\.0\\.0\\.1:\\d+$/);
await prov.stop();

// Adaptive host execution end-to-end against bundled verified native runtime
assert.equal(RepresentationSelector.select({ relevantCapCount: 2 }).mode, 'direct');
const host = new AdaptiveHost({ readonly: true });
const r1 = host.executeAdaptive({ op: 'memdb.query', table: 'users', where: { country: 'India' }, limit: 1 });
assert.equal(r1.status, 0);
assert.match(r1.output, /Asha/);

const rJoin = host.executeAdaptive({ op: 'join_agg', target: 'customers', where: { status: 'unpaid' }, by: ['region'], agg: ['cnt'] });
assert.equal(rJoin.status, 0);
assert.match(rJoin.output, /APAC/);

// CLI bin verification inside isolated dir
const cliBin = path.resolve('node_modules/.bin/' + (process.platform === 'win32' ? 'uep.cmd' : 'uep'));
const ver = execFileSync(cliBin, ['--version'], { encoding: 'utf8', shell: true });
assert.match(ver, /0\\.8\\.0-beta\\.1/);
const projDir = path.resolve('demo-proj');
execFileSync(cliBin, ['init', projDir], { encoding: 'utf8', shell: true });
const execOut = execFileSync(cliBin, ['execute', path.join(projDir, 'pipeline.uep')], { encoding: 'utf8', shell: true });
assert.match(execOut, /@uep 0\\.1 OK/);

console.log('@clean_consumer PASS');
`;
    fs.writeFileSync(path.join(cleanAppDir, 'verify.mjs'), esmConsumer, 'utf8');
    console.log(run(process.execPath, ['verify.mjs'], cleanAppDir).trim());

    const cjsConsumer = `
const assert = require('node:assert/strict');
const { UepClient, encodeEnvelope } = require('@ueprotocol/sdk');
const { defineProvider, verifyTsProviderConformance } = require('@ueprotocol/provider');
const { resolveRuntimeBinary } = require('@ueprotocol/runtime');
const { AdaptiveHost } = require('@ueprotocol/host');
const { runNpmConformance } = require('@ueprotocol/conformance');
assert.equal(typeof UepClient, 'function');
assert.equal(typeof encodeEnvelope, 'function');
assert.equal(typeof defineProvider, 'function');
assert.equal(typeof resolveRuntimeBinary, 'function');
assert.equal(typeof AdaptiveHost, 'function');
assert.equal(typeof runNpmConformance, 'function');
console.log('@clean_consumer_cjs PASS');
`;
    fs.writeFileSync(path.join(cleanAppDir, 'verify.cjs'), cjsConsumer, 'utf8');
    console.log(run(process.execPath, ['verify.cjs'], cleanAppDir).trim());

    // Verify clean uninstallation
    run('npm', ['uninstall', '@ueprotocol/conformance', '@ueprotocol/cli', '@ueprotocol/host', '@ueprotocol/sdk', '@ueprotocol/provider', '@ueprotocol/runtime'], cleanAppDir);
    assert(!fs.existsSync(path.join(cleanAppDir, 'node_modules', '@ueprotocol', 'sdk')), 'Uninstall failed');
    console.log('@clean_uninstall PASS');

    const manifestOut = {
      schema: 'uep-npm-publication-manifest-v1',
      status: 'READY_FOR_OWNER_APPROVAL_NOT_PUBLISHED',
      npm_whoami_observed: 'amanx9',
      requested_npm_username: 'ueprotocol',
      requested_scope: '@ueprotocol',
      scope_registry_check: 'E404 Not Found on registry.npmjs.org (must create/claim org @ueprotocol or login as ueprotocol)',
      public_tag: 'beta',
      packages: manifestPackages,
    };
    const mJson = JSON.stringify(manifestOut, null, 2) + '\n';
    fs.writeFileSync(path.join(ROOT, 'NPM_PUBLICATION_MANIFEST.json'), mJson, 'utf8');
    fs.writeFileSync(path.join(ROOT, 'PUBLIC_PACKAGE_MANIFEST.json'), mJson, 'utf8');
    console.log('WROTE NPM_PUBLICATION_MANIFEST.json & PUBLIC_PACKAGE_MANIFEST.json');
  } finally {
    fs.rmSync(stageDir, { recursive: true, force: true });
    fs.rmSync(cleanAppDir, { recursive: true, force: true });
  }
}

main();
