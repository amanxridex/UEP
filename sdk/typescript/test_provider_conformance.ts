/**
 * TypeScript Native Provider SDK conformance + live Rust Runtime <-> TS Provider test.
 * Run with Node 24+ native TS stripping: `node sdk/typescript/test_provider_conformance.ts`
 */

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { spawn, type ChildProcess } from 'node:child_process';
import assert from 'node:assert/strict';

import { UepTypeScriptClient } from '../../clients/typescript/uep_client.ts';
import {
  UepProviderSdk,
  UepTable,
  verifyTsProviderConformance,
} from './uep_provider_sdk.ts';

const ROOT = path.resolve(import.meta.dirname, '..', '..');
const DEMO_SECRET = Buffer.from('uep-phase2-local-dev-hmac-secret-32b', 'utf8');

function issueHmacToken(principalId: string, tenant: string, scopes: string[], ttl = 300): string {
  const exp = Math.floor(Date.now() / 1000) + ttl;
  const payload = `uep1.${principalId}.${tenant}.${exp}.${scopes.join(',')}`;
  const sig = crypto.createHmac('sha256', DEMO_SECRET).update(payload).digest('hex');
  return `${payload}.${sig}`;
}

function spawnRustService(exe: string, args: string[]): Promise<{ proc: ChildProcess; addr: string }> {
  return new Promise((resolve, reject) => {
    const proc = spawn(exe, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    let buf = '';
    let errBuf = '';
    proc.stderr?.on('data', (d) => { errBuf += d.toString('utf8'); });
    proc.stdout?.on('data', (d) => {
      buf += d.toString('utf8');
      const nl = buf.indexOf('\n');
      if (nl !== -1) {
        const line = buf.slice(0, nl).trim();
        if (line.startsWith('READY ')) {
          resolve({ proc, addr: line.slice('READY '.length).trim() });
        } else {
          proc.kill();
          reject(new Error(`Unexpected stdout from ${args.join(' ')}: ${line} stderr=${errBuf}`));
        }
      }
    });
    proc.on('error', reject);
  });
}

async function main(): Promise<void> {
  const sdk = new UepProviderSdk('tsledger', '0.4.0', 'ap-south')
    .capability({
      id: 'tsledger.accounts',
      effect: 'read',
      requiredScope: 'tsledger:read',
      params: [{ name: 'region', ty: 'Text', required: true }],
      returnType: 'Table',
      summary: 'Query regional ledger accounts',
      tags: ['ledger', 'finance'],
      handler: (ctx, args) => {
        ctx.checkCancelled();
        ctx.recordProvenance('ts://ledger/accounts', 'read_only', args);
        const all = [
          ['ACC-10', 'APAC', 1200],
          ['ACC-11', 'EMEA', 4500],
        ];
        const rows = args.region === '*' ? all : all.filter((r) => r[1] === args.region);
        return new UepTable(['account', 'region', 'balance'], rows);
      },
    })
    .capability({
      id: 'tsledger.post',
      effect: 'write',
      requiredScope: 'tsledger:write',
      params: [{ name: 'account', ty: 'Text', required: true }],
      returnType: 'Bool',
      requiresApproval: true,
      summary: 'Post ledger journal entry',
      handler: (ctx) => {
        ctx.checkCancelled();
        return true;
      },
    });

  const checks = await verifyTsProviderConformance(sdk);
  assert.equal(checks, 5);

  let exe = path.join(ROOT, 'target', 'debug', 'uep-cli.exe');
  if (!fs.existsSync(exe)) exe = path.join(ROOT, 'target', 'release', 'uep-cli.exe');
  assert.ok(fs.existsSync(exe), 'Build uep-cli first');

  const procs: ChildProcess[] = [];
  let stage = 'bindAndStart';
  const watchdog = setTimeout(() => {
    for (const p of procs) { try { p.kill(); } catch {} }
    console.error(`Watchdog timeout at stage: ${stage}`);
    process.exit(2);
  }, 6000);
  watchdog.unref();
  const pAddr = await sdk.bindAndStart('127.0.0.1', 0);
  try {
    stage = 'spawnRegistry';
    const reg = await spawnRustService(exe, ['serve-registry', '127.0.0.1:0']);
    procs.push(reg.proc);
    stage = 'registerWithRegistry';
    const regTok = issueHmacToken('ts_prov_1', 'sys', ['provider:register:tsledger']);
    const rev = await sdk.registerWithRegistry(reg.addr, 'ts_prov_1', pAddr, regTok);
    assert.ok(rev >= 1);

    stage = 'spawnRuntime';
    const rt = await spawnRustService(exe, ['serve-runtime', '127.0.0.1:0', reg.addr]);
    procs.push(rt.proc);

    stage = 'clientConnect';
    const [rtHost, rtPortStr] = rt.addr.split(':');
    const cli = new UepTypeScriptClient();
    await cli.connect(rtHost, Number(rtPortStr));
    try {
      stage = 'handshake';
      const cliTok = issueHmacToken('ro_ts', 'acme', ['tsledger:read']);
      await cli.handshake('ts-sdk-test', cliTok);

      stage = 'executeRead';
      const res = await cli.execute('return read tsledger.accounts(region="APAC")');
      assert.equal(res.status, 'Completed', `Unexpected error: ${JSON.stringify(res.error)}`);
      assert.equal(res.value.rows.length, 1);
      assert.equal(res.value.rows[0][0], 'ACC-10');

      stage = 'executeDeniedWrite';
      const denied = await cli.execute('return write tsledger.post(account="ACC-10")');
      assert.equal(denied.status, 'Failed');
      assert.equal(denied.error.code, 'UEP-E301');
      assert.ok(sdk.provenanceLog.length >= 1);
      stage = 'cleanup';
    } finally {
      cli.close();
    }
  } finally {
    for (const p of procs) p.kill();
    await sdk.stop();
    clearTimeout(watchdog);
  }
  console.log('[TypeScript Provider SDK] Conformance (5/5) + live Rust Runtime <-> TS Provider passed!');
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
