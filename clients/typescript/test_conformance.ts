// Independent TypeScript Wire Conformance & Live 5-Process TCP Interoperability Suite
// Run with Node v24+: node clients/typescript/test_conformance.ts

import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { spawn, type ChildProcess } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  decodeEnvelope,
  encodeEnvelope,
  MSG_CLOSE,
  MSG_FLOW_CREDIT,
  MSG_PING,
  UepProtocolError,
  UepTypeScriptClient,
  writeVaruint,
} from './uep_client.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..', '..');

function writeVstr(s: string): Buffer {
  const b = Buffer.from(s, 'utf8');
  return Buffer.concat([writeVaruint(b.length), b]);
}

function makeHmacToken(secret: string, principalId: string, tenant: string, scopes: string[], ttl = 300): string {
  const exp = Math.floor(Date.now() / 1000) + ttl;
  const sc = scopes.join(',');
  const body = `uep1.${principalId}.${tenant}.${exp}.${sc}`;
  const sig = crypto.createHmac('sha256', Buffer.from(secret, 'utf8')).update(body).digest('hex');
  return `${body}.${sig}`;
}

function runWireVectorChecks(): void {
  const vecs = JSON.parse(fs.readFileSync(path.join(ROOT, 'conformance', 'vectors.json'), 'utf8'));
  let checked = 0;

  for (const v of vecs.wire_vectors) {
    const raw = Buffer.from(v.hex, 'hex');
    const dec = decodeEnvelope(raw);
    assert.equal(dec.correlationId, v.correlation_id);
    if (v.msg_type === 'Ping') {
      const re = encodeEnvelope(MSG_PING, v.correlation_id, writeVaruint(v.nonce));
      assert.equal(re.toString('hex'), v.hex);
      assert.equal(dec.msg.nonce, v.nonce);
    } else if (v.msg_type === 'FlowCredit') {
      const re = encodeEnvelope(MSG_FLOW_CREDIT, v.correlation_id, writeVaruint(v.credits));
      assert.equal(re.toString('hex'), v.hex);
      assert.equal(dec.msg.credits, v.credits);
    } else if (v.msg_type === 'Close') {
      const re = encodeEnvelope(MSG_CLOSE, v.correlation_id, writeVstr(v.reason));
      assert.equal(re.toString('hex'), v.hex);
      assert.equal(dec.msg.reason, v.reason);
    }
    checked++;
  }

  for (const mv of vecs.malformed_wire_vectors) {
    const raw = Buffer.from(mv.hex, 'hex');
    assert.throws(
      () => decodeEnvelope(raw),
      (err: unknown) => err instanceof UepProtocolError && err.code === mv.expected_error,
      `Malformed vector ${mv.name} should fail with ${mv.expected_error}`,
    );
    checked++;
  }

  console.log(`[TypeScript Conformance] Wire vectors & malformed frames passed (${checked} checks).`);
}

function findUepCli(): string {
  const exe = process.platform === 'win32' ? 'uep-cli.exe' : 'uep-cli';
  for (const profile of ['debug', 'release']) {
    const candidate = path.join(ROOT, 'target', profile, exe);
    if (fs.existsSync(candidate)) return candidate;
  }
  throw new Error('uep-cli binary not built; run `cargo build -p uep-cli` first');
}

function spawnListening(bin: string, args: string[]): Promise<{ proc: ChildProcess; addr: string }> {
  return new Promise((resolve, reject) => {
    const proc = spawn(bin, args, { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'] });
    let buf = '';
    const onData = (d: Buffer) => {
      buf += d.toString('utf8');
      for (const line of buf.split(/\r?\n/)) {
        if (line.startsWith('READY ')) {
          proc.stdout?.off('data', onData);
          resolve({ proc, addr: line.slice('READY '.length).trim() });
          return;
        }
      }
    };
    proc.stdout?.on('data', onData);
    proc.on('exit', (code) => reject(new Error(`${args[0]} exited early (${code}): ${buf}`)));
  });
}

async function runLiveTcpConformance(): Promise<void> {
  const bin = findUepCli();
  const procs: ChildProcess[] = [];
  const secret = 'uep-phase2-local-dev-hmac-secret-32b';

  try {
    const reg = await spawnListening(bin, ['serve-registry', '127.0.0.1:0']);
    procs.push(reg.proc);
    const p1 = await spawnListening(bin, ['serve-provider-memdb', '127.0.0.1:0', reg.addr]);
    procs.push(p1.proc);
    const p2 = await spawnListening(bin, ['serve-provider-ds', '127.0.0.1:0', reg.addr]);
    procs.push(p2.proc);
    const rt = await spawnListening(bin, ['serve-runtime', '127.0.0.1:0', reg.addr]);
    procs.push(rt.proc);

    const [host, portStr] = rt.addr.split(':');
    const port = Number(portStr);

    // 1. Tampered token MUST fail closed with UEP-E300
    const badClient = new UepTypeScriptClient();
    await badClient.connect(host, port);
    await assert.rejects(
      () => badClient.handshake('ts-evil', 'uep1.alice.t1.9999999999.memdb:read.deadbeef'),
      (err: unknown) => err instanceof UepProtocolError && err.code === 'UEP-E300',
    );
    badClient.close();

    // 2. Valid authenticated session: Discover -> Stream Execute Join+Keep -> InspectRef -> DropRef -> Ping
    const tok = makeHmacToken(secret, 'ts_alice', 't_ts', ['memdb:read', 'ds:read']);
    const client = new UepTypeScriptClient();
    await client.connect(host, port);
    const ack = await client.handshake('ts-client', tok);
    assert.equal(ack.principalId, 'ts_alice');

    const disc = await client.discover();
    assert.ok(disc.capabilities.length >= 2);

    const chunks: any[] = [];
    const vecs = JSON.parse(fs.readFileSync(path.join(ROOT, 'conformance', 'vectors.json'), 'utf8'));
    for (const fx of vecs.valid_scripts) {
      const r = await client.execute(fx.script, true, (c) => chunks.push(c));
      assert.equal(r.status, 'Completed', `${fx.name}: ${JSON.stringify(r.error)}`);
    }
    for (const fx of vecs.invalid_scripts) {
      const r = await client.execute(fx.script);
      assert.equal(r.status, 'Failed', `${fx.name} unexpectedly succeeded`);
      assert.equal(r.error?.code, fx.expected_error);
    }

    const refResp = await client.execute('return read ds.load(name="events_10k") | keep(ttl=120)', true, (c) => chunks.push(c));
    assert.equal(refResp.status, 'Completed');
    assert.ok(chunks.length >= 1, 'Expected at least 1 StreamChunk');
    const val = refResp.value as Record<string, any>;
    assert.ok(val?.id?.startsWith('ref_'));

    const insp = await client.inspectRef(val.id);
    assert.equal(insp.ok, true);
    const dropped = await client.dropRef(val.id);
    assert.equal(dropped, true);
    assert.equal(await client.ping(77), 77);
    client.close();

    console.log('[TypeScript Conformance] Live 5-process cross-language TCP interoperability passed!');
  } finally {
    for (const p of procs) {
      try {
        p.kill();
      } catch {
        // ignore
      }
    }
  }
}

runWireVectorChecks();
await runLiveTcpConformance();
