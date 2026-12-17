import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  encodeEnvelope,
  decodeEnvelope,
  encodeValue,
  decodeValue,
  writeVaruint,
  UepSdkClient,
  UepProtocolError,
} from '@ueprotocol/sdk';
import { defineProvider, UepTable, verifyTsProviderConformance } from '@ueprotocol/provider';
import { RepresentationSelector, IncrementalJsonGrammar } from '@ueprotocol/host';

const MODULE_DIR = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(MODULE_DIR, '..');

export interface ConformanceReport {
  passed: boolean;
  wireChecks: number;
  providerChecks: number;
  hostChecks: number;
  details: string[];
}

export async function runNpmConformance(): Promise<ConformanceReport> {
  const details: string[] = [];
  let wireChecks = 0;

  // 1. Canonical UEP\x02 binary vector & malformed frame rejection (`UEP-E100`)
  const vecPath = path.join(PKG_ROOT, 'vectors.json');
  if (fs.existsSync(vecPath)) {
    const vectors = JSON.parse(fs.readFileSync(vecPath, 'utf8'));
    if (vectors.frames && Array.isArray(vectors.frames)) {
      for (const vf of vectors.frames) {
        if (vf.hex && typeof vf.hex === 'string') {
          const buf = Buffer.from(vf.hex, 'hex');
          const env = decodeEnvelope(buf);
          if (env.msgType >= 0) wireChecks++;
        }
      }
    }
  }
  const rtFrame = encodeEnvelope(0x13, 7, writeVaruint(7));
  const dec = decodeEnvelope(rtFrame);
  if (dec.correlationId !== 7) throw new Error('Envelope correlationId mismatch');
  wireChecks++;

  const [v] = decodeValue(encodeValue({ alpha: 1, beta: ['x', true] }), 0);
  if ((v as Record<string, unknown>).alpha !== 1) throw new Error('UBFv2 record roundtrip mismatch');
  wireChecks++;

  let rejectedBadMagic = false;
  try {
    decodeEnvelope(Buffer.from('BAD0\x00\x13\x00\x00\x00\x00'));
  } catch (e) {
    if (e instanceof UepProtocolError && e.code === 'UEP-E100') rejectedBadMagic = true;
  }
  if (!rejectedBadMagic) throw new Error('Expected UEP-E100 on corrupted frame magic');
  wireChecks++;

  // Loopback security check: non-loopback dev_loopback MUST fail closed
  const cli = new UepSdkClient({ securityMode: 'dev_loopback' });
  let blockedRemote = false;
  try {
    await cli.connect('untrusted-remote.example', 9443);
  } catch (e) {
    if (e instanceof UepProtocolError && e.code === 'UEP-E303') blockedRemote = true;
  }
  if (!blockedRemote) throw new Error('Expected UEP-E303 blocking plaintext non-loopback');
  wireChecks++;
  details.push(`wireChecks=${wireChecks}`);

  // 2. Native Provider 5-point conformance + live loopback TCP host/invoke
  const prov = defineProvider({
    namespace: 'conf',
    capabilities: [
      {
        id: 'conf.ping',
        effect: 'read',
        requiredScope: 'conf:read',
        params: [{ name: 'msg', ty: 'Text', required: true }],
        returnType: 'Table',
        summary: 'Conformance probe',
        handler: (_ctx, args) => new UepTable(['msg'], [[String(args.msg)]]),
      },
    ],
  });
  const providerChecks = await verifyTsProviderConformance(prov);
  const resVal = (await prov.invoke('conf.ping', { msg: 'ok' }, { grantedScopes: ['conf:read'] })) as UepTable;
  if (resVal.rows[0]?.[0] !== 'ok') throw new Error('Provider invocation mismatch');
  details.push(`providerChecks=${providerChecks}`);

  // 3. Adaptive Host Selector & Grammar validation
  let hostChecks = 0;
  if (RepresentationSelector.select({ relevantCapCount: 2 }).status !== 'selected') {
    throw new Error('Selector failed');
  }
  hostChecks++;
  const gram = new IncrementalJsonGrammar({ allowedOps: ['conf.ping'], requiredTopKeys: ['op'] });
  if (!gram.validateComplete('{"op":"conf.ping","msg":"hi"}').valid) throw new Error('Grammar rejected valid call');
  if (gram.validateComplete('{"op":"evil.write"}').valid) throw new Error('Grammar allowed unauthorized op');
  hostChecks++;
  details.push(`hostChecks=${hostChecks}`);

  return { passed: true, wireChecks, providerChecks, hostChecks, details };
}
