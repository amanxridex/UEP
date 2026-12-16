/**
 * UEP Native Provider SDK for TypeScript / Node.js (Phase 4C).
 *
 * Independent reference SDK enabling any TypeScript/Node.js service to build,
 * validate, register, and serve native UEP capabilities over the `UEP\x02` wire
 * protocol (and optional TLS) without MCP, OpenAPI, or JSON-RPC dependencies.
 */

import * as net from 'node:net';
import * as tls from 'node:tls';
import * as zlib from 'node:zlib';

export const WIRE_MAGIC_V2 = Buffer.from([0x55, 0x45, 0x50, 0x02]);
export const MODE_UBF_V2 = 0x00;
export const FLAG_COMPRESSED = 0x04;
export const MAX_WIRE_FRAME_BYTES = 16 * 1024 * 1024;
export const MAX_DECOMPRESSED_BYTES = 32 * 1024 * 1024;

export const MSG_PROVIDER_REGISTER = 0x03;
export const MSG_PROVIDER_REGISTER_ACK = 0x04;
export const MSG_PROVIDER_INVOKE = 0x0A;
export const MSG_PROVIDER_INVOKE_RESULT = 0x0B;
export const MSG_PING = 0x13;
export const MSG_PONG = 0x14;
export const MSG_CLOSE = 0x15;
export const MSG_CONTROL_HEALTH = 0x21;
export const MSG_CONTROL_ACK = 0x22;

export const VTAG_NULL = 0x00;
export const VTAG_BOOL = 0x01;
export const VTAG_INT = 0x02;
export const VTAG_FLOAT = 0x03;
export const VTAG_TEXT = 0x04;
export const VTAG_BYTES = 0x05;
export const VTAG_LIST = 0x06;
export const VTAG_RECORD = 0x07;
export const VTAG_TABLE = 0x08;

export class UepProviderError extends Error {
  public readonly code: string;
  public readonly retryable: boolean;
  constructor(code: string, message: string, retryable = false) {
    super(`[${code}] ${message}`);
    this.name = 'UepProviderError';
    this.code = code;
    this.retryable = retryable;
  }
}

export class UepTable {
  public readonly columns: string[];
  public readonly rows: unknown[][];
  constructor(columns: string[], rows: unknown[][]) {
    this.columns = columns;
    this.rows = rows;
  }
}

export interface ParamSpec {
  name: string;
  ty: string;
  required?: boolean;
  defaultVal?: unknown;
}

export interface CapabilityDef {
  id: string;
  version: string;
  effect: 'read' | 'write';
  requiredScope: string;
  params: ParamSpec[];
  returnType: string;
  idempotent: boolean;
  summary: string;
  aliases: string[];
  dependsOn: string[];
  tags: string[];
  requiresApproval: boolean;
  handler: (ctx: InvocationContext, args: Record<string, unknown>) => unknown | Promise<unknown>;
}

export interface ProvenanceRecord {
  timestampMs: number;
  capabilityId: string;
  principalId: string;
  sourceUri: string;
  mode: string;
  summary: string;
}

export class InvocationContext {
  public readonly capabilityId: string;
  public readonly principalId: string;
  public readonly deadlineMs: number;
  private readonly cancelledRef: { cancelled: boolean };
  public readonly provenance: ProvenanceRecord[] = [];
  private readonly startedAt: number = Date.now();

  constructor(
    capabilityId: string,
    principalId: string,
    deadlineMs: number,
    cancelledRef: { cancelled: boolean },
  ) {
    this.capabilityId = capabilityId;
    this.principalId = principalId;
    this.deadlineMs = deadlineMs;
    this.cancelledRef = cancelledRef;
  }

  public checkCancelled(): void {
    if (this.cancelledRef.cancelled) {
      throw new UepProviderError('UEP-E402', 'Invocation cancelled');
    }
    if (this.deadlineMs > 0 && Date.now() - this.startedAt > this.deadlineMs) {
      throw new UepProviderError('UEP-E401', 'Provider execution deadline exceeded', true);
    }
  }

  public recordProvenance(sourceUri: string, mode: string, summary: unknown): void {
    this.provenance.push({
      timestampMs: Date.now(),
      capabilityId: this.capabilityId,
      principalId: this.principalId,
      sourceUri,
      mode,
      summary: typeof summary === 'string' ? summary : JSON.stringify(summary),
    });
  }
}

function writeVaruint(n: number | bigint): Buffer {
  let v = typeof n === 'bigint' ? n : BigInt(n);
  const out: number[] = [];
  while (true) {
    const b = Number(v & 0x7Fn);
    v >>= 7n;
    if (v === 0n) {
      out.push(b);
      break;
    }
    out.push(b | 0x80);
  }
  return Buffer.from(out);
}

function zigzagEncode(n: number | bigint): bigint {
  const x = typeof n === 'bigint' ? n : BigInt(n);
  return x >= 0n ? (x << 1n) : ((-x << 1n) - 1n);
}

function zigzagDecode(n: bigint): number {
  const val = (n & 1n) !== 0n ? -((n >> 1n) + 1n) : (n >> 1n);
  return Number(val);
}

function writeVstr(s: string): Buffer {
  const b = Buffer.from(s, 'utf8');
  return Buffer.concat([writeVaruint(b.length), b]);
}

class BufCursor {
  private pos = 0;
  private readonly buf: Buffer;
  constructor(buf: Buffer) {
    this.buf = buf;
  }
  remaining(): number {
    return this.buf.length - this.pos;
  }
  readU8(): number {
    if (this.pos >= this.buf.length) throw new UepProviderError('UEP-E100', 'EOF reading u8');
    return this.buf[this.pos++];
  }
  readBytes(len: number): Buffer {
    if (len < 0 || this.pos + len > this.buf.length) {
      throw new UepProviderError('UEP-E100', 'Unexpected EOF in UBFv2 payload');
    }
    const s = this.buf.subarray(this.pos, this.pos + len);
    this.pos += len;
    return s;
  }
  readVaruintBig(): bigint {
    let result = 0n;
    let shift = 0n;
    for (let i = 0; i < 10; i++) {
      const b = BigInt(this.readU8());
      result |= (b & 0x7Fn) << shift;
      if ((b & 0x80n) === 0n) return result;
      shift += 7n;
    }
    throw new UepProviderError('UEP-E100', 'Varint overflow');
  }
  readVaruint(): number {
    return Number(this.readVaruintBig());
  }
  readVstr(): string {
    const n = this.readVaruint();
    if (n > 1_000_000 || n > this.remaining()) {
      throw new UepProviderError('UEP-E100', 'String length exceeds frame');
    }
    return this.readBytes(n).toString('utf8');
  }
}

export function encodeValueV2(v: unknown): Buffer {
  if (v === null || v === undefined) return Buffer.from([VTAG_NULL]);
  if (typeof v === 'boolean') return Buffer.from([VTAG_BOOL, v ? 1 : 0]);
  if (typeof v === 'number' && Number.isInteger(v)) {
    return Buffer.concat([Buffer.from([VTAG_INT]), writeVaruint(zigzagEncode(v))]);
  }
  if (typeof v === 'number') {
    const b = Buffer.alloc(9);
    b[0] = VTAG_FLOAT;
    b.writeDoubleBE(v, 1);
    return b;
  }
  if (typeof v === 'string') {
    return Buffer.concat([Buffer.from([VTAG_TEXT]), writeVstr(v)]);
  }
  if (Buffer.isBuffer(v)) {
    return Buffer.concat([Buffer.from([VTAG_BYTES]), writeVaruint(v.length), v]);
  }
  if (v instanceof UepTable) {
    const parts: Buffer[] = [
      Buffer.from([VTAG_TABLE]),
      writeVaruint(v.columns.length),
      ...v.columns.map(writeVstr),
      writeVaruint(v.rows.length),
    ];
    if (v.rows.length > 0) {
      parts.push(writeVaruint(0)); // empty shared dict; COL_MIXED preserves full fidelity
      for (let c = 0; c < v.columns.length; c++) {
        parts.push(Buffer.from([0x05, 0x00])); // COL_MIXED, has_nulls=0
        for (let r = 0; r < v.rows.length; r++) {
          parts.push(encodeValueV2(v.rows[r][c]));
        }
      }
    }
    return Buffer.concat(parts);
  }
  if (Array.isArray(v)) {
    return Buffer.concat([Buffer.from([VTAG_LIST]), writeVaruint(v.length), ...v.map(encodeValueV2)]);
  }
  if (typeof v === 'object') {
    const entries = Object.entries(v as Record<string, unknown>);
    const parts: Buffer[] = [Buffer.from([VTAG_RECORD]), writeVaruint(entries.length)];
    for (const [k, val] of entries) {
      parts.push(writeVstr(k), encodeValueV2(val));
    }
    return Buffer.concat(parts);
  }
  throw new UepProviderError('UEP-E202', `Unsupported JS/TS value type: ${typeof v}`);
}

export function decodeValueV2(cur: BufCursor, depth = 0): unknown {
  if (depth > 64) throw new UepProviderError('UEP-E100', 'Nesting depth exceeded');
  const tag = cur.readU8();
  switch (tag) {
    case VTAG_NULL: return null;
    case VTAG_BOOL: return cur.readU8() !== 0;
    case VTAG_INT: return zigzagDecode(cur.readVaruintBig());
    case VTAG_FLOAT: return cur.readBytes(8).readDoubleBE(0);
    case VTAG_TEXT: return cur.readVstr();
    case VTAG_BYTES: return cur.readBytes(cur.readVaruint());
    case VTAG_LIST: {
      const n = cur.readVaruint();
      const arr: unknown[] = [];
      for (let i = 0; i < n; i++) arr.push(decodeValueV2(cur, depth + 1));
      return arr;
    }
    case VTAG_RECORD: {
      const n = cur.readVaruint();
      const obj: Record<string, unknown> = {};
      for (let i = 0; i < n; i++) obj[cur.readVstr()] = decodeValueV2(cur, depth + 1);
      return obj;
    }
    default:
      throw new UepProviderError('UEP-E100', `Unsupported value tag 0x${tag.toString(16)} in provider request`);
  }
}

function packFrame(msgType: number, body: Buffer): Buffer {
  let flags = MODE_UBF_V2;
  let payload = body;
  if (body.length > 256) {
    const comp = zlib.deflateSync(body, { level: 1 });
    if (comp.length < body.length) {
      flags |= FLAG_COMPRESSED;
      payload = comp;
    }
  }
  const hdr = Buffer.alloc(10);
  WIRE_MAGIC_V2.copy(hdr, 0);
  hdr[4] = flags;
  hdr[5] = msgType;
  hdr.writeUInt32BE(payload.length, 6);
  return Buffer.concat([hdr, payload]);
}

function tryPopFrame(buf: Buffer): { msgType: number; payload: Buffer; consumed: number } | null {
  if (buf.length < 10) return null;
  if (!buf.subarray(0, 4).equals(WIRE_MAGIC_V2)) {
    throw new UepProviderError('UEP-E100', 'Invalid wire magic');
  }
  const flags = buf[4];
  const msgType = buf[5];
  const plen = buf.readUInt32BE(6);
  if (plen > MAX_WIRE_FRAME_BYTES) {
    throw new UepProviderError('UEP-E100', 'Frame exceeds max size');
  }
  if (buf.length < 10 + plen) return null;
  let payload = buf.subarray(10, 10 + plen);
  if ((flags & FLAG_COMPRESSED) !== 0) {
    payload = zlib.inflateSync(payload, { maxOutputLength: MAX_DECOMPRESSED_BYTES });
  }
  return { msgType, payload, consumed: 10 + plen };
}

function typeMatches(val: unknown, expected: string): boolean {
  if (expected === 'Any' || expected === '') return true;
  if (val === null || val === undefined) return expected === 'Null';
  if (expected === 'Bool') return typeof val === 'boolean';
  if (expected === 'Int') return typeof val === 'number' && Number.isInteger(val);
  if (expected === 'Float') return typeof val === 'number';
  if (expected === 'Text') return typeof val === 'string';
  if (expected === 'Bytes') return Buffer.isBuffer(val);
  if (expected === 'Record') return typeof val === 'object' && !Array.isArray(val) && !(val instanceof UepTable) && !Buffer.isBuffer(val);
  if (expected === 'Table') return val instanceof UepTable;
  if (expected.startsWith('List<')) return Array.isArray(val);
  return false;
}

export class UepProviderSdk {
  public readonly namespace: string;
  public readonly version: string;
  public readonly locality: string;
  public readonly maxRows: number;
  public readonly capabilities = new Map<string, CapabilityDef>();
  public readonly provenanceLog: ProvenanceRecord[] = [];
  public readonly cancelledRef = { cancelled: false };
  private healthy = true;
  private healthDetail = 'ok';
  private server: net.Server | tls.Server | null = null;

  constructor(namespace: string, version = '1.0.0', locality = 'local', maxRows = 10_000) {
    this.namespace = namespace;
    this.version = version;
    this.locality = locality;
    this.maxRows = maxRows;
  }

  public capability(cfg: {
    id: string;
    version?: string;
    effect: 'read' | 'write';
    requiredScope: string;
    params?: ParamSpec[];
    returnType?: string;
    idempotent?: boolean;
    summary?: string;
    aliases?: string[];
    dependsOn?: string[];
    tags?: string[];
    requiresApproval?: boolean;
    handler: (ctx: InvocationContext, args: Record<string, unknown>) => unknown | Promise<unknown>;
  }): this {
    if (!cfg.id.startsWith(`${this.namespace}.`)) {
      throw new UepProviderError('UEP-E201', `Capability '${cfg.id}' must start with '${this.namespace}.'`);
    }
    this.capabilities.set(cfg.id, {
      id: cfg.id,
      version: cfg.version ?? '1.0.0',
      effect: cfg.effect,
      requiredScope: cfg.requiredScope,
      params: cfg.params ?? [],
      returnType: cfg.returnType ?? 'Any',
      idempotent: cfg.idempotent ?? cfg.effect === 'read',
      summary: cfg.summary ?? '',
      aliases: cfg.aliases ?? [],
      dependsOn: cfg.dependsOn ?? [],
      tags: cfg.tags ?? [],
      requiresApproval: cfg.requiresApproval ?? false,
      handler: cfg.handler,
    });
    return this;
  }

  public setHealth(healthy: boolean, detail = 'ok'): this {
    this.healthy = healthy;
    this.healthDetail = detail;
    return this;
  }

  public health(): { healthy: boolean; namespace: string; locality: string; detail: string } {
    return { healthy: this.healthy, namespace: this.namespace, locality: this.locality, detail: this.healthDetail };
  }

  public cancel(): void {
    this.cancelledRef.cancelled = true;
  }

  public clearCancel(): void {
    this.cancelledRef.cancelled = false;
  }

  public async invoke(
    capId: string,
    args: Record<string, unknown>,
    opts: { principalId?: string; grantedScopes?: string[]; deadlineMs?: number } = {},
  ): Promise<unknown> {
    if (this.cancelledRef.cancelled) {
      throw new UepProviderError('UEP-E402', 'Provider execution cancelled');
    }
    const cap = this.capabilities.get(capId);
    if (!cap) {
      throw new UepProviderError('UEP-E203', `Unknown capability '${capId}'`);
    }
    if (opts.grantedScopes !== undefined && cap.requiredScope !== '') {
      const ok = opts.grantedScopes.some(
        (s) => s === '*' || s === cap.requiredScope || (s.endsWith(':*') && cap.requiredScope.startsWith(s.slice(0, -1))),
      );
      if (!ok) {
        throw new UepProviderError('UEP-E301', `Missing scope '${cap.requiredScope}'`);
      }
    }

    const boundArgs: Record<string, unknown> = { ...args };
    for (const p of cap.params) {
      if (boundArgs[p.name] === undefined) {
        if (p.defaultVal !== undefined) {
          boundArgs[p.name] = p.defaultVal;
        } else if (p.required !== false) {
          throw new UepProviderError('UEP-E202', `Missing required parameter '${p.name}' on '${capId}'`);
        }
      }
      if (boundArgs[p.name] !== undefined && !typeMatches(boundArgs[p.name], p.ty)) {
        throw new UepProviderError('UEP-E202', `Parameter '${p.name}' expected '${p.ty}'`);
      }
    }

    const ctx = new InvocationContext(capId, opts.principalId ?? 'runtime', opts.deadlineMs ?? 5000, this.cancelledRef);
    const out = await cap.handler(ctx, boundArgs);
    if (!typeMatches(out, cap.returnType)) {
      throw new UepProviderError('UEP-E202', `Provider return value did not match '${cap.returnType}'`);
    }
    if (out instanceof UepTable && out.rows.length > this.maxRows) {
      throw new UepProviderError('UEP-E502', `Row count ${out.rows.length} exceeds maxRows ${this.maxRows}`);
    }
    this.provenanceLog.push(...ctx.provenance);
    return out;
  }

  public bindAndStart(host = '127.0.0.1', port = 0, tlsOpts?: tls.TlsOptions): Promise<string> {
    return new Promise((resolve, reject) => {
      const onConn = (sock: net.Socket) => {
        let rx = Buffer.alloc(0);
        sock.on('data', (chunk: Buffer) => {
          rx = Buffer.concat([rx, chunk]);
          void (async () => {
            while (true) {
              let popped;
              try {
                popped = tryPopFrame(rx);
              } catch {
                sock.destroy();
                return;
              }
              if (!popped) break;
              rx = rx.subarray(popped.consumed);
              const { msgType, payload } = popped;
              const cur = new BufCursor(payload);
              const corr = cur.readVaruint();
              if (msgType === MSG_PROVIDER_INVOKE) {
                const capId = cur.readVstr();
                const alen = cur.readVaruint();
                const args: Record<string, unknown> = {};
                for (let i = 0; i < alen; i++) {
                  const k = cur.readVstr();
                  args[k] = decodeValueV2(cur);
                }
                const deadlineMs = cur.readVaruint();
                const principalId = cur.readVstr();
                try {
                  const val = await this.invoke(capId, args, { principalId, deadlineMs });
                  const out = Buffer.concat([writeVaruint(corr), Buffer.from([1, 1]), encodeValueV2(val), Buffer.from([0])]);
                  sock.write(packFrame(MSG_PROVIDER_INVOKE_RESULT, out));
                } catch (e: unknown) {
                  const err = e instanceof UepProviderError ? e : new UepProviderError('UEP-E600', String(e));
                  const out = Buffer.concat([
                    writeVaruint(corr),
                    Buffer.from([0, 0, 1]),
                    writeVstr(err.code),
                    writeVstr(err.message),
                    Buffer.from([err.retryable ? 1 : 0]),
                  ]);
                  sock.write(packFrame(MSG_PROVIDER_INVOKE_RESULT, out));
                }
              } else if (msgType === MSG_PING) {
                const nonce = cur.readVaruint();
                sock.write(packFrame(MSG_PONG, Buffer.concat([writeVaruint(corr), writeVaruint(nonce)])));
              } else if (msgType === MSG_CONTROL_HEALTH) {
                const h = this.health();
                const out = Buffer.concat([
                  writeVaruint(corr),
                  Buffer.from([h.healthy ? 1 : 0]),
                  writeVaruint(1),
                  writeVaruint(1),
                  writeVstr(h.detail),
                ]);
                sock.write(packFrame(MSG_CONTROL_ACK, out));
              } else if (msgType === MSG_CLOSE) {
                sock.end();
                return;
              }
            }
          })();
        });
      };

      const srv = tlsOpts ? tls.createServer(tlsOpts, onConn) : net.createServer(onConn);
      srv.on('error', reject);
      srv.listen(port, host, () => {
        this.server = srv;
        const a = srv.address() as net.AddressInfo;
        resolve(`${host}:${a.port}`);
      });
    });
  }

  public stop(): Promise<void> {
    return new Promise((resolve) => {
      if (!this.server) return resolve();
      const srv = this.server;
      this.server = null;
      srv.close(() => resolve());
      if (typeof (srv as net.Server & { closeAllConnections?: () => void }).closeAllConnections === 'function') {
        (srv as net.Server & { closeAllConnections: () => void }).closeAllConnections();
      }
    });
  }

  public registerWithRegistry(
    registryAddr: string,
    providerId: string,
    endpointAddr: string,
    authToken: string,
  ): Promise<number> {
    return new Promise((resolve, reject) => {
      const [host, portStr] = registryAddr.split(':');
      const parts: Buffer[] = [
        writeVaruint(1),
        writeVstr(providerId),
        writeVstr(this.namespace),
        writeVstr(endpointAddr),
        writeVstr(authToken),
        writeVaruint(this.capabilities.size),
      ];
      for (const cap of this.capabilities.values()) {
        parts.push(
          writeVstr(cap.id),
          writeVstr(cap.version),
          Buffer.from([cap.effect === 'read' ? 0 : 1]),
          writeVstr(cap.requiredScope),
          writeVaruint(cap.params.length),
        );
        for (const p of cap.params) {
          parts.push(writeVstr(p.name), writeVstr(p.ty), Buffer.from([p.required !== false ? 1 : 0]));
          if (p.defaultVal !== undefined) {
            parts.push(Buffer.from([1]), encodeValueV2(p.defaultVal));
          } else {
            parts.push(Buffer.from([0]));
          }
        }
        parts.push(
          writeVstr(cap.returnType),
          Buffer.from([cap.idempotent ? 1 : 0]),
          writeVstr(cap.summary),
          writeVaruint(cap.aliases.length),
          ...cap.aliases.map(writeVstr),
          writeVaruint(cap.dependsOn.length),
          ...cap.dependsOn.map(writeVstr),
          writeVaruint(cap.tags.length),
          ...cap.tags.map(writeVstr),
          Buffer.from([cap.requiresApproval ? 1 : 0]),
        );
      }

      let settled = false;
      const fail = (err: Error) => {
        if (!settled) {
          settled = true;
          reject(err);
        }
      };
      const sock = net.createConnection({ host, port: Number(portStr) }, () => {
        sock.write(packFrame(MSG_PROVIDER_REGISTER, Buffer.concat(parts)));
      });
      let rx = Buffer.alloc(0);
      sock.on('error', fail);
      sock.on('close', () => fail(new UepProviderError('UEP-E100', 'Registry closed before RegisterAck')));
      sock.on('data', (chunk: Buffer) => {
        rx = Buffer.concat([rx, chunk]);
        let popped;
        try {
          popped = tryPopFrame(rx);
        } catch (e) {
          sock.destroy();
          return fail(e instanceof Error ? e : new Error(String(e)));
        }
        if (!popped) return;
        if (popped.msgType !== MSG_PROVIDER_REGISTER_ACK) {
          sock.destroy();
          return fail(new UepProviderError('UEP-E100', `Expected RegisterAck, got 0x${popped.msgType.toString(16)} (${popped.payload.toString('utf8')})`));
        }
        const cur = new BufCursor(popped.payload);
        cur.readVaruint(); // corr
        const accepted = cur.readU8() !== 0;
        const rev = cur.readVaruint();
        const msg = cur.readVstr();
        settled = true;
        sock.write(packFrame(MSG_CLOSE, Buffer.concat([writeVaruint(2), writeVstr('registered')])));
        sock.end();
        if (!accepted) return reject(new UepProviderError('UEP-E301', msg));
        resolve(rev);
      });
    });
  }
}

export async function verifyTsProviderConformance(sdk: UepProviderSdk): Promise<number> {
  let checks = 0;
  if (sdk.health().namespace !== sdk.namespace) throw new Error('Health namespace mismatch');
  checks++;
  if (sdk.capabilities.size === 0) throw new Error('Provider must declare >= 1 capability');
  checks++;

  let unknownFailed = false;
  try {
    await sdk.invoke(`${sdk.namespace}.__unknown__`, {});
  } catch (e) {
    if (e instanceof UepProviderError && e.code === 'UEP-E203') unknownFailed = true;
  }
  if (!unknownFailed) throw new Error('Unknown capability must return UEP-E203');
  checks++;

  for (const cap of sdk.capabilities.values()) {
    const req = cap.params.find((p) => p.required !== false && p.defaultVal === undefined);
    if (req) {
      let missingFailed = false;
      try {
        await sdk.invoke(cap.id, {});
      } catch (e) {
        if (e instanceof UepProviderError && e.code === 'UEP-E202') missingFailed = true;
      }
      if (!missingFailed) throw new Error('Missing required parameter must return UEP-E202');

      let typeFailed = false;
      try {
        await sdk.invoke(cap.id, { [req.name]: req.ty === 'Int' ? 'wrong' : -999 });
      } catch (e) {
        if (e instanceof UepProviderError && e.code === 'UEP-E202') typeFailed = true;
      }
      if (!typeFailed) throw new Error('Type mismatch must return UEP-E202');
    }
    if (cap.requiredScope) {
      let scopeFailed = false;
      try {
        await sdk.invoke(cap.id, {}, { grantedScopes: [] });
      } catch (e) {
        if (e instanceof UepProviderError && e.code === 'UEP-E301') scopeFailed = true;
      }
      if (!scopeFailed) throw new Error('Unscoped invoke must return UEP-E301');
    }
  }
  checks++;

  sdk.cancel();
  const first = sdk.capabilities.values().next().value as CapabilityDef;
  const dummy: Record<string, unknown> = {};
  for (const p of first.params) {
    if (p.required !== false) dummy[p.name] = p.ty === 'Text' ? 'x' : 1;
  }
  let cancelFailed = false;
  try {
    await sdk.invoke(first.id, dummy);
  } catch (e) {
    if (e instanceof UepProviderError && e.code === 'UEP-E402') cancelFailed = true;
  } finally {
    sdk.clearCancel();
  }
  if (!cancelFailed) throw new Error('Cancelled invocation must return UEP-E402');
  checks++;
  return checks;
}
