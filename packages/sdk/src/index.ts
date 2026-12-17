import * as net from 'node:net';
import * as tls from 'node:tls';
import * as core from './core_client.mjs';

export const WIRE_MAGIC_V2 = core.WIRE_MAGIC_V2;
export const MODE_UBF_V2 = core.MODE_UBF_V2;
export const MODE_UCTF = core.MODE_UCTF;
export const MSG_CANCEL_REQ = core.MSG_CANCEL_REQ;
export const MSG_CANCEL_ACK = core.MSG_CANCEL_ACK;
export const UepProtocolError = core.UepProtocolError;
export const UepTypeScriptClient = core.UepTypeScriptClient;
export const encodeEnvelope = core.encodeEnvelope;
export const decodeEnvelope = core.decodeEnvelope;
export const writeVaruint = core.writeVaruint;
export const zigzagEncode = core.zigzagEncode;
export const zigzagDecode = core.zigzagDecode;

export function writeVstr(s: string): Buffer {
  const b = Buffer.from(s, 'utf8');
  return Buffer.concat([core.writeVaruint(b.length), b]);
}

export function readVaruint(buf: Buffer, offset = 0): [number, number] {
  let result = 0n;
  let shift = 0n;
  for (let i = 0; i < 10 && offset + i < buf.length; i++) {
    const b = BigInt(buf[offset + i]);
    result |= (b & 0x7Fn) << shift;
    if ((b & 0x80n) === 0n) return [Number(result), offset + i + 1];
    shift += 7n;
  }
  throw new core.UepProtocolError('UEP-E100', 'Varint truncated or exceeded 10 bytes');
}

export function readVstr(buf: Buffer, offset = 0): [string, number] {
  const [len, next] = readVaruint(buf, offset);
  if (next + len > buf.length) throw new core.UepProtocolError('UEP-E100', 'Truncated string');
  return [buf.subarray(next, next + len).toString('utf8'), next + len];
}

export function encodeValue(v: unknown): Buffer {
  if (v === null || v === undefined) return Buffer.from([0x00]);
  if (typeof v === 'boolean') return Buffer.from([0x01, v ? 1 : 0]);
  if (typeof v === 'number' && Number.isInteger(v)) {
    return Buffer.concat([Buffer.from([0x02]), core.writeVaruint(core.zigzagEncode(v))]);
  }
  if (typeof v === 'number') {
    const b = Buffer.alloc(9);
    b[0] = 0x03;
    b.writeDoubleBE(v, 1);
    return b;
  }
  if (typeof v === 'string') return Buffer.concat([Buffer.from([0x04]), writeVstr(v)]);
  if (Buffer.isBuffer(v)) return Buffer.concat([Buffer.from([0x05]), core.writeVaruint(v.length), v]);
  if (Array.isArray(v)) {
    return Buffer.concat([Buffer.from([0x06]), core.writeVaruint(v.length), ...v.map(encodeValue)]);
  }
  if (typeof v === 'object') {
    const entries = Object.entries(v as Record<string, unknown>);
    const parts: Buffer[] = [Buffer.from([0x07]), core.writeVaruint(entries.length)];
    for (const [k, val] of entries) parts.push(writeVstr(k), encodeValue(val));
    return Buffer.concat(parts);
  }
  return Buffer.from([0x00]);
}

export function decodeValue(buf: Buffer, offset = 0, depth = 0): [unknown, number] {
  if (depth >= 64) throw new core.UepProtocolError('UEP-E100', 'Max nesting depth exceeded');
  if (offset >= buf.length) throw new core.UepProtocolError('UEP-E100', 'EOF decoding UBF value');
  const tag = buf[offset];
  let cur = offset + 1;
  switch (tag) {
    case 0x00: return [null, cur];
    case 0x01: return [buf[cur] !== 0, cur + 1];
    case 0x02: {
      let res = 0n;
      let shift = 0n;
      for (let i = 0; i < 10 && cur < buf.length; i++) {
        const b = BigInt(buf[cur++]);
        res |= (b & 0x7Fn) << shift;
        if ((b & 0x80n) === 0n) return [core.zigzagDecode(res), cur];
        shift += 7n;
      }
      throw new core.UepProtocolError('UEP-E100', 'Invalid signed varint');
    }
    case 0x03: {
      const f = buf.subarray(cur, cur + 8).readDoubleBE(0);
      return [f, cur + 8];
    }
    case 0x04: return readVstr(buf, cur);
    case 0x05: {
      const [n, nx] = readVaruint(buf, cur);
      return [buf.subarray(nx, nx + n), nx + n];
    }
    case 0x06: {
      const [n, nx] = readVaruint(buf, cur);
      cur = nx;
      const arr: unknown[] = [];
      for (let i = 0; i < n; i++) {
        const [item, p] = decodeValue(buf, cur, depth + 1);
        arr.push(item);
        cur = p;
      }
      return [arr, cur];
    }
    case 0x07: {
      const [n, nx] = readVaruint(buf, cur);
      cur = nx;
      const obj: Record<string, unknown> = {};
      for (let i = 0; i < n; i++) {
        const [k, kNext] = readVstr(buf, cur);
        const [val, vNext] = decodeValue(buf, kNext, depth + 1);
        obj[k] = val;
        cur = vNext;
      }
      return [obj, cur];
    }
    default:
      throw new core.UepProtocolError('UEP-E100', `Unsupported UBF value tag 0x${tag.toString(16)}`);
  }
}

export interface UepSdkClientOptions {
  securityMode?: 'tls' | 'dev_loopback';
  securityProfile?: 'dev_loopback' | 'tls_classical' | 'UEP-PQ-Standard' | 'UEP-PQ-High';
  ca?: string | Buffer;
  cert?: string | Buffer;
  key?: string | Buffer;
  servername?: string;
  rejectUnauthorized?: boolean;
}

export interface DirectOperationContract {
  id: string;
  version: string;
  effect: 'read' | 'write';
  digest: string;
  summary: string | null;
  callTemplate: string;
}

function isLoopbackHost(host: string): boolean {
  return host === '127.0.0.1' || host === '::1' || host === 'localhost';
}

export class UepSdkClient extends core.UepTypeScriptClient {
  private readonly sdkOpts: UepSdkClientOptions;
  private reqCounter = 1000;

  constructor(options: UepSdkClientOptions = {}) {
    super();
    this.sdkOpts = options;
  }

  override async connect(host: string, port: number): Promise<void> {
    if (this.sdkOpts.securityProfile === 'UEP-PQ-Standard' || this.sdkOpts.securityProfile === 'UEP-PQ-High') {
      throw new core.UepProtocolError(
        'UEP-E303',
        `Pure Node.js @ueprotocol/sdk does not implement native ${this.sdkOpts.securityProfile} (ML-DSA-65 exporter PqIdentityBind). Use @ueprotocol/runtime native bridge instead of silently downgrading.`,
      );
    }
    const mode = this.sdkOpts.securityMode ?? (isLoopbackHost(host) ? 'dev_loopback' : 'tls');
    if (mode === 'dev_loopback' && !isLoopbackHost(host)) {
      throw new core.UepProtocolError(
        'UEP-E303',
        `Refusing insecure plaintext dev_loopback connection to non-loopback host '${host}'. Configure securityMode: 'tls'.`,
      );
    }
    if (mode === 'tls') {
      const sock = await new Promise<tls.TLSSocket>((resolve, reject) => {
        const s = tls.connect(
          {
            host,
            port,
            ca: this.sdkOpts.ca,
            cert: this.sdkOpts.cert,
            key: this.sdkOpts.key,
            servername: this.sdkOpts.servername ?? host,
            rejectUnauthorized: this.sdkOpts.rejectUnauthorized ?? true,
          },
          () => resolve(s),
        );
        s.on('error', reject);
      });
      // Attach TLS duplex socket cleanly onto base transport buffers
      (this as unknown as { attachSocket: (s: net.Socket) => void }).attachSocket?.(sock);
      if (!(this as unknown as { socket?: net.Socket }).socket) {
        (this as unknown as Record<string, unknown>).socket = sock;
        sock.on('data', (chunk: Buffer) => {
          const self = this as unknown as { buf: Buffer; waiters: Array<() => void> };
          self.buf = Buffer.concat([self.buf, chunk]);
          for (const w of self.waiters.splice(0)) w();
        });
        sock.on('close', () => {
          const self = this as unknown as { closed: boolean; waiters: Array<() => void> };
          self.closed = true;
          for (const w of self.waiters.splice(0)) w();
        });
      }
      return;
    }
    await super.connect(host, port);
  }

  async discoverContracts(query?: string): Promise<DirectOperationContract[]> {
    const resp = await this.discover(query);
    return resp.capabilities.map((c: {
      id: string;
      version: string;
      effect: 'read' | 'write';
      digest: string;
      summary: string | null;
    }) => ({
      id: c.id,
      version: c.version,
      effect: c.effect,
      digest: c.digest,
      summary: c.summary,
      callTemplate: JSON.stringify({ op: c.id, args: {} }),
    }));
  }

  async executeAdaptive(
    payload: Record<string, unknown> | string,
    stream = false,
  ): Promise<core.ExecuteResponse> {
    const raw = typeof payload === 'string' ? payload : JSON.stringify(payload);
    // Direct/Adaptive payloads route via canonical UEP runtime script or direct statement
    if (typeof payload === 'object' && payload !== null && typeof payload.op === 'string') {
      if (payload.op.includes('.')) {
        const eff = payload.op.includes('insert') || payload.op.includes('update') || payload.op.includes('write')
          ? 'write'
          : 'read';
        const argsObj = (typeof payload.args === 'object' && payload.args !== null ? payload.args : payload) as Record<string, unknown>;
        const kvParts: string[] = [];
        for (const [k, v] of Object.entries(argsObj)) {
          if (k === 'op' || k === 'mode' || k === 'where' || k === 'select' || k === 'limit') continue;
          kvParts.push(`${k}=${typeof v === 'string' ? `"${v.replace(/"/g, '\\"')}"` : JSON.stringify(v)}`);
        }
        let script = `return ${eff} ${payload.op}(${kvParts.join(', ')})`;
        if (eff === 'read' && typeof payload.where === 'object' && payload.where !== null) {
          const preds = Object.entries(payload.where as Record<string, unknown>).map(([k, v]) =>
            `${k} == ${typeof v === 'string' ? `"${v.replace(/"/g, '\\"')}"` : JSON.stringify(v)}`,
          );
          if (preds.length > 0) script += ` | filter(${preds.join(' && ')})`;
        }
        if (eff === 'read' && Array.isArray(payload.select) && payload.select.length > 0) {
          script += ` | select(${payload.select.join(', ')})`;
        }
        if (eff === 'read' && typeof payload.limit === 'number') {
          script += ` | limit(${payload.limit})`;
        }
        return this.execute(script, stream);
      }
    }
    return this.execute(raw, stream);
  }

  async cancel(executionId: string, reason = 'client_cancel'): Promise<boolean> {
    if (!this.sessionId) throw new core.UepProtocolError('UEP-E300', 'No session');
    const c = this.reqCounter++;
    const frame = core.encodeEnvelope(
      core.MSG_CANCEL_REQ,
      c,
      Buffer.concat([writeVstr(this.sessionId), writeVstr(executionId), writeVstr(reason)]),
    );
    const sock = (this as unknown as { socket: net.Socket }).socket;
    sock.write(frame);
    return true;
  }
}

export const UepClient = UepSdkClient;
