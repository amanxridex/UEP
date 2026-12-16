// Independent TypeScript / Node.js v24 client for Universal Execution Protocol (UEP v0.2).
// Communicates directly over TCP using published UEP\x02 binary wire specification.
// Zero dependencies on Rust FFI, MCP, OpenAPI, JSON-RPC, or commercial AI frameworks.

import * as net from 'node:net';
import * as zlib from 'node:zlib';

export const WIRE_MAGIC_V2 = Buffer.from([0x55, 0x45, 0x50, 0x02]); // "UEP\x02"
export const MAX_WIRE_FRAME_BYTES = 16 * 1024 * 1024;
export const MAX_DECOMPRESSED_BYTES = 32 * 1024 * 1024;

export const MODE_UBF_V2 = 0x00;
export const MODE_UCTF = 0x01;
export const FLAG_COMPRESSED = 0x04;
export const FLAG_STREAM = 0x08;
export const FLAG_ENCRYPTED = 0x10;

export const MSG_HANDSHAKE = 0x01;
export const MSG_HANDSHAKE_ACK = 0x02;
export const MSG_DISCOVER = 0x05;
export const MSG_DISCOVER_RESP = 0x06;
export const MSG_EXECUTE = 0x07;
export const MSG_EXECUTE_RESP = 0x08;
export const MSG_STREAM_CHUNK = 0x09;
export const MSG_STATUS_REQ = 0x0C;
export const MSG_CANCEL_REQ = 0x0D;
export const MSG_CANCEL_ACK = 0x0E;
export const MSG_REF_INSPECT = 0x0F;
export const MSG_REF_DROP = 0x10;
export const MSG_REF_ACK = 0x11;
export const MSG_FLOW_CREDIT = 0x12;
export const MSG_PING = 0x13;
export const MSG_PONG = 0x14;
export const MSG_CLOSE = 0x15;
export const MSG_ERROR = 0xFF;

export interface UepErrorPayload {
  code: string;
  message: string;
  retryable: boolean;
}

export class UepProtocolError extends Error {
  public readonly code: string;
  public readonly retryable: boolean;
  constructor(code: string, message: string, retryable = false) {
    super(`[${code}] ${message}`);
    this.code = code;
    this.retryable = retryable;
  }
}

export interface HandshakeAck {
  sessionId: string;
  negotiatedVersion: string;
  principalId: string;
  grantedScopes: string[];
  manifestDigest: string;
  manifestRevision: number;
  grantedCredits: number;
}

export interface DiscoverCap {
  id: string;
  version: string;
  effect: 'read' | 'write';
  digest: string;
  signature: string | null;
  summary: string | null;
}

export interface DiscoverResponse {
  manifestDigest: string;
  manifestRevision: number;
  unchanged: boolean;
  capabilities: DiscoverCap[];
}

export interface ExecuteResponse {
  requestId: string;
  executionId: string;
  status: 'Accepted' | 'Completed' | 'Failed' | 'Cancelled';
  value: unknown;
  createdRefs: Array<{ id: string; rowCount: number; byteSize: number; expiresInMs: number }>;
  error: UepErrorPayload | null;
  metrics: {
    opsExecuted: number;
    parallelWaves: number;
    elapsedMs: number;
    bytesOut: number;
    approxTokens: number;
  };
}

export function writeVaruint(n: number | bigint): Buffer {
  let v = BigInt(n);
  if (v < 0n) throw new UepProtocolError('UEP-E100', 'Negative varuint');
  const bytes: number[] = [];
  while (true) {
    let b = Number(v & 0x7Fn);
    v >>= 7n;
    if (v !== 0n) b |= 0x80;
    bytes.push(b);
    if (v === 0n) break;
  }
  return Buffer.from(bytes);
}

export function zigzagEncode(n: number | bigint): bigint {
  const v = BigInt.asIntN(64, BigInt(n));
  return BigInt.asUintN(64, (v << 1n) ^ (v >> 63n));
}

export function zigzagDecode(u: bigint): number {
  const half = u >> 1n;
  const neg = (u & 1n) === 1n ? -1n : 0n;
  return Number(half ^ neg);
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
    if (this.pos >= this.buf.length) throw new UepProtocolError('UEP-E100', 'EOF reading u8');
    return this.buf[this.pos++];
  }
  readBytes(len: number): Buffer {
    if (len < 0 || this.pos + len > this.buf.length) {
      throw new UepProtocolError('UEP-E100', 'Unexpected EOF in UBFv2 frame');
    }
    const s = this.buf.subarray(this.pos, this.pos + len);
    this.pos += len;
    return s;
  }
  readVaruint(): number {
    let result = 0n;
    let shift = 0n;
    for (let i = 0; i < 10; i++) {
      const b = BigInt(this.readU8());
      result |= (b & 0x7Fn) << shift;
      if ((b & 0x80n) === 0n) return Number(result);
      shift += 7n;
    }
    throw new UepProtocolError('UEP-E100', 'Varint exceeded 10 bytes');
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
    throw new UepProtocolError('UEP-E100', 'Varint exceeded 10 bytes');
  }
  readCheckedCount(minBytes: number): number {
    const c = this.readVaruint();
    if (c > 1_000_000 || c * minBytes > this.remaining()) {
      throw new UepProtocolError('UEP-E100', 'Collection length exceeds remaining bytes');
    }
    return c;
  }
  readVstr(): string {
    const n = this.readCheckedCount(1);
    return this.readBytes(n).toString('utf8');
  }
  readOptVstr(): string | null {
    return this.readU8() === 0 ? null : this.readVstr();
  }
}

function writeVstr(s: string): Buffer {
  const b = Buffer.from(s, 'utf8');
  return Buffer.concat([writeVaruint(b.length), b]);
}

function encodeValueV2(v: unknown): Buffer {
  if (v === null || v === undefined) return Buffer.from([0x00]);
  if (typeof v === 'boolean') return Buffer.from([0x01, v ? 1 : 0]);
  if (typeof v === 'number' && Number.isInteger(v)) {
    return Buffer.concat([Buffer.from([0x02]), writeVaruint(zigzagEncode(v))]);
  }
  if (typeof v === 'number') {
    const b = Buffer.alloc(9);
    b[0] = 0x03;
    b.writeDoubleBE(v, 1);
    return b;
  }
  if (typeof v === 'string') {
    const sb = Buffer.from(v, 'utf8');
    return Buffer.concat([Buffer.from([0x04]), writeVaruint(sb.length), sb]);
  }
  if (Array.isArray(v)) {
    return Buffer.concat([Buffer.from([0x06]), writeVaruint(v.length), ...v.map(encodeValueV2)]);
  }
  if (typeof v === 'object') {
    const entries = Object.entries(v as Record<string, unknown>);
    const parts: Buffer[] = [Buffer.from([0x07]), writeVaruint(entries.length)];
    for (const [k, val] of entries) {
      parts.push(writeVstr(k), encodeValueV2(val));
    }
    return Buffer.concat(parts);
  }
  return Buffer.from([0x00]);
}

function decodeValueV2(cur: BufCursor, depth = 0): unknown {
  if (depth >= 64) throw new UepProtocolError('UEP-E100', 'Max nesting depth exceeded');
  const tag = cur.readU8();
  switch (tag) {
    case 0x00: return null;
    case 0x01: return cur.readU8() !== 0;
    case 0x02: return zigzagDecode(cur.readVaruintBig());
    case 0x03: return cur.readBytes(8).readDoubleBE(0);
    case 0x04: return cur.readVstr();
    case 0x05: {
      const n = cur.readCheckedCount(1);
      return cur.readBytes(n);
    }
    case 0x06: {
      const n = cur.readCheckedCount(1);
      const arr: unknown[] = [];
      for (let i = 0; i < n; i++) arr.push(decodeValueV2(cur, depth + 1));
      return arr;
    }
    case 0x07: {
      const n = cur.readCheckedCount(2);
      const obj: Record<string, unknown> = {};
      for (let i = 0; i < n; i++) obj[cur.readVstr()] = decodeValueV2(cur, depth + 1);
      return obj;
    }
    case 0x08: {
      const ncols = cur.readCheckedCount(1);
      const cols: string[] = [];
      for (let i = 0; i < ncols; i++) cols.push(cur.readVstr());
      const nrows = cur.readCheckedCount(0);
      if (nrows === 0) {
        return { columns: cols, rows: [] };
      }
      const dLen = cur.readCheckedCount(1);
      const sdict: string[] = [];
      for (let i = 0; i < dLen; i++) sdict.push(cur.readVstr());
      const nbLen = Math.ceil(nrows / 8);
      const matrix: unknown[][] = Array.from({ length: nrows }, () => new Array(ncols).fill(null));
      for (let c = 0; c < ncols; c++) {
        const enc = cur.readU8();
        const hasNulls = cur.readU8() !== 0;
        const nullBmp = hasNulls ? cur.readBytes(nbLen) : null;
        const isNull = (r: number) => nullBmp !== null && ((nullBmp[r >> 3] >> (r & 7)) & 1) !== 0;
        if (enc === 0x01) {
          for (let r = 0; r < nrows; r++) if (!isNull(r)) matrix[r][c] = zigzagDecode(cur.readVaruintBig());
        } else if (enc === 0x02) {
          for (let r = 0; r < nrows; r++) if (!isNull(r)) matrix[r][c] = cur.readBytes(8).readDoubleBE(0);
        } else if (enc === 0x03) {
          const bmp = cur.readBytes(nbLen);
          for (let r = 0; r < nrows; r++) if (!isNull(r)) matrix[r][c] = ((bmp[r >> 3] >> (r & 7)) & 1) !== 0;
        } else if (enc === 0x04) {
          for (let r = 0; r < nrows; r++) {
            if (!isNull(r)) {
              const idx = cur.readVaruint();
              if (idx >= sdict.length) throw new UepProtocolError('UEP-E100', 'Dict index out of bounds');
              matrix[r][c] = sdict[idx];
            }
          }
        } else if (enc === 0x05) {
          for (let r = 0; r < nrows; r++) if (!isNull(r)) matrix[r][c] = decodeValueV2(cur, depth + 1);
        } else {
          throw new UepProtocolError('UEP-E100', `Unknown column encoding 0x${enc.toString(16)}`);
        }
      }
      return { columns: cols, rows: matrix };
    }
    case 0x09: {
      const id = cur.readVstr();
      const innerType = cur.readVstr();
      const rowCount = cur.readVaruint();
      const byteSize = cur.readVaruint();
      const expiresInMs = cur.readVaruint();
      return { id, innerType, rowCount, byteSize, expiresInMs };
    }
    default:
      throw new UepProtocolError('UEP-E100', `Unknown UBFv2 value tag 0x${tag.toString(16)}`);
  }
}

export function encodeEnvelope(msgType: number, corrId: number, bodyPayload: Buffer, flags = MODE_UBF_V2): Buffer {
  const fullBody = Buffer.concat([writeVaruint(corrId), bodyPayload]);
  const hdr = Buffer.alloc(10);
  WIRE_MAGIC_V2.copy(hdr, 0);
  hdr[4] = flags;
  hdr[5] = msgType;
  hdr.writeUInt32BE(fullBody.length, 6);
  return Buffer.concat([hdr, fullBody]);
}

export function decodeEnvelope(frameBytes: Buffer): { msgType: number; correlationId: number; msg: any } {
  if (frameBytes.length < 10 || !frameBytes.subarray(0, 4).equals(WIRE_MAGIC_V2)) {
    throw new UepProtocolError('UEP-E100', 'Invalid UEP v0.2 wire magic or truncated header');
  }
  const flags = frameBytes[4];
  const msgType = frameBytes[5];
  const payloadLen = frameBytes.readUInt32BE(6);
  if (payloadLen > MAX_WIRE_FRAME_BYTES) {
    throw new UepProtocolError('UEP-E100', 'Wire frame length exceeds 16 MiB maximum');
  }
  if (frameBytes.length !== 10 + payloadLen) {
    throw new UepProtocolError('UEP-E100', `Expected ${10 + payloadLen} bytes, got ${frameBytes.length}`);
  }
  let payload = frameBytes.subarray(10);
  if ((flags & FLAG_COMPRESSED) !== 0) {
    payload = zlib.inflateSync(payload, { maxOutputLength: MAX_DECOMPRESSED_BYTES });
  }

  const cur = new BufCursor(payload);
  const correlationId = cur.readVaruint();
  let msg: any;
  switch (msgType) {
    case MSG_HANDSHAKE_ACK: {
      const sessionId = cur.readVstr();
      const negotiatedVersion = cur.readVstr();
      cur.readU8(); // codec
      const principalId = cur.readVstr();
      const scLen = cur.readCheckedCount(1);
      const grantedScopes: string[] = [];
      for (let i = 0; i < scLen; i++) grantedScopes.push(cur.readVstr());
      const manifestDigest = cur.readVstr();
      const manifestRevision = cur.readVaruint();
      const grantedCredits = cur.readVaruint();
      msg = {
        type: 'HandshakeAck',
        sessionId,
        negotiatedVersion,
        principalId,
        grantedScopes,
        manifestDigest,
        manifestRevision,
        grantedCredits,
      };
      break;
    }
    case MSG_DISCOVER_RESP: {
      const manifestDigest = cur.readVstr();
      const manifestRevision = cur.readVaruint();
      const unchanged = cur.readU8() !== 0;
      const capLen = cur.readCheckedCount(4);
      const capabilities: DiscoverCap[] = [];
      for (let i = 0; i < capLen; i++) {
        const id = cur.readVstr();
        const version = cur.readVstr();
        const effect = cur.readU8() === 0 ? 'read' : 'write';
        const digest = cur.readVstr();
        const signature = cur.readOptVstr();
        const summary = cur.readOptVstr();
        const depLen = cur.readCheckedCount(1);
        for (let d = 0; d < depLen; d++) cur.readVstr();
        const aliasLen = cur.readCheckedCount(1);
        for (let a = 0; a < aliasLen; a++) cur.readVstr();
        cur.readU8(); // requires_approval
        capabilities.push({ id, version, effect, digest, signature, summary });
      }
      msg = { type: 'DiscoverResponse', manifestDigest, manifestRevision, unchanged, capabilities };
      break;
    }
    case MSG_EXECUTE_RESP: {
      const requestId = cur.readVstr();
      const executionId = cur.readVstr();
      const stIdx = cur.readU8();
      const status = (['Accepted', 'Completed', 'Failed', 'Cancelled'] as const)[stIdx] ?? 'Failed';
      const value = cur.readU8() !== 0 ? decodeValueV2(cur) : null;
      const refLen = cur.readCheckedCount(4);
      const createdRefs: any[] = [];
      for (let i = 0; i < refLen; i++) {
        createdRefs.push(decodeValueV2(cur));
      }
      let error: UepErrorPayload | null = null;
      if (cur.readU8() !== 0) {
        error = { code: cur.readVstr(), message: cur.readVstr(), retryable: cur.readU8() !== 0 };
      }
      const opsExecuted = cur.readVaruint();
      const parallelWaves = cur.readVaruint();
      cur.readVaruint(); // max_parallel_width
      const elapsedMs = cur.readVaruint();
      const bytesOut = cur.readVaruint();
      const approxTokens = cur.readVaruint();
      cur.readU8(); // idempotent_replay
      msg = {
        type: 'ExecuteResponse',
        requestId,
        executionId,
        status,
        value,
        createdRefs,
        error,
        metrics: { opsExecuted, parallelWaves, elapsedMs, bytesOut, approxTokens },
      };
      break;
    }
    case MSG_STREAM_CHUNK: {
      const executionId = cur.readVstr();
      const seq = cur.readVaruint();
      const kind = cur.readVstr();
      const payloadVal = decodeValueV2(cur);
      const isFinal = cur.readU8() !== 0;
      msg = { type: 'StreamChunk', executionId, seq, kind, payload: payloadVal, isFinal };
      break;
    }
    case MSG_REF_ACK: {
      const ok = cur.readU8() !== 0;
      const handle = cur.readU8() !== 0 ? decodeValueV2(cur) : null;
      const dropped = cur.readU8() !== 0;
      msg = { type: 'RefAck', ok, handle, dropped };
      break;
    }
    case MSG_FLOW_CREDIT:
      msg = { type: 'FlowCredit', credits: cur.readVaruint() };
      break;
    case MSG_PING:
      msg = { type: 'Ping', nonce: cur.readVaruint() };
      break;
    case MSG_PONG:
      msg = { type: 'Pong', nonce: cur.readVaruint() };
      break;
    case MSG_CLOSE:
      msg = { type: 'Close', reason: cur.readVstr() };
      break;
    case MSG_ERROR:
      msg = {
        type: 'Error',
        error: { code: cur.readVstr(), message: cur.readVstr(), retryable: cur.readU8() !== 0 },
      };
      break;
    default:
      throw new UepProtocolError('UEP-E100', `Unsupported wire message 0x${msgType.toString(16)}`);
  }

  if (cur.remaining() !== 0) {
    throw new UepProtocolError('UEP-E100', 'Trailing bytes in UEP frame');
  }
  return { msgType, correlationId, msg };
}

export class UepTypeScriptClient {
  private socket!: net.Socket;
  private buf = Buffer.alloc(0);
  private waiters: Array<() => void> = [];
  private closed = false;
  private corr = 1;
  public sessionId: string | null = null;

  async connect(host: string, port: number): Promise<void> {
    this.socket = await new Promise<net.Socket>((resolve, reject) => {
      const s = net.createConnection({ host, port }, () => resolve(s));
      s.on('error', reject);
    });
    this.socket.on('data', (chunk: Buffer) => {
      this.buf = Buffer.concat([this.buf, chunk]);
      const ws = this.waiters.splice(0);
      for (const w of ws) w();
    });
    this.socket.on('close', () => {
      this.closed = true;
      const ws = this.waiters.splice(0);
      for (const w of ws) w();
    });
  }

  private async readExact(n: number): Promise<Buffer> {
    while (this.buf.length < n) {
      if (this.closed) throw new UepProtocolError('UEP-E500', 'Socket closed while reading frame');
      await new Promise<void>((r) => this.waiters.push(r));
    }
    const out = this.buf.subarray(0, n);
    this.buf = this.buf.subarray(n);
    return out;
  }

  private async recvEnvelope(): Promise<{ msgType: number; correlationId: number; msg: any }> {
    const hdr = await this.readExact(10);
    if (!hdr.subarray(0, 4).equals(WIRE_MAGIC_V2)) {
      throw new UepProtocolError('UEP-E100', 'Bad wire magic from peer');
    }
    const len = hdr.readUInt32BE(6);
    if (len > MAX_WIRE_FRAME_BYTES) {
      throw new UepProtocolError('UEP-E100', 'Oversized frame from peer');
    }
    const body = await this.readExact(len);
    return decodeEnvelope(Buffer.concat([hdr, body]));
  }

  private sendFrame(msgType: number, payload: Buffer): void {
    const c = this.corr++;
    const frame = encodeEnvelope(msgType, c, payload);
    this.socket.write(frame);
  }

  async handshake(clientId: string, authToken: string): Promise<HandshakeAck> {
    const payload = Buffer.concat([
      writeVstr(clientId),
      writeVaruint(1),
      writeVstr('0.1'),
      writeVstr(authToken),
      Buffer.from([2]), // CodecKind::UbfV2
      writeVaruint(64),
      Buffer.from([0]), // session_id=None
    ]);
    this.sendFrame(MSG_HANDSHAKE, payload);
    const { msg } = await this.recvEnvelope();
    if (msg.type === 'Error') throw new UepProtocolError(msg.error.code, msg.error.message, msg.error.retryable);
    if (msg.type !== 'HandshakeAck') throw new UepProtocolError('UEP-E100', 'Expected HandshakeAck');
    this.sessionId = msg.sessionId;
    return msg;
  }

  async discover(query?: string): Promise<DiscoverResponse> {
    if (!this.sessionId) throw new UepProtocolError('UEP-E300', 'No session');
    const qBuf = query ? Buffer.concat([Buffer.from([1]), writeVstr(query)]) : Buffer.from([0]);
    const payload = Buffer.concat([
      writeVstr(this.sessionId),
      Buffer.from([0]), // namespace=None
      qBuf,
      Buffer.from([0]), // effect=None
      Buffer.from([0]), // known_digest=None
      Buffer.from([1]), // DisclosureLevel::Signature
      writeVaruint(20),
      Buffer.from([0]), // include_deps=false
    ]);
    this.sendFrame(MSG_DISCOVER, payload);
    const { msg } = await this.recvEnvelope();
    if (msg.type === 'Error') throw new UepProtocolError(msg.error.code, msg.error.message, msg.error.retryable);
    return msg;
  }

  async execute(script: string, stream = false, onChunk?: (chunk: any) => void): Promise<ExecuteResponse> {
    if (!this.sessionId) throw new UepProtocolError('UEP-E300', 'No session');
    const payload = Buffer.concat([
      writeVstr(`ts_req_${this.corr}`),
      writeVstr(this.sessionId),
      Buffer.from([0]), // idempotency=None
      writeVstr(script),
      writeVaruint(0), // inputs={}
      Buffer.from([0]), // budget_override=None
      Buffer.from([0]), // async_mode=false
      Buffer.from([stream ? 1 : 0]),
    ]);
    this.sendFrame(MSG_EXECUTE, payload);
    while (true) {
      const { msg } = await this.recvEnvelope();
      if (msg.type === 'StreamChunk') {
        if (onChunk) onChunk(msg);
        continue;
      }
      if (msg.type === 'Error') throw new UepProtocolError(msg.error.code, msg.error.message, msg.error.retryable);
      if (msg.type === 'ExecuteResponse') return msg;
    }
  }

  async inspectRef(refId: string): Promise<any> {
    if (!this.sessionId) throw new UepProtocolError('UEP-E300', 'No session');
    this.sendFrame(MSG_REF_INSPECT, Buffer.concat([writeVstr(this.sessionId), writeVstr(refId)]));
    const { msg } = await this.recvEnvelope();
    if (msg.type === 'Error') throw new UepProtocolError(msg.error.code, msg.error.message, msg.error.retryable);
    return msg;
  }

  async dropRef(refId: string): Promise<boolean> {
    if (!this.sessionId) throw new UepProtocolError('UEP-E300', 'No session');
    this.sendFrame(MSG_REF_DROP, Buffer.concat([writeVstr(this.sessionId), writeVstr(refId)]));
    const { msg } = await this.recvEnvelope();
    if (msg.type === 'Error') throw new UepProtocolError(msg.error.code, msg.error.message, msg.error.retryable);
    return msg.dropped;
  }

  async ping(nonce: number): Promise<number> {
    this.sendFrame(MSG_PING, writeVaruint(nonce));
    const { msg } = await this.recvEnvelope();
    if (msg.type !== 'Pong') throw new UepProtocolError('UEP-E100', 'Expected Pong');
    return msg.nonce;
  }

  close(): void {
    try {
      this.sendFrame(MSG_CLOSE, writeVstr('client closing'));
    } catch {
      // ignore if already closed
    }
    this.socket?.end();
  }
}
