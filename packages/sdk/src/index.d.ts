export const WIRE_MAGIC_V2: Buffer;
export const MODE_UBF_V2: number;
export const MODE_UCTF: number;
export const MSG_CANCEL_REQ: number;
export const MSG_CANCEL_ACK: number;

export interface UepErrorPayload {
  code: string;
  message: string;
  retryable: boolean;
}

export class UepProtocolError extends Error {
  readonly code: string;
  readonly retryable: boolean;
  constructor(code: string, message: string, retryable?: boolean);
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

export interface DirectOperationContract {
  id: string;
  version: string;
  effect: 'read' | 'write';
  digest: string;
  summary: string | null;
  callTemplate: string;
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

export interface UepSdkClientOptions {
  securityMode?: 'tls' | 'dev_loopback';
  securityProfile?: 'dev_loopback' | 'tls_classical' | 'UEP-PQ-Standard' | 'UEP-PQ-High';
  ca?: string | Buffer;
  cert?: string | Buffer;
  key?: string | Buffer;
  servername?: string;
  rejectUnauthorized?: boolean;
}

export class UepTypeScriptClient {
  sessionId: string | null;
  connect(host: string, port: number): Promise<void>;
  handshake(clientId: string, authToken: string): Promise<HandshakeAck>;
  discover(query?: string): Promise<DiscoverResponse>;
  execute(script: string, stream?: boolean, onChunk?: (chunk: unknown) => void): Promise<ExecuteResponse>;
  inspectRef(refId: string): Promise<unknown>;
  dropRef(refId: string): Promise<boolean>;
  ping(nonce: number): Promise<number>;
  close(): void;
}

export class UepSdkClient extends UepTypeScriptClient {
  constructor(options?: UepSdkClientOptions);
  discoverContracts(query?: string): Promise<DirectOperationContract[]>;
  executeAdaptive(payload: Record<string, unknown> | string, stream?: boolean): Promise<ExecuteResponse>;
  cancel(executionId: string, reason?: string): Promise<boolean>;
}

export const UepClient: typeof UepSdkClient;

export function encodeEnvelope(msgType: number, correlationId: number, payload: Buffer, flags?: number): Buffer;
export function decodeEnvelope(frame: Buffer): { msgType: number; correlationId: number; msg: unknown };
export function writeVaruint(n: number | bigint): Buffer;
export function readVaruint(buf: Buffer, offset: number): [number, number];
export function writeVstr(s: string): Buffer;
export function readVstr(buf: Buffer, offset: number): [string, number];
export function encodeValue(val: unknown): Buffer;
export function decodeValue(buf: Buffer, offset: number): [unknown, number];
