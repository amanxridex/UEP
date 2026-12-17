export class UepProviderError extends Error {
  readonly code: string;
  readonly retryable: boolean;
  constructor(code: string, message: string, retryable?: boolean);
}

export class UepTable {
  readonly columns: string[];
  readonly rows: unknown[][];
  constructor(columns: string[], rows: unknown[][]);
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

export class InvocationContext {
  readonly capabilityId: string;
  readonly principalId: string;
  readonly deadlineMs: number;
  checkCancelled(): void;
  recordProvenance(sourceUri: string, mode: string, summary: string): void;
}

export class UepProviderSdk {
  readonly namespace: string;
  readonly capabilities: Map<string, CapabilityDef>;
  constructor(namespace: string, locality?: string, maxRows?: number);
  capability(cfg: Omit<CapabilityDef, 'version' | 'idempotent' | 'aliases' | 'dependsOn' | 'tags' | 'requiresApproval'> & {
    version?: string;
    idempotent?: boolean;
    aliases?: string[];
    dependsOn?: string[];
    tags?: string[];
    requiresApproval?: boolean;
  }): this;
  setHealth(healthy: boolean, detail?: string): this;
  health(): { healthy: boolean; namespace: string; locality: string; detail: string };
  invoke(capId: string, args: Record<string, unknown>, opts?: { principalId?: string; grantedScopes?: string[]; deadlineMs?: number }): Promise<unknown>;
  cancel(): void;
  clearCancel(): void;
  serveTcp(host: string, port: number): Promise<{ addr: string; close: () => void }>;
  serveTls(host: string, port: number, tlsOpts: { cert: Buffer | string; key: Buffer | string }): Promise<{ addr: string; close: () => void }>;
  registerWithRegistry(host: string, port: number, advertiseAddr: string): Promise<number>;
}

export interface DefineProviderConfig {
  namespace: string;
  capabilities: Array<Omit<CapabilityDef, 'version' | 'idempotent' | 'aliases' | 'dependsOn' | 'tags' | 'requiresApproval'> & {
    version?: string;
    idempotent?: boolean;
    aliases?: string[];
    dependsOn?: string[];
    tags?: string[];
    requiresApproval?: boolean;
  }>;
}

export function defineProvider(cfg: DefineProviderConfig): UepProviderSdk;
export function verifyTsProviderConformance(sdk: UepProviderSdk): Promise<number>;
