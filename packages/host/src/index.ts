import { runRuntimeCommand } from '@ueprotocol/runtime';

export interface SelectionSignals {
  relevantCapCount: number;
  providerCount?: number;
  hasMatchingPattern?: boolean;
  priorPatternClean?: boolean;
  needsCrossProviderJoin?: boolean;
  joinSchemaAmbiguous?: boolean;
  needsRefOffload?: boolean;
  hasConditionalOrWrite?: boolean;
  contextTokenBudget?: number;
  previousFailures?: number;
}

export type SelectionResult =
  | { status: 'selected'; mode: 'direct' | 'semantic' | 'pattern' | 'graph'; reason: string }
  | { status: 'clarify'; reason: string };

export class RepresentationSelector {
  static select(sig: SelectionSignals): SelectionResult {
    if (sig.relevantCapCount === 0) {
      return { status: 'clarify', reason: 'No authorized capabilities match request' };
    }
    if (sig.needsCrossProviderJoin) {
      if (sig.joinSchemaAmbiguous) {
        return { status: 'clarify', reason: 'Cross-provider relationship has ambiguous or missing join keys' };
      }
      return { status: 'selected', mode: 'graph', reason: 'Cross-provider join requires Graph mode' };
    }
    if ((sig.providerCount ?? 1) > 1) {
      return { status: 'selected', mode: 'graph', reason: 'Multiple providers scheduled in Graph mode' };
    }
    if (sig.hasMatchingPattern && sig.priorPatternClean && (sig.previousFailures ?? 0) === 0) {
      return { status: 'selected', mode: 'pattern', reason: 'Validated ExecutionPattern available' };
    }
    if (sig.needsRefOffload || sig.hasConditionalOrWrite) {
      return { status: 'selected', mode: 'semantic', reason: 'Reference offload or write uses Semantic IR' };
    }
    if (sig.relevantCapCount <= 8 && (sig.contextTokenBudget ?? 512) >= 64) {
      return { status: 'selected', mode: 'direct', reason: 'Single capability fits flat Direct contract' };
    }
    return { status: 'selected', mode: 'semantic', reason: 'Broad surface uses Semantic IR' };
  }
}

export class IncrementalJsonGrammar {
  private readonly allowedOps: Set<string>;
  private readonly allowedKeys: Set<string>;
  private readonly requiredKeys: Set<string>;

  constructor(opts: { allowedOps?: string[]; allowedTopKeys?: string[]; requiredTopKeys?: string[] } = {}) {
    this.allowedOps = new Set(opts.allowedOps ?? []);
    this.allowedKeys = new Set(opts.allowedTopKeys ?? []);
    this.requiredKeys = new Set(opts.requiredTopKeys ?? []);
  }

  validateComplete(jsonText: string): { valid: boolean; reason?: string } {
    let parsed: unknown;
    try {
      parsed = JSON.parse(jsonText);
    } catch (e) {
      return { valid: false, reason: e instanceof Error ? e.message : 'Invalid JSON' };
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { valid: false, reason: 'Expected JSON object' };
    }
    const obj = parsed as Record<string, unknown>;
    const keys = Object.keys(obj);
    for (const rk of this.requiredKeys) {
      if (!Object.prototype.hasOwnProperty.call(obj, rk)) {
        return { valid: false, reason: `Missing required key '${rk}'` };
      }
    }
    if (this.allowedKeys.size > 0) {
      for (const k of keys) {
        if (!this.allowedKeys.has(k)) {
          return { valid: false, reason: `Disallowed key '${k}'` };
        }
      }
    }
    const opVal = obj.op ?? obj.intent;
    if (typeof opVal === 'string' && this.allowedOps.size > 0 && !this.allowedOps.has(opVal)) {
      return { valid: false, reason: `Unauthorized operation '${opVal}'` };
    }
    return { valid: true };
  }
}

export interface AdaptiveHostOptions {
  readonly?: boolean;
  approveWriteCallback?: (payload: string) => boolean;
}

export class AdaptiveHost {
  private readonly readonly: boolean;
  private readonly approveWrite?: (payload: string) => boolean;

  constructor(options: AdaptiveHostOptions = {}) {
    this.readonly = options.readonly ?? true;
    this.approveWrite = options.approveWriteCallback;
  }

  discoverContracts(query?: string): string {
    const args = ['contracts', ...(this.readonly ? ['--readonly'] : []), ...(query ? [query] : [])];
    const res = runRuntimeCommand(args);
    if (res.status !== 0) throw new Error(res.stderr || res.stdout);
    return res.stdout;
  }

  executeAdaptive(payload: string | Record<string, unknown>): { status: number; output: string } {
    const raw = typeof payload === 'string' ? payload : JSON.stringify(payload);
    if (this.approveWrite && /write|insert|update|delete/i.test(raw)) {
      if (!this.approveWrite(raw)) {
        return { status: 1, output: '@error UEP-E301 Host approval gate denied write operation' };
      }
    }
    const args = ['eval-adaptive', ...(this.readonly ? ['--readonly'] : []), raw];
    const res = runRuntimeCommand(args);
    return { status: res.status, output: (res.stdout + res.stderr).trim() };
  }
}
