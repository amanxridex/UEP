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
  static select(sig: SelectionSignals): SelectionResult;
}

export class IncrementalJsonGrammar {
  constructor(opts?: { allowedOps?: string[]; allowedTopKeys?: string[]; requiredTopKeys?: string[] });
  validateComplete(jsonText: string): { valid: boolean; reason?: string };
}

export interface AdaptiveHostOptions {
  readonly?: boolean;
  approveWriteCallback?: (payload: string) => boolean;
}

export class AdaptiveHost {
  constructor(options?: AdaptiveHostOptions);
  discoverContracts(query?: string): string;
  executeAdaptive(payload: string | Record<string, unknown>): { status: number; output: string };
}
