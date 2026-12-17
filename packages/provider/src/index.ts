import * as core from './core_provider.mjs';

export const UepProviderSdk = core.UepProviderSdk;
export const UepProviderError = core.UepProviderError;
export const UepTable = core.UepTable;
export const InvocationContext = core.InvocationContext;
export const verifyTsProviderConformance = core.verifyTsProviderConformance;

export interface DefineProviderConfig {
  namespace: string;
  capabilities: Array<{
    id: string;
    version?: string;
    effect: 'read' | 'write';
    requiredScope: string;
    params: Array<{ name: string; ty: string; required?: boolean; defaultVal?: unknown }>;
    returnType: string;
    idempotent?: boolean;
    summary: string;
    aliases?: string[];
    dependsOn?: string[];
    tags?: string[];
    requiresApproval?: boolean;
    handler: (ctx: unknown, args: Record<string, unknown>) => unknown | Promise<unknown>;
  }>;
}

export function defineProvider(cfg: DefineProviderConfig): core.UepProviderSdk {
  const sdk = new core.UepProviderSdk(cfg.namespace);
  for (const c of cfg.capabilities) {
    sdk.capability({
      id: c.id,
      version: c.version ?? '1.0.0',
      effect: c.effect,
      requiredScope: c.requiredScope,
      params: c.params,
      returnType: c.returnType,
      idempotent: c.idempotent ?? (c.effect === 'read'),
      summary: c.summary,
      aliases: c.aliases ?? [],
      dependsOn: c.dependsOn ?? [],
      tags: c.tags ?? [],
      requiresApproval: c.requiresApproval ?? (c.effect === 'write'),
      handler: c.handler,
    });
  }
  return sdk;
}
