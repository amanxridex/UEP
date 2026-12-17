export const SUPPORTED_PLATFORMS: string[];

export class UepRuntimeIntegrityError extends Error {
  readonly code: string;
  constructor(code: string, message: string);
}

export interface ResolvedRuntimeBinary {
  path: string;
  sha256: string;
  platform: string;
  source: 'env' | 'bundled';
}

export function currentPlatformKey(): string;
export function isSupportedPlatform(platformKey?: string): boolean;
export function computeSha256(filePath: string): string;
export function resolveRuntimeBinary(): ResolvedRuntimeBinary;
export function runRuntimeCommand(
  args: string[],
  options?: { cwd?: string; readonly?: boolean; env?: Record<string, string | undefined> },
): { status: number; stdout: string; stderr: string };
