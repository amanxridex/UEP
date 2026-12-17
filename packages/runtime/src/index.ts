import * as fs from 'node:fs';
import * as path from 'node:path';
import * as crypto from 'node:crypto';
import * as cp from 'node:child_process';
import { fileURLToPath } from 'node:url';

const MODULE_DIR = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(MODULE_DIR, '..');

export const SUPPORTED_PLATFORMS = ['win32-x64'];

export class UepRuntimeIntegrityError extends Error {
  public readonly code: string;
  constructor(code: string, message: string) {
    super(`[${code}] ${message}`);
    this.name = 'UepRuntimeIntegrityError';
    this.code = code;
  }
}

export function currentPlatformKey(): string {
  return `${process.platform}-${process.arch}`;
}

export function isSupportedPlatform(platformKey = currentPlatformKey()): boolean {
  if (process.env.UEP_RUNTIME_BIN) return true;
  return SUPPORTED_PLATFORMS.includes(platformKey);
}

export function computeSha256(filePath: string): string {
  const buf = fs.readFileSync(filePath);
  return crypto.createHash('sha256').update(buf).digest('hex');
}

export interface ResolvedRuntimeBinary {
  path: string;
  sha256: string;
  platform: string;
  source: 'env' | 'bundled';
}

export function resolveRuntimeBinary(): ResolvedRuntimeBinary {
  const plat = currentPlatformKey();
  const envBin = process.env.UEP_RUNTIME_BIN;
  if (envBin) {
    if (!fs.existsSync(envBin)) {
      throw new UepRuntimeIntegrityError('UEP-E500', `UEP_RUNTIME_BIN not found: ${envBin}`);
    }
    const digest = computeSha256(envBin);
    const expected = process.env.UEP_RUNTIME_SHA256;
    if (expected && digest.toLowerCase() !== expected.trim().toLowerCase()) {
      throw new UepRuntimeIntegrityError('UEP-E304', `SHA-256 mismatch for UEP_RUNTIME_BIN (expected ${expected}, got ${digest})`);
    }
    return { path: envBin, sha256: digest, platform: plat, source: 'env' };
  }

  if (!SUPPORTED_PLATFORMS.includes(plat)) {
    throw new UepRuntimeIntegrityError(
      'UEP-E101',
      `Unsupported platform '${plat}'. Compiled binaries verified only for: ${SUPPORTED_PLATFORMS.join(', ')}. Compile Rust 'uep-cli' natively and set UEP_RUNTIME_BIN.`,
    );
  }

  const exeName = process.platform === 'win32' ? 'uep-cli.exe' : 'uep-cli';
  const binPath = path.join(PKG_ROOT, 'bin', plat, exeName);
  const sumPath = path.join(PKG_ROOT, 'bin', plat, 'CHECKSUMS.sha256');
  if (!fs.existsSync(binPath) || !fs.existsSync(sumPath)) {
    throw new UepRuntimeIntegrityError(
      'UEP-E500',
      `Missing bundled native runtime binary or CHECKSUMS.sha256 under ${path.join(PKG_ROOT, 'bin', plat)}`,
    );
  }

  const sumLine = fs.readFileSync(sumPath, 'utf8').trim().split(/\s+/)[0];
  const actual = computeSha256(binPath);
  if (!sumLine || actual.toLowerCase() !== sumLine.toLowerCase()) {
    throw new UepRuntimeIntegrityError(
      'UEP-E304',
      `Integrity failure: SHA-256 mismatch for ${binPath} (expected ${sumLine}, got ${actual})`,
    );
  }
  return { path: binPath, sha256: actual, platform: plat, source: 'bundled' };
}

export function runRuntimeCommand(
  args: string[],
  options: { cwd?: string; readonly?: boolean; env?: Record<string, string | undefined> } = {},
): { status: number; stdout: string; stderr: string } {
  const bin = resolveRuntimeBinary();
  const proc = cp.spawnSync(bin.path, args, {
    cwd: options.cwd ?? process.cwd(),
    env: options.env ? { ...process.env, ...options.env } : process.env,
    encoding: 'utf8',
  });
  if (proc.error) {
    throw new UepRuntimeIntegrityError('UEP-E500', `Failed to execute UEP runtime: ${proc.error.message}`);
  }
  return {
    status: proc.status ?? 1,
    stdout: proc.stdout ?? '',
    stderr: proc.stderr ?? '',
  };
}
