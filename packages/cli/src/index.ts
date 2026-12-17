import * as fs from 'node:fs';
import { runRuntimeCommand } from '@ueprotocol/runtime';

export function mapCliArgs(argv: string[]): string[] {
  if (argv.length === 0 || argv[0] === '--help' || argv[0] === '-h') {
    return ['help'];
  }
  if (argv[0] === '--version' || argv[0] === '-v') {
    return ['--version'];
  }
  const cmd = argv[0];
  const rest = argv.slice(1);
  if (cmd === 'execute') {
    const target = rest[0] ?? 'pipeline.uep';
    if (fs.existsSync(target)) {
      return ['run', target];
    }
    return ['eval', ...rest];
  }
  if (cmd === 'discover') {
    return ['contracts', ...rest];
  }
  return argv;
}

export function runUepCli(argv: string[]): number {
  if (argv[0] === '--version' || argv[0] === '-v') {
    process.stdout.write('@ueprotocol/cli 0.8.0-beta.1 (UEP protocol 0.1 / wire 0.2)\n');
    return 0;
  }
  const mapped = mapCliArgs(argv);
  const res = runRuntimeCommand(mapped);
  if (res.stdout) process.stdout.write(res.stdout);
  if (res.stderr) process.stderr.write(res.stderr);
  return res.status;
}
