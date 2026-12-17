#!/usr/bin/env node
import { runUepCli } from './index.mjs';

try {
  const code = runUepCli(process.argv.slice(2));
  process.exit(code);
} catch (err) {
  process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
}
