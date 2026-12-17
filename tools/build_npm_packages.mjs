#!/usr/bin/env node
/**
 * Zero-dependency build script for the official UEP npm developer-preview packages (`0.8.0-beta.1`).
 * Uses Node.js built-in `module.stripTypeScriptTypes` to emit dual ESM (.mjs) + CommonJS (.cjs),
 * copies verified `.d.ts` declarations, and stages the SHA-256 verified Windows native CLI binary.
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { stripTypeScriptTypes } from 'node:module';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const PACKAGES_DIR = path.join(ROOT, 'packages');

function esmToCjs(esmCode) {
  const exportedNames = [];
  let code = esmCode
    .replace(/path\.dirname\(fileURLToPath\(import\.meta\.url\)\)/g, '__dirname')
    .replace(/^import\s+\*\s+as\s+([A-Za-z0-9_$]+)\s+from\s+['"]([^'"]+)['"];?/gm, "const $1 = require('$2');")
    .replace(/^import\s+\{([^}]+)\}\s+from\s+['"]([^'"]+)['"];?/gm, (_, names, mod) => {
      const cleaned = names.replace(/\s+as\s+/g, ': ');
      return `const {${cleaned}} = require('${mod}');`;
    })
    .replace(/^import\s+([A-Za-z0-9_$]+)\s+from\s+['"]([^'"]+)['"];?/gm, "const $1 = require('$2');")
    .replace(/^export\s+(const|let|var)\s+([A-Za-z0-9_$]+)/gm, (_, kw, name) => {
      exportedNames.push(name);
      return `${kw} ${name}`;
    })
    .replace(/^export\s+(async\s+)?function\s+([A-Za-z0-9_$]+)/gm, (_, asyncKw, name) => {
      exportedNames.push(name);
      return `${asyncKw || ''}function ${name}`;
    })
    .replace(/^export\s+class\s+([A-Za-z0-9_$]+)/gm, (_, name) => {
      exportedNames.push(name);
      return `class ${name}`;
    })
    .replace(/^export\s+\{([^}]+)\};?/gm, (_, items) => {
      for (const raw of items.split(',')) {
        const trimmed = raw.trim();
        if (!trimmed) continue;
        const m = trimmed.match(/^([A-Za-z0-9_$]+)\s+as\s+([A-Za-z0-9_$]+)$/);
        if (m) {
          exportedNames.push(`${m[2]}: ${m[1]}`);
        } else {
          exportedNames.push(trimmed);
        }
      }
      return '';
    })
    .replace(/require\((['"])(\.[^'"]+)\.mjs(['"])\)/g, 'require($1$2.cjs$3)');

  // Preserve import.meta.url if absent; CJS uses __filename if ever needed
  const unique = [...new Set(exportedNames)];
  return `${code.trimEnd()}\n\nmodule.exports = { ${unique.join(', ')} };\n`;
}

function buildTsFile(srcPath, distDir, outBaseName) {
  const rawTs = fs.readFileSync(srcPath, 'utf8');
  const shebang = rawTs.startsWith('#!') ? rawTs.split('\n', 1)[0] + '\n' : '';
  const bodyTs = shebang ? rawTs.slice(shebang.length) : rawTs;
  const esmJs = shebang + stripTypeScriptTypes(bodyTs, { mode: 'strip' });
  const cjsJs = shebang + esmToCjs(stripTypeScriptTypes(bodyTs, { mode: 'strip' }));

  const esmOut = path.join(distDir, `${outBaseName}.mjs`);
  const cjsOut = path.join(distDir, `${outBaseName}.cjs`);
  fs.writeFileSync(esmOut, esmJs, 'utf8');
  fs.writeFileSync(cjsOut, cjsJs, 'utf8');
}

function main() {
  // 1. Copy verified native runtime binary for Windows x64 into packages/runtime/bin/win32-x64/
  const cliRelease = path.join(ROOT, 'target', 'release', 'uep-cli.exe');
  if (!fs.existsSync(cliRelease)) {
    throw new Error(`Missing compiled release binary: ${cliRelease}. Run 'cargo build --release -p uep-cli' first.`);
  }
  const rtBinDir = path.join(PACKAGES_DIR, 'runtime', 'bin', 'win32-x64');
  fs.mkdirSync(rtBinDir, { recursive: true });
  const rtDest = path.join(rtBinDir, 'uep-cli.exe');
  fs.copyFileSync(cliRelease, rtDest);
  const binHash = crypto.createHash('sha256').update(fs.readFileSync(rtDest)).digest('hex');
  fs.writeFileSync(
    path.join(rtBinDir, 'CHECKSUMS.sha256'),
    `${binHash}  uep-cli.exe\n`,
    'utf8',
  );

  // Copy vectors.json cleanly into packages/conformance/vectors.json for self-contained testing
  const vectorsSrc = path.join(ROOT, 'conformance', 'vectors.json');
  const vectorsDest = path.join(PACKAGES_DIR, 'conformance', 'vectors.json');
  if (fs.existsSync(vectorsSrc)) {
    fs.copyFileSync(vectorsSrc, vectorsDest);
  }

  // 2. Build all workspace packages
  const pkgOrder = ['sdk', 'provider', 'runtime', 'host', 'cli', 'conformance'];
  for (const name of pkgOrder) {
    const pDir = path.join(PACKAGES_DIR, name);
    if (!fs.existsSync(pDir)) continue;
    const distDir = path.join(pDir, 'dist');
    fs.rmSync(distDir, { recursive: true, force: true });
    fs.mkdirSync(distDir, { recursive: true });

    if (name === 'sdk') {
      buildTsFile(path.join(ROOT, 'clients', 'typescript', 'uep_client.ts'), distDir, 'core_client');
    }
    if (name === 'provider') {
      buildTsFile(path.join(ROOT, 'sdk', 'typescript', 'uep_provider_sdk.ts'), distDir, 'core_provider');
    }

    const srcDir = path.join(pDir, 'src');
    for (const file of fs.readdirSync(srcDir)) {
      const full = path.join(srcDir, file);
      if (file.endsWith('.d.ts')) {
        fs.copyFileSync(full, path.join(distDir, file));
      } else if (file.endsWith('.ts')) {
        const base = file.slice(0, -3);
        buildTsFile(full, distDir, base);
      }
    }
    console.log(`[npm-build] Built @ueprotocol/${name} -> ${path.relative(ROOT, distDir)}`);
  }
  console.log(`[npm-build] Runtime binary SHA-256 (win32-x64): ${binHash}`);
}

main();
