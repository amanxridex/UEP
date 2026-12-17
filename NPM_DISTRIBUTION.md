# UEP Official npm Distribution Architecture (`NPM_DISTRIBUTION.md`)

**Target Version:** `0.8.0-beta.1` (`--tag beta`, experimental developer preview)  
**Registry:** `https://registry.npmjs.org/`  
**Current Publication State:** **`NOT YET PUBLISHED`** — all 6 workspace packages remain `"private": true` in Git until interactive owner authentication (`npm login`), scope confirmation, and final publication approval.

---

## 1. Scope & Registry Availability Check

Probed locally on `Node.js v24.18.0` / `npm 12.0.1` (`registry = https://registry.npmjs.org/`):
- **`npm whoami`:** `ENEEDAUTH` (owner has created an npm account, but this machine is not yet logged in; never pass credentials or OTPs in chat — run `npm login` interactively).
- **`@uep/sdk`, `@uep/provider`, `@uep/cli`:** `404 Not Found` (the `@uep` organization scope is currently unregistered on `registry.npmjs.org`).
- **Scope Tooling:** If the owner creates/claims the `@uep` npm organization or prefers their personal username scope (`@<username>`), run `python tools/configure_npm_scope.py @<approved-scope>` prior to building and publishing so every package and dependency updates atomically without impersonation.

---

## 2. Workspace Packages (`packages/*`)

Zero third-party npm runtime dependencies in all 6 packages (no MCP, OpenAPI, JSON-RPC, Cloudflare Code Mode, OpenAI SDK, or LangChain dependencies):

| Package (`0.8.0-beta.1`) | Archive Files | Tarball Size | Unpacked Size | SHA-256 Digest | Internal Deps |
| --- | ---: | ---: | ---: | --- | --- |
| `@uep/sdk` | `9` | `15,816 B` | `69,622 B` | `8de28fa12aa12bf1d1181c0ef6bf516e573ad0b8f989af8855ce83fb776987f0` | `[]` |
| `@uep/provider` | `9` | `13,441 B` | `57,163 B` | `86bca5e094ffb41e05b3f17cd56a5ae21570efc96231bed5324b2aa6d7982ef7` | `[]` |
| `@uep/runtime` | `9` | `4,632,853 B` | `13,234,956 B` | `f1e9e462bf039a40c7fec9e498ec6daf039c084167c3ff0f2d5c861b48a30a5d` | `[]` |
| `@uep/host` | `7` | `2,955 B` | `13,028 B` | `16032cc81e257bcc361d397110737684ff95d083a1e9c6feaf0bc8107eb93482` | `@uep/runtime`, `@uep/sdk` |
| `@uep/cli` | `9` | `1,903 B` | `4,957 B` | `100a434c5a8544e387120e7337bad444870d802bf3a336057593292aa13a2841` | `@uep/runtime` |
| `@uep/conformance` | `8` | `3,584 B` | `12,717 B` | `e8c010d7addc486f188ee5ea9bddcd1c9c566eecb28b709c89880fea9b96c99a` | `@uep/host`, `@uep/provider`, `@uep/sdk` |

Machine-readable manifest: [`NPM_PUBLICATION_MANIFEST.json`](file:///c:/Users/User/UEP/NPM_PUBLICATION_MANIFEST.json).

---

## 3. Clean-Environment Verification (`node tools/validate_npm_packages.mjs`)

1. Inspected every packed `.tgz` archive member directly (`tarfile`) verifying strict allowlist compliance (`dist/`, `LICENSE`, `README.md`, `CHANGELOG.md`, `package.json`, `vectors.json`, `bin/win32-x64/{uep-cli.exe, CHECKSUMS.sha256}`) with **zero** `.git`, `.env`, keys, `crates/`, `eval-lab/`, `TECHNICAL_DISCLOSURES.md`, or secret matches.
2. Installed all 6 tarballs into a fresh isolated temp folder outside the workspace (`npm install --offline`), verified ESM (`@clean_consumer PASS`), CJS (`@clean_consumer_cjs PASS`), CLI `uep init` + `uep execute`, `@uep/host` adaptive `Direct` + `Graph` joins, `@uep/provider` `bindAndStart('127.0.0.1', 0)` / `stop()`, `@uep/conformance`, and clean `npm uninstall` (`@clean_uninstall PASS`).
