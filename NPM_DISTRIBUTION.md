# UEP Official npm Distribution Architecture (`NPM_DISTRIBUTION.md`)

**Published Version:** `0.8.0-beta.1` (`--tag beta`, experimental developer preview)  
**Registry:** `https://registry.npmjs.org/`  
**Publication State:** **`PUBLISHED_PUBLIC_BETA`** — all 6 `@ueprotocol/*@0.8.0-beta.1` packages are publicly published on `registry.npmjs.org` (`MIT OR Apache-2.0`); root workspace and private Git repository remain unpushed.

---

## 1. Registry Ownership & Live Verification

Verified on `Node.js v24.18.0` / `npm 12.0.1` (`registry = https://registry.npmjs.org/`):
- **`npm whoami`:** `amanx9` (`npm org ls ueprotocol` -> `amanx9 - owner`)
- **`npm access get status`:** All 6 `@ueprotocol/*` packages confirmed `public` and verified via `npm view <pkg>@0.8.0-beta.1` and clean outside-workspace `npm install @ueprotocol/*@beta` + `npx --yes @ueprotocol/cli@beta init my-project` + conformance (`passed: true`, `wireChecks=4, providerChecks=5, hostChecks=2`).

---

## 2. Workspace Packages (`packages/*`)

Zero third-party npm runtime dependencies in all 6 packages (no MCP, OpenAPI, JSON-RPC, Cloudflare Code Mode, OpenAI SDK, or LangChain dependencies):

| Package (`0.8.0-beta.1`) | Archive Files | Tarball Size | Unpacked Size | SHA-256 Digest | Internal Deps |
| --- | ---: | ---: | ---: | --- | --- |
| `@ueprotocol/sdk` | `9` | `16,092 B` | `70,811 B` | `274fd06e786ca8733655a249428b945fbcabfdbf4d35e7bcc21ed924ee46b9b9` | `[]` |
| `@ueprotocol/provider` | `9` | `13,466 B` | `57,286 B` | `ebf76fe74fc836ff3fc91d09be3d112b47e5fc8f42effb31eb7065c0a73dcd89` | `[]` |
| `@ueprotocol/runtime` | `9` | `4,631,261 B` | `13,225,119 B` | `38241faf26ac15167db9885e036ba42fc1f518316aea88b154d4cbe16f786a96` | `[]` |
| `@ueprotocol/host` | `7` | `2,982 B` | `13,367 B` | `35c8b7af2f17b26d9759a3b31827f960587ae4728cb5cacb00dc70c6f087a68a` | `@ueprotocol/runtime`, `@ueprotocol/sdk` |
| `@ueprotocol/cli` | `9` | `1,919 B` | `5,199 B` | `2ae70b60a97f516d6dd532559203e0dea0eecfbe90483a2559290ed7d9cf4e12` | `@ueprotocol/runtime` |
| `@ueprotocol/conformance` | `8` | `3,639 B` | `13,103 B` | `ca23710c2438bfe63d4d8d62dcf2134e1b7b4c666d7de8c5b5999bd45eaaa773` | `@ueprotocol/host`, `@ueprotocol/provider`, `@ueprotocol/sdk` |

Machine-readable manifest: [`NPM_PUBLICATION_MANIFEST.json`](file:///c:/Users/User/UEP/NPM_PUBLICATION_MANIFEST.json).

---

## 3. Clean-Environment Verification (`node tools/validate_npm_packages.mjs`)

1. Inspected every packed `.tgz` archive member directly (`tarfile`) verifying strict allowlist compliance (`dist/`, `LICENSE`, `README.md`, `CHANGELOG.md`, `package.json`, `vectors.json`, `bin/win32-x64/{uep-cli.exe, CHECKSUMS.sha256}`) with **zero** `.git`, `.env`, keys, `crates/`, `eval-lab/`, `TECHNICAL_DISCLOSURES.md`, or secret matches.
2. Installed all 6 tarballs into a fresh isolated temp folder outside the workspace (`npm install --offline`), verified ESM (`@clean_consumer PASS`), CJS (`@clean_consumer_cjs PASS`), CLI `uep init` + `uep execute`, `@ueprotocol/host` adaptive `Direct` + `Graph` joins, `@ueprotocol/provider` `bindAndStart('127.0.0.1', 0)` / `stop()`, `@ueprotocol/conformance`, and clean `npm uninstall` (`@clean_uninstall PASS`).
