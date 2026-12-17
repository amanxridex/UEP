# UEP Official npm Distribution Architecture (`NPM_DISTRIBUTION.md`)

**Target Version:** `0.8.0-beta.1` (`--tag beta`, experimental developer preview)  
**Registry:** `https://registry.npmjs.org/`  
**Current Publication State:** **`NOT YET PUBLISHED`** — all 6 workspace packages remain `"private": true` in Git until interactive owner authentication (`npm login`), scope confirmation, and final publication approval.

---

## 1. Scope & Registry Availability Check

Probed locally on `Node.js v24.18.0` / `npm 12.0.1` (`registry = https://registry.npmjs.org/`):
- **`npm whoami`:** `ENEEDAUTH` (owner has created an npm account, but this machine is not yet logged in; never pass credentials or OTPs in chat — run `npm login` interactively).
- **`@ueprotocol/sdk`, `@ueprotocol/provider`, `@ueprotocol/cli`:** `404 Not Found` (the `@uep` organization scope is currently unregistered on `registry.npmjs.org`).
- **Scope Tooling:** If the owner creates/claims the `@uep` npm organization or prefers their personal username scope (`@<username>`), run `python tools/configure_npm_scope.py @<approved-scope>` prior to building and publishing so every package and dependency updates atomically without impersonation.

---

## 2. Workspace Packages (`packages/*`)

Zero third-party npm runtime dependencies in all 6 packages (no MCP, OpenAPI, JSON-RPC, Cloudflare Code Mode, OpenAI SDK, or LangChain dependencies):

| Package (`0.8.0-beta.1`) | Archive Files | Tarball Size | Unpacked Size | SHA-256 Digest | Internal Deps |
| --- | ---: | ---: | ---: | --- | --- |
| `@ueprotocol/sdk` | `9` | `16,102 B` | `70,831 B` | `4f68164054417651883c074d5a4aec9fb6fa518e830a58c4f0873dc0e663840f` | `[]` |
| `@ueprotocol/provider` | `9` | `13,476 B` | `57,306 B` | `4271ae89b5e0fb67022409260df0e91478ce6ddfff52c9b92fc2a7e2d7c62880` | `[]` |
| `@ueprotocol/runtime` | `9` | `4,631,268 B` | `13,225,139 B` | `a3d67cbc6803bb1ef3af73d4cd4489c9dd313c8ba41882e69f46675c1b1d7f3c` | `[]` |
| `@ueprotocol/host` | `7` | `2,991 B` | `13,387 B` | `be7b37f493dfe721fef22d6dc7b4affe78383c807000e04a023ee6eda23b10c1` | `@ueprotocol/runtime`, `@ueprotocol/sdk` |
| `@ueprotocol/cli` | `9` | `1,930 B` | `5,219 B` | `cef59f858371b88ea57ef662a972714c393454d2891cd597f38fa8ba50df3d11` | `@ueprotocol/runtime` |
| `@ueprotocol/conformance` | `8` | `3,648 B` | `13,123 B` | `9d31b96c58f0967ba51643531429d1187b7adb56456434b1187761e377b6dcdc` | `@ueprotocol/host`, `@ueprotocol/provider`, `@ueprotocol/sdk` |

Machine-readable manifest: [`NPM_PUBLICATION_MANIFEST.json`](file:///c:/Users/User/UEP/NPM_PUBLICATION_MANIFEST.json).

---

## 3. Clean-Environment Verification (`node tools/validate_npm_packages.mjs`)

1. Inspected every packed `.tgz` archive member directly (`tarfile`) verifying strict allowlist compliance (`dist/`, `LICENSE`, `README.md`, `CHANGELOG.md`, `package.json`, `vectors.json`, `bin/win32-x64/{uep-cli.exe, CHECKSUMS.sha256}`) with **zero** `.git`, `.env`, keys, `crates/`, `eval-lab/`, `TECHNICAL_DISCLOSURES.md`, or secret matches.
2. Installed all 6 tarballs into a fresh isolated temp folder outside the workspace (`npm install --offline`), verified ESM (`@clean_consumer PASS`), CJS (`@clean_consumer_cjs PASS`), CLI `uep init` + `uep execute`, `@ueprotocol/host` adaptive `Direct` + `Graph` joins, `@ueprotocol/provider` `bindAndStart('127.0.0.1', 0)` / `stop()`, `@ueprotocol/conformance`, and clean `npm uninstall` (`@clean_uninstall PASS`).
