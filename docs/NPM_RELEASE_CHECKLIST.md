# UEP npm Beta Publication Checklist & Pre-Flight Gates (`NPM_RELEASE_CHECKLIST.md`)

**Target Distribution Tag:** `beta` (`0.8.0-beta.1` — **NEVER `latest`** for initial preview)  
**Repository Confidentiality:** Keep the Git repository **private / unpushed**; publish only approved public tarballs listed in [`NPM_PUBLICATION_MANIFEST.json`](file:///c:/Users/User/UEP/NPM_PUBLICATION_MANIFEST.json).

---

## 1. Completed Technical Pre-Flight Checks

- [x] Zero external npm dependencies on MCP, Cloudflare Code Mode, OpenAPI, JSON-RPC, or proprietary AI frameworks.
- [x] Explicit `"files"` allowlists inside all 6 `packages/*/package.json` manifests excluding `.git`, `.env`, `crates/`, `formal/`, `eval-lab/`, and `TECHNICAL_DISCLOSURES.md`.
- [x] Zero lifecycle `postinstall` scripts; zero unverified remote binary downloads (`@ueprotocol/runtime` checks bundled `CHECKSUMS.sha256` before spawn).
- [x] Dual ESM (`.mjs`), CommonJS (`.cjs`), and TypeScript declarations (`.d.ts`) built & tested across all 6 workspace suites (`npm test --workspaces`).
- [x] Tarball member audit + clean outside-workspace `npm install --offline` / execution / uninstall passed (`node tools/validate_npm_packages.mjs`).
- [x] Workspace & full Git history secret/hygiene scan passed (`python tools/audit_hygiene.py`).

---

## 2. Completed Owner & Live Verification Actions

1. [x] **Approve License Selection:** `MIT OR Apache-2.0` approved across all 6 packages.
2. [x] **Claim Scope & Authenticate (`amanx9` / `ueprotocol`):** Verified `npm whoami` (`amanx9`) and `npm org ls ueprotocol` (`amanx9 - owner`).
3. [x] **Approve Manifest & Publish (`--access public --tag beta`):** Removed `"private": true` on the 6 approved packages only, rebuilt tarballs (`NPM_PUBLICATION_MANIFEST.json`), and published in dependency order (`@ueprotocol/sdk`, `@ueprotocol/provider`, `@ueprotocol/runtime`, `@ueprotocol/host`, `@ueprotocol/cli`, `@ueprotocol/conformance`).
4. [x] **Post-Publish Live Registry Verification:** Verified `npm view <pkg>@0.8.0-beta.1`, `npm dist-tag ls`, and clean-directory `npm install @ueprotocol/*@beta` + `npx --yes @ueprotocol/cli@beta init` + SDK/Provider/Runtime/Host/Conformance checks against `https://registry.npmjs.org/`.
5. **Trusted Publishing / Provenance Note:**
   - Do not fabricate OIDC/Sigstore provenance attestations locally; configure npm Trusted Publishing only later inside authorized CI workflows without exposing the private repo.
