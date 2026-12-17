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

## 2. Mandatory Owner Actions Required Before Publication

1. **Approve License Selection:** Current `package.json` files specify `"MIT OR Apache-2.0"` matching root `Cargo.toml`; confirm or adjust before publishing publicly.
2. **Claim Scope / Authenticate Interactively (`npm login` + 2FA):**
   - Run `npm login` interactively on the release host (never share tokens or OTPs in chat).
   - Either create the `@uep` org on `npmjs.org` (`404` free at check time) OR re-target via:
     `python tools/configure_npm_scope.py @<your-npm-username-or-org>`
3. **Approve Publication Manifest & Clear `private: true` Guard:**
   - Review `NPM_PUBLICATION_MANIFEST.json` (`6` packages, exact byte sizes, SHA-256 digests, and `win32-x64` binary notice).
   - Set `"private": false` (or remove `"private"`) on approved packages only after sign-off, rebuild (`node tools/build_npm_packages.mjs`), inspect `npm pack --dry-run` + `npm publish --dry-run --access public --tag beta`, then publish in topological dependency order:
     1) `@ueprotocol/sdk`, `@ueprotocol/provider`, `@ueprotocol/runtime`
     2) `@ueprotocol/host`, `@ueprotocol/cli`
     3) `@ueprotocol/conformance`
4. **Post-Publish Live Registry Verification (Step 17):**
   - Run `npm view <pkg>@0.8.0-beta.1` and clean-dir `npm install <pkg>@0.8.0-beta.1`, then record the live `https://www.npmjs.com/package/...` URLs.
5. **Trusted Publishing / Provenance Note:**
   - Do not fabricate OIDC/Sigstore provenance attestations locally; configure npm Trusted Publishing only later inside authorized CI workflows without exposing the private repo.
