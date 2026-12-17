# UEP Phase 8G — Official npm Release Readiness Report (`NPM_RELEASE_REPORT.md`)

**UEP — Universal Execution Protocol**  
**Simple for AI. Intelligent in execution. Secure by design.**

**Target Version:** `0.8.0-beta.1` (`--tag beta`)  
**Target Namespace:** `@ueprotocol` (`@ueprotocol/sdk`, `@ueprotocol/provider`, `@ueprotocol/runtime`, `@ueprotocol/host`, `@ueprotocol/cli`, `@ueprotocol/conformance`)  
**Current Publication Status:** **`READY_FOR_OWNER_APPROVAL_NOT_PUBLISHED`** (local checkpoint `phase8-prepublish`; `"private": true` retained until owner approval and `ueprotocol` authentication)

---

## 1. Registry Authentication & Scope Status

- `npm config get registry`: `https://registry.npmjs.org/`
- `npm whoami`: **`amanx9`** (logged in as personal account `amanx9`, **not** `ueprotocol`)
- `npm view @ueprotocol/sdk` / `@ueprotocol/cli`: `404 Not Found` (`@ueprotocol` is not yet registered/claimed on `npmjs.org`).
- **Action Required Before Live Publish:** Either create/claim the `ueprotocol` organization under `amanx9` (if `ueprotocol` is an org) OR run `npm login` interactively as the `ueprotocol` npm user with 2FA.

---

## 2. Final Publication Manifest (`PUBLIC_PACKAGE_MANIFEST.json`)

All 6 tarballs were built from commit `5d1b045` + Phase 8G bounded-state/SDK security hardening, scanned byte-by-byte (`tarfile`), dry-run published (`npm publish --dry-run --access public --tag beta` in isolated temp dirs), and verified via clean outside-workspace `npm install --offline`, ESM/CJS tests, CLI `init`/`execute`, conformance, and `npm uninstall`:

| Package | Version | Licence | Tarball (B) | Files | SHA-256 Digest | Deps | Platforms |
| --- | --- | --- | ---: | ---: | --- | --- | --- |
| `@ueprotocol/sdk` | `0.8.0-beta.1` | `MIT OR Apache-2.0` | `16,102` | `9` | `4f68164054417651883c074d5a4aec9fb6fa518e830a58c4f0873dc0e663840f` | `[]` | Any Node >= 20 OS |
| `@ueprotocol/provider` | `0.8.0-beta.1` | `MIT OR Apache-2.0` | `13,476` | `9` | `4271ae89b5e0fb67022409260df0e91478ce6ddfff52c9b92fc2a7e2d7c62880` | `[]` | Any Node >= 20 OS |
| `@ueprotocol/runtime` | `0.8.0-beta.1` | `MIT OR Apache-2.0` | `4,631,268` | `9` | `a3d67cbc6803bb1ef3af73d4cd4489c9dd313c8ba41882e69f46675c1b1d7f3c` | `[]` | `win32-x64` bundled; others via `UEP_RUNTIME_BIN` |
| `@ueprotocol/host` | `0.8.0-beta.1` | `MIT OR Apache-2.0` | `2,991` | `7` | `be7b37f493dfe721fef22d6dc7b4affe78383c807000e04a023ee6eda23b10c1` | `@ueprotocol/runtime`, `@ueprotocol/sdk` | `win32-x64` bundled; others via `UEP_RUNTIME_BIN` |
| `@ueprotocol/cli` | `0.8.0-beta.1` | `MIT OR Apache-2.0` | `1,930` | `9` | `cef59f858371b88ea57ef662a972714c393454d2891cd597f38fa8ba50df3d11` | `@ueprotocol/runtime` | `win32-x64` bundled; others via `UEP_RUNTIME_BIN` |
| `@ueprotocol/conformance` | `0.8.0-beta.1` | `MIT OR Apache-2.0` | `3,648` | `8` | `9d31b96c58f0967ba51643531429d1187b7adb56456434b1187761e377b6dcdc` | `@ueprotocol/host`, `@ueprotocol/provider`, `@ueprotocol/sdk` | Any Node >= 20 OS |

---

## 3. Security Release Gates Verified

- **Bounded Runtime State (`crates/uep-core/src/runtime.rs`):**
  - `sessions` (`4,096` cap) and `async_jobs` (`2,048` cap after finished-job prune) **fail closed with `UEP-E401` (`BudgetExceeded`)** rather than clearing active sessions or active running jobs.
  - `idempotency_cache` (`4,096` cap) tags write entries `(ExecuteResponse, is_write=true)` and evicts only non-write entries, preserving write deduplication while `ExecutionAuthority` enforces persistent single-use write nonces across restarts (`UEPRPL01`).
  - `AuditLogger` retains a `16,384`-entry hash-chained ring while preserving continuous SHA-256 `last_hash`, `total_recorded`, and `evicted_entries`.
- **Fail-Closed npm SDK Security (`@ueprotocol/sdk`):**
  - `dev_loopback` rejects non-loopback hosts (`UEP-E303`).
  - Requesting `securityProfile: 'UEP-PQ-Standard'` or `'UEP-PQ-High'` on pure Node.js fails closed (`UEP-E303`) rather than silently downgrading to classical Node TLS.
