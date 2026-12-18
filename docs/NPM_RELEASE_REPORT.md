# UEP Phase 8G — Official npm Release Report (`NPM_RELEASE_REPORT.md`)

**UEP — Universal Execution Protocol**  
**Simple for AI. Intelligent in execution. Secure by design.**

**Published Version:** `0.8.0-beta.1` (`--tag beta`)  
**Official Namespace:** `@ueprotocol` (`@ueprotocol/sdk`, `@ueprotocol/provider`, `@ueprotocol/runtime`, `@ueprotocol/host`, `@ueprotocol/cli`, `@ueprotocol/conformance`)  
**Publication Status:** **`PUBLISHED_PUBLIC_BETA`** (**Experimental Developer Preview**, not production-certified; local tag `phase8-npm-beta1`; private Git repository remains unpushed)  

---

## 1. Registry Authentication & Scope Status

- `npm config get registry`: `https://registry.npmjs.org/`
- `npm whoami`: **`amanx9`**
- `npm org ls ueprotocol`: **`amanx9 - owner`** (verified owner of the official `ueprotocol` organization)
- **Live Registry Verification:** All six packages verified directly against `https://registry.npmjs.org/` via `npm view <pkg>@0.8.0-beta.1`, `npm dist-tag ls`, and clean outside-workspace `npm install @ueprotocol/*@beta` + `npx --yes @ueprotocol/cli@beta init my-project` + SDK/Provider/Runtime/Host/Conformance checks + `npm uninstall` (`0` vulnerabilities). *(Note: npm automatically assigns `latest: 0.8.0-beta.1` alongside `beta: 0.8.0-beta.1` on initial creation of a new package.)*

---

## 2. Published Package Manifest & Live Registry Digests

All 6 tarballs were published in dependency order (`sdk` -> `provider` -> `runtime` -> `host` -> `cli` -> `conformance`) under `MIT OR Apache-2.0`:

| Package | Version | Tarball (B) | SHA-256 Digest | Registry `dist.shasum` | Live npm URL |
| --- | --- | ---: | --- | --- | --- |
| `@ueprotocol/sdk` | `0.8.0-beta.1` | `16,092` | `274fd06e786ca8733655a249428b945fbcabfdbf4d35e7bcc21ed924ee46b9b9` | `8fd858a3a96171bb3448390f254db831befa112c` | https://www.npmjs.com/package/@ueprotocol/sdk |
| `@ueprotocol/provider` | `0.8.0-beta.1` | `13,466` | `ebf76fe74fc836ff3fc91d09be3d112b47e5fc8f42effb31eb7065c0a73dcd89` | `7b23499b6e04cbffb9fe12e78acfcb53ef593257` | https://www.npmjs.com/package/@ueprotocol/provider |
| `@ueprotocol/runtime` | `0.8.0-beta.1` | `4,631,261` | `38241faf26ac15167db9885e036ba42fc1f518316aea88b154d4cbe16f786a96` | `78b6642178d88be2ea817adf02b6d0dc842bef02` | https://www.npmjs.com/package/@ueprotocol/runtime |
| `@ueprotocol/host` | `0.8.0-beta.1` | `2,982` | `35c8b7af2f17b26d9759a3b31827f960587ae4728cb5cacb00dc70c6f087a68a` | `6f76364c2882301524349c5521fe089b814aa615` | https://www.npmjs.com/package/@ueprotocol/host |
| `@ueprotocol/cli` | `0.8.0-beta.1` | `1,919` | `2ae70b60a97f516d6dd532559203e0dea0eecfbe90483a2559290ed7d9cf4e12` | `7e1035951520f3ef8242f7537a24a36f934dd58f` | https://www.npmjs.com/package/@ueprotocol/cli |
| `@ueprotocol/conformance` | `0.8.0-beta.1` | `3,639` | `ca23710c2438bfe63d4d8d62dcf2134e1b7b4c666d7de8c5b5999bd45eaaa773` | `92c2cc609f3000150d8312235ba59df2883bf641` | https://www.npmjs.com/package/@ueprotocol/conformance |

**Platform & Security Disclosures:**
- Bundled runtime binary (`uep-cli.exe`, `sha256: c2d82223d9f81b91595b5d137a238cf4cdc5f12930e7a706626e195ca7a31bc3`) is verified on `win32-x64` only; `@ueprotocol/host` and `@ueprotocol/cli` depend transitively on `@ueprotocol/runtime` (set `UEP_RUNTIME_BIN` on other platforms).
- Pure Node.js `@ueprotocol/sdk` supports `dev_loopback` and `tls_classical`, and fails closed (`UEP-E303`) if `UEP-PQ-Standard` or `UEP-PQ-High` is requested.

---

## 3. Security Release Gates Verified

- **Bounded Runtime State (`crates/uep-core/src/runtime.rs`):**
  - `sessions` (`4,096` cap) and `async_jobs` (`2,048` cap after finished-job prune) **fail closed with `UEP-E401` (`BudgetExceeded`)** rather than clearing active sessions or active running jobs.
  - `idempotency_cache` (`4,096` cap) tags write entries `(ExecuteResponse, is_write=true)` and evicts only non-write entries, preserving write deduplication while `ExecutionAuthority` enforces persistent single-use write nonces across restarts (`UEPRPL01`).
  - `AuditLogger` retains a `16,384`-entry hash-chained ring while preserving continuous SHA-256 `last_hash`, `total_recorded`, and `evicted_entries`.
- **Fail-Closed npm SDK Security (`@ueprotocol/sdk`):**
  - `dev_loopback` rejects non-loopback hosts (`UEP-E303`).
  - Requesting `securityProfile: 'UEP-PQ-Standard'` or `'UEP-PQ-High'` on pure Node.js fails closed (`UEP-E303`) rather than silently downgrading to classical Node TLS.
