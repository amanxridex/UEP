# UEP npm Package Compatibility & Security Matrix (`PACKAGE_COMPATIBILITY.md`)

**Release:** `0.8.0-beta.1` (Experimental Developer Preview) | **Protocol:** `0.1` | **Wire Frame:** `UEP\x02` (`v0.2`)

---

## 1. Platform & Runtime Support

| Package | Node.js | Module Systems | OS / Architecture Support |
| --- | --- | --- | --- |
| `@ueprotocol/sdk` | `>= 20.0.0` (tested `v24.18.0`) | ESM + CJS + `.d.ts` | Any OS supported by Node >= 20 |
| `@ueprotocol/provider` | `>= 20.0.0` (tested `v24.18.0`) | ESM + CJS + `.d.ts` | Any OS supported by Node >= 20 |
| `@ueprotocol/runtime` | `>= 20.0.0` | ESM + CJS + `.d.ts` | **`win32-x64` bundled & SHA-256 verified**; Linux/macOS explicitly fail (`UEP-E101`) unless `UEP_RUNTIME_BIN` points to a natively built `uep-cli` |
| `@ueprotocol/host` | `>= 20.0.0` | ESM + CJS + `.d.ts` | Same as `@ueprotocol/runtime` (`win32-x64` verified; `UEP_RUNTIME_BIN` override elsewhere) |
| `@ueprotocol/cli` | `>= 20.0.0` | CLI `uep` bin + ESM/CJS/d.ts | Same as `@ueprotocol/runtime` |
| `@ueprotocol/conformance` | `>= 20.0.0` | ESM + CJS + `.d.ts` | Any OS for wire/provider/grammar checks |

---

## 2. Security Profile Compatibility

- **Loopback Guard (`@ueprotocol/sdk`):** `securityMode: 'dev_loopback'` strictly enforces `127.0.0.1` / `::1` / `localhost` and refuses remote plaintext connections (`UEP-E303`).
- **Node TLS Mode (`@ueprotocol/sdk` / `@ueprotocol/provider`):** Standard Node TLS 1.3 provides classical transport encryption; it does **not** perform native Rust `ML-DSA-65` RFC 8446 exporter identity binding (`PqIdentityBind`). Full `UEP-PQ-Standard` enforcement requires `@ueprotocol/runtime` (native Rust core).
- **Pre-GA Status:** No package in `0.8.0-beta.1` may be presented as externally audited or production-certified.
