# `@ueprotocol/runtime` (`0.8.0-beta.1` — Experimental Developer Preview)

Native Rust runtime distribution & integrity verifier for the **Universal Execution Protocol (UEP)**. UEP's execution engine, Quantum Guard (`X25519MLKEM768` + `ML-DSA-65`), encrypted `@ref` storage, and compiler remain strictly implemented in compiled Rust—not rewritten in JavaScript.

---

## Supported Platforms

| Platform (`process.platform`-`process.arch`) | Binary Status | Verification |
| --- | --- | --- |
| `win32-x64` | **Included & Verified** | SHA-256 validated via `bin/win32-x64/CHECKSUMS.sha256` |
| `linux-x64`, `darwin-arm64`, `darwin-x64` | **Not Bundled in 0.8.0-beta.1** | Set `UEP_RUNTIME_BIN` (+ optional `UEP_RUNTIME_SHA256`) to a natively compiled binary; unsupported platforms fail explicitly |

---

## Usage

```ts
import { resolveRuntimeBinary, runRuntimeCommand } from '@ueprotocol/runtime';

const info = resolveRuntimeBinary();
console.log(info.path, info.sha256);

const res = runRuntimeCommand(['conformance', '--profile', 'core']);
console.log(res.stdout);
```

Never downloads unverified binaries from the network at install or runtime.
