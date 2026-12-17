# UEP Compatibility Standard (`COMPATIBILITY.md`)

**Applies To:** `0.x` release line (`0.6.0-rc2`)  
**Related Spec:** [ARCHITECTURE_FREEZE.md](ARCHITECTURE_FREEZE.md), [SPECIFICATION.md](SPECIFICATION.md)

---

## 1. Wire Protocol & Codec Compatibility (`UEP\x02` / `v0.2`)

- **Frame Header:** `4`-byte magic `55 45 50 02` (`"UEP\x02"`), flag byte (DEFLATE compression bit), `u32` big-endian payload length (`MAX_WIRE_FRAME_BYTES = 16 MiB`), `u8` message opcode, variable body.
- **Frozen Message Opcodes (`0x01`..`0x24`):**
  - Core session/discovery/execution/stream: `0x01`..`0x1C` (`Handshake`, `Discover`, `Execute`, `StreamChunk`, `Cancel`, `RefDrop`, `ProviderRegister`, `ProviderInvoke`, etc.)
  - Security & Control-Plane opcodes: `0x1D` `ProviderInvokeAuth`, `0x1E` `QuantumPcsRekey`, `0x1F` `ControlRevokeCert`, `0x20` `ControlRotateEpoch`, `0x21` `ControlHealth`, `0x22` `ControlAck`
  - Mandatory PQ App Identity Gate: `0x23` `PqIdentityBind`, `0x24` `PqIdentityAck`
- **Hard Wire Bounds:** `MAX_DECOMPRESSED_BYTES = 32 MiB`, `MAX_WIRE_DEPTH = 64`. Any frame violating length, depth, or trailing-byte checks MUST abort with `UEP-E100` (`MalformedFrame`).
- **Additive Rule for `0.x`:** Existing opcode binary layouts and error codes (`UEP-E100`..`UEP-E599`) MUST NOT be modified incompatibly during `0.x`. New message types require monotonic allocation above `0x24`.

---

## 2. Instruction Language Compatibility

1. **Canonical UEP v0.1 (`uep 0.1`):** Frozen keyword set (`uep`, `budget`, `in`, `par`, `after`, `read`, `write`, `join`, `compare`, `keep`, `drop`, `if`/`else`, `try`/`catch`, `return`, pipeline stages `filter`, `select`, `sort`, `group`, `agg`, `limit`, `offset`, `count`). All valid `v0.1` scripts compile deterministically on `0.6.0-rc2` (`104/104` Phase 5 + `140/140` Phase 4 regression corpus passing).
2. **Adaptive Semantic Grammar (`UEP-ASG 0.4`):** 14 semantic primitives lowered strictly into `uep 0.1` ASTs without altering canonical semantics.
3. **Cognitive Language vNext (`op`: `query` / `ref_agg` / `join_agg` / `pattern` / `if` / `fs_read` / `write_insert`):** Additive JSON Schema; unknown operations MUST fail closed (`UEP-E203` / `ValidationError`).

---

## 3. Polyglot Client & Provider ABI Matrix

| SDK / Client | Runtime Requirement | Wire Codecs Verified | Mandatory Features Supported |
|---|---|---|---|
| Rust (`uep-core`, `uep-sdk`, `uep-transport`) | Rust `1.75+` (`2021` edition) | `UCTF`, `UBFv2`, PQ mTLS `TLS 1.3` (`X25519MLKEM768` / `MLKEM1024`) | Full `ExecutionAuthority`, `PqIdentityBind`, `MerkleAuditLog`, `RefHandle` vault |
| Python (`sdk/python`, `clients/python`) | Python `3.10+` (stdlib only, verified on `3.14.6`) | `UBFv2`, TCP (`tls`/`ssl` wrapper supported) | Typed params/outputs, R/W scope checks, `UEP-E202`/`E203`/`E301`/`E402`, provenance |
| TypeScript (`sdk/typescript`, `clients/typescript`) | Node.js `>= 24.0` (native TS stripping, tested on `v24.18.0`) | `UBFv2`, TCP (`node:tls` wrapper supported) | Typed params/outputs, R/W scope checks, cancellation, provenance |

---

## 4. External Infrastructure & Versioning Policy

- **Semantic Versioning (`0.minor.patch-rcN`):** Public crate/CLI/SDK breaking changes require incrementing `minor` before `1.0.0`. Legacy CLI benchmark/eval aliases (`demo`, `eval`, `eval-intent`, `eval-vnext`, `sustained-*`, `serve-*`) remain supported alongside canonical subcommands (`init`, `runtime`, `provider`, `discover`, `execute`, `validate`, `conformance`, `security`).
