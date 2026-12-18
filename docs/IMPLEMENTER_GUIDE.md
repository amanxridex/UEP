# UEP Independent Implementer Guide (`IMPLEMENTER_GUIDE.md`)

**Audience:** Protocol engineers building an independent UEP client, provider, or runtime in any language (Go, Zig, C++, Python, TypeScript, Rust) **without copying Rust workspace internals**.  
**Working Verification:** See [`direct_wire_client.py`](file:///c:/Users/User/UEP/examples/adoption/direct_wire_client.py) (`83` lines implementing `UEP\x02` over raw sockets with zero UEP SDK imports).

---

## 1. Wire Framing Rules (`UEP\x02`)

Every network message across `Client <-> Runtime`, `Runtime <-> Provider`, and `Registry` uses identical length-prefixed framing:

```text
+---------------+---------+----------+------------------+-------------------------+
| Magic (4 B)   | Flags   | MsgType  | BodyLen (u32 BE) | Body (<= 16 MiB)        |
| "UEP\x02"     | 1 byte  | 1 byte   | 4 bytes          | optionally zlib-deflated|
+---------------+---------+----------+------------------+-------------------------+
```

- **Flags bit `0x04`:** Body is raw `zlib` compressed; receivers MUST enforce `decompressed_len <= 32 MiB` before allocating.
- **Primitive Encodings:**
  - `varuint`: unsigned LEB128 (`<= 10` bytes).
  - `vstr`: `varuint(utf8_byte_len) || utf8_bytes`.
  - `vint`: ZigZag `(n << 1) ^ (n >> 63)` encoded as `varuint`.
  - `opt_vstr`: `0x00` (None) or `0x01 || vstr` (Some).

---

## 2. Minimal Independent Client Sequence

1. **Optional PQ mTLS Layer:** Connect TLS 1.3 offering `X25519MLKEM768` (`0x11EC`). When server enforces `PqIdentityBind`, exchange `0x23` / `0x24` signed with `ML-DSA-65` over RFC 8446 exporter `uep-pq-id` (`32` bytes) before sending `0x01`.
2. **Send `Handshake` (`0x01`):** `corr(varuint) || client_id(vstr) || n_ver(1) || "0.1"(vstr) || auth_token(vstr) || codec(2=UbfV2) || credits(64) || session_id(0x00)`.
3. **Receive `HandshakeAck` (`0x02`):** Extract `session_id`, `negotiated_version`, `principal_id`, `granted_scopes`, `manifest_digest`.
4. **Discover (`0x05`) -> `DiscoverResp` (`0x06`):** Supply `query` or `known_digest` for delta skip (`unchanged = 1`).
5. **Execute (`0x07`) -> `ExecuteResp` (`0x08`):** `corr || req_id || session_id || idempotency(0x00) || script || n_inputs(0) || budget_opt(0) || async(0) || stream(0)`.

---

## 3. Native Provider Contract Requirements

Any external provider process implementing `ProviderRegister` (`0x17`) + `ProviderInvoke` (`0x19`) MUST:
1. Enforce declared `read` vs `write` effect separation and `required_scope` checks (`UEP-E301`).
2. Validate input types and bounds (`UEP-E202`) and unknown capabilities (`UEP-E203`).
3. Honor cancellation & per-call `deadline_ms` (`UEP-E402` / `UEP-E401`).
4. Validate `ExecutionAuthority` signatures independently when pinned (`ProviderSecurityConfig`).
5. Validate implementation compliance against [conformance/vectors.json](file:///c:/Users/User/UEP/conformance/vectors.json).
