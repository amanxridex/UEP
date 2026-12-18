# UEP Protocol Conformance Suite (`CONFORMANCE.md`)

## 1. Objective

Verify that **independent software implementations** in distinct programming languages communicate seamlessly using the published UEP v0.2 wire specification without sharing runtime code or FFI bindings.

---

## 2. Conformance Artifacts

- **Test Vectors & Fixtures:** [conformance/vectors.json](../conformance/vectors.json)
  - Exact binary hex wire vectors (`Ping`, `FlowCredit`, `Close`)
  - Malformed wire vectors (`bad_magic`, `truncated_header`, `trailing_byte`, `oversized_frame_length`, `unknown_msg_type`)
  - Valid UEP Language v0.1 script fixtures (cross-source parallel join + agg, arithmetic/records)
  - Invalid script fixtures (`UEP-E200` lex error, `UEP-E201` parse error, `UEP-E202` type error, `UEP-E203` effect mismatch, `UEP-E301` permission denied)
- **Rust Conformance Test:** [crates/uep-core/tests/conformance_tests.rs](../crates/uep-core/tests/conformance_tests.rs)
- **Independent Python 3 Client:** [clients/python/uep_client.py](../clients/python/uep_client.py) (pure Python stdlib `socket`, `struct`, `zlib` — zero Rust imports)
- **Cross-Language Live Conformance Runner:** [clients/python/test_conformance.py](../clients/python/test_conformance.py)

---

## 3. Running Conformance Tests

```powershell
# 1. Run Rust conformance & workspace tests
cargo test --workspace

# 2. Build uep-cli server binary and run Python cross-language conformance
cargo build -p uep-cli
python clients/python/test_conformance.py
```

### What `test_conformance.py` Verifies
1. Byte-for-byte encoding/decoding equivalence against `conformance/vectors.json`.
2. Rejection of all malformed wire frames (`UEP-E100`).
3. Live TCP orchestration of 4 independent Rust server processes (`serve-registry`, `serve-provider-memdb`, `serve-provider-ds`, `serve-runtime`) driven by Python:
   - HMAC-SHA256 `Handshake` & `Ping`
   - Cold and warm `Discover` digest caching
   - Streaming `Execute` of valid cross-provider workflows
   - Exact error codes on invalid scripts
   - Creating a 10,000-row `Ref`, executing a filtered `agg` against it over TCP, and dropping it with `RefDrop`.
