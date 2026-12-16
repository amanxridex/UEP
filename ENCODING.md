# UEP Adaptive Wire Encoding Specification (`ENCODING.md`)

## 1. Four-Way Encoding Separation

UEP separates encoding into four explicit planes to avoid confusing network bandwidth reduction with LLM token savings:

1. **Model-Facing Instruction Encoding:** UEP Language v0.1 (`GRAMMAR.md`).
2. **Model-Facing Result Encoding:** Bounded compact text (`Value::to_compact_text`) and `@ref(...)` handles.
3. **Machine-to-Machine Wire Encoding:** `UEP\x02` adaptive binary framing (`UBFv2`) with optional DEFLATE, plus `UBFv1` and `UCTF`.
4. **Internal Execution Representation:** Typed Rust `Value` / `TableData` / `LazyPlan`.

---

## 2. Wire Frame Format (`UEP\x02`)

Every network packet uses a **10-byte big-endian outer header**:

```text
 0   1   2   3   4        5          6   7   8   9     10 .. 10+L-1
+---+---+---+---+--------+----------+---+---+---+---+---------------+
| U | E | P |02 | flags  | msg_type |  payload_len  |    payload    |
+---+---+---+---+--------+----------+---+---+---+---+---------------+
```

- `magic`: `0x55 0x45 0x50 0x02` (`"UEP\x02"`).
- `flags`:
  - Bits `0..1`: `0x00` = `UBFv2`, `0x01` = `UCTF`.
  - Bit `2` (`0x04`): Payload is standard `zlib` (DEFLATE) compressed (`flate2` / Python `zlib`).
  - Bit `3` (`0x08`): Streaming chunk frame.
- `msg_type`: `0x01..0x17`, `0xFF` (`Error`). Unknown message types are rejected with `UEP-E100`.
- `payload_len`: Unsigned 32-bit big-endian integer, strictly bounded (`MAX_WIRE_FRAME_BYTES = 16 MiB`). Trailing bytes (`actual_len != 10 + payload_len`) are rejected (`UEP-E100`).
- **Decompression Bomb Guard:** Inflated payloads are capped at `MAX_DECOMPRESSED_BYTES = 32 MiB`.

---

## 3. UBFv2 Value & Columnar Table Encoding

### Primitive Encodings
- `0x00` `Null` (0 bytes)
- `0x01` `Bool` (1 byte: `0` or `1`)
- `0x02` `Int` — **ZigZag (`(n << 1) ^ (n >> 63)`) + unsigned LEB128 varint** (max 10 bytes)
- `0x03` `Float` — IEEE-754 64-bit big-endian
- `0x04` `Text` — LEB128 byte length + UTF-8 bytes
- `0x05` `Bytes` — LEB128 byte length + raw bytes
- `0x06` `List` — LEB128 item count + items (max nesting depth `64`)
- `0x07` `Record` — LEB128 entry count + `(vstr, value)` pairs
- `0x09` `Ref` — `id`, `inner_type`, `row_count`, `byte_size`, `expires_in_ms`

### Column-Oriented Table (`0x08` `VTAG_TABLE_V2`)
1. `col_count` (varint) + column names (`vstr[]`).
2. `row_count` (varint).
3. **Shared String Dictionary:** `dict_len` (varint) + unique UTF-8 strings (`vstr[]`) across dictionary-encoded text columns.
4. Per column:
   - `col_encoding`:
     - `0x01` (`COL_INT_ZIGZAG`): ZigZag varints for non-null rows
     - `0x02` (`COL_FLOAT_F64`): 8-byte IEEE-754 floats for non-null rows
     - `0x03` (`COL_BOOL_BITMAP`): Bit-packed booleans (`ceil(rows / 8)` bytes!)
     - `0x04` (`COL_TEXT_DICT`): Varint indices into the shared dictionary
     - `0x05` (`COL_MIXED`): Tagged UBFv2 values for heterogeneous columns
   - `has_nulls` (`0` | `1`): When `1`, followed by a `ceil(rows / 8)` byte **Null Bitmap**; null cells emit zero value bytes.

---

## 4. Malformed Input & Limit Rules

- All collection/string counts are checked against `remaining_bytes()` **before** `Vec::with_capacity` allocation (`AUD-01`).
- Maximum recursion depth is `64` (`MAX_WIRE_DEPTH`).
- Maximum collection length is `1,000,000` (`MAX_WIRE_COLLECTION`).
- Measured compression and byte comparisons across workloads are recorded in [BENCHMARKS.md](BENCHMARKS.md).
