# Phase 1 Engineering Audit (`AUDIT.md`)

**Audit Scope:** Full line-by-line review of `crates/uep-core/src/*`, `crates/uep-providers/src/*`, and `SPECIFICATION.md` / `GRAMMAR.md` consistency prior to Phase 2 development.

---

## Summary of Findings

| ID | Severity | Component | Summary | Status |
| :--- | :--- | :--- | :--- | :--- |
| **AUD-01** | **CRITICAL** | `codec.rs` | Unbounded `Vec::with_capacity` from untrusted UBF length prefixes + unbounded recursion | Fixed (`aud01_*` tests) |
| **AUD-02** | **CRITICAL** | `parser.rs` | Unbounded recursion depth in expression/block parsing (stack overflow DoS) | Fixed (`aud02_*` test) |
| **AUD-03** | **CRITICAL** | `transforms.rs` | Unchecked signed integer arithmetic (`-i64::MIN`, `+`, `-`, `*`, `/`, `%`, `sum`) | Fixed (`aud03_*` test) |
| **AUD-04** | **CRITICAL** | `transforms.rs`, `value.rs` | Unvalidated `TableData` row widths causing out-of-bounds panics | Fixed (`aud04_*` test) |
| **AUD-05** | **CRITICAL** | `planner.rs`, `runtime.rs` | Missing WAW/WAR edges on variable rebinding (parallel race) + unguarded transform loops ignoring `budget.ms`/cancel | Fixed (`aud05_*` test) |
| **AUD-06** | **HIGH** | `fs.rs` | `fs::create_dir_all(parent)` executed before parent canonicalization check (symlink/junction escape) | Fixed |
| **AUD-07** | **HIGH** | `refs.rs`, `codec.rs` | Non-CSPRNG reference IDs (time+counter SplitMix64) & `TAG_REF` type loss on `List<T>`/`Ref<T>` | Fixed (`getrandom` CSPRNG + `aud07_*` test) |
| **AUD-08** | **HIGH** | `transforms.rs` | `join` / `compare` key serialization mismatch (`Int(1)` vs `Float(1.0)`), `Null==Null` inner-join match, duplicate key overwrite in `compare` | Fixed |
| **AUD-09** | **HIGH** | `types.rs`, `validator.rs` | `if`/`try` binding scope divergence between `TypeChecker` and `Runtime`; `join` alias validation missing | Fixed |
| **AUD-10** | **MEDIUM** | `protocol.rs`, `codec.rs`, `runtime.rs` | Incomplete protocol coverage: missing UBF/UCTF codecs for `Handshake`/`Discover`/`Cancel`, no UCTF decoder, unemitted `StreamEvent`, no audit log or rate limiting | Addressed in Phase 2 Transport & Security |
| **AUD-11** | **MEDIUM** | `value.rs` | `estimated_bytes()` underestimates Rust heap metadata (`Vec`/`BTreeMap` overhead) for quota accounting | Fixed |
| **AUD-12** | **LOW** | `codec.rs`, `budget.rs` | `unwrap_ubf_frame` ignores trailing bytes; `elapsed_ms()` integer truncation at `<1ms` | Fixed (`aud01_*` trailing-byte test) |

---

## Detailed Findings & Remediation

### AUD-01 [CRITICAL] Unbounded Allocation & Recursion in Wire Codec (`codec.rs`)
- **Location:** `crates/uep-core/src/codec.rs` lines `234-250`, `324-361`, `467-508`.
- **Issue:** `decode_value_ubf` and `Cursor::read_str` allocate `Vec::with_capacity(len)` directly from untrusted big-endian `u32` wire lengths before checking `remaining_bytes()`. A 17-byte crafted payload with `row_len = 0xFFFFFFFF` or nested `TAG_LIST` recursion crashes the runtime via OOM abort or stack overflow. `unwrap_ubf_frame` also permits trailing bytes after `9 + len`.
- **Remediation:**
  1. Enforce `MAX_UBF_FRAME_BYTES` (16 MiB default, configurable), `MAX_UBF_DEPTH` (64), and `MAX_COLLECTION_LEN` (1,000,000).
  2. Validate `len <= cur.remaining()` before any `Vec::with_capacity` allocation (for `Table`, enforce `col_len <= remaining` and `row_len <= remaining` since every cell requires at least 1 tag byte).
  3. Reject trailing bytes (`bytes.len() != 9 + len`) and checked-add frame offsets.

### AUD-02 [CRITICAL] Unbounded Parser Recursion Depth (`parser.rs`)
- **Location:** `crates/uep-core/src/parser.rs` (`parse_expr`, `parse_primary`, `parse_stmt`, `parse_type`).
- **Issue:** Deeply nested parentheses `((((...))))` or nested `if { if { ... } }` cause unbounded Rust call-stack growth and stack overflow panic.
- **Remediation:** Track `depth: usize` across recursive parser methods and reject inputs exceeding `MAX_PARSE_DEPTH = 128` (and `MAX_TOKENS = 100_000` in lexer) with `UEP-E201` (`ParseError`) / `UEP-E200` (`LexError`).

### AUD-03 [CRITICAL] Signed Integer Overflow & Division Traps (`transforms.rs`)
- **Location:** `crates/uep-core/src/transforms.rs` lines `341`, `593`, `624`, `631-642`.
- **Issue:** `i64::MIN.neg()`, `i64::MAX + 1`, `i64::MIN - 1`, `i64::MIN / -1`, `i64::MIN % -1`, and `sum()` accumulation panic in debug mode or wrap silently in release mode.
- **Remediation:** Replace all integer arithmetic in `eval_unary`, `eval_binary`, and `compute_agg` with `checked_neg`, `checked_add`, `checked_sub`, `checked_mul`, `checked_div`, `checked_rem`, returning structured `UEP-E500` (`Integer overflow` / `Division by zero`) errors.

### AUD-04 [CRITICAL] Unchecked `TableData` Row Widths (`value.rs`, `transforms.rs`, `codec.rs`)
- **Location:** `crates/uep-core/src/transforms.rs` lines `138`, `156`, `182`, `198`, `433`, `506`; `crates/uep-core/src/value.rs` line `80`.
- **Issue:** Direct indexing `r[i]`, `a[idx]`, `row[l_idx]` assumes `row.len() == columns.len()`. A ragged table from `ds.save` or malformed input panics with index-out-of-bounds.
- **Remediation:** Add `TableData::try_new` / validation normalizing or rejecting ragged rows, and use `.get(idx).unwrap_or(&Value::Null)` or validate row widths on entry to every transform and codec decode.

### AUD-05 [CRITICAL] Missing WAW/WAR Dependency Edges in Planner & Unguarded Loops (`planner.rs`, `runtime.rs`, `transforms.rs`)
- **Location:** `crates/uep-core/src/planner.rs` lines `102-136`; `crates/uep-core/src/transforms.rs` lines `115`, `449`.
- **Issue:**
  1. Rebinding a variable (`x = read a; x = read b`) overwrites `producer_of["x"]` without adding a dependency edge from the prior producer and readers of `x`, placing both writes into Wave 0 concurrently and causing non-deterministic races.
  2. Large `filter` / `join` / `compare` loops do not poll `BudgetController::check_time_and_cancel()`, so `budget.ms` and `cancel_execution()` cannot interrupt an expensive relational transform.
- **Remediation:**
  1. In `Planner::flatten_stmts`, when `name` already exists in `producer_of` or `last_consumers`, add WAW (`producer_of[name]`) and WAR (`last_consumers[name]`) dependency edges before updating `producer_of`.
  2. Pass `&BudgetController` (or cooperative check callback) into `transforms::apply_pipe`, `execute_join`, and `execute_compare` to check deadlines/cancellation periodically (e.g., every 1,024 rows) and cap join output rows against `budget.rows` / safety ceiling.

### AUD-06 [HIGH] Pre-Canonicalization `create_dir_all` in Sandboxed FS (`fs.rs`)
- **Location:** `crates/uep-providers/src/fs.rs` lines `68-93`.
- **Issue:** `resolve_confined(rel, false)` invokes `fs::create_dir_all(parent)` *before* `fs::canonicalize(parent)`. If any existing prefix component is a symlink or Windows directory junction escaping `self.root`, `create_dir_all` creates directories outside the sandbox before the escape is detected.
- **Remediation:** Walk path components incrementally from `self.root`. For each existing component, call `fs::canonicalize` and verify `starts_with(&self.root)` *before* creating any new subdirectory.

### AUD-07 [HIGH] Non-CSPRNG Reference IDs & `TAG_REF` Type Loss (`refs.rs`, `codec.rs`)
- **Location:** `crates/uep-core/src/refs.rs` lines `74-89`; `crates/uep-core/src/codec.rs` line `365`.
- **Issue:**
  1. `next_opaque_id()` derives IDs only from `SystemTime::now()` + atomic counter via SplitMix64 (predictable under time-window estimation).
  2. `decode_value_ubf` uses `UepType::parse_name(&ty_str)` which fails on compound types (`List<Int>`, `Ref<Table>`), silently turning them into `UepType::Table`.
- **Remediation:**
  1. Generate 128-bit reference IDs from the OS CSPRNG (`getrandom` / audited CSPRNG).
  2. Implement `UepType::parse_full(&str)` recursive parser so compound types round-trip faithfully.

### AUD-08 [HIGH] `join` / `compare` Key Equality & Null Semantics (`transforms.rs`)
- **Location:** `crates/uep-core/src/transforms.rs` lines `433`, `450`, `506`, `523`.
- **Issue:**
  1. Keys are hashed via `to_compact_text()`, causing `Int(1)` (`"1"`) and `Float(1.0)` (`"1.0"`) to miss joins despite `values_equal(Int(1), Float(1.0)) == true`, while `Null` matches `Null` in inner joins.
  2. `compare` stores rows in a `BTreeMap` keyed by `key_col`, silently dropping duplicate keys instead of reporting or failing cleanly.
- **Remediation:** Introduce canonical `CanonicalKey` normalization (`Int(i)` and integral `Float(f)` share numeric key representation, `Null` never matches in `join` keys, `NaN` rejected/distinct) and track duplicate key counts or multi-sets in `compare`.

### AUD-09 [HIGH] `TypeChecker` / `Validator` Scope & Join Alias Divergence (`types.rs`, `validator.rs`)
- **Location:** `crates/uep-core/src/types.rs` lines `138-167`, `349-363`; `crates/uep-core/src/validator.rs` line `194`.
- **Issue:** `TypeChecker` discards bindings inside `if`/`else`/`try`/`catch` while `Runtime` merges them into `env`. `join(left, right, on=(a.x == b.y))` never validates `left_alias`/`right_alias` consistency or non-empty column lists in `select`/`sort`/`group`/`agg`.
- **Remediation:** Enforce consistent lexical scoping (or track conditionally merged types as `Any`/union when bound in branches) and validate `join` aliases and non-empty pipe column lists in `Validator`.

### AUD-10 / AUD-11 / AUD-12 [MEDIUM / LOW]
- **Protocol gaps (`SPECIFICATION.md` vs Phase 1):** UBF/UCTF framing only covered `ExecuteRequest`/`ExecuteResponse`, not `Handshake`, `Discover`, `StreamEvent`, `Cancel`, `Status`, `RefInspect`, or `RefDrop`. Addressed directly in Phase 2's full wire protocol and multi-process transport layer.
- **Quota estimation (`value.rs`):** Add container overhead constants to `estimated_bytes()` so principal memory accounting reflects realistic heap footprint.
- **Trailing bytes (`codec.rs`):** Enforce `bytes.len() == 9 + len` in `unwrap_ubf_frame`.

---

## Remaining Phase 1 Limitations (Accepted Until Targeted Phase 2 Milestones)
- Cooperative cancellation inside `std::thread::scope` cannot preempt an external blocking syscall until the provider returns (mitigated in Phase 2 by async I/O & process isolation).
- Single-process in-memory execution in Phase 1 (replaced in Phase 2 Section 3 by independent Client, Runtime, Registry, and Provider processes).
