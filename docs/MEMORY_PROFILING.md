# UEP Endurance Memory Profiling & Bounded Retention Report (`MEMORY_PROFILING.md`)

**Test Suites & Logs:**
- Deterministic unit bound test: `cargo test -p uep-host --test phase8c_grammar_and_memory_tests` (`test_phase8c_bounded_audit_idempotency_and_session_retention`)
- `301.28 s` bounded-memory soak: `188,915` ops, `0` errors (`627.1 req/s`, `audit_ret=16384/69127`, `plan_cache=5`, `idem=0`, `sessions=0`, `active_refs_after_gc=0`)
- `180.76 s` OS memory-sampled soak: [`eval-lab/phase7c_soak_8c.log`](file:///c:/Users/User/UEP/eval-lab/phase7c_soak_8c.log) vs Phase 7C baseline [`eval-lab/phase7c_soak_10m.log`](file:///c:/Users/User/UEP/eval-lab/phase7c_soak_10m.log)

---

## 1. Root Causes Identified in Phase 7C (`1 GiB` Peak / `707 MiB` Final RSS)

Inspecting runtime structures after the Phase 7C 30-minute soak (`1,088,778` completed requests) isolated four distinct retention contributors:

1. **Unbounded `AuditLogger` (`crates/uep-core/src/security.rs`):** `AuditState.entries` was an uncapped `Vec<AuditEntry>` allocating 5 heap strings per executed request—growing monotonically to `>200k–1.08M` entries across soak intervals.
2. **Unbounded `idempotency_cache` & `async_jobs` (`crates/uep-core/src/runtime.rs`):** `idempotency_cache` retained every keyed `ExecuteResponse` forever (even after session close), and `async_jobs` never evicted finished jobs.
3. **Unbounded Closed-Session Leftovers:** `close_session` purged `sessions` and `@ref`s cleanly, but left session-prefixed `idempotency_cache` entries resident.
4. **Legitimate Active Working Set (`~505–545 MiB` under load):** Maintaining `128` steady `events_10k` (`10,000`-row) encrypted references plus `16` concurrent PQ-mTLS client/worker connections accounts for the base ~505 MiB steady working set during active bursts.

---

## 2. Implemented Retention Caps (Zero Architectural Regressions)

| Runtime Component | Phase 8C Bound / Mechanism | Hash Chain / Correctness Guarantee |
| --- | --- | --- |
| **`AuditLogger` (`security.rs`)** | `VecDeque<AuditEntry>` capped at **`16,384`** entries (`DEFAULT_MAX_AUDIT_ENTRIES`) | `seq`, `total_recorded`, `evicted_entries`, and continuous SHA-256 `last_hash` remain unbroken across unlimited ops |
| **`idempotency_cache` (`runtime.rs`)** | Capped at **`4,096`** entries + pruned explicitly inside `close_session()` | Completed write idempotency within active session preserved up to 4,096 keys |
| **`async_jobs` (`runtime.rs`)** | Prunes finished `AsyncExecutionState` slots at **`2,048`** entries | Active running jobs unaffected |
| **`sessions` & `plan_cache` (`runtime.rs`)** | `sessions` capped at **`4,096`**, `plan_cache` capped at **`512`** | Exposes `UepRuntime::memory_stats() -> RuntimeMemoryStats` for live leak auditing |

Verified across `18,000` keyed operations in `test_phase8c_bounded_audit_idempotency_and_session_retention`:
- `audit_ret = 16384/18001`, `audit_evicted = 1617`, `plan_cache = 80 <= 512`, `idem = 1616 <= 4096` -> `0` across all fields immediately after `close_session`.

---

## 3. Measured Process Memory Curve (`Win32 GetProcessMemoryInfo`)

Comparing `180.76 s` post-fix run ([`phase7c_soak_8c.log`](file:///c:/Users/User/UEP/eval-lab/phase7c_soak_8c.log), `106,803` ops, `590.9 req/s`, `0` err, `1` `RuntimeServer` restart):

| Elapsed Window (`t_s`) | Working Set RSS (MiB) | Private Commit (MiB) | Peak RSS (MiB) | Runtime State |
| ---: | ---: | ---: | ---: | --- |
| `0.0 s` | `1.58` | `0.41` | `1.58` | Process startup |
| `15.4 s` | `504.39` | `515.48` | `504.72` | 16 PQ-mTLS clients + 128 active `events_10k` refs |
| `60.6 s` | `506.80` | `516.22` | `507.70` | Steady throughput plateau (`audit_ret=16384/40086`) |
| `120.6 s` | `509.33` | `519.13` | `509.83` | Flat `+4.94 MiB` across `74.5k` ops prior to restart |
| `135.6 s` | `637.25` | `657.21` | `763.49` | Overlap window during live `RuntimeServer` rebuild |
| `150.7 s` -> `165.7 s` | `545.63` -> `545.52` | `572.16` -> `585.20` | `763.49` | Post-restart steady plateau |
| `180.7 s` (final) | **`161.14`** | **`169.33`** | **`763.49`** | Sessions closed & final ref GC (`active_refs=0`, `idem=0`) |

**Comparison vs. Phase 7C Baseline (`10m` / `30m`):**
- Peak RSS dropped from `990.43 MiB` (`10m`) / `1,033.19 MiB` (`30m`) down to **`763.49 MiB`**.
- Settled Final RSS dropped from `620.62 MiB` / `706.64 MiB` down to **`161.14 MiB`** (`-77.2%` vs 30m).
- **Remaining Horizon:** Multi-hour (`>= 3,600 s`) post-fix soak testing has not yet been executed on this host and remains a pre-GA verification item.
