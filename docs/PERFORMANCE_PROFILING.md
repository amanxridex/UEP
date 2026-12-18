# UEP Execution Stage Profiling & Bottleneck Refinement (`PERFORMANCE_PROFILING.md`)

**Phase 6D** diagnosed why Phase 5's sustained 60-second benchmark showed a wide gap between median (`p50 = 0.393 ms`) and tail (`p95 = 32.705 ms`, `p99 = 38.373 ms`) latency, instrumented all 12 execution stages, implemented lock/thread/allocation optimizations with all security checks active, and measured before/after improvements.

---

## 1. Root Causes Identified Before Optimization

Stage instrumentation (`target/release/uep-cli.exe stage-profile`) and code inspection isolated four primary bottlenecks:

1. **Per-Query OS Thread Creation (`runtime.rs` `execute_plan_ready_queue`):**
   - Multi-branch DAG plans (`plan.max_parallelism > 1`, such as cross-provider joins) spawned fresh OS worker threads inside `std::thread::scope` on every request, creating severe Windows scheduler tail queueing under 8 concurrent mTLS handlers (`W2_CrossJoinAgg` single-thread `237 us` vs 8-client `p99 = 19.468 ms`).
2. **Global Reference Store Write-Lock Serialization (`refs.rs` `store_with_options` & `resolve_materialized`):**
   - `store_with_options` previously held the exclusive `self.entries.write()` lock while serializing `10,000`-row tables, hashing `SHA-384`, and acquiring `self.keyring.write()` for `AES-256-GCM` encryption (`nonce_seq` mutation). `resolve_materialized` also held `entries.write()` during decryption.
3. **Repeated AST Parse / TypeCheck / Optimise / DAG Planning (`runtime.rs` `execute_compiled_pipeline`):**
   - Identical recurring scripts re-allocated AST nodes, type maps, and planner graphs from scratch (`53.30 us` at `p50`).
4. **Dual Lock Acquisitions & Buffer Reallocations (`security.rs`, `wire.rs`):**
   - `AuditLogger::record` acquired two separate mutexes (`entries` and `last_hash`) per request; `encode_value_to_vec` started from an unsized `Vec::new()`, repeatedly reallocating on large `TableData` serialization.

---

## 2. Implemented Refinements (Security Checks Intact)

1. **Persistent Pre-Warmed Worker Pool (`RuntimeWorkerPool` in [runtime.rs](file:///c:/Users/User/UEP/crates/uep-core/src/runtime.rs)):**
   - Pre-spawns `2..=6` persistent runtime worker threads on `UepRuntime::new()`, dispatches sibling ready DAG nodes safely using `Arc`-wrapped immutable `CapabilityRegistry` snapshots (`CapabilityRegistry::clone`), and executes one ready node inline on the caller thread without ever blocking ready dependents behind slow siblings.
2. **Lock-Free Cryptographic Sealing & Concurrent Reference Reads ([refs.rs](file:///c:/Users/User/UEP/crates/uep-core/src/refs.rs)):**
   - Converted `RefKeyring.nonce_seq` to `AtomicU64` (`try_update`), allowing `seal_value` under `&self` (`keyring.read()`).
   - Moved `encode_value_to_vec`, `sha384_commit`, and `AES-256-GCM` sealing/opening completely **outside** `self.entries.write()`; readers acquire `entries.read()` and decrypt lock-free.
3. **Compiled Plan Cache with Mandatory Per-Call Security Revalidation ([runtime.rs](file:///c:/Users/User/UEP/crates/uep-core/src/runtime.rs)):**
   - Bounded `512`-entry cache keyed by `(fnv1a64(script), registry_revision)` caches `(Program, ExecutionPlan)` for input-free calls while **still enforcing** `Validator::validate(&program, &session.principal)`, `RateLimiter`, `BudgetController`, and `AuditLogger` on every execution.
4. **Single-Mutex Audit State & Pre-Sized Wire Encoder ([security.rs](file:///c:/Users/User/UEP/crates/uep-core/src/security.rs), [wire.rs](file:///c:/Users/User/UEP/crates/uep-core/src/wire.rs)):**
   - Merged `AuditLogger` locks into one `Mutex<AuditState>` and pre-sized `encode_value_to_vec` from `val.estimated_bytes()`.

---

## 3. Measured 12-Stage Latency Breakdown (Before vs After, Release Build)

| Execution Stage | Before p50 | Before p99 | After p50 | After p99 | Notes |
|---|---|---|---|---|---|
| 01. Wire Decode (`decode_envelope`) | `0.30 us` | `1.70 us` | `0.30 us` | `1.70 us` | Zero-copy slice cursor |
| 02. Auth Token Verify (`HMAC-SHA256`) | `2.20 us` | `3.70 us` | `2.00 us` | `3.40 us` | Constant-time MAC |
| 03. Authority Verify (`ML-DSA-65`) | `200.40 us` | `283.20 us` | `198.20 us` | `239.90 us` | FIPS 204 PQ signature verify |
| 04. Adaptive Discovery | `6.00 us` | `9.40 us` | `5.80 us` | `8.20 us` | Warm O(1) index/digest |
| 05. Semantic Compile (`ASIC`/`vNext`) | `11.00 us` | `57.20 us` | `10.80 us` | `24.60 us` | Intent normalization + DAG |
| 06. Parse + Check + Optimise + Plan | `53.30 us` | `101.80 us` | `29.30 us` | `44.00 us` | Cached end-to-end inside runtime |
| 07+10. Simple Query Runtime | `26.40 us` | `48.90 us` | **`12.90 us`** | **`22.50 us`** | `-51.1%` p50, `-54.0%` p99 |
| 07+10. Cross-Provider Join + Agg | `237.20 us` | `455.50 us` | **`82.10 us`** | **`233.30 us`** | `-65.4%` p50, `-48.8%` p99 |
| 08. `ds.load` 10k Table Clone | `2,207.10 us` | `10,745.80 us` | `2,155.00 us` | `3,264.50 us` | Primary remaining alloc cost |
| 09. `AES-256-GCM` `@ref` Store 10k | `2,603.90 us` | `6,366.70 us` | `2,155.00 us` | `4,604.10 us` | Lock-free concurrent sealing |
| 09. `AES-256-GCM` `@ref` Resolve 10k | `5,405.50 us` | `18,300.60 us` | `5,288.10 us` | `6,377.90 us` | `-65.1%` tail, concurrent reads |
| 11. Wire Encode (`encode_envelope`) | `0.50 us` | `0.80 us` | `0.40 us` | `1.80 us` | Pre-sized buffer on large values |
| 12. PQ-mTLS Simple E2E (`X25519MLKEM768`) | `94.90 us` | `211.30 us` | **`76.20 us`** | **`93.60 us`** | `-19.7%` p50, `-55.7%` p99 |

---

## 4. Categorized Sustained Workload Comparison (8 Concurrent PQ mTLS Clients, Security ON)

Executed via `target/release/uep-cli.exe sustained-suite 5 8` (`5s` per isolated category, `0` errors across all runs):

| Workload Category | Before RPS | Before p50 / p95 / p99 | After RPS | After p50 / p95 / p99 | Improvement |
|---|---|---|---|---|---|
| `W1_SimpleFilter` (`memdb \| filter \| count`) | `49,329.1` | `0.129 / 0.221 / 0.467 ms` | **`62,715.2`** | **`0.100 / 0.165 / 0.309 ms`** | `+27.1%` RPS, `-33.8%` p99 |
| `W2_CrossJoinAgg` (`customers` ⋈ `invoices_2026`) | `3,864.7` | `1.243 / 4.275 / 19.468 ms` | **`35,010.2`** | **`0.184 / 0.361 / 0.731 ms`** | **`9.06x` RPS, `26.6x` lower p99** |
| `W3_EncryptedRef10k` (`events_10k \| keep(ttl=60)`) | `339.9` | `22.863 / 27.490 / 29.823 ms` | **`484.0`** | **`16.004 / 19.653 / 28.055 ms`** | `+42.4%` RPS (`ds.load` bound) |
| `W4_MixedEnterprise` (`W1`+`W2`+`W3`+`GroupAgg`) | `1,192.1` | `0.386 / 26.325 / 40.431 ms` | **`1,774.9`** | **`0.225 / 17.465 / 20.737 ms`** | `+48.9%` RPS, `-48.7%` p99 |

---

## 5. Remaining Tail Cause & Architectural Note

Why does `W3_EncryptedRef10k` still run at `484.0 req/s` (`p50 = 16.00 ms` across 8 clients)?
Because `DatasetProvider::invoke("ds.load", ...)` deep-clones all `10,000` heap-allocated `Vec<Value>` rows (`Stage 08 = 2.15 ms` single-threaded) before UEP even hashes/stores the table reference. Making `TableData` copy-on-write (`Arc<[Vec<Value>]>`) or reference-backed inside `DatasetProvider` is deferred to post-v0.1 because `TableData.rows: Vec<Vec<Value>>` is part of the public `Phase 6A` frozen API compatibility contract.
