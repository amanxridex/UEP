# UEP Enterprise Sustained Benchmarks (`ENTERPRISE_BENCHMARKS.md`)

**Phase 6D Raw Log:** [phase6d_sustained_60s.log](file:///c:/Users/User/UEP/eval-lab/phase6d_sustained_60s.log)  
**Stage & Category Profiling:** [PERFORMANCE_PROFILING.md](file:///c:/Users/User/UEP/PERFORMANCE_PROFILING.md)  
**Benchmark Harness:** `target/release/uep-cli.exe sustained-bench <seconds> <clients>` and `sustained-suite <secs_per_cat> <clients>` ([main.rs](file:///c:/Users/User/UEP/crates/uep-cli/src/main.rs))

---

## 1. Critique of Microbenchmark Burst Figures

Phase 4 reported `34,205 req/s` on a `14.62 ms` `500`-request burst of minimal `memdb | count()` queries. Short bursts omit socket steady-state backpressure, cross-provider joins, `10,000`-row reference creation, and GC/allocator dynamics.

---

## 2. Measured 60-Second Sustained Hybrid PQ mTLS Benchmark (Phase 5 vs Phase 6D)

Both benchmarks executed continuously across **`8` concurrent mutual-TLS 1.3 (`X25519MLKEM768`, `AES-256-GCM`) clients** cycling across 4 mixed enterprise workloads (`users` filter+count, `10,000`-row `events_10k` persistent `@ref` creation, `customers` ⋈ `invoices_2026` cross-provider join + group agg, and `users` spend sum agg):

| Metric | Phase 5 Baseline (`60.02 s`) | Phase 6D Refined (`60.08 s`) | Delta |
|---|---|---|---|
| **Duration** | `60.02 s` | `60.08 s` | — |
| **Concurrent PQ mTLS Clients** | `8` (`require_pq_kx = true`) | `8` (`require_pq_kx = true`) | Security intact |
| **Completed Requests** | `62,998` | **`102,125`** | **`+62.1%`** |
| **Failed Requests / Error Rate** | `0` (`0.0000%`) | **`0` (`0.0000%`)** | Zero errors |
| **Sustained Throughput** | `1,049.6 req/s` | **`1,699.8 req/s`** | **`+61.9%`** |
| **p50 Latency** | `0.393 ms` | **`0.229 ms`** | **`-41.7%`** |
| **p95 Latency** | `32.705 ms` | **`18.725 ms`** | **`-42.7%`** |
| **p99 Latency** | `38.373 ms` | **`24.207 ms`** | **`-36.9%`** |
| **Measured Process CPU / Peak RSS** | Not recorded in Phase 5 log | **`265.52 s` total CPU / `533.96 MiB` RSS** | Active `ttl=60` 10k refs |

---

## 3. Per-Category Sustained Throughput (Phase 6D `sustained-suite 5 8`)

- **Simple Filter+Count (`W1_SimpleFilter`):** `62,715.2 req/s` (`p50=0.100ms`, `p95=0.165ms`, `p99=0.309ms`, `0` errors)
- **Cross-Provider Join+Agg (`W2_CrossJoinAgg`):** `35,010.2 req/s` (`p50=0.184ms`, `p95=0.361ms`, `p99=0.731ms`, `0` errors)
- **10k-Row `@ref` Creation (`W3_EncryptedRef10k`):** `484.0 req/s` (`p50=16.004ms`, `p95=19.653ms`, `p99=28.055ms`, `0` errors)
- **Mixed Enterprise (`W4_MixedEnterprise`):** `1,774.9 req/s` (`p50=0.225ms`, `p95=17.465ms`, `p99=20.737ms`, `0` errors)

---

## 4. Reproducible Extended Profiles (`10m` / `30m` / Soak)

```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
cargo build --release -p uep-cli
./target/release/uep-cli.exe stage-profile
./target/release/uep-cli.exe sustained-suite 15 8
./target/release/uep-cli.exe sustained-bench 60 8
./target/release/uep-cli.exe sustained-bench 600 16   # 10-minute 16-client soak
./target/release/uep-cli.exe sustained-bench 1800 16  # 30-minute extended soak
```

*(Host Note: The `60.08 s` mixed benchmark and `5s/category` suite ran live in full above; `600s` (`10m`) and `1800s` (`30m`) endurance profiles are wired identically in the CLI binary but were not executed end-to-end inside this session time budget.)*
