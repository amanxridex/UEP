# UEP Enterprise Sustained Benchmarks (`ENTERPRISE_BENCHMARKS.md`)

**Raw Log:** [sustained_bench_60s.log](file:///c:/Users/User/UEP/eval-lab/sustained_bench_60s.log)  
**Benchmark Harness:** `target/release/uep-cli sustained-bench <seconds> <clients>` ([main.rs](file:///c:/Users/User/UEP/crates/uep-cli/src/main.rs))

---

## 1. Critique of Microbenchmark Burst Figures

Phase 4 reported `34,205 req/s` by timing a `500`-request burst over `14.62 ms` executing minimal `memdb | count()` expressions. Micro-bursts inflate effective throughput because:
- Heavy cross-provider joins, `10,000`-row dataset reference materialisation, and compiler parsing were excluded from the tight loop.
- Short bursts finish before TCP socket buffers, allocator pressure, and TLS record rotation reach steady state.

---

## 2. Measured 60-Second Sustained Hybrid PQ mTLS Benchmark

Executed continuously for **`60.02 seconds`** across **`8` concurrent mutual-TLS 1.3 (`X25519MLKEM768`, `AES-256-GCM`) clients** cycling across 4 mixed enterprise workloads (`users` filter+count, `10,000`-row `events_10k` persistent `@ref` creation, `customers` $\bowtie$ `invoices_2026` cross-provider join + group agg, and `users` spend sum agg) plus `CognitiveCompiler::parse_vnext_json` every 10th iteration:

| Metric | Measured 60s Value |
|---|---|
| **Duration** | `60.02 s` |
| **Concurrent mTLS Clients** | `8` persistent PQ mTLS sessions (`require_pq_kx = true`) |
| **Completed Requests** | **`62,998`** |
| **Failed Requests / Error Rate** | **`0` (`0.0000%`)** |
| **Sustained Throughput** | **`1,049.6 req/s`** |
| **p50 Latency** | **`0.393 ms`** |
| **p95 Latency** | **`32.705 ms`** (dominated by 10,000-row `@ref` allocation waves) |
| **p99 Latency** | **`38.373 ms`** |

---

## 3. Reproducible Extended Profiles (`10m` / `30m` / Soak)

All durations run identically from the release binary without hosted API keys:

```powershell
cargo build --release -p uep-cli
./target/release/uep-cli sustained-bench 60 8     # 1-minute sustained benchmark (verified live)
./target/release/uep-cli sustained-bench 600 16   # 10-minute 16-client endurance profile
./target/release/uep-cli sustained-bench 1800 16  # 30-minute extended soak profile
```

*(Host Note: `10`-minute and `30`-minute profiles are supported directly via the CLI harness above but were not run end-to-end inside this session budget; only the `60.02 s` measurement is claimed as observed.)*
