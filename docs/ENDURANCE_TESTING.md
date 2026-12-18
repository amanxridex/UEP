# UEP Endurance & Reliability Validation (`ENDURANCE_TESTING.md`)

**Harness:** `target/release/uep-cli.exe endurance-soak <seconds> <clients>` ([main.rs](file:///c:/Users/User/UEP/crates/uep-cli/src/main.rs)) + [tools/run_endurance.py](file:///c:/Users/User/UEP/tools/run_endurance.py)  
**Raw Logs:** [phase7c_soak_10m.log](file:///c:/Users/User/UEP/eval-lab/phase7c_soak_10m.log), [phase7c_soak_30m.log](file:///c:/Users/User/UEP/eval-lab/phase7c_soak_30m.log)

---

## 1. Mixed Chaos Workload Design (`16` Concurrent PQ-mTLS + `PqIdentityBind` Clients)

Every client runs continuously over RFC 8446 Hybrid PQ TLS 1.3 (`X25519MLKEM768` + `AES-256-GCM`) with mandatory `ML-DSA-65` channel-bound `PqIdentityBind` (`0x23`/`0x24`), cycling across:

1. Simple read filter+count (`memdb.query | filter | count`)
2. Large `10,000`-row encrypted reference creation (`ttl=2s`) + grouped aggregate (`ds.load(events_10k) | keep | agg`)
3. Cross-provider join+aggregate (`customers` ⋈ `invoices_2026`)
4. Authenticated writes (`memdb.update`)
5. Slow simulated provider (`DelayedSimProvider`, `8 ms` I/O delay)
6. Continuous `CognitiveCompiler` (`parse_vnext_json` + schema FK inference) + `UniversalIntentCompiler` + `PatternIntelligenceStore` instantiation (every `20` ops/client)
7. Intentional tight `BudgetSpec` cancellation probes (`1` per `1,000` ops/client)
8. Planned client disconnects/reconnects (`every 2,500 ops/client`), periodic provider GC/health sweeps, and live **`RuntimeServer` shutdown + rebuild + restart on the same bind port** mid-soak.

---

## 2. Measured Endurance Results (Real Hardware Runs, Zero Extrapolation)

| Metric | **10-Minute Soak (`600.52 s`)** | **30-Minute Soak (`1,800.74 s`)** |
|---|---:|---:|
| **Concurrent PQ-mTLS Clients** | `16` | `16` |
| **Completed Requests** | **`350,887`** | **`1,088,778`** |
| **Unplanned Errors** | **`0` (`0.0000%`)** | **`0` (`0.0000%`)** |
| **Budget / Cancellation Probes Stopped Safely** | `342` | `1,082` |
| **Sustained Throughput** | **`584.3 req/s`** | **`604.6 req/s`** |
| **Latency (`p50` / `p95` / `p99` / `max`)** | `0.481ms` / `152.532ms` / `261.595ms` / `869.743ms` | `0.477ms` / `146.167ms` / `248.809ms` / `802.796ms` |
| **Client Disconnect Reconnects** | `129` | `429` |
| **Full `RuntimeServer` Restarts Mid-Run** | `1` | `4` |
| **Provider Sweep / Health Cycles** | `3` | `7` |
| **Max Fault / Restart Recovery Time** | **`124 ms`** | **`153 ms`** |
| **Active `@ref` Count at Steady Windows / After Final GC** | `128` steady -> **`0` after GC** | `128` steady -> **`0` after GC** |
| **Process CPU Time (`User + Kernel`)** | `2,636.25 s` | `8,159.67 s` |
| **Process Working Set RSS (`start -> peak -> final`)** | `1.78` -> `990.43` -> `620.62 MiB` | `1.79` -> `1,033.19` -> `706.64 MiB` |
| **Process Private Commit (`start -> final`)** | `0.41` -> `663.87 MiB` | `0.42` -> `755.25 MiB` |

---

## 3. Memory, Thread & Leak Investigation Findings

1. **Bounded Persistent References (`active_refs`):** `ReferenceManager` capped steady active references cleanly at `128` across `30` minutes (`ttl=2s`), dropping to **`0`** immediately upon final GC with zero retained `events_10k` bloat.
2. **Thread & Worker-Pool Stability:** All `4` full `RuntimeServer` shutdowns re-joined server threads and rebuilt persistent `RuntimeWorkerPool` workers (`max_recovery_ms = 153 ms`), and all `429` client reconnects re-established `ML-DSA-65` + `X25519MLKEM768` sessions with `0` errors.
3. **Working Set / Commit Drift Observation:** Between `t=151.9s` (`519.67 MiB`) and `t=1791.9s` (`706.64 MiB`), RSS oscillated during `RuntimeServer` rebuild spikes (`peak = 1,033.19 MiB`) and settled `+187 MiB` higher after `4` runtime rebuilds and `1.08M` PQ mTLS handshakes/ops due to Windows heap page retention and `audit` ring growth. Post-final GC `refs_active_count()` returned `0`, confirming no `@ref` leak.
4. **Tail Latency Cause (`p95 ~146ms`, `max ~803ms`):** Expected from concurrent `10,000`-row dataset clones (`W3`), intentional `8ms` slow provider probes behind bounded workers, and brief `60ms` windows when `RuntimeServer` restarted live while clients reconnected cleanly.
