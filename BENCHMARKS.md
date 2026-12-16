# UEP Benchmarks: Methodology & Measured Results (Phase 1, Phase 2 & Phase 3)

> **Integrity Rule:** Every metric below was directly measured via `cargo run -p uep-cli --release -- bench`, `bench-p2`, `bench-pqc`, and `bench-p3`. Metrics requiring external/commercial SaaS LLM APIs (`o200k_base`, hosted Claude/Gemini models) remain explicitly marked as outside local measurement. Local open-weight BPE tokenizer and CPU inference evaluations (`Qwen/Qwen2.5-0.5B-Instruct`, `HuggingFaceTB/SmolLM2-135M-Instruct`) are reported separately in [AI_EVALUATION.md](AI_EVALUATION.md) inside the isolated `eval-lab/` workspace.

---

## 0. Recorded Environment (`bench-p3`)

- **OS:** Microsoft Windows 11 Pro (`10.0.22631`)
- **CPU:** Intel(R) Core(TM) i5-8500 CPU @ 3.00GHz (6 cores)
- **Compiler:** `rustc 1.100.1 (20ddd0171 2026-11-25)` (`stable-x86_64-pc-windows-gnu`, `--release`)
- **Note on Scope:** Specialised host-local microbenchmarks measure runtime/wire/optimiser mechanics on one machine and are not extrapolated into universal production latency claims across WAN networks.

---

## 1. Methodology & Guardrails

1. **No Zero-Byte Network Claims:** A cached discovery hit (`unchanged=true`) avoids re-transmitting capability schemas, yet still transmits a **47-byte** `DiscoverResponse` envelope on the wire.
2. **Concurrence Precision:** Network concurrency tests explicitly distinguish multiplexed sockets executing sequential loops (e.g., `5` sockets x `100` requests = `500` total requests; or `8` sockets x `25` = `200` total requests) from simultaneous independent clients.
3. **Identical-Outcome & Equal-Compression Controls:** Reference benchmarks measure identical requested outputs, and Phase 3 encoding benchmarks apply **identical `zlib` (`flate2` fast compression)** to JSON, CBOR, and UBFv2 across low, medium, and high string cardinality distributions.
4. **Approx Tokens vs. Real Tokenizers:** `~tok` in `uep-cli` is a fast structural proxy (`approx_token_count`), whereas [AI_EVALUATION.md](AI_EVALUATION.md) uses real HuggingFace `AutoTokenizer` BPE counts.

---

## 2. Phase 3 Controlled Benchmarks (`bench-p3`, `--release`)

### 2.1 Equally Compressed Formats Across Distributions (`5,000` rows, `4` columns)

| Cardinality Distribution | Raw JSON | Raw CBOR | Raw UBFv2 | `zlib` JSON | `zlib` CBOR | **`zlib` UBFv2** |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **`low_cardinality_10`** | `306,951 B` | `234,723 B` | **`55,688 B`** | `28,142 B` | `37,694 B` | **`15,818 B`** |
| **`medium_cardinality_500`** | `315,851 B` | `243,623 B` | **`64,709 B`** | `42,623 B` | `48,297 B` | **`18,935 B`** |
| **`high_cardinality_unique`** | `320,841 B` | `248,613 B` | **`119,361 B`** | `43,246 B` | `48,349 B` | **`41,894 B`** |

- **Empirical Finding:** When strings have high uniqueness (`5,000` unique tags), columnar dictionaries stop deduplicating and `zlib(UBFv2)` narrows to only **`3.1%`** smaller than `zlib(JSON)` (`41,894 B` vs `43,246 B`), whereas on skewed/low cardinality (`10`–`500` repeated domains) `zlib(UBFv2)` remains **`43.8%`–`55.6%`** smaller than `zlib(JSON)`. This demonstrates why adaptive encoding does not assume binary+zlib wins uniformly.

### 2.2 Early-Exit Reference Queries vs. Full Scan (`100,000` Rows)

| Query Mode | Returned Rows | `p50` | `p95` | `p99` |
| :--- | ---: | ---: | ---: | ---: |
| **Low selectivity (all buckets match, `limit=25` early exit)** | `25` | `0.002 ms` | `0.004 ms` | `0.004 ms` |
| **High selectivity (`1%` match, `limit=25` early exit)** | `25` | `0.751 ms` | `1.006 ms` | `1.128 ms` |
| **Full scan baseline (no early exit)** | `100,000` | `16.537 ms` | `17.411 ms` | `17.850 ms` |

### 2.3 Cross-Provider Join, Planning Overhead, Memory Reuse & Rejection (`bench-p3`)

| Operation | Iterations | `p50` | `p95` | `p99` |
| :--- | ---: | ---: | ---: | ---: |
| **`5,000 x 1,000` HashJoin + GroupAgg** | `15` | `13.98 ms` | `15.87 ms` | `16.40 ms` |
| **`optimise_program` + `AuthorityProofVerifier` + `select_pareto_strategy`** | `200` | `11.3 us` | `12.6 us` | `13.4 us` |
| **`ExecutionMemory::resolve_for_reuse`** | `200` | `0.2 us` | `0.2 us` | `0.3 us` |
| **Malformed / oversized wire frame rejection** | `500` | `0.10 us` | `0.20 us` | `0.20 us` |

- **Planning Overhead Check:** Combined AST optimisation, authority-proof verification, and Pareto strategy selection adds `11.3 µs` (`0.08%` of the `13.98 ms` join execution time), ensuring planning never dominates non-trivial workloads.

### 2.4 Sustained `500`-Request TCP Workload (Reused Sockets vs. Cold Connections)

| Workload | Scope | Total | Throughput | `p50` | `p95` | `p99` |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| **Sustained reused connections** | `500` requests across `5` sockets | `15.52 ms` | `32,208 req/s` | `0.07 ms` | `0.18 ms` | `0.22 ms` |
| **Cold TCP + Handshake + Query** | `20` fresh connections | — | — | `5.49 ms` | `5.65 ms` | `5.66 ms` |

---

## 3. Phase 2 Measured Results (`bench-p2`, `--release`)

### 3.1 Adaptive Capability Discovery (`100` to `100,000` Capabilities)

| Registry Size | Cold Cache (Index + SHA-256 Digest) | Warm `p50` | Warm `p95` | Warm `p99` | Hits | Discovery Wire | Cached Ack Wire |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **100** | `0.34 ms` | `12.8 us` | `87.5 us` | `414.0 us` | 2 | `201 B` | `47 B` |
| **1,000** | `1.11 ms` | `73.8 us` | `126.1 us` | `559.1 us` | 10 | `518 B` | `47 B` |
| **10,000** | `18.32 ms` | `501.0 us` | `1,488.4 us` | `2,785.8 us` | 10 | `491 B` | `47 B` |
| **100,000** | `147.51 ms` | `8,199.4 us` | `12,603.8 us` | `33,186.7 us` | 10 | `490 B` | `47 B` |

### 3.2 Adaptive Wire Encoding Across 3 Workloads

| Workload | UCTF | UBFv1 | UBFv2 (Raw) | UBFv2 + Zlib | CBOR | JSON | UBFv2 Enc + Dec |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **A: 200-row mixed** | `4,394 B` | `5,751 B` | `2,230 B` | **`738 B`** | `8,428 B` | `10,954 B` | `0.27 + 0.22 ms` |
| **B: 5,000-row sparse/dict** | `162,261 B` | `163,428 B` | `18,974 B` | **`9,225 B`** | `219,720 B` | `322,222 B` | `1.45 + 3.35 ms` |
| **C: 5,000-row float/int** | `203,232 B` | `135,095 B` | `95,047 B` | **`84,934 B`** | `230,003 B` | `348,190 B` | `1.33 + 3.53 ms` |

- **Observation:** Columnar layout + shared string dictionary + bit-packed booleans + null bitmaps + ZigZag varints make `UBFv2` consistently smaller than `UCTF`, `UBFv1`, `CBOR`, and `JSON` across all three workloads (`5.3x`–`17x` smaller than JSON before compression, up to `34.9x` smaller with Zlib on repetitive sparse data).

### 3.3 Reference Intelligence (`10,000`, `100,000`, `1,000,000` Records)

| Records | Store Latency | Retained Memory | Zero-Copy Selective `filter + limit(50)` | Lazy Compose | Wire Out |
| ---: | ---: | ---: | ---: | ---: | ---: |
| **10,000** | `0.55 ms` | `1.05 MiB` | `0.24 ms` | `36.4 us` | `240 B` |
| **100,000** | `6.30 ms` | `10.51 MiB` | `0.22 ms` | `15.6 us` | `240 B` |
| **1,000,000** | `44.75 ms` | `105.14 MiB` | `0.20 ms` | `10.6 us` | `240 B` |

### 3.4 Sustained Cross-Process TCP Network Throughput
- **Workload:** 8 concurrent TCP client sockets x 25 sequential requests each = **200 total requests** (`RegistryServer` + `ProviderServer` + `RuntimeServer` + `UepTcpClient`, HMAC-SHA256 + `UBFv2`).
- **Measured Result:** `140.50 ms` total (**`1,423 req/s`**, `0` errors); per-request TCP latency `avg = 4.97 ms`, **`p50 = 5.60 ms`**, **`p95 = 6.83 ms`**, **`p99 = 7.83 ms`**.

---

## 4. Phase 1 Baseline Results (`bench`, `--release`)

- **Instruction Payload (Cross-Source Join+Agg):** UEP v0.1 script = `240 B` (~94 approx tokens, 1 round-trip); equivalent MCP JSON-RPC calls = `252 B` (~124 approx tokens, $\ge 2$ round-trips + client join); Code Mode JS = `487 B` (~193 approx tokens).
- **In-Process Runtime Latency:** `24.7 us` (5-row query+filter+count); `13.64 ms` (10,000-row filter+group+agg).
- **Parallel Speedup (4 x 20 ms simulated I/O):** `82 ms` sequential vs. `20 ms` parallel (`4.10x`).
- **In-Process Multi-Thread Throughput (8 threads x 25 reqs = 200 total):** `3.78 ms` (`52,895 req/s`, `0` errors).

---

## 5. Remaining Outside Local Verification Scope

- Hosted proprietary LLM API tokenizers (`o200k_base`, Claude, Gemini SaaS endpoints) — local open-weight BPE tokenizers and CPU inference results are documented separately in [AI_EVALUATION.md](AI_EVALUATION.md).
- Long-duration distributed WAN profiling across separate physical hosts with packet loss and multi-gigabit network jitter.
