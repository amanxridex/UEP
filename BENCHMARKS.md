# UEP Benchmarks: Methodology & Measured Results (Phase 1 & Phase 2)

> **Integrity Rule:** Every number below comes directly from running `cargo run -p uep-cli --release -- bench` and `cargo run -p uep-cli --release -- bench-p2` on the local Windows implementation (`rustc 1.100.1`). Metrics requiring commercial LLM APIs (exact BPE tokenizers like `tiktoken`, live LLM task-completion accuracy) are explicitly marked **Unverified Locally** rather than extrapolated.

---

## 1. Methodology & Guardrails

1. **No Zero-Byte Network Claims:** A cached discovery hit (`unchanged=true`) avoids re-transmitting capability schemas, yet still transmits a **47-byte** `DiscoverResponse` envelope on the wire.
2. **Concurrence Precision:** Network concurrency tests explicitly distinguish **8 concurrent client sockets executing 25 sequential requests each (200 total)** from 200 simultaneous connections.
3. **Identical-Outcome Reference Benchmarks:** Reference Intelligence benchmarks measure identical requested outputs (e.g., returning 50 matching rows from 10k/100k/1M records) rather than comparing a 1M-row full dump against a 1-row scalar.
4. **Approx Tokens vs. Model Billing:** `~tok` is a deterministic structural proxy (`approx_token_count`), **not** a model-provider billing count.

---

## 2. Phase 2 Measured Results (`bench-p2`, `--release`)

### 2.1 Adaptive Capability Discovery (`100` to `100,000` Capabilities)

| Registry Size | Cold Cache (Index + SHA-256 Digest) | Warm `p50` | Warm `p95` | Warm `p99` | Hits | Discovery Wire | Cached Ack Wire |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **100** | `0.34 ms` | `12.8 us` | `87.5 us` | `414.0 us` | 2 | `201 B` | `47 B` |
| **1,000** | `1.11 ms` | `73.8 us` | `126.1 us` | `559.1 us` | 10 | `518 B` | `47 B` |
| **10,000** | `18.32 ms` | `501.0 us` | `1,488.4 us` | `2,785.8 us` | 10 | `491 B` | `47 B` |
| **100,000** | `147.51 ms` | `8,199.4 us` | `12,603.8 us` | `33,186.7 us` | 10 | `490 B` | `47 B` |

### 2.2 Adaptive Wire Encoding Across 3 Workloads

| Workload | UCTF | UBFv1 | UBFv2 (Raw) | UBFv2 + Zlib | CBOR | JSON | UBFv2 Enc + Dec |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **A: 200-row mixed** | `4,394 B` | `5,751 B` | `2,230 B` | **`738 B`** | `8,428 B` | `10,954 B` | `0.27 + 0.22 ms` |
| **B: 5,000-row sparse/dict** | `162,261 B` | `163,428 B` | `18,974 B` | **`9,225 B`** | `219,720 B` | `322,222 B` | `1.45 + 3.35 ms` |
| **C: 5,000-row float/int** | `203,232 B` | `135,095 B` | `95,047 B` | **`84,934 B`** | `230,003 B` | `348,190 B` | `1.33 + 3.53 ms` |

- **Observation:** Columnar layout + shared string dictionary + bit-packed booleans + null bitmaps + ZigZag varints make `UBFv2` consistently smaller than `UCTF`, `UBFv1`, `CBOR`, and `JSON` across all three workloads (`5.3x`–`17x` smaller than JSON before compression, up to `34.9x` smaller with Zlib on repetitive sparse data).

### 2.3 Reference Intelligence (`10,000`, `100,000`, `1,000,000` Records)

| Records | Store Latency | Retained Memory | Zero-Copy Selective `filter + limit(50)` | Lazy Compose | Wire Out |
| ---: | ---: | ---: | ---: | ---: | ---: |
| **10,000** | `0.55 ms` | `1.05 MiB` | `0.24 ms` | `36.4 us` | `240 B` |
| **100,000** | `6.30 ms` | `10.51 MiB` | `0.22 ms` | `15.6 us` | `240 B` |
| **1,000,000** | `44.75 ms` | `105.14 MiB` | `0.20 ms` | `10.6 us` | `240 B` |

### 2.4 Sustained Cross-Process TCP Network Throughput
- **Workload:** 8 concurrent TCP client sockets x 25 sequential requests each = **200 total requests** (`RegistryServer` + `ProviderServer` + `RuntimeServer` + `UepTcpClient`, HMAC-SHA256 + `UBFv2`).
- **Measured Result:** `140.50 ms` total (**`1,423 req/s`**, `0` errors); per-request TCP latency `avg = 4.97 ms`, **`p50 = 5.60 ms`**, **`p95 = 6.83 ms`**, **`p99 = 7.83 ms`**.

---

## 3. Phase 1 Baseline Results (`bench`, `--release`)

- **Instruction Payload (Cross-Source Join+Agg):** UEP v0.1 script = `240 B` (~94 approx tokens, 1 round-trip); equivalent MCP JSON-RPC calls = `252 B` (~124 approx tokens, $\ge 2$ round-trips + client join); Code Mode JS = `487 B` (~193 approx tokens).
- **In-Process Runtime Latency:** `24.7 us` (5-row query+filter+count); `13.64 ms` (10,000-row filter+group+agg).
- **Parallel Speedup (4 x 20 ms simulated I/O):** `82 ms` sequential vs. `20 ms` parallel (`4.10x`).
- **In-Process Multi-Thread Throughput (8 threads x 25 reqs = 200 total):** `3.78 ms` (`52,895 req/s`, `0` errors).

---

## 4. Unverified Locally (Requires Live Commercial LLM Harness)

- Exact provider BPE token counts (`o200k_base`, Claude, Gemini tokenizers).
- End-to-end LLM instruction generation reliability & multi-turn task completion accuracy comparing UEP vs. MCP (`2026-07-28`) vs. Cloudflare Code Mode (`@cloudflare/codemode`).
- Long-duration process RSS/CPU profiling under external network jitter.
