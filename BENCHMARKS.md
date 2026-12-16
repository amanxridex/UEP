# UEP Benchmarks: Methodology & Measured Results (Phases 1 – 4)

> **Integrity Rule:** Every metric below was directly measured via `cargo run -p uep-cli --release -- bench`, `bench-p2`, `bench-pqc`, `bench-p3`, `bench-p4`, and isolated `eval-lab/run_eval.py`. Metrics requiring external commercial LLM APIs or uninstalled external Postgres/S3 cloud daemons are explicitly noted as outside local host verification.

---

## 0. Recorded Environment (`bench-p3` & `bench-p4`)

- **OS:** Microsoft Windows 11 Pro (`10.0.22631`)
- **CPU:** Intel(R) Core(TM) i5-8500 CPU @ 3.00GHz (6 cores)
- **Compiler:** `rustc 1.100.1 (20ddd0171 2026-11-25)` (`stable-x86_64-pc-windows-gnu`, `--release`)

---

## 1. Phase 4 Real-World, Intent Compiler & PQ mTLS Fabric Benchmarks (`bench-p4`, `--release`)

| Benchmark | Workload / Iterations | Output / Savings | `p50` | `p95` | `p99` |
| :--- | :--- | :--- | ---: | ---: | ---: |
| **Intent Compiler (`UEP-ASG 0.4`)** | 200 iters (normalize + lower + TypeCheck + Validate) | Canonical deterministic AST | **`12.8 µs`** | `14.6 µs` | `26.7 µs` |
| **Data Locality (`100k` rows, EU residency)** | 500 iters `Aggregate` placement | `12,800,000 B -> 768 B` (**99.9940% saved**) | **`0.50 µs`** | `0.50 µs` | `1.90 µs` |
| **Data Locality (`1M` rows, EU residency)** | 500 iters `Aggregate` placement | `128,000,000 B -> 768 B` (**99.9994% saved**) | **`0.50 µs`** | `0.50 µs` | `1.80 µs` |
| **`ContextSyncStore` Delta Sync** | 50 iters, `10,000` rows, 1% mutated | `2,044 B` delta vs `237,844 B` full (**99.1% saved**) | `15.61 ms` | `19.02 ms` | `20.41 ms` |
| **Distributed Authority + ML-DSA-65 Cert** | 50 iters (hop attenuation + IFC + cert sign) | Verified `TransformationCertificate` | `1.41 ms` | `1.44 ms` | `1.57 ms` |
| **Sustained Hybrid PQ mTLS (`X25519MLKEM768`)** | `500` reqs across `5` pooled conns (`14.62 ms` total) | **`34,205 req/s`**, `0` errors | **`0.09 ms`** | `0.20 ms` | `0.31 ms` |
| **Cold Hybrid PQ mTLS (`X25519MLKEM768` + Exec)** | 20 fresh TLS 1.3 mTLS handshakes + execute | Mutual Ed25519 + ML-KEM-768 | `5.51 ms` | `6.51 ms` | `11.63 ms` |

- **Key Comparison (Cold vs. Reused PQ mTLS):** Amortizing Hybrid `X25519MLKEM768` + mutual X.509 verification via `MtlsConnectionPool` reduces per-request latency by **61x** (`5.51 ms` -> `0.09 ms` `p50`), achieving `34,205 req/s` under 5-socket sustained load.

---

## 2. Phase 3 Controlled Benchmarks (`bench-p3`, `--release`)

### 2.1 Equally Compressed Formats Across Distributions (`5,000` rows, `4` columns)

| Cardinality Distribution | Raw JSON | Raw CBOR | Raw UBFv2 | `zlib` JSON | `zlib` CBOR | **`zlib` UBFv2** |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **`low_cardinality_10`** | `306,951 B` | `234,723 B` | **`55,688 B`** | `28,142 B` | `37,694 B` | **`15,818 B`** |
| **`medium_cardinality_500`** | `315,851 B` | `243,623 B` | **`64,709 B`** | `42,623 B` | `48,297 B` | **`18,935 B`** |
| **`high_cardinality_unique`** | `320,841 B` | `248,613 B` | **`119,361 B`** | `43,246 B` | `48,349 B` | **`41,894 B`** |

### 2.2 Early-Exit Reference Queries vs. Full Scan (`100,000` Rows)

| Query Mode | Returned Rows | `p50` | `p95` | `p99` |
| :--- | ---: | ---: | ---: | ---: |
| **Low selectivity (all match, `limit=25`)** | `25` | `0.002 ms` | `0.004 ms` | `0.004 ms` |
| **High selectivity (`1%` match, `limit=25`)** | `25` | `0.751 ms` | `1.006 ms` | `1.128 ms` |
| **Full scan baseline (no early exit)** | `100,000` | `16.537 ms` | `17.411 ms` | `17.850 ms` |

### 2.3 Cross-Provider Join, Planning Overhead, Memory Reuse & Rejection (`bench-p3`)

| Operation | Iterations | `p50` | `p95` | `p99` |
| :--- | ---: | ---: | ---: | ---: |
| **`5,000 x 1,000` HashJoin + GroupAgg** | `15` | `13.98 ms` | `15.87 ms` | `16.40 ms` |
| **`optimise_program` + `AuthorityProofVerifier` + `select_pareto_strategy`** | `200` | `11.3 us` | `12.6 us` | `13.4 us` |
| **`ExecutionMemory::resolve_for_reuse`** | `200` | `0.2 us` | `0.2 us` | `0.3 us` |
| **Malformed / oversized wire frame rejection** | `500` | `0.10 us` | `0.20 us` | `0.20 us` |

### 2.4 Sustained `500`-Request Plain-TCP Workload (`bench-p3`)

- **Sustained reused sockets (5 sockets x 100):** `15.52 ms` (`32,208 req/s`, `0` errors); `p50 = 0.07 ms`, `p95 = 0.18 ms`, `p99 = 0.22 ms`.
- **Cold TCP+Handshake+Query (20 iters):** `p50 = 0.50 ms`, `p95 = 0.65 ms`, `p99 = 1.09 ms`.

---

## 3. Phase 2 Measured Results (`bench-p2`, `--release`)

### 3.1 Adaptive Capability Discovery (`100` to `100,000` Capabilities)

| Registry Size | Cold Cache | Warm `p50` | Warm `p95` | Warm `p99` | Discovery Wire | Cached Ack Wire |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **100** | `0.34 ms` | `12.8 us` | `87.5 us` | `414.0 us` | `201 B` | `47 B` |
| **1,000** | `1.11 ms` | `73.8 us` | `126.1 us` | `559.1 us` | `518 B` | `47 B` |
| **10,000** | `18.32 ms` | `501.0 us` | `1,488.4 us` | `2,785.8 us` | `491 B` | `47 B` |
| **100,000** | `147.51 ms` | `8,199.4 us` | `12,603.8 us` | `33,186.7 us` | `490 B` | `47 B` |

### 3.2 Reference Intelligence (`10,000`, `100,000`, `1,000,000` Records)

| Records | Store Latency | Retained Memory | Zero-Copy Selective `filter + limit(50)` | Lazy Compose | Wire Out |
| ---: | ---: | ---: | ---: | ---: | ---: |
| **10,000** | `0.55 ms` | `1.05 MiB` | `0.24 ms` | `36.4 us` | `240 B` |
| **100,000** | `6.30 ms` | `10.51 MiB` | `0.22 ms` | `15.6 us` | `240 B` |
| **1,000,000** | `44.75 ms` | `105.14 MiB` | `0.20 ms` | `10.6 us` | `240 B` |

---

## 4. Phase 1 Baseline & Cross-Protocol Summary

- See [AI_EVALUATION.md](AI_EVALUATION.md) §5 for measured E2E comparisons against isolated MCP (`487,393 B` / `262,652` Qwen2.5 tokens) and Code Mode (`504 B` / `83` tokens) vs Native UEP (`187 B` / `112` tokens).
