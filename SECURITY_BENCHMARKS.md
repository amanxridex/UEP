# UEP Quantum Guard Security & Performance Benchmarks (`SECURITY_BENCHMARKS.md`)

All metrics below were measured locally using `cargo run -p uep-cli --release -- bench-pqc` on Windows (`rustc 1.100.1`, release profile) across classical, hybrid, and post-quantum profiles under equivalent payloads and tasks.

**AI Model Context Overhead:** **0 tokens / 0 bytes.** All ML-KEM, ML-DSA, SLH-DSA, HKDF, AES-256-GCM, ExecutionAuthority, and ExecutionReceipt operations occur strictly between clients, runtimes, and providers outside LLM context windows.

---

## 1. Key Encapsulation Mechanisms (50 iterations)

| Scheme | Public Key | Ciphertext | Keygen p50 / p95 / p99 | Encaps p50 / p95 | Full Roundtrip p50 / p99 |
| :--- | ---: | ---: | :--- | :--- | :--- |
| `X25519` (`ClassicalBaseline`) | 32 B | 32 B | 18.1 µs / 18.8 µs / 141.6 µs | 69.1 µs / 110.7 µs | 138.0 µs / 165.9 µs |
| `ML-KEM-768` (`FIPS 203`) | 1,184 B | 1,088 B | 19.7 µs / 21.0 µs / 229.6 µs | 19.6 µs / 20.0 µs | 51.7 µs / 77.2 µs |
| `ML-KEM-1024` (`FIPS 203`) | 1,568 B | 1,568 B | 26.8 µs / 27.9 µs / 72.2 µs | 27.7 µs / 60.5 µs | 73.7 µs / 120.0 µs |
| `Hybrid X25519 + ML-KEM-768` | 1,216 B | 1,120 B | 38.0 µs / 41.5 µs / 64.8 µs | 88.0 µs / 88.6 µs | 192.1 µs / 499.4 µs |

---

## 2. Digital Signatures

| Scheme | Verify Key | Signature | Keygen p50 / p95 / p99 | Sign p50 / p95 / p99 | Verify p50 / p95 / p99 |
| :--- | ---: | ---: | :--- | :--- | :--- |
| `Ed25519` (50 iters) | 32 B | 64 B | 18.4 / 18.8 / 69.3 µs | 37.7 / 37.9 / 64.4 µs | 38.9 / 39.5 / 120.2 µs |
| `ML-DSA-65` (30 iters) | 1,952 B | 3,309 B | 245.7 / 430.3 / 551.0 µs | 657.6 / 860.6 / 914.8 µs | 185.0 / 198.3 / 217.2 µs |
| `ML-DSA-87` (30 iters) | 2,592 B | 4,627 B | 357.4 / 547.4 / 647.2 µs | 709.0 / 842.9 / 851.4 µs | 330.6 / 1097.9 / 1314.5 µs |
| `Hybrid Ed25519+ML-DSA-65` (30 iters) | 1,984 B | 3,373 B | 266.4 / 366.0 / 642.1 µs | 1895.2 / 2232.5 / 2329.5 µs | 225.3 / 328.6 / 812.9 µs |
| `SLH-DSA-SHAKE-128f` (10 iters) | 32 B | 17,088 B | 1817.0 / 2098.0 / 2098.0 µs | 54740.4 / 65428.2 / 65428.2 µs | 2685.1 / 3009.0 / 3009.0 µs |

---

## 3. Mutual Handshakes, AEAD Traffic, & Key Rotation

| Profile / Operation | Payload Size | p50 | p95 | p99 |
| :--- | ---: | ---: | ---: | ---: |
| `ClassicalBaseline` (`X25519` + `Ed25519`) | 566 B | 0.35 ms | 0.41 ms | 0.56 ms |
| `PqStandard` (`ML-KEM-768` + `ML-DSA-65`, `pq_default` offers) | 15,900 B | 2.93 ms | 4.87 ms | 5.69 ms |
| `PqHybrid` (`X25519+ML-KEM-768` + `Ed25519+ML-DSA-65`) | 13,360 B | 2.99 ms | 5.85 ms | 7.58 ms |
| `PqHighAssurance` (`ML-KEM-1024` + `ML-DSA-87`) | 17,900 B | 4.11 ms | 5.97 ms | 8.23 ms |
| `AES-256-GCM` 4 KiB frame seal (500 iters) | 4,124 B | 2.8 µs | 2.9 µs | 4.3 µs |
| `AES-256-GCM` 4 KiB frame open (500 iters) | 4,096 B | 2.6 µs | 2.6 µs | 2.7 µs |
| Forward-Secret Epoch `Rekey` (client + server pair, 50 iters) | 0 B extra | 8.4 µs | 8.5 µs | 10.0 µs |

---

## 4. Cryptographic Execution Authority & Verifiable Receipts (30 iterations)

| Operation | p50 | p95 | p99 |
| :--- | ---: | ---: | ---: |
| `ExecutionAuthority::issue` (`ML-DSA-65`) | 1,085.7 µs | 2,981.4 µs | 3,534.6 µs |
| `ExecutionAuthority::verify_for_program` (AST SHA-384 + sig + scopes + replay) | 203.9 µs | 235.9 µs | 369.3 µs |
| `ExecutionReceipt::issue` + `MerkleAuditLog::append_verified` | 1,029.5 µs | 3,504.0 µs | 3,789.2 µs |
| `ExecutionReceipt::verify` + `MerkleAuditLog::verify_inclusion` | 208.8 µs | 343.1 µs | 352.5 µs |

---

## 5. Persistent Reference Security Overhead (10,000 rows, 3 columns)

| Mode | Store Latency | Resolve Latency | Master Key Rotation |
| :--- | ---: | ---: | ---: |
| Unencrypted (`ReferencePolicy::default`) | 4.93 ms | 3.01 ms | N/A |
| Encrypted (`AES-256-GCM` + `HKDF-SHA384` + `SHA-384` snapshot) | 4.93 ms | 6.82 ms | 24.17 ms |

---

## 6. TCP Concurrent PQ Hybrid Session Reuse vs Fresh Handshake

| Workload | Total Wall Time | p50 | p95 | p99 |
| :--- | ---: | ---: | ---: | ---: |
| **Session Reuse:** 100 encrypted queries across 4 concurrent TCP `PqHybrid` streams | 65.35 ms | **0.11 ms** | 0.22 ms | 0.49 ms |
| **Fresh Handshake per Request:** 20 queries across 4 concurrent threads | — | **9.09 ms** | 10.91 ms | 11.13 ms |

**Key Observation:** While post-quantum handshakes expand initial handshake wire volume (~13–18 KB vs 566 B classical) and signature latency (~2.9–4.1 ms vs 0.35 ms classical), reusing authenticated AES-256-GCM sessions amortizes PQ handshake costs to **0.11 ms median per request** over TCP without relaxing post-quantum protection.
