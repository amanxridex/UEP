# UEP Phase 9A — Economic Efficiency Report (`ECONOMIC_BENCHMARKS.md`)

**Scope:** `2,500` Stage B confirmatory series (`n=500` per strategy).  
*Pricing Note: NVIDIA NIM developer evaluation credits do not expose per-model commercial billing rates via `/v1/models`. Commercial pricing is NOT fabricated; below we report measured **token-per-success efficiency** alongside clearly labelled hypothetical API cost scenarios.*

---

## 1. Measured Token & Interaction Efficiency (`n = 500` per Strategy)

| Strategy | Exact OK | Mean Interactions | Known Prompt Tok | Known Completion Tok (incl. Reason) | Known Cached Tok | Known Total Tok | **Tok / Success** |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`uep_adaptive`** | **389** | **1.26** | 212,978 | 245,467 | 90,208 | 459,096 | **1,180.2** |
| `mcp_opt` | 269 | 1.65 | 190,666 | 216,352 | 80,128 | 407,018 | 1,513.1 |
| `mcp_trad` | 268 | 1.61 | 194,575 | 231,494 | 82,592 | 427,673 | 1,595.8 |
| `direct_native` | 272 | 1.52 | 173,575 | 266,633 | 73,792 | 442,094 | 1,625.3 |
| `codemode_node` | 192 | 1.75 | 230,784 | 387,385 | 83,440 | 618,169 | 3,219.6 |

---

## 2. Hypothetical Cost Scenarios (Illustrative Only)

Assuming an illustrative blended rate of **\$0.50 / 1M input tokens** and **\$1.50 / 1M output+reasoning tokens** (purely hypothetical; actual NIM/cloud pricing varies by tier):

| Strategy | Hypothetical Cost / 500 Tasks | Exact Completions | **Hypothetical Cost / 1,000 Successful Tasks** | Relative Cost vs `uep_adaptive` |
| --- | ---: | ---: | ---: | ---: |
| **`uep_adaptive`** | \$0.475 | **389** | **\$1.22** | **1.00× (baseline)** |
| `mcp_opt` | \$0.420 | 269 | \$1.56 | 1.28× |
| `mcp_trad` | \$0.445 | 268 | \$1.66 | 1.36× |
| `direct_native` | \$0.487 | 272 | \$1.79 | 1.47× |
| `codemode_node` | \$0.696 | 192 | \$3.63 | 2.98× |

---

## 3. Compact Model Substitution Advantage

Because `uep_adaptive` offloads multi-step planning, schema joins, and dataset aggregation to the deterministic runtime:
- **`poolside/laguna-xs-2.1` + `uep_adaptive`** achieved **`85.0%` exact completion** at **`582.3` tokens/success** (`p50 = 989.6 ms`).
- **`nvidia/nemotron-3-ultra-550b-a55b` + `direct_native` / `mcp_opt`** achieved **`59.0%` / `55.0%` overall (`68.6%` / `64.7%` infra-adjusted)** at **`2,377.6` / `1,899.0` tokens/success** (`p50 = 11.2s / 9.8s`).
- Thus, a compact non-reasoning model paired with UEP achieved higher accuracy at **3.3×–4.1× fewer tokens per success** and **~10× lower median latency** than a 550B model using conventional interfaces.
