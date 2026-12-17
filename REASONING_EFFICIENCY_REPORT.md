# UEP Phase 9A — Reasoning Efficiency Report (`REASONING_EFFICIENCY_REPORT.md`)

**Scope:** Observable provider-reported `reasoning_tokens` across `2,500` Stage B series (`max_tokens=4096`, `timeout=90s`).  
*Caveat: Only observable `usage.reasoning_tokens` / `completion_tokens_details.reasoning_tokens` reported by NVIDIA NIM are measured; hidden internal reasoning not exposed by the API is never inferred.*

---

## 1. Aggregate Reasoning Consumption (`n = 500` Series per Strategy)

| Strategy | Exact OK | Known Reason Tok | Reason % of Total | Reason Tok / Success | Exhausted (`length`, empty) |
| --- | ---: | ---: | ---: | ---: | ---: |
| **`uep_adaptive`** | **389** | 215,276 | 46.9% | **553.4** | 7 |
| `mcp_opt` | 269 | **189,236** | 46.5% | 703.5 | 3 |
| `mcp_trad` | 268 | 203,737 | 47.6% | 760.2 | 3 |
| `direct_native` | 272 | 239,895 | 54.3% | 882.0 | 9 |
| `codemode_node` | 192 | 291,423 | 47.1% | 1,517.8 | 4 |

---

## 2. Reasoning-Enabled Models Breakdown (`n = 100` Tasks per Cell)

`nvidia/nemotron-3.5-bolt-e4b` and `poolside/laguna-xs-2.1` reported `0` reasoning tokens across all tasks (`non-reasoning`). The three reasoning models showed:

| Model | Strategy | Exact % (Infra-Adj %) | Reason Tok / Success | Total Tok / Success |
| --- | --- | :---: | ---: | ---: |
| `qwen/qwen4-35b-a3b` | `uep_adaptive` | **68.0% (`93.2%`)** | **653.5** | **1,146.9** |
| `qwen/qwen4-35b-a3b` | `mcp_opt` | 50.0% (`68.5%`) | 654.2 | 1,232.2 |
| `qwen/qwen4-35b-a3b` | `direct_native` | 49.0% (`67.1%`) | 687.5 | 1,194.3 |
| `qwen/qwen4-35b-a3b` | `mcp_trad` | 51.0% (`69.9%`) | 745.4 | 1,300.4 |
| `qwen/qwen4-35b-a3b` | `codemode_node` | 63.0% (`86.3%`) | 769.5 | 2,003.0 |
| `nvidia/nemotron-3-nano-omni-30b-a3b-reasoning` | `uep_adaptive` | **82.0% (`82.0%`)** | **1,023.4** | **1,780.7** |
| `nvidia/nemotron-3-nano-omni-30b-a3b-reasoning` | `mcp_opt` | 58.0% (`58.0%`) | 1,571.6 | 2,382.1 |
| `nvidia/nemotron-3-nano-omni-30b-a3b-reasoning` | `mcp_trad` | 56.0% (`56.0%`) | 1,618.3 | 2,457.9 |
| `nvidia/nemotron-3-nano-omni-30b-a3b-reasoning` | `direct_native` | 59.0% (`59.0%`) | 1,678.9 | 2,499.7 |
| `nvidia/nemotron-3-nano-omni-30b-a3b-reasoning` | `codemode_node` | 40.0% (`40.0%`) | 4,024.1 | 5,376.9 |
| `nvidia/nemotron-3-ultra-550b-a55b` | `uep_adaptive` | **77.0% (`89.5%`)** | **1,128.8** | **1,700.2** |
| `nvidia/nemotron-3-ultra-550b-a55b` | `mcp_opt` | 55.0% (`64.7%`) | 1,188.6 | 1,899.0 |
| `nvidia/nemotron-3-ultra-550b-a55b` | `mcp_trad` | 57.0% (`67.1%`) | 1,317.5 | 2,077.1 |
| `nvidia/nemotron-3-ultra-550b-a55b` | `direct_native` | 59.0% (`68.6%`) | 1,816.1 | 2,377.6 |
| `nvidia/nemotron-3-ultra-550b-a55b` | `codemode_node` | 42.0% (`48.8%`) | 1,951.9 | 3,290.4 |

### Key Finding
On `nvidia/nemotron-3-nano-omni-30b-a3b-reasoning`, `uep_adaptive` simultaneously **increased accuracy (`82.0%` vs `40.0%–59.0%`)** and **cut reasoning tokens per successful task by `34.9%` vs `mcp_opt` (`1,023.4` vs `1,571.6`) and `74.6%` vs `codemode_node` (`4,024.1`)**.
