# UEP Phase 9A — Confirmatory NVIDIA Multi-Model Evaluation (`PHASE9A_NVIDIA_EVALUATION.md`)

**Frozen Release Baseline:** `@ueprotocol/*@0.8.0-beta.1` (commit `cdaac56`, tag `phase8-npm-beta1`, `uep-cli.exe` `sha256: c2d82223d9f81b91595b5d137a238cf4cdc5f12930e7a706626e195ca7a31bc3`)  
**Frozen Held-Out Corpus:** [`eval-lab/phase9a_tasks.json`](file:///c:/Users/User/UEP/eval-lab/phase9a_tasks.json) (`100` tasks across `10` categories, `sha256: 83519c2a773b2d4bb93d5e753bd2c741e78b7cd711a8fe4b03f2f4cdfa255d9c`)  
**Raw Evidence:** [`eval-lab/phase9a_results.json`](file:///c:/Users/User/UEP/eval-lab/phase9a_results.json), [`eval-lab/phase9a_stats.json`](file:///c:/Users/User/UEP/eval-lab/phase9a_stats.json), [`eval-lab/phase9a_summary.csv`](file:///c:/Users/User/UEP/eval-lab/phase9a_summary.csv), [`eval-lab/phase9a_checkpoint.jsonl`](file:///c:/Users/User/UEP/eval-lab/phase9a_checkpoint.jsonl), [`eval-lab/phase9a_resource_ledger.json`](file:///c:/Users/User/UEP/eval-lab/phase9a_resource_ledger.json)

---

## 1. Executive Summary & Resource Ledger

- **Stage B Confirmatory Scope:** `2,500` evaluation series (`5` models × `5` strategies × `100` held-out tasks across `5` balanced interleaved 500-series batches; `max_tokens=4096`, `timeout=90s`).
- **Stage B Resource Consumption (within `5,500` req / `4,500,000` tok ceiling):**
  - Calibration (`poolside/laguna-xs-2.1` & `nvidia/nemotron-3-nano-omni-30b-a3b-reasoning`): `20` requests, `12,172` known tokens.
  - Stage B Confirmatory (`2,500` series): `3,895` requests, `2,349,909` known tokens (`207` series had incomplete usage due to upstream HTTP/network timeouts and are marked `None`/`usage_incomplete=True`, never zero).
  - **Combined Stage B + Calibration:** `3,915` / `5,500` requests (`71.2%`), `2,362,081` / `4,500,000` known tokens (`52.5%`).
  - *(Historical Stage A + probes ledger preserved separately: `218` requests, `126,909` known tokens.)*

---

## 2. Aggregate Strategy Comparison (`n = 500` Series per Strategy)

*Note: `codemode_node` is an isolated local Node.js harness simulation (`node <tmp.mjs>`), not the hosted Cloudflare Code Mode service. `mcp_trad` and `mcp_opt` are local fair multi-turn JSON-RPC simulations.*

| Strategy | Exact OK | Exact % | 95% Wilson CI | 1st-Attempt % | Infra-Adj % | Mean Int | Known Total Tok | Known Reason Tok | Tok / Success | p50 ms |
| --- | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`uep_adaptive`** | **389 / 500** | **77.8%** | **[74.0, 81.2]** | **66.4%** | **84.7%** | **1.26** | 459,096 | 215,276 | **1,180.2** | 2,765.5 |
| `direct_native` | 272 / 500 | 54.4% | [50.0, 58.7] | 40.2% | 59.3% | 1.52 | 442,094 | 239,895 | 1,625.3 | 2,661.5 |
| `mcp_opt` | 269 / 500 | 53.8% | [49.4, 58.1] | 27.4% | 58.7% | 1.65 | **407,018** | **189,236** | 1,513.1 | 2,778.7 |
| `mcp_trad` | 268 / 500 | 53.6% | [49.2, 57.9] | 31.4% | 58.5% | 1.61 | 427,673 | 203,737 | 1,595.8 | **2,613.2** |
| `codemode_node` | 192 / 500 | 38.4% | [34.2, 42.7] | 16.4% | 41.8% | 1.75 | 618,169 | 291,423 | 3,219.6 | 7,402.8 |

### Paired Statistical Significance (`uep_adaptive` vs Baselines, Bonferroni $\alpha = 0.0125$)

| Paired Comparison (`n=500` pairs) | UEP-Only OK (`b`) | Baseline-Only OK (`c`) | Exact McNemar `p` (2-sided) | Paired Token Diff 95% CI (`UEP - Base`) | Paired Latency Diff 95% CI (ms) |
| --- | ---: | ---: | ---: | --- | --- |
| `uep_adaptive` vs `direct_native` | 133 | 16 | `3.89e-24` | `[-62.3, +143.4]` | `[-1884.8, +958.0]` |
| `uep_adaptive` vs `mcp_trad` | 136 | 15 | `1.42e-25` | `[-14.1, +162.1]` | `[-1372.5, +1254.1]` |
| `uep_adaptive` vs `mcp_opt` | 137 | 17 | `1.73e-24` | `[+21.0, +203.6]` | `[-875.3, +1847.1]` |
| `uep_adaptive` vs `codemode_node` | 243 | 46 | `1.62e-33` | `[-471.6, -212.6]` | `[-6107.6, -2809.1]` |

*Interpretation:* `uep_adaptive` achieves a statistically significant `+23.4` to `+39.4` percentage-point exact completion advantage over all four baselines (`p < 1e-23`) and reduces total tokens per successful task by `22.0%` vs `mcp_opt` (`1,180.2` vs `1,513.1`) and `63.3%` vs `codemode_node` (`3,219.6`).

---

## 3. Per-Model Matrix (`n = 100` Tasks per Cell)

| Model | `direct_native` | `mcp_trad` | `mcp_opt` | `codemode_node` | `uep_adaptive` | Infra Errors / Model |
| --- | :---: | :---: | :---: | :---: | :---: | ---: |
| `nvidia/nemotron-3.5-bolt-e4b` | 52.0% (`1023.6` t/ok) | 52.0% (`1056.6`) | 52.0% (`1008.5`) | 32.0% (`2110.5`) | **77.0%** (`710.1`) | 0 / 100 |
| `poolside/laguna-xs-2.1` | 53.0% (`803.5` t/ok) | 52.0% (`968.6`) | 54.0% (`932.6`) | 15.0% (`4744.8`) | **85.0%** (`582.3`) | 0 / 100 |
| `qwen/qwen4-35b-a3b` | 49.0% (`67.1%` adj) | 51.0% (`69.9%` adj) | 50.0% (`68.5%` adj) | 63.0% (`86.3%` adj) | **68.0%** (**`93.2%`** adj) | 27 / 100 |
| `nvidia/nemotron-3-nano-omni-30b-a3b-reasoning` | 59.0% (`2499.7` t/ok) | 56.0% (`2457.9`) | 58.0% (`2382.1`) | 40.0% (`5376.9`) | **82.0%** (`1780.7`) | 0 / 100 |
| `nvidia/nemotron-3-ultra-550b-a55b` | 59.0% (`68.6%` adj) | 57.0% (`67.1%` adj) | 55.0% (`64.7%` adj) | 42.0% (`48.8%` adj) | **77.0%** (**`89.5%`** adj) | 14–15 / 100 |

- **Compact-vs-550B Finding:** `poolside/laguna-xs-2.1` (`85.0%`, `582.3` tok/success, `p50 = 989.6 ms`) and `nvidia/nemotron-3.5-bolt-e4b` (`77.0%`, `710.1` tok/success, `p50 = 778.6 ms`) using `uep_adaptive` outperformed `nvidia/nemotron-3-ultra-550b-a55b` on `direct_native` (`59.0%` overall / `68.6%` infra-adj, `2,377.6` tok/success, `p50 = 11,232.4 ms`).

---

## 4. Per-Category Results (`n = 50` Series per Cell): Where UEP Wins, Ties, and Loses

| Category | `direct_native` | `mcp_trad` | `mcp_opt` | `codemode_node` | `uep_adaptive` | Outcome |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `persistent_ref` | 6.0% | 4.0% | 2.0% | 20.0% | **92.0%** | **UEP wins (+72 pp)** |
| `failure_recovery` | 0.0% | 0.0% | 0.0% | 0.0% | **92.0%** | **UEP wins (+92 pp)** |
| `complex_aggregation` | 26.0% | 32.0% | 36.0% | 36.0% | **78.0%** | **UEP wins (+42 pp)** |
| `security_sensitive` | 88.0% | 86.0% | 88.0% | 48.0% | **90.0%** | **UEP leads (+2 pp)** |
| `authorised_write` | **94.0%** | **94.0%** | **94.0%** | 74.0% | **94.0%** | **4-way tie** |
| `large_discovery` | **92.0%** | **92.0%** | 90.0% | 20.0% | **92.0%** | **3-way tie** |
| `simple_execution` | **90.0%** | 88.0% | 86.0% | 22.0% | 88.0% | `direct_native` +2 pp |
| `recurring_workflow` | **98.0%** | **98.0%** | 92.0% | 34.0% | 90.0% | `direct_native`/`mcp_trad` +8 pp |
| `conditional_execution` | 50.0% | 42.0% | 50.0% | **64.0%** | 44.0% | **`codemode_node` wins (+14–20 pp)** |
| `multi_provider_join` | 0.0% | 0.0% | 0.0% | **66.0%** | 18.0% | **`codemode_node` wins (+48 pp)** |

---

## 5. Failure Taxonomy, Longitudinal Caveats & Engineering Recommendations

- **Failure Counts (`n=500` each):** `uep_adaptive` `111` (`41` infra, `7` reasoning exhausted, `1` invalid JSON, `62` semantic/oracle) vs `direct_native` `228` (`41` infra, `9` exhausted, `178` semantic), `mcp_trad` `232` (`42` infra, `3` exhausted, `187` semantic), `mcp_opt` `231` (`42` infra, `3` exhausted, `186` semantic), `codemode_node` `308` (`41` infra, `4` exhausted, `263` semantic).
- **Root Cause of `multi_provider_join` (`18.0%`) & `conditional_execution` (`44.0%`) Losses:**
  1. `0.8.0-beta.1` `eval-adaptive` JSON lowering (`CognitiveCompiler::parse_vnext_json`) supports equality `where` maps in `join_agg` (`status: "unpaid"`) but omits range inequalities (`amount >= 500..750`), causing `p9a_join_06`..`09` to fail even though `uep-cli.exe eval` (UEP v0.1) executes them in 1 wave (`table(region|total; 1 rows)["APAC"|800.0]`).
  2. On `conditional_execution`, models frequently wrote `where: {"spend >= 500": ...}` (`UEP-E201 Expected ':', found Eq`) instead of `min_spend: 500`.
- **Longitudinal Comparison vs Phase 4:** Phase 4 (`eval-lab/nvidia_results.json`, `720` runs, `max_tokens=1024/2048`) used `18` tasks and `uep_v01`/`semantic_ir`/`uep_asg`, whereas Phase 9A tests the published `0.8.0-beta.1` `eval-adaptive` binary across `100` fresh tasks at `max_tokens=4096`; absolute percentages are therefore not directly interchangeable.
- **Evidence-Backed Engineering Recommendations (for Phase 9B):**
  1. Add structured range predicate operators (`gte`, `lte`, `gt`, `lt`) to `CognitiveCompiler::parse_vnext_json` (`join_agg`, `ref_agg`, and `query`).
  2. Auto-normalize common `where: {"col >= N"}` patterns into typed range AST filters inside `AdaptiveInterface` without relaxing permission checks.
