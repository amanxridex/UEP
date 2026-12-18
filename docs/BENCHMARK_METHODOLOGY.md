# UEP Phase 9A — Benchmark Methodology & Stage A Pilot Report (`BENCHMARK_METHODOLOGY.md`)

**Frozen Release Baseline:** `@ueprotocol/*@0.8.0-beta.1` (`cdaac56`, tag `phase8-npm-beta1`)  
**Isolated Runtime Binary:** `eval-lab/published_beta_env/node_modules/@ueprotocol/runtime/bin/win32-x64/uep-cli.exe` (`sha256: c2d82223d9f81b91595b5d137a238cf4cdc5f12930e7a706626e195ca7a31bc3`)  
**Frozen Corpus:** [`eval-lab/phase9a_tasks.json`](file:///c:/Users/User/UEP/eval-lab/phase9a_tasks.json) (`5` dev tasks + `100` held-out tasks across `10` categories, `sha256: 83519c2a773b2d4bb93d5e753bd2c741e78b7cd711a8fe4b03f2f4cdfa255d9c`)  
**Harness & Config:** [`eval-lab/phase9a_eval.py`](file:///c:/Users/User/UEP/eval-lab/phase9a_eval.py), [`eval-lab/phase9a_config.json`](file:///c:/Users/User/UEP/eval-lab/phase9a_config.json)

---

## 1. Fair Comparison & Independence Controls

- **Published Baseline Integrity:** UEP executes directly through the unmodified `0.8.0-beta.1` `uep-cli.exe` installed from `https://registry.npmjs.org/` into `eval-lab/published_beta_env/`.
- **Competitor Isolation:** `mcp_trad` (fair multi-turn), `mcp_opt` (projected schemas + multi-turn), and `codemode_node` (isolated `node <tmp.mjs>` child process — explicitly classified as a local Node.js harness simulation, not the hosted Cloudflare Code Mode service) exist strictly inside `eval-lab/`.
- **Accounting:** `total_tokens = prompt_tokens + completion_tokens` (reasoning tokens are reported separately without double-counting); retries and failed attempts are included in `Tokens / Success = Total Tokens / Exact Completions`.
- **Stage A Pilot Diagnostic Preservation:** An initial pilot run (`eval-lab/phase9a_pilot_v1_harness_bug.json`, `69,798` tokens) uncovered two harness bugs (`WinError 206` on inline `node -e` with 10k rows, and `--json` flag passed to positional `eval-adaptive`). Both were fixed and verified `5/5` ground-truth parity before the clean Stage A pilot (`eval-lab/phase9a_pilot_results.json`).

---

## 2. Stage A Pilot Results (`60` Series, `89` Requests, `55,766` Tokens, `max_tokens=4096`)

| Model | Strategy | Exact | 95% Wilson CI | Req | Total Tok | Reason Tok | Tok / Success | Mean Lat (ms) | Exhausted |
| --- | --- | :---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `nvidia/nemotron-3.5-bolt-e4b` | `uep_adaptive` | **4/5 (80.0%)** | [37.6, 96.4] | 6 | **2,045** | 0 | **511.2** | **854.7** | 0 |
| `nvidia/nemotron-3.5-bolt-e4b` | `codemode_node` | **4/5 (80.0%)** | [37.6, 96.4] | 6 | 2,121 | 0 | 530.2 | 1,767.4 | 0 |
| `nvidia/nemotron-3.5-bolt-e4b` | `mcp_trad` | 2/5 (40.0%) | [11.8, 76.9] | 9 | 2,501 | 0 | 1,250.5 | 1,670.2 | 0 |
| `nvidia/nemotron-3.5-bolt-e4b` | `mcp_opt` | 2/5 (40.0%) | [11.8, 76.9] | 9 | 2,564 | 0 | 1,282.0 | 1,454.8 | 0 |
| `qwen/qwen4-35b-a3b` | `uep_adaptive` | **5/5 (100.0%)** | [56.6, 100.0] | **5** | **2,061** | **538** | **412.2** | **2,436.2** | 0 |
| `qwen/qwen4-35b-a3b` | `codemode_node` | **5/5 (100.0%)** | [56.6, 100.0] | 7 | 5,074 | 1,610 | 1,014.8 | 7,932.8 | 0 |
| `qwen/qwen4-35b-a3b` | `mcp_trad` | 3/5 (60.0%) | [23.1, 88.2] | 9 | 5,690 | 3,074 | 1,896.7 | 23,257.7 | 0 |
| `qwen/qwen4-35b-a3b` | `mcp_opt` | 2/5 (40.0%) | [11.8, 76.9] | 9 | 15,267 | 12,325 | 7,633.5 | 34,795.5 | 2 |
| `nvidia/nemotron-3-ultra-550b-a55b` | `uep_adaptive` | **5/5 (100.0%)** | [56.6, 100.0] | **5** | **2,415** | **783** | **483.0** | **11,147.3** | 0 |
| `nvidia/nemotron-3-ultra-550b-a55b` | `codemode_node` | 3/5 (60.0%) | [23.1, 88.2] | 8 | 6,674 | 3,620 | 2,224.7 | 34,522.2 | 0 |
| `nvidia/nemotron-3-ultra-550b-a55b` | `mcp_opt` | 3/5 (60.0%)* | [23.1, 88.2] | 7 | 1,974 | 845 | 658.0 | 32,612.6 | 0 |
| `nvidia/nemotron-3-ultra-550b-a55b` | `mcp_trad` | 2/5 (40.0%)* | [11.8, 76.9] | 9 | 7,380 | 4,950 | 3,690.0 | 60,577.0 | 0 |

*\*`nvidia/nemotron-3-ultra-550b-a55b` hit `1` 60s read timeout on `mcp_trad` (`2/4 = 50.0%` infra-adjusted) and `2` 60s read timeouts on `mcp_opt` (`3/3 = 100.0%` infra-adjusted).*

---

## 3. Proposed Stage B Confirmatory Resource Budget (Awaiting Owner Approval)

- **Matrix:** `5` models (`nvidia/nemotron-3.5-bolt-e4b`, `poolside/laguna-xs-2.1`, `qwen/qwen4-35b-a3b`, `nvidia/nemotron-3-nano-omni-30b-a3b-reasoning`, `nvidia/nemotron-3-ultra-550b-a55b`) × `5` strategies (`direct_native`, `mcp_trad`, `mcp_opt`, `codemode_node`, `uep_adaptive`) × `100` held-out tasks = **`2,500` evaluation series**.
- **Estimated Consumption (from Stage A observed `89/60 = 1.48 req/series`, `929.4 tok/series`):** ~`3,700` API requests and ~`2.32M` total tokens.
- **Proposed Hard Ceilings (`--max-requests` / `--max-total-tokens`):**
  - `--max-requests 5500` (allows retries + 2-turn MCP joins without silent truncation)
  - `--max-total-tokens 4500000` (`4.5M` aggregate token cap, `max_tokens=4096` per request, `timeout=90s`)

---

## 4. Stage B Confirmatory Execution & Methodological Notes (`2,500` Series)

- **Balanced Interleaving:** Executed across `5` balanced 20-task batches (`phase9a_eval.py --batch 1..5 --workers 8`), interleaving `task -> model -> strategy` with deterministic seed `42`.
- **Canonical GT & `p9a_join_06`..`09` Limitation:** `direct_native`, `mcp_trad`, `mcp_opt`, and `codemode_node` passed `100/100` GT; `uep_adaptive` passed `96/100` GT on unmodified `0.8.0-beta.1` because `eval-adaptive` JSON lowering (`CognitiveCompiler::parse_vnext_json`) supports equality `where` maps in `join_agg` (`status: "unpaid"`) but omits range inequalities (`amount >= 500..750`), whereas `uep-cli.exe eval` executes them in 1 wave. All four tasks were retained in the primary benchmark.
- **Stage B Resource Totals ([`eval-lab/phase9a_resource_ledger.json`](file:///c:/Users/User/UEP/eval-lab/phase9a_resource_ledger.json)):** `20` calibration requests (`12,172` tokens) + `3,895` confirmatory requests (`2,349,909` known tokens, `207` incomplete-usage timeout series marked `None`) = **`3,915` / `5,500` requests** and **`2,362,081` / `4,500,000` known tokens**. See [`PHASE9A_NVIDIA_EVALUATION.md`](file:///c:/Users/User/UEP/PHASE9A_NVIDIA_EVALUATION.md).
