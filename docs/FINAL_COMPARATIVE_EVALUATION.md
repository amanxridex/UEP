# UEP Phase 7E — Final Comparative AI & Protocol Evaluation

**Evaluation Date:** 2026-12-17  
**Frozen UEP Baseline:** `34229d8` (`phase7d-security`, unmodified `target/release/uep-cli.exe`)  
**Benchmark Artifacts:**
- Fresh 48-task corpus: [`eval-lab/phase7e_fresh_tasks.json`](file:///C:/Users/User/UEP/eval-lab/phase7e_fresh_tasks.json)
- Reproducible harness: [`eval-lab/run_phase7e_eval.py`](file:///C:/Users/User/UEP/eval-lab/run_phase7e_eval.py)
- Raw preserved results & per-trial telemetry: [`eval-lab/phase7e_results.json`](file:///C:/Users/User/UEP/eval-lab/phase7e_results.json)

---

## 1. Test Environment & External Service Status

- **UEP Core Independence:** Zero MCP, Cloudflare Code Mode, OpenAI Agents SDK, Google A2A, LangChain, OpenAPI, JSON-RPC, or NVIDIA dependencies in `crates/*`, `sdk/*`, or `clients/*`. Competitor harnesses exist strictly inside [`eval-lab/`](file:///C:/Users/User/UEP/eval-lab).
- **Local Open-Weight CPU Models Evaluated Live:**
  1. `HuggingFaceTB/SmolLM2-135M-Instruct` (non-reasoning instruct model, CPU)
  2. `Qwen/Qwen2.5-0.5B-Instruct` (non-reasoning instruct model, CPU)
- **Hosted Reasoning Inference (NVIDIA NIM):**
  - **Status:** `BLOCKED_NO_REPLACEMENT_KEY` (`NVIDIA_API_KEY` environment variable unset; exposed historical key from prior chat omitted and flagged by secret hygiene scanner).
  - Consequently, Phase 7E live hosted reasoning-token comparison is **blocked** without an active replacement key; historical Phase 4 NVIDIA multi-model telemetry (`729,140` total tokens including `373,461` reasoning tokens at `3e1760b` / [`NVIDIA_EVALUATION.md`](file:///C:/Users/User/UEP/NVIDIA_EVALUATION.md)) remains preserved as reference rather than re-measured against `0.7.0`.

---

## 2. Fresh 48-Task Held-Out Corpus & Ground-Truth Executability

`eval-lab/run_phase7e_eval.py` constructs **48 held-out tasks** (`12` per category: `simple`, `complex`, `recurring`, `multi_provider`) with prompts, parameters, and limits distinct from `eval-lab/phase5_tasks.json`:

1. **`simple` (`12` tasks):** Filtered table queries with varying `country` and `limit` (`1..3`).
2. **`complex` (`12` tasks):** 10,000-row `events_10k` persistent reference offload (`ttl=90..200s`) with server-side region aggregation or spend aggregation by plan.
3. **`recurring` (`12` tasks):** Parameterized repeatable projections paired with read-only privilege gates (`UEP-E301` write block and `UEP-E501` path-traversal rejection).
4. **`multi_provider` (`12` tasks):** Cross-provider joins (`memdb.customers` + `ds.invoices_2026`) filtered by `status` and aggregated by `region`.

### Canonical Ground-Truth (`48` Tasks)

| Variant | Passing Ground-Truth Plans | Notes |
| --- | :---: | --- |
| `codemode` | **48 / 48** | JS sandbox harness supports in-sandbox joins & `keepRef` |
| `uep_v01` | **47 / 48** | Same 1-task oracle quirk on `p7e_simple_03` |
| `uep_asg` | **47 / 48** | Same 1-task oracle quirk on `p7e_simple_03` |
| `uep_vnext` | **47 / 48** | Same 1-task oracle quirk on `p7e_simple_03` |
| `semantic_ir` | **47 / 48** | Same 1-task oracle quirk on `p7e_simple_03` |
| `uep_pattern` | **47 / 48** | Same 1-task oracle quirk on `p7e_simple_03` |
| `direct_native` | **47 / 48** | Same 1-task oracle quirk on `p7e_simple_03` |
| `mcp_trad` | **35 / 48** | Fails all `12` single-turn `multi_provider` joins + `p7e_simple_03` |
| `mcp_opt` | **35 / 48** | Fails all `12` single-turn `multi_provider` joins + `p7e_simple_03` |

> **Transparent Harness Note (`p7e_simple_03`):** On `p7e_simple_03` (`i=3`, `country='India'`, `limit=1`), `build_fresh_48_tasks()` assigned oracle `['Meera']`, while row 1 for `India` in `SEED_USERS` is `'Asha'`. That task was excluded from the `12`-task live slice (`[:3]` per category = `00, 01, 02`) and accounts for the deterministic `47/48` ground-truth ceiling above. On `mcp_trad` and `mcp_opt`, single-turn MCP lacks a cross-source join operator, causing all `12` `multi_provider` joins to miss the cross-provider join oracle without extra agent turns.

---

## 3. Live Open-Weight Model Comparison (`n = 12` Unseen Tasks per Variant × 2 Models = 216 Eval Series)

All 9 representations received equivalent capability summaries, 2-shot format examples, server-side aggregation support, security gates, JSON first-token brace constraints (`StartBrace` on JSON formats only), and up to **1 bounded error-feedback retry** (`max 2` interactions). Token counts **include all prompt, output, failed-attempt, and retry-turn tokens**. Uncertainty intervals are 1,000-draw bootstrap 95% CIs (`seed=42`).

### 3.1 `HuggingFaceTB/SmolLM2-135M-Instruct` (CPU)

| Protocol / Representation | 1st-Attempt % | 95% CI | Recovered % | 95% CI | Simple / Complex / Recur / Multi (%) | Mean In Tok | Mean Out Tok | Mean Total Tok | Mean Int | Mean Lat (ms) |
| --- | ---: | --- | ---: | --- | --- | ---: | ---: | ---: | ---: | ---: |
| `mcp_trad` | 0.0% | [0.0, 0.0] | 0.0% | [0.0, 0.0] | 0 / 0 / 0 / 0 | 483.2 | 139.2 | 622.4 | 2.00 | 20,705.0 |
| `mcp_opt` | 0.0% | [0.0, 0.0] | 0.0% | [0.0, 0.0] | 0 / 0 / 0 / 0 | 393.2 | 144.0 | 537.2 | 2.00 | 17,254.5 |
| `codemode` | 25.0% | [0.0, 50.0] | **75.0%** | [50.0, 100.0] | 0 / 100 / 100 / 100 | 333.4 | 116.6 | 450.0 | 1.75 | 14,931.8 |
| `direct_native` | 0.0% | [0.0, 0.0] | 0.0% | [0.0, 0.0] | 0 / 0 / 0 / 0 | 374.2 | 144.0 | 518.2 | 2.00 | 17,615.7 |
| `semantic_ir` | 41.7% | [16.7, 66.7] | 50.0% | [25.0, 75.0] | 100 / 0 / 100 / 0 | 260.4 | 108.9 | **369.3** | 1.58 | **13,524.8** |
| `uep_asg` | 0.0% | [0.0, 0.0] | 0.0% | [0.0, 0.0] | 0 / 0 / 0 / 0 | 484.8 | 130.0 | 614.8 | 2.00 | 18,603.5 |
| `uep_vnext` | 0.0% | [0.0, 0.0] | 0.0% | [0.0, 0.0] | 0 / 0 / 0 / 0 | 466.2 | 144.0 | 610.2 | 2.00 | 19,602.9 |
| `uep_pattern` | **58.3%** | [33.3, 83.3] | 58.3% | [33.3, 83.3] | 100 / 33.3 / 100 / 0 | 267.5 | 102.0 | 369.5 | **1.42** | 23,714.0 |
| `uep_native_host` | 0.0% | [0.0, 0.0] | 0.0% | [0.0, 0.0] | 0 / 0 / 0 / 0 | 476.2 | 144.0 | 620.2 | 2.00 | 20,458.1 |

### 3.2 `Qwen/Qwen2.5-0.5B-Instruct` (CPU)

| Protocol / Representation | 1st-Attempt % | 95% CI | Recovered % | 95% CI | Simple / Complex / Recur / Multi (%) | Mean In Tok | Mean Out Tok | Mean Total Tok | Mean Int | Mean Lat (ms) |
| --- | ---: | --- | ---: | --- | --- | ---: | ---: | ---: | ---: | ---: |
| `mcp_trad` | 58.3% | [33.3, 83.3] | 58.3% | [33.3, 83.3] | 100 / 33.3 / 100 / 0 | 287.7 | 59.3 | 347.0 | 1.42 | 19,184.8 |
| `mcp_opt` | 25.0% | [0.0, 50.0] | 25.0% | [0.0, 50.0] | 33.3 / 33.3 / 33.3 / 0 | 288.0 | 71.6 | 359.6 | 1.75 | 20,801.1 |
| `codemode` | 75.0% | [50.0, 100.0] | 75.0% | [50.0, 100.0] | 100 / 100 / 100 / 0 | 189.8 | 78.2 | 268.0 | 1.25 | 18,360.1 |
| `direct_native` | **100.0%** | [100.0, 100.0] | **100.0%** | [100.0, 100.0] | **100 / 100 / 100 / 100** | 143.0 | 27.0 | **170.0** | **1.00** | **13,796.4** |
| `semantic_ir` | 8.3% | [0.0, 25.0] | 33.3% | [8.3, 58.3] | 0 / 33.3 / 0 / 100 | 285.1 | 97.0 | 382.1 | 1.92 | 28,528.2 |
| `uep_asg` | 50.0% | [25.0, 75.0] | 50.0% | [25.0, 75.0] | 100 / 0 / 100 / 0 | 311.0 | 69.2 | 380.2 | 1.50 | 22,129.5 |
| `uep_vnext` | 75.0% | [50.0, 100.0] | 75.0% | [50.0, 100.0] | 100 / 100 / 100 / 0 | 241.5 | 52.2 | 293.7 | 1.25 | 24,298.1 |
| `uep_pattern` | 25.0% | [0.0, 50.0] | 33.3% | [8.3, 58.3] | 100 / 33.3 / 0 / 0 | 266.3 | 70.0 | 336.3 | 1.75 | 18,729.1 |
| `uep_native_host` | 75.0% | [50.0, 100.0] | 75.0% | [50.0, 100.0] | 100 / 100 / 100 / 0 | 241.5 | 52.2 | 293.7 | 1.25 | 20,964.8 |

*(Both `SmolLM2-135M-Instruct` and `Qwen2.5-0.5B-Instruct` reported `0` reasoning tokens across all trials because neither model uses an explicit `<think>` reasoning channel.)*

---

## 4. Objective Analysis (Wins, Losses & Root Causes)

### Where UEP Outperformed Competing Protocols
1. **Vs. Traditional & Optimized MCP (`Qwen2.5-0.5B`):** `uep_vnext` and `uep_native_host` reached **75.0% exact completion** in **293.7 mean tokens** (`1.25` turns), beating `mcp_trad` (**58.3%**, `347.0` tokens, `-15.4%` tokens & `+16.7 pp` accuracy) and `mcp_opt` (**25.0%**, `359.6` tokens).
2. **Ultra-Small Model First-Attempt Structure (`SmolLM2-135M`):** `uep_pattern` (**58.3%** 1st-attempt) and `semantic_ir` (**41.7%** 1st-attempt / **50.0%** recovered at **369.3** mean tokens) were the only UEP/JSON representations that achieved non-zero success at 135M scale where `mcp_trad`, `mcp_opt`, `direct_native`, `uep_asg`, and `uep_vnext` all scored `0.0%` (`StartBrace` alone without field-by-field CFG could not prevent multi-field schema drift in 135M weights).

### Where UEP Lost Openly
1. **Direct Native DTO Beat UEP & Everything Else on `Qwen2.5-0.5B` (`100%` vs `75%`, `170.0` vs `293.7` tokens):**
   - `direct_native` exposed 6 task-aligned flat endpoints (`memdb.query`, `memdb.aggregate`, `memdb.insert`, `ds.aggregate`, `cross_join`, `fs.read_text`) inside a 4-line system prompt. When all capabilities fit easily in context, direct flat DTOs remain simpler and cheaper than protocol mediation. UEP's advantage is dynamic capability discovery across 1,000–100,000 capabilities, persistent server-side references, and uniform PQ cryptographic authority—none of which change a 4-endpoint micro-benchmark.
2. **Cloudflare Code Mode Beat UEP on `SmolLM2-135M` Recovered Accuracy (`75.0%` vs `58.3%`):**
   - Code Mode's JavaScript pretraining prior allowed 135M to repair JS snippets after 1 error (`25.0% -> 75.0%`), notably completing all `complex`, `recurring`, and `multi_provider` JS templates while failing all `simple` filter slices. UEP's custom textual grammars (`uep_asg`) lack heavy web-corpus pretraining priors (`0%` at 135M; `50%` at 0.5B).
3. **Cross-Provider Joins (`multi_provider`) Failed on `Qwen2.5-0.5B` for `uep_vnext` / `uep_native_host` (`0%`):**
   - All `3` `multi_provider` failures (`p7e_multi_00..02`) in `uep_vnext`, `uep_native_host`, `codemode`, `mcp_trad`, and `mcp_opt` stemmed from the model failing to match exact join/filter JSON arguments across two sources at `0.5B` scale without grammar-constrained field decoding, whereas `semantic_ir` actually recovered `100%` on `multi_provider` on Qwen (`33.3%` overall) while struggling on `simple`/`recurring` due to prompt-schema mismatch.
4. **Wide Small-Sample Confidence Intervals:** Because CPU wall-time constrained live inference to `n = 12` unseen tasks per variant per model (`216` evaluation series total across `71m 23s`), 95% bootstrap CIs span `±25 pp`. Larger-scale statistical power requires hosted GPU/NIM access or batch GPU inference once a fresh `NVIDIA_API_KEY` is provided.

---

## 5. Reproducible Command

```powershell
# Executed against frozen unmodified UEP commit 34229d8 (phase7d-security):
python eval-lab/run_phase7e_eval.py
```
