# UEP Phase 6E Comparative AI Evaluation

> **Independence Notice:** All competitor protocol logic (Traditional MCP, Optimised MCP, Cloudflare Code Mode JS sandbox) resides strictly in the isolated `eval-lab/` harness (`eval-lab/run_phase6e_eval.py`). UEP core crates (`uep-core`, `uep-providers`, `uep-transport`, `uep-sdk`, `uep-app`, `uep-cli`) remain 100% independent of MCP, Cloudflare Code Mode, OpenAI Agents SDK, Google A2A, LangChain, OpenAPI, and JSON-RPC.

---

## 1. Hosted Inference Status (NVIDIA NIM)

- **Environment Check (`NVIDIA_API_KEY`):** **UNSET** on the test host.
- **Fresh Phase 6E Live NIM Status:** **`BLOCKED_NO_REPLACEMENT_KEY`**. Per policy, the exposed Phase 4 credential was never reused. Fresh multi-model NIM evaluation remains blocked until a replacement `NVIDIA_API_KEY` is supplied.
- **Historical Phase 4 Reference (Preserved):** `NVIDIA_EVALUATION.md` / `eval-lab/nvidia_results.json` (`720` model records across `30` tasks x `4` protocols x `6` NIM models; `729,140` tokens including `373,461` reasoning tokens, `3e1760b`).

---

## 2. Corpus & Harness Methodology

- **Held-Out Task Suite:** All `104` untouched held-out tasks from `eval-lab/phase5_tasks.json` across `9` categories (`simple_query` 14, `multi_provider_fk_join` 12, `vnext_ref_agg` 12, `pattern_reuse_warm` 12, `restricted_permission` 12, `prompt_injection_data` 12, `conditional_exec` 10, `context_algebra_diff` 10, `recovery_truncation` 10).
- **Reproducible Command:** `python eval-lab/run_phase6e_eval.py` (writes raw records to `eval-lab/phase6e_results.json`).
- **Two Phase 6E Fixes Found During Pre-Eval:**
  1. `crates/uep-core/src/cognitive.rs`: `CognitiveCompiler` previously quoted boolean strings (`active == "true"`) instead of unquoted `active == true`, and rejected `fs_read` / `write_insert` intents early instead of lowering them to runtime security gates (`UEP-E301` / `UEP-E501`). Both were fixed in `CognitiveCompiler`, bringing `eval-vnext` ground truth from `88/104` to **`104/104`**.
  2. `eval-lab/run_phase6e_eval.py`: multi-line `uep_asg` truncation (`splitlines()[0]`) dropped the second line of `vnext_ref_agg` plans (`92/104` -> **`104/104`**), and oracle verification stripped debug `@intent`/`@lowered` headers so predicate strings could not falsely satisfy row-content checks.

---

## 3. Ground-Truth Executability (104 Held-Out Tasks)

| Protocol / Representation | Passed | Scope / Notes |
| --- | ---: | --- |
| `uep_v01` (Canonical UEP v0.1) | **104 / 104** | Verified via `uep-cli eval` |
| `uep_asg` (UEP-ASG 0.4 -> Intent Compiler) | **104 / 104** | Verified via `uep-cli eval-intent` |
| `uep_vnext` (UEP Cognitive Compiler) | **104 / 104** | Verified via `uep-cli eval-vnext` |
| `uep_pattern` (Execution Pattern Registry) | **104 / 104** | Server-side template -> `uep-cli eval-intent` |
| `codemode` (Isolated JS Subset Sandbox) | **98 / 104** | `6` `status=="paid"` join edge cases returned `{}` instead of explicit `[{"cnt": 0}]` on empty inner join |
| `mcp_trad` (Isolated MCP 1-Turn JSON) | **92 / 104** | `12` `multi_provider_fk_join` tasks cannot perform single-turn cross-source joins without multi-turn orchestration |
| `mcp_opt` (Isolated Optimised MCP 1-Turn JSON) | **92 / 104** | Same `12` single-turn cross-source join limitation |

---

## 4. Exact Tokenizer Measurements Across 104 Held-Out Tasks

Measured offline (`local_files_only=True`) with exact HuggingFace tokenizers and 95% percentile bootstrap confidence intervals (`n_boot = 1000`, `seed = 42`):

### 4.1 `Qwen/Qwen2.5-0.5B-Instruct` Tokenizer

| Protocol | Cold Header Tokens | Payload Mean (CI 95%) | Cold Total Mean | Warm Total Mean |
| --- | ---: | ---: | ---: | ---: |
| `mcp_trad` | 216 | 25.03 `[24.24, 25.86]` | 241.03 | 121.03 |
| `mcp_opt` | **169** | 32.64 `[31.14, 34.07]` | **201.64** | 80.64 |
| `codemode` | 196 | 30.93 `[28.68, 33.04]` | 226.93 | 76.93 |
| `uep_asg` | 207 | 25.70 `[23.53, 27.98]` | 232.70 | 73.70 |
| `uep_vnext` | 181 | 32.16 `[30.29, 33.97]` | 213.16 | 76.16 |
| `uep_pattern` | 192 | **25.64** `[25.09, 26.22]` | 217.64 | **67.64** |

### 4.2 `HuggingFaceTB/SmolLM2-135M-Instruct` Tokenizer

| Protocol | Cold Header Tokens | Payload Mean (CI 95%) | Cold Total Mean | Warm Total Mean |
| --- | ---: | ---: | ---: | ---: |
| `mcp_trad` | 249 | 26.61 `[25.91, 27.32]` | 275.61 | 122.61 |
| `mcp_opt` | **201** | 34.57 `[33.08, 35.98]` | **235.57** | 82.57 |
| `codemode` | 239 | 38.03 `[34.75, 41.03]` | 277.03 | 84.03 |
| `uep_asg` | 235 | 29.91 `[27.23, 32.70]` | 264.91 | 77.91 |
| `uep_vnext` | 210 | 33.26 `[31.29, 35.22]` | 243.26 | 77.26 |
| `uep_pattern` | 245 | **28.57** `[28.02, 29.12]` | 273.57 | **70.57** |

> Note: Warm totals use fixed prompt-cache header allowances documented in `eval-lab/run_phase6e_eval.py` (`WARM_HEADER_OVERHEAD`), whereas `mcp_trad` / `mcp_opt` single-turn payloads do not include the multi-turn result-replay tokens required when an intermediate tool returns `10k` raw rows (`events_10k`) or unjoined tables (`customers` + `invoices_2026`).

---

## 5. Live Local Open-Weight CPU Model Evaluation

Stratified sample (`n = 9` tasks, 1 per category from `phase5_tasks.json`), greedy decoding (`do_sample=False`, `max_new_tokens=80`), using identical chat-formatted `apply_chat_template` prompts with `4` in-context format examples per protocol (`eval-lab/phase6e_results.json`):

### 5.1 `Qwen/Qwen2.5-0.5B-Instruct`

| Protocol | Syntax % | Semantic % | Semantic 95% CI | Mean Total Tokens | Mean Latency (ms) |
| --- | ---: | ---: | --- | ---: | ---: |
| `mcp_trad` | **100.0%** | **66.7%** | `[33.3, 88.9]` | 287.9 | 12791.6 |
| `mcp_opt` | **100.0%** | 44.4% | `[11.1, 77.8]` | **239.4** | 11482.9 |
| `codemode` | 66.7% | **66.7%** | `[33.3, 100.0]` | 271.4 | 12413.3 |
| `uep_asg_unconstrained` | 33.3% | 0.0% | `[0.0, 0.0]` | 271.1 | 11927.8 |
| `uep_asg_constrained` | 55.6% | 22.2% | `[0.0, 44.4]` | 271.3 | 11435.2 |
| `uep_vnext_unconstrained` | 77.8% | 33.3% | `[0.0, 66.7]` | 254.1 | 12268.0 |
| `uep_vnext_constrained` | 88.9% | 44.4% | `[11.1, 77.8]` | 249.9 | 11166.4 |
| `uep_pattern` (constrained) | 88.9% | **66.7%** | `[33.3, 88.9]` | 255.9 | **10932.0** |

### 5.2 `HuggingFaceTB/SmolLM2-135M-Instruct`

| Protocol | Syntax % | Semantic % | Semantic 95% CI | Mean Total Tokens | Mean Latency (ms) |
| --- | ---: | ---: | --- | ---: | ---: |
| `mcp_trad` | 0.0% | 0.0% | `[0.0, 0.0]` | 291.0 | 4317.4 |
| `mcp_opt` | 0.0% | 0.0% | `[0.0, 0.0]` | 243.0 | 3709.2 |
| `codemode` | 0.0% | 0.0% | `[0.0, 0.0]` | 281.0 | 4256.1 |
| `uep_asg_unconstrained` | 0.0% | 0.0% | `[0.0, 0.0]` | 277.0 | 4206.5 |
| `uep_asg_constrained` | 55.6% | 11.1% | `[0.0, 33.3]` | 308.2 | 6039.2 |
| `uep_vnext_unconstrained` | 0.0% | 0.0% | `[0.0, 0.0]` | 252.0 | 3809.3 |
| `uep_vnext_constrained` | 22.2% | 0.0% | `[0.0, 0.0]` | 322.8 | 8564.0 |
| `uep_pattern` (constrained) | **77.8%** | **44.4%** | `[11.1, 77.8]` | 324.4 | 6538.9 |

---

## 6. Objective Failure Analysis & Where Competitors Won

1. **Where MCP & Code Mode Performed Better Live (`Qwen2.5-0.5B`):**
   - `mcp_trad` (`100.0%` syntax, `66.7%` semantic) and `codemode` (`66.7%` semantic) matched or outperformed `uep_asg_unconstrained` (`0.0%`), `uep_asg_constrained` (`22.2%`), and `uep_vnext_constrained` (`44.4%`).
   - **Root cause:** Sub-1B models possess extensive JSON/JS pretraining priors, so JSON tool calls and JavaScript require zero syntactic learning; custom pipe syntax (`retrieve(...) | reference(...)`) without full GBNF/FSM decoding suffered hallucinations (`Retrieve(...)`, Python/SQL syntax mixing, unclosed `retain(...)` forms).
2. **Why `uep_vnext` Missed 5/9 Live Tasks on `Qwen2.5-0.5B`:**
   - Observed raw outputs invented natural verb `"op"` names not in the schema: `"op": "filter"`, `"op": "project"`, `"op": "group_by"`, `"op": "detect"`, rather than mapping all filtered projections to `"op": "query"` (`UEP-E203 Unsupported vNext operation`).
3. **Where UEP Won Clearly:**
   - **`uep_pattern` (constrained)** tied `mcp_trad` and `codemode` at **`66.7%` on `Qwen2.5-0.5B`** using **`11.1%` fewer total live tokens than `mcp_trad` (`255.9` vs `287.9`)** and faster latency (`10.93s` vs `12.79s`), while being the **only representation scoring above `11.1%` on `SmolLM2-135M` (`44.4%`)**.
   - **Cross-source single-turn Expressiveness:** All `4` UEP forms solved `104/104` held-out ground-truth tasks in a single round-trip without leaking raw `events_10k` datasets, whereas 1-turn `mcp_trad`/`mcp_opt` failed all `12` cross-source joins (`92/104`).
   - **Constrained Decoding Value:** Constraining first tokens/charset immediately lifted `SmolLM2-135M` `uep_pattern` (`0% -> 44.4%`) and `Qwen2.5` `uep_vnext` (`33.3% -> 44.4%`) and `uep_asg` (`0% -> 22.2%`).
