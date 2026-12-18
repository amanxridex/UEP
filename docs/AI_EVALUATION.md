# UEP AI Evaluation Laboratory Report (Phase 3 Baseline -> Phase 4)

**Workspace Location:** `eval-lab/` (zero dependency from `crates/*`; invokes `target/release/uep-cli.exe eval` and `eval-intent` strictly as external subprocesses).
**Baseline Preserved:** Phase 3 raw outputs remain preserved in `eval-lab/results_phase3_baseline.json`; current Phase 4 metrics are stored in `eval-lab/results.json`.

---

## 1. Phase 4 Suite Upgrades & Methodology

1. **Expanded Task Corpus (`140` tasks: `44 dev` / `96 held_out`, 13 categories):** Added `asg_semantic_analytics`, `math_and_compare`, `UEP-ASG 0.4` target equivalents, and explicit **semantic result oracles (`semantic_oracle`)** verifying actual returned values rather than exit codes alone.
2. **Resolved Phase 3 Truncation Limit:** Increased generation cap from `64` -> `128` tokens (`do_sample=False`, CPU FP32) with clean early stop-strings (`\nTask:`, `\nPrompt:`, `\n\n`).
3. **Three Evaluated Live Decoding Regimes (`14` held-out tasks across all 7 executable categories per model):**
   - `uep_v01_unconstrained` (`uep-cli eval`)
   - `uep_asg_unconstrained` (`uep-cli eval-intent` using Universal Intent Compiler)
   - `uep_asg_grammar_constrained` (static token-mask `LogitsProcessor` + `uep-cli eval-intent`)
4. **Honest Scope & Hardware Limits:** Host CPU (Intel i5-8500, CPU FP32) restricts practical local runs to sub-1B open-weight models (`HuggingFaceTB/SmolLM2-135M-Instruct` and `Qwen/Qwen2.5-0.5B-Instruct`). Proprietary/commercial LLM APIs remain outside local test scope.

---

## 2. Ground-Truth Suite Verification (`140 / 140` on Both Compilers)

- **`uep-cli eval` (`UEP v0.1`):** **`140 / 140` (`0` mismatches)** including semantic value oracle verification and negative error-code enforcement (`UEP-E201`, `UEP-E203`, `UEP-E301`, `UEP-E401`, `UEP-E501`).
- **`uep-cli eval-intent` (`UEP-ASG 0.4`):** **`140 / 140` (`0` mismatches)** after fixing a statement-rendering omission discovered during initial Phase 4 testing (`render_program_canonical` preserving `in`, `par`, `if/else`, `try/catch`, `drop`).

---

## 3. Exact Tokenizer Measurements (`96` Held-Out Tasks)

| Representation | Qwen2.5-0.5B Catalog Tokens | Qwen2.5-0.5B Mean Out | Qwen2.5-0.5B Mean Cold Total | SmolLM2-135M Catalog Tokens | SmolLM2-135M Mean Out | SmolLM2-135M Mean Cold Total |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **MCP (JSON-RPC + 8 Schemas)** | `429` | `51.40` | `498.59` | `446` | `53.49` | `518.69` |
| **Code Mode (`search`+`execute` JS)** | `40` | `27.38` | `85.57` | `51` | `33.46` | `103.66` |
| **UEP v0.1** | `52` | `27.18` | `97.38` | `70` | `31.89` | `121.08` |
| **UEP Compact** | `52` | **`24.40`** | `94.59` | `70` | `29.33` | `118.53` |
| **UEP Semantic IR** | `0` | `25.98` | **`44.18`** | `0` | `29.45` | **`48.65`** |
| **UEP-ASG 0.4** | `142` | `25.42` | `185.61` | `166` | **`29.21`** | `214.41` |

*Honest tradeoff:* `UEP-ASG 0.4` increases cold prompt schema overhead (`142` vs `52` Qwen tokens for syntax hints), while cutting output length (`25.42` vs `51.40` MCP tokens) and driving huge reliability gains below.

---

## 4. Live Open-Weight Model Accuracy: Phase 3 vs. Phase 4

| Model | Phase 3 Baseline (`UEP v0.1`, 64-tok cap) | Phase 4 `uep_v01_unconstrained` (14 tasks) | Phase 4 `uep_asg_unconstrained` (14 tasks) | Phase 4 `uep_asg_grammar_constrained` (14 tasks) |
| :--- | :--- | :--- | :--- | :--- |
| **`SmolLM2-135M-Instruct`** | `60.0%` syn / `20.0%` sem (`6,457 ms`) | `85.7%` syn / `57.1%` sem (`38.5` tok, `3,565 ms`) | **`92.9%` syn / `78.6%` sem** (`30.71` tok, `3,075 ms`) | **`92.9%` syn / `78.6%` sem** (`29.71` tok, `3,034 ms`) |
| **`Qwen2.5-0.5B-Instruct`** | `40.0%` syn / `40.0%` sem (`15,254 ms`) | `85.7%` syn / `78.6%` sem (`45.0` tok, `9,279 ms`) | **`100.0%` syn (`14/14`) / `100.0%` sem (`14/14`)** (`26.21` tok, `6,755 ms`) | **`100.0%` syn (`14/14`) / `100.0%` sem (`14/14`)** (`26.21` tok, `6,706 ms`) |

- **Target Assessment (`>= 95%`):**
  - `Qwen/Qwen2.5-0.5B-Instruct` exceeds the `>= 95%` reliability target on `UEP-ASG 0.4` (**`100.0%` syntax and `100.0%` semantic completion across all `14/14` held-out tasks**), while cutting output tokens from `45.0` -> `26.21` (-41.8%) and generation latency from `9,279 ms` -> `6,706 ms`.
  - `SmolLM2-135M-Instruct` improved substantially (`20.0%` -> **`78.6%` semantic**), yet at 135M parameters still falls below 95% due to cross-category confusion on multi-line tasks (`eval-lab/results.json` preserves all failure traces transparently).

---

## 5. Equivalent-Task End-to-End Comparison (10,000-Row Revenue Aggregation)

Measured inside `eval-lab/run_eval.py --e2e-compare` across isolated local TCP loopback harnesses:

| Protocol Architecture | Cold Wire Payload | Network RTTs | Qwen2.5 Context Tokens (Cold) | `p50` E2E Latency | Notes |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **Isolated Traditional MCP (JSON-RPC 2.0)** | `487,393 B` | `2` | `262,652` | `17.87 ms` | Fetches all 10k JSON records across wire into caller |
| **Isolated Code Mode (JS Sandbox Mock)** | `504 B` | `2` | **`83`** | **`1.86 ms`** | In-process Python dict aggregation (`tools` stub) |
| **Native UEP (`UEP\x02` / `UBFv2` Multi-Process)** | **`187 B`** | `2` | `112` | `20.68 ms` | Live 3-process Rust (`Registry` + `DS` + `Runtime`) with HMAC & execution guarantees |

- **Balanced Interpretation:** Native UEP cuts wire bytes by **2,606x vs MCP** and **2.7x vs Code Mode JSON** (`187 B` vs `504 B`), while Code Mode exhibits lower loopback latency (`1.86 ms` vs `20.68 ms`) in this Python single-process mock because UEP routes across separate Rust processes with full static validation and HMAC session verification.

---

## Phase 5F Fresh Held-Out & Reasoning/Economic Analysis (`eval-lab/phase5_results.json`)

- **Fresh Held-Out Task Suite (`eval-lab/phase5_tasks.json`):** `104` new tasks distinct from `tasks.json`, achieving **`104/104` ground-truth execution** through `uep-cli eval-intent`.
- **Hosted NVIDIA NIM Phase 5F Live Runs:** **BLOCKED (`BLOCKED_NO_REPLACEMENT_KEY`)** — the previously shared Phase 4 NVIDIA API key was intentionally excluded per Phase 5 Section 14 rules and no replacement `NVIDIA_API_KEY` is present in the environment. All `720` Phase 4 NIM records remain preserved in [nvidia_results.json](file:///c:/Users/User/UEP/eval-lab/nvidia_results.json) and reported with 95% bootstrap confidence intervals, reasoning-token distributions, and USD-per-success modeling in [REASONING_EFFICIENCY.md](file:///c:/Users/User/UEP/REASONING_EFFICIENCY.md) and [ECONOMIC_EFFICIENCY.md](file:///c:/Users/User/UEP/ECONOMIC_EFFICIENCY.md).
- **Exact Local Tokenizer Results (`104` Phase 5 tasks, `local_files_only=True`):**
  - `Qwen/Qwen2.5-0.5B-Instruct`: `uep_pattern_warm` `67.6` total est. tokens, `codemode` `255.9`, `uep_vnext` `277.2`, `mcp_opt` `330.6`, `semantic_ir` `387.7`, `mcp_trad` `989.0`.
  - `HuggingFaceTB/SmolLM2-135M-Instruct`: `uep_pattern_warm` `70.6` total est. tokens, `codemode` `263.0`, `uep_vnext` `278.3`, `mcp_opt` `332.6`, `semantic_ir` `391.6`, `mcp_trad` `990.6`.
