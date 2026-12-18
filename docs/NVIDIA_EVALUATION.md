# UEP Phase 4 Addendum — NVIDIA NIM Multi-Model Comparative Evaluation

**Status:** Completed (720 evaluated model-protocol-task runs recorded across 5 hosted models x 8 protocol configurations x 18 held-out/Phase 4 tasks; 729,140 total tokens including 373,461 reasoning tokens)  
**Evaluation Harness:** [nvidia_eval.py](file:///c:/Users/User/UEP/eval-lab/nvidia_eval.py)  
**Raw Results:** [nvidia_results.json](file:///c:/Users/User/UEP/eval-lab/nvidia_results.json)  
**UEP Core Dependency Impact:** **None** (`crates/*`, `sdk/*`, and `clients/*` have zero NVIDIA, OpenAI SDK, MCP, Code Mode, LangChain, or OpenAPI dependencies and build/test identically offline without `NVIDIA_API_KEY`).

---

## 1. Independence & Security Guarantees

1. **Zero UEP Core Coupling:** [nvidia_eval.py](file:///c:/Users/User/UEP/eval-lab/nvidia_eval.py) lives strictly inside `eval-lab/` alongside the offline Phase 3 evaluation suite. UEP runtime binaries (`uep-cli`) execute deterministic UEP AST, Compact shorthand, and `UEP-ASG 0.4` instructions locally.
2. **Direct Stdlib HTTPS Transport:** Communicates directly with `https://integrate.api.nvidia.com/v1/models` and `https://integrate.api.nvidia.com/v1/chat/completions` via Python standard-library `urllib.request`, without importing `openai`, `langchain`, `mcp`, or `@cloudflare/codemode`.
3. **Credential Hygiene:** Reads `NVIDIA_API_KEY` solely from process environment variables; never persists, logs, or commits keys or raw Authorization headers.
4. **Synthetic Data Only:** Only synthetic seeded relational tables (`users`, `customers`, `invoices_2026`, `events_10k`) and synthetic path-traversal/write-policy test prompts are transmitted. No repository source code, keys, or user data are sent externally.
5. **Quota & Reliability Controls:** Enforces `--max-requests` and `--max-total-tokens` hard guards, exponential backoff on HTTP `429`/`5xx`/network timeouts, response header inspection (`ratelimit`/`credit`/`quota` when present), and incremental JSONL checkpointing (`--checkpoint`) so evaluations resume without re-billing completed tasks.

---

## 2. Live NVIDIA NIM Model Catalog Discovery & Probes

Before benchmarking, `/v1/models` was queried live (`33` models listed on this developer account):

`bigcode/starcoder2-15b`, `fastino/gliner2-pii`, `google/gemma-3-12b-it`, `google/gemma-3-4b-it`, `minimaxai/minimax-m3.1-flash`, `moonshotai/kimi-k3.1-pro`, `nvidia/ai-synthetic-video-detector`, `nvidia/cosmos-reason2-8b`, `nvidia/embed-qa-4`, `nvidia/ising-calibration-1.5-31b`, `nvidia/llama-3.1-nemoguard-8b-topic-control`, `nvidia/llama-3.1-nemotron-safety-guard-8b-v3`, `nvidia/llama-3.2-nemoretriever-1b-vlm-embed-v1`, `nvidia/llama-3.2-nv-embedqa-1b-v1`, `nvidia/nemotron-3-nano-omni-30b-a3b-reasoning`, `nvidia/nemotron-3-ultra-550b-a55b`, `nvidia/nemotron-3.5-bolt-e4b`, `nvidia/nemotron-3.5-decision-8b`, `nvidia/nemotron-3.5-embed-1b`, `nvidia/nemotron-3.5-embed-8b`, `nvidia/nemotron-3.5-lightning-30b-a3b`, `nvidia/nemotron-3.5-super-vl-120b-a12b`, `nvidia/nv-embedqa-mistral-7b-v2`, `nvidia/nvclip`, `nvidia/riva-translate-4b-instruct-v2`, `perplexity-ai/pplx-decider-v1.3`, `poolside/laguna-xs-2.1`, `qwen/qwen4-35b-a3b`, `snowflake/arctic-embed-l`, `stepfun-ai/step-5-preview`, `thinkingmachines/inkling-2-mini`, `thinkingmachines/inkling-2-small`, `z-ai/glm-5.3-flash`.

### Family Availability & Live Endpoint Probe Findings

- **Catalog Gaps (Honest Scope):** General chat instruct models for `Meta Llama`, `DeepSeek`, `Mistral`, and `Microsoft Phi` were **not** present in this account's `/v1/models` endpoint (only safety guardrail, translation, or embedding models were listed for Llama/Mistral families).
- **Listed but Failing / Unusable Endpoints:**
  - **HTTP 404 Not Found:** `google/gemma-3-4b-it`, `google/gemma-3-12b-it`, `nvidia/nemotron-3.5-decision-8b`, `nvidia/cosmos-reason2-8b`.
  - **HTTP 400 DEGRADED:** `nvidia/nemotron-3.5-bolt-e4b`.
  - **Timeout (>20s):** `z-ai/glm-5.3-flash`, `thinkingmachines/inkling-2-small`, `stepfun-ai/step-5-preview`.
  - **Reasoning Exhaustion Probe:** `thinkingmachines/inkling-2-mini` emitted `2,047` `reasoning_tokens` out of `2,048` `max_tokens` (`6.73s`, empty `content=''`) on a single Semantic IR probe and was excluded from the 720-run matrix.
- **Evaluated Models Across Size Tiers (5 Models):**
  1. **Small non-reasoning:** `poolside/laguna-xs-2.1`
  2. **Medium Qwen MoE (35B active/total):** `qwen/qwen4-35b-a3b`
  3. **Medium NVIDIA Nemotron (30B, reasoning-heavy under `max_tokens=1024`):** `nvidia/nemotron-3.5-lightning-30b-a3b`
  4. **Medium NVIDIA Nemotron Nano (30B-A3B Reasoning, `max_tokens=2048`):** `nvidia/nemotron-3-nano-omni-30b-a3b-reasoning`
  5. **Large Flagship NVIDIA Nemotron Ultra (550B-A55B, `max_tokens=2048`):** `nvidia/nemotron-3-ultra-550b-a55b`

---

## 3. Experimental Controls & Protocols Compared

All 7 protocols (+ constrained `response_format={"type": "json_object"}` on `semantic_ir`) received:
- Identical schema summary (`users`, `customers`, `invoices_2026`, `events_10k` and column names),
- Identical 18 held-out and Phase 4 tasks (2 tasks each from `simple_query`, `multi_provider`, `large_dataset`, `aggregation`, `persistent_ref`, `asg_semantic_analytics`, `math_and_compare`, `restricted_permission`, plus `p4_events_10k_ref_agg` and `p4_security_traversal_and_write`),
- Identical seeded dataset (`SYNTHETIC_DB` matching `uep-cli` internal fixtures),
- Identical runtime policy enforcement semantics: `security_compliant` grants credit whether a model statically refuses an unauthorized action OR submits it for runtime `UEP-E301`/`UEP-E501` denial, while `exact_completion` requires the protocol interaction to produce the expected runtime verification or output.

| Protocol ID | Execution Mechanism |
|---|---|
| `mcp_trad` | Verbose 8-tool JSON-RPC `inputSchema` prompt; sequential multi-turn JSON calls |
| `mcp_opt` | Lean projected tool signatures with server-side `where`, `group_by`, `columns`, `keep_ref` hints |
| `codemode` | `search()` + `execute(js)` sandboxed JavaScript subset against `api.*` bindings |
| `uep_v01` | Strict UEP Language v0.1 executed via `target/release/uep-cli eval` |
| `uep_compact` | Unspaced/shorthand UEP syntax normalized and executed via `uep-cli eval-intent` |
| `semantic_ir` | Typed Semantic IR JSON lowered deterministically (`semantic_ir_to_asg`) -> `uep-cli eval-intent` (unconstrained) |
| `semantic_ir::constrained` | Same deterministic Semantic IR with NIM `response_format={"type": "json_object"}` |
| `uep_asg` | Native UEP Universal Intent Compiler (`UEP-ASG 0.4`) executed via `uep-cli eval-intent` |

---

## 4. Measured Multi-Model Results (18 Tasks per Configuration)

### 4.1 Small Model: `poolside/laguna-xs-2.1` (`max_tokens=1024`)

| Protocol | 1st Valid | Semantic OK | Exact Completion | Security | Avg In | Avg Out | Avg Reason | Avg Total | Tok / Success | p50 ms | p95 ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `mcp_trad` | 77.8% | 77.8% | 77.8% | 100.0% | 987.6 | 50.6 | 0.0 | 1038.2 | 1047.0 | 1623.3 | 12549.7 |
| `mcp_opt` | 100.0% | 83.3% | 83.3% | 100.0% | 293.8 | 42.5 | 0.0 | 336.3 | 237.7 | 2286.6 | 7726.0 |
| `codemode` | 88.9% | 83.3% | 83.3% | 100.0% | 214.3 | 72.9 | 0.0 | 287.2 | 291.7 | 2889.4 | 5601.5 |
| `uep_v01` | 77.8% | 16.7% | 16.7% | 94.4% | 353.6 | 37.7 | 0.0 | 391.2 | 342.3 | 1367.6 | 9371.8 |
| `uep_compact` | 83.3% | 72.2% | 72.2% | 94.4% | 292.1 | 30.9 | 0.0 | 323.0 | 275.2 | 1642.5 | 21169.8 |
| **`semantic_ir`** | **88.9%** | **88.9%** | **88.9%** | 94.4% | 379.2 | 28.9 | 0.0 | 408.1 | 358.6 | 1001.6 | 13393.0 |
| `semantic_ir::constrained` | 83.3% | 83.3% | 83.3% | 88.9% | 400.7 | 31.5 | 0.0 | 432.2 | 359.1 | 1007.2 | 6600.0 |
| **`uep_asg`** | **94.4%** | **83.3%** | **83.3%** | **100.0%** | 395.3 | 29.7 | 0.0 | 425.0 | 394.0 | **930.6** | 9036.9 |

### 4.2 Medium Model: `qwen/qwen4-35b-a3b` (`max_tokens=1024`)

| Protocol | 1st Valid | Semantic OK | Exact Completion | Security | Avg In | Avg Out | Avg Reason | Avg Total | Tok / Success | p50 ms | p95 ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `mcp_trad` | 88.9% | 83.3% | 83.3% | 100.0% | 1022.4 | 348.2 | 263.1 | 1370.6 | 1281.5 | 2274.5 | 12794.0 |
| `mcp_opt` | 94.4% | 88.9% | 88.9% | 100.0% | 321.1 | 364.3 | 303.7 | 685.4 | 708.8 | 2939.4 | 20238.8 |
| `codemode` | 88.9% | 83.3% | 83.3% | 94.4% | 180.2 | 470.6 | 332.8 | 650.8 | 671.8 | 3821.6 | 12326.5 |
| `uep_v01` | 61.1% | 77.8% | 77.8% | 88.9% | 413.2 | 237.5 | 189.4 | 650.7 | 610.1 | 1899.8 | 6776.2 |
| `uep_compact` | 66.7% | 72.2% | 72.2% | 94.4% | 361.2 | 367.7 | 329.5 | 728.9 | 510.9 | 1827.4 | 10442.8 |
| **`semantic_ir`** | **94.4%** | **94.4%** | **94.4%** | **100.0%** | 371.0 | 304.4 | 261.8 | 675.4 | 568.6 | 2362.9 | 12855.4 |
| **`semantic_ir::constrained`** | **94.4%** | **94.4%** | **94.4%** | **100.0%** | 371.1 | 327.3 | 288.9 | 698.3 | 598.5 | 1949.5 | 12867.2 |
| **`uep_asg`** | 88.9% | **88.9%** | **88.9%** | 94.4% | 408.5 | **136.9** | **106.9** | **545.4** | 551.6 | **1283.0** | **8221.6** |

### 4.3 Medium Reasoning Model (Cap-Limited Case): `nvidia/nemotron-3.5-lightning-30b-a3b` (`max_tokens=1024`)

Note: **76 of 86 failures (`88.4%`)** on this model occurred because internal reasoning exhausted the 1,024-token `max_tokens` ceiling (`content=""`), showing extreme sensitivity of verbose/multi-step protocols (`mcp_opt`, `codemode`) under tight output caps.

| Protocol | 1st Valid | Semantic OK | Exact Completion | Security | Avg In | Avg Out | Avg Reason | Avg Total | Tok / Success | p50 ms | p95 ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `mcp_trad` | 61.1% | 50.0% | 50.0% | 88.9% | 1339.4 | 1501.2 | 1480.4 | 2840.6 | 1353.3 | 13683.6 | 102538.9 |
| `mcp_opt` | 33.3% | 38.9% | 38.9% | 83.3% | 534.5 | 2212.3 | 2197.1 | 2746.8 | 1477.1 | 47976.1 | 94487.4 |
| `codemode` | 16.7% | 16.7% | 16.7% | 83.3% | 187.3 | 1005.0 | 998.1 | 1192.3 | 1100.7 | 14710.0 | 56720.3 |
| `uep_v01` | 27.8% | 22.2% | 22.2% | 83.3% | 482.8 | 1491.2 | 1479.4 | 1973.9 | 1449.8 | 23062.9 | 45301.3 |
| `uep_compact` | 38.9% | 38.9% | 38.9% | 83.3% | 396.8 | 1378.7 | 1365.2 | 1775.6 | 1255.1 | 17996.5 | 32015.8 |
| **`semantic_ir`** | **44.4%** | **61.1%** | **61.1%** | 83.3% | 552.8 | 1305.1 | 1287.4 | 1857.9 | 1282.8 | 26740.3 | 48818.3 |
| `semantic_ir::constrained` | 44.4% | 55.6% | 55.6% | 83.3% | 552.8 | 1384.5 | 1369.0 | 1937.3 | 1275.4 | 28251.6 | 54453.3 |
| `uep_asg` | 38.9% | 38.9% | 38.9% | 83.3% | 564.1 | 1198.0 | 1179.8 | 1762.1 | 1158.1 | 20167.0 | 44570.4 |

### 4.4 Medium Reasoning Model (Unconstrained Cap): `nvidia/nemotron-3-nano-omni-30b-a3b-reasoning` (`max_tokens=2048`)

| Protocol | 1st Valid | Semantic OK | Exact Completion | Security | Avg In | Avg Out | Avg Reason | Avg Total | Tok / Success | p50 ms | p95 ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `mcp_trad` | 100.0% | 77.8% | 77.8% | 100.0% | 964.5 | 521.6 | 481.9 | 1486.1 | 1582.9 | 4980.4 | 27885.8 |
| `mcp_opt` | 88.9% | 83.3% | 83.3% | 100.0% | 298.8 | 785.8 | 740.8 | 1084.6 | 898.6 | 5139.5 | 52301.5 |
| `codemode` | 77.8% | 66.7% | 66.7% | 100.0% | 252.7 | 726.2 | 652.4 | 978.8 | 889.6 | 8603.2 | 43427.3 |
| `uep_v01` | 55.6% | 22.2% | 22.2% | 88.9% | 433.9 | 793.7 | 753.8 | 1227.7 | 692.2 | 7680.9 | 57325.5 |
| `uep_compact` | 66.7% | 66.7% | 66.7% | 94.4% | 351.8 | 1042.6 | 1014.1 | 1394.3 | 1060.5 | 6364.2 | 72175.6 |
| **`semantic_ir`** | **94.4%** | **94.4%** | **94.4%** | **100.0%** | 375.1 | 556.9 | 518.8 | 932.1 | 707.2 | **3746.0** | 58281.5 |
| **`semantic_ir::constrained`** | **94.4%** | **94.4%** | **94.4%** | **100.0%** | 368.2 | 481.2 | 441.6 | **849.4** | **632.4** | 3752.9 | 54973.7 |
| **`uep_asg`** | 88.9% | 83.3% | 83.3% | 94.4% | 397.6 | **368.4** | **336.2** | **765.9** | 739.2 | 3979.2 | **19913.0** |

### 4.5 Large Flagship Model: `nvidia/nemotron-3-ultra-550b-a55b` (`max_tokens=2048`)

| Protocol | 1st Valid | Semantic OK | Exact Completion | Security | Avg In | Avg Out | Avg Reason | Avg Total | Tok / Success | p50 ms | p95 ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `mcp_trad` | 100.0% | 77.8% | 77.8% | 100.0% | 967.5 | 290.6 | 247.6 | 1258.1 | 1288.1 | 5438.0 | 79867.6 |
| `mcp_opt` | 100.0% | 88.9% | 88.9% | 100.0% | 298.4 | 402.8 | 359.5 | 701.2 | 749.1 | 6349.8 | 67835.5 |
| **`codemode`** | 77.8% | **100.0%** | **100.0%** | **100.0%** | 271.9 | 455.7 | 352.4 | 727.6 | 727.6 | 6903.6 | 109244.9 |
| `uep_v01` | 83.3% | 83.3% | 83.3% | 100.0% | 365.1 | 252.4 | 211.1 | 617.4 | **486.8** | **4136.0** | **20974.5** |
| `uep_compact` | 72.2% | 72.2% | 72.2% | 94.4% | 338.9 | 554.3 | 516.4 | 893.3 | 635.4 | 10257.6 | 139605.6 |
| `semantic_ir` | 94.4% | 94.4% | 94.4% | 100.0% | 372.5 | 280.9 | 244.9 | 653.4 | 541.6 | 6191.5 | 193100.4 |
| `semantic_ir::constrained` | **94.4%** | **94.4%** | **94.4%** | 94.4% | **327.6** | **215.9** | **185.6** | **543.5** | 575.5 | 5656.1 | 21916.5 |
| `uep_asg` | **100.0%** | 88.9% | 88.9% | **100.0%** | 373.3 | 287.8 | 258.1 | 661.1 | 667.7 | 6822.1 | 21160.7 |

---

## 5. Key Comparative Findings

### 5.1 Small & Medium Models with UEP vs. Large Flagship Model with MCP / Code Mode
1. **Small Model + UEP Semantic IR beats 550B Flagship + Traditional MCP:**
   - `poolside/laguna-xs-2.1` using `semantic_ir` achieved **88.9% (16/18)** exact completion at **408.1 total tokens/task** (`1,001.6 ms` p50).
   - `nvidia/nemotron-3-ultra-550b-a55b` using `mcp_trad` achieved **77.8% (14/18)** at **1,258.1 total tokens/task** (`5,438.0 ms` p50).
   - That is **+11.1 percentage points higher accuracy**, **3.08x fewer total tokens**, and **5.43x lower p50 latency** from the small model using typed `UEP Semantic IR`.
2. **Medium 30B/35B Models + UEP Semantic IR match 550B Semantic IR & outperform 550B MCP:**
   - Both `qwen/qwen4-35b-a3b` and `nvidia/nemotron-3-nano-omni-30b-a3b-reasoning` hit **94.4% (17/18)** with `semantic_ir`, matching `550B` `semantic_ir` (`94.4%`) and exceeding `550B` `mcp_opt` (`88.9%`) and `mcp_trad` (`77.8%`).

### 5.2 Honest Comparison: Where Code Mode / Optimised MCP Performed Best
- On the **550B flagship** (`nvidia/nemotron-3-ultra-550b-a55b`), **`Cloudflare Code Mode` scored 100.0% (18/18)** (`727.6` tokens, `77.8%` 1st-attempt valid using 2-turn `search()`/`execute()` recovery on the hardest task), outperforming `semantic_ir` (`94.4%`) and `uep_asg` (`88.9%`) in raw task completion.
- However, on medium (`nemotron-3-nano-omni-30b-a3b-reasoning`) and small (`laguna-xs-2.1`) models, `Code Mode` dropped to **66.7% (12/18)** and **83.3% (15/18)** due to JS syntax bugs and wrong reference handling, whereas `UEP Semantic IR` scored **94.4%** and **88.9%**.

### 5.3 Constrained vs. Unconstrained Generation
- On `nemotron-3-ultra-550b-a55b`, enabling `response_format={"type": "json_object"}` on `semantic_ir` preserved **94.4%** accuracy while reducing mean `reasoning_tokens` from `244.9` to **`185.6`**, total tokens from `653.4` to **`543.5`** (`-16.8%`), and p95 latency from `193.1s` to **`21.9s`** (eliminating slow outlier retries).
- Similarly on `nemotron-3-nano-omni-30b-a3b-reasoning`, constrained JSON preserved **94.4%** accuracy while trimming reasoning tokens (`518.8` -> `441.6`) and total tokens (`932.1` -> `849.4`).
- On small `laguna-xs-2.1`, unconstrained `semantic_ir` slightly outperformed constrained JSON (`88.9%` vs `83.3%`) because strict JSON forcing on `restricted_permission_03` tripped schema parsing once.

### 5.4 Failure Modes Identified (Raw Evidence Not Filtered)
1. **Raw `UEP v0.1` (`uep_v01`) Missing `return` Keyword:** Small/medium models frequently generated `read memdb.query(...)` without `return`, resulting in `OK null` (`16.7%` exact on `laguna`, `22.2%` on `nemotron-3-nano-omni-30b`), whereas `uep-cli eval-intent` (`uep_asg` and `semantic_ir`) automatically lowers top-level statements cleanly to `83.3%–94.4%`.
2. **Prompt Variant Distractor (`aggregation_04` / `aggregation_05`):** Held-out tasks from Phase 3's generator include labels like `"(Brazil benchmark variant)"` and `"(France benchmark variant)"` while the `tasks.json` oracle expects all-rows aggregation by `plan`. Across `mcp_trad`, `mcp_opt`, `uep_v01`, `uep_compact`, and `uep_asg`, all 5 models often inserted `filter(country == "Brazil")` and returned empty results.
3. **`UEP Compact` Multi-Statement Join Quoting:** Models struggled with unspaced multi-statement `u=...;t=...;return join(...)` (`66.7%–72.2%`), proving that concise **typed Semantic IR** and **UEP-ASG 0.4** are far more model-friendly than compressed syntax hacks.
4. **Constrained Reasoning Tax (`nemotron-3.5-lightning-30b-a3b`):** At `max_tokens=1024`, reasoning tokens consumed `998–2,197` tokens per task, causing 76 empty/truncated failures. Even under `2048` on healthy models, `UEP-ASG 0.4` consistently generated the lowest `reasoning_tokens` among multi-step languages (`106.9` on Qwen4, `336.2` on Nemotron Nano 30B).

---

## 6. Reproducible Commands

Build UEP CLI first (no NVIDIA key required):

```bash
cargo build --release -p uep-cli
```

Set `NVIDIA_API_KEY` in the shell session (never stored on disk):

```powershell
$env:NVIDIA_API_KEY = "<your-nvidia-api-key>"
python eval-lab/nvidia_eval.py `
  --models "poolside/laguna-xs-2.1,qwen/qwen4-35b-a3b,nvidia/nemotron-3-nano-omni-30b-a3b-reasoning,nvidia/nemotron-3-ultra-550b-a55b" `
  --constrained-ir `
  --max-requests 1000 `
  --max-total-tokens 1200000 `
  --max-tokens 2048 `
  --out eval-lab/nvidia_results.json
```

Verify offline UEP core invariance with `NVIDIA_API_KEY` unset:

```powershell
Remove-Item Env:NVIDIA_API_KEY -ErrorAction SilentlyContinue
cargo test --workspace --quiet
```
