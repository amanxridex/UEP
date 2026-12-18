# UEP Phase 9A — NVIDIA NIM Model Compatibility & Probe Report (`MODEL_COMPATIBILITY.md`)

**Frozen UEP Baseline:** `@ueprotocol/*@0.8.0-beta.1` (`cdaac56`, tag `phase8-npm-beta1`)  
**Endpoint Probed:** `https://integrate.api.nvidia.com/v1/models` & `/v1/chat/completions`  
**Raw Probe Artifact:** [`eval-lab/nvidia_model_probes.json`](file:///c:/Users/User/UEP/eval-lab/nvidia_model_probes.json)

---

## 1. Live `/v1/models` Catalogue (`33` Models Listed)

Probed with `max_tokens=2048`, `temperature=0.0`, plus `response_format={"type":"json_object"}` check:

| Model ID | Family / Tier | HTTP Status | Latency (ms) | Reasoning Tokens (1-line probe) | `json_object` | Stage A / B Eligibility |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `nvidia/nemotron-3.5-bolt-e4b` | Compact Nemotron (non-reasoning) | `200` | `412.6` | `0` | `200` | **Eligible (Stage A + B)** |
| `poolside/laguna-xs-2.1` | Small non-reasoning | `200` | `683.4` | `0` | `200` | **Eligible (Stage B)** |
| `qwen/qwen4-35b-a3b` | Medium Qwen MoE (reasoning) | `200` | `1,583.2` | `120` | `200` | **Eligible (Stage A + B)** |
| `nvidia/nemotron-3-nano-omni-30b-a3b-reasoning` | Medium Nemotron Nano (reasoning) | `200` | `1,353.8` | `66` | `200` | **Eligible (Stage B)** |
| `nvidia/nemotron-3.5-lightning-30b-a3b` | Medium Nemotron Lightning (reasoning-heavy) | `200` | `4,310.2` | `406` | `200` | **Available (heavy reasoning)** |
| `nvidia/nemotron-3-ultra-550b-a55b` | Large Flagship 550B (reasoning) | `200` | `5,420.7` | `34` | `200` | **Eligible (Stage A + B)** |
| `minimaxai/minimax-m3.1-flash` | MiniMax Flash (reasoning) | `200` | `6,488.2` | `67` | `200` | Available |
| `stepfun-ai/step-5-preview` | StepFun (slow, reasoning) | `200` | `23,001.0` | `54` | `200` | Excluded (>20s per simple probe) |
| `google/gemma-3-4b-it`, `google/gemma-3-12b-it` | Gemma 3 | `404` | `74.9–84.1` | — | — | Unavailable on account |
| `nvidia/nemotron-3.5-decision-8b` | Nemotron Decision | `404` | `39.5` | — | — | Unavailable on account |
| `moonshotai/kimi-k3.1-pro` | Kimi | `503` | `15,154.0` | — | — | Overloaded (`queue max_wait_ms`) |
| `z-ai/glm-5.3-flash` | GLM | `0` (timeout) | `35,078.9` | — | — | Timed out (>35s) |

*Note: General chat/instruct models for DeepSeek, Mistral, and Meta Llama were absent from this account's 33-model `/v1/models` catalogue.*

---

## 2. Reasoning-Budget Calibration (`2,048` vs `4,096` Tokens)

- In the initial pilot run (`max_tokens=2048`), `qwen/qwen4-35b-a3b` hit `finish_reason="length"` (`reasoning_exhausted=True`, `2,111` reasoning tokens) on a multi-step join.
- Raising the uniform per-request ceiling to `max_tokens=4096` across **all** strategies in Stage A eliminated reasoning exhaustion on `uep_adaptive` and `codemode_node` (`0` exhaustions), while `mcp_opt` still experienced `2` reasoning-budget exhaustions (`4,264` and `5,167` reasoning tokens across retries) on `qwen/qwen4-35b-a3b`.
- `nvidia/nemotron-3-ultra-550b-a55b` experienced `3` HTTP `60s` read timeouts (`network_error`) exclusively on `mcp_trad` (`1`) and `mcp_opt` (`2`); both overall and infrastructure-adjusted rates are reported.

---

## 3. Stage B Calibration & Observed Infrastructure Error Rates (`2,500` Series)

- **Calibration (`20` dev requests, `max_tokens=4096`):** `poolside/laguna-xs-2.1` (`10/10` OK, `0` reasoning tokens) and `nvidia/nemotron-3-nano-omni-30b-a3b-reasoning` (`10/10` OK, `0` reasoning exhaustions; `90.7%` fewer reasoning tokens on `p9a_dev_03_join` under `uep_adaptive`: `289` vs `3,115` on `direct_native`).
- **Stage B Upstream Infrastructure Errors (`timeout=90s`):**
  - `nvidia/nemotron-3.5-bolt-e4b`, `poolside/laguna-xs-2.1`, `nvidia/nemotron-3-nano-omni-30b-a3b-reasoning`: **`0 / 500` (`0.0%`)** infra errors.
  - `nvidia/nemotron-3-ultra-550b-a55b`: **`72 / 500` (`14.4%`)** infra errors (`14–15` per strategy).
  - `qwen/qwen4-35b-a3b`: **`135 / 500` (`27.0%`)** infra errors (`27` per strategy, evenly distributed across all 5 strategies by balanced interleaving).
