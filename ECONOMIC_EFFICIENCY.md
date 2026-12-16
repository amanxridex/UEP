# UEP Economic Efficiency Model (`ECONOMIC_EFFICIENCY.md`)

**Source Data:** All 720 preserved Phase 4 NVIDIA NIM evaluations ([nvidia_results.json](file:///c:/Users/User/UEP/eval-lab/nvidia_results.json)) processed via [run_phase5_eval.py](file:///c:/Users/User/UEP/eval-lab/run_phase5_eval.py) into [phase5_results.json](file:///c:/Users/User/UEP/eval-lab/phase5_results.json).

---

## 1. Cost-Per-Successful-Task Methodology

Protocol efficiency must measure total cost across **all attempts** (system prompts, tool discovery overhead, reasoning tokens, retries, and failed calls) divided by **verified exact task completions** (`Successes`), NOT single-request input length:

$$\text{USD per 1k Successes} = \frac{1000 \times \sum_{i=1}^{N} (P_i \cdot c_{\text{in}} + C_i \cdot c_{\text{out}})}{\sum_{i=1}^{N} \mathbb{I}[\text{exact\_ok}_i]} \times 10^{-6}$$

where $C_i$ includes `reasoning_tokens` (billed as completion tokens). Representative tier prices applied identically across all protocols within each model:
- Small non-reasoning (`poolside/laguna-xs-2.1`): `\$0.10 / 1M` input, `\$0.25 / 1M` output.
- Medium MoE 30B/35B (`qwen4-35b-a3b`, `nemotron-3-nano-omni-30b`, `nemotron-3.5-lightning-30b`): `\$0.30 / 1M` input, `\$0.90 / 1M` output.
- Flagship 550B (`nemotron-3-ultra-550b`): `\$1.50 / 1M` input, `\$4.50 / 1M` output.

*(Hardware latency and proprietary NIM API billing discounts/cached-prefix pricing are external to UEP and must not be attributed solely to the protocol.)*

---

## 2. Measured USD per 1,000 Successful Tasks (with 95% Bootstrap CIs)

### Small Model (`poolside/laguna-xs-2.1`)
- **`semantic_ir`**: **\$0.0508 / 1k** | Exact: **88.9%** (`95% CI: [72.2%, 100.0%]`)
- `codemode`: \$0.0476 / 1k | Exact: 83.3% (`[66.7%, 100.0%]`)
- `mcp_opt`: \$0.0480 / 1k | Exact: 83.3% (`[61.1%, 100.0%]`)
- `mcp_trad`: **\$0.1432 / 1k** | Exact: 77.8% (`[55.6%, 94.4%]`) — **`2.82x` costlier** than `semantic_ir`.
- `uep_v01` (raw strict without repair): **\$0.2686 / 1k** | Exact: **16.7%** — **UEP disadvantage when syntax lacks compiler normalization**.

### Medium Models (`qwen/qwen4-35b-a3b` & `nemotron-3-nano-omni-30b-a3b-reasoning`)
| Protocol | `qwen4-35b` Exact `[95% CI]` | `qwen4` \$/1k Succ | `nano-30b` Exact `[95% CI]` | `nano-30b` \$/1k Succ |
|---|---:|---:|---:|---:|
| **`uep_asg`** | 88.9% `[72.2, 100.0]` | **\$0.2765** | 83.3% `[66.7, 100.0]` | **\$0.5410** |
| **`semantic_ir`** | **94.4%** `[83.3, 100.0]` | \$0.4080 | **94.4%** `[83.3, 100.0]` | \$0.6499 |
| **`semantic_ir::constrained`** | **94.4%** `[83.3, 100.0]` | \$0.4297 | **94.4%** `[83.3, 100.0]` | \$0.5755 |
| `mcp_opt` | 88.9% `[72.2, 100.0]` | \$0.4773 | 83.3% `[61.1, 100.0]` | \$0.9562 |
| `codemode` | 83.3% `[66.7, 100.0]` | \$0.5731 | 66.7% `[44.4, 88.9]` | \$1.0940 |
| `mcp_trad` | 83.3% `[66.7, 100.0]` | \$0.7441 | 77.8% `[55.6, 94.4]` | \$0.9756 |

### Large Flagship (`nvidia/nemotron-3-ultra-550b-a55b`)
| Protocol | Exact `[95% CI]` | \$ / 1k Successes | Mean Reasoning Tokens |
|---|---:|---:|---:|
| **`semantic_ir::constrained`** | 94.4% `[83.3, 100.0]` | **\$1.5490** | **185.6** |
| `semantic_ir` | 94.4% `[83.3, 100.0]` | \$1.9300 | 244.9 |
| `uep_v01` | 83.3% `[66.7, 100.0]` | \$2.0200 | 211.1 |
| `uep_asg` | 88.9% `[72.2, 100.0]` | \$2.0871 | 258.1 |
| **`codemode`** | **100.0%** `[100.0, 100.0]` | \$2.4586 | 352.4 |
| `mcp_opt` | 88.9% `[72.2, 100.0]` | \$2.5426 | 359.5 |
| `mcp_trad` | 77.8% `[55.6, 94.4]` | \$3.5470 | 247.6 |
| `uep_compact` | 72.2% `[50.0, 88.9]` | \$4.1579 | 516.4 |

---

## 3. When UEP Does and Does Not Save Money
1. **Cross-Tier Savings (`69.8x` & `6.0x`):** Replacing Flagship 550B + Traditional MCP (`77.8%`, `\$3.547/1k`) with Small Laguna + `UEP Semantic IR` (`88.9%`, `\$0.0508/1k`) cuts cost by **`69.8x`** with `+11.1 pp` higher accuracy. Replacing Flagship 550B + Code Mode (`100.0%`, `\$2.4586/1k`) with Medium Qwen4 + `UEP Semantic IR` (`94.4%`, `\$0.4080/1k`) saves **`6.0x`** cost within overlapping 95% confidence bounds.
2. **Where UEP Loses Economically:**
   - **Small Models + Raw `uep_v01`:** Low accuracy (`16.7%`) drives \$0.2686/1k (`5.6x` costlier than Code Mode \$0.0476/1k). Requires `Semantic IR`, `UEP-ASG`, or `vNext` compilation.
   - **Compressed Shorthand (`uep_compact`):** Saves input prompt tokens but triggers heavy reasoning overhead (`516`–`1014` tokens) and syntax retries (`\$4.1579/1k` on 550B, worst overall).
   - **100% Accuracy Flagship Target:** If a caller requires 100% single-tier completion on novel multi-step imperative tasks with flagship 550B models and allows 2-turn JS sandboxing, `Code Mode` achieved `18/18` (`100.0%`) where `Semantic IR` stopped at `17/18` (`94.4%`) prior to Phase 5 `vNext`'s `ref_agg`.
