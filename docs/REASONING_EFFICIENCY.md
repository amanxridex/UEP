# UEP Reasoning-Aware Evaluation & Recovery (`REASONING_EFFICIENCY.md`)

**Evidence Base:** 720 preserved NVIDIA NIM runs ([nvidia_results.json](file:///c:/Users/User/UEP/eval-lab/nvidia_results.json)) analyzed in [phase5_results.json](file:///c:/Users/User/UEP/eval-lab/phase5_results.json); deterministic recovery implemented in [recovery.rs](file:///c:/Users/User/UEP/crates/uep-core/src/recovery.rs).

---

## 1. Reasoning-Token Tax by Protocol & Workload Category

Across all 720 NIM calls (`373,461` reasoning tokens out of `729,140` total tokens, `51.2%`):

### By Protocol (`n=90` per row across 5 models)
| Protocol | Mean Reasoning Tokens | Median | p95 | Primary Driver |
|---|---:|---:|---:|---|
| **`uep_asg`** | **`376.2`** | `161.5` | `1604` | Single-pass 14-primitive syntax lowers planning chains |
| **`semantic_ir::constrained`** | `457.0` | **`153.5`** | `2048` | `json_object` decoding trims schema trial-and-error |
| `semantic_ir` | `462.6` | `162.5` | `2048` | Fixed typed JSON schemas |
| `codemode` | `467.2` | `360.5` | **`1024`** | JS planning overhead on small/medium models |
| `mcp_trad` | `494.6` | `157.0` | `3072` | Verbose schemas but simple 1-tool JSON steps |
| `uep_v01` | `526.7` | `186.0` | `2048` | Strict parser errors induce retry reasoning |
| `uep_compact` | `645.0` | `281.5` | `2048` | Unspaced quoting & semicolon syntax deliberation |
| `mcp_opt` | `720.2` | `253.0` | `3072` | Argument guessing (`where`/`group_by`/`keep_ref`) |

### By Task Category
- Lowest reasoning cost: `simple_query` (`245.9` mean), `large_dataset` (`291.8` mean), `math_and_compare` (`333.1` mean).
- Highest reasoning cost: **`phase4_locality_agg` (`1,095.1` mean)** and **`multi_provider` (`1,012.5` mean)**—proving that cross-source join planning and reference-plus-aggregate composition dominate model thinking budgets (`4.4x` higher than simple reads), directly motivating Phase 5 `CognitiveSchemaGraph` FK inference and `ref_agg`.

---

## 2. Cap Exhaustion & Deterministic Safe Recovery (`DeterministicRepairEngine`)

- `nvidia/nemotron-3.5-lightning-30b-a3b` at `max_tokens=1024` suffered `76/86` (`88.4%`) empty/truncated failures due to reasoning exhausting output limits; `thinkingmachines/inkling-2-mini` exhausted `2,047/2,048` reasoning tokens (`content=""`) in pre-run probing.
- [recovery.rs](file:///c:/Users/User/UEP/crates/uep-core/src/recovery.rs) adds `DeterministicRepairEngine::diagnose_and_repair` classifying failures into 12 exact `FailureCategory` types:
  - Safely repairs **only** deterministic read-only omitted-`return` (`read ...` -> `return read ...`), which accounts for nearly all `poolside/laguna-xs-2.1` `uep_v01` failures (`16.7%` -> comparable to `83.3%` in `eval-intent`).
  - **Refuses** to auto-repair `TruncatedOutput`, `InvalidAuthorisation` (`UEP-E301`/`E501`/`E401`), or uncertain non-idempotent writes.
  - Emits <=25-token Levenshtein schema hints (`@hint target 'event_10k' unknown; did you mean 'events_10k'?`).
