# UEP Cognitive Efficiency (`COGNITIVE_EFFICIENCY.md`)

**Status:** Implemented in [cognitive.rs](file:///c:/Users/User/UEP/crates/uep-core/src/cognitive.rs) and verified in [phase5_cognitive_context_tests.rs](file:///c:/Users/User/UEP/crates/uep-core/tests/phase5_cognitive_context_tests.rs) (`3/3` tests passed).

---

## 1. Objective & First-Principles Motivation

In UEP's Phase 4 NIM evaluation (`720` model-protocol-task evaluations), total tokens reached **`729,140`**, of which **`373,461` (`51.2%`)** were internal model `reasoning_tokens`. Reasoning-heavy models spent `998`–`2,197` tokens per task on multi-turn tool orchestration and frequently exhausted `max_tokens` ceilings before emitting final syntax.

**UEP Cognitive Efficiency** reduces the cognitive decision surface imposed on AI models by deterministically resolving predictable implementation mechanics inside the UEP runtime **without invoking an auxiliary LLM** and **without mutating security boundaries**:

1. **Schema-Driven Capability Inference (`CognitiveSchemaGraph`):** Maps target collections/datasets (`users`, `customers`, `invoices_2026`, `events_10k`) deterministically to authorized capabilities (`memdb.query`, `ds.load`) and parameter keys (`table` vs `name`).
2. **Unique Foreign-Key Join Inference (`infer_join_keys`):** Infers unambiguous join predicates (`customers.invoice_id == invoices_2026.id`) when omitted; fails closed when zero or >1 foreign keys exist.
3. **Compositional Reference + Pushdown Aggregation (`ref_agg`):** Allows models to retain persistent off-context handles (`@ref` with `keep(ttl=...)`) and compute grouped aggregates in one declaration—remediating the single failure (`p4_events_10k_ref_agg`) seen across Qwen4, Nemotron Nano 30B, and Nemotron Ultra 550B on Phase 4's `Semantic IR`.
4. **Constraint Propagation (`default_context_row_cap`, `offload_row_threshold`):** Automatically bounds unprojected scans on high-cardinality datasets (`events_10k` >= `1,000` rows -> `limit(50)`) while recording the normalization explicitly (`normalizations`).
5. **Domain Distractor Clarification (`check_empty_distractor_filter`):** Distinguishes empty domain matches caused by prompt variant labels (e.g., `(Brazil benchmark variant)`) by issuing compact `@clarify` responses listing valid domain values.

---

## 2. Measured Indirect Impact on Reasoning & Token Burden

From our preserved `720`-run NVIDIA NIM dataset (`eval-lab/nvidia_results.json`, analyzed in [phase5_results.json](file:///c:/Users/User/UEP/eval-lab/phase5_results.json)):

| Metric (Across Evaluated NIM Models) | `mcp_opt` | `mcp_trad` | `codemode` | `semantic_ir::constrained` | `uep_asg` |
|---|---:|---:|---:|---:|---:|
| **Mean `reasoning_tokens` (All 720 runs)** | `720.2` | `494.6` | `467.2` | `457.0` | **`376.2`** |
| **Median `reasoning_tokens`** | `253.0` | **`157.0`** | `360.5` | **`153.5`** | `161.5` |
| **p95 `reasoning_tokens`** | `3072` | `3072` | **`1024`** | `2048` | `1604` |

And over the **104 fresh Phase 5 held-out tasks** measured with exact local HuggingFace tokenizers (`local_files_only=True`):
- `uep_vnext` (`CognitiveCompiler`) reduced estimated total prompt+output overhead to **`277.2` tokens** (`Qwen/Qwen2.5-0.5B-Instruct`) / **`278.3` tokens** (`SmolLM2-135M`), vs **`989.0` / `990.6`** for `mcp_trad` (`-71.9%`).
- `uep_pattern_warm` reduced total overhead further to **`67.6` / `70.6` tokens** (`-93.2%` vs `mcp_trad`).
