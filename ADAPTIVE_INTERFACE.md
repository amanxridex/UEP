# UEP Adaptive Interface (`ADAPTIVE_INTERFACE.md`)

**Crate & Module:** [`crates/uep-core/src/adaptive.rs`](file:///c:/Users/User/UEP/crates/uep-core/src/adaptive.rs) (`uep_core::adaptive`)  
**CLI Verification:** `uep-cli eval-adaptive [--readonly] "<json_or_script>"` ([`crates/uep-cli/src/main.rs`](file:///c:/Users/User/UEP/crates/uep-cli/src/main.rs))

---

## 1. Design Objective

Phase 7E showed that exposing heavyweight execution pipelines for single-step lookups hurts small-model accuracy and inflates tokens compared to flat operation DTOs, whereas multi-step cross-provider workflows still require typed dependency graphs and persistent references.

`uep_core::adaptive::AdaptiveInterface` resolves this without fragmenting the protocol: models interact through **four progressive modes** that all lower into **one canonical UEP AST** enforced by `parse_program`, `UniversalIntentCompiler`, `PermissionEngine`, `BudgetSpec`, and Quantum Guard `ExecutionAuthority`.

---

## 2. Four Execution Modes

| Mode | Trigger / Input Shape | Canonical UEP Compilation Target | Security Enforcement |
| --- | --- | --- | --- |
| **`Direct`** | `{"op":"memdb.query","table":"users","where":{...},"select":[...],"limit":N}` | `return read/write cap(args) \| filter(...) \| select(...) \| limit(...)` | `PermissionEngine::check_capability`, required-arg & type checks (`UEP-E202`/`E301`) |
| **`Semantic`** | `{"op":"ref_agg", ...}` / `{"intent": ...}` / `UEP-ASG 0.4` | `r = read ... \| keep(ttl=...) ; return r \| group(...) \| agg(...)` | Fails closed on ambiguity or write under read-only principal |
| **`Pattern`** | `{"op":"pattern","id":"...","params":{...}}` | `PatternIntelligenceStore::instantiate_authorised(...)` | Zero ambient privilege; revalidates scopes, `cap_digest`, `policy_version`, injection sanitization |
| **`Graph`** | `{"op":"join_agg","target":"customers",...}` or `{"mode":"graph",...}` | Multi-provider `l = read ...; r = read ...; j = join(...); return j \| ...` | Fails closed on `0` or `>1` ambiguous FK edges; enforces every leg's scope |

---

## 3. Deterministic Representation Selection (`RepresentationSelector`)

Without invoking any secondary language model, `RepresentationSelector::select(SelectionSignals)` selects cleanly:

1. `relevant_cap_count == 0` → `ClarificationRequired` (fails closed).
2. `needs_cross_provider_join`: `ClarificationRequired` if `join_schema_ambiguous`, otherwise **`AdaptiveMode::Graph`**.
3. `provider_count > 1` → **`AdaptiveMode::Graph`** (parallel leg scheduling).
4. `has_matching_pattern && prior_pattern_clean && previous_failures == 0` → **`AdaptiveMode::Pattern`**.
5. `needs_ref_offload || has_conditional_or_write` → **`AdaptiveMode::Semantic`**.
6. `relevant_cap_count <= 8 && context_token_budget >= 64` → **`AdaptiveMode::Direct`** (minimal flat DTO compactness).
7. Fallback → **`AdaptiveMode::Semantic`**.

---

## 4. Schema-Aware Cross-Provider Reliability Fix (`infer_unique_partner`)

Phase 8A identified that `Qwen/Qwen2.5-0.5B-Instruct` naturally omitted `"right"` in `join_agg` calls, emitting `{"op":"join_agg","target":"customers","by":["region"],"agg":["cnt"]}`.

`CognitiveSchemaGraph::infer_unique_partner(source)` in [`crates/uep-core/src/cognitive.rs`](file:///c:/Users/User/UEP/crates/uep-core/src/cognitive.rs) inspects registered `ForeignKeyEdge` entries:
- If **exactly 1** FK partner connects to `source`, it deterministically resolves `(right, left_col, right_col)`.
- If `0` or `> 1` candidate partners exist (`test_phase8b_four_adaptive_modes_security_and_fk_partner_inference`), compilation **fails closed** with `ErrorCode::ValidationError` (`UEP-E203`) rather than guessing or widening access.
