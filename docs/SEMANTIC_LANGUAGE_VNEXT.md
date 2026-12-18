# UEP Semantic Language vNext (`SEMANTIC_LANGUAGE_VNEXT.md`)

**Status:** Implemented in [cognitive.rs](file:///c:/Users/User/UEP/crates/uep-core/src/cognitive.rs); evaluated across `104` untouched Phase 5 tasks in [phase5_results.json](file:///c:/Users/User/UEP/eval-lab/phase5_results.json) (`104/104` `uep-cli eval-intent` ground truth verified).

---

## 1. Separated Language Layers

UEP strictly separates five representation layers:
1. **Natural-Language User Intent:** Arbitrary unconstrained user request.
2. **Model-Facing Representation (`UEP Semantic Language vNext` / `Semantic IR` / `UEP-ASG 0.4`):** Typed, low-entropy operations eliminating verbose boilerplate and implicit bugs.
3. **Canonical UEP Execution Plan (`UEP Language v0.1` AST):** Audited executable AST checked by `Validator`, `TypeChecker`, and `PermissionEngine`.
4. **Machine-to-Machine Wire Encoding:** Adaptive `UBF v2` / `UCTF` framed messages over RFC 8446 Hybrid PQ mTLS (`X25519MLKEM768`).
5. **Internal Execution Representation:** Parallel dependency wave DAG + `ContextExpr` + capability invocations.

---

## 2. Semantic Language vNext Primitives (`VNextIntent`)

Designed directly from Phase 4 NIM failure diagnostics:
- **`query` (`Query`):** `{"op":"query","target":"users","where":{"country":"India"},"select":["id","spend"],"limit":3}` — automatically infers `memdb.query` vs `ds.load` and inserts `limit(50)` when unprojected high-row datasets (`events_10k`) would exceed context budgets.
- **`ref_agg` (`RefAggregate`):** `{"op":"ref_agg","target":"events_10k","ttl":90,"by":["region"],"agg":["cnt","sum:revenue"]}` — fixes Phase 4 `Semantic IR`'s inability to compose persistent `@ref` retention with grouped aggregation in one declaration, compiling cleanly to `r = read ds.load(...) | keep(ttl=90)\nreturn r | group(...) | agg(...)`.
- **`join_agg` (`JoinAggregate`):** Automatically infers unique foreign-key join predicates (`l.invoice_id == r.id`) from `CognitiveSchemaGraph` when `on` is omitted, lowering reasoning load while preserving deterministic join semantics.
- **`if` (`Conditional`):** Deterministic conditional branch lowering cleanly to bounded filtered selection.
- **`pattern` (`InvokePattern`):** Routes parameterised recurring workflows through `PatternIntelligenceStore`.

---

## 3. Tokenizer Comparison Over 104 Fresh Held-Out Tasks

Measured via exact local HuggingFace tokenizers (`local_files_only=True`):

| Representation | Qwen2.5 Payload / Est. Total Tokens | SmolLM2 Payload / Est. Total Tokens |
|---|---:|---:|
| `mcp_trad` | `25.03` / `989.0` | `26.61` / `990.6` |
| `mcp_opt` | `32.64` / `330.6` | `34.57` / `332.6` |
| `codemode` | `30.93` / `255.9` | `38.03` / `263.0` |
| `uep_v01` | `31.66` / `396.7` | `37.93` / `402.9` |
| `semantic_ir` | `27.68` / `387.7` | `31.57` / `391.6` |
| `uep_asg` | `25.70` / `403.7` | `29.91` / `407.9` |
| **`uep_vnext`** | `32.16` / **`277.2`** | `33.26` / **`278.3`** |
| **`uep_pattern_warm`** | `25.64` / **`67.6`** | `28.57` / **`70.6`** |
