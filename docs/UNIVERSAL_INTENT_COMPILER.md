# UEP Universal Intent Compiler (`UNIVERSAL_INTENT_COMPILER.md`)

**Status:** Implemented & Verified (Phase 4B — `uep-core::intent_compiler`)  
**Zero Auxiliary LLM Requirement:** Compilation, capability resolution, syntax normalization, type checking, authority validation, and canonical AST lowering execute deterministically without secondary language models.

---

## 1. Root-Cause Diagnosis of Phase 3 Generation Failures

Inspection of the 20 raw Phase 3 outputs from `HuggingFaceTB/SmolLM2-135M-Instruct` and `Qwen/Qwen2.5-0.5B-Instruct` (`eval-lab/results.json`) separated seven distinct failure classes previously obscured by raw pass/fail counters:

| Failure Kind (`IntentFailureKind`) | Phase 3 Observation | Deterministic Handling in Phase 4B |
| :--- | :--- | :--- |
| **`TruncatedGeneration`** | Qwen `multi_provider_03/04` produced valid 4-line join ASTs but cut off 3 tokens early (`agg(cnt=count`) due to `max_new_tokens=64`. | Detected upfront via delimiter/string balance & trailing pipe checks (`detect_truncation`). |
| **`SyntaxError`** | Unconstrained models emitted `where(...)`, `persist(...)`, comma-separated filter clauses `filter(a == "x", b == "y")`, or fenced blocks. | Authority-invariant normalizer (`normalize_uep_syntax`) + 14-primitive parser. |
| **`CapabilitySelection`** | SmolLM2 queried `memdb.query(table="users")` or `events` instead of `ds.load(name="events_10k")`. | Universal `retrieve("events_10k")` grounds against authorized `SemanticCatalogHints` + `CapabilityRegistry`; returns `ClarificationRequired` if ambiguous. |
| **`MissingDependency`** | Unbound aliases (`join(u, t, ...)` when `u`/`t` missing) mislabeled as generic type errors. | Explicit graph-dependency check returning `MissingDependency`. |
| **`InvalidReference`** | Invalid `@ref` or unknown `reference(...)` IDs. | Rejected before planning (`UEP-E302` / `InvalidReference`). |
| **`SemanticError`** | Valid syntax querying wrong data (`SmolLM2` 60% syntax vs 20% task completion). | Postconditions (`verify(min_rows=N)`, `non_empty`) & typed intent schemas verify outcomes. |
| **`InvalidAuthorisation`** | Write or `store()` attempted under read-only principal. | Fail closed with `UEP-E301` (`PermissionDenied`). |

---

## 2. Compilation Pipeline (`UniversalIntentCompiler::compile`)

1. **Truncation Screening:** Rejects incomplete token generations before parsing so external harnesses distinguish token-limit cutoffs from syntax bugs.
2. **Deterministic Fence Stripping & Syntax Normalisation:**
   - Allowed strictly **authority-invariant** normalisations: stripping Markdown code fences, mapping `where(...)` → `filter(...)`, mapping comma filter predicates (`a == x, b == y`) → `&&` conjunctions, mapping `persist(...)` → `keep(ttl=...)`, `;` statement separation, and implicit `return` on standalone `read` pipelines.
   - **Prohibited Repairs:** The compiler **never** switches `Write`↔`Read`, guesses speculative write targets, strips predicates, or alters missing table names.
3. **14-Primitive Adaptive Semantic Grammar Lowering:** Parses universal semantic steps into `Program` AST nodes (`parse_program` / `ExprKind`).
4. **Type Checking, Authority Validation & Canonical Lowering:** Executes `TypeChecker::new(registry).check_program` + `Validator::new(registry).validate` + `render_program_canonical` before `UepRuntime::execute_intent` executes and checks `verify(...)` postconditions.

---

## 3. Grammar Export & CLI Verification

- Exports context-free EBNF via `UniversalIntentCompiler::adaptive_semantic_grammar_ebnf()` for external grammar-constrained decoding (`eval-lab` Phase 4F).
- Exposed via `uep-cli eval-intent [--readonly] "<intent_or_uep>"` and verified in [phase4b_intent_compiler_tests.rs](../crates/uep-core/tests/phase4b_intent_compiler_tests.rs).
