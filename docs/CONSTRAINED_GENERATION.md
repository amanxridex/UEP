# UEP Grammar-Constrained Native Generation (`CONSTRAINED_GENERATION.md`)

**Implementation:** [`crates/uep-host/src/grammar.rs`](file:///c:/Users/User/UEP/crates/uep-host/src/grammar.rs) (`IncrementalJsonGrammar`, `GrammarContractSchema`) & [`crates/uep-host/inference_local.py`](file:///c:/Users/User/UEP/crates/uep-host/inference_local.py) (`IncrementalJsonAutomaton`, `build_incremental_json_logits_processor`)

---

## 1. Beyond First-Token Brace Forcing

Phase 7E evaluations used only a `StartBrace` logit processor forcing `{` on token position `0`. That failed to stop field drift, hallucinated keys, unclosed strings, or disallowed capability names inside multi-key JSON payloads (`0%` accuracy across all multi-field JSON formats on `SmolLM2-135M`).

Phase 8C introduces a deterministic **incremental pushdown automaton** kept strictly outside `uep-core` (`uep-host` inference adapter layer):

1. **Structural Parser State (`Container::Obj` / `Container::Arr`):** Validates RFC 8259 JSON delimiters (`KeyOrEnd`, `Colon`, `Value`, `CommaOrEnd`), string escapes, and numeric/boolean/null prefixes byte-by-byte at every decoding step.
2. **Contract Allowlists (`GrammarContractSchema`):**
   - `allowed_top_keys`: Prunes partial string tokens inside top-level keys that cannot extend to any permitted schema key (`op`, `table`, `where`, `select`, `limit`, etc.).
   - `allowed_ops`: Prunes partial string tokens inside `"op"`/`"intent"` values that cannot extend to an authorized capability ID derived from `OperationContract`s.
   - `required_top_keys`: Blocks premature object closure `}` or `EOS` until required keys (such as `"op"`) are present.
3. **Top-K Automaton Masking (`build_incremental_json_logits_processor`):** Scores candidate continuations incrementally per token (`topk(96)` + JSON structural fallback tokens) so invalid syntax transitions receive `-inf` probability without scanning 150k+ vocab entries sequentially on CPU.

---

## 2. Syntactic Validity vs. Semantic Authorization

Constrained decoding is strictly an **ergonomic syntax assist**, never an authorization boundary:
- Syntactic compliance under `IncrementalJsonGrammar` does **not** grant capability permissions, expand `BudgetSpec`, override `DenyWritesGate`, or satisfy column-level foreign-key semantics.
- Every decoded string still passes through `AdaptiveInterface::compile()` -> `parse_program()` -> `UniversalIntentCompiler` -> `PermissionEngine` -> provider-side `ExecutionAuthority`.

Verified cleanly by `cargo test -p uep-host --test phase8c_grammar_and_memory_tests` (`test_phase8c_incremental_json_grammar_masks_invalid_syntax_and_disallowed_ops`) and `@py_grammar_automaton PASS`.
