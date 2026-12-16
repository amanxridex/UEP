# UEP Adaptive Language Research & Evaluation (Phase 3)

**Document Status:** Phase 3 Research Deliverable  
**Protocol Constraint:** UEP Language semantics (`crates/uep-core`) remain strictly model-agnostic; tokenizer/model experiments and syntax comparisons live externally inside `eval-lab/`.

---

## 1. Representations Evaluated

Rather than changing UEP's core AST semantics prematurely, Phase 3 evaluated **four distinct representations** encoding the exact same semantic intent across **75 held-out tasks** (`eval-lab/tasks.json`):

1. **Canonical UEP Language v0.1 (`uep_v01`)**
   - Explicit `read` / `write` capability invocations, named arguments, `|` pipelines, `join(...)`, `par { ... }`, `if/else`, and `return`.
   - Designed for human clarity and zero ambiguity during parsing (`crates/uep-core/src/parser.rs`).
2. **Compact Shorthand UEP (`uep_compact`)**
   - Drops redundant spaces and optional `return` boilerplate in single-pipeline queries while mapping 1-to-1 to the exact UEP AST (`e.g. read ds.load(name="events_10k")|keep(ttl=120)`).
3. **UEP Semantic Core IR (`semantic_ir`)**
   - Compact intent-level structure consumed deterministically by `SemanticResolver` (`crates/uep-core/src/semantic.rs`) without embedding full provider capability IDs or upfront JSON tool schemas in the model prompt (`budget_cold_catalog = 0` when resolved deterministically against server-side capability intents).
4. **External Baselines (`mcp_call` & `codemode_js`)**
   - JSON-RPC `tools/call` with upfront JSON Schema catalog (MCP baseline).
   - `search()` + `execute()` terse interface with JavaScript `Promise.all` / array transforms (Code Mode baseline).

---

## 2. Measured BPE Tokenisation Efficiency (Real Open-Weight Tokenisers)

Measured across **75 held-out tasks** using actual HuggingFace `AutoTokenizer` weights on CPU (`Qwen/Qwen2.5-0.5B-Instruct` and `HuggingFaceTB/SmolLM2-135M-Instruct`), **zero approximate heuristics**:

### 2.1 Prompt Catalog Overhead (Cold Discovery, 8 Operations)

| Representation | Qwen2.5-0.5B BPE Tokens | SmolLM2-135M BPE Tokens |
| :--- | ---: | ---: |
| **MCP JSON Schema Catalog** | `429` | `446` |
| **UEP Typed Signatures (`uep_sigs`)** | `64` | `87` |
| **Code Mode Terse Interface (`codemode`)** | `40` | `51` |
| **UEP Semantic Core IR (Server-Resolved)** | **`0`** (intent resolved locally) | **`0`** |

### 2.2 Mean Generated Output & Total Cold Context Tokens (75 Held-Out Tasks)

| Format | Qwen Mean Out | Qwen Mean Total (Cold) | SmolLM2 Mean Out | SmolLM2 Mean Total (Cold) |
| :--- | ---: | ---: | ---: | ---: |
| **MCP (`tools/call`)** | `50.36` | `497.03` | `52.47` | `517.21` |
| **UEP v0.1 (`uep_v01`)** | `27.91` | `109.57` | `33.00` | `138.75` |
| **Code Mode (`JS`)** | `26.23` | `83.89` | `31.93` | `101.68` |
| **UEP Compact (`uep_compact`)** | **`24.77`** | `106.44` | `30.15` | `135.89` |
| **UEP Semantic IR (`semantic_ir`)** | `25.91` | **`43.57`** | **`29.36`** | **`48.11`** |

---

## 3. Grammar & Tokeniser Insights

1. **Compact Shorthand Saves Output Tokens Over JS & MCP:** Stripping optional whitespace and redundant single-line `return` boilerplate lowers output token consumption (`24.77` vs `26.23` Code Mode JS and `50.36` MCP on Qwen2.5), because BPE merges punctuation pairs like `)|`, `=="`, and `,` differently depending on tokenizer merge tables (`Qwen` vs `SmolLM2`).
2. **Signature Types Cost Slightly More Than Untyped Prose:** `UEP Sigs` uses explicit `read`/`write` effects and return types (`64` vs `40` tokens on Qwen), a deliberate security/type-safety trade-off relative to untyped JavaScript stubs.
3. **Model Pretraining Bias Causes Specific Unconstrained Syntax Errors:** Live unconstrained CPU inference (`eval-lab/results.json`) observed concrete pretrained failure patterns when models are not grammar-constrained:
   - Comma-separated filter clauses (`filter(country == "Brazil", plan == "pro")`) instead of `&&` (`UEP-E201 Expected ')', found Comma`).
   - SQL pipe hallucination (`| where(...)` instead of `| filter(...)`, and hallucinated `| persist(...)` instead of `| keep(ttl=...)`).
   - Reserved keyword collision on `write` in identifiers (`write fs.write(...)` parsed `write` token at segment position).
   - Output budget cutoff (`max_new_tokens=64`) truncating multi-line scripts (`agg(cnt=count` missing closing `())`).
4. **Architectural Decision (`ADR-021`):** UEP keeps core Language v0.1 unchanged inside `crates/uep-core` to preserve parser determinism, static readability, and wire compatibility, while supporting external grammar-constrained decoding (CFG/GBNF) and optional compact shorthand or `SemanticPlan` lowering (`uep-core::semantic`) outside the core wire semantics.
