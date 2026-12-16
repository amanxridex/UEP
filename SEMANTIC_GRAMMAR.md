# UEP Adaptive Semantic Grammar Specification (`SEMANTIC_GRAMMAR.md`)

**Grammar Version:** `UEP-ASG 0.4`  
**Implementation:** `crates/uep-core/src/intent_compiler.rs`

---

## 1. Universal 14 Semantic Primitives (`SemanticPrimitive`)

UEP evaluates whether 14 domain-neutral primitives cleanly express complex cross-provider workflows without requiring models to memorize provider-specific tool hierarchies (`memdb.query`, `ds.load`, `pg.query`, `obj.get`, `drive.search`):

| Primitive | Effect | Lowered UEP Semantics |
| :--- | :--- | :--- |
| **`retrieve(target)`** | `Read` | Deterministically binds collection/dataset/object target via `SemanticCatalogHints` & `CapabilityRegistry` (`ClarificationRequired` if ambiguous). |
| **`search(query)`** | `Read` | Matches authorized read search capabilities (`*search*`/`*find*`/`*list*`); refuses guessing if multiple exist without scope narrowing. |
| **`filter(cond)`** | `Pure` | Relational row filter (`&&`/`||` + safe comma-AND normalization). |
| **`project(c1, ...)`** | `Pure` | Column projection (`PipeOp::Select`), pruning unused fields before wire transmission. |
| **`transform(...)`** | `Pure` | Deterministic sorting (`sort=col desc`), slicing (`limit=N`, `offset=M`). |
| **`compare(a, b, [by=c])`** | `Pure` | Structured diff across two collections or `@ref` datasets. |
| **`join(a, b, on=...)`** | `Pure` | Inner or left equi-join across independent provider sources. |
| **`aggregate([by=[...]], ...)`** | `Pure` | Grouping (`PipeOp::Group`) + `count`/`sum`/`avg`/`min`/`max` (`PipeOp::Agg` / `Count`). |
| **`store(target, payload)`** | `Write` | Gated write request; fails closed for read-only callers (`UEP-E301`) and requires explicit capability binding (`ClarificationRequired`). |
| **`reference([id=... \| ttl=...])`** | `Read`/`Pure` | Resolves stored `@ref` (`ref_...`) or pins result as TTL-bounded persistent handle (`PipeOp::Keep`). |
| **`execute(cap_id, ...)`** | Explicit `Read`/`Write` | Explicit capability invocation validated strictly against caller `Principal` scopes and registry effect. |
| **`verify(...)`** | `Pure` Assertion | Attaches deterministic postconditions (`non_empty`, `min_rows=N`, `max_rows=N`) verified after execution via `SemanticResolver::verify_postconditions`. |
| **`observe(target)`** | `Read` | Explicitly read-only non-mutating inspection alias mapped strictly to authorized read capabilities. |
| **`return([limit=N, as_ref, ttl=N])`** | Terminal | Emits canonical `ReturnStmt` with optional bound limit / reference handle export. |

---

## 2. Mathematical Properties Assessed

1. **Composability & Closure:** Every `Pure` pipe stage (`filter`, `project`, `transform`, `aggregate`, `verify`) maps `Table -> Table` (or `Table -> Aggregate/Scalar`), closing multi-stage pipelines under associative chaining.
2. **Type Safety:** Grounded `Program` ASTs undergo full static inference (`TypeChecker`) prior to scheduling; incompatible column joins or non-numeric sums fail before touching providers.
3. **Authority Preservation:** Lowering maps strictly to canonical ASTs validated against caller `Principal` scopes (`Validator`) and compatible with `AuthorityProofVerifier` AST monotonicity checks.
4. **Determinism & Non-Expansion Guard:** Grounding rejects non-unique capability matches (`ClarificationRequired`) rather than inventing bindings or expanding permissions.
5. **Measured Token Trade-Offs (Phase 4F Target):** Actual HuggingFace tokeniser and live CPU model evaluations comparing `UEP-ASG 0.4` + grammar constraints against UEP v0.1, MCP, and Code Mode are deferred cleanly to Phase 4F ([AI_EVALUATION.md](AI_EVALUATION.md)) rather than estimated.
