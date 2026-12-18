# UEP Execution Optimiser (`OPTIMISER.md`)

## 1. Architecture

UEP's Phase 2 execution pipeline adds an AST/Plan optimiser (`crates/uep-core/src/optimiser.rs`) and upgrades the runtime scheduler (`crates/uep-core/src/runtime.rs`) from strict wave barriers to a dependency-aware bounded worker pool.

```text
Validated AST
  ├─► Filter Fusion (`| filter(a) | filter(b)` -> `| filter(a && b)`)
  ├─► Limit Fusion (`| limit(a) | limit(b)` -> `| limit(min(a, b))`)
  ├─► Predicate Pushdown (`memdb.query` equality `Bool|Int|Str` -> `where={...}`)
  ├─► Early Limit Pushdown (`memdb.query(...) | limit(n)` -> `limit=n`)
  └─► Read CSE (identical pure `read` calls reuse prior binding; invalidated on `write`)
        │
        ▼
ExecutionGraph (DAG with Data + `after` + WAW/WAR + Barrier Edges)
        │
        ▼
Ready-Queue Bounded Worker Pool (max 8 threads)
  - Launches any node immediately once `remaining_deps == 0`
  - Fast sequential bypass when `max_parallelism <= 1`
```

---

## 2. Correctness Guardrails

1. **Strict Semantic Equivalence in Pushdown:** `Optimiser` only pushes `Bool`, `Int`, and `Text` equality conjuncts into `memdb.query`'s `where` map—skipping `Float` and `Null` where provider `PartialEq` vs relational `values_equal` (`Int(1) == Float(1.0)`) could diverge.
2. **Write & Rebinding Invalidation:** Any `write ns.*` statement clears CSE entries for namespace `ns`. Rebinding variable `x` invalidates CSE entries pointing to `x` *before* evaluating the new RHS.
3. **Side-Effect Ordering:** `Planner` preserves WAW/WAR edges on variable rebinding, `after` dependencies, `drop` consumer barriers, and `if`/`try` control barriers.
4. **No Wave-Barrier Stalls:** Verified in `test_optimiser_fusion_pushdown_cse_and_ready_queue_scheduling`: a fast branch child (`fast_child after fast`) begins immediately at ~5 ms instead of blocking behind an 80 ms sibling branch.
