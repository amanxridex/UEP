# Authority-Preserving Execution Optimisation (`AUTHORITY_PRESERVING_EXECUTION.md`)

**Authority-Preserving Execution Optimisation** ensures no compiler pass, query rewrite, predicate pushdown, or CSE transformation can smuggle unauthorized data, widen effects, reorder writes, or escape approved budgets.

---

## 1. Verified Transformation Rules (`AuthorityProofVerifier`)

Given original parsed AST $P$ and optimised AST $P'$, `AuthorityProofVerifier::verify_transformation(P, P', auth, registry)` proves five structural invariants before emitting a `SHA-384` `TransformationProofCertificate`:

1. **Capability & Effect Monotonicity:** $\mathrm{Caps}(P') \subseteq \mathrm{Caps}(P)$, preserving exact `Effect` (`Read` vs `Write`) on every node, AND each capability/scope validates against optional signed `ExecutionAuthority`.
2. **Write Sequence Equivalence:** Ordered sequence of `Effect::Write` operations in $P'$ is identical to $P$ (pure `Read` CSE elimination never drops, reorders, or merges writes).
3. **Explicit Drop Preservation:** `drop <ref>` statements are invariant across optimization.
4. **Reference Non-Expansion:** $\mathrm{Refs}(P') \subseteq \mathrm{Refs}(P)$ prevents optimization passes from injecting foreign `@ref(...)` handles.
5. **Budget Non-Relaxation:** $B(P') \le B(P)$ component-wise across `tokens`, `ops`, `ms`, `bytes`, `rows`.

Any violating rewrite fails closed with `PermissionDenied`, `BudgetExceeded`, or `ValidationError` prior to execution.
