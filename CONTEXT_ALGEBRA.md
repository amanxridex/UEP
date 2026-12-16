# UEP Context Algebra (`CONTEXT_ALGEBRA.md`)

**Status:** Implemented in [context_algebra.rs](file:///c:/Users/User/UEP/crates/uep-core/src/context_algebra.rs) and verified in [phase5_cognitive_context_tests.rs](file:///c:/Users/User/UEP/crates/uep-core/tests/phase5_cognitive_context_tests.rs) and [phase5e_adversarial_security_tests.rs](file:///c:/Users/User/UEP/crates/uep-core/tests/phase5e_adversarial_security_tests.rs).

---

## 1. Formal Algebraic Structure

UEP Context Algebra defines expressions $E \in \mathcal{C}$ over source relations, symbolic persistent references, relational filters, projections, joins, set intersection, and set difference paired with a **security & freshness lattice** $L(E) = (\text{tenant}, S_{\text{req}}, F_{\text{sec}}, \text{ttl}, \text{epoch})$:

1. **Ground Source ($S$):** Named table/collection with explicit `owner`, `tenant`, `required_scopes`, `secret_fields`, `ttl_secs`, and `snapshot_epoch`.
2. **Selection ($\sigma_P(E)$):** Conjunctive equality filter (`predicates: Vec<(String, Value)>`).
3. **Projection ($\pi_A(E)$):** Column narrowing (`columns: Vec<String>`).
4. **Reference Binding ($\rho_r(E)$):** Binds off-context symbolic handle `ref_id`, checking `revoked_refs` before materialisation.
5. **Composition Join ($E_1 \bowtie_{k_1 = k_2} E_2$):** Inner equijoin using UEP `canonical_key` semantics.
6. **Set Operations ($E_1 \cap_k E_2$, $E_1 \setminus_k E_2$):** Canonical key intersection and difference.

### Lattice Composition Rules
For binary compositions $E_1 \oplus E_2 \in \{\bowtie, \cap, \setminus\}$:
- **Strict Tenant Equality:** Requires $\text{tenant}(E_1) = \text{tenant}(E_2)$; otherwise fails closed with `ErrorCode::PermissionDenied`.
- **Scope Union:** $S_{\text{req}}(E_1 \oplus E_2) = S_{\text{req}}(E_1) \cup S_{\text{req}}(E_2)$.
- **Secret Taint Join:** $F_{\text{sec}}(E_1 \oplus E_2) = F_{\text{sec}}(E_1) \cup F_{\text{sec}}(E_2)$.
- **Freshness Meet (Conservative Minimum):** $\text{ttl}(E_1 \oplus E_2) = \min(\text{ttl}(E_1), \text{ttl}(E_2))$.
- **Snapshot Epoch:** $\text{epoch}(E_1 \oplus E_2) = \max(\text{epoch}(E_1), \text{epoch}(E_2))$.

---

## 2. Non-Interference & Declassification

`ContextExpr::check_authority(principal, revoked_refs, declassify)` enforces termination-insensitive non-interference prior to evaluating or transferring data:
- Base reads automatically strip every column in `secret_fields` unless an explicit `DeclassificationGrant` matches exact `(tenant, principal_id, field)`.
- **Probe Prevention:** Any `Select` predicate (`col == val`) or `Project` targeting a non-declassified `secret_field` raises `ErrorCode::PermissionDenied` *before* evaluating rows—preventing boolean existence/count oracle leakage via filter side-channels.
- Formal safety correspondence is modeled in [UEPQuantumGuard.tla](file:///c:/Users/User/UEP/formal/UEPQuantumGuard.tla) (`Inv17_ContextAlgebraPreservesTenantNonInterference`).

---

## 3. Equational Simplification (`ContextExpr::simplify`)

`simplify()` rewrites redundant stacked algebra trees prior to execution:
- **Selection Fusion:** $\sigma_{p_2}(\sigma_{p_1}(E)) \to \sigma_{p_1 \land p_2}(E)$ (`FusedSelections`).
- **Projection Collapse:** $\pi_A(\pi_B(E)) \to \pi_{A \cap B}(E)$ (`CollapsedProjections`).
- **Idempotent RefBind Elimination:** $\rho_r(\rho_r(E)) \to \rho_r(E)$ (`EliminatedRedundantRefBind`).
- **Contradictory Predicate Short-Circuit:** Equalities `col == v1 && col == v2` (`v1 != v2`) short-circuit cleanly (`ContradictorySelectionShortCircuit`) without scanning input rows.

Every materialised result carries a SHA-384 `provenance_digest` over `(tenant, provenance, row_count)`.

---

## 4. Attribution: Established Math vs. Original UEP Integration

- **Established Techniques:** Codd relational algebra operators ($\sigma, \pi, \bowtie, \cap, \setminus$) and Denning lattice security models (`S_req` union, `secret_fields` taint).
- **Original UEP Contribution:** Unifying freshness TTL lattice meets, revoked `@ref` binding checks, named per-principal declassification guards against filter probing, and zero-row/rewrite provenance tracking inside an AI-protocol execution algebra.
