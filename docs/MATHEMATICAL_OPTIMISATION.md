# Mathematical Execution Optimisation (`MATHEMATICAL_OPTIMISATION.md`)

UEP treats **security, authorisation, correctness, and required output fields as hard constraints**, optimising only across feasible execution strategies using multi-objective **Pareto dominance**.

---

## 1. Multi-Objective Cost Vector (`uep-core::math_opt`)

Each candidate execution plan $P$ evaluates a 5-tuple cost vector:

$$C(P) = (\text{latency}_{\mu s},\; \text{model\_tokens},\; \text{payload\_bytes},\; \text{external\_requests},\; \text{memory\_bytes})$$

subject to hard binary constraint `satisfies_hard_constraints(P)`:
- Zero unauthorized capability or effect escalation,
- Budget ceiling $B(P) \le B_{\text{authority}}$,
- Mandatory context fields preserved (`requires_full_rows`, `mandatory_fields`).

A plan $P_1$ strictly dominates $P_2$ iff $\forall i,\; C_i(P_1) \le C_i(P_2)$ and $\exists j,\; C_j(P_1) < C_j(P_2)$ while satisfying hard constraints. `pareto_frontier()` filters all dominated candidates so operators can choose minimum-token `@ref` offloads or minimum-latency pushdowns without hidden degradations.

---

## 2. Planning Overhead Threshold

Running an exhaustive planner on a trivial 1-operation query wastes CPU microseconds. UEP evaluates `select_pareto_strategy` in sub-microsecond–few-microsecond bounds (measured in `BENCHMARKS.md`) and invokes AST optimization strictly when pushdown/fusion/CSE applies cleanly.
