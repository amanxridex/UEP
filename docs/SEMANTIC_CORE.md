# UEP Semantic Core (`SEMANTIC_CORE.md`)

**UEP Semantic Core** defines UEP's typed, provider-agnostic Intermediate Representation (`SemanticPlan`) and deterministic capability resolver (`SemanticResolver`), decoupling **what an AI system intends to achieve** from specific software provider names.

---

## 1. Purpose & Non-Goals

- **Goal:** Enable AI agents and programmatic clients to express typed execution intents—datasets, filters, joins, aggregations, writes, preconditions, postconditions, consistency requirements, failure policies, and resource budgets—without hardcoding brittle provider function names (`memdb.query`, `ds.load`, `math.sum`).
- **No Secondary LLM:** Capability resolution uses deterministic metadata, effect matching, permission checks, and typed schema matching against `CapabilityRegistry`. No auxiliary language model sits inside the resolver.
- **Fail-Safe Resolution:** Ambiguous targets, unauthorized scopes, or destructive/sensitive writes lacking unambiguous binding return a compact `ClarificationRequired` response rather than guessing.

---

## 2. Typed Semantic IR (`uep-core::semantic`)

| Component | Meaning |
| :--- | :--- |
| `SemanticPlan` | Top-level envelope: `intent_id`, `goal`, `inputs`, `expected_output`, `ops: Vec<SemanticOp>`, `preconditions`, `postconditions`, `security_constraints`, `budget`, `consistency`, `failure_policy` |
| `SemanticOpKind` | Provider-independent abstract operations: `RetrieveDataset`, `LoadNamedSet`, `Pipeline`, `CrossJoin`, `CrossCompare`, `ComputeAggregate`, `MutateRecord`, `ReadArtifact`, `WriteArtifact` |
| `SemanticConstraint` | Hard pre/post predicates checked against schemas and runtime values (e.g., `NonEmptyResult`, `MinRows(n)`, `MaxRows(n)`, `ColumnPresent(col)`) |
| `ConsistencyLevel` | `Snapshot`, `ReadYourOwnWrites`, `Eventual` |
| `FailurePolicy` | `FailClosed`, `RetryIdempotent { max_attempts }`, `FallbackValue(Value)` |
| `SemanticSecurityPolicy` | `read_only: bool`, `forbid_destructive: bool`, `required_scopes: BTreeSet<String>`, `allowed_tenants: BTreeSet<String>` |

---

## 3. Deterministic Resolution Rules

1. **Authorization Pre-Filter:** Only capabilities permitted by `Principal` scopes and matching `op.effect` + `security_constraints` enter candidate matching.
2. **Effect & Destructive Safety Gate:** If an operation requests `Effect::Write` with ambiguity (>1 candidate capability or unpinned destination when `forbid_destructive = true` or implicit matching), the resolver refuses to guess and emits `ResolutionOutcome::ClarificationRequired` with candidate safe signatures.
3. **Lowering to UEP Core AST:** Resolved `SemanticPlan` lowers deterministically into a typed `uep-core::ast::Program` and canonical UEP text script, inheriting `plan_digest` binding for `ExecutionAuthority` and downstream mathematical optimisation.
