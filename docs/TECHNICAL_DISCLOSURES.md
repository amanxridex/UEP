# UEP Confidential Technical Disclosures (`TECHNICAL_DISCLOSURES.md`)

**Classification:** Confidential Pre-Release Engineering & Technical Record (**DO NOT PUBLISH** without explicit authorization)  
**Baseline:** `0.7.0-rc3` (`34229d8`) | **Date:** 2026-12-17  
**Legal Caveat:** Nothing in this record constitutes legal novelty opinion, patentability counsel, or freedom-to-operate clearance. Established mathematical, compiler, and cryptographic techniques are explicitly separated below.

---

## 1. Authority-Preserving Semantic Execution (`AuthorityProofVerifier`)

- **Technical Problem:** Traditional optimizers (SQL Catalyst/Calcite) rewrite ASTs assuming a single trusted principal, whereas arbitrary JS/Python code-execution sandboxes cannot statically prove rewritten plans stayed within initial caller scopes.
- **Existing Approaches:** Runtime RBAC wrappers around opaque RPC calls (`MCP`), V8 isolates (`Code Mode`), or compiler translation validation without capability bounds (`CompCert`, `Alive2`).
- **Exact UEP Mechanism:** Every AST rewrite (`optimiser.rs`, `math_opt.rs`, `distributed_authority.rs`) passes through `AuthorityProofVerifier::verify_transformation`, checking set monotonicity ($\text{Caps}_{opt} \subseteq \text{Caps}_{orig}$, $\text{Effects}_{opt} \le \text{Effects}_{orig}$, $\text{Refs}_{opt} \subseteq \text{Refs}_{orig}$, bounded budgets, preserved provenance labels) and emitting a SHA-384 `TransformationProofCertificate`.
- **Mathematical Foundation:** Order-preserving morphisms over finite capability/effect semilattices ($Read < Write$).
- **Implementation:** [`math_opt.rs`](file:///c:/Users/User/UEP/crates/uep-core/src/math_opt.rs), [`distributed_authority.rs`](file:///c:/Users/User/UEP/crates/uep-core/src/distributed_authority.rs).
- **Measured Effect:** Verified invariant `Inv11` exhaustively in TLA+ (`38.48M` states, `0` counterexamples) + `phase4e_fabric_tests`.
- **Known Prior Art & Limits:** Proof-carrying code (Necula 1997) and Denning IFC lattices (1976); covers only ASTs expressible inside UEP's non-Turing-complete pipeline grammar.

---

## 2. Formal Context Algebra (`ContextExpr`)

- **Technical Problem:** Filtering/projecting large server-side data handles frequently leaks restricted attributes indirectly via filter predicates (`SELECT count WHERE ssn='...'`).
- **Existing Approaches:** Relational algebra projections and SQL views / PostgreSQL RLS.
- **Exact UEP Mechanism:** Explicit compositional algebra (`Source`, `Select`, `Project`, `RefBind`, `ComposeJoin`, `Intersect`, `Diff`) performing equational simplification while tracking `secret_fields` and TTL lattice meets, failing closed prior to evaluation if any selection predicate references a non-declassified sensitive column ([context_algebra.rs](file:///c:/Users/User/UEP/crates/uep-core/src/context_algebra.rs)).
- **Measured Effect:** Inv17 verified in `UEPCombinedReduced.tla`; side-channel probe tests pass in `phase5b_cognitive_tests`.
- **Alternative:** Database RLS policies alone (requires per-engine SQL integration rather than protocol-uniform enforcement).

---

## 3. Contract-Governed Persistent Context Offloading (`ResultContract` + `@ref`)

- **Technical Problem:** Returning raw records bloats LLM context windows and leaks unrequested rows; opaque handles alone leave models unaware of completeness, provenance, or omitted fields.
- **Existing Approaches:** Arrow Flight tickets, SQL server cursors, HTTP HATEOAS pagination.
- **Exact UEP Mechanism:** Combines `AES-256-GCM` tenant-isolated handles (`ReferenceManager`) with explicit wire `ResultContract` metadata (`ExactComplete`, `ProjectedSubset`, `OffloadedReference`, `LossySummary`, `UnchangedFingerprint`), mandatory-field protection, and per-plan context fingerprints.
- **Implementation:** [`refs.rs`](file:///c:/Users/User/UEP/crates/uep-core/src/refs.rs), [`context_engine.rs`](file:///c:/Users/User/UEP/crates/uep-core/src/context_engine.rs), [`uep-host/src/lib.rs`](file:///c:/Users/User/UEP/crates/uep-host/src/lib.rs).
- **Measured Effect:** Retains `10,000`-row and `1,000,000`-row datasets outside model prompts (`events_10k` E2E test uses `802` input tokens total instead of `>100k` raw-row tokens).

---

## 4. Privilege-Free Execution Pattern Reuse (`PatternIntelligenceStore`)

- **Technical Problem:** Caching recurring LLM workflows risks ambient privilege escalation if a tenant invokes another tenant's cached workflow or reuses stale permissions after revocation.
- **Existing Approaches:** SQL prepared statements, parameterized stored procedures, prompt caching.
- **Exact UEP Mechanism:** Patterns cache structural AST templates indexed by SHA-384 structural fingerprints (`hasPrivilege = FALSE`), requiring live principal tenant match, `policy_version >= min_policy_version`, live capability digest equivalence, typed substitution, and AST delimiter/quote injection sanitization (`UEP-E202`/`E301`) on *every* reuse ([exec_memory.rs](file:///c:/Users/User/UEP/crates/uep-core/src/exec_memory.rs)).
- **Measured Effect:** `Inv16` formally proved in TLC; in Phase 6E (`n=9`) `uep_pattern` matched `mcp_trad`/`codemode` (`66.7%` Qwen2.5-0.5B) and led `SmolLM2-135M` (`44.4%`); in Phase 7E (`n=12`) `uep_pattern` led `SmolLM2-135M` 1st-attempt (`58.3%`) while `uep_vnext`/`uep_native_host` outperformed `mcp_trad` on `Qwen2.5-0.5B` (`75.0%` at `293.7` tok vs `58.3%` at `347.0` tok).

---

## 5. Cryptographically Bound Distributed Execution Authority (`ExecutionAuthority`)

- **Technical Problem:** Bearer tokens and transport TLS alone allow a compromised coordinator/runtime to widen capabilities or mutate a downstream AST before calling a remote provider.
- **Existing Approaches:** Macaroons (Birgisson 2014), Biscuit tokens, OAuth RAR (RFC 9396).
- **Exact UEP Mechanism:** `ExecutionAuthority` signs the SHA-384 canonical AST digest (`plan_digest`), allowed providers, explicit capability IDs, `allow_read`/`allow_write`, approval flag, budget ceiling, single-use write nonce, and policy version under `ML-DSA-65`, enforced independently at **both** runtime (`execute_with_quantum_guard`) and remote `ProviderServer` (`PqIdentityBind` RFC 8446 exporter channel binding).
- **Implementation:** [`authority.rs`](file:///c:/Users/User/UEP/crates/uep-core/src/authority.rs), [`tls.rs`](file:///c:/Users/User/UEP/crates/uep-transport/src/tls.rs).
- **Known Limits:** Standard `rustls` TLS peer certs remain `Ed25519` until X.509 ML-DSA OIDs standardize; `ProVerif` / `Tamarin` symbolic proofs pending.

---

## 6. Deterministic Cognitive Optimisation (`CognitiveCompiler` + `vNext`)

- **Technical Problem:** Asking LLMs to manually spell capability names, join keys, and reference TTLs drives reasoning-token exhaustion and syntax errors (`373,461` reasoning tokens in Phase 4 NIM runs).
- **Existing Approaches:** GraphQL/ORM FK resolvers, Schema-guided SQL planners.
- **Exact UEP Mechanism:** `CognitiveSchemaGraph` deterministically infers unique foreign-key join predicates (failing closed on `0` or `>1` ambiguous keys), compiles compositional `ref_agg` pipelines into two-statement `@ref` capture + grouped aggregation, and auto-caps unprojected large scans (`limit(50)`) with zero auxiliary LLM routers ([cognitive.rs](file:///c:/Users/User/UEP/crates/uep-core/src/cognitive.rs)).

---

## 7. Context-Budget-Aware Execution Planning (`CostVector` Pareto + Native Host)

- **Technical Problem:** Optimizing latency/cost alone risks dropping mandatory reasoning fields or exceeding caller token ceilings.
- **Existing Approaches:** System R cost models; Trummer & Koch multi-objective query optimization.
- **Exact UEP Mechanism:** 5-tuple non-dominated Pareto ranking (`latency_us`, `model_tokens`, `payload_bytes`, `external_requests`, `memory_bytes`) gated unconditionally behind hard security/completeness constraints, paired with `UepNativeHost` schema-token budgeting (`schema_token_budget`) ([math_opt.rs](file:///c:/Users/User/UEP/crates/uep-core/src/math_opt.rs), [`uep-host`](file:///c:/Users/User/UEP/crates/uep-host/src/lib.rs)).
