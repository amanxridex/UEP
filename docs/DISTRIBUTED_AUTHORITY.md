# UEP Distributed Authority Preservation (`crates/uep-core/src/distributed_authority.rs`)

**Compositional authority narrowing, jurisdictional residency verification, information-flow lattice checking, and attested TransformationCertificates.**

## Enforced Obligations
1. `OBS-1:no_capability_or_write_escalation`: Distributed rewrites cannot add unauthorized references, providers, capabilities, or unapproved write effects beyond the root `ExecutionAuthority`.
2. `OBS-2:per_hop_budget_scope_and_residency_narrowed`: Every provider hop receives `AttenuatedHopAuthority` intersected with parent scopes, clamped budgets (`max_budget.clamp_min`), and validated against `DataResidencyPolicy`.
3. `OBS-3:cross_provider_information_flow_lattice_preserved`: Cross-provider edges enforce the security lattice (`Public < Internal < Confidential < Restricted`); downgrades without `explicit_declassify = true` fail closed (`PermissionDenied`).

## Verification Scope & Honest Distinction
- `TransformationCertificate` records canonical digests, discharged obligations, optional ML-DSA-65 signature, and an explicit scope disclaimer:
  - *Guaranteed by verifier*: structural AST capability/effect non-escalation, per-hop budget/scope intersection, residency rules, and static label-flow lattice checks.
  - *Outside verifier scope*: arbitrary functional equivalence of external black-box provider handlers remains bounded by the provider trust boundary.
