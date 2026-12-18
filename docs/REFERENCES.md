# UEP Reference Intelligence (`REFERENCES.md`)

## 1. Purpose

Large datasets returned to an LLM context consume tokens, degrade reasoning accuracy, and waste network bandwidth on multi-turn workflows. UEP's `ReferenceManager` (`crates/uep-core/src/refs.rs`) retains datasets inside the runtime while exposing compact, typed, securely scoped handles (`RefHandle`).

---

## 2. Core Capabilities

| Capability | Implementation |
| :--- | :--- |
| **Unpredictable Identifiers** | 128-bit OS CSPRNG (`getrandom`) formatted as `ref_<32-hex>` |
| **Ownership & Tenant Isolation** | Bound to both `owner_principal` and `tenant` |
| **Scope Propagation (Taint)** | Inherits union of `required_scope` from every contributing capability; access requires active possession of all inherited scopes |
| **Expiration & Quotas** | TTL bounds (`default=300s`, `max=3600s`), per-principal reference count and byte limits with LRU eviction |
| **Revocation** | Immediate `revoke_ref(id)` and `revoke_principal(id)` regardless of remaining TTL |
| **Provenance** | Tracks `source_capabilities`, `parent_refs`, `transforms_applied`, `created_at_ms`, and `snapshot_seq` |
| **Immutable vs. Mutable + Snapshots** | Immutable by default; explicit `RefMutability::Mutable` supports `mutate_append` and `snapshot()` produces an immutable point-in-time snapshot |
| **Lazy Chained Composition** | `store_lazy_plan` records fused `PipeOp` chains over a base reference without copying the dataset; `selective_filter_limit` scans materialized tables in place under a read lock |

---

## 3. Security Guarantees

- Cross-tenant access fails with `UEP-E301` even if `owner_principal` string matches across tenants.
- Revoked references or downgraded scopes fail immediately on `resolve`, `inspect`, `snapshot`, `store_lazy_plan`, and `mutate_append`.
- Lazy plans propagate and check inherited scopes across every ancestor reference in the provenance chain.
