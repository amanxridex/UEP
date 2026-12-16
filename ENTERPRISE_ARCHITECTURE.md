# UEP Enterprise Architecture & Fabric Resilience (`ENTERPRISE_ARCHITECTURE.md`)

**Status:** Implemented in [fabric.rs](file:///c:/Users/User/UEP/crates/uep-transport/src/fabric.rs), verified in [phase4e_fabric_tests.rs](file:///c:/Users/User/UEP/crates/uep-transport/tests/phase4e_fabric_tests.rs) (`2/2` tests passed).

---

## 1. Enterprise Fabric Capabilities

`FabricCoordinator` extends UEP's Phase 4 distributed routing plane with multi-tenant workload isolation and queueing-aware scheduling:

1. **Per-Tenant Quota Admission (`TenantQuota`, `set_tenant_quota`):** Enforces strict `max_concurrent` inflight slots and `max_requests_total` caps independently per `tenant_id`. Exhaustion rejects excess caller load (`ErrorCode::BudgetExceeded`, tracked in `tenant_quota_rejections`) without exhausting shared provider capacity for other tenants.
2. **Queueing-Aware Dynamic Locality Routing:** Scales each node's `ProviderLocalityProfile.rtt_ms` dynamically by `(1.0 + 2.0 * (active_inflight / max_inflight))` before running `optimise_placement`, shifting traffic cleanly toward under-loaded replicas while preserving strict `DataResidencyPolicy` boundaries.
3. **Cooldown Circuit Breaker (`failed_at_unix`, `circuit_cooldown_secs`):** Marks transport-failed provider replicas unhealthy immediately, excludes them during idempotent `Effect::Read` failover, and permits controlled re-admission once `circuit_cooldown_secs` elapses (`circuit_breaker_recoveries` telemetry).
4. **Write Side-Effect Safety:** Non-idempotent `Effect::Write` calls (`idempotent=false`) NEVER trigger automatic replica failover after transport error, preventing duplicate mutations across split-brain failures.

---

## 2. Consistency Guarantees

| State Category | Guarantee Model | Enforcement Boundary |
|---|---|---|
| **Capability Manifests & Digests** | Strict digest equality per lookup (`ExecutionMemory`, `CapabilityRegistry`) | Runtime invalidates stale cached plans immediately on capability mutation |
| **Persistent `@ref` Handles & Vaults** | Encrypted AES-256-GCM snapshots + SHA-384 tag (`UEPVLT01`), synchronous revocation tombstones | Revocation invalidates active & lazy transforms before evaluation |
| **Write Nonces & Revocations** | Synchronous durable WAL (`UEPRPL01` + `sync_data()`) surviving crashes | Verified in [UEPQuantumGuard.tla](file:///c:/Users/User/UEP/formal/UEPQuantumGuard.tla) (`Inv14_CrashRecoveryPreservesReplayAndRevocation`) |
| **Pooled mTLS Connections** | Epoch-stamped `MtlsConnectionPool` invalidating connections on revocation/deprecation epoch advance | `verify_not_revoked_mid_session()` runs on checkout, send, and recv |
