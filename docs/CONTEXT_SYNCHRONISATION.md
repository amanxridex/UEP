# UEP Context Synchronisation (`crates/uep-core/src/context_sync.rs`)

**Cryptographically fingerprinted dataset snapshot deltas, schema evolution detection, freshness bounds, and zero-grace revocation purge.**

## Architecture
- **Deterministic SHA-384 Snapshot Fingerprints**: `DatasetSnapshot::from_table` hashes canonicalized schema + keyed rows (`UEP-CTX-SNAP-V1`).
- **Incremental Delta Sync (`ContextDelta`)**: `compute_delta` computes `unchanged`, `SchemaEvolution { added_columns, removed_columns, backward_compatible }`, `added_rows`, `updated_rows`, `removed_keys`, and estimated byte reduction vs full retransmission.
- **Staleness & Dependencies**: Checks `ttl_secs` (`is_stale`) and supports upstream dependency invalidation (`invalidate_dependency`).
- **Immediate Revocation Purge**: `revoke_principal`, `revoke_tenant`, and `bump_policy_epoch` purge all matching cached snapshots immediately (`PermissionDenied`), guaranteeing revoked principals cannot read cached data or deltas.
