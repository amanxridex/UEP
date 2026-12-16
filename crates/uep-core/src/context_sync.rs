//! UEP Context Synchronisation (Phase 4E).
//!
//! Tracks dataset snapshot versions, cryptographic SHA-384 content fingerprints,
//! incremental row-level deltas, schema evolution, staleness bounds, and immediate
//! cache eviction upon principal/tenant/policy revocation.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{ErrorCode, UepError, UepResult};
use crate::quantum::sha384_commit;
use crate::value::{TableData, Value};

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaEvolution {
    pub added_columns: Vec<String>,
    pub removed_columns: Vec<String>,
    pub backward_compatible: bool,
}

#[derive(Debug, Clone)]
pub struct DatasetSnapshot {
    pub snapshot_id: String,
    pub namespace: String,
    pub key_col: String,
    pub version: u64,
    pub schema_cols: Vec<String>,
    pub rows_by_key: BTreeMap<String, Vec<Value>>,
    pub fingerprint: [u8; 48],
    pub tenant_id: String,
    pub principal_id: String,
    pub policy_epoch: u64,
    pub created_at_unix: u64,
    pub ttl_secs: u64,
    pub dependencies: BTreeSet<String>,
}

impl DatasetSnapshot {
    pub fn from_table(
        snapshot_id: impl Into<String>,
        namespace: impl Into<String>,
        key_col: impl Into<String>,
        version: u64,
        table: &TableData,
        tenant_id: impl Into<String>,
        principal_id: impl Into<String>,
        policy_epoch: u64,
        ttl_secs: u64,
    ) -> UepResult<Self> {
        let key_s = key_col.into();
        let key_idx = table
            .columns
            .iter()
            .position(|c| c == &key_s)
            .ok_or_else(|| {
                UepError::new(
                    ErrorCode::ValidationError,
                    format!("Key column '{}' missing from table for snapshot", key_s),
                )
            })?;

        let mut rows_by_key = BTreeMap::new();
        for row in &table.rows {
            let k = match row.get(key_idx) {
                Some(Value::Text(s)) => s.clone(),
                Some(other) => other.to_compact_text(),
                None => String::new(),
            };
            rows_by_key.insert(k, row.clone());
        }

        let canonical_bytes = canonicalize_table_bytes(&table.columns, &rows_by_key);
        let fp = sha384_commit(b"UEP-CTX-SNAP-V1", &[&canonical_bytes]);

        Ok(Self {
            snapshot_id: snapshot_id.into(),
            namespace: namespace.into(),
            key_col: key_s,
            version,
            schema_cols: table.columns.clone(),
            rows_by_key,
            fingerprint: fp,
            tenant_id: tenant_id.into(),
            principal_id: principal_id.into(),
            policy_epoch,
            created_at_unix: now_unix_secs(),
            ttl_secs,
            dependencies: BTreeSet::new(),
        })
    }

    pub fn is_stale(&self) -> bool {
        now_unix_secs().saturating_sub(self.created_at_unix) > self.ttl_secs
    }

    pub fn fingerprint_hex(&self) -> String {
        self.fingerprint.iter().map(|b| format!("{:02x}", b)).collect()
    }
}

fn canonicalize_table_bytes(cols: &[String], rows: &BTreeMap<String, Vec<Value>>) -> Vec<u8> {
    let mut out = Vec::new();
    for c in cols {
        out.extend_from_slice(c.as_bytes());
        out.push(0);
    }
    out.push(0xFF);
    for (k, r) in rows {
        out.extend_from_slice(k.as_bytes());
        out.push(0);
        for v in r {
            out.extend_from_slice(v.to_compact_text().as_bytes());
            out.push(0x1F);
        }
        out.push(0x1E);
    }
    out
}

#[derive(Debug, Clone)]
pub struct ContextDelta {
    pub unchanged: bool,
    pub base_version: u64,
    pub target_version: u64,
    pub base_fingerprint: [u8; 48],
    pub target_fingerprint: [u8; 48],
    pub schema_evolution: SchemaEvolution,
    pub added_rows: Vec<Vec<Value>>,
    pub updated_rows: Vec<Vec<Value>>,
    pub removed_keys: Vec<String>,
    pub estimated_delta_bytes: usize,
    pub estimated_full_bytes: usize,
}

#[derive(Default)]
struct SyncInner {
    snapshots: BTreeMap<String, DatasetSnapshot>,
    revoked_principals: BTreeSet<String>,
    revoked_tenants: BTreeSet<String>,
    current_policy_epoch: u64,
}

/// Runtime context synchronization & snapshot delta store with revocation enforcement.
pub struct ContextSyncStore {
    inner: Arc<RwLock<SyncInner>>,
}

impl Default for ContextSyncStore {
    fn default() -> Self {
        Self::new(1)
    }
}

impl ContextSyncStore {
    pub fn new(initial_policy_epoch: u64) -> Self {
        Self {
            inner: Arc::new(RwLock::new(SyncInner {
                current_policy_epoch: initial_policy_epoch,
                ..SyncInner::default()
            })),
        }
    }

    pub fn put_snapshot(&self, snap: DatasetSnapshot) -> UepResult<()> {
        let mut g = self
            .inner
            .write()
            .map_err(|_| UepError::new(ErrorCode::ProviderError, "ContextSyncStore poisoned"))?;
        if g.revoked_tenants.contains(&snap.tenant_id)
            || g.revoked_principals.contains(&snap.principal_id)
            || snap.policy_epoch < g.current_policy_epoch
        {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                "Cannot cache snapshot for revoked principal/tenant or stale policy epoch",
            ));
        }
        g.snapshots.insert(snap.snapshot_id.clone(), snap);
        Ok(())
    }

    pub fn get_authorized_snapshot(
        &self,
        snapshot_id: &str,
        caller_principal: &str,
        caller_tenant: &str,
    ) -> UepResult<DatasetSnapshot> {
        let g = self
            .inner
            .read()
            .map_err(|_| UepError::new(ErrorCode::ProviderError, "ContextSyncStore poisoned"))?;
        if g.revoked_tenants.contains(caller_tenant)
            || g.revoked_principals.contains(caller_principal)
        {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                "Access revoked; cached context unreachable",
            ));
        }
        let snap = g.snapshots.get(snapshot_id).ok_or_else(|| {
            UepError::new(
                ErrorCode::ReferenceNotFound,
                format!("Context snapshot '{}' missing or invalidated", snapshot_id),
            )
        })?;
        if snap.tenant_id != caller_tenant {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                "Cross-tenant context snapshot access denied",
            ));
        }
        if snap.policy_epoch < g.current_policy_epoch {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                "Snapshot invalidated by policy epoch rotation",
            ));
        }
        if snap.is_stale() {
            return Err(UepError::new(
                ErrorCode::ReferenceNotFound,
                format!("Context snapshot '{}' exceeded TTL freshness", snapshot_id),
            ));
        }
        Ok(snap.clone())
    }

    /// Computes minimal incremental delta between a previously known client snapshot (`base_id`)
    /// and a newly loaded `latest` snapshot, detecting row mutations and schema evolution.
    pub fn compute_delta(
        &self,
        base_id: &str,
        latest: &DatasetSnapshot,
        caller_principal: &str,
        caller_tenant: &str,
    ) -> UepResult<ContextDelta> {
        let base = self.get_authorized_snapshot(base_id, caller_principal, caller_tenant)?;
        if base.fingerprint == latest.fingerprint && base.schema_cols == latest.schema_cols {
            return Ok(ContextDelta {
                unchanged: true,
                base_version: base.version,
                target_version: latest.version,
                base_fingerprint: base.fingerprint,
                target_fingerprint: latest.fingerprint,
                schema_evolution: SchemaEvolution {
                    added_columns: Vec::new(),
                    removed_columns: Vec::new(),
                    backward_compatible: true,
                },
                added_rows: Vec::new(),
                updated_rows: Vec::new(),
                removed_keys: Vec::new(),
                estimated_delta_bytes: 64,
                estimated_full_bytes: estimate_snapshot_bytes(latest),
            });
        }

        let base_cols: BTreeSet<&String> = base.schema_cols.iter().collect();
        let new_cols: BTreeSet<&String> = latest.schema_cols.iter().collect();
        let added_columns: Vec<String> = new_cols
            .difference(&base_cols)
            .map(|s| (*s).clone())
            .collect();
        let removed_columns: Vec<String> = base_cols
            .difference(&new_cols)
            .map(|s| (*s).clone())
            .collect();
        let backward_compatible = removed_columns.is_empty();

        let mut added_rows = Vec::new();
        let mut updated_rows = Vec::new();
        let mut removed_keys = Vec::new();

        for (k, new_r) in &latest.rows_by_key {
            match base.rows_by_key.get(k) {
                None => added_rows.push(new_r.clone()),
                Some(old_r) if old_r != new_r => updated_rows.push(new_r.clone()),
                Some(_) => {}
            }
        }
        for k in base.rows_by_key.keys() {
            if !latest.rows_by_key.contains_key(k) {
                removed_keys.push(k.clone());
            }
        }

        let delta_bytes = 64
            + added_rows.iter().map(|r| row_bytes(r)).sum::<usize>()
            + updated_rows.iter().map(|r| row_bytes(r)).sum::<usize>()
            + removed_keys.iter().map(|k| k.len() + 4).sum::<usize>();

        Ok(ContextDelta {
            unchanged: false,
            base_version: base.version,
            target_version: latest.version,
            base_fingerprint: base.fingerprint,
            target_fingerprint: latest.fingerprint,
            schema_evolution: SchemaEvolution {
                added_columns,
                removed_columns,
                backward_compatible,
            },
            added_rows,
            updated_rows,
            removed_keys,
            estimated_delta_bytes: delta_bytes,
            estimated_full_bytes: estimate_snapshot_bytes(latest),
        })
    }

    pub fn invalidate_dependency(&self, dep: &str) -> usize {
        if let Ok(mut g) = self.inner.write() {
            let before = g.snapshots.len();
            g.snapshots
                .retain(|_, s| s.namespace != dep && !s.dependencies.contains(dep));
            before - g.snapshots.len()
        } else {
            0
        }
    }

    /// Immediately purges cached entries when a principal's permissions are revoked.
    pub fn revoke_principal(&self, principal_id: &str) -> usize {
        if let Ok(mut g) = self.inner.write() {
            g.revoked_principals.insert(principal_id.into());
            let before = g.snapshots.len();
            g.snapshots.retain(|_, s| s.principal_id != principal_id);
            before - g.snapshots.len()
        } else {
            0
        }
    }

    pub fn revoke_tenant(&self, tenant_id: &str) -> usize {
        if let Ok(mut g) = self.inner.write() {
            g.revoked_tenants.insert(tenant_id.into());
            let before = g.snapshots.len();
            g.snapshots.retain(|_, s| s.tenant_id != tenant_id);
            before - g.snapshots.len()
        } else {
            0
        }
    }

    pub fn bump_policy_epoch(&self, new_epoch: u64) -> usize {
        if let Ok(mut g) = self.inner.write() {
            if new_epoch > g.current_policy_epoch {
                g.current_policy_epoch = new_epoch;
            }
            let min_ep = g.current_policy_epoch;
            let before = g.snapshots.len();
            g.snapshots.retain(|_, s| s.policy_epoch >= min_ep);
            before - g.snapshots.len()
        } else {
            0
        }
    }
}

fn row_bytes(row: &[Value]) -> usize {
    row.iter().map(|v| v.to_compact_text().len() + 2).sum()
}

fn estimate_snapshot_bytes(snap: &DatasetSnapshot) -> usize {
    64 + snap
        .rows_by_key
        .values()
        .map(|r| row_bytes(r))
        .sum::<usize>()
}
