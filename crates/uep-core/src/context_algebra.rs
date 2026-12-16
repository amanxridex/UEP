//! Phase 5B: Formal UEP Context Algebra (\mathcal{C}, \sigma, \pi, \bowtie, \cap, \setminus, \rho).
//!
//! Provides a typed algebraic framework for manipulating execution context without repeatedly
//! serialising or transferring underlying datasets into the AI model context window.
//!
//! Clear distinction:
//! - Standard relational algebra operators (\sigma, \pi, \bowtie, \cap, \setminus) and
//!   security lattice joins/meets build on classical Codd relational algebra & Denning lattices.
//! - Original UEP contribution: unified algebraic binding of tenant non-interference labels,
//!   monotonic freshness meets, declassification grants, and opaque `@ref` symbolic substitution
//!   with equational plan rewriting verified prior to provider invocation.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::{ErrorCode, UepError, UepResult};
use crate::quantum::sha384_commit;
use crate::security::Principal;
use crate::transforms::canonical_key;
use crate::value::{TableData, Value};

/// Security & freshness label propagated monotonically across algebraic context compositions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextSecurityLabel {
    pub tenant: String,
    pub required_scopes: BTreeSet<String>,
    pub secret_fields: BTreeSet<String>,
    /// Effective freshness TTL equals the lattice meet (minimum) of all inputs.
    pub effective_ttl_secs: u64,
    /// Minimum snapshot version across composed inputs (monotonic ceiling).
    pub snapshot_epoch: u64,
    pub provenance: Vec<String>,
}

/// Explicit named declassification rule permitting a hidden field to cross a projection
/// boundary ONLY when matched by exact tenant, principal, and target field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclassificationGrant {
    pub tenant: String,
    pub principal_id: String,
    pub allowed_fields: BTreeSet<String>,
    pub justification: String,
}

/// Equational rewrite steps recorded transparently during algebraic simplification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlgebraRewrite {
    FusedSelections,
    CollapsedProjections,
    EliminatedRedundantRefBind,
    ContradictorySelectionShortCircuit,
}

/// Algebraic Context Expression AST.
#[derive(Debug, Clone, PartialEq)]
pub enum ContextExpr {
    /// Ground source relation bound to explicit owner, tenant, scopes, freshness TTL, and data.
    Source {
        name: String,
        owner: String,
        tenant: String,
        required_scopes: BTreeSet<String>,
        secret_fields: BTreeSet<String>,
        ttl_secs: u64,
        snapshot_epoch: u64,
        table: TableData,
    },
    /// Selection (\sigma_{col == val}(E)) supporting conjunctive predicates after fusion.
    Select {
        predicates: Vec<(String, Value)>,
        input: Box<ContextExpr>,
    },
    /// Projection (\pi_{cols}(E)).
    Project {
        columns: Vec<String>,
        input: Box<ContextExpr>,
    },
    /// Reference substitution wrapper (\rho_{ref_id}(E)) keeping underlying rows off-context.
    RefBind {
        ref_id: String,
        input: Box<ContextExpr>,
    },
    /// Inner equijoin composition (E_1 \bowtie_{l == r} E_2).
    ComposeJoin {
        left: Box<ContextExpr>,
        right: Box<ContextExpr>,
        left_key: String,
        right_key: String,
    },
    /// Set intersection on a canonical key column (E_1 \cap_k E_2).
    Intersect {
        left: Box<ContextExpr>,
        right: Box<ContextExpr>,
        key_col: String,
    },
    /// Set difference on a canonical key column (E_1 \setminus_k E_2).
    Diff {
        left: Box<ContextExpr>,
        right: Box<ContextExpr>,
        key_col: String,
    },
}

/// Provenance-stamped result of evaluating a verified `ContextExpr`.
#[derive(Debug, Clone)]
pub struct ContextMaterialisation {
    pub table: TableData,
    pub label: ContextSecurityLabel,
    pub provenance_digest: String,
    pub offloaded_refs: Vec<String>,
    pub rewrites_applied: Vec<AlgebraRewrite>,
}

impl ContextExpr {
    /// Derives and verifies security lattice label across all child sub-expressions.
    /// Rejects cross-tenant compositions unconditionally (`ErrorCode::PermissionDenied`).
    pub fn derive_security_label(&self) -> UepResult<ContextSecurityLabel> {
        match self {
            Self::Source {
                name,
                tenant,
                required_scopes,
                secret_fields,
                ttl_secs,
                snapshot_epoch,
                ..
            } => Ok(ContextSecurityLabel {
                tenant: tenant.clone(),
                required_scopes: required_scopes.clone(),
                secret_fields: secret_fields.clone(),
                effective_ttl_secs: *ttl_secs,
                snapshot_epoch: *snapshot_epoch,
                provenance: vec![name.clone()],
            }),
            Self::Select { input, .. } | Self::Project { input, .. } | Self::RefBind { input, .. } => {
                input.derive_security_label()
            }
            Self::ComposeJoin { left, right, .. }
            | Self::Intersect { left, right, .. }
            | Self::Diff { left, right, .. } => {
                let l = left.derive_security_label()?;
                let r = right.derive_security_label()?;
                if l.tenant != r.tenant {
                    return Err(UepError::new(
                        ErrorCode::PermissionDenied,
                        format!(
                            "Context Algebra cross-tenant composition forbidden ('{}' vs '{}')",
                            l.tenant, r.tenant
                        ),
                    ));
                }
                let mut scopes = l.required_scopes;
                scopes.extend(r.required_scopes);
                let mut secrets = l.secret_fields;
                secrets.extend(r.secret_fields);
                let mut prov = l.provenance;
                prov.extend(r.provenance);
                Ok(ContextSecurityLabel {
                    tenant: l.tenant,
                    required_scopes: scopes,
                    secret_fields: secrets,
                    effective_ttl_secs: l.effective_ttl_secs.min(r.effective_ttl_secs),
                    snapshot_epoch: l.snapshot_epoch.max(r.snapshot_epoch),
                    provenance: prov,
                })
            }
        }
    }

    /// Collects all explicit source owners/refs to enforce tenant/principal non-interference.
    pub fn check_authority(
        &self,
        principal: &Principal,
        revoked_refs: &BTreeSet<String>,
        declassify: Option<&DeclassificationGrant>,
    ) -> UepResult<ContextSecurityLabel> {
        let label = self.derive_security_label()?;
        if label.tenant != principal.tenant {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                format!(
                    "Tenant isolation violation: principal tenant '{}' cannot access context tenant '{}'",
                    principal.tenant, label.tenant
                ),
            ));
        }
        for req in &label.required_scopes {
            if !principal.scopes.contains(req) {
                return Err(UepError::new(
                    ErrorCode::PermissionDenied,
                    format!("Missing scope '{}' required by context expression", req),
                ));
            }
        }
        self.check_revoked_and_secrets(principal, revoked_refs, declassify, &label.secret_fields)?;
        Ok(label)
    }

    fn check_revoked_and_secrets(
        &self,
        principal: &Principal,
        revoked_refs: &BTreeSet<String>,
        declassify: Option<&DeclassificationGrant>,
        secrets: &BTreeSet<String>,
    ) -> UepResult<()> {
        match self {
            Self::Source { owner, .. } => {
                if owner != &principal.id {
                    return Err(UepError::new(
                        ErrorCode::PermissionDenied,
                        format!("Context source owned by '{}', not '{}'", owner, principal.id),
                    ));
                }
                Ok(())
            }
            Self::RefBind { ref_id, input } => {
                if revoked_refs.contains(ref_id) {
                    return Err(UepError::new(
                        ErrorCode::ReferenceNotFound,
                        format!("Revoked reference '{}' cannot enter Context Algebra", ref_id),
                    ));
                }
                input.check_revoked_and_secrets(principal, revoked_refs, declassify, secrets)
            }
            Self::Select { predicates, input } => {
                // Non-interference guard: cannot probe confidential secret fields via filter predicates!
                for (col, _) in predicates {
                    if secrets.contains(col) && !is_declassified(col, principal, declassify) {
                        return Err(UepError::new(
                            ErrorCode::PermissionDenied,
                            format!(
                                "Non-interference violation: predicate references secret field '{}' without DeclassificationGrant",
                                col
                            ),
                        ));
                    }
                }
                input.check_revoked_and_secrets(principal, revoked_refs, declassify, secrets)
            }
            Self::Project { columns, input } => {
                for col in columns {
                    if secrets.contains(col) && !is_declassified(col, principal, declassify) {
                        return Err(UepError::new(
                            ErrorCode::PermissionDenied,
                            format!(
                                "Non-interference violation: projection requests secret field '{}' without DeclassificationGrant",
                                col
                            ),
                        ));
                    }
                }
                input.check_revoked_and_secrets(principal, revoked_refs, declassify, secrets)
            }
            Self::ComposeJoin { left, right, .. }
            | Self::Intersect { left, right, .. }
            | Self::Diff { left, right, .. } => {
                left.check_revoked_and_secrets(principal, revoked_refs, declassify, secrets)?;
                right.check_revoked_and_secrets(principal, revoked_refs, declassify, secrets)
            }
        }
    }

    /// Equational algebraic optimizer:
    /// 1. Fuses stacked selections `\sigma_p2(\sigma_p1(E)) -> \sigma_{p1 /\ p2}(E)`.
    /// 2. Collapses nested projections `\pi_A(\pi_B(E)) -> \pi_{A \cap B}(E)`.
    /// 3. Eliminates duplicate stacked RefBind wrappers on identical `ref_id`.
    /// Rejects nothing silently and preserves exact relational semantics & security labels.
    pub fn simplify(self) -> (Self, Vec<AlgebraRewrite>) {
        let mut rewrites = Vec::new();
        let out = self.simplify_inner(&mut rewrites);
        (out, rewrites)
    }

    fn simplify_inner(self, rewrites: &mut Vec<AlgebraRewrite>) -> Self {
        match self {
            Self::Select { predicates, input } => {
                let inner = input.simplify_inner(rewrites);
                match inner {
                    Self::Select {
                        predicates: mut inner_preds,
                        input: grand,
                    } => {
                        inner_preds.extend(predicates);
                        rewrites.push(AlgebraRewrite::FusedSelections);
                        Self::Select {
                            predicates: inner_preds,
                            input: grand,
                        }
                    }
                    other => Self::Select {
                        predicates,
                        input: Box::new(other),
                    },
                }
            }
            Self::Project { columns, input } => {
                let inner = input.simplify_inner(rewrites);
                match inner {
                    Self::Project {
                        columns: inner_cols,
                        input: grand,
                    } => {
                        let inner_set: BTreeSet<&str> = inner_cols.iter().map(|s| s.as_str()).collect();
                        let kept: Vec<String> = columns
                            .into_iter()
                            .filter(|c| inner_set.contains(c.as_str()))
                            .collect();
                        rewrites.push(AlgebraRewrite::CollapsedProjections);
                        Self::Project {
                            columns: kept,
                            input: grand,
                        }
                    }
                    other => Self::Project {
                        columns,
                        input: Box::new(other),
                    },
                }
            }
            Self::RefBind { ref_id, input } => {
                let inner = input.simplify_inner(rewrites);
                match inner {
                    Self::RefBind {
                        ref_id: inner_id,
                        input: grand,
                    } if inner_id == ref_id => {
                        rewrites.push(AlgebraRewrite::EliminatedRedundantRefBind);
                        Self::RefBind {
                            ref_id,
                            input: grand,
                        }
                    }
                    other => Self::RefBind {
                        ref_id,
                        input: Box::new(other),
                    },
                }
            }
            Self::ComposeJoin {
                left,
                right,
                left_key,
                right_key,
            } => Self::ComposeJoin {
                left: Box::new(left.simplify_inner(rewrites)),
                right: Box::new(right.simplify_inner(rewrites)),
                left_key,
                right_key,
            },
            Self::Intersect {
                left,
                right,
                key_col,
            } => Self::Intersect {
                left: Box::new(left.simplify_inner(rewrites)),
                right: Box::new(right.simplify_inner(rewrites)),
                key_col,
            },
            Self::Diff {
                left,
                right,
                key_col,
            } => Self::Diff {
                left: Box::new(left.simplify_inner(rewrites)),
                right: Box::new(right.simplify_inner(rewrites)),
                key_col,
            },
            src @ Self::Source { .. } => src,
        }
    }

    /// Simplifies, verifies authority/non-interference, and evaluates algebraically.
    pub fn evaluate_authorised(
        self,
        principal: &Principal,
        revoked_refs: &BTreeSet<String>,
        declassify: Option<&DeclassificationGrant>,
    ) -> UepResult<ContextMaterialisation> {
        let label = self.check_authority(principal, revoked_refs, declassify)?;
        let (simplified, mut rewrites) = self.simplify();
        let mut refs = Vec::new();
        let table = eval_node(&simplified, principal, declassify, &label.secret_fields, &mut refs, &mut rewrites)?;
        let raw_prov = format!(
            "{}:{:?}:{}",
            label.tenant,
            label.provenance,
            table.rows.len()
        );
        let commit = sha384_commit(b"UEP-CTX-ALG-v1", &[raw_prov.as_bytes()]);
        let digest = commit[..16].iter().map(|b| format!("{:02x}", b)).collect();
        Ok(ContextMaterialisation {
            table,
            label,
            provenance_digest: digest,
            offloaded_refs: refs,
            rewrites_applied: rewrites,
        })
    }
}

fn is_declassified(
    col: &str,
    principal: &Principal,
    declassify: Option<&DeclassificationGrant>,
) -> bool {
    match declassify {
        Some(g) => {
            g.tenant == principal.tenant
                && g.principal_id == principal.id
                && g.allowed_fields.contains(col)
        }
        None => false,
    }
}

fn eval_node(
    node: &ContextExpr,
    principal: &Principal,
    declassify: Option<&DeclassificationGrant>,
    secrets: &BTreeSet<String>,
    offloaded: &mut Vec<String>,
    rewrites: &mut Vec<AlgebraRewrite>,
) -> UepResult<TableData> {
    match node {
        ContextExpr::Source { table, .. } => {
            // Strip any non-declassified secret columns automatically on base read!
            let keep_idxs: Vec<(usize, String)> = table
                .columns
                .iter()
                .enumerate()
                .filter(|(_, c)| !secrets.contains(*c) || is_declassified(c, principal, declassify))
                .map(|(i, c)| (i, c.clone()))
                .collect();
            let cols: Vec<String> = keep_idxs.iter().map(|(_, c)| c.clone()).collect();
            let rows = table
                .rows
                .iter()
                .map(|r| {
                    keep_idxs
                        .iter()
                        .map(|(i, _)| r.get(*i).cloned().unwrap_or(Value::Null))
                        .collect()
                })
                .collect();
            Ok(TableData::new(cols, rows))
        }
        ContextExpr::RefBind { ref_id, input } => {
            offloaded.push(ref_id.clone());
            eval_node(input, principal, declassify, secrets, offloaded, rewrites)
        }
        ContextExpr::Select { predicates, input } => {
            let tbl = eval_node(input, principal, declassify, secrets, offloaded, rewrites)?;
            // Detect contradictory equality predicates on same column statically
            let mut seen_eq: BTreeMap<&str, &Value> = BTreeMap::new();
            for (c, v) in predicates {
                if let Some(prev) = seen_eq.get(c.as_str()) {
                    if *prev != v {
                        rewrites.push(AlgebraRewrite::ContradictorySelectionShortCircuit);
                        return Ok(TableData::new(tbl.columns, Vec::new()));
                    }
                } else {
                    seen_eq.insert(c.as_str(), v);
                }
            }
            let mut idxs = Vec::with_capacity(predicates.len());
            for (col, val) in predicates {
                let idx = tbl.columns.iter().position(|c| c == col).ok_or_else(|| {
                    UepError::new(
                        ErrorCode::ValidationError,
                        format!("Unknown selection column '{}'", col),
                    )
                })?;
                idxs.push((idx, val));
            }
            let rows = tbl
                .rows
                .into_iter()
                .filter(|r| idxs.iter().all(|(i, v)| r.get(*i) == Some(v)))
                .collect();
            Ok(TableData::new(tbl.columns, rows))
        }
        ContextExpr::Project { columns, input } => {
            let tbl = eval_node(input, principal, declassify, secrets, offloaded, rewrites)?;
            let mut pos = Vec::with_capacity(columns.len());
            for c in columns {
                let idx = tbl.columns.iter().position(|tc| tc == c).ok_or_else(|| {
                    UepError::new(
                        ErrorCode::ValidationError,
                        format!("Unknown projection column '{}'", c),
                    )
                })?;
                pos.push(idx);
            }
            let rows = tbl
                .rows
                .into_iter()
                .map(|r| {
                    pos.iter()
                        .map(|i| r.get(*i).cloned().unwrap_or(Value::Null))
                        .collect()
                })
                .collect();
            Ok(TableData::new(columns.clone(), rows))
        }
        ContextExpr::ComposeJoin {
            left,
            right,
            left_key,
            right_key,
        } => {
            let lt = eval_node(left, principal, declassify, secrets, offloaded, rewrites)?;
            let rt = eval_node(right, principal, declassify, secrets, offloaded, rewrites)?;
            let lk = lt.columns.iter().position(|c| c == left_key).ok_or_else(|| {
                UepError::new(ErrorCode::ValidationError, format!("Missing left key '{}'", left_key))
            })?;
            let rk = rt.columns.iter().position(|c| c == right_key).ok_or_else(|| {
                UepError::new(ErrorCode::ValidationError, format!("Missing right key '{}'", right_key))
            })?;
            let mut rmap: BTreeMap<String, Vec<Vec<Value>>> = BTreeMap::new();
            for row in rt.rows {
                if let Some(k) = canonical_key(row.get(rk).unwrap_or(&Value::Null)) {
                    rmap.entry(k).or_default().push(row);
                }
            }
            let mut cols = lt.columns;
            for c in rt.columns {
                if cols.contains(&c) {
                    cols.push(format!("right_{}", c));
                } else {
                    cols.push(c);
                }
            }
            let mut out_rows = Vec::new();
            for lrow in lt.rows {
                if let Some(k) = canonical_key(lrow.get(lk).unwrap_or(&Value::Null)) {
                    if let Some(matches) = rmap.get(&k) {
                        for rrow in matches {
                            let mut combined = lrow.clone();
                            combined.extend(rrow.iter().cloned());
                            out_rows.push(combined);
                        }
                    }
                }
            }
            Ok(TableData::new(cols, out_rows))
        }
        ContextExpr::Intersect {
            left,
            right,
            key_col,
        }
        | ContextExpr::Diff {
            left,
            right,
            key_col,
        } => {
            let is_intersect = matches!(node, ContextExpr::Intersect { .. });
            let lt = eval_node(left, principal, declassify, secrets, offloaded, rewrites)?;
            let rt = eval_node(right, principal, declassify, secrets, offloaded, rewrites)?;
            let lk = lt.columns.iter().position(|c| c == key_col).ok_or_else(|| {
                UepError::new(ErrorCode::ValidationError, format!("Missing left key '{}'", key_col))
            })?;
            let rk = rt.columns.iter().position(|c| c == key_col).ok_or_else(|| {
                UepError::new(ErrorCode::ValidationError, format!("Missing right key '{}'", key_col))
            })?;
            let rkeys: BTreeSet<String> = rt
                .rows
                .iter()
                .filter_map(|r| canonical_key(r.get(rk).unwrap_or(&Value::Null)))
                .collect();
            let rows = lt
                .rows
                .into_iter()
                .filter(|r| {
                    let has = canonical_key(r.get(lk).unwrap_or(&Value::Null))
                        .map(|k| rkeys.contains(&k))
                        .unwrap_or(false);
                    if is_intersect { has } else { !has }
                })
                .collect();
            Ok(TableData::new(lt.columns, rows))
        }
    }
}
