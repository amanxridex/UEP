//! UEP Execution Memory: secure tenant-isolated reuse of validated parameterised
//! execution plans with live capability-digest, freshness, policy, and permission checks.
//!
//! INVARIANT: A cached plan NEVER grants execution authority. Every reuse revalidates
//! caller tenant, live capability scopes, provider manifest digest, and policy version.

use std::collections::{BTreeMap, HashMap};

use crate::ast::{Effect, Program};
use crate::authority::canonical_plan_digest;
use crate::budget::BudgetSpec;
use crate::capability::CapabilityRegistry;
use crate::error::{ErrorCode, UepError, UepResult};
use crate::quantum::current_unix_secs;
use crate::security::{PermissionEngine, Principal};
use crate::value::{UepType, Value};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanCapabilityDependency {
    pub cap_id: String,
    pub cap_digest: String,
    pub effect: Effect,
    pub required_scope: String,
}

#[derive(Debug, Clone, Default)]
pub struct PlanExecStats {
    pub invocations: u64,
    pub total_elapsed_ms: u64,
    pub last_rows_out: usize,
}

#[derive(Debug, Clone)]
pub struct StoredExecutionPlan {
    pub plan_id: String,
    pub tenant_id: String,
    pub description: String,
    pub program: Program,
    pub plan_digest: [u8; 48],
    pub param_types: BTreeMap<String, UepType>,
    pub cap_dependencies: Vec<PlanCapabilityDependency>,
    pub budget_template: BudgetSpec,
    pub policy_version: u32,
    pub stored_at_unix: u64,
    pub max_freshness_secs: u64,
    pub stats: PlanExecStats,
}

/// Safe reusable parameterized plan cache enforcing strict per-tenant isolation and
/// live security/capability revalidation on every lookup.
#[derive(Default)]
pub struct ExecutionMemory {
    plans: HashMap<String, StoredExecutionPlan>,
}

impl ExecutionMemory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a validated parameterized plan bound strictly to `tenant_id`
    /// and pinned live capability digests from `registry`.
    #[allow(clippy::too_many_arguments)]
    pub fn store_plan(
        &mut self,
        plan_id: impl Into<String>,
        tenant_id: impl Into<String>,
        description: impl Into<String>,
        program: Program,
        param_types: BTreeMap<String, UepType>,
        cap_ids: &[(String, Effect)],
        registry: &CapabilityRegistry,
        budget_template: BudgetSpec,
        policy_version: u32,
        max_freshness_secs: u64,
    ) -> UepResult<()> {
        let mut deps = Vec::with_capacity(cap_ids.len());
        for (cid, eff) in cap_ids {
            let spec = registry.get_spec(cid).ok_or_else(|| {
                UepError::new(
                    ErrorCode::ValidationError,
                    format!("ExecutionMemory cannot cache unknown capability '{}'", cid),
                )
            })?;
            deps.push(PlanCapabilityDependency {
                cap_id: spec.id.clone(),
                cap_digest: spec.digest(),
                effect: *eff,
                required_scope: spec.required_scope.clone(),
            });
        }
        let plan_id = plan_id.into();
        let tenant_id = tenant_id.into();
        let digest = canonical_plan_digest(&program);
        let key = format!("{}:{}", tenant_id, plan_id);
        self.plans.insert(
            key,
            StoredExecutionPlan {
                plan_id,
                tenant_id,
                description: description.into(),
                program,
                plan_digest: digest,
                param_types,
                cap_dependencies: deps,
                budget_template,
                policy_version,
                stored_at_unix: current_unix_secs(),
                max_freshness_secs: max_freshness_secs.max(1),
                stats: PlanExecStats::default(),
            },
        );
        Ok(())
    }

    /// Retrieves and prepares a cached plan for execution ONLY after revalidating:
    /// 1. Tenant isolation (`entry.tenant_id == principal.tenant`),
    /// 2. Freshness TTL,
    /// 3. Policy epoch floor (`entry.policy_version >= min_policy_version`),
    /// 4. Live capability registry existence & matching `cap_digest`,
    /// 5. Current caller `Principal` permissions & R/W scopes,
    /// 6. Runtime type compatibility of supplied `params`.
    pub fn resolve_for_reuse(
        &self,
        plan_id: &str,
        principal: &Principal,
        params: &BTreeMap<String, Value>,
        registry: &CapabilityRegistry,
        min_policy_version: u32,
    ) -> UepResult<&StoredExecutionPlan> {
        let key = format!("{}:{}", principal.tenant, plan_id);
        let entry = self.plans.get(&key).ok_or_else(|| {
            UepError::new(
                ErrorCode::ReferenceNotFound,
                format!(
                    "Reusable plan '{}' not found for tenant '{}'",
                    plan_id, principal.tenant
                ),
            )
        })?;

        if entry.tenant_id != principal.tenant {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                "Cross-tenant ExecutionMemory access denied",
            ));
        }

        let now = current_unix_secs();
        if now.saturating_sub(entry.stored_at_unix) > entry.max_freshness_secs {
            return Err(UepError::new(
                ErrorCode::ValidationError,
                format!("Cached execution plan '{}' exceeded freshness TTL", plan_id),
            ));
        }

        if entry.policy_version < min_policy_version {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                format!(
                    "Cached plan '{}' policy version {} < current policy {}",
                    plan_id, entry.policy_version, min_policy_version
                ),
            ));
        }

        // Revalidate every capability digest AND caller permission right now!
        for dep in &entry.cap_dependencies {
            let live_spec = registry.get_spec(&dep.cap_id).ok_or_else(|| {
                UepError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "Cached plan '{}' invalidated: capability '{}' removed",
                        plan_id, dep.cap_id
                    ),
                )
            })?;
            if live_spec.digest() != dep.cap_digest {
                return Err(UepError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "Cached plan '{}' invalidated: capability '{}' changed digest",
                        plan_id, dep.cap_id
                    ),
                ));
            }
            if live_spec.effect != dep.effect {
                return Err(UepError::new(
                    ErrorCode::PermissionDenied,
                    format!("Capability '{}' effect changed since caching", dep.cap_id),
                ));
            }
            PermissionEngine::check_capability(principal, live_spec)?;
        }

        // Validate supplied parameter types
        for (pname, expected_ty) in &entry.param_types {
            let val = params.get(pname).ok_or_else(|| {
                UepError::new(
                    ErrorCode::TypeError,
                    format!("Missing parameter '{}' for cached plan '{}'", pname, plan_id),
                )
            })?;
            if !val.uep_type().is_compatible_with(expected_ty) {
                return Err(UepError::new(
                    ErrorCode::TypeError,
                    format!(
                        "Parameter '{}' type mismatch in cached plan '{}'",
                        pname, plan_id
                    ),
                ));
            }
        }

        Ok(entry)
    }

    pub fn record_stats(&mut self, tenant_id: &str, plan_id: &str, elapsed_ms: u64, rows_out: usize) {
        let key = format!("{}:{}", tenant_id, plan_id);
        if let Some(e) = self.plans.get_mut(&key) {
            e.stats.invocations += 1;
            e.stats.total_elapsed_ms += elapsed_ms;
            e.stats.last_rows_out = rows_out;
        }
    }

    pub fn invalidate_capability(&mut self, cap_id: &str) -> usize {
        let before = self.plans.len();
        self.plans
            .retain(|_, p| !p.cap_dependencies.iter().any(|d| d.cap_id == cap_id));
        before - self.plans.len()
    }
}
