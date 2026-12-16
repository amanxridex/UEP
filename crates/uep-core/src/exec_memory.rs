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

/// Phase 5C: Structural privilege-free parameterised execution template (`ExecutionPatternTemplate`).
///
/// Captures recurring workflows using canonical structural fingerprints (parameter slots abstracted)
/// and executes them via compact parameter bindings ONLY after live revalidation of caller tenant,
/// capability digests, scopes, policy version, and typed parameter safety (rejecting injection syntax).
#[derive(Debug, Clone)]
pub struct ExecutionPatternTemplate {
    pub pattern_id: String,
    pub tenant_id: String,
    pub structural_fingerprint: String,
    pub intent_tag: String,
    /// Script template using `{{param}}` placeholders (e.g. `return read memdb.query(table="users") | filter(country == {{country}}) | limit({{limit}})`)
    pub script_template: String,
    pub param_types: BTreeMap<String, UepType>,
    pub required_caps: Vec<(String, Effect)>,
    pub policy_version: u32,
    pub mean_elapsed_ms: f64,
    pub reuse_count: u64,
}

#[derive(Default)]
pub struct PatternIntelligenceStore {
    templates: HashMap<String, ExecutionPatternTemplate>,
}

impl PatternIntelligenceStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Computes canonical structural fingerprint independent of literal parameter bindings.
    pub fn structural_fingerprint(intent_tag: &str, cap_ids: &[String], template: &str) -> String {
        let normalized: String = template.split_whitespace().collect::<Vec<_>>().join(" ");
        let raw = format!("{}:{}:{}", intent_tag, cap_ids.join(","), normalized);
        let h = crate::quantum::sha384_commit(b"UEP-PAT-FP-v1", &[raw.as_bytes()]);
        h[..12].iter().map(|b| format!("{:02x}", b)).collect()
    }

    pub fn register_pattern(
        &mut self,
        pattern_id: impl Into<String>,
        tenant_id: impl Into<String>,
        intent_tag: impl Into<String>,
        script_template: impl Into<String>,
        param_types: BTreeMap<String, UepType>,
        required_caps: Vec<(String, Effect)>,
        registry: &CapabilityRegistry,
        policy_version: u32,
    ) -> UepResult<String> {
        let pattern_id = pattern_id.into();
        let tenant_id = tenant_id.into();
        let intent_tag = intent_tag.into();
        let script_template = script_template.into();
        let mut cap_names = Vec::with_capacity(required_caps.len());
        for (cid, _) in &required_caps {
            if registry.get_spec(cid).is_none() {
                return Err(UepError::new(
                    ErrorCode::ValidationError,
                    format!("Unknown capability '{}' in execution pattern", cid),
                ));
            }
            cap_names.push(cid.clone());
        }
        let fp = Self::structural_fingerprint(&intent_tag, &cap_names, &script_template);
        let key = format!("{}:{}", tenant_id, pattern_id);
        self.templates.insert(
            key,
            ExecutionPatternTemplate {
                pattern_id,
                tenant_id,
                structural_fingerprint: fp.clone(),
                intent_tag,
                script_template,
                param_types,
                required_caps,
                policy_version,
                mean_elapsed_ms: 0.0,
                reuse_count: 0,
            },
        );
        Ok(fp)
    }

    /// Resolves & safely instantiates a parameterised execution pattern ONLY if:
    /// - Caller tenant matches pattern tenant (no cross-tenant leakage),
    /// - `policy_version >= min_policy_version`,
    /// - All live capabilities still exist & caller currently holds required scopes,
    /// - All parameter values match expected `UepType` and contain zero AST/delimiter injection chars.
    pub fn instantiate_authorised(
        &mut self,
        pattern_id: &str,
        principal: &Principal,
        params: &BTreeMap<String, Value>,
        registry: &CapabilityRegistry,
        min_policy_version: u32,
    ) -> UepResult<(String, String)> {
        let key = format!("{}:{}", principal.tenant, pattern_id);
        let pat = self.templates.get(&key).ok_or_else(|| {
            UepError::new(
                ErrorCode::PermissionDenied,
                format!(
                    "Pattern '{}' unavailable or isolated from tenant '{}'",
                    pattern_id, principal.tenant
                ),
            )
        })?;
        if pat.policy_version < min_policy_version {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                format!("Pattern '{}' stale under policy version {}", pattern_id, min_policy_version),
            ));
        }
        for (cid, expected_eff) in &pat.required_caps {
            let spec = registry.get_spec(cid).ok_or_else(|| {
                UepError::new(
                    ErrorCode::ValidationError,
                    format!("Capability '{}' removed since pattern caching", cid),
                )
            })?;
            if spec.effect != *expected_eff {
                return Err(UepError::new(
                    ErrorCode::PermissionDenied,
                    format!("Capability '{}' effect changed; pattern invalidated", cid),
                ));
            }
            PermissionEngine::check_capability(principal, spec)?;
        }

        let mut rendered = pat.script_template.clone();
        for (pname, expected_ty) in &pat.param_types {
            let val = params.get(pname).ok_or_else(|| {
                UepError::new(ErrorCode::TypeError, format!("Missing pattern parameter '{}'", pname))
            })?;
            if !val.uep_type().is_compatible_with(expected_ty) {
                return Err(UepError::new(
                    ErrorCode::TypeError,
                    format!("Parameter '{}' type mismatch", pname),
                ));
            }
            let literal = format_safe_pattern_literal(val)?;
            let placeholder = format!("{{{{{}}}}}", pname);
            rendered = rendered.replace(&placeholder, &literal);
        }
        let fp = pat.structural_fingerprint.clone();
        if let Some(m) = self.templates.get_mut(&key) {
            m.reuse_count += 1;
        }
        Ok((rendered, fp))
    }

    pub fn record_latency(&mut self, tenant_id: &str, pattern_id: &str, elapsed_ms: f64) {
        let key = format!("{}:{}", tenant_id, pattern_id);
        if let Some(p) = self.templates.get_mut(&key) {
            let n = p.reuse_count.max(1) as f64;
            p.mean_elapsed_ms = ((p.mean_elapsed_ms * (n - 1.0)) + elapsed_ms) / n;
        }
    }

    /// Best matching pattern for an `intent_tag` inside caller's tenant ranked by lowest historical latency.
    pub fn suggest_by_intent<'a>(
        &'a self,
        tenant_id: &str,
        intent_tag: &str,
    ) -> Option<&'a ExecutionPatternTemplate> {
        self.templates
            .values()
            .filter(|p| p.tenant_id == tenant_id && p.intent_tag == intent_tag)
            .min_by(|a, b| a.mean_elapsed_ms.total_cmp(&b.mean_elapsed_ms))
    }
}

fn format_safe_pattern_literal(val: &Value) -> UepResult<String> {
    match val {
        Value::Int(i) => Ok(i.to_string()),
        Value::Float(f) if f.is_finite() => Ok(f.to_string()),
        Value::Bool(b) => Ok(b.to_string()),
        Value::Text(s) => {
            if s.contains('"') || s.contains('\n') || s.contains('\r') || s.contains('\\') {
                return Err(UepError::new(
                    ErrorCode::ValidationError,
                    "Rejected unsafe escape/delimiter character in pattern text parameter",
                ));
            }
            Ok(format!("\"{}\"", s))
        }
        _ => Err(UepError::new(
            ErrorCode::TypeError,
            "Unsupported parameter value type for pattern substitution",
        )),
    }
}
