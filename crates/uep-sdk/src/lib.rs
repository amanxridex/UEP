//! UEP Native Provider SDK (`uep-sdk`)
//!
//! Enables developers to implement independent, capability-governed UEP providers directly
//! in Rust without MCP, JSON-RPC, OpenAPI generators, or third-party agent frameworks.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use uep_core::ast::Effect;
use uep_core::authority::ExecutionAuthority;
use uep_core::budget::BudgetSpec;
use uep_core::capability::{CapabilityMeta, CapabilitySpec, ParamSpec, Provider};
use uep_core::error::{ErrorCode, UepError, UepResult};
use uep_core::quantum::{sha384_commit, IdentityPublicKey};
use uep_core::security::{PermissionEngine, Principal, TokenAuthority};
use uep_core::value::{UepType, Value};
use uep_transport::tls::MtlsEndpointConfig;
use uep_transport::{ProviderSecurityConfig, ProviderServer, RegistryServer, ServerHandle};

/// Semantic capability hint published by providers for deterministic Semantic Core & Intent Compiler resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SemanticCapKind {
    Retrieve,
    Search,
    Mutate,
    Aggregate,
    Transform,
    Observe,
    Reference,
}

/// Execution provenance record generated for every SDK provider invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderProvenance {
    pub namespace: String,
    pub cap_id: String,
    pub cap_version: String,
    pub locality: String,
    pub source_uri: String,
    pub input_digest: [u8; 48],
    pub data_classification: String,
}

/// Provider health report returned to fabric/control-plane probes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderHealth {
    pub healthy: bool,
    pub namespace: String,
    pub version: String,
    pub locality: String,
    pub active_invocations: u64,
    pub detail: String,
}

/// Per-invocation execution context passed to every UEP SDK capability handler.
pub struct InvocationContext {
    pub cap_id: String,
    pub cap_version: String,
    pub effect: Effect,
    pub principal: Option<Principal>,
    pub authority: Option<ExecutionAuthority>,
    pub budget: BudgetSpec,
    pub deadline_ms: u64,
    pub locality: String,
    cancelled: Arc<AtomicBool>,
    stream_chunks: Mutex<Vec<Value>>,
    provenance_log: Mutex<Vec<ProviderProvenance>>,
}

impl InvocationContext {
    pub fn check_cancelled(&self) -> UepResult<()> {
        if self.cancelled.load(Ordering::SeqCst) {
            return Err(UepError::new(
                ErrorCode::Cancelled,
                format!("Capability '{}' cancelled during execution", self.cap_id),
            )
            .with_retryable(true));
        }
        Ok(())
    }

    pub fn enforce_row_budget(&self, rows: usize) -> UepResult<()> {
        if rows as u64 > self.budget.rows {
            return Err(UepError::new(
                ErrorCode::BudgetExceeded,
                format!(
                    "Provider '{}' exceeded row budget ({} > {})",
                    self.cap_id, rows, self.budget.rows
                ),
            ));
        }
        Ok(())
    }

    pub fn emit_chunk(&self, payload: Value) {
        if let Ok(mut g) = self.stream_chunks.lock() {
            g.push(payload);
        }
    }

    pub fn take_chunks(&self) -> Vec<Value> {
        self.stream_chunks
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default()
    }

    pub fn record_provenance(
        &self,
        source_uri: impl Into<String>,
        classification: impl Into<String>,
        input_digest: [u8; 48],
    ) {
        if let Ok(mut g) = self.provenance_log.lock() {
            g.push(ProviderProvenance {
                namespace: self.cap_id.split('.').next().unwrap_or("unknown").into(),
                cap_id: self.cap_id.clone(),
                cap_version: self.cap_version.clone(),
                locality: self.locality.clone(),
                source_uri: source_uri.into(),
                input_digest,
                data_classification: classification.into(),
            });
        }
    }

    pub fn provenance(&self) -> Vec<ProviderProvenance> {
        self.provenance_log
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

pub type CapHandler = Arc<dyn Fn(&InvocationContext, BTreeMap<String, Value>) -> UepResult<Value> + Send + Sync>;
pub type HealthHandler = Arc<dyn Fn() -> (bool, String) + Send + Sync>;

#[derive(Clone)]
struct RegisteredSdkCap {
    spec: CapabilitySpec,
    meta: CapabilityMeta,
    semantic_kind: SemanticCapKind,
    requires_authority: bool,
    handler: CapHandler,
}

/// Fluent builder defining a single typed UEP capability.
pub struct CapabilityBuilder {
    spec: CapabilitySpec,
    meta: CapabilityMeta,
    semantic_kind: SemanticCapKind,
    requires_authority: bool,
    handler: Option<CapHandler>,
}

impl CapabilityBuilder {
    pub fn read(id: impl Into<String>, version: impl Into<String>, return_type: UepType) -> Self {
        Self::new(id, version, Effect::Read, return_type)
    }

    pub fn write(id: impl Into<String>, version: impl Into<String>, return_type: UepType) -> Self {
        Self::new(id, version, Effect::Write, return_type)
    }

    fn new(
        id: impl Into<String>,
        version: impl Into<String>,
        effect: Effect,
        return_type: UepType,
    ) -> Self {
        let id_s = id.into();
        Self {
            spec: CapabilitySpec {
                id: id_s.clone(),
                version: version.into(),
                effect,
                required_scope: String::new(),
                params: Vec::new(),
                return_type,
                idempotent: effect == Effect::Read,
                summary: format!("{} capability", id_s),
            },
            meta: CapabilityMeta::default(),
            semantic_kind: if effect == Effect::Read {
                SemanticCapKind::Retrieve
            } else {
                SemanticCapKind::Mutate
            },
            requires_authority: effect == Effect::Write,
            handler: None,
        }
    }

    pub fn scope(mut self, scope: impl Into<String>) -> Self {
        self.spec.required_scope = scope.into();
        self
    }

    pub fn summary(mut self, s: impl Into<String>) -> Self {
        self.spec.summary = s.into();
        self
    }

    pub fn idempotent(mut self, flag: bool) -> Self {
        self.spec.idempotent = flag;
        self
    }

    pub fn requires_approval(mut self, flag: bool) -> Self {
        self.meta.requires_approval = flag;
        self
    }

    pub fn require_authority(mut self, flag: bool) -> Self {
        self.requires_authority = flag;
        self
    }

    pub fn semantic_kind(mut self, kind: SemanticCapKind) -> Self {
        self.semantic_kind = kind;
        self
    }

    pub fn tag(mut self, tag: impl Into<String>) -> Self {
        self.meta.tags.push(tag.into());
        self
    }

    pub fn alias(mut self, alias: impl Into<String>) -> Self {
        self.meta.aliases.push(alias.into());
        self
    }

    pub fn param_required(mut self, name: impl Into<String>, ty: UepType) -> Self {
        self.spec.params.push(ParamSpec::required(name, ty));
        self
    }

    pub fn param_optional(mut self, name: impl Into<String>, ty: UepType, default: Value) -> Self {
        self.spec.params.push(ParamSpec::optional(name, ty, default));
        self
    }

    pub fn handler<F>(mut self, f: F) -> Self
    where
        F: Fn(&InvocationContext, BTreeMap<String, Value>) -> UepResult<Value> + Send + Sync + 'static,
    {
        self.handler = Some(Arc::new(f));
        self
    }
}

/// Fluent builder producing an `SdkProvider` ready for embedded runtime OR mTLS network hosting.
pub struct ProviderBuilder {
    namespace: String,
    version: String,
    locality: String,
    default_budget: BudgetSpec,
    pinned_authority_key: Option<IdentityPublicKey>,
    min_policy_version: u32,
    health_check: Option<HealthHandler>,
    caps: BTreeMap<String, RegisteredSdkCap>,
}

impl ProviderBuilder {
    pub fn new(namespace: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            namespace: namespace.into(),
            version: version.into(),
            locality: "local".into(),
            default_budget: BudgetSpec::default(),
            pinned_authority_key: None,
            min_policy_version: 1,
            health_check: None,
            caps: BTreeMap::new(),
        }
    }

    pub fn locality(mut self, region: impl Into<String>) -> Self {
        self.locality = region.into();
        self
    }

    pub fn default_budget(mut self, budget: BudgetSpec) -> Self {
        self.default_budget = budget;
        self
    }

    pub fn enforce_authority(mut self, key: IdentityPublicKey, min_policy_version: u32) -> Self {
        self.pinned_authority_key = Some(key);
        self.min_policy_version = min_policy_version;
        self
    }

    pub fn health_check<F>(mut self, f: F) -> Self
    where
        F: Fn() -> (bool, String) + Send + Sync + 'static,
    {
        self.health_check = Some(Arc::new(f));
        self
    }

    pub fn capability(mut self, builder: CapabilityBuilder) -> UepResult<Self> {
        let handler = builder.handler.ok_or_else(|| {
            UepError::new(
                ErrorCode::ValidationError,
                format!("Capability '{}' registered without handler", builder.spec.id),
            )
        })?;
        if !builder.spec.id.starts_with(&format!("{}.", self.namespace)) {
            return Err(UepError::new(
                ErrorCode::ValidationError,
                format!(
                    "Capability '{}' must share provider namespace '{}.*'",
                    builder.spec.id, self.namespace
                ),
            ));
        }
        let id = builder.spec.id.clone();
        self.caps.insert(
            id,
            RegisteredSdkCap {
                spec: builder.spec,
                meta: builder.meta,
                semantic_kind: builder.semantic_kind,
                requires_authority: builder.requires_authority,
                handler,
            },
        );
        Ok(self)
    }

    pub fn build(self) -> SdkProvider {
        SdkProvider {
            namespace: self.namespace,
            version: self.version,
            locality: self.locality,
            default_budget: self.default_budget,
            pinned_authority_key: self.pinned_authority_key,
            min_policy_version: self.min_policy_version,
            health_check: self.health_check,
            caps: self.caps,
            active_invocations: AtomicU64::new(0),
            cancelled: Arc::new(AtomicBool::new(false)),
            recent_provenance: Mutex::new(Vec::new()),
        }
    }
}

/// Native UEP provider implementation generated by `ProviderBuilder`.
pub struct SdkProvider {
    namespace: String,
    version: String,
    locality: String,
    default_budget: BudgetSpec,
    pinned_authority_key: Option<IdentityPublicKey>,
    min_policy_version: u32,
    health_check: Option<HealthHandler>,
    caps: BTreeMap<String, RegisteredSdkCap>,
    active_invocations: AtomicU64,
    cancelled: Arc<AtomicBool>,
    recent_provenance: Mutex<Vec<ProviderProvenance>>,
}

impl SdkProvider {
    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn locality(&self) -> &str {
        &self.locality
    }

    pub fn semantic_kind(&self, cap_id: &str) -> Option<&SemanticCapKind> {
        self.caps.get(cap_id).map(|c| &c.semantic_kind)
    }

    pub fn cancel_all(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    pub fn clear_cancel(&self) {
        self.cancelled.store(false, Ordering::SeqCst);
    }

    pub fn health(&self) -> ProviderHealth {
        let (ok, msg) = self
            .health_check
            .as_ref()
            .map(|h| h())
            .unwrap_or_else(|| (true, "ok".into()));
        ProviderHealth {
            healthy: ok,
            namespace: self.namespace.clone(),
            version: self.version.clone(),
            locality: self.locality.clone(),
            active_invocations: self.active_invocations.load(Ordering::SeqCst),
            detail: msg,
        }
    }

    pub fn capability_metadata(&self) -> BTreeMap<String, CapabilityMeta> {
        self.caps
            .iter()
            .map(|(k, v)| (k.clone(), v.meta.clone()))
            .collect()
    }

    pub fn recent_provenance(&self) -> Vec<ProviderProvenance> {
        self.recent_provenance
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Invokes a capability with explicit `Principal`, optional signed `ExecutionAuthority`, and deadline/budget checks.
    pub fn invoke_governed(
        &self,
        cap_id: &str,
        mut args: BTreeMap<String, Value>,
        principal: Option<&Principal>,
        authority: Option<&ExecutionAuthority>,
        budget_override: Option<BudgetSpec>,
        deadline_ms: u64,
    ) -> UepResult<Value> {
        let reg = self.caps.get(cap_id).ok_or_else(|| {
            UepError::new(
                ErrorCode::ValidationError,
                format!("Capability '{}' not registered on provider '{}'", cap_id, self.namespace),
            )
        })?;

        // 1. Validate caller principal scope if supplied
        if let Some(p) = principal {
            PermissionEngine::check_capability(p, &reg.spec)?;
        }

        // 2. Validate pinned cryptographic ExecutionAuthority when required
        if let Some(ref pk) = self.pinned_authority_key {
            if reg.requires_authority || authority.is_some() {
                let auth = authority.ok_or_else(|| {
                    UepError::new(
                        ErrorCode::Unauthenticated,
                        format!("Capability '{}' requires signed ExecutionAuthority", cap_id),
                    )
                })?;
                if let Some(p) = principal {
                    auth.verify_envelope_only(pk, self.min_policy_version, &p.id, &p.tenant)?;
                } else {
                    auth.verify_envelope_only(pk, self.min_policy_version, &auth.client_id, &auth.tenant_id)?;
                }
                let scopes = if reg.spec.required_scope.is_empty() {
                    Vec::new()
                } else {
                    vec![reg.spec.required_scope.clone()]
                };
                auth.authorize_capability_call(&self.namespace, cap_id, reg.spec.effect, &scopes)?;
            }
        }

        // 3. Input schema validation + default injection
        for p in &reg.spec.params {
            match args.get(&p.name) {
                Some(val) => {
                    let actual_ty = val.uep_type();
                    if !actual_ty.is_compatible_with(&p.ty) {
                        return Err(UepError::new(
                            ErrorCode::TypeError,
                            format!(
                                "Parameter '{}' expects {:?}, got {:?}",
                                p.name, p.ty, actual_ty
                            ),
                        ));
                    }
                }
                None if p.required => {
                    return Err(UepError::new(
                        ErrorCode::TypeError,
                        format!("Missing required parameter '{}' for '{}'", p.name, cap_id),
                    ));
                }
                None => {
                    if let Some(def) = &p.default {
                        args.insert(p.name.clone(), def.clone());
                    }
                }
            }
        }

        let input_bytes = format!("{:?}", args).into_bytes();
        let input_digest = sha384_commit(b"UEP-SDK-IN-V1", &[input_bytes.as_slice()]);

        let budget = match budget_override {
            Some(ov) => self.default_budget.clamp_min(&ov),
            None => self.default_budget,
        };
        let ctx = InvocationContext {
            cap_id: reg.spec.id.clone(),
            cap_version: reg.spec.version.clone(),
            effect: reg.spec.effect,
            principal: principal.cloned(),
            authority: authority.cloned(),
            budget,
            deadline_ms,
            locality: self.locality.clone(),
            cancelled: self.cancelled.clone(),
            stream_chunks: Mutex::new(Vec::new()),
            provenance_log: Mutex::new(Vec::new()),
        };
        ctx.check_cancelled()?;

        self.active_invocations.fetch_add(1, Ordering::SeqCst);
        let res = (reg.handler)(&ctx, args);
        self.active_invocations.fetch_sub(1, Ordering::SeqCst);

        let value = res?;
        // 4. Output type & row budget validation
        let actual_ret = value.uep_type();
        if !actual_ret.is_compatible_with(&reg.spec.return_type) {
            return Err(UepError::new(
                ErrorCode::TypeError,
                format!(
                    "Provider '{}' return mismatch: expected {:?}, got {:?}",
                    cap_id, reg.spec.return_type, actual_ret
                ),
            ));
        }
        ctx.enforce_row_budget(value.row_count())?;

        // Record default provenance if handler didn't add specific source entries
        let mut prov = ctx.provenance();
        if prov.is_empty() {
            prov.push(ProviderProvenance {
                namespace: self.namespace.clone(),
                cap_id: reg.spec.id.clone(),
                cap_version: reg.spec.version.clone(),
                locality: self.locality.clone(),
                source_uri: format!("uep://{}/{}", self.namespace, reg.spec.id),
                input_digest,
                data_classification: if reg.spec.effect == Effect::Write {
                    "mutating".into()
                } else {
                    "read_only".into()
                },
            });
        }
        if let Ok(mut g) = self.recent_provenance.lock() {
            g.extend(prov);
            if g.len() > 256 {
                let excess = g.len() - 256;
                g.drain(..excess);
            }
        }
        Ok(value)
    }

    /// Hosts this SDK provider over mutually authenticated Hybrid PQ TLS 1.3 (`Phase 4A`).
    pub fn serve_mtls(
        self: Arc<Self>,
        bind_addr: &str,
        security: Arc<ProviderSecurityConfig>,
        mtls: Arc<MtlsEndpointConfig>,
    ) -> UepResult<Arc<ServerHandle>> {
        let srv = ProviderServer::bind_mtls(bind_addr, self, security, mtls)?;
        Ok(srv.spawn())
    }

    /// Hosts this SDK provider on plain TCP (local dev/tests only).
    pub fn serve_tcp(self: Arc<Self>, bind_addr: &str) -> UepResult<Arc<ServerHandle>> {
        let srv = ProviderServer::bind(bind_addr, self)?;
        Ok(srv.spawn())
    }
}

impl Provider for SdkProvider {
    fn namespace(&self) -> &str {
        &self.namespace
    }

    fn capabilities(&self) -> Vec<CapabilitySpec> {
        self.caps.values().map(|c| c.spec.clone()).collect()
    }

    fn invoke(&self, cap_id: &str, args: BTreeMap<String, Value>) -> UepResult<Value> {
        self.invoke_governed(cap_id, args, None, None, None, self.default_budget.ms)
    }
}

// ============================================================================
// Provider SDK Conformance Verifier (Self-contained conformance suite)
// ============================================================================

#[derive(Debug, Clone)]
pub struct ProviderConformanceReport {
    pub namespace: String,
    pub capability_count: usize,
    pub checks_passed: usize,
    pub verified_properties: Vec<String>,
}

/// Runs the official UEP Native Provider SDK conformance contract against any `SdkProvider`.
pub fn verify_provider_conformance(provider: &SdkProvider) -> UepResult<ProviderConformanceReport> {
    let mut passed = 0usize;
    let mut props = Vec::new();

    // 1. Health endpoint must report provider namespace cleanly
    let h = provider.health();
    if h.namespace != provider.namespace() {
        return Err(UepError::new(
            ErrorCode::ValidationError,
            "Provider health namespace mismatch",
        ));
    }
    passed += 1;
    props.push("health_reporting".into());

    // 2. Every capability must have valid dotted ID, unique names, and valid semver-like string
    let caps = provider.capabilities();
    if caps.is_empty() {
        return Err(UepError::new(
            ErrorCode::ValidationError,
            "Provider must expose at least one capability",
        ));
    }
    let mut seen = BTreeSet::new();
    for spec in &caps {
        if !spec.id.starts_with(&format!("{}.", provider.namespace())) || spec.version.is_empty() {
            return Err(UepError::new(
                ErrorCode::ValidationError,
                format!("Invalid capability contract '{}'", spec.id),
            ));
        }
        if !seen.insert(spec.id.clone()) {
            return Err(UepError::new(
                ErrorCode::ValidationError,
                format!("Duplicate capability '{}'", spec.id),
            ));
        }
    }
    passed += 1;
    props.push("capability_identity_and_versioning".into());

    // 3. Unknown capability invocation must fail cleanly
    let err_unk = provider
        .invoke(&format!("{}.__nonexistent__", provider.namespace()), BTreeMap::new())
        .unwrap_err();
    if err_unk.code != ErrorCode::ValidationError {
        return Err(UepError::new(
            ErrorCode::ValidationError,
            "Expected ValidationError on unknown capability",
        ));
    }
    passed += 1;
    props.push("unknown_capability_rejected".into());

    // 4. Required parameters, type validation, & mandatory ExecutionAuthority gating
    for spec in &caps {
        let needs_cea = provider.pinned_authority_key.is_some()
            && provider.caps.get(&spec.id).map_or(false, |c| c.requires_authority);
        if needs_cea {
            let unauth = provider.invoke(&spec.id, BTreeMap::new()).unwrap_err();
            if unauth.code != ErrorCode::Unauthenticated {
                return Err(UepError::new(
                    ErrorCode::ValidationError,
                    format!("Authority-gated capability '{}' did not reject unsigned call with Unauthenticated", spec.id),
                ));
            }
            continue;
        }
        if let Some(req_param) = spec.params.iter().find(|p| p.required) {
            let miss = provider.invoke(&spec.id, BTreeMap::new()).unwrap_err();
            if miss.code != ErrorCode::TypeError {
                return Err(UepError::new(
                    ErrorCode::ValidationError,
                    format!("Missing required param on '{}' did not return TypeError", spec.id),
                ));
            }
            let wrong_val = match req_param.ty {
                UepType::Int => Value::Text("bad_int".into()),
                _ => Value::Int(-999),
            };
            let mut bad_args = BTreeMap::new();
            bad_args.insert(req_param.name.clone(), wrong_val);
            let bad_ty = provider.invoke(&spec.id, bad_args).unwrap_err();
            if bad_ty.code != ErrorCode::TypeError {
                return Err(UepError::new(
                    ErrorCode::ValidationError,
                    format!("Type mismatch on '{}' did not return TypeError", spec.id),
                ));
            }
        }
    }
    passed += 1;
    props.push("input_type_required_param_and_authority_validation".into());

    // 5. Scope enforcement for read-only principal against Write capabilities
    let empty_principal = Principal::new("no_scopes", "test_tenant", Vec::<String>::new());
    for spec in &caps {
        if !spec.required_scope.is_empty() {
            let err = provider
                .invoke_governed(&spec.id, BTreeMap::new(), Some(&empty_principal), None, None, 1000)
                .unwrap_err();
            if err.code != ErrorCode::PermissionDenied {
                return Err(UepError::new(
                    ErrorCode::ValidationError,
                    format!("Unscoped caller was not denied on '{}'", spec.id),
                ));
            }
        }
    }
    passed += 1;
    props.push("scope_and_effect_enforcement".into());

    // 6. Cooperative cancellation propagation
    provider.cancel_all();
    if let Some(first) = caps.iter().find(|spec| {
        !(provider.pinned_authority_key.is_some()
            && provider.caps.get(&spec.id).map_or(false, |c| c.requires_authority))
    }) {
        let mut dummy = BTreeMap::new();
        for p in &first.params {
            if p.required {
                dummy.insert(
                    p.name.clone(),
                    match p.ty {
                        UepType::Text => Value::Text("x".into()),
                        UepType::Int => Value::Int(1),
                        UepType::Float => Value::Float(1.0),
                        UepType::Bool => Value::Bool(true),
                        _ => Value::Null,
                    },
                );
            }
        }
        let cerr = provider.invoke(&first.id, dummy).unwrap_err();
        if cerr.code != ErrorCode::Cancelled {
            provider.clear_cancel();
            return Err(UepError::new(
                ErrorCode::ValidationError,
                "Cancelled provider failed to abort with Cancelled",
            ));
        }
    }
    provider.clear_cancel();
    passed += 1;
    props.push("cancellation_propagation".into());

    let _unused: Option<(&RegistryServer, &TokenAuthority)> = None;
    Ok(ProviderConformanceReport {
        namespace: provider.namespace().into(),
        capability_count: caps.len(),
        checks_passed: passed,
        verified_properties: props,
    })
}
