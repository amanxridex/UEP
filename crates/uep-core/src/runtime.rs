//! Top-level UEP Runtime orchestrator, wave-parallel executor, and session manager.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, RwLock};
use std::thread;

fn fnv1a64(s: &str) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for &b in s.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

type PoolJob = Box<dyn FnOnce() + Send + 'static>;

struct PoolQueue {
    jobs: VecDeque<PoolJob>,
    shutdown: bool,
}

/// Persistent pre-warmed worker pool eliminating per-query OS `CreateThread` churn
/// on parallel multi-branch DAG plans without introducing `unsafe` lifetime casts.
pub struct RuntimeWorkerPool {
    state: Arc<(Mutex<PoolQueue>, Condvar)>,
    threads: Vec<thread::JoinHandle<()>>,
}

impl RuntimeWorkerPool {
    fn new(workers: usize) -> Self {
        let state = Arc::new((
            Mutex::new(PoolQueue {
                jobs: VecDeque::with_capacity(64),
                shutdown: false,
            }),
            Condvar::new(),
        ));
        let mut threads = Vec::with_capacity(workers);
        for _ in 0..workers {
            let st = state.clone();
            threads.push(thread::spawn(move || {
                loop {
                    let job = {
                        let (lock, cv) = &*st;
                        let mut guard = match lock.lock() {
                            Ok(g) => g,
                            Err(_) => return,
                        };
                        while guard.jobs.is_empty() && !guard.shutdown {
                            guard = match cv.wait(guard) {
                                Ok(g) => g,
                                Err(_) => return,
                            };
                        }
                        if guard.shutdown && guard.jobs.is_empty() {
                            return;
                        }
                        guard.jobs.pop_front()
                    };
                    if let Some(j) = job {
                        j();
                    }
                }
            }));
        }
        Self { state, threads }
    }

    fn submit(&self, job: PoolJob) {
        let (lock, cv) = &*self.state;
        if let Ok(mut g) = lock.lock() {
            g.jobs.push_back(job);
            cv.notify_one();
        }
    }
}

impl Drop for RuntimeWorkerPool {
    fn drop(&mut self) {
        let (lock, cv) = &*self.state;
        if let Ok(mut g) = lock.lock() {
            g.shutdown = true;
            cv.notify_all();
        }
        for h in self.threads.drain(..) {
            let _ = h.join();
        }
    }
}

use crate::ast::*;
use crate::authority::{canonical_plan_digest, inspect_program_requirements, ExecutionAuthority};
use crate::budget::BudgetController;
use crate::capability::{
    CapabilityRegistry, DisclosureLevel, ProgressiveCapability, Provider,
};
use crate::error::{ErrorCode, UepError, UepResult};
use crate::parser::parse_program;
use crate::planner::{ExecutionPlan, Planner};
use crate::protocol::*;
use crate::quantum::{current_unix_secs, IdentityKeyPair, IdentityPublicKey, ReplayCache};
use crate::receipts::{
    commit_inputs, commit_output, AuthDecision, ExecutionReceipt, MerkleAuditLog, ReceiptIssueSpec,
    ReceiptOutcome, ReceiptResources,
};
use crate::refs::{ReferenceManager, ReferencePolicy};
use crate::security::{AuditLogger, Principal, RateLimiter, TokenAuthority};
use crate::transforms::{
    apply_pipe, deref_if_needed, eval_binary, eval_unary, execute_compare, execute_join,
    TrackedValue,
};
use crate::types::TypeChecker;
use crate::validator::Validator;
use crate::value::{RefHandle, UepType, Value};

#[derive(Debug, Clone)]
struct Session {
    id: String,
    principal: Principal,
    _codec: CodecKind,
}

#[derive(Debug, Clone)]
struct AsyncExecutionState {
    controller: Arc<BudgetController>,
    response: Arc<RwLock<Option<ExecuteResponse>>>,
}

type CompiledPlanEntry = Arc<(Program, ExecutionPlan)>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeMemoryStats {
    pub active_refs: usize,
    pub plan_cache_entries: usize,
    pub idempotency_entries: usize,
    pub async_job_entries: usize,
    pub active_sessions: usize,
    pub audit_retained: usize,
    pub audit_total_recorded: u64,
    pub audit_evicted: u64,
}

/// Core UEP Runtime coordinating auth, discovery, compilation, parallel execution, and refs.
pub struct UepRuntime {
    registry: Arc<RwLock<CapabilityRegistry>>,
    registry_snap: Arc<RwLock<Arc<CapabilityRegistry>>>,
    plan_cache: Arc<RwLock<HashMap<(u64, u64), CompiledPlanEntry>>>,
    worker_pool: Arc<RuntimeWorkerPool>,
    refs: Arc<ReferenceManager>,
    tokens: RwLock<HashMap<String, Principal>>,
    token_authority: Option<Arc<TokenAuthority>>,
    rate_limiter: Option<Arc<RateLimiter>>,
    audit: Arc<AuditLogger>,
    sessions: RwLock<HashMap<String, Session>>,
    idempotency_cache: RwLock<HashMap<String, (ExecuteResponse, bool)>>,
    async_jobs: RwLock<HashMap<String, AsyncExecutionState>>,
    seq: AtomicU64,
    auto_offload_rows: Option<usize>,
}

impl UepRuntime {
    pub fn new(ref_policy: ReferencePolicy) -> Self {
        let reg = CapabilityRegistry::new();
        let snap = Arc::new(reg.clone());
        let workers = thread::available_parallelism()
            .map(|p| p.get())
            .unwrap_or(4)
            .clamp(2, 6);
        Self {
            registry: Arc::new(RwLock::new(reg)),
            registry_snap: Arc::new(RwLock::new(snap)),
            plan_cache: Arc::new(RwLock::new(HashMap::with_capacity(64))),
            worker_pool: Arc::new(RuntimeWorkerPool::new(workers)),
            refs: Arc::new(ReferenceManager::new(ref_policy)),
            tokens: RwLock::new(HashMap::new()),
            token_authority: None,
            rate_limiter: None,
            audit: Arc::new(AuditLogger::new()),
            sessions: RwLock::new(HashMap::new()),
            idempotency_cache: RwLock::new(HashMap::new()),
            async_jobs: RwLock::new(HashMap::new()),
            seq: AtomicU64::new(1),
            auto_offload_rows: None,
        }
    }

    pub fn with_auto_offload_rows(mut self, max_inline_rows: usize) -> Self {
        self.auto_offload_rows = Some(max_inline_rows);
        self
    }

    pub fn with_token_authority(mut self, auth: Arc<TokenAuthority>) -> Self {
        self.token_authority = Some(auth);
        self
    }

    pub fn with_rate_limiter(mut self, limiter: Arc<RateLimiter>) -> Self {
        self.rate_limiter = Some(limiter);
        self
    }

    pub fn audit_log(&self) -> Arc<AuditLogger> {
        self.audit.clone()
    }

    pub fn register_provider(&mut self, provider: Arc<dyn Provider>) -> UepResult<()> {
        let mut reg = self.registry.write().map_err(|_| {
            UepError::new(ErrorCode::ProviderError, "Registry lock poisoned")
        })?;
        reg.register_provider(provider)?;
        if let Ok(mut snap) = self.registry_snap.write() {
            *snap = Arc::new(reg.clone());
        }
        if let Ok(mut pc) = self.plan_cache.write() {
            pc.clear();
        }
        Ok(())
    }

    pub fn upsert_provider(&self, provider: Arc<dyn Provider>) -> UepResult<u64> {
        let mut reg = self.registry.write().map_err(|_| {
            UepError::new(ErrorCode::ProviderError, "Registry lock poisoned")
        })?;
        reg.upsert_provider(provider)?;
        let rev = reg.revision();
        if let Ok(mut snap) = self.registry_snap.write() {
            *snap = Arc::new(reg.clone());
        }
        if let Ok(mut pc) = self.plan_cache.write() {
            pc.clear();
        }
        Ok(rev)
    }

    pub fn register_token(&self, token: impl Into<String>, principal: Principal) -> UepResult<()> {
        let mut guard = self.tokens.write().map_err(|_| {
            UepError::new(ErrorCode::ProviderError, "Token store poisoned")
        })?;
        guard.insert(token.into(), principal);
        Ok(())
    }

    pub fn registry_snapshot(&self) -> UepResult<Arc<CapabilityRegistry>> {
        self.registry_snap
            .read()
            .map(|g| g.clone())
            .map_err(|_| UepError::new(ErrorCode::ProviderError, "Registry snapshot lock poisoned"))
    }

    pub fn handshake(&self, req: HandshakeRequest) -> UepResult<HandshakeAck> {
        if !req.supported_versions.iter().any(|v| v == PROTOCOL_VERSION) {
            return Err(UepError::new(
                ErrorCode::UnsupportedVersion,
                format!("Client does not support UEP {}", PROTOCOL_VERSION),
            ));
        }

        let principal = {
            let guard = self.tokens.read().map_err(|_| {
                UepError::new(ErrorCode::ProviderError, "Token store poisoned")
            })?;
            if let Some(p) = guard.get(&req.auth_token) {
                p.clone()
            } else if let Some(ref auth) = self.token_authority {
                auth.verify_token(&req.auth_token)?
            } else {
                self.audit.record(
                    "anonymous",
                    "unknown",
                    "handshake",
                    &req.client_id,
                    "unauthenticated",
                );
                return Err(UepError::new(
                    ErrorCode::Unauthenticated,
                    "Invalid authentication token",
                ));
            }
        };

        let session_id = req
            .session_id
            .unwrap_or_else(|| format!("sess_{}", self.seq.fetch_add(1, Ordering::Relaxed)));
        let (manifest_digest, _rev) = {
            let reg = self.registry.read().map_err(|_| {
                UepError::new(ErrorCode::ProviderError, "Registry lock poisoned")
            })?;
            (reg.scoped_digest(&principal), reg.revision())
        };
        let granted_scopes: Vec<String> = principal.scopes.iter().cloned().collect();
        let principal_id = principal.id.clone();
        let tenant = principal.tenant.clone();

        let session = Session {
            id: session_id.clone(),
            principal,
            _codec: req.requested_codec,
        };
        if let Ok(mut guard) = self.sessions.write() {
            if guard.len() >= 4_096 && !guard.contains_key(&session_id) {
                return Err(UepError::new(
                    ErrorCode::BudgetExceeded,
                    "Active session capacity (4096) reached; close idle sessions before creating new ones",
                ));
            }
            guard.insert(session_id.clone(), session);
        }
        self.audit.record(&principal_id, &tenant, "handshake", &session_id, "ok");

        Ok(HandshakeAck {
            session_id,
            negotiated_version: PROTOCOL_VERSION.to_string(),
            negotiated_codec: req.requested_codec,
            principal_id,
            granted_scopes,
            manifest_digest,
        })
    }

    pub fn discover(&self, req: DiscoverRequest) -> UepResult<DiscoverResponse> {
        let session = self.get_session(&req.session_id)?;
        let reg = self.registry.read().map_err(|_| {
            UepError::new(ErrorCode::ProviderError, "Registry lock poisoned")
        })?;
        let (digest, unchanged, capabilities) = reg.discover(
            &session.principal,
            req.namespace.as_deref(),
            req.query.as_deref(),
            req.effect,
            req.known_digest.as_deref(),
        );
        self.audit.record(
            &session.principal.id,
            &session.principal.tenant,
            "discover",
            req.query.as_deref().unwrap_or("*"),
            if unchanged { "cache_hit" } else { "ok" },
        );
        Ok(DiscoverResponse {
            manifest_digest: digest,
            unchanged,
            capabilities,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn discover_adaptive(
        &self,
        session_id: &str,
        namespace: Option<&str>,
        query: Option<&str>,
        effect: Option<Effect>,
        known_digest: Option<&str>,
        disclosure: DisclosureLevel,
        limit: usize,
        include_dependencies: bool,
    ) -> UepResult<(String, u64, bool, Vec<ProgressiveCapability>)> {
        let session = self.get_session(session_id)?;
        let reg = self.registry.read().map_err(|_| {
            UepError::new(ErrorCode::ProviderError, "Registry lock poisoned")
        })?;
        let rev = reg.revision();
        let (digest, unchanged, caps) = reg.discover_adaptive(
            &session.principal,
            namespace,
            query,
            effect,
            known_digest,
            disclosure,
            limit,
            include_dependencies,
        );
        Ok((digest, rev, unchanged, caps))
    }

    pub fn manifest_revision(&self) -> u64 {
        self.registry.read().map(|r| r.revision()).unwrap_or(0)
    }

    pub fn inspect_ref(&self, session_id: &str, ref_id: &str) -> UepResult<RefHandle> {
        let session = self.get_session(session_id)?;
        self.refs.inspect(&session.principal, ref_id)
    }

    pub fn drop_ref(&self, session_id: &str, ref_id: &str) -> UepResult<bool> {
        let session = self.get_session(session_id)?;
        self.refs.drop_ref(&session.principal, ref_id)
    }

    pub fn close_session(&self, session_id: &str) -> UepResult<usize> {
        let session = {
            let mut guard = self.sessions.write().map_err(|_| {
                UepError::new(ErrorCode::ProviderError, "Session store poisoned")
            })?;
            guard.remove(session_id).ok_or_else(|| {
                UepError::new(ErrorCode::Unauthenticated, "Unknown session")
            })?
        };
        if let Ok(mut idem) = self.idempotency_cache.write() {
            let prefix = format!("{}:", session_id);
            idem.retain(|k, _| !k.starts_with(&prefix));
        }
        Ok(self.refs.drop_session_refs(&session.principal.id, session_id))
    }

    pub fn refs_active_count(&self) -> usize {
        self.refs.active_count()
    }

    /// Snapshot of runtime cache/buffer retention counts for endurance leak auditing.
    pub fn memory_stats(&self) -> RuntimeMemoryStats {
        RuntimeMemoryStats {
            active_refs: self.refs.active_count(),
            plan_cache_entries: self.plan_cache.read().map(|g| g.len()).unwrap_or(0),
            idempotency_entries: self.idempotency_cache.read().map(|g| g.len()).unwrap_or(0),
            async_job_entries: self.async_jobs.read().map(|g| g.len()).unwrap_or(0),
            active_sessions: self.sessions.read().map(|g| g.len()).unwrap_or(0),
            audit_retained: self.audit.retained_len(),
            audit_total_recorded: self.audit.total_recorded(),
            audit_evicted: self.audit.evicted_entries(),
        }
    }

    /// Registers a session established via an out-of-band UEP Quantum Handshake
    /// and returns the caller-scoped manifest digest.
    pub fn register_quantum_session(
        &self,
        session_id: String,
        principal: Principal,
        codec: CodecKind,
    ) -> UepResult<String> {
        let pid = principal.id.clone();
        let tenant = principal.tenant.clone();
        let manifest_digest = self
            .registry
            .read()
            .map(|r| r.scoped_digest(&principal))
            .unwrap_or_default();
        if let Ok(mut guard) = self.sessions.write() {
            if guard.len() >= 4_096 && !guard.contains_key(&session_id) {
                return Err(UepError::new(
                    ErrorCode::BudgetExceeded,
                    "Active session capacity (4096) reached",
                ));
            }
            guard.insert(
                session_id.clone(),
                Session {
                    id: session_id.clone(),
                    principal,
                    _codec: codec,
                },
            );
        }
        self.audit
            .record(&pid, &tenant, "quantum_handshake", &session_id, "ok");
        Ok(manifest_digest)
    }

    /// Executes an authorized request under full Quantum Guard enforcement:
    /// verifies the PQ-signed `ExecutionAuthority` against the parsed AST digest,
    /// provider namespaces, capabilities, R/W effects, data/ref scopes, budget ceiling,
    /// and replay nonce, executes the workflow, emits an ML-DSA signed `ExecutionReceipt`,
    /// and appends the verified receipt into `audit_log`.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_with_quantum_guard(
        &self,
        req: ExecuteRequest,
        authority: &ExecutionAuthority,
        trusted_authority_key: &IdentityPublicKey,
        receipt_signer: &IdentityKeyPair,
        min_policy_version: u32,
        replay_cache: &mut ReplayCache,
        audit_log: &mut MerkleAuditLog,
    ) -> (ExecuteResponse, UepResult<ExecutionReceipt>) {
        let started_ms = current_unix_secs() * 1000;
        let exec_id = format!("qexec_{}", self.seq.fetch_add(1, Ordering::Relaxed));

        let session = match self.get_session(&req.session_id) {
            Ok(s) => s,
            Err(err) => {
                let resp = failed_response(&req.request_id, &exec_id, err, ExecutionMetrics::default());
                let dummy_digest = [0u8; 48];
                let r = Self::build_receipt(
                    &resp,
                    &req,
                    dummy_digest,
                    Vec::new(),
                    AuthDecision::Denied,
                    Some(authority.authority_digest()),
                    min_policy_version,
                    started_ms,
                    receipt_signer,
                    audit_log,
                );
                return (resp, r);
            }
        };

        let program = match parse_program(&req.script) {
            Ok(p) => p,
            Err(err) => {
                let resp = failed_response(&req.request_id, &exec_id, err, ExecutionMetrics::default());
                let r = Self::build_receipt(
                    &resp,
                    &req,
                    authority.plan_digest,
                    Vec::new(),
                    AuthDecision::Denied,
                    Some(authority.authority_digest()),
                    min_policy_version,
                    started_ms,
                    receipt_signer,
                    audit_log,
                );
                return (resp, r);
            }
        };

        let plan_digest = canonical_plan_digest(&program);
        let requested_budget = match (&req.budget_override, &program.budget) {
            (Some(ov), Some(ast_b)) => session
                .principal
                .budget_ceiling
                .clamp_min(ov)
                .apply_ast(ast_b),
            (Some(ov), None) => session.principal.budget_ceiling.clamp_min(ov),
            (None, Some(ast_b)) => session.principal.budget_ceiling.apply_ast(ast_b),
            (None, None) => session.principal.budget_ceiling,
        };

        let reg_guard = match self.registry.read() {
            Ok(g) => g,
            Err(_) => {
                let err = UepError::new(ErrorCode::ProviderError, "Registry lock poisoned");
                let resp = failed_response(&req.request_id, &exec_id, err, ExecutionMetrics::default());
                let r = Self::build_receipt(
                    &resp,
                    &req,
                    plan_digest,
                    Vec::new(),
                    AuthDecision::Denied,
                    Some(authority.authority_digest()),
                    min_policy_version,
                    started_ms,
                    receipt_signer,
                    audit_log,
                );
                return (resp, r);
            }
        };

        let (invocations, _) = inspect_program_requirements(&program);
        let mut cap_specs = Vec::new();
        let mut provider_ids = Vec::new();
        for inv in &invocations {
            if let Some(spec) = reg_guard.get_spec(&inv.cap_id) {
                cap_specs.push(spec.clone());
                provider_ids.push(inv.provider_ns.clone());
            }
        }

        let auth_res = authority.verify_for_program(
            trusted_authority_key,
            min_policy_version,
            &session.principal.id,
            &session.principal.tenant,
            &program,
            |cap_id| {
                reg_guard
                    .get_spec(cap_id)
                    .map(|c| c.required_scope.clone())
                    .filter(|s| !s.is_empty())
                    .into_iter()
                    .collect()
            },
            &requested_budget,
            Some(replay_cache),
        );
        drop(reg_guard);

        if let Err(err) = auth_res {
            self.audit.record(
                &session.principal.id,
                &session.principal.tenant,
                "quantum_execute",
                &req.request_id,
                "authority_denied",
            );
            let resp = failed_response(&req.request_id, &exec_id, err, ExecutionMetrics::default());
            let r = Self::build_receipt(
                &resp,
                &req,
                plan_digest,
                ExecutionReceipt::attest_capabilities(&cap_specs, &provider_ids),
                AuthDecision::Denied,
                Some(authority.authority_digest()),
                min_policy_version,
                started_ms,
                receipt_signer,
                audit_log,
            );
            return (resp, r);
        }

        let resp = self.execute(req.clone());
        let r = Self::build_receipt(
            &resp,
            &req,
            plan_digest,
            ExecutionReceipt::attest_capabilities(&cap_specs, &provider_ids),
            AuthDecision::Allowed,
            Some(authority.authority_digest()),
            min_policy_version,
            started_ms,
            receipt_signer,
            audit_log,
        );
        (resp, r)
    }

    #[allow(clippy::too_many_arguments)]
    fn build_receipt(
        resp: &ExecuteResponse,
        req: &ExecuteRequest,
        plan_digest: [u8; 48],
        capabilities_used: Vec<crate::receipts::CapabilityAttestation>,
        authorization_decision: AuthDecision,
        authority_digest: Option<[u8; 48]>,
        policy_version: u32,
        started_at_ms: u64,
        receipt_signer: &IdentityKeyPair,
        audit_log: &mut MerkleAuditLog,
    ) -> UepResult<ExecutionReceipt> {
        let in_commit = commit_inputs(&req.inputs)?;
        let out_commit = commit_output(resp.value.as_ref(), resp.error.as_ref())?;
        let provider_identities: Vec<String> = capabilities_used
            .iter()
            .map(|c| c.provider_id.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let outcome = match resp.status {
            ExecutionStatus::Completed => ReceiptOutcome::Succeeded,
            ExecutionStatus::Accepted => ReceiptOutcome::Partial,
            ExecutionStatus::Failed | ExecutionStatus::Cancelled => ReceiptOutcome::Failed,
        };
        let completed_at_ms = current_unix_secs() * 1000;
        let receipt = ExecutionReceipt::issue(
            ReceiptIssueSpec {
                execution_id: resp.execution_id.clone(),
                request_id: resp.request_id.clone(),
                plan_digest,
                capabilities_used,
                authorization_decision,
                authority_digest,
                input_commitment: in_commit,
                output_commitment: out_commit,
                provider_identities,
                outcome,
                error_code: resp.error.as_ref().map(|e| e.code.as_str().to_string()),
                resources: ReceiptResources {
                    ops_executed: resp.metrics.ops_executed,
                    elapsed_ms: resp.metrics.elapsed_ms,
                    input_bytes: req.script.len() as u64,
                    output_bytes: resp.metrics.bytes_out as u64,
                    approx_output_tokens: resp.metrics.approx_tokens as u64,
                    refs_created: resp.created_refs.len() as u32,
                },
                policy_version,
                started_at_ms,
                completed_at_ms,
            },
            receipt_signer,
        )?;
        let signer_pk = receipt_signer.public_key();
        audit_log.append_verified(&receipt, &signer_pk)?;
        Ok(receipt)
    }

    /// Executes a UEP script synchronously (or spawns async execution when `async_mode=true`).
    pub fn execute(&self, req: ExecuteRequest) -> ExecuteResponse {
        let exec_id = format!("exec_{}", self.seq.fetch_add(1, Ordering::Relaxed));

        let session = match self.get_session(&req.session_id) {
            Ok(s) => s,
            Err(err) => return failed_response(&req.request_id, &exec_id, err, ExecutionMetrics::default()),
        };

        if let Some(ref limiter) = self.rate_limiter {
            if let Err(err) = limiter.check_and_record(&session.principal.id) {
                self.audit.record(
                    &session.principal.id,
                    &session.principal.tenant,
                    "execute",
                    &req.request_id,
                    "rate_limited",
                );
                return failed_response(&req.request_id, &exec_id, err, ExecutionMetrics::default());
            }
        }

        if let Some(ref key) = req.idempotency_key {
            let cache_key = format!("{}:{}", session.id, key);
            if let Ok(guard) = self.idempotency_cache.read() {
                if let Some((cached, _is_write)) = guard.get(&cache_key) {
                    let mut replay = cached.clone();
                    replay.request_id = req.request_id.clone();
                    replay.metrics.idempotent_replay = true;
                    return replay;
                }
            }
        }

        if req.async_mode {
            let budget_limit = match req.budget_override {
                Some(ov) => session.principal.budget_ceiling.clamp_min(&ov),
                None => session.principal.budget_ceiling,
            };
            let controller = Arc::new(BudgetController::new(budget_limit));
            let resp_slot = Arc::new(RwLock::new(None));
            if let Ok(mut jobs) = self.async_jobs.write() {
                if jobs.len() >= 2_048 {
                    jobs.retain(|_, st| {
                        st.response
                            .read()
                            .map(|r| r.is_none())
                            .unwrap_or(false)
                    });
                    if jobs.len() >= 2_048 {
                        return failed_response(
                            &req.request_id,
                            &exec_id,
                            UepError::new(
                                ErrorCode::BudgetExceeded,
                                "Active async job capacity (2048) reached",
                            )
                            .with_retryable(true),
                            ExecutionMetrics::default(),
                        );
                    }
                }
                jobs.insert(
                    exec_id.clone(),
                    AsyncExecutionState {
                        controller: controller.clone(),
                        response: resp_slot.clone(),
                    },
                );
            }
            let reg_snap = self.registry_snap.clone();
            let pcache = self.plan_cache.clone();
            let wpool = self.worker_pool.clone();
            let refs = self.refs.clone();
            let auto_offload = self.auto_offload_rows;
            let req_clone = req.clone();
            let exec_id_clone = exec_id.clone();
            thread::spawn(move || {
                let resp = execute_compiled_pipeline(
                    reg_snap,
                    pcache,
                    wpool,
                    refs,
                    session,
                    req_clone,
                    exec_id_clone,
                    controller,
                    auto_offload,
                );
                if let Ok(mut slot) = resp_slot.write() {
                    *slot = Some(resp);
                }
            });
            return ExecuteResponse {
                request_id: req.request_id,
                execution_id: exec_id,
                status: ExecutionStatus::Accepted,
                value: None,
                created_refs: Vec::new(),
                error: None,
                metrics: ExecutionMetrics::default(),
            };
        }

        let initial_budget = match req.budget_override {
            Some(ov) => session.principal.budget_ceiling.clamp_min(&ov),
            None => session.principal.budget_ceiling,
        };
        let controller = Arc::new(BudgetController::new(initial_budget));
        let resp = execute_compiled_pipeline(
            self.registry_snap.clone(),
            self.plan_cache.clone(),
            self.worker_pool.clone(),
            self.refs.clone(),
            session.clone(),
            req.clone(),
            exec_id,
            controller,
            self.auto_offload_rows,
        );

        let outcome_label = match resp.status {
            ExecutionStatus::Completed => "completed",
            ExecutionStatus::Cancelled => "cancelled",
            ExecutionStatus::Accepted => "accepted",
            ExecutionStatus::Failed => resp
                .error
                .as_ref()
                .map(|e| e.code.as_str())
                .unwrap_or("failed"),
        };
        self.audit.record(
            &session.principal.id,
            &session.principal.tenant,
            "execute",
            &req.request_id,
            outcome_label,
        );

        if resp.status == ExecutionStatus::Completed {
            if let Some(ref key) = req.idempotency_key {
                let cache_key = format!("{}:{}", session.id, key);
                let is_write = req.script.contains("write ");
                if let Ok(mut guard) = self.idempotency_cache.write() {
                    if guard.len() >= 4_096 {
                        let non_write_keys: Vec<String> = guard
                            .iter()
                            .filter(|(_, (_, w))| !*w)
                            .take(1_024)
                            .map(|(k, _)| k.clone())
                            .collect();
                        for k in non_write_keys {
                            guard.remove(&k);
                        }
                    }
                    if !is_write || guard.len() < 4_096 {
                        guard.insert(cache_key, (resp.clone(), is_write));
                    }
                }
            }
        }
        resp
    }

    /// Compiles Adaptive Semantic Grammar or noisy UEP v0.1 through `UniversalIntentCompiler`
    /// and executes the validated canonical program with deterministic postcondition verification.
    pub fn execute_intent(
        &self,
        session_id: &str,
        raw_intent: &str,
        hints: &crate::intent_compiler::SemanticCatalogHints,
    ) -> (
        crate::intent_compiler::IntentCompileOutcome,
        Option<ExecuteResponse>,
    ) {
        use crate::intent_compiler::{
            IntentCompileOutcome, IntentFailureKind, UniversalIntentCompiler,
        };
        use crate::semantic::SemanticResolver;

        let session = match self.sessions.read().ok().and_then(|g| g.get(session_id).cloned()) {
            Some(s) => s,
            None => {
                let err = UepError::new(
                    ErrorCode::Unauthenticated,
                    "Unknown or expired UEP session_id",
                );
                return (
                    IntentCompileOutcome::Failed {
                        kind: IntentFailureKind::InvalidAuthorisation,
                        error: err.clone(),
                        normalizations: Vec::new(),
                    },
                    None,
                );
            }
        };

        let outcome = match self.registry.read() {
            Ok(reg) => UniversalIntentCompiler::compile(raw_intent, &reg, &session.principal, hints),
            Err(_) => {
                return (
                    IntentCompileOutcome::Failed {
                        kind: IntentFailureKind::SemanticError,
                        error: UepError::new(ErrorCode::ProviderError, "Registry lock poisoned"),
                        normalizations: Vec::new(),
                    },
                    None,
                );
            }
        };

        match &outcome {
            IntentCompileOutcome::Compiled(compiled) => {
                let mut resp = self.execute(ExecuteRequest::new(session_id, &compiled.canonical_script));
                if resp.status == ExecutionStatus::Completed && !compiled.postconditions.is_empty() {
                    let v = resp.value.as_ref().unwrap_or(&Value::Null);
                    if let Err(err) = SemanticResolver::verify_postconditions(&compiled.postconditions, v) {
                        resp.status = ExecutionStatus::Failed;
                        resp.error = Some(err);
                    }
                }
                (outcome, Some(resp))
            }
            _ => (outcome, None),
        }
    }

    /// Parses and compiles UEP Semantic Language vNext JSON via `CognitiveCompiler`
    /// and executes the lowered canonical program under the caller session's principal.
    pub fn execute_vnext(
        &self,
        session_id: &str,
        raw_vnext_json: &str,
        schema: &crate::cognitive::CognitiveSchemaGraph,
        hints: &crate::intent_compiler::SemanticCatalogHints,
    ) -> UepResult<(crate::cognitive::VNextCompilation, ExecuteResponse)> {
        use crate::cognitive::CognitiveCompiler;
        let session = self.get_session(session_id)?;
        let intent = CognitiveCompiler::parse_vnext_json(raw_vnext_json)?;
        let reg = self.registry_snap.read().map_err(|_| {
            UepError::new(ErrorCode::ProviderError, "Registry snapshot lock poisoned")
        })?;
        let comp = CognitiveCompiler::compile(
            &intent,
            raw_vnext_json,
            schema,
            &session.principal,
            hints,
            &reg,
        )?;
        let resp = self.execute(ExecuteRequest::new(session_id, &comp.canonical_script));
        Ok((comp, resp))
    }

    pub fn poll_execution(&self, execution_id: &str) -> UepResult<Option<ExecuteResponse>> {
        let guard = self.async_jobs.read().map_err(|_| {
            UepError::new(ErrorCode::ProviderError, "Async job store poisoned")
        })?;
        let job = guard.get(execution_id).ok_or_else(|| {
            UepError::new(
                ErrorCode::ValidationError,
                format!("Unknown execution_id '{}'", execution_id),
            )
        })?;
        let slot = job.response.read().map_err(|_| {
            UepError::new(ErrorCode::ProviderError, "Async response lock poisoned")
        })?;
        Ok(slot.clone())
    }

    pub fn cancel_execution(&self, execution_id: &str) -> UepResult<()> {
        let guard = self.async_jobs.read().map_err(|_| {
            UepError::new(ErrorCode::ProviderError, "Async job store poisoned")
        })?;
        let job = guard.get(execution_id).ok_or_else(|| {
            UepError::new(
                ErrorCode::ValidationError,
                format!("Unknown execution_id '{}'", execution_id),
            )
        })?;
        job.controller.cancel();
        Ok(())
    }

    fn get_session(&self, session_id: &str) -> UepResult<Session> {
        let guard = self.sessions.read().map_err(|_| {
            UepError::new(ErrorCode::ProviderError, "Session store poisoned")
        })?;
        guard.get(session_id).cloned().ok_or_else(|| {
            UepError::new(
                ErrorCode::Unauthenticated,
                format!("Invalid or expired session '{}'", session_id),
            )
        })
    }
}

fn execute_compiled_pipeline(
    registry_snap_lock: Arc<RwLock<Arc<CapabilityRegistry>>>,
    plan_cache_lock: Arc<RwLock<HashMap<(u64, u64), CompiledPlanEntry>>>,
    worker_pool: Arc<RuntimeWorkerPool>,
    refs: Arc<ReferenceManager>,
    session: Session,
    req: ExecuteRequest,
    exec_id: String,
    outer_controller: Arc<BudgetController>,
    auto_offload_rows: Option<usize>,
) -> ExecuteResponse {
    let reg_snap = match registry_snap_lock.read() {
        Ok(g) => g.clone(),
        Err(_) => {
            return failed_response(
                &req.request_id,
                &exec_id,
                UepError::new(ErrorCode::ProviderError, "Registry snapshot lock poisoned"),
                ExecutionMetrics::default(),
            )
        }
    };
    let cache_key = (fnv1a64(&req.script), reg_snap.revision());
    let cached = if req.inputs.is_empty() {
        plan_cache_lock
            .read()
            .ok()
            .and_then(|g| g.get(&cache_key).cloned())
    } else {
        None
    };

    let compiled_entry = if let Some(entry) = cached {
        // Security invariant: NEVER skip per-request authorization validation on cached plans.
        let validator = Validator::new(&reg_snap);
        if let Err(err) = validator.validate(&entry.0, &session.principal) {
            return failed_response(&req.request_id, &exec_id, err, ExecutionMetrics::default());
        }
        entry
    } else {
        // 1. Parse
        let program = match parse_program(&req.script) {
            Ok(p) => p,
            Err(err) => return failed_response(&req.request_id, &exec_id, err, ExecutionMetrics::default()),
        };

        // 2. Prepare typed inputs
        let mut input_types: HashMap<String, UepType> = HashMap::new();
        for (k, v) in &req.inputs {
            input_types.insert(k.clone(), v.uep_type());
        }

        // 3. Static TypeCheck
        let checker = TypeChecker::new(&reg_snap);
        if let Err(err) = checker.check_program(&program, &input_types) {
            return failed_response(&req.request_id, &exec_id, err, ExecutionMetrics::default());
        }

        // 4. Static Security, Effect & Contract Validation
        let validator = Validator::new(&reg_snap);
        if let Err(err) = validator.validate(&program, &session.principal) {
            return failed_response(&req.request_id, &exec_id, err, ExecutionMetrics::default());
        }

        // 5. Optimise validated AST (fusion, predicate/limit pushdown, read CSE)
        let (opt_program, _opt_stats) = crate::optimiser::optimise_program(&program);

        // 6. Build Execution DAG Plan
        let plan = match Planner::build_plan(&opt_program.statements) {
            Ok(p) => p,
            Err(err) => return failed_response(&req.request_id, &exec_id, err, ExecutionMetrics::default()),
        };
        let entry = Arc::new((opt_program, plan));
        if req.inputs.is_empty() {
            if let Ok(mut w) = plan_cache_lock.write() {
                if w.len() >= 512 {
                    w.clear();
                }
                w.insert(cache_key, entry.clone());
            }
        }
        entry
    };

    let (opt_program, plan) = (&compiled_entry.0, &compiled_entry.1);

    // 7. Compute tightest effective budget: min(tenant_ceiling, request_override, script_budget).
    let mut effective_budget = outer_controller.limit();
    if let Some(ref sb) = opt_program.budget {
        effective_budget = effective_budget.apply_ast(sb);
    }
    let budget = Arc::new(outer_controller.with_shared_cancel(effective_budget));

    let mut env: HashMap<String, TrackedValue> = HashMap::new();
    for decl in &opt_program.inputs {
        if let Some(val) = req.inputs.get(&decl.name) {
            env.insert(decl.name.clone(), TrackedValue::pure(val.clone()));
        } else if let Some(ref def_expr) = decl.default {
            match eval_expr(
                def_expr,
                &env,
                &reg_snap,
                &refs,
                &session.principal,
                &session.id,
                &budget,
            ) {
                Ok(tv) => {
                    env.insert(decl.name.clone(), tv);
                }
                Err(err) => return failed_response(&req.request_id, &exec_id, err, ExecutionMetrics::default()),
            }
        } else {
            return failed_response(
                &req.request_id,
                &exec_id,
                UepError::new(
                    ErrorCode::ValidationError,
                    format!("Missing required input parameter '{}'", decl.name),
                ),
                ExecutionMetrics::default(),
            );
        }
    }

    // 8. Execute DAG via persistent bounded runtime worker pool
    let mut created_refs = Vec::new();
    let ctx = ExecCtx {
        registry: &reg_snap,
        refs: &refs,
        principal: &session.principal,
        session_id: &session.id,
        budget: &budget,
    };
    let principal_arc = Arc::new(session.principal.clone());
    let session_id_arc: Arc<str> = Arc::from(session.id.as_str());

    let mut early_return: Option<(TrackedValue, bool, Option<u64>)> = None;
    if let Err(err) = execute_plan_ready_queue(
        plan,
        &mut env,
        &ctx,
        Some((&worker_pool, &reg_snap, &refs, &principal_arc, &session_id_arc, &budget)),
        &mut created_refs,
        &mut early_return,
    ) {
        let metrics = ExecutionMetrics {
            ops_executed: budget.ops_used(),
            parallel_waves: plan.waves.len(),
            max_parallel_width: plan.max_parallelism,
            elapsed_ms: budget.elapsed_ms(),
            ..ExecutionMetrics::default()
        };
        return failed_response(&req.request_id, &exec_id, err, metrics);
    }

    // 9. Resolve final return value
    let registry = &*reg_snap;
    let mut final_tv = if let Some((tv, as_ref, ttl)) = early_return {
        if as_ref {
            match refs.store(&session.principal, &session.id, tv.value, tv.scopes.clone(), ttl) {
                Ok(handle) => {
                    created_refs.push(handle.clone());
                    TrackedValue::with_scopes(Value::Ref(handle), tv.scopes)
                }
                Err(err) => {
                    return failed_response(&req.request_id, &exec_id, err, ExecutionMetrics::default())
                }
            }
        } else {
            tv
        }
    } else if let Some(ref ret) = opt_program.return_stmt {
        match eval_expr(
            &ret.expr,
            &env,
            &registry,
            &refs,
            &session.principal,
            &session.id,
            &budget,
        ) {
            Ok(tv) => {
                if ret.as_ref {
                    match refs.store(
                        &session.principal,
                        &session.id,
                        tv.value,
                        tv.scopes.clone(),
                        ret.ttl_secs,
                    ) {
                        Ok(handle) => {
                            created_refs.push(handle.clone());
                            TrackedValue::with_scopes(Value::Ref(handle), tv.scopes)
                        }
                        Err(err) => {
                            return failed_response(
                                &req.request_id,
                                &exec_id,
                                err,
                                ExecutionMetrics::default(),
                            )
                        }
                    }
                } else {
                    tv
                }
            }
            Err(err) => {
                return failed_response(&req.request_id, &exec_id, err, ExecutionMetrics::default())
            }
        }
    } else {
        TrackedValue::pure(Value::Null)
    };

    // Optional automatic offloading of oversized tables into secure references.
    if let Some(threshold) = auto_offload_rows {
        if let Value::Table(ref t) = final_tv.value {
            if t.rows.len() > threshold {
                if let Ok(handle) = refs.store(
                    &session.principal,
                    &session.id,
                    final_tv.value.clone(),
                    final_tv.scopes.clone(),
                    None,
                ) {
                    created_refs.push(handle.clone());
                    final_tv.value = Value::Ref(handle);
                }
            }
        }
    }

    if let Value::Ref(ref h) = final_tv.value {
        if !created_refs.iter().any(|r| r.id == h.id) {
            created_refs.push(h.clone());
        }
    }

    // 9. Enforce result budget (rows, bytes, approx tokens)
    let (bytes_out, approx_tokens) = match budget.check_output(&final_tv.value) {
        Ok(b) => b,
        Err(err) => {
            let metrics = ExecutionMetrics {
                ops_executed: budget.ops_used(),
                parallel_waves: plan.waves.len(),
                max_parallel_width: plan.max_parallelism,
                elapsed_ms: budget.elapsed_ms(),
                ..ExecutionMetrics::default()
            };
            return failed_response(&req.request_id, &exec_id, err, metrics);
        }
    };

    ExecuteResponse {
        request_id: req.request_id,
        execution_id: exec_id,
        status: ExecutionStatus::Completed,
        value: Some(final_tv.value),
        created_refs,
        error: None,
        metrics: ExecutionMetrics {
            ops_executed: budget.ops_used(),
            parallel_waves: plan.waves.len(),
            max_parallel_width: plan.max_parallelism,
            elapsed_ms: budget.elapsed_ms(),
            bytes_out,
            approx_tokens,
            idempotent_replay: false,
        },
    }
}

struct ExecCtx<'a> {
    registry: &'a CapabilityRegistry,
    refs: &'a ReferenceManager,
    principal: &'a Principal,
    session_id: &'a str,
    budget: &'a BudgetController,
}

enum NodeOutcome {
    Bound(String, TrackedValue),
    CreatedRef(RefHandle),
    MergedEnv(HashMap<String, TrackedValue>, Option<(TrackedValue, bool, Option<u64>)>),
    None,
}

type PoolCtx<'a> = (
    &'a Arc<RuntimeWorkerPool>,
    &'a Arc<CapabilityRegistry>,
    &'a Arc<ReferenceManager>,
    &'a Arc<Principal>,
    &'a Arc<str>,
    &'a Arc<BudgetController>,
);

/// Executes an ExecutionPlan using dependency-aware ready-queue scheduling
/// over a persistent pre-warmed worker pool (zero per-query OS `CreateThread` overhead).
fn execute_plan_ready_queue(
    plan: &ExecutionPlan,
    env: &mut HashMap<String, TrackedValue>,
    ctx: &ExecCtx<'_>,
    pool_ctx: Option<PoolCtx<'_>>,
    created_refs: &mut Vec<RefHandle>,
    early_return: &mut Option<(TrackedValue, bool, Option<u64>)>,
) -> UepResult<()> {
    let n = plan.nodes.len();
    if n == 0 {
        return Ok(());
    }

    // Fast path for sequential plans (avoids queue/channel overhead).
    if plan.max_parallelism <= 1 {
        for node in &plan.nodes {
            ctx.budget.check_time_and_cancel()?;
            if early_return.is_some() {
                break;
            }
            let outcome = execute_single_stmt(&node.stmt, env, ctx)
                .map_err(|e| e.with_node(node.label.clone()))?;
            apply_outcome(outcome, env, created_refs, early_return);
        }
        return Ok(());
    }

    let mut remaining_deps = vec![0usize; n];
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut ready = VecDeque::new();
    for (idx, node) in plan.nodes.iter().enumerate() {
        remaining_deps[idx] = node.deps.len();
        for &d in &node.deps {
            dependents[d].push(idx);
        }
        if node.deps.is_empty() {
            ready.push_back(idx);
        }
    }

    let max_workers = thread::available_parallelism()
        .map(|p| p.get())
        .unwrap_or(4)
        .clamp(2, 6);

    let mut completed = 0usize;
    let mut first_err: Option<UepError> = None;

    if let Some((pool, reg_arc, refs_arc, prin_arc, sid_arc, budget_arc)) = pool_ctx {
        let (tx, rx) = mpsc::channel::<(usize, UepResult<NodeOutcome>)>();
        let mut in_flight = 0usize;

        while completed < n {
            let env_snap = if !ready.is_empty() && ready.len() > 1 && in_flight + 1 < max_workers {
                Some(Arc::new(env.clone()))
            } else {
                None
            };

            let mut inline_node: Option<usize> = None;
            while in_flight < max_workers && first_err.is_none() && early_return.is_none() {
                let Some(node_id) = ready.pop_front() else {
                    break;
                };
                if let Err(e) = ctx.budget.check_time_and_cancel() {
                    first_err = Some(e);
                    break;
                }
                // Run the last ready node of a batch (or sole ready node) inline to prevent thread wakeup latency
                if ready.is_empty() || in_flight + 1 >= max_workers {
                    inline_node = Some(node_id);
                    break;
                }
                let node = &plan.nodes[node_id];
                let stmt = node.stmt.clone();
                let label = node.label.clone();
                let env_ref = env_snap.clone().unwrap_or_else(|| Arc::new(env.clone()));
                let reg_c = reg_arc.clone();
                let refs_c = refs_arc.clone();
                let prin_c = prin_arc.clone();
                let sid_c = sid_arc.clone();
                let bud_c = budget_arc.clone();
                let tx_c = tx.clone();
                in_flight += 1;
                pool.submit(Box::new(move || {
                    let worker_ctx = ExecCtx {
                        registry: &reg_c,
                        refs: &refs_c,
                        principal: &prin_c,
                        session_id: &sid_c,
                        budget: &bud_c,
                    };
                    let res = execute_single_stmt(&stmt, &env_ref, &worker_ctx)
                        .map_err(|e| e.with_node(label));
                    let _ = tx_c.send((node_id, res));
                }));
            }

            if let Some(in_id) = inline_node {
                let node = &plan.nodes[in_id];
                let res = execute_single_stmt(&node.stmt, env, ctx)
                    .map_err(|e| e.with_node(node.label.clone()));
                completed += 1;
                match res {
                    Ok(outcome) => {
                        apply_outcome(outcome, env, created_refs, early_return);
                        for &child in &dependents[in_id] {
                            remaining_deps[child] -= 1;
                            if remaining_deps[child] == 0 {
                                ready.push_back(child);
                            }
                        }
                    }
                    Err(err) => {
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                }
            }

            if in_flight == 0 {
                if inline_node.is_none() {
                    break;
                }
                continue;
            }
            // Never block on slow in-flight workers while dependent ready nodes are waiting in `ready`!
            if !ready.is_empty() && first_err.is_none() && early_return.is_none() {
                continue;
            }

            let Ok((done_id, res)) = rx.recv() else {
                break;
            };
            in_flight -= 1;
            completed += 1;

            match res {
                Ok(outcome) => {
                    apply_outcome(outcome, env, created_refs, early_return);
                    for &child in &dependents[done_id] {
                        remaining_deps[child] -= 1;
                        if remaining_deps[child] == 0 {
                            ready.push_back(child);
                        }
                    }
                }
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
    } else {
        thread::scope(|s| {
            let (tx, rx) = mpsc::channel::<(usize, UepResult<NodeOutcome>)>();
            let mut in_flight = 0usize;

            while completed < n {
                while in_flight < max_workers && first_err.is_none() && early_return.is_none() {
                    let Some(node_id) = ready.pop_front() else {
                        break;
                    };
                    if let Err(e) = ctx.budget.check_time_and_cancel() {
                        first_err = Some(e);
                        break;
                    }
                    let node = &plan.nodes[node_id];
                    let env_snap = env.clone();
                    let tx_c = tx.clone();
                    in_flight += 1;
                    s.spawn(move || {
                        let res = execute_single_stmt(&node.stmt, &env_snap, ctx)
                            .map_err(|e| e.with_node(node.label.clone()));
                        let _ = tx_c.send((node_id, res));
                    });
                }

                if in_flight == 0 {
                    break;
                }

                let Ok((done_id, res)) = rx.recv() else {
                    break;
                };
                in_flight -= 1;
                completed += 1;

                match res {
                    Ok(outcome) => {
                        apply_outcome(outcome, env, created_refs, early_return);
                        for &child in &dependents[done_id] {
                            remaining_deps[child] -= 1;
                            if remaining_deps[child] == 0 {
                                ready.push_back(child);
                            }
                        }
                    }
                    Err(err) => {
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                }
            }
        });
    }

    if let Some(err) = first_err {
        return Err(err);
    }
    Ok(())
}

fn apply_outcome(
    outcome: NodeOutcome,
    env: &mut HashMap<String, TrackedValue>,
    created_refs: &mut Vec<RefHandle>,
    early_return: &mut Option<(TrackedValue, bool, Option<u64>)>,
) {
    match outcome {
        NodeOutcome::Bound(name, tv) => {
            if let Value::Ref(ref h) = tv.value {
                created_refs.push(h.clone());
            }
            env.insert(name, tv);
        }
        NodeOutcome::CreatedRef(h) => created_refs.push(h),
        NodeOutcome::MergedEnv(sub_env, sub_ret) => {
            for (k, v) in sub_env {
                if let Value::Ref(ref h) = v.value {
                    created_refs.push(h.clone());
                }
                env.insert(k, v);
            }
            if let Some(r) = sub_ret {
                if early_return.is_none() {
                    *early_return = Some(r);
                }
            }
        }
        NodeOutcome::None => {}
    }
}

fn execute_single_stmt(
    stmt: &Stmt,
    env: &HashMap<String, TrackedValue>,
    ctx: &ExecCtx<'_>,
) -> UepResult<NodeOutcome> {
    match stmt {
        Stmt::Binding { name, expr, .. } => {
            let tv = eval_expr(
                expr,
                env,
                ctx.registry,
                ctx.refs,
                ctx.principal,
                ctx.session_id,
                ctx.budget,
            )?;
            Ok(NodeOutcome::Bound(name.clone(), tv))
        }
        Stmt::Drop { target, .. } => {
            let tv = eval_expr(
                target,
                env,
                ctx.registry,
                ctx.refs,
                ctx.principal,
                ctx.session_id,
                ctx.budget,
            )?;
            let id = match tv.value {
                Value::Ref(h) => h.id,
                Value::Text(s) => s,
                other => {
                    return Err(UepError::new(
                        ErrorCode::TypeError,
                        format!("Cannot drop value of type {}", other.uep_type()),
                    ))
                }
            };
            ctx.refs.drop_ref(ctx.principal, &id)?;
            Ok(NodeOutcome::None)
        }
        Stmt::If {
            cond,
            then_body,
            then_return,
            else_body,
            else_return,
            ..
        } => {
            let cond_val = eval_expr(
                cond,
                env,
                ctx.registry,
                ctx.refs,
                ctx.principal,
                ctx.session_id,
                ctx.budget,
            )?;
            let take_then = cond_val.value.as_bool().ok_or_else(|| {
                UepError::new(ErrorCode::TypeError, "'if' condition did not evaluate to Bool")
            })?;
            let (body, ret) = if take_then {
                (then_body, then_return)
            } else {
                (else_body, else_return)
            };
            run_block(body, ret.as_ref(), env, ctx)
        }
        Stmt::Try {
            try_body,
            try_return,
            catch_var,
            catch_body,
            catch_return,
            ..
        } => match run_block(try_body, try_return.as_ref(), env, ctx) {
            Ok(out) => Ok(out),
            Err(err) if is_catchable(&err) => {
                let mut catch_env = env.clone();
                let mut err_map = BTreeMap::new();
                err_map.insert(
                    "code".to_string(),
                    Value::Text(err.code.as_str().to_string()),
                );
                err_map.insert(
                    "category".to_string(),
                    Value::Text(err.code.category().to_string()),
                );
                err_map.insert("message".to_string(), Value::Text(err.message));
                err_map.insert("retryable".to_string(), Value::Bool(err.retryable));
                catch_env.insert(catch_var.clone(), TrackedValue::pure(Value::Record(err_map)));
                run_block(catch_body, catch_return.as_ref(), &catch_env, ctx)
            }
            Err(unrecoverable) => Err(unrecoverable),
        },
        Stmt::Expr { expr, .. } => {
            let tv = eval_expr(
                expr,
                env,
                ctx.registry,
                ctx.refs,
                ctx.principal,
                ctx.session_id,
                ctx.budget,
            )?;
            if let Value::Ref(h) = tv.value {
                Ok(NodeOutcome::CreatedRef(h))
            } else {
                Ok(NodeOutcome::None)
            }
        }
        Stmt::Par { .. } => Ok(NodeOutcome::None),
    }
}

fn run_block(
    stmts: &[Stmt],
    ret_stmt: Option<&ReturnStmt>,
    base_env: &HashMap<String, TrackedValue>,
    ctx: &ExecCtx<'_>,
) -> UepResult<NodeOutcome> {
    let mut local_env = base_env.clone();
    let plan = Planner::build_plan(stmts)?;
    let mut created = Vec::new();
    let mut early = None;
    execute_plan_ready_queue(&plan, &mut local_env, ctx, None, &mut created, &mut early)?;
    if early.is_none() {
        if let Some(r) = ret_stmt {
            let tv = eval_expr(
                &r.expr,
                &local_env,
                ctx.registry,
                ctx.refs,
                ctx.principal,
                ctx.session_id,
                ctx.budget,
            )?;
            early = Some((tv, r.as_ref, r.ttl_secs));
        }
    }
    Ok(NodeOutcome::MergedEnv(local_env, early))
}

fn eval_expr(
    expr: &Expr,
    env: &HashMap<String, TrackedValue>,
    registry: &CapabilityRegistry,
    refs: &ReferenceManager,
    principal: &Principal,
    session_id: &str,
    budget: &BudgetController,
) -> UepResult<TrackedValue> {
    budget.check_time_and_cancel()?;
    match &expr.kind {
        ExprKind::Null => Ok(TrackedValue::pure(Value::Null)),
        ExprKind::Bool(b) => Ok(TrackedValue::pure(Value::Bool(*b))),
        ExprKind::Int(i) => Ok(TrackedValue::pure(Value::Int(*i))),
        ExprKind::Float(f) => Ok(TrackedValue::pure(Value::Float(*f))),
        ExprKind::Str(s) => Ok(TrackedValue::pure(Value::Text(s.clone()))),
        ExprKind::Ident(name) => env.get(name).cloned().ok_or_else(|| {
            UepError::new(
                ErrorCode::ValidationError,
                format!("Unbound variable '{}'", name),
            )
            .with_span(expr.span)
        }),
        ExprKind::List(items) => {
            let mut out = Vec::with_capacity(items.len());
            let mut scopes = BTreeSet::new();
            for item in items {
                let tv = eval_expr(item, env, registry, refs, principal, session_id, budget)?;
                scopes.extend(tv.scopes);
                out.push(tv.value);
            }
            Ok(TrackedValue::with_scopes(Value::List(out), scopes))
        }
        ExprKind::Record(entries) => {
            let mut map = BTreeMap::new();
            let mut scopes = BTreeSet::new();
            for (k, v) in entries {
                let tv = eval_expr(v, env, registry, refs, principal, session_id, budget)?;
                scopes.extend(tv.scopes);
                map.insert(k.clone(), tv.value);
            }
            Ok(TrackedValue::with_scopes(Value::Record(map), scopes))
        }
        ExprKind::FieldAccess { target, field } => {
            let tv = eval_expr(target, env, registry, refs, principal, session_id, budget)?;
            let tv = deref_if_needed(tv, refs, principal)?;
            let scopes = tv.scopes;
            match tv.value {
                Value::Record(map) => {
                    let val = map.get(field).cloned().unwrap_or(Value::Null);
                    Ok(TrackedValue::with_scopes(val, scopes))
                }
                Value::Table(t) => {
                    if let Some(idx) = t.col_index(field) {
                        let col_vals: Vec<Value> = t.rows.iter().map(|r| r[idx].clone()).collect();
                        Ok(TrackedValue::with_scopes(Value::List(col_vals), scopes))
                    } else {
                        Ok(TrackedValue::with_scopes(Value::Null, scopes))
                    }
                }
                other => Err(UepError::new(
                    ErrorCode::TypeError,
                    format!("Cannot read field '{}' from {}", field, other.uep_type()),
                )
                .with_span(expr.span)),
            }
        }
        ExprKind::Unary { op, expr: inner } => {
            let tv = eval_expr(inner, env, registry, refs, principal, session_id, budget)?;
            let v = eval_unary(*op, tv.value)?;
            Ok(TrackedValue::with_scopes(v, tv.scopes))
        }
        ExprKind::Binary { op, left, right } => {
            let l = eval_expr(left, env, registry, refs, principal, session_id, budget)?;
            let r = eval_expr(right, env, registry, refs, principal, session_id, budget)?;
            let mut scopes = l.scopes;
            scopes.extend(r.scopes);
            let v = eval_binary(*op, l.value, r.value)?;
            Ok(TrackedValue::with_scopes(v, scopes))
        }
        ExprKind::Fallback { primary, fallback } => {
            match eval_expr(primary, env, registry, refs, principal, session_id, budget) {
                Ok(tv) => Ok(tv),
                Err(err) if is_catchable(&err) => {
                    eval_expr(fallback, env, registry, refs, principal, session_id, budget)
                }
                Err(err) => Err(err),
            }
        }
        ExprKind::Pipe { input, op } => {
            budget.record_op()?;
            let tv = eval_expr(input, env, registry, refs, principal, session_id, budget)?;
            apply_pipe(tv, op, refs, principal, session_id, budget)
        }
        ExprKind::ProviderCall { cap_id, args, .. } => {
            budget.record_op()?;
            let spec = registry.get_spec(cap_id).ok_or_else(|| {
                UepError::new(
                    ErrorCode::ValidationError,
                    format!("Unknown capability '{}'", cap_id),
                )
            })?;
            let provider = registry.get_provider_for(cap_id).ok_or_else(|| {
                UepError::new(
                    ErrorCode::ProviderError,
                    format!("No provider registered for '{}'", cap_id),
                )
            })?;

            let mut evaluated_args = BTreeMap::new();
            let mut scopes = BTreeSet::new();
            scopes.insert(spec.required_scope.clone());

            for (k, v_expr) in args {
                let tv = eval_expr(v_expr, env, registry, refs, principal, session_id, budget)?;
                let tv = deref_if_needed(tv, refs, principal)?;
                scopes.extend(tv.scopes);
                evaluated_args.insert(k.clone(), tv.value);
            }
            for p in &spec.params {
                if !evaluated_args.contains_key(&p.name) {
                    if let Some(ref def) = p.default {
                        evaluated_args.insert(p.name.clone(), def.clone());
                    }
                }
            }

            let val = provider.invoke(cap_id, evaluated_args)?;
            Ok(TrackedValue::with_scopes(val, scopes))
        }
        ExprKind::Join {
            left,
            right,
            left_alias,
            left_col,
            right_alias,
            right_col,
            kind,
        } => {
            budget.record_op()?;
            let l = eval_expr(left, env, registry, refs, principal, session_id, budget)?;
            let r = eval_expr(right, env, registry, refs, principal, session_id, budget)?;
            execute_join(
                l,
                r,
                left_alias,
                left_col,
                right_alias,
                right_col,
                *kind,
                refs,
                principal,
                budget,
            )
        }
        ExprKind::Compare {
            left,
            right,
            by_col,
        } => {
            budget.record_op()?;
            let l = eval_expr(left, env, registry, refs, principal, session_id, budget)?;
            let r = eval_expr(right, env, registry, refs, principal, session_id, budget)?;
            execute_compare(l, r, by_col.as_deref(), refs, principal, budget)
        }
        ExprKind::RefLookup { id } => {
            let (val, scopes, handle) = refs.resolve(principal, id)?;
            let _ = val;
            Ok(TrackedValue::with_scopes(Value::Ref(handle), scopes))
        }
    }
}

/// Security, permission, budget, timeout, and cancellation errors cannot be swallowed by `try`/`?`.
fn is_catchable(err: &UepError) -> bool {
    !matches!(
        err.code,
        ErrorCode::Unauthenticated
            | ErrorCode::PermissionDenied
            | ErrorCode::DowngradeRejected
            | ErrorCode::CryptographicError
            | ErrorCode::ReplayDetected
            | ErrorCode::BudgetExceeded
            | ErrorCode::Cancelled
            | ErrorCode::Timeout
            | ErrorCode::SandboxViolation
    )
}

fn failed_response(
    request_id: &str,
    execution_id: &str,
    err: UepError,
    metrics: ExecutionMetrics,
) -> ExecuteResponse {
    let status = if err.code == ErrorCode::Cancelled {
        ExecutionStatus::Cancelled
    } else {
        ExecutionStatus::Failed
    };
    ExecuteResponse {
        request_id: request_id.to_string(),
        execution_id: execution_id.to_string(),
        status,
        value: None,
        created_refs: Vec::new(),
        error: Some(err),
        metrics,
    }
}
