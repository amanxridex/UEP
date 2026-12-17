//! UEP Native AI Host (`uep-host`).
//!
//! Reference host enabling AI applications and models to interact directly with native UEP
//! runtimes, compilers, Quantum Guard ExecutionAuthority, persistent references, patterns,
//! streaming, and human approval gates—completely independent of MCP, Code Mode, OpenAPI,
//! JSON-RPC, or external agent orchestration frameworks.

pub mod config;
pub mod grammar;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use uep_core::ast::Effect;
use uep_core::authority::{canonical_plan_digest, inspect_program_requirements, AuthorityGrantSpec, ExecutionAuthority};
use uep_core::budget::BudgetSpec;
use uep_core::capability::CapabilityRegistry;
use uep_core::cognitive::{CognitiveCompiler, CognitiveSchemaGraph};
use uep_core::context_engine::{AdaptiveContextEngine, ContextBudgetRequest, ResultContract};
use uep_core::error::{ErrorCode, UepError, UepResult};
use uep_core::exec_memory::PatternIntelligenceStore;
use uep_core::intent_compiler::{IntentCompileOutcome, SemanticCatalogHints, UniversalIntentCompiler};
use uep_core::parser::parse_program;
use uep_core::protocol::{CodecKind, DiscoverRequest, ExecuteRequest, ExecuteResponse, ExecutionStatus, HandshakeRequest};
use uep_core::quantum::{IdentityKeyPair, IdentityPublicKey, ReplayCache, SignatureScheme};
use uep_core::receipts::{ExecutionReceipt, MerkleAuditLog};
use uep_core::recovery::{ExecutionRecoveryPlanner, RecoveryAction};
use uep_core::runtime::UepRuntime;
use uep_core::security::Principal;
use uep_core::value::{approx_token_count, Value};
use uep_providers::http_wire::{HttpEndpoint, JsonVal};
use uep_transport::{UepMtlsClient, UepTcpClient};

pub use config::UepProjectConfig;

/// Supported model-facing instruction dialects accepted by the host compiler pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelDialect {
    UepAsg,
    CognitiveVNext,
    PatternCall,
    CanonicalUepV01,
}

#[derive(Debug, Clone)]
pub struct InferencePrompt {
    pub system_prompt: String,
    pub capability_context: String,
    pub conversation_summary: String,
    pub user_request: String,
    pub max_tokens: usize,
    pub preferred_dialect: ModelDialect,
}

#[derive(Debug, Clone)]
pub struct InferenceOutput {
    pub text: String,
    pub dialect: ModelDialect,
    pub model_id: String,
    pub input_tokens: usize,
    pub output_tokens: usize,
    pub latency_ms: u64,
}

/// Model-agnostic inference interface completely decoupled from UEP protocol internals.
pub trait InferenceBackend: Send + Sync {
    fn model_name(&self) -> &str;
    fn generate_instruction(&self, prompt: &InferencePrompt) -> UepResult<InferenceOutput>;
    fn synthesize_answer(
        &self,
        user_request: &str,
        executed_instruction: &str,
        compact_result: &str,
        provenance_summary: &str,
        max_tokens: usize,
    ) -> UepResult<InferenceOutput>;
}

/// Local or remote HTTP inference adapter using standard HTTP/1.1 without OpenAI SDKs or JSON-RPC.
pub struct HttpInferenceBackend {
    pub endpoint: HttpEndpoint,
    pub model_id: String,
    pub path: String,
    pub api_key_env: Option<String>,
}

impl HttpInferenceBackend {
    pub fn new(endpoint_url: &str, model_id: impl Into<String>, api_key_env: Option<String>) -> UepResult<Self> {
        let ep = HttpEndpoint::parse(endpoint_url)?;
        Ok(Self {
            endpoint: ep,
            model_id: model_id.into(),
            path: "/v1/chat/completions".into(),
            api_key_env,
        })
    }

    fn post_completion(&self, system: &str, user: &str, max_tokens: usize) -> UepResult<InferenceOutput> {
        let t0 = Instant::now();
        let mut req_obj = BTreeMap::new();
        req_obj.insert("model".into(), JsonVal::Str(self.model_id.clone()));
        req_obj.insert("temperature".into(), JsonVal::Float(0.0));
        req_obj.insert("max_tokens".into(), JsonVal::Int(max_tokens as i64));
        req_obj.insert(
            "messages".into(),
            JsonVal::Array(vec![
                JsonVal::Object(BTreeMap::from([
                    ("role".into(), JsonVal::Str("system".into())),
                    ("content".into(), JsonVal::Str(system.into())),
                ])),
                JsonVal::Object(BTreeMap::from([
                    ("role".into(), JsonVal::Str("user".into())),
                    ("content".into(), JsonVal::Str(user.into())),
                ])),
            ]),
        );
        let payload = JsonVal::Object(req_obj).to_json_string();
        let mut owned_headers = vec![("Content-Type".to_string(), "application/json".to_string())];
        if let Some(ref env_name) = self.api_key_env {
            let token = std::env::var(env_name).map_err(|_| {
                UepError::new(
                    ErrorCode::Unauthenticated,
                    format!("Inference API key env var '{}' is not set", env_name),
                )
            })?;
            owned_headers.push(("Authorization".into(), format!("Bearer {}", token)));
        }
        let header_refs: Vec<(&str, &str)> = owned_headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let resp = self.endpoint.request("POST", &self.path, &header_refs, payload.as_bytes())?;
        if resp.status < 200 || resp.status >= 300 {
            return Err(UepError::new(
                ErrorCode::ProviderError,
                format!("HTTP inference error {}", resp.status),
            )
            .with_retryable(resp.status >= 500 || resp.status == 429));
        }
        let body_str = String::from_utf8_lossy(&resp.body);
        let json = JsonVal::parse(&body_str)?;
        let root_obj = json.as_object().ok_or_else(|| {
            UepError::new(ErrorCode::ValidationError, "Expected JSON object from HTTP inference")
        })?;
        let txt = root_obj
            .get("choices")
            .and_then(|c| c.as_array())
            .and_then(|a| a.first())
            .and_then(|c| c.as_object())
            .and_then(|c| c.get("message"))
            .and_then(|m| m.as_object())
            .and_then(|m| m.get("content"))
            .and_then(|s| s.as_str())
            .map(|s| s.trim().to_string())
            .ok_or_else(|| UepError::new(ErrorCode::ValidationError, "Missing message content in HTTP inference response"))?;

        let usage = root_obj.get("usage").and_then(|u| u.as_object());
        let in_toks = usage
            .and_then(|u| u.get("prompt_tokens"))
            .and_then(|v| v.as_i64())
            .map(|n| n.max(0) as usize)
            .unwrap_or_else(|| approx_token_count(system) + approx_token_count(user));
        let out_toks = usage
            .and_then(|u| u.get("completion_tokens"))
            .and_then(|v| v.as_i64())
            .map(|n| n.max(0) as usize)
            .unwrap_or_else(|| approx_token_count(&txt));

        Ok(InferenceOutput {
            text: txt,
            dialect: ModelDialect::UepAsg,
            model_id: self.model_id.clone(),
            input_tokens: in_toks,
            output_tokens: out_toks,
            latency_ms: t0.elapsed().as_millis() as u64,
        })
    }
}

impl InferenceBackend for HttpInferenceBackend {
    fn model_name(&self) -> &str {
        &self.model_id
    }

    fn generate_instruction(&self, prompt: &InferencePrompt) -> UepResult<InferenceOutput> {
        let user_msg = if prompt.conversation_summary.is_empty() {
            format!("{}\nTask: {}", prompt.capability_context, prompt.user_request)
        } else {
            format!(
                "{}\nContext:\n{}\nTask: {}",
                prompt.capability_context, prompt.conversation_summary, prompt.user_request
            )
        };
        let mut out = self.post_completion(&prompt.system_prompt, &user_msg, prompt.max_tokens)?;
        out.dialect = prompt.preferred_dialect;
        Ok(out)
    }

    fn synthesize_answer(
        &self,
        user_request: &str,
        executed_instruction: &str,
        compact_result: &str,
        provenance_summary: &str,
        max_tokens: usize,
    ) -> UepResult<InferenceOutput> {
        let sys = "Summarize the verified UEP execution result concisely using only facts present in Result and Provenance.";
        let usr = format!(
            "Question: {}\nExecuted: {}\nResult: {}\nProvenance: {}",
            user_request, executed_instruction, compact_result, provenance_summary
        );
        self.post_completion(sys, &usr, max_tokens)
    }
}

struct WorkerPipe {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

/// Persistent local subprocess inference bridge (zero commercial API / network dependency).
/// Speaks minimal line-escaped UEP-LOCAL-INF-V1 messages (`GEN` / `SYN`) over stdio pipes.
pub struct SubprocessInferenceBackend {
    model_id: String,
    worker: Mutex<WorkerPipe>,
}

impl SubprocessInferenceBackend {
    pub fn spawn(program: &str, args: &[&str], model_id: impl Into<String>) -> UepResult<Self> {
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| UepError::new(ErrorCode::ProviderError, format!("Failed spawning inference worker: {}", e)))?;
        let stdin = child.stdin.take().ok_or_else(|| {
            UepError::new(ErrorCode::ProviderError, "Missing inference worker stdin")
        })?;
        let stdout_raw = child.stdout.take().ok_or_else(|| {
            UepError::new(ErrorCode::ProviderError, "Missing inference worker stdout")
        })?;
        let mut stdout = BufReader::new(stdout_raw);
        let mut ready = String::new();
        stdout.read_line(&mut ready).map_err(|e| {
            UepError::new(ErrorCode::ProviderError, format!("Inference worker startup read failed: {}", e))
        })?;
        if !ready.starts_with("READY ") {
            let _ = child.kill();
            return Err(UepError::new(
                ErrorCode::ProviderError,
                format!("Inference worker did not emit READY banner (got '{}')", ready.trim()),
            ));
        }
        Ok(Self {
            model_id: model_id.into(),
            worker: Mutex::new(WorkerPipe { child, stdin, stdout }),
        })
    }

    fn rpc_call(&self, req_json: &str) -> UepResult<(String, usize, usize, u64)> {
        let t0 = Instant::now();
        let mut guard = self.worker.lock().map_err(|_| {
            UepError::new(ErrorCode::ProviderError, "Inference worker mutex poisoned")
        })?;
        guard.stdin.write_all(req_json.as_bytes()).and_then(|_| guard.stdin.write_all(b"\n")).map_err(|e| {
            UepError::new(ErrorCode::ProviderError, format!("Inference pipe write failed: {}", e))
        })?;
        guard.stdin.flush().ok();
        let mut resp_line = String::new();
        guard.stdout.read_line(&mut resp_line).map_err(|e| {
            UepError::new(ErrorCode::ProviderError, format!("Inference pipe read failed: {}", e))
        })?;
        if resp_line.trim().is_empty() {
            return Err(UepError::new(ErrorCode::ProviderError, "Inference worker closed pipe unexpectedly"));
        }
        let parsed = JsonVal::parse(resp_line.trim())?;
        let obj = parsed.as_object().ok_or_else(|| {
            UepError::new(ErrorCode::ValidationError, "Expected JSON object from inference worker")
        })?;
        if let Some(err) = obj.get("error").and_then(|v| v.as_str()) {
            return Err(UepError::new(ErrorCode::ProviderError, format!("Inference worker error: {}", err)));
        }
        let text = obj
            .get("text")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let in_toks = obj.get("in_tokens").and_then(|v| v.as_i64()).unwrap_or(0).max(0) as usize;
        let out_toks = obj.get("out_tokens").and_then(|v| v.as_i64()).unwrap_or(0).max(0) as usize;
        Ok((text, in_toks, out_toks, t0.elapsed().as_millis() as u64))
    }
}

impl Drop for SubprocessInferenceBackend {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.worker.lock() {
            let _ = guard.stdin.write_all(b"{\"cmd\":\"quit\"}\n");
            let _ = guard.stdin.flush();
            let _ = guard.child.kill();
            let _ = guard.child.wait();
        }
    }
}

impl InferenceBackend for SubprocessInferenceBackend {
    fn model_name(&self) -> &str {
        &self.model_id
    }

    fn generate_instruction(&self, prompt: &InferencePrompt) -> UepResult<InferenceOutput> {
        let user_msg = if prompt.conversation_summary.is_empty() {
            format!("{}\nTask: {}", prompt.capability_context, prompt.user_request)
        } else {
            format!(
                "{}\nPriorContext:\n{}\nTask: {}",
                prompt.capability_context, prompt.conversation_summary, prompt.user_request
            )
        };
        let payload = JsonVal::Object(BTreeMap::from([
            ("cmd".into(), JsonVal::Str("generate".into())),
            ("system".into(), JsonVal::Str(prompt.system_prompt.clone())),
            ("user".into(), JsonVal::Str(user_msg)),
            ("max_tokens".into(), JsonVal::Int(prompt.max_tokens as i64)),
            (
                "dialect".into(),
                JsonVal::Str(format!("{:?}", prompt.preferred_dialect)),
            ),
        ]))
        .to_json_string();
        let (text, in_toks, out_toks, ms) = self.rpc_call(&payload)?;
        Ok(InferenceOutput {
            text,
            dialect: prompt.preferred_dialect,
            model_id: self.model_id.clone(),
            input_tokens: in_toks,
            output_tokens: out_toks,
            latency_ms: ms,
        })
    }

    fn synthesize_answer(
        &self,
        user_request: &str,
        executed_instruction: &str,
        compact_result: &str,
        provenance_summary: &str,
        max_tokens: usize,
    ) -> UepResult<InferenceOutput> {
        let payload = JsonVal::Object(BTreeMap::from([
            ("cmd".into(), JsonVal::Str("generate".into())),
            (
                "system".into(),
                JsonVal::Str("Summarize the UEP execution output concisely and factually in 1-2 sentences using ONLY facts shown in Result.".into()),
            ),
            (
                "user".into(),
                JsonVal::Str(format!(
                    "Question: {}\nExecuted: {}\nResult: {}\nProvenance: {}",
                    user_request, executed_instruction, compact_result, provenance_summary
                )),
            ),
            ("max_tokens".into(), JsonVal::Int(max_tokens as i64)),
            ("dialect".into(), JsonVal::Str("Prose".into())),
        ]))
        .to_json_string();
        let (text, in_toks, out_toks, ms) = self.rpc_call(&payload)?;
        Ok(InferenceOutput {
            text,
            dialect: ModelDialect::UepAsg,
            model_id: self.model_id.clone(),
            input_tokens: in_toks,
            output_tokens: out_toks,
            latency_ms: ms,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalDecision {
    Approved { approver_id: String },
    Denied { reason: String },
}

#[derive(Debug, Clone)]
pub struct ApprovalPrompt {
    pub principal_id: String,
    pub tenant_id: String,
    pub canonical_script: String,
    pub write_capabilities: Vec<String>,
    pub plan_digest_hex: String,
}

/// Explicit human-in-the-loop gate consulted before minting write ExecutionAuthority.
pub trait ApprovalGate: Send + Sync {
    fn request_approval(&self, req: &ApprovalPrompt) -> ApprovalDecision;
}

/// Default safe fail-closed approval policy rejecting sensitive mutations automatically.
pub struct DenyWritesGate;

impl ApprovalGate for DenyWritesGate {
    fn request_approval(&self, req: &ApprovalPrompt) -> ApprovalDecision {
        ApprovalDecision::Denied {
            reason: format!(
                "Interactive human approval required for write capabilities [{}]",
                req.write_capabilities.join(", ")
            ),
        }
    }
}

/// Callback-based human approval handler for CLI / application hosts.
pub struct CallbackApprovalGate<F>(pub F);

impl<F> ApprovalGate for CallbackApprovalGate<F>
where
    F: Fn(&ApprovalPrompt) -> ApprovalDecision + Send + Sync,
{
    fn request_approval(&self, req: &ApprovalPrompt) -> ApprovalDecision {
        (self.0)(req)
    }
}

pub enum HostTarget {
    Embedded(Arc<UepRuntime>),
    RemoteTcp(Mutex<UepTcpClient>),
    RemoteMtls(Mutex<UepMtlsClient>),
}

#[derive(Debug, Clone)]
pub struct HostTurnOptions {
    pub preferred_dialect: ModelDialect,
    pub max_instruction_tokens: usize,
    pub max_answer_tokens: usize,
    pub budget_override: Option<BudgetSpec>,
    pub schema_token_budget: usize,
    pub max_preview_rows: usize,
    pub synthesize_final_answer: bool,
    pub max_recovery_attempts: u8,
}

impl Default for HostTurnOptions {
    fn default() -> Self {
        Self {
            preferred_dialect: ModelDialect::UepAsg,
            max_instruction_tokens: 96,
            max_answer_tokens: 96,
            budget_override: None,
            schema_token_budget: 400,
            max_preview_rows: 10,
            synthesize_final_answer: true,
            max_recovery_attempts: 2,
        }
    }
}

#[derive(Debug, Clone)]
pub struct HostTurnReport {
    pub user_request: String,
    pub discovered_capabilities: Vec<String>,
    pub model_raw_instruction: String,
    pub canonical_script: String,
    pub used_pattern_reuse: bool,
    pub authority_digest_hex: Option<String>,
    pub receipt_verified: bool,
    pub approval_decision: Option<ApprovalDecision>,
    pub execution_status: ExecutionStatus,
    pub compact_result_text: String,
    pub result_contract: Option<ResultContract>,
    pub created_refs: Vec<String>,
    pub recovery_actions: Vec<String>,
    pub final_answer: String,
    pub total_input_tokens: usize,
    pub total_output_tokens: usize,
    pub inference_ms: u64,
    pub execution_ms: u64,
}

pub struct UepNativeHost {
    pub target: HostTarget,
    pub session_id: String,
    pub principal: Principal,
    pub authority_signer: IdentityKeyPair,
    pub authority_pub: IdentityPublicKey,
    pub receipt_signer: IdentityKeyPair,
    pub policy_version: u32,
    pub catalog_hints: SemanticCatalogHints,
    pub cognitive_schema: CognitiveSchemaGraph,
    pub pattern_store: Mutex<PatternIntelligenceStore>,
    pub context_engine: Mutex<AdaptiveContextEngine>,
    pub replay_cache: Mutex<ReplayCache>,
    pub audit_log: Mutex<MerkleAuditLog>,
    pub approval_gate: Arc<dyn ApprovalGate>,
    pub project_config: UepProjectConfig,
    prior_fingerprints: Mutex<BTreeMap<String, String>>,
    turn_history: Mutex<Vec<String>>,
}

impl UepNativeHost {
    pub fn connect_embedded(
        runtime: Arc<UepRuntime>,
        client_id: &str,
        auth_token: &str,
        project_config: UepProjectConfig,
        approval_gate: Arc<dyn ApprovalGate>,
    ) -> UepResult<Self> {
        let ack = runtime.handshake(HandshakeRequest {
            client_id: client_id.into(),
            supported_versions: vec![project_config.protocol_version.clone()],
            auth_token: auth_token.into(),
            requested_codec: CodecKind::UbfV2,
            session_id: None,
        })?;
        let principal = Principal::new(&ack.principal_id, &project_config.runtime.tenant, ack.granted_scopes.clone());
        let auth_signer = IdentityKeyPair::generate(SignatureScheme::MlDsa65)?;
        let auth_pub = auth_signer.public_key();
        let rec_signer = IdentityKeyPair::generate(SignatureScheme::MlDsa65)?;
        Ok(Self {
            target: HostTarget::Embedded(runtime),
            session_id: ack.session_id,
            principal,
            authority_signer: auth_signer,
            authority_pub: auth_pub,
            receipt_signer: rec_signer,
            policy_version: project_config.security.min_policy_version,
            catalog_hints: SemanticCatalogHints::with_default_demo(),
            cognitive_schema: CognitiveSchemaGraph::with_default_demo(),
            pattern_store: Mutex::new(PatternIntelligenceStore::new()),
            context_engine: Mutex::new(AdaptiveContextEngine::new()),
            replay_cache: Mutex::new(ReplayCache::default()),
            audit_log: Mutex::new(MerkleAuditLog::default()),
            approval_gate,
            project_config,
            prior_fingerprints: Mutex::new(BTreeMap::new()),
            turn_history: Mutex::new(Vec::new()),
        })
    }

    pub fn from_existing_tcp(
        mut client: UepTcpClient,
        client_id: &str,
        auth_token: &str,
        project_config: UepProjectConfig,
        approval_gate: Arc<dyn ApprovalGate>,
    ) -> UepResult<Self> {
        let ack = client.handshake(client_id, auth_token, CodecKind::UbfV2)?;
        let principal = Principal::new(&ack.principal_id, &project_config.runtime.tenant, ack.granted_scopes.clone());
        let auth_signer = IdentityKeyPair::generate(SignatureScheme::MlDsa65)?;
        let auth_pub = auth_signer.public_key();
        let rec_signer = IdentityKeyPair::generate(SignatureScheme::MlDsa65)?;
        Ok(Self {
            target: HostTarget::RemoteTcp(Mutex::new(client)),
            session_id: ack.session_id,
            principal,
            authority_signer: auth_signer,
            authority_pub: auth_pub,
            receipt_signer: rec_signer,
            policy_version: project_config.security.min_policy_version,
            catalog_hints: SemanticCatalogHints::with_default_demo(),
            cognitive_schema: CognitiveSchemaGraph::with_default_demo(),
            pattern_store: Mutex::new(PatternIntelligenceStore::new()),
            context_engine: Mutex::new(AdaptiveContextEngine::new()),
            replay_cache: Mutex::new(ReplayCache::default()),
            audit_log: Mutex::new(MerkleAuditLog::default()),
            approval_gate,
            project_config,
            prior_fingerprints: Mutex::new(BTreeMap::new()),
            turn_history: Mutex::new(Vec::new()),
        })
    }

    pub fn from_existing_mtls(
        client: UepMtlsClient,
        session_id: String,
        principal: Principal,
        project_config: UepProjectConfig,
        approval_gate: Arc<dyn ApprovalGate>,
    ) -> UepResult<Self> {
        let auth_signer = IdentityKeyPair::generate(SignatureScheme::MlDsa65)?;
        let auth_pub = auth_signer.public_key();
        let rec_signer = IdentityKeyPair::generate(SignatureScheme::MlDsa65)?;
        Ok(Self {
            target: HostTarget::RemoteMtls(Mutex::new(client)),
            session_id,
            principal,
            authority_signer: auth_signer,
            authority_pub: auth_pub,
            receipt_signer: rec_signer,
            policy_version: project_config.security.min_policy_version,
            catalog_hints: SemanticCatalogHints::with_default_demo(),
            cognitive_schema: CognitiveSchemaGraph::with_default_demo(),
            pattern_store: Mutex::new(PatternIntelligenceStore::new()),
            context_engine: Mutex::new(AdaptiveContextEngine::new()),
            replay_cache: Mutex::new(ReplayCache::default()),
            audit_log: Mutex::new(MerkleAuditLog::default()),
            approval_gate,
            project_config,
            prior_fingerprints: Mutex::new(BTreeMap::new()),
            turn_history: Mutex::new(Vec::new()),
        })
    }

    pub fn register_pattern(
        &self,
        pattern_id: &str,
        intent_tag: &str,
        template: &str,
        param_types: BTreeMap<String, uep_core::value::UepType>,
        caps: Vec<(String, Effect)>,
    ) -> UepResult<String> {
        let reg = self.snapshot_registry()?;
        let mut store = self.pattern_store.lock().map_err(|_| {
            UepError::new(ErrorCode::ProviderError, "Pattern store poisoned")
        })?;
        store.register_pattern(
            pattern_id,
            &self.principal.tenant,
            intent_tag,
            template,
            param_types,
            caps,
            &reg,
            self.policy_version,
        )
    }

    fn snapshot_registry(&self) -> UepResult<Arc<CapabilityRegistry>> {
        match &self.target {
            HostTarget::Embedded(rt) => rt.registry_snapshot(),
            _ => Ok(Arc::new(CapabilityRegistry::new())),
        }
    }

    pub fn discover_authorized(&self, query: Option<&str>, token_budget: usize) -> UepResult<(Vec<String>, String)> {
        let req = DiscoverRequest {
            session_id: self.session_id.clone(),
            namespace: None,
            query: query.map(str::to_string),
            effect: None,
            known_digest: None,
        };
        let disc = match &self.target {
            HostTarget::Embedded(rt) => rt.discover(req)?,
            HostTarget::RemoteTcp(c) => c.lock().map_err(|_| UepError::new(ErrorCode::ProviderError, "TCP client lock"))?.discover(req)?,
            HostTarget::RemoteMtls(c) => c.lock().map_err(|_| UepError::new(ErrorCode::ProviderError, "mTLS client lock"))?.discover(req)?,
        };
        let mut lines = Vec::new();
        let mut ids = Vec::new();
        let mut used = 0usize;
        for cap in disc.capabilities {
            let line = format!("  {} — {}", cap.signature, cap.summary);
            let t = approx_token_count(&line);
            if used + t > token_budget && !lines.is_empty() {
                break;
            }
            used += t;
            ids.push(cap.id);
            lines.push(line);
        }
        Ok((ids, format!("Authorized UEP Capabilities:\n{}", lines.join("\n"))))
    }

    /// Executes one full 8-step conversational UEP workflow turn.
    pub fn run_turn(
        &self,
        backend: &dyn InferenceBackend,
        user_request: &str,
        opts: &HostTurnOptions,
    ) -> UepResult<HostTurnReport> {
        // Step 1-2: Discover authorized capabilities strictly bounded to context budget
        let (cap_ids, cap_context) = self.discover_authorized(None, opts.schema_token_budget)?;
        let history_summary = self
            .turn_history
            .lock()
            .map(|h| h.iter().rev().take(2).rev().cloned().collect::<Vec<_>>().join("\n"))
            .unwrap_or_default();

        // Step 3: Model generates UEP instruction (dialect-agnostic)
        let sys_prompt = build_dialect_prompt(opts.preferred_dialect);
        let gen = backend.generate_instruction(&InferencePrompt {
            system_prompt: sys_prompt,
            capability_context: cap_context,
            conversation_summary: history_summary,
            user_request: user_request.to_string(),
            max_tokens: opts.max_instruction_tokens,
            preferred_dialect: opts.preferred_dialect,
        })?;
        let mut total_in = gen.input_tokens;
        let mut total_out = gen.output_tokens;
        let mut total_inf_ms = gen.latency_ms;

        let raw_cleaned = clean_model_instruction(&gen.text, opts.preferred_dialect);

        // Step 4: Compile / resolve pattern / validate deterministically
        let (canonical_script, used_pattern) = self.lower_model_instruction(&raw_cleaned, opts.preferred_dialect)?;
        let program = parse_program(&canonical_script)?;

        // Step 5: Inspect AST side effects -> enforce human ApprovalGate -> sign ML-DSA-65 ExecutionAuthority
        let (invs, _) = inspect_program_requirements(&program);
        let providers: BTreeSet<String> = invs.iter().map(|i| i.provider_ns.clone()).collect();
        let capabilities: BTreeSet<String> = invs.iter().map(|i| i.cap_id.clone()).collect();
        let has_write = invs.iter().any(|i| i.effect == Effect::Write);
        let plan_digest = canonical_plan_digest(&program);
        let plan_digest_hex: String = plan_digest[..12].iter().map(|b| format!("{:02x}", b)).collect();

        let mut approval_decision = None;
        if has_write {
            let dec = self.approval_gate.request_approval(&ApprovalPrompt {
                principal_id: self.principal.id.clone(),
                tenant_id: self.principal.tenant.clone(),
                canonical_script: canonical_script.clone(),
                write_capabilities: capabilities.iter().cloned().collect(),
                plan_digest_hex: plan_digest_hex.clone(),
            });
            approval_decision = Some(dec.clone());
            if let ApprovalDecision::Denied { reason } = dec {
                let err = UepError::new(ErrorCode::PermissionDenied, format!("Execution denied by human approval gate: {}", reason));
                return Ok(HostTurnReport {
                    user_request: user_request.into(),
                    discovered_capabilities: cap_ids,
                    model_raw_instruction: gen.text,
                    canonical_script,
                    used_pattern_reuse: used_pattern,
                    authority_digest_hex: None,
                    receipt_verified: false,
                    approval_decision,
                    execution_status: ExecutionStatus::Failed,
                    compact_result_text: format!("DENIED ({}): {}", err.code.as_str(), err.message),
                    result_contract: None,
                    created_refs: Vec::new(),
                    recovery_actions: Vec::new(),
                    final_answer: format!("Blocked pending approval: {}", reason),
                    total_input_tokens: total_in,
                    total_output_tokens: total_out,
                    inference_ms: total_inf_ms,
                    execution_ms: 0,
                });
            }
        }

        let reg_snap = self.snapshot_registry()?;
        let mut needed_scopes = BTreeSet::new();
        for cid in &capabilities {
            if let Some(sp) = reg_snap.get_spec(cid) {
                if !sp.required_scope.is_empty() {
                    needed_scopes.insert(sp.required_scope.clone());
                }
            }
        }
        let eff_budget = opts.budget_override.unwrap_or(self.project_config.budgets);
        let auth = ExecutionAuthority::issue(
            AuthorityGrantSpec {
                request_id: format!("host_{}", plan_digest_hex),
                client_id: self.principal.id.clone(),
                tenant_id: self.principal.tenant.clone(),
                plan_digest,
                authorized_providers: providers,
                permitted_capabilities: capabilities.clone(),
                allow_read: true,
                allow_write: has_write,
                data_scopes: needed_scopes,
                ref_scopes: BTreeSet::new(),
                max_budget: eff_budget,
                requires_approval: has_write,
                approved_by: approval_decision.as_ref().and_then(|d| match d {
                    ApprovalDecision::Approved { approver_id } => Some(approver_id.clone()),
                    _ => None,
                }),
                ttl_secs: 120,
                policy_version: self.policy_version,
            },
            &self.authority_signer,
        )?;
        let auth_hex: String = auth.authority_digest()[..12].iter().map(|b| format!("{:02x}", b)).collect();

        // Step 6: Execute under Quantum Guard authority with deterministic recovery on transient read errors
        let mut recovery_actions = Vec::new();
        let mut exec_ms = 0u64;
        let (resp, maybe_receipt) = self.execute_with_recovery(
            &canonical_script,
            eff_budget,
            &auth,
            &reg_snap,
            if has_write { Effect::Write } else { Effect::Read },
            opts.max_recovery_attempts,
            &mut recovery_actions,
            &mut exec_ms,
        )?;

        let receipt_verified = maybe_receipt
            .map(|r| r.verify(&self.receipt_signer.public_key()).is_ok())
            .unwrap_or(false);

        // Step 7: Shape compact ResultContract via Adaptive Context Engine + retain opaque @refs
        let mut created_refs: Vec<String> = resp.created_refs.iter().map(|r| r.id.clone()).collect();
        let (compact_text, result_contract) = if let Some(ref val) = resp.value {
            if let Value::Ref(ref rh) = val {
                if !created_refs.contains(&rh.id) {
                    created_refs.push(rh.id.clone());
                }
            }
            let prior_fp = self
                .prior_fingerprints
                .lock()
                .ok()
                .and_then(|g| g.get(&plan_digest_hex).cloned());
            let adapted = self
                .context_engine
                .lock()
                .map_err(|_| UepError::new(ErrorCode::ProviderError, "Context engine poisoned"))?
                .adapt(
                    &self.session_id,
                    val,
                    &ContextBudgetRequest {
                        max_tokens: self.project_config.context_budget.max_schema_tokens,
                        max_preview_rows: opts.max_preview_rows,
                        select_fields: None,
                        mandatory_fields: BTreeSet::new(),
                        allow_lossy_summary: false,
                        prior_fingerprint: prior_fp,
                        ref_handle: resp.created_refs.first().cloned(),
                        provenance_sources: capabilities.iter().cloned().collect(),
                        permitted_followups: vec!["filter".into(), "select".into(), "agg".into(), "limit".into()],
                    },
                )?;
            if let Ok(mut g) = self.prior_fingerprints.lock() {
                g.insert(plan_digest_hex.clone(), adapted.contract.context_fingerprint.clone());
            }
            (adapted.model_value.to_compact_text(), Some(adapted.contract))
        } else if let Some(ref err) = resp.error {
            (format!("ERROR {}: {}", err.code.as_str(), err.message), None)
        } else {
            ("null".into(), None)
        };

        // Step 8: Model synthesizes grounded final response (or concise error summary)
        let prov = format!(
            "status={:?} ops={} waves={} caps=[{}] refs=[{}]",
            resp.status,
            resp.metrics.ops_executed,
            resp.metrics.parallel_waves,
            capabilities.iter().cloned().collect::<Vec<_>>().join(","),
            created_refs.join(",")
        );
        let final_answer = if opts.synthesize_final_answer && resp.status == ExecutionStatus::Completed {
            let syn = backend.synthesize_answer(
                user_request,
                &canonical_script,
                &compact_text,
                &prov,
                opts.max_answer_tokens,
            )?;
            total_in += syn.input_tokens;
            total_out += syn.output_tokens;
            total_inf_ms += syn.latency_ms;
            syn.text
        } else {
            compact_text.clone()
        };

        if let Ok(mut h) = self.turn_history.lock() {
            h.push(format!("User: {} -> UEP: {} -> Res: {}", user_request, canonical_script, compact_text));
        }

        Ok(HostTurnReport {
            user_request: user_request.into(),
            discovered_capabilities: cap_ids,
            model_raw_instruction: gen.text,
            canonical_script,
            used_pattern_reuse: used_pattern,
            authority_digest_hex: Some(auth_hex),
            receipt_verified,
            approval_decision,
            execution_status: resp.status,
            compact_result_text: compact_text,
            result_contract,
            created_refs,
            recovery_actions,
            final_answer,
            total_input_tokens: total_in,
            total_output_tokens: total_out,
            inference_ms: total_inf_ms,
            execution_ms: exec_ms,
        })
    }

    fn lower_model_instruction(&self, raw: &str, dialect: ModelDialect) -> UepResult<(String, bool)> {
        let reg = self.snapshot_registry()?;
        // Pattern call detection works seamlessly across dialects when JSON `op:"pattern"` is returned
        if raw.trim_start().starts_with('{') && raw.contains("\"pattern\"") {
            let parsed = JsonVal::parse(raw.trim())?;
            let pobj = parsed.as_object();
            if pobj.and_then(|m| m.get("op")).and_then(|v| v.as_str()) == Some("pattern") {
                let pid = pobj
                    .and_then(|m| m.get("id"))
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| UepError::new(ErrorCode::ValidationError, "Pattern call missing id"))?;
                let mut params = BTreeMap::new();
                if let Some(JsonVal::Object(map)) = pobj.and_then(|m| m.get("params")) {
                    for (k, v) in map {
                        params.insert(k.clone(), json_to_value(v));
                    }
                }
                let mut store = self.pattern_store.lock().map_err(|_| {
                    UepError::new(ErrorCode::ProviderError, "Pattern store poisoned")
                })?;
                let (instantiated, _fp) = store.instantiate_authorised(
                    pid,
                    &self.principal,
                    &params,
                    &reg,
                    self.policy_version,
                )?;
                return Ok((instantiated, true));
            }
        }

        match dialect {
            ModelDialect::CanonicalUepV01 => {
                parse_program(raw)?;
                Ok((raw.to_string(), false))
            }
            ModelDialect::CognitiveVNext => {
                let vnext = CognitiveCompiler::parse_vnext_json(raw)?;
                let comp = CognitiveCompiler::compile(
                    &vnext,
                    raw,
                    &self.cognitive_schema,
                    &self.principal,
                    &self.catalog_hints,
                    &reg,
                )?;
                Ok((comp.canonical_script, false))
            }
            ModelDialect::PatternCall => Err(UepError::new(
                ErrorCode::ValidationError,
                "Expected {\"op\":\"pattern\",\"id\":...,\"params\":{...}} JSON",
            )),
            ModelDialect::UepAsg => {
                if raw.trim_start().starts_with('{') {
                    // Fallback gracefully if model returned vNext JSON cleanly
                    let vnext = CognitiveCompiler::parse_vnext_json(raw)?;
                    let comp = CognitiveCompiler::compile(
                        &vnext,
                        raw,
                        &self.cognitive_schema,
                        &self.principal,
                        &self.catalog_hints,
                        &reg,
                    )?;
                    return Ok((comp.canonical_script, false));
                }
                if raw.contains("read ") && raw.trim_start().starts_with("return ") {
                    parse_program(raw)?;
                    return Ok((raw.to_string(), false));
                }
                match UniversalIntentCompiler::compile(raw, &reg, &self.principal, &self.catalog_hints) {
                    IntentCompileOutcome::Compiled(c) => Ok((c.canonical_script, false)),
                    IntentCompileOutcome::ClarificationRequired(clar) => Err(UepError::new(
                        ErrorCode::ValidationError,
                        format!("Clarification required: {}", clar.message),
                    )),
                    IntentCompileOutcome::Failed { error, .. } => Err(error),
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_with_recovery(
        &self,
        script: &str,
        budget: BudgetSpec,
        auth: &ExecutionAuthority,
        reg_snap: &uep_core::capability::CapabilityRegistry,
        effect: Effect,
        max_attempts: u8,
        recovery_log: &mut Vec<String>,
        exec_ms: &mut u64,
    ) -> UepResult<(ExecuteResponse, Option<ExecutionReceipt>)> {
        let mut attempt = 0u8;
        loop {
            let mut req = ExecuteRequest::new(&self.session_id, script);
            req.request_id = format!("hreq_{}_{}", attempt, auth.request_id);
            req.budget_override = Some(budget);
            let t0 = Instant::now();
            match &self.target {
                HostTarget::Embedded(rt) => {
                    let mut rc = self.replay_cache.lock().map_err(|_| UepError::new(ErrorCode::ProviderError, "Replay lock"))?;
                    let mut log = self.audit_log.lock().map_err(|_| UepError::new(ErrorCode::ProviderError, "Audit lock"))?;
                    let (resp, rec_res) = rt.execute_with_quantum_guard(
                        req,
                        auth,
                        &self.authority_pub,
                        &self.receipt_signer,
                        self.policy_version,
                        &mut rc,
                        &mut log,
                    );
                    *exec_ms += t0.elapsed().as_millis() as u64;
                    if resp.status == ExecutionStatus::Completed || attempt >= max_attempts {
                        return Ok((resp, rec_res.ok()));
                    }
                    if let Some(ref err) = resp.error {
                        let action = ExecutionRecoveryPlanner::classify(
                            err,
                            None,
                            effect,
                            attempt + 1,
                            max_attempts,
                            reg_snap,
                            &self.principal,
                            false,
                            None,
                        );
                        recovery_log.push(format!("{:?}", action));
                        match action {
                            RecoveryAction::RetryWithBackoff { .. } => {
                                attempt += 1;
                                continue;
                            }
                            _ => return Ok((resp, rec_res.ok())),
                        }
                    }
                    return Ok((resp, rec_res.ok()));
                }
                HostTarget::RemoteTcp(c) => {
                    let resp = c.lock().map_err(|_| UepError::new(ErrorCode::ProviderError, "TCP lock"))?.execute(req)?;
                    *exec_ms += t0.elapsed().as_millis() as u64;
                    return Ok((resp, None));
                }
                HostTarget::RemoteMtls(c) => {
                    let resp = c.lock().map_err(|_| UepError::new(ErrorCode::ProviderError, "mTLS lock"))?.execute(req)?;
                    *exec_ms += t0.elapsed().as_millis() as u64;
                    return Ok((resp, None));
                }
            }
        }
    }
}

fn json_to_value(v: &JsonVal) -> Value {
    match v {
        JsonVal::Null => Value::Null,
        JsonVal::Bool(b) => Value::Bool(*b),
        JsonVal::Int(i) => Value::Int(*i),
        JsonVal::Float(f) => Value::Float(*f),
        JsonVal::Str(s) => Value::Text(s.clone()),
        _ => Value::Text(v.to_json_string()),
    }
}

fn build_dialect_prompt(d: ModelDialect) -> String {
    match d {
        ModelDialect::CognitiveVNext => {
            "Output ONLY one JSON object (no prose/markdown) matching UEP Semantic Language vNext.\n\
             Examples:\n\
             Task: Show top 2 users in India (id, name) -> {\"op\":\"query\",\"target\":\"users\",\"where\":{\"country\":\"India\"},\"select\":[\"id\",\"name\"],\"limit\":2}\n\
             Task: Keep a 60s reference to events_10k and aggregate cnt and sum:revenue by region -> {\"op\":\"ref_agg\",\"target\":\"events_10k\",\"ttl\":60,\"by\":[\"region\"],\"agg\":[\"cnt\",\"sum:revenue\"]}\n\
             Task: Join unpaid customers with invoices_2026 by region -> {\"op\":\"join_agg\",\"left\":\"customers\",\"right\":\"invoices_2026\",\"where\":{\"status\":\"unpaid\"},\"by\":[\"region\"],\"agg\":[\"cnt\"]}\n\
             Task: Invoke cached pattern -> {\"op\":\"pattern\",\"id\":\"<pattern_id>\",\"params\":{...}}"
                .into()
        }
        ModelDialect::PatternCall => {
            "Output ONLY one JSON pattern invocation: {\"op\":\"pattern\",\"id\":\"<pattern_id>\",\"params\":{...}}.".into()
        }
        ModelDialect::CanonicalUepV01 => {
            "Output ONLY valid canonical `uep 0.1` script syntax (no markdown or explanation).".into()
        }
        ModelDialect::UepAsg => {
            "You translate tasks into UEP-ASG 0.4 semantic pipelines (output ONLY executable code, no explanation).\n\
             Syntax examples:\n\
             - retrieve(\"users\") | filter(country == \"India\") | project(id, name) | return(limit=3)\n\
             - r = retrieve(\"events_10k\") | reference(ttl=60); return r | aggregate(by=[region], cnt=count(), total=sum(revenue))\n\
             - return write memdb.insert(table=\"users\", row={id: 950, name: \"Ada\"})"
                .into()
        }
    }
}

pub fn clean_model_instruction(raw: &str, dialect: ModelDialect) -> String {
    let trimmed = raw.trim();
    let stripped = if let Some(idx) = trimmed.find("```") {
        let rest = &trimmed[idx + 3..];
        let body = rest.split_once('\n').map(|(_, b)| b).unwrap_or(rest);
        body.split("```").next().unwrap_or(body).trim()
    } else {
        trimmed
    };
    let extract_json = matches!(dialect, ModelDialect::CognitiveVNext | ModelDialect::PatternCall);
    if extract_json || stripped.trim_start().starts_with('{') {
        if let Some(start) = stripped.find('{') {
            let bytes = stripped.as_bytes();
            let mut depth = 0usize;
            let mut in_str = false;
            let mut esc = false;
            for (off, &b) in bytes[start..].iter().enumerate() {
                if esc {
                    esc = false;
                    continue;
                }
                if b == b'\\' && in_str {
                    esc = true;
                } else if b == b'"' {
                    in_str = !in_str;
                } else if !in_str {
                    if b == b'{' {
                        depth += 1;
                    } else if b == b'}' {
                        depth -= 1;
                        if depth == 0 {
                            return stripped[start..start + off + 1].trim().to_string();
                        }
                    }
                }
            }
        }
    }
    stripped.trim().to_string()
}
