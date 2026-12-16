//! UEP Cryptographic Execution Authority (CEA).
//!
//! Binds client identity, tenant, canonical SHA-384 execution plan digest, authorized providers,
//! permitted capabilities, explicit read/write permissions, data & reference scopes, budget ceiling,
//! approval metadata, request ID, expiration, policy version, and single-use replay nonce into
//! a post-quantum signed authorization token verified independently by runtimes and providers.

use std::collections::BTreeSet;

use sha2::{Digest, Sha384};

use crate::ast::{AggFn, BudgetAst, Effect, Expr, ExprKind, JoinKind, PipeOp, Program, ReturnStmt, Stmt};
use crate::budget::BudgetSpec;
use crate::error::{ErrorCode, UepError, UepResult};
use crate::quantum::{
    commit_fields, current_unix_secs, os_random_32, HashAlgorithm, IdentityKeyPair,
    IdentityPublicKey, QuantumSignature, ReplayCache, SignatureScheme,
};
use crate::value::UepType;

pub const AUTHORITY_VERSION: u16 = 1;

/// Computes the canonical SHA-384 digest of a parsed UEP `Program` AST,
/// ignoring spans/whitespace so any change to provider calls, effects, literals,
/// pipes, branches, or fallback alters the digest deterministically.
pub fn canonical_plan_digest(program: &Program) -> [u8; 48] {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(b"UEP-PLAN-v1");
    match program.version {
        Some(v) => {
            buf.push(1);
            buf.extend_from_slice(&v.to_bits().to_be_bytes());
        }
        None => buf.push(0),
    }
    match &program.budget {
        Some(b) => {
            buf.push(1);
            encode_budget_ast(&mut buf, b);
        }
        None => buf.push(0),
    }
    buf.extend_from_slice(&(program.inputs.len() as u32).to_be_bytes());
    for inp in &program.inputs {
        encode_str(&mut buf, &inp.name);
        encode_type(&mut buf, &inp.ty);
        match &inp.default {
            Some(e) => {
                buf.push(1);
                encode_expr(&mut buf, e);
            }
            None => buf.push(0),
        }
    }
    encode_stmt_list(&mut buf, &program.statements);
    encode_opt_ret(&mut buf, &program.return_stmt);

    let mut h = Sha384::new();
    h.update(&buf);
    let fin = h.finalize();
    let mut out = [0u8; 48];
    out.copy_from_slice(&fin);
    out
}

/// Extracted static requirements of a compiled program for pre-execution authority checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanInvocation {
    pub provider_ns: String,
    pub cap_id: String,
    pub effect: Effect,
}

/// Walks a parsed `Program` collecting every `(provider_ns, cap_id, effect)` and referenced IDs.
pub fn inspect_program_requirements(program: &Program) -> (Vec<PlanInvocation>, BTreeSet<String>) {
    let mut calls = Vec::new();
    let mut refs = BTreeSet::new();
    for inp in &program.inputs {
        if let Some(d) = &inp.default {
            collect_expr_reqs(d, &mut calls, &mut refs);
        }
    }
    collect_stmt_reqs(&program.statements, &mut calls, &mut refs);
    if let Some(r) = &program.return_stmt {
        collect_expr_reqs(&r.expr, &mut calls, &mut refs);
    }
    (calls, refs)
}

fn collect_stmt_reqs(
    stmts: &[Stmt],
    calls: &mut Vec<PlanInvocation>,
    refs: &mut BTreeSet<String>,
) {
    for s in stmts {
        match s {
            Stmt::Binding { expr, .. } | Stmt::Expr { expr, .. } => {
                collect_expr_reqs(expr, calls, refs)
            }
            Stmt::Par { statements, .. } => collect_stmt_reqs(statements, calls, refs),
            Stmt::If {
                cond,
                then_body,
                then_return,
                else_body,
                else_return,
                ..
            } => {
                collect_expr_reqs(cond, calls, refs);
                collect_stmt_reqs(then_body, calls, refs);
                if let Some(r) = then_return {
                    collect_expr_reqs(&r.expr, calls, refs);
                }
                collect_stmt_reqs(else_body, calls, refs);
                if let Some(r) = else_return {
                    collect_expr_reqs(&r.expr, calls, refs);
                }
            }
            Stmt::Try {
                try_body,
                try_return,
                catch_body,
                catch_return,
                ..
            } => {
                collect_stmt_reqs(try_body, calls, refs);
                if let Some(r) = try_return {
                    collect_expr_reqs(&r.expr, calls, refs);
                }
                collect_stmt_reqs(catch_body, calls, refs);
                if let Some(r) = catch_return {
                    collect_expr_reqs(&r.expr, calls, refs);
                }
            }
            Stmt::Drop { target, .. } => collect_expr_reqs(target, calls, refs),
        }
    }
}

fn collect_expr_reqs(expr: &Expr, calls: &mut Vec<PlanInvocation>, refs: &mut BTreeSet<String>) {
    match &expr.kind {
        ExprKind::Null
        | ExprKind::Bool(_)
        | ExprKind::Int(_)
        | ExprKind::Float(_)
        | ExprKind::Str(_)
        | ExprKind::Ident(_) => {}
        ExprKind::List(items) => {
            for e in items {
                collect_expr_reqs(e, calls, refs);
            }
        }
        ExprKind::Record(fields) => {
            for (_, e) in fields {
                collect_expr_reqs(e, calls, refs);
            }
        }
        ExprKind::FieldAccess { target, .. } | ExprKind::Unary { expr: target, .. } => {
            collect_expr_reqs(target, calls, refs);
        }
        ExprKind::Binary { left, right, .. } => {
            collect_expr_reqs(left, calls, refs);
            collect_expr_reqs(right, calls, refs);
        }
        ExprKind::Fallback { primary, fallback } => {
            collect_expr_reqs(primary, calls, refs);
            collect_expr_reqs(fallback, calls, refs);
        }
        ExprKind::Pipe { input, op } => {
            collect_expr_reqs(input, calls, refs);
            if let PipeOp::Filter(cond) = op {
                collect_expr_reqs(cond, calls, refs);
            }
        }
        ExprKind::ProviderCall {
            effect,
            cap_id,
            args,
        } => {
            let ns = cap_id.split('.').next().unwrap_or("").to_string();
            calls.push(PlanInvocation {
                provider_ns: ns,
                cap_id: cap_id.clone(),
                effect: *effect,
            });
            for (_, e) in args {
                collect_expr_reqs(e, calls, refs);
            }
        }
        ExprKind::Join { left, right, .. } | ExprKind::Compare { left, right, .. } => {
            collect_expr_reqs(left, calls, refs);
            collect_expr_reqs(right, calls, refs);
        }
        ExprKind::RefLookup { id } => {
            refs.insert(id.clone());
        }
    }
}

/// Cryptographically signed UEP Execution Authority granting bounded rights to run a specific plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionAuthority {
    pub version: u16,
    pub request_id: String,
    pub client_id: String,
    pub tenant_id: String,
    pub plan_digest: [u8; 48],
    pub authorized_providers: BTreeSet<String>,
    pub permitted_capabilities: BTreeSet<String>,
    pub allow_read: bool,
    pub allow_write: bool,
    pub data_scopes: BTreeSet<String>,
    pub ref_scopes: BTreeSet<String>,
    pub max_budget: BudgetSpec,
    pub requires_approval: bool,
    pub approved_by: Option<String>,
    pub issued_at: u64,
    pub expires_at: u64,
    pub policy_version: u32,
    pub replay_nonce: [u8; 32],
    pub issuer_pub_key: IdentityPublicKey,
    pub signature: QuantumSignature,
}

/// Unsigned input parameters to construct and sign an `ExecutionAuthority`.
#[derive(Debug, Clone)]
pub struct AuthorityGrantSpec {
    pub request_id: String,
    pub client_id: String,
    pub tenant_id: String,
    pub plan_digest: [u8; 48],
    pub authorized_providers: BTreeSet<String>,
    pub permitted_capabilities: BTreeSet<String>,
    pub allow_read: bool,
    pub allow_write: bool,
    pub data_scopes: BTreeSet<String>,
    pub ref_scopes: BTreeSet<String>,
    pub max_budget: BudgetSpec,
    pub requires_approval: bool,
    pub approved_by: Option<String>,
    pub ttl_secs: u64,
    pub policy_version: u32,
}

impl ExecutionAuthority {
    /// Issues and signs a fresh `ExecutionAuthority` with OS CSPRNG replay nonce.
    pub fn issue(spec: AuthorityGrantSpec, issuer_key: &IdentityKeyPair) -> UepResult<Self> {
        let now = current_unix_secs();
        let replay_nonce = os_random_32()?;
        let mut auth = Self {
            version: AUTHORITY_VERSION,
            request_id: spec.request_id,
            client_id: spec.client_id,
            tenant_id: spec.tenant_id,
            plan_digest: spec.plan_digest,
            authorized_providers: spec.authorized_providers,
            permitted_capabilities: spec.permitted_capabilities,
            allow_read: spec.allow_read,
            allow_write: spec.allow_write,
            data_scopes: spec.data_scopes,
            ref_scopes: spec.ref_scopes,
            max_budget: spec.max_budget,
            requires_approval: spec.requires_approval,
            approved_by: spec.approved_by,
            issued_at: now,
            expires_at: now + spec.ttl_secs.max(1),
            policy_version: spec.policy_version,
            replay_nonce,
            issuer_pub_key: issuer_key.public_key(),
            signature: QuantumSignature {
                scheme: issuer_key.scheme(),
                bytes: Vec::new(),
            },
        };
        let digest = auth.signing_digest();
        auth.signature = issuer_key.sign(&digest)?;
        Ok(auth)
    }

    pub fn canonical_body(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.version.to_be_bytes());
        encode_str(&mut out, &self.request_id);
        encode_str(&mut out, &self.client_id);
        encode_str(&mut out, &self.tenant_id);
        out.extend_from_slice(&self.plan_digest);
        encode_set(&mut out, &self.authorized_providers);
        encode_set(&mut out, &self.permitted_capabilities);
        out.push(self.allow_read as u8);
        out.push(self.allow_write as u8);
        encode_set(&mut out, &self.data_scopes);
        encode_set(&mut out, &self.ref_scopes);
        out.extend_from_slice(&self.max_budget.tokens.to_be_bytes());
        out.extend_from_slice(&self.max_budget.ops.to_be_bytes());
        out.extend_from_slice(&self.max_budget.ms.to_be_bytes());
        out.extend_from_slice(&self.max_budget.bytes.to_be_bytes());
        out.extend_from_slice(&self.max_budget.rows.to_be_bytes());
        out.push(self.requires_approval as u8);
        match &self.approved_by {
            Some(a) => {
                out.push(1);
                encode_str(&mut out, a);
            }
            None => out.push(0),
        }
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        out.extend_from_slice(&self.policy_version.to_be_bytes());
        out.extend_from_slice(&self.replay_nonce);
        out.push(self.issuer_pub_key.scheme as u8);
        encode_bytes(&mut out, &self.issuer_pub_key.bytes);
        out
    }

    pub fn signing_digest(&self) -> [u8; 48] {
        crate::quantum::sha384_commit(b"UEP-EXEC-AUTH-v1", &[&self.canonical_body()])
    }

    pub fn authority_digest(&self) -> [u8; 48] {
        crate::quantum::sha384_commit(
            b"UEP-AUTH-ID-v1",
            &[&self.canonical_body(), &self.signature.bytes],
        )
    }

    /// Verifies cryptographic validity, trusted issuer binding, expiration, policy version,
    /// execution plan digest, provider/capability/effect/scope boundaries, budget limits,
    /// approval requirements, and single-use replay protection.
    pub fn verify_for_program(
        &self,
        expected_issuer: &IdentityPublicKey,
        min_policy_version: u32,
        expected_client: &str,
        expected_tenant: &str,
        program: &Program,
        required_data_scopes_for_cap: impl Fn(&str) -> Vec<String>,
        requested_budget: &BudgetSpec,
        replay_cache: Option<&mut ReplayCache>,
    ) -> UepResult<()> {
        self.verify_envelope_only(expected_issuer, min_policy_version, expected_client, expected_tenant)?;

        let actual_digest = canonical_plan_digest(program);
        if !crate::quantum::constant_time_eq(&self.plan_digest, &actual_digest) {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                "ExecutionAuthority plan_digest mismatch: script modified after authorization",
            ));
        }

        if requested_budget.tokens > self.max_budget.tokens
            || requested_budget.ops > self.max_budget.ops
            || requested_budget.ms > self.max_budget.ms
            || requested_budget.bytes > self.max_budget.bytes
            || requested_budget.rows > self.max_budget.rows
        {
            return Err(UepError::new(
                ErrorCode::BudgetExceeded,
                "Requested execution budget exceeds cryptographically authorized ceiling",
            ));
        }

        let (invocations, refs) = inspect_program_requirements(program);
        let mut has_write = false;
        for inv in &invocations {
            if inv.effect == Effect::Write {
                has_write = true;
            }
            self.authorize_capability_call(
                &inv.provider_ns,
                &inv.cap_id,
                inv.effect,
                &required_data_scopes_for_cap(&inv.cap_id),
            )?;
        }

        for r in &refs {
            if !self.ref_scopes.is_empty() && !self.ref_scopes.contains(r) && !self.ref_scopes.contains("*") {
                return Err(UepError::new(
                    ErrorCode::PermissionDenied,
                    format!("Reference '{}' not permitted by ExecutionAuthority ref_scopes", r),
                ));
            }
        }

        if let Some(cache) = replay_cache {
            if has_write || self.requires_approval {
                cache.check_and_record(self.replay_nonce, self.expires_at)?;
            }
        }
        Ok(())
    }

    /// Lightweight envelope & signature check without AST context (used by remote providers).
    pub fn verify_envelope_only(
        &self,
        expected_issuer: &IdentityPublicKey,
        min_policy_version: u32,
        expected_client: &str,
        expected_tenant: &str,
    ) -> UepResult<()> {
        if self.version != AUTHORITY_VERSION {
            return Err(UepError::new(
                ErrorCode::UnsupportedVersion,
                format!("Unsupported ExecutionAuthority version {}", self.version),
            ));
        }
        if self.issuer_pub_key != *expected_issuer {
            return Err(UepError::new(
                ErrorCode::Unauthenticated,
                "ExecutionAuthority issuer key does not match pinned trusted authority",
            ));
        }
        let digest = self.signing_digest();
        expected_issuer.verify(&digest, &self.signature)?;

        let now = current_unix_secs();
        if now < self.issued_at || now > self.expires_at {
            return Err(UepError::new(
                ErrorCode::Unauthenticated,
                "ExecutionAuthority token expired or not yet valid",
            ));
        }
        if self.policy_version < min_policy_version {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                format!(
                    "ExecutionAuthority policy version {} < required {}",
                    self.policy_version, min_policy_version
                ),
            ));
        }
        if self.client_id != expected_client || self.tenant_id != expected_tenant {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                "ExecutionAuthority client/tenant identity mismatch",
            ));
        }
        if self.requires_approval && self.approved_by.as_ref().map_or(true, |s| s.is_empty()) {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                "ExecutionAuthority requires explicit approval before execution",
            ));
        }
        Ok(())
    }

    /// Independently checks a single provider/capability dispatch (enforced at both runtime and provider).
    pub fn authorize_capability_call(
        &self,
        provider_ns: &str,
        cap_id: &str,
        effect: Effect,
        required_scopes: &[String],
    ) -> UepResult<()> {
        if !self.authorized_providers.contains(provider_ns) {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                format!(
                    "Provider '{}' not listed in ExecutionAuthority authorized_providers",
                    provider_ns
                ),
            ));
        }
        if !self.permitted_capabilities.contains(cap_id) {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                format!(
                    "Capability '{}' not permitted by ExecutionAuthority",
                    cap_id
                ),
            ));
        }
        match effect {
            Effect::Read if !self.allow_read => {
                return Err(UepError::new(
                    ErrorCode::PermissionDenied,
                    "ExecutionAuthority denies read operations",
                ));
            }
            Effect::Write if !self.allow_write => {
                return Err(UepError::new(
                    ErrorCode::PermissionDenied,
                    "ExecutionAuthority denies write operations",
                ));
            }
            _ => {}
        }
        for scope in required_scopes {
            if !self.data_scopes.contains(scope) {
                return Err(UepError::new(
                    ErrorCode::PermissionDenied,
                    format!(
                        "Scope '{}' required by '{}' is missing from ExecutionAuthority",
                        scope, cap_id
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Monotonic restriction delegation: produces a derived authority that can only NARROW
    /// (never expand) providers, capabilities, R/W flags, scopes, budget, or lifetime.
    pub fn delegate_restricted(
        &self,
        trusted_parent_issuer: &IdentityPublicKey,
        delegated_client_id: impl Into<String>,
        requested_providers: &BTreeSet<String>,
        requested_caps: &BTreeSet<String>,
        req_read: bool,
        req_write: bool,
        req_data_scopes: &BTreeSet<String>,
        req_ref_scopes: &BTreeSet<String>,
        req_budget: BudgetSpec,
        ttl_secs: u64,
        sub_signer: &IdentityKeyPair,
    ) -> UepResult<Self> {
        self.verify_envelope_only(
            trusted_parent_issuer,
            self.policy_version,
            &self.client_id,
            &self.tenant_id,
        )?;
        if !requested_providers.is_subset(&self.authorized_providers) {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                "Delegation cannot expand authorized_providers",
            ));
        }
        if !requested_caps.is_subset(&self.permitted_capabilities) {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                "Delegation cannot expand permitted_capabilities",
            ));
        }
        if (req_read && !self.allow_read) || (req_write && !self.allow_write) {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                "Delegation cannot escalate read/write permissions",
            ));
        }
        if !req_data_scopes.is_subset(&self.data_scopes) {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                "Delegation cannot expand data_scopes",
            ));
        }
        let now = current_unix_secs();
        let capped_exp = (now + ttl_secs.max(1)).min(self.expires_at);
        let replay_nonce = os_random_32()?;
        let mut child = Self {
            version: AUTHORITY_VERSION,
            request_id: format!("{}:sub", self.request_id),
            client_id: delegated_client_id.into(),
            tenant_id: self.tenant_id.clone(),
            plan_digest: self.plan_digest,
            authorized_providers: requested_providers.clone(),
            permitted_capabilities: requested_caps.clone(),
            allow_read: req_read && self.allow_read,
            allow_write: req_write && self.allow_write,
            data_scopes: req_data_scopes.clone(),
            ref_scopes: if self.ref_scopes.is_empty() {
                req_ref_scopes.clone()
            } else {
                req_ref_scopes
                    .intersection(&self.ref_scopes)
                    .cloned()
                    .collect()
            },
            max_budget: self.max_budget.clamp_min(&req_budget),
            requires_approval: self.requires_approval,
            approved_by: self.approved_by.clone(),
            issued_at: now,
            expires_at: capped_exp,
            policy_version: self.policy_version,
            replay_nonce,
            issuer_pub_key: sub_signer.public_key(),
            signature: QuantumSignature {
                scheme: sub_signer.scheme(),
                bytes: Vec::new(),
            },
        };
        let digest = child.signing_digest();
        child.signature = sub_signer.sign(&digest)?;
        Ok(child)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.canonical_body();
        out.push(self.signature.scheme as u8);
        encode_bytes(&mut out, &self.signature.bytes);
        out
    }

    pub fn decode(bytes: &[u8]) -> UepResult<Self> {
        let mut pos = 0usize;
        let version = read_u16(bytes, &mut pos)?;
        let request_id = read_str(bytes, &mut pos)?;
        let client_id = read_str(bytes, &mut pos)?;
        let tenant_id = read_str(bytes, &mut pos)?;
        let plan_digest = read_arr48(bytes, &mut pos)?;
        let authorized_providers = read_set(bytes, &mut pos)?;
        let permitted_capabilities = read_set(bytes, &mut pos)?;
        let allow_read = read_u8(bytes, &mut pos)? != 0;
        let allow_write = read_u8(bytes, &mut pos)? != 0;
        let data_scopes = read_set(bytes, &mut pos)?;
        let ref_scopes = read_set(bytes, &mut pos)?;
        let max_budget = BudgetSpec {
            tokens: read_u64(bytes, &mut pos)?,
            ops: read_u64(bytes, &mut pos)?,
            ms: read_u64(bytes, &mut pos)?,
            bytes: read_u64(bytes, &mut pos)?,
            rows: read_u64(bytes, &mut pos)?,
        };
        let requires_approval = read_u8(bytes, &mut pos)? != 0;
        let has_app = read_u8(bytes, &mut pos)?;
        let approved_by = if has_app == 1 {
            Some(read_str(bytes, &mut pos)?)
        } else {
            None
        };
        let issued_at = read_u64(bytes, &mut pos)?;
        let expires_at = read_u64(bytes, &mut pos)?;
        let policy_version = read_u32(bytes, &mut pos)?;
        let replay_nonce = read_arr32(bytes, &mut pos)?;
        let pk_scheme = SignatureScheme::from_u8(read_u8(bytes, &mut pos)?)?;
        let pk_bytes = read_bytes(bytes, &mut pos, 65_536)?;
        let sig_scheme = SignatureScheme::from_u8(read_u8(bytes, &mut pos)?)?;
        let sig_bytes = read_bytes(bytes, &mut pos, 131_072)?;
        if pos != bytes.len() {
            return Err(UepError::new(
                ErrorCode::MalformedFrame,
                "Trailing bytes in ExecutionAuthority",
            ));
        }
        Ok(Self {
            version,
            request_id,
            client_id,
            tenant_id,
            plan_digest,
            authorized_providers,
            permitted_capabilities,
            allow_read,
            allow_write,
            data_scopes,
            ref_scopes,
            max_budget,
            requires_approval,
            approved_by,
            issued_at,
            expires_at,
            policy_version,
            replay_nonce,
            issuer_pub_key: IdentityPublicKey {
                scheme: pk_scheme,
                bytes: pk_bytes,
            },
            signature: QuantumSignature {
                scheme: sig_scheme,
                bytes: sig_bytes,
            },
        })
    }
}

/// Authority commitment checksum helper (`SHA-384` domain-separated).
pub fn digest_scopes(scopes: &BTreeSet<String>) -> [u8; 48] {
    let joined = scopes.iter().cloned().collect::<Vec<_>>().join(",");
    let _ = HashAlgorithm::Sha384;
    commit_fields(HashAlgorithm::Sha384, b"UEP-SCOPES-v1", &[joined.as_bytes()])
        .try_into()
        .unwrap()
}

fn encode_str(out: &mut Vec<u8>, s: &str) {
    encode_bytes(out, s.as_bytes());
}

fn encode_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

fn encode_set(out: &mut Vec<u8>, set: &BTreeSet<String>) {
    out.extend_from_slice(&(set.len() as u32).to_be_bytes());
    for item in set {
        encode_str(out, item);
    }
}

fn encode_opt_u64(out: &mut Vec<u8>, v: Option<u64>) {
    match v {
        Some(n) => {
            out.push(1);
            out.extend_from_slice(&n.to_be_bytes());
        }
        None => out.push(0),
    }
}

fn encode_budget_ast(out: &mut Vec<u8>, b: &BudgetAst) {
    encode_opt_u64(out, b.tokens);
    encode_opt_u64(out, b.ops);
    encode_opt_u64(out, b.ms);
    encode_opt_u64(out, b.bytes);
    encode_opt_u64(out, b.rows);
}

fn encode_type(out: &mut Vec<u8>, ty: &UepType) {
    match ty {
        UepType::Null => out.push(0),
        UepType::Bool => out.push(1),
        UepType::Int => out.push(2),
        UepType::Float => out.push(3),
        UepType::Text => out.push(4),
        UepType::Bytes => out.push(5),
        UepType::Table => out.push(6),
        UepType::Any => out.push(7),
        UepType::List(inner) => {
            out.push(8);
            encode_type(out, inner);
        }
        UepType::Record => out.push(9),
        UepType::Map(inner) => {
            out.push(10);
            encode_type(out, inner);
        }
        UepType::Ref(inner) => {
            out.push(11);
            encode_type(out, inner);
        }
    }
}

fn encode_opt_ret(out: &mut Vec<u8>, ret: &Option<ReturnStmt>) {
    match ret {
        Some(r) => {
            out.push(1);
            encode_expr(out, &r.expr);
            out.push(r.as_ref as u8);
            encode_opt_u64(out, r.ttl_secs);
        }
        None => out.push(0),
    }
}

fn encode_stmt_list(out: &mut Vec<u8>, stmts: &[Stmt]) {
    out.extend_from_slice(&(stmts.len() as u32).to_be_bytes());
    for s in stmts {
        match s {
            Stmt::Binding {
                name,
                ty,
                after,
                expr,
                ..
            } => {
                out.push(1);
                encode_str(out, name);
                match ty {
                    Some(t) => {
                        out.push(1);
                        encode_type(out, t);
                    }
                    None => out.push(0),
                }
                out.extend_from_slice(&(after.len() as u32).to_be_bytes());
                for a in after {
                    encode_str(out, a);
                }
                encode_expr(out, expr);
            }
            Stmt::Par { statements, .. } => {
                out.push(2);
                encode_stmt_list(out, statements);
            }
            Stmt::If {
                cond,
                then_body,
                then_return,
                else_body,
                else_return,
                ..
            } => {
                out.push(3);
                encode_expr(out, cond);
                encode_stmt_list(out, then_body);
                encode_opt_ret(out, then_return);
                encode_stmt_list(out, else_body);
                encode_opt_ret(out, else_return);
            }
            Stmt::Try {
                try_body,
                try_return,
                catch_var,
                catch_body,
                catch_return,
                ..
            } => {
                out.push(4);
                encode_stmt_list(out, try_body);
                encode_opt_ret(out, try_return);
                encode_str(out, catch_var);
                encode_stmt_list(out, catch_body);
                encode_opt_ret(out, catch_return);
            }
            Stmt::Drop { target, .. } => {
                out.push(5);
                encode_expr(out, target);
            }
            Stmt::Expr { expr, .. } => {
                out.push(6);
                encode_expr(out, expr);
            }
        }
    }
}

fn encode_expr(out: &mut Vec<u8>, expr: &Expr) {
    match &expr.kind {
        ExprKind::Null => out.push(0),
        ExprKind::Bool(b) => {
            out.push(1);
            out.push(*b as u8);
        }
        ExprKind::Int(i) => {
            out.push(2);
            out.extend_from_slice(&i.to_be_bytes());
        }
        ExprKind::Float(f) => {
            out.push(3);
            out.extend_from_slice(&f.to_be_bytes());
        }
        ExprKind::Str(s) => {
            out.push(4);
            encode_str(out, s);
        }
        ExprKind::List(items) => {
            out.push(5);
            out.extend_from_slice(&(items.len() as u32).to_be_bytes());
            for it in items {
                encode_expr(out, it);
            }
        }
        ExprKind::Record(fields) => {
            out.push(6);
            out.extend_from_slice(&(fields.len() as u32).to_be_bytes());
            for (k, v) in fields {
                encode_str(out, k);
                encode_expr(out, v);
            }
        }
        ExprKind::Ident(s) => {
            out.push(7);
            encode_str(out, s);
        }
        ExprKind::FieldAccess { target, field } => {
            out.push(8);
            encode_expr(out, target);
            encode_str(out, field);
        }
        ExprKind::Unary { op, expr } => {
            out.push(9);
            out.push(*op as u8);
            encode_expr(out, expr);
        }
        ExprKind::Binary { op, left, right } => {
            out.push(10);
            out.push(*op as u8);
            encode_expr(out, left);
            encode_expr(out, right);
        }
        ExprKind::Fallback { primary, fallback } => {
            out.push(11);
            encode_expr(out, primary);
            encode_expr(out, fallback);
        }
        ExprKind::Pipe { input, op } => {
            out.push(12);
            encode_expr(out, input);
            encode_pipe(out, op);
        }
        ExprKind::ProviderCall {
            effect,
            cap_id,
            args,
        } => {
            out.push(13);
            out.push(match effect {
                Effect::Read => 0,
                Effect::Write => 1,
            });
            encode_str(out, cap_id);
            out.extend_from_slice(&(args.len() as u32).to_be_bytes());
            for (k, v) in args {
                encode_str(out, k);
                encode_expr(out, v);
            }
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
            out.push(14);
            encode_expr(out, left);
            encode_expr(out, right);
            encode_str(out, left_alias);
            encode_str(out, left_col);
            encode_str(out, right_alias);
            encode_str(out, right_col);
            out.push(match kind {
                JoinKind::Inner => 0,
                JoinKind::Left => 1,
            });
        }
        ExprKind::Compare {
            left,
            right,
            by_col,
        } => {
            out.push(15);
            encode_expr(out, left);
            encode_expr(out, right);
            match by_col {
                Some(c) => {
                    out.push(1);
                    encode_str(out, c);
                }
                None => out.push(0),
            }
        }
        ExprKind::RefLookup { id } => {
            out.push(16);
            encode_str(out, id);
        }
    }
}

fn encode_pipe(out: &mut Vec<u8>, op: &PipeOp) {
    match op {
        PipeOp::Filter(e) => {
            out.push(1);
            encode_expr(out, e);
        }
        PipeOp::Select(cols) => {
            out.push(2);
            out.extend_from_slice(&(cols.len() as u32).to_be_bytes());
            for c in cols {
                encode_str(out, c);
            }
        }
        PipeOp::Sort(items) => {
            out.push(3);
            out.extend_from_slice(&(items.len() as u32).to_be_bytes());
            for it in items {
                encode_str(out, &it.column);
                out.push(it.descending as u8);
            }
        }
        PipeOp::Group(cols) => {
            out.push(4);
            out.extend_from_slice(&(cols.len() as u32).to_be_bytes());
            for c in cols {
                encode_str(out, c);
            }
        }
        PipeOp::Agg(items) => {
            out.push(5);
            out.extend_from_slice(&(items.len() as u32).to_be_bytes());
            for it in items {
                encode_str(out, &it.alias);
                match &it.func {
                    AggFn::Count => out.push(0),
                    AggFn::Sum(c) => {
                        out.push(1);
                        encode_str(out, c);
                    }
                    AggFn::Avg(c) => {
                        out.push(2);
                        encode_str(out, c);
                    }
                    AggFn::Min(c) => {
                        out.push(3);
                        encode_str(out, c);
                    }
                    AggFn::Max(c) => {
                        out.push(4);
                        encode_str(out, c);
                    }
                }
            }
        }
        PipeOp::Limit(n) => {
            out.push(6);
            out.extend_from_slice(&(*n as u64).to_be_bytes());
        }
        PipeOp::Offset(n) => {
            out.push(7);
            out.extend_from_slice(&(*n as u64).to_be_bytes());
        }
        PipeOp::Count => out.push(8),
        PipeOp::Keep { ttl_secs } => {
            out.push(9);
            encode_opt_u64(out, *ttl_secs);
        }
    }
}

fn read_u8(b: &[u8], pos: &mut usize) -> UepResult<u8> {
    if *pos >= b.len() {
        return Err(UepError::new(ErrorCode::MalformedFrame, "EOF in authority"));
    }
    let v = b[*pos];
    *pos += 1;
    Ok(v)
}

fn read_u16(b: &[u8], pos: &mut usize) -> UepResult<u16> {
    if *pos + 2 > b.len() {
        return Err(UepError::new(ErrorCode::MalformedFrame, "EOF reading u16"));
    }
    let v = u16::from_be_bytes([b[*pos], b[*pos + 1]]);
    *pos += 2;
    Ok(v)
}

fn read_u32(b: &[u8], pos: &mut usize) -> UepResult<u32> {
    if *pos + 4 > b.len() {
        return Err(UepError::new(ErrorCode::MalformedFrame, "EOF reading u32"));
    }
    let v = u32::from_be_bytes(b[*pos..*pos + 4].try_into().unwrap());
    *pos += 4;
    Ok(v)
}

fn read_u64(b: &[u8], pos: &mut usize) -> UepResult<u64> {
    if *pos + 8 > b.len() {
        return Err(UepError::new(ErrorCode::MalformedFrame, "EOF reading u64"));
    }
    let v = u64::from_be_bytes(b[*pos..*pos + 8].try_into().unwrap());
    *pos += 8;
    Ok(v)
}

fn read_arr32(b: &[u8], pos: &mut usize) -> UepResult<[u8; 32]> {
    if *pos + 32 > b.len() {
        return Err(UepError::new(ErrorCode::MalformedFrame, "EOF reading 32B"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&b[*pos..*pos + 32]);
    *pos += 32;
    Ok(out)
}

fn read_arr48(b: &[u8], pos: &mut usize) -> UepResult<[u8; 48]> {
    if *pos + 48 > b.len() {
        return Err(UepError::new(ErrorCode::MalformedFrame, "EOF reading 48B"));
    }
    let mut out = [0u8; 48];
    out.copy_from_slice(&b[*pos..*pos + 48]);
    *pos += 48;
    Ok(out)
}

fn read_bytes(b: &[u8], pos: &mut usize, max_len: usize) -> UepResult<Vec<u8>> {
    let len = read_u32(b, pos)? as usize;
    if len > max_len || *pos + len > b.len() {
        return Err(UepError::new(
            ErrorCode::MalformedFrame,
            "Invalid length in ExecutionAuthority",
        ));
    }
    let out = b[*pos..*pos + len].to_vec();
    *pos += len;
    Ok(out)
}

fn read_str(b: &[u8], pos: &mut usize) -> UepResult<String> {
    let raw = read_bytes(b, pos, 4096)?;
    String::from_utf8(raw)
        .map_err(|_| UepError::new(ErrorCode::MalformedFrame, "Invalid UTF-8 in authority"))
}

fn read_set(b: &[u8], pos: &mut usize) -> UepResult<BTreeSet<String>> {
    let n = read_u32(b, pos)? as usize;
    if n > 4096 {
        return Err(UepError::new(
            ErrorCode::MalformedFrame,
            "Excessive scope set in ExecutionAuthority",
        ));
    }
    let mut set = BTreeSet::new();
    for _ in 0..n {
        set.insert(read_str(b, pos)?);
    }
    Ok(set)
}
