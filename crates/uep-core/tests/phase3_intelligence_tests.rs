//! Phase 3 Verification Suite: Semantic Core, Adaptive Context Engine, Execution Memory,
//! Pareto Mathematical Optimisation, Authority-Preserving Proof Verifier, and Recovery.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use uep_core::ast::{Effect, JoinKind};
use uep_core::authority::{canonical_plan_digest, AuthorityGrantSpec, ExecutionAuthority};
use uep_core::budget::BudgetSpec;
use uep_core::capability::{CapabilityRegistry, CapabilitySpec, ParamSpec, Provider};
use uep_core::context_engine::{AdaptiveContextEngine, CompletenessStatus, ContextBudgetRequest};
use uep_core::error::{ErrorCode, UepError};
use uep_core::exec_memory::ExecutionMemory;
use uep_core::math_opt::{
    pareto_frontier, select_pareto_strategy, AuthorityProofVerifier, CostVector,
};
use uep_core::optimiser::optimise_program;
use uep_core::parser::parse_program;
use uep_core::protocol::ExecuteRequest;
use uep_core::quantum::{IdentityKeyPair, SignatureScheme};
use uep_core::recovery::{ExecutionRecoveryPlanner, RecoveryAction};
use uep_core::refs::ReferencePolicy;
use uep_core::runtime::UepRuntime;
use uep_core::security::{Principal, TokenAuthority};
use uep_core::semantic::{
    render_program_canonical, ConsistencyLevel, FailurePolicy, ResolutionOutcome,
    SemanticConstraint, SemanticOp, SemanticOpKind, SemanticPlan, SemanticResolver,
    SemanticSecurityPolicy,
};
use uep_core::value::{RefHandle, TableData, UepType, Value};

struct MockMemDb {
    tbl: TableData,
}
impl Provider for MockMemDb {
    fn namespace(&self) -> &str { "memdb" }
    fn capabilities(&self) -> Vec<CapabilitySpec> {
        vec![
            CapabilitySpec {
                id: "memdb.query".into(),
                version: "1.0".into(),
                effect: Effect::Read,
                summary: "query memory database table".into(),
                params: vec![ParamSpec::required("table", UepType::Text)],
                return_type: UepType::Table,
                idempotent: true,
                required_scope: "memdb:read".into(),
            },
            CapabilitySpec {
                id: "memdb.insert".into(),
                version: "1.0".into(),
                effect: Effect::Write,
                summary: "insert row into memory database".into(),
                params: vec![ParamSpec::required("table", UepType::Text), ParamSpec::required("row", UepType::Record)],
                return_type: UepType::Bool,
                idempotent: false,
                required_scope: "memdb:write".into(),
            },
        ]
    }
    fn invoke(&self, cap_id: &str, _args: BTreeMap<String, Value>) -> uep_core::error::UepResult<Value> {
        match cap_id {
            "memdb.query" => Ok(Value::Table(self.tbl.clone())),
            _ => Ok(Value::Bool(true)),
        }
    }
}

struct MockDs {
    tbl: TableData,
}
impl Provider for MockDs {
    fn namespace(&self) -> &str { "ds" }
    fn capabilities(&self) -> Vec<CapabilitySpec> {
        vec![CapabilitySpec {
            id: "ds.load".into(),
            version: "1.0".into(),
            effect: Effect::Read,
            summary: "load structured dataset".into(),
            params: vec![ParamSpec::required("name", UepType::Text)],
            return_type: UepType::Table,
            idempotent: true,
            required_scope: "ds:read".into(),
        }]
    }
    fn invoke(&self, _cap_id: &str, _args: BTreeMap<String, Value>) -> uep_core::error::UepResult<Value> {
        Ok(Value::Table(self.tbl.clone()))
    }
}

#[test]
fn semantic_core_resolution_lowering_and_safety_refusal() {
    let mut reg = CapabilityRegistry::new();
    let memdb = Arc::new(MockMemDb {
        tbl: TableData::new(
            vec!["id".into(), "country".into(), "spend".into()],
            vec![
                vec![Value::Int(1), Value::Text("DE".into()), Value::Float(100.0)],
                vec![Value::Int(2), Value::Text("IN".into()), Value::Float(400.0)],
                vec![Value::Int(3), Value::Text("IN".into()), Value::Float(600.0)],
            ],
        ),
    });
    let ds = Arc::new(MockDs {
        tbl: TableData::new(
            vec!["uid".into(), "tier".into()],
            vec![
                vec![Value::Int(2), Value::Text("gold".into())],
                vec![Value::Int(3), Value::Text("platinum".into())],
            ],
        ),
    });
    reg.register_provider(memdb.clone()).unwrap();
    reg.register_provider(ds.clone()).unwrap();

    let alice = Principal::new("alice", "t1", ["memdb:read", "memdb:write", "ds:read", "math:read"]);

    // 1. Provider-independent retrieve -> filter -> join -> group/agg -> execute cleanly
    let plan = SemanticPlan {
        intent_id: "int_1".into(),
        goal: "Find Indian user spend by tier".into(),
        inputs: BTreeMap::new(),
        expected_output: UepType::Table,
        ops: vec![
            SemanticOp {
                id: "u".into(),
                effect: Effect::Read,
                kind: SemanticOpKind::RetrieveDataset {
                    collection: "users".into(),
                },
                after: Vec::new(),
                expected_type: UepType::Table,
                sensitive: false,
            },
            SemanticOp {
                id: "u_in".into(),
                effect: Effect::Read,
                kind: SemanticOpKind::FilterEquals {
                    source: "u".into(),
                    column: "country".into(),
                    equals: Value::Text("IN".into()),
                },
                after: Vec::new(),
                expected_type: UepType::Table,
                sensitive: false,
            },
            SemanticOp {
                id: "t".into(),
                effect: Effect::Read,
                kind: SemanticOpKind::LoadNamedSet {
                    dataset: "tiers".into(),
                },
                after: Vec::new(),
                expected_type: UepType::Table,
                sensitive: false,
            },
            SemanticOp {
                id: "joined".into(),
                effect: Effect::Read,
                kind: SemanticOpKind::CrossJoin {
                    left: "u_in".into(),
                    right: "t".into(),
                    left_col: "id".into(),
                    right_col: "uid".into(),
                    kind: JoinKind::Inner,
                },
                after: Vec::new(),
                expected_type: UepType::Table,
                sensitive: false,
            },
            SemanticOp {
                id: "summary".into(),
                effect: Effect::Read,
                kind: SemanticOpKind::GroupAgg {
                    source: "joined".into(),
                    group_by: vec!["tier".into()],
                    aggs: vec![("total".into(), "sum".into(), Some("spend".into()))],
                },
                after: Vec::new(),
                expected_type: UepType::Table,
                sensitive: false,
            },
        ],
        result_binding: "summary".into(),
        return_as_ref: false,
        ref_ttl_secs: None,
        preconditions: Vec::new(),
        postconditions: vec![SemanticConstraint::NonEmptyResult],
        security: SemanticSecurityPolicy::default(),
        budget: BudgetSpec::default(),
        consistency: ConsistencyLevel::Snapshot,
        failure_policy: FailurePolicy::FailClosed,
    };

    let resolved = match SemanticResolver::resolve(&plan, &reg, &alice).unwrap() {
        ResolutionOutcome::Resolved(r) => r,
        ResolutionOutcome::ClarificationRequired(c) => panic!("Unexpected clarification: {:?}", c),
    };
    assert_eq!(resolved.resolved_bindings["u"], "memdb.query");
    assert_eq!(resolved.resolved_bindings["t"], "ds.load");

    // Execute lowered canonical script inside UepRuntime
    let auth = Arc::new(TokenAuthority::new(b"sem-secret".to_vec()));
    let mut rt = UepRuntime::new(ReferencePolicy::default()).with_token_authority(auth.clone());
    rt.register_provider(memdb).unwrap();
    rt.register_provider(ds).unwrap();
    let tok = auth.issue_token(&alice, 120).unwrap();
    let ack = rt
        .handshake(uep_core::protocol::HandshakeRequest {
            client_id: "sem-cli".into(),
            supported_versions: vec!["0.1".into()],
            auth_token: tok,
            requested_codec: uep_core::protocol::CodecKind::Uctf,
            session_id: None,
        })
        .unwrap();
    let resp = rt.execute(ExecuteRequest::new(&ack.session_id, &resolved.script));
    assert!(resp.error.is_none(), "Semantic lowered script error: {:?}", resp.error);
    let out_val = resp.value.unwrap();
    assert_eq!(out_val.row_count(), 2);
    assert!(SemanticResolver::verify_postconditions(&plan.postconditions, &out_val).is_ok());

    // 2. Destructive / sensitive write never guessed -> returns ClarificationRequired
    let bad_write = SemanticPlan {
        ops: vec![SemanticOp {
            id: "w".into(),
            effect: Effect::Write,
            kind: SemanticOpKind::MutateInsert {
                collection: "users".into(),
                row: BTreeMap::new(),
                destructive: true,
            },
            after: Vec::new(),
            expected_type: UepType::Bool,
            sensitive: true,
        }],
        result_binding: "w".into(),
        ..plan
    };
    assert!(matches!(
        SemanticResolver::resolve(&bad_write, &reg, &alice).unwrap(),
        ResolutionOutcome::ClarificationRequired(_)
    ));
}

#[test]
fn adaptive_context_engine_and_execution_memory_security() {
    let mut ctx_eng = AdaptiveContextEngine::new();
    let rows: Vec<Vec<Value>> = (0..200i64)
        .map(|i| {
            vec![
                Value::Int(i),
                Value::Text(format!("Attorney_{}", i)),
                Value::Text("DE".into()),
                Value::Float(100.0 + i as f64),
            ]
        })
        .collect();
    let big_tbl = Value::Table(TableData::new(
        vec!["id".into(), "name".into(), "country".into(), "fee".into()],
        rows,
    ));

    // Large table offloads cleanly to RefHandle
    let res1 = ctx_eng
        .adapt(
            "s1",
            &big_tbl,
            &ContextBudgetRequest {
                max_tokens: 150,
                max_preview_rows: 5,
                ref_handle: Some(RefHandle {
                    id: "ref_deadbeef".into(),
                    inner_type: UepType::Table,
                    row_count: 200,
                    byte_size: 20_000,
                    expires_in_ms: 60_000,
                }),
                provenance_sources: vec!["memdb.query".into()],
                ..Default::default()
            },
        )
        .unwrap();
    assert!(matches!(
        res1.contract.completeness,
        CompletenessStatus::OffloadedReference { total_rows: 200, .. }
    ));

    // Incremental unchanged context fingerprint returns compact 6-token delta
    let res_delta = ctx_eng
        .adapt(
            "s1",
            &big_tbl,
            &ContextBudgetRequest {
                prior_fingerprint: Some(res1.contract.context_fingerprint.clone()),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(matches!(
        res_delta.contract.completeness,
        CompletenessStatus::UnchangedFingerprint { .. }
    ));
    assert!(res_delta.contract.approx_tokens < 16);

    // Dropping mandatory field silently is rejected fail-closed
    let mut mand = BTreeSet::new();
    mand.insert("country".into());
    assert_eq!(
        ctx_eng
            .adapt(
                "s1",
                &big_tbl,
                &ContextBudgetRequest {
                    select_fields: Some(vec!["id".into(), "name".into()]),
                    mandatory_fields: mand,
                    ..Default::default()
                },
            )
            .unwrap_err()
            .code,
        ErrorCode::ValidationError
    );

    // ExecutionMemory: capability change & cross-tenant isolation & scope revocation
    let mut reg = CapabilityRegistry::new();
    reg.register_provider(Arc::new(MockMemDb { tbl: TableData::new(vec!["id".into()], vec![]) })).unwrap();
    let mut mem = ExecutionMemory::new();
    let prog = parse_program(r#"return read memdb.query(table="users") | limit(10)"#).unwrap();
    let alice_t1 = Principal::new("alice", "t1", ["memdb:read"]);
    let bob_t2 = Principal::new("bob", "t2", ["memdb:read"]);
    let revoked_alice = Principal::new("alice", "t1", ["ds:read"]);

    mem.store_plan(
        "top_users",
        "t1",
        "top 10 users",
        prog,
        BTreeMap::new(),
        &[("memdb.query".into(), Effect::Read)],
        &reg,
        BudgetSpec::default(),
        1,
        300,
    )
    .unwrap();

    assert!(mem
        .resolve_for_reuse("top_users", &alice_t1, &BTreeMap::new(), &reg, 1)
        .is_ok());
    // Cross-tenant denied
    assert_eq!(
        mem.resolve_for_reuse("top_users", &bob_t2, &BTreeMap::new(), &reg, 1)
            .unwrap_err()
            .code,
        ErrorCode::ReferenceNotFound
    );
    // Scope revocation blocks reuse immediately
    assert_eq!(
        mem.resolve_for_reuse("top_users", &revoked_alice, &BTreeMap::new(), &reg, 1)
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
    // Capability version/digest mutation in updated registry invalidates plan
    let mut reg_v2 = CapabilityRegistry::new();
    reg_v2
        .register_spec(
            CapabilitySpec {
                id: "memdb.query".into(),
                version: "2.0-changed".into(),
                effect: Effect::Read,
                summary: "changed".into(),
                params: vec![ParamSpec::required("table", UepType::Text)],
                return_type: UepType::Table,
                idempotent: true,
                required_scope: "memdb:read".into(),
            },
            Default::default(),
        )
        .unwrap();
    assert_eq!(
        mem.resolve_for_reuse("top_users", &alice_t1, &BTreeMap::new(), &reg_v2, 1)
            .unwrap_err()
            .code,
        ErrorCode::ValidationError
    );
}

#[test]
fn pareto_optimisation_authority_proof_and_deterministic_recovery() {
    let reg_prov = Arc::new(MockMemDb { tbl: TableData::new(vec!["id".into()], vec![]) });
    let mut reg = CapabilityRegistry::new();
    reg.register_provider(reg_prov).unwrap();

    // 1. Pareto frontier drops strictly dominated strategy
    let front = pareto_frontier(&[
        CostVector {
            strategy_name: "fast_low_tok".into(),
            latency_us: 100,
            model_tokens: 20,
            payload_bytes: 100,
            external_requests: 1,
            memory_bytes: 512,
            satisfies_hard_constraints: true,
        },
        CostVector {
            strategy_name: "dominated_slow".into(),
            latency_us: 200,
            model_tokens: 50,
            payload_bytes: 200,
            external_requests: 1,
            memory_bytes: 1024,
            satisfies_hard_constraints: true,
        },
        CostVector {
            strategy_name: "insecure_violator".into(),
            latency_us: 1,
            model_tokens: 1,
            payload_bytes: 1,
            external_requests: 1,
            memory_bytes: 1,
            satisfies_hard_constraints: false,
        },
    ]);
    assert_eq!(front.len(), 1);
    assert_eq!(front[0].strategy_name, "fast_low_tok");

    // 2. AuthorityProofVerifier accepts valid optimisation AND rejects authority-escalating rewrite
    let raw_script = r#"
        budget tokens=500 ops=10 ms=1000 rows=50
        a = read memdb.query(table="users") | filter(country == "IN") | limit(10)
        b = read memdb.query(table="users") | filter(country == "IN") | limit(10)
        return a
    "#;
    let orig_prog = parse_program(raw_script).unwrap();
    let (opt_prog, _) = optimise_program(&orig_prog);

    let key = IdentityKeyPair::generate(SignatureScheme::MlDsa65).unwrap();
    let auth = ExecutionAuthority::issue(
        AuthorityGrantSpec {
            request_id: "r_opt".into(),
            client_id: "alice".into(),
            tenant_id: "t1".into(),
            plan_digest: canonical_plan_digest(&orig_prog),
            authorized_providers: ["memdb"].iter().map(|s| s.to_string()).collect(),
            permitted_capabilities: ["memdb.query"].iter().map(|s| s.to_string()).collect(),
            allow_read: true,
            allow_write: false,
            data_scopes: ["memdb:read"].iter().map(|s| s.to_string()).collect(),
            ref_scopes: BTreeSet::new(),
            max_budget: BudgetSpec::default(),
            requires_approval: false,
            approved_by: None,
            ttl_secs: 60,
            policy_version: 1,
        },
        &key,
    )
    .unwrap();

    let cert =
        AuthorityProofVerifier::verify_transformation(&orig_prog, &opt_prog, Some(&auth), &reg)
            .unwrap();
    assert!(cert.capabilities_preserved && cert.budget_preserved && cert.writes_preserved);
    assert_eq!(render_program_canonical(&opt_prog).is_empty(), false);

    // Simulated buggy optimiser that sneaks in a Write call or relaxes budget -> MUST fail!
    let evil_opt = parse_program(
        r#"
        budget tokens=9999 ops=10 ms=1000 rows=50
        w = write memdb.insert(table="users", row={id: 1})
        return w
    "#,
    )
    .unwrap();
    assert_eq!(
        AuthorityProofVerifier::verify_transformation(&orig_prog, &evil_opt, Some(&auth), &reg)
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );

    let est = select_pareto_strategy(&orig_prog, 10_000, 0.05, 500, false);
    assert_eq!(est.selected.strategy_name, "encrypted_ref_offload");

    // 3. Deterministic Recovery rules
    let alice = Principal::new("alice", "t1", ["memdb:read"]);
    let q_spec = reg.get_spec("memdb.query").unwrap();
    let ins_spec = reg.get_spec("memdb.insert").unwrap();

    assert!(matches!(
        ExecutionRecoveryPlanner::classify(
            &UepError::new(ErrorCode::PermissionDenied, "denied"),
            Some(q_spec),
            Effect::Read,
            0,
            3,
            &reg,
            &alice,
            false,
            None,
        ),
        RecoveryAction::FailClosed { .. }
    ));

    assert!(matches!(
        ExecutionRecoveryPlanner::classify(
            &UepError::new(ErrorCode::Timeout, "transient").with_retryable(true),
            Some(q_spec),
            Effect::Read,
            0,
            3,
            &reg,
            &alice,
            false,
            None,
        ),
        RecoveryAction::RetryWithBackoff { attempt: 1, .. }
    ));

    // Non-idempotent Write NEVER blindly retried!
    assert!(matches!(
        ExecutionRecoveryPlanner::classify(
            &UepError::new(ErrorCode::Timeout, "uncertain write").with_retryable(true),
            Some(ins_spec),
            Effect::Write,
            0,
            3,
            &reg,
            &alice,
            true,
            None,
        ),
        RecoveryAction::RequireModelOrApproval {
            partial_checkpoint_available: true,
            ..
        }
    ));

    // Expired @ref with pure Read lineage deterministically reacquires
    let caps = vec!["memdb.query".to_string()];
    let effs = vec![Effect::Read];
    assert!(matches!(
        ExecutionRecoveryPlanner::classify(
            &UepError::new(ErrorCode::ReferenceNotFound, "expired"),
            None,
            Effect::Read,
            0,
            3,
            &reg,
            &alice,
            false,
            Some(("ref_old", &caps, &effs)),
        ),
        RecoveryAction::ReacquireReadOnlyReference { .. }
    ));
}
