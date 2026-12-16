//! Phase 5B & 5C Verification Suite:
//! - UEP Context Algebra (\sigma, \pi, \bowtie, \cap, \setminus, \rho, non-interference, rewrites)
//! - UEP Cognitive Efficiency & Semantic Language vNext (`ref_agg`, FK inference, auto-bounded scans)
//! - Execution Pattern Intelligence (structural fingerprints, privilege-free revalidation, injection defense)
//! - Deterministic Failure Classification & Safe Repair

use std::collections::{BTreeMap, BTreeSet};

use uep_core::ast::Effect;
use uep_core::budget::BudgetSpec;
use uep_core::capability::{CapabilityRegistry, CapabilitySpec, ParamSpec, Provider};
use uep_core::cognitive::{CognitiveCompiler, CognitiveSchemaGraph, VNextIntent};
use uep_core::context_algebra::{AlgebraRewrite, ContextExpr, DeclassificationGrant};
use uep_core::error::{ErrorCode, UepError, UepResult};
use uep_core::exec_memory::PatternIntelligenceStore;
use uep_core::intent_compiler::SemanticCatalogHints;
use uep_core::recovery::{DeterministicRepairEngine, FailureCategory};
use uep_core::security::Principal;
use uep_core::value::{TableData, UepType, Value};

struct DummyMemProv;
impl Provider for DummyMemProv {
    fn namespace(&self) -> &str {
        "memdb"
    }
    fn capabilities(&self) -> Vec<CapabilitySpec> {
        vec![CapabilitySpec {
            id: "memdb.query".into(),
            version: "1.0".into(),
            effect: Effect::Read,
            summary: "query".into(),
            params: vec![ParamSpec::required("table", UepType::Text)],
            return_type: UepType::Table,
            idempotent: true,
            required_scope: "memdb:read".into(),
        }]
    }
    fn invoke(&self, _cap_id: &str, _args: BTreeMap<String, Value>) -> UepResult<Value> {
        Ok(Value::Null)
    }
}

struct DummyDsProv;
impl Provider for DummyDsProv {
    fn namespace(&self) -> &str {
        "ds"
    }
    fn capabilities(&self) -> Vec<CapabilitySpec> {
        vec![CapabilitySpec {
            id: "ds.load".into(),
            version: "1.0".into(),
            effect: Effect::Read,
            summary: "load".into(),
            params: vec![ParamSpec::required("name", UepType::Text)],
            return_type: UepType::Table,
            idempotent: true,
            required_scope: "ds:read".into(),
        }]
    }
    fn invoke(&self, _cap_id: &str, _args: BTreeMap<String, Value>) -> UepResult<Value> {
        Ok(Value::Null)
    }
}

fn alice_principal(tenant: &str) -> Principal {
    Principal {
        id: "alice".into(),
        tenant: tenant.into(),
        scopes: ["memdb:read", "ds:read"].into_iter().map(String::from).collect(),
        budget_ceiling: BudgetSpec::default(),
    }
}

fn sample_users_source(owner: &str, tenant: &str, ttl: u64) -> ContextExpr {
    ContextExpr::Source {
        name: "users".into(),
        owner: owner.into(),
        tenant: tenant.into(),
        required_scopes: ["memdb:read"].into_iter().map(String::from).collect(),
        secret_fields: ["ssn"].into_iter().map(String::from).collect(),
        ttl_secs: ttl,
        snapshot_epoch: 10,
        table: TableData::new(
            vec!["id".into(), "country".into(), "plan".into(), "ssn".into()],
            vec![
                vec![Value::Int(1), Value::Text("India".into()), Value::Text("pro".into()), Value::Text("S-1".into())],
                vec![Value::Int(2), Value::Text("Germany".into()), Value::Text("ent".into()), Value::Text("S-2".into())],
                vec![Value::Int(3), Value::Text("India".into()), Value::Text("ent".into()), Value::Text("S-3".into())],
            ],
        ),
    }
}

#[test]
fn test_context_algebra_rewrites_lattice_and_non_interference() {
    let alice = alice_principal("acme");
    let revoked = BTreeSet::new();

    // Stacked Select + Project + duplicate RefBind should simplify equationally
    let expr = ContextExpr::Project {
        columns: vec!["id".into(), "country".into()],
        input: Box::new(ContextExpr::Project {
            columns: vec!["id".into(), "country".into(), "plan".into()],
            input: Box::new(ContextExpr::Select {
                predicates: vec![("plan".into(), Value::Text("ent".into()))],
                input: Box::new(ContextExpr::Select {
                    predicates: vec![("country".into(), Value::Text("India".into()))],
                    input: Box::new(ContextExpr::RefBind {
                        ref_id: "ref_u1".into(),
                        input: Box::new(ContextExpr::RefBind {
                            ref_id: "ref_u1".into(),
                            input: Box::new(sample_users_source("alice", "acme", 90)),
                        }),
                    }),
                }),
            }),
        }),
    };

    let res = expr.evaluate_authorised(&alice, &revoked, None).unwrap();
    assert_eq!(res.table.rows.len(), 1);
    assert_eq!(res.table.columns, vec!["id", "country"]);
    assert!(res.rewrites_applied.contains(&AlgebraRewrite::FusedSelections));
    assert!(res.rewrites_applied.contains(&AlgebraRewrite::CollapsedProjections));
    assert!(res.rewrites_applied.contains(&AlgebraRewrite::EliminatedRedundantRefBind));
    assert_eq!(res.offloaded_refs, vec!["ref_u1"]);

    // Non-interference: projecting secret field `ssn` WITHOUT DeclassificationGrant fails!
    let bad_proj = ContextExpr::Project {
        columns: vec!["id".into(), "ssn".into()],
        input: Box::new(sample_users_source("alice", "acme", 90)),
    };
    assert_eq!(
        bad_proj.clone().evaluate_authorised(&alice, &revoked, None).unwrap_err().code,
        ErrorCode::PermissionDenied
    );

    // Non-interference: probing secret field inside filter predicate also fails!
    let bad_probe = ContextExpr::Select {
        predicates: vec![("ssn".into(), Value::Text("S-1".into()))],
        input: Box::new(sample_users_source("alice", "acme", 90)),
    };
    assert_eq!(
        bad_probe.evaluate_authorised(&alice, &revoked, None).unwrap_err().code,
        ErrorCode::PermissionDenied
    );

    // Named DeclassificationGrant allows authorized access
    let grant = DeclassificationGrant {
        tenant: "acme".into(),
        principal_id: "alice".into(),
        allowed_fields: ["ssn"].into_iter().map(String::from).collect(),
        justification: "audit_ticket_55".into(),
    };
    assert_eq!(
        bad_proj.evaluate_authorised(&alice, &revoked, Some(&grant)).unwrap().table.rows.len(),
        3
    );

    // Cross-tenant composition fails with PermissionDenied
    let cross_join = ContextExpr::ComposeJoin {
        left: Box::new(sample_users_source("alice", "acme", 90)),
        right: Box::new(sample_users_source("alice", "other_tenant", 45)),
        left_key: "id".into(),
        right_key: "id".into(),
    };
    assert_eq!(
        cross_join.evaluate_authorised(&alice, &revoked, None).unwrap_err().code,
        ErrorCode::PermissionDenied
    );

    // Intersect & Diff + Lattice TTL Meet (min TTL = 30)
    let right_subset = ContextExpr::Select {
        predicates: vec![("country".into(), Value::Text("India".into()))],
        input: Box::new(sample_users_source("alice", "acme", 30)),
    };
    let diff = ContextExpr::Diff {
        left: Box::new(sample_users_source("alice", "acme", 120)),
        right: Box::new(right_subset),
        key_col: "id".into(),
    }
    .evaluate_authorised(&alice, &revoked, None)
    .unwrap();
    assert_eq!(diff.table.rows.len(), 1); // Only Germany user id=2 remains
    assert_eq!(diff.label.effective_ttl_secs, 30);

    // Revoked reference cannot be evaluated in Context Algebra
    let mut rev_set = BTreeSet::new();
    rev_set.insert("ref_u1".into());
    let rev_ref = ContextExpr::RefBind {
        ref_id: "ref_u1".into(),
        input: Box::new(sample_users_source("alice", "acme", 60)),
    };
    assert_eq!(
        rev_ref.evaluate_authorised(&alice, &rev_set, None).unwrap_err().code,
        ErrorCode::ReferenceNotFound
    );
}

#[test]
fn test_cognitive_vnext_ref_agg_fk_inference_and_auto_budget() {
    let mut reg = CapabilityRegistry::new();
    reg.register_provider(std::sync::Arc::new(DummyMemProv)).unwrap();
    reg.register_provider(std::sync::Arc::new(DummyDsProv)).unwrap();
    let hints = SemanticCatalogHints::with_default_demo();
    let schema = CognitiveSchemaGraph::with_default_demo();
    let alice = alice_principal("acme");

    // 1. Compositional `ref_agg` (solves Phase 4's `p4_events_10k_ref_agg` in one compact JSON spec)
    let raw_ref_agg = r#"{"op":"ref_agg","target":"events_10k","ttl":90,"by":["region"],"agg":["cnt","sum:revenue"]}"#;
    let parsed = CognitiveCompiler::parse_vnext_json(raw_ref_agg).unwrap();
    let comp = CognitiveCompiler::compile(&parsed, raw_ref_agg, &schema, &alice, &hints, &reg).unwrap();
    assert!(comp.canonical_script.contains("keep(ttl=90)"));
    assert!(comp.canonical_script.contains("group(by=[region])"));
    assert!(comp.canonical_script.contains("total=sum(revenue)"));
    assert_eq!(comp.metrics.decisions_offloaded, 1);

    // 2. Automatic unique Foreign-Key inference on `join_agg` without specifying `on`!
    let raw_join = r#"{"op":"join_agg","left":"customers","right":"invoices_2026","where":{"status":"unpaid"},"by":["region"],"agg":["cnt"]}"#;
    let j_intent = CognitiveCompiler::parse_vnext_json(raw_join).unwrap();
    let j_comp = CognitiveCompiler::compile(&j_intent, raw_join, &schema, &alice, &hints, &reg).unwrap();
    assert!(j_comp.canonical_script.contains("l.invoice_id == r.id"));
    assert!(j_comp.metrics.inferred_bindings >= 3);

    // 3. Constraint propagation: unprojected large dataset scan auto-bounds to default cap
    let raw_scan = r#"{"op":"query","target":"events_10k"}"#;
    let q_intent = CognitiveCompiler::parse_vnext_json(raw_scan).unwrap();
    let q_comp = CognitiveCompiler::compile(&q_intent, raw_scan, &schema, &alice, &hints, &reg).unwrap();
    assert!(q_comp.canonical_script.contains("limit(50)"));
    assert_eq!(q_comp.metrics.constraint_propagations, 1);

    // 4. Empty distractor guard (`Brazil` vs known domain countries)
    let domains: BTreeSet<String> = ["India", "Germany", "UK"].into_iter().map(String::from).collect();
    let clar = CognitiveCompiler::check_empty_distractor_filter("users", "country", "Brazil", &domains);
    assert!(clar.unwrap().contains("unseen_value=Brazil"));
}

#[test]
fn test_execution_pattern_intelligence_and_deterministic_repair() {
    let mut reg = CapabilityRegistry::new();
    reg.register_provider(std::sync::Arc::new(DummyMemProv)).unwrap();
    reg.register_provider(std::sync::Arc::new(DummyDsProv)).unwrap();
    let alice = alice_principal("acme");
    let eve_other_tenant = alice_principal("globex");
    let mut restricted_alice = alice.clone();
    restricted_alice.scopes.clear();

    let mut store = PatternIntelligenceStore::new();
    let mut ptypes = BTreeMap::new();
    ptypes.insert("country".into(), UepType::Text);
    ptypes.insert("lim".into(), UepType::Int);

    let fp = store
        .register_pattern(
            "users_by_country",
            "acme",
            "retrieve_filter_limit",
            r#"return read memdb.query(table="users") | filter(country == {{country}}) | limit({{lim}})"#,
            ptypes,
            vec![("memdb.query".into(), Effect::Read)],
            &reg,
            1,
        )
        .unwrap();
    assert_eq!(fp.len(), 24);

    let mut args = BTreeMap::new();
    args.insert("country".into(), Value::Text("India".into()));
    args.insert("lim".into(), Value::Int(3));

    // Authorised instantiation succeeds & tracks stats
    let (script, pat_fp) = store
        .instantiate_authorised("users_by_country", &alice, &args, &reg, 1)
        .unwrap();
    assert_eq!(pat_fp, fp);
    assert_eq!(
        script,
        r#"return read memdb.query(table="users") | filter(country == "India") | limit(3)"#
    );
    store.record_latency("acme", "users_by_country", 1.4);
    assert_eq!(
        store.suggest_by_intent("acme", "retrieve_filter_limit").unwrap().pattern_id,
        "users_by_country"
    );

    // Cross-tenant, stale policy, revoked scope, and parameter injection MUST all fail!
    assert_eq!(
        store
            .instantiate_authorised("users_by_country", &eve_other_tenant, &args, &reg, 1)
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
    assert_eq!(
        store
            .instantiate_authorised("users_by_country", &restricted_alice, &args, &reg, 1)
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
    assert_eq!(
        store
            .instantiate_authorised("users_by_country", &alice, &args, &reg, 2)
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
    let mut inj = args.clone();
    inj.insert("country".into(), Value::Text("India\") | write evil()".into()));
    assert_eq!(
        store
            .instantiate_authorised("users_by_country", &alice, &inj, &reg, 1)
            .unwrap_err()
            .code,
        ErrorCode::ValidationError
    );

    // Deterministic Repair Engine checks:
    // 1) Read-only omitted `return` safely repaired
    let r1 = DeterministicRepairEngine::diagnose_and_repair(
        r#"read memdb.query(table="users") | limit(3)"#,
        None,
        &["users", "events_10k"],
    );
    assert!(r1.safe_repaired_script.unwrap().starts_with("return read "));

    // 2) Truncated output NEVER auto-repaired blindly
    let r2 = DeterministicRepairEngine::diagnose_and_repair(
        r#"read memdb.query(table="users") | filter(country =="India"#,
        None,
        &["users"],
    );
    assert_eq!(r2.category, FailureCategory::TruncatedOutput);
    assert!(r2.safe_repaired_script.is_none());

    // 3) Security denial NEVER auto-repaired
    let sec_err = UepError::new(ErrorCode::PermissionDenied, "read-only");
    let r3 = DeterministicRepairEngine::diagnose_and_repair(
        r#"write memdb.insert(table="users")"#,
        Some(&sec_err),
        &["users"],
    );
    assert_eq!(r3.category, FailureCategory::InvalidAuthorisation);
    assert!(r3.safe_repaired_script.is_none());

    // 4) Typo dataset hint (`event_10k` -> `events_10k`)
    let unk_err = UepError::new(ErrorCode::ValidationError, "Unknown dataset");
    let r4 = DeterministicRepairEngine::diagnose_and_repair(
        r#"return read ds.load(name="event_10k")"#,
        Some(&unk_err),
        &["users", "events_10k"],
    );
    assert_eq!(r4.category, FailureCategory::IncorrectDataSelection);
    assert!(r4.compact_hint.contains("events_10k"));

    // 5) Keep SemanticLanguage vNext conditional check compiled too
    let _cond = VNextIntent::Conditional {
        target: "users".into(),
        filter_col: "country".into(),
        filter_val: "UK".into(),
        then_limit: 2,
    };
}
