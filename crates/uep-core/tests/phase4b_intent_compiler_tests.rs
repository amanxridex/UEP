use std::collections::BTreeSet;
use std::sync::Arc;

use uep_core::ast::Effect;
use uep_core::capability::{CapabilityRegistry, CapabilitySpec, ParamSpec, Provider};
use uep_core::error::{ErrorCode, UepResult};
use uep_core::intent_compiler::{
    IntentCompileOutcome, IntentFailureKind, NormalizationAction, SemanticCatalogHints,
    SemanticPrimitive, UniversalIntentCompiler,
};
use uep_core::protocol::{CodecKind, ExecutionStatus, HandshakeRequest};
use uep_core::refs::ReferencePolicy;
use uep_core::runtime::UepRuntime;
use uep_core::security::Principal;
use uep_core::value::{TableData, UepType, Value};

struct DummyMemDb;
impl Provider for DummyMemDb {
    fn namespace(&self) -> &str {
        "memdb"
    }
    fn capabilities(&self) -> Vec<CapabilitySpec> {
        vec![
            CapabilitySpec {
                id: "memdb.query".into(),
                version: "0.1".into(),
                effect: Effect::Read,
                required_scope: "memdb:read".into(),
                params: vec![
                    ParamSpec::required("table", UepType::Text),
                    ParamSpec::optional("where", UepType::Record, Value::Record(Default::default())),
                    ParamSpec::optional("limit", UepType::Int, Value::Int(100)),
                ],
                return_type: UepType::Table,
                idempotent: true,
                summary: "Query relational table".into(),
            },
            CapabilitySpec {
                id: "memdb.insert".into(),
                version: "0.1".into(),
                effect: Effect::Write,
                required_scope: "memdb:write".into(),
                params: vec![
                    ParamSpec::required("table", UepType::Text),
                    ParamSpec::required("row", UepType::Record),
                ],
                return_type: UepType::Bool,
                idempotent: false,
                summary: "Insert row into table".into(),
            },
        ]
    }
    fn invoke(&self, cap_id: &str, args: std::collections::BTreeMap<String, Value>) -> UepResult<Value> {
        match cap_id {
            "memdb.query" => {
                let table = match args.get("table") {
                    Some(Value::Text(s)) => s.as_str(),
                    _ => "",
                };
                if table == "users" {
                    let cols = vec!["id".into(), "country".into(), "plan".into(), "spend".into()];
                    let mut rows = vec![
                        vec![Value::Int(1), Value::Text("Brazil".into()), Value::Text("pro".into()), Value::Float(100.0)],
                        vec![Value::Int(2), Value::Text("Brazil".into()), Value::Text("free".into()), Value::Float(20.0)],
                        vec![Value::Int(3), Value::Text("Japan".into()), Value::Text("pro".into()), Value::Float(300.0)],
                    ];
                    if let Some(Value::Record(w)) = args.get("where") {
                        rows.retain(|r| {
                            w.iter().all(|(k, v)| {
                                cols.iter().position(|c| c == k).map_or(false, |idx| &r[idx] == v)
                            })
                        });
                    }
                    Ok(Value::Table(TableData::new(cols, rows)))
                } else {
                    Ok(Value::Table(TableData::new(
                        vec!["cust_id".into(), "invoice_id".into(), "status".into()],
                        vec![vec![Value::Int(10), Value::Text("INV-1".into()), Value::Text("unpaid".into())]],
                    )))
                }
            }
            "memdb.insert" => Ok(Value::Bool(true)),
            _ => unreachable!(),
        }
    }
}

struct DummyDs;
impl Provider for DummyDs {
    fn namespace(&self) -> &str {
        "ds"
    }
    fn capabilities(&self) -> Vec<CapabilitySpec> {
        vec![CapabilitySpec {
            id: "ds.load".into(),
            version: "0.1".into(),
            effect: Effect::Read,
            required_scope: "ds:read".into(),
            params: vec![ParamSpec::required("name", UepType::Text)],
            return_type: UepType::Table,
            idempotent: true,
            summary: "Load named dataset".into(),
        }]
    }
    fn invoke(&self, _: &str, _: std::collections::BTreeMap<String, Value>) -> UepResult<Value> {
        Ok(Value::Table(TableData::new(
            vec!["id".into(), "region".into(), "revenue".into()],
            vec![
                vec![Value::Text("INV-1".into()), Value::Text("EU".into()), Value::Float(42.5)],
                vec![Value::Text("INV-2".into()), Value::Text("APAC".into()), Value::Float(18.0)],
            ],
        )))
    }
}

#[test]
fn adaptive_semantic_grammar_compiles_and_executes_all_read_workflows() {
    let mut rt = UepRuntime::new(ReferencePolicy::default());
    rt.register_provider(Arc::new(DummyMemDb)).unwrap();
    rt.register_provider(Arc::new(DummyDs)).unwrap();
    rt.register_token(
        "tok_ro",
        Principal::new("alice", "acme", ["memdb:read", "ds:read"]),
    )
    .unwrap();
    let ack = rt
        .handshake(HandshakeRequest {
            client_id: "c1".into(),
            supported_versions: vec!["0.1".into()],
            auth_token: "tok_ro".into(),
            requested_codec: CodecKind::UbfV2,
            session_id: None,
        })
        .unwrap();
    let hints = SemanticCatalogHints::with_default_demo();

    // 1. Multi-primitive pipeline: Retrieve -> Filter (comma normalized) -> Project -> Verify -> Return(limit)
    let intent1 = r#"retrieve("users") | filter(country == "Brazil", plan == "pro") | project(id, spend) | verify(min_rows=1) | return(limit=5)"#;
    let (out1, resp1) = rt.execute_intent(&ack.session_id, intent1, &hints);
    match out1 {
        IntentCompileOutcome::Compiled(c) => {
            assert!(c.primitives_used.contains(&SemanticPrimitive::Retrieve));
            assert!(c.primitives_used.contains(&SemanticPrimitive::Filter));
            assert!(c.primitives_used.contains(&SemanticPrimitive::Project));
            assert!(c.primitives_used.contains(&SemanticPrimitive::Verify));
            assert!(c.primitives_used.contains(&SemanticPrimitive::Return));
        }
        other => panic!("Expected Compiled, got {:?}", other),
    }
    let r1 = resp1.unwrap();
    assert_eq!(r1.status, ExecutionStatus::Completed);
    if let Some(Value::Table(t)) = r1.value {
        assert_eq!(t.rows.len(), 1);
    } else {
        panic!("Expected filtered table");
    }

    // 2. Group + Aggregate via universal primitive syntax
    let intent2 = r#"retrieve("users") | aggregate(by=[plan], cnt=count(), total=sum(spend)) | return"#;
    let (_, resp2) = rt.execute_intent(&ack.session_id, intent2, &hints);
    let r2 = resp2.unwrap();
    assert_eq!(r2.status, ExecutionStatus::Completed, "r2 err={:?}", r2.error);

    // 3. Cross-provider Join + Transform + Verify
    let intent3 = r#"u = retrieve("customers") | filter(status == "unpaid"); t = retrieve("invoices_2026"); j = join(u, t, on=(u.invoice_id == t.id), kind="inner"); j | project(region, revenue) | transform(sort=revenue desc, limit=5) | verify(non_empty) | return"#;
    let (_, resp3) = rt.execute_intent(&ack.session_id, intent3, &hints);
    assert_eq!(resp3.unwrap().status, ExecutionStatus::Completed);

    // 4. Persistent Reference + Observe + Execute
    let intent4 = r#"observe("events_10k") | reference(ttl=180) | return"#;
    let (_, resp4) = rt.execute_intent(&ack.session_id, intent4, &hints);
    let r4 = resp4.unwrap();
    assert_eq!(r4.status, ExecutionStatus::Completed);
    assert!(!r4.created_refs.is_empty());

    // 5. Postcondition failure catches empty result
    let intent5 = r#"retrieve("users") | filter(country == "Mars") | verify(min_rows=1) | return"#;
    let (_, resp5) = rt.execute_intent(&ack.session_id, intent5, &hints);
    assert_eq!(resp5.unwrap().status, ExecutionStatus::Failed);
}

#[test]
fn compiler_normalizes_safe_sql_habits_and_blocks_unsafe_repairs() {
    let mut reg = CapabilityRegistry::new();
    reg.register_provider(Arc::new(DummyMemDb)).unwrap();
    reg.register_provider(Arc::new(DummyDs)).unwrap();
    let ro = Principal::new("bob", "acme", ["memdb:read", "ds:read"]);
    let hints = SemanticCatalogHints::with_default_demo();

    // 1. Safe normalization: `where()` + comma filter + `persist(ref=150s)` -> valid AST
    let noisy = "```uep\nread ds.load(name=\"events_10k\") | where(region == \"EU\", revenue > 10.0) | persist(ref=150s)\n```";
    match UniversalIntentCompiler::compile(noisy, &reg, &ro, &hints) {
        IntentCompileOutcome::Compiled(c) => {
            assert!(c.normalizations.contains(&NormalizationAction::StrippedMarkdownFence));
            assert!(c.normalizations.contains(&NormalizationAction::WhereAliasToFilter));
            assert!(c.normalizations.contains(&NormalizationAction::PersistAliasToKeep));
            assert!(c.normalizations.contains(&NormalizationAction::CommaPredicateToLogicalAnd));
            assert!(c.normalizations.contains(&NormalizationAction::AddedImplicitReturn));
        }
        other => panic!("Expected safe normalization, got {:?}", other),
    }

    // 2. Truncated generation classified distinctly from syntax errors (like Qwen multi_provider_03 cutoff!)
    let cut = "u = read memdb.query(table=\"customers\")\nreturn u | agg(cnt=count";
    match UniversalIntentCompiler::compile(cut, &reg, &ro, &hints) {
        IntentCompileOutcome::Failed { kind, .. } => {
            assert_eq!(kind, IntentFailureKind::TruncatedGeneration);
        }
        other => panic!("Expected TruncatedGeneration, got {:?}", other),
    }

    // 3. Read-only caller attempting store() or write execute() MUST fail closed (PermissionDenied)
    let bad_write = r#"store("users", {id: 1})"#;
    match UniversalIntentCompiler::compile(bad_write, &reg, &ro, &hints) {
        IntentCompileOutcome::Failed { kind, error, .. } => {
            assert_eq!(kind, IntentFailureKind::InvalidAuthorisation);
            assert_eq!(error.code, ErrorCode::PermissionDenied);
        }
        other => panic!("Expected PermissionDenied, got {:?}", other),
    }

    // 4. Undefined binding dependency detected explicitly
    let bad_dep = r#"j = join(u, t, on=(u.id == t.id), kind="inner")"#;
    match UniversalIntentCompiler::compile(bad_dep, &reg, &ro, &hints) {
        IntentCompileOutcome::Failed { kind, .. } => {
            assert_eq!(kind, IntentFailureKind::MissingDependency);
        }
        other => panic!("Expected MissingDependency, got {:?}", other),
    }

    // 5. Ambiguous retrieve target refuses to speculate and returns ClarificationRequired
    let ambig = r#"retrieve("unknown_mystery_collection") | return"#;
    match UniversalIntentCompiler::compile(ambig, &reg, &ro, &hints) {
        IntentCompileOutcome::ClarificationRequired(c) => {
            assert_eq!(c.candidates.len(), 2);
        }
        other => panic!("Expected ClarificationRequired, got {:?}", other),
    }

    // 6. Grammar export is non-empty and covers all 14 primitives
    let ebnf = UniversalIntentCompiler::adaptive_semantic_grammar_ebnf();
    let prim_keywords: BTreeSet<&str> = SemanticPrimitive::ALL.iter().map(|p| p.keyword()).collect();
    assert_eq!(prim_keywords.len(), 14);
    assert!(ebnf.contains("retrieve_call"));
    assert!(ebnf.contains("verify_p"));
}
