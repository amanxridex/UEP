use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use uep_core::ast::{BinOp, Effect, Expr, ExprKind, PipeOp};
use uep_core::budget::{BudgetController, BudgetSpec};
use uep_core::capability::{
    CapabilityMeta, CapabilityRegistry, CapabilitySpec, DisclosureLevel, ParamSpec, Provider,
};
use uep_core::error::{ErrorCode, Span, UepResult};
use uep_core::optimiser::optimise_program;
use uep_core::parser::parse_program;
use uep_core::protocol::{CodecKind, ExecuteRequest, ExecutionStatus, HandshakeRequest};
use uep_core::refs::{RefMutability, RefProvenance, ReferenceManager, ReferencePolicy};
use uep_core::runtime::UepRuntime;
use uep_core::security::{Principal, RateLimiter, TokenAuthority};
use uep_core::value::{TableData, UepType, Value};
use uep_core::wire::{decode_envelope, encode_envelope, WireEnvelope, WireMessage};

#[test]
fn test_adaptive_discovery_aliases_deps_deltas_and_progressive() {
    let mut reg = CapabilityRegistry::new();
    reg.register_spec(
        CapabilitySpec {
            id: "crm.auth.login".into(),
            version: "1.0".into(),
            effect: Effect::Read,
            required_scope: "crm:read".into(),
            params: vec![],
            return_type: UepType::Text,
            idempotent: true,
            summary: "Authenticate CRM session".into(),
        },
        CapabilityMeta {
            aliases: vec!["crm.login".into()],
            depends_on: vec![],
            tags: vec!["auth".into()],
            requires_approval: false,
        },
    )
    .unwrap();
    reg.register_spec(
        CapabilitySpec {
            id: "crm.contacts.search".into(),
            version: "1.2".into(),
            effect: Effect::Read,
            required_scope: "crm:read".into(),
            params: vec![ParamSpec::required("q", UepType::Text)],
            return_type: UepType::Table,
            idempotent: true,
            summary: "Search CRM customer contacts".into(),
        },
        CapabilityMeta {
            aliases: vec!["find_contacts".into()],
            depends_on: vec!["crm.login".into()],
            tags: vec!["contacts".into(), "search".into()],
            requires_approval: false,
        },
    )
    .unwrap();
    reg.register_spec(
        CapabilitySpec {
            id: "crm.contacts.purge".into(),
            version: "1.0".into(),
            effect: Effect::Write,
            required_scope: "crm:admin".into(),
            params: vec![],
            return_type: UepType::Int,
            idempotent: false,
            summary: "Delete all contacts".into(),
        },
        CapabilityMeta {
            requires_approval: true,
            ..Default::default()
        },
    )
    .unwrap();

    let ro = Principal::new("u", "t", ["crm:read"]);
    // Minimal disclosure omits signature & summary
    let (_, _, min_res) = reg.discover_adaptive(
        &ro,
        Some("crm.contacts"),
        Some("contacts"),
        None,
        None,
        DisclosureLevel::Minimal,
        10,
        true,
    );
    // Dependency closure pulls in crm.auth.login via alias crm.login; admin cap stays hidden
    assert_eq!(min_res.len(), 2);
    assert!(min_res[0].signature.is_none());

    // Full disclosure includes aliases and signatures
    let (_, _, full_res) = reg.discover_adaptive(
        &ro,
        None,
        Some("contacts"),
        None,
        None,
        DisclosureLevel::Full,
        10,
        false,
    );
    assert_eq!(full_res.len(), 1);
    assert_eq!(full_res[0].aliases, vec!["find_contacts".to_string()]);
    assert!(full_res[0].signature.is_some());

    // Delta sync from revision 1 returns only revision 2+ capabilities visible to ro
    let delta = reg.discover_delta(&ro, 1, DisclosureLevel::Signature);
    assert_eq!(delta.added_or_updated.len(), 1);
    assert_eq!(delta.added_or_updated[0].id, "crm.contacts.search");
}

#[test]
fn test_ubfv2_columnar_dict_null_bitmap_and_deflate_roundtrip() {
    let mut rows = Vec::new();
    for i in 0..300 {
        rows.push(vec![
            if i % 10 == 0 { Value::Null } else { Value::Int(i - 150) },
            Value::Float((i as f64) * 0.25),
            Value::Bool(i % 2 == 0),
            if i % 7 == 0 {
                Value::Null
            } else {
                Value::Text(["EU", "APAC", "NA"][(i % 3) as usize].to_string())
            },
        ]);
    }
    let tbl = TableData::new(
        vec!["delta".into(), "score".into(), "flag".into(), "region".into()],
        rows,
    );
    let env = WireEnvelope {
        correlation_id: 99,
        msg: WireMessage::ProviderInvokeResult {
            ok: true,
            value: Some(Value::Table(tbl.clone())),
            error: None,
        },
    };
    let wire = encode_envelope(&env, CodecKind::UbfV2, true).unwrap();
    let dec = decode_envelope(&wire).unwrap();
    assert_eq!(dec, env);
}

#[test]
fn test_reference_intelligence_lazy_plan_snapshot_mutable_and_revocation() {
    let mgr = ReferenceManager::new(ReferencePolicy::default());
    let alice = Principal::new("alice", "tenant_a", ["ds:read"]).with_ceiling(BudgetSpec {
        rows: 100_000,
        bytes: 64 * 1024 * 1024,
        tokens: 1_000_000,
        ops: 100,
        ms: 5000,
    });
    let eve_other_tenant = Principal::new("alice", "tenant_b", ["ds:read"]);

    let mut rows = Vec::new();
    for i in 0..1000 {
        rows.push(vec![
            Value::Int(i),
            Value::Text(if i % 2 == 0 { "EU" } else { "APAC" }.to_string()),
        ]);
    }
    let base_table = Value::Table(TableData::new(vec!["id".into(), "region".into()], rows));
    let base_ref = mgr
        .store_with_options(
            &alice,
            "s1",
            base_table,
            BTreeSet::from(["ds:read".to_string()]),
            Some(300),
            RefMutability::Mutable,
            RefProvenance {
                source_capabilities: vec!["ds.load".into()],
                ..Default::default()
            },
        )
        .unwrap();

    // Cross-tenant isolation even with same principal ID
    assert_eq!(
        mgr.resolve(&eve_other_tenant, &base_ref.id).unwrap_err().code,
        ErrorCode::PermissionDenied
    );

    // Append row to mutable ref, then take immutable snapshot
    let updated_h = mgr
        .mutate_append(
            &alice,
            &base_ref.id,
            vec![vec![Value::Int(1000), Value::Text("EU".into())]],
        )
        .unwrap();
    assert_eq!(updated_h.row_count, 1001);

    let snap = mgr.snapshot(&alice, "s1", &base_ref.id, Some(300)).unwrap();
    assert_eq!(
        mgr.mutate_append(&alice, &snap.id, vec![]).unwrap_err().code,
        ErrorCode::PermissionDenied
    );

    // Lazy chained plan over snapshot: filter(region == "EU") | filter(id >= 990) | limit(3)
    let span = Span::new(1, 1, 0);
    let pred1 = Expr {
        kind: ExprKind::Binary {
            op: BinOp::Eq,
            left: Box::new(Expr {
                kind: ExprKind::Ident("region".into()),
                span,
            }),
            right: Box::new(Expr {
                kind: ExprKind::Str("EU".into()),
                span,
            }),
        },
        span,
    };
    let pred2 = Expr {
        kind: ExprKind::Binary {
            op: BinOp::Ge,
            left: Box::new(Expr {
                kind: ExprKind::Ident("id".into()),
                span,
            }),
            right: Box::new(Expr {
                kind: ExprKind::Int(990),
                span,
            }),
        },
        span,
    };
    let lazy = mgr
        .store_lazy_plan(
            &alice,
            "s1",
            &snap.id,
            vec![
                PipeOp::Filter(Box::new(pred1)),
                PipeOp::Filter(Box::new(pred2)),
                PipeOp::Limit(5),
                PipeOp::Limit(3),
            ],
            Some(300),
        )
        .unwrap();
    let prov = mgr.provenance(&alice, &lazy.id).unwrap();
    // Fused filters & limits inside provenance
    assert_eq!(prov.parent_refs.len(), 2);

    let (mat_val, _, _) = mgr.resolve(&alice, &lazy.id).unwrap();
    match mat_val {
        Value::Table(t) => {
            assert_eq!(t.rows.len(), 3);
            assert_eq!(t.rows[0][0], Value::Int(990));
        }
        other => panic!("Expected Table, got {:?}", other),
    }

    // Immediate revocation invalidates access
    mgr.revoke_ref(&lazy.id);
    assert_eq!(
        mgr.resolve(&alice, &lazy.id).unwrap_err().code,
        ErrorCode::PermissionDenied
    );
    let _ = BudgetController::new(BudgetSpec::default());
}

#[test]
fn test_optimiser_fusion_pushdown_cse_and_ready_queue_scheduling() {
    let script = r#"
a = read memdb.query(table="users") | filter(country == "India") | filter(active == true) | limit(10)
b = read memdb.query(table="users") | filter(country == "India") | filter(active == true) | limit(10)
c = read ds.load(name="events") | filter(a == 1) | filter(b == 2) | limit(5) | limit(3)
return { a: a, b: b, c: c }
"#;
    let prog = parse_program(script).unwrap();
    let (opt, stats) = optimise_program(&prog);
    assert_eq!(stats.filters_fused, 1);
    assert_eq!(stats.limits_fused, 1);
    assert_eq!(stats.predicates_pushed, 4);
    assert_eq!(stats.limits_pushed, 2);
    assert_eq!(stats.cse_eliminated, 1);
    assert_eq!(opt.statements.len(), 3);

    // Verify ready-queue scheduler starts fast child IMMEDIATELY without waiting for slow sibling!
    struct StaggeredProvider {
        fast_child_started_ms: AtomicUsize,
        t0: Instant,
    }
    impl Provider for StaggeredProvider {
        fn namespace(&self) -> &str {
            "stag"
        }
        fn capabilities(&self) -> Vec<CapabilitySpec> {
            vec![CapabilitySpec {
                id: "stag.run".into(),
                version: "0.1".into(),
                effect: Effect::Read,
                required_scope: "stag:read".into(),
                params: vec![
                    ParamSpec::required("name", UepType::Text),
                    ParamSpec::required("ms", UepType::Int),
                ],
                return_type: UepType::Int,
                idempotent: true,
                summary: "Sleep ms and record timestamp".into(),
            }]
        }
        fn invoke(&self, _cap_id: &str, args: BTreeMap<String, Value>) -> UepResult<Value> {
            let name = args.get("name").and_then(Value::as_str).unwrap_or("");
            let ms = args.get("ms").and_then(Value::as_i64).unwrap_or(0) as u64;
            if name == "fast_child" {
                let elapsed = self.t0.elapsed().as_millis() as usize;
                self.fast_child_started_ms.store(elapsed, Ordering::SeqCst);
            }
            thread::sleep(Duration::from_millis(ms));
            Ok(Value::Int(ms as i64))
        }
    }

    let prov = Arc::new(StaggeredProvider {
        fast_child_started_ms: AtomicUsize::new(9999),
        t0: Instant::now(),
    });
    let mut rt = UepRuntime::new(ReferencePolicy::default());
    rt.register_provider(prov.clone()).unwrap();
    rt.register_token("t", Principal::new("u", "t", ["stag:read"]))
        .unwrap();
    let ack = rt
        .handshake(HandshakeRequest {
            client_id: "c".into(),
            supported_versions: vec!["0.1".into()],
            auth_token: "t".into(),
            requested_codec: CodecKind::UbfV2,
            session_id: None,
        })
        .unwrap();

    let dag_script = r#"
slow = read stag.run(name="slow", ms=80)
fast = read stag.run(name="fast", ms=5)
fast_child = read stag.run(name="fast_child", ms=5) after fast
return slow + fast_child
"#;
    let resp = rt.execute(ExecuteRequest::new(&ack.session_id, dag_script));
    assert_eq!(resp.status, ExecutionStatus::Completed, "{:?}", resp.error);
    // If wave-barrier were used, fast_child would only start after slow (80ms) finishes!
    // Ready-queue starts fast_child as soon as fast (~5ms) finishes, well below 50ms!
    let started_at = prov.fast_child_started_ms.load(Ordering::SeqCst);
    assert!(
        started_at < 50,
        "Expected ready-queue to start fast_child before slow sibling finished, started at {}ms",
        started_at
    );
}

#[test]
fn test_security_hmac_expiry_rate_limiter_and_audit_chain() {
    let auth = Arc::new(TokenAuthority::new(b"audit-secret".to_vec()));
    let expired = auth
        .issue_token(&Principal::new("u1", "t1", ["memdb:read"]), 0)
        .unwrap();
    thread::sleep(Duration::from_secs(1));
    assert_eq!(
        auth.verify_token(&expired).unwrap_err().code,
        ErrorCode::Unauthenticated
    );

    let limiter = Arc::new(RateLimiter::new(2, 500));
    assert!(limiter.check_and_record("u1").is_ok());
    assert!(limiter.check_and_record("u1").is_ok());
    assert_eq!(
        limiter.check_and_record("u1").unwrap_err().code,
        ErrorCode::BudgetExceeded
    );

    let rt = UepRuntime::new(ReferencePolicy::default())
        .with_token_authority(auth.clone())
        .with_rate_limiter(limiter);
    let valid_tok = auth
        .issue_token(&Principal::new("u2", "t1", ["memdb:read"]), 60)
        .unwrap();
    let ack = rt
        .handshake(HandshakeRequest {
            client_id: "c".into(),
            supported_versions: vec!["0.1".into()],
            auth_token: valid_tok,
            requested_codec: CodecKind::UbfV2,
            session_id: None,
        })
        .unwrap();
    assert_eq!(rt.execute(ExecuteRequest::new(&ack.session_id, "return 1")).status, ExecutionStatus::Completed);
    assert_eq!(rt.execute(ExecuteRequest::new(&ack.session_id, "return 2")).status, ExecutionStatus::Completed);
    let rate_limited = rt.execute(ExecuteRequest::new(&ack.session_id, "return 3"));
    assert_eq!(rate_limited.status, ExecutionStatus::Failed);
    assert_eq!(rate_limited.error.unwrap().code, ErrorCode::BudgetExceeded);

    let audit = rt.audit_log().snapshot();
    assert!(audit.len() >= 4);
    assert_ne!(audit[0].chain_hash, audit[1].chain_hash);
}
