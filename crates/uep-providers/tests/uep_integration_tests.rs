use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use uep_core::ast::Effect;
use uep_core::budget::BudgetSpec;
use uep_core::capability::{CapabilitySpec, ParamSpec, Provider};
use uep_core::codec::{
    decode_request_ubf, decode_response_ubf, encode_request_ubf, encode_response_ubf,
};
use uep_core::error::{ErrorCode, UepResult};
use uep_core::protocol::{CodecKind, DiscoverRequest, ExecuteRequest, ExecutionStatus, HandshakeRequest};
use uep_core::refs::ReferencePolicy;
use uep_core::runtime::UepRuntime;
use uep_core::security::Principal;
use uep_core::value::{TableData, UepType, Value};
use uep_providers::{DatasetProvider, MathProvider, MemDbProvider, SandboxedFsProvider};

fn setup_runtime(tag: &str) -> (UepRuntime, String, String) {
    let dir = env::temp_dir().join(format!("uep_test_{}", tag));
    let _ = fs::remove_dir_all(&dir);

    let memdb = Arc::new(MemDbProvider::new());
    memdb.seed_table(
        "users",
        TableData::new(
            vec!["id".into(), "country".into(), "plan".into(), "spend".into()],
            vec![
                vec![Value::Int(1), Value::Text("India".into()), Value::Text("pro".into()), Value::Float(100.0)],
                vec![Value::Int(2), Value::Text("India".into()), Value::Text("pro".into()), Value::Float(250.0)],
                vec![Value::Int(3), Value::Text("Germany".into()), Value::Text("ent".into()), Value::Float(900.0)],
                vec![Value::Int(4), Value::Text("India".into()), Value::Text("ent".into()), Value::Float(600.0)],
            ],
        ),
    );
    memdb.seed_table(
        "orders",
        TableData::new(
            vec!["order_id".into(), "user_id".into(), "total".into()],
            vec![
                vec![Value::Text("O1".into()), Value::Int(1), Value::Float(50.0)],
                vec![Value::Text("O2".into()), Value::Int(3), Value::Float(300.0)],
            ],
        ),
    );

    let ds = Arc::new(DatasetProvider::new());
    ds.register_dataset(
        "profiles",
        TableData::new(
            vec!["uid".into(), "tier".into()],
            vec![
                vec![Value::Int(1), Value::Text("gold".into())],
                vec![Value::Int(2), Value::Text("silver".into())],
                vec![Value::Int(3), Value::Text("platinum".into())],
            ],
        ),
    );
    ds.register_dataset(
        "profiles_v2",
        TableData::new(
            vec!["uid".into(), "tier".into()],
            vec![
                vec![Value::Int(1), Value::Text("gold".into())],
                vec![Value::Int(2), Value::Text("gold".into())],
                vec![Value::Int(4), Value::Text("bronze".into())],
            ],
        ),
    );

    let fs_p = Arc::new(SandboxedFsProvider::new(&dir).unwrap());
    let math_p = Arc::new(MathProvider::new());

    let mut rt = UepRuntime::new(ReferencePolicy::default());
    rt.register_provider(memdb).unwrap();
    rt.register_provider(ds).unwrap();
    rt.register_provider(fs_p).unwrap();
    rt.register_provider(math_p).unwrap();

    rt.register_token(
        "admin",
        Principal::new("alice", "t1", ["memdb:*", "fs:*", "ds:*", "math:*"]),
    )
    .unwrap();
    rt.register_token(
        "ro",
        Principal::new("bob", "t1", ["memdb:read", "fs:read", "ds:read", "math:read"])
            .with_ceiling(BudgetSpec {
                tokens: 500,
                ops: 10,
                ms: 1000,
                bytes: 4096,
                rows: 2,
            }),
    )
    .unwrap();

    let admin_sess = rt
        .handshake(HandshakeRequest {
            client_id: "test".into(),
            supported_versions: vec!["0.1".into()],
            auth_token: "admin".into(),
            requested_codec: CodecKind::Uctf,
            session_id: None,
        })
        .unwrap()
        .session_id;

    let ro_sess = rt
        .handshake(HandshakeRequest {
            client_id: "test-ro".into(),
            supported_versions: vec!["0.1".into()],
            auth_token: "ro".into(),
            requested_codec: CodecKind::Uctf,
            session_id: None,
        })
        .unwrap()
        .session_id;

    (rt, admin_sess, ro_sess)
}

#[test]
fn test_filter_group_agg_sort_pipeline() {
    let (rt, admin, _) = setup_runtime("pipe");
    let script = r#"
uep 0.1
budget tokens=300 ops=12 ms=500
u = read memdb.query(table="users")
res = u
  | filter(country == "India")
  | group(by=[plan])
  | agg(cnt=count(), total=sum(spend))
  | sort(total desc)
return res
"#;
    let resp = rt.execute(ExecuteRequest::new(&admin, script));
    assert_eq!(resp.status, ExecutionStatus::Completed, "{:?}", resp.error);
    match resp.value.unwrap() {
        Value::Table(t) => {
            assert_eq!(t.columns, vec!["plan", "cnt", "total"]);
            assert_eq!(t.rows.len(), 2);
            assert_eq!(t.rows[0][0], Value::Text("ent".into()));
            assert_eq!(t.rows[0][2], Value::Float(600.0));
            assert_eq!(t.rows[1][0], Value::Text("pro".into()));
            assert_eq!(t.rows[1][1], Value::Int(2));
            assert_eq!(t.rows[1][2], Value::Float(350.0));
        }
        other => panic!("Expected Table, got {:?}", other),
    }
}

#[test]
fn test_cross_source_parallel_join_and_after_ordering() {
    let (rt, admin, _) = setup_runtime("join_par");
    let script = r#"
uep 0.1
par {
  u = read memdb.query(table="users") | filter(id <= 3)
  p = read ds.load(name="profiles")
}
j = join(u, p, on=(u.id == p.uid), kind="inner")
w = write fs.write_text(path="report.txt", content="ok") after j
r = read fs.read_text(path="report.txt") after w
return { joined_rows: j | count(), file_text: r }
"#;
    let resp = rt.execute(ExecuteRequest::new(&admin, script));
    assert_eq!(resp.status, ExecutionStatus::Completed, "{:?}", resp.error);
    assert!(resp.metrics.max_parallel_width >= 2);
    if let Some(Value::Record(map)) = resp.value {
        assert_eq!(map.get("joined_rows"), Some(&Value::Int(3)));
        assert_eq!(map.get("file_text"), Some(&Value::Text("ok".into())));
    } else {
        panic!("Expected Record");
    }
}

#[test]
fn test_persistent_ref_lifecycle_isolation_and_drop() {
    let (rt, admin, ro) = setup_runtime("refs");
    let store_script = r#"
r1 = read ds.load(name="profiles") | keep(ttl=120)
r2 = read ds.load(name="profiles_v2") | keep(ttl=120)
return { r1: r1, r2: r2 }
"#;
    let resp = rt.execute(ExecuteRequest::new(&admin, store_script));
    assert_eq!(resp.status, ExecutionStatus::Completed);
    assert_eq!(resp.created_refs.len(), 2);
    let h1 = resp.created_refs[0].clone();
    let h2 = resp.created_refs[1].clone();

    // Cross-principal access by `ro` (bob) must be denied (UEP-E301)
    let mut stolen_req = ExecuteRequest::new(&ro, "in x: Ref<Table>; return x | count()");
    stolen_req.inputs.insert("x".into(), Value::Ref(h1.clone()));
    let stolen_resp = rt.execute(stolen_req);
    assert_eq!(stolen_resp.status, ExecutionStatus::Failed);
    assert_eq!(stolen_resp.error.unwrap().code, ErrorCode::PermissionDenied);

    // Owner `admin` compares both refs, then drops h1
    let mut cmp_req = ExecuteRequest::new(
        &admin,
        "in a: Ref<Table>; in b: Ref<Table>; d = compare(a, b, by=uid); drop a; return d",
    );
    cmp_req.inputs.insert("a".into(), Value::Ref(h1.clone()));
    cmp_req.inputs.insert("b".into(), Value::Ref(h2));
    let cmp_resp = rt.execute(cmp_req);
    assert_eq!(cmp_resp.status, ExecutionStatus::Completed, "{:?}", cmp_resp.error);
    if let Some(Value::Record(rec)) = cmp_resp.value {
        assert_eq!(rec.get("unchanged"), Some(&Value::Int(1)));
        assert_eq!(rec.get("changed"), Some(&Value::Int(1)));
        assert_eq!(rec.get("only_left"), Some(&Value::Int(1)));
        assert_eq!(rec.get("only_right"), Some(&Value::Int(1)));
    } else {
        panic!("Expected compare summary record");
    }

    // Accessing dropped ref h1 fails with ReferenceNotFound (UEP-E302)
    let mut after_drop = ExecuteRequest::new(&admin, "in x: Ref<Table>; return x | count()");
    after_drop.inputs.insert("x".into(), Value::Ref(h1));
    let after_resp = rt.execute(after_drop);
    assert_eq!(after_resp.status, ExecutionStatus::Failed);
    assert_eq!(after_resp.error.unwrap().code, ErrorCode::ReferenceNotFound);
}

#[test]
fn test_security_effect_mismatch_and_ro_write_denied() {
    let (rt, admin, ro) = setup_runtime("sec");

    // 1. Effect keyword mismatch (`read` used on a `Write` capability)
    let mismatch = rt.execute(ExecuteRequest::new(
        &admin,
        r#"return read memdb.delete(table="users", where={ id: 1 })"#,
    ));
    assert_eq!(mismatch.status, ExecutionStatus::Failed);
    assert_eq!(mismatch.error.unwrap().code, ErrorCode::ValidationError);

    // 2. Read-only principal blocked statically from `write`, even inside `try/catch`!
    let ro_try_bypass = rt.execute(ExecuteRequest::new(
        &ro,
        r#"
try {
  x = write memdb.delete(table="users", where={ id: 1 })
  return x
} catch e {
  return "bypassed"
}
"#,
    ));
    assert_eq!(ro_try_bypass.status, ExecutionStatus::Failed);
    assert_eq!(ro_try_bypass.error.unwrap().code, ErrorCode::PermissionDenied);

    // 3. Path traversal blocked by FsProvider sandbox
    let trav = rt.execute(ExecuteRequest::new(
        &admin,
        r#"return read fs.read_text(path="../outside.txt")"#,
    ));
    assert_eq!(trav.status, ExecutionStatus::Failed);
    assert_eq!(trav.error.unwrap().code, ErrorCode::SandboxViolation);
}

#[test]
fn test_scoped_discovery_hides_writes_and_supports_digest_cache() {
    let (rt, admin, ro) = setup_runtime("disc");
    let d_admin = rt
        .discover(DiscoverRequest {
            session_id: admin,
            namespace: None,
            query: None,
            effect: None,
            known_digest: None,
        })
        .unwrap();
    let d_ro = rt
        .discover(DiscoverRequest {
            session_id: ro.clone(),
            namespace: None,
            query: None,
            effect: None,
            known_digest: None,
        })
        .unwrap();
    assert!(d_admin.capabilities.len() > d_ro.capabilities.len());
    assert!(d_ro.capabilities.iter().all(|c| c.effect == Effect::Read));

    let d_ro_cached = rt
        .discover(DiscoverRequest {
            session_id: ro,
            namespace: None,
            query: None,
            effect: None,
            known_digest: Some(d_ro.manifest_digest),
        })
        .unwrap();
    assert!(d_ro_cached.unchanged);
    assert!(d_ro_cached.capabilities.is_empty());
}

#[test]
fn test_budget_enforcement_and_idempotency() {
    let (rt, admin, ro) = setup_runtime("budget_idem");

    // ro ceiling rows=2 -> 4-row query rejected with BudgetExceeded
    let over_rows = rt.execute(ExecuteRequest::new(
        &ro,
        r#"return read memdb.query(table="users")"#,
    ));
    assert_eq!(over_rows.status, ExecutionStatus::Failed);
    assert_eq!(over_rows.error.unwrap().code, ErrorCode::BudgetExceeded);

    // Idempotency key prevents duplicate inserts
    let mut req = ExecuteRequest::new(
        &admin,
        r#"r = write memdb.insert(table="users", row={ id: 99, country: "JP", plan: "pro", spend: 50.0 }); return r"#,
    );
    req.idempotency_key = Some("ins-99".into());
    let first = rt.execute(req.clone());
    assert_eq!(first.status, ExecutionStatus::Completed);
    assert!(!first.metrics.idempotent_replay);

    let second = rt.execute(req);
    assert_eq!(second.status, ExecutionStatus::Completed);
    assert!(second.metrics.idempotent_replay);

    // Confirm row 99 only inserted once
    let count_99 = rt.execute(ExecuteRequest::new(
        &admin,
        r#"return read memdb.query(table="users", where={ id: 99 }) | count()"#,
    ));
    assert_eq!(count_99.value, Some(Value::Int(1)));
}

#[test]
fn test_if_else_and_try_catch_operational_fallback() {
    let (rt, admin, _) = setup_runtime("ctrl");
    let script = r#"
missing = read fs.read_text(path="missing.txt") ? "default"
try {
  bad = read ds.load(name="does_not_exist")
  return bad
} catch err {
  if missing == "default" {
    stats = read math.stats(values=[10.0, 20.0, 30.0])
    return { err_code: err.code, mean: stats.mean }
  } else {
    return { err_code: err.code }
  }
}
"#;
    let resp = rt.execute(ExecuteRequest::new(&admin, script));
    assert_eq!(resp.status, ExecutionStatus::Completed, "{:?}", resp.error);
    if let Some(Value::Record(m)) = resp.value {
        assert_eq!(m.get("err_code"), Some(&Value::Text("UEP-E500".into())));
        assert_eq!(m.get("mean"), Some(&Value::Float(20.0)));
    } else {
        panic!("Expected record");
    }
}

#[test]
fn test_ubf_binary_roundtrip_and_async_cancellation() {
    let (rt, admin, _) = setup_runtime("ubf_async");
    let req = ExecuteRequest::new(
        &admin,
        r#"return read memdb.query(table="users") | limit(2)"#,
    );
    let req_bytes = encode_request_ubf(&req);
    let req_dec = decode_request_ubf(&req_bytes).unwrap();
    assert_eq!(req_dec.script, req.script);

    let resp = rt.execute(req_dec);
    let resp_bytes = encode_response_ubf(&resp);
    let resp_dec = decode_response_ubf(&resp_bytes).unwrap();
    assert_eq!(resp_dec.status, ExecutionStatus::Completed);
    assert_eq!(resp_dec.value, resp.value);

    // Async execution + cancellation test
    struct SlowProvider(Arc<AtomicUsize>);
    impl Provider for SlowProvider {
        fn namespace(&self) -> &str {
            "slow"
        }
        fn capabilities(&self) -> Vec<CapabilitySpec> {
            vec![CapabilitySpec {
                id: "slow.step".into(),
                version: "0.1".into(),
                effect: Effect::Read,
                required_scope: "slow:read".into(),
                params: vec![ParamSpec::required("n", UepType::Int)],
                return_type: UepType::Int,
                idempotent: true,
                summary: "Slow test step".into(),
            }]
        }
        fn invoke(&self, _cap_id: &str, args: BTreeMap<String, Value>) -> UepResult<Value> {
            self.0.fetch_add(1, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(60));
            Ok(args.get("n").cloned().unwrap_or(Value::Int(0)))
        }
    }

    let mut async_rt = UepRuntime::new(ReferencePolicy::default());
    async_rt
        .register_provider(Arc::new(SlowProvider(Arc::new(AtomicUsize::new(0)))))
        .unwrap();
    async_rt
        .register_token("t", Principal::new("u", "t", ["slow:read"]))
        .unwrap();
    let sess = async_rt
        .handshake(HandshakeRequest {
            client_id: "c".into(),
            supported_versions: vec!["0.1".into()],
            auth_token: "t".into(),
            requested_codec: CodecKind::Ubf,
            session_id: None,
        })
        .unwrap()
        .session_id;

    let mut areq = ExecuteRequest::new(
        &sess,
        "a = read slow.step(n=1)\nb = read slow.step(n=2) after a\nreturn b",
    );
    areq.async_mode = true;
    let ack = async_rt.execute(areq);
    assert_eq!(ack.status, ExecutionStatus::Accepted);
    thread::sleep(Duration::from_millis(15));
    async_rt.cancel_execution(&ack.execution_id).unwrap();

    for _ in 0..40 {
        if let Some(done) = async_rt.poll_execution(&ack.execution_id).unwrap() {
            assert_eq!(done.status, ExecutionStatus::Cancelled);
            assert_eq!(done.error.unwrap().code, ErrorCode::Cancelled);
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("Async cancelled job did not finish in time");
}
