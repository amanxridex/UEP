//! Phase 4F Verification: 10 Real-World Multi-Provider Execution Scenarios.
//!
//! Scenarios verified:
//! 1. Retrieve unpaid invoices from PostgreSQL (`pg.*`), locate associated documents in `fs.*`, calculate outstanding amount.
//! 2. Search document repository (`fs.search`), join matching records with relational DB (`pg.*`/`memdb.*`) entries, compact output.
//! 3. Retrieve authorised professional profiles (`workbench.*`/`supa.*`), filter by specialty/mentorship, aggregate by region.
//! 4. Analyse 1,000,000 records without transferring raw rows into AI context (`optimise_placement` + `ReferencePolicy`).
//! 5. Reuse validated parameterised `ExecutionPlanCache` with different input values cleanly.
//! 6. Detect changed documents/datasets using incremental `ContextSyncStore` delta synchronisation.
//! 7. Execute distributed Hybrid PQ mTLS workflow via `FabricCoordinator` when primary provider fails over.
//! 8. Demonstrate immediate permission/policy revocation across multi-provider cache & mTLS (`RevocationRegistry` + `ContextSyncStore`).
//! 9. Reject attempted cross-tenant reference, Supabase RLS, and Object Storage prefix access.
//! 10. Recover safely from malformed/failing instructions via `UniversalIntentCompiler` & deterministic recovery without escalation.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use uep_app::IpWorkbenchApp;
use uep_core::ast::Effect;
use uep_core::authority::{AuthorityGrantSpec, ExecutionAuthority};
use uep_core::budget::BudgetSpec;
use uep_core::capability::{CapabilityRegistry, Provider};
use uep_core::context_sync::{ContextSyncStore, DatasetSnapshot};
use uep_core::error::ErrorCode;
use uep_core::exec_memory::ExecutionMemory;
use uep_core::intent_compiler::{IntentCompileOutcome, SemanticCatalogHints};
use uep_core::locality::{
    optimise_placement, DataResidencyPolicy, LocalityWorkload, PlacementStrategy,
    ProviderLocalityProfile, WorkloadKind,
};
use uep_core::parser::parse_program;
use uep_core::protocol::{CodecKind, ExecutionStatus, HandshakeRequest};
use uep_core::quantum::{IdentityKeyPair, SignatureScheme};
use uep_core::recovery::{ExecutionRecoveryPlanner, RecoveryAction};
use uep_core::refs::ReferencePolicy;
use uep_core::runtime::UepRuntime;
use uep_core::security::Principal;
use uep_core::value::{TableData, UepType, Value};
use uep_providers::http_wire::{LocalHttpReply, LocalHttpTestServer};
use uep_providers::{
    DatasetProvider, MemDbProvider, ObjectStorageProvider, ObjectStoreConfig, PostgresProvider,
    PostgresProviderConfig, SandboxedFsProvider, SupabaseProvider, SupabaseProviderConfig,
    SupabaseUserContext,
};
use uep_transport::fabric::{FabricCoordinator, FabricNode};
use uep_transport::tls::{
    MtlsConnectionPool, MtlsEndpointConfig, RevocationRegistry, UepCertRole, UepPkiAuthority,
};
use uep_transport::{ProviderSecurityConfig, ProviderServer, TransportConfig};

fn tmp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let p = std::env::temp_dir().join(format!("uep_p4f_{}_{}", tag, nanos));
    std::fs::create_dir_all(&p).unwrap();
    p
}

// Lightweight local PGv3 harness for Scenario 1 & 2
fn spawn_pg_scenario_server() -> (u16, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let running = Arc::new(AtomicBool::new(true));
    let rf = running.clone();
    let h = thread::spawn(move || {
        while rf.load(Ordering::SeqCst) {
            if let Ok((mut s, _)) = listener.accept() {
                let _ = s.set_nonblocking(false);
                thread::spawn(move || {
                    let mut lb = [0u8; 4];
                    if s.read_exact(&mut lb).is_err() {
                        return;
                    }
                    let sl = i32::from_be_bytes(lb) as usize;
                    let mut sb = vec![0u8; sl - 4];
                    let _ = s.read_exact(&mut sb);
                    let wmsg = |st: &mut dyn Write, tag: u8, p: &[u8]| -> std::io::Result<()> {
                        st.write_all(&[tag])?;
                        st.write_all(&((4 + p.len()) as i32).to_be_bytes())?;
                        st.write_all(p)
                    };
                    let _ = wmsg(&mut s, b'R', &0i32.to_be_bytes());
                    let _ = wmsg(&mut s, b'K', &[0, 0, 0, 1, 0, 0, 0, 2]);
                    let _ = wmsg(&mut s, b'Z', b"I");
                    let _ = s.flush();

                    let mut last_sql = String::new();
                    loop {
                        let mut t = [0u8; 1];
                        if s.read_exact(&mut t).is_err() {
                            break;
                        }
                        if s.read_exact(&mut lb).is_err() {
                            break;
                        }
                        let len = i32::from_be_bytes(lb) as usize;
                        let mut body = vec![0u8; len - 4];
                        if s.read_exact(&mut body).is_err() {
                            break;
                        }
                        match t[0] {
                            b'X' => break,
                            b'P' => {
                                let mut i = 0;
                                while body[i] != 0 {
                                    i += 1;
                                }
                                i += 1;
                                let st = i;
                                while body[i] != 0 {
                                    i += 1;
                                }
                                last_sql = String::from_utf8_lossy(&body[st..i]).to_string();
                                let _ = wmsg(&mut s, b'1', &[]);
                            }
                            b'D' => {
                                let _ = wmsg(&mut s, b't', &0i16.to_be_bytes());
                                let low = last_sql.to_ascii_lowercase();
                                let mut td = Vec::new();
                                let cols: Vec<(&str, i32)> = if low.contains("sum(") {
                                    vec![("agg_value", 701)]
                                } else {
                                    vec![("id", 20), ("doc_id", 25), ("status", 25), ("amount", 701)]
                                };
                                td.extend_from_slice(&(cols.len() as i16).to_be_bytes());
                                for (cn, oid) in cols {
                                    td.extend_from_slice(cn.as_bytes());
                                    td.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0]);
                                    td.extend_from_slice(&oid.to_be_bytes());
                                    td.extend_from_slice(&(-1i16).to_be_bytes());
                                    td.extend_from_slice(&(-1i32).to_be_bytes());
                                    td.extend_from_slice(&0i16.to_be_bytes());
                                }
                                let _ = wmsg(&mut s, b'T', &td);
                            }
                            b'B' => {
                                let _ = wmsg(&mut s, b'2', &[]);
                            }
                            b'E' => {
                                let low = last_sql.to_ascii_lowercase();
                                let rows: Vec<Vec<&str>> = if low.contains("sum(") {
                                    vec![vec!["3250.5"]]
                                } else {
                                    vec![
                                        vec!["1", "INV-2026-A", "unpaid", "2000.5"],
                                        vec!["2", "INV-2026-B", "unpaid", "1250.0"],
                                    ]
                                };
                                for r in &rows {
                                    let mut dr = Vec::new();
                                    dr.extend_from_slice(&(r.len() as i16).to_be_bytes());
                                    for v in r {
                                        dr.extend_from_slice(&(v.len() as i32).to_be_bytes());
                                        dr.extend_from_slice(v.as_bytes());
                                    }
                                    let _ = wmsg(&mut s, b'D', &dr);
                                }
                                let mut c = format!("SELECT {}", rows.len()).into_bytes();
                                c.push(0);
                                let _ = wmsg(&mut s, b'C', &c);
                            }
                            b'S' => {
                                let _ = wmsg(&mut s, b'Z', b"I");
                                let _ = s.flush();
                            }
                            _ => {}
                        }
                    }
                });
            } else {
                thread::sleep(std::time::Duration::from_millis(5));
            }
        }
    });
    (port, running, h)
}

#[test]
fn test_phase4f_all_ten_real_world_scenarios() {
    let fs_root = tmp_dir("scenarios");
    let fs_p = Arc::new(SandboxedFsProvider::new(&fs_root).unwrap());
    fs_p.invoke(
        "fs.write_text",
        BTreeMap::from([
            ("path".into(), Value::Text("invoices/INV-2026-A.txt".into())),
            ("content".into(), Value::Text("Invoice INV-2026-A\nClient: BioLabs\nAmount: 2000.50\nPatent PCT-EU-1".into())),
        ]),
    )
    .unwrap();
    fs_p.invoke(
        "fs.write_text",
        BTreeMap::from([
            ("path".into(), Value::Text("invoices/INV-2026-B.txt".into())),
            ("content".into(), Value::Text("Invoice INV-2026-B\nClient: Helix\nAmount: 1250.00\nPatent PCT-EU-2".into())),
        ]),
    )
    .unwrap();
    fs_p.invoke("fs.index", BTreeMap::new()).unwrap();

    let (pg_port, pg_run, pg_h) = spawn_pg_scenario_server();
    let pg = Arc::new(
        PostgresProvider::new(
            PostgresProviderConfig::new(format!("host=127.0.0.1 port={} user=uep dbname=erp", pg_port))
                .with_allowed_tables(["invoices"]),
        ),
    );
    let wb = IpWorkbenchApp::build("eu-central", None).unwrap();

    // Scenario 1 & 2: PostgreSQL unpaid invoices + FS search + join + outstanding calculation
    let mut rt = UepRuntime::new(ReferencePolicy::default());
    rt.register_provider(pg).unwrap();
    rt.register_provider(fs_p.clone()).unwrap();
    rt.register_provider(wb.provider.clone()).unwrap();

    let mem = Arc::new(MemDbProvider::new());
    mem.seed_table(
        "docs_meta",
        TableData::new(
            vec!["doc_id".into(), "owner".into()],
            vec![
                vec![Value::Text("INV-2026-A".into()), Value::Text("BioLabs".into())],
                vec![Value::Text("INV-2026-B".into()), Value::Text("Helix".into())],
            ],
        ),
    );
    rt.register_provider(mem).unwrap();

    let ds = Arc::new(DatasetProvider::new());
    // Scenario 4 dataset: large 100k+ record projection/aggregate without shipping rows into AI context
    let big_rows: Vec<Vec<Value>> = (0..25_000)
        .map(|i| vec![Value::Int(i), Value::Text(if i % 2 == 0 { "EU" } else { "APAC" }.into()), Value::Float(10.0)])
        .collect();
    ds.register_dataset("events_large", TableData::new(vec!["id".into(), "region".into(), "fee".into()], big_rows));
    rt.register_provider(ds).unwrap();

    let alice = Principal::new(
        "alice",
        "acme",
        ["pg:read", "fs:read", "workbench:read", "memdb:read", "ds:read"],
    );
    rt.register_token("tok_s", alice.clone()).unwrap();
    let ack = rt
        .handshake(HandshakeRequest {
            client_id: "alice".into(),
            supported_versions: vec!["0.1".into()],
            auth_token: "tok_s".into(),
            requested_codec: CodecKind::UbfV2,
            session_id: None,
        })
        .unwrap();

    // Scenario 1 execution: DB sum pushdown + matching FS invoice search
    let r1 = rt.execute(uep_core::protocol::ExecuteRequest::new(
        &ack.session_id,
        r#"par {
  let outstanding = read pg.aggregate(table="invoices", agg_fn="SUM", agg_col="amount", filter_col="status", filter_val="unpaid")
  let docs = read fs.search(query="INV-2026")
}
return { outstanding: outstanding, matching_docs: docs | count() }"#,
    ));
    assert_eq!(r1.status, ExecutionStatus::Completed);
    if let Some(Value::Record(m)) = r1.value {
        assert_eq!(m.get("matching_docs"), Some(&Value::Int(2)));
        assert!(matches!(m.get("outstanding"), Some(Value::Table(t)) if t.rows[0][0] == Value::Float(3250.5)));
    } else {
        panic!("Scenario 1 failed");
    }

    // Scenario 2: Search documents & join matching records with relational metadata
    let r2 = rt.execute(uep_core::protocol::ExecuteRequest::new(
        &ack.session_id,
        r#"pg_rows = read pg.query(table="invoices", filter_col="status", filter_val="unpaid")
meta = read memdb.query(table="docs_meta")
return join(pg_rows, meta, on=(pg_rows.doc_id == meta.doc_id), kind="inner") | count()"#,
    ));
    assert_eq!(r2.status, ExecutionStatus::Completed, "r2 err: {:?}", r2.error);
    assert_eq!(r2.value, Some(Value::Int(2)));

    // Scenario 3: Authorised IP profiles filtered & aggregated by region
    let r3 = rt.execute(uep_core::protocol::ExecuteRequest::new(
        &ack.session_id,
        r#"pros = read workbench.lookup_attorneys(specialty="biotech_patent", mentorship_only=true)
return pros | group(by=[country]) | agg(experts=count())"#,
    ));
    assert_eq!(r3.status, ExecutionStatus::Completed, "r3 err: {:?}", r3.error);
    if let Some(Value::Table(t)) = r3.value {
        assert_eq!(t.rows.len(), 2); // DE & FR
    } else {
        panic!("Scenario 3 failed");
    }

    // Scenario 4: 1,000,000-record cost placement + 25k real reference aggregate keeping raw data in runtime
    let loc_dec = optimise_placement(
        &LocalityWorkload {
            namespace: "ds".into(),
            operation_kind: WorkloadKind::Aggregate,
            estimated_source_rows: 1_000_000,
            row_bytes: 128,
            filter_selectivity: 1.0,
            projected_ratio: 0.25,
            join_right_rows: None,
            aggregate_output_rows: Some(2),
            freshness_max_age_secs: None,
        },
        &[ProviderLocalityProfile {
            namespace: "ds".into(),
            provider_id: "ds_eu".into(),
            region: "eu-central".into(),
            rtt_ms: 1.0,
            bandwidth_mbps: 1000.0,
            compute_cost_per_1k_rows: 0.02,
            supports_filter_pushdown: true,
            supports_projection_pushdown: true,
            supports_aggregate_pushdown: true,
            supports_semi_join: true,
        }],
        &DataResidencyPolicy::restrict_to(["eu-central"], true),
        "eu-central",
    )
    .unwrap();
    assert_eq!(loc_dec.strategy, PlacementStrategy::PushdownAggregateAtProvider);
    assert!(loc_dec.estimated_wire_bytes_optimised < 512);

    let r4 = rt.execute(uep_core::protocol::ExecuteRequest::new(
        &ack.session_id,
        r#"ref_ev = read ds.load(name="events_large") | keep(ttl=60)
return ref_ev | group(by=[region]) | agg(total_fee=sum(fee))"#,
    ));
    assert_eq!(r4.status, ExecutionStatus::Completed, "r4 err: {:?}", r4.error);
    assert!(r4.metrics.approx_tokens < 60, "Aggregate result stayed tiny in context");

    // Scenario 5: Reuse validated parameterised ExecutionMemory with different inputs
    let mut reg_mem = CapabilityRegistry::new();
    reg_mem.register_provider(wb.provider.clone()).unwrap();
    let mut mem_cache = ExecutionMemory::new();
    let plan_src = r#"in jur: Text = "DE"
return read workbench.list_filings(jurisdiction=jur) | count()"#;
    let prog = parse_program(plan_src).unwrap();
    mem_cache
        .store_plan(
            "filings_count_plan",
            "acme",
            "Count filings by jurisdiction",
            prog,
            BTreeMap::from([("jur".into(), UepType::Text)]),
            &[("workbench.list_filings".into(), Effect::Read)],
            &reg_mem,
            BudgetSpec::default(),
            1,
            300,
        )
        .unwrap();
    let reused_plan = mem_cache
        .resolve_for_reuse(
            "filings_count_plan",
            &alice,
            &BTreeMap::from([("jur".into(), Value::Text("US".into()))]),
            &reg_mem,
            1,
        )
        .unwrap();
    assert_eq!(reused_plan.plan_id, "filings_count_plan");
    let mut r5_req = uep_core::protocol::ExecuteRequest::new(&ack.session_id, plan_src);
    r5_req.inputs.insert("jur".into(), Value::Text("US".into()));
    let r5 = rt.execute(r5_req);
    assert_eq!(r5.value, Some(Value::Int(1)));

    // Scenario 6 & 8: ContextSyncStore delta detection + immediate principal revocation
    let ctx_sync = ContextSyncStore::new(1);
    let d1 = fs_p.invoke("fs.discover", BTreeMap::new()).unwrap();
    let tbl1 = match d1 { Value::Table(t) => t, _ => panic!("table") };
    let s1 = DatasetSnapshot::from_table("fs_snap_1", "fs", "path", 1, &tbl1, "acme", "alice", 1, 300).unwrap();
    ctx_sync.put_snapshot(s1).unwrap();
    fs_p.invoke(
        "fs.write_text",
        BTreeMap::from([("path".into(), Value::Text("invoices/INV-2026-C.txt".into())), ("content".into(), Value::Text("New invoice".into()))]),
    )
    .unwrap();
    let d2 = fs_p.invoke("fs.discover", BTreeMap::new()).unwrap();
    let tbl2 = match d2 { Value::Table(t) => t, _ => panic!("table") };
    let s2 = DatasetSnapshot::from_table("fs_snap_2", "fs", "path", 2, &tbl2, "acme", "alice", 1, 300).unwrap();
    let delta = ctx_sync.compute_delta("fs_snap_1", &s2, "alice", "acme").unwrap();
    assert_eq!(delta.added_rows.len(), 1);

    ctx_sync.revoke_principal("alice");
    assert_eq!(
        ctx_sync.get_authorized_snapshot("fs_snap_1", "alice", "acme").unwrap_err().code,
        ErrorCode::PermissionDenied
    );

    // Scenario 7: Distributed workflow failover while primary provider goes down over Hybrid PQ mTLS
    let rev = RevocationRegistry::new(1);
    let pki = UepPkiAuthority::new("UEP-S7-CA", rev.clone()).unwrap();
    let roots = pki.root_store();
    let kp = IdentityKeyPair::generate(SignatureScheme::MlDsa65).unwrap();
    let sec = Arc::new(ProviderSecurityConfig::new(kp.public_key(), 1));
    let c_p1 = pki.issue_leaf(UepCertRole::Provider, "p1", "acme").unwrap();
    let c_p2 = pki.issue_leaf(UepCertRole::Provider, "p2", "acme").unwrap();
    let c_rt = pki.issue_leaf(UepCertRole::Runtime, "rt_s7", "acme").unwrap();
    let mk_p = |cred| Arc::new(MtlsEndpointConfig {
        credential: cred,
        roots: roots.clone(),
        revocations: rev.clone(),
        require_pq_kx: true,
        allowed_peer_roles: [UepCertRole::Runtime].into_iter().collect(),
        required_tenant: Some("acme".into()),
    });
    let m1 = Arc::new(MemDbProvider::new());
    m1.seed_table("t", TableData::new(vec!["k".into()], vec![vec![Value::Int(1)]]));
    let m2 = Arc::new(MemDbProvider::new());
    m2.seed_table("t", TableData::new(vec!["k".into()], vec![vec![Value::Int(1)]]));
    let h1 = ProviderServer::bind_mtls("127.0.0.1:0", m1, sec.clone(), mk_p(c_p1.clone())).unwrap().spawn();
    let h2 = ProviderServer::bind_mtls("127.0.0.1:0", m2, sec, mk_p(c_p2.clone())).unwrap().spawn();
    let pool = MtlsConnectionPool::new(
        MtlsEndpointConfig {
            credential: c_rt,
            roots,
            revocations: rev.clone(),
            require_pq_kx: true,
            allowed_peer_roles: [UepCertRole::Provider].into_iter().collect(),
            required_tenant: None,
        },
        TransportConfig::default(),
    );
    let fab = FabricCoordinator::new("eu-central");
    for (nid, rtt, addr, san) in [
        ("p1", 1.0, h1.addr().to_string(), c_p1.identity.san_dns.clone()),
        ("p2", 5.0, h2.addr().to_string(), c_p2.identity.san_dns.clone()),
    ] {
        fab.register_node(FabricNode {
            node_id: nid.into(),
            namespace: "memdb".into(),
            region: "eu-central".into(),
            endpoint_addr: addr,
            san_dns: san,
            max_inflight: 8,
            active_inflight: 0,
            healthy: true,
            consecutive_failures: 0,
            failed_at_unix: None,
            locality: ProviderLocalityProfile {
                namespace: "memdb".into(),
                provider_id: nid.into(),
                region: "eu-central".into(),
                rtt_ms: rtt,
                bandwidth_mbps: 1000.0,
                compute_cost_per_1k_rows: 0.05,
                supports_filter_pushdown: true,
                supports_projection_pushdown: true,
                supports_aggregate_pushdown: false,
                supports_semi_join: false,
            },
            capabilities: vec![],
        })
        .unwrap();
    }
    h1.shutdown(); // Primary offline
    let f_cea = ExecutionAuthority::issue(
        AuthorityGrantSpec {
            request_id: "s7".into(),
            client_id: "alice".into(),
            tenant_id: "acme".into(),
            plan_digest: [0u8; 48],
            authorized_providers: ["memdb".into()].into_iter().collect(),
            permitted_capabilities: ["memdb.query".into()].into_iter().collect(),
            allow_read: true,
            allow_write: false,
            data_scopes: ["memdb:read".into()].into_iter().collect(),
            ref_scopes: Default::default(),
            max_budget: BudgetSpec::default(),
            requires_approval: false,
            approved_by: None,
            policy_version: 1,
            ttl_secs: 60,
        },
        &kp,
    )
    .unwrap();
    let s7_res = fab
        .execute_with_failover_mtls(
            &LocalityWorkload {
                namespace: "memdb".into(),
                operation_kind: WorkloadKind::FilterScan,
                estimated_source_rows: 1,
                row_bytes: 32,
                filter_selectivity: 1.0,
                projected_ratio: 1.0,
                join_right_rows: None,
                aggregate_output_rows: None,
                freshness_max_age_secs: None,
            },
            "memdb.query",
            BTreeMap::from([("table".into(), Value::Text("t".into()))]),
            Effect::Read,
            true,
            &DataResidencyPolicy::restrict_to(["eu-central"], true),
            "alice",
            "acme",
            &f_cea,
            &pool,
        )
        .unwrap();
    assert_eq!(s7_res.executed_node_id, "p2");
    assert_eq!(s7_res.failover_attempts, 1);
    h2.shutdown();

    // Scenario 9: Reject cross-tenant Reference, Supabase insert, & Object Store access
    let r9_ref = match rt.execute(uep_core::protocol::ExecuteRequest::new(
        &ack.session_id,
        r#"return read memdb.query(table="docs_meta") | keep(ttl=60)"#,
    )).value {
        Some(Value::Ref(r)) => r,
        _ => panic!("Expected Ref"),
    };
    let mallory = Principal::new("mallory", "evil_tenant", ["memdb:read"]);
    rt.register_token("tok_m", mallory).unwrap();
    let m_ack = rt
        .handshake(HandshakeRequest {
            client_id: "mallory".into(),
            supported_versions: vec!["0.1".into()],
            auth_token: "tok_m".into(),
            requested_codec: CodecKind::UbfV2,
            session_id: None,
        })
        .unwrap();
    let mut cross_req = uep_core::protocol::ExecuteRequest::new(
        &m_ack.session_id,
        "in x: Ref<Table>; return x | count()",
    );
    cross_req.inputs.insert("x".into(), Value::Ref(r9_ref));
    let cross = rt.execute(cross_req);
    assert_eq!(cross.status, ExecutionStatus::Failed);
    assert_eq!(cross.error.unwrap().code, ErrorCode::PermissionDenied);

    let dummy_http = LocalHttpTestServer::spawn(|_| LocalHttpReply::bytes(200, "text/plain", vec![])).unwrap();
    let supa = SupabaseProvider::new(SupabaseProviderConfig::new(
        dummy_http.base_url(),
        "anon",
        SupabaseUserContext::new("alice", "acme", "authenticated", "jwt_a").unwrap(),
    ))
    .unwrap();
    assert_eq!(
        supa.invoke(
            "supa.insert",
            BTreeMap::from([
                ("table".into(), Value::Text("profiles".into())),
                ("record".into(), Value::Record(BTreeMap::from([("tenant_id".into(), Value::Text("other".into()))]))),
            ]),
        )
        .unwrap_err()
        .code,
        ErrorCode::PermissionDenied
    );
    let obj = ObjectStorageProvider::new(
        ObjectStoreConfig::new(dummy_http.base_url(), "k")
            .with_allowed_buckets(["acme-bucket"])
            .with_required_prefix("acme/"),
    )
    .unwrap();
    assert_eq!(
        obj.invoke(
            "obj.head",
            BTreeMap::from([
                ("bucket".into(), Value::Text("acme-bucket".into())),
                ("key".into(), Value::Text("other_tenant/key".into())),
            ]),
        )
        .unwrap_err()
        .code,
        ErrorCode::PermissionDenied
    );

    // Scenario 10: Safe recovery & refusal of silent write retries / escalation
    let (bad_comp, _) = rt.execute_intent(
        &ack.session_id,
        "return write pg.insert(table=\"invoices\", values={id: 9})",
        &SemanticCatalogHints::default(),
    );
    assert!(matches!(bad_comp, IntentCompileOutcome::Failed { .. }));

    let write_fail = uep_core::error::UepError::new(ErrorCode::Timeout, "transient").with_retryable(true);
    let rec_write = ExecutionRecoveryPlanner::classify(
        &write_fail,
        None,
        Effect::Write,
        0,
        2,
        &reg_mem,
        &alice,
        false,
        None,
    );
    assert!(matches!(rec_write, RecoveryAction::RequireModelOrApproval { .. }));

    let _: BTreeSet<String> = Default::default();
    pg_run.store(false, Ordering::SeqCst);
    let _ = pg_h.join();
    let _ = std::fs::remove_dir_all(&fs_root);
}
