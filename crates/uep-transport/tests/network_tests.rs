use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use uep_core::ast::Effect;
use uep_core::capability::{CapabilitySpec, Provider};
use uep_core::error::{ErrorCode, UepError, UepResult};
use uep_core::protocol::{CodecKind, DiscoverRequest, ExecuteRequest, ExecutionStatus};
use uep_core::refs::ReferencePolicy;
use uep_core::runtime::UepRuntime;
use uep_core::security::{Principal, TokenAuthority};
use uep_core::value::{TableData, UepType, Value};
use uep_core::wire::{WireEnvelope, WireMessage};
use uep_providers::{DatasetProvider, MemDbProvider};
use uep_transport::{
    FrameTransport, ProviderServer, RegistryServer, RuntimeServer, TcpFrameTransport,
    TransportConfig, UepTcpClient,
};

#[test]
fn test_network_multiprovider_registry_stream_refs_and_hmac_auth() {
    let secret = b"test-secret-key-for-uep-transport";
    let auth = Arc::new(TokenAuthority::new(secret.to_vec()));

    // 1. Start standalone RegistryServer
    let reg = RegistryServer::bind("127.0.0.1:0", auth.clone()).unwrap().spawn();
    let reg_addr = reg.addr().to_string();

    // 2. Start MemDb ProviderServer & register with wrong token first -> must fail
    let memdb = Arc::new(MemDbProvider::new());
    memdb.seed_table(
        "users",
        TableData::new(
            vec!["id".into(), "region".into(), "spend".into()],
            vec![
                vec![Value::Int(1), Value::Text("EU".into()), Value::Float(100.0)],
                vec![Value::Int(2), Value::Text("APAC".into()), Value::Float(250.0)],
            ],
        ),
    );
    let p_memdb = ProviderServer::bind("127.0.0.1:0", memdb).unwrap();
    let bad_tok = auth
        .issue_token(&Principal::new("rogue", "t", ["memdb:read"]), 60)
        .unwrap();
    assert!(p_memdb
        .register_with_registry(&reg_addr, "p1", &bad_tok)
        .is_err());

    let memdb_tok = auth
        .issue_token(&Principal::new("p1", "sys", ["provider:register:memdb"]), 300)
        .unwrap();
    p_memdb
        .register_with_registry(&reg_addr, "p1", &memdb_tok)
        .unwrap();
    let p_memdb_handle = p_memdb.spawn();

    // 3. Start Dataset ProviderServer
    let ds = Arc::new(DatasetProvider::new());
    ds.register_dataset(
        "tiers",
        TableData::new(
            vec!["uid".into(), "tier".into()],
            vec![
                vec![Value::Int(1), Value::Text("gold".into())],
                vec![Value::Int(2), Value::Text("platinum".into())],
            ],
        ),
    );
    let p_ds = ProviderServer::bind("127.0.0.1:0", ds).unwrap();
    let ds_tok = auth
        .issue_token(&Principal::new("p2", "sys", ["provider:register:ds"]), 300)
        .unwrap();
    p_ds.register_with_registry(&reg_addr, "p2", &ds_tok).unwrap();
    let p_ds_handle = p_ds.spawn();

    // 4. Start RuntimeServer & sync from Registry
    let rt = Arc::new(UepRuntime::new(ReferencePolicy::default()).with_token_authority(auth.clone()));
    let rt_srv = RuntimeServer::bind("127.0.0.1:0", rt).unwrap();
    assert_eq!(rt_srv.sync_from_registry(&reg_addr).unwrap(), 2);
    let rt_addr = rt_srv.addr().to_string();
    let rt_handle = rt_srv.spawn();

    // 5. Connect TCP Client with tampered token -> rejected
    let mut bad_client = UepTcpClient::connect(&rt_addr, TransportConfig::default()).unwrap();
    let err = bad_client
        .handshake("c", "uep1.evil.t.9999999999.memdb:*.deadbeef", CodecKind::UbfV2)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Unauthenticated);
    let _ = bad_client.close();

    // 6. Connect valid Client, Discover, Execute streaming cross-provider join + Ref + Drop
    let client_tok = auth
        .issue_token(&Principal::new("alice", "t1", ["memdb:read", "ds:read"]), 300)
        .unwrap();
    let mut client = UepTcpClient::connect(&rt_addr, TransportConfig::default()).unwrap();
    let ack = client
        .handshake("rust-client", &client_tok, CodecKind::UbfV2)
        .unwrap();
    assert_eq!(client.ping(42).unwrap(), 42);

    let disc = client
        .discover(DiscoverRequest {
            session_id: ack.session_id.clone(),
            namespace: None,
            query: None,
            effect: None,
            known_digest: None,
        })
        .unwrap();
    assert!(disc.capabilities.iter().all(|c| c.effect == Effect::Read));

    let script = r#"
par {
  u = read memdb.query(table="users")
  t = read ds.load(name="tiers")
}
j = join(u, t, on=(u.id == t.uid), kind="inner")
saved = j | keep(ttl=120)
return { h: saved, total: j | agg(s=sum(spend)) }
"#;
    let (resp, chunks) = client
        .execute_with_stream(ExecuteRequest::new(&ack.session_id, script), true)
        .unwrap();
    assert_eq!(resp.status, ExecutionStatus::Completed, "{:?}", resp.error);
    assert!(!chunks.is_empty());
    assert_eq!(resp.created_refs.len(), 1);
    let ref_id = resp.created_refs[0].id.clone();

    // Drop the remote ref over TCP
    assert!(client.drop_ref(&ack.session_id, &ref_id).unwrap());

    client.close().unwrap();
    rt_handle.shutdown();
    p_ds_handle.shutdown();
    p_memdb_handle.shutdown();
    reg.shutdown();
}

#[test]
fn test_network_idempotent_retry_and_async_cancel() {
    struct FlakySlowProvider {
        attempts: AtomicUsize,
    }
    impl Provider for FlakySlowProvider {
        fn namespace(&self) -> &str {
            "flaky"
        }
        fn capabilities(&self) -> Vec<CapabilitySpec> {
            vec![
                CapabilitySpec {
                    id: "flaky.ping".into(),
                    version: "0.1".into(),
                    effect: Effect::Read,
                    required_scope: "flaky:read".into(),
                    params: vec![],
                    return_type: UepType::Int,
                    idempotent: true,
                    summary: "Fails once then succeeds".into(),
                },
                CapabilitySpec {
                    id: "flaky.slow".into(),
                    version: "0.1".into(),
                    effect: Effect::Read,
                    required_scope: "flaky:read".into(),
                    params: vec![],
                    return_type: UepType::Int,
                    idempotent: true,
                    summary: "Sleeps 60ms".into(),
                },
            ]
        }
        fn invoke(&self, cap_id: &str, _args: BTreeMap<String, Value>) -> UepResult<Value> {
            match cap_id {
                "flaky.ping" => {
                    let n = self.attempts.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        Err(UepError::new(ErrorCode::ProviderError, "transient").with_retryable(true))
                    } else {
                        Ok(Value::Int(77))
                    }
                }
                "flaky.slow" => {
                    thread::sleep(Duration::from_millis(60));
                    Ok(Value::Int(1))
                }
                _ => unreachable!(),
            }
        }
    }

    let auth = Arc::new(TokenAuthority::new(b"secret-2".to_vec()));
    let reg = RegistryServer::bind("127.0.0.1:0", auth.clone()).unwrap().spawn();
    let reg_addr = reg.addr().to_string();

    let prov = Arc::new(FlakySlowProvider {
        attempts: AtomicUsize::new(0),
    });
    let p_srv = ProviderServer::bind("127.0.0.1:0", prov).unwrap();
    let p_tok = auth
        .issue_token(&Principal::new("pf", "sys", ["provider:register:flaky"]), 300)
        .unwrap();
    p_srv.register_with_registry(&reg_addr, "pf", &p_tok).unwrap();
    let p_handle = p_srv.spawn();

    let rt = Arc::new(UepRuntime::new(ReferencePolicy::default()).with_token_authority(auth.clone()));
    let rt_srv = RuntimeServer::bind("127.0.0.1:0", rt).unwrap();
    rt_srv.sync_from_registry(&reg_addr).unwrap();
    let rt_addr = rt_srv.addr().to_string();
    let rt_handle = rt_srv.spawn();

    let tok = auth
        .issue_token(&Principal::new("u", "t", ["flaky:read"]), 300)
        .unwrap();
    let mut client = UepTcpClient::connect(&rt_addr, TransportConfig::default()).unwrap();
    let ack = client.handshake("c", &tok, CodecKind::UbfV2).unwrap();

    // Idempotent retry recovers from transient failure on attempt 1
    let r = client
        .execute(ExecuteRequest::new(&ack.session_id, "return read flaky.ping()"))
        .unwrap();
    assert_eq!(r.status, ExecutionStatus::Completed, "{:?}", r.error);
    assert_eq!(r.value, Some(Value::Int(77)));

    // Async execution + remote cancel over TCP
    let mut areq = ExecuteRequest::new(
        &ack.session_id,
        "a = read flaky.slow()\nb = read flaky.slow() after a\nreturn b",
    );
    areq.async_mode = true;
    let accepted = client.execute(areq).unwrap();
    assert_eq!(accepted.status, ExecutionStatus::Accepted);
    thread::sleep(Duration::from_millis(15));
    assert!(client.cancel(&ack.session_id, &accepted.execution_id).unwrap());

    for _ in 0..40 {
        let st = client.status(&ack.session_id, &accepted.execution_id).unwrap();
        if st.status != ExecutionStatus::Accepted {
            assert_eq!(st.status, ExecutionStatus::Cancelled);
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    // Flow-control zero-credit backpressure check
    let mut cfg_zero = TransportConfig::default();
    cfg_zero.initial_credits = 0;
    let mut zero_tx = TcpFrameTransport::connect(&rt_addr, &cfg_zero).unwrap();
    let bp_err = zero_tx
        .send_envelope(
            &WireEnvelope {
                correlation_id: 9,
                msg: WireMessage::StatusRequest {
                    session_id: ack.session_id.clone(),
                    execution_id: "x".into(),
                },
            },
            CodecKind::UbfV2,
        )
        .unwrap_err();
    assert_eq!(bp_err.code, ErrorCode::BudgetExceeded);

    let _ = client.close();
    rt_handle.shutdown();
    p_handle.shutdown();
    reg.shutdown();
}

#[test]
fn test_quantum_guard_tcp_handshake_downgrade_and_rekey() {
    use std::collections::BTreeSet;
    use uep_core::budget::BudgetSpec;
    use uep_core::quantum::{CryptoPolicy, IdentityKeyPair, SecurityProfile, SignatureScheme};
    use uep_transport::QuantumGuardServerConfig;

    let memdb = Arc::new(MemDbProvider::new());
    memdb.seed_table(
        "users",
        TableData::new(
            vec!["id".into(), "country".into()],
            vec![
                vec![Value::Int(1), Value::Text("DE".into())],
                vec![Value::Int(2), Value::Text("IN".into())],
            ],
        ),
    );
    let mut rt = UepRuntime::new(ReferencePolicy::quantum_protected());
    rt.register_provider(memdb).unwrap();
    let rt = Arc::new(rt);

    let srv_id = IdentityKeyPair::generate(SignatureScheme::HybridEd25519MlDsa65).unwrap();
    let cli_id = IdentityKeyPair::generate(SignatureScheme::HybridEd25519MlDsa65).unwrap();
    let mut trusted_srv = BTreeSet::new();
    trusted_srv.insert(srv_id.public_key().fingerprint());

    let qcfg = Arc::new(QuantumGuardServerConfig::new(
        "runtime-q1",
        srv_id,
        CryptoPolicy::pq_default(),
    ));
    qcfg.register_trusted_client(
        cli_id.public_key().fingerprint(),
        Principal {
            id: "alice".into(),
            tenant: "t1".into(),
            scopes: ["memdb:read"].iter().map(|s| s.to_string()).collect(),
            budget_ceiling: BudgetSpec::default(),
        },
    );

    let srv = RuntimeServer::bind_with_quantum_guard("127.0.0.1:0", rt, qcfg).unwrap();
    let addr = srv.addr().to_string();
    let srv_handle = srv.spawn();

    // 1. Cleartext Handshake must fail closed with DowngradeRejected
    let mut cleartext = UepTcpClient::connect(&addr, TransportConfig::default()).unwrap();
    let err = cleartext
        .handshake("c1", "dummy-token", CodecKind::UbfV2)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::DowngradeRejected);
    let _ = cleartext.close();

    // 2. Mutual Hybrid PQ+Classical Handshake over TCP
    let (mut qclient, ack, negotiated) = UepTcpClient::connect_quantum(
        &addr,
        "alice",
        "t1",
        &cli_id,
        CryptoPolicy::pq_default(),
        Some(&trusted_srv),
        TransportConfig::default(),
    )
    .unwrap();
    assert_eq!(negotiated, SecurityProfile::PqHybrid);
    assert_eq!(qclient.quantum_epoch(), Some(0));

    // 3. Execute UEP query over AES-256-GCM encrypted wire stream
    let resp = qclient
        .execute(ExecuteRequest::new(
            &ack.session_id,
            r#"return read memdb.query(table="users") | filter(country == "IN")"#,
        ))
        .unwrap();
    assert_eq!(resp.status, ExecutionStatus::Completed);
    assert_eq!(resp.value.unwrap().row_count(), 1);

    // 4. Mid-session key rotation + PCS fresh ML-KEM exchange
    assert_eq!(qclient.rekey_quantum().unwrap(), 1);
    assert_eq!(qclient.quantum_epoch(), Some(1));
    assert_eq!(qclient.rekey_quantum_pcs().unwrap(), 2);
    assert_eq!(qclient.quantum_epoch(), Some(2));

    let resp2 = qclient
        .execute(ExecuteRequest::new(
            &ack.session_id,
            r#"return read memdb.query(table="users") | count()"#,
        ))
        .unwrap();
    assert_eq!(resp2.value, Some(Value::Int(2)));

    let _ = qclient.close();
    srv_handle.shutdown();
}

#[test]
fn test_provider_independent_cea_and_production_tls_gate() {
    use std::collections::BTreeSet;
    use uep_core::authority::{canonical_plan_digest, AuthorityGrantSpec, ExecutionAuthority};
    use uep_core::budget::BudgetSpec;
    use uep_core::parser::parse_program;
    use uep_core::quantum::{CryptoPolicy, IdentityKeyPair, SignatureScheme};
    use uep_transport::{
        invoke_remote_authorized, ProviderSecurityConfig, QuantumGuardServerConfig,
    };

    // 1. ProviderServer independently enforces signed ExecutionAuthority
    let memdb = Arc::new(MemDbProvider::new());
    memdb.seed_table(
        "users",
        TableData::new(
            vec!["id".into(), "country".into()],
            vec![vec![Value::Int(1), Value::Text("DE".into())]],
        ),
    );
    let issuer = IdentityKeyPair::generate(SignatureScheme::MlDsa65).unwrap();
    let issuer_pk = issuer.public_key();
    let sec_cfg = Arc::new(ProviderSecurityConfig::new(issuer_pk.clone(), 1));
    let p_srv = ProviderServer::bind_secured("127.0.0.1:0", memdb, sec_cfg).unwrap();
    let p_addr = p_srv.addr().to_string();
    let p_handle = p_srv.spawn();

    // Runtime attempting unsigned ProviderInvoke (proxy/runtime compromise simulation) fails!
    let mut tx = TcpFrameTransport::connect(&p_addr, &TransportConfig::default()).unwrap();
    let mut q_args = BTreeMap::new();
    q_args.insert("table".into(), Value::Text("users".into()));
    tx.send_envelope(
        &WireEnvelope {
            correlation_id: 1,
            msg: WireMessage::ProviderInvoke {
                cap_id: "memdb.query".into(),
                args: q_args.clone(),
                deadline_ms: 1000,
                principal_id: "compromised_rt".into(),
            },
        },
        CodecKind::UbfV2,
    )
    .unwrap();
    match tx.recv_envelope().unwrap().unwrap().msg {
        WireMessage::ProviderInvokeResult {
            ok: false,
            error: Some(e),
            ..
        } => assert_eq!(e.code, ErrorCode::Unauthenticated),
        other => panic!("Expected Unauthenticated, got {:?}", other),
    }

    // Valid read-only ExecutionAuthority allows memdb.query directly on ProviderServer
    let prog = parse_program(r#"return read memdb.query(table="users")"#).unwrap();
    let ro_auth = ExecutionAuthority::issue(
        AuthorityGrantSpec {
            request_id: "req_prov_1".into(),
            client_id: "alice".into(),
            tenant_id: "t1".into(),
            plan_digest: canonical_plan_digest(&prog),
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
        &issuer,
    )
    .unwrap();
    let res = invoke_remote_authorized(
        &p_addr,
        &TransportConfig::default(),
        "memdb.query",
        q_args,
        "alice",
        "t1",
        &ro_auth,
    )
    .unwrap();
    assert_eq!(res.row_count(), 1);

    // Same read-only authority attempting memdb.insert (Write) is blocked directly by ProviderServer!
    let mut ins_args = BTreeMap::new();
    ins_args.insert("table".into(), Value::Text("users".into()));
    ins_args.insert(
        "row".into(),
        Value::Record(BTreeMap::from([(
            "id".into(),
            Value::Int(99),
        )])),
    );
    let err_w = invoke_remote_authorized(
        &p_addr,
        &TransportConfig::default(),
        "memdb.insert",
        ins_args,
        "alice",
        "t1",
        &ro_auth,
    )
    .unwrap_err();
    assert_eq!(err_w.code, ErrorCode::PermissionDenied);
    p_handle.shutdown();

    // 2. RequireStandardPqTls disables unreviewed custom QuantumHandshake
    let srv_id = IdentityKeyPair::generate(SignatureScheme::MlDsa65).unwrap();
    let cli_id = IdentityKeyPair::generate(SignatureScheme::MlDsa65).unwrap();
    let rt = Arc::new(UepRuntime::new(ReferencePolicy::quantum_protected()));
    let prod_cfg = Arc::new(QuantumGuardServerConfig::new(
        "prod-tls-gate",
        srv_id,
        CryptoPolicy::production_standard_tls_required(),
    ));
    let rt_srv = RuntimeServer::bind_with_quantum_guard("127.0.0.1:0", rt, prod_cfg).unwrap();
    let rt_addr = rt_srv.addr().to_string();
    let rt_handle = rt_srv.spawn();
    let custom_err = UepTcpClient::connect_quantum(
        &rt_addr,
        "alice",
        "t1",
        &cli_id,
        CryptoPolicy::pq_default(),
        None,
        TransportConfig::default(),
    )
    .err()
    .expect("RequireStandardPqTls must reject unreviewed custom handshake");
    assert_eq!(custom_err.code, ErrorCode::DowngradeRejected);
    rt_handle.shutdown();
}
