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

#[test]
fn test_phase4a_pq_mtls_all_five_paths_pool_rotation_and_downgrade_rejection() {
    use std::collections::BTreeSet;
    use uep_core::authority::{canonical_plan_digest, AuthorityGrantSpec, ExecutionAuthority};
    use uep_core::budget::BudgetSpec;
    use uep_core::parser::parse_program;
    use uep_core::protocol::HandshakeRequest;
    use uep_core::quantum::{IdentityKeyPair, SignatureScheme};
    use uep_transport::tls::{
        MtlsConnectionPool, MtlsEndpointConfig, RevocationRegistry, SecurityGuaranteeLevel,
        UepCertRole, UepPkiAuthority,
    };
    use uep_transport::{
        invoke_remote_authorized_mtls, ProviderSecurityConfig, UepMtlsClient,
    };

    let revocations = RevocationRegistry::new(1);
    let pki = UepPkiAuthority::new("UEP-Phase4A-CA", revocations.clone()).unwrap();
    let roots = pki.root_store();

    let reg_cred = pki.issue_leaf(UepCertRole::Registry, "reg_1", "sys").unwrap();
    let prov_memdb_cred = pki.issue_leaf(UepCertRole::Provider, "provider_memdb", "acme").unwrap();
    let prov_ds_cred = pki.issue_leaf(UepCertRole::Provider, "provider_ds", "acme").unwrap();
    let rt_cred = pki.issue_leaf(UepCertRole::Runtime, "rt_1", "acme").unwrap();
    let cli_cred = pki.issue_leaf(UepCertRole::Client, "alice", "acme").unwrap();
    let admin_cred = pki.issue_leaf(UepCertRole::Admin, "secops", "sys").unwrap();
    let wrong_ca = UepPkiAuthority::new("Rogue-CA", RevocationRegistry::new(1)).unwrap();
    let rogue_cred = wrong_ca.issue_leaf(UepCertRole::Client, "rogue", "acme").unwrap();

    let make_cfg = |cred, roles: &[UepCertRole], tenant: Option<&str>, pq: bool| {
        Arc::new(MtlsEndpointConfig {
            credential: cred,
            roots: roots.clone(),
            revocations: revocations.clone(),
            require_pq_kx: pq,
            allowed_peer_roles: roles.iter().copied().collect(),
            required_tenant: tenant.map(str::to_string),
        })
    };

    let hmac_auth = Arc::new(TokenAuthority::new(b"phase4a-hmac-key".to_vec()));
    let cea_issuer = IdentityKeyPair::generate(SignatureScheme::MlDsa65).unwrap();
    let cea_pk = cea_issuer.public_key();

    // 1. Registry Server (mTLS): requires PQ KX; allows Provider, Runtime, Admin
    let reg_mtls = make_cfg(
        reg_cred.clone(),
        &[UepCertRole::Provider, UepCertRole::Runtime, UepCertRole::Admin],
        None,
        true,
    );
    let reg_handle = RegistryServer::bind_mtls("127.0.0.1:0", hmac_auth.clone(), reg_mtls)
        .unwrap()
        .spawn();
    let reg_addr = reg_handle.addr().to_string();

    // 2. Provider Servers (memdb & ds) with ProviderSecurityConfig + mTLS
    let memdb = Arc::new(MemDbProvider::new());
    memdb.seed_table(
        "users",
        TableData::new(
            vec!["id".into(), "country".into()],
            vec![vec![Value::Int(1), Value::Text("DE".into())], vec![Value::Int(2), Value::Text("IN".into())]],
        ),
    );
    let ds = Arc::new(DatasetProvider::new());
    ds.register_dataset(
        "tiers",
        TableData::new(
            vec!["id".into(), "tier".into()],
            vec![vec![Value::Int(1), Value::Text("pro".into())]],
        ),
    );

    let p_memdb_sec = Arc::new(ProviderSecurityConfig::new(cea_pk.clone(), 1));
    let p_memdb_mtls = make_cfg(prov_memdb_cred.clone(), &[UepCertRole::Runtime, UepCertRole::Admin], None, true);
    let p_memdb_srv = ProviderServer::bind_mtls("127.0.0.1:0", memdb, p_memdb_sec, p_memdb_mtls).unwrap();
    let p_memdb_addr = p_memdb_srv.addr().to_string();
    let memdb_pool = MtlsConnectionPool::new((*make_cfg(prov_memdb_cred.clone(), &[UepCertRole::Registry], None, true)).clone(), TransportConfig::default());
    let memdb_reg_tok = hmac_auth
        .issue_token(&Principal::new("provider_memdb", "sys", ["provider:register:memdb"]), 300)
        .unwrap();

    // Negative identity binding test (Path 3): prov_memdb cert CANNOT register as "wrong_provider_id"!
    assert!(p_memdb_srv
        .register_with_registry_mtls(&reg_addr, &reg_cred.identity.san_dns, "other_prov", &memdb_reg_tok, &memdb_pool)
        .is_err());
    // Valid Path 3 registration over PQ mTLS:
    p_memdb_srv
        .register_with_registry_mtls(&reg_addr, &reg_cred.identity.san_dns, "provider_memdb", &memdb_reg_tok, &memdb_pool)
        .unwrap();
    let p_memdb_handle = p_memdb_srv.spawn();

    let p_ds_sec = Arc::new(ProviderSecurityConfig { require_authority: false, ..ProviderSecurityConfig::new(cea_pk.clone(), 1) });
    let p_ds_mtls = make_cfg(prov_ds_cred.clone(), &[UepCertRole::Runtime, UepCertRole::Admin], None, true);
    let p_ds_srv = ProviderServer::bind_mtls("127.0.0.1:0", ds, p_ds_sec, p_ds_mtls).unwrap();
    let ds_pool = MtlsConnectionPool::new((*make_cfg(prov_ds_cred, &[UepCertRole::Registry], None, true)).clone(), TransportConfig::default());
    let ds_reg_tok = hmac_auth
        .issue_token(&Principal::new("provider_ds", "sys", ["provider:register:ds"]), 300)
        .unwrap();
    p_ds_srv
        .register_with_registry_mtls(&reg_addr, &reg_cred.identity.san_dns, "provider_ds", &ds_reg_tok, &ds_pool)
        .unwrap();
    let p_ds_handle = p_ds_srv.spawn();

    // 3. Runtime Server (mTLS) synchronizes from Registry (Path 4) & validates Client <-> Runtime (Path 1)
    let rt = Arc::new(UepRuntime::new(ReferencePolicy::quantum_protected()));
    rt.register_token(
        "tok_alice_mtls",
        Principal::new("alice", "acme", ["memdb:read", "ds:read", "math:read"]),
    )
    .unwrap();
    let rt_mtls = make_cfg(rt_cred.clone(), &[UepCertRole::Client, UepCertRole::Admin], Some("acme"), true);
    let rt_srv = RuntimeServer::bind_mtls("127.0.0.1:0", rt, rt_mtls).unwrap();
    let rt_out_pool = MtlsConnectionPool::new(
        (*make_cfg(rt_cred.clone(), &[UepCertRole::Registry, UepCertRole::Provider], None, true)).clone(),
        TransportConfig::default(),
    );
    let (synced_count, reg_report) = rt_srv
        .sync_from_registry_mtls(&reg_addr, &reg_cred.identity.san_dns, Some("acme"), rt_out_pool.clone())
        .unwrap();
    assert_eq!(synced_count, 2);
    assert_eq!(reg_report.guarantee, SecurityGuaranteeLevel::StandardHybridPqMtls13);
    assert_eq!(reg_report.key_exchange_group, "X25519MLKEM768");
    let rt_addr = rt_srv.addr().to_string();
    let rt_handle = rt_srv.spawn();

    // 4. Path 1: Client <-> Runtime over PQ mTLS 1.3 (Client executes ds.load across Runtime -> Provider Path 2!)
    let cli_mtls = make_cfg(cli_cred.clone(), &[UepCertRole::Runtime], Some("acme"), true);
    let (mut cli, ack, cli_report) = UepMtlsClient::connect(
        &rt_addr,
        &rt_cred.identity.san_dns,
        &cli_mtls,
        HandshakeRequest {
            client_id: "alice".into(),
            supported_versions: vec!["0.1".into()],
            auth_token: "tok_alice_mtls".into(),
            requested_codec: CodecKind::UbfV2,
            session_id: None,
        },
    )
    .unwrap();
    assert_eq!(cli_report.guarantee, SecurityGuaranteeLevel::StandardHybridPqMtls13);
    assert_eq!(cli_report.key_exchange_group, "X25519MLKEM768");
    let resp = cli
        .execute(ExecuteRequest::new(
            &ack.session_id,
            r#"return read ds.load(name="tiers") | count()"#,
        ))
        .unwrap();
    assert_eq!(resp.status, ExecutionStatus::Completed);
    assert_eq!(resp.value, Some(Value::Int(1)));

    // 5. Path 2 + Pool Reuse + Independent CEA over PQ mTLS (`p_memdb_srv` requires signed ExecutionAuthority)
    let prog = parse_program(r#"return read memdb.query(table="users")"#).unwrap();
    let mut caps = BTreeSet::new();
    caps.insert("memdb.query".into());
    let mut ds_scopes = BTreeSet::new();
    ds_scopes.insert("memdb:read".into());
    let cea = ExecutionAuthority::issue(
        AuthorityGrantSpec {
            request_id: "req_p4a".into(),
            client_id: "alice".into(),
            tenant_id: "acme".into(),
            plan_digest: canonical_plan_digest(&prog),
            authorized_providers: ["memdb".into()].into_iter().collect(),
            permitted_capabilities: caps,
            allow_read: true,
            allow_write: false,
            data_scopes: ds_scopes,
            ref_scopes: BTreeSet::new(),
            max_budget: BudgetSpec::default(),
            requires_approval: false,
            approved_by: None,
            policy_version: 1,
            ttl_secs: 60,
        },
        &cea_issuer,
    )
    .unwrap();
    let mut q_args = BTreeMap::new();
    q_args.insert("table".into(), Value::Text("users".into()));

    let (v1, p_rep1, reused1) = invoke_remote_authorized_mtls(
        &p_memdb_addr,
        &prov_memdb_cred.identity.san_dns,
        "provider_memdb",
        Some("acme"),
        &rt_out_pool,
        "memdb.query",
        q_args.clone(),
        "alice",
        "acme",
        &cea,
    )
    .unwrap();
    assert!(!reused1);
    assert_eq!(p_rep1.guarantee, SecurityGuaranteeLevel::StandardHybridPqMtls13);
    assert!(matches!(v1, Value::Table(t) if t.rows.len() == 2));

    // Second pooled call MUST reuse existing PQ mTLS socket (`reused2 == true`)
    let (_v2, _p_rep2, reused2) = invoke_remote_authorized_mtls(
        &p_memdb_addr,
        &prov_memdb_cred.identity.san_dns,
        "provider_memdb",
        Some("acme"),
        &rt_out_pool,
        "memdb.query",
        q_args.clone(),
        "alice",
        "acme",
        &cea,
    )
    .unwrap();
    assert!(reused2, "Connection pool must reuse valid PQ mTLS stream");

    // Wrong tenant expectation on mTLS provider MUST fail
    assert!(invoke_remote_authorized_mtls(
        &p_memdb_addr,
        &prov_memdb_cred.identity.san_dns,
        "provider_memdb",
        Some("wrong_tenant"),
        &rt_out_pool,
        "memdb.query",
        q_args.clone(),
        "alice",
        "acme",
        &cea,
    )
    .is_err());

    // 6. Downgrade & Untrusted CA rejection checks:
    // Classical TLS 1.3 client connecting to PQ-mandatory Runtime MUST fail
    let cli_classical_cfg = make_cfg(cli_cred.clone(), &[UepCertRole::Runtime], Some("acme"), false);
    assert!(UepMtlsClient::connect(
        &rt_addr,
        &rt_cred.identity.san_dns,
        &cli_classical_cfg,
        HandshakeRequest {
            client_id: "alice".into(),
            supported_versions: vec!["0.1".into()],
            auth_token: "tok_alice_mtls".into(),
            requested_codec: CodecKind::UbfV2,
            session_id: None,
        },
    )
    .is_err());
    // Untrusted rogue CA certificate MUST fail
    let cli_rogue_cfg = make_cfg(rogue_cred, &[UepCertRole::Runtime], Some("acme"), true);
    assert!(UepMtlsClient::connect(
        &rt_addr,
        &rt_cred.identity.san_dns,
        &cli_rogue_cfg,
        HandshakeRequest {
            client_id: "rogue".into(),
            supported_versions: vec!["0.1".into()],
            auth_token: "tok_alice_mtls".into(),
            requested_codec: CodecKind::UbfV2,
            session_id: None,
        },
    )
    .is_err());
    // Non-admin client cert CANNOT issue ControlRevokeCert over Runtime connection
    assert_eq!(
        cli.control_revoke_cert(&cli_cred.identity.serial_hex, "unauth").unwrap_err().code,
        ErrorCode::PermissionDenied
    );
    let _ = cli.close();

    // 7. Path 5: Cross-tenant Admin ("sys") is rejected on tenant "acme" Runtime; same-tenant Admin ("acme") succeeds!
    let cross_admin_cfg = make_cfg(admin_cred, &[UepCertRole::Runtime, UepCertRole::Registry], None, true);
    if let Ok((mut bad_adm, _)) = UepMtlsClient::connect_raw_control(
        &rt_addr,
        &rt_cred.identity.san_dns,
        UepCertRole::Runtime,
        &cross_admin_cfg,
    ) {
        assert!(bad_adm.control_health().is_err());
    }

    let admin_acme_cred = pki.issue_leaf(UepCertRole::Admin, "secops_acme", "acme").unwrap();
    let admin_cfg = make_cfg(admin_acme_cred, &[UepCertRole::Runtime, UepCertRole::Registry], None, true);
    let (mut admin_ctl, adm_rep) = UepMtlsClient::connect_raw_control(
        &rt_addr,
        &rt_cred.identity.san_dns,
        UepCertRole::Runtime,
        &admin_cfg,
    )
    .unwrap();
    assert_eq!(adm_rep.guarantee, SecurityGuaranteeLevel::StandardHybridPqMtls13);
    assert_eq!(admin_ctl.control_health().unwrap(), "runtime_healthy_pq_mtls");
    let (_ep, pol) = admin_ctl.control_rotate_epoch(2).unwrap();
    assert_eq!(pol, 2);
    admin_ctl
        .control_revoke_cert(&cli_cred.identity.serial_hex, "key_rotated")
        .unwrap();
    let _ = admin_ctl.close();

    // Pooled provider connection MUST invalidate because revocation_epoch bumped (`reused3 == false`)
    let (_v3, _p_rep3, reused3) = invoke_remote_authorized_mtls(
        &p_memdb_addr,
        &prov_memdb_cred.identity.san_dns,
        "provider_memdb",
        Some("acme"),
        &rt_out_pool,
        "memdb.query",
        q_args,
        "alice",
        "acme",
        &cea,
    )
    .unwrap();
    assert!(!reused3, "Revocation epoch advance must flush pooled connections");

    // Revoked Alice cert MUST fail new mTLS handshake!
    assert!(UepMtlsClient::connect(
        &rt_addr,
        &rt_cred.identity.san_dns,
        &cli_mtls,
        HandshakeRequest {
            client_id: "alice".into(),
            supported_versions: vec!["0.1".into()],
            auth_token: "tok_alice_mtls".into(),
            requested_codec: CodecKind::UbfV2,
            session_id: None,
        },
    )
    .is_err());

    // Rotated fresh cert for Alice succeeds!
    let cli_cred_v2 = pki.rotate_leaf(&cli_cred, false).unwrap();
    let cli_mtls_v2 = make_cfg(cli_cred_v2, &[UepCertRole::Runtime], Some("acme"), true);
    let (cli_v2, _ack2, rep2) = UepMtlsClient::connect(
        &rt_addr,
        &rt_cred.identity.san_dns,
        &cli_mtls_v2,
        HandshakeRequest {
            client_id: "alice".into(),
            supported_versions: vec!["0.1".into()],
            auth_token: "tok_alice_mtls".into(),
            requested_codec: CodecKind::UbfV2,
            session_id: None,
        },
    )
    .unwrap();
    assert_eq!(rep2.guarantee, SecurityGuaranteeLevel::StandardHybridPqMtls13);
    assert_eq!(rep2.transport_auth_scheme, "Ed25519");
    assert!(!rep2.transport_auth_pq_resistant);
    let _ = cli_v2.close();

    rt_handle.shutdown();
    p_memdb_handle.shutdown();
    p_ds_handle.shutdown();
    reg_handle.shutdown();
}

#[test]
fn test_phase5a_channel_bound_pq_identity_and_alg_deprecation() {
    use std::net::TcpListener;
    use uep_core::quantum::{IdentityKeyPair, SignatureScheme};
    use uep_transport::tls::{
        MtlsEndpointConfig, MtlsFrameTransport, RevocationRegistry, SecurityGuaranteeLevel,
        UepCertRole, UepPkiAuthority,
    };

    let rev = RevocationRegistry::new(1);
    let pki = UepPkiAuthority::new("UEP-P5A", rev.clone()).unwrap();
    let srv_cred = pki.issue_leaf(UepCertRole::Runtime, "rt_p5", "tenant_p5").unwrap();
    let cli_cred = pki.issue_leaf(UepCertRole::Client, "cli_p5", "tenant_p5").unwrap();

    let mut srv_roles = std::collections::BTreeSet::new();
    srv_roles.insert(UepCertRole::Client);
    let srv_cfg = MtlsEndpointConfig {
        credential: srv_cred.clone(),
        roots: pki.root_store(),
        revocations: rev.clone(),
        require_pq_kx: true,
        allowed_peer_roles: srv_roles,
        required_tenant: Some("tenant_p5".into()),
    }
    .build_server_config()
    .unwrap();

    let mut cli_roles = std::collections::BTreeSet::new();
    cli_roles.insert(UepCertRole::Runtime);
    let cli_cfg = MtlsEndpointConfig {
        credential: cli_cred.clone(),
        roots: pki.root_store(),
        revocations: rev.clone(),
        require_pq_kx: true,
        allowed_peer_roles: cli_roles,
        required_tenant: None,
    }
    .build_client_config(Some(UepCertRole::Runtime), Some("tenant_p5".into()), None)
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let rev_srv = rev.clone();
    let srv_handle = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        MtlsFrameTransport::accept_server(tcp, &TransportConfig::default(), srv_cfg, rev_srv, true)
            .unwrap()
    });

    let mut cli_tx = MtlsFrameTransport::connect_client(
        &addr,
        &srv_cred.identity.san_dns,
        &TransportConfig::default(),
        cli_cfg,
        rev.clone(),
        true,
    )
    .unwrap();
    let mut srv_tx = srv_handle.join().unwrap();

    // Honest distinction: TLS KX is PQ-hybrid, transport auth is classical Ed25519
    assert_eq!(cli_tx.security_report().guarantee, SecurityGuaranteeLevel::StandardHybridPqMtls13);
    assert_eq!(cli_tx.security_report().transport_auth_scheme, "Ed25519");
    assert!(!cli_tx.security_report().transport_auth_pq_resistant);
    assert!(!cli_tx.security_report().app_pq_auth_verified);

    // Channel-bound ML-DSA-65 + Hybrid PQ mutual identity proof bound to RFC 8446 exporter
    let cli_pq_key = IdentityKeyPair::generate(SignatureScheme::HybridEd25519MlDsa65).unwrap();
    let srv_pq_key = IdentityKeyPair::generate(SignatureScheme::MlDsa65).unwrap();
    let cli_proof = cli_tx
        .sign_channel_bound_pq_identity(&cli_pq_key, &cli_cred.identity, 1)
        .unwrap();
    let srv_proof = srv_tx
        .sign_channel_bound_pq_identity(&srv_pq_key, &srv_cred.identity, 1)
        .unwrap();

    srv_tx
        .verify_channel_bound_pq_identity(&cli_proof, Some(&cli_pq_key.public_key()))
        .unwrap();
    cli_tx
        .verify_channel_bound_pq_identity(&srv_proof, Some(&srv_pq_key.public_key()))
        .unwrap();
    assert!(cli_tx.security_report().app_pq_auth_verified);
    assert_eq!(
        cli_tx.security_report().app_pq_auth_scheme.as_deref(),
        Some("ML-DSA-65")
    );

    // Forged / tampered key or mismatched entity MUST fail closed
    let rogue_key = IdentityKeyPair::generate(SignatureScheme::MlDsa65).unwrap();
    let rogue_err = cli_tx
        .verify_channel_bound_pq_identity(&srv_proof, Some(&rogue_key.public_key()))
        .unwrap_err();
    assert_eq!(rogue_err.code, ErrorCode::Unauthenticated);

    // Stale policy_version MUST fail closed after bump
    rev.set_min_policy_version(2);
    let stale_err = cli_tx
        .verify_channel_bound_pq_identity(&srv_proof, Some(&srv_pq_key.public_key()))
        .unwrap_err();
    assert_eq!(stale_err.code, ErrorCode::Unauthenticated);

    // Emergency algorithm deprecation blocks ongoing channel & re-proof
    rev.deprecate_algorithm("ML-DSA-65");
    let dep_err = srv_tx
        .sign_channel_bound_pq_identity(&srv_pq_key, &srv_cred.identity, 2)
        .unwrap_err();
    assert_eq!(dep_err.code, ErrorCode::DowngradeRejected);
}
