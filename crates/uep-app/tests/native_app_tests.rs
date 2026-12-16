//! Standalone Native UEP Application (`uep-app`) verification suite.
//! Proves that `IpWorkbenchApp` runs directly as a native UEP provider over Hybrid PQ TLS 1.3
//! mTLS (`X25519MLKEM768`) + UEP Intent Compiler + `ExecutionAuthority` enforcement without REST,
//! OpenAPI, JSON-RPC, or MCP.

use std::collections::BTreeMap;
use std::sync::Arc;

use uep_app::IpWorkbenchApp;
use uep_core::authority::{canonical_plan_digest, AuthorityGrantSpec, ExecutionAuthority};
use uep_core::budget::BudgetSpec;
use uep_core::capability::Provider;
use uep_core::error::ErrorCode;
use uep_core::intent_compiler::{IntentCompileOutcome, SemanticCatalogHints};
use uep_core::parser::parse_program;
use uep_core::protocol::{CodecKind, ExecuteRequest, ExecutionStatus, HandshakeRequest};
use uep_core::quantum::{IdentityKeyPair, SignatureScheme};
use uep_core::refs::ReferencePolicy;
use uep_core::runtime::UepRuntime;
use uep_core::security::{Principal, TokenAuthority};
use uep_core::value::Value;
use uep_sdk::verify_provider_conformance;
use uep_transport::tls::{
    MtlsConnectionPool, MtlsEndpointConfig, RevocationRegistry, SecurityGuaranteeLevel,
    UepCertRole, UepPkiAuthority,
};
use uep_transport::{
    invoke_remote_authorized_mtls, ProviderSecurityConfig, RegistryServer, RuntimeServer,
    TransportConfig, UepMtlsClient,
};

#[test]
fn test_native_uep_application_conformance_intent_and_pq_mtls() {
    let cea_kp = IdentityKeyPair::generate(SignatureScheme::MlDsa65).unwrap();
    let app = IpWorkbenchApp::build("eu-central", Some((cea_kp.public_key(), 1))).unwrap();

    // 1. Native SDK 6-point conformance gate
    let rep = verify_provider_conformance(&app.provider).unwrap();
    assert_eq!(rep.checks_passed, 6);
    assert_eq!(rep.namespace, "workbench");

    // 2. Unsigned write MUST fail independently at provider
    let write_args = BTreeMap::from([
        ("docket".into(), Value::Text("EP-2026-099".into())),
        ("title".into(), Value::Text("Synthetic Enzyme".into())),
        ("jurisdiction".into(), Value::Text("DE".into())),
    ]);
    assert_eq!(
        app.provider.invoke("workbench.file_patent", write_args.clone()).unwrap_err().code,
        ErrorCode::Unauthenticated
    );

    // 3. Signed ExecutionAuthority write succeeds & records audit trail
    let alice = Principal::new("alice", "acme", ["workbench:read", "workbench:write"]);
    let write_prog = parse_program(
        r#"return write workbench.file_patent(docket="EP-2026-099", title="Synthetic Enzyme", jurisdiction="DE")"#,
    )
    .unwrap();
    let cea = ExecutionAuthority::issue(
        AuthorityGrantSpec {
            request_id: "wb_file_099".into(),
            client_id: "alice".into(),
            tenant_id: "acme".into(),
            plan_digest: canonical_plan_digest(&write_prog),
            authorized_providers: ["workbench".into()].into_iter().collect(),
            permitted_capabilities: ["workbench.file_patent".into()].into_iter().collect(),
            allow_read: true,
            allow_write: true,
            data_scopes: ["workbench:read".into(), "workbench:write".into()].into_iter().collect(),
            ref_scopes: Default::default(),
            max_budget: BudgetSpec::default(),
            requires_approval: true,
            approved_by: Some("compliance_lead".into()),
            policy_version: 1,
            ttl_secs: 120,
        },
        &cea_kp,
    )
    .unwrap();
    let res = app
        .provider
        .invoke_governed("workbench.file_patent", write_args, Some(&alice), Some(&cea), None, 2000)
        .unwrap();
    assert!(matches!(res, Value::Record(_)));
    assert_eq!(app.state.lock().unwrap().audit_trail.len(), 1);

    // 4. Hybrid PQ mTLS hosting (Registry + Provider + Runtime + Client)
    let rev = RevocationRegistry::new(1);
    let pki = UepPkiAuthority::new("UEP-App-Root", rev.clone()).unwrap();
    let roots = pki.root_store();
    let reg_cred = pki.issue_leaf(UepCertRole::Registry, "reg_app", "sys").unwrap();
    let app_cred = pki.issue_leaf(UepCertRole::Provider, "app_wb", "acme").unwrap();
    let rt_cred = pki.issue_leaf(UepCertRole::Runtime, "rt_app", "acme").unwrap();
    let cli_cred = pki.issue_leaf(UepCertRole::Client, "alice", "acme").unwrap();

    let mk_cfg = |cred, roles: &[UepCertRole], tenant: Option<&str>| {
        Arc::new(MtlsEndpointConfig {
            credential: cred,
            roots: roots.clone(),
            revocations: rev.clone(),
            require_pq_kx: true,
            allowed_peer_roles: roles.iter().copied().collect(),
            required_tenant: tenant.map(str::to_string),
        })
    };

    let hmac_auth = Arc::new(TokenAuthority::new(b"app-cluster-secret".to_vec()));
    let reg_srv = RegistryServer::bind_mtls(
        "127.0.0.1:0",
        hmac_auth,
        mk_cfg(reg_cred, &[UepCertRole::Provider, UepCertRole::Runtime], None),
    )
    .unwrap()
    .spawn();

    let prov_sec = Arc::new(ProviderSecurityConfig::new(cea_kp.public_key(), 1));
    let app_srv = app
        .provider
        .clone()
        .serve_mtls(
            "127.0.0.1:0",
            prov_sec,
            mk_cfg(app_cred.clone(), &[UepCertRole::Runtime], Some("acme")),
        )
        .unwrap();
    let rt_out_pool = MtlsConnectionPool::new(
        (*mk_cfg(rt_cred.clone(), &[UepCertRole::Provider], None)).clone(),
        TransportConfig::default(),
    );
    let read_prog = parse_program(r#"return read workbench.list_filings(jurisdiction="DE")"#).unwrap();
    let read_cea = ExecutionAuthority::issue(
        AuthorityGrantSpec {
            request_id: "wb_read_de".into(),
            client_id: "alice".into(),
            tenant_id: "acme".into(),
            plan_digest: canonical_plan_digest(&read_prog),
            authorized_providers: ["workbench".into()].into_iter().collect(),
            permitted_capabilities: ["workbench.list_filings".into()].into_iter().collect(),
            allow_read: true,
            allow_write: false,
            data_scopes: ["workbench:read".into()].into_iter().collect(),
            ref_scopes: Default::default(),
            max_budget: BudgetSpec::default(),
            requires_approval: false,
            approved_by: None,
            policy_version: 1,
            ttl_secs: 60,
        },
        &cea_kp,
    )
    .unwrap();
    let (remote_val, prov_rep, _) = invoke_remote_authorized_mtls(
        &app_srv.addr().to_string(),
        &app_cred.identity.san_dns,
        "app_wb",
        Some("acme"),
        &rt_out_pool,
        "workbench.list_filings",
        BTreeMap::from([("jurisdiction".into(), Value::Text("DE".into()))]),
        "alice",
        "acme",
        &read_cea,
    )
    .unwrap();
    assert_eq!(prov_rep.guarantee, SecurityGuaranteeLevel::StandardHybridPqMtls13);
    assert!(matches!(remote_val, Value::Table(ref t) if t.rows.len() == 2));

    // 5. Intent Compiler execution against the native app
    let mut rt = UepRuntime::new(ReferencePolicy::quantum_protected());
    rt.register_provider(app.provider.clone()).unwrap();
    let rt = Arc::new(rt);
    rt.register_token("tok_alice", alice).unwrap();
    let ack_local = rt
        .handshake(HandshakeRequest {
            client_id: "alice".into(),
            supported_versions: vec!["0.1".into()],
            auth_token: "tok_alice".into(),
            requested_codec: CodecKind::UbfV2,
            session_id: None,
        })
        .unwrap();

    let (outcome, exec_opt) = rt.execute_intent(
        &ack_local.session_id,
        "let totals = read workbench.renewal_totals()\nreturn totals",
        &SemanticCatalogHints::default(),
    );
    assert!(matches!(outcome, IntentCompileOutcome::Compiled(_)));
    let intent_resp = exec_opt.unwrap();
    assert_eq!(intent_resp.status, ExecutionStatus::Completed);

    // 6. Client <-> Runtime PQ mTLS execution against native app
    let rt_srv = RuntimeServer::bind_mtls(
        "127.0.0.1:0",
        rt,
        mk_cfg(rt_cred.clone(), &[UepCertRole::Client], Some("acme")),
    )
    .unwrap();
    let rt_addr = rt_srv.addr().to_string();
    let rt_handle = rt_srv.spawn();

    let cli_cfg = mk_cfg(cli_cred, &[UepCertRole::Runtime], Some("acme"));
    let (mut cli, ack, sec_rep) = UepMtlsClient::connect(
        &rt_addr,
        &rt_cred.identity.san_dns,
        &cli_cfg,
        HandshakeRequest {
            client_id: "alice".into(),
            supported_versions: vec!["0.1".into()],
            auth_token: "tok_alice".into(),
            requested_codec: CodecKind::UbfV2,
            session_id: None,
        },
    )
    .unwrap();
    assert_eq!(sec_rep.guarantee, SecurityGuaranteeLevel::StandardHybridPqMtls13);

    let r = cli
        .execute(ExecuteRequest::new(
            &ack.session_id,
            r#"return read workbench.lookup_attorneys(country="DE", specialty="biotech_patent", mentorship_only=true)"#,
        ))
        .unwrap();
    assert_eq!(r.status, ExecutionStatus::Completed);
    if let Some(Value::Table(t)) = r.value {
        assert_eq!(t.rows.len(), 1);
        assert_eq!(t.rows[0][1], Value::Text("Dr. Elena Richter".into()));
    } else {
        panic!("Expected Table from native UEP application");
    }

    let _ = cli.close();
    rt_handle.shutdown();
    app_srv.shutdown();
    reg_srv.shutdown();
}
