use std::collections::BTreeMap;
use std::sync::Arc;

use uep_core::authority::{canonical_plan_digest, AuthorityGrantSpec, ExecutionAuthority};
use uep_core::budget::BudgetSpec;
use uep_core::error::ErrorCode;
use uep_core::parser::parse_program;
use uep_core::quantum::{IdentityKeyPair, SignatureScheme};
use uep_core::refs::ReferencePolicy;
use uep_core::runtime::UepRuntime;
use uep_core::security::{Principal, TokenAuthority};
use uep_core::value::{TableData, UepType, Value};
use uep_sdk::{
    verify_provider_conformance, CapabilityBuilder, ProviderBuilder, SemanticCapKind,
};
use uep_transport::tls::{
    MtlsConnectionPool, MtlsEndpointConfig, RevocationRegistry, SecurityGuaranteeLevel,
    UepCertRole, UepPkiAuthority,
};
use uep_transport::{invoke_remote_authorized_mtls, ProviderSecurityConfig, RegistryServer, TransportConfig};

#[test]
fn rust_sdk_conformance_budget_provenance_and_mtls_hosting() {
    let cea_issuer = IdentityKeyPair::generate(SignatureScheme::MlDsa65).unwrap();
    let cea_pk = cea_issuer.public_key();

    let sdk_prov = Arc::new(
        ProviderBuilder::new("ledger", "1.2.0")
            .locality("eu-central")
            .default_budget(BudgetSpec {
                rows: 50,
                ..BudgetSpec::default()
            })
            .enforce_authority(cea_pk.clone(), 1)
            .health_check(|| (true, "ledger_ok".into()))
            .capability(
                CapabilityBuilder::read("ledger.query", "1.2.0", UepType::Table)
                    .scope("ledger:read")
                    .semantic_kind(SemanticCapKind::Retrieve)
                    .summary("Query authorized ledger accounts")
                    .tag("finance")
                    .alias("accounts.list")
                    .param_required("currency", UepType::Text)
                    .param_optional("limit", UepType::Int, Value::Int(10))
                    .handler(|ctx, args| {
                        ctx.check_cancelled()?;
                        let ccy = match args.get("currency") {
                            Some(Value::Text(s)) => s.clone(),
                            _ => "EUR".into(),
                        };
                        ctx.record_provenance("postgres://eu/ledger", "confidential", [0x11u8; 48]);
                        Ok(Value::Table(TableData::new(
                            vec!["acct".into(), "currency".into(), "balance".into()],
                            vec![vec![
                                Value::Text("A-100".into()),
                                Value::Text(ccy),
                                Value::Float(950.0),
                            ]],
                        )))
                    }),
            )
            .unwrap()
            .capability(
                CapabilityBuilder::write("ledger.post", "1.2.0", UepType::Bool)
                    .scope("ledger:write")
                    .requires_approval(true)
                    .summary("Post balanced journal entry")
                    .param_required("entry_id", UepType::Text)
                    .handler(|ctx, _args| {
                        ctx.check_cancelled()?;
                        Ok(Value::Bool(true))
                    }),
            )
            .unwrap()
            .build(),
    );

    // 1. Run official SDK conformance suite
    let report = verify_provider_conformance(&sdk_prov).unwrap();
    assert_eq!(report.namespace, "ledger");
    assert_eq!(report.capability_count, 2);
    assert_eq!(report.checks_passed, 6);

    // 2. Runtime integration + provenance recording
    let mut rt = UepRuntime::new(ReferencePolicy::default());
    rt.register_provider(sdk_prov.clone()).unwrap();
    let mut margs = BTreeMap::new();
    margs.insert("currency".into(), Value::Text("EUR".into()));
    let prog = parse_program(r#"return read ledger.query(currency="EUR")"#).unwrap();
    let cea = ExecutionAuthority::issue(
        AuthorityGrantSpec {
            request_id: "sdk_r1".into(),
            client_id: "alice".into(),
            tenant_id: "acme".into(),
            plan_digest: canonical_plan_digest(&prog),
            authorized_providers: ["ledger".into()].into_iter().collect(),
            permitted_capabilities: ["ledger.query".into()].into_iter().collect(),
            allow_read: true,
            allow_write: false,
            data_scopes: ["ledger:read".into()].into_iter().collect(),
            ref_scopes: Default::default(),
            max_budget: BudgetSpec::default(),
            requires_approval: false,
            approved_by: None,
            policy_version: 1,
            ttl_secs: 60,
        },
        &cea_issuer,
    )
    .unwrap();

    // Unscoped write attempt rejected cleanly
    let ro_principal = Principal::new("alice", "acme", ["ledger:read"]);
    let mut wargs = BTreeMap::new();
    wargs.insert("entry_id".into(), Value::Text("JE-1".into()));
    assert_eq!(
        sdk_prov
            .invoke_governed("ledger.post", wargs, Some(&ro_principal), Some(&cea), None, 1000)
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );

    // 3. Host over Phase 4A PQ mTLS and invoke remotely with signed ExecutionAuthority
    let rev = RevocationRegistry::new(1);
    let pki = UepPkiAuthority::new("UEP-SDK-CA", rev.clone()).unwrap();
    let roots = pki.root_store();
    let prov_cred = pki.issue_leaf(UepCertRole::Provider, "provider_ledger", "acme").unwrap();
    let rt_cred = pki.issue_leaf(UepCertRole::Runtime, "rt_sdk", "acme").unwrap();
    let reg_cred = pki.issue_leaf(UepCertRole::Registry, "reg_sdk", "sys").unwrap();

    let reg_srv = RegistryServer::bind_mtls(
        "127.0.0.1:0",
        Arc::new(TokenAuthority::new(b"sdk-test-hmac".to_vec())),
        Arc::new(MtlsEndpointConfig {
            credential: reg_cred,
            roots: roots.clone(),
            revocations: rev.clone(),
            require_pq_kx: true,
            allowed_peer_roles: [UepCertRole::Provider, UepCertRole::Runtime].into_iter().collect(),
            required_tenant: None,
        }),
    )
    .unwrap()
    .spawn();
    let _ = reg_srv;

    let prov_handle = sdk_prov
        .clone()
        .serve_mtls(
            "127.0.0.1:0",
            Arc::new(ProviderSecurityConfig::new(cea_pk, 1)),
            Arc::new(MtlsEndpointConfig {
                credential: prov_cred.clone(),
                roots: roots.clone(),
                revocations: rev.clone(),
                require_pq_kx: true,
                allowed_peer_roles: [UepCertRole::Runtime, UepCertRole::Admin].into_iter().collect(),
                required_tenant: None,
            }),
        )
        .unwrap();
    let rt_pool = MtlsConnectionPool::new(
        MtlsEndpointConfig {
            credential: rt_cred,
            roots,
            revocations: rev,
            require_pq_kx: true,
            allowed_peer_roles: [UepCertRole::Provider].into_iter().collect(),
            required_tenant: None,
        },
        TransportConfig::default(),
    );
    let (res_val, rep, _) = invoke_remote_authorized_mtls(
        &prov_handle.addr().to_string(),
        &prov_cred.identity.san_dns,
        "provider_ledger",
        Some("acme"),
        &rt_pool,
        "ledger.query",
        margs,
        "alice",
        "acme",
        &cea,
    )
    .unwrap();
    assert_eq!(rep.guarantee, SecurityGuaranteeLevel::StandardHybridPqMtls13);
    assert!(matches!(res_val, Value::Table(t) if t.rows.len() == 1));
    assert!(!sdk_prov.recent_provenance().is_empty());

    prov_handle.shutdown();
}
