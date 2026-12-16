//! Phase 4E integration test for `uep-transport::fabric`:
//! Live Hybrid PQ mTLS Fabric routing with:
//! - Multi-node health probing (`MSG_CONTROL_HEALTH`)
//! - Data-residency enforcement (`eu-central` vs `us-east`)
//! - Locality-aware placement
//! - Automatic failover to backup healthy replica on idempotent reads
//! - Safe non-retry enforcement for non-idempotent writes

use std::collections::BTreeMap;
use std::sync::Arc;

use uep_core::ast::Effect;
use uep_core::authority::{canonical_plan_digest, AuthorityGrantSpec, ExecutionAuthority};
use uep_core::budget::BudgetSpec;
use uep_core::error::ErrorCode;
use uep_core::locality::{DataResidencyPolicy, LocalityWorkload, ProviderLocalityProfile, WorkloadKind};
use uep_core::parser::parse_program;
use uep_core::quantum::{IdentityKeyPair, SignatureScheme};
use uep_core::value::{TableData, Value};
use uep_providers::MemDbProvider;
use uep_transport::fabric::{FabricCoordinator, FabricNode};
use uep_transport::tls::{
    MtlsConnectionPool, MtlsEndpointConfig, RevocationRegistry, SecurityGuaranteeLevel,
    UepCertRole, UepPkiAuthority,
};
use uep_transport::{ProviderSecurityConfig, ProviderServer, TransportConfig};

#[test]
fn test_phase4e_fabric_pq_mtls_health_probe_residency_and_failover() {
    let rev = RevocationRegistry::new(1);
    let pki = UepPkiAuthority::new("UEP-Fabric-CA", rev.clone()).unwrap();
    let roots = pki.root_store();
    let cea_kp = IdentityKeyPair::generate(SignatureScheme::MlDsa65).unwrap();
    let sec = Arc::new(ProviderSecurityConfig::new(cea_kp.public_key(), 1));

    let rt_cred = pki.issue_leaf(UepCertRole::Runtime, "rt_fabric", "acme").unwrap();
    let eu1_cred = pki.issue_leaf(UepCertRole::Provider, "memdb_eu_1", "acme").unwrap();
    let eu2_cred = pki.issue_leaf(UepCertRole::Provider, "memdb_eu_2", "acme").unwrap();
    let us1_cred = pki.issue_leaf(UepCertRole::Provider, "memdb_us_1", "acme").unwrap();

    let mk_prov_cfg = |cred| {
        Arc::new(MtlsEndpointConfig {
            credential: cred,
            roots: roots.clone(),
            revocations: rev.clone(),
            require_pq_kx: true,
            allowed_peer_roles: [UepCertRole::Runtime, UepCertRole::Admin].into_iter().collect(),
            required_tenant: Some("acme".into()),
        })
    };

    let seed_db = |tag: &str| {
        let m = Arc::new(MemDbProvider::new());
        m.seed_table(
            "items",
            TableData::new(
                vec!["id".into(), "replica".into()],
                vec![vec![Value::Int(1), Value::Text(tag.into())]],
            ),
        );
        m
    };

    let h_eu1 = ProviderServer::bind_mtls("127.0.0.1:0", seed_db("eu1"), sec.clone(), mk_prov_cfg(eu1_cred.clone()))
        .unwrap()
        .spawn();
    let h_eu2 = ProviderServer::bind_mtls("127.0.0.1:0", seed_db("eu2"), sec.clone(), mk_prov_cfg(eu2_cred.clone()))
        .unwrap()
        .spawn();
    let h_us1 = ProviderServer::bind_mtls("127.0.0.1:0", seed_db("us1"), sec, mk_prov_cfg(us1_cred.clone()))
        .unwrap()
        .spawn();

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

    let fabric = FabricCoordinator::new("eu-central");
    for (id, region, rtt, addr, san) in [
        ("memdb_eu_1", "eu-central", 2.0, h_eu1.addr().to_string(), eu1_cred.identity.san_dns.clone()),
        ("memdb_eu_2", "eu-central", 8.0, h_eu2.addr().to_string(), eu2_cred.identity.san_dns.clone()),
        ("memdb_us_1", "us-east", 0.5, h_us1.addr().to_string(), us1_cred.identity.san_dns.clone()),
    ] {
        fabric
            .register_node(FabricNode {
                node_id: id.into(),
                namespace: "memdb".into(),
                region: region.into(),
                endpoint_addr: addr,
                san_dns: san,
                max_inflight: 16,
                active_inflight: 0,
                healthy: true,
                consecutive_failures: 0,
                failed_at_unix: None,
                locality: ProviderLocalityProfile {
                    namespace: "memdb".into(),
                    provider_id: id.into(),
                    region: region.into(),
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

    // 1. Live PQ mTLS health probe succeeds across replicas
    assert!(fabric.probe_health_mtls("memdb_eu_1", &rt_pool).unwrap());
    assert!(fabric.probe_health_mtls("memdb_eu_2", &rt_pool).unwrap());

    let prog = parse_program(r#"return read memdb.query(table="items")"#).unwrap();
    let cea = ExecutionAuthority::issue(
        AuthorityGrantSpec {
            request_id: "fab_q1".into(),
            client_id: "alice".into(),
            tenant_id: "acme".into(),
            plan_digest: canonical_plan_digest(&prog),
            authorized_providers: ["memdb".into()].into_iter().collect(),
            permitted_capabilities: ["memdb.query".into(), "memdb.insert".into()].into_iter().collect(),
            allow_read: true,
            allow_write: true,
            data_scopes: ["memdb:read".into(), "memdb:write".into()].into_iter().collect(),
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

    let workload = LocalityWorkload {
        namespace: "memdb".into(),
        operation_kind: WorkloadKind::FilterScan,
        estimated_source_rows: 5000,
        row_bytes: 128,
        filter_selectivity: 0.1,
        projected_ratio: 0.5,
        join_right_rows: None,
        aggregate_output_rows: None,
        freshness_max_age_secs: None,
    };
    let eu_policy = DataResidencyPolicy::restrict_to(["eu-central"], true);
    let q_args = BTreeMap::from([("table".into(), Value::Text("items".into()))]);

    // 2. Selects primary lowest-latency EU node (`memdb_eu_1`, ignoring US mirror due to EU residency policy!)
    let out1 = fabric
        .execute_with_failover_mtls(
            &workload,
            "memdb.query",
            q_args.clone(),
            Effect::Read,
            true,
            &eu_policy,
            "alice",
            "acme",
            &cea,
            &rt_pool,
        )
        .unwrap();
    assert_eq!(out1.executed_node_id, "memdb_eu_1");
    assert_eq!(out1.security_report.guarantee, SecurityGuaranteeLevel::StandardHybridPqMtls13);

    // 3. Simulate endpoint crash (`h_eu1` down + cached socket dropped) -> Fabric fails over idempotent read to `memdb_eu_2`!
    h_eu1.shutdown();
    rt_pool.invalidate_all();
    let out2 = fabric
        .execute_with_failover_mtls(
            &workload,
            "memdb.query",
            q_args,
            Effect::Read,
            true,
            &eu_policy,
            "alice",
            "acme",
            &cea,
            &rt_pool,
        )
        .unwrap();
    assert_eq!(out2.executed_node_id, "memdb_eu_2");
    assert_eq!(out2.failover_attempts, 1);

    // 4. Non-idempotent Write failure on dead endpoint MUST NOT blindly failover-retry
    h_eu2.shutdown();
    rt_pool.invalidate_all();
    let w_err = fabric
        .execute_with_failover_mtls(
            &workload,
            "memdb.insert",
            BTreeMap::from([("table".into(), Value::Text("items".into()))]),
            Effect::Write,
            false,
            &eu_policy,
            "alice",
            "acme",
            &cea,
            &rt_pool,
        )
        .unwrap_err();
    assert_ne!(w_err.code, ErrorCode::PermissionDenied); // fails at transport rather than retrying another replica
    let telem = fabric.telemetry();
    assert_eq!(telem.failover_recoveries, 1);
    assert!(telem.health_probes_ok >= 2);

    // 5. Phase 5E Tenant Quota Admission & Cooldown Circuit Recovery check
    fabric
        .set_tenant_quota(
            "acme",
            uep_transport::fabric::TenantQuota {
                max_concurrent: 2,
                max_requests_total: 0,
            },
        )
        .unwrap();
    let q_err = fabric
        .execute_with_failover_mtls(
            &workload,
            "memdb.query",
            BTreeMap::from([("table".into(), Value::Text("items".into()))]),
            Effect::Read,
            true,
            &eu_policy,
            "alice",
            "acme",
            &cea,
            &rt_pool,
        )
        .unwrap_err();
    assert_eq!(q_err.code, ErrorCode::BudgetExceeded);
    assert_eq!(fabric.telemetry().tenant_quota_rejections, 1);

    h_us1.shutdown();
}
