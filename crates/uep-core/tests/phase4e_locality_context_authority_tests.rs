//! Phase 4E verification tests for:
//! 1. Data Locality Optimiser (`uep_core::locality`)
//! 2. Context Synchronisation & Revocation Eviction (`uep_core::context_sync`)
//! 3. Distributed Authority Composition & TransformationCertificates (`uep_core::distributed_authority`)

use std::collections::BTreeSet;

use uep_core::authority::{canonical_plan_digest, AuthorityGrantSpec, ExecutionAuthority};
use uep_core::budget::BudgetSpec;
use uep_core::context_sync::{ContextSyncStore, DatasetSnapshot};
use uep_core::distributed_authority::{
    compose_and_verify_distributed_plan, DistributedPlanEdge, ProviderHopConstraint, SecurityLabel,
};
use uep_core::error::ErrorCode;
use uep_core::locality::{
    optimise_placement, DataResidencyPolicy, LocalityWorkload, PlacementStrategy,
    ProviderLocalityProfile, WorkloadKind,
};
use uep_core::parser::parse_program;
use uep_core::quantum::{IdentityKeyPair, SignatureScheme};
use uep_core::value::{TableData, Value};

#[test]
fn test_phase4e_data_locality_million_row_pushdown_and_residency_enforcement() {
    let candidates = vec![
        ProviderLocalityProfile {
            namespace: "pg".into(),
            provider_id: "pg_eu_primary".into(),
            region: "eu-central".into(),
            rtt_ms: 4.0,
            bandwidth_mbps: 1000.0,
            compute_cost_per_1k_rows: 0.05,
            supports_filter_pushdown: true,
            supports_projection_pushdown: true,
            supports_aggregate_pushdown: true,
            supports_semi_join: true,
        },
        ProviderLocalityProfile {
            namespace: "pg".into(),
            provider_id: "pg_us_mirror".into(),
            region: "us-east".into(),
            rtt_ms: 1.5, // lower RTT, but disallowed when EU residency policy holds!
            bandwidth_mbps: 2000.0,
            compute_cost_per_1k_rows: 0.03,
            supports_filter_pushdown: true,
            supports_projection_pushdown: true,
            supports_aggregate_pushdown: true,
            supports_semi_join: true,
        },
    ];

    // 1. 1,000,000-row aggregation pushes aggregate into database with EU residency enforced
    let workload = LocalityWorkload {
        namespace: "pg".into(),
        operation_kind: WorkloadKind::Aggregate,
        estimated_source_rows: 1_000_000,
        row_bytes: 128,
        filter_selectivity: 0.25,
        projected_ratio: 0.2,
        join_right_rows: None,
        aggregate_output_rows: Some(12),
        freshness_max_age_secs: Some(60),
    };
    let eu_only = DataResidencyPolicy::restrict_to(["eu-central"], true);
    let dec = optimise_placement(&workload, &candidates, &eu_only, "eu-central").unwrap();

    assert_eq!(dec.selected_provider_id, "pg_eu_primary");
    assert_eq!(dec.selected_region, "eu-central");
    assert_eq!(dec.strategy, PlacementStrategy::PushdownAggregateAtProvider);
    assert_eq!(dec.estimated_wire_bytes_raw, 128_000_000);
    assert_eq!(dec.estimated_wire_bytes_optimised, 768);
    assert!(dec.wire_savings_ratio > 0.9999);
    assert!(dec.planning_overhead_us < 50_000, "Planning must remain sub-50ms");

    // 2. Policy demanding non-existent region must fail closed (never trade residency for speed)
    let jp_only = DataResidencyPolicy::restrict_to(["ap-northeast"], true);
    assert_eq!(
        optimise_placement(&workload, &candidates, &jp_only, "eu-central")
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
}

#[test]
fn test_phase4e_context_sync_delta_schema_evolution_and_immediate_revocation() {
    let store = ContextSyncStore::new(1);

    let t1 = TableData::new(
        vec!["id".into(), "status".into(), "amount".into()],
        vec![
            vec![Value::Text("INV-1".into()), Value::Text("unpaid".into()), Value::Float(100.0)],
            vec![Value::Text("INV-2".into()), Value::Text("paid".into()), Value::Float(250.0)],
            vec![Value::Text("INV-3".into()), Value::Text("unpaid".into()), Value::Float(75.0)],
        ],
    );
    let s1 = DatasetSnapshot::from_table("snap_v1", "pg", "id", 1, &t1, "acme", "alice", 1, 300).unwrap();
    store.put_snapshot(s1.clone()).unwrap();

    // Mutate only INV-1, delete INV-3, add INV-4, plus evolve schema with "currency" column
    let t2 = TableData::new(
        vec!["id".into(), "status".into(), "amount".into(), "currency".into()],
        vec![
            vec![Value::Text("INV-1".into()), Value::Text("paid".into()), Value::Float(100.0), Value::Text("EUR".into())],
            vec![Value::Text("INV-2".into()), Value::Text("paid".into()), Value::Float(250.0), Value::Text("EUR".into())],
            vec![Value::Text("INV-4".into()), Value::Text("unpaid".into()), Value::Float(400.0), Value::Text("EUR".into())],
        ],
    );
    let s2 = DatasetSnapshot::from_table("snap_v2", "pg", "id", 2, &t2, "acme", "alice", 1, 300).unwrap();
    let delta = store.compute_delta("snap_v1", &s2, "alice", "acme").unwrap();

    assert!(!delta.unchanged);
    assert_eq!(delta.schema_evolution.added_columns, vec!["currency".to_string()]);
    assert!(delta.schema_evolution.backward_compatible);
    assert_eq!(delta.added_rows.len(), 1);
    // Schema evolution added `currency` column, updating both retained rows (INV-1 + INV-2)
    assert_eq!(delta.updated_rows.len(), 2);
    assert_eq!(delta.removed_keys, vec!["INV-3".to_string()]);

    // Cross-tenant isolation check
    assert_eq!(
        store.get_authorized_snapshot("snap_v1", "eve", "other_tenant").unwrap_err().code,
        ErrorCode::PermissionDenied
    );

    // Revoking Alice immediately purges cached snapshots & blocks delta/read!
    let evicted = store.revoke_principal("alice");
    assert_eq!(evicted, 1);
    assert_eq!(
        store.get_authorized_snapshot("snap_v1", "alice", "acme").unwrap_err().code,
        ErrorCode::PermissionDenied
    );
}

#[test]
fn test_phase4e_distributed_authority_composition_iflow_and_certificate() {
    let kp = IdentityKeyPair::generate(SignatureScheme::MlDsa65).unwrap();
    let orig = parse_program(r#"let a = read pg.query(table="invoices"); let b = read fs.search(query="inv"); return a"#).unwrap();
    let opt = parse_program(r#"par { let a = read pg.query(table="invoices"); let b = read fs.search(query="inv") }; return a"#).unwrap();

    let grant = ExecutionAuthority::issue(
        AuthorityGrantSpec {
            request_id: "dist_1".into(),
            client_id: "alice".into(),
            tenant_id: "acme".into(),
            plan_digest: canonical_plan_digest(&orig),
            authorized_providers: ["pg".into(), "fs".into()].into_iter().collect(),
            permitted_capabilities: ["pg.query".into(), "fs.search".into()].into_iter().collect(),
            allow_read: true,
            allow_write: false,
            data_scopes: ["pg:read".into(), "fs:read".into()].into_iter().collect(),
            ref_scopes: Default::default(),
            max_budget: BudgetSpec {
                rows: 1000,
                ..BudgetSpec::default()
            },
            requires_approval: false,
            approved_by: None,
            policy_version: 1,
            ttl_secs: 60,
        },
        &kp,
    )
    .unwrap();

    let residency = DataResidencyPolicy::restrict_to(["eu-central"], true);
    let hops = vec![
        ProviderHopConstraint {
            provider_ns: "pg".into(),
            region: "eu-central".into(),
            allowed_caps: ["pg.query".into()].into_iter().collect(),
            allowed_scopes: ["pg:read".into()].into_iter().collect(),
            allow_read: true,
            allow_write: false,
            max_budget: BudgetSpec { rows: 500, ..BudgetSpec::default() },
            output_label: SecurityLabel::Confidential,
        },
        ProviderHopConstraint {
            provider_ns: "fs".into(),
            region: "eu-central".into(),
            allowed_caps: ["fs.search".into()].into_iter().collect(),
            allowed_scopes: ["fs:read".into()].into_iter().collect(),
            allow_read: true,
            allow_write: false,
            max_budget: BudgetSpec { rows: 200, ..BudgetSpec::default() },
            output_label: SecurityLabel::Confidential,
        },
    ];
    let valid_edges = vec![DistributedPlanEdge {
        from_provider: "pg".into(),
        to_provider: "fs".into(),
        source_label: SecurityLabel::Confidential,
        sink_label: SecurityLabel::Confidential,
        explicit_declassify: false,
    }];

    let (attenuated, cert) = compose_and_verify_distributed_plan(
        &grant,
        &orig,
        &opt,
        &hops,
        &valid_edges,
        &residency,
        Some(&kp),
    )
    .unwrap();
    assert_eq!(attenuated.len(), 2);
    assert_eq!(attenuated[0].effective_budget.rows, 500);
    assert_eq!(cert.obligations_discharged.len(), 3);
    assert!(cert.signature.is_some());

    // Downgrade flow Confidential -> Public without explicit declassification MUST be rejected!
    let leaky_edge = vec![DistributedPlanEdge {
        from_provider: "pg".into(),
        to_provider: "fs".into(),
        source_label: SecurityLabel::Confidential,
        sink_label: SecurityLabel::Public,
        explicit_declassify: false,
    }];
    assert_eq!(
        compose_and_verify_distributed_plan(&grant, &orig, &opt, &hops, &leaky_edge, &residency, None)
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );

    // Capability escalation in distributed plan MUST be rejected!
    let escalated_opt = parse_program(r#"return write pg.insert(table="invoices", values={id: 1})"#).unwrap();
    let _: BTreeSet<String> = Default::default();
    assert_eq!(
        compose_and_verify_distributed_plan(&grant, &orig, &escalated_opt, &hops, &valid_edges, &residency, None)
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
}
