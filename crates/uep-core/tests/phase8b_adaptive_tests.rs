use std::collections::BTreeMap;
use std::time::Instant;

use uep_core::adaptive::{
    AdaptiveInterface, AdaptiveMode, NativeContractGenerator, RepresentationSelector,
    SelectionOutcome, SelectionSignals,
};
use uep_core::ast::Effect;
use uep_core::capability::{CapabilityMeta, CapabilityRegistry, CapabilitySpec, ParamSpec};
use uep_core::cognitive::{CognitiveCompiler, CognitiveSchemaGraph, ForeignKeyEdge};
use uep_core::error::ErrorCode;
use uep_core::exec_memory::PatternIntelligenceStore;
use uep_core::intent_compiler::SemanticCatalogHints;
use uep_core::security::Principal;
use uep_core::value::UepType;

fn test_registry() -> CapabilityRegistry {
    let mut reg = CapabilityRegistry::new();
    for (id, scope, eff, params, ret, summary) in [
        (
            "memdb.query",
            "memdb:read",
            Effect::Read,
            vec![ParamSpec::required("table", UepType::Text)],
            UepType::Table,
            "Query structured table rows",
        ),
        (
            "memdb.insert",
            "memdb:write",
            Effect::Write,
            vec![
                ParamSpec::required("table", UepType::Text),
                ParamSpec::required("row", UepType::Record),
            ],
            UepType::Record,
            "Insert record into table",
        ),
        (
            "ds.load",
            "ds:read",
            Effect::Read,
            vec![ParamSpec::required("name", UepType::Text)],
            UepType::Table,
            "Load analytical dataset",
        ),
        (
            "fs.read_text",
            "fs:read",
            Effect::Read,
            vec![ParamSpec::required("path", UepType::Text)],
            UepType::Text,
            "Read sandboxed text file",
        ),
    ] {
        reg.register_spec(
            CapabilitySpec {
                id: id.into(),
                version: "1.0.0".into(),
                effect: eff,
                required_scope: scope.into(),
                params,
                return_type: ret,
                idempotent: eff == Effect::Read,
                summary: summary.into(),
            },
            CapabilityMeta::default(),
        )
        .unwrap();
    }
    reg
}

#[test]
fn test_phase8b_native_contract_generation_and_scaling_10_to_100k() {
    let ro = Principal::new("ro", "acme", ["svc42:read", "memdb:read"]);
    for scale in [10usize, 100, 1_000, 10_000, 100_000] {
        let mut reg = CapabilityRegistry::new();
        let mut items = Vec::with_capacity(scale);
        for i in 0..scale {
            let ns = format!("svc{}", i % 100);
            let is_write = i % 5 == 4;
            items.push((
                CapabilitySpec {
                    id: format!("{}.op_{}", ns, i),
                    version: "1.0.0".into(),
                    effect: if is_write { Effect::Write } else { Effect::Read },
                    required_scope: if is_write {
                        format!("{}:write", ns)
                    } else {
                        format!("{}:read", ns)
                    },
                    params: vec![ParamSpec::required("target", UepType::Text)],
                    return_type: UepType::Table,
                    idempotent: !is_write,
                    summary: if i == 42 {
                        "customer invoice billing ledger".into()
                    } else {
                        format!("service operation {}", i)
                    },
                },
                CapabilityMeta {
                    tags: if i == 42 { vec!["billing".into()] } else { vec![] },
                    ..CapabilityMeta::default()
                },
            ));
        }
        reg.register_specs_bulk(items).unwrap();
        let t0 = Instant::now();
        let (_digest, _unchanged, contracts) =
            NativeContractGenerator::generate(&reg, &ro, None, Some("billing"), 8, false);
        let us = t0.elapsed().as_micros();
        assert!(
            contracts.iter().all(|c| c.effect == Effect::Read),
            "Unauthorized write contracts leaked at scale={}",
            scale
        );
        let prompt = NativeContractGenerator::render_prompt(&contracts);
        println!(
            "[CONTRACT_SCALE n={:>6}] gen_us={} matched={} prompt_chars={}",
            scale,
            us,
            contracts.len(),
            prompt.len()
        );
    }
}

#[test]
fn test_phase8b_four_adaptive_modes_security_and_fk_partner_inference() {
    let reg = test_registry();
    let schema = CognitiveSchemaGraph::with_default_demo();
    let hints = SemanticCatalogHints::with_default_demo();
    let ro = Principal::new("alice", "acme", ["memdb:read", "ds:read", "fs:read"]);
    let rw = Principal::new("admin", "acme", ["memdb:read", "memdb:write", "ds:read"]);

    let mut patterns = PatternIntelligenceStore::new();
    patterns
        .register_pattern(
            "p_users_country",
            "acme",
            "Query users by country",
            r#"return read memdb.query(table="users") | filter(country == {{country}}) | limit({{lim}})"#,
            BTreeMap::from([
                ("country".into(), UepType::Text),
                ("lim".into(), UepType::Int),
            ]),
            vec![("memdb.query".into(), Effect::Read)],
            &reg,
            1,
        )
        .unwrap();

    // 1. Direct Mode compiles compact flat JSON -> canonical UEP script
    let d_comp = AdaptiveInterface::compile(
        r#"{"op":"memdb.query","table":"users","where":{"country":"India"},"select":["id","name"],"limit":2}"#,
        &reg,
        &ro,
        &schema,
        &hints,
        Some(&mut patterns),
        1,
    )
    .unwrap();
    assert_eq!(d_comp.mode, AdaptiveMode::Direct);
    assert!(d_comp.canonical_script.contains("memdb.query(table=\"users\")"));

    // Read-only principal MUST be blocked in Direct Mode on memdb.insert
    let err_ro = AdaptiveInterface::compile(
        r#"{"op":"memdb.insert","table":"users","row":{"id":901,"name":"Locked"}}"#,
        &reg,
        &ro,
        &schema,
        &hints,
        Some(&mut patterns),
        1,
    )
    .unwrap_err();
    assert_eq!(err_ro.code, ErrorCode::PermissionDenied);

    // Admin principal passes Direct insert validation & lowers to write statement
    let w_comp = AdaptiveInterface::compile(
        r#"{"op":"memdb.insert","table":"users","row":{"id":901,"name":"Locked"}}"#,
        &reg,
        &rw,
        &schema,
        &hints,
        Some(&mut patterns),
        1,
    )
    .unwrap();
    assert_eq!(w_comp.mode, AdaptiveMode::Direct);
    assert!(w_comp.canonical_script.contains("write memdb.insert"));

    // 2. Semantic Mode (`ref_agg`)
    let s_comp = AdaptiveInterface::compile(
        r#"{"op":"ref_agg","target":"events_10k","ttl":90,"by":["region"],"agg":["cnt"]}"#,
        &reg,
        &ro,
        &schema,
        &hints,
        Some(&mut patterns),
        1,
    )
    .unwrap();
    assert_eq!(s_comp.mode, AdaptiveMode::Semantic);
    assert!(s_comp.canonical_script.contains("keep(ttl=90)"));

    // 3. Pattern Mode (`use_pattern`)
    let p_comp = AdaptiveInterface::compile(
        r#"{"op":"pattern","id":"p_users_country","params":{"country":"Germany","lim":"1"}}"#,
        &reg,
        &ro,
        &schema,
        &hints,
        Some(&mut patterns),
        1,
    )
    .unwrap();
    assert_eq!(p_comp.mode, AdaptiveMode::Pattern);

    // 4. Graph Mode with Phase 8 target->unique FK partner inference (the exact Qwen 0.5B failure fix!)
    let g_comp = AdaptiveInterface::compile(
        r#"{"op":"join_agg","target":"customers","where":{"status":"unpaid"},"by":["region"],"agg":["cnt"]}"#,
        &reg,
        &ro,
        &schema,
        &hints,
        Some(&mut patterns),
        1,
    )
    .unwrap();
    assert_eq!(g_comp.mode, AdaptiveMode::Graph);
    assert!(g_comp.canonical_script.contains("invoices_2026"));
    assert!(g_comp.canonical_script.contains("join(l, r, on=(l.invoice_id == r.id)"));

    // Ambiguous FK (>1 candidate partners) MUST fail closed!
    let mut amb_schema = CognitiveSchemaGraph::with_default_demo();
    amb_schema.foreign_keys.push(ForeignKeyEdge {
        left_target: "customers".into(),
        left_col: "cust_id".into(),
        right_target: "users".into(),
        right_col: "id".into(),
    });
    let amb_vnext = CognitiveCompiler::parse_vnext_json(
        r#"{"op":"join_agg","target":"customers","by":["region"],"agg":["cnt"]}"#,
    )
    .unwrap();
    let amb_err = CognitiveCompiler::compile(
        &amb_vnext,
        "join_agg",
        &amb_schema,
        &ro,
        &hints,
        &reg,
    )
    .unwrap_err();
    assert_eq!(amb_err.code, ErrorCode::ValidationError);
}

#[test]
fn test_phase8b_deterministic_selector_ablation() {
    assert_eq!(
        RepresentationSelector::select(&SelectionSignals {
            relevant_cap_count: 0,
            ..Default::default()
        }),
        SelectionOutcome::ClarificationRequired {
            reason: "No authorized capabilities match request".into()
        }
    );
    assert_eq!(
        RepresentationSelector::select(&SelectionSignals {
            relevant_cap_count: 2,
            provider_count: 2,
            needs_cross_provider_join: true,
            ..Default::default()
        }),
        SelectionOutcome::Selected {
            mode: AdaptiveMode::Graph,
            reason: "Cross-provider join or multi-step dependency requires Graph mode".into(),
        }
    );
    assert_eq!(
        RepresentationSelector::select(&SelectionSignals {
            relevant_cap_count: 3,
            has_matching_pattern: true,
            prior_pattern_clean: true,
            ..Default::default()
        }),
        SelectionOutcome::Selected {
            mode: AdaptiveMode::Pattern,
            reason: "Validated recurring ExecutionPattern available with clean recent history".into(),
        }
    );
    assert_eq!(
        RepresentationSelector::select(&SelectionSignals {
            relevant_cap_count: 2,
            needs_ref_offload: true,
            ..Default::default()
        }),
        SelectionOutcome::Selected {
            mode: AdaptiveMode::Semantic,
            reason: "Reference offload, conditional, or policy-gated write requires Semantic lowering".into(),
        }
    );
    assert_eq!(
        RepresentationSelector::select(&SelectionSignals {
            relevant_cap_count: 4,
            provider_count: 1,
            ..Default::default()
        }),
        SelectionOutcome::Selected {
            mode: AdaptiveMode::Direct,
            reason: "Single-capability task fits minimal typed Direct contract".into(),
        }
    );
}
