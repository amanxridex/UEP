use std::collections::BTreeMap;
use std::sync::Arc;

use uep_core::ast::Effect;
use uep_core::capability::{CapabilitySpec, ParamSpec, Provider};
use uep_core::error::UepResult;
use uep_core::protocol::{CodecKind, ExecuteRequest, ExecutionStatus, HandshakeRequest};
use uep_core::refs::ReferencePolicy;
use uep_core::runtime::UepRuntime;
use uep_core::security::Principal;
use uep_core::value::{TableData, UepType, Value};
use uep_host::grammar::{GrammarContractSchema, IncrementalJsonGrammar};

struct TinyReadProvider;
impl Provider for TinyReadProvider {
    fn namespace(&self) -> &str {
        "memdb"
    }
    fn capabilities(&self) -> Vec<CapabilitySpec> {
        vec![CapabilitySpec {
            id: "memdb.query".into(),
            version: "1.0.0".into(),
            effect: Effect::Read,
            required_scope: "memdb:read".into(),
            params: vec![ParamSpec::required("table", UepType::Text)],
            return_type: UepType::Table,
            idempotent: true,
            summary: "Query table".into(),
        }]
    }
    fn invoke(&self, _cap_id: &str, _args: BTreeMap<String, Value>) -> UepResult<Value> {
        Ok(Value::Table(TableData {
            columns: vec!["id".into()],
            rows: vec![vec![Value::Int(1)]],
        }))
    }
}

#[test]
fn test_phase8c_incremental_json_grammar_masks_invalid_syntax_and_disallowed_ops() {
    let schema = GrammarContractSchema {
        allowed_ops: ["memdb.query", "ds.load"]
            .into_iter()
            .map(String::from)
            .collect(),
        allowed_top_keys: ["op", "table", "where", "select", "limit"]
            .into_iter()
            .map(String::from)
            .collect(),
        required_top_keys: ["op"].into_iter().map(String::from).collect(),
    };

    assert!(IncrementalJsonGrammar::is_complete_prefix(
        &schema,
        r#"{"op":"memdb.query","table":"users","limit":2}"#
    ));
    assert!(IncrementalJsonGrammar::accepts_prefix(
        &schema,
        r#"{"op":"mem"#
    ));
    assert!(!IncrementalJsonGrammar::is_complete_prefix(
        &schema,
        r#"{"op":"mem"#
    ));
    // Unauthorized op `"memdb.insert"` rejected at char `'i'` immediately during incremental decoding
    assert!(!IncrementalJsonGrammar::accepts_prefix(
        &schema,
        r#"{"op":"memdb.i"#
    ));
    // Disallowed top-level key rejected incrementally
    assert!(!IncrementalJsonGrammar::accepts_prefix(
        &schema,
        r#"{"op":"memdb.query","secret_override"#
    ));
    // Missing required `"op"` prevents early close `{...}`
    assert!(!IncrementalJsonGrammar::accepts_prefix(
        &schema,
        r#"{"table":"users"}"#
    ));
    // Malformed syntax rejected
    assert!(!IncrementalJsonGrammar::accepts_prefix(
        &schema,
        r#"memdb.query()"#
    ));
}

#[test]
fn test_phase8c_bounded_audit_idempotency_and_session_retention() {
    let mut rt = UepRuntime::new(ReferencePolicy::default());
    rt.register_provider(Arc::new(TinyReadProvider)).unwrap();
    rt.register_token(
        "tok_ro",
        Principal::new("alice", "acme", ["memdb:read"]),
    )
    .unwrap();

    let ack = rt
        .handshake(HandshakeRequest {
            client_id: "leak_probe".into(),
            supported_versions: vec!["0.1".into()],
            auth_token: "tok_ro".into(),
            requested_codec: CodecKind::Uctf,
            session_id: None,
        })
        .unwrap();

    // Execute 18,000 requests with unique idempotency keys & dynamic literals (> 16,384 AuditLogger cap & > 4,096 idempotency cap)
    for i in 0..18_000usize {
        let mut req = ExecuteRequest::new(
            &ack.session_id,
            &format!("return read memdb.query(table=\"t_{}\")", i % 600),
        );
        req.idempotency_key = Some(format!("idem_{}", i));
        let resp = rt.execute(req);
        assert_eq!(resp.status, ExecutionStatus::Completed);
    }

    let stats = rt.memory_stats();
    println!(
        "[MEM_BOUNDS] active_refs={} audit_ret={}/{} audit_evicted={} plan_cache={} idem={} sessions={}",
        stats.active_refs,
        stats.audit_retained,
        stats.audit_total_recorded,
        stats.audit_evicted,
        stats.plan_cache_entries,
        stats.idempotency_entries,
        stats.active_sessions
    );
    assert!(stats.audit_total_recorded >= 18_000);
    assert!(stats.audit_retained <= 16_384, "AuditLogger grew past bound");
    assert!(stats.audit_evicted > 0);
    assert!(stats.plan_cache_entries <= 512, "plan_cache grew past bound");
    assert!(stats.idempotency_entries <= 4_096, "idempotency_cache grew past bound");

    rt.close_session(&ack.session_id).unwrap();
    let after = rt.memory_stats();
    assert_eq!(after.active_sessions, 0);
    assert_eq!(after.idempotency_entries, 0);
    assert_eq!(after.active_refs, 0);
}
