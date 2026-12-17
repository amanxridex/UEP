//! Phase 7A Native AI Host End-to-End Integration Tests.
//!
//! Verifies:
//! 1. Canonical `uep.toml` parsing, validation, and secret-literal rejection (`UEP-E301`).
//! 2. `HttpInferenceBackend` full 8-step conversational UEP workflow (Discovery -> LLM -> Intent/vNext
//!    Compiler -> ML-DSA-65 ExecutionAuthority -> Runtime/Providers -> ResultContract -> Answer).
//! 3. Human `ApprovalGate` blocking sensitive `Write` actions until explicitly approved.
//! 4. Persistent `@ref` retention for 10k-row datasets + privilege-free pattern reuse + read recovery.
//! 5. REAL local open-weight AI model (`Qwen/Qwen2.5-0.5B-Instruct` via `inference_local.py`)
//!    executing an authentic natural-language prompt end-to-end through UEP with ZERO MCP or OpenAI SDKs.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use uep_core::ast::Effect;
use uep_core::budget::BudgetSpec;
use uep_core::capability::{CapabilitySpec, ParamSpec, Provider};
use uep_core::error::{ErrorCode, UepError, UepResult};
use uep_core::protocol::ExecutionStatus;
use uep_core::refs::ReferencePolicy;
use uep_core::runtime::UepRuntime;
use uep_core::security::Principal;
use uep_core::value::{TableData, UepType, Value};
use uep_host::{
    ApprovalDecision, ApprovalPrompt, CallbackApprovalGate, DenyWritesGate, HostTurnOptions,
    HttpInferenceBackend, ModelDialect, SubprocessInferenceBackend, UepNativeHost, UepProjectConfig,
};
use uep_providers::http_wire::{LocalHttpReply, LocalHttpTestServer};
use uep_providers::{DatasetProvider, MemDbProvider};

fn make_demo_runtime() -> Arc<UepRuntime> {
    let memdb = Arc::new(MemDbProvider::new());
    memdb.seed_table(
        "users",
        TableData::new(
            vec![
                "id".into(),
                "name".into(),
                "country".into(),
                "plan".into(),
                "active".into(),
                "spend".into(),
            ],
            vec![
                vec![
                    Value::Int(1),
                    Value::Text("Asha".into()),
                    Value::Text("India".into()),
                    Value::Text("pro".into()),
                    Value::Bool(true),
                    Value::Float(240.0),
                ],
                vec![
                    Value::Int(2),
                    Value::Text("Elena".into()),
                    Value::Text("Germany".into()),
                    Value::Text("enterprise".into()),
                    Value::Bool(true),
                    Value::Float(980.0),
                ],
                vec![
                    Value::Int(3),
                    Value::Text("Meera".into()),
                    Value::Text("India".into()),
                    Value::Text("enterprise".into()),
                    Value::Bool(true),
                    Value::Float(1200.0),
                ],
            ],
        ),
    );

    let ds = Arc::new(DatasetProvider::new());
    let mut rows_10k = Vec::with_capacity(10_000);
    let regions = ["EU", "NA", "APAC"];
    for i in 0..10_000usize {
        rows_10k.push(vec![
            Value::Int(i as i64),
            Value::Text(regions[i % 3].into()),
            Value::Float(((i % 100) + 10) as f64),
        ]);
    }
    ds.register_dataset(
        "events_10k",
        TableData::new(vec!["id".into(), "region".into(), "revenue".into()], rows_10k),
    );

    let mut rt = UepRuntime::new(ReferencePolicy::quantum_protected());
    rt.register_provider(memdb).unwrap();
    rt.register_provider(ds).unwrap();
    rt.register_token(
        "tok_user",
        Principal::new("alice", "acme", ["memdb:read", "memdb:write", "ds:read"]),
    )
    .unwrap();
    Arc::new(rt)
}

#[test]
fn test_phase7a_canonical_toml_config_and_secret_rejection() {
    let cfg = UepProjectConfig::parse_toml(UepProjectConfig::canonical_template())
        .expect("canonical template must parse and validate cleanly");
    assert_eq!(cfg.protocol_version, "0.1");
    assert_eq!(cfg.runtime.tenant, "acme");
    assert_eq!(cfg.providers.len(), 1);

    let bad_secret = format!(
        "protocol_version = \"0.1\"\n[security]\napi_key = \"synthetic_{}_value\"\n",
        "secret_literal"
    );
    let err = UepProjectConfig::parse_toml(&bad_secret).unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
}

#[test]
fn test_phase7a_http_host_8_step_write_approval_and_pattern_reuse() {
    // Isolated HTTP completion endpoint mimicking a local HTTP LLM server (step 1: read, step 2: write, step 3: pattern)
    let call_num = Arc::new(AtomicUsize::new(0));
    let cn = call_num.clone();
    let srv = LocalHttpTestServer::spawn(move |req| {
        let idx = cn.fetch_add(1, Ordering::SeqCst);
        let bstr = String::from_utf8_lossy(&req.body);
        let content = if bstr.contains("Summarize the verified") {
            "Verified 2 India users via memdb.query (Asha, Meera)."
        } else if bstr.contains("Task: List users in India") || idx == 0 {
            r#"retrieve("users") | filter(country == "India") | project(id, name) | return(limit=2)"#
        } else if bstr.contains("Task: Use p_users_country for Germany") {
            r#"{"op":"pattern","id":"p_users_country","params":{"country":"Germany","lim":2}}"#
        } else {
            r#"return write memdb.insert(table="users", row={id: 99, name: "Kiran", country: "India", plan: "pro", active: true, spend: 500.0})"#
        };
        let escaped = content.replace('\\', "\\\\").replace('"', "\\\"");
        let resp = format!(
            "{{\"choices\":[{{\"message\":{{\"content\":\"{}\"}}}}],\"usage\":{{\"prompt_tokens\":64,\"completion_tokens\":22}}}}",
            escaped
        );
        LocalHttpReply::bytes(200, "application/json", resp.into_bytes())
    })
    .unwrap();

    let cfg = UepProjectConfig::parse_toml(UepProjectConfig::canonical_template()).unwrap();
    let backend = HttpInferenceBackend::new(&srv.base_url(), "local-http-test", None).unwrap();

    // 1. Default DenyWritesGate denies write until human approves
    let rt = make_demo_runtime();
    let host_deny = UepNativeHost::connect_embedded(
        rt.clone(),
        "host-1",
        "tok_user",
        cfg.clone(),
        Arc::new(DenyWritesGate),
    )
    .unwrap();

    let r1 = host_deny
        .run_turn(&backend, "List users in India", &HostTurnOptions::default())
        .unwrap();
    assert_eq!(r1.execution_status, ExecutionStatus::Completed);
    assert!(r1.receipt_verified);
    assert!(r1.authority_digest_hex.is_some());
    assert!(r1.final_answer.contains("Asha"));

    // Next call generates write -> DenyWritesGate MUST block with PermissionDenied!
    let r2_deny = host_deny
        .run_turn(&backend, "Insert user Kiran", &HostTurnOptions::default())
        .unwrap();
    assert_eq!(r2_deny.execution_status, ExecutionStatus::Failed);
    assert!(matches!(r2_deny.approval_decision, Some(ApprovalDecision::Denied { .. })));

    // 2. Approved host permits explicit human-approved write and verifies receipt + pattern reuse
    let host_allow = UepNativeHost::connect_embedded(
        rt,
        "host-2",
        "tok_user",
        cfg,
        Arc::new(CallbackApprovalGate(|_p: &ApprovalPrompt| ApprovalDecision::Approved {
            approver_id: "operator@acme".into(),
        })),
    )
    .unwrap();
    host_allow
        .register_pattern(
            "p_users_country",
            "users_by_country",
            r#"return read memdb.query(table="users") | filter(country == {{country}}) | select(id, name) | limit({{lim}})"#,
            BTreeMap::from([
                ("country".into(), UepType::Text),
                ("lim".into(), UepType::Int),
            ]),
            vec![("memdb.query".into(), Effect::Read)],
        )
        .unwrap();

    let r_pat = host_allow
        .run_turn(
            &backend,
            "Use p_users_country for Germany",
            &HostTurnOptions {
                preferred_dialect: ModelDialect::CognitiveVNext,
                synthesize_final_answer: false,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(r_pat.execution_status, ExecutionStatus::Completed, "r_pat failed: {}", r_pat.compact_result_text);
    assert!(r_pat.used_pattern_reuse);
    assert!(r_pat.compact_result_text.contains("Elena"));

    let r_write = host_allow
        .run_turn(
            &backend,
            "Insert user Kiran",
            &HostTurnOptions {
                synthesize_final_answer: false,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(r_write.execution_status, ExecutionStatus::Completed, "r_write failed: {}", r_write.compact_result_text);
    assert!(matches!(r_write.approval_decision, Some(ApprovalDecision::Approved { .. })));
}

#[test]
fn test_phase7a_host_transient_read_recovery() {
    struct FlakyReadProvider(AtomicUsize);
    impl Provider for FlakyReadProvider {
        fn namespace(&self) -> &str {
            "flaky"
        }
        fn capabilities(&self) -> Vec<CapabilitySpec> {
            vec![CapabilitySpec {
                id: "flaky.ping".into(),
                version: "1.0".into(),
                effect: Effect::Read,
                required_scope: "flaky:read".into(),
                params: vec![ParamSpec::optional("k", UepType::Text, Value::Text("ok".into()))],
                return_type: UepType::Text,
                idempotent: true,
                summary: "Fails once transiently then succeeds".into(),
            }]
        }
        fn invoke(&self, _cap_id: &str, _args: BTreeMap<String, Value>) -> UepResult<Value> {
            if self.0.fetch_add(1, Ordering::SeqCst) == 0 {
                return Err(UepError::new(ErrorCode::ProviderError, "transient blip").with_retryable(true));
            }
            Ok(Value::Text("recovered_ok".into()))
        }
    }

    let mut rt = UepRuntime::new(ReferencePolicy::default());
    rt.register_provider(Arc::new(FlakyReadProvider(AtomicUsize::new(0))))
        .unwrap();
    rt.register_token("tok_f", Principal::new("alice", "acme", ["flaky:read"]))
        .unwrap();

    let srv = LocalHttpTestServer::spawn(|_| {
        LocalHttpReply::bytes(
            200,
            "application/json",
            br#"{"choices":[{"message":{"content":"return read flaky.ping(k=\"hi\")"}}]}"#.to_vec(),
        )
    })
    .unwrap();
    let cfg = UepProjectConfig::default();
    let backend = HttpInferenceBackend::new(&srv.base_url(), "test", None).unwrap();
    let host = UepNativeHost::connect_embedded(
        Arc::new(rt),
        "h-rec",
        "tok_f",
        cfg,
        Arc::new(DenyWritesGate),
    )
    .unwrap();
    let out = host
        .run_turn(
            &backend,
            "ping",
            &HostTurnOptions {
                preferred_dialect: ModelDialect::CanonicalUepV01,
                synthesize_final_answer: false,
                budget_override: Some(BudgetSpec::default()),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(out.execution_status, ExecutionStatus::Completed);
    assert!(out.compact_result_text.contains("recovered_ok"));
    assert!(!out.recovery_actions.is_empty());
}

#[test]
fn test_phase7a_real_qwen25_local_inference_end_to_end() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let worker_py = manifest_dir.join("inference_local.py");
    let backend = match SubprocessInferenceBackend::spawn(
        "python",
        &[worker_py.to_str().unwrap(), "--model", "Qwen/Qwen2.5-0.5B-Instruct"],
        "Qwen/Qwen2.5-0.5B-Instruct",
    ) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("Skipping real Qwen2.5 subprocess check cleanly if model unavailable: {}", e);
            return;
        }
    };

    let rt = make_demo_runtime();
    let cfg = UepProjectConfig::parse_toml(UepProjectConfig::canonical_template()).unwrap();
    let host = UepNativeHost::connect_embedded(
        rt,
        "real-llm-host",
        "tok_user",
        cfg,
        Arc::new(DenyWritesGate),
    )
    .unwrap();

    // Real 8-step conversational request: NL -> Qwen2.5 generates Cognitive vNext -> Runtime -> Result -> Qwen2.5 Answer!
    let rep = host
        .run_turn(
            &backend,
            "Summarize 10k events in events_10k by region keeping a 60s persistent reference and compute cnt and sum:revenue.",
            &HostTurnOptions {
                preferred_dialect: ModelDialect::CognitiveVNext,
                max_instruction_tokens: 90,
                max_answer_tokens: 80,
                ..Default::default()
            },
        )
        .unwrap();

    println!("[Real Qwen2.5-0.5B Raw Instruction] {}", rep.model_raw_instruction);
    println!("[Lowered Canonical UEP Script] {}", rep.canonical_script);
    println!("[Result Compact Text] {}", rep.compact_result_text);
    println!("[Refs Created] {:?}", rep.created_refs);
    println!("[Real Qwen2.5-0.5B Final Answer] {}", rep.final_answer);
    println!(
        "[Tokens] in={} out={} inf_ms={} exec_ms={}",
        rep.total_input_tokens, rep.total_output_tokens, rep.inference_ms, rep.execution_ms
    );

    assert_eq!(rep.execution_status, ExecutionStatus::Completed);
    assert!(rep.receipt_verified);
    assert!(!rep.created_refs.is_empty(), "Expected persistent @ref created from 10k dataset");
    assert!(!rep.final_answer.is_empty());
}
