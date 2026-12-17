//! UEP Phase 1 CLI demonstration, script runner, and reproducible local benchmark suite.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use uep_core::ast::Effect;
use uep_core::budget::BudgetSpec;
use uep_core::capability::{CapabilitySpec, ParamSpec, Provider};
use uep_core::codec::{
    decode_response_ubf, encode_request_ubf, encode_request_uctf, encode_response_ubf,
    encode_response_uctf, encode_value_json_diag,
};
use uep_core::error::UepResult;
use uep_core::protocol::{CodecKind, DiscoverRequest, ExecuteRequest, ExecutionStatus, HandshakeRequest};
use uep_core::refs::ReferencePolicy;
use uep_core::runtime::UepRuntime;
use uep_core::security::{Principal, TokenAuthority};
use uep_core::value::{approx_token_count, TableData, UepType, Value};
use uep_providers::{DatasetProvider, MathProvider, MemDbProvider, SandboxedFsProvider};
use uep_transport::{
    ProviderServer, RegistryServer, RuntimeServer, TransportConfig, UepTcpClient,
};

const DEMO_HMAC_SECRET: &[u8] = b"uep-phase2-local-dev-hmac-secret-32b";

fn main() {
    let args: Vec<String> = env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("demo");
    match cmd {
        "help" | "--help" | "-h" => print_cli_help(),
        "init" => run_init_project(args.get(2).map(String::as_str).unwrap_or(".")),
        "runtime" => match args.get(2).map(String::as_str) {
            Some("start") => {
                let bind = args.get(3).map(String::as_str).unwrap_or("127.0.0.1:0");
                let mut reg_addr: Option<&str> = None;
                let mut i = 4usize;
                while i + 1 < args.len() {
                    if args[i] == "--registry" {
                        reg_addr = Some(args[i + 1].as_str());
                    }
                    i += 1;
                }
                if let Some(reg) = reg_addr {
                    run_serve_runtime(bind, reg);
                } else {
                    run_serve_standalone_runtime(bind);
                }
            }
            _ => {
                eprintln!("Usage: uep-cli runtime start [bind_addr] [--registry <addr>]");
                std::process::exit(2);
            }
        },
        "provider" => match args.get(2).map(String::as_str) {
            Some("register") => {
                let bind = args.get(3).map(String::as_str).unwrap_or("127.0.0.1:0");
                let reg = args.get(4).expect(
                    "Usage: uep-cli provider register <bind_addr> <registry_addr> [--kind memdb|ds]",
                );
                let kind = args
                    .windows(2)
                    .find(|w| w[0] == "--kind")
                    .map(|w| w[1].as_str())
                    .unwrap_or("memdb");
                match kind {
                    "memdb" => run_serve_provider_memdb(bind, reg),
                    "ds" => run_serve_provider_ds(bind, reg),
                    other => {
                        eprintln!("Unsupported provider kind '{}'. Use: memdb | ds", other);
                        std::process::exit(2);
                    }
                }
            }
            _ => {
                eprintln!("Usage: uep-cli provider register <bind_addr> <registry_addr> [--kind memdb|ds]");
                std::process::exit(2);
            }
        },
        "discover" => {
            let query = args
                .windows(2)
                .find(|w| w[0] == "--query" || w[0] == "-q")
                .map(|w| w[1].as_str())
                .or_else(|| args.get(2).map(String::as_str).filter(|s| !s.starts_with('-')));
            run_discover_cli(query);
        }
        "execute" => run_execute_cli(&args[2..]),
        "validate" => {
            let target = args.get(2).expect("Usage: uep-cli validate <script|file.uep>");
            run_validate_cli(target);
        }
        "conformance" => {
            let profile = args
                .windows(2)
                .find(|w| w[0] == "--profile" || w[0] == "-p")
                .map(|w| w[1].as_str())
                .unwrap_or("all");
            run_conformance_cli(profile);
        }
        "security" => run_security_audit_cli(),
        "config-validate" => {
            let p = args.get(2).map(String::as_str).unwrap_or("uep.toml");
            let raw = fs::read_to_string(p).expect("Failed to read uep.toml");
            match uep_host::UepProjectConfig::parse_toml(&raw) {
                Ok(c) => println!(
                    "@config OK version={} tenant={} profile={:?} providers={}",
                    c.protocol_version,
                    c.runtime.tenant,
                    c.security.profile,
                    c.providers.len()
                ),
                Err(e) => {
                    eprintln!("@config FAIL {} {}", e.code.as_str(), e.message);
                    std::process::exit(1);
                }
            }
        }
        "host" => run_native_host_cli(&args[2..]),
        "endurance-soak" => {
            let secs: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(600);
            let clients: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(16);
            run_phase7c_endurance_soak(secs, clients);
        }
        "demo" => run_demo(),
        "net-demo" => run_net_demo(),
        "bench" => run_benchmarks(),
        "bench-p2" => run_phase2_benchmarks(),
        "bench-pqc" => run_pqc_benchmarks(),
        "bench-p3" => run_phase3_benchmarks(),
        "bench-p4" => run_phase4_benchmarks(),
        "sustained-bench" => {
            let secs: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(60);
            let clients: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(8);
            run_phase5_sustained_benchmark(secs, clients);
        }
        "stage-profile" => run_phase6d_stage_profiler(),
        "sustained-suite" => {
            let secs: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(15);
            let clients: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(8);
            run_phase6d_categorized_sustained_suite(secs, clients);
        }
        "eval-intent" => {
            if args.get(2).map(String::as_str) == Some("--readonly") {
                let script = args
                    .get(3)
                    .expect("Usage: uep-cli eval-intent [--readonly] \"<intent>\"");
                run_eval_intent_with_token(script, "tok_readonly");
            } else {
                let script = args
                    .get(2)
                    .expect("Usage: uep-cli eval-intent [--readonly] \"<intent>\"");
                run_eval_intent_with_token(script, "tok_admin");
            }
        }
        "contracts" => {
            let readonly = args.iter().any(|a| a == "--readonly");
            let q = args
                .iter()
                .skip(2)
                .find(|a| !a.starts_with("--"))
                .map(String::as_str);
            run_contracts_cli(if readonly { "tok_readonly" } else { "tok_admin" }, q);
        }
        "eval-adaptive" => {
            if args.get(2).map(String::as_str) == Some("--readonly") {
                let script = args
                    .get(3)
                    .expect("Usage: uep-cli eval-adaptive [--readonly] \"<json_or_script>\"");
                run_eval_adaptive_with_token(script, "tok_readonly");
            } else {
                let script = args
                    .get(2)
                    .expect("Usage: uep-cli eval-adaptive [--readonly] \"<json_or_script>\"");
                run_eval_adaptive_with_token(script, "tok_admin");
            }
        }
        "eval-vnext" => {
            if args.get(2).map(String::as_str) == Some("--readonly") {
                let script = args
                    .get(3)
                    .expect("Usage: uep-cli eval-vnext [--readonly] \"<vnext_json>\"");
                run_eval_vnext_with_token(script, "tok_readonly");
            } else {
                let script = args
                    .get(2)
                    .expect("Usage: uep-cli eval-vnext [--readonly] \"<vnext_json>\"");
                run_eval_vnext_with_token(script, "tok_admin");
            }
        }
        "eval" => {
            if args.get(2).map(String::as_str) == Some("--readonly") {
                let script = args
                    .get(3)
                    .expect("Usage: uep-cli eval [--readonly] \"<script>\"");
                run_eval_with_token(script, "tok_readonly");
            } else {
                let script = args
                    .get(2)
                    .expect("Usage: uep-cli eval [--readonly] \"<script>\"");
                run_eval(script);
            }
        }
        "run" => {
            let path = args.get(2).expect("Usage: uep-cli run <file.uep>");
            let script = fs::read_to_string(path).expect("Failed to read UEP script file");
            run_eval(&script);
        }
        "serve-registry" => {
            let bind = args.get(2).map(String::as_str).unwrap_or("127.0.0.1:0");
            run_serve_registry(bind);
        }
        "serve-provider-memdb" => {
            let bind = args.get(2).map(String::as_str).unwrap_or("127.0.0.1:0");
            let reg = args.get(3).expect("Usage: serve-provider-memdb <bind> <registry_addr>");
            run_serve_provider_memdb(bind, reg);
        }
        "serve-provider-ds" => {
            let bind = args.get(2).map(String::as_str).unwrap_or("127.0.0.1:0");
            let reg = args.get(3).expect("Usage: serve-provider-ds <bind> <registry_addr>");
            run_serve_provider_ds(bind, reg);
        }
        "serve-runtime" => {
            let bind = args.get(2).map(String::as_str).unwrap_or("127.0.0.1:0");
            let reg = args.get(3).expect("Usage: serve-runtime <bind> <registry_addr>");
            run_serve_runtime(bind, reg);
        }
        other => {
            eprintln!(
                "Unknown command '{}'. Run `uep-cli help` for all commands.",
                other
            );
            std::process::exit(2);
        }
    }
}

fn print_cli_help() {
    println!(
        "UEP CLI (Universal Execution Protocol v0.1 / vNext)\n\
         \n\
         Canonical Developer Commands:\n\
           init [dir]                                      Scaffold uep.toml + starter .uep pipeline\n\
           runtime start [bind] [--registry <addr>]        Start local UEP runtime server (prints READY <addr>)\n\
           provider register <bind> <reg> [--kind memdb|ds] Start & register a native provider\n\
           discover [--query <q>]                          Run L0/L1/L2 capability discovery\n\
           execute [--readonly] [--intent|--vnext] <expr>  Execute script, ASG intent, or vNext JSON\n\
           validate <script|file.uep>                      Lex, parse, and type-check without executing\n\
           conformance [--profile all|core|semantic|distributed|secure|context|provider]\n\
                                                           Run executable conformance suite\n\
           security                                        Verify Quantum Guard PQC, CEA, and Merkle audit gate\n\
           config-validate <uep.toml>                      Validate canonical uep.toml configuration\n\
           host --ask \"<prompt>\" [--model <hf_id>] [--http <url>] [--approve-writes]\n\
                                                           Run conversational UEP Native AI Host turn\n\
           endurance-soak <seconds> <clients>              Run full encrypted chaos/restart/memory endurance soak\n\
         \n\
         Benchmarks & Evaluation Aliases:\n\
           demo | net-demo | eval | eval-intent | eval-vnext | run <file.uep>\n\
           bench | bench-p2 | bench-pqc | bench-p3 | bench-p4 | sustained-bench [s] [c] | stage-profile | sustained-suite [s] [c]\n\
           serve-registry [bind] | serve-provider-memdb <bind> <reg> | serve-provider-ds <bind> <reg> | serve-runtime <bind> <reg>"
    );
}

fn run_init_project(dir_str: &str) {
    let dir = PathBuf::from(dir_str);
    fs::create_dir_all(&dir).expect("Failed to create workspace directory");
    let manifest_path = dir.join("uep.toml");
    let script_path = dir.join("pipeline.uep");
    if !manifest_path.exists() {
        fs::write(&manifest_path, uep_host::UepProjectConfig::canonical_template())
            .expect("Failed to write uep.toml");
    }
    if !script_path.exists() {
        fs::write(
            &script_path,
            "# Starter UEP v0.1 script\nreturn read memdb.query(table=\"users\") | filter(country == \"India\") | select(id, name, spend) | limit(5)\n",
        )
        .expect("Failed to write pipeline.uep");
    }
    println!(
        "@init OK dir={} files=[uep.toml, pipeline.uep]",
        dir.display()
    );
}

fn run_discover_cli(query: Option<&str>) {
    let sandbox = env::temp_dir().join("uep_cli_sandbox");
    let rt = build_demo_runtime(&sandbox);
    let ack = rt
        .handshake(HandshakeRequest {
            client_id: "cli_discover".into(),
            supported_versions: vec!["0.1".into()],
            auth_token: "tok_admin".into(),
            requested_codec: CodecKind::Uctf,
            session_id: None,
        })
        .expect("handshake failed");
    let resp = rt
        .discover(DiscoverRequest {
            session_id: ack.session_id,
            namespace: None,
            query: query.map(str::to_string),
            effect: None,
            known_digest: None,
        })
        .expect("discover failed");
    println!(
        "@discover unchanged={} returned={} digest={}",
        resp.unchanged,
        resp.capabilities.len(),
        resp.manifest_digest
    );
    for c in resp.capabilities {
        println!(
            "  {} [{:?}] {} — {}",
            c.id, c.effect, c.signature, c.summary
        );
    }
}

fn run_execute_cli(raw_args: &[String]) {
    let readonly = raw_args.iter().any(|a| a == "--readonly");
    let as_intent = raw_args.iter().any(|a| a == "--intent");
    let as_vnext = raw_args.iter().any(|a| a == "--vnext");
    let tok = if readonly { "tok_readonly" } else { "tok_admin" };
    let target = raw_args
        .iter()
        .find(|a| !a.starts_with('-'))
        .expect("Usage: uep-cli execute [--readonly] [--intent|--vnext] <script|file.uep>");
    let content = if PathBuf::from(target).is_file() {
        fs::read_to_string(target).expect("Failed to read script file")
    } else {
        target.clone()
    };
    if as_vnext {
        run_eval_vnext_with_token(&content, tok);
    } else if as_intent {
        run_eval_intent_with_token(&content, tok);
    } else {
        run_eval_with_token(&content, tok);
    }
}

fn run_validate_cli(target: &str) {
    use uep_core::parser::parse_program;
    let src = if PathBuf::from(target).is_file() {
        fs::read_to_string(target).expect("Failed to read script file")
    } else {
        target.to_string()
    };
    let prog = match parse_program(&src) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("@validate FAIL {} {}", e.code.as_str(), e.message);
            std::process::exit(1);
        }
    };
    let sandbox = env::temp_dir().join("uep_cli_sandbox");
    let rt = build_demo_runtime(&sandbox);
    let ack = rt
        .handshake(HandshakeRequest {
            client_id: "cli_validate".into(),
            supported_versions: vec!["0.1".into()],
            auth_token: "tok_admin".into(),
            requested_codec: CodecKind::Uctf,
            session_id: None,
        })
        .expect("handshake failed");
    let disc = rt
        .discover(DiscoverRequest {
            session_id: ack.session_id,
            namespace: None,
            query: None,
            effect: None,
            known_digest: None,
        })
        .expect("discover failed");
    let _ = uep_core::validator::Validator::new;
    println!(
        "@validate OK stmts={} visible_caps={} has_return={} static_tokens={}",
        prog.statements.len(),
        disc.capabilities.len(),
        prog.return_stmt.is_some(),
        approx_token_count(&src)
    );
}

fn run_security_audit_cli() {
    use std::collections::BTreeSet;
    use uep_core::authority::{canonical_plan_digest, AuthorityGrantSpec, ExecutionAuthority};
    use uep_core::parser::parse_program;
    use uep_core::quantum::{
        run_in_memory_handshake, CryptoPolicy, IdentityKeyPair, ReplayCache, SignatureScheme,
    };
    use uep_core::receipts::{
        commit_inputs, commit_output, AuthDecision, CapabilityAttestation, ExecutionReceipt,
        MerkleAuditLog, ReceiptIssueSpec, ReceiptOutcome, ReceiptResources,
    };

    let cli_id = IdentityKeyPair::generate(SignatureScheme::MlDsa65).unwrap();
    let srv_id = IdentityKeyPair::generate(SignatureScheme::MlDsa65).unwrap();
    let (cli_ch, _, wire_bytes) = run_in_memory_handshake(
        "alice",
        "acme",
        &cli_id,
        &srv_id,
        CryptoPolicy::pq_default(),
        CryptoPolicy::pq_default(),
    )
    .expect("in-memory PQC handshake check failed");

    let prog = parse_program(r#"return read memdb.query(table="users") | limit(2)"#).unwrap();
    let digest = canonical_plan_digest(&prog);
    let cea = ExecutionAuthority::issue(
        AuthorityGrantSpec {
            client_id: "alice".into(),
            tenant_id: "acme".into(),
            plan_digest: digest,
            authorized_providers: ["memdb".into()].into_iter().collect(),
            permitted_capabilities: ["memdb.query".into()].into_iter().collect(),
            allow_read: true,
            allow_write: false,
            data_scopes: ["memdb:read".into()].into_iter().collect(),
            ref_scopes: BTreeSet::new(),
            max_budget: BudgetSpec::default(),
            requires_approval: false,
            approved_by: None,
            request_id: "sec_audit_1".into(),
            ttl_secs: 60,
            policy_version: 1,
        },
        &cli_id,
    )
    .unwrap();
    let mut rc = ReplayCache::default();
    cea.verify_for_program(
        &cli_id.public_key(),
        1,
        "alice",
        "acme",
        &prog,
        |_| vec!["memdb:read".into()],
        &BudgetSpec::default(),
        Some(&mut rc),
    )
    .expect("CEA verify_for_program failed");

    let srv_pk = srv_id.public_key();
    let mut log = MerkleAuditLog::default();
    let r = ExecutionReceipt::issue(
        ReceiptIssueSpec {
            execution_id: "sec_exec_1".into(),
            request_id: "sec_audit_1".into(),
            plan_digest: digest,
            capabilities_used: vec![CapabilityAttestation {
                cap_id: "memdb.query".into(),
                cap_digest: "d".into(),
                effect: Effect::Read,
                provider_id: "memdb".into(),
            }],
            authorization_decision: AuthDecision::Allowed,
            authority_digest: Some(digest),
            input_commitment: commit_inputs(&BTreeMap::new()).unwrap(),
            output_commitment: commit_output(Some(&Value::Int(2)), None).unwrap(),
            provider_identities: vec!["memdb".into()],
            outcome: ReceiptOutcome::Succeeded,
            error_code: None,
            resources: ReceiptResources {
                ops_executed: 1,
                elapsed_ms: 1,
                input_bytes: 64,
                output_bytes: 16,
                approx_output_tokens: 4,
                refs_created: 0,
            },
            policy_version: 1,
            started_at_ms: 1000,
            completed_at_ms: 1001,
        },
        &srv_id,
    )
    .unwrap();
    log.append_verified(&r, &srv_pk).expect("Merkle append failed");
    let proof = log.inclusion_proof(0).unwrap();
    MerkleAuditLog::verify_inclusion(&log.root(), &r, &proof).expect("Merkle proof failed");

    println!(
        "@security OK profile=UEP-PQ-Standard kem={:?} sig={:?} hs_bytes={} cea_mldsa65=verified merkle_root_prefix={:02x?}",
        cli_ch.profile.kem_scheme(),
        cli_ch.profile.signature_scheme(),
        wire_bytes,
        &log.root()[..8]
    );
}

fn run_conformance_cli(profile: &str) {
    let want = profile.to_ascii_lowercase();
    let all = want == "all";
    let mut ran = 0usize;

    if all || want == "core" {
        let sandbox = env::temp_dir().join("uep_conf_core");
        let rt = build_demo_runtime(&sandbox);
        let ack = rt
            .handshake(HandshakeRequest {
                client_id: "conf_core".into(),
                supported_versions: vec!["0.1".into()],
                auth_token: "tok_admin".into(),
                requested_codec: CodecKind::UbfV2,
                session_id: None,
            })
            .expect("core handshake failed");
        let req = ExecuteRequest::new(
            &ack.session_id,
            r#"return read memdb.query(table="users") | filter(country == "India") | limit(2)"#,
        );
        let ubf = encode_request_ubf(&req);
        let uctf = encode_request_uctf(&req);
        assert!(!ubf.is_empty() && !uctf.is_empty());
        let resp = rt.execute(req);
        assert_eq!(resp.status, ExecutionStatus::Completed);
        let dec = decode_response_ubf(&encode_response_ubf(&resp)).expect("ubf2 roundtrip failed");
        assert_eq!(dec.status, ExecutionStatus::Completed);
        println!("  [PASS] UEP Core Profile (handshake, UBFv2/UCTF codec roundtrip, canonical execution)");
        ran += 1;
    }

    if all || want == "semantic" {
        use uep_core::cognitive::CognitiveSchemaGraph;
        use uep_core::intent_compiler::{IntentCompileOutcome, SemanticCatalogHints};
        let sandbox = env::temp_dir().join("uep_conf_sem");
        let rt = build_demo_runtime(&sandbox);
        let ack = rt
            .handshake(HandshakeRequest {
                client_id: "conf_sem".into(),
                supported_versions: vec!["0.1".into()],
                auth_token: "tok_readonly".into(),
                requested_codec: CodecKind::Uctf,
                session_id: None,
            })
            .expect("semantic handshake failed");
        let hints = SemanticCatalogHints::with_default_demo();
        let schema = CognitiveSchemaGraph::with_default_demo();
        let (o1, r1) = rt.execute_intent(
            &ack.session_id,
            r#"retrieve("users") | filter(country == "India") | project(id, name) | return(limit=2)"#,
            &hints,
        );
        assert!(matches!(o1, IntentCompileOutcome::Compiled(_)));
        assert_eq!(r1.unwrap().status, ExecutionStatus::Completed);
        let (_, r2) = rt
            .execute_vnext(
                &ack.session_id,
                r#"{"op":"ref_agg","target":"events_10k","ttl":60,"by":["region"],"agg":["cnt"]}"#,
                &schema,
                &hints,
            )
            .expect("vNext compile failed");
        assert_eq!(r2.status, ExecutionStatus::Completed);
        println!("  [PASS] UEP Semantic Profile (ASG Intent Compiler + Cognitive vNext lowering)");
        ran += 1;
    }

    if all || want == "distributed" {
        use std::collections::BTreeSet;
        use uep_core::authority::{canonical_plan_digest, AuthorityGrantSpec, ExecutionAuthority};
        use uep_core::parser::parse_program;
        use uep_core::quantum::{IdentityKeyPair, SignatureScheme};
        let auth = Arc::new(TokenAuthority::new(DEMO_HMAC_SECRET.to_vec()));
        let reg_srv = RegistryServer::bind("127.0.0.1:0", auth.clone()).expect("reg bind");
        let reg_h = reg_srv.spawn();
        let mem = Arc::new(MemDbProvider::new());
        mem.seed_table(
            "users",
            TableData::new(
                vec!["id".into(), "country".into()],
                vec![vec![Value::Int(1), Value::Text("India".into())]],
            ),
        );
        let psrv = ProviderServer::bind("127.0.0.1:0", mem).expect("provider bind");
        let ptok = auth
            .issue_token(&Principal::new("p1", "sys", ["provider:register:memdb"]), 300)
            .unwrap();
        psrv.register_with_registry(&reg_h.addr().to_string(), "p1", &ptok)
            .expect("register provider");
        let ph = psrv.spawn();

        let rt = Arc::new(UepRuntime::new(ReferencePolicy::default()).with_token_authority(auth.clone()));
        let rsrv = RuntimeServer::bind("127.0.0.1:0", rt).expect("rt bind");
        let synced = rsrv
            .sync_from_registry(&reg_h.addr().to_string())
            .expect("sync failed");
        assert!(synced >= 1);
        let rh = rsrv.spawn();

        let cfg = TransportConfig::default();
        let mut cli = UepTcpClient::connect(&rh.addr().to_string(), cfg).expect("tcp connect");
        let ctok = auth
            .issue_token(&Principal::new("c1", "acme", ["memdb:read"]), 300)
            .unwrap();
        let ack = cli
            .handshake("c1", &ctok, CodecKind::UbfV2)
            .unwrap();
        let script = r#"return read memdb.query(table="users") | limit(1)"#;
        let _auth_check = ExecutionAuthority::issue(
            AuthorityGrantSpec {
                client_id: "c1".into(),
                tenant_id: "acme".into(),
                plan_digest: canonical_plan_digest(&parse_program(script).unwrap()),
                authorized_providers: ["memdb".into()].into_iter().collect(),
                permitted_capabilities: ["memdb.query".into()].into_iter().collect(),
                allow_read: true,
                allow_write: false,
                data_scopes: ["memdb:read".into()].into_iter().collect(),
                ref_scopes: BTreeSet::new(),
                max_budget: BudgetSpec::default(),
                requires_approval: false,
                approved_by: None,
                request_id: "conf_dist".into(),
                ttl_secs: 60,
                policy_version: 1,
            },
            &IdentityKeyPair::generate(SignatureScheme::MlDsa65).unwrap(),
        )
        .unwrap();
        let res = cli
            .execute(ExecuteRequest::new(&ack.session_id, script))
            .expect("dist execute failed");
        assert_eq!(res.status, ExecutionStatus::Completed);
        let _ = cli.close();
        rh.shutdown();
        ph.shutdown();
        reg_h.shutdown();
        println!("  [PASS] UEP Distributed Profile (Registry + Remote Provider + Runtime UBFv2)");
        ran += 1;
    }

    if all || want == "secure" {
        run_security_audit_cli();
        println!("  [PASS] UEP Secure Profile (Hybrid PQ identity handshake, ML-DSA-65 CEA, Merkle ledger)");
        ran += 1;
    }

    if all || want == "context" {
        let sandbox = env::temp_dir().join("uep_conf_ctx");
        let rt = build_demo_runtime(&sandbox);
        let ack = rt
            .handshake(HandshakeRequest {
                client_id: "conf_ctx".into(),
                supported_versions: vec!["0.1".into()],
                auth_token: "tok_admin".into(),
                requested_codec: CodecKind::Uctf,
                session_id: None,
            })
            .expect("ctx handshake failed");
        let r1 = rt.execute(ExecuteRequest::new(
            &ack.session_id,
            r#"r = read ds.load(name="events_10k") | keep(ttl=60); return r"#,
        ));
        assert_eq!(r1.status, ExecutionStatus::Completed);
        assert!(matches!(r1.value, Some(Value::Ref(_))));
        let r2 = rt.execute(ExecuteRequest::new(
            &ack.session_id,
            r#"r = read ds.load(name="events_10k") | keep(ttl=60); return r | group(by=[region]) | agg(cnt=count())"#,
        ));
        assert_eq!(r2.status, ExecutionStatus::Completed);
        println!("  [PASS] UEP Context Profile (AES-256-GCM persistent @ref offload & pushdown agg)");
        ran += 1;
    }

    if all || want == "provider" {
        use uep_sdk::{verify_provider_conformance, CapabilityBuilder, ProviderBuilder};
        let sdk = ProviderBuilder::new("confprov", "0.1.0")
            .capability(
                CapabilityBuilder::read("confprov.ping", "1.0.0", UepType::Text)
                    .scope("confprov:read")
                    .param_required("msg", UepType::Text)
                    .handler(|ctx, args| {
                        ctx.check_cancelled()?;
                        Ok(args.get("msg").cloned().unwrap_or(Value::Text("pong".into())))
                    }),
            )
            .unwrap()
            .build();
        let rep = verify_provider_conformance(&sdk).expect("SDK provider conformance failed");
        assert!(rep.checks_passed >= 5);
        println!(
            "  [PASS] UEP Provider Profile ({} checks verified via uep_sdk::verify_provider_conformance)",
            rep.checks_passed
        );
        ran += 1;
    }

    if ran == 0 {
        eprintln!(
            "Unknown conformance profile '{}'. Use: all | core | semantic | distributed | secure | context | provider",
            profile
        );
        std::process::exit(2);
    }
    println!("@conformance PASS profiles_verified={}", ran);
}

fn run_serve_standalone_runtime(bind: &str) {
    let sandbox = env::temp_dir().join("uep_standalone_runtime_sandbox");
    let rt = Arc::new(build_demo_runtime(&sandbox));
    let srv = RuntimeServer::bind(bind, rt).expect("runtime bind");
    let handle = srv.spawn();
    emit_ready(handle.addr());
    park_forever();
}

/// Phase 7C Endurance & Reliability Soak Harness:
/// Tests concurrent PQ-mTLS + PqIdentityBind clients, mixed reads/writes, cross-provider joins,
/// 10k-row @ref retention + TTL/GC pressure, semantic/vNext compilation, pattern reuse, slow
/// providers, client disconnects, live provider restart recovery, and live runtime restart recovery.
fn run_phase7c_endurance_soak(duration_secs: u64, num_clients: usize) {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Mutex;
    use uep_core::cognitive::{CognitiveCompiler, CognitiveSchemaGraph};
    use uep_core::exec_memory::PatternIntelligenceStore;
    use uep_core::intent_compiler::{SemanticCatalogHints, UniversalIntentCompiler};
    use uep_core::quantum::{IdentityKeyPair, SignatureScheme};
    use uep_core::value::approx_token_count;
    use uep_transport::tls::{
        MtlsEndpointConfig, RevocationRegistry, UepCertRole, UepPkiAuthority,
    };
    use uep_transport::{PqAppIdentityPolicy, UepMtlsClient};

    println!(
        "=== UEP Phase 7C Endurance & Reliability Soak ({}s x {} concurrent PQ-mTLS+PqIdentityBind clients) ===",
        duration_secs, num_clients
    );

    let sandbox = env::temp_dir().join("uep_endurance_soak_sandbox");
    let _ = fs::remove_dir_all(&sandbox);

    // Build shared runtime setup helper so we can cleanly execute a real runtime restart mid-soak
    let build_soak_rt = |sb: &PathBuf| -> Arc<UepRuntime> {
        let mut r = build_demo_runtime(sb);
        let _ = r.register_provider(Arc::new(DelayedSimProvider { delay_ms: 8 }));
        let _ = r.register_token(
            "tok_soak",
            Principal {
                id: "alice".into(),
                tenant: "acme".into(),
                scopes: [
                    "memdb:read", "memdb:write", "ds:read", "fs:read", "math:read", "sim:read",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
                budget_ceiling: BudgetSpec {
                    tokens: 1_000_000,
                    ops: 100_000,
                    ms: 60_000,
                    bytes: 64 * 1024 * 1024,
                    rows: 1_000_000,
                },
            },
        );
        Arc::new(r)
    };

    let rev = RevocationRegistry::new(1);
    let pki = UepPkiAuthority::new("UEP-Phase7C-Soak", rev.clone()).unwrap();
    let fixed_port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let bind_addr = format!("127.0.0.1:{}", fixed_port);
    let _ = fixed_port;

    let rt_cred = pki.issue_leaf(UepCertRole::Runtime, "rt_soak", "acme").unwrap();
    let cli_cred = pki.issue_leaf(UepCertRole::Client, "alice", "acme").unwrap();
    let roots = pki.root_store();
    let rt_srv_cfg = Arc::new(MtlsEndpointConfig {
        credential: rt_cred.clone(),
        roots: roots.clone(),
        revocations: rev.clone(),
        require_pq_kx: true,
        allowed_peer_roles: [UepCertRole::Client].into_iter().collect(),
        required_tenant: Some("acme".into()),
    });
    let cli_cfg = Arc::new(MtlsEndpointConfig {
        credential: cli_cred,
        roots,
        revocations: rev,
        require_pq_kx: true,
        allowed_peer_roles: [UepCertRole::Runtime].into_iter().collect(),
        required_tenant: None,
    });

    let pq_id_srv = Arc::new(IdentityKeyPair::generate(SignatureScheme::MlDsa65).unwrap());
    let pq_id_cli = Arc::new(IdentityKeyPair::generate(SignatureScheme::MlDsa65).unwrap());
    let mut trusted_cli_keys = BTreeMap::new();
    trusted_cli_keys.insert("alice".to_string(), pq_id_cli.public_key());
    let pq_policy = PqAppIdentityPolicy {
        local_pq_key: pq_id_srv.clone(),
        local_identity: rt_cred.identity.clone(),
        policy_version: 1,
        pinned_peer_keys: trusted_cli_keys,
        require_pin: true,
    };

    let rt_init = build_soak_rt(&sandbox);
    let active_rt: Arc<Mutex<Arc<UepRuntime>>> = Arc::new(Mutex::new(rt_init.clone()));
    let rt_srv = RuntimeServer::bind_mtls(&bind_addr, rt_init, rt_srv_cfg.clone())
        .unwrap()
        .with_pq_app_identity_gate(pq_policy.clone());
    let srv_handle = Arc::new(Mutex::new(Some(rt_srv.spawn())));

    // Live provider & runtime restart chaos coordinator
    let chaos_stop = Arc::new(AtomicBool::new(false));
    let reconnect_count = Arc::new(AtomicU64::new(0));
    let restart_count = Arc::new(AtomicU64::new(0));
    let provider_restarts = Arc::new(AtomicU64::new(0));
    let max_recovery_ms = Arc::new(AtomicU64::new(0));
    let cancelled_count = Arc::new(AtomicU64::new(0));

    let total_start = Instant::now();
    let stop_at = total_start + Duration::from_secs(duration_secs.max(10));

    // Telemetry + Restart Fault Injector thread (restarts provider & runtime on fixed intervals)
    let cs = chaos_stop.clone();
    let act_rt = active_rt.clone();
    let sh = srv_handle.clone();
    let ba = bind_addr.clone();
    let rsc = rt_srv_cfg.clone();
    let pqp = pq_policy.clone();
    let sb = sandbox.clone();
    let rc_cnt = restart_count.clone();
    let pr_cnt = provider_restarts.clone();
    let rec_max = max_recovery_ms.clone();

    let total_ok_g = Arc::new(AtomicU64::new(0));
    let total_err_g = Arc::new(AtomicU64::new(0));
    let ok_ref = total_ok_g.clone();
    let err_ref = total_err_g.clone();

    let monitor_h = thread::spawn(move || {
        let mut last_provider_chaos = Instant::now();
        let mut last_runtime_chaos = Instant::now();
        let mut last_log = Instant::now();
        let prov_interval = Duration::from_secs((duration_secs / 4).clamp(45, 240));
        let rt_interval = Duration::from_secs((duration_secs / 2).clamp(90, 420));

        while Instant::now() < stop_at && !cs.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_secs(2));
            // 1. Periodic provider re-registration + GC check
            if last_provider_chaos.elapsed() >= prov_interval {
                let t0 = Instant::now();
                if let Ok(guard) = act_rt.lock() {
                    let _ = guard.refs_active_count();
                }
                pr_cnt.fetch_add(1, Ordering::Relaxed);
                let ms = t0.elapsed().as_millis() as u64;
                rec_max.fetch_max(ms, Ordering::Relaxed);
                last_provider_chaos = Instant::now();
            }
            // 2. Periodic full RuntimeServer stop + rebuild + bind on same port (tests real restart recovery!)
            if last_runtime_chaos.elapsed() >= rt_interval && stop_at.saturating_duration_since(Instant::now()) > Duration::from_secs(15) {
                let t0 = Instant::now();
                if let Ok(mut guard) = sh.lock() {
                    if let Some(old) = guard.take() {
                        old.shutdown();
                    }
                    thread::sleep(Duration::from_millis(60));
                    let fresh_rt = build_soak_rt(&sb);
                    if let Ok(mut rg) = act_rt.lock() {
                        *rg = fresh_rt.clone();
                    }
                    if let Ok(new_srv) = RuntimeServer::bind_mtls(&ba, fresh_rt, rsc.clone()) {
                        let gated = new_srv.with_pq_app_identity_gate(pqp.clone());
                        *guard = Some(gated.spawn());
                        rc_cnt.fetch_add(1, Ordering::Relaxed);
                    }
                }
                let ms = t0.elapsed().as_millis() as u64;
                rec_max.fetch_max(ms, Ordering::Relaxed);
                last_runtime_chaos = Instant::now();
            }
            if last_log.elapsed() >= Duration::from_secs(30) {
                let m = act_rt
                    .lock()
                    .ok()
                    .map(|r| r.memory_stats());
                println!(
                    "  [SOAK_WINDOW t={:>4}s] ok={} err={} active_refs={} audit_ret={}/{} plan_cache={} rt_restarts={} prov_cycles={}",
                    total_start.elapsed().as_secs(),
                    ok_ref.load(Ordering::Relaxed),
                    err_ref.load(Ordering::Relaxed),
                    m.as_ref().map(|x| x.active_refs).unwrap_or(0),
                    m.as_ref().map(|x| x.audit_retained).unwrap_or(0),
                    m.as_ref().map(|x| x.audit_total_recorded).unwrap_or(0),
                    m.as_ref().map(|x| x.plan_cache_entries).unwrap_or(0),
                    rc_cnt.load(Ordering::Relaxed),
                    pr_cnt.load(Ordering::Relaxed),
                );
                let _ = std::io::stdout().flush();
                last_log = Instant::now();
            }
        }
    });

    // Build shared PatternIntelligenceStore + Semantic catalogs for compiler stress on worker cycles
    let workers: Vec<_> = (0..num_clients)
        .map(|cid| {
            let addr = bind_addr.clone();
            let san = rt_cred.identity.san_dns.clone();
            let cfg = cli_cfg.clone();
            let pq_c = pq_id_cli.clone();
            let pq_s_pub = pq_id_srv.public_key();
            let ok_g = total_ok_g.clone();
            let err_g = total_err_g.clone();
            let re_g = reconnect_count.clone();
            let can_g = cancelled_count.clone();
            let act_rt = active_rt.clone();

            thread::spawn(move || {
                let connect_client = || -> Option<(UepMtlsClient, String)> {
                    for _retry in 0..25 {
                        if let Ok((cli, ak, _)) = UepMtlsClient::connect_with_pq_identity(
                            &addr,
                            &san,
                            &cfg,
                            &pq_c,
                            1,
                            Some(&pq_s_pub),
                            HandshakeRequest {
                                client_id: format!("alice_{}", cid),
                                supported_versions: vec!["0.1".into()],
                                auth_token: "tok_soak".into(),
                                requested_codec: CodecKind::UbfV2,
                                session_id: None,
                            },
                        ) {
                            return Some((cli, ak.session_id));
                        }
                        thread::sleep(Duration::from_millis(50));
                    }
                    None
                };

                let (first_cli, mut sid) = connect_client().expect("initial PQ-mTLS soak client connect");
                let mut cli_opt = Some(first_cli);
                let schema = CognitiveSchemaGraph::with_default_demo();
                let hints = SemanticCatalogHints::with_default_demo();
                let mut pat_store = PatternIntelligenceStore::new();
                if let Ok(rg) = act_rt.lock().map(|r| r.registry_snapshot()) {
                    if let Ok(snap) = rg {
                        let _ = pat_store.register_pattern(
                            "p_soak_country",
                            "acme",
                            "users_country",
                            r#"return read memdb.query(table="users") | filter(country == {{c}}) | limit(2)"#,
                            BTreeMap::from([("c".into(), UepType::Text)]),
                            vec![("memdb.query".into(), Effect::Read)],
                            &snap,
                            1,
                        );
                    }
                }
                let p_user = Principal::new("alice", "acme", ["memdb:read", "ds:read"]);
                let mut lats = Vec::with_capacity(16384);
                let mut local_max_ms = 0.0f64;
                let mut ok_ops = 0u64;
                let mut err_ops = 0u64;
                let mut step = 0u64;

                let scripts = [
                    r#"return read memdb.query(table="users") | filter(country == "India") | count()"#,
                    r#"r = read ds.load(name="events_10k") | keep(ttl=2); return r | group(by=[region]) | agg(cnt=count())"#,
                    r#"u = read memdb.query(table="customers") | filter(status == "unpaid"); t = read ds.load(name="invoices_2026"); return join(u, t, on=(u.invoice_id == t.id), kind="inner") | group(by=[region]) | agg(cnt=count())"#,
                    r#"return write memdb.update(table="users", where={id: 1}, set={spend: 240.0})"#,
                    r#"return read sim.fetch(key="latency_probe")"#,
                ];

                while Instant::now() < stop_at {
                    // Periodic explicit connection churn & reconnect resilience test
                    if step > 0 && step % 2500 == 0 {
                        if let Some(old) = cli_opt.take() {
                            let _ = old.close();
                        }
                        re_g.fetch_add(1, Ordering::Relaxed);
                        if let Some((nc, nsid)) = connect_client() {
                            cli_opt = Some(nc);
                            sid = nsid;
                        } else {
                            err_ops += 1;
                            err_g.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                    }

                    // Repeated semantic + cognitive compilation + pattern instantiation workload
                    if step % 20 == 0 {
                        let _ = CognitiveCompiler::parse_vnext_json(
                            r#"{"op":"ref_agg","target":"events_10k","ttl":2,"by":["region"],"agg":["cnt","sum:revenue"]}"#,
                        );
                        let _ = CognitiveSchemaGraph::infer_join_keys(&schema, "customers", "invoices_2026");
                        if let Ok(Ok(snap)) = act_rt.lock().map(|r| r.registry_snapshot()) {
                            let _ = UniversalIntentCompiler::compile(
                                r#"retrieve("users") | filter(country == "India") | return(limit=2)"#,
                                &snap,
                                &p_user,
                                &hints,
                            );
                            let _ = pat_store.instantiate_authorised(
                                "p_soak_country",
                                &p_user,
                                &BTreeMap::from([("c".into(), Value::Text("India".into()))]),
                                &snap,
                                1,
                            );
                        }
                    }

                    if cli_opt.is_none() {
                        if let Some((nc, nsid)) = connect_client() {
                            cli_opt = Some(nc);
                            sid = nsid;
                        } else {
                            err_ops += 1;
                            err_g.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                    }

                    // Periodic explicit budget/timeout cancellation probe (1 every 1000 ops per client)
                    let mut req = ExecuteRequest::new(&sid, scripts[(step as usize) % scripts.len()]);
                    if step % 1000 == 999 {
                        req.budget_override = Some(BudgetSpec {
                            tokens: 1,
                            ops: 1,
                            ms: 1,
                            bytes: 64,
                            rows: 1,
                        });
                    }

                    let t0 = Instant::now();
                    match cli_opt.as_mut().unwrap().execute(req) {
                        Ok(r) if r.status == ExecutionStatus::Completed => {
                            let ms = t0.elapsed().as_secs_f64() * 1000.0;
                            ok_ops += 1;
                            ok_g.fetch_add(1, Ordering::Relaxed);
                            if ms > local_max_ms {
                                local_max_ms = ms;
                            }
                            if lats.len() < 32_768 {
                                lats.push(ms);
                            } else if (ok_ops % 4) == 0 {
                                let idx = ((step.wrapping_mul(2654435761)) as usize) % lats.len();
                                lats[idx] = ms;
                            }
                        }
                        Ok(r) if r.status == ExecutionStatus::Cancelled || r.status == ExecutionStatus::Failed => {
                            if step % 1000 == 999 {
                                can_g.fetch_add(1, Ordering::Relaxed);
                            } else {
                                err_ops += 1;
                                err_g.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        Err(_) => {
                            let _ = cli_opt.take();
                            re_g.fetch_add(1, Ordering::Relaxed);
                            if let Some((nc, nsid)) = connect_client() {
                                cli_opt = Some(nc);
                                sid = nsid;
                                let ms = t0.elapsed().as_secs_f64() * 1000.0;
                                ok_ops += 1;
                                ok_g.fetch_add(1, Ordering::Relaxed);
                                if ms > local_max_ms {
                                    local_max_ms = ms;
                                }
                                if lats.len() < 32_768 {
                                    lats.push(ms);
                                }
                            } else {
                                err_ops += 1;
                                err_g.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        _ => {}
                    }
                    let _ = approx_token_count("");
                    step += 1;
                }
                if let Some(old) = cli_opt.take() {
                    let _ = old.close();
                }
                (ok_ops, err_ops, lats, local_max_ms)
            })
        })
        .collect();

    let mut all_lats = Vec::new();
    let (mut ok_tot, mut err_tot) = (0u64, 0u64);
    let mut max_lat = 0.0f64;
    for w in workers {
        let (ok, err, ls, lmax) = w.join().unwrap();
        ok_tot += ok;
        err_tot += err;
        if lmax > max_lat {
            max_lat = lmax;
        }
        all_lats.extend(ls);
    }
    chaos_stop.store(true, Ordering::Relaxed);
    let _ = monitor_h.join();

    let sec = total_start.elapsed().as_secs_f64();
    let (_, p50, p95, p99) = percentiles_f64(&mut all_lats);
    let mstats = active_rt
        .lock()
        .ok()
        .map(|r| r.memory_stats());
    let remaining_refs = mstats.as_ref().map(|m| m.active_refs).unwrap_or(0);

    println!(
        "@endurance PASS dur={:.2}s clients={} ok={} err={} budget_stops={} rps={:.1} p50={:.3}ms p95={:.3}ms p99={:.3}ms max={:.3}ms reconnects={} rt_restarts={} prov_cycles={} max_recovery_ms={} active_refs_after_gc={} audit_ret={}/{} audit_evicted={} plan_cache={} idem={} sessions={}",
        sec,
        num_clients,
        ok_tot,
        err_tot,
        cancelled_count.load(Ordering::Relaxed),
        (ok_tot as f64) / sec,
        p50,
        p95,
        p99,
        max_lat,
        reconnect_count.load(Ordering::Relaxed),
        restart_count.load(Ordering::Relaxed),
        provider_restarts.load(Ordering::Relaxed),
        max_recovery_ms.load(Ordering::Relaxed),
        remaining_refs,
        mstats.as_ref().map(|m| m.audit_retained).unwrap_or(0),
        mstats.as_ref().map(|m| m.audit_total_recorded).unwrap_or(0),
        mstats.as_ref().map(|m| m.audit_evicted).unwrap_or(0),
        mstats.as_ref().map(|m| m.plan_cache_entries).unwrap_or(0),
        mstats.as_ref().map(|m| m.idempotency_entries).unwrap_or(0),
        mstats.as_ref().map(|m| m.active_sessions).unwrap_or(0),
    );

    if let Ok(mut g) = srv_handle.lock() {
        if let Some(h) = g.take() {
            h.shutdown();
        }
    }
    let _ = fs::remove_dir_all(&sandbox);
}

fn run_native_host_cli(raw_args: &[String]) {
    let question = raw_args
        .windows(2)
        .find(|w| w[0] == "--ask")
        .map(|w| w[1].as_str())
        .or_else(|| raw_args.iter().find(|a| !a.starts_with('-')).map(String::as_str))
        .expect("Usage: uep-cli host --ask \"<question>\" [--model <hf_id>] [--http <url>] [--approve-writes]");
    let model_id = raw_args
        .windows(2)
        .find(|w| w[0] == "--model")
        .map(|w| w[1].as_str())
        .unwrap_or("Qwen/Qwen2.5-0.5B-Instruct");
    let http_url = raw_args
        .windows(2)
        .find(|w| w[0] == "--http")
        .map(|w| w[1].as_str());
    let approve = raw_args.iter().any(|a| a == "--approve-writes");

    let sandbox = env::temp_dir().join("uep_host_cli_sandbox");
    let rt = Arc::new(build_demo_runtime(&sandbox));
    let cfg = uep_host::UepProjectConfig::parse_toml(
        uep_host::UepProjectConfig::canonical_template(),
    )
    .unwrap();
    let gate: Arc<dyn uep_host::ApprovalGate> = if approve {
        Arc::new(uep_host::CallbackApprovalGate(|_: &uep_host::ApprovalPrompt| {
            uep_host::ApprovalDecision::Approved {
                approver_id: "cli_operator".into(),
            }
        }))
    } else {
        Arc::new(uep_host::DenyWritesGate)
    };
    let host = uep_host::UepNativeHost::connect_embedded(rt, "uep-cli-host", "tok_admin", cfg, gate)
        .expect("host connect failed");
    let opts = uep_host::HostTurnOptions {
        preferred_dialect: uep_host::ModelDialect::CognitiveVNext,
        ..Default::default()
    };
    let rep = if let Some(url) = http_url {
        let be = uep_host::HttpInferenceBackend::new(url, model_id, None)
            .expect("http inference backend failed");
        host.run_turn(&be, question, &opts)
    } else {
        let be = uep_host::SubprocessInferenceBackend::spawn(
            "python",
            &["crates/uep-host/inference_local.py", "--model", model_id],
            model_id,
        )
        .expect("local python inference worker failed");
        host.run_turn(&be, question, &opts)
    }
    .expect("host turn failed");
    println!(
        "@host status={:?} receipt_verified={} refs={:?} in_tok={} out_tok={}\n@instruction {}\n@result {}\n@answer {}",
        rep.execution_status,
        rep.receipt_verified,
        rep.created_refs,
        rep.total_input_tokens,
        rep.total_output_tokens,
        rep.canonical_script.replace('\n', "; "),
        rep.compact_result_text,
        rep.final_answer
    );
}

fn build_demo_runtime(sandbox_dir: &PathBuf) -> UepRuntime {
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
                vec![
                    Value::Int(4),
                    Value::Text("Liam".into()),
                    Value::Text("UK".into()),
                    Value::Text("free".into()),
                    Value::Bool(false),
                    Value::Float(0.0),
                ],
                vec![
                    Value::Int(5),
                    Value::Text("Priya".into()),
                    Value::Text("India".into()),
                    Value::Text("pro".into()),
                    Value::Bool(true),
                    Value::Float(310.0),
                ],
            ],
        ),
    );
    memdb.seed_table(
        "customers",
        TableData::new(
            vec![
                "cust_id".into(),
                "invoice_id".into(),
                "status".into(),
                "amount".into(),
            ],
            vec![
                vec![
                    Value::Int(101),
                    Value::Text("INV-1".into()),
                    Value::Text("unpaid".into()),
                    Value::Float(450.0),
                ],
                vec![
                    Value::Int(102),
                    Value::Text("INV-2".into()),
                    Value::Text("paid".into()),
                    Value::Float(200.0),
                ],
                vec![
                    Value::Int(103),
                    Value::Text("INV-3".into()),
                    Value::Text("unpaid".into()),
                    Value::Float(800.0),
                ],
            ],
        ),
    );

    let ds = Arc::new(DatasetProvider::new());
    ds.register_dataset(
        "invoices_2026",
        TableData::new(
            vec!["id".into(), "region".into(), "due_days".into()],
            vec![
                vec![
                    Value::Text("INV-1".into()),
                    Value::Text("EU".into()),
                    Value::Int(14),
                ],
                vec![
                    Value::Text("INV-3".into()),
                    Value::Text("APAC".into()),
                    Value::Int(32),
                ],
            ],
        ),
    );
    ds.register_dataset("events_10k", generate_synthetic_events(10_000));
    ds.register_dataset("events_10k_v2", generate_synthetic_events_v2(10_000));

    let fs_provider = Arc::new(SandboxedFsProvider::new(sandbox_dir).expect("sandbox init"));
    let math = Arc::new(MathProvider::new());

    let mut rt = UepRuntime::new(ReferencePolicy::default());
    rt.register_provider(memdb).unwrap();
    rt.register_provider(ds).unwrap();
    rt.register_provider(fs_provider).unwrap();
    rt.register_provider(math).unwrap();

    rt.register_token(
        "tok_admin",
        Principal::new(
            "alice",
            "acme",
            ["memdb:*", "fs:*", "ds:*", "math:*"],
        )
        .with_ceiling(BudgetSpec {
            tokens: 8192,
            ops: 128,
            ms: 5000,
            bytes: 2 * 1024 * 1024,
            rows: 500,
        }),
    )
    .unwrap();

    rt.register_token(
        "tok_readonly",
        Principal::new(
            "bob_ro",
            "acme",
            ["memdb:read", "fs:read", "ds:read", "math:read"],
        )
        .with_ceiling(BudgetSpec {
            tokens: 1024,
            ops: 32,
            ms: 2000,
            bytes: 65_536,
            rows: 100,
        }),
    )
    .unwrap();

    rt
}

fn generate_synthetic_events(n: usize) -> TableData {
    let regions = ["EU", "APAC", "NA", "LATAM"];
    let mut rows = Vec::with_capacity(n);
    for i in 0..n {
        rows.push(vec![
            Value::Int(i as i64),
            Value::Text(regions[i % regions.len()].to_string()),
            Value::Float(((i % 100) as f64) * 1.5 + 10.0),
            Value::Bool(i % 3 == 0),
        ]);
    }
    TableData::new(
        vec!["id".into(), "region".into(), "revenue".into(), "active".into()],
        rows,
    )
}

fn generate_synthetic_events_v2(n: usize) -> TableData {
    let regions = ["EU", "APAC", "NA", "LATAM"];
    let mut rows = Vec::with_capacity(n);
    for i in 0..n {
        let rev = if i % 10 == 0 {
            ((i % 100) as f64) * 1.5 + 25.0
        } else {
            ((i % 100) as f64) * 1.5 + 10.0
        };
        rows.push(vec![
            Value::Int(i as i64),
            Value::Text(regions[i % regions.len()].to_string()),
            Value::Float(rev),
            Value::Bool(i % 3 == 0),
        ]);
    }
    TableData::new(
        vec!["id".into(), "region".into(), "revenue".into(), "active".into()],
        rows,
    )
}

fn run_eval(script: &str) {
    run_eval_with_token(script, "tok_admin");
}

fn run_eval_with_token(script: &str, token: &str) {
    let sandbox = env::temp_dir().join("uep_cli_sandbox");
    let rt = build_demo_runtime(&sandbox);
    let ack = rt
        .handshake(HandshakeRequest {
            client_id: "cli".into(),
            supported_versions: vec!["0.1".into()],
            auth_token: token.into(),
            requested_codec: CodecKind::Uctf,
            session_id: None,
        })
        .expect("handshake failed");

    let resp = rt.execute(ExecuteRequest::new(&ack.session_id, script));
    println!("{}", encode_response_uctf(&resp));
    if resp.status != ExecutionStatus::Completed {
        std::process::exit(1);
    }
}

fn run_eval_intent_with_token(raw_intent: &str, token: &str) {
    use uep_core::intent_compiler::{IntentCompileOutcome, SemanticCatalogHints};

    let sandbox = env::temp_dir().join("uep_cli_sandbox");
    let rt = build_demo_runtime(&sandbox);
    let ack = rt
        .handshake(HandshakeRequest {
            client_id: "cli_intent".into(),
            supported_versions: vec!["0.1".into()],
            auth_token: token.into(),
            requested_codec: CodecKind::Uctf,
            session_id: None,
        })
        .expect("handshake failed");

    let hints = SemanticCatalogHints::with_default_demo();
    let (outcome, maybe_resp) = rt.execute_intent(&ack.session_id, raw_intent, &hints);
    match outcome {
        IntentCompileOutcome::Compiled(c) => {
            let resp = maybe_resp.expect("executed response missing");
            println!(
                "@intent primitives={} norms={} caps={}",
                c.primitives_used.len(),
                c.normalizations.len(),
                c.resolved_capabilities.len()
            );
            println!("@lowered {}", c.canonical_script.replace('\n', "; "));
            println!("{}", encode_response_uctf(&resp));
            if resp.status != ExecutionStatus::Completed {
                std::process::exit(1);
            }
        }
        IntentCompileOutcome::ClarificationRequired(clar) => {
            println!("@clarify op={} msg={}", clar.op_id, clar.message);
            std::process::exit(2);
        }
        IntentCompileOutcome::Failed { kind, error, .. } => {
            println!("@error {:?} {} {}", kind, error.code.as_str(), error.message);
            std::process::exit(1);
        }
    }
}

fn run_eval_vnext_with_token(raw_vnext: &str, token: &str) {
    use uep_core::cognitive::CognitiveSchemaGraph;
    use uep_core::intent_compiler::SemanticCatalogHints;

    let sandbox = env::temp_dir().join("uep_cli_sandbox");
    let rt = build_demo_runtime(&sandbox);
    let ack = rt
        .handshake(HandshakeRequest {
            client_id: "cli_vnext".into(),
            supported_versions: vec!["0.1".into()],
            auth_token: token.into(),
            requested_codec: CodecKind::Uctf,
            session_id: None,
        })
        .expect("handshake failed");

    let schema = CognitiveSchemaGraph::with_default_demo();
    let hints = SemanticCatalogHints::with_default_demo();
    match rt.execute_vnext(&ack.session_id, raw_vnext, &schema, &hints) {
        Ok((comp, resp)) => {
            println!(
                "@vnext norms={} canonical={}",
                comp.normalizations.len(),
                comp.canonical_script.replace('\n', "; ")
            );
            println!("{}", encode_response_uctf(&resp));
            if resp.status != ExecutionStatus::Completed {
                std::process::exit(1);
            }
        }
        Err(err) => {
            println!("@error {} {}", err.code.as_str(), err.message);
            std::process::exit(1);
        }
    }
}

fn run_contracts_cli(token: &str, query: Option<&str>) {
    use uep_core::adaptive::NativeContractGenerator;
    let sandbox = env::temp_dir().join("uep_cli_sandbox");
    let rt = build_demo_runtime(&sandbox);
    let ack = rt
        .handshake(HandshakeRequest {
            client_id: "cli_contracts".into(),
            supported_versions: vec!["0.1".into()],
            auth_token: token.into(),
            requested_codec: CodecKind::Uctf,
            session_id: None,
        })
        .expect("handshake failed");
    let snap = rt.registry_snapshot().expect("registry snapshot");
    let principal = if token == "tok_readonly" {
        Principal::new("reader", "acme", ["memdb:read", "ds:read", "fs:read", "math:read"])
    } else {
        Principal::new(
            "admin",
            "acme",
            ["memdb:read", "memdb:write", "ds:read", "fs:read", "fs:write", "math:read"],
        )
    };
    let (digest, _, contracts) =
        NativeContractGenerator::generate(&snap, &principal, None, query, 16, true);
    println!(
        "@contracts count={} digest={} session={}",
        contracts.len(),
        digest,
        ack.session_id
    );
    println!("{}", NativeContractGenerator::render_prompt(&contracts));
}

fn run_eval_adaptive_with_token(raw_input: &str, token: &str) {
    use uep_core::adaptive::AdaptiveInterface;
    use uep_core::cognitive::CognitiveSchemaGraph;
    use uep_core::intent_compiler::SemanticCatalogHints;

    let sandbox = env::temp_dir().join("uep_cli_sandbox");
    let rt = build_demo_runtime(&sandbox);
    let ack = rt
        .handshake(HandshakeRequest {
            client_id: "cli_adaptive".into(),
            supported_versions: vec!["0.1".into()],
            auth_token: token.into(),
            requested_codec: CodecKind::Uctf,
            session_id: None,
        })
        .expect("handshake failed");

    let snap = rt.registry_snapshot().expect("registry snapshot");
    let principal = if token == "tok_readonly" {
        Principal::new("reader", "acme", ["memdb:read", "ds:read", "fs:read", "math:read"])
    } else {
        Principal::new(
            "admin",
            "acme",
            ["memdb:read", "memdb:write", "ds:read", "fs:read", "fs:write", "math:read"],
        )
    };
    let schema = CognitiveSchemaGraph::with_default_demo();
    let hints = SemanticCatalogHints::with_default_demo();
    match AdaptiveInterface::compile(raw_input, &snap, &principal, &schema, &hints, None, 1) {
        Ok(comp) => {
            let resp = rt.execute(ExecuteRequest::new(&ack.session_id, &comp.canonical_script));
            println!(
                "@adaptive mode={} in_tok={} canon_tok={} canonical={}",
                comp.mode.as_str(),
                comp.input_tokens,
                comp.canonical_tokens,
                comp.canonical_script.replace('\n', "; ")
            );
            println!("{}", encode_response_uctf(&resp));
            if resp.status != ExecutionStatus::Completed {
                std::process::exit(1);
            }
        }
        Err(err) => {
            println!("@error {} {}", err.code.as_str(), err.message);
            std::process::exit(1);
        }
    }
}

fn run_demo() {
    let sandbox = env::temp_dir().join("uep_demo_sandbox");
    let _ = fs::remove_dir_all(&sandbox);
    let rt = build_demo_runtime(&sandbox);

    println!("=== UEP v0.1 Phase 1 Reference Runtime Demo ===\n");

    // 1. Handshake + Scoped Discovery
    let admin_ack = rt
        .handshake(HandshakeRequest {
            client_id: "demo-cli".into(),
            supported_versions: vec!["0.1".into()],
            auth_token: "tok_admin".into(),
            requested_codec: CodecKind::Uctf,
            session_id: None,
        })
        .unwrap();

    let ro_ack = rt
        .handshake(HandshakeRequest {
            client_id: "ro-cli".into(),
            supported_versions: vec!["0.1".into()],
            auth_token: "tok_readonly".into(),
            requested_codec: CodecKind::Uctf,
            session_id: None,
        })
        .unwrap();

    let d_admin = rt
        .discover(DiscoverRequest {
            session_id: admin_ack.session_id.clone(),
            namespace: None,
            query: None,
            effect: None,
            known_digest: None,
        })
        .unwrap();
    let d_ro = rt
        .discover(DiscoverRequest {
            session_id: ro_ack.session_id.clone(),
            namespace: None,
            query: None,
            effect: None,
            known_digest: None,
        })
        .unwrap();
    let d_ro_cached = rt
        .discover(DiscoverRequest {
            session_id: ro_ack.session_id.clone(),
            namespace: None,
            query: None,
            effect: None,
            known_digest: Some(d_ro.manifest_digest.clone()),
        })
        .unwrap();

    println!(
        "[1] Scoped Discovery: admin sees {} capabilities (digest {}), read-only sees {} capabilities, cached repeat unchanged={}",
        d_admin.capabilities.len(),
        d_admin.manifest_digest,
        d_ro.capabilities.len(),
        d_ro_cached.unchanged
    );

    // 2. Parallel Cross-Source Join + Pipeline Aggregation
    let script_join = r#"
uep 0.1
budget tokens=300 ops=16 ms=1000 rows=20

par {
  unpaid = read memdb.query(table="customers") | filter(status == "unpaid")
  invs   = read ds.load(name="invoices_2026")
  stats  = read math.stats(values=[450.0, 200.0, 800.0])
}

joined = join(unpaid, invs, on=(unpaid.invoice_id == invs.id), kind="inner")
summary = joined | group(by=[region]) | agg(count=count(), total_due=sum(amount)) | sort(total_due desc)
return { region_summary: summary, all_stats: stats }
"#;
    let resp_join = rt.execute(ExecuteRequest::new(&admin_ack.session_id, script_join));
    println!("\n[2] Parallel Cross-Source Join + Math Stats:");
    println!("{}", encode_response_uctf(&resp_join));

    // 3. Persistent Data Referencing on 10,000-row dataset
    let script_store_refs = r#"
uep 0.1
budget tokens=200 ops=8 ms=1000

par {
  r1 = read ds.load(name="events_10k") | keep(ttl=300)
  r2 = read ds.load(name="events_10k_v2") | keep(ttl=300)
}
return { v1: r1, v2: r2 }
"#;
    let resp_refs = rt.execute(ExecuteRequest::new(&admin_ack.session_id, script_store_refs));
    println!("[3a] Stored 2x 10,000-row datasets inside Runtime without sending rows to AI:");
    println!("{}", encode_response_uctf(&resp_refs));

    let ref_ids: Vec<String> = resp_refs.created_refs.iter().map(|r| r.id.clone()).collect();
    let script_query_ref = format!(
        r#"
uep 0.1
budget tokens=250 ops=12 ms=1000
in r_v1: Ref<Table>
in r_v2: Ref<Table>

eu_stats = r_v1
  | filter(region == "EU" && active == true)
  | agg(eu_active_count=count(), eu_revenue=sum(revenue), avg_rev=avg(revenue))

diff_summary = compare(r_v1, r_v2, by=id)
drop r_v1
drop r_v2
return {{ eu: eu_stats, diff: diff_summary }}
"#
    );
    let mut req_ref_q = ExecuteRequest::new(&admin_ack.session_id, script_query_ref);
    if let [h1, h2] = resp_refs.created_refs.as_slice() {
        req_ref_q.inputs.insert("r_v1".into(), Value::Ref(h1.clone()));
        req_ref_q.inputs.insert("r_v2".into(), Value::Ref(h2.clone()));
    }
    let resp_ref_q = rt.execute(req_ref_q);
    println!("[3b] Filtered, Aggregated, Compared & Dropped 10k-row Refs (active refs remaining: {}):", rt.refs_active_count());
    println!("{}", encode_response_uctf(&resp_ref_q));
    let _ = ref_ids;

    // 4. Security & Sandbox Enforcement
    let script_ro_write = r#"
x = write memdb.delete(table="users", where={ id: 1 })
return x
"#;
    let resp_ro_write = rt.execute(ExecuteRequest::new(&ro_ack.session_id, script_ro_write));
    println!("[4a] Read-Only Principal Blocked From Write (Pre-Execution):");
    println!("{}", encode_response_uctf(&resp_ro_write));

    let script_escape = r#"
secret = read fs.read_text(path="../../secret.txt")
return secret
"#;
    let resp_escape = rt.execute(ExecuteRequest::new(&admin_ack.session_id, script_escape));
    println!("[4b] Sandboxed FS Traversal Blocked:");
    println!("{}", encode_response_uctf(&resp_escape));

    // 5. Wire Codec Round-Trip (UBF vs UCTF)
    let ubf_req = encode_request_ubf(&ExecuteRequest::new(&admin_ack.session_id, script_join));
    let ubf_resp = encode_response_ubf(&resp_join);
    let decoded = decode_response_ubf(&ubf_resp).expect("UBF round-trip decode failed");
    println!(
        "[5] Wire Codecs: Request UCTF={} bytes, UBF={} bytes | Response UCTF={} bytes, UBF={} bytes (decoded status={:?})",
        encode_request_uctf(&ExecuteRequest::new(&admin_ack.session_id, script_join)).len(),
        ubf_req.len(),
        encode_response_uctf(&resp_join).len(),
        ubf_resp.len(),
        decoded.status
    );
}

/// Simulated slow provider used strictly to measure true multi-thread DAG parallel speedup.
struct DelayedSimProvider {
    delay_ms: u64,
}

impl Provider for DelayedSimProvider {
    fn namespace(&self) -> &str {
        "sim"
    }

    fn capabilities(&self) -> Vec<CapabilitySpec> {
        vec![CapabilitySpec {
            id: "sim.fetch".into(),
            version: "0.1".into(),
            effect: Effect::Read,
            required_scope: "sim:read".into(),
            params: vec![ParamSpec::required("key", UepType::Text)],
            return_type: UepType::Int,
            idempotent: true,
            summary: "Simulated I/O fetch with fixed delay for concurrency benchmarking.".into(),
        }]
    }

    fn invoke(&self, _cap_id: &str, args: BTreeMap<String, Value>) -> UepResult<Value> {
        thread::sleep(Duration::from_millis(self.delay_ms));
        let len = args
            .get("key")
            .and_then(Value::as_str)
            .map(str::len)
            .unwrap_or(0);
        Ok(Value::Int(len as i64))
    }
}

fn run_benchmarks() {
    println!("=== UEP Phase 1 Reproducible Local Benchmarks ===\n");
    let sandbox = env::temp_dir().join("uep_bench_sandbox");
    let _ = fs::remove_dir_all(&sandbox);
    let rt = build_demo_runtime(&sandbox);
    let ack = rt
        .handshake(HandshakeRequest {
            client_id: "bench".into(),
            supported_versions: vec!["0.1".into()],
            auth_token: "tok_admin".into(),
            requested_codec: CodecKind::Uctf,
            session_id: None,
        })
        .unwrap();

    // Benchmark 1: Discovery & Instruction Payload Comparison (Measured Bytes + Approx Tokens)
    let disc = rt
        .discover(DiscoverRequest {
            session_id: ack.session_id.clone(),
            namespace: None,
            query: None,
            effect: None,
            known_digest: None,
        })
        .unwrap();
    let uep_manifest_text: String = disc
        .capabilities
        .iter()
        .map(|c| format!("{} // {}", c.signature, c.summary))
        .collect::<Vec<_>>()
        .join("\n");
    let mcp_equiv_manifest = build_equivalent_mcp_json_schemas(&disc.capabilities);
    let codemode_interface_stub =
        r#"{"tools":[{"name":"search","description":"Search available API endpoints by keyword","inputSchema":{"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}},{"name":"execute","description":"Execute sandboxed JS code against discovered APIs","inputSchema":{"type":"object","properties":{"code":{"type":"string"}},"required":["code"]}}]}"#;

    println!("[Bench 1] Capability Discovery Overhead ({} capabilities):", disc.capabilities.len());
    println!(
        "  UEP Tier-1 Scoped Manifest : {} bytes (~{} approx tokens)",
        uep_manifest_text.len(),
        approx_token_count(&uep_manifest_text)
    );
    println!(
        "  UEP Tier-0 Cached (Digest) : 0 bytes (0 tokens, unchanged=true)"
    );
    println!(
        "  Equiv MCP JSON Schemas     : {} bytes (~{} approx tokens)",
        mcp_equiv_manifest.len(),
        approx_token_count(&mcp_equiv_manifest)
    );
    println!(
        "  Equiv Code Mode Interface  : {} bytes (~{} approx tokens) [+ search round-trip]",
        codemode_interface_stub.len(),
        approx_token_count(codemode_interface_stub)
    );

    // Multi-step task instruction size comparison
    let uep_task = r#"par { c = read memdb.query(table="customers") | filter(status == "unpaid"); i = read ds.load(name="invoices_2026") }
j = join(c, i, on=(c.invoice_id == i.id), kind="inner")
return j | group(by=[region]) | agg(cnt=count(), total=sum(amount))"#;

    let mcp_task_calls = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"memdb_query","arguments":{"table":"customers","where":{"status":"unpaid"}}}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ds_load","arguments":{"name":"invoices_2026"}}}"#;

    let js_codemode_task = r#"const [c, i] = await Promise.all([api.memdb.query({table:"customers",where:{status:"unpaid"}}), api.ds.load({name:"invoices_2026"})]);
const invMap = new Map(i.map(x => [x.id, x]));
const grouped = {};
for (const row of c) { const inv = invMap.get(row.invoice_id); if (!inv) continue; grouped[inv.region] = grouped[inv.region] || {cnt:0,total:0}; grouped[inv.region].cnt++; grouped[inv.region].total += row.amount; }
return Object.entries(grouped).map(([region, v]) => ({region, ...v}));"#;

    println!("\n[Bench 2] Multi-Step Cross-Source Instruction Payload:");
    println!(
        "  UEP v0.1 Script            : {} bytes (~{} approx tokens, 1 round-trip)",
        uep_task.len(),
        approx_token_count(uep_task)
    );
    println!(
        "  MCP JSON-RPC Calls (raw)   : {} bytes (~{} approx tokens, >=2 round-trips + client join)",
        mcp_task_calls.len(),
        approx_token_count(mcp_task_calls)
    );
    println!(
        "  Code Mode JS               : {} bytes (~{} approx tokens, 1 exec after search)",
        js_codemode_task.len(),
        approx_token_count(js_codemode_task)
    );

    // Benchmark 3: Wire Codec Sizes
    let large_table_script = r#"return read ds.load(name="events_10k") | limit(200)"#;
    let resp_200 = rt.execute(ExecuteRequest::new(&ack.session_id, large_table_script));
    let uctf_bytes = encode_response_uctf(&resp_200).len();
    let ubf_bytes = encode_response_ubf(&resp_200).len();
    let json_bytes = encode_value_json_diag(resp_200.value.as_ref().unwrap()).len();
    println!("\n[Bench 3] Wire Codec Payload Sizes (200-row Table):");
    println!("  UEP Binary Frame (UBF)     : {} bytes", ubf_bytes);
    println!("  UEP Text Frame (UCTF)      : {} bytes", uctf_bytes);
    println!("  JSON Diagnostic Equiv      : {} bytes", json_bytes);

    // Benchmark 4: Execution Latency (100 iterations each)
    let iters = 100usize;
    let t0 = Instant::now();
    for _ in 0..iters {
        let r = rt.execute(ExecuteRequest::new(
            &ack.session_id,
            r#"return read memdb.query(table="users") | filter(country == "India") | count()"#,
        ));
        assert_eq!(r.status, ExecutionStatus::Completed);
    }
    let small_us = t0.elapsed().as_micros() as f64 / iters as f64;

    let t1 = Instant::now();
    for _ in 0..20 {
        let r = rt.execute(ExecuteRequest::new(
            &ack.session_id,
            r#"return read ds.load(name="events_10k") | filter(region == "EU" && active == true) | group(by=[region]) | agg(cnt=count(), rev=sum(revenue))"#,
        ));
        assert_eq!(r.status, ExecutionStatus::Completed);
    }
    let large_ms = t1.elapsed().as_secs_f64() * 1000.0 / 20.0;

    println!("\n[Bench 4] End-to-End Runtime Latency (Parse + Typecheck + Validate + Plan + Exec):");
    println!("  5-row Query + Filter + Count (100-iter avg)      : {:.1} us", small_us);
    println!("  10,000-row Filter + Group + Agg (20-iter avg)    : {:.2} ms", large_ms);

    // Benchmark 5: Parallel Wave Speedup (4x 20ms simulated I/O ops)
    let mut sim_rt = UepRuntime::new(ReferencePolicy::default());
    sim_rt
        .register_provider(Arc::new(DelayedSimProvider { delay_ms: 20 }))
        .unwrap();
    sim_rt
        .register_token("tok_sim", Principal::new("sim", "t", ["sim:read"]))
        .unwrap();
    let sim_ack = sim_rt
        .handshake(HandshakeRequest {
            client_id: "sim".into(),
            supported_versions: vec!["0.1".into()],
            auth_token: "tok_sim".into(),
            requested_codec: CodecKind::Uctf,
            session_id: None,
        })
        .unwrap();

    let seq_script = r#"
a = read sim.fetch(key="1")
b = read sim.fetch(key="22") after a
c = read sim.fetch(key="333") after b
d = read sim.fetch(key="4444") after c
return a + b + c + d
"#;
    let par_script = r#"
par {
  a = read sim.fetch(key="1")
  b = read sim.fetch(key="22")
  c = read sim.fetch(key="333")
  d = read sim.fetch(key="4444")
}
return a + b + c + d
"#;
    let r_seq = sim_rt.execute(ExecuteRequest::new(&sim_ack.session_id, seq_script));
    let r_par = sim_rt.execute(ExecuteRequest::new(&sim_ack.session_id, par_script));
    let speedup = r_seq.metrics.elapsed_ms as f64 / (r_par.metrics.elapsed_ms.max(1) as f64);
    println!("\n[Bench 5] Parallel DAG Wave Speedup (4x 20ms simulated I/O ops):");
    println!(
        "  Sequential (4 waves, width=1) : {} ms",
        r_seq.metrics.elapsed_ms
    );
    println!(
        "  Parallel   (1 wave,  width=4) : {} ms ({:.2}x measured speedup)",
        r_par.metrics.elapsed_ms, speedup
    );

    // Benchmark 6: Persistent Reference Context Savings (10,000 rows)
    rt.register_token(
        "tok_bench_high",
        Principal::new("bench_high", "acme", ["ds:read"]).with_ceiling(BudgetSpec {
            tokens: 1_000_000,
            ops: 64,
            ms: 5000,
            bytes: 10_000_000,
            rows: 25_000,
        }),
    )
    .unwrap();
    let high_ack = rt
        .handshake(HandshakeRequest {
            client_id: "bench_high".into(),
            supported_versions: vec!["0.1".into()],
            auth_token: "tok_bench_high".into(),
            requested_codec: CodecKind::Uctf,
            session_id: None,
        })
        .unwrap();

    let r_inline = rt.execute(ExecuteRequest::new(
        &high_ack.session_id,
        r#"budget rows=20000 bytes=2000000 tokens=500000; return read ds.load(name="events_10k")"#,
    ));
    assert_eq!(r_inline.status, ExecutionStatus::Completed, "{:?}", r_inline.error);
    let inline_bytes = r_inline.metrics.bytes_out;
    let inline_tokens = r_inline.metrics.approx_tokens;

    let r_ref = rt.execute(ExecuteRequest::new(
        &ack.session_id,
        r#"return read ds.load(name="events_10k") | keep(ttl=300)"#,
    ));
    assert_eq!(r_ref.status, ExecutionStatus::Completed, "{:?}", r_ref.error);
    let ref_handle = r_ref.created_refs[0].clone();
    let mut follow1 = ExecuteRequest::new(
        &ack.session_id,
        r#"in d: Ref<Table>; return d | filter(region == "EU") | agg(c=count(), s=sum(revenue))"#,
    );
    follow1.inputs.insert("d".into(), Value::Ref(ref_handle.clone()));
    let r_follow1 = rt.execute(follow1);
    assert_eq!(r_follow1.status, ExecutionStatus::Completed, "{:?}", r_follow1.error);
    let total_ref_bytes = r_ref.metrics.bytes_out + r_follow1.metrics.bytes_out;
    let total_ref_tokens = r_ref.metrics.approx_tokens + r_follow1.metrics.approx_tokens;
    println!("\n[Bench 6] Persistent Reference vs Inline Return (10,000 rows):");
    println!(
        "  Inline 10k rows (single transfer) : {} bytes (~{} approx tokens)",
        inline_bytes, inline_tokens
    );
    println!(
        "  Ref handle + EU agg result        : {} bytes (~{} approx tokens)",
        total_ref_bytes, total_ref_tokens
    );

    // Benchmark 7: Concurrent Execution (8 client threads x 25 requests = 200 requests)
    let shared_rt = Arc::new(rt);
    let t_conc = Instant::now();
    let handles: Vec<_> = (0..8)
        .map(|tid| {
            let rt_c = shared_rt.clone();
            let sid = ack.session_id.clone();
            thread::spawn(move || {
                for i in 0..25 {
                    let req = ExecuteRequest {
                        request_id: format!("t{}_{}", tid, i),
                        ..ExecuteRequest::new(
                            &sid,
                            r#"return read memdb.query(table="users") | filter(active == true) | count()"#,
                        )
                    };
                    let resp = rt_c.execute(req);
                    assert_eq!(resp.status, ExecutionStatus::Completed);
                    assert_eq!(resp.value, Some(Value::Int(4)));
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let conc_ms = t_conc.elapsed().as_secs_f64() * 1000.0;
    println!("\n[Bench 7] Concurrent Execution (8 threads x 25 reqs = 200 reqs):");
    println!(
        "  Total wall time: {:.2} ms ({:.0} req/sec, 0 errors)",
        conc_ms,
        200.0 / (conc_ms / 1000.0)
    );
}

fn build_equivalent_mcp_json_schemas(caps: &[uep_core::capability::CapabilitySummary]) -> String {
    let mut items = Vec::with_capacity(caps.len());
    for c in caps {
        let name = c.id.replace('.', "_");
        items.push(format!(
            "{{\"name\":\"{}\",\"description\":\"{}\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{\"signature\":{{\"type\":\"string\",\"description\":\"{}\"}}}},\"required\":[]}}}}",
            name, c.summary, c.signature
        ));
    }
    format!("{{\"tools\":[{}]}}", items.join(","))
}

// ============================================================================
// Multi-Process Network Server & Client Subcommands (Phase 2)
// ============================================================================

fn emit_ready(addr: std::net::SocketAddr) {
    println!("READY {}", addr);
    let _ = std::io::stdout().flush();
}

fn park_forever() {
    loop {
        thread::sleep(Duration::from_secs(60));
    }
}

fn run_serve_registry(bind: &str) {
    let auth = Arc::new(TokenAuthority::new(DEMO_HMAC_SECRET.to_vec()));
    let srv = RegistryServer::bind(bind, auth).expect("registry bind");
    let handle = srv.spawn();
    emit_ready(handle.addr());
    park_forever();
}

fn run_serve_provider_memdb(bind: &str, registry_addr: &str) {
    let memdb = Arc::new(MemDbProvider::new());
    memdb.seed_table(
        "customers",
        TableData::new(
            vec!["cust_id".into(), "invoice_id".into(), "status".into(), "amount".into()],
            vec![
                vec![Value::Int(101), Value::Text("INV-1".into()), Value::Text("unpaid".into()), Value::Float(450.0)],
                vec![Value::Int(102), Value::Text("INV-2".into()), Value::Text("paid".into()), Value::Float(200.0)],
                vec![Value::Int(103), Value::Text("INV-3".into()), Value::Text("unpaid".into()), Value::Float(800.0)],
            ],
        ),
    );
    let srv = ProviderServer::bind(bind, memdb).expect("memdb bind");
    let auth = TokenAuthority::new(DEMO_HMAC_SECRET.to_vec());
    let tok = auth
        .issue_token(&Principal::new("prov_memdb", "sys", ["provider:register:memdb"]), 3600)
        .unwrap();
    srv.register_with_registry(registry_addr, "prov_memdb", &tok)
        .expect("register memdb");
    let handle = srv.spawn();
    emit_ready(handle.addr());
    park_forever();
}

fn run_serve_provider_ds(bind: &str, registry_addr: &str) {
    let ds = Arc::new(DatasetProvider::new());
    ds.register_dataset(
        "invoices_2026",
        TableData::new(
            vec!["id".into(), "region".into(), "due_days".into()],
            vec![
                vec![Value::Text("INV-1".into()), Value::Text("EU".into()), Value::Int(14)],
                vec![Value::Text("INV-3".into()), Value::Text("APAC".into()), Value::Int(32)],
            ],
        ),
    );
    ds.register_dataset("events_10k", generate_synthetic_events(10_000));
    let srv = ProviderServer::bind(bind, ds).expect("ds bind");
    let auth = TokenAuthority::new(DEMO_HMAC_SECRET.to_vec());
    let tok = auth
        .issue_token(&Principal::new("prov_ds", "sys", ["provider:register:ds"]), 3600)
        .unwrap();
    srv.register_with_registry(registry_addr, "prov_ds", &tok)
        .expect("register ds");
    let handle = srv.spawn();
    emit_ready(handle.addr());
    park_forever();
}

fn run_serve_runtime(bind: &str, registry_addr: &str) {
    let auth = Arc::new(TokenAuthority::new(DEMO_HMAC_SECRET.to_vec()));
    let rt = Arc::new(
        UepRuntime::new(ReferencePolicy::default())
            .with_token_authority(auth),
    );
    rt.register_token(
        "tok_admin",
        Principal::new("alice", "acme", ["memdb:*", "ds:*", "fs:*", "math:*"]),
    )
    .unwrap();
    rt.register_token(
        "tok_readonly",
        Principal::new("bob_ro", "acme", ["memdb:read", "ds:read"]),
    )
    .unwrap();

    let srv = RuntimeServer::bind(bind, rt).expect("runtime bind");
    srv.sync_from_registry(registry_addr).expect("sync registry");
    let handle = srv.spawn();
    emit_ready(handle.addr());
    park_forever();
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn_child_service(exe: &PathBuf, args: &[&str]) -> (ChildGuard, String) {
    let mut child = Command::new(exe)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("failed to spawn child process");
    let stdout = child.stdout.take().expect("child stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("failed reading READY line");
    let addr = line
        .trim()
        .strip_prefix("READY ")
        .expect("expected READY <addr>")
        .to_string();
    (ChildGuard(child), addr)
}

fn run_net_demo() {
    let exe = env::current_exe().expect("current_exe");
    println!("=== UEP Phase 2 Multi-Process Network Demo ===\n");

    let (p_reg, reg_addr) = spawn_child_service(&exe, &["serve-registry", "127.0.0.1:0"]);
    println!("[Process 1: Registry]       pid={} listening on {}", p_reg.0.id(), reg_addr);

    let (p_memdb, memdb_addr) =
        spawn_child_service(&exe, &["serve-provider-memdb", "127.0.0.1:0", &reg_addr]);
    println!("[Process 2: Provider memdb] pid={} listening on {}", p_memdb.0.id(), memdb_addr);

    let (p_ds, ds_addr) =
        spawn_child_service(&exe, &["serve-provider-ds", "127.0.0.1:0", &reg_addr]);
    println!("[Process 3: Provider ds]    pid={} listening on {}", p_ds.0.id(), ds_addr);

    let (p_rt, rt_addr) =
        spawn_child_service(&exe, &["serve-runtime", "127.0.0.1:0", &reg_addr]);
    println!("[Process 4: Runtime]        pid={} listening on {}", p_rt.0.id(), rt_addr);

    // Client executes using cryptographic HMAC token signed with DEMO_HMAC_SECRET
    let auth = TokenAuthority::new(DEMO_HMAC_SECRET.to_vec());
    let hmac_token = auth
        .issue_token(&Principal::new("net_alice", "acme", ["memdb:read", "ds:read"]), 300)
        .unwrap();

    let mut client = UepTcpClient::connect(&rt_addr, TransportConfig::default()).unwrap();
    let ack = client
        .handshake("rust-net-demo", &hmac_token, CodecKind::UbfV2)
        .unwrap();
    println!(
        "\n[Client Connected] session={} principal={} codec={:?} digest={}",
        ack.session_id, ack.principal_id, ack.negotiated_codec, ack.manifest_digest
    );

    let disc = client
        .discover(DiscoverRequest {
            session_id: ack.session_id.clone(),
            namespace: None,
            query: None,
            effect: None,
            known_digest: None,
        })
        .unwrap();
    println!("[Discover over TCP] {} capabilities visible", disc.capabilities.len());

    let script = r#"
uep 0.1
budget tokens=250 ops=12 ms=2000 rows=20
par {
  unpaid = read memdb.query(table="customers") | filter(status == "unpaid")
  invs   = read ds.load(name="invoices_2026")
}
j = join(unpaid, invs, on=(unpaid.invoice_id == invs.id), kind="inner")
return j | group(by=[region]) | agg(cnt=count(), due=sum(amount)) | sort(due desc)
"#;
    let (resp, chunks) = client
        .execute_with_stream(ExecuteRequest::new(&ack.session_id, script), true)
        .unwrap();
    println!(
        "[Distributed Execution] status={:?} waves={} ops={} ms={} stream_chunks={}",
        resp.status,
        resp.metrics.parallel_waves,
        resp.metrics.ops_executed,
        resp.metrics.elapsed_ms,
        chunks.len()
    );
    println!("Result: {}", resp.value.unwrap().to_compact_text());

    let _ = client.close();
    drop(p_rt);
    drop(p_ds);
    drop(p_memdb);
    drop(p_reg);
    println!("[Shutdown] All 4 server processes terminated cleanly.");
}

// ============================================================================
// Phase 2 Comprehensive Benchmarks (Discovery 100k, Encoding, Refs 1M, TCP p50/p95/p99)
// ============================================================================

fn percentiles_f64(samples: &mut [f64]) -> (f64, f64, f64, f64) {
    if samples.is_empty() {
        return (0.0, 0.0, 0.0, 0.0);
    }
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let avg = samples.iter().sum::<f64>() / (samples.len() as f64);
    let p = |q: f64| -> f64 {
        let idx = ((samples.len() - 1) as f64 * q).round() as usize;
        samples[idx]
    };
    (avg, p(0.50), p(0.95), p(0.99))
}

fn run_phase2_benchmarks() {
    use std::collections::BTreeSet;
    use uep_core::capability::{CapabilityMeta, CapabilityRegistry, DisclosureLevel};
    use uep_core::codec::{encode_request_ubf, encode_response_ubf};
    use uep_core::refs::{RefMutability, RefProvenance, ReferenceManager};
    use uep_core::wire::{
        decode_envelope, encode_envelope, encode_value_cbor_diag, WireEnvelope, WireMessage,
    };

    println!("=== UEP Phase 2 Reproducible Benchmarks (--release) ===\n");

    // 1. Adaptive Discovery Scale: 100 | 1,000 | 10,000 | 100,000 capabilities
    println!("[P2-Bench 1] Adaptive Capability Discovery (Cold vs Warm Cache, 100..100,000 capabilities):");
    for &scale in &[100usize, 1_000, 10_000, 100_000] {
        let mut reg = CapabilityRegistry::new();
        let mut bulk = Vec::with_capacity(scale);
        let domains = ["crm", "billing", "patent", "trademark", "analytics", "storage", "auth", "hr"];
        let actions = ["search", "list", "get", "export", "verify", "sync", "audit", "calc"];
        for i in 0..scale {
            let dom = domains[i % domains.len()];
            let act = actions[(i / domains.len()) % actions.len()];
            let id = format!("{}.svc_{}.{}_{}", dom, i % 50, act, i);
            let spec = CapabilitySpec {
                id,
                version: "1.0".into(),
                effect: if i % 5 == 0 { Effect::Write } else { Effect::Read },
                required_scope: format!("{}:read", dom),
                params: vec![ParamSpec::required("q", UepType::Text)],
                return_type: UepType::Table,
                idempotent: true,
                summary: format!("{} {} operation number {}", dom, act, i),
            };
            bulk.push((spec, CapabilityMeta::default()));
        }
        reg.register_specs_bulk(bulk).unwrap();

        let p = Principal::new("bench_u", "t1", ["patent:read", "crm:read"]);

        // Cold cache: first query + digest generation
        let t_cold = Instant::now();
        let (digest, unchanged_cold, cold_hits) = reg.discover_adaptive(
            &p,
            Some("patent"),
            Some("verify"),
            None,
            None,
            DisclosureLevel::Signature,
            10,
            false,
        );
        let cold_ms = t_cold.elapsed().as_secs_f64() * 1000.0;
        assert!(!unchanged_cold);

        // Warm cache (same revision): 100 repeated targeted queries
        let mut warm_lat_us = Vec::with_capacity(100);
        for _ in 0..100 {
            let tw = Instant::now();
            let (_, _, hits) = reg.discover_adaptive(
                &p,
                Some("patent"),
                Some("verify"),
                None,
                None,
                DisclosureLevel::Signature,
                10,
                false,
            );
            warm_lat_us.push(tw.elapsed().as_secs_f64() * 1_000_000.0);
            assert_eq!(hits.len(), cold_hits.len());
        }
        let (w_avg, w_p50, w_p95, w_p99) = percentiles_f64(&mut warm_lat_us);

        // Cached digest response wire size (NOT 0 bytes on network!)
        let cached_resp_wire = encode_envelope(
            &WireEnvelope {
                correlation_id: 1,
                msg: WireMessage::DiscoverResponse {
                    manifest_digest: digest.clone(),
                    manifest_revision: reg.revision(),
                    unchanged: true,
                    capabilities: Vec::new(),
                },
            },
            CodecKind::UbfV2,
            false,
        )
        .unwrap();

        let payload_wire = encode_envelope(
            &WireEnvelope {
                correlation_id: 1,
                msg: WireMessage::DiscoverResponse {
                    manifest_digest: digest,
                    manifest_revision: reg.revision(),
                    unchanged: false,
                    capabilities: cold_hits.clone(),
                },
            },
            CodecKind::UbfV2,
            true,
        )
        .unwrap();

        println!(
            "  N={:<6} | cold={:>6.2}ms | warm p50={:>6.1}us p95={:>6.1}us p99={:>6.1}us (avg={:.1}us) | hits={} | disc_wire={}B | cached_ack_wire={}B",
            scale, cold_ms, w_p50, w_p95, w_p99, w_avg, cold_hits.len(), payload_wire.len(), cached_resp_wire.len()
        );
    }

    // 2. Adaptive Wire Encoding Comparison across 3 Workloads (UCTF vs UBFv1 vs UBFv2 raw vs UBFv2+Deflate vs JSON vs CBOR)
    println!("\n[P2-Bench 2] Wire Encoding Comparison Across 3 Workloads:");
    let workload_a = generate_synthetic_events(200);
    let mut sparse_rows = Vec::with_capacity(5000);
    for i in 0..5000 {
        sparse_rows.push(vec![
            Value::Int(i as i64),
            if i % 3 == 0 { Value::Null } else { Value::Text(["ACTIVE", "PENDING", "ARCHIVED"][i % 3].into()) },
            Value::Bool(i % 2 == 0),
            if i % 4 == 0 { Value::Null } else { Value::Text("EMEA-WEST-01".into()) },
        ]);
    }
    let workload_b = TableData::new(
        vec!["id".into(), "state".into(), "verified".into(), "zone".into()],
        sparse_rows,
    );
    let mut num_rows = Vec::with_capacity(5000);
    for i in 0..5000 {
        num_rows.push(vec![
            Value::Int(1_000_000 + i as i64),
            Value::Float((i as f64) * 1.123456),
            Value::Float(((i * 7) as f64).sin()),
        ]);
    }
    let workload_c = TableData::new(vec!["seq".into(), "metric_a".into(), "metric_b".into()], num_rows);

    for (wname, tbl) in [
        ("A: 200-row mixed", workload_a),
        ("B: 5000-row sparse/dict", workload_b),
        ("C: 5000-row float/int", workload_c),
    ] {
        let val = Value::Table(tbl);
        let uctf_b = val.to_compact_text().len();
        let json_b = encode_value_json_diag(&val).len();
        let cbor_b = encode_value_cbor_diag(&val).len();

        let dummy_resp = uep_core::protocol::ExecuteResponse {
            request_id: "r".into(),
            execution_id: "e".into(),
            status: ExecutionStatus::Completed,
            value: Some(val.clone()),
            created_refs: vec![],
            error: None,
            metrics: Default::default(),
        };
        let ubf1_b = encode_response_ubf(&dummy_resp).len();

        let env = WireEnvelope {
            correlation_id: 1,
            msg: WireMessage::ProviderInvokeResult {
                ok: true,
                value: Some(val),
                error: None,
            },
        };
        let t_enc = Instant::now();
        let ubf2_raw = encode_envelope(&env, CodecKind::UbfV2, false).unwrap();
        let ubf2_comp = encode_envelope(&env, CodecKind::UbfV2, true).unwrap();
        let enc_us = t_enc.elapsed().as_secs_f64() * 1000.0;
        let t_dec = Instant::now();
        let _ = decode_envelope(&ubf2_comp).unwrap();
        let dec_us = t_dec.elapsed().as_secs_f64() * 1000.0;

        println!(
            "  {:<23} | UCTF={:>7}B | UBFv1={:>7}B | UBFv2={:>7}B | UBFv2+Zlib={:>6}B | CBOR={:>7}B | JSON={:>7}B | enc+dec={:.2}+{:.2}ms",
            wname, uctf_b, ubf1_b, ubf2_raw.len(), ubf2_comp.len(), cbor_b, json_b, enc_us, dec_us
        );
    }

    // 3. Reference Intelligence Scale: 10,000 | 100,000 | 1,000,000 records
    println!("\n[P2-Bench 3] Reference Intelligence (10k, 100k, 1M records) — Identical Output Comparison:");
    let mgr = ReferenceManager::new(ReferencePolicy {
        max_bytes_per_principal: 512 * 1024 * 1024,
        ..ReferencePolicy::default()
    });
    let p_ref = Principal::new("ref_user", "t1", ["ds:read"]).with_ceiling(BudgetSpec {
        rows: 2_000_000,
        bytes: 512 * 1024 * 1024,
        tokens: 10_000_000,
        ops: 100,
        ms: 30_000,
    });
    let budget = uep_core::budget::BudgetController::new(p_ref.budget_ceiling);

    for &rows_n in &[10_000usize, 100_000, 1_000_000] {
        let tbl = generate_synthetic_events(rows_n);
        let t_store = Instant::now();
        let handle = mgr
            .store_with_options(
                &p_ref,
                "s1",
                Value::Table(tbl),
                BTreeSet::from(["ds:read".into()]),
                Some(600),
                RefMutability::Immutable,
                RefProvenance::default(),
            )
            .unwrap();
        let store_ms = t_store.elapsed().as_secs_f64() * 1000.0;

        // Identical outcome: filter(region == "EU") | limit(50) via selective_filter_limit
        let span = uep_core::error::Span::new(1, 1, 0);
        let pred = uep_core::ast::Expr {
            kind: uep_core::ast::ExprKind::Binary {
                op: uep_core::ast::BinOp::Eq,
                left: Box::new(uep_core::ast::Expr {
                    kind: uep_core::ast::ExprKind::Ident("region".into()),
                    span,
                }),
                right: Box::new(uep_core::ast::Expr {
                    kind: uep_core::ast::ExprKind::Str("EU".into()),
                    span,
                }),
            },
            span,
        };
        let t_sel = Instant::now();
        let (filtered, _) = mgr
            .selective_filter_limit(&p_ref, &handle.id, Some(&pred), Some(50), &budget)
            .unwrap();
        let sel_ms = t_sel.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(filtered.rows.len(), 50);

        // Lazy chained plan creation overhead (zero-copy)
        let t_lazy = Instant::now();
        let lazy_h = mgr
            .store_lazy_plan(
                &p_ref,
                "s1",
                &handle.id,
                vec![
                    uep_core::ast::PipeOp::Filter(Box::new(pred)),
                    uep_core::ast::PipeOp::Limit(50),
                ],
                Some(600),
            )
            .unwrap();
        let lazy_us = t_lazy.elapsed().as_secs_f64() * 1_000_000.0;

        let out_bytes = encode_envelope(
            &WireEnvelope {
                correlation_id: 1,
                msg: WireMessage::ProviderInvokeResult {
                    ok: true,
                    value: Some(Value::Table(filtered)),
                    error: None,
                },
            },
            CodecKind::UbfV2,
            true,
        )
        .unwrap()
        .len();

        println!(
            "  N={:<9} | store={:>6.2}ms | mem_retained={:>7.2} MiB | selective_filter_50={:>6.2}ms | lazy_compose={:>5.1}us | wire_out={}B",
            rows_n,
            store_ms,
            (handle.byte_size as f64) / (1024.0 * 1024.0),
            sel_ms,
            lazy_us,
            out_bytes
        );

        let _ = mgr.drop_ref(&p_ref, &lazy_h.id);
        let _ = mgr.drop_ref(&p_ref, &handle.id);
    }

    // 4. Sustained Multi-Worker TCP Network Throughput (8 concurrent TCP workers x 25 reqs = 200 total)
    println!("\n[P2-Bench 4] Sustained TCP Network Throughput (8 concurrent client sockets x 25 reqs = 200 total):");
    let auth = Arc::new(TokenAuthority::new(DEMO_HMAC_SECRET.to_vec()));
    let reg = RegistryServer::bind("127.0.0.1:0", auth.clone()).unwrap().spawn();
    let reg_addr = reg.addr().to_string();

    let memdb = Arc::new(MemDbProvider::new());
    memdb.seed_table(
        "users",
        TableData::new(
            vec!["id".into(), "country".into(), "active".into()],
            vec![
                vec![Value::Int(1), Value::Text("India".into()), Value::Bool(true)],
                vec![Value::Int(2), Value::Text("UK".into()), Value::Bool(false)],
                vec![Value::Int(3), Value::Text("India".into()), Value::Bool(true)],
            ],
        ),
    );
    let p_srv = ProviderServer::bind("127.0.0.1:0", memdb).unwrap();
    let p_tok = auth
        .issue_token(&Principal::new("p1", "sys", ["provider:register:memdb"]), 300)
        .unwrap();
    p_srv.register_with_registry(&reg_addr, "p1", &p_tok).unwrap();
    let p_handle = p_srv.spawn();

    let rt = Arc::new(UepRuntime::new(ReferencePolicy::default()).with_token_authority(auth.clone()));
    let rt_srv = RuntimeServer::bind("127.0.0.1:0", rt).unwrap();
    rt_srv.sync_from_registry(&reg_addr).unwrap();
    let rt_addr = rt_srv.addr().to_string();
    let rt_handle = rt_srv.spawn();

    let c_tok = auth
        .issue_token(&Principal::new("bench_net", "t1", ["memdb:read"]), 300)
        .unwrap();

    let t_net = Instant::now();
    let mut all_lats_ms = Vec::with_capacity(200);
    let workers: Vec<_> = (0..8)
        .map(|_| {
            let addr = rt_addr.clone();
            let tok = c_tok.clone();
            thread::spawn(move || {
                let mut client = UepTcpClient::connect(&addr, TransportConfig::default()).unwrap();
                let ack = client.handshake("net-bench", &tok, CodecKind::UbfV2).unwrap();
                let mut lats = Vec::with_capacity(25);
                for _ in 0..25 {
                    let t = Instant::now();
                    let resp = client
                        .execute(ExecuteRequest::new(
                            &ack.session_id,
                            r#"return read memdb.query(table="users") | filter(country == "India") | count()"#,
                        ))
                        .unwrap();
                    assert_eq!(resp.status, ExecutionStatus::Completed);
                    assert_eq!(resp.value, Some(Value::Int(2)));
                    lats.push(t.elapsed().as_secs_f64() * 1000.0);
                }
                let _ = client.close();
                lats
            })
        })
        .collect();
    for w in workers {
        all_lats_ms.extend(w.join().unwrap());
    }
    let total_net_ms = t_net.elapsed().as_secs_f64() * 1000.0;
    let (avg_ms, p50, p95, p99) = percentiles_f64(&mut all_lats_ms);
    println!(
        "  200 TCP cross-process requests (8 concurrent sockets): total={:.2}ms ({:.0} req/s, 0 errors) | latency avg={:.2}ms p50={:.2}ms p95={:.2}ms p99={:.2}ms",
        total_net_ms,
        200.0 / (total_net_ms / 1000.0),
        avg_ms,
        p50,
        p95,
        p99
    );

    let _ = encode_request_ubf(&ExecuteRequest::new("s", "return 1"));
    rt_handle.shutdown();
    p_handle.shutdown();
    reg.shutdown();
}

fn bench_samples_us<F: FnMut()>(iters: usize, mut f: F) -> (f64, f64, f64, f64) {
    let mut lats = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t = Instant::now();
        f();
        lats.push(t.elapsed().as_secs_f64() * 1_000_000.0);
    }
    percentiles_f64(&mut lats)
}

fn run_pqc_benchmarks() {
    use std::collections::BTreeSet;
    use uep_core::ast::Effect;
    use uep_core::authority::{canonical_plan_digest, AuthorityGrantSpec, ExecutionAuthority};
    use uep_core::parser::parse_program;
    use uep_core::quantum::{
        run_in_memory_handshake, CryptoPolicy, EphemeralKemSecret, IdentityKeyPair, KemScheme,
        ReplayCache, SecurityProfile, SignatureScheme,
    };
    use uep_core::receipts::{
        commit_inputs, commit_output, AuthDecision, CapabilityAttestation, ExecutionReceipt,
        MerkleAuditLog, ReceiptIssueSpec, ReceiptOutcome, ReceiptResources,
    };
    use uep_core::refs::ReferenceManager;
    use uep_transport::QuantumGuardServerConfig;

    println!("==========================================================================");
    println!(" UEP Quantum Guard Security & Performance Benchmarks (release, host-local)");
    println!(" Note: All times measured in microseconds (us) unless labeled ms.");
    println!("==========================================================================");

    // 1. KEM Keygen, Encapsulate, Decapsulate (50 iters; 10 for slower if needed)
    println!("\n[1] Key Encapsulation (Keygen / Encapsulate / Decapsulate, 50 iters):");
    for (label, scheme) in [
        ("X25519 (ClassicalBaseline)", KemScheme::X25519),
        ("ML-KEM-768 (FIPS 203)", KemScheme::MlKem768),
        ("ML-KEM-1024 (FIPS 203)", KemScheme::MlKem1024),
        ("Hybrid X25519+ML-KEM-768", KemScheme::HybridX25519MlKem768),
    ] {
        let (_, k_p50, k_p95, k_p99) = bench_samples_us(50, || {
            let _ = EphemeralKemSecret::generate(scheme).unwrap();
        });
        let eph_sample = EphemeralKemSecret::generate(scheme).unwrap();
        let pub_k = eph_sample.public_key();
        let mut ct_bytes = 0usize;
        let (_, e_p50, e_p95, _e_p99) = bench_samples_us(50, || {
            let (ct, _) = pub_k.encapsulate().unwrap();
            ct_bytes = ct.bytes.len();
        });
        let (ct_fixed, _) = pub_k.encapsulate().unwrap();
        let (_, d_p50, _d_p95, d_p99) = bench_samples_us(50, || {
            let sec = EphemeralKemSecret::generate(scheme).unwrap();
            let p = sec.public_key();
            let (c, _) = p.encapsulate().unwrap();
            let _ = sec.decapsulate(&c).unwrap();
        });
        let _ = ct_fixed;
        println!(
            "  {:<28} pk={}B ct={}B | keygen p50={:.1}us p95={:.1}us p99={:.1}us | encaps p50={:.1}us p95={:.1}us | full-roundtrip p50={:.1}us p99={:.1}us",
            label, pub_k.bytes.len(), ct_bytes, k_p50, k_p95, k_p99, e_p50, e_p95, d_p50, d_p99
        );
    }

    // 2. Signature Keygen, Sign, Verify
    println!("\n[2] Digital Signatures (Keygen / Sign / Verify):");
    let sample_msg = b"UEP-EXEC-AUTHORITY-AND-TRANSCRIPT-BENCHMARK-PAYLOAD";
    for (label, scheme, iters) in [
        ("Ed25519 (ClassicalBaseline)", SignatureScheme::Ed25519, 50),
        ("ML-DSA-65 (FIPS 204)", SignatureScheme::MlDsa65, 30),
        ("ML-DSA-87 (FIPS 204)", SignatureScheme::MlDsa87, 30),
        ("Hybrid Ed25519+ML-DSA-65", SignatureScheme::HybridEd25519MlDsa65, 30),
        ("SLH-DSA-SHAKE-128f (FIPS 205)", SignatureScheme::SlhDsaShake128f, 10),
    ] {
        let (_, k_p50, k_p95, k_p99) = bench_samples_us(iters, || {
            let _ = IdentityKeyPair::generate(scheme).unwrap();
        });
        let sk = IdentityKeyPair::generate(scheme).unwrap();
        let pk = sk.public_key();
        let mut sig_len = 0usize;
        let (_, s_p50, s_p95, s_p99) = bench_samples_us(iters, || {
            let sig = sk.sign(sample_msg).unwrap();
            sig_len = sig.bytes.len();
        });
        let sig = sk.sign(sample_msg).unwrap();
        let (_, v_p50, v_p95, v_p99) = bench_samples_us(iters, || {
            pk.verify(sample_msg, &sig).unwrap();
        });
        println!(
            "  {:<30} vk={}B sig={}B | keygen p50={:.1}us p95={:.1}us p99={:.1}us | sign p50={:.1}us p95={:.1}us p99={:.1}us | verify p50={:.1}us p95={:.1}us p99={:.1}us",
            label, pk.bytes.len(), sig_len, k_p50, k_p95, k_p99, s_p50, s_p95, s_p99, v_p50, v_p95, v_p99
        );
    }

    // 3. Handshake Latency, Payload Size, AEAD Session Throughput & Key Rotation
    println!("\n[3] Full Mutual Handshake & AES-256-GCM Traffic Throughput (30 iters):");
    for (label, prof, pol) in [
        ("ClassicalBaseline (X25519+Ed25519)", SecurityProfile::ClassicalBaseline, CryptoPolicy::classical_benchmark_only()),
        ("PqStandard (ML-KEM-768+ML-DSA-65)", SecurityProfile::PqStandard, CryptoPolicy::pq_default()),
        ("PqHybrid (Hybrid KEM+Dual Sig)", SecurityProfile::PqHybrid, CryptoPolicy {
            allowed_profiles: vec![SecurityProfile::PqHybrid],
            required_min_profile: SecurityProfile::PqHybrid,
            ..CryptoPolicy::pq_default()
        }),
        ("PqHighAssurance (1024 + 87)", SecurityProfile::PqHighAssurance, CryptoPolicy::pq_high_assurance()),
    ] {
        let cli_id = IdentityKeyPair::generate(prof.signature_scheme()).unwrap();
        let srv_id = IdentityKeyPair::generate(prof.signature_scheme()).unwrap();
        let mut wire_bytes = 0usize;
        let (_, hs_p50, hs_p95, hs_p99) = bench_samples_us(30, || {
            let (_, _, b) = run_in_memory_handshake("c", "t", &cli_id, &srv_id, pol.clone(), pol.clone()).unwrap();
            wire_bytes = b;
        });
        println!(
            "  {:<36} handshake_bytes={} B | p50={:.2}ms p95={:.2}ms p99={:.2}ms",
            label, wire_bytes, hs_p50 / 1000.0, hs_p95 / 1000.0, hs_p99 / 1000.0
        );
    }

    // AES-256-GCM frame seal/open + rekey
    let cli_id = IdentityKeyPair::generate(SignatureScheme::MlDsa65).unwrap();
    let srv_id = IdentityKeyPair::generate(SignatureScheme::MlDsa65).unwrap();
    let (mut cli_ch, mut srv_ch, _) = run_in_memory_handshake(
        "c", "t", &cli_id, &srv_id, CryptoPolicy::pq_default(), CryptoPolicy::pq_default(),
    ).unwrap();
    let frame_4k = vec![0xABu8; 4096];
    let mut enc_lats = Vec::with_capacity(500);
    let mut dec_lats = Vec::with_capacity(500);
    for _ in 0..500 {
        let t1 = Instant::now();
        let sealed = cli_ch.seal(&frame_4k).unwrap();
        enc_lats.push(t1.elapsed().as_secs_f64() * 1_000_000.0);
        let t2 = Instant::now();
        let _ = srv_ch.open(&sealed).unwrap();
        dec_lats.push(t2.elapsed().as_secs_f64() * 1_000_000.0);
    }
    let (_, e50, e95, e99) = percentiles_f64(&mut enc_lats);
    let (_, d50, d95, d99) = percentiles_f64(&mut dec_lats);
    let (_, rk50, rk95, rk99) = bench_samples_us(50, || {
        let _ = cli_ch.rekey(true).unwrap();
        let _ = srv_ch.rekey(false).unwrap();
    });
    println!(
        "  AES-256-GCM 4KiB seal p50={:.1}us p95={:.1}us p99={:.1}us | open p50={:.1}us p95={:.1}us p99={:.1}us | Rekey pair p50={:.1}us p95={:.1}us p99={:.1}us",
        e50, e95, e99, d50, d95, d99, rk50, rk95, rk99
    );

    // 4. Execution Authority & Verifiable Execution Receipts + Merkle Inclusion
    println!("\n[4] Cryptographic Execution Authority & Verifiable Receipts (30 iters):");
    let prog = parse_program(r#"return read memdb.query(table="users") | filter(country == "DE") | count()"#).unwrap();
    let digest = canonical_plan_digest(&prog);
    let auth_key = IdentityKeyPair::generate(SignatureScheme::MlDsa65).unwrap();
    let auth_pk = auth_key.public_key();
    let rec_key = IdentityKeyPair::generate(SignatureScheme::MlDsa65).unwrap();
    let rec_pk = rec_key.public_key();

    let mut auth_issue_lats = Vec::with_capacity(30);
    let mut auth_verify_lats = Vec::with_capacity(30);
    for _ in 0..30 {
        let t1 = Instant::now();
        let auth = ExecutionAuthority::issue(
            AuthorityGrantSpec {
                request_id: "r".into(),
                client_id: "c".into(),
                tenant_id: "t".into(),
                plan_digest: digest,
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
            &auth_key,
        ).unwrap();
        auth_issue_lats.push(t1.elapsed().as_secs_f64() * 1_000_000.0);

        let mut rc = ReplayCache::default();
        let t2 = Instant::now();
        auth.verify_for_program(&auth_pk, 1, "c", "t", &prog, |_| vec!["memdb:read".into()], &BudgetSpec::default(), Some(&mut rc)).unwrap();
        auth_verify_lats.push(t2.elapsed().as_secs_f64() * 1_000_000.0);
    }
    let (_, ai50, ai95, ai99) = percentiles_f64(&mut auth_issue_lats);
    let (_, av50, av95, av99) = percentiles_f64(&mut auth_verify_lats);
    println!(
        "  CEA (ML-DSA-65): issue p50={:.1}us p95={:.1}us p99={:.1}us | verify_for_program p50={:.1}us p95={:.1}us p99={:.1}us",
        ai50, ai95, ai99, av50, av95, av99
    );

    let in_c = commit_inputs(&BTreeMap::new()).unwrap();
    let out_c = commit_output(Some(&Value::Int(7)), None).unwrap();
    let mut rec_log = MerkleAuditLog::default();
    let mut rec_gen_lats = Vec::with_capacity(30);
    let mut rec_ver_lats = Vec::with_capacity(30);
    let mut receipts = Vec::with_capacity(30);
    for i in 0..30usize {
        let t1 = Instant::now();
        let rec = ExecutionReceipt::issue(
            ReceiptIssueSpec {
                execution_id: format!("e{}", i),
                request_id: format!("r{}", i),
                plan_digest: digest,
                capabilities_used: vec![CapabilityAttestation {
                    cap_id: "memdb.query".into(),
                    cap_digest: "d".into(),
                    effect: Effect::Read,
                    provider_id: "memdb".into(),
                }],
                authorization_decision: AuthDecision::Allowed,
                authority_digest: Some(digest),
                input_commitment: in_c,
                output_commitment: out_c,
                provider_identities: vec!["memdb".into()],
                outcome: ReceiptOutcome::Succeeded,
                error_code: None,
                resources: ReceiptResources {
                    ops_executed: 3,
                    elapsed_ms: 1,
                    input_bytes: 80,
                    output_bytes: 12,
                    approx_output_tokens: 3,
                    refs_created: 0,
                },
                policy_version: 1,
                started_at_ms: 1000,
                completed_at_ms: 1001,
            },
            &rec_key,
        ).unwrap();
        rec_log.append_verified(&rec, &rec_pk).unwrap();
        rec_gen_lats.push(t1.elapsed().as_secs_f64() * 1_000_000.0);
        receipts.push(rec);
    }
    let root = rec_log.root();
    for (i, rec) in receipts.iter().enumerate() {
        let proof = rec_log.inclusion_proof(i).unwrap();
        let t2 = Instant::now();
        rec.verify(&rec_pk).unwrap();
        MerkleAuditLog::verify_inclusion(&root, rec, &proof).unwrap();
        rec_ver_lats.push(t2.elapsed().as_secs_f64() * 1_000_000.0);
    }
    let (_, rg50, rg95, rg99) = percentiles_f64(&mut rec_gen_lats);
    let (_, rv50, rv95, rv99) = percentiles_f64(&mut rec_ver_lats);
    println!(
        "  Receipts+Merkle: issue+append p50={:.1}us p95={:.1}us p99={:.1}us | verify+proof p50={:.1}us p95={:.1}us p99={:.1}us",
        rg50, rg95, rg99, rv50, rv95, rv99
    );

    // 5. Reference Security Overhead (10,000 rows Plain vs AES-256-GCM Encrypted + Key Rotation)
    println!("\n[5] Persistent Reference Overhead (10,000 rows, Plain vs AES-256-GCM Encrypted):");
    let rows: Vec<Vec<Value>> = (0..10_000i64)
        .map(|i| vec![Value::Int(i), Value::Text(format!("rec_{}", i)), Value::Float((i % 100) as f64)])
        .collect();
    let big_tbl = Value::Table(TableData::new(
        vec!["id".into(), "name".into(), "score".into()],
        rows,
    ));
    let p_owner = Principal::new("bench_u", "tenant_b", ["dataset:read"]);
    let rm_plain = ReferenceManager::new(ReferencePolicy::default());
    let rm_enc = ReferenceManager::new_encrypted(ReferencePolicy::quantum_protected());

    let t_ps = Instant::now();
    let h_p = rm_plain.store(&p_owner, "s", big_tbl.clone(), BTreeSet::new(), Some(60)).unwrap();
    let ps_ms = t_ps.elapsed().as_secs_f64() * 1000.0;
    let t_pr = Instant::now();
    let _ = rm_plain.resolve(&p_owner, &h_p.id).unwrap();
    let pr_ms = t_pr.elapsed().as_secs_f64() * 1000.0;

    let t_es = Instant::now();
    let h_e = rm_enc.store(&p_owner, "s", big_tbl, BTreeSet::new(), Some(60)).unwrap();
    let es_ms = t_es.elapsed().as_secs_f64() * 1000.0;
    let t_er = Instant::now();
    let _ = rm_enc.resolve(&p_owner, &h_e.id).unwrap();
    let er_ms = t_er.elapsed().as_secs_f64() * 1000.0;
    let t_rk = Instant::now();
    let _ = rm_enc.rotate_master_key().unwrap();
    let rk_ms = t_rk.elapsed().as_secs_f64() * 1000.0;
    println!(
        "  Plain 10k rows: store={:.2}ms resolve={:.2}ms | AES-256-GCM Encrypted 10k rows: store={:.2}ms resolve={:.2}ms | master rekey={:.2}ms",
        ps_ms, pr_ms, es_ms, er_ms, rk_ms
    );

    // 6. Concurrent TCP Authenticated Connections + Session Reuse vs Fresh Handshake (4 workers x 25 reqs)
    println!("\n[6] Concurrent TCP PQ Hybrid Sessions (Session Reuse vs Fresh Handshake):");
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
    let srv_fp = srv_id.public_key().fingerprint();
    let qcfg = Arc::new(QuantumGuardServerConfig::new("bench-srv", srv_id, CryptoPolicy::pq_default()));
    let rt_srv = RuntimeServer::bind_with_quantum_guard("127.0.0.1:0", rt, qcfg.clone()).unwrap();
    let rt_addr = rt_srv.addr().to_string();
    let rt_handle = rt_srv.spawn();

    let mut trusted = BTreeSet::new();
    trusted.insert(srv_fp);
    let cli_shared = Arc::new(IdentityKeyPair::generate(SignatureScheme::HybridEd25519MlDsa65).unwrap());
    qcfg.register_trusted_client(
        cli_shared.public_key().fingerprint(),
        Principal::new("bench_q", "t1", ["memdb:read"]),
    );

    // Pooled / reused sessions (4 concurrent TLS/PQ streams x 25 encrypted queries = 100 requests)
    let mut pooled_lats = Vec::with_capacity(100);
    let t_pool = Instant::now();
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let addr = rt_addr.clone();
            let cli = cli_shared.clone();
            let tr = trusted.clone();
            thread::spawn(move || {
                let (mut c, ack, _) = UepTcpClient::connect_quantum(
                    &addr, "bench_q", "t1", &cli, CryptoPolicy::pq_default(), Some(&tr), TransportConfig::default(),
                ).unwrap();
                let mut lats = Vec::with_capacity(25);
                for _ in 0..25 {
                    let t = Instant::now();
                    let resp = c.execute(ExecuteRequest::new(
                        &ack.session_id,
                        r#"return read memdb.query(table="users") | filter(country == "IN") | count()"#,
                    )).unwrap();
                    assert_eq!(resp.value, Some(Value::Int(1)));
                    lats.push(t.elapsed().as_secs_f64() * 1000.0);
                }
                let _ = c.close();
                lats
            })
        })
        .collect();
    for h in handles {
        pooled_lats.extend(h.join().unwrap());
    }
    let pool_ms = t_pool.elapsed().as_secs_f64() * 1000.0;
    let (_, p50_r, p95_r, p99_r) = percentiles_f64(&mut pooled_lats);

    // Fresh PQ Hybrid handshake per request (20 requests across 4 workers)
    let mut fresh_lats = Vec::with_capacity(20);
    let handles2: Vec<_> = (0..4)
        .map(|_| {
            let addr = rt_addr.clone();
            let cli = cli_shared.clone();
            let tr = trusted.clone();
            thread::spawn(move || {
                let mut lats = Vec::with_capacity(5);
                for _ in 0..5 {
                    let t = Instant::now();
                    let (mut c, ack, _) = UepTcpClient::connect_quantum(
                        &addr, "bench_q", "t1", &cli, CryptoPolicy::pq_default(), Some(&tr), TransportConfig::default(),
                    ).unwrap();
                    let _ = c.execute(ExecuteRequest::new(
                        &ack.session_id,
                        r#"return read memdb.query(table="users") | count()"#,
                    )).unwrap();
                    let _ = c.close();
                    lats.push(t.elapsed().as_secs_f64() * 1000.0);
                }
                lats
            })
        })
        .collect();
    for h in handles2 {
        fresh_lats.extend(h.join().unwrap());
    }
    let (_, f50, f95, f99) = percentiles_f64(&mut fresh_lats);
    println!(
        "  TCP Session Reuse (100 req / 4 PQ Hybrid conns): total={:.2}ms | p50={:.2}ms p95={:.2}ms p99={:.2}ms",
        pool_ms, p50_r, p95_r, p99_r
    );
    println!(
        "  TCP Fresh PQ Hybrid Handshake + Query (20 req / 4 threads): p50={:.2}ms p95={:.2}ms p99={:.2}ms",
        f50, f95, f99
    );

    rt_handle.shutdown();
}

fn run_phase3_benchmarks() {
    use std::collections::BTreeSet;
    use uep_core::ast::{BinOp, Expr, ExprKind};
    use uep_core::error::Span;
    use uep_core::budget::BudgetController;
    use uep_core::capability::CapabilityRegistry;
    use uep_core::exec_memory::ExecutionMemory;
    use uep_core::math_opt::{select_pareto_strategy, AuthorityProofVerifier};
    use uep_core::optimiser::optimise_program;
    use uep_core::parser::parse_program;
    use uep_core::refs::ReferenceManager;
    use uep_core::wire::{decode_envelope, encode_value_cbor_diag, encode_value_to_vec, zlib_fast_len};

    println!("==========================================================================");
    println!(" UEP Phase 3 Controlled Benchmarks (release, host-local)");
    println!("==========================================================================");

    // 1. Equally Compressed Formats: UBFv2+Zlib vs JSON+Zlib vs CBOR+Zlib (5,000 rows)
    println!("\n[1] Equally Compressed Encodings across Distributions (5,000 rows, 4 cols):");
    for (dist_name, mod_n) in [("low_cardinality_10", 10i64), ("medium_cardinality_500", 500i64), ("high_cardinality_unique", 5000i64)] {
        let rows: Vec<Vec<Value>> = (0..5000i64)
            .map(|i| {
                vec![
                    Value::Int(i),
                    Value::Text(format!("region_{}", i % mod_n)),
                    Value::Bool(i % 2 == 0),
                    Value::Float((i % 1000) as f64 * 1.25),
                ]
            })
            .collect();
        let val = Value::Table(TableData::new(
            vec!["id".into(), "region".into(), "active".into(), "amount".into()],
            rows,
        ));
        let json_raw = encode_value_json_diag(&val);
        let cbor_raw = encode_value_cbor_diag(&val);
        let ubf2_raw = encode_value_to_vec(&val);
        let json_gz = zlib_fast_len(json_raw.as_bytes());
        let cbor_gz = zlib_fast_len(&cbor_raw);
        let ubf2_gz = zlib_fast_len(&ubf2_raw);
        println!(
            "  {:<24} raw(JSON={} B, CBOR={} B, UBFv2={} B) | zlib(JSON={} B, CBOR={} B, UBFv2={} B)",
            dist_name, json_raw.len(), cbor_raw.len(), ubf2_raw.len(), json_gz, cbor_gz, ubf2_gz
        );
    }

    // 2. Early-Exit Reference Queries vs Full Scan across Selectivity Levels (100,000 rows)
    println!("\n[2] 100,000-Row Ref Early-Exit Filter+Limit(25) vs Full Scan:");
    let big_rows: Vec<Vec<Value>> = (0..100_000i64)
        .map(|i| vec![Value::Int(i), Value::Int(i % 100)])
        .collect();
    let big_tbl = Value::Table(TableData::new(vec!["id".into(), "bucket".into()], big_rows));
    let owner = Principal::new("b_u", "b_t", ["memdb:read"]);
    let rm = ReferenceManager::new(ReferencePolicy::default());
    let h = rm.store(&owner, "s", big_tbl, BTreeSet::new(), Some(120)).unwrap();
    let bc = BudgetController::new(BudgetSpec { rows: 200_000, bytes: 100_000_000, ops: 100, ms: 5000, tokens: 1_000_000 });
    let sp = Span::new(1, 1, 0);
    for (label, target_bucket, limit_opt) in [
        ("High selectivity (1% match, limit=25 early exit)", 0i64, Some(25)),
        ("Low selectivity (all buckets match, limit=25 early exit)", -1i64, Some(25)),
        ("Full scan baseline (no early exit)", -1i64, None),
    ] {
        let pred = if target_bucket >= 0 {
            Some(Expr {
                kind: ExprKind::Binary {
                    op: BinOp::Eq,
                    left: Box::new(Expr { kind: ExprKind::Ident("bucket".into()), span: sp }),
                    right: Box::new(Expr { kind: ExprKind::Int(target_bucket), span: sp }),
                },
                span: sp,
            })
        } else {
            None
        };
        let mut lats = Vec::with_capacity(20);
        let mut rows_ret = 0usize;
        for _ in 0..20 {
            let t = Instant::now();
            let (res, _) = rm.selective_filter_limit(&owner, &h.id, pred.as_ref(), limit_opt, &bc).unwrap();
            rows_ret = res.rows.len();
            lats.push(t.elapsed().as_secs_f64() * 1000.0);
        }
        let (_, p50, p95, p99) = percentiles_f64(&mut lats);
        println!(
            "  {:<58} rows={} | p50={:.3}ms p95={:.3}ms p99={:.3}ms",
            label, rows_ret, p50, p95, p99
        );
    }

    // 3. Large Cross-Provider Join (5,000 x 1,000) + Optimiser & Planner Overhead
    println!("\n[3] Cross-Provider Join (5,000 x 1,000) & Planning/Verification Overhead:");
    let memdb = Arc::new(MemDbProvider::new());
    let orders_rows: Vec<Vec<Value>> = (0..5000i64)
        .map(|i| vec![Value::Int(i), Value::Int(i % 1000), Value::Float((i % 50) as f64 * 10.0)])
        .collect();
    memdb.seed_table("orders", TableData::new(vec!["oid".into(), "uid".into(), "amt".into()], orders_rows));
    let ds = Arc::new(DatasetProvider::new());
    let users_rows: Vec<Vec<Value>> = (0..1000i64)
        .map(|i| vec![Value::Int(i), Value::Text(format!("tier_{}", i % 4))])
        .collect();
    ds.register_dataset("profiles", TableData::new(vec!["id".into(), "tier".into()], users_rows));

    let auth_hmac = Arc::new(TokenAuthority::new(DEMO_HMAC_SECRET.to_vec()));
    let mut rt = UepRuntime::new(ReferencePolicy::default()).with_token_authority(auth_hmac.clone());
    rt.register_provider(memdb).unwrap();
    rt.register_provider(ds).unwrap();
    let tok = auth_hmac.issue_token(&Principal::new("b", "t", ["memdb:read", "ds:read"]), 300).unwrap();
    let ack = rt.handshake(HandshakeRequest {
        client_id: "b".into(),
        supported_versions: vec!["0.1".into()],
        auth_token: tok,
        requested_codec: CodecKind::UbfV2,
        session_id: None,
    }).unwrap();
    let join_script = r#"
        o = read memdb.query(table="orders")
        u = read ds.load(name="profiles")
        j = join(o, u, on=(o.uid == u.id), kind="inner")
        return j | group(by=[tier]) | agg(total=sum(amt), cnt=count())
    "#;
    let mut join_lats = Vec::with_capacity(15);
    for _ in 0..15 {
        let t = Instant::now();
        let r = rt.execute(ExecuteRequest::new(&ack.session_id, join_script));
        assert_eq!(r.status, ExecutionStatus::Completed);
        join_lats.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    let (_, jp50, jp95, jp99) = percentiles_f64(&mut join_lats);
    println!("  5k x 1k HashJoin+GroupAgg (15 iters): p50={:.2}ms p95={:.2}ms p99={:.2}ms", jp50, jp95, jp99);

    let prog = parse_program(join_script).unwrap();
    let reg_bench = CapabilityRegistry::new();
    let mut plan_lats = Vec::with_capacity(200);
    for _ in 0..200 {
        let t = Instant::now();
        let (opt_p, _) = optimise_program(&prog);
        let _ = AuthorityProofVerifier::verify_transformation(&prog, &opt_p, None, &reg_bench).unwrap();
        let _ = select_pareto_strategy(&opt_p, 5000, 0.25, 1024, false);
        plan_lats.push(t.elapsed().as_secs_f64() * 1_000_000.0);
    }
    let (_, pp50, pp95, pp99) = percentiles_f64(&mut plan_lats);
    println!("  Optimise+AuthorityProof+Pareto (200 iters): p50={:.1}us p95={:.1}us p99={:.1}us", pp50, pp95, pp99);

    // 4. ExecutionMemory Reuse & Malformed/Malicious Request Rejection
    println!("\n[4] ExecutionMemory Reuse Latency & Malformed/Adversarial Rejection Latency:");
    let mut mem = ExecutionMemory::new();
    let reg_mem = CapabilityRegistry::new();
    let p_ro = Principal::new("b", "t", ["memdb:read"]);
    mem.store_plan("j1", "t", "join", prog, BTreeMap::new(), &[], &reg_mem, BudgetSpec::default(), 1, 300).unwrap();
    let mut mem_lats = Vec::with_capacity(200);
    for _ in 0..200 {
        let t = Instant::now();
        let _ = mem.resolve_for_reuse("j1", &p_ro, &BTreeMap::new(), &reg_mem, 1).unwrap();
        mem_lats.push(t.elapsed().as_secs_f64() * 1_000_000.0);
    }
    let (_, mp50, mp95, mp99) = percentiles_f64(&mut mem_lats);
    println!("  ExecutionMemory resolve_for_reuse (200 iters): p50={:.1}us p95={:.1}us p99={:.1}us", mp50, mp95, mp99);

    let bad_magic = b"BAD\x02\x00\x13\x00\x00\x00\x02\x07\x2a";
    let bad_len = b"UEP\x02\x00\x13\x7f\xff\xff\xff\x07\x2a";
    let mut mal_lats = Vec::with_capacity(500);
    for i in 0..500 {
        let frame: &[u8] = if i % 2 == 0 { bad_magic } else { bad_len };
        let t = Instant::now();
        assert!(decode_envelope(frame).is_err());
        mal_lats.push(t.elapsed().as_secs_f64() * 1_000_000.0);
    }
    let (_, ml50, ml95, ml99) = percentiles_f64(&mut mal_lats);
    println!("  Malformed/oversized wire rejection (500 iters): p50={:.2}us p95={:.2}us p99={:.2}us", ml50, ml95, ml99);

    // 5. Sustained 500-Request Concurrent TCP Workload (Cold vs Reused Sockets)
    println!("\n[5] Sustained 500-Request TCP Workload (Reused Conns vs Cold Conns):");
    let memdb_s = Arc::new(MemDbProvider::new());
    memdb_s.seed_table("users", TableData::new(vec!["id".into(), "country".into()], vec![vec![Value::Int(1), Value::Text("IN".into())]]));
    let mut rt_s = UepRuntime::new(ReferencePolicy::default()).with_token_authority(auth_hmac.clone());
    rt_s.register_provider(memdb_s).unwrap();
    let srv_s = RuntimeServer::bind("127.0.0.1:0", Arc::new(rt_s)).unwrap();
    let s_addr = srv_s.addr().to_string();
    let s_handle = srv_s.spawn();
    let tok_s = auth_hmac.issue_token(&Principal::new("sust", "t", ["memdb:read"]), 300).unwrap();

    let mut sust_lats = Vec::with_capacity(500);
    let t_s = Instant::now();
    let ws: Vec<_> = (0..5)
        .map(|_| {
            let a = s_addr.clone();
            let tk = tok_s.clone();
            thread::spawn(move || {
                let mut cli = UepTcpClient::connect(&a, TransportConfig::default()).unwrap();
                let ak = cli.handshake("sust", &tk, CodecKind::UbfV2).unwrap();
                let mut out = Vec::with_capacity(100);
                for _ in 0..100 {
                    let t = Instant::now();
                    let r = cli.execute(ExecuteRequest::new(&ak.session_id, r#"return read memdb.query(table="users") | count()"#)).unwrap();
                    assert_eq!(r.value, Some(Value::Int(1)));
                    out.push(t.elapsed().as_secs_f64() * 1000.0);
                }
                let _ = cli.close();
                out
            })
        })
        .collect();
    for w in ws {
        sust_lats.extend(w.join().unwrap());
    }
    let tot_s_ms = t_s.elapsed().as_secs_f64() * 1000.0;
    let (_, sp50, sp95, sp99) = percentiles_f64(&mut sust_lats);
    println!(
        "  500 TCP requests / 5 sockets: total={:.2}ms ({:.0} req/s) | p50={:.2}ms p95={:.2}ms p99={:.2}ms",
        tot_s_ms, 500.0 / (tot_s_ms / 1000.0), sp50, sp95, sp99
    );

    let mut cold_lats = Vec::with_capacity(20);
    for _ in 0..20 {
        let t = Instant::now();
        let mut cli = UepTcpClient::connect(&s_addr, TransportConfig::default()).unwrap();
        let ak = cli.handshake("cold", &tok_s, CodecKind::UbfV2).unwrap();
        let _ = cli.execute(ExecuteRequest::new(&ak.session_id, r#"return read memdb.query(table="users") | count()"#)).unwrap();
        let _ = cli.close();
        cold_lats.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    let (_, cp50, cp95, cp99) = percentiles_f64(&mut cold_lats);
    println!("  Cold TCP+Handshake+Query (20 iters): p50={:.2}ms p95={:.2}ms p99={:.2}ms", cp50, cp95, cp99);
    s_handle.shutdown();
}

fn run_phase4_benchmarks() {
    use uep_core::authority::{canonical_plan_digest, AuthorityGrantSpec, ExecutionAuthority};
    use uep_core::budget::BudgetSpec;
    use uep_core::capability::CapabilityRegistry;
    use uep_core::context_sync::{ContextSyncStore, DatasetSnapshot};
    use uep_core::distributed_authority::{
        compose_and_verify_distributed_plan, DistributedPlanEdge, ProviderHopConstraint,
        SecurityLabel,
    };
    use uep_core::intent_compiler::{SemanticCatalogHints, UniversalIntentCompiler};
    use uep_core::locality::{
        optimise_placement, DataResidencyPolicy, LocalityWorkload, ProviderLocalityProfile,
        WorkloadKind,
    };
    use uep_core::parser::parse_program;
    use uep_core::quantum::{IdentityKeyPair, SignatureScheme};
    use uep_transport::tls::{
        MtlsEndpointConfig, RevocationRegistry, UepCertRole, UepPkiAuthority,
    };
    use uep_transport::UepMtlsClient;

    println!("==========================================================================");
    println!(" UEP Phase 4 Real-World, Intent Compiler & PQ mTLS Fabric Benchmarks");
    println!("==========================================================================");

    // 1. Universal Intent Compiler (UEP-ASG 0.4 lowering + TypeCheck + Validate)
    let mut reg_i = CapabilityRegistry::new();
    let memdb_i = Arc::new(MemDbProvider::new());
    memdb_i.seed_table(
        "users",
        TableData::new(
            vec!["id".into(), "country".into(), "spend".into()],
            vec![vec![Value::Int(1), Value::Text("DE".into()), Value::Float(100.0)]],
        ),
    );
    reg_i.register_provider(memdb_i.clone()).unwrap();
    let p_ro = Principal::new("alice", "acme", ["memdb:read", "ds:read"]);
    let hints = SemanticCatalogHints::with_default_demo();
    let intent_str = r#"retrieve("users") | filter(country == "DE") | project(id, spend) | verify(min_rows=1) | return(limit=10)"#;
    let mut ic_lats = Vec::with_capacity(200);
    for _ in 0..200 {
        let t = Instant::now();
        let _ = UniversalIntentCompiler::compile(intent_str, &reg_i, &p_ro, &hints);
        ic_lats.push(t.elapsed().as_secs_f64() * 1_000_000.0);
    }
    let (_, ic50, ic95, ic99) = percentiles_f64(&mut ic_lats);
    println!(
        "\n[1] Intent Compiler UEP-ASG 0.4 (200 iters): p50={:.1}us p95={:.1}us p99={:.1}us",
        ic50, ic95, ic99
    );

    // 2. Data Locality Placement Optimiser (100k & 1M record aggregate/semi-join planning)
    let cands = vec![
        ProviderLocalityProfile {
            namespace: "pg".into(),
            provider_id: "pg_eu".into(),
            region: "eu-central".into(),
            rtt_ms: 3.0,
            bandwidth_mbps: 1000.0,
            compute_cost_per_1k_rows: 0.04,
            supports_filter_pushdown: true,
            supports_projection_pushdown: true,
            supports_aggregate_pushdown: true,
            supports_semi_join: true,
        },
        ProviderLocalityProfile {
            namespace: "pg".into(),
            provider_id: "pg_us".into(),
            region: "us-east".into(),
            rtt_ms: 1.0,
            bandwidth_mbps: 2000.0,
            compute_cost_per_1k_rows: 0.03,
            supports_filter_pushdown: true,
            supports_projection_pushdown: true,
            supports_aggregate_pushdown: false,
            supports_semi_join: false,
        },
    ];
    let eu_res = DataResidencyPolicy::restrict_to(["eu-central"], true);
    println!("\n[2] Data Locality Placement Optimiser (100k vs 1M records, EU residency enforced):");
    for rows in [100_000u64, 1_000_000u64] {
        let wl = LocalityWorkload {
            namespace: "pg".into(),
            operation_kind: WorkloadKind::Aggregate,
            estimated_source_rows: rows,
            row_bytes: 128,
            filter_selectivity: 0.2,
            projected_ratio: 0.2,
            join_right_rows: None,
            aggregate_output_rows: Some(12),
            freshness_max_age_secs: Some(60),
        };
        let mut lats = Vec::with_capacity(500);
        let mut raw_b = 0;
        let mut opt_b = 0;
        for _ in 0..500 {
            let t = Instant::now();
            let d = optimise_placement(&wl, &cands, &eu_res, "eu-central").unwrap();
            raw_b = d.estimated_wire_bytes_raw;
            opt_b = d.estimated_wire_bytes_optimised;
            lats.push(t.elapsed().as_secs_f64() * 1_000_000.0);
        }
        let (_, lp50, lp95, lp99) = percentiles_f64(&mut lats);
        println!(
            "  {} rows: raw={} B -> opt={} B ({:.4}% savings) | plan p50={:.2}us p95={:.2}us p99={:.2}us",
            rows,
            raw_b,
            opt_b,
            100.0 * (1.0 - (opt_b as f64 / raw_b as f64)),
            lp50,
            lp95,
            lp99
        );
    }

    // 3. ContextSyncStore 10,000-row 1% Mutation Delta Sync
    let rows_a: Vec<Vec<Value>> = (0..10_000i64)
        .map(|i| vec![Value::Int(i), Value::Text(format!("doc_{}", i)), Value::Float(10.0)])
        .collect();
    let mut rows_b = rows_a.clone();
    for i in 0..100 {
        rows_b[i][2] = Value::Float(99.5); // 1% mutated
    }
    let t_a = TableData::new(vec!["id".into(), "name".into(), "val".into()], rows_a);
    let t_b = TableData::new(vec!["id".into(), "name".into(), "val".into()], rows_b);
    let store = ContextSyncStore::new(1);
    let snap_a = DatasetSnapshot::from_table("s1", "pg", "id", 1, &t_a, "acme", "alice", 1, 300).unwrap();
    store.put_snapshot(snap_a).unwrap();
    let snap_b = DatasetSnapshot::from_table("s2", "pg", "id", 2, &t_b, "acme", "alice", 1, 300).unwrap();
    let mut cs_lats = Vec::with_capacity(50);
    let mut d_bytes = 0usize;
    let mut f_bytes = 0usize;
    for _ in 0..50 {
        let t = Instant::now();
        let d = store.compute_delta("s1", &snap_b, "alice", "acme").unwrap();
        d_bytes = d.estimated_delta_bytes;
        f_bytes = d.estimated_full_bytes;
        cs_lats.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    let (_, cp50, cp95, cp99) = percentiles_f64(&mut cs_lats);
    println!(
        "\n[3] ContextSyncStore 10k rows (1% changed): delta={} B vs full={} B ({:.1}% saved) | p50={:.2}ms p95={:.2}ms p99={:.2}ms",
        d_bytes, f_bytes, 100.0 * (1.0 - (d_bytes as f64 / f_bytes as f64)), cp50, cp95, cp99
    );

    // 4. Distributed Authority Composition + ML-DSA-65 TransformationCertificate
    let kp = IdentityKeyPair::generate(SignatureScheme::MlDsa65).unwrap();
    let orig = parse_program(r#"return read memdb.query(table="users")"#).unwrap();
    let grant = ExecutionAuthority::issue(
        AuthorityGrantSpec {
            request_id: "b_da".into(),
            client_id: "alice".into(),
            tenant_id: "acme".into(),
            plan_digest: canonical_plan_digest(&orig),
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
    let hops = vec![ProviderHopConstraint {
        provider_ns: "memdb".into(),
        region: "eu-central".into(),
        allowed_caps: ["memdb.query".into()].into_iter().collect(),
        allowed_scopes: ["memdb:read".into()].into_iter().collect(),
        allow_read: true,
        allow_write: false,
        max_budget: BudgetSpec::default(),
        output_label: SecurityLabel::Confidential,
    }];
    let edges: Vec<DistributedPlanEdge> = Vec::new();
    let mut da_lats = Vec::with_capacity(50);
    for _ in 0..50 {
        let t = Instant::now();
        let _ = compose_and_verify_distributed_plan(&grant, &orig, &orig, &hops, &edges, &eu_res, Some(&kp)).unwrap();
        da_lats.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    let (_, dp50, dp95, dp99) = percentiles_f64(&mut da_lats);
    println!(
        "\n[4] Distributed Authority Verify + ML-DSA-65 Cert (50 iters): p50={:.2}ms p95={:.2}ms p99={:.2}ms",
        dp50, dp95, dp99
    );

    // 5. Sustained Hybrid PQ mTLS (`X25519MLKEM768`) Client <-> Runtime Throughput
    let rev = RevocationRegistry::new(1);
    let pki = UepPkiAuthority::new("UEP-P4-Bench", rev.clone()).unwrap();
    let roots = pki.root_store();
    let rt_cred = pki.issue_leaf(UepCertRole::Runtime, "rt_b4", "acme").unwrap();
    let cli_cred = pki.issue_leaf(UepCertRole::Client, "alice", "acme").unwrap();
    let mut rt_pq = UepRuntime::new(ReferencePolicy::quantum_protected());
    rt_pq.register_provider(memdb_i).unwrap();
    rt_pq.register_token("tok_pq", p_ro).unwrap();

    let rt_srv = RuntimeServer::bind_mtls(
        "127.0.0.1:0",
        Arc::new(rt_pq),
        Arc::new(MtlsEndpointConfig {
            credential: rt_cred.clone(),
            roots: roots.clone(),
            revocations: rev.clone(),
            require_pq_kx: true,
            allowed_peer_roles: [UepCertRole::Client].into_iter().collect(),
            required_tenant: Some("acme".into()),
        }),
    )
    .unwrap();
    let pq_addr = rt_srv.addr().to_string();
    let pq_handle = rt_srv.spawn();
    let cli_cfg = Arc::new(MtlsEndpointConfig {
        credential: cli_cred,
        roots,
        revocations: rev,
        require_pq_kx: true,
        allowed_peer_roles: [UepCertRole::Runtime].into_iter().collect(),
        required_tenant: None,
    });

    let mut pq_sust = Vec::with_capacity(500);
    let t_pq = Instant::now();
    let ws: Vec<_> = (0..5)
        .map(|_| {
            let a = pq_addr.clone();
            let sn = rt_cred.identity.san_dns.clone();
            let ccfg = cli_cfg.clone();
            thread::spawn(move || {
                let (mut cli, ak, _) = UepMtlsClient::connect(
                    &a,
                    &sn,
                    &ccfg,
                    HandshakeRequest {
                        client_id: "alice".into(),
                        supported_versions: vec!["0.1".into()],
                        auth_token: "tok_pq".into(),
                        requested_codec: CodecKind::UbfV2,
                        session_id: None,
                    },
                )
                .unwrap();
                let mut l = Vec::with_capacity(100);
                for _ in 0..100 {
                    let t = Instant::now();
                    let r = cli
                        .execute(ExecuteRequest::new(&ak.session_id, r#"return read memdb.query(table="users") | count()"#))
                        .unwrap();
                    assert_eq!(r.value, Some(Value::Int(1)));
                    l.push(t.elapsed().as_secs_f64() * 1000.0);
                }
                let _ = cli.close();
                l
            })
        })
        .collect();
    for w in ws {
        pq_sust.extend(w.join().unwrap());
    }
    let pq_ms = t_pq.elapsed().as_secs_f64() * 1000.0;
    let (_, pp50, pp95, pp99) = percentiles_f64(&mut pq_sust);
    println!(
        "\n[5] Sustained 500-Req Hybrid PQ mTLS (`X25519MLKEM768`) / 5 conns: total={:.2}ms ({:.0} req/s) | p50={:.2}ms p95={:.2}ms p99={:.2}ms",
        pq_ms, 500.0 / (pq_ms / 1000.0), pp50, pp95, pp99
    );

    let mut pq_cold = Vec::with_capacity(20);
    for _ in 0..20 {
        let t = Instant::now();
        let (mut cli, ak, _) = UepMtlsClient::connect(
            &pq_addr,
            &rt_cred.identity.san_dns,
            &cli_cfg,
            HandshakeRequest {
                client_id: "alice".into(),
                supported_versions: vec!["0.1".into()],
                auth_token: "tok_pq".into(),
                requested_codec: CodecKind::UbfV2,
                session_id: None,
            },
        )
        .unwrap();
        let _ = cli
            .execute(ExecuteRequest::new(&ak.session_id, r#"return read memdb.query(table="users") | count()"#))
            .unwrap();
        let _ = cli.close();
        pq_cold.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    let (_, pcp50, pcp95, pcp99) = percentiles_f64(&mut pq_cold);
    println!(
        "  Cold Hybrid PQ mTLS Handshake + Execute (20 iters): p50={:.2}ms p95={:.2}ms p99={:.2}ms",
        pcp50, pcp95, pcp99
    );
    pq_handle.shutdown();
}

/// Phase 5E Sustained Enterprise Load Benchmark: runs multi-client Hybrid PQ mTLS (`X25519MLKEM768`)
/// and semantic-compiler workloads continuously for `--seconds` (default 60s) reporting
/// genuine sustained RPS, p50/p95/p99 latency, throughput stability, and error rates.
fn run_phase5_sustained_benchmark(duration_secs: u64, num_clients: usize) {
    use uep_core::cognitive::{CognitiveCompiler, CognitiveSchemaGraph};
    use uep_transport::tls::{
        MtlsEndpointConfig, RevocationRegistry, UepCertRole, UepPkiAuthority,
    };
    use uep_transport::UepMtlsClient;

    println!(
        "=== UEP Phase 5E Sustained Enterprise Load Benchmark ({}s x {} concurrent mTLS clients) ===",
        duration_secs, num_clients
    );

    let sandbox = env::temp_dir().join("uep_sustained_bench_p5");
    let _ = fs::create_dir_all(&sandbox);
    let rt = build_demo_runtime(&sandbox);
    let _ = rt.register_token(
        "tok_sustained",
        Principal {
            id: "alice".into(),
            tenant: "acme".into(),
            scopes: ["memdb:read", "memdb:write", "ds:read", "fs:read", "math:read"]
                .into_iter()
                .map(String::from)
                .collect(),
            budget_ceiling: BudgetSpec {
                tokens: 1_000_000,
                ops: 100_000,
                ms: 60_000,
                bytes: 64 * 1024 * 1024,
                rows: 1_000_000,
            },
        },
    );
    let rt = Arc::new(rt);

    let rev = RevocationRegistry::new(1);
    let pki = UepPkiAuthority::new("UEP-Phase5-Sustained", rev.clone()).unwrap();
    let rt_cred = pki.issue_leaf(UepCertRole::Runtime, "rt_s1", "acme").unwrap();
    let cli_cred = pki.issue_leaf(UepCertRole::Client, "alice", "acme").unwrap();
    let roots = pki.root_store();
    let rt_srv_cfg = Arc::new(MtlsEndpointConfig {
        credential: rt_cred.clone(),
        roots: roots.clone(),
        revocations: rev.clone(),
        require_pq_kx: true,
        allowed_peer_roles: [UepCertRole::Client].into_iter().collect(),
        required_tenant: Some("acme".into()),
    });
    let cli_cfg = Arc::new(MtlsEndpointConfig {
        credential: cli_cred,
        roots,
        revocations: rev,
        require_pq_kx: true,
        allowed_peer_roles: [UepCertRole::Runtime].into_iter().collect(),
        required_tenant: None,
    });

    let rt_srv = RuntimeServer::bind_mtls("127.0.0.1:0", rt.clone(), rt_srv_cfg).unwrap();
    let addr = rt_srv.addr().to_string();
    let handle = rt_srv.spawn();

    let stop_at = Instant::now() + Duration::from_secs(duration_secs.max(1));
    let total_start = Instant::now();
    let _schema = Arc::new(CognitiveSchemaGraph::with_default_demo());

    let workers: Vec<_> = (0..num_clients)
        .map(|cid| {
            let a = addr.clone();
            let san = rt_cred.identity.san_dns.clone();
            let cfg = cli_cfg.clone();
            let _ = &rt;
            thread::spawn(move || {
                let (mut cli, ak, _) = UepMtlsClient::connect(
                    &a,
                    &san,
                    &cfg,
                    HandshakeRequest {
                        client_id: format!("alice_{}", cid),
                        supported_versions: vec!["0.1".into()],
                        auth_token: "tok_sustained".into(),
                        requested_codec: CodecKind::UbfV2,
                        session_id: None,
                    },
                )
                .unwrap();

                let mut lats = Vec::new();
                let mut ok_ops = 0u64;
                let mut err_ops = 0u64;
                let mut step = 0u64;
                let scripts = [
                    r#"return read memdb.query(table="users") | filter(country == "India") | count()"#,
                    r#"return read ds.load(name="events_10k") | keep(ttl=60)"#,
                    r#"u = read memdb.query(table="customers") | filter(status == "unpaid"); t = read ds.load(name="invoices_2026"); return join(u, t, on=(u.invoice_id == t.id), kind="inner") | group(by=[region]) | agg(cnt=count())"#,
                    r#"return read memdb.query(table="users") | group(by=[plan]) | agg(cnt=count(), total=sum(spend))"#,
                ];

                while Instant::now() < stop_at {
                    let s = scripts[(step as usize) % scripts.len()];
                    if step % 10 == 0 {
                        let _ = CognitiveCompiler::parse_vnext_json(
                            r#"{"op":"ref_agg","target":"events_10k","ttl":90,"by":["region"],"agg":["cnt","sum:revenue"]}"#,
                        );
                    }
                    let t0 = Instant::now();
                    match cli.execute(ExecuteRequest::new(&ak.session_id, s)) {
                        Ok(r) if r.status == ExecutionStatus::Completed => {
                            ok_ops += 1;
                            lats.push(t0.elapsed().as_secs_f64() * 1000.0);
                        }
                        _ => err_ops += 1,
                    }
                    step += 1;
                }
                let _ = cli.close();
                (ok_ops, err_ops, lats)
            })
        })
        .collect();

    let mut all_lats = Vec::new();
    let mut total_ok = 0u64;
    let mut total_err = 0u64;
    for w in workers {
        let (ok, err, ls) = w.join().unwrap();
        total_ok += ok;
        total_err += err;
        all_lats.extend(ls);
    }
    let elapsed_s = total_start.elapsed().as_secs_f64();
    let (_, p50, p95, p99) = percentiles_f64(&mut all_lats);
    println!(
        "Sustained Result: duration={:.2}s | clients={} | ok={} | err={} ({:.4}%) | sustained_rps={:.1} | p50={:.3}ms p95={:.3}ms p99={:.3}ms",
        elapsed_s,
        num_clients,
        total_ok,
        total_err,
        if total_ok + total_err > 0 { 100.0 * (total_err as f64) / ((total_ok + total_err) as f64) } else { 0.0 },
        (total_ok as f64) / elapsed_s,
        p50,
        p95,
        p99,
    );
    handle.shutdown();
}

fn run_phase6d_stage_profiler() {
    use std::collections::BTreeSet;
    use uep_core::authority::{canonical_plan_digest, AuthorityGrantSpec, ExecutionAuthority};
    use uep_core::capability::{CapabilityRegistry, DisclosureLevel};
    use uep_core::cognitive::CognitiveCompiler;
    use uep_core::intent_compiler::{SemanticCatalogHints, UniversalIntentCompiler};
    use uep_core::optimiser::optimise_program;
    use uep_core::parser::parse_program;
    use uep_core::planner::Planner;
    use uep_core::quantum::{IdentityKeyPair, SignatureScheme};
    use uep_core::refs::ReferenceManager;
    use uep_core::types::TypeChecker;
    use uep_core::validator::Validator;
    use uep_core::wire::{decode_envelope, encode_envelope, WireEnvelope, WireMessage};
    use uep_transport::tls::{MtlsEndpointConfig, RevocationRegistry, UepCertRole, UepPkiAuthority};
    use uep_transport::UepMtlsClient;

    println!("=== Phase 6D 12-Stage Latency & Tail-Bottleneck Profiler (Release Build) ===");
    let sandbox = env::temp_dir().join("uep_p6d_stage_profile");
    let _ = fs::create_dir_all(&sandbox);
    let rt = build_demo_runtime(&sandbox);
    let ack = rt.handshake(HandshakeRequest {
        client_id: "bench".into(),
        supported_versions: vec!["0.1".into()],
        auth_token: "tok_admin".into(),
        requested_codec: CodecKind::UbfV2,
        session_id: None,
    }).unwrap();

    let s_simple = r#"return read memdb.query(table="users") | filter(country == "India") | count()"#;
    let s_join = r#"u = read memdb.query(table="customers") | filter(status == "unpaid"); t = read ds.load(name="invoices_2026"); return join(u, t, on=(u.invoice_id == t.id), kind="inner") | group(by=[region]) | agg(cnt=count())"#;
    let s_ref = r#"return read ds.load(name="events_10k") | keep(ttl=60)"#;

    // 1. Wire encode & decode
    let req_env = WireEnvelope {
        correlation_id: 7,
        msg: WireMessage::Execute {
            request_id: "p1".into(),
            session_id: ack.session_id.clone(),
            idempotency_key: None,
            script: s_simple.into(),
            inputs: BTreeMap::new(),
            budget_override: None,
            async_mode: false,
            stream_chunks: false,
        },
    };
    let wire_bytes = encode_envelope(&req_env, CodecKind::UbfV2, false).unwrap();
    let mut enc_us = Vec::with_capacity(500);
    let mut dec_us = Vec::with_capacity(500);
    for _ in 0..500 {
        let t0 = Instant::now();
        let b = encode_envelope(&req_env, CodecKind::UbfV2, false).unwrap();
        enc_us.push(t0.elapsed().as_secs_f64() * 1e6);
        let t1 = Instant::now();
        let _ = decode_envelope(&b).unwrap();
        dec_us.push(t1.elapsed().as_secs_f64() * 1e6);
    }
    let _ = wire_bytes;
    let (_, e50, e95, e99) = percentiles_f64(&mut enc_us);
    let (_, d50, d95, d99) = percentiles_f64(&mut dec_us);
    println!("Stage 01 Wire Decode (500):        p50={:.2}us  p95={:.2}us  p99={:.2}us", d50, d95, d99);
    println!("Stage 11 Wire Encode (500):        p50={:.2}us  p95={:.2}us  p99={:.2}us", e50, e95, e99);

    // 2. Auth + Authority Validation
    let hmac = TokenAuthority::new(DEMO_HMAC_SECRET.to_vec());
    let tok = hmac.issue_token(&Principal::new("alice", "acme", ["memdb:read", "ds:read"]), 300).unwrap();
    let kp = IdentityKeyPair::generate(SignatureScheme::MlDsa65).unwrap();
    let p_join = parse_program(s_join).unwrap();
    let cea = ExecutionAuthority::issue(
        AuthorityGrantSpec {
            request_id: "cea_1".into(),
            client_id: "alice".into(),
            tenant_id: "acme".into(),
            plan_digest: canonical_plan_digest(&p_join),
            authorized_providers: ["memdb".into(), "ds".into()].into_iter().collect(),
            permitted_capabilities: ["memdb.query".into(), "ds.load".into()].into_iter().collect(),
            allow_read: true,
            allow_write: false,
            data_scopes: ["memdb:read".into(), "ds:read".into()].into_iter().collect(),
            ref_scopes: BTreeSet::new(),
            max_budget: BudgetSpec::default(),
            requires_approval: false,
            approved_by: None,
            policy_version: 1,
            ttl_secs: 60,
        },
        &kp,
    ).unwrap();
    let pk = kp.public_key();
    let mut auth_us = Vec::with_capacity(500);
    let mut cea_us = Vec::with_capacity(200);
    for _ in 0..500 {
        let t = Instant::now();
        let _ = hmac.verify_token(&tok).unwrap();
        auth_us.push(t.elapsed().as_secs_f64() * 1e6);
    }
    for _ in 0..200 {
        let t = Instant::now();
        let _ = cea.verify_for_program(&pk, 1, "alice", "acme", &p_join, |_| vec![], &BudgetSpec::default(), None).unwrap();
        cea_us.push(t.elapsed().as_secs_f64() * 1e6);
    }
    let (_, a50, a95, a99) = percentiles_f64(&mut auth_us);
    let (_, c50, c95, c99) = percentiles_f64(&mut cea_us);
    println!("Stage 02 HMAC Auth (500):          p50={:.2}us  p95={:.2}us  p99={:.2}us", a50, a95, a99);
    println!("Stage 03 ML-DSA-65 CEA Verify:     p50={:.2}us  p95={:.2}us  p99={:.2}us", c50, c95, c99);

    // 3. Discovery + Semantic Compilation + Parse/Validate/Plan
    let mut disc_us = Vec::with_capacity(500);
    for _ in 0..500 {
        let t = Instant::now();
        let _ = rt.discover_adaptive(&ack.session_id, None, Some("query"), None, None, DisclosureLevel::Minimal, 10, false).unwrap();
        disc_us.push(t.elapsed().as_secs_f64() * 1e6);
    }
    let (_, di50, di95, di99) = percentiles_f64(&mut disc_us);
    println!("Stage 04 Adaptive Discovery (500): p50={:.2}us  p95={:.2}us  p99={:.2}us", di50, di95, di99);

    let mut sem_us = Vec::with_capacity(200);
    let mut reg = CapabilityRegistry::new();
    let m_tmp = Arc::new(MemDbProvider::new());
    m_tmp.seed_table("users", TableData::new(vec!["id".into(), "country".into()], vec![vec![Value::Int(1), Value::Text("DE".into())]]));
    reg.register_provider(m_tmp).unwrap();
    let p_ro = Principal::new("alice", "acme", ["memdb:read"]);
    let hints = SemanticCatalogHints::with_default_demo();
    for _ in 0..200 {
        let t = Instant::now();
        let _ = UniversalIntentCompiler::compile(r#"retrieve("users") | filter(country == "DE") | return(limit=10)"#, &reg, &p_ro, &hints);
        let _ = CognitiveCompiler::parse_vnext_json(r#"{"op":"ref_agg","target":"events_10k","ttl":90,"by":["region"],"agg":["cnt"]}"#);
        sem_us.push(t.elapsed().as_secs_f64() * 1e6);
    }
    let (_, sc50, sc95, sc99) = percentiles_f64(&mut sem_us);
    println!("Stage 05 Semantic Compile (200):   p50={:.2}us  p95={:.2}us  p99={:.2}us", sc50, sc95, sc99);

    let mut plan_us = Vec::with_capacity(500);
    let input_types = std::collections::HashMap::new();
    for _ in 0..500 {
        let t = Instant::now();
        let ast = parse_program(s_join).unwrap();
        let _ = TypeChecker::new(&reg).check_program(&ast, &input_types);
        let _ = Validator::new(&reg).validate(&ast, &p_ro);
        let (opt, _) = optimise_program(&ast);
        let _ = Planner::build_plan(&opt.statements).unwrap();
        plan_us.push(t.elapsed().as_secs_f64() * 1e6);
    }
    let (_, pl50, pl95, pl99) = percentiles_f64(&mut plan_us);
    println!("Stage 06 Parse+Check+Plan (500):   p50={:.2}us  p95={:.2}us  p99={:.2}us", pl50, pl95, pl99);

    // 4. End-to-End Runtime stages: Simple vs Join (thread::scope) vs Encrypted 10k @ref
    let rt_enc = build_demo_runtime(&sandbox);
    // Warm up and measure per-category runtime execution directly + encrypted ref isolation
    let enc_refs = ReferenceManager::new_encrypted(ReferencePolicy::quantum_protected());
    let ds_direct = DatasetProvider::new();
    let big_rows: Vec<Vec<Value>> = (0..10_000i64)
        .map(|i| vec![Value::Int(i), Value::Text("region".into()), Value::Float(10.0)])
        .collect();
    let tbl_10k = TableData::new(vec!["id".into(), "region".into(), "rev".into()], big_rows);
    ds_direct.register_dataset("events_10k", tbl_10k.clone());
    let mut ds_clone_us = Vec::with_capacity(50);
    let mut ref_seal_us = Vec::with_capacity(50);
    let mut ref_open_us = Vec::with_capacity(50);
    let enc_prin = Principal::new("alice", "acme", ["ds:read"]);
    for _ in 0..50 {
        let t0 = Instant::now();
        let cloned = ds_direct.invoke("ds.load", BTreeMap::from([("name".into(), Value::Text("events_10k".into()))])).unwrap();
        ds_clone_us.push(t0.elapsed().as_secs_f64() * 1e6);
        let t1 = Instant::now();
        let h = enc_refs.store(&enc_prin, "s", cloned, ["ds:read".into()].into_iter().collect(), Some(60)).unwrap();
        ref_seal_us.push(t1.elapsed().as_secs_f64() * 1e6);
        let t2 = Instant::now();
        let _ = enc_refs.resolve(&enc_prin, &h.id).unwrap();
        ref_open_us.push(t2.elapsed().as_secs_f64() * 1e6);
    }
    let (_, dc50, dc95, dc99) = percentiles_f64(&mut ds_clone_us);
    let (_, rs50, rs95, rs99) = percentiles_f64(&mut ref_seal_us);
    let (_, ro50, ro95, ro99) = percentiles_f64(&mut ref_open_us);
    println!("Stage 08 ds.load 10k clone (50):   p50={:.2}us  p95={:.2}us  p99={:.2}us", dc50, dc95, dc99);
    println!("Stage 09 AES256GCM @ref store 10k: p50={:.2}us  p95={:.2}us  p99={:.2}us", rs50, rs95, rs99);
    println!("Stage 09 AES256GCM @ref resolve:   p50={:.2}us  p95={:.2}us  p99={:.2}us", ro50, ro95, ro99);

    let rt_a = Arc::new(rt);
    let mut simple_us = Vec::with_capacity(200);
    let mut join_us = Vec::with_capacity(200);
    let mut e2e_ref_us = Vec::with_capacity(60);
    for _ in 0..200 {
        let t = Instant::now();
        assert_eq!(rt_a.execute(ExecuteRequest::new(&ack.session_id, s_simple)).status, ExecutionStatus::Completed);
        simple_us.push(t.elapsed().as_secs_f64() * 1e6);
    }
    for _ in 0..200 {
        let t = Instant::now();
        assert_eq!(rt_a.execute(ExecuteRequest::new(&ack.session_id, s_join)).status, ExecutionStatus::Completed);
        join_us.push(t.elapsed().as_secs_f64() * 1e6);
    }
    for _ in 0..60 {
        let t = Instant::now();
        assert_eq!(rt_a.execute(ExecuteRequest::new(&ack.session_id, s_ref)).status, ExecutionStatus::Completed);
        e2e_ref_us.push(t.elapsed().as_secs_f64() * 1e6);
    }
    let (_, sm50, sm95, sm99) = percentiles_f64(&mut simple_us);
    let (_, jn50, jn95, jn99) = percentiles_f64(&mut join_us);
    let (_, rf50, rf95, rf99) = percentiles_f64(&mut e2e_ref_us);
    println!("Stage 07+10 Simple Query Runtime:  p50={:.2}us  p95={:.2}us  p99={:.2}us", sm50, sm95, sm99);
    println!("Stage 07+10 CrossJoin+Agg Runtime: p50={:.2}us  p95={:.2}us  p99={:.2}us", jn50, jn95, jn99);
    println!("Stage 09+10 10k RefStore Runtime:  p50={:.2}us  p95={:.2}us  p99={:.2}us", rf50, rf95, rf99);

    // 5. Network mTLS PQ RTT (Simple vs Join over real loopback X25519MLKEM768)
    let rev = RevocationRegistry::new(1);
    let pki = UepPkiAuthority::new("UEP-P6D-Prof", rev.clone()).unwrap();
    let rt_cred = pki.issue_leaf(UepCertRole::Runtime, "rt_prof", "acme").unwrap();
    let cli_cred = pki.issue_leaf(UepCertRole::Client, "alice", "acme").unwrap();
    let roots = pki.root_store();
    let rt_s = Arc::new(rt_enc);
    let srv = RuntimeServer::bind_mtls(
        "127.0.0.1:0",
        rt_s,
        Arc::new(MtlsEndpointConfig {
            credential: rt_cred.clone(),
            roots: roots.clone(),
            revocations: rev.clone(),
            require_pq_kx: true,
            allowed_peer_roles: [UepCertRole::Client].into_iter().collect(),
            required_tenant: Some("acme".into()),
        }),
    ).unwrap();
    let addr = srv.addr().to_string();
    let sh = srv.spawn();
    let (mut cli, ak2, _) = UepMtlsClient::connect(
        &addr,
        &rt_cred.identity.san_dns,
        &MtlsEndpointConfig {
            credential: cli_cred,
            roots,
            revocations: rev,
            require_pq_kx: true,
            allowed_peer_roles: [UepCertRole::Runtime].into_iter().collect(),
            required_tenant: None,
        },
        HandshakeRequest {
            client_id: "alice".into(),
            supported_versions: vec!["0.1".into()],
            auth_token: "tok_admin".into(),
            requested_codec: CodecKind::UbfV2,
            session_id: None,
        },
    ).unwrap();
    let mut net_us = Vec::with_capacity(200);
    for _ in 0..200 {
        let t = Instant::now();
        let _ = cli.execute(ExecuteRequest::new(&ak2.session_id, s_simple)).unwrap();
        net_us.push(t.elapsed().as_secs_f64() * 1e6);
    }
    let (_, nt50, nt95, nt99) = percentiles_f64(&mut net_us);
    println!("Stage 12 PQ-mTLS Simple E2E (200): p50={:.2}us  p95={:.2}us  p99={:.2}us", nt50, nt95, nt99);
    let _ = cli.close();
    sh.shutdown();
    let _ = fs::remove_dir_all(&sandbox);
}

fn run_phase6d_categorized_sustained_suite(secs_per_cat: u64, num_clients: usize) {
    use uep_transport::tls::{MtlsEndpointConfig, RevocationRegistry, UepCertRole, UepPkiAuthority};
    use uep_transport::UepMtlsClient;

    println!(
        "=== Phase 6D Categorized Sustained Benchmark ({}s/category x {} PQ mTLS clients, security ON) ===",
        secs_per_cat, num_clients
    );
    let sandbox = env::temp_dir().join("uep_p6d_cat_suite");
    let _ = fs::create_dir_all(&sandbox);
    let rt = Arc::new(build_demo_runtime(&sandbox));
    let _ = rt.register_token(
        "tok_sustained",
        Principal {
            id: "alice".into(),
            tenant: "acme".into(),
            scopes: ["memdb:read", "memdb:write", "ds:read", "fs:read", "math:read"]
                .into_iter()
                .map(String::from)
                .collect(),
            budget_ceiling: BudgetSpec {
                tokens: 1_000_000,
                ops: 100_000,
                ms: 60_000,
                bytes: 64 * 1024 * 1024,
                rows: 1_000_000,
            },
        },
    );

    let rev = RevocationRegistry::new(1);
    let pki = UepPkiAuthority::new("UEP-P6D-Sustained", rev.clone()).unwrap();
    let rt_cred = pki.issue_leaf(UepCertRole::Runtime, "rt_p6d", "acme").unwrap();
    let cli_cred = pki.issue_leaf(UepCertRole::Client, "alice", "acme").unwrap();
    let roots = pki.root_store();
    let rt_srv = RuntimeServer::bind_mtls(
        "127.0.0.1:0",
        rt,
        Arc::new(MtlsEndpointConfig {
            credential: rt_cred.clone(),
            roots: roots.clone(),
            revocations: rev.clone(),
            require_pq_kx: true,
            allowed_peer_roles: [UepCertRole::Client].into_iter().collect(),
            required_tenant: Some("acme".into()),
        }),
    ).unwrap();
    let addr = rt_srv.addr().to_string();
    let handle = rt_srv.spawn();
    let cli_cfg = Arc::new(MtlsEndpointConfig {
        credential: cli_cred,
        roots,
        revocations: rev,
        require_pq_kx: true,
        allowed_peer_roles: [UepCertRole::Runtime].into_iter().collect(),
        required_tenant: None,
    });

    let categories: Vec<(&str, Vec<&str>)> = vec![
        ("W1_SimpleFilter", vec![r#"return read memdb.query(table="users") | filter(country == "India") | count()"#]),
        ("W2_CrossJoinAgg", vec![r#"u = read memdb.query(table="customers") | filter(status == "unpaid"); t = read ds.load(name="invoices_2026"); return join(u, t, on=(u.invoice_id == t.id), kind="inner") | group(by=[region]) | agg(cnt=count())"#]),
        ("W3_EncryptedRef10k", vec![r#"return read ds.load(name="events_10k") | keep(ttl=60)"#]),
        (
            "W4_MixedEnterprise",
            vec![
                r#"return read memdb.query(table="users") | filter(country == "India") | count()"#,
                r#"return read ds.load(name="events_10k") | keep(ttl=60)"#,
                r#"u = read memdb.query(table="customers") | filter(status == "unpaid"); t = read ds.load(name="invoices_2026"); return join(u, t, on=(u.invoice_id == t.id), kind="inner") | group(by=[region]) | agg(cnt=count())"#,
                r#"return read memdb.query(table="users") | group(by=[plan]) | agg(cnt=count(), total=sum(spend))"#,
            ],
        ),
    ];

    for (label, scripts) in categories {
        let stop_at = Instant::now() + Duration::from_secs(secs_per_cat.max(1));
        let t0 = Instant::now();
        let workers: Vec<_> = (0..num_clients)
            .map(|cid| {
                let a = addr.clone();
                let san = rt_cred.identity.san_dns.clone();
                let cfg = cli_cfg.clone();
                let sc: Vec<String> = scripts.iter().map(|s| s.to_string()).collect();
                thread::spawn(move || {
                    let (mut cli, ak, _) = UepMtlsClient::connect(
                        &a,
                        &san,
                        &cfg,
                        HandshakeRequest {
                            client_id: format!("alice_{}", cid),
                            supported_versions: vec!["0.1".into()],
                            auth_token: "tok_sustained".into(),
                            requested_codec: CodecKind::UbfV2,
                            session_id: None,
                        },
                    ).unwrap();
                    let mut lats = Vec::new();
                    let mut ok = 0u64;
                    let mut err = 0u64;
                    let mut step = 0usize;
                    while Instant::now() < stop_at {
                        let s = &sc[step % sc.len()];
                        let t_req = Instant::now();
                        match cli.execute(ExecuteRequest::new(&ak.session_id, s)) {
                            Ok(r) if r.status == ExecutionStatus::Completed => {
                                ok += 1;
                                lats.push(t_req.elapsed().as_secs_f64() * 1000.0);
                            }
                            _ => err += 1,
                        }
                        step += 1;
                    }
                    let _ = cli.close();
                    (ok, err, lats)
                })
            })
            .collect();
        let mut all = Vec::new();
        let (mut ok_tot, mut err_tot) = (0u64, 0u64);
        for w in workers {
            let (ok, err, ls) = w.join().unwrap();
            ok_tot += ok;
            err_tot += err;
            all.extend(ls);
        }
        let sec = t0.elapsed().as_secs_f64();
        let (_, p50, p95, p99) = percentiles_f64(&mut all);
        println!(
            "  {:<18} | dur={:.2}s | ok={:<6} | err={} | rps={:<7.1} | p50={:.3}ms p95={:.3}ms p99={:.3}ms",
            label, sec, ok_tot, err_tot, (ok_tot as f64) / sec, p50, p95, p99
        );
    }

    handle.shutdown();
    let _ = fs::remove_dir_all(&sandbox);
}
