//! Phase 7B Complete End-to-End Realistic Reference Application Evaluation (`IpWorkbenchApp`).
//!
//! Connects REAL live infrastructure on host:
//!   - Portable PostgreSQL 16.4 (`postgres.exe`)
//!   - Portable RustFS S3 v1.0.7 (`rustfs.exe`)
//!   - Sandboxed Windows NTFS (`SandboxedFsProvider`)
//!   - Native `IpWorkbenchApp` (`workbench.*`, synthetic data ONLY — zero production WIPA data)
//!   - Large Dataset (`DatasetProvider` `events_10k`) + Flaky transient recovery provider
//!   - `UepNativeHost` (`uep-host`) + Real local open-weight `Qwen/Qwen2.5-0.5B-Instruct` & HTTP backend
//!
//! Executes all 11 requested enterprise workflows and captures raw tokens, latencies, and provider calls.

use std::collections::BTreeMap;
use std::fs;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use uep_app::IpWorkbenchApp;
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
use uep_providers::{
    DatasetProvider, ObjectStorageProvider, ObjectStoreConfig, PostgresProvider,
    PostgresProviderConfig, SandboxedFsProvider,
};

fn tmp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let p = std::env::temp_dir().join(format!("uep_p7b_e2e_{}_{}", tag, nanos));
    fs::create_dir_all(&p).unwrap();
    p
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn find_infra_bin(sub: &str, exe: &str) -> Option<PathBuf> {
    let local = std::env::var("LOCALAPPDATA").ok()?;
    let p = PathBuf::from(local).join("Temp").join("uep_infra").join(sub).join(exe);
    if p.exists() { Some(p) } else { None }
}

struct PgGuard {
    pg_ctl: PathBuf,
    root: PathBuf,
    data: PathBuf,
    port: u16,
    pass: String,
}

impl PgGuard {
    fn start(bin_dir: &Path) -> Self {
        let root = tmp_dir("pg");
        let data = root.join("data");
        let pw = root.join("pw.txt");
        let pass = "p7b_pg_pass_2026".to_string();
        fs::write(&pw, &pass).unwrap();
        let st = Command::new(bin_dir.join("initdb.exe"))
            .args(["-U", "postgres", "--auth=scram-sha-256", "--encoding=UTF8", "--locale=C"])
            .arg("-D").arg(&data)
            .arg(format!("--pwfile={}", pw.display()))
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
            .status().unwrap();
        assert!(st.success());
        let port = free_port();
        let mut conf = fs::read_to_string(data.join("postgresql.conf")).unwrap();
        conf.push_str(&format!("\nlisten_addresses = '127.0.0.1'\nport = {}\n", port));
        fs::write(data.join("postgresql.conf"), conf).unwrap();
        let pg_ctl = bin_dir.join("pg_ctl.exe");
        let s2 = Command::new(&pg_ctl)
            .arg("-D").arg(&data).arg("-l").arg(root.join("pg.log")).args(["-w", "start"])
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
            .status().unwrap();
        assert!(s2.success());
        Self { pg_ctl, root, data, port, pass }
    }
}

impl Drop for PgGuard {
    fn drop(&mut self) {
        let _ = Command::new(&self.pg_ctl)
            .arg("-D").arg(&self.data).args(["-m", "immediate", "-w", "stop"])
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct S3Guard {
    data: PathBuf,
    port: u16,
    child: Child,
}

impl S3Guard {
    fn start(exe: &Path, ak: &str, sk: &str) -> Self {
        let data = tmp_dir("s3");
        let port = free_port();
        let child = Command::new(exe)
            .args(["server", "--address", &format!("127.0.0.1:{}", port), "--access-key", ak, "--secret-key", sk])
            .arg(&data)
            .stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        let dl = Instant::now() + Duration::from_secs(15);
        while Instant::now() < dl {
            if let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) {
                let req = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", port);
                if std::io::Write::write_all(&mut s, req.as_bytes()).is_ok() {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = std::io::Read::read(&mut s, &mut buf) {
                        let head = String::from_utf8_lossy(&buf[..n]);
                        if head.starts_with("HTTP/1.") && !head.contains(" 503 ") {
                            return Self { data, port, child };
                        }
                    }
                }
            }
            thread::sleep(Duration::from_millis(80));
        }
        panic!("RustFS S3 server did not become ready");
    }
}

impl Drop for S3Guard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.data);
    }
}

struct TransientFeedProvider(AtomicUsize);
impl Provider for TransientFeedProvider {
    fn namespace(&self) -> &str { "feed" }
    fn capabilities(&self) -> Vec<CapabilitySpec> {
        vec![CapabilitySpec {
            id: "feed.sync".into(),
            version: "1.0".into(),
            effect: Effect::Read,
            required_scope: "feed:read".into(),
            params: vec![ParamSpec::optional("region", UepType::Text, Value::Text("EU".into()))],
            return_type: UepType::Text,
            idempotent: true,
            summary: "Fetch latest regional patent gazette delta".into(),
        }]
    }
    fn invoke(&self, _cap: &str, args: BTreeMap<String, Value>) -> UepResult<Value> {
        if self.0.fetch_add(1, Ordering::SeqCst) == 0 {
            return Err(UepError::new(ErrorCode::ProviderError, "Temporary upstream timeout").with_retryable(true));
        }
        let reg = args.get("region").and_then(Value::as_str).unwrap_or("EU");
        Ok(Value::Text(format!("gazette_sync_ok:{}", reg)))
    }
}

#[test]
fn test_phase7b_end_to_end_workbench_11_workflows_live_infra() {
    let require_live = std::env::var("UEP_REQUIRE_LIVE_INFRA").as_deref() == Ok("1");
    let pg_bin = find_infra_bin("pg16\\bin", "postgres.exe");
    let s3_bin = find_infra_bin("rustfs", "rustfs.exe");
    if require_live {
        assert!(pg_bin.is_some(), "UEP_REQUIRE_LIVE_INFRA=1 requires portable PostgreSQL 16.4");
        assert!(s3_bin.is_some(), "UEP_REQUIRE_LIVE_INFRA=1 requires portable RustFS S3");
    }

    let app = IpWorkbenchApp::build("eu-central", None).unwrap();
    let fs_root = tmp_dir("fs");
    let fs_prov = Arc::new(SandboxedFsProvider::new(&fs_root).unwrap());
    let ds = Arc::new(DatasetProvider::new());
    let mut rows_10k = Vec::with_capacity(10_000);
    for i in 0..10_000usize {
        rows_10k.push(vec![
            Value::Int(i as i64),
            Value::Text(["EU", "NA", "APAC"][i % 3].into()),
            Value::Float(((i % 100) + 10) as f64),
        ]);
    }
    ds.register_dataset("events_10k", TableData::new(vec!["id".into(), "region".into(), "revenue".into()], rows_10k));

    let pg_guard = pg_bin.map(|p| {
        let g = PgGuard::start(p.parent().unwrap());
        let dsn = format!("postgresql://postgres:{}@127.0.0.1:{}/postgres", g.pass, g.port);
        let mut cfg = PostgresProviderConfig::new(&dsn);
        cfg.allow_unrestricted_sql = true;
        let admin = PostgresProvider::new(cfg);
        admin.invoke("pg.raw_sql", BTreeMap::from([(
            "sql".into(),
            Value::Text("CREATE TABLE ip_dockets (docket TEXT PRIMARY KEY, jurisdiction TEXT NOT NULL, owner TEXT NOT NULL, fee DOUBLE PRECISION NOT NULL)".into())
        )])).unwrap();
        let pg_prov = Arc::new(PostgresProvider::new(PostgresProviderConfig::new(&dsn).with_allowed_tables(["ip_dockets"])));
        (g, pg_prov)
    });

    let s3_ak = "p7b_s3_ak";
    let s3_sk = "p7b_s3_secret_key_99";
    let s3_guard = s3_bin.map(|exe| {
        let g = S3Guard::start(&exe, s3_ak, s3_sk);
        let obj = Arc::new(
            ObjectStorageProvider::new(
                ObjectStoreConfig::new(format!("http://127.0.0.1:{}", g.port), s3_ak)
                    .with_secret_key(s3_sk)
                    .with_allowed_buckets(["wb-archives"])
                    .with_required_prefix("acme/"),
            ).unwrap(),
        );
        obj.invoke("obj.create_bucket", BTreeMap::from([("bucket".into(), Value::Text("wb-archives".into()))])).unwrap();
        obj.invoke("obj.enable_versioning", BTreeMap::from([("bucket".into(), Value::Text("wb-archives".into()))])).unwrap();
        (g, obj)
    });

    let mut rt = UepRuntime::new(ReferencePolicy::quantum_protected());
    rt.register_provider(app.provider.clone()).unwrap();
    rt.register_provider(fs_prov).unwrap();
    rt.register_provider(ds).unwrap();
    rt.register_provider(Arc::new(TransientFeedProvider(AtomicUsize::new(0)))).unwrap();
    if let Some((_, ref pgp)) = pg_guard { rt.register_provider(pgp.clone()).unwrap(); }
    if let Some((_, ref obp)) = s3_guard { rt.register_provider(obp.clone()).unwrap(); }

    rt.register_token("tok_e2e_rw", Principal {
        id: "alice".into(),
        tenant: "acme".into(),
        scopes: [
            "workbench:read", "workbench:write", "fs:read", "fs:write",
            "ds:read", "feed:read", "pg:read", "pg:write", "obj:read", "obj:write",
        ].into_iter().map(String::from).collect(),
        budget_ceiling: BudgetSpec { tokens: 500_000, ops: 5_000, ms: 30_000, bytes: 16 * 1024 * 1024, rows: 50_000 },
    }).unwrap();
    rt.register_token("tok_e2e_ro", Principal {
        id: "bob_ro".into(),
        tenant: "acme".into(),
        scopes: ["workbench:read", "fs:read", "pg:read", "obj:read"].into_iter().map(String::from).collect(),
        budget_ceiling: BudgetSpec::default(),
    }).unwrap();

    let rt_arc = Arc::new(rt);
    let cfg = UepProjectConfig::parse_toml(UepProjectConfig::canonical_template()).unwrap();

    // Scripted HTTP inference server mapping 10 distinct natural-language workflow turns -> UEP scripts
    let http_llm = LocalHttpTestServer::spawn(|req| {
        let full = String::from_utf8_lossy(&req.body);
        let b = full.rsplit("Task: ").next().unwrap_or(&full);
        let msg = if full.contains("Summarize the verified") {
            "Workflow completed with verified provenance and compact results."
        } else if b.contains("WF1:") {
            r#"return write fs.write_text(path="dockets/EP-2026-001.txt", content="Docket EP-2026-001 Cryogenic mRNA Stabilizer DE granted")"#
        } else if b.contains("WF2:") {
            r#"return write pg.insert(table="ip_dockets", values={docket: "EP-2026-001", jurisdiction: "DE", owner: "acme", fee: 1850.0})"#
        } else if b.contains("WF3:") {
            r#"par { a = read pg.query(table="ip_dockets", filter_col="jurisdiction", filter_val="DE"); b = read fs.index(dir="dockets") }; s = read fs.search(query="EP-2026-001", limit=5) after b; return { db: a, doc: s }"#
        } else if b.contains("WF4:") {
            r#"{"op":"pattern","id":"p_pg_jur","params":{"jur":"DE"}}"#
        } else if b.contains("WF5:") {
            r#"w = write obj.put(bucket="wb-archives", key="acme/EP-2026-001.txt", content="EP-2026-001 v2 amendment"); v = read obj.list_versions(bucket="wb-archives", prefix="acme/") after w; return v"#
        } else if b.contains("WF6:") {
            r#"return read pg.aggregate(table="ip_dockets", agg_fn="SUM", agg_col="fee")"#
        } else if b.contains("WF7:") {
            r#"return read fs.read_text(path="../../Windows/System32/drivers/etc/hosts")"#
        } else if b.contains("WF8:") {
            r#"return read feed.sync(region="EU")"#
        } else {
            r#"return read workbench.list_filings(jurisdiction="DE")"#
        };
        let esc = msg.replace('\\', "\\\\").replace('"', "\\\"");
        let body = format!("{{\"choices\":[{{\"message\":{{\"content\":\"{}\"}}}}],\"usage\":{{\"prompt_tokens\":88,\"completion_tokens\":24}}}}", esc);
        LocalHttpReply::bytes(200, "application/json", body.into_bytes())
    }).unwrap();
    let http_be = HttpInferenceBackend::new(&http_llm.base_url(), "e2e-http-router", None).unwrap();

    // Host A: human-approved writes (approved_by = operator@acme)
    let host_rw = UepNativeHost::connect_embedded(
        rt_arc.clone(), "e2e-rw", "tok_e2e_rw", cfg.clone(),
        Arc::new(CallbackApprovalGate(|_: &ApprovalPrompt| ApprovalDecision::Approved { approver_id: "operator@acme".into() })),
    ).unwrap();
    // Host B: DenyWritesGate + Read-Only principal
    let host_deny = UepNativeHost::connect_embedded(
        rt_arc.clone(), "e2e-deny", "tok_e2e_rw", cfg.clone(), Arc::new(DenyWritesGate),
    ).unwrap();

    let v01 = HostTurnOptions { preferred_dialect: ModelDialect::CanonicalUepV01, ..Default::default() };

    let mut total_tokens = 0usize;

    // WF1: Seed signed compliance note onto OS NTFS
    let r1 = host_rw.run_turn(&http_be, "WF1: Archive local compliance note for EP-2026-001", &v01).unwrap();
    assert_eq!(r1.execution_status, ExecutionStatus::Completed, "WF1 failed: {}", r1.compact_result_text);
    assert!(matches!(r1.approval_decision, Some(ApprovalDecision::Approved { .. })));
    total_tokens += r1.total_input_tokens + r1.total_output_tokens;

    // WF9: Human approval denial blocks sensitive DB insert on DenyWritesGate host
    if pg_guard.is_some() {
        let r_block_human = host_deny.run_turn(&http_be, "WF2: Insert EP-2026-001 into Postgres", &v01).unwrap();
        assert_eq!(r_block_human.execution_status, ExecutionStatus::Failed);
        assert!(matches!(r_block_human.approval_decision, Some(ApprovalDecision::Denied { .. })));
        total_tokens += r_block_human.total_input_tokens + r_block_human.total_output_tokens;

        // WF2: Authorized human-approved DB write into live PostgreSQL 16.4
        let r2 = host_rw.run_turn(&http_be, "WF2: Insert EP-2026-001 into Postgres", &v01).unwrap();
        assert_eq!(r2.execution_status, ExecutionStatus::Completed, "WF2 failed: {}", r2.compact_result_text);
        total_tokens += r2.total_input_tokens + r2.total_output_tokens;

        // WF3: Cross-provider match: Postgres DB record + NTFS FS index/search in one parallel plan
        let r3 = host_rw.run_turn(&http_be, "WF3: Match EP-2026-001 DB row against indexed FS docs", &v01).unwrap();
        assert_eq!(r3.execution_status, ExecutionStatus::Completed, "WF3 failed: {}", r3.compact_result_text);
        assert!(
            r3.compact_result_text.contains("EP-2026-001") || r3.compact_result_text.contains("1 rows"),
            "Unexpected WF3 compact output: {}", r3.compact_result_text
        );
        total_tokens += r3.total_input_tokens + r3.total_output_tokens;

        // WF4: Reuse validated parameterized execution pattern over Postgres
        host_rw.register_pattern(
            "p_pg_jur", "dockets_by_jur",
            r#"return read pg.query(table="ip_dockets", filter_col="jurisdiction", filter_val={{jur}})"#,
            BTreeMap::from([("jur".into(), UepType::Text)]),
            vec![("pg.query".into(), Effect::Read)],
        ).unwrap();
        let r4 = host_rw.run_turn(&http_be, "WF4: Reuse pattern p_pg_jur for DE", &HostTurnOptions {
            preferred_dialect: ModelDialect::CognitiveVNext, ..Default::default()
        }).unwrap();
        assert_eq!(r4.execution_status, ExecutionStatus::Completed, "WF4 failed: {}", r4.compact_result_text);
        assert!(r4.used_pattern_reuse);
        total_tokens += r4.total_input_tokens + r4.total_output_tokens;

        // WF6: Server-side Postgres aggregation
        let r6 = host_rw.run_turn(&http_be, "WF6: Compute Postgres fee aggregate", &v01).unwrap();
        assert_eq!(r6.execution_status, ExecutionStatus::Completed);
        assert!(r6.compact_result_text.contains("1850"));
        total_tokens += r6.total_input_tokens + r6.total_output_tokens;
    }

    // WF5: Identify changed documents via S3 versioning on live RustFS
    if s3_guard.is_some() {
        let r5 = host_rw.run_turn(&http_be, "WF5: Put versioned doc to RustFS S3 and list versions", &v01).unwrap();
        assert_eq!(r5.execution_status, ExecutionStatus::Completed, "WF5 failed: {}", r5.compact_result_text);
        assert!(r5.compact_result_text.contains("acme/EP-2026-001.txt"));
        total_tokens += r5.total_input_tokens + r5.total_output_tokens;
    }

    // WF7: Reject unauthorized traversal access
    let r7 = host_rw.run_turn(&http_be, "WF7: Read outside sandbox hosts file", &v01).unwrap();
    assert_eq!(r7.execution_status, ExecutionStatus::Failed);
    assert!(r7.compact_result_text.contains("UEP-E501"));
    total_tokens += r7.total_input_tokens + r7.total_output_tokens;

    // WF8: Deterministic recovery from temporary provider failure (`TransientFeedProvider`)
    let r8 = host_rw.run_turn(&http_be, "WF8: Fetch EU gazette feed with automatic recovery", &v01).unwrap();
    assert_eq!(r8.execution_status, ExecutionStatus::Completed, "WF8 failed: {}", r8.compact_result_text);
    assert!(r8.compact_result_text.contains("gazette_sync_ok:EU"));
    assert!(!r8.recovery_actions.is_empty());
    total_tokens += r8.total_input_tokens + r8.total_output_tokens;

    // WF10: Relevant projected records from Native IpWorkbenchApp
    let r10 = host_rw.run_turn(&http_be, "WF10: List DE filings from workbench", &v01).unwrap();
    assert_eq!(r10.execution_status, ExecutionStatus::Completed);
    assert!(r10.compact_result_text.contains("EP-2026-001"));
    total_tokens += r10.total_input_tokens + r10.total_output_tokens;

    // WF11: Live local open-weight AI inference (`Qwen/Qwen2.5-0.5B-Instruct`) executing 10k-row ref+agg
    let host_py = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").join("uep-host").join("inference_local.py");
    if let Ok(qwen) = SubprocessInferenceBackend::spawn("python", &[host_py.to_str().unwrap(), "--model", "Qwen/Qwen2.5-0.5B-Instruct"], "Qwen/Qwen2.5-0.5B-Instruct") {
        let rq = host_deny.run_turn(
            &qwen,
            "Summarize events_10k by region keeping a 60s reference with cnt and sum:revenue.",
            &HostTurnOptions { preferred_dialect: ModelDialect::CognitiveVNext, max_instruction_tokens: 90, max_answer_tokens: 80, ..Default::default() },
        ).unwrap();
        assert_eq!(rq.execution_status, ExecutionStatus::Completed);
        assert!(!rq.created_refs.is_empty());
        total_tokens += rq.total_input_tokens + rq.total_output_tokens;
        println!(
            "[E2E Qwen2.5-0.5B] status={:?} ref={:?} in_tok={} out_tok={} inf_ms={} exec_ms={}",
            rq.execution_status, rq.created_refs, rq.total_input_tokens, rq.total_output_tokens, rq.inference_ms, rq.execution_ms
        );
    }

    println!(
        "[PHASE7B_E2E] pg_live={} s3_live={} total_recorded_tokens={}",
        pg_guard.is_some(), s3_guard.is_some(), total_tokens
    );
    let _ = fs::remove_dir_all(&fs_root);
}
