//! Phase 6B Expanded Native UEP Reference Application (`IpWorkbenchApp`) Live Workflow Suite.
//!
//! Demonstrates real distributed multi-provider execution across:
//!   - Native `IpWorkbenchApp` (`workbench.*`)
//!   - Live OS NTFS `SandboxedFsProvider` (`fs.*`)
//!   - Live PostgreSQL 16.4 `PostgresProvider` (`pg.*`, when portable PG 16.4 exists on host)
//!   - Live RustFS S3 `ObjectStorageProvider` (`obj.*`, when portable RustFS exists on host)
//!   - Hybrid PQ TLS 1.3 mTLS (`X25519MLKEM768`) + Intent Compiler (`execute_intent`)
//! Uses synthetic IP portfolio data ONLY (never production Women's IP Alliance data).

use std::collections::BTreeMap;
use std::fs;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use uep_app::IpWorkbenchApp;
use uep_core::budget::BudgetSpec;
use uep_core::capability::Provider;
use uep_core::intent_compiler::{IntentCompileOutcome, SemanticCatalogHints};
use uep_core::protocol::{CodecKind, ExecuteRequest, ExecutionStatus, HandshakeRequest};
use uep_core::refs::ReferencePolicy;
use uep_core::runtime::UepRuntime;
use uep_core::security::Principal;
use uep_core::value::Value;
use uep_providers::{
    ObjectStorageProvider, ObjectStoreConfig, PostgresProvider, PostgresProviderConfig,
    SandboxedFsProvider,
};
use uep_transport::tls::{RevocationRegistry, UepPkiAuthority};
use uep_transport::{MtlsEndpointConfig, RuntimeServer, UepCertRole, UepMtlsClient};

fn tmp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let p = std::env::temp_dir().join(format!("uep_p6b_app_{}_{}", tag, nanos));
    fs::create_dir_all(&p).unwrap();
    p
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn find_infra_bin(sub: &str, exe: &str) -> Option<PathBuf> {
    let local = std::env::var("LOCALAPPDATA").ok()?;
    let p = PathBuf::from(local).join("Temp").join("uep_infra").join(sub).join(exe);
    if p.exists() {
        Some(p)
    } else {
        None
    }
}

struct AppPgGuard {
    pg_ctl: PathBuf,
    root: PathBuf,
    data: PathBuf,
    port: u16,
    pass: String,
}

impl AppPgGuard {
    fn start(bin_dir: &Path) -> Self {
        let root = tmp_dir("pg");
        let data = root.join("data");
        let pw = root.join("pw.txt");
        let pass = "app_pg_pass_2026".to_string();
        fs::write(&pw, &pass).unwrap();
        let st = Command::new(bin_dir.join("initdb.exe"))
            .arg("-D")
            .arg(&data)
            .arg("-U")
            .arg("postgres")
            .arg("--auth=scram-sha-256")
            .arg(format!("--pwfile={}", pw.display()))
            .arg("--encoding=UTF8")
            .arg("--locale=C")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(st.success());
        let port = free_port();
        let mut conf = fs::read_to_string(data.join("postgresql.conf")).unwrap();
        conf.push_str(&format!("\nlisten_addresses = '127.0.0.1'\nport = {}\n", port));
        fs::write(data.join("postgresql.conf"), conf).unwrap();
        let pg_ctl = bin_dir.join("pg_ctl.exe");
        let s2 = Command::new(&pg_ctl)
            .arg("-D")
            .arg(&data)
            .arg("-l")
            .arg(root.join("pg.log"))
            .arg("-w")
            .arg("start")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(s2.success());
        Self {
            pg_ctl,
            root,
            data,
            port,
            pass,
        }
    }
}

impl Drop for AppPgGuard {
    fn drop(&mut self) {
        let _ = Command::new(&self.pg_ctl)
            .arg("-D")
            .arg(&self.data)
            .arg("-m")
            .arg("immediate")
            .arg("-w")
            .arg("stop")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct AppS3Guard {
    data: PathBuf,
    port: u16,
    child: Child,
}

impl AppS3Guard {
    fn start(exe: &Path, ak: &str, sk: &str) -> Self {
        let data = tmp_dir("s3");
        let port = free_port();
        let child = Command::new(exe)
            .args([
                "server",
                "--address",
                &format!("127.0.0.1:{}", port),
                "--access-key",
                ak,
                "--secret-key",
                sk,
            ])
            .arg(&data)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let dl = Instant::now() + Duration::from_secs(15);
        let mut ok = false;
        while Instant::now() < dl {
            if let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) {
                let req = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", port);
                if std::io::Write::write_all(&mut s, req.as_bytes()).is_ok() {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = std::io::Read::read(&mut s, &mut buf) {
                        let head = String::from_utf8_lossy(&buf[..n]);
                        if head.starts_with("HTTP/1.") && !head.contains(" 503 ") {
                            ok = true;
                            break;
                        }
                    }
                }
            }
            thread::sleep(Duration::from_millis(80));
        }
        assert!(ok, "RustFS failed readiness check");
        Self { data, port, child }
    }
}

impl Drop for AppS3Guard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.data);
    }
}

#[test]
fn test_phase6b_workbench_live_distributed_db_docs_s3_and_ai_intent() {
    let app = IpWorkbenchApp::build("eu-central", None).unwrap();
    let fs_root = tmp_dir("fs");
    let fs_prov = Arc::new(SandboxedFsProvider::new(&fs_root).unwrap());

    let mut rt = UepRuntime::new(ReferencePolicy::quantum_protected());
    rt.register_provider(app.provider.clone()).unwrap();
    rt.register_provider(fs_prov).unwrap();

    // Optional live PostgreSQL 16.4 & RustFS bindings when portable binaries exist
    let pg_guard = find_infra_bin("pg16\\bin", "postgres.exe").map(|p| {
        let bin_dir = p.parent().unwrap().to_path_buf();
        let g = AppPgGuard::start(&bin_dir);
        let dsn = format!("postgresql://postgres:{}@127.0.0.1:{}/postgres", g.pass, g.port);
        let mut cfg = PostgresProviderConfig::new(&dsn);
        cfg.allow_unrestricted_sql = true;
        let admin = PostgresProvider::new(cfg);
        admin
            .invoke(
                "pg.raw_sql",
                BTreeMap::from([(
                    "sql".into(),
                    Value::Text("CREATE TABLE ip_dockets (docket TEXT PRIMARY KEY, jurisdiction TEXT NOT NULL, fee DOUBLE PRECISION NOT NULL)".into()),
                )]),
            )
            .unwrap();
        let pg_prov = Arc::new(PostgresProvider::new(
            PostgresProviderConfig::new(&dsn).with_allowed_tables(["ip_dockets"]),
        ));
        (g, pg_prov)
    });
    if let Some((_, ref pg_prov)) = pg_guard {
        rt.register_provider(pg_prov.clone()).unwrap();
    }

    let s3_ak = "wb_s3_access";
    let s3_sk = "wb_s3_secret_key_99";
    let s3_guard = find_infra_bin("rustfs", "rustfs.exe").map(|exe| {
        let g = AppS3Guard::start(&exe, s3_ak, s3_sk);
        let obj_prov = Arc::new(
            ObjectStorageProvider::new(
                ObjectStoreConfig::new(format!("http://127.0.0.1:{}", g.port), s3_ak)
                    .with_secret_key(s3_sk)
                    .with_allowed_buckets(["wb-archives"])
                    .with_required_prefix("acme/"),
            )
            .unwrap(),
        );
        obj_prov
            .invoke("obj.create_bucket", BTreeMap::from([("bucket".into(), Value::Text("wb-archives".into()))]))
            .unwrap();
        (g, obj_prov)
    });
    if let Some((_, ref obj_prov)) = s3_guard {
        rt.register_provider(obj_prov.clone()).unwrap();
    }

    rt.register_token(
        "tok_wb_live",
        Principal {
            id: "alice".into(),
            tenant: "acme".into(),
            scopes: [
                "workbench:read",
                "workbench:write",
                "fs:read",
                "fs:write",
                "pg:read",
                "pg:write",
                "obj:read",
                "obj:write",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            budget_ceiling: BudgetSpec {
                tokens: 500_000,
                ops: 5_000,
                ms: 30_000,
                bytes: 16 * 1024 * 1024,
                rows: 50_000,
            },
        },
    )
    .unwrap();

    // Serve via Hybrid PQ mTLS RuntimeServer & connect via UepMtlsClient
    let rev = RevocationRegistry::new(1);
    let pki = UepPkiAuthority::new("UEP-App-Live-CA", rev.clone()).unwrap();
    let rt_cred = pki.issue_leaf(UepCertRole::Runtime, "rt_wb_live", "acme").unwrap();
    let cli_cred = pki.issue_leaf(UepCertRole::Client, "alice", "acme").unwrap();
    let roots = pki.root_store();

    let rt_arc = Arc::new(rt);
    let srv = RuntimeServer::bind_mtls(
        "127.0.0.1:0",
        rt_arc.clone(),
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
    let addr = srv.addr().to_string();
    let srv_handle = srv.spawn();

    let (mut cli, ack, sec_rep) = UepMtlsClient::connect(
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
            auth_token: "tok_wb_live".into(),
            requested_codec: CodecKind::UbfV2,
            session_id: None,
        },
    )
    .unwrap();
    assert!(sec_rep.mutual_auth);

    // 1. AI/Semantic Intent execution -> generate compliance report + export to FS
    let (outcome, exec_opt) = rt_arc.execute_intent(
        &ack.session_id,
        "let rep = read workbench.compliance_report(tenant=\"acme\")\nreturn rep",
        &SemanticCatalogHints::default(),
    );
    assert!(matches!(outcome, IntentCompileOutcome::Compiled(_)));
    let rep_resp = exec_opt.unwrap();
    assert_eq!(rep_resp.status, ExecutionStatus::Completed);
    let dossier_body = match rep_resp.value.unwrap() {
        Value::Record(ref m) => m.get("dossier_body").unwrap().as_str().unwrap().to_string(),
        other => panic!("Expected Record, got {:?}", other),
    };
    assert!(dossier_body.contains("EP-2026-001"));

    // 2. Persist dossier onto local filesystem over PQ mTLS + verify search
    let write_fs = cli
        .execute(ExecuteRequest::new(
            &ack.session_id,
            &format!(
                "w = write fs.write_text(path=\"compliance/acme_dossier.txt\", content={:?})\nidx = read fs.index(dir=\"compliance\") after w\nres = read fs.search(query=\"EP-2026-001\", limit=5) after idx\nreturn res",
                dossier_body
            ),
        ))
        .unwrap();
    assert_eq!(write_fs.status, ExecutionStatus::Completed, "fs err: {:?}", write_fs.error);
    assert!(format!("{:?}", write_fs.value).contains("acme_dossier.txt"));

    // 3. Persist docket into real PostgreSQL 16.4 & archive dossier into real RustFS S3 over UEP PQ mTLS
    if pg_guard.is_some() {
        let pg_prog = r#"
ins = write pg.insert(table="ip_dockets", values={docket: "EP-2026-001", jurisdiction: "DE", fee: 1850.0})
tot = read pg.aggregate(table="ip_dockets", agg_fn="SUM", agg_col="fee") after ins
return tot
"#;
        let pg_res = cli.execute(ExecuteRequest::new(&ack.session_id, pg_prog)).unwrap();
        assert_eq!(pg_res.status, ExecutionStatus::Completed, "pg err: {:?}", pg_res.error);
        assert!(format!("{:?}", pg_res.value).contains("1850"));
        println!("[APP_LIVE] IpWorkbenchApp <-> live PostgreSQL 16.4 over Hybrid PQ mTLS PASSED");
    }

    if s3_guard.is_some() {
        let s3_prog = format!(
            "p = write obj.put(bucket=\"wb-archives\", key=\"acme/dossier_v1.txt\", content={:?})\nlst = read obj.list(bucket=\"wb-archives\", prefix=\"acme/\") after p\nreturn lst",
            dossier_body
        );
        let s3_res = cli.execute(ExecuteRequest::new(&ack.session_id, &s3_prog)).unwrap();
        assert_eq!(s3_res.status, ExecutionStatus::Completed, "s3 err: {:?}", s3_res.error);
        assert!(format!("{:?}", s3_res.value).contains("dossier_v1.txt"));
        println!("[APP_LIVE] IpWorkbenchApp <-> live RustFS S3 over Hybrid PQ mTLS PASSED");
    }

    let _ = cli.close();
    srv_handle.shutdown();
    let _ = fs::remove_dir_all(&fs_root);
}
