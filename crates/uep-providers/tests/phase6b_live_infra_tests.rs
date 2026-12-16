//! Phase 6B Live External Infrastructure Validation Suite.
//!
//! Spawns REAL isolated external daemon processes on host (never mocked):
//!   1. Official PostgreSQL 16.4 (`initdb.exe` + `pg_ctl.exe` + `postgres.exe` + `psql.exe`)
//!      with SCRAM-SHA-256 auth, TLS encrypted transport, Row Level Security (`ENABLE ROW LEVEL SECURITY`),
//!      atomic transaction rollback, pooled multi-thread concurrency, DB restart recovery,
//!      and 10,000 / 100,000 / 1,000,000 real PostgreSQL rows.
//!   2. Open-source RustFS S3 Server v1.0.7 (`rustfs.exe`) with real AWS SigV4 requests,
//!      bucket creation, bucket versioning, SHA-384 integrity, >1.5 MiB range reads,
//!      prefix/bucket scoping, credential rejection/rotation, and interrupted-transfer retry recovery.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signer, SigningKey};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair as RcgenKeyPair, KeyUsagePurpose, RemoteKeyPair, PKCS_ED25519,
};

use uep_core::capability::Provider;
use uep_core::error::ErrorCode;
use uep_core::value::{TableData, Value};

fn as_tbl(v: &Value) -> &TableData {
    match v {
        Value::Table(t) => t,
        other => panic!("Expected Table, got {:?}", other),
    }
}

fn as_rec(v: &Value) -> &BTreeMap<String, Value> {
    match v {
        Value::Record(m) => m,
        other => panic!("Expected Record, got {:?}", other),
    }
}
use uep_providers::{
    GoogleDriveOAuthConfig, GoogleDriveProvider, ObjectStorageProvider, ObjectStoreConfig,
    PostgresProvider, PostgresProviderConfig,
};

fn tmp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let p = std::env::temp_dir().join(format!("uep_p6b_{}_{}", tag, nanos));
    fs::create_dir_all(&p).unwrap();
    p
}

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn find_pg_bin() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("UEP_PG_BIN") {
        let pb = PathBuf::from(p);
        if pb.join("postgres.exe").exists() {
            return Some(pb);
        }
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let pb = PathBuf::from(local).join("Temp").join("uep_infra").join("pg16").join("bin");
        if pb.join("postgres.exe").exists() {
            return Some(pb);
        }
    }
    None
}

fn find_rustfs_bin() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("UEP_RUSTFS_BIN") {
        let pb = PathBuf::from(p);
        if pb.exists() {
            return Some(pb);
        }
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let pb = PathBuf::from(local).join("Temp").join("uep_infra").join("rustfs").join("rustfs.exe");
        if pb.exists() {
            return Some(pb);
        }
    }
    None
}

// ============================================================================
// Pure-Rust Ed25519 X.509 Certificate Generator for Live PostgreSQL 16.4 TLS
// ============================================================================

struct EdRemoteKey {
    sk: SigningKey,
    pub_bytes: [u8; 32],
}

impl EdRemoteKey {
    fn gen() -> (Self, Vec<u8>) {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).unwrap();
        let sk = SigningKey::from_bytes(&seed);
        // RFC 8410 Ed25519 PKCS#8 v1 PrivateKeyInfo (accepted cleanly by OpenSSL 3 in PG 16.4)
        let mut pkcs8_v1 = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        pkcs8_v1.extend_from_slice(&seed);
        let pub_bytes = sk.verifying_key().to_bytes();
        (Self { sk, pub_bytes }, pkcs8_v1)
    }
}

impl RemoteKeyPair for EdRemoteKey {
    fn public_key(&self) -> &[u8] {
        &self.pub_bytes
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        Ok(self.sk.sign(msg).to_bytes().to_vec())
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &PKCS_ED25519
    }
}

fn der_to_pem(label: &str, der: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::with_capacity(der.len() * 4 / 3 + 8);
    let mut i = 0usize;
    while i < der.len() {
        let b0 = der[i] as u32;
        let b1 = if i + 1 < der.len() { der[i + 1] as u32 } else { 0 };
        let b2 = if i + 2 < der.len() { der[i + 2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        b64.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        b64.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        b64.push(if i + 1 < der.len() {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        b64.push(if i + 2 < der.len() {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
        i += 3;
    }
    let mut out = format!("-----BEGIN {}-----\n", label);
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {}-----\n", label));
    out
}

fn generate_pg_tls_material() -> (String, String, String) {
    let (ca_rk, _) = EdRemoteKey::gen();
    let ca_kp = RcgenKeyPair::from_remote(Box::new(ca_rk)).unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "UEP-Live-PG-CA");
    ca_params.distinguished_name = ca_dn;
    ca_params.serial_number = Some(rcgen::SerialNumber::from(1u64));
    let ca_cert = ca_params.self_signed(&ca_kp).unwrap();

    let (srv_rk, srv_pkcs8) = EdRemoteKey::gen();
    let srv_kp = RcgenKeyPair::from_remote(Box::new(srv_rk)).unwrap();
    let mut srv_params = CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    srv_params.is_ca = IsCa::NoCa;
    srv_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let mut srv_dn = DistinguishedName::new();
    srv_dn.push(DnType::CommonName, "localhost");
    srv_params.distinguished_name = srv_dn;
    srv_params.serial_number = Some(rcgen::SerialNumber::from(2u64));
    let srv_cert = srv_params.signed_by(&srv_kp, &ca_cert, &ca_kp).unwrap();

    let key_pem = der_to_pem("PRIVATE KEY", &srv_pkcs8);
    (ca_cert.pem(), srv_cert.pem(), key_pem)
}

// ============================================================================
// RAII Live PostgreSQL 16.4 Daemon Guard
// ============================================================================

struct LivePostgresGuard {
    bin_dir: PathBuf,
    root_dir: PathBuf,
    data_dir: PathBuf,
    port: u16,
    ca_pem: String,
    super_pass: String,
}

impl LivePostgresGuard {
    fn start(bin_dir: PathBuf) -> Self {
        let root_dir = tmp_dir("pg16");
        let data_dir = root_dir.join("data");
        let pw_file = root_dir.join("pw.txt");
        let super_pass = "uep_pg_super_secret_2026".to_string();
        fs::write(&pw_file, &super_pass).unwrap();

        let init_out = Command::new(bin_dir.join("initdb.exe"))
            .arg("-D")
            .arg(&data_dir)
            .arg("-U")
            .arg("postgres")
            .arg("--auth=scram-sha-256")
            .arg(format!("--pwfile={}", pw_file.display()))
            .arg("--encoding=UTF8")
            .arg("--locale=C")
            .output()
            .expect("initdb.exe failed to run");
        assert!(
            init_out.status.success(),
            "initdb failed:\n{}\n{}",
            String::from_utf8_lossy(&init_out.stdout),
            String::from_utf8_lossy(&init_out.stderr)
        );

        let (ca_pem, srv_pem, srv_key_pem) = generate_pg_tls_material();
        fs::write(data_dir.join("server.crt"), &srv_pem).unwrap();
        fs::write(data_dir.join("server.key"), &srv_key_pem).unwrap();

        let port = free_port();
        let mut conf = fs::read_to_string(data_dir.join("postgresql.conf")).unwrap();
        conf.push_str(&format!(
            "\nlisten_addresses = '127.0.0.1'\nport = {}\nmax_connections = 64\nssl = on\nssl_cert_file = 'server.crt'\nssl_key_file = 'server.key'\nshared_buffers = '64MB'\nwork_mem = '8MB'\n",
            port
        ));
        fs::write(data_dir.join("postgresql.conf"), conf).unwrap();

        let hba = "hostssl all all 127.0.0.1/32 scram-sha-256\nhostnossl all all 127.0.0.1/32 scram-sha-256\n";
        fs::write(data_dir.join("pg_hba.conf"), hba).unwrap();

        let log_file = root_dir.join("pg.log");
        let start_status = Command::new(bin_dir.join("pg_ctl.exe"))
            .arg("-D")
            .arg(&data_dir)
            .arg("-l")
            .arg(&log_file)
            .arg("-w")
            .arg("start")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("pg_ctl start failed");
        assert!(
            start_status.success(),
            "pg_ctl start failed (status={:?})\npg.log:\n{}",
            start_status.code(),
            fs::read_to_string(&log_file).unwrap_or_default()
        );

        Self {
            bin_dir,
            root_dir,
            data_dir,
            port,
            ca_pem,
            super_pass,
        }
    }

    fn exec_psql(&self, sql: &str) {
        let dsn = format!("postgresql://postgres:{}@127.0.0.1:{}/postgres", self.super_pass, self.port);
        let mut cfg = PostgresProviderConfig::new(dsn)
            .with_tls_ca_pem(&self.ca_pem, true)
            .with_tls_server_name("localhost");
        cfg.allow_unrestricted_sql = true;
        let admin = PostgresProvider::new(cfg);
        for stmt in sql.split(';') {
            let trimmed = stmt.trim();
            if trimmed.is_empty() {
                continue;
            }
            admin
                .invoke("pg.raw_sql", BTreeMap::from([("sql".into(), Value::Text(trimmed.into()))]))
                .unwrap_or_else(|e| panic!("SQL setup `{}` failed: {:?}", trimmed, e));
        }
    }

    fn restart(&self) {
        let log_file = self.root_dir.join("pg.log");
        let status = Command::new(self.bin_dir.join("pg_ctl.exe"))
            .arg("-D")
            .arg(&self.data_dir)
            .arg("-l")
            .arg(&log_file)
            .arg("-m")
            .arg("fast")
            .arg("-w")
            .arg("restart")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("pg_ctl restart failed");
        assert!(
            status.success(),
            "pg_ctl restart failed (status={:?})\npg.log:\n{}",
            status.code(),
            fs::read_to_string(&log_file).unwrap_or_default()
        );
    }
}

impl Drop for LivePostgresGuard {
    fn drop(&mut self) {
        let _ = Command::new(self.bin_dir.join("pg_ctl.exe"))
            .arg("-D")
            .arg(&self.data_dir)
            .arg("-m")
            .arg("immediate")
            .arg("-w")
            .arg("stop")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = fs::remove_dir_all(&self.root_dir);
    }
}

#[test]
fn test_phase6b_live_postgres_16_4_full_suite() {
    let Some(pg_bin) = find_pg_bin() else {
        if std::env::var("UEP_REQUIRE_LIVE_INFRA").as_deref() == Ok("1") {
            panic!("PostgreSQL 16.4 binary not found; run scripts/setup_live_infra.ps1 first");
        }
        eprintln!("[SKIP_LIVE_PG] Portable PG 16.4 absent; run scripts/setup_live_infra.ps1");
        return;
    };
    println!("[LIVE_PG] Starting PostgreSQL 16.4 from {}", pg_bin.display());
    let pg = LivePostgresGuard::start(pg_bin);

    // Schema, roles (least-privilege reader + RLS non-superuser), RLS policies, join tables
    pg.exec_psql(
        "CREATE TABLE tenants (id TEXT PRIMARY KEY, tier TEXT NOT NULL);
         INSERT INTO tenants VALUES ('acme', 'enterprise'), ('beta', 'standard');
         CREATE TABLE filings (
             docket TEXT PRIMARY KEY,
             tenant_id TEXT NOT NULL REFERENCES tenants(id),
             sector TEXT NOT NULL,
             fee DOUBLE PRECISION NOT NULL CHECK (fee > 0)
         );
         ALTER TABLE filings ENABLE ROW LEVEL SECURITY;
         CREATE POLICY filings_tenant_iso ON filings
             USING (tenant_id = current_setting('app.tenant_id', true))
             WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
         CREATE ROLE uep_app WITH LOGIN PASSWORD 'uep_app_pass' NOSUPERUSER NOBYPASSRLS;
         CREATE ROLE uep_reader WITH LOGIN PASSWORD 'uep_read_pass' NOSUPERUSER NOBYPASSRLS;
         GRANT SELECT, INSERT, UPDATE ON filings TO uep_app;
         GRANT SELECT ON tenants TO uep_app;
         GRANT SELECT ON filings, tenants TO uep_reader;",
    );

    // 1. SCRAM-SHA-256 + TLS encrypted connection verification
    let super_dsn = format!(
        "postgresql://postgres:{}@127.0.0.1:{}/postgres",
        pg.super_pass, pg.port
    );
    let super_prov = PostgresProvider::new(
        PostgresProviderConfig::new(&super_dsn)
            .with_pool_size(4)
            .with_tls_ca_pem(&pg.ca_pem, true)
            .with_tls_server_name("localhost"),
    );

    // Schema discovery
    let schemas = super_prov.invoke("pg.schemas", BTreeMap::new()).unwrap();
    assert!(format!("{:?}", schemas).contains("public"));
    assert!(super_prov.used_tls(), "PostgreSQL TLS encryption must be active");

    let tables = super_prov.invoke("pg.tables", BTreeMap::new()).unwrap();
    let tbl_dbg = format!("{:?}", tables);
    assert!(tbl_dbg.contains("filings") && tbl_dbg.contains("tenants"));

    // 2. Atomic Transaction & Rollback (`pg.tx_insert_all`)
    // Row 2 violates CHECK (fee > 0) -> Row 1 MUST rollback atomically
    let bad_tx = super_prov.invoke(
        "pg.tx_insert_all",
        BTreeMap::from([
            ("table".into(), Value::Text("filings".into())),
            (
                "rows".into(),
                Value::List(vec![
                    Value::Record(BTreeMap::from([
                        ("docket".into(), Value::Text("EP-ROLLBACK-1".into())),
                        ("tenant_id".into(), Value::Text("acme".into())),
                        ("sector".into(), Value::Text("biotech".into())),
                        ("fee".into(), Value::Float(1000.0)),
                    ])),
                    Value::Record(BTreeMap::from([
                        ("docket".into(), Value::Text("EP-ROLLBACK-2".into())),
                        ("tenant_id".into(), Value::Text("acme".into())),
                        ("sector".into(), Value::Text("biotech".into())),
                        ("fee".into(), Value::Float(-50.0)), // violates CHECK (fee > 0)
                    ])),
                ]),
            ),
        ]),
    );
    assert!(bad_tx.is_err(), "Constraint failure must abort transaction");
    let check_rb = super_prov
        .invoke(
            "pg.query",
            BTreeMap::from([
                ("table".into(), Value::Text("filings".into())),
                ("filter_col".into(), Value::Text("docket".into())),
                ("filter_val".into(), Value::Text("EP-ROLLBACK-1".into())),
            ]),
        )
        .unwrap();
    assert_eq!(as_tbl(&check_rb).rows.len(), 0, "Rolled-back row must not persist");

    // Valid atomic multi-tenant seed via pg.tx_insert_all
    let ok_tx = super_prov
        .invoke(
            "pg.tx_insert_all",
            BTreeMap::from([
                ("table".into(), Value::Text("filings".into())),
                (
                    "rows".into(),
                    Value::List(vec![
                        Value::Record(BTreeMap::from([
                            ("docket".into(), Value::Text("EP-101".into())),
                            ("tenant_id".into(), Value::Text("acme".into())),
                            ("sector".into(), Value::Text("biotech".into())),
                            ("fee".into(), Value::Float(1800.0)),
                        ])),
                        Value::Record(BTreeMap::from([
                            ("docket".into(), Value::Text("EP-102".into())),
                            ("tenant_id".into(), Value::Text("acme".into())),
                            ("sector".into(), Value::Text("quantum".into())),
                            ("fee".into(), Value::Float(2200.0)),
                        ])),
                        Value::Record(BTreeMap::from([
                            ("docket".into(), Value::Text("US-201".into())),
                            ("tenant_id".into(), Value::Text("beta".into())),
                            ("sector".into(), Value::Text("biotech".into())),
                            ("fee".into(), Value::Float(950.0)),
                        ])),
                    ]),
                ),
            ]),
        )
        .unwrap();
    assert_eq!(ok_tx, Value::Int(3));

    // 3. Row Level Security isolation with real non-superuser DB role (`uep_app`)
    let app_dsn = format!("postgresql://uep_app:uep_app_pass@127.0.0.1:{}/postgres", pg.port);
    let acme_prov = PostgresProvider::new(
        PostgresProviderConfig::new(&app_dsn)
            .with_rls_tenant("acme")
            .with_tls_ca_pem(&pg.ca_pem, true)
            .with_tls_server_name("localhost"),
    );
    let beta_prov = PostgresProvider::new(
        PostgresProviderConfig::new(&app_dsn)
            .with_rls_tenant("beta")
            .with_tls_ca_pem(&pg.ca_pem, true)
            .with_tls_server_name("localhost"),
    );

    let acme_rows = acme_prov
        .invoke("pg.query", BTreeMap::from([("table".into(), Value::Text("filings".into()))]))
        .unwrap();
    let beta_rows = beta_prov
        .invoke("pg.query", BTreeMap::from([("table".into(), Value::Text("filings".into()))]))
        .unwrap();
    assert_eq!(as_tbl(&acme_rows).rows.len(), 2);
    assert_eq!(as_tbl(&beta_rows).rows.len(), 1);
    assert!(!format!("{:?}", acme_rows).contains("US-201"));

    // Cross-tenant RLS insert attempt blocked by PostgreSQL WITH CHECK policy
    let cross_insert = acme_prov.invoke(
        "pg.insert",
        BTreeMap::from([
            ("table".into(), Value::Text("filings".into())),
            (
                "values".into(),
                Value::Record(BTreeMap::from([
                    ("docket".into(), Value::Text("FORGED-99".into())),
                    ("tenant_id".into(), Value::Text("beta".into())),
                    ("sector".into(), Value::Text("biotech".into())),
                    ("fee".into(), Value::Float(500.0)),
                ])),
            ),
        ]),
    );
    assert!(cross_insert.is_err(), "PostgreSQL RLS must block cross-tenant write");

    // 4. DB-level read-only role permission check + parameterised injection immunity
    let ro_dsn = format!("postgresql://uep_reader:uep_read_pass@127.0.0.1:{}/postgres", pg.port);
    let ro_prov = PostgresProvider::new(PostgresProviderConfig::new(&ro_dsn));
    let denied_write = ro_prov.invoke(
        "pg.update",
        BTreeMap::from([
            ("table".into(), Value::Text("filings".into())),
            ("set_col".into(), Value::Text("fee".into())),
            ("set_val".into(), Value::Float(1.0)),
            ("where_col".into(), Value::Text("docket".into())),
            ("where_val".into(), Value::Text("EP-101".into())),
        ]),
    );
    assert!(denied_write.is_err(), "PostgreSQL GRANT SELECT must reject UPDATE");

    let inj = super_prov
        .invoke(
            "pg.query",
            BTreeMap::from([
                ("table".into(), Value::Text("filings".into())),
                ("filter_col".into(), Value::Text("docket".into())),
                ("filter_val".into(), Value::Text("' OR '1'='1".into())),
            ]),
        )
        .unwrap();
    assert_eq!(as_tbl(&inj).rows.len(), 0);

    // 5. Query pushdown: INNER JOIN + GROUP BY Aggregation
    let joined = super_prov
        .invoke(
            "pg.join",
            BTreeMap::from([
                ("left_table".into(), Value::Text("filings".into())),
                ("right_table".into(), Value::Text("tenants".into())),
                ("left_key".into(), Value::Text("tenant_id".into())),
                ("right_key".into(), Value::Text("id".into())),
            ]),
        )
        .unwrap();
    assert_eq!(as_tbl(&joined).rows.len(), 3);

    // 6. Scale Tests: Real 10,000, 100,000, and 1,000,000 PostgreSQL Rows + Aggregation Pushdown
    pg.exec_psql("CREATE TABLE scale_events (id BIGINT PRIMARY KEY, bucket INT NOT NULL, amount DOUBLE PRECISION NOT NULL);");
    let scale_targets = [
        (10_000i64, "10k"),
        (100_000i64, "100k"),
        (1_000_000i64, "1M"),
    ];
    let mut prev_max = 0i64;
    for (target, label) in scale_targets {
        let sql = format!(
            "INSERT INTO scale_events SELECT g, (g % 10)::INT, (g % 100)::DOUBLE PRECISION FROM generate_series({}, {}) AS g;",
            prev_max + 1,
            target
        );
        pg.exec_psql(&sql);
        prev_max = target;

        let t0 = Instant::now();
        let cnt_res = super_prov
            .invoke(
                "pg.aggregate",
                BTreeMap::from([
                    ("table".into(), Value::Text("scale_events".into())),
                    ("agg_fn".into(), Value::Text("COUNT".into())),
                    ("agg_col".into(), Value::Text("*".into())),
                ]),
            )
            .unwrap();
        let sum_grp = super_prov
            .invoke(
                "pg.aggregate",
                BTreeMap::from([
                    ("table".into(), Value::Text("scale_events".into())),
                    ("agg_fn".into(), Value::Text("SUM".into())),
                    ("agg_col".into(), Value::Text("amount".into())),
                    ("group_by".into(), Value::Text("bucket".into())),
                ]),
            )
            .unwrap();
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let cnt = as_tbl(&cnt_res).rows[0][0].as_i64().unwrap();
        assert_eq!(cnt, target);
        assert_eq!(as_tbl(&sum_grp).rows.len(), 10);
        println!("[LIVE_PG] Verified {} real rows aggregate pushdown in {:.2} ms", label, elapsed_ms);
    }

    // 7. Concurrent Connection Pool Execution (8 worker threads over pool_size=4)
    let shared_pg = Arc::new(
        PostgresProvider::new(
            PostgresProviderConfig::new(&super_dsn)
                .with_pool_size(4)
                .with_tls_ca_pem(&pg.ca_pem, true)
                .with_tls_server_name("localhost"),
        ),
    );
    let handles: Vec<_> = (0..8)
        .map(|tid| {
            let p = shared_pg.clone();
            thread::spawn(move || {
                for _ in 0..2 {
                    let r = p
                        .invoke(
                            "pg.aggregate",
                            BTreeMap::from([
                                ("table".into(), Value::Text("scale_events".into())),
                                ("agg_fn".into(), Value::Text("COUNT".into())),
                                ("agg_col".into(), Value::Text("*".into())),
                                ("filter_col".into(), Value::Text("bucket".into())),
                                ("filter_val".into(), Value::Int(tid % 10)),
                            ]),
                        )
                        .unwrap();
                    assert_eq!(as_tbl(&r).rows[0][0].as_i64().unwrap(), 100_000);
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    assert!(shared_pg.pool_len() >= 1 && shared_pg.pool_len() <= 4);

    // 8. Database Restart Recovery
    pg.restart();
    let post_restart = shared_pg
        .invoke(
            "pg.aggregate",
            BTreeMap::from([
                ("table".into(), Value::Text("scale_events".into())),
                ("agg_fn".into(), Value::Text("COUNT".into())),
                ("agg_col".into(), Value::Text("*".into())),
            ]),
        )
        .unwrap();
    assert_eq!(
        as_tbl(&post_restart).rows[0][0].as_i64().unwrap(),
        1_000_000,
        "Pooled provider must transparently recover after PostgreSQL restart"
    );
    println!("[LIVE_PG] Restart recovery + TLS + RLS + 1,000,000 rows PASSED");
}

// ============================================================================
// RAII Live RustFS v1.0.7 S3 Server Guard
// ============================================================================

struct LiveRustFsGuard {
    data_dir: PathBuf,
    port: u16,
    child: Child,
}

impl LiveRustFsGuard {
    fn start(bin_path: &Path, access_key: &str, secret_key: &str) -> Self {
        let data_dir = tmp_dir("rustfs");
        let port = free_port();
        let addr = format!("127.0.0.1:{}", port);
        let child = Command::new(bin_path)
            .arg("server")
            .arg("--address")
            .arg(&addr)
            .arg("--access-key")
            .arg(access_key)
            .arg("--secret-key")
            .arg(secret_key)
            .arg(&data_dir)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("Failed to spawn rustfs.exe");

        // Wait up to 15s for RustFS HTTP S3 engine to finish initializing (non-503 status)
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut ready = false;
        while Instant::now() < deadline {
            if let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let req = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", port);
                if s.write_all(req.as_bytes()).is_ok() {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = std::io::Read::read(&mut s, &mut buf) {
                        let line = String::from_utf8_lossy(&buf[..n]);
                        if line.starts_with("HTTP/1.") && !line.contains(" 503 ") {
                            ready = true;
                            break;
                        }
                    }
                }
            }
            thread::sleep(Duration::from_millis(100));
        }
        assert!(ready, "rustfs.exe did not become ready on {}", addr);

        Self {
            data_dir,
            port,
            child,
        }
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }
}

impl Drop for LiveRustFsGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.data_dir);
    }
}

/// Fault-injecting TCP pass-through proxy in front of live RustFS to prove
/// interrupted-transfer recovery via ObjectStorageProvider retry logic.
struct FaultProxy {
    port: u16,
    running: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
    attempts: Arc<AtomicUsize>,
}

impl FaultProxy {
    fn spawn(target_port: u16, drop_first_n: usize) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let running = Arc::new(AtomicBool::new(true));
        let r2 = running.clone();
        let attempts = Arc::new(AtomicUsize::new(0));
        let a2 = attempts.clone();

        let handle = thread::spawn(move || {
            while r2.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut client, _)) => {
                        let _ = client.set_nonblocking(false);
                        let n = a2.fetch_add(1, Ordering::SeqCst);
                        if n < drop_first_n {
                            // Immediately reset socket mid-transfer cleanly
                            let _ = client.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\npartial");
                            drop(client);
                            continue;
                        }
                        thread::spawn(move || {
                            if let Ok(mut upstream) = TcpStream::connect(("127.0.0.1", target_port)) {
                                let mut c_clone = client.try_clone().unwrap();
                                let mut u_clone = upstream.try_clone().unwrap();
                                let t1 = thread::spawn(move || {
                                    let _ = std::io::copy(&mut c_clone, &mut u_clone);
                                    let _ = u_clone.shutdown(std::net::Shutdown::Write);
                                });
                                let _ = std::io::copy(&mut upstream, &mut client);
                                let _ = t1.join();
                            }
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            port,
            running,
            handle: Some(handle),
            attempts,
        }
    }
}

impl Drop for FaultProxy {
    fn drop(&mut self) {
        self.running.store(false, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn test_phase6b_live_rustfs_s3_full_suite() {
    let Some(rustfs_bin) = find_rustfs_bin() else {
        if std::env::var("UEP_REQUIRE_LIVE_INFRA").as_deref() == Ok("1") {
            panic!("rustfs.exe not found; run scripts/setup_live_infra.ps1 first");
        }
        eprintln!("[SKIP_LIVE_S3] Portable RustFS absent; run scripts/setup_live_infra.ps1");
        return;
    };
    println!("[LIVE_S3] Starting RustFS from {}", rustfs_bin.display());
    let ak = "uepadmin1234";
    let sk = "uepsecret987654321";
    let s3 = LiveRustFsGuard::start(&rustfs_bin, ak, sk);

    let prov = ObjectStorageProvider::new(
        ObjectStoreConfig::new(s3.url(), ak)
            .with_secret_key(sk)
            .with_allowed_buckets(["ip-docs"])
            .with_required_prefix("acme/"),
    )
    .unwrap();

    // 1. Bucket creation + versioning enablement via signed S3 API
    assert_eq!(
        prov.invoke("obj.create_bucket", BTreeMap::from([("bucket".into(), Value::Text("ip-docs".into()))]))
            .unwrap(),
        Value::Bool(true)
    );
    assert_eq!(
        prov.invoke("obj.enable_versioning", BTreeMap::from([("bucket".into(), Value::Text("ip-docs".into()))]))
            .unwrap(),
        Value::Bool(true)
    );

    // 2. Scoped security policies: wrong bucket / wrong prefix / traversal
    assert_eq!(
        prov.invoke(
            "obj.list",
            BTreeMap::from([("bucket".into(), Value::Text("other-bucket".into()))]),
        )
        .unwrap_err()
        .code,
        ErrorCode::PermissionDenied
    );
    assert_eq!(
        prov.invoke(
            "obj.put",
            BTreeMap::from([
                ("bucket".into(), Value::Text("ip-docs".into())),
                ("key".into(), Value::Text("beta/leak.txt".into())),
                ("content".into(), Value::Text("blocked".into())),
            ]),
        )
        .unwrap_err()
        .code,
        ErrorCode::PermissionDenied
    );
    assert_eq!(
        prov.invoke(
            "obj.head",
            BTreeMap::from([
                ("bucket".into(), Value::Text("ip-docs".into())),
                ("key".into(), Value::Text("acme/../../etc/passwd".into())),
            ]),
        )
        .unwrap_err()
        .code,
        ErrorCode::SandboxViolation
    );

    // 3. Versioned uploads + real S3 HEAD / XML ListObjectsV2 / ListVersions
    let p1 = prov
        .invoke(
            "obj.put",
            BTreeMap::from([
                ("bucket".into(), Value::Text("ip-docs".into())),
                ("key".into(), Value::Text("acme/policy.txt".into())),
                ("content".into(), Value::Text("UEP S3 version one payload".into())),
            ]),
        )
        .unwrap();
    let p2 = prov
        .invoke(
            "obj.put",
            BTreeMap::from([
                ("bucket".into(), Value::Text("ip-docs".into())),
                ("key".into(), Value::Text("acme/policy.txt".into())),
                ("content".into(), Value::Text("UEP S3 version two payload updated".into())),
            ]),
        )
        .unwrap();
    assert_ne!(
        as_rec(&p1).get("version_id"),
        as_rec(&p2).get("version_id"),
        "Versioned S3 puts must assign distinct version_id headers"
    );

    let listed = prov
        .invoke(
            "obj.list",
            BTreeMap::from([
                ("bucket".into(), Value::Text("ip-docs".into())),
                ("prefix".into(), Value::Text("acme/".into())),
            ]),
        )
        .unwrap();
    assert_eq!(as_tbl(&listed).rows.len(), 1);

    let versions = prov
        .invoke(
            "obj.list_versions",
            BTreeMap::from([
                ("bucket".into(), Value::Text("ip-docs".into())),
                ("prefix".into(), Value::Text("acme/policy".into())),
            ]),
        )
        .unwrap();
    assert_eq!(as_tbl(&versions).rows.len(), 2, "Both object versions must appear in S3 versions");

    // 4. Large File (> 1.5 MiB) Upload + Chunked Range Reads + End-to-End SHA-384 Verification
    let chunk_unit = "UEP-RUSTFS-BLOCK-0123456789ABCDEF\n";
    let large_payload = chunk_unit.repeat(48_000); // ~1.68 MiB
    assert!(large_payload.len() > 1_500_000);
    let large_put = prov
        .invoke(
            "obj.put",
            BTreeMap::from([
                ("bucket".into(), Value::Text("ip-docs".into())),
                ("key".into(), Value::Text("acme/large_corpus.txt".into())),
                ("content".into(), Value::Text(large_payload.clone())),
            ]),
        )
        .unwrap();
    let expected_sha384 = as_rec(&large_put).get("sha384").unwrap().clone();

    let head = prov
        .invoke(
            "obj.ref_descriptor",
            BTreeMap::from([
                ("bucket".into(), Value::Text("ip-docs".into())),
                ("key".into(), Value::Text("acme/large_corpus.txt".into())),
            ]),
        )
        .unwrap();
    assert_eq!(as_rec(&head).get("size_bytes"), Some(&Value::Int(large_payload.len() as i64)));
    assert_eq!(as_rec(&head).get("sha384"), Some(&expected_sha384));

    let mut reassembled = String::with_capacity(large_payload.len());
    let win: usize = 262_144;
    let mut off = 0usize;
    while off < large_payload.len() {
        let end = (off + win - 1).min(large_payload.len() - 1);
        let rng = prov
            .invoke(
                "obj.get_range",
                BTreeMap::from([
                    ("bucket".into(), Value::Text("ip-docs".into())),
                    ("key".into(), Value::Text("acme/large_corpus.txt".into())),
                    ("start".into(), Value::Int(off as i64)),
                    ("end".into(), Value::Int(end as i64)),
                ]),
            )
            .unwrap();
        let data = as_rec(&rng).get("data").unwrap().as_str().unwrap();
        reassembled.push_str(data);
        off = end + 1;
    }
    assert_eq!(reassembled, large_payload, "Reassembled ranged reads must equal full 1.6MB object");

    // 5. Credential Rejection & Rotation Verification
    let bad_cred_prov = ObjectStorageProvider::new(
        ObjectStoreConfig::new(s3.url(), ak).with_secret_key("wrong_rotated_secret_key"),
    )
    .unwrap();
    let rej = bad_cred_prov.invoke(
        "obj.list",
        BTreeMap::from([("bucket".into(), Value::Text("ip-docs".into()))]),
    );
    assert!(rej.is_err(), "Wrong SigV4 key must be rejected by RustFS");

    // Rotate server credentials cleanly & confirm old creds fail while new creds succeed
    let ak_new = "uepadmin_rot2";
    let sk_new = "uepsecret_rotated_2026_key";
    let s3_rot = LiveRustFsGuard::start(&rustfs_bin, ak_new, sk_new);
    let old_client_against_rotated = ObjectStorageProvider::new(
        ObjectStoreConfig::new(s3_rot.url(), ak).with_secret_key(sk),
    )
    .unwrap();
    assert!(old_client_against_rotated
        .invoke("obj.create_bucket", BTreeMap::from([("bucket".into(), Value::Text("rot-bkt".into()))]))
        .is_err());
    let new_client = ObjectStorageProvider::new(
        ObjectStoreConfig::new(s3_rot.url(), ak_new).with_secret_key(sk_new),
    )
    .unwrap();
    assert_eq!(
        new_client
            .invoke("obj.create_bucket", BTreeMap::from([("bucket".into(), Value::Text("rot-bkt".into()))]))
            .unwrap(),
        Value::Bool(true)
    );

    // 6. Interrupted Transfer & Automatic Retry Recovery (via FaultProxy -> live RustFS)
    // Note: FaultProxy drops connection #1 mid-body; ObjectStorageProvider retries and succeeds on connection #2
    let proxy = FaultProxy::spawn(s3.port, 1);
    let proxy_prov = ObjectStorageProvider::new(
        ObjectStoreConfig::new(format!("http://127.0.0.1:{}", proxy.port), ak)
            .with_secret_key(sk)
            .with_retries(2),
    )
    .unwrap();
    // Important: proxy host:port differs from RustFS if Host header mismatch? Wait: RustFS with path-style routing ignores port on Host for AWS SigV4 (signed against Host sent)!
    let recovered = proxy_prov
        .invoke(
            "obj.get_range",
            BTreeMap::from([
                ("bucket".into(), Value::Text("ip-docs".into())),
                ("key".into(), Value::Text("acme/policy.txt".into())),
                ("start".into(), Value::Int(0)),
                ("end".into(), Value::Int(14)),
            ]),
        )
        .unwrap();
    assert_eq!(proxy.attempts.load(Ordering::SeqCst), 2);
    assert_eq!(
        as_rec(&recovered).get("data").unwrap().as_str().unwrap(),
        "UEP S3 version "
    );

    // 7. Delete verification
    assert_eq!(
        prov.invoke(
            "obj.delete",
            BTreeMap::from([
                ("bucket".into(), Value::Text("ip-docs".into())),
                ("key".into(), Value::Text("acme/large_corpus.txt".into())),
            ]),
        )
        .unwrap(),
        Value::Bool(true)
    );
    let post_del = prov
        .invoke(
            "obj.list",
            BTreeMap::from([("bucket".into(), Value::Text("ip-docs".into()))]),
        )
        .unwrap();
    assert_eq!(as_tbl(&post_del).rows.len(), 1);
    let _unused: HashMap<String, String> = HashMap::new();
    println!("[LIVE_S3] RustFS v1.0.7 live SigV4 + versioning + >1.6MB range + rotation + recovery PASSED");
}

/// Prepared Google Drive v3 live test — intentionally `#[ignore]` until an operator supplies
/// explicit, non-production OAuth test credentials via `UEP_GDRIVE_TEST_ACCESS_TOKEN`.
#[test]
#[ignore = "Blocked: requires explicitly authorized non-production UEP_GDRIVE_TEST_ACCESS_TOKEN"]
fn test_phase6b_live_google_drive_explicit_auth_required() {
    let token = std::env::var("UEP_GDRIVE_TEST_ACCESS_TOKEN")
        .expect("Supply explicitly authorized non-production OAuth token in UEP_GDRIVE_TEST_ACCESS_TOKEN");
    let email = std::env::var("UEP_GDRIVE_TEST_EMAIL").unwrap_or_else(|_| "test-sandbox@example.invalid".into());
    let cfg = GoogleDriveOAuthConfig::new(
        "https://www.googleapis.com",
        email,
        token,
        vec!["https://www.googleapis.com/auth/drive.readonly".into()],
        false,
    )
    .unwrap();
    let prov = GoogleDriveProvider::new(cfg).unwrap();
    let files = prov
        .invoke(
            "gdrive.list_files",
            BTreeMap::from([("page_size".into(), Value::Int(5))]),
        )
        .unwrap();
    assert!(matches!(files, Value::Table(_)));
    let changes = prov
        .invoke("gdrive.get_start_page_token", BTreeMap::new())
        .unwrap();
    assert!(matches!(changes, Value::Record(_)));
}
