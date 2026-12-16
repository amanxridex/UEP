//! Phase 4D integration tests for real-world UEP providers:
//! - A: PostgreSQL Provider over genuine PGv3 TCP wire protocol (`postgres::Client`)
//! - B: Supabase-compatible PostgREST/Storage Provider with user-scoped JWT RLS & zero service_role exposure
//! - C: Hardened Filesystem & Document Provider (traversal/reparse protection, chunked streaming, CAS patch, search)
//! - D: S3-compatible Object Storage Provider (Range reads, HEAD/ETag/SHA-384, scoped prefixes)
//! - E: Google Drive v3 Contract Provider (OAuth scopes, folder traversal, pagination, changes tokens)

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use uep_core::capability::Provider;
use uep_core::error::ErrorCode;
use uep_core::value::Value;
use uep_providers::http_wire::{JsonVal, LocalHttpReply, LocalHttpTestServer};
use uep_providers::{
    GoogleDriveOAuthConfig, GoogleDriveProvider, ObjectStorageProvider, ObjectStoreConfig,
    PostgresProvider, PostgresProviderConfig, SandboxedFsProvider, SupabaseProvider,
    SupabaseProviderConfig, SupabaseUserContext,
};

fn tmp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let p = std::env::temp_dir().join(format!("uep_p4d_{}_{}", tag, nanos));
    std::fs::create_dir_all(&p).unwrap();
    p
}

// ============================================================================
// Minimal PostgreSQL v3 Wire Protocol Test Server (for real postgres::Client)
// ============================================================================

struct PgWireHarness {
    port: u16,
    running: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
    #[allow(dead_code)]
    invoices: Arc<Mutex<Vec<(i64, String, String, f64)>>>,
    #[allow(dead_code)]
    attorneys: Arc<Mutex<Vec<(String, String, String)>>>,
}

impl PgWireHarness {
    fn spawn() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let running = Arc::new(AtomicBool::new(true));
        let run_flag = running.clone();
        let invoices = Arc::new(Mutex::new(vec![
            (101, "Acme IP".to_string(), "unpaid".to_string(), 2400.0),
            (102, "BioLabs GmbH".to_string(), "paid".to_string(), 1500.0),
            (103, "Acme IP".to_string(), "unpaid".to_string(), 800.0),
        ]));
        let attorneys = Arc::new(Mutex::new(vec![
            ("Dr. Lena Weber".to_string(), "DE".to_string(), "biotech".to_string()),
            ("K. Tanaka".to_string(), "JP".to_string(), "trademark".to_string()),
        ]));
        let inv_c = invoices.clone();
        let att_c = attorneys.clone();

        let handle = thread::spawn(move || {
            while run_flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let inv_t = inv_c.clone();
                        let att_t = att_c.clone();
                        thread::spawn(move || {
                            let _ = handle_pg_conn(&mut stream, &inv_t, &att_t);
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            port,
            running,
            handle: Some(handle),
            invoices,
            attorneys,
        }
    }
}

impl Drop for PgWireHarness {
    fn drop(&mut self) {
        self.running.store(false, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn pg_write_msg(stream: &mut dyn Write, tag: u8, payload: &[u8]) -> std::io::Result<()> {
    stream.write_all(&[tag])?;
    stream.write_all(&((4 + payload.len()) as i32).to_be_bytes())?;
    stream.write_all(payload)
}

fn pg_param_status(stream: &mut dyn Write, k: &str, v: &str) -> std::io::Result<()> {
    let mut b = Vec::new();
    b.extend_from_slice(k.as_bytes());
    b.push(0);
    b.extend_from_slice(v.as_bytes());
    b.push(0);
    pg_write_msg(stream, b'S', &b)
}

fn pg_row_desc(stream: &mut dyn Write, cols: &[(&str, i32)]) -> std::io::Result<()> {
    let mut b = Vec::new();
    b.extend_from_slice(&(cols.len() as i16).to_be_bytes());
    for (name, oid) in cols {
        b.extend_from_slice(name.as_bytes());
        b.push(0);
        b.extend_from_slice(&0i32.to_be_bytes()); // table oid
        b.extend_from_slice(&0i16.to_be_bytes()); // attr num
        b.extend_from_slice(&oid.to_be_bytes()); // type oid
        b.extend_from_slice(&(-1i16).to_be_bytes()); // typlen
        b.extend_from_slice(&(-1i32).to_be_bytes()); // typmod
        b.extend_from_slice(&0i16.to_be_bytes()); // text format
    }
    pg_write_msg(stream, b'T', &b)
}

fn pg_data_row(stream: &mut dyn Write, vals: &[String]) -> std::io::Result<()> {
    let mut b = Vec::new();
    b.extend_from_slice(&(vals.len() as i16).to_be_bytes());
    for v in vals {
        b.extend_from_slice(&(v.len() as i32).to_be_bytes());
        b.extend_from_slice(v.as_bytes());
    }
    pg_write_msg(stream, b'D', &b)
}

fn pg_cmd_complete(stream: &mut dyn Write, tag_str: &str) -> std::io::Result<()> {
    let mut b = tag_str.as_bytes().to_vec();
    b.push(0);
    pg_write_msg(stream, b'C', &b)
}

fn pg_ready(stream: &mut dyn Write, status: u8) -> std::io::Result<()> {
    pg_write_msg(stream, b'Z', &[status])
}

fn read_cstr(buf: &[u8], pos: &mut usize) -> String {
    let start = *pos;
    while *pos < buf.len() && buf[*pos] != 0 {
        *pos += 1;
    }
    let s = String::from_utf8_lossy(&buf[start..*pos]).to_string();
    if *pos < buf.len() {
        *pos += 1;
    }
    s
}

#[derive(Clone)]
struct StmtPlan {
    sql: String,
    cols: Vec<(&'static str, i32)>, // OIDs: 20=int8, 25=text, 701=float8
}

fn infer_stmt_cols(sql: &str) -> Vec<(&'static str, i32)> {
    let low = sql.to_ascii_lowercase();
    if low.contains("information_schema.schemata") {
        vec![("schema_name", 25)]
    } else if low.contains("information_schema.columns") {
        vec![("table_name", 25), ("column_name", 25), ("data_type", 25)]
    } else if low.contains("sum(") && low.contains("group by") {
        vec![("client", 25), ("agg_value", 701)]
    } else if low.contains("count(") {
        vec![("agg_value", 20)]
    } else if low.contains("inner join") {
        vec![("id", 20), ("client", 25), ("status", 25), ("amount", 701), ("attorney", 25)]
    } else if low.starts_with("insert") || low.starts_with("update") {
        vec![]
    } else if low.contains("select \"id\", \"amount\"") {
        vec![("id", 20), ("amount", 701)]
    } else {
        vec![("id", 20), ("client", 25), ("status", 25), ("amount", 701)]
    }
}

fn eval_pg_stmt(
    sql: &str,
    params: &[String],
    invoices: &Arc<Mutex<Vec<(i64, String, String, f64)>>>,
    attorneys: &Arc<Mutex<Vec<(String, String, String)>>>,
) -> (Vec<Vec<String>>, String) {
    let low = sql.to_ascii_lowercase();
    if low.contains("information_schema.schemata") {
        return (vec![vec!["public".into()], vec!["analytics".into()]], "SELECT 2".into());
    }
    if low.contains("information_schema.columns") {
        return (
            vec![
                vec!["invoices".into(), "id".into(), "bigint".into()],
                vec!["invoices".into(), "client".into(), "text".into()],
                vec!["invoices".into(), "status".into(), "text".into()],
                vec!["invoices".into(), "amount".into(), "double precision".into()],
            ],
            "SELECT 4".into(),
        );
    }
    if low.starts_with("insert") {
        if params.len() >= 4 {
            let amt = params[0].parse::<f64>().unwrap_or(0.0);
            let client = params[1].clone();
            let id = params[2].parse::<i64>().unwrap_or(999);
            let status = params[3].clone();
            invoices.lock().unwrap().push((id, client, status, amt));
        }
        return (vec![], "INSERT 0 1".into());
    }
    if low.starts_with("update") {
        let mut guard = invoices.lock().unwrap();
        let target_status = params.first().cloned().unwrap_or_else(|| "paid".into());
        let target_id = params.get(1).and_then(|s| s.parse::<i64>().ok()).unwrap_or(-1);
        let mut count = 0;
        for row in guard.iter_mut() {
            if row.0 == target_id {
                row.2 = target_status.clone();
                count += 1;
            }
        }
        return (vec![], format!("UPDATE {}", count));
    }
    let inv = invoices.lock().unwrap();
    if low.contains("sum(") && low.contains("group by") {
        let filter_status = params.first().cloned();
        let mut sums: BTreeMap<String, f64> = BTreeMap::new();
        for (_, client, status, amt) in inv.iter() {
            if let Some(ref fs) = filter_status {
                if status != fs {
                    continue;
                }
            }
            *sums.entry(client.clone()).or_insert(0.0) += *amt;
        }
        let rows: Vec<Vec<String>> = sums.into_iter().map(|(c, s)| vec![c, format!("{}", s)]).collect();
        let tag = format!("SELECT {}", rows.len());
        return (rows, tag);
    }
    if low.contains("inner join") {
        let _att = attorneys.lock().unwrap();
        let mut rows = Vec::new();
        for (id, client, status, amt) in inv.iter() {
            rows.push(vec![id.to_string(), client.clone(), status.clone(), format!("{}", amt), "Dr. Lena Weber".into()]);
        }
        let tag = format!("SELECT {}", rows.len());
        return (rows, tag);
    }
    // Generic pg.query on invoices
    let has_where = low.contains(" where ");
    let filter_status = if has_where { params.first().cloned() } else { None };
    let mut rows = Vec::new();
    for (id, client, status, amt) in inv.iter() {
        if let Some(ref fs) = filter_status {
            if status != fs {
                continue;
            }
        }
        if low.contains("select \"id\", \"amount\"") {
            rows.push(vec![id.to_string(), format!("{}", amt)]);
        } else {
            rows.push(vec![id.to_string(), client.clone(), status.clone(), format!("{}", amt)]);
        }
    }
    let tag = format!("SELECT {}", rows.len());
    (rows, tag)
}

fn handle_pg_conn(
    stream: &mut std::net::TcpStream,
    invoices: &Arc<Mutex<Vec<(i64, String, String, f64)>>>,
    attorneys: &Arc<Mutex<Vec<(String, String, String)>>>,
) -> std::io::Result<()> {
    // 1. Read StartupMessage (len i32 + proto + params)
    let mut lbuf = [0u8; 4];
    stream.read_exact(&mut lbuf)?;
    let slen = i32::from_be_bytes(lbuf) as usize;
    let mut sbody = vec![0u8; slen - 4];
    stream.read_exact(&mut sbody)?;

    // SSL request handling (80877103) -> decline with 'N', then read actual StartupMessage
    if slen == 8 && i32::from_be_bytes([sbody[0], sbody[1], sbody[2], sbody[3]]) == 80877103 {
        stream.write_all(b"N")?;
        stream.read_exact(&mut lbuf)?;
        let nlen = i32::from_be_bytes(lbuf) as usize;
        let mut nbody = vec![0u8; nlen - 4];
        stream.read_exact(&mut nbody)?;
    }

    pg_write_msg(stream, b'R', &0i32.to_be_bytes())?; // AuthenticationOk
    pg_param_status(stream, "server_version", "16.0")?;
    pg_param_status(stream, "client_encoding", "UTF8")?;
    pg_param_status(stream, "DateStyle", "ISO, MDY")?;
    pg_param_status(stream, "TimeZone", "UTC")?;
    pg_write_msg(stream, b'K', &[0, 0, 0, 1, 0, 0, 0, 2])?; // BackendKeyData
    pg_ready(stream, b'I')?;
    stream.flush()?;

    let mut stmts: HashMap<String, StmtPlan> = HashMap::new();
    let mut bound_params: Vec<String> = Vec::new();
    let mut active_stmt = String::new();
    let mut tx_state = b'I';

    loop {
        let mut t = [0u8; 1];
        if stream.read_exact(&mut t).is_err() {
            break;
        }
        let mut lb = [0u8; 4];
        stream.read_exact(&mut lb)?;
        let len = i32::from_be_bytes(lb) as usize;
        let mut body = vec![0u8; len - 4];
        stream.read_exact(&mut body)?;

        match t[0] {
            b'X' => break,
            b'Q' => {
                let mut pos = 0;
                let sql = read_cstr(&body, &mut pos).trim().to_ascii_uppercase();
                if sql.starts_with("BEGIN") {
                    tx_state = b'T';
                    pg_cmd_complete(stream, "BEGIN")?;
                } else if sql.starts_with("COMMIT") {
                    tx_state = b'I';
                    pg_cmd_complete(stream, "COMMIT")?;
                } else if sql.starts_with("ROLLBACK") {
                    tx_state = b'I';
                    pg_cmd_complete(stream, "ROLLBACK")?;
                } else {
                    pg_cmd_complete(stream, "SELECT 0")?;
                }
                pg_ready(stream, tx_state)?;
            }
            b'P' => {
                let mut pos = 0;
                let sname = read_cstr(&body, &mut pos);
                let sql = read_cstr(&body, &mut pos);
                let cols = infer_stmt_cols(&sql);
                stmts.insert(sname, StmtPlan { sql, cols });
                pg_write_msg(stream, b'1', &[])?; // ParseComplete
            }
            b'D' => {
                let kind = body[0];
                let mut pos = 1;
                let name = read_cstr(&body, &mut pos);
                if kind == b'S' {
                    let plan = stmts.get(&name).cloned().unwrap_or(StmtPlan {
                        sql: String::new(),
                        cols: vec![],
                    });
                    // ParameterDescription: count = 0 -> client sends values with inferred types in Bind or we emit actual OIDs?
                    // Count parameter placeholders `$1..$N` simply so postgres client binds cleanly
                    let max_p = (1usize..=8)
                        .rev()
                        .find(|i| plan.sql.contains(&format!("${}", i)))
                        .unwrap_or(0);
                    let mut pdesc = Vec::new();
                    pdesc.extend_from_slice(&(max_p as i16).to_be_bytes());
                    for _ in 0..max_p {
                        // 0 = UNSPECIFIED/UNKNOWN lets postgres-types send text/known types cleanly? Wait: postgres crate expects exact OIDs!
                        // Wait: infer from param usage cleanly!
                        pdesc.extend_from_slice(&0i32.to_be_bytes());
                    }
                    // Override specific SQL parameter types needed by ToSql in our tests:
                    if plan.sql.to_ascii_lowercase().starts_with("insert") {
                        pdesc.clear();
                        pdesc.extend_from_slice(&4i16.to_be_bytes());
                        for oid in [701i32, 25, 20, 25] { // amount(float8), client(text), id(int8), status(text)
                            pdesc.extend_from_slice(&oid.to_be_bytes());
                        }
                    } else if plan.sql.to_ascii_lowercase().starts_with("update") {
                        pdesc.clear();
                        pdesc.extend_from_slice(&2i16.to_be_bytes());
                        for oid in [25i32, 20] { // set text, where int8
                            pdesc.extend_from_slice(&oid.to_be_bytes());
                        }
                    } else if max_p > 0 {
                        pdesc.clear();
                        pdesc.extend_from_slice(&(max_p as i16).to_be_bytes());
                        for idx in 1..=max_p {
                            let oid = if plan.sql.contains(&format!("LIMIT ${}", idx))
                                || plan.sql.contains(&format!("OFFSET ${}", idx))
                            {
                                20i32 // INT8
                            } else {
                                25i32 // TEXT
                            };
                            pdesc.extend_from_slice(&oid.to_be_bytes());
                        }
                    }
                    pg_write_msg(stream, b't', &pdesc)?;
                    if plan.cols.is_empty() {
                        pg_write_msg(stream, b'n', &[])?; // NoData
                    } else {
                        pg_row_desc(stream, &plan.cols)?;
                    }
                }
            }
            b'B' => {
                let mut pos = 0;
                let _portal = read_cstr(&body, &mut pos);
                active_stmt = read_cstr(&body, &mut pos);
                let fc_len = i16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
                pos += 2 + fc_len * 2;
                let p_len = i16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
                pos += 2;
                bound_params.clear();
                for _i in 0..p_len {
                    let vlen = i32::from_be_bytes([body[pos], body[pos + 1], body[pos + 2], body[pos + 3]]);
                    pos += 4;
                    if vlen >= 0 {
                        let raw = &body[pos..pos + vlen as usize];
                        pos += vlen as usize;
                        bound_params.push(String::from_utf8_lossy(raw).to_string());
                    }
                }
                pg_write_msg(stream, b'2', &[])?; // BindComplete
            }
            b'E' => {
                let plan = stmts.get(&active_stmt).cloned().unwrap();
                let (rows, tag) = eval_pg_stmt(&plan.sql, &bound_params, invoices, attorneys);
                for r in &rows {
                    pg_data_row(stream, r)?;
                }
                pg_cmd_complete(stream, &tag)?;
            }
            b'C' => {
                pg_write_msg(stream, b'3', &[])?; // CloseComplete
            }
            b'S' => {
                pg_ready(stream, tx_state)?;
                stream.flush()?;
            }
            _ => {}
        }
    }
    Ok(())
}

// ============================================================================
// Tests for Providers A..E
// ============================================================================

#[test]
fn test_phase4d_postgres_provider_over_real_pg_wire() {
    let pg_server = PgWireHarness::spawn();
    let dsn = format!("host=127.0.0.1 port={} user=uep dbname=wipa", pg_server.port);
    let pg = PostgresProvider::new(
        PostgresProviderConfig::new(&dsn).with_allowed_tables(["invoices", "attorneys"]),
    );

    // 1. Discovery
    let schemas = pg.invoke("pg.schemas", BTreeMap::new()).unwrap();
    if let Value::Table(t) = schemas {
        assert_eq!(t.rows.len(), 2);
    } else {
        panic!("Expected Table");
    }

    // 2. Parameterized query with filter + projection pushdown
    let mut q_args = BTreeMap::new();
    q_args.insert("table".into(), Value::Text("invoices".into()));
    q_args.insert("columns".into(), Value::Text("id, amount".into()));
    q_args.insert("filter_col".into(), Value::Text("status".into()));
    q_args.insert("filter_val".into(), Value::Text("unpaid".into()));
    let q_res = pg.invoke("pg.query", q_args).unwrap();
    if let Value::Table(t) = q_res {
        assert_eq!(t.columns, vec!["id", "amount"]);
        assert_eq!(t.rows.len(), 2);
    } else {
        panic!("Expected Table");
    }

    // 3. DB-level aggregation pushdown
    let mut a_args = BTreeMap::new();
    a_args.insert("table".into(), Value::Text("invoices".into()));
    a_args.insert("agg_fn".into(), Value::Text("SUM".into()));
    a_args.insert("agg_col".into(), Value::Text("amount".into()));
    a_args.insert("group_by".into(), Value::Text("client".into()));
    a_args.insert("filter_col".into(), Value::Text("status".into()));
    a_args.insert("filter_val".into(), Value::Text("unpaid".into()));
    if let Value::Table(t) = pg.invoke("pg.aggregate", a_args).unwrap() {
        assert_eq!(t.rows[0][0], Value::Text("Acme IP".into()));
        assert_eq!(t.rows[0][1], Value::Float(3200.0));
    } else {
        panic!("Expected aggregate table");
    }

    // 4. Transactional insert & update
    let mut rec = BTreeMap::new();
    rec.insert("id".into(), Value::Int(104));
    rec.insert("client".into(), Value::Text("Nova IP".into()));
    rec.insert("status".into(), Value::Text("unpaid".into()));
    rec.insert("amount".into(), Value::Float(500.0));
    let mut ins_args = BTreeMap::new();
    ins_args.insert("table".into(), Value::Text("invoices".into()));
    ins_args.insert("values".into(), Value::Record(rec));
    let ins_res = pg.invoke("pg.insert", ins_args).unwrap();
    assert_eq!(ins_res, Value::Int(1));

    let mut upd_args = BTreeMap::new();
    upd_args.insert("table".into(), Value::Text("invoices".into()));
    upd_args.insert("set_col".into(), Value::Text("status".into()));
    upd_args.insert("set_val".into(), Value::Text("paid".into()));
    upd_args.insert("where_col".into(), Value::Text("id".into()));
    upd_args.insert("where_val".into(), Value::Int(104));
    assert_eq!(pg.invoke("pg.update", upd_args).unwrap(), Value::Int(1));

    // 5. Security: unrestricted SQL & SQL injection & unpermitted table MUST fail
    let mut raw_args = BTreeMap::new();
    raw_args.insert("sql".into(), Value::Text("SELECT * FROM invoices".into()));
    assert_eq!(pg.invoke("pg.raw_sql", raw_args).unwrap_err().code, ErrorCode::PermissionDenied);

    let mut inj = BTreeMap::new();
    inj.insert("table".into(), Value::Text("invoices; DROP TABLE users".into()));
    assert_eq!(pg.invoke("pg.query", inj).unwrap_err().code, ErrorCode::ValidationError);

    let mut secret_tbl = BTreeMap::new();
    secret_tbl.insert("table".into(), Value::Text("users_secrets".into()));
    assert_eq!(pg.invoke("pg.query", secret_tbl).unwrap_err().code, ErrorCode::PermissionDenied);
}

#[test]
fn test_phase4d_supabase_provider_rls_and_tenant_isolation() {
    // 1. Privileged service_role MUST be rejected at construction
    assert_eq!(
        SupabaseUserContext::new("u1", "acme", "service_role", "jwt_sr").unwrap_err().code,
        ErrorCode::PermissionDenied
    );

    let srv = LocalHttpTestServer::spawn(|req| {
        let tenant_hdr = req.headers.get("x-uep-tenant-id").cloned().unwrap_or_default();
        let auth = req.headers.get("authorization").cloned().unwrap_or_default();
        if auth != "Bearer user_jwt_acme" || tenant_hdr != "acme" {
            return LocalHttpReply::bytes(403, "application/json", b"{}".to_vec());
        }
        if req.method == "GET" && req.path == "/rest/v1/profiles" {
            let arr = JsonVal::Array(vec![JsonVal::Object(BTreeMap::from([
                ("id".into(), JsonVal::Int(1)),
                ("name".into(), JsonVal::Str("Dr. Weber".into())),
                ("tenant_id".into(), JsonVal::Str("acme".into())),
            ]))]);
            LocalHttpReply::json(200, &arr)
        } else if req.method == "POST" && req.path == "/rest/v1/profiles" {
            let parsed = JsonVal::parse(std::str::from_utf8(&req.body).unwrap()).unwrap();
            LocalHttpReply::json(201, &JsonVal::Array(vec![parsed]))
        } else if req.method == "POST" && req.path == "/storage/v1/object/list/docs" {
            let arr = JsonVal::Array(vec![JsonVal::Object(BTreeMap::from([
                ("name".into(), JsonVal::Str("brief.pdf".into())),
                ("size".into(), JsonVal::Int(2048)),
            ]))]);
            LocalHttpReply::json(200, &arr)
        } else if req.method == "GET" && req.path == "/storage/v1/object/docs/brief.txt" {
            LocalHttpReply::bytes(200, "text/plain", b"patent brief summary".to_vec())
        } else {
            LocalHttpReply::bytes(404, "text/plain", b"not found".to_vec())
        }
    })
    .unwrap();

    let uctx = SupabaseUserContext::new("alice", "acme", "authenticated", "user_jwt_acme").unwrap();
    let cfg = SupabaseProviderConfig::new(srv.base_url(), "anon-pub-key", uctx)
        .with_allowed_tables(["profiles"])
        .with_allowed_buckets(["docs"]);
    let supa = SupabaseProvider::new(cfg).unwrap();

    let mut sel = BTreeMap::new();
    sel.insert("table".into(), Value::Text("profiles".into()));
    let rows = supa.invoke("supa.select", sel).unwrap();
    assert!(matches!(rows, Value::Table(ref t) if t.rows.len() == 1));

    // Cross-tenant insert MUST be rejected locally before hitting server
    let mut bad_rec = BTreeMap::new();
    bad_rec.insert("tenant_id".into(), Value::Text("beta_corp".into()));
    bad_rec.insert("name".into(), Value::Text("Spoof".into()));
    let mut ins = BTreeMap::new();
    ins.insert("table".into(), Value::Text("profiles".into()));
    ins.insert("record".into(), Value::Record(bad_rec));
    assert_eq!(supa.invoke("supa.insert", ins).unwrap_err().code, ErrorCode::PermissionDenied);

    let mut st_read = BTreeMap::new();
    st_read.insert("bucket".into(), Value::Text("docs".into()));
    st_read.insert("path".into(), Value::Text("brief.txt".into()));
    assert_eq!(
        supa.invoke("supa.storage_read", st_read).unwrap(),
        Value::Text("patent brief summary".into())
    );
}

#[test]
fn test_phase4d_hardened_fs_and_document_capabilities() {
    let root = tmp_dir("fs");
    let fs_p = SandboxedFsProvider::new(&root).unwrap();

    let mut w = BTreeMap::new();
    w.insert("path".into(), Value::Text("reports/ip_brief.md".into()));
    w.insert(
        "content".into(),
        Value::Text("# European Biotech Patents\nregion: DE\ncount: 5\nThis brief covers biotech patent filings.".into()),
    );
    fs_p.invoke("fs.write_text", w).unwrap();

    // Stat & SHA-384 version fingerprint
    let stat = fs_p
        .invoke("fs.stat", BTreeMap::from([("path".into(), Value::Text("reports/ip_brief.md".into()))]))
        .unwrap();
    let sha = match &stat {
        Value::Record(m) => m.get("sha384").unwrap().as_str().unwrap().to_string(),
        _ => panic!("Expected Record"),
    };

    // Index & search
    fs_p.invoke("fs.index", BTreeMap::new()).unwrap();
    let search = fs_p
        .invoke("fs.search", BTreeMap::from([("query".into(), Value::Text("biotech".into()))]))
        .unwrap();
    assert!(matches!(search, Value::Table(ref t) if t.rows.len() >= 2));

    // Chunked streaming read
    let chunk = fs_p
        .invoke(
            "fs.read_chunk",
            BTreeMap::from([
                ("path".into(), Value::Text("reports/ip_brief.md".into())),
                ("offset".into(), Value::Int(2)),
                ("max_bytes".into(), Value::Int(15)),
            ]),
        )
        .unwrap();
    if let Value::Record(m) = chunk {
        assert_eq!(m.get("chunk").unwrap(), &Value::Text("European Biotec".into()));
    } else {
        panic!("Expected chunk Record");
    }

    // Extract structured headings/KVs
    let ext = fs_p
        .invoke("fs.extract", BTreeMap::from([("path".into(), Value::Text("reports/ip_brief.md".into()))]))
        .unwrap();
    assert!(matches!(ext, Value::Table(ref t) if t.rows.len() == 3));

    // Optimistic CAS patch fails on wrong SHA-384, succeeds on matching SHA-384
    let bad_patch = fs_p.invoke(
        "fs.patch_incremental",
        BTreeMap::from([
            ("path".into(), Value::Text("reports/ip_brief.md".into())),
            ("expected_sha384".into(), Value::Text("deadbeef".into())),
            ("append_text".into(), Value::Text("\nupdated: true".into())),
        ]),
    );
    assert_eq!(bad_patch.unwrap_err().code, ErrorCode::ValidationError);

    let ok_patch = fs_p
        .invoke(
            "fs.patch_incremental",
            BTreeMap::from([
                ("path".into(), Value::Text("reports/ip_brief.md".into())),
                ("expected_sha384".into(), Value::Text(sha)),
                ("append_text".into(), Value::Text("\nupdated: true".into())),
            ]),
        )
        .unwrap();
    assert!(matches!(ok_patch, Value::Record(_)));

    // Traversal blocked
    assert_eq!(
        fs_p.invoke("fs.read_text", BTreeMap::from([("path".into(), Value::Text("../../etc/passwd".into()))]))
            .unwrap_err()
            .code,
        ErrorCode::SandboxViolation
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn test_phase4d_object_storage_and_google_drive_contracts() {
    let store: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let store_c = store.clone();

    let s3_srv = LocalHttpTestServer::spawn(move |req| {
        let mut guard = store_c.lock().unwrap();
        if req.method == "PUT" {
            guard.insert(req.path.clone(), req.body.clone());
            LocalHttpReply {
                status: 200,
                headers: vec![("ETag".into(), "\"etag-1\"".into()), ("x-amz-version-id".into(), "v1".into())],
                body: vec![],
            }
        } else if req.method == "HEAD" {
            if let Some(b) = guard.get(&req.path) {
                LocalHttpReply {
                    status: 200,
                    headers: vec![
                        ("X-Object-Size".into(), b.len().to_string()),
                        ("ETag".into(), "\"etag-1\"".into()),
                        ("x-amz-version-id".into(), "v1".into()),
                    ],
                    body: vec![],
                }
            } else {
                LocalHttpReply::bytes(404, "text/plain", vec![])
            }
        } else if req.method == "GET" && req.query.contains("list-type=2") {
            let items: Vec<JsonVal> = guard
                .iter()
                .map(|(k, v)| {
                    JsonVal::Object(BTreeMap::from([
                        ("key".into(), JsonVal::Str(k.trim_start_matches("/wipa-docs/").into())),
                        ("size".into(), JsonVal::Int(v.len() as i64)),
                        ("etag".into(), JsonVal::Str("etag-1".into())),
                    ]))
                })
                .collect();
            LocalHttpReply::json(200, &JsonVal::Object(BTreeMap::from([("contents".into(), JsonVal::Array(items))])))
        } else if req.method == "GET" {
            if let Some(b) = guard.get(&req.path) {
                if let Some(rng) = req.headers.get("range").and_then(|r| r.strip_prefix("bytes=")) {
                    let (s_str, e_str) = rng.split_once('-').unwrap_or(("0", "0"));
                    let s = s_str.parse::<usize>().unwrap_or(0).min(b.len());
                    let e = (e_str.parse::<usize>().unwrap_or(b.len()) + 1).min(b.len());
                    return LocalHttpReply::bytes(206, "application/octet-stream", b[s..e].to_vec());
                }
                LocalHttpReply::bytes(200, "application/octet-stream", b.clone())
            } else {
                LocalHttpReply::bytes(404, "text/plain", vec![])
            }
        } else if req.method == "DELETE" {
            guard.remove(&req.path);
            LocalHttpReply::bytes(204, "text/plain", vec![])
        } else {
            LocalHttpReply::bytes(400, "text/plain", vec![])
        }
    })
    .unwrap();

    let obj = ObjectStorageProvider::new(
        ObjectStoreConfig::new(s3_srv.base_url(), "key-demo")
            .with_allowed_buckets(["wipa-docs"])
            .with_required_prefix("tenant_acme/"),
    )
    .unwrap();

    obj.invoke(
        "obj.put",
        BTreeMap::from([
            ("bucket".into(), Value::Text("wipa-docs".into())),
            ("key".into(), Value::Text("tenant_acme/guide.txt".into())),
            ("content".into(), Value::Text("UEP-Object-Streaming-Payload".into())),
        ]),
    )
    .unwrap();

    let rng = obj
        .invoke(
            "obj.get_range",
            BTreeMap::from([
                ("bucket".into(), Value::Text("wipa-docs".into())),
                ("key".into(), Value::Text("tenant_acme/guide.txt".into())),
                ("start".into(), Value::Int(4)),
                ("end".into(), Value::Int(9)),
            ]),
        )
        .unwrap();
    if let Value::Record(m) = rng {
        assert_eq!(m.get("data").unwrap(), &Value::Text("Object".into()));
    } else {
        panic!("Expected Record");
    }

    // Unpermitted prefix & bucket denied
    assert_eq!(
        obj.invoke(
            "obj.head",
            BTreeMap::from([
                ("bucket".into(), Value::Text("wipa-docs".into())),
                ("key".into(), Value::Text("other_tenant/secret.txt".into())),
            ]),
        )
        .unwrap_err()
        .code,
        ErrorCode::PermissionDenied
    );

    // Google Drive v3 Contract Simulator
    let drive_srv = LocalHttpTestServer::spawn(|req| {
        if req.headers.get("authorization").map(|s| s.as_str()) != Some("Bearer g_tok_ro") {
            return LocalHttpReply::bytes(401, "application/json", b"{}".to_vec());
        }
        if req.path == "/drive/v3/files" {
            let resp = JsonVal::Object(BTreeMap::from([
                (
                    "files".into(),
                    JsonVal::Array(vec![JsonVal::Object(BTreeMap::from([
                        ("id".into(), JsonVal::Str("f_biotech_1".into())),
                        ("name".into(), JsonVal::Str("EU_Biotech_Report.txt".into())),
                        ("mimeType".into(), JsonVal::Str("text/plain".into())),
                        ("version".into(), JsonVal::Str("3".into())),
                    ]))]),
                ),
                ("nextPageToken".into(), JsonVal::Str("pg2".into())),
            ]));
            LocalHttpReply::json(200, &resp)
        } else if req.path == "/drive/v3/files/f_biotech_1" && req.query.contains("alt=media") {
            LocalHttpReply::bytes(200, "text/plain", b"European biotech patent analytics".to_vec())
        } else if req.path == "/drive/v3/files/f_biotech_1" {
            LocalHttpReply::json(
                200,
                &JsonVal::Object(BTreeMap::from([
                    ("id".into(), JsonVal::Str("f_biotech_1".into())),
                    ("name".into(), JsonVal::Str("EU_Biotech_Report.txt".into())),
                    ("size".into(), JsonVal::Int(33)),
                    ("version".into(), JsonVal::Str("3".into())),
                ])),
            )
        } else if req.path == "/drive/v3/changes/startPageToken" {
            LocalHttpReply::json(200, &JsonVal::Object(BTreeMap::from([("startPageToken".into(), JsonVal::Str("chg_10".into()))])))
        } else if req.path == "/drive/v3/changes" {
            LocalHttpReply::json(
                200,
                &JsonVal::Object(BTreeMap::from([
                    ("newStartPageToken".into(), JsonVal::Str("chg_11".into())),
                    (
                        "changes".into(),
                        JsonVal::Array(vec![JsonVal::Object(BTreeMap::from([("fileId".into(), JsonVal::Str("f_biotech_1".into()))]))]),
                    ),
                ])),
            )
        } else {
            LocalHttpReply::bytes(404, "text/plain", vec![])
        }
    })
    .unwrap();

    let gd_cfg = GoogleDriveOAuthConfig::new(
        drive_srv.base_url(),
        "member@wipa.example",
        "g_tok_ro",
        vec!["https://www.googleapis.com/auth/drive.readonly".into()],
        true,
    )
    .unwrap();
    let gd = GoogleDriveProvider::new(gd_cfg).unwrap();
    let posture = gd.invoke("gdrive.transport_posture", BTreeMap::new()).unwrap();
    if let Value::Record(m) = posture {
        assert_eq!(m.get("simulated_endpoint").unwrap(), &Value::Bool(true));
    }
    let files = gd
        .invoke("gdrive.list_files", BTreeMap::from([("folder_id".into(), Value::Text("folder_ip".into()))]))
        .unwrap();
    assert!(matches!(files, Value::Record(_)));
    let gref = gd
        .invoke("gdrive.ref", BTreeMap::from([("file_id".into(), Value::Text("f_biotech_1".into()))]))
        .unwrap();
    assert!(matches!(gref, Value::Record(ref m) if m.contains_key("gdrive_ref")));
    let start_tok = gd.invoke("gdrive.start_changes_token", BTreeMap::new()).unwrap();
    assert_eq!(start_tok, Value::Text("chg_10".into()));
}
