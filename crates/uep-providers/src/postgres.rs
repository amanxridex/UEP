//! Native PostgreSQL UEP Provider (`pg.*`).
//!
//! Built directly on the official `postgres-protocol` (PostgreSQL v3 binary wire codec,
//! `sfackler/rust-postgres`) over `std::net::TcpStream` without C libraries (`libpq`),
//! `windows-sys`, MCP, OpenAPI, or JSON-RPC.
//! Enforces identifier allowlisting, parameterized `$1..$N` Extended Query binds,
//! predicate/projection/aggregation pushdown, explicit SQL transactions (`BEGIN`/`COMMIT`),
//! and blocks unrestricted model-generated SQL by default.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::BytesMut;
use fallible_iterator::FallibleIterator;
use postgres_protocol::authentication::md5_hash;
use postgres_protocol::authentication::sasl::{ChannelBinding, ScramSha256};
use postgres_protocol::message::{backend, frontend};
use postgres_protocol::IsNull;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use uep_core::ast::Effect;
use uep_core::capability::{CapabilitySpec, ParamSpec, Provider};
use uep_core::error::{ErrorCode, UepError, UepResult};
use uep_core::value::{TableData, UepType, Value};

#[derive(Debug, Clone)]
pub struct PostgresProviderConfig {
    pub dsn: String,
    pub schema: String,
    pub readonly: bool,
    pub allow_unrestricted_sql: bool,
    pub allowed_tables: BTreeSet<String>,
    pub max_rows: usize,
    pub pool_size: usize,
    pub rls_tenant: Option<String>,
    pub ca_pem: Option<String>,
    pub require_tls: bool,
    pub tls_server_name: Option<String>,
}

impl PostgresProviderConfig {
    pub fn new(dsn: impl Into<String>) -> Self {
        Self {
            dsn: dsn.into(),
            schema: "public".into(),
            readonly: false,
            allow_unrestricted_sql: false,
            allowed_tables: BTreeSet::new(),
            max_rows: 10_000,
            pool_size: 4,
            rls_tenant: None,
            ca_pem: None,
            require_tls: false,
            tls_server_name: None,
        }
    }

    pub fn with_allowed_tables<I, S>(mut self, tables: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_tables = tables.into_iter().map(Into::into).collect();
        self
    }

    pub fn readonly(mut self, ro: bool) -> Self {
        self.readonly = ro;
        self
    }

    pub fn with_pool_size(mut self, pool_size: usize) -> Self {
        self.pool_size = pool_size.max(1);
        self
    }

    pub fn with_rls_tenant(mut self, tenant: impl Into<String>) -> Self {
        self.rls_tenant = Some(tenant.into());
        self
    }

    pub fn with_tls_ca_pem(mut self, ca_pem: impl Into<String>, require_tls: bool) -> Self {
        self.ca_pem = Some(ca_pem.into());
        self.require_tls = require_tls;
        self
    }

    pub fn with_tls_server_name(mut self, name: impl Into<String>) -> Self {
        self.tls_server_name = Some(name.into());
        self
    }
}

struct ParsedDsn {
    host: String,
    port: u16,
    user: String,
    password: String,
    dbname: String,
}

impl ParsedDsn {
    fn parse(dsn: &str) -> UepResult<Self> {
        let mut host = "127.0.0.1".to_string();
        let mut port = 5432u16;
        let mut user = "postgres".to_string();
        let mut password = String::new();
        let mut dbname = "postgres".to_string();

        if let Some(rest) = dsn
            .strip_prefix("postgresql://")
            .or_else(|| dsn.strip_prefix("postgres://"))
        {
            let (auth_host, db) = rest.split_once('/').unwrap_or((rest, "postgres"));
            dbname = db.split('?').next().unwrap_or("postgres").to_string();
            let (creds, hp) = match auth_host.split_once('@') {
                Some((c, h)) => (Some(c), h),
                None => (None, auth_host),
            };
            if let Some(c) = creds {
                if let Some((u, p)) = c.split_once(':') {
                    user = u.into();
                    password = p.into();
                } else {
                    user = c.into();
                }
            }
            if let Some((h, p)) = hp.rsplit_once(':') {
                host = h.into();
                port = p.parse().unwrap_or(5432);
            } else if !hp.is_empty() {
                host = hp.into();
            }
        } else {
            for part in dsn.split_whitespace() {
                if let Some((k, v)) = part.split_once('=') {
                    let val = v.trim_matches('\'');
                    match k {
                        "host" => host = val.into(),
                        "port" => {
                            port = val.parse().map_err(|_| {
                                UepError::new(ErrorCode::ValidationError, "Invalid PostgreSQL port")
                            })?
                        }
                        "user" => user = val.into(),
                        "password" => password = val.into(),
                        "dbname" => dbname = val.into(),
                        _ => {}
                    }
                }
            }
        }
        Ok(Self {
            host,
            port,
            user,
            password,
            dbname,
        })
    }
}

enum PgTransport {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Read for PgTransport {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            PgTransport::Plain(s) => s.read(buf),
            PgTransport::Tls(s) => s.read(buf),
        }
    }
}

impl Write for PgTransport {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            PgTransport::Plain(s) => s.write(buf),
            PgTransport::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            PgTransport::Plain(s) => s.flush(),
            PgTransport::Tls(s) => s.flush(),
        }
    }
}

fn decode_pem_certificates(pem: &str) -> UepResult<Vec<CertificateDer<'static>>> {
    let mut out = Vec::new();
    let mut in_cert = false;
    let mut b64 = String::new();
    for line in pem.lines() {
        let t = line.trim();
        if t == "-----BEGIN CERTIFICATE-----" {
            in_cert = true;
            b64.clear();
        } else if t == "-----END CERTIFICATE-----" {
            if in_cert {
                let der = decode_base64(b64.as_bytes())?;
                out.push(CertificateDer::from(der));
                in_cert = false;
                b64.clear();
            }
        } else if in_cert {
            b64.push_str(t);
        }
    }
    if out.is_empty() {
        return Err(UepError::new(
            ErrorCode::ValidationError,
            "No X.509 CERTIFICATE blocks found in PostgreSQL CA PEM",
        ));
    }
    Ok(out)
}

fn decode_base64(input: &[u8]) -> UepResult<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for &b in input {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => {
                return Err(UepError::new(
                    ErrorCode::ValidationError,
                    "Invalid base64 character in PEM certificate",
                ))
            }
        };
        buf = (buf << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

struct PgWireConn {
    stream: PgTransport,
    buf: BytesMut,
    is_tls: bool,
}

impl PgWireConn {
    fn connect(provider_cfg: &PostgresProviderConfig) -> UepResult<Self> {
        let cfg = ParsedDsn::parse(&provider_cfg.dsn)?;
        let mut tcp = TcpStream::connect((cfg.host.as_str(), cfg.port)).map_err(|e| {
            UepError::new(
                ErrorCode::ProviderError,
                format!("PostgreSQL TCP connect failed: {}", e),
            )
            .with_retryable(true)
        })?;
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(30)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(30)));

        let (stream, is_tls) = if provider_cfg.require_tls || provider_cfg.ca_pem.is_some() {
            let mut ssl_buf = BytesMut::new();
            frontend::ssl_request(&mut ssl_buf);
            tcp.write_all(&ssl_buf).map_err(|e| {
                UepError::new(ErrorCode::ProviderError, format!("PG SSLRequest write failed: {}", e))
                    .with_retryable(true)
            })?;
            tcp.flush().ok();
            let mut resp = [0u8; 1];
            tcp.read_exact(&mut resp).map_err(|e| {
                UepError::new(ErrorCode::ProviderError, format!("PG SSLRequest read failed: {}", e))
                    .with_retryable(true)
            })?;
            if resp[0] != b'S' {
                return Err(UepError::new(
                    ErrorCode::CryptographicError,
                    format!("PostgreSQL server declined TLS (byte=0x{:02x})", resp[0]),
                ));
            }
            let mut roots = RootCertStore::empty();
            if let Some(ref pem) = provider_cfg.ca_pem {
                for cert in decode_pem_certificates(pem)? {
                    roots.add(cert).map_err(|e| {
                        UepError::new(ErrorCode::CryptographicError, format!("PG CA add failed: {}", e))
                    })?;
                }
            } else {
                return Err(UepError::new(
                    ErrorCode::CryptographicError,
                    "PostgreSQL TLS required without trusted CA PEM",
                ));
            }
            let crypto = Arc::new(rustls_rustcrypto::provider());
            let tls_cfg = ClientConfig::builder_with_provider(crypto)
                .with_safe_default_protocol_versions()
                .map_err(|e| UepError::new(ErrorCode::CryptographicError, format!("PG TLS cfg: {}", e)))?
                .with_root_certificates(roots)
                .with_no_client_auth();
            let host_str = provider_cfg
                .tls_server_name
                .as_deref()
                .unwrap_or(cfg.host.as_str())
                .to_string();
            let server_name = ServerName::try_from(host_str).map_err(|e| {
                UepError::new(ErrorCode::ValidationError, format!("Invalid TLS server name: {}", e))
            })?;
            let client = ClientConnection::new(Arc::new(tls_cfg), server_name).map_err(|e| {
                UepError::new(ErrorCode::CryptographicError, format!("PG TLS handshake init: {}", e))
            })?;
            (PgTransport::Tls(Box::new(StreamOwned::new(client, tcp))), true)
        } else {
            (PgTransport::Plain(tcp), false)
        };

        let mut conn = Self {
            stream,
            buf: BytesMut::with_capacity(8192),
            is_tls,
        };

        let mut start = BytesMut::new();
        frontend::startup_message(
            [("user", cfg.user.as_str()), ("database", cfg.dbname.as_str())],
            &mut start,
        )
        .map_err(|e| UepError::new(ErrorCode::ProviderError, format!("PG startup encode: {}", e)))?;
        conn.write_all(&start)?;

        let mut scram: Option<ScramSha256> = None;
        loop {
            match conn.next_backend_msg()? {
                backend::Message::AuthenticationOk => {}
                backend::Message::AuthenticationCleartextPassword => {
                    let mut out = BytesMut::new();
                    frontend::password_message(cfg.password.as_bytes(), &mut out).map_err(|e| {
                        UepError::new(ErrorCode::Unauthenticated, format!("PG cleartext: {}", e))
                    })?;
                    conn.write_all(&out)?;
                }
                backend::Message::AuthenticationMd5Password(m) => {
                    let hashed = md5_hash(cfg.user.as_bytes(), cfg.password.as_bytes(), m.salt());
                    let mut out = BytesMut::new();
                    frontend::password_message(hashed.as_bytes(), &mut out).map_err(|e| {
                        UepError::new(ErrorCode::Unauthenticated, format!("PG md5: {}", e))
                    })?;
                    conn.write_all(&out)?;
                }
                backend::Message::AuthenticationSasl(_) => {
                    let s = ScramSha256::new(cfg.password.as_bytes(), ChannelBinding::unsupported());
                    let mut out = BytesMut::new();
                    frontend::sasl_initial_response("SCRAM-SHA-256", s.message(), &mut out)
                        .map_err(|e| UepError::new(ErrorCode::Unauthenticated, format!("PG SCRAM: {}", e)))?;
                    scram = Some(s);
                    conn.write_all(&out)?;
                }
                backend::Message::AuthenticationSaslContinue(cont) => {
                    let s = scram.as_mut().ok_or_else(|| {
                        UepError::new(ErrorCode::Unauthenticated, "Unexpected SCRAM continue")
                    })?;
                    s.update(cont.data()).map_err(|e| {
                        UepError::new(ErrorCode::Unauthenticated, format!("SCRAM update: {}", e))
                    })?;
                    let mut out = BytesMut::new();
                    frontend::sasl_response(s.message(), &mut out).map_err(|e| {
                        UepError::new(ErrorCode::Unauthenticated, format!("SCRAM resp: {}", e))
                    })?;
                    conn.write_all(&out)?;
                }
                backend::Message::AuthenticationSaslFinal(fin) => {
                    if let Some(mut s) = scram.take() {
                        s.finish(fin.data()).map_err(|e| {
                            UepError::new(ErrorCode::Unauthenticated, format!("SCRAM final: {}", e))
                        })?;
                    }
                }
                backend::Message::ParameterStatus(_) | backend::Message::BackendKeyData(_) => {}
                backend::Message::ReadyForQuery(_) => break,
                backend::Message::ErrorResponse(err) => {
                    return Err(UepError::new(
                        ErrorCode::Unauthenticated,
                        format!("PostgreSQL startup error: {}", extract_pg_err(err)),
                    ));
                }
                _ => {}
            }
        }
        if let Some(ref tenant) = provider_cfg.rls_tenant {
            let _ = conn.query_params(
                "SELECT set_config('app.tenant_id', $1, false)",
                &[Value::Text(tenant.clone())],
                1,
            )?;
        }
        Ok(conn)
    }

    fn write_all(&mut self, bytes: &[u8]) -> UepResult<()> {
        self.stream.write_all(bytes).map_err(|e| {
            UepError::new(ErrorCode::ProviderError, format!("PostgreSQL write failed: {}", e))
                .with_retryable(true)
        })?;
        self.stream.flush().ok();
        Ok(())
    }

    fn next_backend_msg(&mut self) -> UepResult<backend::Message> {
        loop {
            if let Some(msg) = backend::Message::parse(&mut self.buf)
                .map_err(|e| UepError::new(ErrorCode::ProviderError, format!("PG wire parse: {}", e)))?
            {
                return Ok(msg);
            }
            let mut tmp = [0u8; 4096];
            let n = self.stream.read(&mut tmp).map_err(|e| {
                UepError::new(ErrorCode::ProviderError, format!("PostgreSQL read failed: {}", e))
                    .with_retryable(true)
            })?;
            if n == 0 {
                return Err(UepError::new(ErrorCode::ProviderError, "PostgreSQL peer closed connection")
                    .with_retryable(true));
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
    }

    fn simple_exec(&mut self, sql: &str) -> UepResult<()> {
        let mut out = BytesMut::new();
        frontend::query(sql, &mut out)
            .map_err(|e| UepError::new(ErrorCode::ProviderError, format!("PG query encode: {}", e)))?;
        self.write_all(&out)?;
        let mut first_err: Option<String> = None;
        loop {
            match self.next_backend_msg()? {
                backend::Message::ReadyForQuery(_) => break,
                backend::Message::ErrorResponse(e) => first_err = Some(extract_pg_err(e)),
                _ => {}
            }
        }
        if let Some(msg) = first_err {
            return Err(UepError::new(ErrorCode::ProviderError, msg));
        }
        Ok(())
    }

    fn query_params(&mut self, sql: &str, params: &[Value], max_rows: usize) -> UepResult<(TableData, i64)> {
        let mut wire = BytesMut::new();
        frontend::parse("", sql, std::iter::empty::<u32>(), &mut wire)
            .map_err(|e| UepError::new(ErrorCode::ProviderError, format!("PG Parse encode: {}", e)))?;
        frontend::describe(b'S', "", &mut wire)
            .map_err(|e| UepError::new(ErrorCode::ProviderError, format!("PG Describe encode: {}", e)))?;

        let param_bytes: Vec<Option<Vec<u8>>> = params
            .iter()
            .map(|v| match v {
                Value::Null => None,
                Value::Int(n) => Some(n.to_string().into_bytes()),
                Value::Float(f) => Some(f.to_string().into_bytes()),
                Value::Bool(b) => Some((if *b { "true" } else { "false" }).as_bytes().to_vec()),
                Value::Text(s) => Some(s.as_bytes().to_vec()),
                other => Some(other.to_compact_text().into_bytes()),
            })
            .collect();

        // Bind all parameters in text format (0) and request text result columns (0)
        frontend::bind(
            "",
            "",
            std::iter::empty::<i16>(),
            &param_bytes,
            |opt_b, buf| -> Result<IsNull, Box<dyn std::error::Error + Sync + Send>> {
                match opt_b {
                    None => Ok(IsNull::Yes),
                    Some(bytes) => {
                        buf.extend_from_slice(bytes);
                        Ok(IsNull::No)
                    }
                }
            },
            std::iter::empty::<i16>(),
            &mut wire,
        )
        .map_err(|_| UepError::new(ErrorCode::ProviderError, "PG Bind encode error"))?;
        frontend::execute("", 0, &mut wire)
            .map_err(|e| UepError::new(ErrorCode::ProviderError, format!("PG Execute encode: {}", e)))?;
        frontend::sync(&mut wire);
        self.write_all(&wire)?;

        let mut cols: Vec<(String, u32)> = Vec::new();
        let mut rows: Vec<Vec<Value>> = Vec::new();
        let mut affected = 0i64;
        let mut err_msg: Option<String> = None;

        loop {
            match self.next_backend_msg()? {
                backend::Message::RowDescription(rd) => {
                    let mut it = rd.fields();
                    while let Some(f) = it.next().map_err(|e| {
                        UepError::new(ErrorCode::ProviderError, format!("PG field decode: {}", e))
                    })? {
                        cols.push((f.name().to_string(), f.type_oid()));
                    }
                }
                backend::Message::DataRow(dr) => {
                    if rows.len() >= max_rows {
                        continue;
                    }
                    let mut r = Vec::with_capacity(cols.len());
                    let buf = dr.buffer();
                    let mut it = dr.ranges();
                    let mut ci = 0usize;
                    while let Some(rng) = it.next().map_err(|e| {
                        UepError::new(ErrorCode::ProviderError, format!("PG DataRow decode: {}", e))
                    })? {
                        let oid = cols.get(ci).map(|c| c.1).unwrap_or(25);
                        let cell = match rng {
                            None => Value::Null,
                            Some(range) => {
                                let raw = std::str::from_utf8(&buf[range]).unwrap_or("");
                                decode_pg_text_cell(oid, raw)
                            }
                        };
                        r.push(cell);
                        ci += 1;
                    }
                    rows.push(r);
                }
                backend::Message::CommandComplete(cc) => {
                    if let Ok(tag) = cc.tag() {
                        if let Some(last) = tag.split_whitespace().last() {
                            if let Ok(n) = last.parse::<i64>() {
                                affected = n;
                            }
                        }
                    }
                }
                backend::Message::ErrorResponse(e) => {
                    err_msg = Some(extract_pg_err(e));
                }
                backend::Message::ReadyForQuery(_) => break,
                _ => {}
            }
        }
        if let Some(m) = err_msg {
            return Err(UepError::new(ErrorCode::ProviderError, m));
        }
        let col_names = cols.into_iter().map(|(n, _)| n).collect();
        Ok((TableData::new(col_names, rows), affected))
    }
}

fn decode_pg_text_cell(oid: u32, raw: &str) -> Value {
    match oid {
        20 | 21 | 23 => raw.parse::<i64>().map(Value::Int).unwrap_or_else(|_| Value::Text(raw.into())),
        700 | 701 | 1700 => raw.parse::<f64>().map(Value::Float).unwrap_or_else(|_| Value::Text(raw.into())),
        16 => match raw {
            "t" | "true" | "1" => Value::Bool(true),
            "f" | "false" | "0" => Value::Bool(false),
            _ => Value::Text(raw.into()),
        },
        _ => Value::Text(raw.into()),
    }
}

fn extract_pg_err(err: backend::ErrorResponseBody) -> String {
    let mut parts = Vec::new();
    let mut fields = err.fields();
    while let Ok(Some(f)) = fields.next() {
        if matches!(f.type_(), b'S' | b'C' | b'M') {
            if let Ok(s) = std::str::from_utf8(f.value_bytes()) {
                parts.push(s.to_string());
            }
        }
    }
    if parts.is_empty() {
        "PostgreSQL backend error".into()
    } else {
        parts.join(": ")
    }
}

pub struct PostgresProvider {
    cfg: PostgresProviderConfig,
    pool: Mutex<Vec<PgWireConn>>,
    tls_active: AtomicBool,
}

impl PostgresProvider {
    pub fn new(cfg: PostgresProviderConfig) -> Self {
        Self {
            cfg,
            pool: Mutex::new(Vec::new()),
            tls_active: AtomicBool::new(false),
        }
    }

    pub fn pool_len(&self) -> usize {
        self.pool.lock().map(|g| g.len()).unwrap_or(0)
    }

    pub fn used_tls(&self) -> bool {
        self.tls_active.load(Ordering::Relaxed)
    }

    fn with_conn<F, R>(&self, f: F) -> UepResult<R>
    where
        F: FnOnce(&mut PgWireConn) -> UepResult<R>,
    {
        self.with_conn_inner(false, f)
    }

    fn with_conn_retryable<F, R>(&self, mut f: F) -> UepResult<R>
    where
        F: FnMut(&mut PgWireConn) -> UepResult<R>,
    {
        let (pooled_conn, from_pool) = {
            let mut guard = self.pool.lock().map_err(|_| {
                UepError::new(ErrorCode::ProviderError, "PostgreSQL connection pool mutex poisoned")
            })?;
            match guard.pop() {
                Some(c) => (Some(c), true),
                None => (None, false),
            }
        };
        let mut conn = match pooled_conn {
            Some(c) => c,
            None => PgWireConn::connect(&self.cfg)?,
        };
        if conn.is_tls {
            self.tls_active.store(true, Ordering::Relaxed);
        }
        match f(&mut conn) {
            Ok(v) => {
                if let Ok(mut guard) = self.pool.lock() {
                    if guard.len() < self.cfg.pool_size {
                        guard.push(conn);
                    }
                }
                Ok(v)
            }
            Err(e) if e.retryable && from_pool => {
                if let Ok(mut guard) = self.pool.lock() {
                    guard.clear();
                }
                let mut fresh = PgWireConn::connect(&self.cfg)?;
                if fresh.is_tls {
                    self.tls_active.store(true, Ordering::Relaxed);
                }
                let res = f(&mut fresh)?;
                if let Ok(mut guard) = self.pool.lock() {
                    if guard.len() < self.cfg.pool_size {
                        guard.push(fresh);
                    }
                }
                Ok(res)
            }
            Err(e) => {
                if !e.retryable {
                    if let Ok(mut guard) = self.pool.lock() {
                        if guard.len() < self.cfg.pool_size {
                            guard.push(conn);
                        }
                    }
                }
                Err(e)
            }
        }
    }

    fn with_conn_inner<F, R>(&self, _idempotent_write: bool, f: F) -> UepResult<R>
    where
        F: FnOnce(&mut PgWireConn) -> UepResult<R>,
    {
        let pooled_conn = {
            let mut guard = self.pool.lock().map_err(|_| {
                UepError::new(ErrorCode::ProviderError, "PostgreSQL connection pool mutex poisoned")
            })?;
            guard.pop()
        };
        let from_pool = pooled_conn.is_some();
        let mut conn = match pooled_conn {
            Some(c) => c,
            None => PgWireConn::connect(&self.cfg)?,
        };
        if conn.is_tls {
            self.tls_active.store(true, Ordering::Relaxed);
        }
        match f(&mut conn) {
            Ok(v) => {
                if let Ok(mut guard) = self.pool.lock() {
                    if guard.len() < self.cfg.pool_size {
                        guard.push(conn);
                    }
                }
                Ok(v)
            }
            Err(e) => {
                if e.retryable && from_pool {
                    if let Ok(mut guard) = self.pool.lock() {
                        guard.clear();
                    }
                } else if !e.retryable {
                    if let Ok(mut guard) = self.pool.lock() {
                        if guard.len() < self.cfg.pool_size {
                            guard.push(conn);
                        }
                    }
                }
                Err(e)
            }
        }
    }

    fn validate_ident(ident: &str, kind: &str) -> UepResult<String> {
        if ident.is_empty()
            || ident.len() > 63
            || !ident
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || ident.bytes().next().map(|b| b.is_ascii_digit()).unwrap_or(true)
        {
            return Err(UepError::new(
                ErrorCode::ValidationError,
                format!("Invalid SQL {} identifier '{}'", kind, ident),
            ));
        }
        Ok(format!("\"{}\"", ident))
    }

    fn validate_table(&self, table: &str) -> UepResult<String> {
        let quoted = Self::validate_ident(table, "table")?;
        if !self.cfg.allowed_tables.is_empty() && !self.cfg.allowed_tables.contains(table) {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                format!("Table '{}' is not in provider allowed_tables policy", table),
            ));
        }
        Ok(quoted)
    }

    fn validate_param_val(val: &Value) -> UepResult<Value> {
        match val {
            Value::Int(_) | Value::Float(_) | Value::Bool(_) | Value::Text(_) => Ok(val.clone()),
            other => Err(UepError::new(
                ErrorCode::TypeError,
                format!("Unsupported PostgreSQL bind parameter type {:?}", other.uep_type()),
            )),
        }
    }

    fn require_writable(&self) -> UepResult<()> {
        if self.cfg.readonly {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                "PostgreSQL provider is configured read-only; mutations denied",
            ));
        }
        Ok(())
    }
}

impl Provider for PostgresProvider {
    fn namespace(&self) -> &str {
        "pg"
    }

    fn capabilities(&self) -> Vec<CapabilitySpec> {
        vec![
            CapabilitySpec {
                id: "pg.schemas".into(),
                version: "0.4".into(),
                effect: Effect::Read,
                required_scope: "pg:read".into(),
                params: vec![],
                return_type: UepType::Table,
                idempotent: true,
                summary: "Discover accessible PostgreSQL schemas via information_schema.".into(),
            },
            CapabilitySpec {
                id: "pg.tables".into(),
                version: "0.4".into(),
                effect: Effect::Read,
                required_scope: "pg:read".into(),
                params: vec![ParamSpec::optional("schema", UepType::Text, Value::Text("public".into()))],
                return_type: UepType::Table,
                idempotent: true,
                summary: "Discover tables and columns in a PostgreSQL schema.".into(),
            },
            CapabilitySpec {
                id: "pg.query".into(),
                version: "0.4".into(),
                effect: Effect::Read,
                required_scope: "pg:read".into(),
                params: vec![
                    ParamSpec::required("table", UepType::Text),
                    ParamSpec::optional("columns", UepType::Text, Value::Text("*".into())),
                    ParamSpec::optional("filter_col", UepType::Text, Value::Text("".into())),
                    ParamSpec::optional("filter_op", UepType::Text, Value::Text("=".into())),
                    ParamSpec::optional("filter_val", UepType::Any, Value::Null),
                    ParamSpec::optional("order_by", UepType::Text, Value::Text("".into())),
                    ParamSpec::optional("desc", UepType::Bool, Value::Bool(false)),
                    ParamSpec::optional("limit", UepType::Int, Value::Int(100)),
                    ParamSpec::optional("offset", UepType::Int, Value::Int(0)),
                ],
                return_type: UepType::Table,
                idempotent: true,
                summary: "Parameterized PostgreSQL select with predicate, projection, sort, and pagination pushdown.".into(),
            },
            CapabilitySpec {
                id: "pg.aggregate".into(),
                version: "0.4".into(),
                effect: Effect::Read,
                required_scope: "pg:read".into(),
                params: vec![
                    ParamSpec::required("table", UepType::Text),
                    ParamSpec::required("agg_fn", UepType::Text),
                    ParamSpec::required("agg_col", UepType::Text),
                    ParamSpec::optional("group_by", UepType::Text, Value::Text("".into())),
                    ParamSpec::optional("filter_col", UepType::Text, Value::Text("".into())),
                    ParamSpec::optional("filter_val", UepType::Any, Value::Null),
                ],
                return_type: UepType::Table,
                idempotent: true,
                summary: "Push COUNT/SUM/AVG/MIN/MAX and GROUP BY computation directly into PostgreSQL.".into(),
            },
            CapabilitySpec {
                id: "pg.join".into(),
                version: "0.4".into(),
                effect: Effect::Read,
                required_scope: "pg:read".into(),
                params: vec![
                    ParamSpec::required("left_table", UepType::Text),
                    ParamSpec::required("right_table", UepType::Text),
                    ParamSpec::required("left_key", UepType::Text),
                    ParamSpec::required("right_key", UepType::Text),
                    ParamSpec::optional("limit", UepType::Int, Value::Int(100)),
                ],
                return_type: UepType::Table,
                idempotent: true,
                summary: "Execute a validated SQL INNER JOIN inside PostgreSQL with row cap.".into(),
            },
            CapabilitySpec {
                id: "pg.insert".into(),
                version: "0.4".into(),
                effect: Effect::Write,
                required_scope: "pg:write".into(),
                params: vec![
                    ParamSpec::required("table", UepType::Text),
                    ParamSpec::required("values", UepType::Record),
                ],
                return_type: UepType::Int,
                idempotent: false,
                summary: "Transactional parameterized INSERT into an allowlisted PostgreSQL table.".into(),
            },
            CapabilitySpec {
                id: "pg.tx_insert_all".into(),
                version: "0.6".into(),
                effect: Effect::Write,
                required_scope: "pg:write".into(),
                params: vec![
                    ParamSpec::required("table", UepType::Text),
                    ParamSpec::required("rows", UepType::List(Box::new(UepType::Record))),
                ],
                return_type: UepType::Int,
                idempotent: false,
                summary: "Atomic multi-row parameterized INSERT transaction (COMMIT all or ROLLBACK all on constraint error).".into(),
            },
            CapabilitySpec {
                id: "pg.update".into(),
                version: "0.4".into(),
                effect: Effect::Write,
                required_scope: "pg:write".into(),
                params: vec![
                    ParamSpec::required("table", UepType::Text),
                    ParamSpec::required("set_col", UepType::Text),
                    ParamSpec::required("set_val", UepType::Any),
                    ParamSpec::required("where_col", UepType::Text),
                    ParamSpec::required("where_val", UepType::Any),
                ],
                return_type: UepType::Int,
                idempotent: true,
                summary: "Transactional parameterized single-predicate UPDATE in PostgreSQL.".into(),
            },
            CapabilitySpec {
                id: "pg.raw_sql".into(),
                version: "0.4".into(),
                effect: Effect::Write,
                required_scope: "pg:admin".into(),
                params: vec![ParamSpec::required("sql", UepType::Text)],
                return_type: UepType::Table,
                idempotent: false,
                summary: "Restricted admin-only SQL path (disabled by default to block arbitrary model SQL).".into(),
            },
        ]
    }

    fn invoke(&self, cap_id: &str, args: BTreeMap<String, Value>) -> UepResult<Value> {
        match cap_id {
            "pg.schemas" => self.with_conn_retryable(|c| {
                let (tbl, _) = c.query_params(
                    "SELECT schema_name FROM information_schema.schemata ORDER BY schema_name",
                    &[],
                    self.cfg.max_rows,
                )?;
                Ok(Value::Table(tbl))
            }),
            "pg.tables" => {
                let schema = args.get("schema").and_then(Value::as_str).unwrap_or(&self.cfg.schema);
                let _ = Self::validate_ident(schema, "schema")?;
                self.with_conn_retryable(|c| {
                    let (tbl, _) = c.query_params(
                        "SELECT table_name, column_name, data_type FROM information_schema.columns WHERE table_schema = $1 ORDER BY table_name, ordinal_position",
                        &[Value::Text(schema.into())],
                        self.cfg.max_rows,
                    )?;
                    Ok(Value::Table(tbl))
                })
            }
            "pg.query" => {
                let tbl = args.get("table").and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'table' must be Text"))?;
                let q_tbl = self.validate_table(tbl)?;
                let col_spec = args.get("columns").and_then(Value::as_str).unwrap_or("*").trim();
                let proj = if col_spec.is_empty() || col_spec == "*" {
                    "*".to_string()
                } else {
                    let mut quoted = Vec::new();
                    for c in col_spec.split(',') {
                        quoted.push(Self::validate_ident(c.trim(), "column")?);
                    }
                    quoted.join(", ")
                };

                let mut params: Vec<Value> = Vec::new();
                let fcol = args.get("filter_col").and_then(Value::as_str).unwrap_or("").trim();
                let where_clause = if !fcol.is_empty() {
                    let q_fcol = Self::validate_ident(fcol, "filter_col")?;
                    let op = args.get("filter_op").and_then(Value::as_str).unwrap_or("=").trim();
                    let safe_op = match op {
                        "=" | "!=" | "<" | "<=" | ">" | ">=" => op,
                        "like" | "LIKE" => "LIKE",
                        _ => return Err(UepError::new(ErrorCode::ValidationError, format!("Unsupported filter operator '{}'", op))),
                    };
                    let fval = args.get("filter_val").filter(|v| !matches!(v, Value::Null))
                        .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'filter_val' required"))?;
                    params.push(Self::validate_param_val(fval)?);
                    format!(" WHERE {} {} $1", q_fcol, safe_op)
                } else {
                    String::new()
                };

                let ob = args.get("order_by").and_then(Value::as_str).unwrap_or("").trim();
                let order_clause = if !ob.is_empty() {
                    let q_ob = Self::validate_ident(ob, "order_by")?;
                    let dir = if matches!(args.get("desc"), Some(Value::Bool(true))) { "DESC" } else { "ASC" };
                    format!(" ORDER BY {} {}", q_ob, dir)
                } else {
                    String::new()
                };

                let limit = args.get("limit").and_then(Value::as_i64).unwrap_or(100).clamp(1, self.cfg.max_rows as i64);
                let offset = args.get("offset").and_then(Value::as_i64).unwrap_or(0).max(0);
                let p_lim_idx = params.len() + 1;
                let p_off_idx = params.len() + 2;
                params.push(Value::Int(limit));
                params.push(Value::Int(offset));

                let sql = format!(
                    "SELECT {} FROM \"{}\".{}{}{} LIMIT ${} OFFSET ${}",
                    proj, self.cfg.schema, q_tbl.trim_matches('"'), where_clause, order_clause, p_lim_idx, p_off_idx
                );
                self.with_conn_retryable(|c| {
                    let (t, _) = c.query_params(&sql, &params, self.cfg.max_rows)?;
                    Ok(Value::Table(t))
                })
            }
            "pg.aggregate" => {
                let tbl = args.get("table").and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'table' must be Text"))?;
                let q_tbl = self.validate_table(tbl)?;
                let fn_name = args.get("agg_fn").and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'agg_fn' must be Text"))?
                    .to_ascii_uppercase();
                let safe_fn = match fn_name.as_str() {
                    "COUNT" | "SUM" | "AVG" | "MIN" | "MAX" => fn_name.as_str(),
                    _ => return Err(UepError::new(ErrorCode::ValidationError, format!("Invalid agg_fn '{}'", fn_name))),
                };
                let agg_col = args.get("agg_col").and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'agg_col' must be Text"))?;
                let col_expr = if agg_col == "*" && safe_fn == "COUNT" {
                    "*".to_string()
                } else {
                    Self::validate_ident(agg_col, "agg_col")?
                };
                let group_col = args.get("group_by").and_then(Value::as_str).unwrap_or("").trim();
                let (sel_group, group_clause) = if !group_col.is_empty() {
                    let q_g = Self::validate_ident(group_col, "group_by")?;
                    (format!("{}, ", q_g), format!(" GROUP BY {} ORDER BY {}", q_g, q_g))
                } else {
                    (String::new(), String::new())
                };

                let mut params = Vec::new();
                let fcol = args.get("filter_col").and_then(Value::as_str).unwrap_or("").trim();
                let where_clause = if !fcol.is_empty() {
                    let q_fc = Self::validate_ident(fcol, "filter_col")?;
                    let fval = args.get("filter_val").filter(|v| !matches!(v, Value::Null))
                        .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'filter_val' required"))?;
                    params.push(Self::validate_param_val(fval)?);
                    format!(" WHERE {} = $1", q_fc)
                } else {
                    String::new()
                };

                let sql = format!(
                    "SELECT {}{}({}) AS agg_value FROM \"{}\".\"{}\"{}{}",
                    sel_group, safe_fn, col_expr, self.cfg.schema, q_tbl.trim_matches('"'), where_clause, group_clause
                );
                self.with_conn_retryable(|c| {
                    let (t, _) = c.query_params(&sql, &params, self.cfg.max_rows)?;
                    Ok(Value::Table(t))
                })
            }
            "pg.join" => {
                let lt = args.get("left_table").and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'left_table' must be Text"))?;
                let rt = args.get("right_table").and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'right_table' must be Text"))?;
                let lk = args.get("left_key").and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'left_key' must be Text"))?;
                let rk = args.get("right_key").and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'right_key' must be Text"))?;
                let q_lt = self.validate_table(lt)?;
                let q_rt = self.validate_table(rt)?;
                let q_lk = Self::validate_ident(lk, "left_key")?;
                let q_rk = Self::validate_ident(rk, "right_key")?;
                let limit = args.get("limit").and_then(Value::as_i64).unwrap_or(100).clamp(1, self.cfg.max_rows as i64);
                let sql = format!(
                    "SELECT * FROM \"{}\".{} l INNER JOIN \"{}\".{} r ON l.{} = r.{} LIMIT $1",
                    self.cfg.schema, q_lt, self.cfg.schema, q_rt, q_lk, q_rk
                );
                self.with_conn_retryable(|c| {
                    let (t, _) = c.query_params(&sql, &[Value::Int(limit)], self.cfg.max_rows)?;
                    Ok(Value::Table(t))
                })
            }
            "pg.tx_insert_all" => {
                self.require_writable()?;
                let tbl = args.get("table").and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'table' must be Text"))?;
                let q_tbl = self.validate_table(tbl)?;
                let row_vals = match args.get("rows") {
                    Some(Value::List(items)) if !items.is_empty() => items,
                    _ => return Err(UepError::new(ErrorCode::TypeError, "'rows' must be non-empty List of Records")),
                };
                let mut prepared = Vec::with_capacity(row_vals.len());
                for item in row_vals {
                    let rec = match item {
                        Value::Record(m) if !m.is_empty() => m,
                        _ => return Err(UepError::new(ErrorCode::TypeError, "Each entry in 'rows' must be a non-empty Record")),
                    };
                    let mut cols = Vec::with_capacity(rec.len());
                    let mut ph = Vec::with_capacity(rec.len());
                    let mut params = Vec::with_capacity(rec.len());
                    for (i, (k, v)) in rec.iter().enumerate() {
                        cols.push(Self::validate_ident(k, "column")?);
                        ph.push(format!("${}", i + 1));
                        params.push(Self::validate_param_val(v)?);
                    }
                    let sql = format!(
                        "INSERT INTO \"{}\".{} ({}) VALUES ({})",
                        self.cfg.schema, q_tbl, cols.join(", "), ph.join(", ")
                    );
                    prepared.push((sql, params));
                }
                self.with_conn(|c| {
                    c.simple_exec("BEGIN")?;
                    let mut total_affected = 0i64;
                    for (sql, params) in &prepared {
                        match c.query_params(sql, params, 1) {
                            Ok((_, affected)) => total_affected += affected,
                            Err(e) => {
                                let _ = c.simple_exec("ROLLBACK");
                                return Err(e);
                            }
                        }
                    }
                    c.simple_exec("COMMIT")?;
                    Ok(Value::Int(total_affected))
                })
            }
            "pg.insert" => {
                self.require_writable()?;
                let tbl = args.get("table").and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'table' must be Text"))?;
                let q_tbl = self.validate_table(tbl)?;
                let rec = match args.get("values") {
                    Some(Value::Record(m)) if !m.is_empty() => m,
                    _ => return Err(UepError::new(ErrorCode::TypeError, "'values' must be non-empty Record")),
                };
                let mut cols = Vec::with_capacity(rec.len());
                let mut ph = Vec::with_capacity(rec.len());
                let mut params = Vec::with_capacity(rec.len());
                for (i, (k, v)) in rec.iter().enumerate() {
                    cols.push(Self::validate_ident(k, "column")?);
                    ph.push(format!("${}", i + 1));
                    params.push(Self::validate_param_val(v)?);
                }
                let sql = format!(
                    "INSERT INTO \"{}\".{} ({}) VALUES ({})",
                    self.cfg.schema, q_tbl, cols.join(", "), ph.join(", ")
                );
                self.with_conn(|c| {
                    c.simple_exec("BEGIN")?;
                    match c.query_params(&sql, &params, 1) {
                        Ok((_, affected)) => {
                            c.simple_exec("COMMIT")?;
                            Ok(Value::Int(affected))
                        }
                        Err(e) => {
                            let _ = c.simple_exec("ROLLBACK");
                            Err(e)
                        }
                    }
                })
            }
            "pg.update" => {
                self.require_writable()?;
                let tbl = args.get("table").and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'table' must be Text"))?;
                let sc = args.get("set_col").and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'set_col' must be Text"))?;
                let wc = args.get("where_col").and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'where_col' must be Text"))?;
                let sv = args.get("set_val").ok_or_else(|| UepError::new(ErrorCode::TypeError, "'set_val' required"))?;
                let wv = args.get("where_val").ok_or_else(|| UepError::new(ErrorCode::TypeError, "'where_val' required"))?;
                let q_tbl = self.validate_table(tbl)?;
                let q_sc = Self::validate_ident(sc, "set_col")?;
                let q_wc = Self::validate_ident(wc, "where_col")?;
                let p1 = Self::validate_param_val(sv)?;
                let p2 = Self::validate_param_val(wv)?;
                let sql = format!(
                    "UPDATE \"{}\".{} SET {} = $1 WHERE {} = $2",
                    self.cfg.schema, q_tbl, q_sc, q_wc
                );
                self.with_conn(|c| {
                    c.simple_exec("BEGIN")?;
                    match c.query_params(&sql, &[p1, p2], 1) {
                        Ok((_, affected)) => {
                            c.simple_exec("COMMIT")?;
                            Ok(Value::Int(affected))
                        }
                        Err(e) => {
                            let _ = c.simple_exec("ROLLBACK");
                            Err(e)
                        }
                    }
                })
            }
            "pg.raw_sql" => {
                if !self.cfg.allow_unrestricted_sql {
                    return Err(UepError::new(
                        ErrorCode::PermissionDenied,
                        "Unrestricted model-generated SQL is blocked by default; use typed parameterized pg.* capabilities",
                    ));
                }
                let sql = args.get("sql").and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'sql' must be Text"))?;
                self.with_conn(|c| {
                    let (t, _) = c.query_params(sql, &[], self.cfg.max_rows)?;
                    Ok(Value::Table(t))
                })
            }
            other => Err(UepError::new(
                ErrorCode::ValidationError,
                format!("Unknown PostgreSQL capability '{}'", other),
            )),
        }
    }
}
