//! Pure-Rust stdlib HTTP/1.1 client/test-server + strict RFC 8259 JSON parser/encoder
//! for external REST-backed UEP providers (Supabase PostgREST/Storage, S3 Object Storage, Google Drive v3)
//! without pulling in MCP, OpenAPI generators, JSON-RPC, or C TLS libraries.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use uep_core::error::{ErrorCode, UepError, UepResult};
use uep_core::value::Value;

#[derive(Debug, Clone, PartialEq)]
pub enum JsonVal {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Array(Vec<JsonVal>),
    Object(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonVal::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            JsonVal::Int(n) => Some(*n),
            JsonVal::Float(f) => Some(*f as i64),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            JsonVal::Float(f) => Some(*f),
            JsonVal::Int(n) => Some(*n as f64),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JsonVal::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonVal]> {
        match self {
            JsonVal::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonVal>> {
        match self {
            JsonVal::Object(m) => Some(m),
            _ => None,
        }
    }

    pub fn to_uep_value(&self) -> Value {
        match self {
            JsonVal::Null => Value::Null,
            JsonVal::Bool(b) => Value::Bool(*b),
            JsonVal::Int(n) => Value::Int(*n),
            JsonVal::Float(f) => Value::Float(*f),
            JsonVal::Str(s) => Value::Text(s.clone()),
            JsonVal::Array(a) => Value::List(a.iter().map(Self::to_uep_value).collect()),
            JsonVal::Object(m) => {
                let mut out = BTreeMap::new();
                for (k, v) in m {
                    out.insert(k.clone(), v.to_uep_value());
                }
                Value::Record(out)
            }
        }
    }

    pub fn from_uep_value(v: &Value) -> Self {
        match v {
            Value::Null => JsonVal::Null,
            Value::Bool(b) => JsonVal::Bool(*b),
            Value::Int(n) => JsonVal::Int(*n),
            Value::Float(f) => JsonVal::Float(*f),
            Value::Text(s) => JsonVal::Str(s.clone()),
            Value::Bytes(b) => JsonVal::Str(format!("bytes:{}", b.len())),
            Value::List(items) => JsonVal::Array(items.iter().map(Self::from_uep_value).collect()),
            Value::Record(rec) => {
                let mut m = BTreeMap::new();
                for (k, val) in rec {
                    m.insert(k.clone(), Self::from_uep_value(val));
                }
                JsonVal::Object(m)
            }
            Value::Table(tbl) => {
                let mut rows = Vec::with_capacity(tbl.rows.len());
                for r in &tbl.rows {
                    let mut obj = BTreeMap::new();
                    for (ci, col) in tbl.columns.iter().enumerate() {
                        let cell = r.get(ci).unwrap_or(&Value::Null);
                        obj.insert(col.clone(), Self::from_uep_value(cell));
                    }
                    rows.push(JsonVal::Object(obj));
                }
                JsonVal::Array(rows)
            }
            Value::Ref(r) => JsonVal::Str(r.id.clone()),
        }
    }

    pub fn to_json_string(&self) -> String {
        let mut out = String::new();
        self.write_json(&mut out);
        out
    }

    fn write_json(&self, out: &mut String) {
        match self {
            JsonVal::Null => out.push_str("null"),
            JsonVal::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            JsonVal::Int(n) => out.push_str(&n.to_string()),
            JsonVal::Float(f) => {
                if f.is_finite() {
                    out.push_str(&f.to_string());
                } else {
                    out.push_str("null");
                }
            }
            JsonVal::Str(s) => write_json_str(s, out),
            JsonVal::Array(a) => {
                out.push('[');
                for (i, v) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    v.write_json(out);
                }
                out.push(']');
            }
            JsonVal::Object(m) => {
                out.push('{');
                for (i, (k, v)) in m.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_json_str(k, out);
                    out.push(':');
                    v.write_json(out);
                }
                out.push('}');
            }
        }
    }

    pub fn parse(input: &str) -> UepResult<Self> {
        let mut p = JsonParser {
            bytes: input.as_bytes(),
            pos: 0,
        };
        let v = p.parse_val(0)?;
        p.skip_ws();
        if p.pos != p.bytes.len() {
            return Err(UepError::new(ErrorCode::ValidationError, "Trailing bytes in JSON response"));
        }
        Ok(v)
    }
}

fn write_json_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn parse_val(&mut self, depth: usize) -> UepResult<JsonVal> {
        if depth > 64 {
            return Err(UepError::new(ErrorCode::ValidationError, "JSON nesting too deep"));
        }
        match self.peek() {
            Some(b'n') => {
                if self.bytes[self.pos..].starts_with(b"null") {
                    self.pos += 4;
                    Ok(JsonVal::Null)
                } else {
                    Err(UepError::new(ErrorCode::ValidationError, "Invalid JSON literal"))
                }
            }
            Some(b't') => {
                if self.bytes[self.pos..].starts_with(b"true") {
                    self.pos += 4;
                    Ok(JsonVal::Bool(true))
                } else {
                    Err(UepError::new(ErrorCode::ValidationError, "Invalid JSON literal"))
                }
            }
            Some(b'f') => {
                if self.bytes[self.pos..].starts_with(b"false") {
                    self.pos += 5;
                    Ok(JsonVal::Bool(false))
                } else {
                    Err(UepError::new(ErrorCode::ValidationError, "Invalid JSON literal"))
                }
            }
            Some(b'"') => Ok(JsonVal::Str(self.parse_str()?)),
            Some(b'[') => {
                self.pos += 1;
                let mut arr = Vec::new();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(JsonVal::Array(arr));
                }
                loop {
                    arr.push(self.parse_val(depth + 1)?);
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(JsonVal::Array(arr));
                        }
                        _ => return Err(UepError::new(ErrorCode::ValidationError, "Expected ',' or ']' in JSON array")),
                    }
                }
            }
            Some(b'{') => {
                self.pos += 1;
                let mut map = BTreeMap::new();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(JsonVal::Object(map));
                }
                loop {
                    if self.peek() != Some(b'"') {
                        return Err(UepError::new(ErrorCode::ValidationError, "Expected JSON object key string"));
                    }
                    let k = self.parse_str()?;
                    if self.peek() != Some(b':') {
                        return Err(UepError::new(ErrorCode::ValidationError, "Expected ':' in JSON object"));
                    }
                    self.pos += 1;
                    let v = self.parse_val(depth + 1)?;
                    map.insert(k, v);
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(JsonVal::Object(map));
                        }
                        _ => return Err(UepError::new(ErrorCode::ValidationError, "Expected ',' or '}' in JSON object")),
                    }
                }
            }
            Some(c) if c == b'-' || c.is_ascii_digit() => self.parse_num(),
            _ => Err(UepError::new(ErrorCode::ValidationError, "Unexpected token in JSON")),
        }
    }

    fn parse_str(&mut self) -> UepResult<String> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(UepError::new(ErrorCode::ValidationError, "Expected '\"'"));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| UepError::new(ErrorCode::ValidationError, "EOF in JSON escape"))?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if self.pos + 4 > self.bytes.len() {
                            return Err(UepError::new(ErrorCode::ValidationError, "Short \\u escape"));
                        }
                        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                            .map_err(|_| UepError::new(ErrorCode::ValidationError, "Bad \\u hex"))?;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|_| UepError::new(ErrorCode::ValidationError, "Bad \\u hex"))?;
                        self.pos += 4;
                        if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                        }
                    }
                    other => out.push(other as char),
                }
            } else if b < 0x80 {
                out.push(b as char);
            } else {
                // Decode multi-byte UTF-8 sequence starting at self.pos - 1
                let start = self.pos - 1;
                let rest = &self.bytes[start..];
                let s = std::str::from_utf8(rest).unwrap_or_else(|e| {
                    let valid = e.valid_up_to();
                    std::str::from_utf8(&rest[..valid.max(1)]).unwrap_or("")
                });
                if let Some(ch) = s.chars().next() {
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                } else {
                    return Err(UepError::new(ErrorCode::ValidationError, "Invalid UTF-8 in JSON string"));
                }
            }
        }
        Err(UepError::new(ErrorCode::ValidationError, "Unterminated JSON string"))
    }

    fn parse_num(&mut self) -> UepResult<JsonVal> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        let mut is_float = false;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_digit() {
                self.pos += 1;
            } else if matches!(b, b'.' | b'e' | b'E' | b'+' | b'-') && self.pos > start {
                is_float = true;
                self.pos += 1;
            } else {
                break;
            }
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| UepError::new(ErrorCode::ValidationError, "Bad number"))?;
        if is_float {
            let f = raw
                .parse::<f64>()
                .map_err(|_| UepError::new(ErrorCode::ValidationError, "Invalid JSON float"))?;
            Ok(JsonVal::Float(f))
        } else {
            let n = raw
                .parse::<i64>()
                .map_err(|_| UepError::new(ErrorCode::ValidationError, "Invalid JSON int"))?;
            Ok(JsonVal::Int(n))
        }
    }
}

pub fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

pub fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }

    pub fn json(&self) -> UepResult<JsonVal> {
        JsonVal::parse(&self.body_text())
    }
}

#[derive(Debug, Clone)]
pub struct HttpEndpoint {
    pub host: String,
    pub port: u16,
    pub base_path: String,
    pub is_https: bool,
}

impl HttpEndpoint {
    pub fn parse(base_url: &str) -> UepResult<Self> {
        let trimmed = base_url.trim_end_matches('/');
        let (is_https, rest, default_port) = if let Some(r) = trimmed.strip_prefix("http://") {
            (false, r, 80u16)
        } else if let Some(r) = trimmed.strip_prefix("https://") {
            (true, r, 443u16)
        } else {
            return Err(UepError::new(
                ErrorCode::ValidationError,
                format!("HTTP endpoint must start with http:// or https://, got '{}'", base_url),
            ));
        };
        let (host_port, base_path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], rest[idx..].to_string()),
            None => (rest, String::new()),
        };
        let (host, port) = if let Some((h, p)) = host_port.rsplit_once(':') {
            let port_num = p.parse::<u16>().map_err(|_| {
                UepError::new(ErrorCode::ValidationError, format!("Invalid port in '{}'", base_url))
            })?;
            (h.to_string(), port_num)
        } else {
            (host_port.to_string(), default_port)
        };
        Ok(Self {
            host,
            port,
            base_path,
            is_https,
        })
    }

    pub fn transport_security_report(&self) -> &'static str {
        if self.is_https {
            "EXTERNAL_CLASSICAL_TLS_UNVERIFIED_PQ"
        } else {
            "LOCAL_HTTP_LOOPBACK_TEST_ONLY"
        }
    }

    pub fn request(
        &self,
        method: &str,
        path_and_query: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
    ) -> UepResult<HttpResponse> {
        if self.is_https {
            return Err(UepError::new(
                ErrorCode::DowngradeRejected,
                "External HTTPS endpoint configured without PQ-TLS tunnel; direct external cloud access requires explicit authorised TLS client",
            ));
        }
        let full_path = if path_and_query.starts_with('/') {
            format!("{}{}", self.base_path, path_and_query)
        } else {
            format!("{}/{}", self.base_path, path_and_query)
        };
        let mut stream = TcpStream::connect((self.host.as_str(), self.port)).map_err(|e| {
            UepError::new(
                ErrorCode::ProviderError,
                format!("HTTP connect {}:{} failed: {}", self.host, self.port, e),
            )
            .with_retryable(true)
        })?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

        let mut req = format!(
            "{} {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\nContent-Length: {}\r\n",
            method,
            full_path,
            self.host,
            self.port,
            body.len()
        );
        for (k, v) in extra_headers {
            req.push_str(&format!("{}: {}\r\n", k, v));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).map_err(|e| {
            UepError::new(ErrorCode::ProviderError, format!("HTTP write failed: {}", e))
        })?;
        if !body.is_empty() {
            stream.write_all(body).map_err(|e| {
                UepError::new(ErrorCode::ProviderError, format!("HTTP body write failed: {}", e))
            })?;
        }
        stream.flush().ok();

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        reader.read_line(&mut status_line).map_err(|e| {
            UepError::new(ErrorCode::ProviderError, format!("HTTP status read failed: {}", e))
        })?;
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| {
                UepError::new(
                    ErrorCode::ProviderError,
                    format!("Malformed HTTP status line '{}'", status_line.trim()),
                )
            })?;

        let mut headers = BTreeMap::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).map_err(|e| {
                UepError::new(ErrorCode::ProviderError, format!("HTTP header read failed: {}", e))
            })?;
            let tr = line.trim_end_matches(&['\r', '\n'][..]);
            if tr.is_empty() {
                break;
            }
            if let Some((k, v)) = tr.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }

        let mut resp_body = Vec::new();
        if !method.eq_ignore_ascii_case("HEAD") && status != 204 && status != 304 {
            if let Some(len) = headers.get("content-length").and_then(|v| v.parse::<usize>().ok()) {
                resp_body.resize(len, 0);
                if len > 0 {
                    reader.read_exact(&mut resp_body).map_err(|e| {
                        UepError::new(ErrorCode::ProviderError, format!("HTTP body read failed: {}", e))
                            .with_retryable(true)
                    })?;
                }
            } else if headers
                .get("transfer-encoding")
                .map(|v| v.to_ascii_lowercase().contains("chunked"))
                .unwrap_or(false)
            {
                loop {
                    let mut sz_line = String::new();
                    reader.read_line(&mut sz_line).map_err(|e| {
                        UepError::new(ErrorCode::ProviderError, format!("HTTP chunk size failed: {}", e))
                            .with_retryable(true)
                    })?;
                    let hex = sz_line.trim().split(';').next().unwrap_or("0");
                    let sz = usize::from_str_radix(hex, 16).unwrap_or(0);
                    if sz == 0 {
                        break;
                    }
                    let mut chunk = vec![0u8; sz];
                    reader.read_exact(&mut chunk).map_err(|e| {
                        UepError::new(ErrorCode::ProviderError, format!("HTTP chunk read failed: {}", e))
                            .with_retryable(true)
                    })?;
                    resp_body.extend_from_slice(&chunk);
                    let mut crlf = [0u8; 2];
                    let _ = reader.read_exact(&mut crlf);
                }
            } else {
                let _ = reader.read_to_end(&mut resp_body);
            }
        }

        Ok(HttpResponse {
            status,
            headers,
            body: resp_body,
        })
    }
}

/// Incoming HTTP request parsed by `LocalHttpTestServer`.
#[derive(Debug, Clone)]
pub struct LocalHttpRequest {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

/// Outgoing HTTP response from `LocalHttpTestServer`.
#[derive(Debug, Clone)]
pub struct LocalHttpReply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl LocalHttpReply {
    pub fn json(status: u16, val: &JsonVal) -> Self {
        Self {
            status,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: val.to_json_string().into_bytes(),
        }
    }

    pub fn bytes(status: u16, ctype: &str, body: Vec<u8>) -> Self {
        Self {
            status,
            headers: vec![("Content-Type".into(), ctype.into())],
            body,
        }
    }
}

/// Reusable localhost HTTP/1.1 test server for running isolated contract tests against
/// REST-based providers (Supabase PostgREST/Storage, S3 Object Storage, Google Drive v3).
pub struct LocalHttpTestServer {
    addr: SocketAddr,
    running: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl LocalHttpTestServer {
    pub fn spawn<F>(handler: F) -> UepResult<Self>
    where
        F: Fn(&LocalHttpRequest) -> LocalHttpReply + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| {
            UepError::new(ErrorCode::ProviderError, format!("Test HTTP bind failed: {}", e))
        })?;
        listener.set_nonblocking(true).ok();
        let addr = listener.local_addr().map_err(|e| {
            UepError::new(ErrorCode::ProviderError, format!("Test HTTP local_addr failed: {}", e))
        })?;
        let running = Arc::new(AtomicBool::new(true));
        let run_flag = running.clone();
        let h_fn = Arc::new(handler);

        let handle = thread::spawn(move || {
            while run_flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let hf = h_fn.clone();
                        thread::spawn(move || {
                            let _ = handle_http_conn(&mut stream, &*hf);
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            addr,
            running,
            handle: Some(handle),
        })
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

impl Drop for LocalHttpTestServer {
    fn drop(&mut self) {
        self.running.store(false, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_http_conn(
    stream: &mut TcpStream,
    handler: &dyn Fn(&LocalHttpRequest) -> LocalHttpReply,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line)? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Ok(());
    }
    let method = parts[0].to_string();
    let full = parts[1];
    let (path, query) = match full.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (full.to_string(), String::new()),
    };

    let mut headers = BTreeMap::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let tr = line.trim_end_matches(&['\r', '\n'][..]);
        if tr.is_empty() {
            break;
        }
        if let Some((k, v)) = tr.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let clen = headers
        .get("content-length")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; clen];
    if clen > 0 {
        reader.read_exact(&mut body)?;
    }

    let req = LocalHttpRequest {
        method,
        path,
        query,
        headers,
        body,
    };
    let reply = handler(&req);
    let reason = match reply.status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        206 => "Partial Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        412 => "Precondition Failed",
        _ => "Status",
    };
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        reply.status,
        reason,
        reply.body.len()
    );
    for (k, v) in &reply.headers {
        head.push_str(&format!("{}: {}\r\n", k, v));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    if !reply.body.is_empty() {
        stream.write_all(&reply.body)?;
    }
    stream.flush()
}
