//! Wire codecs: UCTF (Canonical Text Frame), UBF (Binary TLV Frame), and JSON diagnostic encoder.

use std::collections::BTreeMap;

use crate::error::{ErrorCode, UepError, UepResult};
use crate::protocol::{ExecuteRequest, ExecuteResponse, ExecutionMetrics, ExecutionStatus};
use crate::value::{escape_text, RefHandle, TableData, UepType, Value};

const UBF_MAGIC: &[u8; 4] = b"UEP\x01";
pub const MAX_UBF_FRAME_BYTES: usize = 16 * 1024 * 1024; // 16 MiB
pub const MAX_UBF_DEPTH: usize = 64;
pub const MAX_UBF_COLLECTION_LEN: usize = 1_000_000;

const MSG_EXEC_REQ: u8 = 0x01;
const MSG_EXEC_RESP: u8 = 0x02;

const TAG_NULL: u8 = 0x00;
const TAG_BOOL: u8 = 0x01;
const TAG_INT: u8 = 0x02;
const TAG_FLOAT: u8 = 0x03;
const TAG_TEXT: u8 = 0x04;
const TAG_BYTES: u8 = 0x05;
const TAG_LIST: u8 = 0x06;
const TAG_RECORD: u8 = 0x07;
const TAG_TABLE: u8 = 0x08;
const TAG_REF: u8 = 0x09;

/// Encodes an ExecuteRequest into UEP Canonical Text Frame (UCTF).
pub fn encode_request_uctf(req: &ExecuteRequest) -> String {
    let mut out = format!(
        "@uep 0.1 req={} sess={}",
        req.request_id, req.session_id
    );
    if let Some(key) = &req.idempotency_key {
        out.push_str(&format!(" idem={}", key));
    }
    if req.async_mode {
        out.push_str(" async=true");
    }
    out.push('\n');
    if !req.inputs.is_empty() {
        let pairs: Vec<String> = req
            .inputs
            .iter()
            .map(|(k, v)| format!("{}={}", k, v.to_compact_text()))
            .collect();
        out.push_str(&format!("@inputs {{{}}}\n", pairs.join(", ")));
    }
    out.push_str(&req.script);
    out
}

/// Encodes an ExecuteResponse into UEP Canonical Text Frame (UCTF).
pub fn encode_response_uctf(resp: &ExecuteResponse) -> String {
    let status = match resp.status {
        ExecutionStatus::Accepted => "ACCEPTED",
        ExecutionStatus::Completed => "OK",
        ExecutionStatus::Failed => "ERR",
        ExecutionStatus::Cancelled => "CANCELLED",
    };
    let mut out = format!(
        "@uep 0.1 {} req={} exec={} ops={} waves={} ms={} bytes={} ~tok={}",
        status,
        resp.request_id,
        resp.execution_id,
        resp.metrics.ops_executed,
        resp.metrics.parallel_waves,
        resp.metrics.elapsed_ms,
        resp.metrics.bytes_out,
        resp.metrics.approx_tokens
    );
    if resp.metrics.idempotent_replay {
        out.push_str(" replay=true");
    }
    out.push('\n');
    if let Some(err) = &resp.error {
        out.push_str(&format!("@error {} {}\n", err.code.as_str(), err.message));
    }
    if let Some(val) = &resp.value {
        out.push_str(&val.to_compact_text());
        out.push('\n');
    }
    out
}

/// Encodes an ExecuteRequest into UEP Binary Frame (UBF).
pub fn encode_request_ubf(req: &ExecuteRequest) -> Vec<u8> {
    let mut body = Vec::new();
    write_str(&mut body, &req.request_id);
    write_str(&mut body, &req.session_id);
    write_opt_str(&mut body, req.idempotency_key.as_deref());
    body.push(u8::from(req.async_mode));
    write_str(&mut body, &req.script);
    write_u32(&mut body, req.inputs.len() as u32);
    for (k, v) in &req.inputs {
        write_str(&mut body, k);
        encode_value_ubf(&mut body, v);
    }
    wrap_ubf_frame(MSG_EXEC_REQ, &body)
}

/// Decodes an ExecuteRequest from UEP Binary Frame (UBF).
pub fn decode_request_ubf(bytes: &[u8]) -> UepResult<ExecuteRequest> {
    let (msg_type, payload) = unwrap_ubf_frame(bytes)?;
    if msg_type != MSG_EXEC_REQ {
        return Err(UepError::new(
            ErrorCode::MalformedFrame,
            "Unexpected UBF message type for ExecuteRequest",
        ));
    }
    let mut cur = Cursor::new(payload);
    let request_id = cur.read_str()?;
    let session_id = cur.read_str()?;
    let idempotency_key = cur.read_opt_str()?;
    let async_mode = cur.read_u8()? != 0;
    let script = cur.read_str()?;
    let input_len = cur.read_checked_count(1)?;
    let mut inputs = BTreeMap::new();
    for _ in 0..input_len {
        let k = cur.read_str()?;
        let v = decode_value_ubf(&mut cur, 0)?;
        inputs.insert(k, v);
    }
    Ok(ExecuteRequest {
        request_id,
        session_id,
        idempotency_key,
        script,
        inputs,
        budget_override: None,
        async_mode,
    })
}

/// Encodes an ExecuteResponse into UEP Binary Frame (UBF).
pub fn encode_response_ubf(resp: &ExecuteResponse) -> Vec<u8> {
    let mut body = Vec::new();
    write_str(&mut body, &resp.request_id);
    write_str(&mut body, &resp.execution_id);
    let st = match resp.status {
        ExecutionStatus::Accepted => 0u8,
        ExecutionStatus::Completed => 1u8,
        ExecutionStatus::Failed => 2u8,
        ExecutionStatus::Cancelled => 3u8,
    };
    body.push(st);
    match &resp.value {
        Some(v) => {
            body.push(1);
            encode_value_ubf(&mut body, v);
        }
        None => body.push(0),
    }
    match &resp.error {
        Some(e) => {
            body.push(1);
            write_str(&mut body, e.code.as_str());
            write_str(&mut body, &e.message);
        }
        None => body.push(0),
    }
    write_u64(&mut body, resp.metrics.ops_executed);
    write_u32(&mut body, resp.metrics.parallel_waves as u32);
    write_u32(&mut body, resp.metrics.max_parallel_width as u32);
    write_u64(&mut body, resp.metrics.elapsed_ms);
    write_u32(&mut body, resp.metrics.bytes_out as u32);
    write_u32(&mut body, resp.metrics.approx_tokens as u32);
    body.push(u8::from(resp.metrics.idempotent_replay));
    wrap_ubf_frame(MSG_EXEC_RESP, &body)
}

/// Decodes an ExecuteResponse from UEP Binary Frame (UBF).
pub fn decode_response_ubf(bytes: &[u8]) -> UepResult<ExecuteResponse> {
    let (msg_type, payload) = unwrap_ubf_frame(bytes)?;
    if msg_type != MSG_EXEC_RESP {
        return Err(UepError::new(
            ErrorCode::MalformedFrame,
            "Unexpected UBF message type for ExecuteResponse",
        ));
    }
    let mut cur = Cursor::new(payload);
    let request_id = cur.read_str()?;
    let execution_id = cur.read_str()?;
    let status = match cur.read_u8()? {
        0 => ExecutionStatus::Accepted,
        1 => ExecutionStatus::Completed,
        2 => ExecutionStatus::Failed,
        3 => ExecutionStatus::Cancelled,
        _ => {
            return Err(UepError::new(
                ErrorCode::MalformedFrame,
                "Invalid ExecutionStatus tag in UBF",
            ))
        }
    };
    let value = if cur.read_u8()? != 0 {
        Some(decode_value_ubf(&mut cur, 0)?)
    } else {
        None
    };
    let error = if cur.read_u8()? != 0 {
        let code_str = cur.read_str()?;
        let msg = cur.read_str()?;
        Some(UepError::new(parse_error_code(&code_str), msg))
    } else {
        None
    };
    let metrics = ExecutionMetrics {
        ops_executed: cur.read_u64()?,
        parallel_waves: cur.read_u32()? as usize,
        max_parallel_width: cur.read_u32()? as usize,
        elapsed_ms: cur.read_u64()?,
        bytes_out: cur.read_u32()? as usize,
        approx_tokens: cur.read_u32()? as usize,
        idempotent_replay: cur.read_u8()? != 0,
    };
    Ok(ExecuteResponse {
        request_id,
        execution_id,
        status,
        value,
        created_refs: Vec::new(),
        error,
        metrics,
    })
}

fn wrap_ubf_frame(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(9 + body.len());
    frame.extend_from_slice(UBF_MAGIC);
    frame.push(msg_type);
    write_u32(&mut frame, body.len() as u32);
    frame.extend_from_slice(body);
    frame
}

fn unwrap_ubf_frame(bytes: &[u8]) -> UepResult<(u8, &[u8])> {
    if bytes.len() < 9 || &bytes[0..4] != UBF_MAGIC {
        return Err(UepError::new(
            ErrorCode::MalformedFrame,
            "Invalid UBF magic header or truncated frame",
        ));
    }
    let msg_type = bytes[4];
    let len = u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]) as usize;
    if len > MAX_UBF_FRAME_BYTES {
        return Err(UepError::new(
            ErrorCode::MalformedFrame,
            format!("UBF frame size {} exceeds max {}", len, MAX_UBF_FRAME_BYTES),
        ));
    }
    let expected = 9usize.checked_add(len).ok_or_else(|| {
        UepError::new(ErrorCode::MalformedFrame, "UBF frame length overflow")
    })?;
    if bytes.len() != expected {
        return Err(UepError::new(
            ErrorCode::MalformedFrame,
            format!(
                "UBF frame length mismatch: expected {} bytes, got {}",
                expected,
                bytes.len()
            ),
        ));
    }
    Ok((msg_type, &bytes[9..expected]))
}

pub fn encode_value_ubf(out: &mut Vec<u8>, val: &Value) {
    match val {
        Value::Null => out.push(TAG_NULL),
        Value::Bool(b) => {
            out.push(TAG_BOOL);
            out.push(u8::from(*b));
        }
        Value::Int(i) => {
            out.push(TAG_INT);
            out.extend_from_slice(&i.to_be_bytes());
        }
        Value::Float(f) => {
            out.push(TAG_FLOAT);
            out.extend_from_slice(&f.to_bits().to_be_bytes());
        }
        Value::Text(s) => {
            out.push(TAG_TEXT);
            write_str(out, s);
        }
        Value::Bytes(b) => {
            out.push(TAG_BYTES);
            write_u32(out, b.len() as u32);
            out.extend_from_slice(b);
        }
        Value::List(items) => {
            out.push(TAG_LIST);
            write_u32(out, items.len() as u32);
            for item in items {
                encode_value_ubf(out, item);
            }
        }
        Value::Record(map) => {
            out.push(TAG_RECORD);
            write_u32(out, map.len() as u32);
            for (k, v) in map {
                write_str(out, k);
                encode_value_ubf(out, v);
            }
        }
        Value::Table(t) => {
            out.push(TAG_TABLE);
            write_u32(out, t.columns.len() as u32);
            for c in &t.columns {
                write_str(out, c);
            }
            write_u32(out, t.rows.len() as u32);
            for r in &t.rows {
                for cell in r {
                    encode_value_ubf(out, cell);
                }
            }
        }
        Value::Ref(h) => {
            out.push(TAG_REF);
            write_str(out, &h.id);
            write_str(out, &h.inner_type.to_string());
            write_u32(out, h.row_count as u32);
            write_u32(out, h.byte_size as u32);
            write_u64(out, h.expires_in_ms);
        }
    }
}

fn decode_value_ubf(cur: &mut Cursor<'_>, depth: usize) -> UepResult<Value> {
    if depth >= MAX_UBF_DEPTH {
        return Err(UepError::new(
            ErrorCode::MalformedFrame,
            format!("UBF value nesting exceeded max depth {}", MAX_UBF_DEPTH),
        ));
    }
    let tag = cur.read_u8()?;
    match tag {
        TAG_NULL => Ok(Value::Null),
        TAG_BOOL => Ok(Value::Bool(cur.read_u8()? != 0)),
        TAG_INT => Ok(Value::Int(cur.read_i64()?)),
        TAG_FLOAT => Ok(Value::Float(f64::from_bits(cur.read_u64()?))),
        TAG_TEXT => Ok(Value::Text(cur.read_str()?)),
        TAG_BYTES => {
            let len = cur.read_checked_count(1)?;
            Ok(Value::Bytes(cur.read_bytes(len)?.to_vec()))
        }
        TAG_LIST => {
            let len = cur.read_checked_count(1)?;
            let mut items = Vec::with_capacity(len);
            for _ in 0..len {
                items.push(decode_value_ubf(cur, depth + 1)?);
            }
            Ok(Value::List(items))
        }
        TAG_RECORD => {
            let len = cur.read_checked_count(5)?;
            let mut map = BTreeMap::new();
            for _ in 0..len {
                let k = cur.read_str()?;
                let v = decode_value_ubf(cur, depth + 1)?;
                map.insert(k, v);
            }
            Ok(Value::Record(map))
        }
        TAG_TABLE => {
            let col_len = cur.read_checked_count(4)?;
            let mut columns = Vec::with_capacity(col_len);
            for _ in 0..col_len {
                columns.push(cur.read_str()?);
            }
            let row_len = cur.read_checked_count(col_len)?;
            let mut rows = Vec::with_capacity(row_len);
            for _ in 0..row_len {
                let mut row = Vec::with_capacity(col_len);
                for _ in 0..col_len {
                    row.push(decode_value_ubf(cur, depth + 1)?);
                }
                rows.push(row);
            }
            Ok(Value::Table(TableData::try_new(columns, rows)?))
        }
        TAG_REF => {
            let id = cur.read_str()?;
            let ty_str = cur.read_str()?;
            let inner_type = UepType::parse_full(&ty_str).ok_or_else(|| {
                UepError::new(
                    ErrorCode::MalformedFrame,
                    format!("Invalid UepType '{}' in UBF RefHandle", ty_str),
                )
            })?;
            let row_count = cur.read_u32()? as usize;
            let byte_size = cur.read_u32()? as usize;
            let expires_in_ms = cur.read_u64()?;
            Ok(Value::Ref(RefHandle {
                id,
                inner_type,
                row_count,
                byte_size,
                expires_in_ms,
            }))
        }
        other => Err(UepError::new(
            ErrorCode::MalformedFrame,
            format!("Unknown UBF value tag 0x{:02x}", other),
        )),
    }
}

/// JSON encoder strictly for CLI diagnostic output & benchmark payload size comparison.
pub fn encode_value_json_diag(val: &Value) -> String {
    match val {
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Int(i) => i.to_string(),
        Value::Float(f) => format!("{}", f),
        Value::Text(s) => format!("\"{}\"", escape_text(s)),
        Value::Bytes(b) => format!("\"<{} bytes>\"", b.len()),
        Value::List(items) => {
            let parts: Vec<String> = items.iter().map(encode_value_json_diag).collect();
            format!("[{}]", parts.join(","))
        }
        Value::Record(map) => {
            let parts: Vec<String> = map
                .iter()
                .map(|(k, v)| format!("\"{}\":{}", escape_text(k), encode_value_json_diag(v)))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        Value::Table(t) => {
            let row_objs: Vec<String> = t
                .rows
                .iter()
                .map(|row| {
                    let fields: Vec<String> = t
                        .columns
                        .iter()
                        .enumerate()
                        .map(|(i, c)| {
                            let v = row.get(i).unwrap_or(&Value::Null);
                            format!("\"{}\":{}", escape_text(c), encode_value_json_diag(v))
                        })
                        .collect();
                    format!("{{{}}}", fields.join(","))
                })
                .collect();
            format!("[{}]", row_objs.join(","))
        }
        Value::Ref(h) => format!(
            "{{\"ref_id\":\"{}\",\"type\":\"{}\",\"rows\":{},\"bytes\":{},\"ttl_ms\":{}}}",
            escape_text(&h.id),
            h.inner_type,
            h.row_count,
            h.byte_size,
            h.expires_in_ms
        ),
    }
}

fn write_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn write_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn write_str(out: &mut Vec<u8>, s: &str) {
    write_u32(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

fn write_opt_str(out: &mut Vec<u8>, s: Option<&str>) {
    match s {
        Some(v) => {
            out.push(1);
            write_str(out, v);
        }
        None => out.push(0),
    }
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Reads a u32 element count and checks it against both MAX_UBF_COLLECTION_LEN and remaining bytes.
    fn read_checked_count(&mut self, min_bytes_per_item: usize) -> UepResult<usize> {
        let count = self.read_u32()? as usize;
        if count > MAX_UBF_COLLECTION_LEN {
            return Err(UepError::new(
                ErrorCode::MalformedFrame,
                format!(
                    "UBF collection length {} exceeds limit {}",
                    count, MAX_UBF_COLLECTION_LEN
                ),
            ));
        }
        let min_total = count.checked_mul(min_bytes_per_item).ok_or_else(|| {
            UepError::new(ErrorCode::MalformedFrame, "UBF collection byte count overflow")
        })?;
        if min_total > self.remaining() {
            return Err(UepError::new(
                ErrorCode::MalformedFrame,
                "UBF collection length exceeds remaining frame bytes",
            ));
        }
        Ok(count)
    }

    fn read_bytes(&mut self, len: usize) -> UepResult<&'a [u8]> {
        let end = self.pos.checked_add(len).ok_or_else(|| {
            UepError::new(ErrorCode::MalformedFrame, "UBF offset overflow")
        })?;
        if end > self.buf.len() {
            return Err(UepError::new(
                ErrorCode::MalformedFrame,
                "Unexpected EOF decoding UBF frame",
            ));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> UepResult<u8> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_u32(&mut self) -> UepResult<u32> {
        let b = self.read_bytes(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> UepResult<u64> {
        let b = self.read_bytes(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_i64(&mut self) -> UepResult<i64> {
        let b = self.read_bytes(8)?;
        Ok(i64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_str(&mut self) -> UepResult<String> {
        let len = self.read_checked_count(1)?;
        let b = self.read_bytes(len)?;
        String::from_utf8(b.to_vec())
            .map_err(|_| UepError::new(ErrorCode::MalformedFrame, "Invalid UTF-8 in UBF"))
    }

    fn read_opt_str(&mut self) -> UepResult<Option<String>> {
        if self.read_u8()? == 0 {
            Ok(None)
        } else {
            Ok(Some(self.read_str()?))
        }
    }
}

fn parse_error_code(code: &str) -> ErrorCode {
    match code {
        "UEP-E100" => ErrorCode::MalformedFrame,
        "UEP-E101" => ErrorCode::UnsupportedVersion,
        "UEP-E200" => ErrorCode::LexError,
        "UEP-E201" => ErrorCode::ParseError,
        "UEP-E202" => ErrorCode::TypeError,
        "UEP-E203" => ErrorCode::ValidationError,
        "UEP-E300" => ErrorCode::Unauthenticated,
        "UEP-E301" => ErrorCode::PermissionDenied,
        "UEP-E302" => ErrorCode::ReferenceNotFound,
        "UEP-E401" => ErrorCode::BudgetExceeded,
        "UEP-E402" => ErrorCode::Cancelled,
        "UEP-E403" => ErrorCode::Timeout,
        "UEP-E501" => ErrorCode::SandboxViolation,
        _ => ErrorCode::ProviderError,
    }
}
