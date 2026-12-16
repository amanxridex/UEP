//! UEP Wire Protocol v0.2: Adaptive UBFv2 (varint/zigzag/columnar/dict/null-bitmap/zlib)
//! and full multi-process WireEnvelope codecs.

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};

use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;

use crate::ast::Effect;
use crate::budget::BudgetSpec;
use crate::capability::{CapabilitySpec, DisclosureLevel, ParamSpec, ProgressiveCapability};
use crate::error::{ErrorCode, UepError, UepResult};
use crate::protocol::{CodecKind, ExecutionMetrics, ExecutionStatus};
use crate::quantum::SessionCipher;
use crate::value::{RefHandle, TableData, UepType, Value};

pub const WIRE_MAGIC_V2: &[u8; 4] = b"UEP\x02";
pub const MAX_WIRE_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_DECOMPRESSED_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_WIRE_DEPTH: usize = 64;
pub const MAX_WIRE_COLLECTION: usize = 1_000_000;

pub const MODE_UBF_V2: u8 = 0x00;
pub const MODE_UCTF: u8 = 0x01;
pub const FLAG_COMPRESSED: u8 = 0x04;
pub const FLAG_STREAM: u8 = 0x08;
pub const FLAG_ENCRYPTED: u8 = 0x10;

// Wire message type tags
pub const MSG_HANDSHAKE: u8 = 0x01;
pub const MSG_HANDSHAKE_ACK: u8 = 0x02;
pub const MSG_PROVIDER_REGISTER: u8 = 0x03;
pub const MSG_PROVIDER_REGISTER_ACK: u8 = 0x04;
pub const MSG_DISCOVER: u8 = 0x05;
pub const MSG_DISCOVER_RESP: u8 = 0x06;
pub const MSG_EXECUTE: u8 = 0x07;
pub const MSG_EXECUTE_RESP: u8 = 0x08;
pub const MSG_STREAM_CHUNK: u8 = 0x09;
pub const MSG_PROVIDER_INVOKE: u8 = 0x0A;
pub const MSG_PROVIDER_INVOKE_RESULT: u8 = 0x0B;
pub const MSG_STATUS_REQ: u8 = 0x0C;
pub const MSG_CANCEL_REQ: u8 = 0x0D;
pub const MSG_CANCEL_ACK: u8 = 0x0E;
pub const MSG_REF_INSPECT: u8 = 0x0F;
pub const MSG_REF_DROP: u8 = 0x10;
pub const MSG_REF_ACK: u8 = 0x11;
pub const MSG_FLOW_CREDIT: u8 = 0x12;
pub const MSG_PING: u8 = 0x13;
pub const MSG_PONG: u8 = 0x14;
pub const MSG_CLOSE: u8 = 0x15;
pub const MSG_REGISTRY_SYNC: u8 = 0x16;
pub const MSG_REGISTRY_SYNC_RESP: u8 = 0x17;
pub const MSG_QUANTUM_HELLO: u8 = 0x18;
pub const MSG_QUANTUM_SERVER_AUTH: u8 = 0x19;
pub const MSG_QUANTUM_CONFIRM: u8 = 0x1A;
pub const MSG_QUANTUM_REKEY: u8 = 0x1B;
pub const MSG_SEALED_ENVELOPE: u8 = 0x1C;
pub const MSG_PROVIDER_INVOKE_AUTH: u8 = 0x1D;
pub const MSG_QUANTUM_PCS_REKEY: u8 = 0x1E;
pub const MSG_CONTROL_REVOKE_CERT: u8 = 0x1F;
pub const MSG_CONTROL_ROTATE_EPOCH: u8 = 0x20;
pub const MSG_CONTROL_HEALTH: u8 = 0x21;
pub const MSG_CONTROL_ACK: u8 = 0x22;
pub const MSG_PQ_IDENTITY_BIND: u8 = 0x23;
pub const MSG_PQ_IDENTITY_ACK: u8 = 0x24;
pub const MSG_ERROR: u8 = 0xFF;

// Value tags in UBFv2
const VTAG_NULL: u8 = 0x00;
const VTAG_BOOL: u8 = 0x01;
const VTAG_INT: u8 = 0x02;
const VTAG_FLOAT: u8 = 0x03;
const VTAG_TEXT: u8 = 0x04;
const VTAG_BYTES: u8 = 0x05;
const VTAG_LIST: u8 = 0x06;
pub const VTAG_RECORD: u8 = 0x07;
const VTAG_TABLE_V2: u8 = 0x08;
const VTAG_REF: u8 = 0x09;

// Column encodings inside VTAG_TABLE_V2
const COL_INT_ZIGZAG: u8 = 0x01;
const COL_FLOAT_F64: u8 = 0x02;
const COL_BOOL_BITMAP: u8 = 0x03;
const COL_TEXT_DICT: u8 = 0x04;
const COL_MIXED: u8 = 0x05;

#[derive(Debug, Clone, PartialEq)]
pub struct WireEnvelope {
    pub correlation_id: u64,
    pub msg: WireMessage,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProviderCapabilityWire {
    pub spec: CapabilitySpec,
    pub aliases: Vec<String>,
    pub depends_on: Vec<String>,
    pub tags: Vec<String>,
    pub requires_approval: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RegisteredProviderEndpoint {
    pub namespace: String,
    pub endpoint_addr: String,
    pub capabilities: Vec<ProviderCapabilityWire>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum WireMessage {
    Handshake {
        client_id: String,
        supported_versions: Vec<String>,
        auth_token: String,
        requested_codec: CodecKind,
        initial_credits: u32,
        session_id: Option<String>,
    },
    HandshakeAck {
        session_id: String,
        negotiated_version: String,
        negotiated_codec: CodecKind,
        principal_id: String,
        granted_scopes: Vec<String>,
        manifest_digest: String,
        manifest_revision: u64,
        granted_credits: u32,
    },
    ProviderRegister {
        provider_id: String,
        namespace: String,
        endpoint_addr: String,
        auth_token: String,
        capabilities: Vec<ProviderCapabilityWire>,
    },
    ProviderRegisterAck {
        accepted: bool,
        registry_revision: u64,
        message: String,
    },
    RegistrySync {
        since_revision: u64,
    },
    RegistrySyncResponse {
        revision: u64,
        providers: Vec<RegisteredProviderEndpoint>,
    },
    Discover {
        session_id: String,
        namespace: Option<String>,
        query: Option<String>,
        effect: Option<Effect>,
        known_digest: Option<String>,
        disclosure: DisclosureLevel,
        limit: u32,
        include_dependencies: bool,
    },
    DiscoverResponse {
        manifest_digest: String,
        manifest_revision: u64,
        unchanged: bool,
        capabilities: Vec<ProgressiveCapability>,
    },
    Execute {
        request_id: String,
        session_id: String,
        idempotency_key: Option<String>,
        script: String,
        inputs: BTreeMap<String, Value>,
        budget_override: Option<BudgetSpec>,
        async_mode: bool,
        stream_chunks: bool,
    },
    ExecuteResponse {
        request_id: String,
        execution_id: String,
        status: ExecutionStatus,
        value: Option<Value>,
        created_refs: Vec<RefHandle>,
        error: Option<UepError>,
        metrics: ExecutionMetrics,
    },
    StreamChunk {
        execution_id: String,
        seq: u32,
        kind: String,
        payload: Value,
        is_final: bool,
    },
    ProviderInvoke {
        cap_id: String,
        args: BTreeMap<String, Value>,
        deadline_ms: u64,
        principal_id: String,
    },
    ProviderInvokeAuthorized {
        cap_id: String,
        args: BTreeMap<String, Value>,
        deadline_ms: u64,
        principal_id: String,
        tenant_id: String,
        authority_bytes: Vec<u8>,
    },
    ProviderInvokeResult {
        ok: bool,
        value: Option<Value>,
        error: Option<UepError>,
    },
    StatusRequest {
        session_id: String,
        execution_id: String,
    },
    CancelRequest {
        session_id: String,
        execution_id: String,
    },
    CancelAck {
        execution_id: String,
        cancelled: bool,
    },
    RefInspect {
        session_id: String,
        ref_id: String,
    },
    RefDrop {
        session_id: String,
        ref_id: String,
    },
    RefAck {
        ok: bool,
        handle: Option<RefHandle>,
        dropped: bool,
    },
    FlowCredit {
        credits: u32,
    },
    Ping {
        nonce: u64,
    },
    Pong {
        nonce: u64,
    },
    Close {
        reason: String,
    },
    QuantumHello(Vec<u8>),
    QuantumServerAuth(Vec<u8>),
    QuantumClientConfirm(Vec<u8>),
    QuantumRekey {
        next_epoch: u32,
    },
    QuantumPcsRekey {
        next_epoch: u32,
        kem_scheme: u8,
        kem_payload: Vec<u8>,
    },
    ControlRevokeCert {
        serial_hex: String,
        reason: String,
    },
    ControlRotateEpoch {
        target_policy_version: u32,
    },
    ControlHealth,
    ControlAck {
        accepted: bool,
        revocation_epoch: u64,
        policy_version: u32,
        detail: String,
    },
    PqIdentityBind(Vec<u8>),
    PqIdentityAck(Vec<u8>),
    Error {
        error: UepError,
    },
}

impl WireMessage {
    pub fn msg_type(&self) -> u8 {
        match self {
            Self::Handshake { .. } => MSG_HANDSHAKE,
            Self::HandshakeAck { .. } => MSG_HANDSHAKE_ACK,
            Self::ProviderRegister { .. } => MSG_PROVIDER_REGISTER,
            Self::ProviderRegisterAck { .. } => MSG_PROVIDER_REGISTER_ACK,
            Self::RegistrySync { .. } => MSG_REGISTRY_SYNC,
            Self::RegistrySyncResponse { .. } => MSG_REGISTRY_SYNC_RESP,
            Self::Discover { .. } => MSG_DISCOVER,
            Self::DiscoverResponse { .. } => MSG_DISCOVER_RESP,
            Self::Execute { .. } => MSG_EXECUTE,
            Self::ExecuteResponse { .. } => MSG_EXECUTE_RESP,
            Self::StreamChunk { .. } => MSG_STREAM_CHUNK,
            Self::ProviderInvoke { .. } => MSG_PROVIDER_INVOKE,
            Self::ProviderInvokeAuthorized { .. } => MSG_PROVIDER_INVOKE_AUTH,
            Self::ProviderInvokeResult { .. } => MSG_PROVIDER_INVOKE_RESULT,
            Self::StatusRequest { .. } => MSG_STATUS_REQ,
            Self::CancelRequest { .. } => MSG_CANCEL_REQ,
            Self::CancelAck { .. } => MSG_CANCEL_ACK,
            Self::RefInspect { .. } => MSG_REF_INSPECT,
            Self::RefDrop { .. } => MSG_REF_DROP,
            Self::RefAck { .. } => MSG_REF_ACK,
            Self::FlowCredit { .. } => MSG_FLOW_CREDIT,
            Self::Ping { .. } => MSG_PING,
            Self::Pong { .. } => MSG_PONG,
            Self::Close { .. } => MSG_CLOSE,
            Self::QuantumHello(_) => MSG_QUANTUM_HELLO,
            Self::QuantumServerAuth(_) => MSG_QUANTUM_SERVER_AUTH,
            Self::QuantumClientConfirm(_) => MSG_QUANTUM_CONFIRM,
            Self::QuantumRekey { .. } => MSG_QUANTUM_REKEY,
            Self::QuantumPcsRekey { .. } => MSG_QUANTUM_PCS_REKEY,
            Self::ControlRevokeCert { .. } => MSG_CONTROL_REVOKE_CERT,
            Self::ControlRotateEpoch { .. } => MSG_CONTROL_ROTATE_EPOCH,
            Self::ControlHealth => MSG_CONTROL_HEALTH,
            Self::ControlAck { .. } => MSG_CONTROL_ACK,
            Self::PqIdentityBind(_) => MSG_PQ_IDENTITY_BIND,
            Self::PqIdentityAck(_) => MSG_PQ_IDENTITY_ACK,
            Self::Error { .. } => MSG_ERROR,
        }
    }
}

/// Adaptive wire encoding choice with measured statistics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdaptiveMode {
    UbfV2Raw,
    UbfV2Compressed,
    Uctf,
}

/// Selects between UBFv2 raw, UBFv2+DEFLATE, and UCTF based on payload size & negotiated policy.
pub fn encode_envelope(env: &WireEnvelope, codec: CodecKind, allow_compress: bool) -> UepResult<Vec<u8>> {
    let body = encode_body_v2(env)?;
    let is_stream = matches!(env.msg, WireMessage::StreamChunk { .. });
    let mut flags = match codec {
        CodecKind::Uctf => MODE_UCTF,
        _ => MODE_UBF_V2,
    };
    if is_stream {
        flags |= FLAG_STREAM;
    }

    let final_body = if allow_compress && body.len() > 256 && flags & MODE_UCTF == 0 {
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(&body).map_err(|e| {
            UepError::new(ErrorCode::MalformedFrame, format!("Deflate failed: {}", e))
        })?;
        let compressed = enc.finish().map_err(|e| {
            UepError::new(ErrorCode::MalformedFrame, format!("Deflate finish failed: {}", e))
        })?;
        if compressed.len() < body.len() {
            flags |= FLAG_COMPRESSED;
            compressed
        } else {
            body
        }
    } else {
        body
    };

    if final_body.len() > MAX_WIRE_FRAME_BYTES {
        return Err(UepError::new(
            ErrorCode::MalformedFrame,
            format!(
                "Encoded wire frame {} bytes exceeds max {}",
                final_body.len(),
                MAX_WIRE_FRAME_BYTES
            ),
        ));
    }

    let mut frame = Vec::with_capacity(10 + final_body.len());
    frame.extend_from_slice(WIRE_MAGIC_V2);
    frame.push(flags);
    frame.push(env.msg.msg_type());
    frame.extend_from_slice(&(final_body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&final_body);
    Ok(frame)
}

/// Reads and decodes a complete wire frame from `bytes` (must match exact frame length).
pub fn decode_envelope(bytes: &[u8]) -> UepResult<WireEnvelope> {
    if bytes.len() < 10 || &bytes[0..4] != WIRE_MAGIC_V2 {
        return Err(UepError::new(
            ErrorCode::MalformedFrame,
            "Invalid UEP v0.2 wire magic or truncated header",
        ));
    }
    let flags = bytes[4];
    let msg_type = bytes[5];
    let payload_len = u32::from_be_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
    if payload_len > MAX_WIRE_FRAME_BYTES {
        return Err(UepError::new(
            ErrorCode::MalformedFrame,
            format!(
                "Wire frame length {} exceeds max {}",
                payload_len, MAX_WIRE_FRAME_BYTES
            ),
        ));
    }
    let expected = 10usize
        .checked_add(payload_len)
        .ok_or_else(|| UepError::new(ErrorCode::MalformedFrame, "Wire frame length overflow"))?;
    if bytes.len() != expected {
        return Err(UepError::new(
            ErrorCode::MalformedFrame,
            format!("Expected {} wire bytes, got {}", expected, bytes.len()),
        ));
    }

    let raw_payload = &bytes[10..expected];
    let decompressed_buf;
    let payload = if (flags & FLAG_COMPRESSED) != 0 {
        let mut dec = ZlibDecoder::new(raw_payload).take((MAX_DECOMPRESSED_BYTES + 1) as u64);
        let mut out = Vec::new();
        dec.read_to_end(&mut out).map_err(|e| {
            UepError::new(
                ErrorCode::MalformedFrame,
                format!("Failed to inflate compressed wire frame: {}", e),
            )
        })?;
        if out.len() > MAX_DECOMPRESSED_BYTES {
            return Err(UepError::new(
                ErrorCode::MalformedFrame,
                "Decompressed wire frame exceeded safety limit",
            ));
        }
        decompressed_buf = out;
        decompressed_buf.as_slice()
    } else {
        raw_payload
    };

    decode_body_v2(msg_type, payload)
}

/// Reads a single frame from any `std::io::Read` stream (used by TCP/IPC transport).
pub fn read_frame<R: Read>(reader: &mut R) -> UepResult<Option<WireEnvelope>> {
    let mut hdr = [0u8; 10];
    match reader.read_exact(&mut hdr) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => {
            return Err(UepError::new(
                ErrorCode::MalformedFrame,
                format!("Transport read header failed: {}", e),
            ))
        }
    }
    if &hdr[0..4] != WIRE_MAGIC_V2 {
        return Err(UepError::new(
            ErrorCode::MalformedFrame,
            "Invalid UEP wire magic header on stream",
        ));
    }
    let payload_len = u32::from_be_bytes([hdr[6], hdr[7], hdr[8], hdr[9]]) as usize;
    if payload_len > MAX_WIRE_FRAME_BYTES {
        return Err(UepError::new(
            ErrorCode::MalformedFrame,
            format!(
                "Incoming frame length {} exceeds max {}",
                payload_len, MAX_WIRE_FRAME_BYTES
            ),
        ));
    }
    let mut full = Vec::with_capacity(10 + payload_len);
    full.extend_from_slice(&hdr);
    full.resize(10 + payload_len, 0);
    reader.read_exact(&mut full[10..]).map_err(|e| {
        UepError::new(
            ErrorCode::MalformedFrame,
            format!("Transport read payload failed: {}", e),
        )
    })?;
    decode_envelope(&full).map(Some)
}

/// Writes a framed `WireEnvelope` to any `std::io::Write` stream.
pub fn write_frame<W: Write>(
    writer: &mut W,
    env: &WireEnvelope,
    codec: CodecKind,
    allow_compress: bool,
) -> UepResult<usize> {
    write_maybe_sealed_frame(writer, None, env, codec, allow_compress)
}

/// Encodes, optionally compresses, and seals a `WireEnvelope` using an active AES-256-GCM
/// `SessionCipher` into a `FLAG_ENCRYPTED` frame (`MSG_SEALED_ENVELOPE`).
pub fn encode_sealed_envelope(
    cipher: &mut SessionCipher,
    env: &WireEnvelope,
    codec: CodecKind,
    allow_compress: bool,
) -> UepResult<Vec<u8>> {
    let inner_plain = encode_envelope(env, codec, allow_compress)?;
    let sealed = cipher.seal(&inner_plain)?;
    if sealed.len() > MAX_WIRE_FRAME_BYTES {
        return Err(UepError::new(
            ErrorCode::MalformedFrame,
            format!(
                "Sealed wire frame {} bytes exceeds max {}",
                sealed.len(),
                MAX_WIRE_FRAME_BYTES
            ),
        ));
    }
    let mut frame = Vec::with_capacity(10 + sealed.len());
    frame.extend_from_slice(WIRE_MAGIC_V2);
    frame.push(FLAG_ENCRYPTED);
    frame.push(MSG_SEALED_ENVELOPE);
    frame.extend_from_slice(&(sealed.len() as u32).to_be_bytes());
    frame.extend_from_slice(&sealed);
    Ok(frame)
}

/// Writes a wire envelope, encrypting with `SessionCipher` if active.
pub fn write_maybe_sealed_frame<W: Write>(
    writer: &mut W,
    cipher: Option<&mut SessionCipher>,
    env: &WireEnvelope,
    codec: CodecKind,
    allow_compress: bool,
) -> UepResult<usize> {
    let frame = match cipher {
        Some(c) => encode_sealed_envelope(c, env, codec, allow_compress)?,
        None => encode_envelope(env, codec, allow_compress)?,
    };
    writer.write_all(&frame).map_err(|e| {
        UepError::new(
            ErrorCode::ProviderError,
            format!("Transport write failed: {}", e),
        )
    })?;
    writer.flush().map_err(|e| {
        UepError::new(
            ErrorCode::ProviderError,
            format!("Transport flush failed: {}", e),
        )
    })?;
    Ok(frame.len())
}

/// Reads a single wire envelope, enforcing decryption when a `SessionCipher` is active
/// (preventing cleartext injection after a Quantum Guard handshake).
pub fn read_maybe_sealed_frame<R: Read>(
    reader: &mut R,
    cipher: Option<&mut SessionCipher>,
) -> UepResult<Option<WireEnvelope>> {
    let mut hdr = [0u8; 10];
    match reader.read_exact(&mut hdr) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => {
            return Err(UepError::new(
                ErrorCode::MalformedFrame,
                format!("Transport read header failed: {}", e),
            ))
        }
    }
    if &hdr[0..4] != WIRE_MAGIC_V2 {
        return Err(UepError::new(
            ErrorCode::MalformedFrame,
            "Invalid UEP wire magic header on stream",
        ));
    }
    let flags = hdr[4];
    let msg_type = hdr[5];
    let payload_len = u32::from_be_bytes([hdr[6], hdr[7], hdr[8], hdr[9]]) as usize;
    if payload_len > MAX_WIRE_FRAME_BYTES {
        return Err(UepError::new(
            ErrorCode::MalformedFrame,
            format!(
                "Incoming frame length {} exceeds max {}",
                payload_len, MAX_WIRE_FRAME_BYTES
            ),
        ));
    }
    let mut full = Vec::with_capacity(10 + payload_len);
    full.extend_from_slice(&hdr);
    full.resize(10 + payload_len, 0);
    reader.read_exact(&mut full[10..]).map_err(|e| {
        UepError::new(
            ErrorCode::MalformedFrame,
            format!("Transport read payload failed: {}", e),
        )
    })?;

    match cipher {
        Some(c) => {
            if (flags & FLAG_ENCRYPTED) == 0 || msg_type != MSG_SEALED_ENVELOPE {
                return Err(UepError::new(
                    ErrorCode::Unauthenticated,
                    "Cleartext frame rejected on active Quantum Guard encrypted session",
                ));
            }
            let inner = c.open(&full[10..])?;
            decode_envelope(&inner).map(Some)
        }
        None => {
            if (flags & FLAG_ENCRYPTED) != 0 || msg_type == MSG_SEALED_ENVELOPE {
                return Err(UepError::new(
                    ErrorCode::Unauthenticated,
                    "Encrypted frame received without established SessionCipher",
                ));
            }
            decode_envelope(&full).map(Some)
        }
    }
}

pub fn encode_value_to_vec(val: &Value) -> Vec<u8> {
    let mut out = Vec::with_capacity(val.estimated_bytes().clamp(64, 4 * 1024 * 1024));
    encode_value_v2(&mut out, val);
    out
}

pub fn decode_value_from_slice(bytes: &[u8]) -> UepResult<Value> {
    let mut cur = VCursor::new(bytes);
    let val = decode_value_v2(&mut cur, 0)?;
    if cur.remaining() != 0 {
        return Err(UepError::new(
            ErrorCode::MalformedFrame,
            "Trailing bytes decoding UBFv2 value",
        ));
    }
    Ok(val)
}

// ============================================================================
// LEB128 Varint & ZigZag Primitives
// ============================================================================

pub fn write_varuint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

pub fn zigzag_encode(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

pub fn zigzag_decode(u: u64) -> i64 {
    ((u >> 1) as i64) ^ (-((u & 1) as i64))
}

// ============================================================================
// UBFv2 Value Codec (Columnar Tables + String Dictionary + Null Bitmaps)
// ============================================================================

pub fn encode_value_v2(out: &mut Vec<u8>, val: &Value) {
    match val {
        Value::Null => out.push(VTAG_NULL),
        Value::Bool(b) => {
            out.push(VTAG_BOOL);
            out.push(u8::from(*b));
        }
        Value::Int(i) => {
            out.push(VTAG_INT);
            write_varuint(out, zigzag_encode(*i));
        }
        Value::Float(f) => {
            out.push(VTAG_FLOAT);
            out.extend_from_slice(&f.to_bits().to_be_bytes());
        }
        Value::Text(s) => {
            out.push(VTAG_TEXT);
            write_vstr(out, s);
        }
        Value::Bytes(b) => {
            out.push(VTAG_BYTES);
            write_varuint(out, b.len() as u64);
            out.extend_from_slice(b);
        }
        Value::List(items) => {
            out.push(VTAG_LIST);
            write_varuint(out, items.len() as u64);
            for item in items {
                encode_value_v2(out, item);
            }
        }
        Value::Record(map) => {
            out.push(VTAG_RECORD);
            write_varuint(out, map.len() as u64);
            for (k, v) in map {
                write_vstr(out, k);
                encode_value_v2(out, v);
            }
        }
        Value::Table(t) => encode_table_v2(out, t),
        Value::Ref(h) => {
            out.push(VTAG_REF);
            write_vstr(out, &h.id);
            write_vstr(out, &h.inner_type.to_string());
            write_varuint(out, h.row_count as u64);
            write_varuint(out, h.byte_size as u64);
            write_varuint(out, h.expires_in_ms);
        }
    }
}

fn encode_table_v2(out: &mut Vec<u8>, t: &TableData) {
    out.push(VTAG_TABLE_V2);
    let col_count = t.columns.len();
    let row_count = t.rows.len();
    write_varuint(out, col_count as u64);
    for col in &t.columns {
        write_vstr(out, col);
    }
    write_varuint(out, row_count as u64);
    if col_count == 0 || row_count == 0 {
        return;
    }

    // Build shared string dictionary for all Text cells across columns.
    let mut dict: Vec<&str> = Vec::new();
    let mut dict_idx: HashMap<&str, usize> = HashMap::new();
    let mut col_kinds = Vec::with_capacity(col_count);

    for ci in 0..col_count {
        let kind = classify_column(&t.rows, ci);
        if kind == COL_TEXT_DICT {
            for r in &t.rows {
                if let Some(Value::Text(s)) = r.get(ci) {
                    if !dict_idx.contains_key(s.as_str()) {
                        dict_idx.insert(s.as_str(), dict.len());
                        dict.push(s.as_str());
                    }
                }
            }
        }
        col_kinds.push(kind);
    }

    // Write dictionary
    write_varuint(out, dict.len() as u64);
    for s in &dict {
        write_vstr(out, s);
    }

    let null_bitmap_bytes = (row_count + 7) / 8;

    for (ci, &kind) in col_kinds.iter().enumerate() {
        out.push(kind);
        // Null bitmap
        let mut any_null = false;
        for r in &t.rows {
            if matches!(r.get(ci), None | Some(Value::Null)) {
                any_null = true;
                break;
            }
        }
        out.push(u8::from(any_null));
        if any_null {
            let mut bitmap = vec![0u8; null_bitmap_bytes];
            for (ri, r) in t.rows.iter().enumerate() {
                if matches!(r.get(ci), None | Some(Value::Null)) {
                    bitmap[ri / 8] |= 1 << (ri % 8);
                }
            }
            out.extend_from_slice(&bitmap);
        }

        match kind {
            COL_INT_ZIGZAG => {
                for r in &t.rows {
                    if let Some(Value::Int(v)) = r.get(ci) {
                        write_varuint(out, zigzag_encode(*v));
                    }
                }
            }
            COL_FLOAT_F64 => {
                for r in &t.rows {
                    if let Some(Value::Float(f)) = r.get(ci) {
                        out.extend_from_slice(&f.to_bits().to_be_bytes());
                    }
                }
            }
            COL_BOOL_BITMAP => {
                let mut bits = vec![0u8; (row_count + 7) / 8];
                for (ri, r) in t.rows.iter().enumerate() {
                    if let Some(Value::Bool(true)) = r.get(ci) {
                        bits[ri / 8] |= 1 << (ri % 8);
                    }
                }
                out.extend_from_slice(&bits);
            }
            COL_TEXT_DICT => {
                for r in &t.rows {
                    if let Some(Value::Text(s)) = r.get(ci) {
                        let id = dict_idx[s.as_str()];
                        write_varuint(out, id as u64);
                    }
                }
            }
            _ => {
                for r in &t.rows {
                    let cell = r.get(ci).unwrap_or(&Value::Null);
                    if !matches!(cell, Value::Null) {
                        encode_value_v2(out, cell);
                    }
                }
            }
        }
    }
}

fn classify_column(rows: &[Vec<Value>], ci: usize) -> u8 {
    let mut seen: Option<u8> = None;
    for r in rows {
        let cell = r.get(ci).unwrap_or(&Value::Null);
        let k = match cell {
            Value::Null => continue,
            Value::Int(_) => COL_INT_ZIGZAG,
            Value::Float(_) => COL_FLOAT_F64,
            Value::Bool(_) => COL_BOOL_BITMAP,
            Value::Text(_) => COL_TEXT_DICT,
            _ => return COL_MIXED,
        };
        match seen {
            None => seen = Some(k),
            Some(prev) if prev == k => {}
            Some(_) => return COL_MIXED,
        }
    }
    seen.unwrap_or(COL_MIXED)
}

pub fn decode_value_v2(cur: &mut VCursor<'_>, depth: usize) -> UepResult<Value> {
    if depth >= MAX_WIRE_DEPTH {
        return Err(UepError::new(
            ErrorCode::MalformedFrame,
            "UBFv2 value depth exceeded limit",
        ));
    }
    match cur.read_u8()? {
        VTAG_NULL => Ok(Value::Null),
        VTAG_BOOL => Ok(Value::Bool(cur.read_u8()? != 0)),
        VTAG_INT => Ok(Value::Int(zigzag_decode(cur.read_varuint()?))),
        VTAG_FLOAT => Ok(Value::Float(f64::from_bits(cur.read_u64_be()?))),
        VTAG_TEXT => Ok(Value::Text(cur.read_vstr()?)),
        VTAG_BYTES => {
            let len = cur.read_checked_count(1)?;
            Ok(Value::Bytes(cur.read_bytes(len)?.to_vec()))
        }
        VTAG_LIST => {
            let len = cur.read_checked_count(1)?;
            let mut items = Vec::with_capacity(len);
            for _ in 0..len {
                items.push(decode_value_v2(cur, depth + 1)?);
            }
            Ok(Value::List(items))
        }
        VTAG_RECORD => {
            let len = cur.read_checked_count(2)?;
            let mut map = BTreeMap::new();
            for _ in 0..len {
                let k = cur.read_vstr()?;
                let v = decode_value_v2(cur, depth + 1)?;
                map.insert(k, v);
            }
            Ok(Value::Record(map))
        }
        VTAG_TABLE_V2 => decode_table_v2(cur, depth + 1),
        VTAG_REF => {
            let id = cur.read_vstr()?;
            let ty_str = cur.read_vstr()?;
            let inner_type = UepType::parse_full(&ty_str).ok_or_else(|| {
                UepError::new(ErrorCode::MalformedFrame, "Invalid RefHandle type in UBFv2")
            })?;
            let row_count = cur.read_varuint()? as usize;
            let byte_size = cur.read_varuint()? as usize;
            let expires_in_ms = cur.read_varuint()?;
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
            format!("Unknown UBFv2 value tag 0x{:02x}", other),
        )),
    }
}

fn decode_table_v2(cur: &mut VCursor<'_>, depth: usize) -> UepResult<Value> {
    let col_count = cur.read_checked_count(1)?;
    let mut columns = Vec::with_capacity(col_count);
    for _ in 0..col_count {
        columns.push(cur.read_vstr()?);
    }
    let row_count = cur.read_varuint()? as usize;
    if row_count > MAX_WIRE_COLLECTION {
        return Err(UepError::new(
            ErrorCode::MalformedFrame,
            "UBFv2 table row count exceeds maximum",
        ));
    }
    if col_count == 0 || row_count == 0 {
        return Ok(Value::Table(TableData::try_new(
            columns,
            vec![Vec::new(); row_count],
        )?));
    }

    let dict_len = cur.read_checked_count(1)?;
    let mut dict = Vec::with_capacity(dict_len);
    for _ in 0..dict_len {
        dict.push(cur.read_vstr()?);
    }

    let null_bitmap_bytes = (row_count + 7) / 8;
    let mut col_data: Vec<Vec<Value>> = Vec::with_capacity(col_count);

    for _ci in 0..col_count {
        let kind = cur.read_u8()?;
        let has_nulls = cur.read_u8()? != 0;
        let nulls: Option<&[u8]> = if has_nulls {
            Some(cur.read_bytes(null_bitmap_bytes)?)
        } else {
            None
        };
        let is_null = |ri: usize| -> bool {
            nulls
                .map(|bm| (bm[ri / 8] & (1 << (ri % 8))) != 0)
                .unwrap_or(false)
        };

        let mut col = Vec::with_capacity(row_count);
        match kind {
            COL_INT_ZIGZAG => {
                for ri in 0..row_count {
                    if is_null(ri) {
                        col.push(Value::Null);
                    } else {
                        col.push(Value::Int(zigzag_decode(cur.read_varuint()?)));
                    }
                }
            }
            COL_FLOAT_F64 => {
                for ri in 0..row_count {
                    if is_null(ri) {
                        col.push(Value::Null);
                    } else {
                        col.push(Value::Float(f64::from_bits(cur.read_u64_be()?)));
                    }
                }
            }
            COL_BOOL_BITMAP => {
                let bits = cur.read_bytes(null_bitmap_bytes)?;
                for ri in 0..row_count {
                    if is_null(ri) {
                        col.push(Value::Null);
                    } else {
                        col.push(Value::Bool((bits[ri / 8] & (1 << (ri % 8))) != 0));
                    }
                }
            }
            COL_TEXT_DICT => {
                for ri in 0..row_count {
                    if is_null(ri) {
                        col.push(Value::Null);
                    } else {
                        let idx = cur.read_varuint()? as usize;
                        let s = dict.get(idx).ok_or_else(|| {
                            UepError::new(
                                ErrorCode::MalformedFrame,
                                "UBFv2 table dictionary index out of bounds",
                            )
                        })?;
                        col.push(Value::Text(s.clone()));
                    }
                }
            }
            COL_MIXED => {
                for ri in 0..row_count {
                    if is_null(ri) {
                        col.push(Value::Null);
                    } else {
                        col.push(decode_value_v2(cur, depth + 1)?);
                    }
                }
            }
            other => {
                return Err(UepError::new(
                    ErrorCode::MalformedFrame,
                    format!("Unknown UBFv2 column encoding 0x{:02x}", other),
                ))
            }
        }
        col_data.push(col);
    }

    let mut rows = Vec::with_capacity(row_count);
    for ri in 0..row_count {
        let mut row = Vec::with_capacity(col_count);
        for col in &col_data {
            row.push(col[ri].clone());
        }
        rows.push(row);
    }
    Ok(Value::Table(TableData::try_new(columns, rows)?))
}

// ============================================================================
// Envelope Body Encode / Decode
// ============================================================================

fn encode_body_v2(env: &WireEnvelope) -> UepResult<Vec<u8>> {
    let mut out = Vec::new();
    write_varuint(&mut out, env.correlation_id);
    match &env.msg {
        WireMessage::Handshake {
            client_id,
            supported_versions,
            auth_token,
            requested_codec,
            initial_credits,
            session_id,
        } => {
            write_vstr(&mut out, client_id);
            write_varuint(&mut out, supported_versions.len() as u64);
            for v in supported_versions {
                write_vstr(&mut out, v);
            }
            write_vstr(&mut out, auth_token);
            out.push(codec_to_u8(*requested_codec));
            write_varuint(&mut out, *initial_credits as u64);
            write_opt_vstr(&mut out, session_id.as_deref());
        }
        WireMessage::HandshakeAck {
            session_id,
            negotiated_version,
            negotiated_codec,
            principal_id,
            granted_scopes,
            manifest_digest,
            manifest_revision,
            granted_credits,
        } => {
            write_vstr(&mut out, session_id);
            write_vstr(&mut out, negotiated_version);
            out.push(codec_to_u8(*negotiated_codec));
            write_vstr(&mut out, principal_id);
            write_varuint(&mut out, granted_scopes.len() as u64);
            for s in granted_scopes {
                write_vstr(&mut out, s);
            }
            write_vstr(&mut out, manifest_digest);
            write_varuint(&mut out, *manifest_revision);
            write_varuint(&mut out, *granted_credits as u64);
        }
        WireMessage::ProviderRegister {
            provider_id,
            namespace,
            endpoint_addr,
            auth_token,
            capabilities,
        } => {
            write_vstr(&mut out, provider_id);
            write_vstr(&mut out, namespace);
            write_vstr(&mut out, endpoint_addr);
            write_vstr(&mut out, auth_token);
            write_varuint(&mut out, capabilities.len() as u64);
            for c in capabilities {
                encode_cap_wire(&mut out, c);
            }
        }
        WireMessage::ProviderRegisterAck {
            accepted,
            registry_revision,
            message,
        } => {
            out.push(u8::from(*accepted));
            write_varuint(&mut out, *registry_revision);
            write_vstr(&mut out, message);
        }
        WireMessage::RegistrySync { since_revision } => {
            write_varuint(&mut out, *since_revision);
        }
        WireMessage::RegistrySyncResponse {
            revision,
            providers,
        } => {
            write_varuint(&mut out, *revision);
            write_varuint(&mut out, providers.len() as u64);
            for p in providers {
                write_vstr(&mut out, &p.namespace);
                write_vstr(&mut out, &p.endpoint_addr);
                write_varuint(&mut out, p.capabilities.len() as u64);
                for c in &p.capabilities {
                    encode_cap_wire(&mut out, c);
                }
            }
        }
        WireMessage::Discover {
            session_id,
            namespace,
            query,
            effect,
            known_digest,
            disclosure,
            limit,
            include_dependencies,
        } => {
            write_vstr(&mut out, session_id);
            write_opt_vstr(&mut out, namespace.as_deref());
            write_opt_vstr(&mut out, query.as_deref());
            match effect {
                None => out.push(0),
                Some(Effect::Read) => out.push(1),
                Some(Effect::Write) => out.push(2),
            }
            write_opt_vstr(&mut out, known_digest.as_deref());
            out.push(*disclosure as u8);
            write_varuint(&mut out, *limit as u64);
            out.push(u8::from(*include_dependencies));
        }
        WireMessage::DiscoverResponse {
            manifest_digest,
            manifest_revision,
            unchanged,
            capabilities,
        } => {
            write_vstr(&mut out, manifest_digest);
            write_varuint(&mut out, *manifest_revision);
            out.push(u8::from(*unchanged));
            write_varuint(&mut out, capabilities.len() as u64);
            for c in capabilities {
                write_vstr(&mut out, &c.id);
                write_vstr(&mut out, &c.version);
                out.push(if c.effect == Effect::Read { 0 } else { 1 });
                write_vstr(&mut out, &c.digest);
                write_opt_vstr(&mut out, c.signature.as_deref());
                write_opt_vstr(&mut out, c.summary.as_deref());
                write_varuint(&mut out, c.depends_on.len() as u64);
                for d in &c.depends_on {
                    write_vstr(&mut out, d);
                }
                write_varuint(&mut out, c.aliases.len() as u64);
                for a in &c.aliases {
                    write_vstr(&mut out, a);
                }
                out.push(u8::from(c.requires_approval));
            }
        }
        WireMessage::Execute {
            request_id,
            session_id,
            idempotency_key,
            script,
            inputs,
            budget_override,
            async_mode,
            stream_chunks,
        } => {
            write_vstr(&mut out, request_id);
            write_vstr(&mut out, session_id);
            write_opt_vstr(&mut out, idempotency_key.as_deref());
            write_vstr(&mut out, script);
            write_varuint(&mut out, inputs.len() as u64);
            for (k, v) in inputs {
                write_vstr(&mut out, k);
                encode_value_v2(&mut out, v);
            }
            match budget_override {
                Some(b) => {
                    out.push(1);
                    write_varuint(&mut out, b.tokens);
                    write_varuint(&mut out, b.ops);
                    write_varuint(&mut out, b.ms);
                    write_varuint(&mut out, b.bytes);
                    write_varuint(&mut out, b.rows);
                }
                None => out.push(0),
            }
            out.push(u8::from(*async_mode));
            out.push(u8::from(*stream_chunks));
        }
        WireMessage::ExecuteResponse {
            request_id,
            execution_id,
            status,
            value,
            created_refs,
            error,
            metrics,
        } => {
            write_vstr(&mut out, request_id);
            write_vstr(&mut out, execution_id);
            out.push(status_to_u8(*status));
            match value {
                Some(v) => {
                    out.push(1);
                    encode_value_v2(&mut out, v);
                }
                None => out.push(0),
            }
            write_varuint(&mut out, created_refs.len() as u64);
            for r in created_refs {
                encode_value_v2(&mut out, &Value::Ref(r.clone()));
            }
            encode_opt_error(&mut out, error.as_ref());
            write_varuint(&mut out, metrics.ops_executed);
            write_varuint(&mut out, metrics.parallel_waves as u64);
            write_varuint(&mut out, metrics.max_parallel_width as u64);
            write_varuint(&mut out, metrics.elapsed_ms);
            write_varuint(&mut out, metrics.bytes_out as u64);
            write_varuint(&mut out, metrics.approx_tokens as u64);
            out.push(u8::from(metrics.idempotent_replay));
        }
        WireMessage::StreamChunk {
            execution_id,
            seq,
            kind,
            payload,
            is_final,
        } => {
            write_vstr(&mut out, execution_id);
            write_varuint(&mut out, *seq as u64);
            write_vstr(&mut out, kind);
            encode_value_v2(&mut out, payload);
            out.push(u8::from(*is_final));
        }
        WireMessage::ProviderInvoke {
            cap_id,
            args,
            deadline_ms,
            principal_id,
        } => {
            write_vstr(&mut out, cap_id);
            write_varuint(&mut out, args.len() as u64);
            for (k, v) in args {
                write_vstr(&mut out, k);
                encode_value_v2(&mut out, v);
            }
            write_varuint(&mut out, *deadline_ms);
            write_vstr(&mut out, principal_id);
        }
        WireMessage::ProviderInvokeAuthorized {
            cap_id,
            args,
            deadline_ms,
            principal_id,
            tenant_id,
            authority_bytes,
        } => {
            write_vstr(&mut out, cap_id);
            write_varuint(&mut out, args.len() as u64);
            for (k, v) in args {
                write_vstr(&mut out, k);
                encode_value_v2(&mut out, v);
            }
            write_varuint(&mut out, *deadline_ms);
            write_vstr(&mut out, principal_id);
            write_vstr(&mut out, tenant_id);
            write_varuint(&mut out, authority_bytes.len() as u64);
            out.extend_from_slice(authority_bytes);
        }
        WireMessage::ProviderInvokeResult { ok, value, error } => {
            out.push(u8::from(*ok));
            match value {
                Some(v) => {
                    out.push(1);
                    encode_value_v2(&mut out, v);
                }
                None => out.push(0),
            }
            encode_opt_error(&mut out, error.as_ref());
        }
        WireMessage::StatusRequest {
            session_id,
            execution_id,
        }
        | WireMessage::CancelRequest {
            session_id,
            execution_id,
        } => {
            write_vstr(&mut out, session_id);
            write_vstr(&mut out, execution_id);
        }
        WireMessage::CancelAck {
            execution_id,
            cancelled,
        } => {
            write_vstr(&mut out, execution_id);
            out.push(u8::from(*cancelled));
        }
        WireMessage::RefInspect { session_id, ref_id }
        | WireMessage::RefDrop { session_id, ref_id } => {
            write_vstr(&mut out, session_id);
            write_vstr(&mut out, ref_id);
        }
        WireMessage::RefAck {
            ok,
            handle,
            dropped,
        } => {
            out.push(u8::from(*ok));
            match handle {
                Some(h) => {
                    out.push(1);
                    encode_value_v2(&mut out, &Value::Ref(h.clone()));
                }
                None => out.push(0),
            }
            out.push(u8::from(*dropped));
        }
        WireMessage::FlowCredit { credits } => {
            write_varuint(&mut out, *credits as u64);
        }
        WireMessage::Ping { nonce } | WireMessage::Pong { nonce } => {
            write_varuint(&mut out, *nonce);
        }
        WireMessage::Close { reason } => {
            write_vstr(&mut out, reason);
        }
        WireMessage::QuantumHello(b)
        | WireMessage::QuantumServerAuth(b)
        | WireMessage::QuantumClientConfirm(b)
        | WireMessage::PqIdentityBind(b)
        | WireMessage::PqIdentityAck(b) => {
            write_varuint(&mut out, b.len() as u64);
            out.extend_from_slice(b);
        }
        WireMessage::QuantumRekey { next_epoch } => {
            write_varuint(&mut out, *next_epoch as u64);
        }
        WireMessage::QuantumPcsRekey {
            next_epoch,
            kem_scheme,
            kem_payload,
        } => {
            write_varuint(&mut out, *next_epoch as u64);
            out.push(*kem_scheme);
            write_varuint(&mut out, kem_payload.len() as u64);
            out.extend_from_slice(kem_payload);
        }
        WireMessage::ControlRevokeCert { serial_hex, reason } => {
            write_vstr(&mut out, serial_hex);
            write_vstr(&mut out, reason);
        }
        WireMessage::ControlRotateEpoch {
            target_policy_version,
        } => {
            write_varuint(&mut out, *target_policy_version as u64);
        }
        WireMessage::ControlHealth => {}
        WireMessage::ControlAck {
            accepted,
            revocation_epoch,
            policy_version,
            detail,
        } => {
            out.push(u8::from(*accepted));
            write_varuint(&mut out, *revocation_epoch);
            write_varuint(&mut out, *policy_version as u64);
            write_vstr(&mut out, detail);
        }
        WireMessage::Error { error } => {
            write_vstr(&mut out, error.code.as_str());
            write_vstr(&mut out, &error.message);
            out.push(u8::from(error.retryable));
        }
    }
    Ok(out)
}

fn decode_body_v2(msg_type: u8, payload: &[u8]) -> UepResult<WireEnvelope> {
    let mut cur = VCursor::new(payload);
    let correlation_id = cur.read_varuint()?;
    let msg = match msg_type {
        MSG_HANDSHAKE => {
            let client_id = cur.read_vstr()?;
            let ver_len = cur.read_checked_count(1)?;
            let mut supported_versions = Vec::with_capacity(ver_len);
            for _ in 0..ver_len {
                supported_versions.push(cur.read_vstr()?);
            }
            let auth_token = cur.read_vstr()?;
            let requested_codec = u8_to_codec(cur.read_u8()?)?;
            let initial_credits = cur.read_varuint()? as u32;
            let session_id = cur.read_opt_vstr()?;
            WireMessage::Handshake {
                client_id,
                supported_versions,
                auth_token,
                requested_codec,
                initial_credits,
                session_id,
            }
        }
        MSG_HANDSHAKE_ACK => {
            let session_id = cur.read_vstr()?;
            let negotiated_version = cur.read_vstr()?;
            let negotiated_codec = u8_to_codec(cur.read_u8()?)?;
            let principal_id = cur.read_vstr()?;
            let sc_len = cur.read_checked_count(1)?;
            let mut granted_scopes = Vec::with_capacity(sc_len);
            for _ in 0..sc_len {
                granted_scopes.push(cur.read_vstr()?);
            }
            let manifest_digest = cur.read_vstr()?;
            let manifest_revision = cur.read_varuint()?;
            let granted_credits = cur.read_varuint()? as u32;
            WireMessage::HandshakeAck {
                session_id,
                negotiated_version,
                negotiated_codec,
                principal_id,
                granted_scopes,
                manifest_digest,
                manifest_revision,
                granted_credits,
            }
        }
        MSG_PROVIDER_REGISTER => {
            let provider_id = cur.read_vstr()?;
            let namespace = cur.read_vstr()?;
            let endpoint_addr = cur.read_vstr()?;
            let auth_token = cur.read_vstr()?;
            let cap_len = cur.read_checked_count(4)?;
            let mut capabilities = Vec::with_capacity(cap_len);
            for _ in 0..cap_len {
                capabilities.push(decode_cap_wire(&mut cur)?);
            }
            WireMessage::ProviderRegister {
                provider_id,
                namespace,
                endpoint_addr,
                auth_token,
                capabilities,
            }
        }
        MSG_PROVIDER_REGISTER_ACK => WireMessage::ProviderRegisterAck {
            accepted: cur.read_u8()? != 0,
            registry_revision: cur.read_varuint()?,
            message: cur.read_vstr()?,
        },
        MSG_REGISTRY_SYNC => WireMessage::RegistrySync {
            since_revision: cur.read_varuint()?,
        },
        MSG_REGISTRY_SYNC_RESP => {
            let revision = cur.read_varuint()?;
            let p_len = cur.read_checked_count(2)?;
            let mut providers = Vec::with_capacity(p_len);
            for _ in 0..p_len {
                let namespace = cur.read_vstr()?;
                let endpoint_addr = cur.read_vstr()?;
                let c_len = cur.read_checked_count(4)?;
                let mut capabilities = Vec::with_capacity(c_len);
                for _ in 0..c_len {
                    capabilities.push(decode_cap_wire(&mut cur)?);
                }
                providers.push(RegisteredProviderEndpoint {
                    namespace,
                    endpoint_addr,
                    capabilities,
                });
            }
            WireMessage::RegistrySyncResponse {
                revision,
                providers,
            }
        }
        MSG_DISCOVER => {
            let session_id = cur.read_vstr()?;
            let namespace = cur.read_opt_vstr()?;
            let query = cur.read_opt_vstr()?;
            let effect = match cur.read_u8()? {
                0 => None,
                1 => Some(Effect::Read),
                2 => Some(Effect::Write),
                _ => return Err(UepError::new(ErrorCode::MalformedFrame, "Invalid effect tag")),
            };
            let known_digest = cur.read_opt_vstr()?;
            let disclosure = match cur.read_u8()? {
                0 => DisclosureLevel::Minimal,
                1 => DisclosureLevel::Signature,
                2 => DisclosureLevel::Full,
                _ => {
                    return Err(UepError::new(
                        ErrorCode::MalformedFrame,
                        "Invalid disclosure level",
                    ))
                }
            };
            let limit = cur.read_varuint()? as u32;
            let include_dependencies = cur.read_u8()? != 0;
            WireMessage::Discover {
                session_id,
                namespace,
                query,
                effect,
                known_digest,
                disclosure,
                limit,
                include_dependencies,
            }
        }
        MSG_DISCOVER_RESP => {
            let manifest_digest = cur.read_vstr()?;
            let manifest_revision = cur.read_varuint()?;
            let unchanged = cur.read_u8()? != 0;
            let cap_len = cur.read_checked_count(4)?;
            let mut capabilities = Vec::with_capacity(cap_len);
            for _ in 0..cap_len {
                let id = cur.read_vstr()?;
                let version = cur.read_vstr()?;
                let effect = if cur.read_u8()? == 0 {
                    Effect::Read
                } else {
                    Effect::Write
                };
                let digest = cur.read_vstr()?;
                let signature = cur.read_opt_vstr()?;
                let summary = cur.read_opt_vstr()?;
                let dlen = cur.read_checked_count(1)?;
                let mut depends_on = Vec::with_capacity(dlen);
                for _ in 0..dlen {
                    depends_on.push(cur.read_vstr()?);
                }
                let alen = cur.read_checked_count(1)?;
                let mut aliases = Vec::with_capacity(alen);
                for _ in 0..alen {
                    aliases.push(cur.read_vstr()?);
                }
                let requires_approval = cur.read_u8()? != 0;
                capabilities.push(ProgressiveCapability {
                    id,
                    version,
                    effect,
                    digest,
                    signature,
                    summary,
                    depends_on,
                    aliases,
                    requires_approval,
                });
            }
            WireMessage::DiscoverResponse {
                manifest_digest,
                manifest_revision,
                unchanged,
                capabilities,
            }
        }
        MSG_EXECUTE => {
            let request_id = cur.read_vstr()?;
            let session_id = cur.read_vstr()?;
            let idempotency_key = cur.read_opt_vstr()?;
            let script = cur.read_vstr()?;
            let in_len = cur.read_checked_count(2)?;
            let mut inputs = BTreeMap::new();
            for _ in 0..in_len {
                let k = cur.read_vstr()?;
                let v = decode_value_v2(&mut cur, 0)?;
                inputs.insert(k, v);
            }
            let budget_override = if cur.read_u8()? != 0 {
                Some(BudgetSpec {
                    tokens: cur.read_varuint()?,
                    ops: cur.read_varuint()?,
                    ms: cur.read_varuint()?,
                    bytes: cur.read_varuint()?,
                    rows: cur.read_varuint()?,
                })
            } else {
                None
            };
            let async_mode = cur.read_u8()? != 0;
            let stream_chunks = cur.read_u8()? != 0;
            WireMessage::Execute {
                request_id,
                session_id,
                idempotency_key,
                script,
                inputs,
                budget_override,
                async_mode,
                stream_chunks,
            }
        }
        MSG_EXECUTE_RESP => {
            let request_id = cur.read_vstr()?;
            let execution_id = cur.read_vstr()?;
            let status = u8_to_status(cur.read_u8()?)?;
            let value = if cur.read_u8()? != 0 {
                Some(decode_value_v2(&mut cur, 0)?)
            } else {
                None
            };
            let rlen = cur.read_checked_count(4)?;
            let mut created_refs = Vec::with_capacity(rlen);
            for _ in 0..rlen {
                if let Value::Ref(h) = decode_value_v2(&mut cur, 0)? {
                    created_refs.push(h);
                }
            }
            let error = decode_opt_error(&mut cur)?;
            let metrics = ExecutionMetrics {
                ops_executed: cur.read_varuint()?,
                parallel_waves: cur.read_varuint()? as usize,
                max_parallel_width: cur.read_varuint()? as usize,
                elapsed_ms: cur.read_varuint()?,
                bytes_out: cur.read_varuint()? as usize,
                approx_tokens: cur.read_varuint()? as usize,
                idempotent_replay: cur.read_u8()? != 0,
            };
            WireMessage::ExecuteResponse {
                request_id,
                execution_id,
                status,
                value,
                created_refs,
                error,
                metrics,
            }
        }
        MSG_STREAM_CHUNK => WireMessage::StreamChunk {
            execution_id: cur.read_vstr()?,
            seq: cur.read_varuint()? as u32,
            kind: cur.read_vstr()?,
            payload: decode_value_v2(&mut cur, 0)?,
            is_final: cur.read_u8()? != 0,
        },
        MSG_PROVIDER_INVOKE => {
            let cap_id = cur.read_vstr()?;
            let alen = cur.read_checked_count(2)?;
            let mut args = BTreeMap::new();
            for _ in 0..alen {
                let k = cur.read_vstr()?;
                let v = decode_value_v2(&mut cur, 0)?;
                args.insert(k, v);
            }
            let deadline_ms = cur.read_varuint()?;
            let principal_id = cur.read_vstr()?;
            WireMessage::ProviderInvoke {
                cap_id,
                args,
                deadline_ms,
                principal_id,
            }
        }
        MSG_PROVIDER_INVOKE_AUTH => {
            let cap_id = cur.read_vstr()?;
            let alen = cur.read_checked_count(2)?;
            let mut args = BTreeMap::new();
            for _ in 0..alen {
                let k = cur.read_vstr()?;
                let v = decode_value_v2(&mut cur, 0)?;
                args.insert(k, v);
            }
            let deadline_ms = cur.read_varuint()?;
            let principal_id = cur.read_vstr()?;
            let tenant_id = cur.read_vstr()?;
            let auth_len = cur.read_checked_count(1)?;
            let authority_bytes = cur.read_bytes(auth_len)?.to_vec();
            WireMessage::ProviderInvokeAuthorized {
                cap_id,
                args,
                deadline_ms,
                principal_id,
                tenant_id,
                authority_bytes,
            }
        }
        MSG_PROVIDER_INVOKE_RESULT => {
            let ok = cur.read_u8()? != 0;
            let value = if cur.read_u8()? != 0 {
                Some(decode_value_v2(&mut cur, 0)?)
            } else {
                None
            };
            let error = decode_opt_error(&mut cur)?;
            WireMessage::ProviderInvokeResult { ok, value, error }
        }
        MSG_STATUS_REQ => WireMessage::StatusRequest {
            session_id: cur.read_vstr()?,
            execution_id: cur.read_vstr()?,
        },
        MSG_CANCEL_REQ => WireMessage::CancelRequest {
            session_id: cur.read_vstr()?,
            execution_id: cur.read_vstr()?,
        },
        MSG_CANCEL_ACK => WireMessage::CancelAck {
            execution_id: cur.read_vstr()?,
            cancelled: cur.read_u8()? != 0,
        },
        MSG_REF_INSPECT => WireMessage::RefInspect {
            session_id: cur.read_vstr()?,
            ref_id: cur.read_vstr()?,
        },
        MSG_REF_DROP => WireMessage::RefDrop {
            session_id: cur.read_vstr()?,
            ref_id: cur.read_vstr()?,
        },
        MSG_REF_ACK => {
            let ok = cur.read_u8()? != 0;
            let handle = if cur.read_u8()? != 0 {
                match decode_value_v2(&mut cur, 0)? {
                    Value::Ref(h) => Some(h),
                    _ => return Err(UepError::new(ErrorCode::MalformedFrame, "Expected Ref")),
                }
            } else {
                None
            };
            let dropped = cur.read_u8()? != 0;
            WireMessage::RefAck {
                ok,
                handle,
                dropped,
            }
        }
        MSG_FLOW_CREDIT => WireMessage::FlowCredit {
            credits: cur.read_varuint()? as u32,
        },
        MSG_PING => WireMessage::Ping {
            nonce: cur.read_varuint()?,
        },
        MSG_PONG => WireMessage::Pong {
            nonce: cur.read_varuint()?,
        },
        MSG_CLOSE => WireMessage::Close {
            reason: cur.read_vstr()?,
        },
        MSG_QUANTUM_HELLO => {
            let n = cur.read_checked_count(1)?;
            WireMessage::QuantumHello(cur.read_bytes(n)?.to_vec())
        }
        MSG_QUANTUM_SERVER_AUTH => {
            let n = cur.read_checked_count(1)?;
            WireMessage::QuantumServerAuth(cur.read_bytes(n)?.to_vec())
        }
        MSG_QUANTUM_CONFIRM => {
            let n = cur.read_checked_count(1)?;
            WireMessage::QuantumClientConfirm(cur.read_bytes(n)?.to_vec())
        }
        MSG_PQ_IDENTITY_BIND => {
            let n = cur.read_checked_count(1)?;
            WireMessage::PqIdentityBind(cur.read_bytes(n)?.to_vec())
        }
        MSG_PQ_IDENTITY_ACK => {
            let n = cur.read_checked_count(1)?;
            WireMessage::PqIdentityAck(cur.read_bytes(n)?.to_vec())
        }
        MSG_QUANTUM_REKEY => WireMessage::QuantumRekey {
            next_epoch: cur.read_varuint()? as u32,
        },
        MSG_QUANTUM_PCS_REKEY => {
            let next_epoch = cur.read_varuint()? as u32;
            let kem_scheme = cur.read_u8()?;
            let n = cur.read_checked_count(1)?;
            WireMessage::QuantumPcsRekey {
                next_epoch,
                kem_scheme,
                kem_payload: cur.read_bytes(n)?.to_vec(),
            }
        }
        MSG_CONTROL_REVOKE_CERT => WireMessage::ControlRevokeCert {
            serial_hex: cur.read_vstr()?,
            reason: cur.read_vstr()?,
        },
        MSG_CONTROL_ROTATE_EPOCH => WireMessage::ControlRotateEpoch {
            target_policy_version: cur.read_varuint()? as u32,
        },
        MSG_CONTROL_HEALTH => WireMessage::ControlHealth,
        MSG_CONTROL_ACK => WireMessage::ControlAck {
            accepted: cur.read_u8()? != 0,
            revocation_epoch: cur.read_varuint()?,
            policy_version: cur.read_varuint()? as u32,
            detail: cur.read_vstr()?,
        },
        MSG_ERROR => {
            let code = parse_error_code(&cur.read_vstr()?);
            let message = cur.read_vstr()?;
            let retryable = cur.read_u8()? != 0;
            WireMessage::Error {
                error: UepError::new(code, message).with_retryable(retryable),
            }
        }
        other => {
            return Err(UepError::new(
                ErrorCode::MalformedFrame,
                format!("Unknown UEP wire message type 0x{:02x}", other),
            ))
        }
    };
    if cur.remaining() != 0 {
        return Err(UepError::new(
            ErrorCode::MalformedFrame,
            format!("Trailing {} unread bytes inside wire message", cur.remaining()),
        ));
    }
    Ok(WireEnvelope {
        correlation_id,
        msg,
    })
}

fn encode_cap_wire(out: &mut Vec<u8>, c: &ProviderCapabilityWire) {
    write_vstr(out, &c.spec.id);
    write_vstr(out, &c.spec.version);
    out.push(if c.spec.effect == Effect::Read { 0 } else { 1 });
    write_vstr(out, &c.spec.required_scope);
    write_varuint(out, c.spec.params.len() as u64);
    for p in &c.spec.params {
        write_vstr(out, &p.name);
        write_vstr(out, &p.ty.to_string());
        out.push(u8::from(p.required));
        match &p.default {
            Some(v) => {
                out.push(1);
                encode_value_v2(out, v);
            }
            None => out.push(0),
        }
    }
    write_vstr(out, &c.spec.return_type.to_string());
    out.push(u8::from(c.spec.idempotent));
    write_vstr(out, &c.spec.summary);
    write_varuint(out, c.aliases.len() as u64);
    for a in &c.aliases {
        write_vstr(out, a);
    }
    write_varuint(out, c.depends_on.len() as u64);
    for d in &c.depends_on {
        write_vstr(out, d);
    }
    write_varuint(out, c.tags.len() as u64);
    for t in &c.tags {
        write_vstr(out, t);
    }
    out.push(u8::from(c.requires_approval));
}

fn decode_cap_wire(cur: &mut VCursor<'_>) -> UepResult<ProviderCapabilityWire> {
    let id = cur.read_vstr()?;
    let version = cur.read_vstr()?;
    let effect = if cur.read_u8()? == 0 {
        Effect::Read
    } else {
        Effect::Write
    };
    let required_scope = cur.read_vstr()?;
    let plen = cur.read_checked_count(3)?;
    let mut params = Vec::with_capacity(plen);
    for _ in 0..plen {
        let pname = cur.read_vstr()?;
        let pty_str = cur.read_vstr()?;
        let ty = UepType::parse_full(&pty_str).unwrap_or(UepType::Any);
        let required = cur.read_u8()? != 0;
        let default = if cur.read_u8()? != 0 {
            Some(decode_value_v2(cur, 0)?)
        } else {
            None
        };
        params.push(ParamSpec {
            name: pname,
            ty,
            required,
            default,
        });
    }
    let ret_str = cur.read_vstr()?;
    let return_type = UepType::parse_full(&ret_str).unwrap_or(UepType::Any);
    let idempotent = cur.read_u8()? != 0;
    let summary = cur.read_vstr()?;
    let alen = cur.read_checked_count(1)?;
    let mut aliases = Vec::with_capacity(alen);
    for _ in 0..alen {
        aliases.push(cur.read_vstr()?);
    }
    let dlen = cur.read_checked_count(1)?;
    let mut depends_on = Vec::with_capacity(dlen);
    for _ in 0..dlen {
        depends_on.push(cur.read_vstr()?);
    }
    let tlen = cur.read_checked_count(1)?;
    let mut tags = Vec::with_capacity(tlen);
    for _ in 0..tlen {
        tags.push(cur.read_vstr()?);
    }
    let requires_approval = cur.read_u8()? != 0;
    Ok(ProviderCapabilityWire {
        spec: CapabilitySpec {
            id,
            version,
            effect,
            required_scope,
            params,
            return_type,
            idempotent,
            summary,
        },
        aliases,
        depends_on,
        tags,
        requires_approval,
    })
}

fn encode_opt_error(out: &mut Vec<u8>, err: Option<&UepError>) {
    match err {
        Some(e) => {
            out.push(1);
            write_vstr(out, e.code.as_str());
            write_vstr(out, &e.message);
            out.push(u8::from(e.retryable));
        }
        None => out.push(0),
    }
}

fn decode_opt_error(cur: &mut VCursor<'_>) -> UepResult<Option<UepError>> {
    if cur.read_u8()? == 0 {
        return Ok(None);
    }
    let code = parse_error_code(&cur.read_vstr()?);
    let msg = cur.read_vstr()?;
    let retryable = cur.read_u8()? != 0;
    Ok(Some(UepError::new(code, msg).with_retryable(retryable)))
}

fn write_vstr(out: &mut Vec<u8>, s: &str) {
    write_varuint(out, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

fn write_opt_vstr(out: &mut Vec<u8>, s: Option<&str>) {
    match s {
        Some(v) => {
            out.push(1);
            write_vstr(out, v);
        }
        None => out.push(0),
    }
}

fn codec_to_u8(c: CodecKind) -> u8 {
    match c {
        CodecKind::Uctf => 0,
        CodecKind::Ubf => 1,
        CodecKind::UbfV2 => 2,
        CodecKind::Adaptive => 3,
    }
}

fn u8_to_codec(v: u8) -> UepResult<CodecKind> {
    match v {
        0 => Ok(CodecKind::Uctf),
        1 => Ok(CodecKind::Ubf),
        2 => Ok(CodecKind::UbfV2),
        3 => Ok(CodecKind::Adaptive),
        _ => Err(UepError::new(ErrorCode::MalformedFrame, "Invalid CodecKind tag")),
    }
}

fn status_to_u8(s: ExecutionStatus) -> u8 {
    match s {
        ExecutionStatus::Accepted => 0,
        ExecutionStatus::Completed => 1,
        ExecutionStatus::Failed => 2,
        ExecutionStatus::Cancelled => 3,
    }
}

fn u8_to_status(v: u8) -> UepResult<ExecutionStatus> {
    match v {
        0 => Ok(ExecutionStatus::Accepted),
        1 => Ok(ExecutionStatus::Completed),
        2 => Ok(ExecutionStatus::Failed),
        3 => Ok(ExecutionStatus::Cancelled),
        _ => Err(UepError::new(ErrorCode::MalformedFrame, "Invalid ExecutionStatus tag")),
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
        "UEP-E303" => ErrorCode::DowngradeRejected,
        "UEP-E304" => ErrorCode::CryptographicError,
        "UEP-E305" => ErrorCode::ReplayDetected,
        "UEP-E401" => ErrorCode::BudgetExceeded,
        "UEP-E402" => ErrorCode::Cancelled,
        "UEP-E403" => ErrorCode::Timeout,
        "UEP-E501" => ErrorCode::SandboxViolation,
        _ => ErrorCode::ProviderError,
    }
}

/// Safe bounded cursor for UBFv2 decoding.
pub struct VCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> VCursor<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    pub fn read_u8(&mut self) -> UepResult<u8> {
        Ok(self.read_bytes(1)?[0])
    }

    pub fn read_bytes(&mut self, len: usize) -> UepResult<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| UepError::new(ErrorCode::MalformedFrame, "UBFv2 offset overflow"))?;
        if end > self.buf.len() {
            return Err(UepError::new(
                ErrorCode::MalformedFrame,
                "Unexpected EOF decoding UBFv2 frame",
            ));
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    pub fn read_u64_be(&mut self) -> UepResult<u64> {
        let b = self.read_bytes(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    pub fn read_varuint(&mut self) -> UepResult<u64> {
        let mut result = 0u64;
        let mut shift = 0u32;
        for _ in 0..10 {
            let b = self.read_u8()?;
            result |= ((b & 0x7F) as u64) << shift;
            if (b & 0x80) == 0 {
                return Ok(result);
            }
            shift += 7;
        }
        Err(UepError::new(
            ErrorCode::MalformedFrame,
            "Varint exceeded 10 bytes",
        ))
    }

    pub fn read_checked_count(&mut self, min_bytes: usize) -> UepResult<usize> {
        let count = self.read_varuint()? as usize;
        if count > MAX_WIRE_COLLECTION {
            return Err(UepError::new(
                ErrorCode::MalformedFrame,
                "UBFv2 collection length exceeds maximum",
            ));
        }
        let need = count.checked_mul(min_bytes).ok_or_else(|| {
            UepError::new(ErrorCode::MalformedFrame, "UBFv2 collection overflow")
        })?;
        if need > self.remaining() {
            return Err(UepError::new(
                ErrorCode::MalformedFrame,
                "UBFv2 collection length exceeds remaining bytes",
            ));
        }
        Ok(count)
    }

    pub fn read_vstr(&mut self) -> UepResult<String> {
        let len = self.read_checked_count(1)?;
        let bytes = self.read_bytes(len)?;
        String::from_utf8(bytes.to_vec())
            .map_err(|_| UepError::new(ErrorCode::MalformedFrame, "Invalid UTF-8 in UBFv2"))
    }

    pub fn read_opt_vstr(&mut self) -> UepResult<Option<String>> {
        if self.read_u8()? == 0 {
            Ok(None)
        } else {
            Ok(Some(self.read_vstr()?))
        }
    }
}

/// Minimal CBOR diagnostic encoder (RFC 8949 subset) strictly for benchmark payload size comparison.
pub fn encode_value_cbor_diag(val: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    encode_cbor_item(&mut out, val);
    out
}

fn write_cbor_head(out: &mut Vec<u8>, major: u8, val: u64) {
    let m = major << 5;
    if val < 24 {
        out.push(m | (val as u8));
    } else if val <= u8::MAX as u64 {
        out.push(m | 24);
        out.push(val as u8);
    } else if val <= u16::MAX as u64 {
        out.push(m | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u32::MAX as u64 {
        out.push(m | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

fn encode_cbor_item(out: &mut Vec<u8>, val: &Value) {
    match val {
        Value::Null => out.push(0xF6),
        Value::Bool(false) => out.push(0xF4),
        Value::Bool(true) => out.push(0xF5),
        Value::Int(i) => {
            if *i >= 0 {
                write_cbor_head(out, 0, *i as u64);
            } else {
                write_cbor_head(out, 1, (-1i64 - *i) as u64);
            }
        }
        Value::Float(f) => {
            out.push(0xFB);
            out.extend_from_slice(&f.to_bits().to_be_bytes());
        }
        Value::Text(s) => {
            write_cbor_head(out, 3, s.len() as u64);
            out.extend_from_slice(s.as_bytes());
        }
        Value::Bytes(b) => {
            write_cbor_head(out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        Value::List(items) => {
            write_cbor_head(out, 4, items.len() as u64);
            for item in items {
                encode_cbor_item(out, item);
            }
        }
        Value::Record(map) => {
            write_cbor_head(out, 5, map.len() as u64);
            for (k, v) in map {
                write_cbor_head(out, 3, k.len() as u64);
                out.extend_from_slice(k.as_bytes());
                encode_cbor_item(out, v);
            }
        }
        Value::Table(t) => {
            // Standard row-of-maps CBOR representation
            write_cbor_head(out, 4, t.rows.len() as u64);
            for row in &t.rows {
                write_cbor_head(out, 5, t.columns.len() as u64);
                for (i, col) in t.columns.iter().enumerate() {
                    write_cbor_head(out, 3, col.len() as u64);
                    out.extend_from_slice(col.as_bytes());
                    encode_cbor_item(out, row.get(i).unwrap_or(&Value::Null));
                }
            }
        }
        Value::Ref(h) => {
            write_cbor_head(out, 5, 4);
            for (k, v) in [
                ("ref_id", Value::Text(h.id.clone())),
                ("type", Value::Text(h.inner_type.to_string())),
                ("rows", Value::Int(h.row_count as i64)),
                ("bytes", Value::Int(h.byte_size as i64)),
            ] {
                write_cbor_head(out, 3, k.len() as u64);
                out.extend_from_slice(k.as_bytes());
                encode_cbor_item(out, &v);
            }
        }
    }
}

/// Compresses any byte buffer with exact `Compression::fast()` used by UBFv2
/// for fair compressed JSON/CBOR vs UBFv2 comparisons.
pub fn zlib_fast_len(bytes: &[u8]) -> usize {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
    if enc.write_all(bytes).is_ok() {
        if let Ok(done) = enc.finish() {
            return done.len();
        }
    }
    bytes.len()
}
