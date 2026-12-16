//! UEP protocol envelopes, session lifecycle, discovery, and async status types.

use std::collections::BTreeMap;

use crate::ast::Effect;
use crate::budget::BudgetSpec;
use crate::capability::CapabilitySummary;
use crate::error::UepError;
use crate::value::{RefHandle, Value};

pub const PROTOCOL_VERSION: &str = "0.1";
pub const PROTOCOL_WIRE_VERSION: &str = "0.2";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecKind {
    Uctf,
    Ubf,
    UbfV2,
    Adaptive,
}

#[derive(Debug, Clone)]
pub struct HandshakeRequest {
    pub client_id: String,
    pub supported_versions: Vec<String>,
    pub auth_token: String,
    pub requested_codec: CodecKind,
    pub session_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct HandshakeAck {
    pub session_id: String,
    pub negotiated_version: String,
    pub negotiated_codec: CodecKind,
    pub principal_id: String,
    pub granted_scopes: Vec<String>,
    pub manifest_digest: String,
}

#[derive(Debug, Clone)]
pub struct DiscoverRequest {
    pub session_id: String,
    pub namespace: Option<String>,
    pub query: Option<String>,
    pub effect: Option<Effect>,
    pub known_digest: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DiscoverResponse {
    pub manifest_digest: String,
    pub unchanged: bool,
    pub capabilities: Vec<CapabilitySummary>,
}

#[derive(Debug, Clone)]
pub struct ExecuteRequest {
    pub request_id: String,
    pub session_id: String,
    pub idempotency_key: Option<String>,
    pub script: String,
    pub inputs: BTreeMap<String, Value>,
    pub budget_override: Option<BudgetSpec>,
    pub async_mode: bool,
}

impl ExecuteRequest {
    pub fn new(session_id: impl Into<String>, script: impl Into<String>) -> Self {
        Self {
            request_id: "req_1".to_string(),
            session_id: session_id.into(),
            idempotency_key: None,
            script: script.into(),
            inputs: BTreeMap::new(),
            budget_override: None,
            async_mode: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionStatus {
    Accepted,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecutionMetrics {
    pub ops_executed: u64,
    pub parallel_waves: usize,
    pub max_parallel_width: usize,
    pub elapsed_ms: u64,
    pub bytes_out: usize,
    pub approx_tokens: usize,
    pub idempotent_replay: bool,
}

#[derive(Debug, Clone)]
pub struct ExecuteResponse {
    pub request_id: String,
    pub execution_id: String,
    pub status: ExecutionStatus,
    pub value: Option<Value>,
    pub created_refs: Vec<RefHandle>,
    pub error: Option<UepError>,
    pub metrics: ExecutionMetrics,
}

#[derive(Debug, Clone)]
pub enum StreamEvent {
    WaveStarted { wave: usize, node_count: usize },
    NodeCompleted { node_id: usize, label: String },
    Completed(ExecuteResponse),
}
