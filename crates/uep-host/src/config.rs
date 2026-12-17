//! Canonical UEP Project Configuration (`uep.toml`).
//!
//! Evaluated TOML over JSON/YAML for strict scalar typing, native comments, zero secret
//! interpolation, and alignment with Rust/Python ecosystems without adding parser crates.

use std::collections::BTreeMap;
use uep_core::budget::BudgetSpec;
use uep_core::error::{ErrorCode, UepError, UepResult};
use uep_core::quantum::SecurityProfile;

#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub identity: String,
    pub tenant: String,
    pub listen_addr: String,
    pub max_connections: usize,
    pub max_queued_jobs: usize,
    pub worker_threads: usize,
}

#[derive(Debug, Clone)]
pub struct RegistryConfig {
    pub endpoint: String,
    pub sync_interval_ms: u64,
}

#[derive(Debug, Clone)]
pub struct SecurityConfig {
    pub profile: SecurityProfile,
    pub require_pq_kx: bool,
    pub require_pq_app_identity: bool,
    pub cert_dir: String,
    pub min_policy_version: u32,
    /// Environment variable name holding HMAC token signing secret (never literal key).
    pub hmac_secret_env: String,
}

#[derive(Debug, Clone)]
pub struct ContextBudgetConfig {
    pub max_schema_tokens: usize,
    pub max_result_rows: usize,
    pub offload_threshold_rows: usize,
}

#[derive(Debug, Clone)]
pub struct LoggingConfig {
    pub level: String,
    pub audit_log_path: String,
    pub redact_sensitive: bool,
}

#[derive(Debug, Clone)]
pub struct ProviderEndpointConfig {
    pub name: String,
    pub namespace: String,
    pub kind: String,
    pub endpoint: String,
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct UepProjectConfig {
    pub protocol_version: String,
    pub runtime: RuntimeConfig,
    pub registry: RegistryConfig,
    pub security: SecurityConfig,
    pub budgets: BudgetSpec,
    pub context_budget: ContextBudgetConfig,
    pub logging: LoggingConfig,
    pub providers: Vec<ProviderEndpointConfig>,
}

impl Default for UepProjectConfig {
    fn default() -> Self {
        Self {
            protocol_version: "0.1".into(),
            runtime: RuntimeConfig {
                identity: "uep-runtime-local".into(),
                tenant: "acme".into(),
                listen_addr: "127.0.0.1:0".into(),
                max_connections: 128,
                max_queued_jobs: 512,
                worker_threads: 4,
            },
            registry: RegistryConfig {
                endpoint: "127.0.0.1:0".into(),
                sync_interval_ms: 5_000,
            },
            security: SecurityConfig {
                profile: SecurityProfile::PqStandard,
                require_pq_kx: true,
                require_pq_app_identity: true,
                cert_dir: ".uep/certs".into(),
                min_policy_version: 1,
                hmac_secret_env: "UEP_HMAC_SECRET".into(),
            },
            budgets: BudgetSpec {
                tokens: 4_000,
                ops: 64,
                ms: 10_000,
                bytes: 8 * 1024 * 1024,
                rows: 10_000,
            },
            context_budget: ContextBudgetConfig {
                max_schema_tokens: 400,
                max_result_rows: 50,
                offload_threshold_rows: 200,
            },
            logging: LoggingConfig {
                level: "info".into(),
                audit_log_path: ".uep/audit.wal".into(),
                redact_sensitive: true,
            },
            providers: Vec::new(),
        }
    }
}

impl UepProjectConfig {
    pub fn canonical_template() -> &'static str {
        r#"# Canonical UEP Project Configuration (uep.toml)
protocol_version = "0.1"

[runtime]
identity = "uep-workbench-rt"
tenant = "acme"
listen_addr = "127.0.0.1:0"
max_connections = 128
max_queued_jobs = 512
worker_threads = 4

[registry]
endpoint = "127.0.0.1:0"
sync_interval_ms = 5000

[security]
profile = "UEP-PQ-Standard"
require_pq_kx = true
require_pq_app_identity = true
cert_dir = ".uep/certs"
min_policy_version = 1
hmac_secret_env = "UEP_HMAC_SECRET"

[budgets]
tokens = 4000
ops = 64
ms = 10000
bytes = 8388608
rows = 10000
context_max_tokens = 400
context_max_rows = 50
offload_threshold_rows = 200

[logging]
level = "info"
audit_log_path = ".uep/audit.wal"
redact_sensitive = true

[[providers]]
name = "workbench"
namespace = "workbench"
kind = "native_sdk"
endpoint = "embedded"
scopes = ["workbench:read", "workbench:write"]
"#
    }

    pub fn parse_toml(raw: &str) -> UepResult<Self> {
        let mut cfg = Self::default();
        let mut section = String::new();
        let mut current_provider: Option<ProviderEndpointConfig> = None;

        for (line_idx, raw_line) in raw.lines().enumerate() {
            let line = strip_toml_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with("[[") && line.ends_with("]]") {
                if let Some(prev) = current_provider.take() {
                    cfg.providers.push(prev);
                }
                let hdr = line[2..line.len() - 2].trim();
                if hdr == "providers" {
                    section = "providers".into();
                    current_provider = Some(ProviderEndpointConfig {
                        name: String::new(),
                        namespace: String::new(),
                        kind: "native".into(),
                        endpoint: "embedded".into(),
                        scopes: Vec::new(),
                    });
                } else {
                    return Err(UepError::new(
                        ErrorCode::ValidationError,
                        format!("Line {}: unknown array table [[{}]]", line_idx + 1, hdr),
                    ));
                }
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                if let Some(prev) = current_provider.take() {
                    cfg.providers.push(prev);
                }
                section = line[1..line.len() - 1].trim().to_string();
                continue;
            }

            let Some((k_raw, v_raw)) = line.split_once('=') else {
                return Err(UepError::new(
                    ErrorCode::ValidationError,
                    format!("Line {}: expected key = value", line_idx + 1),
                ));
            };
            let key = k_raw.trim();
            let val = v_raw.trim();

            if contains_literal_secret(key, val) {
                return Err(UepError::new(
                    ErrorCode::PermissionDenied,
                    format!(
                        "Line {}: secret values must reference *_env variable names, never literals",
                        line_idx + 1
                    ),
                ));
            }

            match section.as_str() {
                "" => {
                    if key == "protocol_version" {
                        cfg.protocol_version = unquote(val)?;
                    }
                }
                "runtime" => match key {
                    "identity" => cfg.runtime.identity = unquote(val)?,
                    "tenant" => cfg.runtime.tenant = unquote(val)?,
                    "listen_addr" => cfg.runtime.listen_addr = unquote(val)?,
                    "max_connections" => cfg.runtime.max_connections = parse_usize(val)?,
                    "max_queued_jobs" => cfg.runtime.max_queued_jobs = parse_usize(val)?,
                    "worker_threads" => cfg.runtime.worker_threads = parse_usize(val)?,
                    _ => {}
                },
                "registry" => match key {
                    "endpoint" => cfg.registry.endpoint = unquote(val)?,
                    "sync_interval_ms" => cfg.registry.sync_interval_ms = parse_usize(val)? as u64,
                    _ => {}
                },
                "security" => match key {
                    "profile" => {
                        cfg.security.profile = match unquote(val)?.as_str() {
                            "UEP-PQ-Standard" => SecurityProfile::PqStandard,
                            "UEP-PQ-Hybrid" => SecurityProfile::PqHybrid,
                            "UEP-PQ-HighAssurance" => SecurityProfile::PqHighAssurance,
                            "ClassicalBaseline" => SecurityProfile::ClassicalBaseline,
                            other => {
                                return Err(UepError::new(
                                    ErrorCode::ValidationError,
                                    format!("Unsupported security profile '{}'", other),
                                ))
                            }
                        }
                    }
                    "require_pq_kx" => cfg.security.require_pq_kx = parse_bool(val)?,
                    "require_pq_app_identity" => cfg.security.require_pq_app_identity = parse_bool(val)?,
                    "cert_dir" => cfg.security.cert_dir = unquote(val)?,
                    "min_policy_version" => cfg.security.min_policy_version = parse_usize(val)? as u32,
                    "hmac_secret_env" => cfg.security.hmac_secret_env = unquote(val)?,
                    _ => {}
                },
                "budgets" => match key {
                    "tokens" => cfg.budgets.tokens = parse_usize(val)? as u64,
                    "ops" => cfg.budgets.ops = parse_usize(val)? as u64,
                    "ms" => cfg.budgets.ms = parse_usize(val)? as u64,
                    "bytes" => cfg.budgets.bytes = parse_usize(val)? as u64,
                    "rows" => cfg.budgets.rows = parse_usize(val)? as u64,
                    "context_max_tokens" => cfg.context_budget.max_schema_tokens = parse_usize(val)?,
                    "context_max_rows" => cfg.context_budget.max_result_rows = parse_usize(val)?,
                    "offload_threshold_rows" => cfg.context_budget.offload_threshold_rows = parse_usize(val)?,
                    _ => {}
                },
                "logging" => match key {
                    "level" => cfg.logging.level = unquote(val)?,
                    "audit_log_path" => cfg.logging.audit_log_path = unquote(val)?,
                    "redact_sensitive" => cfg.logging.redact_sensitive = parse_bool(val)?,
                    _ => {}
                },
                "providers" => {
                    if let Some(p) = current_provider.as_mut() {
                        match key {
                            "name" => p.name = unquote(val)?,
                            "namespace" => p.namespace = unquote(val)?,
                            "kind" => p.kind = unquote(val)?,
                            "endpoint" => p.endpoint = unquote(val)?,
                            "scopes" => p.scopes = parse_str_array(val)?,
                            _ => {}
                        }
                    }
                }
                other => {
                    return Err(UepError::new(
                        ErrorCode::ValidationError,
                        format!("Line {}: unsupported config section [{}]", line_idx + 1, other),
                    ));
                }
            }
        }
        if let Some(prev) = current_provider {
            cfg.providers.push(prev);
        }
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> UepResult<()> {
        if self.protocol_version != "0.1" {
            return Err(UepError::new(
                ErrorCode::UnsupportedVersion,
                format!("Unsupported protocol_version '{}'", self.protocol_version),
            ));
        }
        if self.runtime.identity.is_empty() || self.runtime.tenant.is_empty() {
            return Err(UepError::new(
                ErrorCode::ValidationError,
                "runtime.identity and runtime.tenant must be non-empty",
            ));
        }
        if self.runtime.max_connections == 0 || self.runtime.worker_threads == 0 {
            return Err(UepError::new(
                ErrorCode::ValidationError,
                "runtime connection limits and worker_threads must be >= 1",
            ));
        }
        if self.security.hmac_secret_env.is_empty() {
            return Err(UepError::new(
                ErrorCode::ValidationError,
                "security.hmac_secret_env must name an environment variable",
            ));
        }
        if self.budgets.ops == 0 || self.budgets.rows == 0 || self.budgets.ms == 0 {
            return Err(UepError::new(
                ErrorCode::ValidationError,
                "All runtime execution budgets must be > 0",
            ));
        }
        if !self.logging.redact_sensitive {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                "logging.redact_sensitive must remain true",
            ));
        }
        let mut seen = BTreeMap::new();
        for p in &self.providers {
            if p.name.is_empty() || p.namespace.is_empty() {
                return Err(UepError::new(
                    ErrorCode::ValidationError,
                    "Every [[providers]] block requires non-empty name and namespace",
                ));
            }
            if seen.insert(p.namespace.clone(), &p.name).is_some() {
                return Err(UepError::new(
                    ErrorCode::ValidationError,
                    format!("Duplicate provider namespace '{}'", p.namespace),
                ));
            }
        }
        Ok(())
    }

    /// Reads the HMAC signing secret ONLY from the configured environment variable at runtime.
    pub fn resolve_hmac_secret(&self, fallback_dev_secret: Option<&[u8]>) -> UepResult<Vec<u8>> {
        if let Ok(v) = std::env::var(&self.security.hmac_secret_env) {
            if v.len() >= 16 {
                return Ok(v.into_bytes());
            }
            return Err(UepError::new(
                ErrorCode::ValidationError,
                format!("Env var '{}' must be at least 16 bytes", self.security.hmac_secret_env),
            ));
        }
        fallback_dev_secret.map(|b| b.to_vec()).ok_or_else(|| {
            UepError::new(
                ErrorCode::Unauthenticated,
                format!(
                    "Missing runtime signing secret environment variable '{}'",
                    self.security.hmac_secret_env
                ),
            )
        })
    }
}

fn contains_literal_secret(key: &str, val: &str) -> bool {
    let sensitive_val = ["nvapi-", "ghp_", "AKIA", "-----BEGIN "]
        .iter()
        .any(|p| val.contains(p));
    let literal_secret_key = matches!(key, "api_key" | "password" | "private_key" | "secret_key" | "token");
    sensitive_val || (literal_secret_key && val.starts_with('"') && !val.trim_matches('"').is_empty())
}

fn strip_toml_comment(s: &str) -> &str {
    let mut in_str = false;
    let mut esc = false;
    for (i, ch) in s.char_indices() {
        if esc {
            esc = false;
            continue;
        }
        if ch == '\\' && in_str {
            esc = true;
        } else if ch == '"' {
            in_str = !in_str;
        } else if ch == '#' && !in_str {
            return &s[..i];
        }
    }
    s
}

fn unquote(s: &str) -> UepResult<String> {
    let t = s.trim();
    if t.starts_with('"') && t.ends_with('"') && t.len() >= 2 {
        Ok(t[1..t.len() - 1].to_string())
    } else {
        Err(UepError::new(
            ErrorCode::ValidationError,
            format!("Expected quoted TOML string, got '{}'", s),
        ))
    }
}

fn parse_usize(s: &str) -> UepResult<usize> {
    s.trim().replace('_', "").parse::<usize>().map_err(|_| {
        UepError::new(ErrorCode::ValidationError, format!("Expected unsigned integer, got '{}'", s))
    })
}

fn parse_bool(s: &str) -> UepResult<bool> {
    match s.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(UepError::new(
            ErrorCode::ValidationError,
            format!("Expected boolean, got '{}'", s),
        )),
    }
}

fn parse_str_array(s: &str) -> UepResult<Vec<String>> {
    let t = s.trim();
    if !t.starts_with('[') || !t.ends_with(']') {
        return Err(UepError::new(ErrorCode::ValidationError, "Expected TOML string array"));
    }
    let inner = t[1..t.len() - 1].trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for item in inner.split(',') {
        out.push(unquote(item)?);
    }
    Ok(out)
}
