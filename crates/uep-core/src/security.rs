//! Principal identity, cryptographic HMAC-SHA256 tokens, authorization, rate limiting, and audit logging.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

use crate::budget::BudgetSpec;
use crate::capability::CapabilitySpec;
use crate::error::{ErrorCode, UepError, UepResult};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone)]
pub struct Principal {
    pub id: String,
    pub tenant: String,
    pub scopes: BTreeSet<String>,
    pub budget_ceiling: BudgetSpec,
}

impl Principal {
    pub fn new(
        id: impl Into<String>,
        tenant: impl Into<String>,
        scopes: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            id: id.into(),
            tenant: tenant.into(),
            scopes: scopes.into_iter().map(Into::into).collect(),
            budget_ceiling: BudgetSpec::default(),
        }
    }

    pub fn with_ceiling(mut self, ceiling: BudgetSpec) -> Self {
        self.budget_ceiling = ceiling;
        self
    }
}

/// Cryptographic token authority using HMAC-SHA256 (no custom cryptography).
/// Token wire format: `uep1.<principal_id>.<tenant>.<expires_unix_s>.<comma_scopes>.<hex_hmac>`
pub struct TokenAuthority {
    secret: Vec<u8>,
}

impl TokenAuthority {
    pub fn new(secret: impl Into<Vec<u8>>) -> Self {
        Self {
            secret: secret.into(),
        }
    }

    pub fn issue_token(&self, principal: &Principal, ttl_secs: u64) -> UepResult<String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| UepError::new(ErrorCode::ProviderError, "System clock before UNIX epoch"))?
            .as_secs();
        let exp = now.saturating_add(ttl_secs);
        let scopes_joined: String = principal.scopes.iter().cloned().collect::<Vec<_>>().join(",");
        let payload = format!(
            "uep1.{}.{}.{}.{}",
            principal.id, principal.tenant, exp, scopes_joined
        );
        let mut mac = HmacSha256::new_from_slice(&self.secret)
            .map_err(|_| UepError::new(ErrorCode::ProviderError, "Invalid HMAC key"))?;
        mac.update(payload.as_bytes());
        let tag = mac.finalize().into_bytes();
        let mut hex = String::with_capacity(tag.len() * 2);
        for b in tag {
            hex.push_str(&format!("{:02x}", b));
        }
        Ok(format!("{}.{}", payload, hex))
    }

    pub fn verify_token(&self, token: &str) -> UepResult<Principal> {
        let (payload, sig_hex) = token.rsplit_once('.').ok_or_else(|| {
            UepError::new(ErrorCode::Unauthenticated, "Malformed signed token")
        })?;
        let sig_bytes = decode_hex(sig_hex).ok_or_else(|| {
            UepError::new(ErrorCode::Unauthenticated, "Invalid token signature hex")
        })?;

        let mut mac = HmacSha256::new_from_slice(&self.secret)
            .map_err(|_| UepError::new(ErrorCode::ProviderError, "Invalid HMAC key"))?;
        mac.update(payload.as_bytes());
        mac.verify_slice(&sig_bytes).map_err(|_| {
            UepError::new(ErrorCode::Unauthenticated, "Token signature verification failed")
        })?;

        let parts: Vec<&str> = payload.splitn(5, '.').collect();
        if parts.len() != 5 || parts[0] != "uep1" {
            return Err(UepError::new(
                ErrorCode::Unauthenticated,
                "Unsupported token payload format",
            ));
        }
        let id = parts[1];
        let tenant = parts[2];
        let exp: u64 = parts[3].parse().map_err(|_| {
            UepError::new(ErrorCode::Unauthenticated, "Invalid token expiration")
        })?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if now > exp {
            return Err(UepError::new(
                ErrorCode::Unauthenticated,
                "Authentication token has expired",
            ));
        }
        let scopes: Vec<String> = parts[4]
            .split(',')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        Ok(Principal::new(id, tenant, scopes))
    }
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16)? as u8;
        let lo = (pair[1] as char).to_digit(16)? as u8;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

pub struct PermissionEngine;

impl PermissionEngine {
    /// Checks exact scope, namespace wildcard (`ns:*`), or root wildcard (`*`).
    pub fn has_scope(principal: &Principal, required: &str) -> bool {
        if principal.scopes.contains("*") || principal.scopes.contains(required) {
            return true;
        }
        if let Some((ns, _)) = required.split_once(':') {
            let wildcard = format!("{}:*", ns);
            if principal.scopes.contains(&wildcard) {
                return true;
            }
        }
        false
    }

    pub fn check_capability(principal: &Principal, cap: &CapabilitySpec) -> UepResult<()> {
        if Self::has_scope(principal, &cap.required_scope) {
            Ok(())
        } else {
            Err(UepError::new(
                ErrorCode::PermissionDenied,
                format!(
                    "Principal '{}' lacks scope '{}' required for '{}'",
                    principal.id, cap.required_scope, cap.id
                ),
            ))
        }
    }

    pub fn check_all_scopes(principal: &Principal, required: &[String]) -> UepResult<()> {
        for scope in required {
            if !Self::has_scope(principal, scope) {
                return Err(UepError::new(
                    ErrorCode::PermissionDenied,
                    format!(
                        "Principal '{}' lacks inherited scope '{}' for reference access",
                        principal.id, scope
                    ),
                ));
            }
        }
        Ok(())
    }
}

/// Sliding-window rate limiter per principal.
pub struct RateLimiter {
    max_requests: usize,
    window_ms: u64,
    buckets: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl RateLimiter {
    pub fn new(max_requests: usize, window_ms: u64) -> Self {
        Self {
            max_requests,
            window_ms,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    pub fn check_and_record(&self, key: &str) -> UepResult<()> {
        let now = Instant::now();
        let mut guard = self.buckets.lock().map_err(|_| {
            UepError::new(ErrorCode::ProviderError, "Rate limiter lock poisoned")
        })?;
        let q = guard.entry(key.to_string()).or_default();
        while let Some(&front) = q.front() {
            if now.duration_since(front).as_millis() as u64 >= self.window_ms {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= self.max_requests {
            return Err(UepError::new(
                ErrorCode::BudgetExceeded,
                format!(
                    "Rate limit exceeded for '{}': max {} requests per {} ms",
                    key, self.max_requests, self.window_ms
                ),
            )
            .with_retryable(true));
        }
        q.push_back(now);
        Ok(())
    }
}

pub const DEFAULT_MAX_AUDIT_ENTRIES: usize = 16_384;

#[derive(Debug, Clone)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub principal_id: String,
    pub tenant: String,
    pub action: String,
    pub target: String,
    pub outcome: String,
    pub chain_hash: String,
}

struct AuditState {
    entries: VecDeque<AuditEntry>,
    max_entries: usize,
    seq: u64,
    total_recorded: u64,
    evicted_entries: u64,
    last_hash: String,
}

/// Bounded tamper-evident hash-chained audit ring preserving continuous SHA-256 chain state.
pub struct AuditLogger {
    state: Mutex<AuditState>,
}

impl AuditLogger {
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_MAX_AUDIT_ENTRIES)
    }

    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            state: Mutex::new(AuditState {
                entries: VecDeque::with_capacity(max_entries.min(4096)),
                max_entries: max_entries.max(64),
                seq: 1,
                total_recorded: 0,
                evicted_entries: 0,
                last_hash: "0".repeat(64),
            }),
        }
    }

    pub fn record(
        &self,
        principal_id: impl Into<String>,
        tenant: impl Into<String>,
        action: impl Into<String>,
        target: impl Into<String>,
        outcome: impl Into<String>,
    ) {
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let principal_id = principal_id.into();
        let tenant = tenant.into();
        let action = action.into();
        let target = target.into();
        let outcome = outcome.into();

        if let Ok(mut st) = self.state.lock() {
            let seq = st.seq;
            st.seq = seq.saturating_add(1);
            st.total_recorded = st.total_recorded.saturating_add(1);
            let mut hasher = Sha256::new();
            hasher.update(st.last_hash.as_bytes());
            hasher.update(format!(
                "|{}|{}|{}|{}|{}|{}|{}",
                seq, timestamp_ms, principal_id, tenant, action, target, outcome
            ));
            let digest = hasher.finalize();
            let mut hex = String::with_capacity(64);
            for b in digest {
                hex.push_str(&format!("{:02x}", b));
            }
            st.last_hash = hex.clone();
            if st.entries.len() >= st.max_entries {
                st.entries.pop_front();
                st.evicted_entries = st.evicted_entries.saturating_add(1);
            }
            st.entries.push_back(AuditEntry {
                seq,
                timestamp_ms,
                principal_id,
                tenant,
                action,
                target,
                outcome,
                chain_hash: hex,
            });
        }
    }

    pub fn snapshot(&self) -> Vec<AuditEntry> {
        self.state
            .lock()
            .map(|g| g.entries.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn retained_len(&self) -> usize {
        self.state.lock().map(|g| g.entries.len()).unwrap_or(0)
    }

    pub fn total_recorded(&self) -> u64 {
        self.state.lock().map(|g| g.total_recorded).unwrap_or(0)
    }

    pub fn evicted_entries(&self) -> u64 {
        self.state.lock().map(|g| g.evicted_entries).unwrap_or(0)
    }
}

impl Default for AuditLogger {
    fn default() -> Self {
        Self::new()
    }
}
