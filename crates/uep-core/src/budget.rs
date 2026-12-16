//! Execution and result budget enforcement.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use crate::ast::BudgetAst;
use crate::error::{ErrorCode, UepError, UepResult};
use crate::value::{approx_token_count, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetSpec {
    pub tokens: u64,
    pub ops: u64,
    pub ms: u64,
    pub bytes: u64,
    pub rows: u64,
}

impl Default for BudgetSpec {
    fn default() -> Self {
        Self {
            tokens: 4_096,
            ops: 64,
            ms: 5_000,
            bytes: 1_048_576,
            rows: 1_000,
        }
    }
}

impl BudgetSpec {
    pub fn clamp_min(&self, other: &BudgetSpec) -> Self {
        Self {
            tokens: self.tokens.min(other.tokens),
            ops: self.ops.min(other.ops),
            ms: self.ms.min(other.ms),
            bytes: self.bytes.min(other.bytes),
            rows: self.rows.min(other.rows),
        }
    }

    pub fn apply_ast(&self, ast: &BudgetAst) -> Self {
        Self {
            tokens: ast.tokens.map(|v| v.min(self.tokens)).unwrap_or(self.tokens),
            ops: ast.ops.map(|v| v.min(self.ops)).unwrap_or(self.ops),
            ms: ast.ms.map(|v| v.min(self.ms)).unwrap_or(self.ms),
            bytes: ast.bytes.map(|v| v.min(self.bytes)).unwrap_or(self.bytes),
            rows: ast.rows.map(|v| v.min(self.rows)).unwrap_or(self.rows),
        }
    }
}

/// Thread-safe runtime budget guard shared across parallel execution waves.
#[derive(Debug)]
pub struct BudgetController {
    limit: BudgetSpec,
    ops_used: AtomicU64,
    cancelled: Arc<AtomicBool>,
    started_at: Instant,
}

impl BudgetController {
    pub fn new(limit: BudgetSpec) -> Self {
        Self {
            limit,
            ops_used: AtomicU64::new(0),
            cancelled: Arc::new(AtomicBool::new(false)),
            started_at: Instant::now(),
        }
    }

    pub fn with_shared_cancel(&self, limit: BudgetSpec) -> Self {
        Self {
            limit,
            ops_used: AtomicU64::new(0),
            cancelled: self.cancelled.clone(),
            started_at: Instant::now(),
        }
    }

    pub fn limit(&self) -> BudgetSpec {
        self.limit
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    pub fn check_time_and_cancel(&self) -> UepResult<()> {
        if self.cancelled.load(Ordering::SeqCst) {
            return Err(UepError::new(ErrorCode::Cancelled, "Execution was cancelled"));
        }
        let elapsed = self.started_at.elapsed().as_millis() as u64;
        if elapsed > self.limit.ms {
            return Err(UepError::new(
                ErrorCode::Timeout,
                format!(
                    "Execution exceeded time budget ({} ms > {} ms)",
                    elapsed, self.limit.ms
                ),
            ));
        }
        Ok(())
    }

    pub fn record_op(&self) -> UepResult<u64> {
        self.check_time_and_cancel()?;
        let next = self.ops_used.fetch_add(1, Ordering::SeqCst) + 1;
        if next > self.limit.ops {
            return Err(UepError::new(
                ErrorCode::BudgetExceeded,
                format!(
                    "Operation count {} exceeded ops budget {}",
                    next, self.limit.ops
                ),
            ));
        }
        Ok(next)
    }

    pub fn ops_used(&self) -> u64 {
        self.ops_used.load(Ordering::SeqCst)
    }

    pub fn elapsed_ms(&self) -> u64 {
        self.started_at.elapsed().as_millis() as u64
    }

    /// Validates a final serialized result against `rows`, `bytes`, and `tokens` limits.
    pub fn check_output(&self, value: &Value) -> UepResult<(usize, usize)> {
        self.check_time_and_cancel()?;
        if !matches!(value, Value::Ref(_)) {
            let rows = value.row_count() as u64;
            if rows > self.limit.rows {
                return Err(UepError::new(
                    ErrorCode::BudgetExceeded,
                    format!(
                        "Returned row count {} exceeds rows budget {} (use '| keep()' or 'as_ref')",
                        rows, self.limit.rows
                    ),
                ));
            }
        }
        let text = value.to_compact_text();
        let bytes = text.len();
        if (bytes as u64) > self.limit.bytes {
            return Err(UepError::new(
                ErrorCode::BudgetExceeded,
                format!(
                    "Returned payload {} bytes exceeds bytes budget {}",
                    bytes, self.limit.bytes
                ),
            ));
        }
        let approx_tokens = approx_token_count(&text);
        if (approx_tokens as u64) > self.limit.tokens {
            return Err(UepError::new(
                ErrorCode::BudgetExceeded,
                format!(
                    "Returned output (~{} tokens) exceeds tokens budget {}",
                    approx_tokens, self.limit.tokens
                ),
            ));
        }
        Ok((bytes, approx_tokens))
    }
}
