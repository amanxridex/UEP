//! UEP Deterministic Execution Recovery.
//!
//! Classifies execution failures into exact recovery actions without involving
//! an expensive LLM turn when safe recovery is deterministic—while strictly refusing
//! to blindly retry non-idempotent writes, broaden scopes, or bypass security errors.

use std::collections::BTreeSet;

use crate::ast::Effect;
use crate::capability::{CapabilityRegistry, CapabilitySpec};
use crate::error::{ErrorCode, UepError};
use crate::security::{PermissionEngine, Principal};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryAction {
    /// Fail closed immediately (security, permission, cryptographic, downgrade, sandbox faults).
    FailClosed {
        code: ErrorCode,
        reason: String,
    },
    /// Safe deterministic retry on an explicitly `idempotent=true` or `Effect::Read` step.
    RetryWithBackoff {
        attempt: u8,
        backoff_ms: u64,
    },
    /// Deterministic replay of pure read-only lineage to restore an expired `@ref`.
    ReacquireReadOnlyReference {
        ref_id: String,
        source_capabilities: Vec<String>,
    },
    /// Alternate read-only provider capability already authorized within caller scopes.
    SubstituteAuthorizedReadCapability {
        failed_cap: String,
        alternate_cap: String,
    },
    /// Must pause and ask the AI model or user (e.g., uncertain write outcome, budget exhausted).
    RequireModelOrApproval {
        reason: String,
        partial_checkpoint_available: bool,
    },
}

/// Deterministic fault classifier and recovery advisor.
pub struct ExecutionRecoveryPlanner;

impl ExecutionRecoveryPlanner {
    pub fn classify(
        error: &UepError,
        failed_cap: Option<&CapabilitySpec>,
        effect: Effect,
        attempt: u8,
        max_attempts: u8,
        registry: &CapabilityRegistry,
        principal: &Principal,
        partial_checkpoint_available: bool,
        expired_ref_lineage: Option<(&str, &[String], &[Effect])>,
    ) -> RecoveryAction {
        // 1. Non-negotiable security & invariant faults ALWAYS fail closed!
        if matches!(
            error.code,
            ErrorCode::Unauthenticated
                | ErrorCode::PermissionDenied
                | ErrorCode::DowngradeRejected
                | ErrorCode::CryptographicError
                | ErrorCode::ReplayDetected
                | ErrorCode::SandboxViolation
        ) {
            return RecoveryAction::FailClosed {
                code: error.code,
                reason: error.message.clone(),
            };
        }

        // 2. Budget or explicit cancellation stops automatic retries cleanly.
        if matches!(error.code, ErrorCode::BudgetExceeded | ErrorCode::Cancelled) {
            return RecoveryAction::RequireModelOrApproval {
                reason: format!("Execution stopped ({}): {}", error.code.as_str(), error.message),
                partial_checkpoint_available,
            };
        }

        // 3. Writes with uncertain outcomes MUST NOT be blindly retried unless marked idempotent!
        let is_idempotent = failed_cap.map(|s| s.idempotent).unwrap_or(false);
        if effect == Effect::Write && !is_idempotent {
            return RecoveryAction::RequireModelOrApproval {
                reason: "Non-idempotent write failed with uncertain outcome; refusing automatic retry to prevent duplicate mutation".into(),
                partial_checkpoint_available,
            };
        }

        // 4. Expired reference can be deterministically restored ONLY if entire provenance is pure Read.
        if error.code == ErrorCode::ReferenceNotFound {
            if let Some((ref_id, caps, effs)) = expired_ref_lineage {
                let all_reads = !effs.is_empty() && effs.iter().all(|e| *e == Effect::Read);
                let all_authorized = caps.iter().all(|cid| {
                    registry
                        .get_spec(cid)
                        .map(|s| PermissionEngine::check_capability(principal, s).is_ok())
                        .unwrap_or(false)
                });
                if all_reads && all_authorized {
                    return RecoveryAction::ReacquireReadOnlyReference {
                        ref_id: ref_id.to_string(),
                        source_capabilities: caps.to_vec(),
                    };
                }
            }
            return RecoveryAction::RequireModelOrApproval {
                reason: "Reference unavailable and provenance contains non-replayable or unauthorized steps".into(),
                partial_checkpoint_available,
            };
        }

        // 5. Retry transient Timeout / ProviderError when idempotent or Read-only
        if (error.retryable || matches!(error.code, ErrorCode::Timeout | ErrorCode::ProviderError))
            && attempt < max_attempts
            && (effect == Effect::Read || is_idempotent)
        {
            let backoff_ms = 20u64.saturating_mul(1u64 << attempt.min(5));
            return RecoveryAction::RetryWithBackoff {
                attempt: attempt + 1,
                backoff_ms,
            };
        }

        // 6. Alternate authorized read-only capability ONLY if equivalent effect & caller already permitted
        if effect == Effect::Read {
            if let Some(orig) = failed_cap {
                let orig_words: BTreeSet<&str> = orig.summary.split_whitespace().collect();
                for spec in registry.all_specs() {
                    if spec.id != orig.id
                        && spec.effect == Effect::Read
                        && spec.return_type == orig.return_type
                        && PermissionEngine::check_capability(principal, spec).is_ok()
                    {
                        let cand_words: BTreeSet<&str> = spec.summary.split_whitespace().collect();
                        if orig_words.intersection(&cand_words).count() >= 2 {
                            return RecoveryAction::SubstituteAuthorizedReadCapability {
                                failed_cap: orig.id.clone(),
                                alternate_cap: spec.id.clone(),
                            };
                        }
                    }
                }
            }
        }

        RecoveryAction::RequireModelOrApproval {
            reason: error.message.clone(),
            partial_checkpoint_available,
        }
    }
}
