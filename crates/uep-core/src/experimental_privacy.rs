//! EXPERIMENTAL RESEARCH MODULE (`UEP-RES-EXP-1`).
//!
//! Isolated from UEP Quantum Guard's production core! Contains post-quantum
//! hash commitments (SHAKE256 selective disclosure) and bounded Differential Privacy
//! ($\epsilon$-DP Laplace aggregation) for confidential analytics research.
//!
//! NOT AUDITED FOR PRODUCTION PRIVACY COMPLIANCE. Do not rely on this module for
//! regulated privacy guarantees without independent cryptographic & statistical audit.

use std::collections::BTreeMap;

use shake::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};

use crate::error::{ErrorCode, UepError, UepResult};
use crate::quantum::{constant_time_eq, os_random_32};

/// Post-quantum hash-based binding & hiding commitment using `SHAKE256(salt || data)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashCommitment {
    pub digest: [u8; 64],
}

impl HashCommitment {
    /// Creates a binding + hiding commitment using a 256-bit OS CSPRNG blinding factor.
    pub fn commit_with_random_blinding(data: &[u8]) -> UepResult<(Self, [u8; 32])> {
        let salt = os_random_32()?;
        let c = Self::commit_with_salt(data, &salt);
        Ok((c, salt))
    }

    pub fn commit_with_salt(data: &[u8], salt: &[u8; 32]) -> Self {
        let mut hasher = Shake256::default();
        hasher.update(b"UEP-EXP-COMMIT-v1");
        hasher.update(salt);
        hasher.update(&(data.len() as u64).to_be_bytes());
        hasher.update(data);
        let mut digest = [0u8; 64];
        hasher.finalize_xof().read(&mut digest);
        Self { digest }
    }

    pub fn verify_opening(&self, data: &[u8], salt: &[u8; 32]) -> bool {
        let expected = Self::commit_with_salt(data, salt);
        constant_time_eq(&self.digest, &expected.digest)
    }
}

/// Selective-disclosure table commitment enabling column/cell proof without exposing full row.
#[derive(Debug, Clone)]
pub struct SelectiveRecordCommitment {
    field_commitments: BTreeMap<String, HashCommitment>,
}

impl SelectiveRecordCommitment {
    pub fn commit_record(
        fields: &BTreeMap<String, String>,
    ) -> UepResult<(Self, BTreeMap<String, [u8; 32]>)> {
        let mut comms = BTreeMap::new();
        let mut salts = BTreeMap::new();
        for (k, v) in fields {
            let mut payload = Vec::with_capacity(k.len() + v.len() + 2);
            payload.extend_from_slice(k.as_bytes());
            payload.push(0x1f);
            payload.extend_from_slice(v.as_bytes());
            let (c, salt) = HashCommitment::commit_with_random_blinding(&payload)?;
            comms.insert(k.clone(), c);
            salts.insert(k.clone(), salt);
        }
        Ok((
            Self {
                field_commitments: comms,
            },
            salts,
        ))
    }

    pub fn verify_revealed_field(&self, field: &str, value: &str, salt: &[u8; 32]) -> bool {
        let Some(comm) = self.field_commitments.get(field) else {
            return false;
        };
        let mut payload = Vec::with_capacity(field.len() + value.len() + 2);
        payload.extend_from_slice(field.as_bytes());
        payload.push(0x1f);
        payload.extend_from_slice(value.as_bytes());
        comm.verify_opening(&payload, salt)
    }
}

/// Experimental epsilon-differential-privacy query budget tracker (sequential composition).
#[derive(Debug, Clone)]
pub struct DpPrivacyAccountant {
    pub total_epsilon: f64,
    pub spent_epsilon: f64,
}

impl DpPrivacyAccountant {
    pub fn new(total_epsilon: f64) -> UepResult<Self> {
        if !total_epsilon.is_finite() || total_epsilon <= 0.0 {
            return Err(UepError::new(
                ErrorCode::ValidationError,
                "Privacy epsilon budget must be finite and > 0",
            ));
        }
        Ok(Self {
            total_epsilon,
            spent_epsilon: 0.0,
        })
    }

    pub fn remaining(&self) -> f64 {
        (self.total_epsilon - self.spent_epsilon).max(0.0)
    }

    pub fn charge(&mut self, query_epsilon: f64) -> UepResult<()> {
        if !query_epsilon.is_finite() || query_epsilon <= 0.0 {
            return Err(UepError::new(
                ErrorCode::ValidationError,
                "Query epsilon must be finite and > 0",
            ));
        }
        if self.spent_epsilon + query_epsilon > self.total_epsilon + 1e-12 {
            return Err(UepError::new(
                ErrorCode::BudgetExceeded,
                "Differential privacy epsilon budget exhausted",
            ));
        }
        self.spent_epsilon += query_epsilon;
        Ok(())
    }
}

/// Uniform float in (0, 1) sampled strictly from OS CSPRNG.
fn csprng_unit_open() -> UepResult<f64> {
    let mut b = [0u8; 8];
    crate::quantum::os_random_bytes(&mut b)?;
    // Map upper 53 bits into (0, 1) avoiding 0.0 for ln() safety.
    let v = (u64::from_be_bytes(b) >> 11).max(1) as f64 / ((1u64 << 53) as f64);
    Ok(v)
}

/// Samples Laplace(0, scale) noise using inverse-CDF transform over CSPRNG.
/// Note: Experimental research helper; finite IEEE-754 float arithmetic is not Snapping-Mechanism hardened.
pub fn sample_laplace_noise(scale: f64) -> UepResult<f64> {
    if !scale.is_finite() || scale <= 0.0 {
        return Err(UepError::new(
            ErrorCode::ValidationError,
            "Laplace scale must be finite and > 0",
        ));
    }
    let u = csprng_unit_open()? - 0.5;
    let sign = if u < 0.0 { -1.0 } else { 1.0 };
    let abs_2u = (1.0 - 2.0 * u.abs()).max(1e-15);
    Ok(-scale * sign * abs_2u.ln())
}

/// Computes an $\epsilon$-differentially-private count over sensitive records (sensitivity = 1).
pub fn dp_noisy_count(
    true_count: usize,
    epsilon: f64,
    accountant: &mut DpPrivacyAccountant,
) -> UepResult<f64> {
    accountant.charge(epsilon)?;
    let noise = sample_laplace_noise(1.0 / epsilon)?;
    Ok(((true_count as f64) + noise).max(0.0))
}
