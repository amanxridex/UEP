//! UEP Verifiable Execution Receipts & Merkle Audit Log.
//!
//! Emits post-quantum signed execution attestations committing to plan digests,
//! capability IDs/versions, authorization decisions, input/output commitments, provider IDs,
//! outcomes, resource usage, policy versions, and timestamps, aggregated via domain-tagged
//! SHA-384 Merkle trees.
//!
//! IMPORTANT: A signed execution receipt proves *receipt authenticity and tamper-evident
//! log integrity*. It does NOT mathematically prove that an external third-party service
//! computed its result faithfully without hardware TEEs or zero-knowledge computation proofs.

use std::collections::BTreeMap;

use sha2::{Digest, Sha384};

use crate::ast::Effect;
use crate::capability::CapabilitySpec;
use crate::error::{ErrorCode, UepError, UepResult};
use crate::quantum::{
    sha384_commit, IdentityKeyPair, IdentityPublicKey, QuantumSignature, SignatureScheme,
};
use crate::value::Value;
use crate::wire::encode_value_to_vec;

pub const RECEIPT_VERSION: u16 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityAttestation {
    pub cap_id: String,
    pub cap_digest: String,
    pub effect: Effect,
    pub provider_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AuthDecision {
    Allowed = 1,
    Denied = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ReceiptOutcome {
    Succeeded = 1,
    Partial = 2,
    Failed = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiptResources {
    pub ops_executed: u64,
    pub elapsed_ms: u64,
    pub input_bytes: u64,
    pub output_bytes: u64,
    pub approx_output_tokens: u64,
    pub refs_created: u32,
}

/// Cryptographically signed attestation of a completed UEP execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionReceipt {
    pub receipt_version: u16,
    pub execution_id: String,
    pub request_id: String,
    pub plan_digest: [u8; 48],
    pub capabilities_used: Vec<CapabilityAttestation>,
    pub authorization_decision: AuthDecision,
    pub authority_digest: Option<[u8; 48]>,
    pub input_commitment: [u8; 48],
    pub output_commitment: [u8; 48],
    pub provider_identities: Vec<String>,
    pub outcome: ReceiptOutcome,
    pub error_code: Option<String>,
    pub resources: ReceiptResources,
    pub policy_version: u32,
    pub started_at_ms: u64,
    pub completed_at_ms: u64,
    pub signer_pub_key: IdentityPublicKey,
    pub signature: QuantumSignature,
}

/// Computes canonical domain-separated SHA-384 commitment over serialized execution inputs.
pub fn commit_inputs(inputs: &BTreeMap<String, Value>) -> UepResult<[u8; 48]> {
    let mut encoded = Vec::new();
    encoded.extend_from_slice(&(inputs.len() as u32).to_be_bytes());
    for (k, v) in inputs {
        write_str(&mut encoded, k);
        let vb = encode_value_to_vec(v);
        encoded.extend_from_slice(&(vb.len() as u32).to_be_bytes());
        encoded.extend_from_slice(&vb);
    }
    Ok(sha384_commit(b"UEP-IN-COMMIT-v1", &[&encoded]))
}

/// Computes canonical domain-separated SHA-384 commitment over an execution output or error.
pub fn commit_output(value: Option<&Value>, error: Option<&UepError>) -> UepResult<[u8; 48]> {
    let val_bytes = match value {
        Some(v) => encode_value_to_vec(v),
        None => Vec::new(),
    };
    let err_str = error.map(|e| e.to_string()).unwrap_or_default();
    Ok(sha384_commit(
        b"UEP-OUT-COMMIT-v1",
        &[&val_bytes, err_str.as_bytes()],
    ))
}

pub struct ReceiptIssueSpec {
    pub execution_id: String,
    pub request_id: String,
    pub plan_digest: [u8; 48],
    pub capabilities_used: Vec<CapabilityAttestation>,
    pub authorization_decision: AuthDecision,
    pub authority_digest: Option<[u8; 48]>,
    pub input_commitment: [u8; 48],
    pub output_commitment: [u8; 48],
    pub provider_identities: Vec<String>,
    pub outcome: ReceiptOutcome,
    pub error_code: Option<String>,
    pub resources: ReceiptResources,
    pub policy_version: u32,
    pub started_at_ms: u64,
    pub completed_at_ms: u64,
}

impl ExecutionReceipt {
    pub fn attest_capabilities(specs: &[CapabilitySpec], provider_ids: &[String]) -> Vec<CapabilityAttestation> {
        specs
            .iter()
            .enumerate()
            .map(|(i, s)| CapabilityAttestation {
                cap_id: s.id.clone(),
                cap_digest: s.digest(),
                effect: s.effect,
                provider_id: provider_ids
                    .get(i)
                    .cloned()
                    .unwrap_or_else(|| s.id.split('.').next().unwrap_or("unknown").to_string()),
            })
            .collect()
    }

    pub fn issue(spec: ReceiptIssueSpec, signer: &IdentityKeyPair) -> UepResult<Self> {
        let mut r = Self {
            receipt_version: RECEIPT_VERSION,
            execution_id: spec.execution_id,
            request_id: spec.request_id,
            plan_digest: spec.plan_digest,
            capabilities_used: spec.capabilities_used,
            authorization_decision: spec.authorization_decision,
            authority_digest: spec.authority_digest,
            input_commitment: spec.input_commitment,
            output_commitment: spec.output_commitment,
            provider_identities: spec.provider_identities,
            outcome: spec.outcome,
            error_code: spec.error_code,
            resources: spec.resources,
            policy_version: spec.policy_version,
            started_at_ms: spec.started_at_ms,
            completed_at_ms: spec.completed_at_ms,
            signer_pub_key: signer.public_key(),
            signature: QuantumSignature {
                scheme: signer.scheme(),
                bytes: Vec::new(),
            },
        };
        let digest = r.signing_digest();
        r.signature = signer.sign(&digest)?;
        Ok(r)
    }

    pub fn canonical_body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(&self.receipt_version.to_be_bytes());
        write_str(&mut out, &self.execution_id);
        write_str(&mut out, &self.request_id);
        out.extend_from_slice(&self.plan_digest);
        out.extend_from_slice(&(self.capabilities_used.len() as u32).to_be_bytes());
        for c in &self.capabilities_used {
            write_str(&mut out, &c.cap_id);
            write_str(&mut out, &c.cap_digest);
            out.push(match c.effect {
                Effect::Read => 0,
                Effect::Write => 1,
            });
            write_str(&mut out, &c.provider_id);
        }
        out.push(self.authorization_decision as u8);
        match self.authority_digest {
            Some(d) => {
                out.push(1);
                out.extend_from_slice(&d);
            }
            None => out.push(0),
        }
        out.extend_from_slice(&self.input_commitment);
        out.extend_from_slice(&self.output_commitment);
        out.extend_from_slice(&(self.provider_identities.len() as u32).to_be_bytes());
        for p in &self.provider_identities {
            write_str(&mut out, p);
        }
        out.push(self.outcome as u8);
        match &self.error_code {
            Some(c) => {
                out.push(1);
                write_str(&mut out, c);
            }
            None => out.push(0),
        }
        out.extend_from_slice(&self.resources.ops_executed.to_be_bytes());
        out.extend_from_slice(&self.resources.elapsed_ms.to_be_bytes());
        out.extend_from_slice(&self.resources.input_bytes.to_be_bytes());
        out.extend_from_slice(&self.resources.output_bytes.to_be_bytes());
        out.extend_from_slice(&self.resources.approx_output_tokens.to_be_bytes());
        out.extend_from_slice(&self.resources.refs_created.to_be_bytes());
        out.extend_from_slice(&self.policy_version.to_be_bytes());
        out.extend_from_slice(&self.started_at_ms.to_be_bytes());
        out.extend_from_slice(&self.completed_at_ms.to_be_bytes());
        out.push(self.signer_pub_key.scheme as u8);
        write_bytes(&mut out, &self.signer_pub_key.bytes);
        out
    }

    pub fn signing_digest(&self) -> [u8; 48] {
        sha384_commit(b"UEP-RECEIPT-v1", &[&self.canonical_body()])
    }

    pub fn verify(&self, expected_signer: &IdentityPublicKey) -> UepResult<()> {
        if self.receipt_version != RECEIPT_VERSION {
            return Err(UepError::new(
                ErrorCode::UnsupportedVersion,
                format!("Unsupported receipt version {}", self.receipt_version),
            ));
        }
        if self.signer_pub_key != *expected_signer {
            return Err(UepError::new(
                ErrorCode::Unauthenticated,
                "Receipt signer key mismatch against pinned trusted verifier",
            ));
        }
        let digest = self.signing_digest();
        expected_signer.verify(&digest, &self.signature)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.canonical_body();
        out.push(self.signature.scheme as u8);
        write_bytes(&mut out, &self.signature.bytes);
        out
    }

    pub fn decode(data: &[u8]) -> UepResult<Self> {
        let mut p = 0usize;
        let receipt_version = r_u16(data, &mut p)?;
        let execution_id = r_str(data, &mut p)?;
        let request_id = r_str(data, &mut p)?;
        let plan_digest = r_arr48(data, &mut p)?;
        let cap_n = r_u32(data, &mut p)? as usize;
        if cap_n > 1024 {
            return Err(UepError::new(ErrorCode::MalformedFrame, "Too many receipt caps"));
        }
        let mut capabilities_used = Vec::with_capacity(cap_n);
        for _ in 0..cap_n {
            let cap_id = r_str(data, &mut p)?;
            let cap_digest = r_str(data, &mut p)?;
            let eff_b = r_u8(data, &mut p)?;
            let effect = if eff_b == 0 {
                Effect::Read
            } else if eff_b == 1 {
                Effect::Write
            } else {
                return Err(UepError::new(ErrorCode::MalformedFrame, "Invalid effect tag"));
            };
            let provider_id = r_str(data, &mut p)?;
            capabilities_used.push(CapabilityAttestation {
                cap_id,
                cap_digest,
                effect,
                provider_id,
            });
        }
        let authorization_decision = match r_u8(data, &mut p)? {
            1 => AuthDecision::Allowed,
            2 => AuthDecision::Denied,
            _ => {
                return Err(UepError::new(
                    ErrorCode::MalformedFrame,
                    "Invalid receipt auth decision",
                ))
            }
        };
        let authority_digest = match r_u8(data, &mut p)? {
            0 => None,
            1 => Some(r_arr48(data, &mut p)?),
            _ => return Err(UepError::new(ErrorCode::MalformedFrame, "Invalid opt flag")),
        };
        let input_commitment = r_arr48(data, &mut p)?;
        let output_commitment = r_arr48(data, &mut p)?;
        let prov_n = r_u32(data, &mut p)? as usize;
        if prov_n > 1024 {
            return Err(UepError::new(ErrorCode::MalformedFrame, "Too many providers"));
        }
        let mut provider_identities = Vec::with_capacity(prov_n);
        for _ in 0..prov_n {
            provider_identities.push(r_str(data, &mut p)?);
        }
        let outcome = match r_u8(data, &mut p)? {
            1 => ReceiptOutcome::Succeeded,
            2 => ReceiptOutcome::Partial,
            3 => ReceiptOutcome::Failed,
            _ => return Err(UepError::new(ErrorCode::MalformedFrame, "Invalid outcome tag")),
        };
        let error_code = match r_u8(data, &mut p)? {
            0 => None,
            1 => Some(r_str(data, &mut p)?),
            _ => return Err(UepError::new(ErrorCode::MalformedFrame, "Invalid err flag")),
        };
        let resources = ReceiptResources {
            ops_executed: r_u64(data, &mut p)?,
            elapsed_ms: r_u64(data, &mut p)?,
            input_bytes: r_u64(data, &mut p)?,
            output_bytes: r_u64(data, &mut p)?,
            approx_output_tokens: r_u64(data, &mut p)?,
            refs_created: r_u32(data, &mut p)?,
        };
        let policy_version = r_u32(data, &mut p)?;
        let started_at_ms = r_u64(data, &mut p)?;
        let completed_at_ms = r_u64(data, &mut p)?;
        let pk_scheme = SignatureScheme::from_u8(r_u8(data, &mut p)?)?;
        let pk_bytes = r_bytes(data, &mut p, 65_536)?;
        let sig_scheme = SignatureScheme::from_u8(r_u8(data, &mut p)?)?;
        let sig_bytes = r_bytes(data, &mut p, 131_072)?;
        if p != data.len() {
            return Err(UepError::new(
                ErrorCode::MalformedFrame,
                "Trailing bytes in ExecutionReceipt",
            ));
        }
        Ok(Self {
            receipt_version,
            execution_id,
            request_id,
            plan_digest,
            capabilities_used,
            authorization_decision,
            authority_digest,
            input_commitment,
            output_commitment,
            provider_identities,
            outcome,
            error_code,
            resources,
            policy_version,
            started_at_ms,
            completed_at_ms,
            signer_pub_key: IdentityPublicKey {
                scheme: pk_scheme,
                bytes: pk_bytes,
            },
            signature: QuantumSignature {
                scheme: sig_scheme,
                bytes: sig_bytes,
            },
        })
    }
}

/// Domain-separated SHA-384 Merkle sibling step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleStep {
    pub sibling: [u8; 48],
    pub sibling_is_right: bool,
}

/// Compact O(log N) Merkle inclusion proof for an `ExecutionReceipt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleProof {
    pub leaf_index: usize,
    pub total_leaves: usize,
    pub leaf_hash: [u8; 48],
    pub steps: Vec<MerkleStep>,
}

/// Tamper-evident append-only Merkle tree aggregating signed execution receipts.
#[derive(Debug, Default)]
pub struct MerkleAuditLog {
    leaves: Vec<[u8; 48]>,
}

impl MerkleAuditLog {
    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    pub fn leaf_hash(receipt: &ExecutionReceipt) -> [u8; 48] {
        let enc = receipt.encode();
        let mut h = Sha384::new();
        h.update([0x00]); // Leaf domain tag prevents second-preimage tree shape ambiguity.
        h.update(&enc);
        let fin = h.finalize();
        let mut out = [0u8; 48];
        out.copy_from_slice(&fin);
        out
    }

    fn node_hash(left: &[u8; 48], right: &[u8; 48]) -> [u8; 48] {
        let mut h = Sha384::new();
        h.update([0x01]); // Internal node domain tag.
        h.update(left);
        h.update(right);
        let fin = h.finalize();
        let mut out = [0u8; 48];
        out.copy_from_slice(&fin);
        out
    }

    /// Verifies receipt signature against pinned signer before appending leaf to log.
    pub fn append_verified(
        &mut self,
        receipt: &ExecutionReceipt,
        expected_signer: &IdentityPublicKey,
    ) -> UepResult<usize> {
        receipt.verify(expected_signer)?;
        let idx = self.leaves.len();
        self.leaves.push(Self::leaf_hash(receipt));
        Ok(idx)
    }

    pub fn root(&self) -> [u8; 48] {
        if self.leaves.is_empty() {
            return sha384_commit(b"UEP-MERKLE-EMPTY-v1", &[]);
        }
        Self::mth(&self.leaves)
    }

    /// RFC 6962 recursive Merkle Tree Hash (MTH) guaranteeing canonical prefix-splitting
    /// so O(log N) append-only consistency proofs cannot be spoofed via duplicate nodes.
    fn mth(slice: &[[u8; 48]]) -> [u8; 48] {
        debug_assert!(!slice.is_empty());
        if slice.len() == 1 {
            return slice[0];
        }
        let k = slice.len().next_power_of_two() >> 1;
        let left = Self::mth(&slice[..k]);
        let right = Self::mth(&slice[k..]);
        Self::node_hash(&left, &right)
    }

    fn audit_path(index: usize, slice: &[[u8; 48]], steps: &mut Vec<MerkleStep>) {
        if slice.len() <= 1 {
            return;
        }
        let k = slice.len().next_power_of_two() >> 1;
        if index < k {
            Self::audit_path(index, &slice[..k], steps);
            steps.push(MerkleStep {
                sibling: Self::mth(&slice[k..]),
                sibling_is_right: true,
            });
        } else {
            Self::audit_path(index - k, &slice[k..], steps);
            steps.push(MerkleStep {
                sibling: Self::mth(&slice[..k]),
                sibling_is_right: false,
            });
        }
    }

    pub fn inclusion_proof(&self, leaf_index: usize) -> UepResult<MerkleProof> {
        if leaf_index >= self.leaves.len() {
            return Err(UepError::new(
                ErrorCode::ReferenceNotFound,
                "Merkle leaf index out of bounds",
            ));
        }
        let leaf_hash = self.leaves[leaf_index];
        let mut steps = Vec::new();
        Self::audit_path(leaf_index, &self.leaves, &mut steps);
        Ok(MerkleProof {
            leaf_index,
            total_leaves: self.leaves.len(),
            leaf_hash,
            steps,
        })
    }

    pub fn verify_inclusion(
        expected_root: &[u8; 48],
        receipt: &ExecutionReceipt,
        proof: &MerkleProof,
    ) -> UepResult<()> {
        let actual_leaf = Self::leaf_hash(receipt);
        if !crate::quantum::constant_time_eq(&actual_leaf, &proof.leaf_hash) {
            return Err(UepError::new(
                ErrorCode::CryptographicError,
                "Merkle proof leaf hash does not match ExecutionReceipt",
            ));
        }
        let mut cur = actual_leaf;
        for step in &proof.steps {
            cur = if step.sibling_is_right {
                Self::node_hash(&cur, &step.sibling)
            } else {
                Self::node_hash(&step.sibling, &cur)
            };
        }
        if !crate::quantum::constant_time_eq(&cur, expected_root) {
            return Err(UepError::new(
                ErrorCode::CryptographicError,
                "Merkle inclusion root verification failed",
            ));
        }
        Ok(())
    }

    /// Produces an RFC 6962 consistency proof showing that tree size `old_size` (with `old_root`)
    /// is an exact append-only prefix of tree size `new_size` (<= `self.leaves.len()`).
    pub fn consistency_proof(&self, old_size: usize, new_size: usize) -> UepResult<MerkleConsistencyProof> {
        if old_size == 0 || old_size > new_size || new_size > self.leaves.len() {
            return Err(UepError::new(
                ErrorCode::ValidationError,
                "Invalid Merkle consistency sizes",
            ));
        }
        let mut path = Vec::new();
        Self::subproof(old_size, &self.leaves[..new_size], true, &mut path);
        Ok(MerkleConsistencyProof {
            old_size,
            new_size,
            path,
        })
    }

    fn subproof(m: usize, slice: &[[u8; 48]], complete: bool, path: &mut Vec<[u8; 48]>) {
        let n = slice.len();
        if m == n {
            if !complete {
                path.push(Self::mth(slice));
            }
            return;
        }
        let k = n.next_power_of_two() >> 1;
        if m <= k {
            Self::subproof(m, &slice[..k], complete, path);
            path.push(Self::mth(&slice[k..]));
        } else {
            Self::subproof(m - k, &slice[k..], false, path);
            path.push(Self::mth(&slice[..k]));
        }
    }

    /// Verifies that `(old_size, old_root)` is an append-only prefix of `(new_size, new_root)`,
    /// rejecting log truncation, history rewrite, and split-view forks.
    pub fn verify_consistency(
        old_size: usize,
        old_root: &[u8; 48],
        new_size: usize,
        new_root: &[u8; 48],
        proof: &MerkleConsistencyProof,
    ) -> UepResult<()> {
        if proof.old_size != old_size || proof.new_size != new_size || old_size == 0 || old_size > new_size {
            return Err(UepError::new(
                ErrorCode::CryptographicError,
                "Invalid consistency proof bounds",
            ));
        }
        if old_size == new_size {
            if proof.path.is_empty() && crate::quantum::constant_time_eq(old_root, new_root) {
                return Ok(());
            }
            return Err(UepError::new(
                ErrorCode::CryptographicError,
                "Merkle root mismatch for identical tree size (possible truncation or equivocation)",
            ));
        }
        let mut iter = proof.path.iter().copied();
        let (computed_old, computed_new) = Self::eval_consistency(old_size, new_size, true, old_root, &mut iter)?;
        if iter.next().is_some() {
            return Err(UepError::new(
                ErrorCode::CryptographicError,
                "Trailing hashes in consistency proof",
            ));
        }
        if !crate::quantum::constant_time_eq(&computed_old, old_root)
            || !crate::quantum::constant_time_eq(&computed_new, new_root)
        {
            return Err(UepError::new(
                ErrorCode::CryptographicError,
                "Merkle log consistency failed (audit history truncated or inconsistent)",
            ));
        }
        Ok(())
    }

    fn eval_consistency<I: Iterator<Item = [u8; 48]>>(
        m: usize,
        n: usize,
        complete: bool,
        old_root: &[u8; 48],
        it: &mut I,
    ) -> UepResult<([u8; 48], [u8; 48])> {
        if m == n {
            let h = if complete {
                *old_root
            } else {
                it.next().ok_or_else(|| {
                    UepError::new(ErrorCode::CryptographicError, "Truncated consistency proof")
                })?
            };
            return Ok((h, h));
        }
        let k = n.next_power_of_two() >> 1;
        if m <= k {
            let (ol, nl) = Self::eval_consistency(m, k, complete, old_root, it)?;
            let r = it.next().ok_or_else(|| {
                UepError::new(ErrorCode::CryptographicError, "Missing sibling in consistency proof")
            })?;
            Ok((ol, Self::node_hash(&nl, &r)))
        } else {
            let (or_, nr) = Self::eval_consistency(m - k, n - k, false, old_root, it)?;
            let l = it.next().ok_or_else(|| {
                UepError::new(ErrorCode::CryptographicError, "Missing prefix sibling in consistency proof")
            })?;
            Ok((Self::node_hash(&l, &or_), Self::node_hash(&l, &nr)))
        }
    }
}

/// Append-only Merkle consistency proof between `old_size` and `new_size`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleConsistencyProof {
    pub old_size: usize,
    pub new_size: usize,
    pub path: Vec<[u8; 48]>,
}

/// Durable persisted root checkpoint blocking log truncation across restarts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedAuditCheckpoint {
    pub tree_size: usize,
    pub root: [u8; 48],
}

impl PersistedAuditCheckpoint {
    pub fn save_atomic(path: impl AsRef<std::path::Path>, log: &MerkleAuditLog) -> UepResult<Self> {
        let cp = Self {
            tree_size: log.len(),
            root: log.root(),
        };
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(b"UEPCHK01");
        out.extend_from_slice(&(cp.tree_size as u64).to_be_bytes());
        out.extend_from_slice(&cp.root);
        let mac = sha384_commit(b"UEP-AUDIT-CKPT-v1", &[&out]);
        out.extend_from_slice(&mac);
        let p = path.as_ref();
        let tmp = p.with_extension("tmp");
        std::fs::write(&tmp, &out).map_err(|e| {
            UepError::new(
                ErrorCode::ProviderError,
                format!("Failed writing audit checkpoint: {}", e),
            )
        })?;
        std::fs::rename(&tmp, p).map_err(|e| {
            UepError::new(
                ErrorCode::ProviderError,
                format!("Failed renaming audit checkpoint: {}", e),
            )
        })?;
        Ok(cp)
    }

    pub fn load_and_verify_against(
        path: impl AsRef<std::path::Path>,
        log: &MerkleAuditLog,
    ) -> UepResult<Self> {
        let raw = std::fs::read(path).map_err(|e| {
            UepError::new(
                ErrorCode::ProviderError,
                format!("Failed reading audit checkpoint: {}", e),
            )
        })?;
        if raw.len() != 8 + 8 + 48 + 48 || &raw[0..8] != b"UEPCHK01" {
            return Err(UepError::new(
                ErrorCode::CryptographicError,
                "Corrupted audit checkpoint header",
            ));
        }
        let mac = sha384_commit(b"UEP-AUDIT-CKPT-v1", &[&raw[..64]]);
        if !crate::quantum::constant_time_eq(&mac, &raw[64..]) {
            return Err(UepError::new(
                ErrorCode::CryptographicError,
                "Audit checkpoint checksum verification failed",
            ));
        }
        let tree_size = u64::from_be_bytes(raw[8..16].try_into().unwrap()) as usize;
        let mut root = [0u8; 48];
        root.copy_from_slice(&raw[16..64]);
        if log.len() < tree_size {
            return Err(UepError::new(
                ErrorCode::CryptographicError,
                format!(
                    "Audit log truncation detected: log len {} < persisted checkpoint {}",
                    log.len(),
                    tree_size
                ),
            ));
        }
        if tree_size > 0 {
            let new_root = log.root();
            let proof = log.consistency_proof(tree_size, log.len())?;
            MerkleAuditLog::verify_consistency(tree_size, &root, log.len(), &new_root, &proof)?;
        }
        Ok(Self { tree_size, root })
    }
}

fn write_str(out: &mut Vec<u8>, s: &str) {
    write_bytes(out, s.as_bytes());
}

fn write_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

fn r_u8(b: &[u8], pos: &mut usize) -> UepResult<u8> {
    if *pos >= b.len() {
        return Err(UepError::new(ErrorCode::MalformedFrame, "EOF in receipt"));
    }
    let v = b[*pos];
    *pos += 1;
    Ok(v)
}

fn r_u16(b: &[u8], pos: &mut usize) -> UepResult<u16> {
    if *pos + 2 > b.len() {
        return Err(UepError::new(ErrorCode::MalformedFrame, "EOF reading u16"));
    }
    let v = u16::from_be_bytes([b[*pos], b[*pos + 1]]);
    *pos += 2;
    Ok(v)
}

fn r_u32(b: &[u8], pos: &mut usize) -> UepResult<u32> {
    if *pos + 4 > b.len() {
        return Err(UepError::new(ErrorCode::MalformedFrame, "EOF reading u32"));
    }
    let v = u32::from_be_bytes(b[*pos..*pos + 4].try_into().unwrap());
    *pos += 4;
    Ok(v)
}

fn r_u64(b: &[u8], pos: &mut usize) -> UepResult<u64> {
    if *pos + 8 > b.len() {
        return Err(UepError::new(ErrorCode::MalformedFrame, "EOF reading u64"));
    }
    let v = u64::from_be_bytes(b[*pos..*pos + 8].try_into().unwrap());
    *pos += 8;
    Ok(v)
}

fn r_arr48(b: &[u8], pos: &mut usize) -> UepResult<[u8; 48]> {
    if *pos + 48 > b.len() {
        return Err(UepError::new(ErrorCode::MalformedFrame, "EOF reading 48B"));
    }
    let mut out = [0u8; 48];
    out.copy_from_slice(&b[*pos..*pos + 48]);
    *pos += 48;
    Ok(out)
}

fn r_bytes(b: &[u8], pos: &mut usize, max_len: usize) -> UepResult<Vec<u8>> {
    let len = r_u32(b, &mut *pos)? as usize;
    if len > max_len || *pos + len > b.len() {
        return Err(UepError::new(
            ErrorCode::MalformedFrame,
            "Invalid length in ExecutionReceipt",
        ));
    }
    let out = b[*pos..*pos + len].to_vec();
    *pos += len;
    Ok(out)
}

fn r_str(b: &[u8], pos: &mut usize) -> UepResult<String> {
    let raw = r_bytes(b, pos, 4096)?;
    String::from_utf8(raw)
        .map_err(|_| UepError::new(ErrorCode::MalformedFrame, "Invalid UTF-8 in receipt"))
}
