//! UEP Distributed Authority Preservation & Transformation Certificates (Phase 4E).
//!
//! Enforces formal compositional invariants across distributed multi-provider execution plans:
//! 1. Per-hop authority narrowing (`hop_caps ⊆ parent_caps`, `hop_scopes ⊆ parent_scopes`, `hop_budget <= parent_budget`).
//! 2. Jurisdictional `DataResidencyPolicy` adherence for every provider hop.
//! 3. Information-flow security lattice (`Public < Internal < Confidential < Restricted`):
//!    cross-provider joins/flows cannot downgrade classification without explicit declassification.
//! 4. Attested `TransformationCertificate` emission (clearly distinguishing structural deterministic
//!    verifier proofs from arbitrary runtime semantic equivalence claims).

use std::collections::BTreeSet;

use crate::ast::{Effect, Program};
use crate::authority::{canonical_plan_digest, inspect_program_requirements, ExecutionAuthority};
use crate::budget::BudgetSpec;
use crate::error::{ErrorCode, UepError, UepResult};
use crate::locality::DataResidencyPolicy;
use crate::quantum::{sha384_commit, IdentityKeyPair, QuantumSignature};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SecurityLabel {
    Public = 0,
    Internal = 1,
    Confidential = 2,
    Restricted = 3,
}

#[derive(Debug, Clone)]
pub struct ProviderHopConstraint {
    pub provider_ns: String,
    pub region: String,
    pub allowed_caps: BTreeSet<String>,
    pub allowed_scopes: BTreeSet<String>,
    pub allow_read: bool,
    pub allow_write: bool,
    pub max_budget: BudgetSpec,
    pub output_label: SecurityLabel,
}

#[derive(Debug, Clone)]
pub struct DistributedPlanEdge {
    pub from_provider: String,
    pub to_provider: String,
    pub source_label: SecurityLabel,
    pub sink_label: SecurityLabel,
    pub explicit_declassify: bool,
}

#[derive(Debug, Clone)]
pub struct AttenuatedHopAuthority {
    pub provider_ns: String,
    pub region: String,
    pub granted_caps: BTreeSet<String>,
    pub granted_scopes: BTreeSet<String>,
    pub effective_budget: BudgetSpec,
    pub hop_digest: [u8; 48],
}

/// Independently inspectable verification record for distributed plan transformations.
#[derive(Debug, Clone)]
pub struct TransformationCertificate {
    pub original_plan_digest: [u8; 48],
    pub distributed_plan_digest: [u8; 48],
    pub hop_digests: Vec<[u8; 48]>,
    pub obligations_discharged: Vec<String>,
    pub verification_scope_disclaimer: String,
    pub certificate_digest: [u8; 48],
    pub signature: Option<QuantumSignature>,
}

/// Composes, narrows, and verifies authority restrictions across all distributed hops and edges.
pub fn compose_and_verify_distributed_plan(
    parent: &ExecutionAuthority,
    original_prog: &Program,
    distributed_prog: &Program,
    hops: &[ProviderHopConstraint],
    edges: &[DistributedPlanEdge],
    residency: &DataResidencyPolicy,
    signer: Option<&IdentityKeyPair>,
) -> UepResult<(Vec<AttenuatedHopAuthority>, TransformationCertificate)> {
    let mut obligations = Vec::new();

    // 1. Distributed plan cannot introduce capabilities, providers, or write effects outside original plan/grant
    let (orig_calls, orig_refs) = inspect_program_requirements(original_prog);
    let (dist_calls, dist_refs) = inspect_program_requirements(distributed_prog);
    let orig_caps: BTreeSet<String> = orig_calls.iter().map(|c| c.cap_id.clone()).collect();

    for r in &dist_refs {
        if !orig_refs.contains(r) && !parent.ref_scopes.contains(r) {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                format!("Distributed plan introduced unauthorized ref '{}'", r),
            ));
        }
    }
    for call in &dist_calls {
        if call.effect == Effect::Write && !parent.allow_write {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                format!("Distributed plan introduced write '{}' without write grant", call.cap_id),
            ));
        }
        if !parent.authorized_providers.contains(&call.provider_ns) {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                format!("Provider '{}' outside parent authority", call.provider_ns),
            ));
        }
        if !parent.permitted_capabilities.contains(&call.cap_id) {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                format!("Capability '{}' outside parent authority", call.cap_id),
            ));
        }
        // Only same-capability or read-only decomposition within parent's explicit capability grant allowed
        if call.effect == Effect::Write && !orig_caps.contains(&call.cap_id) {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                format!(
                    "Distributed optimiser cannot synthesize new write capability '{}'",
                    call.cap_id
                ),
            ));
        }
    }
    obligations.push("OBS-1:no_capability_or_write_escalation".into());

    // 2. Per-hop attenuation & DataResidencyPolicy hard check
    let mut attenuated_hops = Vec::with_capacity(hops.len());
    let mut hop_digests = Vec::with_capacity(hops.len());
    for hop in hops {
        if !residency.allows_region(&hop.region) {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                format!(
                    "Hop '{}' in region '{}' violates DataResidencyPolicy",
                    hop.provider_ns, hop.region
                ),
            ));
        }
        if !parent.authorized_providers.contains(&hop.provider_ns) {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                format!("Hop provider '{}' outside parent authority", hop.provider_ns),
            ));
        }
        if hop.allow_write && !parent.allow_write {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                format!("Hop '{}' attempted write authority amplification", hop.provider_ns),
            ));
        }
        if !hop.allowed_caps.is_subset(&parent.permitted_capabilities) {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                format!("Hop '{}' capabilities exceed parent authority", hop.provider_ns),
            ));
        }
        if !hop.allowed_scopes.is_subset(&parent.data_scopes) {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                format!("Hop '{}' data scopes exceed parent authority", hop.provider_ns),
            ));
        }

        let effective_budget = parent.max_budget.clamp_min(&hop.max_budget);
        let hop_digest = sha384_commit(
            b"UEP-HOP-AUTH-V1",
            &[
                hop.provider_ns.as_bytes(),
                hop.region.as_bytes(),
                &parent.plan_digest,
                &effective_budget.rows.to_be_bytes(),
            ],
        );
        hop_digests.push(hop_digest);
        attenuated_hops.push(AttenuatedHopAuthority {
            provider_ns: hop.provider_ns.clone(),
            region: hop.region.clone(),
            granted_caps: hop.allowed_caps.clone(),
            granted_scopes: hop.allowed_scopes.clone(),
            effective_budget,
            hop_digest,
        });
    }
    obligations.push("OBS-2:per_hop_budget_scope_and_residency_narrowed".into());

    // 3. Information-flow non-interference across cross-provider edges
    for edge in edges {
        if edge.sink_label < edge.source_label && !edge.explicit_declassify {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                format!(
                    "Unauthorized information flow {:?} ({}) -> {:?} ({}) without explicit declassification",
                    edge.source_label, edge.from_provider, edge.sink_label, edge.to_provider
                ),
            ));
        }
    }
    obligations.push("OBS-3:cross_provider_information_flow_lattice_preserved".into());

    let orig_d = canonical_plan_digest(original_prog);
    let dist_d = canonical_plan_digest(distributed_prog);
    let cert_digest = sha384_commit(
        b"UEP-DIST-CERT-V1",
        &[&orig_d, &dist_d, &parent.plan_digest],
    );
    let sig = match signer {
        Some(kp) => Some(kp.sign(&cert_digest)?),
        None => None,
    };

    let cert = TransformationCertificate {
        original_plan_digest: orig_d,
        distributed_plan_digest: dist_d,
        hop_digests,
        obligations_discharged: obligations,
        verification_scope_disclaimer:
            "Structural authority-narrowing, residency, and information-flow obligations verified deterministically; external provider implementation behavior remains bounded by provider trust boundary."
                .into(),
        certificate_digest: cert_digest,
        signature: sig,
    };

    Ok((attenuated_hops, cert))
}
