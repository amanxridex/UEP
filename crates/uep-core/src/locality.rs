//! UEP Data Locality Optimiser (Phase 4E).
//!
//! Cost-aware execution placement across distributed providers and central UEP runtimes.
//! Hard security and `DataResidencyPolicy` constraints are ALWAYS non-negotiable bounds
//! that cannot be traded off for lower network transfer cost.

use std::collections::BTreeSet;
use std::time::Instant;

use uep_core_helpers::clamp_ratio;

use crate::error::{ErrorCode, UepError, UepResult};

mod uep_core_helpers {
    pub fn clamp_ratio(r: f64) -> f64 {
        r.clamp(0.0, 1.0)
    }
}

/// Hard jurisdictional residency policy constraining where data and computation may execute.
#[derive(Debug, Clone, Default)]
pub struct DataResidencyPolicy {
    pub allowed_regions: BTreeSet<String>,
    pub disallow_cross_region_transfer: bool,
}

impl DataResidencyPolicy {
    pub fn unrestricted() -> Self {
        Self::default()
    }

    pub fn restrict_to<I, S>(regions: I, disallow_cross_region_transfer: bool) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            allowed_regions: regions.into_iter().map(Into::into).collect(),
            disallow_cross_region_transfer,
        }
    }

    pub fn allows_region(&self, region: &str) -> bool {
        self.allowed_regions.is_empty() || self.allowed_regions.contains(region)
    }
}

/// Provider locality & pushdown capability descriptor used by the placement optimiser.
#[derive(Debug, Clone)]
pub struct ProviderLocalityProfile {
    pub namespace: String,
    pub provider_id: String,
    pub region: String,
    pub rtt_ms: f64,
    pub bandwidth_mbps: f64,
    pub compute_cost_per_1k_rows: f64,
    pub supports_filter_pushdown: bool,
    pub supports_projection_pushdown: bool,
    pub supports_aggregate_pushdown: bool,
    pub supports_semi_join: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkloadKind {
    FilterScan,
    Aggregate,
    CrossProviderJoin,
}

/// Workload cost inputs evaluated prior to execution placement.
#[derive(Debug, Clone)]
pub struct LocalityWorkload {
    pub namespace: String,
    pub operation_kind: WorkloadKind,
    pub estimated_source_rows: u64,
    pub row_bytes: u64,
    pub filter_selectivity: f64,
    pub projected_ratio: f64,
    pub join_right_rows: Option<u64>,
    pub aggregate_output_rows: Option<u64>,
    pub freshness_max_age_secs: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlacementStrategy {
    PushdownAggregateAtProvider,
    PushdownFilterAndProjectAtProvider,
    SemiJoinAtLargerSource,
    RuntimeCentralizedTransfer,
}

/// Deterministic placement decision along with measured planning overhead.
#[derive(Debug, Clone)]
pub struct LocalityDecision {
    pub selected_provider_id: String,
    pub selected_region: String,
    pub strategy: PlacementStrategy,
    pub estimated_wire_bytes_raw: u64,
    pub estimated_wire_bytes_optimised: u64,
    pub wire_savings_ratio: f64,
    pub estimated_latency_ms: f64,
    pub planning_overhead_us: u64,
    pub rationale: String,
}

/// Selects the minimum-cost compliant placement strategy across candidate endpoints.
pub fn optimise_placement(
    workload: &LocalityWorkload,
    candidates: &[ProviderLocalityProfile],
    residency: &DataResidencyPolicy,
    runtime_region: &str,
) -> UepResult<LocalityDecision> {
    let t0 = Instant::now();
    if candidates.is_empty() {
        return Err(UepError::new(
            ErrorCode::ProviderError,
            format!("No locality candidates available for '{}'", workload.namespace),
        ));
    }

    let raw_bytes = workload.estimated_source_rows.saturating_mul(workload.row_bytes.max(1));
    let sel = clamp_ratio(workload.filter_selectivity);
    let proj = clamp_ratio(workload.projected_ratio).max(0.05);

    let mut best: Option<(f64, LocalityDecision)> = None;
    let mut rejected_residency = 0usize;

    for cand in candidates {
        if !residency.allows_region(&cand.region) {
            rejected_residency += 1;
            continue;
        }
        if residency.disallow_cross_region_transfer
            && !residency.allows_region(runtime_region)
            && cand.region != runtime_region
        {
            rejected_residency += 1;
            continue;
        }

        let (strategy, opt_bytes, compute_ms) = match workload.operation_kind {
            WorkloadKind::Aggregate if cand.supports_aggregate_pushdown => {
                let agg_rows = workload.aggregate_output_rows.unwrap_or(16).max(1);
                let out_b = agg_rows.saturating_mul(64);
                let c_ms = (workload.estimated_source_rows as f64 / 1000.0)
                    * cand.compute_cost_per_1k_rows
                    * 0.15;
                (PlacementStrategy::PushdownAggregateAtProvider, out_b, c_ms)
            }
            WorkloadKind::CrossProviderJoin if cand.supports_semi_join => {
                let key_rows = workload
                    .join_right_rows
                    .unwrap_or((workload.estimated_source_rows as f64 * sel) as u64)
                    .max(1);
                let semi_bytes = key_rows.saturating_mul(32)
                    + ((workload.estimated_source_rows as f64 * sel) as u64)
                        .saturating_mul((workload.row_bytes as f64 * proj) as u64);
                let out_b = semi_bytes.min(raw_bytes);
                let c_ms = (workload.estimated_source_rows as f64 / 1000.0)
                    * cand.compute_cost_per_1k_rows
                    * 0.3;
                (PlacementStrategy::SemiJoinAtLargerSource, out_b, c_ms)
            }
            _ if cand.supports_filter_pushdown || cand.supports_projection_pushdown => {
                let f = if cand.supports_filter_pushdown { sel } else { 1.0 };
                let p = if cand.supports_projection_pushdown { proj } else { 1.0 };
                let out_b = ((raw_bytes as f64) * f * p).max(64.0) as u64;
                let c_ms = (workload.estimated_source_rows as f64 / 1000.0)
                    * cand.compute_cost_per_1k_rows
                    * 0.2;
                (PlacementStrategy::PushdownFilterAndProjectAtProvider, out_b, c_ms)
            }
            _ => {
                let c_ms = (workload.estimated_source_rows as f64 / 1000.0)
                    * cand.compute_cost_per_1k_rows;
                (PlacementStrategy::RuntimeCentralizedTransfer, raw_bytes, c_ms)
            }
        };

        let bw_bytes_per_ms = (cand.bandwidth_mbps.max(1.0) * 1_000_000.0) / 8_000.0;
        let xfer_ms = (opt_bytes as f64) / bw_bytes_per_ms;
        let region_penalty = if cand.region == runtime_region { 0.0 } else { 5.0 };
        let est_latency = cand.rtt_ms + xfer_ms + compute_ms + region_penalty;

        let savings = if raw_bytes > 0 {
            1.0 - (opt_bytes as f64 / raw_bytes as f64)
        } else {
            0.0
        };
        let decision = LocalityDecision {
            selected_provider_id: cand.provider_id.clone(),
            selected_region: cand.region.clone(),
            strategy,
            estimated_wire_bytes_raw: raw_bytes,
            estimated_wire_bytes_optimised: opt_bytes,
            wire_savings_ratio: savings.max(0.0),
            estimated_latency_ms: est_latency,
            planning_overhead_us: 0,
            rationale: format!(
                "Selected {} ({}) via {:?}: reduced wire payload {} -> {} bytes (est {:.2} ms)",
                cand.provider_id, cand.region, strategy, raw_bytes, opt_bytes, est_latency
            ),
        };

        if best.as_ref().map_or(true, |(score, _)| est_latency < *score) {
            best = Some((est_latency, decision));
        }
    }

    let elapsed_us = t0.elapsed().as_micros() as u64;
    match best {
        Some((_, mut dec)) => {
            dec.planning_overhead_us = elapsed_us.max(1);
            Ok(dec)
        }
        None => Err(UepError::new(
            ErrorCode::PermissionDenied,
            format!(
                "Data residency policy blocked all {} provider candidates for '{}'",
                rejected_residency, workload.namespace
            ),
        )),
    }
}
