//! UEP Fabric Distributed Control & Execution Plane (Phase 4E).
//!
//! Coordinates multi-provider / multi-region execution with:
//! - Live Hybrid PQ mTLS health probing (`MSG_CONTROL_HEALTH` / `Ping`)
//! - `DataResidencyPolicy` jurisdictional routing enforcement
//! - Data-locality cost-aware node selection (`uep_core::locality`)
//! - Bounded inflight backpressure per provider endpoint
//! - Automatic failover for idempotent operations (writes are never blindly retried)

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use uep_core::ast::Effect;
use uep_core::authority::ExecutionAuthority;
use uep_core::capability::CapabilitySpec;
use uep_core::error::{ErrorCode, UepError, UepResult};
use uep_core::locality::{
    optimise_placement, DataResidencyPolicy, LocalityDecision, LocalityWorkload,
    ProviderLocalityProfile,
};
use uep_core::protocol::CodecKind;
use uep_core::value::Value;
use uep_core::wire::{WireEnvelope, WireMessage};

use crate::tls::{MtlsConnectionPool, TransportSecurityReport, UepCertRole};
use crate::{invoke_remote_authorized_mtls, FrameTransport};

#[derive(Debug, Clone)]
pub struct FabricNode {
    pub node_id: String,
    pub namespace: String,
    pub region: String,
    pub endpoint_addr: String,
    pub san_dns: String,
    pub max_inflight: usize,
    pub active_inflight: usize,
    pub healthy: bool,
    pub consecutive_failures: u32,
    pub locality: ProviderLocalityProfile,
    pub capabilities: Vec<CapabilitySpec>,
}

#[derive(Debug, Clone, Default)]
pub struct FabricTelemetry {
    pub total_routed: u64,
    pub failover_recoveries: u64,
    pub residency_rejections: u64,
    pub backpressure_rejections: u64,
    pub health_probes_ok: u64,
    pub health_probes_failed: u64,
}

#[derive(Debug, Clone)]
pub struct FabricExecutionOutcome {
    pub value: Value,
    pub executed_node_id: String,
    pub executed_region: String,
    pub security_report: TransportSecurityReport,
    pub pool_reused: bool,
    pub placement: LocalityDecision,
    pub failover_attempts: usize,
}

pub struct FabricCoordinator {
    runtime_region: String,
    nodes: Arc<Mutex<BTreeMap<String, FabricNode>>>,
    telemetry: Arc<Mutex<FabricTelemetry>>,
}

impl FabricCoordinator {
    pub fn new(runtime_region: impl Into<String>) -> Self {
        Self {
            runtime_region: runtime_region.into(),
            nodes: Arc::new(Mutex::new(BTreeMap::new())),
            telemetry: Arc::new(Mutex::new(FabricTelemetry::default())),
        }
    }

    pub fn register_node(&self, node: FabricNode) -> UepResult<()> {
        let mut g = self
            .nodes
            .lock()
            .map_err(|_| UepError::new(ErrorCode::ProviderError, "Fabric lock poisoned"))?;
        g.insert(node.node_id.clone(), node);
        Ok(())
    }

    pub fn set_node_health(&self, node_id: &str, healthy: bool) -> UepResult<()> {
        let mut g = self
            .nodes
            .lock()
            .map_err(|_| UepError::new(ErrorCode::ProviderError, "Fabric lock poisoned"))?;
        let node = g.get_mut(node_id).ok_or_else(|| {
            UepError::new(ErrorCode::ProviderError, format!("Unknown fabric node '{}'", node_id))
        })?;
        node.healthy = healthy;
        if healthy {
            node.consecutive_failures = 0;
        }
        Ok(())
    }

    pub fn telemetry(&self) -> FabricTelemetry {
        self.telemetry
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Actively probes a registered node over Hybrid PQ mTLS (`WireMessage::ControlHealth`).
    pub fn probe_health_mtls(&self, node_id: &str, pool: &MtlsConnectionPool) -> UepResult<bool> {
        let (addr, san, tenant) = {
            let g = self
                .nodes
                .lock()
                .map_err(|_| UepError::new(ErrorCode::ProviderError, "Fabric lock poisoned"))?;
            let n = g.get(node_id).ok_or_else(|| {
                UepError::new(ErrorCode::ProviderError, format!("Unknown node '{}'", node_id))
            })?;
            (n.endpoint_addr.clone(), n.san_dns.clone(), None::<String>)
        };

        let probe_ok = (|| -> UepResult<bool> {
            let (mut conn, _reused) = pool.checkout(
                &addr,
                &san,
                Some(UepCertRole::Provider),
                tenant,
                Some(node_id.to_string()),
            )?;
            conn.send_envelope(
                &WireEnvelope {
                    correlation_id: 991,
                    msg: WireMessage::ControlHealth,
                },
                CodecKind::UbfV2,
            )?;
            match conn.recv_envelope()? {
                Some(WireEnvelope {
                    msg: WireMessage::ControlAck { accepted, .. },
                    ..
                }) => {
                    pool.checkin(&addr, &san, conn);
                    Ok(accepted)
                }
                _ => Ok(false),
            }
        })();

        let healthy = probe_ok.unwrap_or(false);
        if let Ok(mut g) = self.nodes.lock() {
            if let Some(n) = g.get_mut(node_id) {
                n.healthy = healthy;
                if healthy {
                    n.consecutive_failures = 0;
                } else {
                    n.consecutive_failures += 1;
                }
            }
        }
        if let Ok(mut t) = self.telemetry.lock() {
            if healthy {
                t.health_probes_ok += 1;
            } else {
                t.health_probes_failed += 1;
            }
        }
        Ok(healthy)
    }

    /// Routes and executes a capability across healthy, residency-compliant fabric nodes over Hybrid PQ mTLS,
    /// using data-locality optimization and automatic failover for idempotent operations.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_with_failover_mtls(
        &self,
        workload: &LocalityWorkload,
        cap_id: &str,
        args: BTreeMap<String, Value>,
        effect: Effect,
        idempotent: bool,
        residency: &DataResidencyPolicy,
        principal_id: &str,
        tenant_id: &str,
        authority: &ExecutionAuthority,
        pool: &MtlsConnectionPool,
    ) -> UepResult<FabricExecutionOutcome> {
        let mut excluded: Vec<String> = Vec::new();
        let mut attempts = 0usize;

        loop {
            let (selected_node, candidates_profiles) = {
                let mut g = self.nodes.lock().map_err(|_| {
                    UepError::new(ErrorCode::ProviderError, "Fabric lock poisoned")
                })?;

                let matching: Vec<&FabricNode> = g
                    .values()
                    .filter(|n| {
                        n.namespace == workload.namespace
                            && n.healthy
                            && !excluded.contains(&n.node_id)
                            && (n.capabilities.is_empty()
                                || n.capabilities.iter().any(|c| c.id == cap_id))
                    })
                    .collect();

                if matching.is_empty() {
                    return Err(UepError::new(
                        ErrorCode::ProviderError,
                        format!(
                            "No healthy fabric nodes remaining for '{}' (failover attempts: {})",
                            workload.namespace, attempts
                        ),
                    ));
                }

                let profiles: Vec<ProviderLocalityProfile> = matching
                    .iter()
                    .filter(|n| n.active_inflight < n.max_inflight)
                    .map(|n| n.locality.clone())
                    .collect();

                if profiles.is_empty() {
                    if let Ok(mut t) = self.telemetry.lock() {
                        t.backpressure_rejections += 1;
                    }
                    return Err(UepError::new(
                        ErrorCode::BudgetExceeded,
                        format!(
                            "All healthy fabric endpoints for '{}' reached max_inflight capacity",
                            workload.namespace
                        ),
                    )
                    .with_retryable(true));
                }

                let decision = match optimise_placement(
                    workload,
                    &profiles,
                    residency,
                    &self.runtime_region,
                ) {
                    Ok(d) => d,
                    Err(e) => {
                        if e.code == ErrorCode::PermissionDenied {
                            if let Ok(mut t) = self.telemetry.lock() {
                                t.residency_rejections += 1;
                            }
                        }
                        return Err(e);
                    }
                };

                let chosen_id = decision.selected_provider_id.clone();
                let node_clone = g.get_mut(&chosen_id).map(|n| {
                    n.active_inflight += 1;
                    n.clone()
                });
                (node_clone.expect("chosen exists"), decision)
            };

            let invoke_res = invoke_remote_authorized_mtls(
                &selected_node.endpoint_addr,
                &selected_node.san_dns,
                &selected_node.node_id,
                Some(tenant_id),
                pool,
                cap_id,
                args.clone(),
                principal_id,
                tenant_id,
                authority,
            );

            // Release inflight slot immediately
            if let Ok(mut g) = self.nodes.lock() {
                if let Some(n) = g.get_mut(&selected_node.node_id) {
                    n.active_inflight = n.active_inflight.saturating_sub(1);
                }
            }

            match invoke_res {
                Ok((val, sec_rep, reused)) => {
                    if let Ok(mut t) = self.telemetry.lock() {
                        t.total_routed += 1;
                        if attempts > 0 {
                            t.failover_recoveries += 1;
                        }
                    }
                    return Ok(FabricExecutionOutcome {
                        value: val,
                        executed_node_id: selected_node.node_id,
                        executed_region: selected_node.region,
                        security_report: sec_rep,
                        pool_reused: reused,
                        placement: candidates_profiles,
                        failover_attempts: attempts,
                    });
                }
                Err(err) => {
                    if let Ok(mut g) = self.nodes.lock() {
                        if let Some(n) = g.get_mut(&selected_node.node_id) {
                            n.consecutive_failures += 1;
                            n.healthy = false;
                        }
                    }
                    // Safety rule: NEVER retry non-idempotent writes on uncertain transport outcome!
                    if effect == Effect::Write && !idempotent {
                        return Err(err);
                    }
                    if !err.retryable && err.code != ErrorCode::ProviderError {
                        return Err(err);
                    }
                    excluded.push(selected_node.node_id);
                    attempts += 1;
                }
            }
        }
    }
}
