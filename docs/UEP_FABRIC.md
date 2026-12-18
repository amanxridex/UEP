# UEP Fabric (`crates/uep-transport/src/fabric.rs`)

**Distributed multi-provider routing, active Hybrid PQ mTLS health probing, backpressure, data residency enforcement, and safe failover.**

## Capabilities & Controls
- **Provider Health & Availability**: Active `ControlHealth (0x21)` probes over `MtlsConnectionPool` (`probe_health_mtls`) track consecutive failures and mark unhealthy nodes out of rotation.
- **Data Residency Hard Gate**: `DataResidencyPolicy` enforces jurisdictional constraints (`allowed_regions`, `disallow_cross_region_transfer`) prior to node selection; faster out-of-region replicas cannot be chosen if policy forbids that jurisdiction.
- **Bounded Parallelism & Backpressure**: Enforces per-endpoint `max_inflight`; saturated pools return `BudgetExceeded` (`retryable = true`) rather than exhausting threads/sockets.
- **Safe Failover**: Idempotent reads automatically fail over to healthy compliant replicas when an endpoint crashes or fails transport (`failover_recoveries` telemetry); non-idempotent writes (`Effect::Write`, `idempotent = false`) are **never** blindly retried on uncertain failure.
- **Zero Consensus Overhead**: Coordinator maintains eventual availability state without introducing heavy consensus protocols unless strong replicated-state consistency requires them.
