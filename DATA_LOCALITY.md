# UEP Data Locality Optimisation (`crates/uep-core/src/locality.rs`)

**Cost-aware execution placement selecting provider-local pushdown strategies without weakening security or data residency constraints.**

## Cost Model & Strategies
Evaluates each residency-compliant `ProviderLocalityProfile` across:
- Source volume (`estimated_source_rows * row_bytes`), filter selectivity, projection ratio, RTT, link bandwidth (`bandwidth_mbps`), and provider CPU cost.
- Selects optimal `PlacementStrategy`:
  - `PushdownAggregateAtProvider`: executes `COUNT`/`SUM`/`GROUP BY` inside the database/provider (e.g., 1,000,000 rows × 128 B = `128 MB` raw -> `768 B` summary, >99.99% wire savings).
  - `SemiJoinAtLargerSource`: ships only join keys rather than full multi-table records across providers.
  - `PushdownFilterAndProjectAtProvider`: evaluates predicates and column projections close to storage.
  - `RuntimeCentralizedTransfer`: fallback when pushdown is unsupported.
- Measures and returns `planning_overhead_us` alongside estimated latency and byte savings so planning cost remains audited.
