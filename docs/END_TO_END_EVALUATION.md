# UEP End-to-End Application Evaluation (`END_TO_END_EVALUATION.md`)

**Test Harness:** [`phase7b_e2e_workbench_tests.rs`](file:///c:/Users/User/UEP/crates/uep-app/tests/phase7b_e2e_workbench_tests.rs)  
**Command:** `$env:UEP_REQUIRE_LIVE_INFRA = "1"; cargo test -p uep-app --test phase7b_e2e_workbench_tests -- --nocapture`

---

## 1. Live System Topology Executed

All components ran simultaneously against real synthetic IP compliance data (`acme` tenant; zero production Women's IP Alliance data):

- **Host & Authority:** `UepNativeHost` (`uep-host`) issuing `ML-DSA-65` plan-bound `ExecutionAuthority` + verifying `ExecutionReceipt` + enforcing human `ApprovalGate`
- **Database:** Portable **PostgreSQL 16.4** (`pg.insert`, `pg.query`, `pg.aggregate` pushdown over TCP/SCRAM-SHA-256)
- **Object Storage:** Portable **RustFS S3 v1.0.7** (`obj.create_bucket`, `obj.enable_versioning`, `obj.put`, `obj.list_versions`)
- **Filesystem:** Real Windows NTFS (`fs.write_text`, `fs.index`, `fs.search`, `../../Windows/...` sandbox block)
- **Application Provider:** Native `IpWorkbenchApp` (`workbench.list_filings`) + `DatasetProvider` (`events_10k`) + `TransientFeedProvider` (fault-injected)
- **Inference Backends:** Local HTTP completion server + offline local **`Qwen/Qwen2.5-0.5B-Instruct`** (`crates/uep-host/inference_local.py`)

---

## 2. Workflow Coverage & Measured Execution Metrics (`71.08 s` Live Suite)

| Workflow ID | Scenario Tested | Enforcement / Subsystem | Outcome |
|---|---|---|---|
| **WF1** | Write signed compliance docket note on NTFS (`fs.write_text`) | `CallbackApprovalGate` (`Approved`) + `SandboxedFsProvider` | **Passed** |
| **WF9** | Reject sensitive DB insert when human approval missing | `DenyWritesGate` pre-execution gate | **Blocked (`PermissionDenied`)** |
| **WF2** | Human-approved DB insert (`pg.insert`) on live **PostgreSQL 16.4** | `ExecutionAuthority` (`allow_write=true`) + PGv3 | **Passed** |
| **WF3** | Parallel cross-provider match (`pg.query` + `fs.index` -> `fs.search`) | DAG worker pool + dependency ordering | **Passed** |
| **WF4** | Parameterized Postgres pattern reuse (`p_pg_jur`) | `PatternIntelligenceStore` (privilege-free) | **Passed** |
| **WF6** | Server-side Postgres aggregate (`SUM(fee) = 1850`) | `pg.aggregate` pushdown | **Passed (`1850`)** |
| **WF5** | Versioned document write + change listing on live **RustFS S3** | AWS SigV4 + S3 `<ListVersionsResult>` | **Passed (`acme/EP-2026-001.txt`)** |
| **WF7** | Reject filesystem path traversal (`../../Windows/...`) | Static/FS canonicalization gate (`UEP-E501`) | **Blocked (`UEP-E501`)** |
| **WF8** | Recover transparently from temporary read provider error | `ExecutionRecoveryPlanner` (`RetryWithBackoff`) | **Recovered (`gazette_sync_ok:EU`)** |
| **WF10** | Filtered native workbench record query (`workbench.list_filings`) | Bounded `ResultContract` | **Passed (`EP-2026-001`)** |
| **WF11** | Live **`Qwen/Qwen2.5-0.5B-Instruct`** natural-language `events_10k` ref+agg | `CognitiveCompiler` -> `@ref` offload + group/sum | **Passed (`ref_cce40066ae666b9e4f341ca528ecdf0b`)** |

**Captured Totals (`test_phase7b_end_to_end_workbench_11_workflows_live_infra`):**
- `pg_live = true`, `s3_live = true`, `1 passed, 0 failed` in `71.08 s`
- Live `Qwen/Qwen2.5-0.5B-Instruct` turn: `in_tokens = 802`, `out_tokens = 125`, `inference_ms = 46,415 ms`, `runtime_exec_ms = 287 ms`
- Aggregate recorded tokens across all 11 HTTP + Qwen2.5 turns: **`2,943` tokens**.
