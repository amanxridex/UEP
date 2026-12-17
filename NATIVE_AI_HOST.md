# UEP Native AI Host (`NATIVE_AI_HOST.md`)

**Crate:** `crates/uep-host` ([lib.rs](file:///c:/Users/User/UEP/crates/uep-host/src/lib.rs), [config.rs](file:///c:/Users/User/UEP/crates/uep-host/src/config.rs), [inference_local.py](file:///c:/Users/User/UEP/crates/uep-host/inference_local.py))  
**Independence:** Zero dependency on MCP, Cloudflare Code Mode, OpenAI Agents SDK, Google A2A, LangChain, JSON-RPC, or OpenAPI. Any model capable of emitting compact structured text (`UEP-ASG`, `Cognitive vNext`, `PatternCall`, or canonical `UEP v0.1`) executes natively without proprietary function-calling schemas.

---

## 1. Eight-Step Model-to-UEP Conversational Loop (`UepNativeHost::run_turn`)

1. **Natural-Language User Input:** Caller submits plain-language request + `HostTurnOptions`.
2. **Budgeted Capability Discovery (`discover_authorized`):** Host calls `DiscoverRequest` under the active caller session and trims visible signatures strictly to `schema_token_budget`.
3. **Model-Agnostic Instruction Generation (`InferenceBackend::generate_instruction`):** Sends capability context cleanly to either:
   - `SubprocessInferenceBackend` (offline CPU HuggingFace weights via stdio pipes — no internet / API keys required), or
   - `HttpInferenceBackend` (standard HTTP/1.1 endpoint with bearer key sourced solely from `api_key_env`).
4. **Deterministic Compiler & Pattern Validation (`lower_model_instruction`):**
   - Resolves pre-registered parameterized `{"op":"pattern",...}` via privilege-free `PatternIntelligenceStore`, or compiles `CognitiveVNext` (`CognitiveCompiler`), or `UEP-ASG 0.4` (`UniversalIntentCompiler`) + `parse_program`.
5. **Human Approval & ML-DSA-65 ExecutionAuthority (`ApprovalGate`):**
   - Walks the compiled AST; if *any* `Effect::Write` operation is present, consults `ApprovalGate::request_approval`. Default `DenyWritesGate` fails closed; callers provide `CallbackApprovalGate` for interactive/operator approval.
   - Issues canonical `plan_digest`-bound `ExecutionAuthority` signed with `ML-DSA-65`.
6. **Runtime Execution & Deterministic Recovery (`execute_with_recovery`):**
   - Dispatches `execute_with_quantum_guard` (embedded) or remote TCP / PQ mTLS client, verifying signed `ExecutionReceipt` + `MerkleAuditLog`.
   - On transient provider failures, consults `ExecutionRecoveryPlanner` (retries idempotent read faults automatically; refuses blind uncertain writes).
7. **Adaptive Context Shaping & Persistent `@ref` Retention (`AdaptiveContextEngine`):**
   - Captures large table results as encrypted `@ref` handles (`created_refs`) while emitting bounded compact `ResultContract`s with incremental `context_fingerprint` tracking.
8. **Grounded Final Answer (`InferenceBackend::synthesize_answer`):**
   - Passes ONLY compact result text + execution provenance back to the model for concise natural-language synthesis.

---

## 2. Canonical `uep.toml` Project Configuration Schema

TOML was selected over JSON (allows comments and avoids brittle trailing commas) and over YAML (unambiguous scalar types without Norway-problem booleans or parser gadgets). Parsed and validated in pure Rust ([config.rs](file:///c:/Users/User/UEP/crates/uep-host/src/config.rs)):

- `[runtime]`: `identity`, `tenant`, `listen_addr`, `max_connections`, `max_queued_jobs`, `worker_threads`
- `[registry]`: `endpoint`, `sync_interval_ms`
- `[security]`: `profile` (`UEP-PQ-Standard` / `UEP-PQ-Hybrid` / `UEP-PQ-HighAssurance`), `require_pq_kx`, `require_pq_app_identity`, `cert_dir`, `min_policy_version`, `hmac_secret_env`
- `[budgets]`: `tokens`, `ops`, `ms`, `bytes`, `rows`, `context_max_tokens`, `context_max_rows`, `offload_threshold_rows`
- `[logging]`: `level`, `audit_log_path`, `redact_sensitive` (`true` mandatory)
- `[[providers]]`: `name`, `namespace`, `kind`, `endpoint`, `scopes`

**Secret Hygiene Enforcement:** Literal credentials (`api_key`, `password`, `private_key`, `secret_key`, `token`, or embedded key prefixes) inside `uep.toml` are rejected with `UEP-E301` (`PermissionDenied`). Runtime secrets resolve strictly from environment variables (e.g. `hmac_secret_env`).

CLI validation & interactive invocation:

```powershell
target\release\uep-cli.exe init .\demo_app
target\release\uep-cli.exe config-validate .\demo_app\uep.toml
target\release\uep-cli.exe host --ask "Summarize 10k events in events_10k by region keeping a 60s persistent reference and compute cnt and sum:revenue."
```

---

## 3. Observed End-to-End Verification (`phase7a_native_host_tests.rs`)

- **Real Open-Weight Local Execution (`Qwen/Qwen2.5-0.5B-Instruct` via `inference_local.py`):**
  - Generated vNext instruction: `{ "op": "ref_agg", "target": "events_10k", "ttl": 60, "by": ["region"], "agg": ["cnt", "sum:revenue"] }`
  - Lowered canonical UEP script: `r = read ds.load(name="events_10k") | keep(ttl=60); return r | group(by=[region]) | agg(cnt=count(), total=sum(revenue))`
  - Created persistent opaque reference `ref_...` + exact regional table (`APAC 3333 / 198330.0`, `EU 3334 / 198373.0`, `NA 3333 / 198297.0`), verified `ExecutionReceipt`, `4 passed, 0 failed` across all Phase 7A suite tests (`test_phase7a_canonical_toml_config_and_secret_rejection`, `test_phase7a_host_transient_read_recovery`, `test_phase7a_http_host_8_step_write_approval_and_pattern_reuse`, `test_phase7a_real_qwen25_local_inference_end_to_end`).
