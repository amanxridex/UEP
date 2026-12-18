# UEP Execution Pattern Intelligence (`EXECUTION_PATTERNS.md`)

**Status:** Implemented in [exec_memory.rs](file:///c:/Users/User/UEP/crates/uep-core/src/exec_memory.rs) (`PatternIntelligenceStore` extending `ExecutionMemory`); formally modeled in [UEPQuantumGuard.tla](file:///c:/Users/User/UEP/formal/UEPQuantumGuard.tla) (`Inv16_PatternReuseHasNoAmbientPrivilege`); verified in [phase5_cognitive_context_tests.rs](file:///c:/Users/User/UEP/crates/uep-core/tests/phase5_cognitive_context_tests.rs) & [phase5e_adversarial_security_tests.rs](file:///c:/Users/User/UEP/crates/uep-core/tests/phase5e_adversarial_security_tests.rs).

---

## 1. Privilege-Free Parameterised Pattern Architecture

Recurring AI-to-software tasks frequently repeat the same capability DAG while varying only filter constants or row limits. `PatternIntelligenceStore` captures validated templates separately from ambient privileges:

1. **Canonical Structural Fingerprinting (`structural_fingerprint`):** Computes a domain-separated SHA-384 tag (`UEP-PAT-FP-v1`) over `(intent_tag, capability_ids, whitespace-normalized template)` independent of concrete runtime arguments.
2. **Strict Tenant & Policy Isolation:** Templates are partitioned by `(tenant_id, pattern_id)`. Cross-tenant resolution returns `ErrorCode::PermissionDenied`; bumped `min_policy_version` invalidates stale templates cleanly.
3. **Zero Ambient Authority:** Every `instantiate_authorised` call independently re-verifies every dependency in live `CapabilityRegistry`, verifies unchanged `Effect` (read vs write), and enforces `PermissionEngine::check_capability(principal, spec)`.
4. **Typed Literal Escaping (`format_safe_pattern_literal`):** Validates every parameter against declared `UepType` (`Int`, `Float`, `Bool`, `Text`) and rejects `"`, `\n`, `\r`, and `\` inside text parameters so user arguments cannot inject AST statements or pipes.
5. **Statistical Cost Routing (`suggest_by_intent`):** Tracks `reuse_count` and rolling `mean_elapsed_ms` per template within the authorized tenant to rank lowest-latency recurring patterns.

---

## 2. Token Reduction on Recurring Workloads

On 104 fresh Phase 5 tasks tokenized with `Qwen/Qwen2.5-0.5B-Instruct`, warm pattern invocation (`uep_pattern_warm`: `{"op":"pattern","id":...,"params":{...}}`) consumed an average **`67.6` total estimated tokens** (payload `25.64` + `42` pattern-ID header) versus **`989.0` tokens** for `mcp_trad` (`-93.2%`) and **`255.9` tokens** for `codemode` (`-73.6%`).
