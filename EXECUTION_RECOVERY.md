# Deterministic Execution Recovery (`EXECUTION_RECOVERY.md`)

**UEP Execution Recovery** resolves transient or lineage-recoverable errors inside the runtime (`uep-core::recovery::ExecutionRecoveryPlanner`) without redundant LLM round-trips—while refusing unsafe retries or implicit permission broadening.

---

## Recovery Matrix

| Error Condition | Recovery Action | Hard Safety Rule |
| :--- | :--- | :--- |
| Security / Crypto / Downgrade / Replay / Sandbox faults | **`FailClosed`** | Never suppressed, retried, or substituted |
| Transient `Timeout` / `ProviderError` on `Read` or `idempotent=true` | **`RetryWithBackoff`** | Exponential bounded backoff |
| Uncertain failure on non-idempotent `Effect::Write` | **`RequireModelOrApproval`** | **Never blindly retried** (prevents double mutation) |
| Expired `@ref` with pure `Effect::Read` authorized provenance | **`ReacquireReadOnlyReference`** | Only if every step is `Read` and caller still holds all scopes |
| Failed read capability with equivalent authorized read alternative | **`SubstituteAuthorizedReadCapability`** | Exact return type + caller scope check; never picks `Write` |
| Budget exhausted or cancelled | **`RequireModelOrApproval`** | Surfaces partial checkpoint status |
