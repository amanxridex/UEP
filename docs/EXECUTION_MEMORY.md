# UEP Execution Memory (`EXECUTION_MEMORY.md`)

**UEP Execution Memory** stores canonical, parameterized UEP plans for safe reuse across recurring workflows—eliminating repeated LLM instruction generation without creating cached privilege escalations.

---

## Security & Freshness Rules

1. **Zero Cached Authority:** Stored plans confer **zero permissions**. Every `resolve_for_reuse()` call checks live `Principal` scopes and effects against the live `CapabilityRegistry`.
2. **Tenant Isolation:** Entries are strictly keyed by `(tenant_id, plan_id)`. Cross-tenant access fails immediately with `PermissionDenied`.
3. **Capability-Version Invalidation:** Stored plans record each dependency's content-addressed `cap_digest`. Any schema, scope, or effect update on the provider immediately invalidates affected cached plans (`ValidationError`).
4. **Policy & Freshness Floors:** Stale TTLs and outdated `policy_version` entries are rejected fail-closed.
5. **Typed Parameters:** Runtime inputs are verified against `param_types` (`UepType::is_compatible_with`) prior to execution.
