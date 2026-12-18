# UEP Cryptographic Execution Authority (`EXECUTION_AUTHORITY.md`)

**UEP Cryptographic Execution Authority (CEA)** binds every privileged or audited execution request directly to its exact compiled execution plan and permitted boundaries using post-quantum digital signatures (**ML-DSA-65 / ML-DSA-87 / SLH-DSA / Hybrid**).

---

## 1. Security Problem Solved

Transport encryption alone only protects packets on the wire. In an AI agent ecosystem:
1. A prompt-injected model could modify its generated script to switch `read` to `write` or invoke an unapproved capability.
2. A compromised intermediate proxy could replay an authorized write request.
3. A runtime could drift from caller policy unless providers independently enforce the authorization envelope.

CEA ensures **the LLM can never escalate its own authority by modifying its instructions**, because changing even one literal, effect keyword, capability name, or pipe stage alters `plan_digest`.

---

## 2. Bound Fields (`ExecutionAuthority`)

| Field | Purpose |
| :--- | :--- |
| `version` | Authority schema version (`1`) |
| `request_id` | Correlation identifier bound into receipts and audit logs |
| `client_id` & `tenant_id` | Authenticated caller & multi-tenant isolation boundary |
| `plan_digest` | Canonical SHA-384 digest over parsed AST statements, effects, capabilities, inputs, pipes, and budgets |
| `authorized_providers` | Explicit allow-list of provider namespaces |
| `permitted_capabilities` | Explicit allow-list of capability IDs |
| `allow_read` / `allow_write` | Explicit separation of read vs state-mutating write effects |
| `data_scopes` | Required capability permission scopes |
| `ref_scopes` | Permitted `@ref(...)` handles (preventing unapproved reference substitution) |
| `max_budget` | Monotonic resource ceiling (`tokens`, `ops`, `ms`, `bytes`, `rows`) |
| `requires_approval` / `approved_by` | Explicit human/policy approval requirement for sensitive mutations |
| `issued_at` / `expires_at` | Strict validity window |
| `policy_version` | Policy epoch floor preventing stale permission reuse |
| `replay_nonce` | 256-bit OS CSPRNG single-use nonce enforced on writes & approved requests |
| `issuer_pub_key` & `signature` | Post-quantum signature over domain-separated digest `UEP-EXEC-AUTH-v1` |

---

## 3. Enforcement Rules

1. **Pinned Issuer Trust:** Runtimes and providers verify `issuer_pub_key == pinned_authority_key` *before* checking the signature. Self-signed tokens are rejected with `Unauthenticated`.
2. **AST Plan Integrity:** `canonical_plan_digest(program)` hashes the normalized AST without source spans. Any mismatch against `authority.plan_digest` aborts immediately with `PermissionDenied`.
3. **Independent Runtime + Provider Verification:** Both `UepRuntime` and remote `ProviderServer` validate `authorize_capability_call(provider_ns, cap_id, effect, required_scopes)`. Even a compromised runtime cannot force an honest provider to execute an unauthorized write.
4. **Monotonic Delegation Restriction:** `ExecutionAuthority::delegate_restricted(...)` permits narrowing scopes, budgets, providers, and TTLs for sub-workflows while rejecting any attempt to widen capabilities, escalate `read` to `write`, switch tenants, or extend `expires_at`.
5. **Write Replay Protection:** Any plan executing an `Effect::Write` operation (or flagged `requires_approval`) consumes `replay_nonce` inside `ReplayCache`, rejecting replayed requests with `UEP-E305 (ReplayDetected)`.
