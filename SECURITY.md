# UEP Security & Threat Model

## 1. Security Philosophy

UEP assumes the **caller instructions may come from an untrusted or prompt-injected LLM**. Security boundaries therefore **must live inside the UEP Runtime**, never inside prompt instructions or LLM self-restraint.

---

## 2. Trust Boundaries

```text
[ Untrusted / Semi-Trusted LLM & Client ]
        │  (UEP Script + Scoped Credential)
        ▼
=== Trust Boundary 1: Authentication & Static Policy Gate ===
  - Validate Principal credential & granted scopes
  - Parse & Type-check script (reject malformed input early)
  - Verify read/write effect declarations match capability metadata
  - Verify principal holds scopes for every referenced capability
  - Clamp script budget against tenant security ceiling
        │
        ▼
=== Trust Boundary 2: Runtime Execution & Reference Isolation ===
  - Enforce atomic op, row, byte, token, and wall-clock budgets
  - Enforce principal ownership + scope taint on all Ref<T> handles
  - Prevent arbitrary code execution (no eval, no unbounded loops)
        │
        ▼
=== Trust Boundary 3: Provider Sandboxes ===
  - fs provider: Canonicalize paths and confine strictly to root dir
  - memdb/ds: Parameterized structured filters (no raw SQL injection)
```

---

## 3. Threat Matrix & Mitigations

| Threat | Attack Vector | UEP Phase 1 Mitigation |
| :--- | :--- | :--- |
| **Privilege Escalation via Prompt Injection** | Injected text tricks LLM into calling `write memdb.delete(...)` or `fs.write_text(...)`. | Mandatory `write` keyword + static pre-execution `PermissionEngine` check against principal scopes. Unauthorized scripts fail at validation (`UEP-E301`) before any wave runs. |
| **Capability Enumeration** | Caller probes `Discover` to learn admin/privileged tool names. | `Discover` filters capabilities by caller `granted_scopes` *before* search matching or manifest digest computation. Unauthorized capabilities do not exist from the caller's perspective. |
| **Cross-Tenant / IDOR Reference Access** | Caller guesses `ref_1`, `ref_2` or injects another user's ref ID. | High-entropy opaque ref IDs (`ref_<128-bit hex>`) + strict `owner_principal` check on every `get`, `transform`, and `drop`. |
| **Scope Laundering via References** | User reads sensitive data with elevated token, saves `Ref`, then accesses `Ref` after scope downgrade. | References inherit `required_scopes` from all contributing source capabilities (**scope taint**). Subsequent access requires both ownership and active possession of all inherited scopes. |
| **Path Traversal** | `fs.read_text(path="../../etc/passwd")` or symlink escape. | `FsProvider` rejects `..` segments, resolves canonical paths (`fs::canonicalize`), verifies `canonical_path.starts_with(&sandbox_root)`, and blocks symlinks escaping the root (`UEP-E501`). |
| **Resource Exhaustion / DoS** | Huge result sets, expensive Cartesian joins, or infinite scripts. | Static DAG acyclicity (no loops), `BudgetController` caps (`ops`, `ms`, `rows`, `bytes`, `tokens`), and per-principal `ReferenceManager` memory/count quotas. |
| **Duplicate Side Effects on Retry** | Network retry re-executes a `write` script. | Session `idempotency_key` deduplication returns the cached response for completed write requests. |
| **Arbitrary Code Execution** | Malicious script attempts system calls or sandbox escape. | No JS/VM/eval runtime in Phase 1. Only strongly-typed declarative pipelines over registered native Rust capabilities. |

---

## 4. Residual Risks & Phase 2 Hardening

1. **Cryptographic Credentials:** Phase 1 uses in-process token validation with structured principals; Phase 2 will add signed capability tokens (Ed25519 / PASETO / mTLS) over network transports.
2. **Thread Timeout Enforcement:** In pure `std` Rust, cooperative cancellation/timeout stops scheduling new nodes and aborts between operations; a misbehaving external blocking I/O provider in Phase 2 will require async cancellation or OS-level task isolation.
3. **Audit Logging:** Phase 1 captures structured execution metrics and error traces in memory/CLI; Phase 2 will add tamper-evident append-only audit sinks.

---

## 5. Release-Candidate Security Disclosure Policy (`0.8.0-beta.1`)

- **Vulnerability Reporting:** Report suspected security flaws privately to repository maintainers with reproduction steps and affected crate/package/protocol version; do not open public issues for exploitable cryptographic, sandbox, or authorization bypasses prior to coordinated remediation.
- **SBOM & Hygiene Verification:** Verify zero external forbidden protocol deps and zero secret matches across workspace + Git history using `python tools/audit_hygiene.py`, and audit every npm `.tgz` archive allowlist cleanly using `node tools/validate_npm_packages.mjs`.
- **Mandatory PQ App Identity Gate (`Phase 6C`):** `RuntimeServer::with_pq_app_identity_gate` rejects every `Handshake`, `Discover`, `Execute`, or `ControlHealth` frame until bidirectional TLS-exporter-bound `ML-DSA-65` proof (`PqIdentityBind 0x23` / `PqIdentityAck 0x24`) succeeds (`phase6c_security_assurance_tests`).
- **npm Transport Profile Separation (`PACKAGE_COMPATIBILITY.md`):** `@ueprotocol/sdk` restricts `dev_loopback` to `127.0.0.1`/`localhost` (`UEP-E303`) and explicitly separates pure Node TLS 1.3 transport encryption from native Rust `@ueprotocol/runtime` exporter-bound `ML-DSA-65` (`PqIdentityBind`) identity verification.
- **Cryptographic & Formal Caveats (`KNOWN_LIMITATIONS.md`):** Official `tlc2.TLC` verified `Inv1`–`Inv21` (`38,480,681` states generated on `UEPCombinedReduced.tla`) plus temporal liveness (`UEPCompositionalLiveness.tla`), while symbolic Dolev-Yao proving (`ProVerif`/`Tamarin`) and independent specialist cryptographic audit remain pre-GA requirements (`SECURITY_AUDIT_PACKAGE.md`, `INDEPENDENT_SECURITY_REVIEW.md`).
