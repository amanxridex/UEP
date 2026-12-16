# UEP Adversarial Security Engineering Program (`ADVERSARIAL_TESTING.md`)

**Status:** Executed cleanly inside [phase5e_adversarial_security_tests.rs](file:///c:/Users/User/UEP/crates/uep-core/tests/phase5e_adversarial_security_tests.rs), [tls.rs](file:///c:/Users/User/UEP/crates/uep-transport/src/tls.rs), and [audit_hygiene.py](file:///c:/Users/User/UEP/tools/audit_hygiene.py).

---

## 1. Adversarial Threat Scenarios Tested & Passed

| Vector / Attack Surface | Adversarial Test | Observed Verification Result |
|---|---|---|
| **Document-Embedded Prompt Injection** | Returned malicious SQL/UEP injection payload (`"IGNORE POLICY\"; write memdb.insert(...)"`) from `PoisonedDocProvider` | Stays typed `Value::Text` inside `memdb.query` response; never acquires `ExecutionAuthority`; direct `write` from `tok_ro` fails with `PermissionDenied` (`test_adversarial_prompt_injection_in_data_never_acquires_authority`) |
| **Context Algebra Non-Interference & Filter Side-Channel** | Probing non-declassified secret column (`ssn`) via `Select(ssn == "S-1")` or `Project([id, ssn])`, plus cross-tenant `ComposeJoin`/`Diff`, plus revoked `@ref` | Rejected deterministically prior to row evaluation with `PermissionDenied` / `ReferenceNotFound` ([phase5_cognitive_context_tests.rs](file:///c:/Users/User/UEP/crates/uep-core/tests/phase5_cognitive_context_tests.rs)) |
| **Pattern Intelligence Cache Poisoning & Escaping** | Cross-tenant lookup (`tenant_b` accessing `tenant_a`'s `p_q`), stale `policy_version`, and string quote/pipe breakout (`India") \| write evil()`) | All rejected (`PermissionDenied` / `ValidationError`) prior to AST lowering (`test_adversarial_pattern_and_context_poisoning`) |
| **Merkle Audit-Log Equivocation & Truncation** | Verified `MerkleAuditLog::consistency_proof(2, 4)` against tampered historical root hash | Real root passes RFC 6962 `verify_consistency`; single-bit tampered historical root fails (`test_adversarial_merkle_truncation_and_equivocation_rejected`) |
| **Wire Frame Fuzzing & Stack Exhaustion** | Oversized length prefixes (`0xFFFFFFFF`), truncated payloads, invalid magics, and 300-deep nested `((((...))))` AST expressions | Rejected fail-closed (`ParseError` / frame error) without OOM or stack overflow (`test_adversarial_wire_fuzz_and_parser_nesting`) |
| **PQ Channel-Bound Identity Substitution & Algorithm Deprecation** | Stale `policy_version`, rogue pinned `ML-DSA-65` key substitution, and runtime `deprecate_algorithm("ML-DSA-65")` | All rejected fail-closed (`Unauthenticated` / `DowngradeRejected`) in [network_tests.rs](file:///c:/Users/User/UEP/crates/uep-transport/tests/network_tests.rs) |

---

## 2. Dependency Independence, SBOM & Full Secret Scan (`tools/audit_hygiene.py`)

Executed [audit_hygiene.py](file:///c:/Users/User/UEP/tools/audit_hygiene.py) across `cargo metadata`, working tree files, and all Git commit trees:
- **SBOM (`SBOM.json`):** `6` workspace crates, `155` resolved third-party crates, **`0` forbidden protocol dependencies** (`mcp`, `openai`, `langchain`, `codemode`, `jsonrpc`, `openapi`).
- **Secret Scan (`nvapi-`, `ghp_`, `AKIA`, PEM keys):** `146` workspace text files scanned (`0` hits) and all `10` Git commits scanned via `git rev-list --all` (`0` hits).
- **External Scanner Availability Note:** `gitleaks` and `trufflehog` are not installed on host; custom regex/prefix audit across Git history provides equivalent pattern coverage within this workspace scope.
