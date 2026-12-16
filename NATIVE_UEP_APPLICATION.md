# Standalone Native UEP Application (`uep-app`)

**IP Portfolio & Compliance Workbench (`workbench.*`) implemented natively on `uep-sdk` without REST APIs, OpenAPI, JSON-RPC, or MCP.**

## Architecture
- Crate: `crates/uep-app` (`IpWorkbenchApp::build`).
- Capabilities exposed natively via `ProviderBuilder` / `CapabilityBuilder`:
  - `workbench.list_filings` (`Read`, `workbench:read`): Filter filings by `jurisdiction` and `sector`.
  - `workbench.lookup_attorneys` (`Read`, `workbench:read`): Search IP professionals by `country`, `specialty`, and `mentorship_only`.
  - `workbench.renewal_totals` (`Read`, `workbench:read`): Aggregate filing counts & renewal fees by jurisdiction.
  - `workbench.file_patent` (`Write`, `workbench:write`, `requires_approval = true`, `require_authority = true`): Creates filings + audit entries only when accompanied by a signed `ExecutionAuthority` (ML-DSA-65).

## Verification
- Verified in `crates/uep-app/tests/native_app_tests.rs`:
  1. Passes all 6 `verify_provider_conformance` SDK checks.
  2. Rejects unsigned writes (`Unauthenticated`) and executes CEA-signed writes.
  3. Hosts natively over **Hybrid PQ TLS 1.3 mTLS (`X25519MLKEM768`)** (`serve_mtls`) with mutual client/runtime/provider authentication.
  4. Executes compiled Semantic Intent programs via `UepRuntime::execute_intent`.
