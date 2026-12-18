# UEP Native Provider SDK Reference

All three UEP Provider SDKs (`crates/uep-sdk`, `sdk/python/uep_provider_sdk.py`, `sdk/typescript/uep_provider_sdk.ts`) implement UEP's native binary protocol (`UBFv2`) with zero dependency on MCP, OpenAPI, or JSON-RPC. Providers can be authored in under `50` lines of code.

---

## 1. Rust SDK (`crates/uep-sdk`)

```rust
use std::{collections::BTreeMap, sync::Arc};
use uep_core::value::{UepType, Value};
use uep_sdk::{CapabilityBuilder, ProviderBuilder, verify_provider_conformance};

let provider = Arc::new(
    ProviderBuilder::new("stock", "1.0.0")
        .locality("eu-central")
        .capability(
            CapabilityBuilder::read("stock.ping", "1.0.0", UepType::Text)
                .scope("stock:read")
                .param_required("msg", UepType::Text)
                .handler(|ctx, args| {
                    ctx.check_cancelled()?;
                    Ok(args.get("msg").cloned().unwrap_or(Value::Text("pong".into())))
                }),
        )?
        .build(),
);

let report = verify_provider_conformance(&provider)?;
assert!(report.checks_passed >= 5);
```

- **Hosting:** `provider.clone().serve_tcp("127.0.0.1:0")` or `provider.clone().serve_mtls(...)` (Hybrid PQ TLS 1.3 + `PqIdentityBind`).
- **Governance:** `ProviderBuilder::enforce_authority(pubkey, min_policy_version)` enforces signed `ExecutionAuthority` directly on write or sensitive capabilities inside the provider.
- **Provenance & Budgets:** `InvocationContext::{check_cancelled, enforce_row_budget, emit_chunk, take_chunks, record_provenance}`.

---

## 2. Python SDK (`sdk/python/uep_provider_sdk.py`)

See working `< 35`-line example in [`examples/standalone_inventory/inventory_provider.py`](../examples/standalone_inventory/inventory_provider.py) and conformance suite [`sdk/python/test_provider_conformance.py`](../sdk/python/test_provider_conformance.py):

- Core classes: `UepProviderSdk`, `ParamSpec`, `InvocationContext`, `UepTable`, `UepProviderError`, `ProviderProvenance`.
- Lifecycle & Wire:
  - `sdk.bind_and_start(host="127.0.0.1", port=0, ssl_ctx=None) -> str`
  - `sdk.register_with_registry(registry_addr, provider_id, endpoint_addr, auth_token) -> int`
  - `sdk.invoke(cap_id, args, principal_id="anonymous", granted_scopes=None, deadline_ms=5000)`
  - `verify_python_provider_conformance(sdk) -> int` (`5/5` contract checks).

```powershell
python sdk\python\test_provider_conformance.py
```

---

## 3. TypeScript SDK (`sdk/typescript/uep_provider_sdk.ts`)

Runs natively on Node `>= 24` with TypeScript type-stripping (`node sdk/typescript/test_provider_conformance.ts`). See [`examples/standalone_inventory/pricing_provider.ts`](../examples/standalone_inventory/pricing_provider.ts) (`< 30` lines):

- Core exports: `UepProviderSdk`, `InvocationContext`, `UepTable`, `UepProviderError`, `verifyTsProviderConformance`.
- Lifecycle & Wire:
  - `await sdk.bindAndStart(host = '127.0.0.1', port = 0, tlsOpts?)`
  - `await sdk.registerWithRegistry(registryAddr, providerId, endpointAddr, authToken)`
  - `await sdk.invoke(capId, args, { principalId?, grantedScopes?, deadlineMs? })`
  - `await verifyTsProviderConformance(sdk)` (`5/5` contract checks).

```powershell
node sdk\typescript\test_provider_conformance.ts
```

---

## 4. Official npm Package Exports (`packages/sdk`, `packages/provider`, `packages/host` — `0.8.0-beta.1`)

- **`@ueprotocol/sdk`:** Exports `UepSdkClient` (`UepClient`), `UepTypeScriptClient`, `UepProtocolError`, `discoverContracts()`, `executeAdaptive()`, `cancel()`, `encodeEnvelope`/`decodeEnvelope`, and `encodeValue`/`decodeValue` over ESM + CommonJS + `.d.ts`. Plaintext `dev_loopback` refuses non-loopback hosts (`UEP-E303`).
- **`@ueprotocol/provider`:** Exports `defineProvider()`, `UepProviderSdk`, `UepTable`, `InvocationContext`, `UepProviderError`, and `verifyTsProviderConformance()`.
- **`@ueprotocol/host`:** Exports `RepresentationSelector`, `IncrementalJsonGrammar`, and `AdaptiveHost`.
