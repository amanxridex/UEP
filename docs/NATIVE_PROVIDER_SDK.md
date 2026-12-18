# UEP Native Provider SDK (`Phase 4C`)

**Authoritative specification & developer guide for implementing independent UEP providers in Rust, Python, and TypeScript without MCP, OpenAPI, or JSON-RPC dependencies.**

---

## 1. Design Mandate & Zero-Dependency Independence

Any software system (database, file store, REST service, SaaS platform, or native application) can expose capabilities directly on UEP using one of the three reference SDKs:

1. **Rust SDK (`crates/uep-sdk`)**: Native in-process `Provider` trait + `UEP\x02` wire server supporting Hybrid Post-Quantum TLS 1.3 mTLS (`ProviderServer::bind_mtls`, `X25519MLKEM768` / `MLKEM1024`), SHA-384 provenance recording, and `ExecutionAuthority` CEA verification.
2. **Python SDK (`sdk/python/uep_provider_sdk.py`)**: Zero-external-package Python 3 standard-library implementation of the `UEP\x02` provider wire server, `MSG_PROVIDER_REGISTER` handshake, parameter/type/scope enforcement, cooperative cancellation, and `InvocationContext`.
3. **TypeScript / Node.js SDK (`sdk/typescript/uep_provider_sdk.ts`)**: Zero-npm Node.js (`node:net`, `node:tls`, `node:zlib`) SDK with full UBFv2 value codecs (including column-oriented `UepTable`), semantic metadata, health probes, and conformance verification.

---

## 2. Mandatory Capability & Governance Contract

Every provider conforming to the UEP Native Provider SDK contract must enforce:

1. **Namespace & Versioning**: Capability IDs must be dotted `<namespace>.<op>` and carry non-empty semver metadata (`version`).
2. **Typed Inputs & Outputs**: Every parameter declares `name`, `UepType`, `required`, and optional `default`. The SDK validates types before invoking handlers and validates return types after invocation (`TypeError` / `UEP-E202`).
3. **Read/Write Separation & Scopes**: Capabilities explicitly declare `Effect::Read` or `Effect::Write` (`"read"` / `"write"`), `required_scope`, and `requires_approval`.
4. **Independent Authority Enforcement (`ExecutionAuthority`)**: Write capabilities (or any capability pinned with `enforce_authority(pk, min_policy)`) must verify a signed `ExecutionAuthority` independently of runtime-side checks (`Rust SDK`).
5. **Resource Budgets & Deadlines**: `InvocationContext::enforce_row_budget` and `deadline_ms` prevent unbounded result materialisation (`BudgetExceeded` / `UEP-E502`).
6. **Cooperative Cancellation**: Shared atomic/boolean cancellation signals abort active handlers cleanly (`Cancelled` / `UEP-E402`).
7. **Health Reporting**: Responds to `MSG_CONTROL_HEALTH (0x21)` with `MSG_CONTROL_ACK (0x22)` including `healthy`, `namespace`, `locality`, and `detail`.
8. **Execution Provenance**: Captures `namespace`, `cap_id`, `cap_version`, `locality`, `source_uri`, SHA-384 input digest (Rust), and classification (`read_only` / `mutating`).

---

## 3. Conformance Suites

Each SDK provides an automated 5-to-6-point self-conformance checker plus live end-to-end tests against `uep-cli serve-registry` and `uep-cli serve-runtime`:

| Language | SDK Path | Conformance Entry Point |
| :--- | :--- | :--- |
| Rust | `crates/uep-sdk/src/lib.rs` | `verify_provider_conformance(&provider)` (6 invariants) |
| Python | `sdk/python/uep_provider_sdk.py` | `verify_python_provider_conformance(sdk)` (5 invariants + live Rust Runtime) |
| TypeScript | `sdk/typescript/uep_provider_sdk.ts` | `verifyTsProviderConformance(sdk)` (5 invariants + live Rust Runtime) |

---

## 4. Quick Examples

### Rust (`crates/uep-sdk`)
```rust
let provider = ProviderBuilder::new("billing", "1.0.0")
    .locality("us-east-1")
    .capability(
        CapabilityBuilder::read("billing.invoices", "1.0.0", UepType::Table)
            .scope("billing:read")
            .semantic_kind(SemanticCapKind::Retrieve)
            .param_required("status", UepType::Text)
            .handler(|ctx, args| {
                ctx.check_cancelled()?;
                ctx.record_provenance("pg://billing/invoices", "read_only", [0u8; 48]);
                Ok(Value::Null)
            }),
    )?
    .build()?;
```

### Python (`sdk/python/uep_provider_sdk.py`)
```python
prov = UepProviderSdk("pyinv", version="0.4.0", locality="eu-west").capability(
    "pyinv.lookup",
    effect="read",
    required_scope="pyinv:read",
    params=[ParamSpec("sku", "Text", required=True)],
    return_type="Table",
    handler=lookup_sku,
)
addr = prov.bind_and_start("127.0.0.1", 0)
prov.register_with_registry(registry_addr, "py_prov_1", addr, reg_token)
```

### TypeScript (`sdk/typescript/uep_provider_sdk.ts`)
```ts
const sdk = new UepProviderSdk('tsledger', '0.4.0', 'ap-south').capability({
  id: 'tsledger.accounts',
  effect: 'read',
  requiredScope: 'tsledger:read',
  params: [{ name: 'region', ty: 'Text', required: true }],
  returnType: 'Table',
  handler: (ctx, args) => new UepTable(['account', 'region'], []),
});
const addr = await sdk.bindAndStart('127.0.0.1', 0);
await sdk.registerWithRegistry(registryAddr, 'ts_prov_1', addr, regToken);
```
