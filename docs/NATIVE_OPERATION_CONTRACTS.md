# UEP Dynamic Native Operation Contracts (`NATIVE_OPERATION_CONTRACTS.md`)

**Implementation:** `NativeContractGenerator` & `OperationContract` in [`crates/uep-core/src/adaptive.rs`](file:///c:/Users/User/UEP/crates/uep-core/src/adaptive.rs)  
**CLI:** `uep-cli contracts [--readonly] [query]`

---

## 1. Purpose & Independence

Rather than maintaining static OpenAPI specifications or hand-writing per-benchmark JSON schemas, `NativeContractGenerator::generate()` derives typed operation contracts directly from authorized runtime entries in `CapabilityRegistry` (`CapabilitySpec` + `CapabilityMeta` + `PermissionEngine::has_scope`).

Each `OperationContract` encodes:
- Capability identifier (`id`), contract `version`, and `effect` (`read` / `write`)
- `required_scope`, `requires_approval`, and `idempotent` flag
- Typed parameter contracts (`ContractParam`: `name`, `ty`, `required`, optional `default_repr`)
- Explicit `OutputContractSpec` (`return_type`, pipe filter/projection/limit support, `max_default_rows` bounded by `principal.budget_ceiling.rows.min(50)`)
- Dependency closure edges (`depends_on`) when requested

Unauthorized capabilities (e.g., `memdb:write` under a `:read` principal) are stripped deterministically before rendering the prompt string (`render_prompt()`).

---

## 2. Measured Registry Scaling (`10` to `100,000` Capabilities)

Measured via `cargo test -p uep-core --test phase8b_adaptive_tests -- --nocapture` (`test_phase8b_native_contract_generation_and_scaling_10_to_100k`):

| Registry Capabilities | Generation Time (Cold Digest Scan) | Returned Matching Contracts | Rendered Prompt Size | Unauthorized Write Leaks |
| ---: | ---: | :---: | ---: | :---: |
| `10` | `743 µs` | `0` | `30` chars | `0` |
| `100` | `232 µs` | `1` | `176` chars | `0` |
| `1,000` | `1,460 µs` (`1.46 ms`) | `1` | `176` chars | `0` |
| `10,000` | `9,447 µs` (`9.45 ms`) | `1` | `176` chars | `0` |
| `100,000` | `92,253 µs` (`92.25 ms`) | `1` | `176` chars | `0` |

**Key Observation:** Regardless of whether the backing registry contains `100` or `100,000` capabilities, selective contract synthesis keeps the model-facing prompt compact (`176` chars for a single matched capability) with zero unauthorized capability leakage.
