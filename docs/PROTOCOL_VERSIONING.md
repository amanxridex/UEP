# UEP Protocol Versioning, Mandatory Features & Compatibility (`PROTOCOL_VERSIONING.md`)

**Development Baseline:** Protocol `0.1` | Wire Framing `0.2` (`UEP\x02`) | Release Candidate `0.7.0-rc3`  
**Normative Companion:** [COMPATIBILITY.md](file:///c:/Users/User/UEP/COMPATIBILITY.md), [CONFORMANCE_PROFILES.md](file:///c:/Users/User/UEP/CONFORMANCE_PROFILES.md)

---

## 1. Consolidated 12-Part Specification Map

1. **Core Protocol Semantics:** [SPECIFICATION.md](file:///c:/Users/User/UEP/SPECIFICATION.md)
2. **Native Instruction Language (`uep 0.1` EBNF):** [GRAMMAR.md](file:///c:/Users/User/UEP/GRAMMAR.md)
3. **Semantic IR & Compilers (`UEP-ASG`, `Cognitive vNext`):** [SEMANTIC_CORE.md](file:///c:/Users/User/UEP/SEMANTIC_CORE.md), [UNIVERSAL_INTENT_COMPILER.md](file:///c:/Users/User/UEP/UNIVERSAL_INTENT_COMPILER.md), [SEMANTIC_LANGUAGE_VNEXT.md](file:///c:/Users/User/UEP/SEMANTIC_LANGUAGE_VNEXT.md)
4. **Wire Encoding (`UEP\x02` / `UBFv2` & `UCTF`):** [ENCODING.md](file:///c:/Users/User/UEP/ENCODING.md)
5. **Capability Discovery (`L0`/`L1`/`L2`, deltas):** [DISCOVERY.md](file:///c:/Users/User/UEP/DISCOVERY.md)
6. **Provider Architecture & SDKs:** [NATIVE_PROVIDER_SDK.md](file:///c:/Users/User/UEP/NATIVE_PROVIDER_SDK.md), [SDK_REFERENCE.md](file:///c:/Users/User/UEP/SDK_REFERENCE.md)
7. **Context Engine, Context Algebra & Persistent `@ref`s:** [REFERENCES.md](file:///c:/Users/User/UEP/REFERENCES.md), [CONTEXT_ENGINE.md](file:///c:/Users/User/UEP/CONTEXT_ENGINE.md), [CONTEXT_ALGEBRA.md](file:///c:/Users/User/UEP/CONTEXT_ALGEBRA.md)
8. **Execution Patterns (`ExecutionMemory` / `PatternIntelligenceStore`):** [EXECUTION_MEMORY.md](file:///c:/Users/User/UEP/EXECUTION_MEMORY.md), [EXECUTION_PATTERNS.md](file:///c:/Users/User/UEP/EXECUTION_PATTERNS.md)
9. **Distributed Execution, Locality & Fabric Failover:** [TRANSPORT.md](file:///c:/Users/User/UEP/TRANSPORT.md), [UEP_FABRIC.md](file:///c:/Users/User/UEP/UEP_FABRIC.md), [DATA_LOCALITY.md](file:///c:/Users/User/UEP/DATA_LOCALITY.md)
10. **Security, Quantum Guard & Distributed Authority:** [SECURITY.md](file:///c:/Users/User/UEP/SECURITY.md), [QUANTUM_SECURITY.md](file:///c:/Users/User/UEP/QUANTUM_SECURITY.md), [PQ_IDENTITY_SECURITY.md](file:///c:/Users/User/UEP/PQ_IDENTITY_SECURITY.md), [EXECUTION_AUTHORITY.md](file:///c:/Users/User/UEP/EXECUTION_AUTHORITY.md)
11. **Conformance Profiles:** [CONFORMANCE_PROFILES.md](file:///c:/Users/User/UEP/CONFORMANCE_PROFILES.md)
12. **Versioning & Compatibility:** This document + [COMPATIBILITY.md](file:///c:/Users/User/UEP/COMPATIBILITY.md)

---

## 2. Feature Classification Matrix (`Mandatory` / `Optional` / `Experimental` / `Deprecated`)

| Mechanism | Classification | Normative Requirement |
|---|---|---|
| `UEP\x02` binary framing (`UBFv2` LEB128/ZigZag/columns) & bounds (`16 MiB`/`32 MiB`/depth `64`) | **Mandatory** (`UEP Core`) | Implementations MUST reject frame violations with `UEP-E100` |
| Static `read`/`write` side-effect validation, `BudgetSpec`, `UEP-E100..E599` errors | **Mandatory** (`UEP Core`) | `Write` execution without authorized scope MUST fail closed (`UEP-E301`) |
| `Handshake` version negotiation, `Discover`, `Execute`, `Cancel`, `Ping`/`Pong`, `Close` | **Mandatory** (`UEP Core`) | Independent wire implementations MUST match `conformance/vectors.json` |
| `SemanticPlan`, `UEP-ASG 0.4`, & `Cognitive vNext` lowering | **Optional** (`UEP Semantic`) | Requires deterministic compilation without runtime LLM routers |
| Persistent `@ref` storage + `AES-256-GCM` at rest (`UEPVLT01`) + `ContextAlgebra` | **Optional** (`UEP Context`) | MUST preserve tenant non-interference (`secret_fields` blocking) |
| RFC 8446 `X25519MLKEM768` + mandatory exporter `PqIdentityBind` (`0x23`/`0x24`) + `ExecutionAuthority` + `MerkleAuditLog` | **Mandatory** for `UEP Secure` | Classical downgrade MUST fail with `UEP-E305` (`DowngradeRejected`) |
| `PatternIntelligenceStore` (`@use` / `{"op":"pattern"}`) | **Optional** | Must hold `0` ambient privilege and revalidate live scopes/policy |
| `uep-core::experimental_privacy` (`feature = "experimental-privacy"`) | **Experimental** | Disabled by default; excluded from GA claims until formal DP audit |
| `QuantumHandshake` custom transport (`ExperimentalCustomHandshake`) | **Deprecated / Blocked** | Prohibited whenever `RequireStandardPqTls` is active (`DowngradeRejected`) |

---

## 3. Pre-GA Stability & Evolution Policy

- UEP retains development release candidate status (`0.7.0-rc3`) until independent third-party cryptographic review and multi-vendor independent implementation interoperability pass cleanly (`1.0.0-ga`).
- Protocol requirements (`UEP\x02` wire bytes, opcodes `0x01`..`0x24`, static AST grammar, error semantics) are strictly separated from Rust reference-runtime implementation choices (`RuntimeWorkerPool`, `CompiledPlanCache`, `PostgresProvider`).
