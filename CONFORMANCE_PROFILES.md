# UEP Conformance Profiles (`CONFORMANCE_PROFILES.md`)

**Protocol Version:** `0.1` | **Wire Protocol Version:** `0.2` (`UEP\x02`)  
**Release Candidate:** `0.6.0-rc2`

Implementations claiming UEP conformance MUST declare which of the six modular conformance profiles below they satisfy and pass the automated verification targets via `uep-cli conformance --profile <name>` and `python conformance/run_conformance.py`.

---

## 1. Profile Definitions & Verification Contracts

| Profile | Target Layers | Mandatory Requirements | Automated Verification |
|---|---|---|---|
| **1. `UEP Core`** | Core Protocol (`wire`, `codec`, `parser`, `validator`, `runtime`) | Handshake version/codec negotiation, `UEP\x02` (`UBFv2` / `UCTF`) round-trip encoding within framing limits (`16 MiB` frame, `32 MiB` decompressed, depth `64`), static `read`/`write` side-effect checks, `budget` enforcement | `uep-cli conformance --profile core`, `conformance/vectors.json`, `clients/python/test_conformance.py`, `clients/typescript/test_conformance.ts` |
| **2. `UEP Semantic`** | Semantic Core, Adaptive Semantic Grammar (`UEP-ASG 0.4`), Cognitive Compiler (`vNext`) | Zero-LLM deterministic AST lowering via `UniversalIntentCompiler` and `CognitiveCompiler`, fail-closed `ClarificationRequired` on unknown/sensitive verbs, predicate & limit pushdown without expanding caller authority | `uep-cli conformance --profile semantic`, `phase4b_intent_tests`, `phase5b_cognitive_tests` |
| **3. `UEP Distributed`** | Network Transport, Registry, Runtime, Remote Providers, Fabric | Separate-process TCP/`UBFv2` or mTLS execution across Registry, Runtime, and multi-language Providers, request correlation, cancellation, backpressure, and `ExecutionAuthority` propagation | `uep-cli conformance --profile distributed`, `phase4e_fabric_tests`, `examples/standalone_inventory/run_standalone.py` |
| **4. `UEP Secure`** | Quantum Guard, TLS 1.3 Hybrid PQ mTLS, CEA, Merkle Audit Ledger | RFC 8446 TLS 1.3 (`X25519MLKEM768` / `MLKEM1024`), bidirectional channel-bound `PqIdentityBind` (`0x23`/`0x24`, `ML-DSA-65`) gate blocking pre-auth ops, plan-bound `ExecutionAuthority` checked at Runtime + Provider, RFC 6962 `MerkleAuditLog` | `uep-cli conformance --profile secure`, `uep-cli security`, `phase6c_security_assurance_tests` |
| **5. `UEP Context`** | Reference Manager, Context Algebra, Persistent Vault, Execution Memory | Opaque scope-tainted `Ref` creation (`keep`), AES-256-GCM encrypted at-rest `UEPVLT01`, cross-tenant isolation, `ContextExpr` secret non-interference (`secret_fields`), revocation eviction, privilege-free pattern reuse | `uep-cli conformance --profile context`, `phase5b_cognitive_tests`, `phase5c_patterns_tests` |
| **6. `UEP Provider`** | Rust (`uep-sdk`), Python (`sdk/python`), TypeScript (`sdk/typescript`) Provider SDKs | Health metadata, valid dotted capability naming (`ns.cap`), `UEP-E203` unknown-cap rejection, `UEP-E202` param/type checks, `UEP-E301` scope / `ExecutionAuthority` gating, cancellation (`UEP-E402`), provenance recording | `uep-cli conformance --profile provider`, `verify_provider_conformance`, `test_provider_conformance.py`, `test_provider_conformance.ts` |

---

## 2. Running the Unified Conformance Suite

```powershell
# Run all 6 built-in profiles cleanly via Rust CLI
target\release\uep-cli.exe conformance --profile all

# Run cross-language conformance orchestrator (CLI 6 profiles + Python + TypeScript + Standalone example)
python conformance\run_conformance.py
```
