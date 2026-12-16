# UEP Formal Verification (`FORMAL_VERIFICATION.md`)

UEP Quantum Guard treats authorization boundaries, tenant isolation, downgrade prevention, replay resistance, and fail-closed cryptography as **explicitly stated invariants**, verified using a dual methodology:
1. A formal **TLA+** safety specification (`formal/UEPQuantumGuard.tla`).
2. An automated **exhaustive finite-state model checker + runtime correspondence prover** (`crates/uep-core/tests/formal_invariants.rs`) executed on every `cargo test` run.

---

## 1. Tooling Selection Rationale

| Tool / Technology | Suitability for UEP | Status in Repository |
| :--- | :--- | :--- |
| **TLA+ / TLC** | Ideal for state machines, handshake negotiation, capability monotonicity, revocation, replay caches, and concurrent interleavings | Formal module authored in [formal/UEPQuantumGuard.tla](formal/UEPQuantumGuard.tla) (`tla2tools.jar` not pre-installed on host) |
| **Exhaustive Rust BFS State-Space Verifier** | Directly checks all reachable protocol states in CI without external prover binaries, AND cross-verifies every abstract transition against live `uep-core` runtime functions | Implemented and executed in [crates/uep-core/tests/formal_invariants.rs](crates/uep-core/tests/formal_invariants.rs) |
| **ProVerif / Tamarin** | Symbolic Dolev-Yao trace equivalence for key exchange secrecy | Future Phase 3 verification target for expanded multi-party delegation |
| **Kani / Lean / Rocq** | Bit-level Rust verification & mechanized math proofs | Complements unit/fuzz suites; not required for high-level state invariants |

---

## 2. Formally Modeled Invariants & Explicit Assumptions

### Trust & Cryptographic Assumptions
Every invariant verified by our finite-state model rests explicitly on these documented assumptions:
1. **Unforgeability (EUF-CMA):** Signatures from ML-DSA-65/87, SLH-DSA, and Hybrid Ed25519+ML-DSA-65 cannot be forged without access to the private key under MLWE/MSIS and hash security assumptions.
2. **Preimage & Collision Resistance:** `SHA-384` plan commitments and Merkle tree node hashes behave collision-resistantly.
3. **AEAD Integrity (INT-CTXT):** `AES-256-GCM` rejects any forged or replayed ciphertext frame when deterministic nonces never repeat.
4. **Honest Kernel/Runtime Memory:** Runtime private keys are not read out of host RAM by local root processes.

### Verified Safety Invariants

| ID | Property Name | Exact Meaning Proven in Model + Correspondence Tests |
| :--- | :--- | :--- |
| **INV-1** | `UnauthorizedCapabilityBlocked` | No execution entry exists for a capability absent from the client's permitted authority/scopes. |
| **INV-2** | `CrossTenantReferenceIsolation` | Every stored reference belongs strictly to its owner principal & tenant; cross-tenant resolution fails. |
| **INV-3** | `PlanCannotExpandAuthority` | A modified AST (even changing literal/effect/capability) alters `plan_digest` and fails CEA verification. |
| **INV-4** | `TransformPreservesMandatoryRestrictions` | Restricted delegation cannot enlarge capability sets, convert `read` into `write`, exceed parent TTL, or raise budgets. |
| **INV-5** | `RevokedPermBlockedThroughRefs` | Once a principal or `@ref` is revoked, no subsequent resolve, snapshot, or lazy transformation succeeds. |
| **INV-6** | `BudgetLimitsEnforced` | Cumulative resource expenditure never exceeds the minimum of `policy`, `principal.budget_ceiling`, and `authority.max_budget`. |
| **INV-7** | `UntrustedResponseNoAuthority` | Data returned by providers or scripted inside `try/catch`/`?` can never mint an `ExecutionAuthority` or suppress security errors. |
| **INV-8** | `NoUnauthorisedDowngrade` | Negotiated profile is always rejected (`DowngradeRejected`) unless rank >= `required_min_profile`. |
| **INV-9** | `WriteReplayNoDuplicateEffect` | Number of executed write side effects never exceeds distinct consumed single-use `replay_nonce` entries. |
| **INV-10** | `CryptoFailureFailsClosed` | Every signature tamper, ciphertext bitflip, wrong scheme tag, or nonce mismatch aborts before execution. |
