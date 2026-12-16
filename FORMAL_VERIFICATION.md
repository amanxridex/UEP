# UEP Formal Verification (`FORMAL_VERIFICATION.md`)

UEP Quantum Guard treats authorization boundaries, tenant isolation, downgrade prevention, replay resistance, and fail-closed cryptography as **explicitly stated invariants**, verified using a dual methodology:
1. A formal **TLA+** safety specification (`formal/UEPQuantumGuard.tla`).
2. An automated **exhaustive finite-state model checker + runtime correspondence prover** (`crates/uep-core/tests/formal_invariants.rs`) executed on every `cargo test` run.

---

## 1. Tooling Selection Rationale & Verification Runs

| Tool / Technology | Suitability for UEP | Status & Measured Results |
| :--- | :--- | :--- |
| **TLA+ / Official `tlc2.TLC`** | Ideal for state machines, handshake negotiation, capability monotonicity, revocation, crash WALs, distributed provider auth, and mTLS checks | **Phase 4A Exhaustive:** checked [formal/UEPQuantumGuard.tla](formal/UEPQuantumGuard.tla) with [formal/UEPQuantumGuard.cfg](formal/UEPQuantumGuard.cfg) (`245,903,873` states generated, `16,180,224` distinct states, depth `16`, `0` left on queue, `0` counterexamples across `TypeOK` and `Inv1`–`Inv15`).<br>**Phase 5 Exhaustive (`TLC2 Version 2026.12.16.022133`, 6 cores):** checked [formal/UEPPhase5Extensions.tla](file:///c:/Users/User/UEP/formal/UEPPhase5Extensions.tla) with [formal/UEPPhase5Extensions.cfg](file:///c:/Users/User/UEP/formal/UEPPhase5Extensions.cfg) covering `Inv16`–`Inv20` (`77,798,017` states generated, `5,225,472` distinct states, depth `24`, `0` states left on queue, `0` counterexamples, wall time `01min 42s`, raw log [tlc_phase5_extensions_output.txt](file:///c:/Users/User/UEP/formal/tlc_phase5_extensions_output.txt)).<br>**Phase 5 Unified Bounded Scan (`Inv1`–`Inv20`):** [formal/UEPQuantumGuard_Phase5.cfg](file:///c:/Users/User/UEP/formal/UEPQuantumGuard_Phase5.cfg) reached BFS depth `15` (`418,874,831` states generated, `34,120,926` distinct states, `0` counterexamples prior to deliberate termination at `15m`; tail depths `>=16` left unexhausted on monolithic product). |
| **Exhaustive Rust BFS State-Space Verifier** | Separate CI executable checking an abstract transition graph and cross-verifying concrete `uep-core` runtime functions (NOT a substitute for TLC) | Implemented and executed on every `cargo test` run in [crates/uep-core/tests/formal_invariants.rs](crates/uep-core/tests/formal_invariants.rs). |
| **ProVerif / Tamarin** | Symbolic Dolev-Yao trace equivalence for key exchange secrecy | **Not run on host** (`proverif` and `tamarin-prover` not installed); documented as unresolved symbolic proof gate in [SECURITY_ASSURANCE.md](SECURITY_ASSURANCE.md). |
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
| **INV-11** | `OptimisationPreservesAuthority` | AST optimisation and restricted delegation preserve trusted issuer, client, tenant, capability, and read/write bounds. |
| **INV-12** | `DistributedProviderAuthorization` | Remote provider execution succeeds only when verified peer provider identity, client, tenant, capability, and write rights match trusted `ExecutionAuthority`. |
| **INV-13** | `RevokedCredAndPolicyBlocked` | Revoked certificates/principals and stale credential epochs/policy versions cannot execute; revocations synchronize monotonically with WAL state. |
| **INV-14** | `CrashRecoveryPreservesReplayAndRevocation` | Simulated node crash (`CrashRecover`) clears volatile sessions while preserving durable `usedWriteNonces`, `revokedCerts`, `revokedPrincipals`, and `revokedRefs`. |
| **INV-15** | `MtlsDowngradeImpossibleWhenPqRequired` | mTLS / handshake negotiation never establishes classical-only cipher/KX rank below `minPolicyRank` across either client or distributed provider logs. |
