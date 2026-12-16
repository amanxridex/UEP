# UEP Threat Model (`THREAT_MODEL.md`)

> Supplements [SECURITY.md](SECURITY.md) with Phase 2 network, cryptographic, and adversarial guarantees.

---

## 1. Threat Assumptions

1. **Untrusted Instructions:** Scripts may originate from a prompt-injected or compromised LLM.
2. **Untrusted Network Peers:** TCP wire frames, client credentials, provider responses, and reference handles arriving over the network may be malformed, oversized, replayed, or forged.
3. **Hostile Path & Resource Inputs:** Arguments may attempt path traversal, symlink/junction escapes, integer overflow, deep recursion, or decompression bombs.

---

## 2. Cryptographic & Protocol Controls

| Control | Implementation |
| :--- | :--- |
| **Credential Signing & Verification** | `TokenAuthority` (`hmac::Hmac<sha2::Sha256>`) with constant-time `verify_slice` and UNIX timestamp expiration; never proprietary crypto |
| **Capability & Manifest Integrity** | `sha2::Sha256` 128-bit fingerprints (`CapabilitySpec::digest`, `scoped_digest`) |
| **Reference Identifiers** | 128-bit OS CSPRNG (`getrandom`) opaque tokens |
| **Audit Trail** | Hash-chained `AuditLogger` (`SHA-256` over `prev_hash | seq | ts | principal | tenant | action | target | outcome`) |
| **Rate Limiting & Backpressure** | Sliding-window `RateLimiter` per principal + credit-based `TcpFrameTransport` backpressure |
| **Frame & Decompression Bounds** | `MAX_WIRE_FRAME_BYTES = 16 MiB`, `MAX_DECOMPRESSED_BYTES = 32 MiB`, `MAX_WIRE_DEPTH = 64`, `MAX_WIRE_COLLECTION = 1_000_000`, `MAX_PARSE_DEPTH = 48`, pre-allocation `remaining_bytes()` checks |
| **Error-Catch Isolation** | `try/catch` and `?` cannot suppress `Unauthenticated`, `PermissionDenied`, `BudgetExceeded`, `Cancelled`, `Timeout`, or `SandboxViolation` |
| **Filesystem Sandbox** | Component-wise canonicalization from `sandbox_root` verified *before* creating any subdirectory (`fs.rs`) |

---

## 3. Adversarial Regression Coverage

Verified continuously by:
- [audit_regressions.rs](crates/uep-core/tests/audit_regressions.rs) (OOM frames, trailing bytes, deep nesting, integer overflow, ragged tables, WAW races, CSPRNG ref IDs)
- [property_fuzz_tests.rs](crates/uep-core/tests/property_fuzz_tests.rs) (1,000 mutated scripts & corrupted binary frames without panics)
- [phase2_subsystem_tests.rs](crates/uep-core/tests/phase2_subsystem_tests.rs) (expired HMAC tokens, rate limiting, cross-tenant ref isolation, immediate revocation)
- [network_tests.rs](crates/uep-transport/tests/network_tests.rs) (unprivileged provider rejection, tampered tokens, zero-credit backpressure, remote cancel).
