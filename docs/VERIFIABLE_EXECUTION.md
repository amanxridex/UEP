# UEP Verifiable Execution Receipts (`VERIFIABLE_EXECUTION.md`)

**UEP Verifiable Execution Receipts** provide tamper-evident, post-quantum signed attestations of completed executions alongside an $O(\log N)$ Merkle audit log.

---

## 1. Scope & Truthfulness Boundary (Critical)

A signed `ExecutionReceipt` + `MerkleAuditLog` inclusion proof establishes:
1. **Receipt Origin & Non-Equivocation:** Which attested runtime/provider identity signed the record under **ML-DSA-65 / ML-DSA-87 / SLH-DSA / Hybrid**.
2. **Input/Output/Plan Commitments:** Exact canonical `SHA-384` commitments binding the request, compiled `plan_digest`, `ExecutionAuthority` digest, capabilities (`cap_id`, `cap_digest`, `effect`), inputs, output/error, resource consumption, timestamps, and `policy_version`.
3. **Tamper-Evident History:** Domain-separated (`0x00` leaf / `0x01` node) `SHA-384` Merkle inclusion proofs verify membership in the log root without revealing sibling audit payloads.

**What a receipt does NOT prove:** A signed receipt alone is **not** a mathematical proof of computational correctness for external remote services. Proving that an untrusted third-party API executed a query faithfully requires hardware attestation (TEE) or post-quantum verifiable computation / ZK proofs.

---

## 2. Receipt Structure & Commitments

- `commit_inputs`: `SHA-384("UEP-IN-COMMIT-v1" || len || canonical_ubfv2_inputs)`
- `commit_output`: `SHA-384("UEP-OUT-COMMIT-v1" || len || canonical_ubfv2_value || len || err_str)`
- `signing_digest`: `SHA-384("UEP-RECEIPT-v1" || len || canonical_receipt_body)`
- `MerkleAuditLog`:
  - Leaf: `SHA-384(0x00 || encoded_receipt)`
  - Node: `SHA-384(0x01 || left_hash || right_hash)`
  - Signature verification is enforced **prior to** inserting any leaf into `MerkleAuditLog`.
