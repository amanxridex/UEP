# Mathematical Foundations of UEP Quantum Guard

This document presents the first-principles mathematical and computational foundations underlying **UEP Quantum Guard**. Every mathematical mechanism in UEP solves a specific protocol security, isolation, integrity, or verification problem; complexity without a concrete security requirement is intentionally excluded.

---

## 1. The Quantum Threat Model

Classical public-key cryptography in transport and authentication relies on the presumed intractability of **Integer Factorisation** (RSA) and the **Discrete Logarithm Problem (DLP / ECDLP)** (Diffie-Hellman, X25519, ECDSA, Ed25519).

### 1.1 Shor's Algorithm (Asymmetric Break)

Shor's quantum period-finding algorithm runs in polynomial time $O((\log N)^3)$ gates on a fault-tolerant quantum computer (FTQC) to find the order $r$ of $a \bmod N$ or solve the hidden subgroup problem over finite abelian groups:

- **Impact on UEP:** Classical key exchange (`X25519`, ECDHE) and classical signatures (`Ed25519`, ECDSA, RSA) lose their security guarantees completely once sufficiently large, error-corrected quantum computers exist.
- **Harvest Now, Decrypt Later (HNDL):** Passive adversaries can record classical-encrypted UEP wire transcripts or encrypted dataset references today and retroactively recover session keys once an FTQC is available.
- **UEP Response:** Confidentiality and key establishment must move immediately to **ML-KEM** (or hybrid **X25519 + ML-KEM**), while authentication and execution authority signatures migrate to **ML-DSA** and **SLH-DSA**.

### 1.2 Grover's Algorithm (Quadratic Speedup on Unstructured Search)

Given a black-box oracle $f: \{0,1\}^n \to \{0,1\}$ with $M=1$ marked item, Grover's amplitude amplification locates the marked input in $O(\sqrt{2^n}) = O(2^{n/2})$ oracle evaluations:

- **Impact on Symmetric Ciphers:** A 128-bit key drops to ~$2^{64}$ quantum oracle queries (below UEP's 128-bit long-term safety margin). An **AES-256** key requires ~$2^{128}$ serial quantum oracle evaluations (preserving $\ge 128$-bit quantum security, especially when NIST MAXDEPTH circuit depth limits are accounted for).
- **Impact on Hash Functions:** Preimage search shrinks from $2^n$ to $2^{n/2}$; Brassard-Høyer-Tapp (BHT) quantum collision finding takes $O(2^{n/3})$ time (with $O(2^{n/3})$ quantum memory), though classical/serial-depth constraints limit practical speedup. Using **SHA-384**, **SHA-512**, and **SHAKE256** provides $\ge 192$-bit to $256$-bit preimage bounds and $\ge 128$-bit BHT collision bounds.
- **UEP Response:** Symmetric AEAD uses **AES-256-GCM** exclusively; transcript digests, plan commitments, KDFs, and Merkle audit logs use **SHA-384**, **SHA-512**, and **SHAKE256**.

---

## 2. Lattice-Based Cryptography & Algebraic Foundations

NIST FIPS 203 (**ML-KEM**) and FIPS 204 (**ML-DSA**) operate over structured polynomial quotient rings rather than elliptic curves or $\mathbb{Z}_N^*$.

### 2.1 Cyclotomic Polynomial Ring Arithmetic

Both standards operate in the negacyclic quotient ring:

$$R_q = \mathbb{Z}_q[X] / (X^n + 1)$$

where $n = 256$ is a power of two, and the prime modulus $q$ satisfies $q \equiv 1 \pmod{2n}$ (specifically $q = 3329$ for ML-KEM and $q = 8380417$ for ML-DSA), guaranteeing that $X^{256} + 1$ splits cleanly in $\mathbb{Z}_q[X]$ into degree-2 (ML-KEM) or degree-1 (ML-DSA) factors.

### 2.2 Learning With Errors (LWE) & Module-LWE (MLWE)

Given module rank $k \ge 1$ and an error distribution $\chi$ over $R_q$ with small coefficients:

- **Search-MLWE:** Given $(\mathbf{A}, \mathbf{b} = \mathbf{A}\mathbf{s} + \mathbf{e}) \in R_q^{k \times k} \times R_q^k$ where $\mathbf{s}, \mathbf{e} \leftarrow \chi^k$, recover secret $\mathbf{s}$.
- **Decision-MLWE:** Distinguish $(\mathbf{A}, \mathbf{A}\mathbf{s} + \mathbf{e})$ from $(\mathbf{A}, \mathbf{u})$ with uniformly random $\mathbf{u} \leftarrow R_q^k$.

Module-LWE bridges unstructured LWE (high bandwidth, tightest reduction) and Ring-LWE ($k=1$, maximal algebraic structure) by adjusting $k \in \{2,3,4\}$ for ML-KEM-512/768/1024 without altering the polynomial ring $R_q$.

- **UEP Application:** ML-KEM-768 ($k=3$, NIST Category 3) and ML-KEM-1024 ($k=4$, NIST Category 5) establish forward-secret session keys during the UEP Quantum Handshake.

### 2.3 Module Short Integer Solution (MSIS)

Given uniform matrix $\mathbf{A} \in R_q^{k \times \ell}$ and norm bound $\beta$:

- Find non-zero short vector $\mathbf{z} \in R^\ell$ such that $\mathbf{A}\mathbf{z} \equiv \mathbf{0} \pmod q$ and $0 < \|\mathbf{z}\| \le \beta$.

MSIS underpins collision resistance and unforgeability in lattice signature schemes. **ML-DSA** (FIPS 204) combines MLWE and MSIS via **Fiat-Shamir with Aborts**, enforcing rejection sampling so leaked signatures reveal no statistical information about the secret signing vector.

- **UEP Application:** ML-DSA-65 (NIST Category 3) and ML-DSA-87 (NIST Category 5) sign `ExecutionAuthority` capability tokens, handshake transcripts, and `ExecutionReceipt` records.

### 2.4 Number Theoretic Transform (NTT)

Direct polynomial multiplication in $R_q$ requires $O(n^2)$ base field operations. Because $q \equiv 1 \pmod{256}$ (or $\pmod{512}$), primitive roots of unity exist in $\mathbb{Z}_q$, enabling a finite-field Fast Fourier Transform known as the **Number Theoretic Transform (NTT)**:

$$\hat{f} = \operatorname{NTT}(f), \quad f \cdot g = \operatorname{NTT}^{-1}(\hat{f} \circ \hat{g})$$

This reduces multiplication in $R_q$ from $O(n^2)$ to $O(n \log n)$ operations while supporting constant-time Montgomery/Barrett modular reduction without secret-dependent branches.

---

## 3. Hash-Based Cryptography (Conservative Fallback)

Lattice assumptions (MLWE/MSIS), while heavily studied since 2005–2013, possess richer algebraic structure than cryptographic hash functions. If an unexpected mathematical breakthrough weakened module lattices, pure lattice signatures would fail.

**SLH-DSA** (FIPS 205, formerly SPHINCS+) builds stateless digital signatures strictly from cryptographic hash functions (**SHAKE256** or **SHA-256**) using:

1. **WOTS+** (Winternitz One-Time Signatures) at leaf nodes.
2. **FORS** (Forest of Random Subsets) few-time trees signing the message digest.
3. **XMSS Hypertree** Merkle authentication paths binding ephemeral public keys up to a single long-term root.

- **UEP Application:** The `PqHighAssurance` profile supports SLH-DSA alongside ML-DSA (especially for offline root/policy authorities and long-lived receipt anchors where signature size and latency are secondary to minimal mathematical assumptions).

---

## 4. Information Theory, AEAD, and Domain Separation

### 4.1 Key Derivation & Entropy Extraction (HKDF)

During a UEP Quantum Handshake (especially in hybrid `X25519 + ML-KEM`), raw shared secrets have distinct distributions and algebraic forms. UEP applies **HKDF** (`RFC 5869`) over `SHA-384` or `SHA-512` to extract uniform pseudorandom keying material ($PRK$) and expand strictly domain-separated keys:

$$PRK = \operatorname{HKDF-Extract}(\text{salt} = H(\text{transcript}),\; IKM = ss_{\text{pq}} \| ss_{\text{classical}})$$

$$K_{\text{c2s}}, K_{\text{s2c}}, K_{\text{rekey}}, K_{\text{ref}} = \operatorname{HKDF-Expand}(PRK,\; \text{"UEP-v1|" \| domain\_label \| session\_id \| context})$$

By including the **entire handshake transcript hash** (versions, offered profile, selected profile, both identities, ephemeral public keys, ciphertexts) in key derivation, any man-in-the-middle alteration of profile negotiation produces mismatched session keys even before signature verification completes.

### 4.2 Authenticated Encryption with Associated Data (AEAD)

Session frames and persistent references use **AES-256-GCM**:

- Guarantees **IND-CPA** confidentiality and **INT-CTXT** ciphertext integrity when **(Key, Nonce)** pairs are never reused.
- In GCM, reusing a 96-bit nonce across two messages under the same key exposes $H^k$ in $\mathrm{GF}(2^{128})$ and breaks both confidentiality (XOR of plaintexts) and authentication (Joux's forbidden attack).
- **UEP Enforcement:** Session nonces are deterministically constructed as `(epoch_u32 || monotonic_seq_u64)` with `checked_add` overflow refusal that forces key rotation or connection teardown before $2^{64}$ frames; random nonces are prohibited on high-rate transport streams, and persistent reference encryption derives fresh per-epoch/per-write unique 96-bit nonces paired with HKDF-rotated keys.

### 4.3 Canonical Injective Commitments

Hash concatenation `H(a || b)` is vulnerable to length-extension or boundary-ambiguity collisions (`"ab" || "c"` vs `"a" || "bc"`). UEP constructs domain-separated commitments using explicit length prefixes:

$$\operatorname{Commit}(D, x_1, \dots, x_m) = H(\text{domain} \,\|\, \text{len}(x_1)_{\text{be64}} \,\|\, x_1 \,\|\, \dots \,\|\, \text{len}(x_m)_{\text{be64}} \,\|\, x_m)$$

---

## 5. Merkle Trees & Verifiable Execution Logs

Every `ExecutionReceipt` yields a canonical 48-byte (`SHA-384`) or 64-byte (`SHA-512`) leaf commitment $L_i = H(0x00 \,\|\, \text{canonical\_receipt}_i)$. Internal Merkle nodes compute:

$$N(l, r) = H(0x01 \,\|\, l \,\|\, r)$$

Separating leaf (`0x00`) and internal (`0x01`) domain tags prevents **second-preimage leaf/node confusion attacks** (CVE-2012-2459 style tree-shape ambiguities). Inclusion proofs verify in $O(\log_2 N)$ hashes and $O(\log_2 N)$ space without shipping full audit logs.

**Scope Limitation (Critical Distinction):** A Merkle inclusion proof + ML-DSA signature proves **receipt authenticity, log integrity, and non-equivocation** of what the runtime/provider attested; it does **not** by itself mathematically prove that an external remote service faithfully computed the result without hardware TEEs or verifiable computation proofs.

---

## 6. Information-Flow Security & Authority Monotonicity

UEP enforces two strict partial orders across its execution model:

1. **Trust Lattice** $\mathcal{T} = \{\text{UntrustedData} < \text{ModelInstruction} < \text{RuntimeVerified} < \text{AuthoritySigned}\}$:
   - Untrusted provider results or LLM-generated scripts can *never* promote themselves into `AuthoritySigned` capability permissions (`eval`/dynamic capability expansion is disallowed).
   - Error handlers (`try/catch` and `?`) enforce non-interference for security faults: authorization, budget, cancellation, and sandbox failures cannot be swallowed by model-written fallback code.
2. **Authority Restriction Monotonicity:**
   - Given a signed `ExecutionAuthority` $A$ with capability set $C_A$, tenant $T_A$, read/write bitmask $M_A$, and budget $B_A$, any derived sub-delegation $A'$ must satisfy $C_{A'} \subseteq C_A$, $T_{A'} = T_A$, $M_{A'} \le M_A$, $B_{A'} \le B_A$, and $\text{exp}_{A'} \le \text{exp}_A$.

---

## 7. Formal Verification & Experimental Privacy Boundaries

- **Formal Verification:** UEP models protocol state transitions in **TLA+** (`formal/UEPQuantumGuard.tla`) and verifies finite-state safety invariants via an automated exhaustive state-space verifier in Rust (`crates/uep-core/tests/formal_invariants.rs`) under explicitly stated cryptographic hardness assumptions (Dolev-Yao / unforgeable signatures).
- **Zero-Knowledge & Privacy Computation:** Any zero-knowledge or homomorphic mechanism added experimentally must preserve post-quantum assumptions (e.g., hash-based commit-and-prove, lattice commitments, or bounded Laplace/discrete differential privacy). Elliptic-curve SNARKs (Groth16, Plonk over BN254/BLS12-381) rely on pairings vulnerable to Shor's algorithm and are *not* permitted inside UEP Quantum Guard's production core.

---

## 8. Primitive-to-Problem Mapping

| UEP Security Problem | Mathematical Mechanism | Why Not Simpler? |
| :--- | :--- | :--- |
| Session key establishment against HNDL | ML-KEM-768/1024 + optional X25519 Hybrid (MLWE + ECDH) | ECDH alone is broken by Shor's algorithm |
| Long-lived identity & authority authentication | ML-DSA-65/87 (MLWE/MSIS) & SLH-DSA (Hash-based) | Symmetric HMAC cannot provide third-party non-repudiation or multi-provider verification |
| High-throughput frame & ref encryption | AES-256-GCM + deterministic epoch/seq nonces | 128-bit keys lose security margin under Grover |
| Tamper-evident execution logs | Domain-tagged SHA-384 Merkle trees | Linear hash chains require $O(N)$ verification |
| Transcript & multi-secret mixing | HKDF-SHA384/512 + length-prefixed encoding | Naive concatenation admits ambiguity & downgrade |
| Authorization invariants | Information-flow lattice + TLA+/exhaustive state model | Unit tests alone check only selected traces |
