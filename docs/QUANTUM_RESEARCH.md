# Quantum Physics & Privacy-Preserving Computation Research Track (`QUANTUM_RESEARCH.md`)

This document defines two strictly separated research tracks for UEP:
1. **Genuine Physical Quantum Technologies** (QKD, QRNG, quantum networks, entanglement).
2. **Experimental Privacy-Preserving Computation** (PQ-compatible commitments, verifiable aggregation, differential privacy).

Neither physical quantum hardware nor experimental privacy modules are required to build, run, or secure standard UEP deployments on conventional computers and networks.

---

## Track A: Physical Quantum Technologies

### 1. Quantum Random Number Generators (QRNG)

- **Physics:** Genuine QRNG derives entropy from inherently nondeterministic quantum measurement outcomes—such as single-photon detection across a 50/50 beam splitter, vacuum phase fluctuations (homodyne detection), or quantum tunneling shot noise.
- **Honesty Rule:** UEP **never** simulates quantum randomness using software PRNGs or system timers and never labels software randomness as QRNG. Standard deployments use the operating system CSPRNG (`getrandom`).
- **Practical Integration Architecture (`EntropyMixer`):**
  - If a host attaches an audited hardware QRNG device (e.g., via PCIe/USB driver or verified local daemon), **never** replace the OS CSPRNG blindly (hardware sensors can fail, bias, or suffer side-channel faults).
  - Instead, combine both via a cryptographic extractor:
    $$\text{seed} = \operatorname{HKDF-Extract}(\text{salt} = \text{OS\_CSPRNG}_{256},\; IKM = \text{QRNG\_Raw}_{256})$$
  - Under this construction, entropy remains at least $\max(H_{\text{OS}}, H_{\text{QRNG}})$ provided either source is unpredictable.
- **Deployment Assessment:** Useful only for high-assurance root key generation / HSM ceremonies; unnecessary and operationally fragile for routine ephemeral connection handling.

### 2. Quantum Key Distribution (QKD)

- **Physics:** Protocols such as **BB84** (prepare-and-measure non-orthogonal photon states) and **E91** (Bell inequality violations over entangled photon pairs) detect eavesdropping via quantum no-cloning and state disturbance.
- **Operational Realities & Trust Limitations:**
  - **Authentication Paradox:** QKD *still requires an authenticated classical channel*; otherwise a trivial man-in-the-middle runs two independent QKD links. Long-term classical authentication still needs post-quantum signatures (**ML-DSA** / **SLH-DSA**).
  - **Distance & Infrastructure:** Point-to-point fiber attenuation limits untrusted links to ~100–200 km; long-distance metropolitan/backbone QKD typically introduces **trusted repeater nodes**, eroding end-to-end zero-trust guarantees unless full quantum repeaters exist.
  - **Physical Side Channels:** Photon-number splitting, detector blinding attacks, and specialized optical hardware cost make QKD impractical for general internet software protocols.
- **UEP Role:** UEP treats QKD solely as an optional out-of-band external pre-shared key (`PSK`) injection hook mixed into `HKDF-Extract(psk_qkd || ss_mlkem)` between directly fiber-linked data centers—never a replacement for `ML-KEM` + `ML-DSA`.

### 3. Quantum Communication Networks & Entanglement

- **Status:** Entanglement swapping, quantum memories, and error-corrected quantum repeaters enable future **Quantum Internet** links for distributed quantum computing, blind quantum computation, and entanglement-assisted clock/consensus primitives.
- **Assessment for UEP:** Classical TCP/QUIC links protected by FIPS 203/204/205 remain superior by orders of magnitude in throughput, routing generality, and deployability for AI-to-software orchestration. UEP keeps transport cleanly abstracted so future quantum-link PSK providers could supply key material without modifying UEP's execution language or authority semantics.

---

## Track B: Experimental Privacy-Preserving Computation (Software Research)

Standard UEP already prevents raw datasets from leaking into LLM context via **persistent references**. Track B investigates cryptographic guarantees *between* tenants, runtimes, and providers in `uep-core::experimental_privacy` (explicitly isolated from the production security core).

| Technique | Capability Enabled | Post-Quantum Status | Experimental Verdict for UEP |
| :--- | :--- | :--- | :--- |
| **Domain-Separated Hash Commitments** | Commit to private record/dataset/aggregate without revealing contents; selective column opening | **Post-quantum secure** (SHA-384/SHAKE256) | **Prototyped in `experimental_privacy`:** lightweight, fast, zero trusted setup. |
| **Lattice / Hash-Based ZKPs (STARKs, Lattice Bulletproofs)** | Prove aggregate bounds, filter satisfaction, or set membership without leaking underlying rows | **Post-quantum secure** (rely on collision-resistant hashes or SIS/MLWE) | **Deferred to external audited crates:** high proof generation cost; classic SNARKs (Groth16/Plonk over BN254/BLS12-381) are **broken by Shor** and forbidden in PQ profiles. |
| **Fully Homomorphic Encryption (FHE — BFV/CKKS/TFHE)** | Compute sums/filters on encrypted provider tables without decrypting at runtime | **Post-quantum secure** (RLWE assumption) | **Research only:** $10^3\times$–$10^5\times$ compute/memory overhead makes FHE unsuitable for interactive UEP pipelines today. |
| **Secure Multiparty Computation (MPC / Secret Sharing)** | Cross-provider private joins without revealing keys to either provider | Information-theoretic / PQ-OT feasible | **Future Phase 3 option** for multi-party IP analytics; requires high interactive round-trip bandwidth. |
| **Bounded Differential Privacy ($\epsilon$-DP / Laplace)** | Add calibrated statistical noise to released aggregates over sensitive tenant tables | Information-theoretic (model-independent!) | **Prototyped in `experimental_privacy`:** low overhead with explicit privacy-budget accounting (`epsilon_spent`). |

All Track B prototypes in `uep-core::experimental_privacy` carry explicit experimental flags and **must not** be relied upon as audited privacy guarantees until external review.
