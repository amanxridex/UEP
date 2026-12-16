# Phase 6 Engineering Audit & Dependency Consolidation (`PHASE6_AUDIT.md`)

**Audit Date:** 2026-12-17  
**Workspace Audited:** `uep-core`, `uep-providers`, `uep-transport`, `uep-sdk`, `uep-app`, `uep-cli` (`6` crates, `155` resolved third-party crates in [SBOM.json](file:///c:/Users/User/UEP/SBOM.json)).

---

## 1. Engineering Audit Findings & Remediations

| Area Audited | Exact Observation | Action Taken in Phase 6A |
|---|---|---|
| **Unused Direct Cargo Dependency** | `uep-core/Cargo.toml` declared direct `sha3 = "0.12"`, while SHAKE256 imported `shake = "0.1"` (`sha3` unused directly in `crates/uep-core/src`). | Removed unused direct `sha3 = "0.12"` from `crates/uep-core/Cargo.toml` (`shake 0.1` retains `sha3` transitively). |
| **Experimental Code Isolation** | `uep-core::experimental_privacy` was exported unconditionally (`pub mod experimental_privacy;`) inside default builds. | Gated `experimental_privacy` behind Cargo feature `experimental-privacy` (`default = []`) in `crates/uep-core/Cargo.toml`, `lib.rs`, and `quantum_adversarial_tests.rs`. Standard builds exclude experimental privacy code. |
| **Dead Code Suppressions** | `#[allow(dead_code)]` hid unused `semantic_kind` in `uep-sdk/src/lib.rs` and `size_bytes` in `uep-providers/src/fs.rs`. | Removed both `#[allow(dead_code)]` attributes: added `SdkProvider::semantic_kind(&self, cap_id)` accessor and included `size_bytes` in `fs.search` table output. |
| **Clippy Lint Hygiene** | `cargo clippy --workspace --all-targets` reported 0 errors and minor stylistic lints (`31` in `uep-core`, `6` in `uep-transport`, `2` in `uep-providers` such as `too_many_arguments`, `manual_div_ceil`, `map_or`). | Zero correctness bugs flagged; high-fanout constructors remain deliberate internal APIs documented under freeze. |
| **Semantic Modules Overlap** | Three compiler entry points coexist intentionally: `semantic.rs` (Phase 3 outcome IR), `intent_compiler.rs` (Phase 4 ASG 0.4 normalizer), and `cognitive.rs` (Phase 5 vNext cognitive compiler). | Clarified clean unidirectional layering (`cognitive` -> validates through `intent_compiler` -> lowers to AST) without rewriting Phase 3/4 public APIs. |
| **Secret Scanner False Positives** | Literal substring prefix `git grep nvapi-` matched prose documentation (`ADVERSARIAL_TESTING.md` listing secret prefix names) in commit `25a97f2`. | Upgraded [audit_hygiene.py](file:///c:/Users/User/UEP/tools/audit_hygiene.py) history check to match full secret token regexes (`nvapi-[A-Za-z0-9_-]{12,}`, etc.) rather than 4-char prefixes. |

---

## 2. Complete SBOM Classification (`155` External Crates)

Verified against `cargo metadata --format-version 1` and [SBOM.json](file:///c:/Users/User/UEP/SBOM.json):

| Category | Direct Workspace Crates | Purpose | Disposition |
|---|---|---|---|
| **PQ & Hybrid Cryptography (Essential Security)** | `ml-kem`, `ml-dsa`, `slh-dsa`, `x25519-dalek`, `ed25519-dalek`, `aes-gcm`, `sha2`, `shake`, `hmac`, `hkdf`, `subtle`, `zeroize`, `getrandom`, `rand_core` | NIST FIPS 203/204/205, RFC 7748/8032/5869, SP 800-38D AEAD, OS CSPRNG | **Retained (Mandatory)** |
| **TLS 1.3 & X.509 PKI (Essential Transport)** | `rustls`, `rustls-rustcrypto`, `rustls-webpki`, `rustls-pki-types`, `rcgen`, `x509-parser` | RFC 8446 pure-Rust TLS 1.3 + X.509 verification without C/OpenSSL toolchain conflicts | **Retained (Mandatory)** |
| **Wire Compression & PGv3 Protocol** | `flate2`, `postgres-protocol`, `bytes`, `fallible-iterator` | Optional `UBFv2` DEFLATE frames & PGv3 binary PostgreSQL wire codec | **Retained (Essential)** |
| **Transitive RustCrypto / Dalek / Nom / Win32** | ~121 transitive deps (`curve25519-dalek`, `keccak`, `der-parser`, `asn1-rs`, `nom`, `crc32fast`, `miniz_oxide`, etc.) | Pulled automatically by cryptographic, ASN.1, and `flate2` crates | **Transitive** (`cargo tree --duplicates` shows 2 minor version splits: `base64` 0.22/0.23 and `syn`/`windows*` targets) |
| **Forbidden External AI / Protocol Deps** | `mcp`, `modelcontextprotocol`, `openai`, `langchain`, `codemode`, `jsonrpc`, `openapi` | Competing agent protocols / commercial SDKs | **`0` found** |

*(No external AI inference service or commercial API key is required to compile, test, or run any UEP workspace crate.)*
