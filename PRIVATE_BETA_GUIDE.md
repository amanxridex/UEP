# UEP Private Beta Programme Guide (`PRIVATE_BETA_GUIDE.md`)

**Programme Status:** Controlled Private Beta (`0.7.0-rc3`, `tag: phase7-rc3`)  
**Important:** Private beta availability does **not** represent production certification. External cryptographic audit and `ProVerif` / `Tamarin` symbolic verification remain pending ([KNOWN_LIMITATIONS.md](file:///c:/Users/User/UEP/KNOWN_LIMITATIONS.md)).

---

## 1. Safety-First Beta Defaults

Every beta scaffold (`uep-cli init`) configures conservative sandbox defaults:

1. **Isolated Development Environment:** Loopback binding (`127.0.0.1:0`) only; zero public network exposure.
2. **Synthetic / Authorized Test Data Only:** Never point beta providers at production data or live PII.
3. **Read-Only Default Principals & Human Approval Gate:** `UepNativeHost` defaults to `DenyWritesGate`, blocking all `Effect::Write` plans unless an explicit `CallbackApprovalGate` approves the AST digest.
4. **Post-Quantum Profile Default:** `UEP-PQ-Standard` (`X25519MLKEM768` + `ML-DSA-65` `PqIdentityBind`) with strict literal-secret rejection in `uep.toml`.

---

## 2. Included Beta Package Contents & Documentation Index

| Resource | Purpose |
|---|---|
| [DEVELOPER_GUIDE.md](file:///c:/Users/User/UEP/DEVELOPER_GUIDE.md) | 5-minute quick start (`init`, `config-validate`, `validate`, `execute`, `host`) |
| [SPECIFICATION.md](file:///c:/Users/User/UEP/SPECIFICATION.md) & [IMPLEMENTER_GUIDE.md](file:///c:/Users/User/UEP/IMPLEMENTER_GUIDE.md) | Normative protocol semantics, `UEP\x02` wire framing, & non-Rust implementer guide |
| [NATIVE_AI_HOST.md](file:///c:/Users/User/UEP/NATIVE_AI_HOST.md) | Conversational Native AI Host architecture & `uep.toml` schema |
| [SDK_REFERENCE.md](file:///c:/Users/User/UEP/SDK_REFERENCE.md) & [CLI_REFERENCE.md](file:///c:/Users/User/UEP/CLI_REFERENCE.md) | `< 35`-line Rust, Python, & TypeScript provider APIs + CLI flags |
| [CONFORMANCE_PROFILES.md](file:///c:/Users/User/UEP/CONFORMANCE_PROFILES.md) | `uep-cli conformance --profile all` & `conformance/run_conformance.py` |
| [KNOWN_LIMITATIONS.md](file:///c:/Users/User/UEP/KNOWN_LIMITATIONS.md) | Explicit gaps, blocked live stacks, and sub-1B CPU model limits |

---

## 3. Private Beta Feedback & Bug Reporting Template

Submit structured beta reports to private maintainers (never open public issues for security bugs):

```text
UEP Version / Git Tag: 0.7.0-rc3
OS / Toolchain / SDK: [Windows 11 | Linux | macOS] + [Rust | Python | Node >=24]
Conformance Profile Affected: [Core | Semantic | Distributed | Secure | Context | Provider]
Reproduction Command / Minimal .uep Script:
Observed Output / UEP-E* Error Code:
Expected Behavior:
```

---

## 4. Security Vulnerability Reporting Procedure

- **DO NOT** disclose exploitable sandbox escapes, TLS downgrade paths, replay bypasses, or key-leakage defects publicly before remediation.
- Encrypt reproduction traces and attach affected crate (`uep-core`, `uep-transport`, `uep-host`, `uep-providers`), profile (`UEP-PQ-*`), and SHA-256 of the binary/bundle from `PROVENANCE.json`.
