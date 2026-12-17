# UEP Developer Integration & Adoption Guide (`INTEGRATION_GUIDE.md`)

**Scope:** Clean external adoption across **Rust**, **Python 3**, **TypeScript (Node >= 24)**, and **Direct Raw `UEP\x02` WireSockets** using ONLY packaged artifacts (no access to workspace crate internals required).

---

## 1. Packaged Developer Artifact Bundle

Run the isolated verifier to confirm external developers only need distributed artifacts (`uep-cli.exe`, `uep_provider_sdk.{py,ts}`, `uep_client.{py,ts}`, docs):

```powershell
python examples\adoption\verify_adoption.py
```

Verified output (`@adoption PASS`):
- Scaffolds `uep.toml` + `pipeline.uep` (`uep-cli init`), validates schema & secret hygiene (`uep-cli config-validate`), and executes canonical pipelines cleanly inside a fresh temp directory with zero repo `PYTHONPATH`.

---

## 2. Minimal Native Provider Code Sizes & Integration Examples

| Integration Target | Source File | Code Lines | Conformance Verified |
|---|---|---:|---|
| **Rust Native Provider (`uep-sdk`)** | [`minimal_provider.rs`](file:///c:/Users/User/UEP/crates/uep-sdk/examples/minimal_provider.rs) | **29 lines** | `6` SDK checks passed (`cargo run -p uep-sdk --example minimal_provider`) |
| **Python 3 Provider (`uep_provider_sdk.py`)** | [`python_provider_example.py`](file:///c:/Users/User/UEP/examples/adoption/python_provider_example.py) | **29 lines** | `5` SDK checks passed (`UEP-E202`/`E203`/`E301`/`E402`) |
| **TypeScript Provider (`uep_provider_sdk.ts`)** | [`typescript_provider_example.ts`](file:///c:/Users/User/UEP/examples/adoption/typescript_provider_example.ts) | **24 lines** | `5` SDK checks passed via native Node v24 TS stripping |
| **Direct Raw Wire Client (Stdlib TCP, zero SDK)** | [`direct_wire_client.py`](file:///c:/Users/User/UEP/examples/adoption/direct_wire_client.py) | **83 lines** | Raw `UEP\x02` binary `Ping (0x13)` -> `Handshake (0x01)` -> `Execute (0x07)` |

---

## 3. Configuration & Environment Setup (`uep.toml`)

1. Initialize and validate your project configuration:
   ```powershell
   uep-cli.exe init .\my_service
   uep-cli.exe config-validate .\my_service\uep.toml
   ```
2. Supply runtime signing secrets via environment variables only (literal keys inside `uep.toml` are rejected with `UEP-E301`):
   ```powershell
   $env:UEP_HMAC_SECRET = "replace-with-32-byte-random-secret"
   ```
3. Start your local standalone runtime or link remote providers via registry:
   ```powershell
   uep-cli.exe runtime start 127.0.0.1:0
   ```
