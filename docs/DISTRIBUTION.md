# UEP Distribution & Private Packaging Guide (`0.7.0-rc3`)

**Release Channel:** Controlled Local Private Beta (NOT publicly published to `crates.io`, PyPI, npm, or GitHub Releases)  
**Packager Script:** [`tools/package_release.py`](file:///C:/Users/User/UEP/tools/package_release.py)

---

## 1. Local Distribution Contents

Running `python tools/package_release.py` produces the self-contained local archive:

- **Archive:** `dist/uep-0.7.0-rc3-windows-amd64.zip` (`4,712,934` bytes, excluded from Git via `.gitignore`)
- **Archive SHA-256:** `3bac56f5f3ee8ad276a18ab82b5ad042e5834e93b1985be498e0582a6d70223f`
- **Included Files:** `32` packaged artifacts plus `CHECKSUMS.sha256` and `PROVENANCE.json`:
  - `bin/uep-cli.exe` (`x86_64-pc-windows-gnu` release binary) and `bin/inference_local.py`
  - `sdk/python/` (`pyproject.toml`, `uep_provider_sdk.py`, `uep_client.py` — zero external PyPI deps)
  - `sdk/typescript/` (`package.json` for `@uep-protocol/sdk`, `uep_provider_sdk.ts`, `uep_client.ts` — Node >= 24)
  - `sdk/rust-crate/Cargo.toml` & `examples/rust_minimal_provider.rs`
  - `config/` (`uep.toml`, `pipeline.uep`, `uep.template.toml`) & `editor/uep.tmLanguage.json`
  - `conformance/vectors.json`, `SBOM.json`, `docs/*`, `install.ps1`, `install.sh`

---

## 2. Target Platform Verification Matrix

| Target Triple | Status on Host | Notes |
| --- | --- | --- |
| `x86_64-pc-windows-gnu` | **Built & Verified** | Compiled with `rustc 1.100.1 (20ddd0171 2026-11-25)` and clean-dir tested |
| `x86_64-pc-windows-msvc` | **Unverified** | Toolchain target not installed on build host |
| `x86_64-unknown-linux-gnu` / `aarch64-apple-darwin` | **Uncompiled / Unverified** | `install.sh` included for POSIX layouts; native compilation on target OS required |

---

## 3. Clean-Environment Installation Verification (`@dist_verify`)

After packing, `tools/package_release.py` unpacked `dist/uep-0.7.0-rc3-windows-amd64.zip` into an isolated temporary folder (`uep_clean_install_18m0g4tq`) outside the UEP workspace and verified:

1. `install.ps1` installed `uep-cli.exe` cleanly into `installed/bin/`.
2. `uep-cli.exe config-validate config/uep.toml` exited `0`: `@config OK version=0.1 tenant=acme profile=PqStandard providers=1`.
3. `uep-cli.exe conformance --profile core` exited `0`: `@conformance PASS profiles_verified=1`.
4. `PYTHONPATH=<unpacked>/sdk/python python examples/python_provider_example.py` exited `0`: `@python-provider checks=5 rows=[['EUR/USD', 1.09]]`.
5. `@dist_verify PASS` observed.
