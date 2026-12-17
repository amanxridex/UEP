# `@ueprotocol/cli` (`0.8.0-beta.1` — Experimental Developer Preview)

> **Experimental Preview Notice:** This package wraps the compiled native Rust UEP runtime (`@ueprotocol/runtime`). External cryptographic audit & multi-platform non-Windows binaries are pending.

Official command-line interface for scaffolding, validating, discovering operation contracts, and executing workflows in the **Universal Execution Protocol (UEP)**.

---

## Usage

```bash
npx @ueprotocol/cli init my-project
npx @ueprotocol/cli config-validate my-project/uep.toml
npx @ueprotocol/cli validate my-project/pipeline.uep
npx @ueprotocol/cli discover --readonly users
npx @ueprotocol/cli execute my-project/pipeline.uep
npx @ueprotocol/cli conformance --profile core
npx @ueprotocol/cli security
```

Zero postinstall download scripts. Delegates exclusively to SHA-256 verified binaries provided by `@ueprotocol/runtime`.
