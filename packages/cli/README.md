# `@uep/cli` (`0.8.0-beta.1` — Experimental Developer Preview)

> **Experimental Preview Notice:** This package wraps the compiled native Rust UEP runtime (`@uep/runtime`). External cryptographic audit & multi-platform non-Windows binaries are pending.

Official command-line interface for scaffolding, validating, discovering operation contracts, and executing workflows in the **Universal Execution Protocol (UEP)**.

---

## Usage

```bash
npx @uep/cli init my-project
npx @uep/cli config-validate my-project/uep.toml
npx @uep/cli validate my-project/pipeline.uep
npx @uep/cli discover --readonly users
npx @uep/cli execute my-project/pipeline.uep
npx @uep/cli conformance --profile core
npx @uep/cli security
```

Zero postinstall download scripts. Delegates exclusively to SHA-256 verified binaries provided by `@uep/runtime`.
