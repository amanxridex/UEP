# Contributing to UEP (`CONTRIBUTING.md`)

Thank you for your interest in **UEP — Universal Execution Protocol** (`0.8.0-beta.1`).

---

## 1. Core Architectural Mandates

1. **Technological Independence:** UEP's core (`crates/*`, `packages/*`, `sdk/*`, `clients/*`) must remain completely independent of MCP, Cloudflare Code Mode, OpenAI Agents SDK, Google A2A, LangChain/LangGraph, OpenAPI, and JSON-RPC. Competitor baselines belong strictly inside `eval-lab/`.
2. **Security-First Changes:** Never weaken `ExecutionAuthority`, `PqIdentityBind`, `UEPRPL01` replay protection, `SandboxedFsProvider` canonicalization, or fail-closed `UEP-E303` guards.
3. **Dual Licensing:** All contributions are dual-licensed under `MIT OR Apache-2.0`.

---

## 2. Verification Before Submitting Changes

```bash
# Rust workspace & all-feature tests
cargo test --workspace --quiet
cargo test -p uep-core --all-features --quiet

# npm workspace build & tests
node tools/build_npm_packages.mjs
npm test --workspaces

# Conformance & hygiene
cargo run -p uep-cli -- conformance
python tools/audit_hygiene.py
```

---

## 3. Security & Confidentiality

- Never commit API keys, `.env` files, private keys, certificates, replay WALs, or encrypted vaults.
- Report security issues via [SECURITY.md](SECURITY.md) rather than public issue trackers.
