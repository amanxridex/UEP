# UEP Developer Guide

Universal Execution Protocol (UEP) is an independent, non-MCP / non-JSON-RPC AI-to-software execution protocol with a deterministic Rust runtime, polyglot native provider SDKs (`Rust`, `Python`, `TypeScript`), compact wire encodings (`UCTF` / `UBFv2`), encrypted persistent references, and post-quantum security assurances (`ML-KEM-768`, `ML-DSA-65`, `SLH-DSA`, RFC 8446 exporter-bound transport identity).

---

## 1. Quick Start (5 Minutes)

```powershell
# Build CLI binary
cargo build --release -p uep-cli

# Scaffold a project workspace (uep.toml + starter pipeline.uep)
target\release\uep-cli.exe init .\my_uep_app

# Validate syntax & static scopes before execution
target\release\uep-cli.exe validate .\my_uep_app\pipeline.uep

# Execute canonical UEP v0.1 script
target\release\uep-cli.exe execute .\my_uep_app\pipeline.uep

# Execute UEP-ASG 0.4 semantic intent or Cognitive vNext JSON
target\release\uep-cli.exe execute --intent "retrieve(\"users\") | filter(country == \"India\") | project(id, name) | return(limit=2)"
target\release\uep-cli.exe execute --vnext "{\"op\":\"ref_agg\",\"target\":\"events_10k\",\"ttl\":60,\"by\":[\"region\"],\"agg\":[\"cnt\"]}"
```

---

## 2. Running Distributed Polyglot Workflows

UEP supports independent OS processes across languages communicating over `UBFv2` / Hybrid PQ mTLS:

1. Start the discovery & endpoint registry:
   ```powershell
   target\release\uep-cli.exe serve-registry 127.0.0.1:0
   # Prints: READY <registry_addr>
   ```
2. Start and register native providers (Rust, Python, or TypeScript):
   ```powershell
   target\release\uep-cli.exe provider register 127.0.0.1:0 <registry_addr> --kind memdb
   target\release\uep-cli.exe provider register 127.0.0.1:0 <registry_addr> --kind ds
   ```
3. Start the runtime coordinator synchronized with the registry:
   ```powershell
   target\release\uep-cli.exe runtime start 127.0.0.1:0 --registry <registry_addr>
   # Prints: READY <runtime_addr>
   ```
4. Connect with Rust (`UepTcpClient` / `UepMtlsClient`), Python (`UepPythonClient` in `clients/python/uep_client.py`), or TypeScript (`UepTypeScriptClient` in `clients/typescript/uep_client.ts`).

See the complete working standalone external polyglot example in [`examples/standalone_inventory/run_standalone.py`](../examples/standalone_inventory/run_standalone.py) (`< 35`-line Python provider + `< 30`-line TypeScript provider + parallel join over `UBFv2`):

```powershell
python examples\standalone_inventory\run_standalone.py
```

---

## 3. Editor Support

A starter TextMate syntax grammar for `.uep` pipeline scripts is provided at [`editor/uep.tmLanguage.json`](editor/uep.tmLanguage.json).

---

## 4. Security & Conformance Checks

```powershell
# Verify all 6 UEP Conformance Profiles (Core, Semantic, Distributed, Secure, Context, Provider)
target\release\uep-cli.exe conformance --profile all

# Verify Quantum Guard PQC handshake, ML-DSA-65 ExecutionAuthority, and RFC 6962 Merkle audit ledger
target\release\uep-cli.exe security
```

---

## 5. Official Experimental npm Packages (`0.8.0-beta.1`, Pre-Publish Local Workspace)

When building with Node.js `>= 20.0.0`, the npm workspace under `packages/*` provides zero-dependency packages (`@ueprotocol/sdk`, `@ueprotocol/provider`, `@ueprotocol/runtime`, `@ueprotocol/host`, `@ueprotocol/cli`, `@ueprotocol/conformance`):

```powershell
# Build & verify all 6 packages locally
node tools/build_npm_packages.mjs
npm test --workspaces
node tools/validate_npm_packages.mjs
```

See [NPM_DISTRIBUTION.md](NPM_DISTRIBUTION.md) and [PACKAGE_COMPATIBILITY.md](PACKAGE_COMPATIBILITY.md) for registry scope status, binary checksum rules, and security boundaries.
