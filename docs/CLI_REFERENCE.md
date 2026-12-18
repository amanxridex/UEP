# UEP CLI Reference (`uep-cli`)

Build the release binary once:

```powershell
cargo build --release -p uep-cli
```

---

## 1. Canonical Developer Commands

| Command | Arguments | Purpose |
| --- | --- | --- |
| `help` | `-` | Display canonical commands and benchmark/alias summary |
| `init` | `[dir]` | Scaffold `uep.toml` and starter `pipeline.uep` |
| `runtime start` | `[bind] [--registry <addr>]` | Start standalone or registry-linked UEP runtime server (`READY <addr>`) |
| `provider register` | `<bind> <reg_addr> [--kind memdb\|ds]` | Start and register a native `memdb` or `ds` provider process |
| `discover` | `[--query <q>]` | Inspect capability discovery manifest & L0/L1/L2 metadata |
| `execute` | `[--readonly] [--intent\|--vnext] <expr\|file.uep>` | Run canonical UEP, UEP-ASG 0.4 (`--intent`), or Cognitive vNext (`--vnext`) |
| `validate` | `<script\|file.uep>` | Parse, verify version/syntax, and check capability visibility without execution |
| `conformance` | `[--profile all\|core\|semantic\|distributed\|secure\|context\|provider]` | Execute one or all 6 formal conformance profiles |
| `security` | `-` | Verify Hybrid PQ handshake (`ML-KEM-768`/`ML-DSA-65`), CEA, and Merkle audit log |

---

## 2. Legacy Evaluation, Service & Benchmark Commands (Preserved)

| Command | Purpose |
| --- | --- |
| `demo` / `net-demo` | Single-process runtime demo and 4-process TCP distributed workflow demo |
| `run <file.uep>` | Execute a `.uep` file directly with demo admin session |
| `eval [--readonly] <script>` | Inline UEP v0.1 evaluator used by automated eval harnesses |
| `eval-intent [--readonly] <asg>` | Inline UEP-ASG 0.4 Universal Intent Compiler evaluator |
| `eval-vnext [--readonly] <json>` | Inline UEP Cognitive vNext JSON compiler evaluator |
| `serve-registry [bind]` | Start standalone Registry server (`READY <addr>`) |
| `serve-runtime <bind> <reg>` | Alias for `runtime start <bind> --registry <reg>` |
| `serve-provider-memdb <bind> <reg>` | Alias for `provider register <bind> <reg> --kind memdb` |
| `serve-provider-ds <bind> <reg>` | Alias for `provider register <bind> <reg> --kind ds` |
| `bench` / `bench-p2` / `bench-pqc` / `bench-p3` / `bench-p4` | Phase 1-4 microbenchmark suites |
| `sustained-bench [secs] [clients]` | Multi-client PQ-mTLS sustained throughput & latency benchmark |
| `stage-profile` | Phase 6D 12-stage runtime nanosecond latency breakdown |
| `sustained-suite [secs] [clients]` | Categorized PQ-mTLS workload benchmark (`W1_SimpleFilter` .. `W4_MixedEnterprise`) |
