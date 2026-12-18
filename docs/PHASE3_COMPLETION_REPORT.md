# UEP — Phase 3 Comprehensive Completion Report

**Project:** Universal Execution Protocol (UEP)  
**Phase:** Phase 3 — AI-Native Intelligence, Mathematical Optimisation & Security Assurance  
**Report Date:** 2026-12-16  
**Host Verification Environment:** Microsoft Windows 11 Pro (`10.0.22631`), Intel(R) Core(TM) i5-8500 CPU @ 3.00GHz (6 cores, 16 GiB RAM, GT 710 2 GiB GPU unused for LLM inference), `rustc 1.100.1 (20ddd0171 2026-11-25)`, OpenJDK `21.0.12.1`, Python `3.14.6`, Node.js `v24.18.0`.

> **Core Independence Confirmation:** `crates/uep-core`, `crates/uep-providers`, `crates/uep-transport`, and `crates/uep-cli` contain **zero dependencies** on Anthropic MCP, Cloudflare Code Mode, OpenAI Agents SDK, Google A2A, LangChain, LangGraph, OpenAPI, or JSON-RPC. Commercial AI API keys are neither required nor used to build, test, or run UEP.

---

## 1. Final Rust Workspace Test Results

Reproducible command:
```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"; cargo test --workspace
```

**Total Result:** **`44 passed; 0 failed; 0 ignored`** across all workspace crates (`CARGO_TEST_EXIT=0`):

| Crate | Test Suite | Passed | Failed | Scope Covered |
| :--- | :--- | ---: | ---: | :--- |
| `uep-core` | `audit_regressions.rs` | 7 | 0 | OOM/depth wire guards, checked integer math, WAW planner edges, compound ref CSPRNG |
| `uep-core` | `conformance_tests.rs` | 1 | 0 | Shared binary wire test vectors + malformed vector rejection |
| `uep-core` | `core_tests.rs` | 5 | 0 | Lexer, parser spans, token proxy, UCTF/UBF roundtrip, parallel DAG waves |
| `uep-core` | `formal_invariants.rs` | 2 | 0 | Rust exhaustive BFS state-space verifier + runtime correspondence checks |
| `uep-core` | `phase2_subsystem_tests.rs` | 5 | 0 | Adaptive discovery, `UBFv2` columnar/DEFLATE, lazy refs, optimiser CSE, HMAC/audit chain |
| `uep-core` | `phase3_intelligence_tests.rs` | 3 | 0 | Semantic Core, Adaptive Context + `ExecutionMemory`, Pareto `CostVector` + `AuthorityProofVerifier` + `Recovery` |
| `uep-core` | `property_fuzz_tests.rs` | 2 | 0 | 500 corrupted wire frames + 500 mutated scripts with zero panics |
| `uep-core` | `quantum_adversarial_tests.rs` | 7 | 0 | PQ/Hybrid handshakes, SLH-DSA tamper, CEA plan substitution, replay WAL crash recovery, ref vault & Merkle consistency |
| `uep-providers` | `uep_integration_tests.rs` | 8 | 0 | Parallel joins, pipelines, control flow/fallbacks, budgets, discovery, refs, UBF async cancel |
| `uep-transport` | `network_tests.rs` | 4 | 0 | Multi-provider TCP, streaming, async cancel, PQ handshake/rekey, provider-side CEA & `RequireStandardPqTls` gate |
| **Total** | **10 integration binaries (0 unit tests)** | **44** | **0** | **100% pass, zero skipped** |

---

## 2. Python and TypeScript Interoperability Results

Both non-Rust clients implement the UEP Binary Wire v0.2 (`UEP\x02` / `UBFv2`) specification independently from scratch using zero Rust bindings or shared internal libraries.

1. **Python 3 Standard-Library Client** ([clients/python/uep_client.py](../clients/python/uep_client.py), [clients/python/test_conformance.py](../clients/python/test_conformance.py))
   - Command: `python clients/python/test_conformance.py` -> Exit code **`0`** (`PY_EXIT=0`).
   - Verified: `Wire vectors & malformed frames passed (8 checks)` + `Live 5-process cross-language TCP conformance passed!`.
2. **TypeScript (Node.js v24.18.0) Client** ([clients/typescript/uep_client.ts](../clients/typescript/uep_client.ts), [clients/typescript/test_conformance.ts](../clients/typescript/test_conformance.ts))
   - Command: `node clients/typescript/test_conformance.ts` -> Exit code **`0`** (`TS_EXIT=0`).
   - Verified: `Wire vectors & malformed frames passed (8 checks)` + `Live 5-process cross-language TCP interoperability passed!`.
3. **Rust Live 5-Process Demo (`uep-cli net-demo`)**
   - Command: `cargo run -p uep-cli -- net-demo` -> Exit code **`0`** (`NET_DEMO_EXIT=0`), `waves=2 ops=6 ms=6 stream_chunks=1`, joined result `table(region|cnt|due; 2 rows)["APAC"|1|800.0; "EU"|1|450.0]`.

---

## 3. Official TLA+ TLC Verification Results

Reproducible command:
```powershell
java -XX:+UseParallelGC -cp "target\tools\tla2tools.jar" tlc2.TLC -workers auto -deadlock -metadir "target\tools\states" -config "formal\UEPQuantumGuard.cfg" "formal\UEPQuantumGuard.tla"
```

- **Verifier:** Official `TLC2 Version 2026.12.16.022133 (rev: 7c00e6c)`, `6 workers on 6 cores`.
- **Specification & Config:** [formal/UEPQuantumGuard.tla](../formal/UEPQuantumGuard.tla), [formal/UEPQuantumGuard.cfg](../formal/UEPQuantumGuard.cfg).
- **States Generated:** **`76,874,753`**
- **Distinct States Found:** **`2,653,056`**
- **Remaining Queue:** **`0`** (exhaustive finite-model exploration)
- **Search Depth (Diameter):** **`15`**
- **Fingerprint Collision Probability Estimate:** `5.1E-7` (`01min 19s`)
- **Invariant Violations Found:** **`0`** across `TypeOK` and **`Inv1`–`Inv11`** (including `Inv11_OptimisationPreservesAuthority`).
- **Model Bounds (`UEPQuantumGuard.cfg` & `UEPQuantumGuard.tla`):**
  - `Tenants = {"tenant_a", "tenant_b"}`
  - `Clients = {"c1", "c2"}`
  - `Capabilities = {"read_db", "write_db"}`
  - `Profiles = {0, 2, 4}` (Classical=0, PqStandard=2, PqHigh=4)
  - `MaxBudget = 2`, `WriteNonces = {"n1", "n2"}`, `RefIds = {"r1"}`, `MaxLogLen = 2`, `Cardinality(authorities) < 2`.
- **Verification Limitations:**
  - Finite-state bounded cardinality (`<= 2` active authorities, `1` ref ID, `2` clients) cannot verify unbounded heap concurrency or Rust memory-safety semantics.
  - Assumes symbolic Dolev-Yao unforgeability (`EUF-CMA` signatures, collision-resistant `SHA-384`, `INT-CTXT` `AES-256-GCM`).
  - Symbolic cryptographic protocol provers (`ProVerif`, `Tamarin`) were **not executed** because neither binary is installed on the host.

---

## 4. Actual Tokeniser Measurements Across All Tested Representations

**Methodological Note:** Token counts below were computed over **`75` manually authored held-out ground-truth reference instructions** (`eval-lab/generate_tasks.py` / `eval-lab/tasks.json`) matched identically across all 5 representations using real HuggingFace `AutoTokenizer` vocabularies (**not** heuristic estimators and distinct from live model generation outputs in Section 5). All `108` tasks (`33 dev + 75 held_out`) passed execution verification (`108/108`, `ground_truth_mismatches: []`) against `target/release/uep-cli.exe eval [--readonly]`.

Reproducible command:
```powershell
python eval-lab/run_eval.py
```

### 4.1 Cold Schema / Interface Catalog Tokens (`8`-Operation Platform Surface)

| Format | `Qwen/Qwen2.5-0.5B-Instruct` Tokens | `HuggingFaceTB/SmolLM2-135M-Instruct` Tokens |
| :--- | ---: | ---: |
| **MCP JSON Schema Catalog** | `429` | `446` |
| **UEP Typed Signatures (`uep_sigs`)** | `64` | `87` |
| **Code Mode Terse Interface (`codemode`)** | **`40`** | **`51`** |
| **UEP Semantic Core IR (Server-Resolved)** | **`0`** (intent resolved deterministically in runtime) | **`0`** |

### 4.2 Mean Output Tokens & Mean Total Cold Context Tokens (`75` Held-Out Tasks)

| Representation | Qwen Mean Out | Qwen Mean Cold Total | SmolLM2 Mean Out | SmolLM2 Mean Cold Total |
| :--- | ---: | ---: | ---: | ---: |
| **MCP (`tools/call`)** | `50.36` | `497.03` | `52.47` | `517.21` |
| **UEP v0.1 (`uep_v01`)** | `27.91` | `109.57` | `33.00` | `138.75` |
| **Code Mode (`codemode_js`)** | `26.23` | `83.89` | `31.93` | `101.68` |
| **UEP Compact (`uep_compact`)** | **`24.77`** | `106.44` | `30.15` | `135.89` |
| **UEP Semantic IR (`semantic_ir`)** | `25.91` | **`43.57`** | **`29.36`** | **`48.11`** |

- **Key Finding:** On **cold prompt total tokens**, terse untyped `Code Mode` (`83.89` / `101.68`) outperforms `UEP v0.1` (`109.57` / `138.75`) and `UEP Compact` (`106.44` / `135.89`) because UEP includes explicit typed read/write signatures (`64` / `87` vs `40` / `51`). `UEP Compact` beats Code Mode on **mean output tokens** under both tokenisers (`24.77` vs `26.23` on Qwen; `30.15` vs `31.93` on SmolLM2), and `Semantic IR` (`43.57` / `48.11`) beats both by avoiding upfront capability catalog injection when intents resolve server-side.

---

## 5. SmolLM2 and Qwen Model Evaluation Results (Complete Raw Record)

Reproducible command:
```powershell
python eval-lab/run_eval.py --run-model --models "HuggingFaceTB/SmolLM2-135M-Instruct,Qwen/Qwen2.5-0.5B-Instruct" --limit 10
```

Configuration: Local CPU (`device="cpu"`, `torch.float32`), greedy decoding (`do_sample=False`), `max_new_tokens=64`, unconstrained (no grammar/CFG logit masking), 5 diverse `dev`-only few-shot examples (`simple_query_00`, `multi_provider_00`, `large_dataset_00`, `aggregation_00`, `conditional_execution_00` or first 5 categories seen in dev split), tested on `10` held-out tasks (`2` per category). Raw file preserved at [eval-lab/results.json](../eval-lab/results.json).

### 5.1 Complete `HuggingFaceTB/SmolLM2-135M-Instruct` Outputs (All 10 Cases Included)

Mean generation time: `6,457.2 ms`, token cap hit (`64` generated tokens due to continuation past stopping line prior to post-extraction).

| Task ID | Task Prompt | Executed `rc=0`? | Semantically Faithful? | Verbatim Extracted Model Output & Error / Mismatch Reason |
| :--- | :--- | :---: | :---: | :--- |
| `simple_query_03` | List active users from Japan on plan free, returning up to 8 rows. | Yes | **Yes** | `return read memdb.query(table="users") \| filter(country == "Japan") \| limit(8)` (Matches ground-truth fixture `uep_v01`) |
| `simple_query_04` | List active users from Brazil on plan pro, returning up to 9 rows. | Yes | **Yes** | `return read memdb.query(table="users") \| filter(country == "Brazil") \| limit(9)` (Matches ground-truth fixture `uep_v01`) |
| `large_dataset_03` | Inspect 10,000 events dataset without returning all rows: select region,revenue limit 25. | Yes | **NO** | `return read memdb.query(table="users") \| filter(country == "India") \| limit(25)` — Wrong provider/table (`users` instead of `ds.load("events_10k")`), ignored `select(region, revenue)`. |
| `large_dataset_04` | Inspect 10,000 events dataset without returning all rows: select region,revenue limit 30. | Yes | **NO** | `return read memdb.query(table="users") \| filter(country == "India") \| limit(30)` — Wrong provider/table (`users` instead of `ds.load("events_10k")`), ignored `select(region, revenue)`. |
| `aggregation_03` | Calculate spend sum and user count grouped by plan for Japan. | Yes | **NO** | `n = read memdb.query(table="users") \| filter(country == "Japan") \| count()\nif n >= 2 { return "large" } else { return "small" }` — Ran threshold branch instead of `group(by=[plan]) \| agg(cnt=count(), total=sum(spend))`. |
| `aggregation_04` | Calculate spend sum and user count grouped by plan for Brazil. | Yes | **NO** | `n = read memdb.query(table="users") \| filter(country == "Brazil") \| count()\nif n >= 2 { return "large" } else { return "small" }` — Ran threshold branch instead of `group/agg`. |
| `persistent_ref_03` | Keep 10k events as persistent @ref for 150s. | **NO** | **NO** | `return read memdb.query(table="events") \| filter(country == "India") \| limit(150)` -> `UEP-E500 Table 'events' does not exist`. |
| `persistent_ref_04` | Keep 10k events as persistent @ref for 180s. | **NO** | **NO** | `return read memdb.query(table="events") \| filter(country == "India") \| limit(10)` -> `UEP-E500 Table 'events' does not exist`. |
| `multi_provider_03` | Query customers with unpaid status, load dataset invoices_2026, inner join on invoice_id == id, and group count by region. | **NO** | **NO** | `u = read memdb.query(table="customers") \| filter(status == "unpaid") \| group(by=[region]) \| count()\nif u >= 2 { return "large" } else { return "small" }` -> `UEP-E203 Unknown column 'region' in group()`. |
| `multi_provider_04` | Query customers with unpaid status, load dataset invoices_2026, inner join on invoice_id == id, and group count by region. | **NO** | **NO** | Identical error to `multi_provider_03` -> `UEP-E203 Unknown column 'region' in group()`. |

### 5.2 Complete `Qwen/Qwen2.5-0.5B-Instruct` Outputs (All 10 Cases Included)

Mean generation time: `15,254.2 ms`. Bounded deterministic syntax repair rescued `0` additional cases (`0/6` errors fixed by `;`->newline / `return` prefix repair).

| Task ID | Task Prompt | Executed `rc=0`? | Semantically Faithful? | Verbatim Extracted Model Output & Error / Mismatch Reason |
| :--- | :--- | :---: | :---: | :--- |
| `simple_query_03` | List active users from Japan on plan free, returning up to 8 rows. | Yes | **Yes** | `return read memdb.query(table="users") \| filter(country == "Japan") \| limit(8)` |
| `simple_query_04` | List active users from Brazil on plan pro, returning up to 9 rows. | **NO** | **NO** | `return read memdb.query(table="users") \| filter(country == "Brazil", plan == "pro") \| limit(9)` -> `UEP-E201 Expected ')', found Comma` (invented comma-AND syntax trying to match `"on plan pro"`). |
| `large_dataset_03` | Inspect 10,000 events dataset without returning all rows: select region,revenue limit 25. | Yes | **Yes** | `return read ds.load(name="events_10k") \| select(region, revenue) \| limit(25)` |
| `large_dataset_04` | Inspect 10,000 events dataset without returning all rows: select region,revenue limit 30. | Yes | **Yes** | `return read ds.load(name="events_10k") \| select(region, revenue) \| limit(30)` |
| `aggregation_03` | Calculate spend sum and user count grouped by plan for Japan. | Yes | **Yes** | `return read memdb.query(table="users") \| group(by=[plan]) \| agg(cnt=count(), total=sum(spend))` |
| `aggregation_04` | Calculate spend sum and user count grouped by plan for Brazil. | **NO** | **NO** | `return read memdb.query(table="users") \| group(by=[plan]) \| agg(cnt=count(), total=sum(spend)) \| where(plan == "Brazil")` -> `UEP-E201 Unknown pipe operator 'where'`. |
| `persistent_ref_03` | Keep 10k events as persistent @ref for 150s. | **NO** | **NO** | `return read ds.load(name="events_10k") \| persist(ref=150s) \| limit(10000)` -> `UEP-E201 Unknown pipe operator 'persist'`. |
| `persistent_ref_04` | Keep 10k events as persistent @ref for 180s. | **NO** | **NO** | `return write fs.write(path="events_10k", content=read memdb.query(table="events")) \| limit(10000) \| ref(ref="events_10k", duration=180s)` -> `UEP-E201 Expected identifier for capability segment, found Write`. |
| `multi_provider_03` | Query customers with unpaid status, load dataset invoices_2026, inner join on invoice_id == id, and group count by region. | **NO** | **NO** | `u = read memdb.query(table="customers") \| filter(status == "unpaid")\nt = read ds.load(name="invoices_2026")\nj = join(u, t, on=(u.invoice_id == t.id), kind="inner")\nreturn j \| group(by=[region]) \| agg(cnt=count` -> `UEP-E201 Expected '(', found Eof` (hit `max_new_tokens=64` cutoff 3 tokens before `())`). |
| `multi_provider_04` | Query customers with unpaid status, load dataset invoices_2026, inner join on invoice_id == id, and group count by region. | **NO** | **NO** | Identical truncation to `multi_provider_03` (`UEP-E201 Expected '(', found Eof`). |

---

## 6. First-Attempt Syntax Validity vs. Semantic Correctness

| Model (Unconstrained CPU Greedy) | Syntax & Parse Valid (`!UEP-E201`) | Executed Cleanly (`rc=0`) | Bounded Repair Added | Semantically Correct Output Among `rc=0` |
| :--- | ---: | ---: | ---: | ---: |
| `HuggingFaceTB/SmolLM2-135M-Instruct` | `10 / 10` (`100%`) | `6 / 10` (`60.0%`) | `+0` | **`2 / 6` (`33.3%`)** |
| `Qwen/Qwen2.5-0.5B-Instruct` | `4 / 10` (`40.0%`) | `4 / 10` (`40.0%`) | `+0` | **`4 / 4` (`100.0%`)** |

*Critical Observation:* `SmolLM2-135M` achieved `100%` syntax validity simply by parroting dev few-shot templates (`users` queries and `if/else` conditionals) regardless of the prompt. Conversely, `Qwen2.5-0.5B` understood more task intent (`events_10k`, `join`, `plan`), but failed UEP grammar without constrained decoding because of SQL/Python habits (`where`, `,`, `persist`) and the `64`-token cap.

---

## 7. End-to-End Task Completion Accuracy

Strict end-to-end completion (executed `rc=0` **AND** matched the requested prompt intent):
- **`HuggingFaceTB/SmolLM2-135M-Instruct`:** **`2 / 10` (`20.0%`)**
- **`Qwen/Qwen2.5-0.5B-Instruct`:** **`4 / 10` (`40.0%`)**
- **Reference Ground-Truth Suite (Manually Authored Scripts):** **`108 / 108` (`100.0%`)**

---

## 8. Equivalent-Task Comparisons Against MCP & Code Mode (Including Unfavorable Findings)

Where UEP performs **worse** or trades off overhead:
1. **Unconstrained Zero-Shot / Small-Model Reliability (Worse Than MCP JSON & Code Mode JS):** Because open-weight models are pretrained overwhelmingly on JSON tool calls and JavaScript/Python, unconstrained small models (`0.135B–0.5B`) suffer `60%–80%` task failure on UEP without grammar-constrained decoding (`GBNF`/`FSM` logit masking) or fine-tuning.
2. **Cold Interface Prompt Tokens vs. Terse Code Mode (Worse):** UEP typed signatures (`64` Qwen / `87` SmolLM2 tokens) consume **`60%–71%` more prompt catalog tokens** than a terse untyped JS `search()`/`execute()` interface (`40` Qwen / `51` SmolLM2 tokens). Only `UEP Semantic IR` (`0` schema catalog tokens) outperforms terse Code Mode on total cold tokens (`43.57` vs `83.89` on Qwen).
3. **High-Entropy Wire Compression Ratio (Marginal Gain Over `zlib(JSON)`):** On `5,000` rows with `5,000` unique strings (`high_cardinality_unique`), `zlib(UBFv2)` is `41,894 B` vs `zlib(JSON) = 43,246 B` — only **`3.1%` smaller**, vs `43.8%`–`55.6%` smaller on skewed/low-cardinality workloads (`low_cardinality_10` / `medium_cardinality_500`).
4. **Cold Connection + Post-Quantum Handshake Overhead:** A fresh classical/HMAC TCP handshake+query takes `5.45 ms` (and a fresh PQ Hybrid handshake in `bench-pqc` takes `2.99 ms`–`9.09 ms` and `13,360 B`–`17,900 B`), whereas reused sessions drop per-query latency to `0.09 ms` (`bench-p3`) / `0.11 ms` (`bench-pqc`).
5. **Untested Multi-Turn MCP / Code Mode Live Inference Loops:** `eval-lab/` did not yet execute live multi-turn JS V8 sandboxes or MCP JSON-RPC loops using larger `7B+` or frontier SaaS models; comparative cold token ratios above compare identical serialized specifications, not end-to-end hosted LLM accuracy.

---

## 9. Controlled Performance Benchmark Results

Reproducible commands:
```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
cargo run -p uep-cli --release -- bench-p3
cargo run -p uep-cli --release -- bench-p2
cargo run -p uep-cli --release -- bench-pqc
```

### Latest `bench-p3` Run (`--release`, post-final-code-edit)

1. **Equally Compressed Format Parity (`5,000` rows, `4` cols):**
   - `low_cardinality_10`: raw `JSON=306,951 B`, `CBOR=234,723 B`, `UBFv2=55,688 B` | `zlib`: `JSON=28,142 B`, `CBOR=37,694 B`, **`UBFv2=15,818 B`**
   - `medium_cardinality_500`: raw `JSON=315,851 B`, `CBOR=243,623 B`, `UBFv2=64,709 B` | `zlib`: `JSON=42,623 B`, `CBOR=48,297 B`, **`UBFv2=18,935 B`**
   - `high_cardinality_unique`: raw `JSON=320,841 B`, `CBOR=248,613 B`, `UBFv2=119,361 B` | `zlib`: `JSON=43,246 B`, `CBOR=48,349 B`, **`UBFv2=41,894 B`**
2. **Early-Exit `100,000`-Row Reference Filter + `limit(25)` vs. Full Scan:**
   - Low selectivity early-exit (`25` rows): `p50=0.002 ms`, `p95=0.004 ms`, `p99=0.004 ms`
   - High selectivity `1%` early-exit (`25` rows): `p50=0.736 ms`, `p95=0.862 ms`, `p99=1.470 ms`
   - Full scan baseline (`100,000` rows): `p50=16.994 ms`, `p95=19.441 ms`, `p99=19.564 ms`
3. **Cross-Provider Join vs. Planning / Verification Overhead:**
   - `5,000 x 1,000` HashJoin + GroupAgg (`15` iters): `p50=13.90 ms`, `p95=15.48 ms`, `p99=15.78 ms`
   - `optimise_program` + `AuthorityProofVerifier` + `select_pareto_strategy` (`200` iters): **`p50=11.3 µs`**, `p95=12.9 µs`, `p99=14.0 µs` (`~0.08%` of join runtime)
4. **`ExecutionMemory` Reuse & Malformed Wire Rejection:**
   - `ExecutionMemory::resolve_for_reuse` (`200` iters): `p50=0.2 µs`, `p95=0.2 µs`, `p99=0.3 µs`
   - Oversized/malformed frame rejection (`500` iters): `p50=0.10 µs`, `p95=0.20 µs`, `p99=0.20 µs`
5. **Sustained `500`-Request TCP (`5` Reused Sockets) vs. Cold TCP Connections:**
   - Sustained `500` reqs (`5` sockets): `16.90 ms` total (**`29,581 req/s`**), `p50=0.09 ms`, `p95=0.21 ms`, `p99=0.36 ms`
   - Cold TCP + Handshake + Query (`20` iters): `p50=5.45 ms`, `p95=5.67 ms`, `p99=5.85 ms`

Earlier baseline results (`bench-p2` at `100k` discovery / `1M` refs & `bench-pqc` PQ cipher/handshake costs) remain preserved verbatim in [BENCHMARKS.md](BENCHMARKS.md) and [SECURITY_BENCHMARKS.md](SECURITY_BENCHMARKS.md).

---

## 10. Security Improvements & Unresolved Security Risks

### Implemented Security Improvements ([SECURITY_ASSURANCE.md](SECURITY_ASSURANCE.md))
- Default `TransportSecurityMode::RequireStandardPqTls` blocking unreviewed `ExperimentalCustomHandshake` unless explicitly opted in.
- Distinct KEM-refreshed post-compromise security (`rekey_pcs`, `MSG_QUANTUM_PCS_REKEY`) separate from deterministic `rekey()`.
- Durable crash-surviving replay write-ahead log (`PersistentReplayLog`, `UEPRPL01` + `sync_data`).
- Durable crash-recoverable AES-256-GCM reference vault (`ReferenceManager::open_persistent`, `UEPVLT01` + `SHA-384` integrity tag + atomic temp-rename sync + revocation persistence).
- Provider-side independent `ExecutionAuthority` validation (`MSG_PROVIDER_INVOKE_AUTH`, `ProviderServer::bind_secured`).
- Canonical RFC 6962 `MTH` Merkle trees with `MerkleConsistencyProof` and atomic checkpoints (`PersistedAuditCheckpoint`).
- `AuthorityProofVerifier` AST monotonicity proofs preventing optimiser capability/effect/ref/budget escalation.

### Unresolved Security Risks (Must Be Resolved Prior to Production Deployment)
1. **No External Hybrid PQ TLS 1.3 Wrapper Attached Yet:** Over public networks, `uep-transport` must still be terminated inside an audited external Hybrid PQ TLS 1.3 tunnel (`rustls` PQ / OpenSSL 3.5+) rather than relying solely on raw TCP or experimental custom handshake framing.
2. **Unexecuted Symbolic Protocol Proofs:** `ProVerif` and `Tamarin` were not run (`binaries absent`), leaving symbolic trace-equivalence verification incomplete.
3. **Host OS Keystore Trust Boundary:** On-disk master key unwrapping for `UEPVLT01` relies on OS process file permissions rather than hardware HSM/KMS envelope wrapping.
4. **Out-of-Band Audit Checkpoint Pinning:** Merkle consistency proofs detect truncation only if external verifiers pin prior checkpoints out-of-band.
5. **Side-Channel Audit:** No physical timing/power/cache side-channel audit has been conducted on host deployments; UEP explicitly disclaims certification or "unbreakability".

---

## 11. Complete List of Implemented Phase 3 Components

- `crates/uep-core/src/semantic.rs` — `SemanticPlan`, `SemanticOp`, `SemanticResolver`, postcondition check (`SEMANTIC_CORE.md`).
- `crates/uep-core/src/context_engine.rs` — `AdaptiveContextEngine`, `ResultContract`, mandatory-field preservation (`CONTEXT_ENGINE.md`).
- `crates/uep-core/src/exec_memory.rs` — `ExecutionMemory` privilege-free parameterised plan cache (`EXECUTION_MEMORY.md`).
- `crates/uep-core/src/math_opt.rs` & `ast.rs` (`Ord` on `Effect`) — 5-tuple `CostVector`, `pareto_frontier`, `select_pareto_strategy`, `AuthorityProofVerifier`, `TransformationProofCertificate` (`MATHEMATICAL_OPTIMISATION.md`, `AUTHORITY_PRESERVING_EXECUTION.md`).
- `crates/uep-core/src/recovery.rs` — `ExecutionRecoveryPlanner` fail-closed write guard & read failover (`EXECUTION_RECOVERY.md`).
- `crates/uep-core/src/{quantum,receipts,refs,wire}.rs` & `crates/uep-transport/src/lib.rs` — Security Gate upgrades (`SECURITY_ASSURANCE.md`).
- `crates/uep-core/tests/phase3_intelligence_tests.rs`, `quantum_adversarial_tests.rs`, `crates/uep-transport/tests/network_tests.rs`.
- `crates/uep-cli/src/main.rs` — `--readonly` flag on `eval` + `bench-p3` suite.
- `clients/typescript/{uep_client.ts,test_conformance.ts,tsconfig.json}` — Independent Node.js TypeScript client.
- `eval-lab/{generate_tasks.py,run_eval.py,tasks.json,results.json}` — Isolated 108-task HuggingFace tokenizer & CPU model lab.
- `formal/{UEPQuantumGuard.tla,UEPQuantumGuard.cfg}` — `Inv11_OptimisationPreservesAuthority` + official TLC run (`FORMAL_VERIFICATION.md`).
- Documentation: `SEMANTIC_CORE.md`, `CONTEXT_ENGINE.md`, `EXECUTION_MEMORY.md`, `MATHEMATICAL_OPTIMISATION.md`, `AUTHORITY_PRESERVING_EXECUTION.md`, `EXECUTION_RECOVERY.md`, `SECURITY_ASSURANCE.md`, `PRIOR_ART.md`, `ADAPTIVE_LANGUAGE.md`, `AI_EVALUATION.md`, plus updates to `FORMAL_VERIFICATION.md`, `BENCHMARKS.md`, `SPECIFICATION.md`, `ARCHITECTURE.md`, `DECISIONS.md`, `ROADMAP.md`, `CHANGELOG.md`, `README.md`.

---

## 12. Features Remaining Experimental, Partially Implemented, or Unverified

- **Experimental / Isolated:**
  - `TransportSecurityMode::ExperimentalCustomHandshake` (`quantum.rs`): Gated off for production use.
  - `uep-core::experimental_privacy` (`SHAKE256` commitments + Laplace $\epsilon$-differential privacy): Unaudited research prototype isolated from core runtime.
  - Track A Quantum Physics (`QKD` PSK hooks, `QRNG` HKDF extractors in `QUANTUM_RESEARCH.md`): Architectural design only; no hardware devices integrated.
- **Partially Implemented / External Work Remaining:**
  - Production `rustls` Hybrid PQ TLS 1.3 / QUIC / HTTP/3 transport adapter (`TRANSPORT.md` / Phase 4).
  - External connectors (PostgreSQL with RLS, S3/object storage, SaaS REST bridges — deferred to Phase 4).
  - CFG/GBNF grammar-constrained decoding integration for external inference harnesses (identified via `eval-lab` failures, intentionally kept outside `uep-core`).
  - `SemanticResolver` currently matches typed operations against registered `CapabilityRegistry` metadata; cross-provider query planning still expects explicit capability registration cleanly annotated with effects and summary schemas.
- **Unverified Locally:**
  - Symbolic protocol proofs (`ProVerif` / `Tamarin`).
  - Multi-turn `7B+` local GPU or hosted frontier LLM benchmarks (`OpenAI`, `Claude`, `Gemini`) comparing task completion accuracy across MCP, Code Mode, and UEP end-to-end.

---

## 13. Prior-Art Findings & Potentially Differentiated UEP Mechanisms

Full literature analysis in [PRIOR_ART.md](PRIOR_ART.md) (no legal novelty/patentability claims implied):
- **Established Techniques Reused Directly:** NIST FIPS 203/204/205, AES-GCM, HKDF-SHA384/512, RFC 6962 CT Merkle consistency, Double Ratchet/MLS PCS pattern, LEB128/ZigZag/columnar dictionaries/zlib, System R / Trummer-Koch Pareto query optimisation, Macaroons/Biscuit capability caveats, Denning/Myers IFC labels, Necula PCC, TLC model checking.
- **Differentiated Architectural Mechanisms (Subject to External Validation):**
  1. **Zero-Trust Authority-Monotone Query Optimisation (`AuthorityProofVerifier`):** Translation-validation monotonicity certificates inside a restricted non-Turing-complete effect-typed DAG (`Read`/`Write`/`Pure`) bound into PQ execution receipts.
  2. **Contract-Aware AI Context Offloading (`ResultContract`):** Unifying opaque server-side `@ref` handles with mandatory-field preservation, provenance, uncertainty disclosure, `UnchangedFingerprint` short-circuiting, and permitted follow-ups as first-class protocol contracts.
  3. **Plan-Digest-Bound Dual-Enforced Execution Authority:** Canonical AST SHA-384 plan commitments signed and validated independently at both orchestrator runtime and out-of-process remote providers (`MSG_PROVIDER_INVOKE_AUTH`).

---

## 14. All External Dependencies and Their Purposes

### Rust Core (`crates/uep-core/Cargo.toml`) — Pure General-Purpose Cryptography, CSPRNG & Compression
(`uep-providers`, `uep-transport`, and `uep-cli` add **zero** external crates beyond workspace paths and `std`.)
- `getrandom 0.4` (`sys_rng`) — OS CSPRNG for 128-bit reference IDs, ephemeral secrets, nonces.
- `sha2 0.11`, `sha3 0.12`, `shake 0.1` — `SHA-256`, `SHA-384`, `SHA-512`, `SHAKE256` digests, Merkle trees, AST commitments.
- `hmac 0.13`, `hkdf 0.13` — Scoped principal tokens, key derivation, epoch/reference subkeys.
- `aes-gcm 0.11` (`zeroize`) — Authenticated session encryption & rest encryption (`UEPVLT01`).
- `ml-kem 0.3.8`, `ml-dsa 0.1.3`, `slh-dsa 0.2.0` — NIST FIPS 203/204/205 post-quantum KEM and signatures.
- `x25519-dalek 3.0`, `ed25519-dalek 3.0` — Classical / hybrid KEM & signature pair (`PqHybrid`).
- `zeroize 1.9`, `subtle 2.6`, `rand_core 0.10` — Key wiping, constant-time equality, RNG traits.
- `flate2 1.0` — DEFLATE/zlib adaptive wire compression (`UBFv2`).

### Non-Core Tooling & Isolated Evaluation Environment
- `clients/python/`: Pure Python 3 stdlib (`socket`, `struct`, `zlib`, `json`, `subprocess`, `hmac`, `hashlib`).
- `clients/typescript/`: Node.js v24.18.0 built-in runtime (`node:net`, `node:zlib`, `node:crypto`, `node:fs`, `node:child_process`).
- `eval-lab/` (isolated from `crates/*`): Python `transformers` + `torch` + HuggingFace open-weight model/tokenizer files (`HuggingFaceTB/SmolLM2-135M-Instruct`, `Qwen/Qwen2.5-0.5B-Instruct`).
- `target/tools/tla2tools.jar` (git-ignored): Official TLA+ TLC model checker running on JDK 21.

---

## 15. Updated Architecture & Development Roadmap

- **Architecture ([ARCHITECTURE.md](ARCHITECTURE.md)):** UEP now separates (1) AI Client / Intent (`SemanticPlan` / UEP v0.1, Rust/Python/TS), (2) Wire Layer (`UEP\x02` `UBFv2` + `UCTF` + PQ/TLS envelopes), (3) Control & Security Plane (`ExecutionAuthority`, `PermissionEngine`, `BudgetController`, `AuthorityProofVerifier`, `ExecutionMemory`, `MerkleAuditLog`), (4) Deterministic Execution Plane (`SemanticResolver`, Pareto planner, ready-queue DAG executor, `ReferenceManager`, `AdaptiveContextEngine`, `ExecutionRecoveryPlanner`), and (5) Native Providers (`memdb`, sandboxed `fs`, `ds`, `math`, remote `ProviderServer` with independent CEA checks).
- **Roadmap ([ROADMAP.md](ROADMAP.md)):** Phases 1, 2, Quantum Guard, and Phase 3 implementation/verification milestones are complete. **Phase 4 will not start until reviewed**, and remains gated on: (1) audited Hybrid PQ TLS 1.3 / QUIC (`rustls` + PQ KEM) wrapper integration, (2) external symbolic `ProVerif`/`Tamarin` verification and independent cryptographic review, and (3) external RLS/object-storage connectors plus larger-model grammar-constrained evaluation.
