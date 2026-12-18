# UEP Known Limitations (`KNOWN_LIMITATIONS.md`)

**Release Baseline:** `0.8.0-beta.1` (Phase 8 pre-publish local checkpoint `phase8-eval-ready`; packages marked `private: true` awaiting interactive npm login & owner sign-off)  
**Policy:** Every unverified surface, blocked external integration, partial proof bound, npm distribution boundary, or model-accuracy limit is documented explicitly below.

---

## 1. Security, Cryptography & Formal Verification Boundaries

1. **Standard TLS 1.3 Handshake Leaf Authentication Remains Classical (`Ed25519`):**
   - Key exchange uses IETF standardized RFC 8446 hybrid post-quantum `X25519MLKEM768` (`0x11EC`) and `MLKEM1024` (`0x0202`) via `rustls`.
   - However, upstream `rustls` / `rustls-webpki` currently lacks standardized ML-DSA X.509 certificate signature OIDs for the TLS handshake peer certificate (`transport_auth_pq_resistant = false`). UEP mitigates peer authentication at the application layer via mandatory bidirectional RFC 8446 exporter-bound `PqIdentityBind` (`0x23`/`0x24`, `ML-DSA-65`) before any protocol operation, but full native TLS-handshake post-quantum certificate authentication remains an upstream ecosystem limitation.
2. **Symbolic Dolev-Yao Proof Not Yet Executed (`ProVerif` / `Tamarin`):**
   - While official finite-state TLA+ (`tlc2.TLC`) exhaustively verified all `21` invariants simultaneously on `UEPCombinedReduced.tla` (`38,480,681` states generated, `2,476,800` distinct states, `0` violations) and temporal liveness on `UEPCompositionalLiveness.tla`, symbolic equational-theory protocol analysis (`ProVerif` / `Tamarin`) was **not run** because neither binary is installed on the host.
   - `UEPCombinedReduced.tla` also relies on bounded cardinality constraints (`Cardinality(authorities) <= 2`, `Cardinality(refs) <= 1`, `Len(execLog)+Len(providerExecLog) <= 2`, `Len(patternLog) <= 1`), leaving unbounded multi-authority interactions outside the exhaustive TLC state bound.
3. **External Specialist Security Audit Pending:**
   - All security review, fuzzing (`audit_regressions`, `phase6c_security_assurance_tests`), and SBOM hygiene checks (`tools/audit_hygiene.py`, `INDEPENDENT_SECURITY_REVIEW.md`) to date were conducted by the project engineering harness and coding agent; **no independent third-party human cryptographic audit has yet been performed**. Do not deploy multi-tenant production workloads prior to external audit sign-off.
4. **Pure-Rust Experimental Privacy Module:**
   - `uep-core::experimental_privacy` (SHAKE256 commitments + Laplace $\epsilon$-DP) is strictly isolated behind `#[cfg(feature = "experimental-privacy")]` and disabled in default builds pending formal differential-privacy budget composition audit. Physical QRNG/QKD hardware interfaces remain unimplemented (`QUANTUM_RESEARCH.md`).

---

## 2. External Infrastructure & Live Provider Validation Gaps

1. **Supabase Stack (`SupabaseProvider`) — Partially Blocked Live:**
   - HTTP/TLS wire contracts and mocked server behavior pass (`phase4d_providers_tests`), and underlying PostgreSQL `ENABLE ROW LEVEL SECURITY` + least-privilege `NOSUPERUSER NOBYPASSRLS` roles were verified live against **PostgreSQL 16.4** (`phase6b_live_infra_tests`, `phase7b_e2e_workbench_tests`).
   - Full local Supabase multi-container testing (`PostgREST`, `GoTrue`, `Storage`) remains **blocked** because the host has neither `docker`/`podman` nor an installed WSL2 distro.
2. **Google Drive Provider (`GoogleDriveProvider`) — Blocked on Authorized Test OAuth Credentials:**
   - Wire/contract logic is verified against mock endpoints (`phase4d_providers_tests`), and live integration skeleton `test_phase6b_live_google_drive_explicit_auth_required` is ready (`#[ignore]`), but remains **unexecuted / blocked** awaiting explicitly authorized non-production OAuth credentials (`UEP_GDRIVE_TEST_ACCESS_TOKEN`).

---

## 3. AI Evaluation & Model Generation Limits

1. **Fresh Hosted NVIDIA NIM Evaluation — `BLOCKED_NO_REPLACEMENT_KEY`:**
   - `NVIDIA_API_KEY` is currently **unset** on the host, so fresh multi-model hosted NIM runs did not execute in Phase 5, Phase 6E, or Phase 7E (preserving strict non-reuse of the exposed Phase 4 credential). Historical Phase 4 (`3e1760b`, `720` records) remains preserved in `NVIDIA_EVALUATION.md`.
2. **Small Open-Weight CPU Accuracy & Protocol Comparison Limits (`FINAL_COMPARATIVE_EVALUATION.md`):**
   - In Phase 7E (`48` held-out tasks ground truth; `n = 12` live CPU trials per variant × 2 models × 9 protocols), `uep_vnext` and `uep_native_host` achieved **75.0%** (`293.7` mean tokens) on `Qwen/Qwen2.5-0.5B-Instruct`, outperforming `mcp_trad` (**58.3%**, `347.0` tokens) and `mcp_opt` (**25.0%**, `359.6` tokens). Phase 8A (`phase7e_corrected_audit.json`) established `48/48` canonical UEP ground truth under deterministic `id ASC` ordering and found Phase 7's `100%` `direct_native` / `75%` `codemode` figures were inflated by loose Python validation.
   - In Phase 8F (`10` fresh held-out tasks under strict validation, multi-turn MCP, and real `node -e` Code Mode execution), `uep_vnext` led `Qwen2.5-0.5B` (**70.0%**, `279.5` tok, with `multi_provider` rising `0% -> 50%`) and `uep_pattern` led `SmolLM2-135M` (**50.0%**, `365.8` tok, while real Node `codemode_node` fell to `0.0%`). However, unscoped full-catalog `contracts` prompts inflated `uep_adaptive` tokens (`1,006.5`–`1,708.0`), scoped+CFG ablation cuts tokens `-71.2%` (`289.6` tok, `70%` syntax, `50%` 1st-attempt) yet sub-1B models still fail `complex` `ref_agg` without richer grammar/training adaptation.

---

## 4. Endurance Soak, Memory & npm Distribution Scope (`MEMORY_PROFILING.md`, `PACKAGE_COMPATIBILITY.md`)

1. **Endurance Soaks Executed & Remaining Horizon (`ENDURANCE_TESTING.md`, `MEMORY_PROFILING.md`):**
   - Phase 7C completed **10-minute (`600.52s`)** (`350,887` ok, `0` err, `584.3 req/s`, peak `990.43 MiB`, final `620.62 MiB`) and **30-minute (`1800.74s`)** (`1,088,778` ok, `0` err, `604.6 req/s`, peak `1,033.19 MiB`, final `706.64 MiB`) 16-client PQ-mTLS+`PqIdentityBind` soaks with `active_refs_after_gc=0`. Phase 8C bounded `AuditLogger` (`16,384`), `idempotency_cache` (`4,096`), `async_jobs` (`2,048`), and `sessions` (`4,096`), cutting the `180.76s` soak final RSS to **`161.14 MiB`** (`peak 763.49 MiB`, `301.28s` `188,915` ok / `0` err). Multi-hour (`>= 1h` / 24h) post-fix soaks remain unexecuted on this host.
2. **Release Binary & npm Publication Status (`NPM_DISTRIBUTION.md`, `PACKAGE_COMPATIBILITY.md`):**
   - All 6 npm packages (`0.8.0-beta.1`) are built, SHA-256 checksummed, tarball-audited, and verified via clean outside-workspace `npm install --offline`, but are **NOT published on `npmjs.org` yet** (`npm whoami` returns `ENEEDAUTH`, packages retain `"private": true` pending interactive owner login & manifest sign-off).
   - Native bundled `@ueprotocol/runtime` binary covers `win32-x64` (`x86_64-pc-windows-gnu`) only; Linux/macOS/`windows-msvc` fail explicitly (`UEP-E101`) unless `UEP_RUNTIME_BIN` is supplied. Pure Node TLS in `@ueprotocol/sdk` lacks native `ML-DSA-65` exporter `PqIdentityBind`.
