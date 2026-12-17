# UEP Known Limitations (`KNOWN_LIMITATIONS.md`)

**Release Baseline:** `0.6.0-rc2` (`phase6-rc2`)  
**Policy:** Every unverified surface, blocked external integration, partial proof bound, or model-accuracy limit is documented explicitly below.

---

## 1. Security, Cryptography & Formal Verification Boundaries

1. **Standard TLS 1.3 Handshake Leaf Authentication Remains Classical (`Ed25519`):**
   - Key exchange uses IETF standardized RFC 8446 hybrid post-quantum `X25519MLKEM768` (`0x11EC`) and `MLKEM1024` (`0x0202`) via `rustls`.
   - However, upstream `rustls` / `rustls-webpki` currently lacks standardized ML-DSA X.509 certificate signature OIDs for the TLS handshake peer certificate (`transport_auth_pq_resistant = false`). UEP mitigates peer authentication at the application layer via mandatory bidirectional RFC 8446 exporter-bound `PqIdentityBind` (`0x23`/`0x24`, `ML-DSA-65`) before any protocol operation, but full native TLS-handshake post-quantum certificate authentication remains an upstream ecosystem limitation.
2. **Symbolic Dolev-Yao Proof Not Yet Executed (`ProVerif` / `Tamarin`):**
   - While official finite-state TLA+ (`tlc2.TLC`) exhaustively verified all `21` invariants simultaneously on `UEPCombinedReduced.tla` (`38,480,681` states generated, `2,476,800` distinct states, `0` violations) and temporal liveness on `UEPCompositionalLiveness.tla`, symbolic equational-theory protocol analysis (`ProVerif` / `Tamarin`) was **not run** because neither binary is installed on the host.
   - `UEPCombinedReduced.tla` also relies on bounded cardinality constraints (`Cardinality(authorities) <= 2`, `Cardinality(refs) <= 1`, `Len(execLog)+Len(providerExecLog) <= 2`, `Len(patternLog) <= 1`), leaving unbounded multi-authority interactions outside the exhaustive TLC state bound.
3. **External Specialist Security Audit Pending:**
   - All security review, fuzzing (`audit_regressions`, `phase6c_security_assurance_tests`), and SBOM hygiene checks (`tools/audit_hygiene.py`) to date were conducted by the project engineering harness and coding agent; **no independent third-party human cryptographic audit has yet been performed**. Do not deploy multi-tenant production workloads prior to external audit sign-off.
4. **Pure-Rust Experimental Privacy Module:**
   - `uep-core::experimental_privacy` (SHAKE256 commitments + Laplace $\epsilon$-DP) is strictly isolated behind `#[cfg(feature = "experimental-privacy")]` and disabled in default builds pending formal differential-privacy budget composition audit. Physical QRNG/QKD hardware interfaces remain unimplemented (`QUANTUM_RESEARCH.md`).

---

## 2. External Infrastructure & Live Provider Validation Gaps

1. **Supabase Stack (`SupabaseProvider`) — Partially Blocked Live:**
   - HTTP/TLS wire contracts and mocked server behavior pass (`phase4d_providers_tests`), and underlying PostgreSQL `ENABLE ROW LEVEL SECURITY` + least-privilege `NOSUPERUSER NOBYPASSRLS` roles were verified live against **PostgreSQL 16.4** (`phase6b_live_infra_tests`).
   - Full local Supabase multi-container testing (`PostgREST`, `GoTrue`, `Storage`) remains **blocked** because the host has neither `docker`/`podman` nor an installed WSL2 distro.
2. **Google Drive Provider (`GoogleDriveProvider`) — Blocked on Authorized Test OAuth Credentials:**
   - Wire/contract logic is verified against mock endpoints (`phase4d_providers_tests`), and live integration skeleton `test_phase6b_live_google_drive_explicit_auth_required` is ready (`#[ignore]`), but remains **unexecuted / blocked** awaiting explicitly authorized non-production OAuth credentials (`UEP_GDRIVE_TEST_ACCESS_TOKEN`).

---

## 3. AI Evaluation & Model Generation Limits

1. **Fresh Hosted NVIDIA NIM Evaluation — `BLOCKED_NO_REPLACEMENT_KEY`:**
   - `NVIDIA_API_KEY` is currently **unset** on the host, so fresh multi-model hosted NIM runs did not execute in Phase 5 or Phase 6E (preserving strict non-reuse of the exposed Phase 4 credential). Historical Phase 4 (`3e1760b`, `720` records) remains recorded in `NVIDIA_EVALUATION.md`.
2. **Small Open-Weight CPU Accuracy Without Full CFG/GBNF Decoding:**
   - On `Qwen/Qwen2.5-0.5B-Instruct` (`n = 9` held-out stratified sample, `max_new_tokens = 80`), `uep_pattern` (constrained) tied `mcp_trad` and `codemode` at `66.7%` semantic accuracy with `-11.1%` fewer tokens than `mcp_trad`, while `uep_vnext_constrained` reached `44.4%` (`88.9%` syntax) and `uep_asg_constrained` reached `22.2%` (vs `0.0%` unconstrained). Sub-1B models without full token-level CFG/FSM decoding struggle to synthesize bespoke DSL pipe syntax reliably compared to pretraining-heavy JSON/JS shapes.

---

## 4. Extended Performance Soak Duration

- Sustained `60.08 s` Hybrid PQ mTLS benchmarks (`102,125` ops, `1,699.8 req/s`, `0` errors) and `5s/category` suites executed end-to-end (`ENTERPRISE_BENCHMARKS.md`). The longer `10m` (`600s`) and `30m` (`1800s`) CLI endurance configurations (`sustained-bench 600 16` / `1800 16`) are implemented in `uep-cli` but were **not executed** within host time constraints.
