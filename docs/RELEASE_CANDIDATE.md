# UEP Release Candidate 3 (`0.7.0-rc3`) Summary

**Tag:** `phase7-rc3` | **Protocol Version:** `0.1` | **Wire Frame:** `UEP\x02` (`v0.2`)  
**Scope:** Local Private Beta release candidate culminating Phases 1–7G. **Do not push publicly** without explicit maintainer authorization.

---

## 1. Phase 7 Milestone Completion Matrix (Building on Frozen `phase6-rc2`)

| Subphase | Deliverable / Artifact | Verification Evidence |
|---|---|---|
| **7A: Native AI Host** | [`crates/uep-host`](../crates/uep-host), [NATIVE_AI_HOST.md](NATIVE_AI_HOST.md) | `uep-host` tests (`4/4` passed): `uep.toml` secret-literal rejection (`UEP-E301` hygiene), transient recovery, 8-step HTTP host + approval + pattern reuse, & live `Qwen/Qwen2.5-0.5B-Instruct` `@ref` offload (`in=661 out=125`) |
| **7B: Adoption & Live E2E** | [INTEGRATION_GUIDE.md](INTEGRATION_GUIDE.md), [END_TO_END_EVALUATION.md](END_TO_END_EVALUATION.md), [`examples/adoption/`](../examples/adoption) | `< 30`-line Rust (`29`), Python (`29`), TS (`24`) providers + `83`-line zero-SDK raw wire client (`verify_adoption.py`); live **PostgreSQL 16.4** + **RustFS S3 v1.0.7** + NTFS + `events_10k` + `IpWorkbenchApp` + `Qwen2.5-0.5B` (`phase7b_e2e_workbench_tests` passed) |
| **7C: Endurance Soaks** | [ENDURANCE_TESTING.md](ENDURANCE_TESTING.md), [`tools/run_endurance.py`](tools/run_endurance.py) | Real `10m` (`600.52s`, `350,887` ok, `0` err, `584.3 req/s`, RSS `620.62 MiB` final) & `30m` (`1800.74s`, `1,088,778` ok, `0` err, `604.6 req/s`, RSS `706.64 MiB` final) 16-client PQ-mTLS+`PqIdentityBind` soaks with restarts & `active_refs_after_gc=0` |
| **7D: Security & Hygiene Gate** | [INDEPENDENT_SECURITY_REVIEW.md](INDEPENDENT_SECURITY_REVIEW.md), [`SBOM.json`](../SBOM.json) | Rewritten/scrubbed clean across all `216` workspace files & full git commit history (`tools/audit_hygiene.py` exit `0`, `0` secrets, `0` forbidden deps); explicit host blockers recorded |
| **7E: Fresh Comparative Eval** | [FINAL_COMPARATIVE_EVALUATION.md](FINAL_COMPARATIVE_EVALUATION.md), [`eval-lab/phase7e_results.json`](../eval-lab/phase7e_results.json) | `48` fresh held-out tasks GT verified + `216` live CPU trials (`SmolLM2-135M` & `Qwen2.5-0.5B` × `9` strategies); `uep_vnext`/`uep_native_host` (`75.0%`, `293.7` tok) beat `mcp_trad` (`58.3%`, `347.0` tok) on Qwen2.5 while `direct_native` hit `100%` (`170.0` tok) & `codemode` hit `75.0%` rec on SmolLM2 |
| **7F: Private Beta Distribution** | [DISTRIBUTION.md](DISTRIBUTION.md), [RELEASE_PROVENANCE.md](RELEASE_PROVENANCE.md), [PRIVATE_BETA_GUIDE.md](PRIVATE_BETA_GUIDE.md), [`tools/package_release.py`](tools/package_release.py) | Built `dist/uep-0.7.0-rc3-windows-amd64.zip` (`32` files, `4,712,934` bytes, `CHECKSUMS.sha256`, `PROVENANCE.json`) & passed clean temp-dir `@dist_verify PASS` outside workspace |
| **7G: Specs & Disclosures** | [PROTOCOL_VERSIONING.md](PROTOCOL_VERSIONING.md), [IMPLEMENTER_GUIDE.md](IMPLEMENTER_GUIDE.md), [TECHNICAL_DISCLOSURES.md](TECHNICAL_DISCLOSURES.md), [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) | Consolidated spec index, mandatory/optional feature matrix, non-Rust raw wire guide, confidential IP/engineering disclosures, & synchronized `0.7.0-rc3` suite |

---

## 2. Technological Independence Confirmation

- Zero dependencies in `Cargo.toml`, `crates/*`, `sdk/*`, or `clients/*` on Anthropic MCP, Cloudflare Code Mode, OpenAI Agents SDK, Google A2A, LangChain/LangGraph, OpenAPI, JSON-RPC, or NVIDIA (`python tools/audit_hygiene.py` enforces this mechanically).
- All competitor evaluation harnesses remain isolated strictly within `eval-lab/`.

---

## 3. Prerequisites Before `1.0.0-ga`

1. External third-party human cryptographic security review of [SECURITY_AUDIT_PACKAGE.md](SECURITY_AUDIT_PACKAGE.md) & [INDEPENDENT_SECURITY_REVIEW.md](INDEPENDENT_SECURITY_REVIEW.md) plus symbolic `ProVerif` / `Tamarin` protocol proofs.
2. Live Supabase Docker multi-container run, authorized non-production Google Drive OAuth run, and fresh replacement-key `NVIDIA_API_KEY` NIM evaluation.
3. Multi-platform CI binaries (`x86_64-unknown-linux-gnu`, `aarch64-apple-darwin`, `x86_64-pc-windows-msvc`) and upstream `rustls-webpki` ML-DSA X.509 handshake certificate OID standardization to complement application-layer `PqIdentityBind`.
