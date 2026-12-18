# UEP — Prior Art Research & Intellectual Contribution Analysis

**Document Status:** Phase 3 Research Deliverable  
**Research Baseline Date:** 2026-12-16  
**Scope:** Independent engineering and literature assessment across academic research, open standards, open-source distributed systems, security architectures, and agent protocols.

> **Disclosure on Novelty:** Nothing in this document constitutes a formal patentability opinion or freedom-to-operate legal search. Independent implementation does not establish legal novelty. Every mechanism in UEP is classified strictly into established prior art, independent combinations of known techniques, or differentiated protocol-level architectural contributions.

---

## 1. Taxonomy of Related Domains

UEP intersects nine established fields of computer science, distributed systems, and security engineering:

1. **AI Tool Protocols & Code-Execution Harnesses**
   - *Anthropic Model Context Protocol (MCP, Nov 2024 – 2026):* JSON-RPC 2.0 client–server protocol exposing `tools/list`, `tools/call`, resources, and prompts. Adopted by OpenAI, Google, Microsoft, and governed under AAIF/Linux Foundation.
   - *Cloudflare Code Mode (`@cloudflare/codemode`, 2025–2026):* Reduces schema-bloat by exposing `search()` and `execute()` over an isolated JavaScript/V8 runtime backed by OpenAPI or MCP definitions.
   - *Google Agent2Agent (A2A) & OpenAI Agents SDK:* Inter-agent JSON/HTTP delegation frameworks centered on tool-calling JSON schemas or proprietary runtime loops.
2. **Declarative Dataflow & Distributed Query Planning**
   - *System R (Selinger et al., 1979):* Cost-based relational query optimisation using histograms, operator selectivities, and dynamic programming join ordering.
   - *SQL, Datalog, LINQ (Meijer et al., 2006), MapReduce (Dean & Ghemawat, 2004), Dryad (Isard et al., 2007), Apache Spark Catalyst (Armbrust et al., 2015), Apache Flink:* Declarative ASTs, predicate/projection pushdown, common subexpression elimination, lazy RDD/DataFrame DAG materialisation.
   - *Multi-objective / Parametric Query Optimisation (Ioannidis & Kang; Trummer & Koch, 2014):* Pareto-frontier plan selection across latency, monetary cost, and memory.
3. **Semantic Service Discovery & Capability Systems**
   - *Semantic Web Services (OWL-S, WSMO, UDDI, 2001–2007):* Ontology-based capability matching prior to invocation.
   - *gRPC Reflection, GraphQL Introspection, OpenAPI 3.x:* Machine-readable endpoint/schema discovery.
   - *Object-Capability Security (Dennis & Van Horn, 1966; Levy, 1984; Miller *Robust Composition*, 2006):* Unforgeable tokens combining naming and authority (`E`, `Cap'n Proto`, `seL4`, `CHERI`).
4. **Cryptographically Bound Delegation & Caveated Authority**
   - *Macaroons (Birgisson et al., Google, 2014):* HMAC-chained bearer credentials supporting attenuation via first-party and third-party caveats.
   - *Biscuit Tokens (Couprie, Clever Cloud, 2019+):* Public-key signatures (`Ed25519`) paired with Datalog-evaluated authorisation caveats and offline attenuation.
   - *GNAP (RFC 9635) / OAuth 2.0 Rich Authorization Requests (RFC 9396) / SPIFFE:* Fine-grained request-scoped authorisation grants.
5. **Information-Flow Control (IFC) & Database Policy Enforcement**
   - *Denning Lattice Model (1976) & Myers Jif Decentralized Label Model (1997–2000):* Tracking confidentiality/integrity labels through program transformations and prohibiting implicit/explicit downgrades without explicit declassification.
   - *Flume (Krohn et al., 2007) & HiStar (Zeldovich et al., 2006):* OS-level IFC tracking across processes and IPC.
   - *PostgreSQL Row-Level Security (RLS) & Oracle Virtual Private Database (VPD):* Predicate injection to enforce row-level tenant policies inside database engines.
6. **Proof-Carrying Code & Verified Plan Rewrites**
   - *Proof-Carrying Code (Necula, 1997) & Foundational PCC (Appel, 2001):* Untrusted or transformed binaries accompanied by compact formal proof objects checked rapidly by the consumer before execution.
   - *Verified Compilers & Translation Validation (Leroy CompCert, 2006; Alive2, Lopes et al., 2021):* Certifying semantics preservation across optimiser passes.
7. **Server-Side Persistent Data Handles**
   - *SQL Server-Side Cursors & Materialised Views, Spark DataFrame/RDD Caching, CORBA/RMI Handles, Arrow Flight Tickets:* Returning opaque or typed handles to keep bulk data server-side across sequential operations.
8. **Post-Quantum Cryptography, PCS & Verifiable Audit Logs**
   - *NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), 2024:* Standardised lattice and stateless hash-based post-quantum primitives.
   - *IETF Hybrid PQ TLS 1.3 (`X25519MLKEM768`) & MLS (RFC 9420) / Signal Double Ratchet:* Hybrid key exchange, forward secrecy, and post-compromise security via fresh asymmetric/KEM ratcheting.
   - *Certificate Transparency (RFC 6962) & Google Trillian:* Append-only Merkle trees with inclusion and cryptographic consistency proofs preventing split-view or truncation attacks.
9. **LLM Grammar Constrained Decoding & Token-Aware Prompting**
   - *Outlines (Willard & Louf, 2023), SynCode, `llama.cpp` GBNF Grammars:* FSM/CFG-guided logit masking forcing syntactically valid structured output from local or open-weight models.

---

## 2. Feature-by-Feature Prior-Art Comparison Matrix

| UEP Mechanism | Nearest Prior Art | Classification | What Is Reused vs. What UEP Unifies Differently |
| :--- | :--- | :--- | :--- |
| **Compact Text DSL & EBNF AST (`READ`, pipes, refs)** | SQL, UNIX pipes, PowerShell pipelines, R `dplyr` | Independent synthesis | Prior query languages target human DBAs or general computation; UEP restricts the grammar to bounded capability effects (`Read`/`Write`/`Pure`) + reference piping with zero arbitrary loops or `eval`, eliminating Turing-complete sandbox escape surfaces inside the core grammar. |
| **Zero MCP / JSON-RPC / OpenAPI Native Wire (`UEP\x02`)** | Cap'n Proto, Arrow Flight, HTTP/2 binary framing, CBOR | Established wire techniques + new application framing | Varint/zigzag, string dictionaries, columnar null-bitmaps, and TLV framing are textbook encoding techniques. UEP separates **model-facing contract tokens** from **machine wire bytes** cleanly across independently implemented Rust, Python, and TypeScript codecs. |
| **Two-Tier Prefix-Bucketed Discovery (`DiscoverSummary` -> `Describe`)** | UDDI, GraphQL introspection, Cloudflare `search()` | Independent engineering combination | Avoids loading N JSON schemas or requiring V8 JS discovery; delivers deterministic capability fingerprints (`cap_digest`), policy scope tags, and latency hints on demand with delta invalidation (`ManifestDelta`). |
| **UEP Semantic Core (`SemanticPlan` -> Deterministic `SemanticResolver`)** | OWL-S semantic web services, compiler IR lowering | Independent synthesis | Instead of LLM tool-name memorisation or an extra router LLM, UEP represents outcomes as `Effect` + `Precondition` + `Postcondition` + `SemanticCapabilityKind` and resolves deterministically or fails closed with `ClarificationRequired` on write/destructive ops. |
| **Adaptive Context Engine (`ResultContract`)** | Arrow Flight tickets, HATEOAS links, SQL cursors | Differentiated protocol pattern | Combines **data-size offloading (`$ref`)**, **provenance/completeness flags**, **omitted-field disclosure**, **mandatory-field protection**, **context fingerprint short-circuit (`UnchangedFingerprint`)**, and **typed follow-up suggestions** into a first-class model-facing contract rather than raw JSON blobs or opaque IDs. |
| **Cryptographic Execution Authority (`ExecutionAuthority`)** | Macaroons, Biscuit tokens, OAuth RAR | Independent combination + domain binding | Binds client identity, tenant ID, **canonical AST plan digest**, explicit capability digests, reference scopes, budget ceiling, write nonce, policy version, and expiration under ML-DSA signatures, checked independently by both runtime AND remote providers. |
| **Authority-Preserving Optimisation (`AuthorityProofVerifier`)** | Necula PCC + Myers Jif IFC + Relational Rewrite Verification | Differentiated technical contribution | Most query optimisers (Catalyst, Calcite) assume a single trust domain and only check algebraic equivalence. UEP verifies post-optimisation AST diffs as **authority-monotone** (`P_opt` capabilities ⊆ `P_orig`, effects `≤`, refs `⊆`, budget `≤`, provenance labels preserved) and emits a compact `TransformationProofCertificate` attached to execution receipts. |
| **Pareto Multi-Objective Execution Planner (`CostVector`)** | Trummer & Koch Pareto MQO; System R | Applied known math | Applies 5-tuple non-dominated frontier ranking (`latency_us`, `model_tokens`, `payload_bytes`, `external_requests`, `memory_bytes`) strictly constrained behind hard security/correctness gates. |
| **Execution Memory (`ExecutionMemory`)** | Prepared SQL statements (`PREPARE`/`EXECUTE`), Spark plan cache | Independent combination with live security invariants | Caches canonical parameterised ASTs per tenant with zero cached privilege: live capability `cap_digest`, minimum policy version, TTL freshness, and parameter schema revalidation occur on every reuse. |
| **Deterministic Execution Recovery (`ExecutionRecoveryPlanner`)** | Saga compensation, idempotent retry middleware, RPC failover | Independent engineering combination | Formalises fail-closed recovery classes where read-only queries may swap to another authorised equivalent read provider or reacquire expired read-only refs, while uncertain/non-idempotent writes strictly refuse blind retries and escalate to `RequireModelOrApproval`. |
| **UEP Quantum Guard (ML-KEM, ML-DSA, PCS Rekey, RFC 6962 Receipts)** | NIST FIPS 203/204, RFC 6962 CT, Signal/MLS PCS, TLS 1.3 Hybrid | Established cryptographic standards + integration | Cryptographic primitives are strictly standard library (`ml-kem`, `ml-dsa`, `aes-gcm`, `sha2`). UEP contributes canonical domain-separated receipt binding connecting AST digest, capability versions, `ExecutionAuthority`, `TransformationProofCertificate`, and RFC 6962 consistency-verified Merkle checkpoints. |

---

## 3. Clear Separation of Contributions

### 3.1 Established General-Purpose Foundations Used Without Claim of Novelty
- Variable-length integers, ZigZag encoding, column-oriented tables, dictionary compression, zlib compression, CRC/BLAKE3 framing.
- NIST FIPS 203 (`ML-KEM`), FIPS 204 (`ML-DSA`), `AES-256-GCM`, `SHA-384/512`, `SHAKE256`, HKDF-SHA512.
- RFC 6962 Merkle Tree Hashing (`MTH`) and consistency proof verification (`verify_consistency`).
- TLA+ finite-state temporal logic model checking via TLC.
- DAG topological scheduling, common subexpression elimination, predicate pushdown, and Pareto dominance filtering.

### 3.2 Differentiated Architectural Contributions of UEP
While individual building blocks exist in compiler, database, and security literature, their unified integration inside an **AI-facing execution protocol without arbitrary general-purpose code execution** presents three meaningfully differentiated mechanisms:

1. **Zero-Trust Authority-Monotone Query Optimisation (`AuthorityProofVerifier`)**:
   Classical query optimisers do not assume adversarial input graphs or capability leaks across rewritten nodes, and existing AI agent harnesses execute either fixed JSON tool calls (no cross-op plan optimisation) or arbitrary JS/Python code (Turing-complete escape risks, opaque to static authority proofs). By combining a restricted effect-typed DAG (`Read`/`Write`/`Pure`) with runtime-checked post-optimisation monotonicity certificates bound into signed receipts, UEP enables cross-provider query rewriting without trusting the optimiser with authority expansion.
2. **Contract-Aware AI Context Budgeting (`ResultContract` + Persistent Refs)**:
   Unlike raw tool return strings or uncontracted JSON objects, UEP elevates **what the model needs to see vs. what the runtime retains** into typed wire semantics (`ExactComplete`, `ProjectedSubset`, `OffloadedReference`, `LossySummary`, `UnchangedFingerprint`), explicitly reporting completeness, uncertainty, omitted fields, and safe follow-up capabilities while never stripping `mandatory_fields` solely to satisfy token limits.
3. **Plan-Digest-Bound Dual-Enforced Authority (`ExecutionAuthority`)**:
   Rather than bearer API keys or per-tool RBAC that trusts the orchestrator, UEP binds the exact canonical execution plan digest, reference scopes, budget ceiling, and policy version under PQ signatures checked at *both* the runtime planner and remote out-of-process providers (`MSG_PROVIDER_INVOKE_AUTH`).

---

## 4. Phase 4 Extensions & Updated Novelty Boundary (2026-12-16)

Phase 4 added four system layers whose prior-art relationships are explicitly separated:

1. **Universal Intent Compiler & Adaptive Semantic Grammar (`uep-core::intent_compiler`):** Deterministic normalization and lowering of restricted semantic verbs (`retrieve`, `search`, `filter`, `project`, `aggregate`, `reference`, `verify`, `return`) shares conceptual roots with relational algebra normalization and compiler IR lowering, while adding strict fail-closed non-amplification (`ClarificationRequired` instead of guessing write capabilities).
2. **Distributed Authority Composition & Locality Placement (`uep-core::locality`, `uep-core::distributed_authority`, `uep-transport::fabric`):** Builds on System R / Catalyst cost pushdown, Denning IFC lattices, and Macaroons/Biscuit caveat attenuation. UEP's combined contribution is enforcing `DataResidencyPolicy` and per-hop `AttenuatedHopAuthority` + cross-provider IFC lattice obligations inside the same deterministic verification step that emits signed `TransformationCertificate`s.
3. **Standardised Hybrid PQ mTLS (`uep-transport::tls`):** Reuses standard RFC 8446 TLS 1.3 (`rustls`) and IETF `X25519MLKEM768` / `MLKEM1024` rather than custom handshakes, pairing standard transport security with application-layer role/tenant/epoch certificate bindings.
4. **Revocation-Purged Dataset Delta Synchronisation (`uep-core::context_sync`):** Combines standard SHA-384 content addressing and CDC/row-delta computation with synchronous principal/tenant revocation eviction.

---

## 5. Phase 5 Extensions & Attribution (`COGNITIVE_EFFICIENCY`, `CONTEXT_ALGEBRA`, `EXECUTION_PATTERNS`)

| Phase 5 Component | Established Prior Art | Original UEP Technical Combination | Unverified Novelty Claims Avoided |
|---|---|---|---|
| **UEP Context Algebra** (`uep-core::context_algebra`) | Codd Relational Algebra ($\sigma, \pi, \bowtie, \cap, \setminus$); Denning Lattice IFC (1976); Myers Jif Declassification | Unifies opaque `@ref` substitution (`RefBind`), minimum TTL freshness lattice meets, filter-probe non-interference blocks on `secret_fields`, and equational AST simplification (`FusedSelections`, `CollapsedProjections`) inside AI execution planning | No claim that relational operators or IFC lattices themselves are novel |
| **Semantic Language vNext & Cognitive Efficiency** (`uep-core::cognitive`) | Schema-guided query binders, GraphQL/ORM foreign-key resolution, macro expansion | Combines compositional `ref_agg` (keeping bulk tables off-context while projecting aggregates), unambiguous schema FK inference, and context-budget auto-bounding (`limit(50)`) deterministically with zero auxiliary LLM router | Does not claim automated benchmark savings hold for arbitrary ad-hoc multi-branch imperative tasks where Code Mode excelled on 550B |
| **Execution Pattern Intelligence** (`uep-core::exec_memory`) | SQL Prepared Statements, Datalog/Spark Plan Cache, structural AST hashing | Stores privilege-free templates indexed by SHA-384 structural fingerprints and forces full live capability digest, effect, policy-version, and quote/delimiter-injection checks before every reuse | No patentability claim made without independent legal assessment |
| **Channel-Bound PQ Identity Proof** (`uep-transport::tls`) | RFC 8446 / RFC 5705 TLS Exporters, FIPS 204 ML-DSA | Binds app-layer `ML-DSA-65` / `Hybrid-Ed25519+ML-DSA-65` entity proofs to live RFC 8446 `X25519MLKEM768` exporter keying material while explicitly reporting `transport_auth_pq_resistant = false` for `Ed25519` handshake certs | Explicitly avoids inventing custom TLS 1.3 extensions or claiming handshake auth is already PQ |

---

## 6. Open Prior-Art Research Gaps & Honest Limitations

- **Unverified Formal Security Against Adaptive Symbolic Network Adversaries:** While `UEPQuantumGuard.tla` passed finite-state TLC verification (`2,653,056` distinct states, depth `15`), symbolic protocol provers (`ProVerif`, `Tamarin`) were not executed on the wire handshake due to missing local prover binaries.
- **No Claim of First-to-Invent on Subcomponents:** Capability tokens (Macaroons/Biscuits), IFC (Jif/Flume), PCC (Necula), and code-mode tool reduction (Cloudflare) predate UEP by years to decades. UEP's engineering claim rests on combining non-arbitrary declarative planning, dual-enforced plan-digest authority, contract-governed context offloading, and reproducible zero-MCP independence.
- **Model Training Bias:** Pretrained open-weight and commercial LLMs are heavily trained on JSON tool calling and Python/JavaScript syntax. Without grammar-constrained decoding or dedicated fine-tuning/few-shot adaptation, small models exhibit syntax errors on an unfamiliar protocol DSL—an empirical limitation documented directly in [AI_EVALUATION.md](file:///c:/Users/User/UEP/AI_EVALUATION.md), [COMPARATIVE_EVALUATION.md](file:///c:/Users/User/UEP/COMPARATIVE_EVALUATION.md), and [FINAL_COMPARATIVE_EVALUATION.md](file:///c:/Users/User/UEP/FINAL_COMPARATIVE_EVALUATION.md).
- **Phase 6 & 7 Consolidated Status:** Phase 6 verified all `21` formal invariants simultaneously via `UEPCombinedReduced.tla`, added pre-auth RFC 8446 exporter PQ identity gating (`0x23`/`0x24`), and validated live **PostgreSQL 16.4** and **RustFS S3 v1.0.7**. Phase 7 (`0.7.0-rc3`) added the standalone `uep-host` conversational runtime (`NATIVE_AI_HOST.md`), `< 30`-line multi-language provider & raw-wire adoption (`INTEGRATION_GUIDE.md`), `10m`/`30m` endurance validation (`ENDURANCE_TESTING.md`), consolidated specifications (`PROTOCOL_VERSIONING.md`, `IMPLEMENTER_GUIDE.md`), confidential technical disclosures ([TECHNICAL_DISCLOSURES.md](file:///c:/Users/User/UEP/TECHNICAL_DISCLOSURES.md)), and an open Phase 7E comparison showing where UEP beats MCP while also reporting openly where `direct_native` DTO (`Qwen2.5-0.5B`) and `codemode` JS (`SmolLM2-135M`) outperformed UEP.
