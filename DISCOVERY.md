# UEP Adaptive Capability Discovery (`DISCOVERY.md`)

## 1. Problem & Design Target

Loading hundreds or thousands of JSON-Schema tool definitions into an AI model's context inflates input tokens and degrades selection accuracy. UEP solves this deterministically **without requiring embeddings or an auxiliary LLM**:

1. **Hierarchical Namespaces:** Capabilities follow `<domain>.<service>.<action>` (indexed across every prefix segment in `ns_index`).
2. **Inverted Keyword Index:** Capability IDs, summaries, aliases, and tags are indexed into `token_index` for sub-linear intersection queries.
3. **SHA-256 Capability Fingerprints & Scoped Digest Caching:** Each capability exposes a 128-bit SHA-256 fingerprint (`CapabilitySpec::digest`), and `CapabilityRegistry` caches per-scope manifest digests keyed by `revision` for O(1) warm-cache validation.
4. **Permission-Aware Filtering:** Unauthorized capabilities are filtered *before* matching, returning results, or computing digests (preventing capability enumeration).
5. **Progressive Disclosure (`DisclosureLevel`):**
   - `Minimal`: `id`, `version`, `effect`, `digest`, `requires_approval`
   - `Signature`: adds compact typed signature (`read memdb.query(table:Text, ...) -> Table`) + one-line summary + `depends_on`
   - `Full`: adds `aliases` and full metadata
6. **Manifest Delta Updates (`discover_delta`):** Clients holding `since_revision` receive only added, updated, or removed capability IDs visible to their scopes.
7. **Aliases & Dependency Resolution:** Capabilities declare `aliases` and `depends_on`; discovery with `include_dependencies=true` automatically resolves and includes permitted prerequisite capabilities.

---

## 2. Measured Scale Results (100 to 100,000 Capabilities)

See [BENCHMARKS.md](BENCHMARKS.md) for measured cold-cache, warm-cache (`p50`/`p95`/`p99`), wire payload size, and cached-ack wire overhead across `100`, `1,000`, `10,000`, and `100,000` capabilities.
