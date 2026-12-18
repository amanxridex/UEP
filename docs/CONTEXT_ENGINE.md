# UEP Adaptive Context Engine (`CONTEXT_ENGINE.md`)

**UEP Adaptive Context Engine** governs what information crosses from UEP's deterministic execution plane into the AI model's context window—ensuring the model receives minimum sufficient evidence without silent truncation or false completeness.

---

## 1. Design Separation

- **Execution State vs Reasoning Context:** Large tables, intermediate joins, and encrypted tenant snapshots reside inside runtime `@ref(...)` storage (`ReferenceManager`), while the model sees either:
  - An **exact compact aggregate / scalar**,
  - A **`UnchangedFingerprint` delta** (`context_fingerprint` cache hit),
  - A **compact `RefHandle`** (`OffloadedReference`), or
  - An explicitly labeled **bounded projection** (`ProjectedSubset` / `LossySummary`).
- **Truthfulness Guardrail:** Every response includes a machine-readable `ResultContract` reporting `schema_columns`, `completeness`, `exact_values`, `uncertainty_note`, `provenance_sources`, `omitted_fields`, and `permitted_followups`. Requests attempting to drop `mandatory_fields` are rejected with `ValidationError`.
