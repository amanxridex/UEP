//! UEP Adaptive Context Engine: minimum-sufficient model reasoning payloads,
//! explicit ResultContracts, incremental context fingerprints, provenance & completeness
//! preservation, and permitted follow-up discovery.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::error::{ErrorCode, UepError, UepResult};
use crate::quantum::sha384_commit;
use crate::value::{approx_token_count, RefHandle, TableData, Value};
use crate::wire::encode_value_to_vec;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompletenessStatus {
    ExactComplete,
    ProjectedSubset {
        total_rows: usize,
        returned_rows: usize,
        omitted_fields: Vec<String>,
    },
    OffloadedReference {
        ref_id: String,
        total_rows: usize,
    },
    LossySummary {
        total_rows: usize,
        returned_rows: usize,
        note: String,
    },
    UnchangedFingerprint {
        fingerprint: String,
    },
}

/// Explicit machine-readable contract describing what the AI model actually received vs omitted.
#[derive(Debug, Clone, PartialEq)]
pub struct ResultContract {
    pub context_fingerprint: String,
    pub approx_tokens: usize,
    pub payload_bytes: usize,
    pub schema_columns: Vec<String>,
    pub completeness: CompletenessStatus,
    pub exact_values: bool,
    pub uncertainty_note: Option<String>,
    pub provenance_sources: Vec<String>,
    pub omitted_fields: Vec<String>,
    pub permitted_followups: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ContextBudgetRequest {
    pub max_tokens: usize,
    pub max_preview_rows: usize,
    pub select_fields: Option<Vec<String>>,
    /// Fields that MUST NOT be silently dropped (refuses silent omission if violated).
    pub mandatory_fields: BTreeSet<String>,
    pub allow_lossy_summary: bool,
    pub prior_fingerprint: Option<String>,
    pub ref_handle: Option<RefHandle>,
    pub provenance_sources: Vec<String>,
    pub permitted_followups: Vec<String>,
}

impl Default for ContextBudgetRequest {
    fn default() -> Self {
        Self {
            max_tokens: 512,
            max_preview_rows: 10,
            select_fields: None,
            mandatory_fields: BTreeSet::new(),
            allow_lossy_summary: false,
            prior_fingerprint: None,
            ref_handle: None,
            provenance_sources: Vec::new(),
            permitted_followups: vec!["filter".into(), "select".into(), "agg".into(), "limit".into()],
        }
    }
}

#[derive(Debug, Clone)]
pub struct AdaptedContextResult {
    pub model_value: Value,
    pub contract: ResultContract,
}

/// Shapes execution outputs into minimal, provenance-preserving model reasoning contracts,
/// never returning full large datasets when a projection or `@ref` satisfies the request,
/// and never omitting material fields silently.
pub struct AdaptiveContextEngine {
    fingerprints: HashMap<String, [u8; 48]>,
}

impl Default for AdaptiveContextEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl AdaptiveContextEngine {
    pub fn new() -> Self {
        Self {
            fingerprints: HashMap::new(),
        }
    }

    pub fn fingerprint_value(val: &Value) -> String {
        let bytes = encode_value_to_vec(val);
        let h = sha384_commit(b"UEP-CTX-FP-v1", &[&bytes]);
        h[..16].iter().map(|b| format!("{:02x}", b)).collect()
    }

    /// Produces a bounded, provenance-explicit `AdaptedContextResult`.
    /// Checks `prior_fingerprint` for zero-redundancy incremental context reuse.
    pub fn adapt(
        &mut self,
        session_key: &str,
        raw_value: &Value,
        req: &ContextBudgetRequest,
    ) -> UepResult<AdaptedContextResult> {
        let fp = Self::fingerprint_value(raw_value);
        let bytes = encode_value_to_vec(raw_value);
        let h_full = sha384_commit(b"UEP-CTX-FP-v1", &[&bytes]);
        self.fingerprints.insert(session_key.to_string(), h_full);

        // 1. Incremental fingerprint hit avoids resending identical multi-step context
        if let Some(ref prior) = req.prior_fingerprint {
            if prior == &fp {
                return Ok(AdaptedContextResult {
                    model_value: Value::Record(BTreeMap::from([(
                        "unchanged_context_fp".into(),
                        Value::Text(fp.clone()),
                    )])),
                    contract: ResultContract {
                        context_fingerprint: fp.clone(),
                        approx_tokens: 6,
                        payload_bytes: 32,
                        schema_columns: Vec::new(),
                        completeness: CompletenessStatus::UnchangedFingerprint { fingerprint: fp },
                        exact_values: true,
                        uncertainty_note: None,
                        provenance_sources: req.provenance_sources.clone(),
                        omitted_fields: Vec::new(),
                        permitted_followups: req.permitted_followups.clone(),
                    },
                });
            }
        }

        // 2. Non-table scalar/record or small table fitting cleanly in token budget
        let raw_tokens = approx_token_count(&raw_value.to_compact_text());
        match raw_value {
            Value::Table(tbl) => {
                // Validate field projection does not silently drop mandatory reasoning fields
                let (selected_cols, omitted_fields) = if let Some(ref sel) = req.select_fields {
                    for req_f in &req.mandatory_fields {
                        if !sel.contains(req_f) && tbl.columns.contains(req_f) {
                            return Err(UepError::new(
                                ErrorCode::ValidationError,
                                format!(
                                    "AdaptiveContextEngine refused projection dropping mandatory reasoning field '{}'",
                                    req_f
                                ),
                            ));
                        }
                    }
                    let omitted: Vec<String> = tbl
                        .columns
                        .iter()
                        .filter(|c| !sel.contains(c))
                        .cloned()
                        .collect();
                    (sel.clone(), omitted)
                } else {
                    (tbl.columns.clone(), Vec::new())
                };

                if raw_tokens <= req.max_tokens && omitted_fields.is_empty() && tbl.rows.len() <= req.max_preview_rows {
                    return Ok(AdaptedContextResult {
                        model_value: raw_value.clone(),
                        contract: ResultContract {
                            context_fingerprint: fp,
                            approx_tokens: raw_tokens,
                            payload_bytes: raw_value.estimated_bytes(),
                            schema_columns: tbl.columns.clone(),
                            completeness: CompletenessStatus::ExactComplete,
                            exact_values: true,
                            uncertainty_note: None,
                            provenance_sources: req.provenance_sources.clone(),
                            omitted_fields: Vec::new(),
                            permitted_followups: req.permitted_followups.clone(),
                        },
                    });
                }

                // Offload large tables via compact reference handle when available
                if let Some(ref handle) = req.ref_handle {
                    if raw_tokens > req.max_tokens && !req.allow_lossy_summary {
                        return Ok(AdaptedContextResult {
                            model_value: Value::Ref(handle.clone()),
                            contract: ResultContract {
                                context_fingerprint: fp,
                                approx_tokens: approx_token_count(&Value::Ref(handle.clone()).to_compact_text()),
                                payload_bytes: 64,
                                schema_columns: tbl.columns.clone(),
                                completeness: CompletenessStatus::OffloadedReference {
                                    ref_id: handle.id.clone(),
                                    total_rows: tbl.rows.len(),
                                },
                                exact_values: true,
                                uncertainty_note: Some(
                                    "Full dataset held in runtime reference; apply filter/agg/select over ref handle".into(),
                                ),
                                provenance_sources: req.provenance_sources.clone(),
                                omitted_fields: omitted_fields.clone(),
                                permitted_followups: req.permitted_followups.clone(),
                            },
                        });
                    }
                }

                // Deterministic bounded projection (explicitly marks omitted rows & columns!)
                let projected = project_table(tbl, &selected_cols, req.max_preview_rows);
                let proj_val = Value::Table(projected.clone());
                let completeness = if req.allow_lossy_summary {
                    CompletenessStatus::LossySummary {
                        total_rows: tbl.rows.len(),
                        returned_rows: projected.rows.len(),
                        note: "Bounded summary explicitly requested with allow_lossy_summary=true".into(),
                    }
                } else {
                    CompletenessStatus::ProjectedSubset {
                        total_rows: tbl.rows.len(),
                        returned_rows: projected.rows.len(),
                        omitted_fields: omitted_fields.clone(),
                    }
                };
                Ok(AdaptedContextResult {
                    model_value: proj_val.clone(),
                    contract: ResultContract {
                        context_fingerprint: fp,
                        approx_tokens: approx_token_count(&proj_val.to_compact_text()),
                        payload_bytes: proj_val.estimated_bytes(),
                        schema_columns: tbl.columns.clone(),
                        completeness,
                        exact_values: true,
                        uncertainty_note: if projected.rows.len() < tbl.rows.len() || !omitted_fields.is_empty() {
                            Some(format!(
                                "Showing {}/{} rows ({} omitted columns); full data remains exact in runtime",
                                projected.rows.len(),
                                tbl.rows.len(),
                                omitted_fields.len()
                            ))
                        } else {
                            None
                        },
                        provenance_sources: req.provenance_sources.clone(),
                        omitted_fields,
                        permitted_followups: req.permitted_followups.clone(),
                    },
                })
            }
            _ => Ok(AdaptedContextResult {
                model_value: raw_value.clone(),
                contract: ResultContract {
                    context_fingerprint: fp,
                    approx_tokens: raw_tokens,
                    payload_bytes: raw_value.estimated_bytes(),
                    schema_columns: Vec::new(),
                    completeness: CompletenessStatus::ExactComplete,
                    exact_values: true,
                    uncertainty_note: None,
                    provenance_sources: req.provenance_sources.clone(),
                    omitted_fields: Vec::new(),
                    permitted_followups: req.permitted_followups.clone(),
                },
            }),
        }
    }
}

fn project_table(tbl: &TableData, cols: &[String], max_rows: usize) -> TableData {
    let col_idx: Vec<usize> = cols
        .iter()
        .filter_map(|name| tbl.columns.iter().position(|c| c == name))
        .collect();
    let kept_rows: Vec<Vec<Value>> = tbl
        .rows
        .iter()
        .take(max_rows)
        .map(|row| {
            col_idx
                .iter()
                .map(|&idx| row.get(idx).cloned().unwrap_or(Value::Null))
                .collect()
        })
        .collect();
    TableData::new(cols.to_vec(), kept_rows)
}
