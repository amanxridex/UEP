//! Phase 5B: UEP Cognitive Efficiency & UEP Semantic Language vNext (`vNext`).
//!
//! Reduces the cognitive and reasoning burden placed on AI models when authoring execution intents,
//! without introducing auxiliary language models in the runtime:
//! - Deterministic schema-driven inference (table -> capability resolution & unique FK join inference),
//! - Compositional `ref_agg` (keeps large datasets off-context while returning compact aggregates),
//! - Compact single-line / typed JSON `vNext` forms with canonical defaults & constraint propagation,
//! - Observable cognitive efficiency metrics (`inferred_bindings`, `eliminated_parameters`,
//!   `decisions_offloaded`, token reduction vs explicit `UEP v0.1`).

use std::collections::{BTreeMap, BTreeSet};

use crate::error::{ErrorCode, UepError, UepResult};
use crate::intent_compiler::{IntentCompileOutcome, SemanticCatalogHints, UniversalIntentCompiler};
use crate::parser::parse_program;
use crate::security::Principal;
use crate::value::approx_token_count;

/// Foreign-key edge enabling deterministic join-key inference in Semantic Language vNext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForeignKeyEdge {
    pub left_target: String,
    pub left_col: String,
    pub right_target: String,
    pub right_col: String,
}

/// Deterministic target metadata enabling capability/reference/budget inference.
#[derive(Debug, Clone)]
pub struct TargetSchemaHint {
    pub target: String,
    pub cap_id: String,
    pub arg_name: String,
    pub columns: Vec<String>,
    pub estimated_rows: usize,
    pub default_ref_ttl_secs: u64,
}

/// Deterministic schema & dependency knowledge graph (zero AI dependency).
#[derive(Debug, Clone, Default)]
pub struct CognitiveSchemaGraph {
    pub targets: BTreeMap<String, TargetSchemaHint>,
    pub foreign_keys: Vec<ForeignKeyEdge>,
    pub default_context_row_cap: usize,
    pub offload_row_threshold: usize,
}

impl CognitiveSchemaGraph {
    pub fn with_default_demo() -> Self {
        let mut g = Self {
            targets: BTreeMap::new(),
            foreign_keys: vec![ForeignKeyEdge {
                left_target: "customers".into(),
                left_col: "invoice_id".into(),
                right_target: "invoices_2026".into(),
                right_col: "id".into(),
            }],
            default_context_row_cap: 50,
            offload_row_threshold: 1000,
        };
        for (target, cap, arg, cols, rows) in [
            (
                "users",
                "memdb.query",
                "table",
                vec!["id", "name", "country", "plan", "active", "spend"],
                5,
            ),
            (
                "customers",
                "memdb.query",
                "table",
                vec!["cust_id", "invoice_id", "status", "amount"],
                3,
            ),
            ("invoices_2026", "ds.load", "name", vec!["id", "region", "due_days"], 2),
            ("events_10k", "ds.load", "name", vec!["id", "region", "revenue"], 10_000),
        ] {
            g.targets.insert(
                target.into(),
                TargetSchemaHint {
                    target: target.into(),
                    cap_id: cap.into(),
                    arg_name: arg.into(),
                    columns: cols.into_iter().map(String::from).collect(),
                    estimated_rows: rows,
                    default_ref_ttl_secs: 90,
                },
            );
        }
        g
    }

    /// Deterministically resolves an unambiguous join condition between two targets when omitted.
    /// Fails closed if zero or >1 foreign keys connect `(left, right)`.
    pub fn infer_join_keys(&self, left: &str, right: &str) -> UepResult<(String, String)> {
        let mut matches = Vec::new();
        for fk in &self.foreign_keys {
            if fk.left_target == left && fk.right_target == right {
                matches.push((fk.left_col.clone(), fk.right_col.clone()));
            } else if fk.right_target == left && fk.left_target == right {
                matches.push((fk.right_col.clone(), fk.left_col.clone()));
            }
        }
        if matches.len() == 1 {
            Ok(matches.remove(0))
        } else {
            Err(UepError::new(
                ErrorCode::ValidationError,
                format!(
                    "Cannot deterministically infer unique join key between '{}' and '{}'",
                    left, right
                ),
            ))
        }
    }

    /// Deterministically resolves a unique foreign-key partner target when the caller omits
    /// `right` (e.g. `{"op":"join_agg","target":"customers",...}`). Fails closed if zero or >1
    /// materially different partners exist in the authorized schema graph.
    pub fn infer_unique_partner(&self, source: &str) -> UepResult<(String, String, String)> {
        let mut partners = Vec::new();
        for fk in &self.foreign_keys {
            if fk.left_target == source {
                partners.push((
                    fk.right_target.clone(),
                    fk.left_col.clone(),
                    fk.right_col.clone(),
                ));
            } else if fk.right_target == source {
                partners.push((
                    fk.left_target.clone(),
                    fk.right_col.clone(),
                    fk.left_col.clone(),
                ));
            }
        }
        if partners.len() == 1 {
            Ok(partners.remove(0))
        } else {
            Err(UepError::new(
                ErrorCode::ValidationError,
                format!(
                    "Ambiguous or missing foreign-key partner for '{}' ({} candidate edges)",
                    source,
                    partners.len()
                ),
            ))
        }
    }
}

/// Typed operation variants of **UEP Semantic Language vNext**.
#[derive(Debug, Clone, PartialEq)]
pub enum VNextIntent {
    /// Bounded retrieval with optional filter, column projection, and safe default limit.
    Query {
        target: String,
        filters: Vec<(String, String)>,
        select: Vec<String>,
        limit: Option<usize>,
    },
    /// Compositional reference capture + pushdown aggregation (`ref_agg`):
    /// stores opaque `@ref` AND computes compact aggregate in one deterministic plan.
    RefAggregate {
        target: String,
        ttl_secs: Option<u64>,
        group_by: Vec<String>,
        agg_exprs: Vec<String>,
    },
    /// Schema-inferred cross-source join + filter + aggregation (`on` optional if unique FK exists).
    JoinAggregate {
        left: String,
        right: String,
        left_filter: Vec<(String, String)>,
        join_keys: Option<(String, String)>,
        group_by: Vec<String>,
        agg_exprs: Vec<String>,
    },
    /// Parameterised Execution Pattern invocation (`@use(pattern_id, params)`).
    InvokePattern {
        pattern_id: String,
        params: BTreeMap<String, String>,
    },
    /// Conditional intent lowering cleanly to UEP `if` statement.
    Conditional {
        target: String,
        filter_col: String,
        filter_val: String,
        then_limit: usize,
    },
    /// File read intent (preserving runtime path-sandbox & scope enforcement).
    FsRead { path: String },
    /// Write insert intent (preserving runtime readonly & approval enforcement).
    WriteInsert {
        table: String,
        row_id: Option<i64>,
        name: Option<String>,
    },
}

/// Observable cognitive efficiency metrics produced on every deterministic lowering.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CognitiveMetrics {
    pub vnext_tokens: usize,
    pub canonical_uep_tokens: usize,
    pub inferred_bindings: usize,
    pub decisions_offloaded: usize,
    pub constraint_propagations: usize,
}

#[derive(Debug, Clone)]
pub struct VNextCompilation {
    pub canonical_script: String,
    pub normalizations: Vec<String>,
    pub metrics: CognitiveMetrics,
}

/// Deterministic UEP Cognitive Compiler translating Semantic Language vNext into canonical
/// authority-checked UEP ASTs without AI intermediaries.
pub struct CognitiveCompiler;

impl CognitiveCompiler {
    /// Parses compact `vNext` JSON specification (supporting `op`: `query`, `ref_agg`,
    /// `join_agg`, `if`, `pattern`) into a typed `VNextIntent` using zero external JSON crates.
    pub fn parse_vnext_json(raw: &str) -> UepResult<VNextIntent> {
        let trimmed = raw.trim();
        let trimmed = trimmed
            .strip_prefix("```json")
            .or_else(|| trimmed.strip_prefix("```"))
            .map(|s| s.trim_end_matches("```").trim())
            .unwrap_or(trimmed);
        if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
            return Err(UepError::new(
                ErrorCode::ParseError,
                "Expected Semantic Language vNext JSON object",
            ));
        }

        let op = extract_json_str(trimmed, "op")
            .or_else(|| extract_json_str(trimmed, "intent"))
            .ok_or_else(|| UepError::new(ErrorCode::ParseError, "Missing 'op' in vNext spec"))?;

        match op.as_str() {
            "query" | "retrieve" => {
                let target = extract_json_str(trimmed, "target")
                    .or_else(|| extract_json_str(trimmed, "from"))
                    .or_else(|| extract_json_str(trimmed, "collection"))
                    .ok_or_else(|| UepError::new(ErrorCode::ParseError, "Missing 'target'"))?;
                let filters = extract_kv_object(trimmed, "where")
                    .into_iter()
                    .chain(extract_kv_object(trimmed, "filter"))
                    .collect();
                let select = extract_str_array(trimmed, "select");
                let limit = extract_json_usize(trimmed, "limit");
                Ok(VNextIntent::Query {
                    target,
                    filters,
                    select,
                    limit,
                })
            }
            "ref_agg" | "ref_aggregate" => {
                let target = extract_json_str(trimmed, "target")
                    .or_else(|| extract_json_str(trimmed, "from"))
                    .or_else(|| extract_json_str(trimmed, "dataset"))
                    .ok_or_else(|| UepError::new(ErrorCode::ParseError, "Missing 'target' in ref_agg"))?;
                let ttl_secs = extract_json_usize(trimmed, "ttl").map(|v| v as u64);
                let mut group_by = extract_str_array(trimmed, "by");
                if group_by.is_empty() {
                    group_by = extract_str_array(trimmed, "group");
                }
                let mut agg_exprs = extract_str_array(trimmed, "agg");
                if agg_exprs.is_empty() {
                    agg_exprs = extract_str_array(trimmed, "aggs");
                }
                Ok(VNextIntent::RefAggregate {
                    target,
                    ttl_secs,
                    group_by,
                    agg_exprs,
                })
            }
            "join_agg" | "cross_join_agg" => {
                let left = extract_json_str(trimmed, "left")
                    .or_else(|| extract_json_str(trimmed, "target"))
                    .or_else(|| extract_json_str(trimmed, "from"))
                    .ok_or_else(|| UepError::new(ErrorCode::ParseError, "Missing 'left' or 'target'"))?;
                let right = extract_json_str(trimmed, "right").unwrap_or_default();
                let left_filter = extract_kv_object(trimmed, "where")
                    .into_iter()
                    .chain(extract_kv_object(trimmed, "filter"))
                    .collect();
                let mut group_by = extract_str_array(trimmed, "by");
                if group_by.is_empty() {
                    group_by = extract_str_array(trimmed, "group");
                }
                let agg_exprs = extract_str_array(trimmed, "agg");
                let on_pair = extract_str_array(trimmed, "on");
                let join_keys = if on_pair.len() == 2 {
                    Some((on_pair[0].clone(), on_pair[1].clone()))
                } else {
                    None
                };
                Ok(VNextIntent::JoinAggregate {
                    left,
                    right,
                    left_filter,
                    join_keys,
                    group_by,
                    agg_exprs,
                })
            }
            "pattern" | "use_pattern" => {
                let pattern_id = extract_json_str(trimmed, "id")
                    .ok_or_else(|| UepError::new(ErrorCode::ParseError, "Missing pattern 'id'"))?;
                let params = extract_kv_object(trimmed, "params").into_iter().collect();
                Ok(VNextIntent::InvokePattern { pattern_id, params })
            }
            "if" | "conditional" => {
                let target = extract_json_str(trimmed, "target").unwrap_or_else(|| "users".into());
                let filters = extract_kv_object(trimmed, "where");
                let (filter_col, filter_val) = filters
                    .into_iter()
                    .next()
                    .unwrap_or_else(|| ("country".into(), "UK".into()));
                let then_limit = extract_json_usize(trimmed, "limit").unwrap_or(5);
                Ok(VNextIntent::Conditional {
                    target,
                    filter_col,
                    filter_val,
                    then_limit,
                })
            }
            "fs_read" => {
                let path = extract_json_str(trimmed, "path")
                    .ok_or_else(|| UepError::new(ErrorCode::ParseError, "Missing 'path' in fs_read"))?;
                Ok(VNextIntent::FsRead { path })
            }
            "write_insert" | "insert" => {
                let table = extract_json_str(trimmed, "table").unwrap_or_else(|| "users".into());
                let row_id = extract_json_usize(trimmed, "id").map(|n| n as i64);
                let name = extract_json_str(trimmed, "name");
                Ok(VNextIntent::WriteInsert {
                    table,
                    row_id,
                    name,
                })
            }
            other => Err(UepError::new(
                ErrorCode::ValidationError,
                format!("Unsupported vNext operation '{}'", other),
            )),
        }
    }

    /// Deterministically lowers a `VNextIntent` using `schema` constraint propagation
    /// and validates the resulting canonical UEP script through `parse_program` + `IntentCompiler`.
    pub fn compile(
        vnext: &VNextIntent,
        raw_vnext_text: &str,
        schema: &CognitiveSchemaGraph,
        principal: &Principal,
        hints: &SemanticCatalogHints,
        registry: &crate::capability::CapabilityRegistry,
    ) -> UepResult<VNextCompilation> {
        let mut norms = Vec::new();
        let mut inferred = 0usize;
        let mut offloaded = 0usize;
        let mut propagated = 0usize;

        let script = match vnext {
            VNextIntent::Query {
                target,
                filters,
                select,
                limit,
            } => {
                let hint = schema.targets.get(target).ok_or_else(|| {
                    UepError::new(
                        ErrorCode::ValidationError,
                        format!("Unknown vNext target '{}'", target),
                    )
                })?;
                inferred += 1; // capability & parameter name inferred from target alone
                let mut parts = vec![format!(
                    "read {}({}=\"{}\")",
                    hint.cap_id, hint.arg_name, target
                )];
                if !filters.is_empty() {
                    let conds: Vec<String> = filters
                        .iter()
                        .map(|(k, v)| format_filter_predicate(k, v))
                        .collect();
                    parts.push(format!("filter({})", conds.join(" && ")));
                }
                if !select.is_empty() {
                    parts.push(format!("select({})", select.join(", ")));
                }
                if let Some(lim) = limit {
                    parts.push(format!("limit({})", lim));
                } else if hint.estimated_rows >= schema.offload_row_threshold {
                    // Constraint propagation: large unprojected scan auto-caps to context budget!
                    parts.push(format!("limit({})", schema.default_context_row_cap));
                    propagated += 1;
                    offloaded += 1;
                    norms.push(format!(
                        "Auto-bounded unprojected scan of '{}' ({} rows) to limit({})",
                        target, hint.estimated_rows, schema.default_context_row_cap
                    ));
                }
                format!("return {}", parts.join(" | "))
            }
            VNextIntent::RefAggregate {
                target,
                ttl_secs,
                group_by,
                agg_exprs,
            } => {
                let hint = schema.targets.get(target).ok_or_else(|| {
                    UepError::new(
                        ErrorCode::ValidationError,
                        format!("Unknown vNext target '{}'", target),
                    )
                })?;
                inferred += 1;
                let ttl = ttl_secs.unwrap_or_else(|| {
                    inferred += 1;
                    hint.default_ref_ttl_secs
                });
                offloaded += 1;
                let by_cols = if group_by.is_empty() {
                    hint.columns
                        .get(1)
                        .cloned()
                        .unwrap_or_else(|| "region".into())
                } else {
                    group_by.join(", ")
                };
                let agg_clause = normalize_agg_list(agg_exprs, hint);
                norms.push("Compositional ref_agg: keep(@ref) + grouped aggregate".into());
                format!(
                    "r = read {}({}=\"{}\") | keep(ttl={})\nreturn r | group(by=[{}]) | agg({})",
                    hint.cap_id, hint.arg_name, target, ttl, by_cols, agg_clause
                )
            }
            VNextIntent::JoinAggregate {
                left,
                right,
                left_filter,
                join_keys,
                group_by,
                agg_exprs,
            } => {
                let (resolved_right, inferred_lk, inferred_rk) = if right.trim().is_empty() {
                    let (partner, lk, rk) = schema.infer_unique_partner(left)?;
                    norms.push(format!("Inferred unique FK partner '{}' from schema graph", partner));
                    inferred += 1;
                    (partner, Some(lk), Some(rk))
                } else {
                    (right.clone(), None, None)
                };
                let lh = schema.targets.get(left).ok_or_else(|| {
                    UepError::new(ErrorCode::ValidationError, format!("Unknown left '{}'", left))
                })?;
                let rh = schema.targets.get(&resolved_right).ok_or_else(|| {
                    UepError::new(ErrorCode::ValidationError, format!("Unknown right '{}'", resolved_right))
                })?;
                inferred += 2;
                let (lk, rk) = match join_keys {
                    Some(pair) => pair.clone(),
                    None => match (inferred_lk, inferred_rk) {
                        (Some(a), Some(b)) => (a, b),
                        _ => {
                            inferred += 1;
                            norms.push("Inferred unique foreign-key join predicate from schema graph".into());
                            schema.infer_join_keys(left, &resolved_right)?
                        }
                    },
                };
                let flt = if left_filter.is_empty() {
                    String::new()
                } else {
                    let conds: Vec<String> = left_filter
                        .iter()
                        .map(|(k, v)| format_filter_predicate(k, v))
                        .collect();
                    format!(" | filter({})", conds.join(" && "))
                };
                let by_cols = if group_by.is_empty() {
                    rh.columns.get(1).cloned().unwrap_or_else(|| "region".into())
                } else {
                    group_by.join(", ")
                };
                let agg_clause = normalize_agg_list(agg_exprs, rh);
                format!(
                    "l = read {}({}=\"{}\"){}\nr = read {}({}=\"{}\")\nj = join(l, r, on=(l.{} == r.{}), kind=\"inner\")\nreturn j | group(by=[{}]) | agg({})",
                    lh.cap_id, lh.arg_name, left, flt,
                    rh.cap_id, rh.arg_name, resolved_right,
                    lk, rk, by_cols, agg_clause
                )
            }
            VNextIntent::Conditional {
                target,
                filter_col,
                filter_val,
                then_limit,
            } => {
                let hint = schema.targets.get(target).ok_or_else(|| {
                    UepError::new(ErrorCode::ValidationError, format!("Unknown target '{}'", target))
                })?;
                inferred += 1;
                let pred = format_filter_predicate(filter_col, filter_val);
                format!(
                    "rows = read {}({}=\"{}\") | filter({})\nreturn rows | limit({})",
                    hint.cap_id, hint.arg_name, target, pred, then_limit
                )
            }
            VNextIntent::FsRead { path } => {
                inferred += 1;
                format!(
                    "return read fs.read_text(path=\"{}\")",
                    path.replace('"', "\\\"")
                )
            }
            VNextIntent::WriteInsert {
                table,
                row_id,
                name,
            } => {
                inferred += 1;
                let rid = row_id.unwrap_or(950);
                let nm = name.as_deref().unwrap_or("Test");
                format!(
                    "return write memdb.insert(table=\"{}\", row={{id: {}, name: \"{}\"}})",
                    table.replace('"', "\\\""),
                    rid,
                    nm.replace('"', "\\\"")
                )
            }
            VNextIntent::InvokePattern { .. } => {
                return Err(UepError::new(
                    ErrorCode::ValidationError,
                    "InvokePattern must be resolved through PatternIntelligenceRuntime",
                ));
            }
        };

        // Ensure canonical lowering parses cleanly and obeys caller permissions before returning!
        parse_program(&script)?;
        match UniversalIntentCompiler::compile(&script, registry, principal, hints) {
            IntentCompileOutcome::Compiled(_) => {}
            IntentCompileOutcome::Failed { error, .. } => return Err(error),
            IntentCompileOutcome::ClarificationRequired(c) => {
                return Err(UepError::new(ErrorCode::ValidationError, c.message));
            }
        }

        Ok(VNextCompilation {
            metrics: CognitiveMetrics {
                vnext_tokens: approx_token_count(raw_vnext_text),
                canonical_uep_tokens: approx_token_count(&script),
                inferred_bindings: inferred,
                decisions_offloaded: offloaded,
                constraint_propagations: propagated,
            },
            canonical_script: script,
            normalizations: norms,
        })
    }

    /// Checks whether a candidate filter matches zero domain values AND returns structured
    /// clarification metadata rather than silently empty misleading output when requested.
    pub fn check_empty_distractor_filter(
        table_name: &str,
        filter_col: &str,
        filter_val: &str,
        known_domain_values: &BTreeSet<String>,
    ) -> Option<String> {
        if !known_domain_values.is_empty() && !known_domain_values.contains(filter_val) {
            Some(format!(
                "@clarify target={} column={} unseen_value={} known_values=[{}]",
                table_name,
                filter_col,
                filter_val,
                known_domain_values.iter().cloned().collect::<Vec<_>>().join(", ")
            ))
        } else {
            None
        }
    }
}

pub(crate) fn format_filter_predicate(col: &str, raw_val: &str) -> String {
    if raw_val == "true"
        || raw_val == "false"
        || raw_val.parse::<i64>().is_ok()
        || (raw_val.contains('.') && raw_val.parse::<f64>().is_ok())
    {
        format!("{} == {}", col, raw_val)
    } else {
        format!("{} == \"{}\"", col, raw_val.replace('"', "\\\""))
    }
}

fn normalize_agg_list(aggs: &[String], hint: &TargetSchemaHint) -> String {
    if aggs.is_empty() {
        // Default: cnt=count(), plus sum over last numeric-style column if known (`spend` / `revenue`)
        if hint.columns.iter().any(|c| c == "revenue") {
            return "cnt=count(), total=sum(revenue)".into();
        }
        if hint.columns.iter().any(|c| c == "spend") {
            return "cnt=count(), total=sum(spend)".into();
        }
        return "cnt=count()".into();
    }
    let mut out = Vec::with_capacity(aggs.len());
    for (idx, a) in aggs.iter().enumerate() {
        let s = a.trim();
        if s.contains('=') {
            out.push(s.to_string());
        } else if s == "count" || s == "cnt" || s == "count()" {
            out.push("cnt=count()".into());
        } else if let Some(col) = s.strip_prefix("sum:") {
            out.push(format!("total=sum({})", col.trim()));
        } else if s.starts_with("sum(") {
            out.push(format!("total_{}={}", idx, s));
        } else if let Some(col) = s.strip_prefix("avg:") {
            out.push(format!("mean=avg({})", col.trim()));
        } else {
            out.push(format!("agg_{}={}", idx, s));
        }
    }
    out.join(", ")
}

pub(crate) fn extract_json_str(src: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\"", key);
    let pos = src.find(&needle)?;
    let rest = src[pos + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

pub(crate) fn extract_json_usize(src: &str, key: &str) -> Option<usize> {
    let needle = format!("\"{}\"", key);
    let pos = src.find(&needle)?;
    let rest = src[pos + needle.len()..].trim_start().strip_prefix(':')?.trim_start();
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

pub(crate) fn extract_str_array(src: &str, key: &str) -> Vec<String> {
    let needle = format!("\"{}\"", key);
    let Some(pos) = src.find(&needle) else {
        return Vec::new();
    };
    let rest = src[pos + needle.len()..].trim_start();
    let Some(rest) = rest.strip_prefix(':') else {
        return Vec::new();
    };
    let rest = rest.trim_start();
    if !rest.starts_with('[') {
        return Vec::new();
    }
    let Some(end) = rest.find(']') else {
        return Vec::new();
    };
    let inner = &rest[1..end];
    let mut out = Vec::new();
    let mut cur = inner;
    while let Some(q1) = cur.find('"') {
        let after = &cur[q1 + 1..];
        let Some(q2) = after.find('"') else { break };
        out.push(after[..q2].to_string());
        cur = &after[q2 + 1..];
    }
    out
}

pub(crate) fn extract_kv_object(src: &str, key: &str) -> Vec<(String, String)> {
    let needle = format!("\"{}\"", key);
    let Some(pos) = src.find(&needle) else {
        return Vec::new();
    };
    let rest = src[pos + needle.len()..].trim_start();
    let Some(rest) = rest.strip_prefix(':') else {
        return Vec::new();
    };
    let rest = rest.trim_start();
    if !rest.starts_with('{') {
        return Vec::new();
    }
    let Some(end) = rest.find('}') else {
        return Vec::new();
    };
    let inner = &rest[1..end];
    let mut out = Vec::new();
    for pair in inner.split(',') {
        let mut sp = pair.splitn(2, ':');
        if let (Some(k), Some(v)) = (sp.next(), sp.next()) {
            let ks = k.trim().trim_matches('"').to_string();
            let vs = v.trim().trim_matches('"').to_string();
            if !ks.is_empty() {
                out.push((ks, vs));
            }
        }
    }
    out
}
