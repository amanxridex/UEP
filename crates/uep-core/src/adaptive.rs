//! Phase 8B: UEP Adaptive Interface, Dynamic Native Operation Contracts, and
//! Deterministic Representation Selection.
//!
//! Unifies four model-facing modes (`Direct`, `Semantic`, `Pattern`, `Graph`) behind a
//! single canonical compilation boundary verified by `parse_program`, `UniversalIntentCompiler`,
//! and `PermissionEngine`. Zero dependency on OpenAPI, MCP, or secondary LLMs.

use std::collections::BTreeMap;

use crate::ast::{Effect, Program};
use crate::capability::{CapabilityRegistry, DisclosureLevel};
use crate::cognitive::{
    extract_json_str, extract_json_usize, extract_kv_object, extract_str_array,
    format_filter_predicate, CognitiveCompiler, CognitiveSchemaGraph,
};
use crate::error::{ErrorCode, UepError, UepResult};
use crate::exec_memory::PatternIntelligenceStore;
use crate::intent_compiler::{IntentCompileOutcome, SemanticCatalogHints, UniversalIntentCompiler};
use crate::parser::parse_program;
use crate::security::{PermissionEngine, Principal};
use crate::value::{approx_token_count, UepType, Value};

/// Simplest sufficient model-facing execution representation selected deterministically.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AdaptiveMode {
    /// Flat single-capability operation invocation validated against dynamic `OperationContract`.
    Direct,
    /// Declarative Semantic IR / vNext (`CognitiveCompiler` + `UniversalIntentCompiler`).
    Semantic,
    /// Parameterised validated template reuse (`PatternIntelligenceStore`).
    Pattern,
    /// Multi-provider / dependency DAG / schema-inferred cross-source execution graph.
    Graph,
}

impl AdaptiveMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            AdaptiveMode::Direct => "direct",
            AdaptiveMode::Semantic => "semantic",
            AdaptiveMode::Pattern => "pattern",
            AdaptiveMode::Graph => "graph",
        }
    }
}

/// Typed argument descriptor emitted inside a dynamic `OperationContract`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractParam {
    pub name: String,
    pub ty: String,
    pub required: bool,
    pub default_repr: Option<String>,
}

/// Explicit output contract expectations bound to a native operation contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputContractSpec {
    pub return_type: String,
    pub supports_filter_pipe: bool,
    pub supports_projection: bool,
    pub supports_limit: bool,
    pub max_default_rows: usize,
}

/// Dynamically derived, permission-scoped operation contract synthesized directly from `CapabilityRegistry`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationContract {
    pub id: String,
    pub version: String,
    pub effect: Effect,
    pub required_scope: String,
    pub requires_approval: bool,
    pub idempotent: bool,
    pub params: Vec<ContractParam>,
    pub output_contract: OutputContractSpec,
    pub depends_on: Vec<String>,
    pub summary: String,
}

impl OperationContract {
    /// Ultra-compact single-line signature for model capability prompts.
    pub fn compact_line(&self) -> String {
        let eff = match self.effect {
            Effect::Read => "read",
            Effect::Write => "write",
        };
        let args: Vec<String> = self
            .params
            .iter()
            .map(|p| {
                if p.required {
                    format!("{}:{}", p.name, p.ty)
                } else {
                    format!("{}?:{}", p.name, p.ty)
                }
            })
            .collect();
        let gate = if self.requires_approval { " [approval]" } else { "" };
        format!(
            "{} {}({}) -> {}{}: {}",
            eff,
            self.id,
            args.join(", "),
            self.output_contract.return_type,
            gate,
            self.summary
        )
    }
}

/// Deterministic generator producing minimal, authorized native operation contracts across registries up to 100k+ capabilities.
pub struct NativeContractGenerator;

impl NativeContractGenerator {
    /// Selects at most `max_contracts` authorized capabilities matching `query` / `namespace`.
    /// Never exposes unauthorized capabilities to the caller's prompt context.
    pub fn generate(
        registry: &CapabilityRegistry,
        principal: &Principal,
        namespace: Option<&str>,
        query: Option<&str>,
        max_contracts: usize,
        include_dependencies: bool,
    ) -> (String, bool, Vec<OperationContract>) {
        let cap_limit = max_contracts.clamp(1, 64);
        let (digest, unchanged, items) = registry.discover_adaptive(
            principal,
            namespace,
            query,
            None,
            None,
            DisclosureLevel::Full,
            cap_limit,
            include_dependencies,
        );

        let mut contracts = Vec::with_capacity(items.len());
        for item in items {
            let Some(spec) = registry.get_spec(&item.id) else {
                continue;
            };
            if !PermissionEngine::has_scope(principal, &spec.required_scope) {
                continue;
            }
            let meta = registry.get_meta(&item.id);
            let params = spec
                .params
                .iter()
                .map(|p| ContractParam {
                    name: p.name.clone(),
                    ty: format!("{}", p.ty),
                    required: p.required,
                    default_repr: p.default.as_ref().map(|v| format!("{:?}", v)),
                })
                .collect();

            let is_table = matches!(spec.return_type, UepType::Table | UepType::List(_));
            contracts.push(OperationContract {
                id: spec.id.clone(),
                version: spec.version.clone(),
                effect: spec.effect,
                required_scope: spec.required_scope.clone(),
                requires_approval: meta.requires_approval || spec.effect == Effect::Write,
                idempotent: spec.idempotent,
                params,
                output_contract: OutputContractSpec {
                    return_type: format!("{}", spec.return_type),
                    supports_filter_pipe: is_table,
                    supports_projection: is_table,
                    supports_limit: is_table,
                    max_default_rows: (principal.budget_ceiling.rows as usize).min(50),
                },
                depends_on: meta.depends_on,
                summary: spec.summary.clone(),
            });
        }
        (digest, unchanged, contracts)
    }

    /// Formats generated operation contracts cleanly inside minimal model context budgets.
    pub fn render_prompt(contracts: &[OperationContract]) -> String {
        if contracts.is_empty() {
            return "Authorized operations: (none)\n".into();
        }
        let mut lines = Vec::with_capacity(contracts.len() + 2);
        lines.push("UEP Direct Contracts (call as {\"op\":\"<id>\",\"args\":{...},\"where\"?:{...},\"select\"?:[...],\"limit\"?:int}):".to_string());
        for c in contracts {
            lines.push(format!("- {}", c.compact_line()));
        }
        lines.join("\n")
    }
}

/// Pure deterministic signals used by `RepresentationSelector` (no secondary LLM).
#[derive(Debug, Clone)]
pub struct SelectionSignals {
    pub relevant_cap_count: usize,
    pub provider_count: usize,
    pub has_matching_pattern: bool,
    pub prior_pattern_clean: bool,
    pub needs_cross_provider_join: bool,
    pub join_schema_ambiguous: bool,
    pub needs_ref_offload: bool,
    pub has_conditional_or_write: bool,
    pub context_token_budget: usize,
    pub previous_failures: u8,
}

impl Default for SelectionSignals {
    fn default() -> Self {
        Self {
            relevant_cap_count: 1,
            provider_count: 1,
            has_matching_pattern: false,
            prior_pattern_clean: false,
            needs_cross_provider_join: false,
            join_schema_ambiguous: false,
            needs_ref_offload: false,
            has_conditional_or_write: false,
            context_token_budget: 512,
            previous_failures: 0,
        }
    }
}

/// Outcome returned by `RepresentationSelector::select`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectionOutcome {
    Selected {
        mode: AdaptiveMode,
        reason: String,
    },
    ClarificationRequired {
        reason: String,
    },
}

/// Deterministic representation selector matching task requirements to the simplest sufficient UEP mode.
pub struct RepresentationSelector;

impl RepresentationSelector {
    pub fn select(sig: &SelectionSignals) -> SelectionOutcome {
        if sig.relevant_cap_count == 0 {
            return SelectionOutcome::ClarificationRequired {
                reason: "No authorized capabilities match request".into(),
            };
        }
        if sig.needs_cross_provider_join {
            if sig.join_schema_ambiguous {
                return SelectionOutcome::ClarificationRequired {
                    reason: "Cross-provider relationship has ambiguous or missing join keys".into(),
                };
            }
            return SelectionOutcome::Selected {
                mode: AdaptiveMode::Graph,
                reason: "Cross-provider join or multi-step dependency requires Graph mode".into(),
            };
        }
        if sig.provider_count > 1 {
            return SelectionOutcome::Selected {
                mode: AdaptiveMode::Graph,
                reason: "Multiple providers selected; Graph mode schedules independent legs in parallel".into(),
            };
        }
        if sig.has_matching_pattern && sig.prior_pattern_clean && sig.previous_failures == 0 {
            return SelectionOutcome::Selected {
                mode: AdaptiveMode::Pattern,
                reason: "Validated recurring ExecutionPattern available with clean recent history".into(),
            };
        }
        if sig.needs_ref_offload || sig.has_conditional_or_write {
            return SelectionOutcome::Selected {
                mode: AdaptiveMode::Semantic,
                reason: "Reference offload, conditional, or policy-gated write requires Semantic lowering".into(),
            };
        }
        if sig.relevant_cap_count <= 8 && sig.context_token_budget >= 64 {
            return SelectionOutcome::Selected {
                mode: AdaptiveMode::Direct,
                reason: "Single-capability task fits minimal typed Direct contract".into(),
            };
        }
        SelectionOutcome::Selected {
            mode: AdaptiveMode::Semantic,
            reason: "Broad capability surface uses intent-driven Semantic IR".into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AdaptiveCompilation {
    pub mode: AdaptiveMode,
    pub canonical_script: String,
    pub program: Program,
    pub input_tokens: usize,
    pub canonical_tokens: usize,
    pub validation_notes: Vec<String>,
}

/// Unified adaptive compiler converting Direct / Semantic / Pattern / Graph inputs into canonical UEP ASTs.
pub struct AdaptiveInterface;

impl AdaptiveInterface {
    /// Compiles any supported adaptive JSON or DSL payload deterministically and verifies authorization.
    pub fn compile(
        raw_input: &str,
        registry: &CapabilityRegistry,
        principal: &Principal,
        schema: &CognitiveSchemaGraph,
        hints: &SemanticCatalogHints,
        patterns: Option<&mut PatternIntelligenceStore>,
        policy_version: u32,
    ) -> UepResult<AdaptiveCompilation> {
        let trimmed = raw_input
            .trim()
            .strip_prefix("```json")
            .or_else(|| raw_input.trim().strip_prefix("```"))
            .map(|s| s.trim_end_matches("```").trim())
            .unwrap_or_else(|| raw_input.trim());

        if trimmed.starts_with('{') && trimmed.ends_with('}') {
            let explicit_mode = extract_json_str(trimmed, "mode");
            if explicit_mode.as_deref() == Some("graph")
                || extract_json_str(trimmed, "op").as_deref() == Some("graph")
            {
                return Self::compile_graph_json(trimmed, raw_input, registry, principal, schema, hints);
            }
            if let Some(op_name) = extract_json_str(trimmed, "op") {
                if op_name == "pattern" || op_name == "use_pattern" {
                    let store = patterns.ok_or_else(|| {
                        UepError::new(
                            ErrorCode::ValidationError,
                            "Pattern store required for Pattern mode",
                        )
                    })?;
                    let pid = extract_json_str(trimmed, "id").ok_or_else(|| {
                        UepError::new(ErrorCode::ParseError, "Missing pattern 'id'")
                    })?;
                    let kv = extract_kv_object(trimmed, "params");
                    let mut typed = BTreeMap::new();
                    for (k, v) in kv {
                        if let Ok(n) = v.parse::<i64>() {
                            typed.insert(k, Value::Int(n));
                        } else if v == "true" {
                            typed.insert(k, Value::Bool(true));
                        } else if v == "false" {
                            typed.insert(k, Value::Bool(false));
                        } else {
                            typed.insert(k, Value::Text(v));
                        }
                    }
                    let (script, _digest) = store.instantiate_authorised(&pid, principal, &typed, registry, policy_version)?;
                    let prog = parse_program(&script)?;
                    return Ok(AdaptiveCompilation {
                        mode: AdaptiveMode::Pattern,
                        input_tokens: approx_token_count(raw_input),
                        canonical_tokens: approx_token_count(&script),
                        canonical_script: script,
                        program: prog,
                        validation_notes: vec![format!("Pattern '{}' validated at policy v{}", pid, policy_version)],
                    });
                }
                if explicit_mode.as_deref() == Some("direct") || op_name.contains('.') {
                    return Self::compile_direct_json(trimmed, raw_input, &op_name, registry, principal, hints);
                }
                // Semantic / Graph (`join_agg`) vNext path
                let vnext = CognitiveCompiler::parse_vnext_json(trimmed)?;
                let comp = CognitiveCompiler::compile(&vnext, raw_input, schema, principal, hints, registry)?;
                let prog = parse_program(&comp.canonical_script)?;
                let mode = if op_name == "join_agg" || op_name == "cross_join_agg" {
                    AdaptiveMode::Graph
                } else {
                    AdaptiveMode::Semantic
                };
                return Ok(AdaptiveCompilation {
                    mode,
                    input_tokens: comp.metrics.vnext_tokens,
                    canonical_tokens: comp.metrics.canonical_uep_tokens,
                    canonical_script: comp.canonical_script,
                    program: prog,
                    validation_notes: comp.normalizations,
                });
            }
            if extract_json_str(trimmed, "intent").is_some() {
                let vnext = CognitiveCompiler::parse_vnext_json(trimmed)?;
                let comp = CognitiveCompiler::compile(&vnext, raw_input, schema, principal, hints, registry)?;
                let prog = parse_program(&comp.canonical_script)?;
                return Ok(AdaptiveCompilation {
                    mode: AdaptiveMode::Semantic,
                    input_tokens: comp.metrics.vnext_tokens,
                    canonical_tokens: comp.metrics.canonical_uep_tokens,
                    canonical_script: comp.canonical_script,
                    program: prog,
                    validation_notes: comp.normalizations,
                });
            }
            if let Some(ep) = extract_json_str(trimmed, "endpoint") {
                return Self::compile_direct_json(trimmed, raw_input, &ep, registry, principal, hints);
            }
            return Err(UepError::new(
                ErrorCode::ParseError,
                "Unrecognized Adaptive Interface JSON: expected 'op', 'intent', or 'mode'",
            ));
        }

        // Canonical UEP v0.1 or UEP-ASG textual script fallback
        match parse_program(trimmed) {
            Ok(prog) => Ok(AdaptiveCompilation {
                mode: AdaptiveMode::Semantic,
                input_tokens: approx_token_count(raw_input),
                canonical_tokens: approx_token_count(trimmed),
                canonical_script: trimmed.to_string(),
                program: prog,
                validation_notes: vec!["Parsed canonical UEP script".into()],
            }),
            Err(_) => match UniversalIntentCompiler::compile(trimmed, registry, principal, hints) {
                IntentCompileOutcome::Compiled(c) => {
                    let prog = parse_program(&c.canonical_script)?;
                    Ok(AdaptiveCompilation {
                        mode: AdaptiveMode::Semantic,
                        input_tokens: approx_token_count(raw_input),
                        canonical_tokens: approx_token_count(&c.canonical_script),
                        canonical_script: c.canonical_script,
                        program: prog,
                        validation_notes: vec!["Lowered UEP-ASG via UniversalIntentCompiler".into()],
                    })
                }
                IntentCompileOutcome::Failed { error, .. } => Err(error),
                IntentCompileOutcome::ClarificationRequired(c) => {
                    Err(UepError::new(ErrorCode::ValidationError, c.message))
                }
            },
        }
    }

    /// Compiles a flat Direct operation call validated strictly against registered `CapabilitySpec`.
    fn compile_direct_json(
        src: &str,
        raw_input: &str,
        raw_op: &str,
        registry: &CapabilityRegistry,
        principal: &Principal,
        hints: &SemanticCatalogHints,
    ) -> UepResult<AdaptiveCompilation> {
        let cap_id = registry.resolve_alias(raw_op);
        let spec = registry.get_spec(cap_id).ok_or_else(|| {
            UepError::new(
                ErrorCode::ValidationError,
                format!("Unknown direct capability '{}'", raw_op),
            )
        })?;
        PermissionEngine::check_capability(principal, spec)?;

        // Extract explicit nested `args` object OR flat top-level parameter keys (including Record `{...}`).
        let mut arg_map: BTreeMap<String, String> = extract_kv_object(src, "args").into_iter().collect();
        for p in &spec.params {
            if !arg_map.contains_key(&p.name) {
                if let Some(sv) = extract_json_str(src, &p.name) {
                    arg_map.insert(p.name.clone(), sv);
                } else if let Some(nv) = extract_json_usize(src, &p.name) {
                    arg_map.insert(p.name.clone(), nv.to_string());
                } else if let Some(obj) = extract_json_object_raw(src, &p.name) {
                    arg_map.insert(p.name.clone(), obj);
                }
            } else if matches!(p.ty, UepType::Record) {
                if let Some(obj) = extract_json_object_raw(src, &p.name) {
                    arg_map.insert(p.name.clone(), obj);
                }
            }
        }

        // Strict required-parameter & basic type checks
        let mut rendered_args = Vec::new();
        for p in &spec.params {
            let val_opt = arg_map.get(&p.name).cloned();
            if p.required && val_opt.is_none() {
                return Err(UepError::new(
                    ErrorCode::ValidationError,
                    format!("Missing required parameter '{}' for '{}'", p.name, spec.id),
                ));
            }
            if let Some(v) = val_opt {
                let formatted = format_typed_param(&p.name, &p.ty, &v)?;
                rendered_args.push(formatted);
            }
        }

        let eff_kw = match spec.effect {
            Effect::Read => "read",
            Effect::Write => "write",
        };
        let mut script = format!("return {} {}({})", eff_kw, spec.id, rendered_args.join(", "));

        if spec.effect == Effect::Read {
            let where_kv = extract_kv_object(src, "where")
                .into_iter()
                .chain(extract_kv_object(src, "filter"))
                .collect::<Vec<_>>();
            if !where_kv.is_empty() {
                let preds: Vec<String> = where_kv
                    .iter()
                    .map(|(k, v)| format_filter_predicate(k, v))
                    .collect();
                script.push_str(&format!(" | filter({})", preds.join(" && ")));
            }
            let select = extract_str_array(src, "select");
            if !select.is_empty() {
                script.push_str(&format!(" | select({})", select.join(", ")));
            }
            if let Some(lim) = extract_json_usize(src, "limit") {
                script.push_str(&format!(" | limit({})", lim));
            }
        }

        let prog = parse_program(&script)?;
        match UniversalIntentCompiler::compile(&script, registry, principal, hints) {
            IntentCompileOutcome::Compiled(_) => {}
            IntentCompileOutcome::Failed { error, .. } => return Err(error),
            IntentCompileOutcome::ClarificationRequired(c) => {
                return Err(UepError::new(ErrorCode::ValidationError, c.message));
            }
        }

        Ok(AdaptiveCompilation {
            mode: AdaptiveMode::Direct,
            input_tokens: approx_token_count(raw_input),
            canonical_tokens: approx_token_count(&script),
            canonical_script: script,
            program: prog,
            validation_notes: vec![format!("Direct contract '{}' verified (v{})", spec.id, spec.version)],
        })
    }

    /// Compiles Graph-mode multi-provider join JSON strictly enforcing FK uniqueness & scopes.
    fn compile_graph_json(
        src: &str,
        raw_input: &str,
        registry: &CapabilityRegistry,
        principal: &Principal,
        schema: &CognitiveSchemaGraph,
        hints: &SemanticCatalogHints,
    ) -> UepResult<AdaptiveCompilation> {
        let normalized = match extract_json_str(src, "op").as_deref() {
            Some("join_agg") | Some("cross_join_agg") => src.to_string(),
            Some(other_op) => src.replacen(&format!("\"{}\"", other_op), "\"join_agg\"", 1),
            None => {
                let inner = src.trim().trim_start_matches('{');
                format!("{{\"op\":\"join_agg\",{}", inner)
            }
        };
        let vnext = CognitiveCompiler::parse_vnext_json(&normalized)?;
        let comp = CognitiveCompiler::compile(
            &vnext,
            raw_input,
            schema,
            principal,
            hints,
            registry,
        )?;
        let prog = parse_program(&comp.canonical_script)?;
        Ok(AdaptiveCompilation {
            mode: AdaptiveMode::Graph,
            input_tokens: approx_token_count(raw_input),
            canonical_tokens: comp.metrics.canonical_uep_tokens,
            canonical_script: comp.canonical_script,
            program: prog,
            validation_notes: comp.normalizations,
        })
    }
}

fn extract_json_object_raw(src: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\"", key);
    let pos = src.find(&needle)?;
    let rest = src[pos + needle.len()..].trim_start().strip_prefix(':')?.trim_start();
    if !rest.starts_with('{') {
        return None;
    }
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;
    for (idx, ch) in rest.char_indices() {
        if esc {
            esc = false;
            continue;
        }
        if ch == '\\' && in_str {
            esc = true;
        } else if ch == '"' {
            in_str = !in_str;
        } else if !in_str {
            if ch == '{' {
                depth += 1;
            } else if ch == '}' {
                depth -= 1;
                if depth == 0 {
                    return Some(json_obj_to_uep_record(&rest[..=idx]));
                }
            }
        }
    }
    None
}

fn json_obj_to_uep_record(obj: &str) -> String {
    let inner = obj.trim().trim_start_matches('{').trim_end_matches('}').trim();
    if inner.is_empty() {
        return "{}".into();
    }
    let mut fields = Vec::new();
    for pair in inner.split(',') {
        if let Some((k, v)) = pair.split_once(':') {
            let key = k.trim().trim_matches('"');
            fields.push(format!("{}: {}", key, v.trim()));
        }
    }
    format!("{{{}}}", fields.join(", "))
}

fn format_typed_param(name: &str, ty: &UepType, raw: &str) -> UepResult<String> {
    match ty {
        UepType::Int => {
            let n: i64 = raw.trim().parse().map_err(|_| {
                UepError::new(
                    ErrorCode::TypeError,
                    format!("Parameter '{}' must be integer", name),
                )
            })?;
            Ok(format!("{}={}", name, n))
        }
        UepType::Float => {
            let f: f64 = raw.trim().parse().map_err(|_| {
                UepError::new(
                    ErrorCode::TypeError,
                    format!("Parameter '{}' must be float", name),
                )
            })?;
            Ok(format!("{}={}", name, f))
        }
        UepType::Bool => match raw.trim() {
            "true" | "false" => Ok(format!("{}={}", name, raw.trim())),
            _ => Err(UepError::new(
                ErrorCode::TypeError,
                format!("Parameter '{}' must be bool", name),
            )),
        },
        UepType::Record => {
            // Expect safe JSON-style or record literal `{k: v}` validated without script escapes
            if raw.trim().starts_with('{') && raw.trim().ends_with('}') {
                Ok(format!("{}={}", name, raw.trim()))
            } else {
                Err(UepError::new(
                    ErrorCode::TypeError,
                    format!("Parameter '{}' must be record object", name),
                ))
            }
        }
        _ => Ok(format!(
            "{}=\"{}\"",
            name,
            raw.replace('\\', "\\\\").replace('"', "\\\"")
        )),
    }
}
