//! Phase 4B: UEP Universal Intent Compiler & Adaptive Semantic Grammar.
//!
//! Compiles either (a) high-level 14-primitive Adaptive Semantic Grammar (`retrieve`, `search`,
//! `filter`, `project`, `transform`, `compare`, `join`, `aggregate`, `store`, `reference`,
//! `execute`, `verify`, `observe`, `return`) OR (b) UEP Language v0.1 text with strictly
//! authority-invariant deterministic normalization into canonical typed UEP `Program` ASTs.
//!
//! Safety Guarantees:
//! - Zero auxiliary LLM dependencies.
//! - Normalisations strictly preserve permissions, read/write separation, and predicates.
//! - Ambiguous targets or unauthorized/ungrounded write operations fail closed.
//! - Truncated generations (`TruncatedGeneration`) are separated from syntax/semantic errors.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::ast::{
    BudgetAst, Effect, Expr, ExprKind, PipeOp, Program, ReturnStmt, SortItem, Stmt,
};
use crate::capability::{CapabilityRegistry, CapabilitySpec};
use crate::error::{ErrorCode, Span, UepError};
use crate::parser::parse_program;
use crate::security::{PermissionEngine, Principal};
use crate::semantic::{
    render_program_canonical, ClarificationCandidate, ClarificationResponse, SemanticConstraint,
};
use crate::types::TypeChecker;
use crate::validator::Validator;

/// Universal 14 semantic primitives of UEP Adaptive Semantic Grammar (UEP-ASG v0.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SemanticPrimitive {
    Retrieve,
    Search,
    Filter,
    Project,
    Transform,
    Compare,
    Join,
    Aggregate,
    Store,
    Reference,
    Execute,
    Verify,
    Observe,
    Return,
}

impl SemanticPrimitive {
    pub const ALL: [SemanticPrimitive; 14] = [
        Self::Retrieve,
        Self::Search,
        Self::Filter,
        Self::Project,
        Self::Transform,
        Self::Compare,
        Self::Join,
        Self::Aggregate,
        Self::Store,
        Self::Reference,
        Self::Execute,
        Self::Verify,
        Self::Observe,
        Self::Return,
    ];

    pub fn keyword(&self) -> &'static str {
        match self {
            Self::Retrieve => "retrieve",
            Self::Search => "search",
            Self::Filter => "filter",
            Self::Project => "project",
            Self::Transform => "transform",
            Self::Compare => "compare",
            Self::Join => "join",
            Self::Aggregate => "aggregate",
            Self::Store => "store",
            Self::Reference => "reference",
            Self::Execute => "execute",
            Self::Verify => "verify",
            Self::Observe => "observe",
            Self::Return => "return",
        }
    }

    pub fn from_keyword(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.keyword() == s)
    }
}

/// Phase 4 Section 4 fine-grained failure taxonomy separating root causes accurately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntentFailureKind {
    TruncatedGeneration,
    SyntaxError,
    CapabilitySelection,
    MissingDependency,
    InvalidReference,
    SemanticError,
    InvalidAuthorisation,
}

/// Deterministic, strictly authority-preserving normalisations applied prior to lowering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NormalizationAction {
    StrippedMarkdownFence,
    CommaPredicateToLogicalAnd,
    WhereAliasToFilter,
    PersistAliasToKeep,
    SemicolonToNewline,
    AddedImplicitReturn,
    LoweredAdaptiveSemanticGrammar,
}

/// Metadata catalog hints mapping known logical collection/dataset names to capabilities
/// deterministically (e.g., `"events_10k"` -> `"ds.load"`, `"users"` -> `"memdb.query"`).
#[derive(Debug, Clone, Default)]
pub struct SemanticCatalogHints {
    /// Target name -> `(cap_id, arg_param_name)`
    pub target_bindings: BTreeMap<String, (String, String)>,
}

impl SemanticCatalogHints {
    pub fn with_default_demo() -> Self {
        let mut target_bindings = BTreeMap::new();
        target_bindings.insert("users".into(), ("memdb.query".into(), "table".into()));
        target_bindings.insert("customers".into(), ("memdb.query".into(), "table".into()));
        target_bindings.insert("invoices_2026".into(), ("ds.load".into(), "name".into()));
        target_bindings.insert("events_10k".into(), ("ds.load".into(), "name".into()));
        target_bindings.insert("events_10k_v2".into(), ("ds.load".into(), "name".into()));
        target_bindings.insert("tiers".into(), ("ds.load".into(), "name".into()));
        Self { target_bindings }
    }
}

/// Compiled result produced deterministically by `UniversalIntentCompiler`.
#[derive(Debug, Clone)]
pub struct CompiledIntent {
    pub program: Program,
    pub canonical_script: String,
    pub normalizations: Vec<NormalizationAction>,
    pub primitives_used: BTreeSet<SemanticPrimitive>,
    pub postconditions: Vec<SemanticConstraint>,
    pub resolved_capabilities: BTreeSet<String>,
}

/// Compilation outcome distinguishing resolved plans, safe clarifications, and classified failures.
#[derive(Debug, Clone)]
pub enum IntentCompileOutcome {
    Compiled(CompiledIntent),
    ClarificationRequired(ClarificationResponse),
    Failed {
        kind: IntentFailureKind,
        error: UepError,
        normalizations: Vec<NormalizationAction>,
    },
}

/// UEP Universal Intent Compiler translating UEP-ASG v0.4 semantic expressions or noisy
/// UEP v0.1 scripts into validated, authority-checked canonical UEP `Program` ASTs.
pub struct UniversalIntentCompiler;

impl UniversalIntentCompiler {
    /// Returns the formal EBNF grammar for UEP Adaptive Semantic Grammar (UEP-ASG v0.4).
    pub fn adaptive_semantic_grammar_ebnf() -> &'static str {
        concat!(
            "program        ::= [budget_stmt] stmt_seq [return_pipe] ;\n",
            "budget_stmt    ::= 'budget' ('tokens'|'ops'|'ms'|'bytes'|'rows') '=' INT ;\n",
            "stmt_seq       ::= step ((';' | NEWLINE) step)* ;\n",
            "step           ::= [IDENT '='] pipeline ;\n",
            "pipeline       ::= source ('|' pipe_prim)* ;\n",
            "source         ::= retrieve_call | search_call | join_call | compare_call | execute_call | store_call | observe_call | ref_call | IDENT ;\n",
            "retrieve_call  ::= 'retrieve' '(' STRING ')' ;\n",
            "search_call    ::= 'search' '(' STRING [',' 'in' '=' STRING] ')' ;\n",
            "join_call      ::= 'join' '(' expr ',' expr ',' 'on' '=' '(' ident_dot '==' ident_dot ')' [',' 'kind' '=' STRING] ')' ;\n",
            "compare_call   ::= 'compare' '(' expr ',' expr [',' 'by' '=' IDENT] ')' ;\n",
            "store_call     ::= 'store' '(' STRING ',' expr ')' ;\n",
            "execute_call   ::= 'execute' '(' CAP_ID (',' IDENT '=' expr)* ')' ;\n",
            "observe_call   ::= 'observe' '(' STRING ')' ;\n",
            "ref_call       ::= 'reference' '(' STRING ')' ;\n",
            "pipe_prim      ::= filter_p | project_p | transform_p | aggregate_p | reference_p | verify_p | return_p ;\n",
            "filter_p       ::= 'filter' '(' expr ')' ;\n",
            "project_p      ::= ('project'|'select') '(' IDENT (',' IDENT)* ')' ;\n",
            "transform_p    ::= 'transform' '(' (IDENT '=' expr (',' IDENT '=' expr)*) ')' ;\n",
            "aggregate_p    ::= ('aggregate'|'agg') '(' [ 'by' '=' '[' IDENT (',' IDENT)* ']' ',' ] agg_spec (',' agg_spec)* ')' ;\n",
            "reference_p    ::= ('reference'|'keep') '(' ['ttl' '=' INT] ')' ;\n",
            "verify_p       ::= 'verify' '(' ('non_empty' | 'min_rows' '=' INT | 'max_rows' '=' INT) ')' ;\n",
            "return_p       ::= 'return' [ '(' ('limit' '=' INT | 'as_ref' | 'ttl' '=' INT)* ')' ] ;\n"
        )
    }

    pub fn compile(
        raw_input: &str,
        registry: &CapabilityRegistry,
        principal: &Principal,
        hints: &SemanticCatalogHints,
    ) -> IntentCompileOutcome {
        let trimmed = raw_input.trim();
        if trimmed.is_empty() {
            return IntentCompileOutcome::Failed {
                kind: IntentFailureKind::SyntaxError,
                error: UepError::new(ErrorCode::ParseError, "Empty instruction"),
                normalizations: Vec::new(),
            };
        }

        // Detect premature truncation first (unclosed delimiter/string/trailing pipe)
        if let Some(trunc_reason) = detect_truncation(trimmed) {
            return IntentCompileOutcome::Failed {
                kind: IntentFailureKind::TruncatedGeneration,
                error: UepError::new(ErrorCode::ParseError, trunc_reason),
                normalizations: Vec::new(),
            };
        }

        let (stripped, stripped_fence) = strip_markdown_fences(trimmed);
        let mut norms = Vec::new();
        if stripped_fence {
            norms.push(NormalizationAction::StrippedMarkdownFence);
        }

        // Path A: Try Adaptive Semantic Grammar if input uses universal ASG keywords (`retrieve`, `search`, `project`, `aggregate`, `store`, `reference`, `execute`, `verify`, `observe`, `transform`)
        if looks_like_asg(&stripped) {
            norms.push(NormalizationAction::LoweredAdaptiveSemanticGrammar);
            return Self::compile_asg(&stripped, registry, principal, hints, norms);
        }

        // Path B: Deterministic authority-invariant normalization -> canonical UEP Language v0.1
        let (normalized, norm_actions) = normalize_uep_syntax(&stripped);
        norms.extend(norm_actions);

        let prog = match parse_program(&normalized) {
            Ok(p) => p,
            Err(e) => {
                let kind = classify_uep_error(&e);
                return IntentCompileOutcome::Failed {
                    kind,
                    error: e,
                    normalizations: norms,
                };
            }
        };

        // Ensure implicit return on single-expression pipeline only if parser produced no return_stmt and 1 read-only stmt
        Self::validate_and_finalize(prog, registry, principal, Vec::new(), BTreeSet::new(), norms)
    }

    fn validate_and_finalize(
        prog: Program,
        registry: &CapabilityRegistry,
        principal: &Principal,
        postconditions: Vec<SemanticConstraint>,
        mut primitives_used: BTreeSet<SemanticPrimitive>,
        normalizations: Vec<NormalizationAction>,
    ) -> IntentCompileOutcome {
        if let Err(e) = TypeChecker::new(registry).check_program(&prog, &HashMap::new()) {
            return IntentCompileOutcome::Failed {
                kind: classify_uep_error(&e),
                error: e,
                normalizations,
            };
        }
        if let Err(e) = Validator::new(registry).validate(&prog, principal) {
            return IntentCompileOutcome::Failed {
                kind: classify_uep_error(&e),
                error: e,
                normalizations,
            };
        }
        let mut resolved_caps = BTreeSet::new();
        collect_program_caps(&prog, &mut resolved_caps, &mut primitives_used);
        let canonical_script = render_program_canonical(&prog);
        IntentCompileOutcome::Compiled(CompiledIntent {
            program: prog,
            canonical_script,
            normalizations,
            primitives_used,
            postconditions,
            resolved_capabilities: resolved_caps,
        })
    }

    fn compile_asg(
        src: &str,
        registry: &CapabilityRegistry,
        principal: &Principal,
        hints: &SemanticCatalogHints,
        mut norms: Vec<NormalizationAction>,
    ) -> IntentCompileOutcome {
        let mut stmts_raw = split_top_level_statements(src);
        let mut ast_stmts = Vec::new();
        let mut return_stmt: Option<ReturnStmt> = None;
        let mut budget_ast: Option<BudgetAst> = None;
        let mut primitives_used = BTreeSet::new();
        let mut postconditions = Vec::new();
        let mut bindings_seen = BTreeSet::new();
        let sp = Span::new(1, 1, 0);

        if stmts_raw.is_empty() {
            return IntentCompileOutcome::Failed {
                kind: IntentFailureKind::SyntaxError,
                error: UepError::new(ErrorCode::ParseError, "No ASG statements found"),
                normalizations: norms,
            };
        }

        // Handle optional leading `budget ...`
        if let Some(first) = stmts_raw.first() {
            if first.trim_start().starts_with("budget ") {
                let b_line = stmts_raw.remove(0);
                let dummy = format!("{}\nreturn null", b_line);
                match parse_program(&dummy) {
                    Ok(p) => budget_ast = p.budget,
                    Err(e) => {
                        return IntentCompileOutcome::Failed {
                            kind: IntentFailureKind::SyntaxError,
                            error: e,
                            normalizations: norms,
                        };
                    }
                }
            }
        }

        let total = stmts_raw.len();
        for (idx, raw_stmt) in stmts_raw.into_iter().enumerate() {
            let line = raw_stmt.trim();
            if line.is_empty() {
                continue;
            }
            let is_last = idx + 1 == total;

            // Binding vs plain expression (`lhs = rhs`, not `==`)
            let (binding_name, expr_str) = if let Some((lhs, rhs)) = split_assignment(line) {
                (Some(lhs), rhs)
            } else {
                (None, line.to_string())
            };

            let pipe_segments = split_top_level_pipes(&expr_str);
            if pipe_segments.is_empty() {
                return IntentCompileOutcome::Failed {
                    kind: IntentFailureKind::SyntaxError,
                    error: UepError::new(ErrorCode::ParseError, "Empty pipeline stage"),
                    normalizations: norms,
                };
            }

            let mut cur_expr: Option<Expr> = None;
            let mut explicit_return = false;
            let mut return_as_ref = false;
            let mut return_ttl: Option<u64> = None;

            for (sidx, seg_raw) in pipe_segments.iter().enumerate() {
                let seg = seg_raw.trim();
                if sidx == 0 {
                    // Check leading `return <inner>`
                    let inner_seg = if let Some(rest) = seg.strip_prefix("return ") {
                        explicit_return = true;
                        primitives_used.insert(SemanticPrimitive::Return);
                        rest.trim()
                    } else {
                        seg
                    };
                    match compile_asg_source(
                        inner_seg,
                        registry,
                        principal,
                        hints,
                        &bindings_seen,
                        &mut primitives_used,
                    ) {
                        Ok(AsgSourceResult::Expr(e)) => cur_expr = Some(e),
                        Ok(AsgSourceResult::Clarify(c)) => {
                            return IntentCompileOutcome::ClarificationRequired(c);
                        }
                        Err((kind, error)) => {
                            return IntentCompileOutcome::Failed {
                                kind,
                                error,
                                normalizations: norms,
                            };
                        }
                    }
                } else {
                    let prev = cur_expr.take().unwrap();
                    match apply_asg_pipe(
                        prev,
                        seg,
                        &mut primitives_used,
                        &mut postconditions,
                        &mut explicit_return,
                        &mut return_as_ref,
                        &mut return_ttl,
                        &mut norms,
                    ) {
                        Ok(next) => cur_expr = Some(next),
                        Err((kind, error)) => {
                            return IntentCompileOutcome::Failed {
                                kind,
                                error,
                                normalizations: norms,
                            };
                        }
                    }
                }
            }

            let built_expr = cur_expr.unwrap();
            if let Some(name) = binding_name {
                bindings_seen.insert(name.clone());
                ast_stmts.push(Stmt::Binding {
                    name: name.clone(),
                    ty: None,
                    after: Vec::new(),
                    expr: built_expr,
                    span: sp,
                });
                if is_last && explicit_return {
                    return_stmt = Some(ReturnStmt {
                        expr: Expr {
                            kind: ExprKind::Ident(name),
                            span: sp,
                        },
                        as_ref: return_as_ref,
                        ttl_secs: return_ttl,
                        span: sp,
                    });
                }
            } else if is_last || explicit_return {
                primitives_used.insert(SemanticPrimitive::Return);
                return_stmt = Some(ReturnStmt {
                    expr: built_expr,
                    as_ref: return_as_ref,
                    ttl_secs: return_ttl,
                    span: sp,
                });
            } else {
                ast_stmts.push(Stmt::Expr {
                    expr: built_expr,
                    span: sp,
                });
            }
        }

        if return_stmt.is_none() {
            if let Some(Stmt::Binding { name, .. }) = ast_stmts.last() {
                primitives_used.insert(SemanticPrimitive::Return);
                return_stmt = Some(ReturnStmt {
                    expr: Expr {
                        kind: ExprKind::Ident(name.clone()),
                        span: sp,
                    },
                    as_ref: false,
                    ttl_secs: None,
                    span: sp,
                });
            }
        }

        let prog = Program {
            version: Some(0.1),
            budget: budget_ast,
            inputs: Vec::new(),
            statements: ast_stmts,
            return_stmt,
        };

        Self::validate_and_finalize(prog, registry, principal, postconditions, primitives_used, norms)
    }
}

enum AsgSourceResult {
    Expr(Expr),
    Clarify(ClarificationResponse),
}

fn compile_asg_source(
    seg: &str,
    registry: &CapabilityRegistry,
    principal: &Principal,
    hints: &SemanticCatalogHints,
    bindings_seen: &BTreeSet<String>,
    primitives: &mut BTreeSet<SemanticPrimitive>,
) -> Result<AsgSourceResult, (IntentFailureKind, UepError)> {
    let sp = Span::new(1, 1, 0);

    // Variable reference (`j` in `j | aggregate(...)`)
    if is_ident(seg) {
        if !bindings_seen.contains(seg) {
            return Err((
                IntentFailureKind::MissingDependency,
                UepError::new(
                    ErrorCode::ValidationError,
                    format!("Undefined source variable '{}'", seg),
                ),
            ));
        }
        return Ok(AsgSourceResult::Expr(Expr {
            kind: ExprKind::Ident(seg.to_string()),
            span: sp,
        }));
    }

    // Parse `fn_name(args...)`
    let Some((fname, arg_body)) = parse_call_syntax(seg) else {
        return Err((
            IntentFailureKind::SyntaxError,
            UepError::new(
                ErrorCode::ParseError,
                format!("Expected universal primitive call or binding, found '{}'", seg),
            ),
        ));
    };

    let Some(prim) = SemanticPrimitive::from_keyword(&fname) else {
        return Err((
            IntentFailureKind::SyntaxError,
            UepError::new(
                ErrorCode::ParseError,
                format!("Unknown ASG source primitive '{}'", fname),
            ),
        ));
    };
    primitives.insert(prim);

    match prim {
        SemanticPrimitive::Retrieve | SemanticPrimitive::Observe => {
            let target = parse_first_string_or_kwarg(arg_body, &["target", "table", "name", "collection"])
                .ok_or_else(|| {
                    (
                        IntentFailureKind::SyntaxError,
                        UepError::new(ErrorCode::ParseError, "retrieve()/observe() requires target string"),
                    )
                })?;
            match resolve_read_target(&target, registry, principal, hints) {
                Ok((cap_id, param_name)) => Ok(AsgSourceResult::Expr(Expr {
                    kind: ExprKind::ProviderCall {
                        effect: Effect::Read,
                        cap_id,
                        args: vec![(param_name, Expr { kind: ExprKind::Str(target), span: sp })],
                    },
                    span: sp,
                })),
                Err(either) => match either {
                    Ok(clar) => Ok(AsgSourceResult::Clarify(clar)),
                    Err(pair) => Err(pair),
                },
            }
        }
        SemanticPrimitive::Search => {
            let query = parse_first_string_or_kwarg(arg_body, &["query", "q", "pattern"])
                .ok_or_else(|| {
                    (
                        IntentFailureKind::SyntaxError,
                        UepError::new(ErrorCode::ParseError, "search() requires query string"),
                    )
                })?;
            let specs = registry.all_specs();
            let search_caps: Vec<&&CapabilitySpec> = specs
                .iter()
                .filter(|s| {
                    s.effect == Effect::Read
                        && PermissionEngine::check_capability(principal, s).is_ok()
                        && (s.id.contains("search") || s.id.contains("list") || s.id.contains("find"))
                })
                .collect();
            if search_caps.len() == 1 {
                let spec = search_caps[0];
                let pname = spec.params.first().map(|p| p.name.clone()).unwrap_or_else(|| "query".into());
                Ok(AsgSourceResult::Expr(Expr {
                    kind: ExprKind::ProviderCall {
                        effect: Effect::Read,
                        cap_id: spec.id.clone(),
                        args: vec![(pname, Expr { kind: ExprKind::Str(query), span: sp })],
                    },
                    span: sp,
                }))
            } else {
                Ok(AsgSourceResult::Clarify(ClarificationResponse {
                    op_id: "search".into(),
                    message: format!("Ambiguous or missing read search capability ({} candidates)", search_caps.len()),
                    candidates: search_caps
                        .iter()
                        .map(|s| ClarificationCandidate {
                            cap_id: s.id.clone(),
                            effect: s.effect,
                            signature: s.summary.clone(),
                            reason: "Authorized read search candidate".into(),
                        })
                        .collect(),
                }))
            }
        }
        SemanticPrimitive::Reference => {
            let ref_id = parse_first_string_or_kwarg(arg_body, &["id", "ref"])
                .ok_or_else(|| {
                    (
                        IntentFailureKind::InvalidReference,
                        UepError::new(ErrorCode::ReferenceNotFound, "reference() requires ref ID string"),
                    )
                })?;
            if !ref_id.starts_with("ref_") {
                return Err((
                    IntentFailureKind::InvalidReference,
                    UepError::new(
                        ErrorCode::ReferenceNotFound,
                        format!("Invalid reference handle '{}'", ref_id),
                    ),
                ));
            }
            Ok(AsgSourceResult::Expr(Expr {
                kind: ExprKind::RefLookup { id: ref_id },
                span: sp,
            }))
        }
        SemanticPrimitive::Join | SemanticPrimitive::Compare => {
            // Re-use UEP parser safely on `join(...)` / `compare(...)` then check dependencies!
            let test_script = format!("return {}", seg);
            let parsed = parse_program(&test_script).map_err(|e| (IntentFailureKind::SyntaxError, e))?;
            let expr = parsed.return_stmt.unwrap().expr;
            verify_expr_deps(&expr, bindings_seen)?;
            Ok(AsgSourceResult::Expr(expr))
        }
        SemanticPrimitive::Store => {
            // Store is an explicit Write operation: validate principal write permission fail-closed!
            let parts = split_top_level_commas(arg_body);
            if parts.len() < 2 {
                return Err((
                    IntentFailureKind::SyntaxError,
                    UepError::new(ErrorCode::ParseError, "store() requires target and payload"),
                ));
            }
            let target = unquote_str(parts[0].trim()).ok_or_else(|| {
                (
                    IntentFailureKind::SyntaxError,
                    UepError::new(ErrorCode::ParseError, "store() first arg must be target string"),
                )
            })?;
            let specs = registry.all_specs();
            let write_caps: Vec<&&CapabilitySpec> = specs
                .iter()
                .filter(|s| s.effect == Effect::Write)
                .collect();
            let auth_writes: Vec<&&CapabilitySpec> = write_caps
                .iter()
                .copied()
                .filter(|s| PermissionEngine::check_capability(principal, s).is_ok())
                .collect();
            if auth_writes.is_empty() && !write_caps.is_empty() {
                return Err((
                    IntentFailureKind::InvalidAuthorisation,
                    UepError::new(
                        ErrorCode::PermissionDenied,
                        format!("Principal '{}' lacks write scope for store('{}')", principal.id, target),
                    ),
                ));
            }
            // Refuse speculative guessing across multiple write targets cleanly
            Ok(AsgSourceResult::Clarify(ClarificationResponse {
                op_id: format!("store_{}", target),
                message: "Write store() requires explicit target capability binding or approval".into(),
                candidates: auth_writes
                    .iter()
                    .map(|s| ClarificationCandidate {
                        cap_id: s.id.clone(),
                        effect: s.effect,
                        signature: s.summary.clone(),
                        reason: "Explicit capability confirmation required before write".into(),
                    })
                    .collect(),
            }))
        }
        SemanticPrimitive::Execute => {
            // Format: execute("cap.id", k=v, ...) — strictly checks capability and scope!
            let parts = split_top_level_commas(arg_body);
            if parts.is_empty() {
                return Err((
                    IntentFailureKind::SyntaxError,
                    UepError::new(ErrorCode::ParseError, "execute() requires capability identifier"),
                ));
            }
            let cap_id = unquote_str(parts[0].trim()).unwrap_or_else(|| parts[0].trim().to_string());
            let spec = registry.get_spec(&cap_id).ok_or_else(|| {
                (
                    IntentFailureKind::CapabilitySelection,
                    UepError::new(
                        ErrorCode::ValidationError,
                        format!("Unknown capability '{}' in execute()", cap_id),
                    ),
                )
            })?;
            if let Err(e) = PermissionEngine::check_capability(principal, &spec) {
                return Err((IntentFailureKind::InvalidAuthorisation, e));
            }
            let mut kw_str = Vec::new();
            for p in &parts[1..] {
                kw_str.push(p.trim());
            }
            let prefix = if spec.effect == Effect::Read { "read" } else { "write" };
            let test_script = format!("return {} {}({})", prefix, cap_id, kw_str.join(", "));
            let parsed = parse_program(&test_script).map_err(|e| (IntentFailureKind::SyntaxError, e))?;
            Ok(AsgSourceResult::Expr(parsed.return_stmt.unwrap().expr))
        }
        other => Err((
            IntentFailureKind::SemanticError,
            UepError::new(
                ErrorCode::ValidationError,
                format!("Primitive '{}()' is a pipeline stage, not a root source", other.keyword()),
            ),
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_asg_pipe(
    input: Expr,
    seg: &str,
    primitives: &mut BTreeSet<SemanticPrimitive>,
    postconditions: &mut Vec<SemanticConstraint>,
    explicit_return: &mut bool,
    return_as_ref: &mut bool,
    return_ttl: &mut Option<u64>,
    norms: &mut Vec<NormalizationAction>,
) -> Result<Expr, (IntentFailureKind, UepError)> {
    let sp = Span::new(1, 1, 0);
    if seg == "return" || seg.starts_with("return(") {
        primitives.insert(SemanticPrimitive::Return);
        *explicit_return = true;
        if let Some((_, arg_body)) = parse_call_syntax(seg) {
            let mut out = input;
            for part in split_top_level_commas(arg_body) {
                let p = part.trim();
                if p == "as_ref" {
                    *return_as_ref = true;
                } else if let Some(v) = p.strip_prefix("ttl=").or_else(|| p.strip_prefix("ttl =")) {
                    let num = v.trim().trim_end_matches('s').parse::<u64>().map_err(|_| {
                        (
                            IntentFailureKind::SyntaxError,
                            UepError::new(ErrorCode::ParseError, "Invalid ttl integer in return()"),
                        )
                    })?;
                    *return_ttl = Some(num);
                } else if let Some(v) = p.strip_prefix("limit=").or_else(|| p.strip_prefix("limit =")) {
                    let lim = v.trim().parse::<usize>().map_err(|_| {
                        (
                            IntentFailureKind::SyntaxError,
                            UepError::new(ErrorCode::ParseError, "Invalid limit integer in return()"),
                        )
                    })?;
                    out = Expr {
                        kind: ExprKind::Pipe {
                            input: Box::new(out),
                            op: PipeOp::Limit(lim),
                        },
                        span: sp,
                    };
                }
            }
            return Ok(out);
        }
        return Ok(input);
    }

    let Some((fname, arg_body)) = parse_call_syntax(seg) else {
        return Err((
            IntentFailureKind::SyntaxError,
            UepError::new(ErrorCode::ParseError, format!("Expected pipe call, found '{}'", seg)),
        ));
    };

    match fname.as_str() {
        "filter" | "where" => {
            if fname == "where" {
                norms.push(NormalizationAction::WhereAliasToFilter);
            }
            primitives.insert(SemanticPrimitive::Filter);
            let normalized_cond = comma_predicates_to_and(arg_body);
            if normalized_cond != arg_body {
                norms.push(NormalizationAction::CommaPredicateToLogicalAnd);
            }
            let cond_prog = parse_program(&format!("return a | filter({})", normalized_cond))
                .map_err(|e| (IntentFailureKind::SyntaxError, e))?;
            if let ExprKind::Pipe { op, .. } = cond_prog.return_stmt.unwrap().expr.kind {
                Ok(Expr {
                    kind: ExprKind::Pipe {
                        input: Box::new(input),
                        op,
                    },
                    span: sp,
                })
            } else {
                unreachable!()
            }
        }
        "project" | "select" => {
            primitives.insert(SemanticPrimitive::Project);
            let cols: Vec<String> = split_top_level_commas(arg_body)
                .into_iter()
                .map(|c| c.trim().trim_matches('"').to_string())
                .filter(|c| !c.is_empty())
                .collect();
            if cols.is_empty() {
                return Err((
                    IntentFailureKind::SyntaxError,
                    UepError::new(ErrorCode::ParseError, "project() requires >= 1 column"),
                ));
            }
            Ok(Expr {
                kind: ExprKind::Pipe {
                    input: Box::new(input),
                    op: PipeOp::Select(cols),
                },
                span: sp,
            })
        }
        "transform" | "sort" | "limit" | "offset" => {
            primitives.insert(SemanticPrimitive::Transform);
            if fname != "transform" {
                let test_script = format!("return a | {}", seg);
                let parsed = parse_program(&test_script).map_err(|e| (IntentFailureKind::SyntaxError, e))?;
                if let ExprKind::Pipe { op, .. } = parsed.return_stmt.unwrap().expr.kind {
                    return Ok(Expr {
                        kind: ExprKind::Pipe {
                            input: Box::new(input),
                            op,
                        },
                        span: sp,
                    });
                }
            }
            let mut out = input;
            for part in split_top_level_commas(arg_body) {
                let p = part.trim();
                if let Some(v) = p.strip_prefix("sort=").or_else(|| p.strip_prefix("sort =")) {
                    let tokens: Vec<&str> = v.trim().split_whitespace().collect();
                    let col = tokens.first().ok_or_else(|| {
                        (
                            IntentFailureKind::SyntaxError,
                            UepError::new(ErrorCode::ParseError, "transform sort requires column"),
                        )
                    })?;
                    let desc = tokens.get(1).map_or(false, |d| d.eq_ignore_ascii_case("desc"));
                    out = Expr {
                        kind: ExprKind::Pipe {
                            input: Box::new(out),
                            op: PipeOp::Sort(vec![SortItem {
                                column: (*col).to_string(),
                                descending: desc,
                            }]),
                        },
                        span: sp,
                    };
                } else if let Some(v) = p.strip_prefix("limit=").or_else(|| p.strip_prefix("limit =")) {
                    let n = v.trim().parse::<usize>().map_err(|_| {
                        (
                            IntentFailureKind::SyntaxError,
                            UepError::new(ErrorCode::ParseError, "Invalid transform limit"),
                        )
                    })?;
                    out = Expr {
                        kind: ExprKind::Pipe {
                            input: Box::new(out),
                            op: PipeOp::Limit(n),
                        },
                        span: sp,
                    };
                } else if let Some(v) = p.strip_prefix("offset=").or_else(|| p.strip_prefix("offset =")) {
                    let n = v.trim().parse::<usize>().map_err(|_| {
                        (
                            IntentFailureKind::SyntaxError,
                            UepError::new(ErrorCode::ParseError, "Invalid transform offset"),
                        )
                    })?;
                    out = Expr {
                        kind: ExprKind::Pipe {
                            input: Box::new(out),
                            op: PipeOp::Offset(n),
                        },
                        span: sp,
                    };
                }
            }
            Ok(out)
        }
        "aggregate" | "agg" | "count" => {
            primitives.insert(SemanticPrimitive::Aggregate);
            if fname == "count" {
                return Ok(Expr {
                    kind: ExprKind::Pipe {
                        input: Box::new(input),
                        op: PipeOp::Count,
                    },
                    span: sp,
                });
            }
            let parts = split_top_level_commas(arg_body);
            let mut group_cols = Vec::new();
            let mut agg_items = Vec::new();
            for part in parts {
                let p = part.trim();
                if let Some(by_rhs) = p.strip_prefix("by=").or_else(|| p.strip_prefix("by =")) {
                    let inner = by_rhs.trim().trim_start_matches('[').trim_end_matches(']');
                    for col in inner.split(',') {
                        let c = col.trim();
                        if !c.is_empty() {
                            group_cols.push(c.to_string());
                        }
                    }
                } else if let Some((alias, rhs)) = p.split_once('=') {
                    let alias = alias.trim().to_string();
                    let fn_str = rhs.trim();
                    let parsed_agg = parse_program(&format!("return a | agg({}={})", alias, fn_str))
                        .map_err(|e| (IntentFailureKind::SyntaxError, e))?;
                    if let ExprKind::Pipe {
                        op: PipeOp::Agg(mut items),
                        ..
                    } = parsed_agg.return_stmt.unwrap().expr.kind
                    {
                        agg_items.append(&mut items);
                    }
                }
            }
            let mut out = input;
            if !group_cols.is_empty() {
                out = Expr {
                    kind: ExprKind::Pipe {
                        input: Box::new(out),
                        op: PipeOp::Group(group_cols),
                    },
                    span: sp,
                };
            }
            if !agg_items.is_empty() {
                out = Expr {
                    kind: ExprKind::Pipe {
                        input: Box::new(out),
                        op: PipeOp::Agg(agg_items),
                    },
                    span: sp,
                };
            } else {
                // Default scalar count when aggregate() has no alias specs
                out = Expr {
                    kind: ExprKind::Pipe {
                        input: Box::new(out),
                        op: PipeOp::Count,
                    },
                    span: sp,
                };
            }
            Ok(out)
        }
        "reference" | "keep" | "persist" => {
            if fname == "persist" {
                norms.push(NormalizationAction::PersistAliasToKeep);
            }
            primitives.insert(SemanticPrimitive::Reference);
            let mut ttl: Option<u64> = Some(300);
            for p in split_top_level_commas(arg_body) {
                let ps = p.trim();
                if let Some(v) = ps.strip_prefix("ttl=").or_else(|| ps.strip_prefix("ttl =")) {
                    ttl = v.trim().trim_end_matches('s').parse::<u64>().ok();
                } else if let Ok(v) = ps.trim_end_matches('s').parse::<u64>() {
                    ttl = Some(v);
                }
            }
            Ok(Expr {
                kind: ExprKind::Pipe {
                    input: Box::new(input),
                    op: PipeOp::Keep { ttl_secs: ttl },
                },
                span: sp,
            })
        }
        "verify" => {
            primitives.insert(SemanticPrimitive::Verify);
            for p in split_top_level_commas(arg_body) {
                let ps = p.trim();
                if ps == "non_empty" || ps == "non_empty=true" {
                    postconditions.push(SemanticConstraint::NonEmptyResult);
                } else if let Some(v) = ps.strip_prefix("min_rows=") {
                    if let Ok(n) = v.trim().parse::<usize>() {
                        postconditions.push(SemanticConstraint::MinRows(n));
                    }
                } else if let Some(v) = ps.strip_prefix("max_rows=") {
                    if let Ok(n) = v.trim().parse::<usize>() {
                        postconditions.push(SemanticConstraint::MaxRows(n));
                    }
                }
            }
            Ok(input)
        }
        other => Err((
            IntentFailureKind::SyntaxError,
            UepError::new(
                ErrorCode::ParseError,
                format!("Unsupported ASG pipe primitive '{}'", other),
            ),
        )),
    }
}

fn resolve_read_target(
    target: &str,
    registry: &CapabilityRegistry,
    principal: &Principal,
    hints: &SemanticCatalogHints,
) -> Result<(String, String), Result<ClarificationResponse, (IntentFailureKind, UepError)>> {
    if let Some((cap_id, param)) = hints.target_bindings.get(target) {
        if let Some(spec) = registry.get_spec(cap_id) {
            if let Err(e) = PermissionEngine::check_capability(principal, &spec) {
                return Err(Err((IntentFailureKind::InvalidAuthorisation, e)));
            }
            return Ok((cap_id.clone(), param.clone()));
        }
    }
    // Check authorized read capabilities matching namespace or query keywords deterministically
    let all = registry.all_specs();
    let authorized: Vec<&&CapabilitySpec> = all
        .iter()
        .filter(|s| s.effect == Effect::Read && PermissionEngine::check_capability(principal, s).is_ok())
        .collect();
    // Exact path heuristic vs table/dataset heuristic
    if target.contains('/') || target.contains('.') {
        let fs_caps: Vec<&&CapabilitySpec> = authorized
            .iter()
            .copied()
            .filter(|s| s.id == "fs.read_text" || s.id.ends_with(".read_text"))
            .collect();
        if fs_caps.len() == 1 {
            return Ok((fs_caps[0].id.clone(), "path".into()));
        }
    }
    let table_caps: Vec<&&CapabilitySpec> = authorized
        .iter()
        .copied()
        .filter(|s| s.id == "memdb.query" || s.id == "ds.load" || s.id.ends_with(".query"))
        .collect();
    if table_caps.len() == 1 {
        let pname = table_caps[0]
            .params
            .first()
            .map(|p| p.name.clone())
            .unwrap_or_else(|| "table".into());
        return Ok((table_caps[0].id.clone(), pname));
    }
    Err(Ok(ClarificationResponse {
        op_id: format!("retrieve_{}", target),
        message: format!(
            "Target '{}' cannot be uniquely grounded without speculation across {} authorized read capabilities",
            target,
            authorized.len()
        ),
        candidates: authorized
            .iter()
            .map(|s| ClarificationCandidate {
                cap_id: s.id.clone(),
                effect: s.effect,
                signature: s.summary.clone(),
                reason: "Authorized read capability candidate".into(),
            })
            .collect(),
    }))
}

fn verify_expr_deps(
    expr: &Expr,
    bindings_seen: &BTreeSet<String>,
) -> Result<(), (IntentFailureKind, UepError)> {
    match &expr.kind {
        ExprKind::Join { left, right, .. } | ExprKind::Compare { left, right, .. } => {
            verify_expr_deps(left, bindings_seen)?;
            verify_expr_deps(right, bindings_seen)?;
        }
        ExprKind::Ident(id) => {
            if !bindings_seen.contains(id) {
                return Err((
                    IntentFailureKind::MissingDependency,
                    UepError::new(
                        ErrorCode::ValidationError,
                        format!("Missing binding dependency '{}' in join/compare", id),
                    ),
                ));
            }
        }
        _ => {}
    }
    Ok(())
}

fn looks_like_asg(s: &str) -> bool {
    let asg_starts = [
        "retrieve(",
        "search(",
        "observe(",
        "store(",
        "reference(",
        "execute(",
    ];
    for pat in asg_starts {
        if s.contains(pat) {
            return true;
        }
    }
    for pipe_kw in ["| project(", "| aggregate(", "| transform(", "| verify(", "| return("] {
        if s.contains(pipe_kw) {
            return true;
        }
    }
    false
}

/// Authority-invariant deterministic UEP syntax normalization preserving exact security & semantics.
pub fn normalize_uep_syntax(src: &str) -> (String, Vec<NormalizationAction>) {
    let mut out = src.to_string();
    let mut actions = Vec::new();

    if out.contains("| where(") {
        out = out.replace("| where(", "| filter(");
        actions.push(NormalizationAction::WhereAliasToFilter);
    }
    if out.contains("| persist(") {
        let mut rebuilt = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some(pos) = rest.find("| persist(") {
            rebuilt.push_str(&rest[..pos]);
            rebuilt.push_str("| keep(");
            let after_open = &rest[pos + "| persist(".len()..];
            if let Some(close_pos) = after_open.find(')') {
                let inner = &after_open[..close_pos];
                let norm_inner = inner
                    .replace("ref=", "ttl=")
                    .trim()
                    .trim_end_matches('s')
                    .to_string();
                rebuilt.push_str(&norm_inner);
                rebuilt.push(')');
                rest = &after_open[close_pos + 1..];
            } else {
                rebuilt.push_str(after_open);
                rest = "";
            }
        }
        rebuilt.push_str(rest);
        out = rebuilt;
        actions.push(NormalizationAction::PersistAliasToKeep);
    }

    // Rewrite `filter(cond1, cond2)` into `filter(cond1 && cond2)` strictly without altering literals
    if let Some(fixed_filters) = rewrite_filter_commas(&out) {
        if fixed_filters != out {
            out = fixed_filters;
            actions.push(NormalizationAction::CommaPredicateToLogicalAnd);
        }
    }

    if out.contains(';') && !out.contains('\n') && !inside_single_line_string_only(&out) {
        out = split_top_level_statements(&out).join("\n");
        actions.push(NormalizationAction::SemicolonToNewline);
    }

    // Only prepend `return ` when script is a single standalone read pipeline lacking any `return` or `=` assignment
    let trimmed = out.trim();
    if !trimmed.contains("return ")
        && !trimmed.contains('\n')
        && split_assignment(trimmed).is_none()
        && trimmed.starts_with("read ")
    {
        out = format!("return {}", trimmed);
        actions.push(NormalizationAction::AddedImplicitReturn);
    }

    (out, actions)
}

fn rewrite_filter_commas(s: &str) -> Option<String> {
    if !s.contains("filter(") {
        return None;
    }
    let mut res = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = rest.find("filter(") {
        res.push_str(&rest[..pos + "filter(".len()]);
        let after = &rest[pos + "filter(".len()..];
        if let Some(end) = find_matching_paren(after) {
            let inner = &after[..end];
            res.push_str(&comma_predicates_to_and(inner));
            res.push(')');
            rest = &after[end + 1..];
        } else {
            res.push_str(after);
            rest = "";
        }
    }
    res.push_str(rest);
    Some(res)
}

fn comma_predicates_to_and(inner: &str) -> String {
    let parts = split_top_level_commas(inner);
    if parts.len() <= 1 {
        return inner.to_string();
    }
    parts
        .into_iter()
        .map(|p| p.trim().to_string())
        .collect::<Vec<_>>()
        .join(" && ")
}

fn detect_truncation(s: &str) -> Option<&'static str> {
    let mut parens: i32 = 0;
    let mut braces: i32 = 0;
    let mut brackets: i32 = 0;
    let mut in_str = false;
    let mut esc = false;
    for ch in s.chars() {
        if in_str {
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '(' => parens += 1,
            ')' => parens -= 1,
            '{' => braces += 1,
            '}' => braces -= 1,
            '[' => brackets += 1,
            ']' => brackets -= 1,
            _ => {}
        }
    }
    if in_str {
        Some("Truncated generation: unterminated string literal")
    } else if parens > 0 {
        Some("Truncated generation: unclosed '(' parenthesis")
    } else if braces > 0 {
        Some("Truncated generation: unclosed '{' brace")
    } else if brackets > 0 {
        Some("Truncated generation: unclosed '[' bracket")
    } else if s.trim_end().ends_with('|') {
        Some("Truncated generation: trailing pipe '|'")
    } else {
        None
    }
}

fn strip_markdown_fences(s: &str) -> (String, bool) {
    let t = s.trim();
    if t.starts_with("```") {
        let mut lines: Vec<&str> = t.lines().collect();
        if !lines.is_empty() {
            lines.remove(0);
        }
        if lines.last().map_or(false, |l| l.trim() == "```") {
            lines.pop();
        }
        return (lines.join("\n").trim().to_string(), true);
    }
    (t.to_string(), false)
}

fn classify_uep_error(e: &UepError) -> IntentFailureKind {
    match e.code {
        ErrorCode::PermissionDenied | ErrorCode::Unauthenticated | ErrorCode::DowngradeRejected => {
            IntentFailureKind::InvalidAuthorisation
        }
        ErrorCode::ReferenceNotFound => IntentFailureKind::InvalidReference,
        ErrorCode::LexError | ErrorCode::ParseError => IntentFailureKind::SyntaxError,
        ErrorCode::TypeError => {
            if e.message.contains("Undefined") || e.message.contains("Unknown variable") {
                IntentFailureKind::MissingDependency
            } else {
                IntentFailureKind::SemanticError
            }
        }
        ErrorCode::ValidationError => {
            if e.message.contains("Undefined") || e.message.contains("cycle") {
                IntentFailureKind::MissingDependency
            } else if e.message.contains("capability") {
                IntentFailureKind::CapabilitySelection
            } else {
                IntentFailureKind::SemanticError
            }
        }
        _ => IntentFailureKind::SemanticError,
    }
}

fn collect_program_caps(
    prog: &Program,
    caps: &mut BTreeSet<String>,
    prims: &mut BTreeSet<SemanticPrimitive>,
) {
    for stmt in &prog.statements {
        collect_stmt_caps(stmt, caps, prims);
    }
    if let Some(r) = &prog.return_stmt {
        prims.insert(SemanticPrimitive::Return);
        collect_expr_caps(&r.expr, caps, prims);
    }
}

fn collect_stmt_caps(
    stmt: &Stmt,
    caps: &mut BTreeSet<String>,
    prims: &mut BTreeSet<SemanticPrimitive>,
) {
    match stmt {
        Stmt::Binding { expr, .. } | Stmt::Expr { expr, .. } => collect_expr_caps(expr, caps, prims),
        Stmt::Par { statements, .. } => {
            for s in statements {
                collect_stmt_caps(s, caps, prims);
            }
        }
        Stmt::If {
            cond,
            then_body,
            then_return,
            else_body,
            else_return,
            ..
        } => {
            collect_expr_caps(cond, caps, prims);
            for s in then_body {
                collect_stmt_caps(s, caps, prims);
            }
            if let Some(r) = then_return {
                collect_expr_caps(&r.expr, caps, prims);
            }
            for s in else_body {
                collect_stmt_caps(s, caps, prims);
            }
            if let Some(r) = else_return {
                collect_expr_caps(&r.expr, caps, prims);
            }
        }
        Stmt::Try {
            try_body,
            try_return,
            catch_body,
            catch_return,
            ..
        } => {
            for s in try_body {
                collect_stmt_caps(s, caps, prims);
            }
            if let Some(r) = try_return {
                collect_expr_caps(&r.expr, caps, prims);
            }
            for s in catch_body {
                collect_stmt_caps(s, caps, prims);
            }
            if let Some(r) = catch_return {
                collect_expr_caps(&r.expr, caps, prims);
            }
        }
        Stmt::Drop { .. } => {}
    }
}

fn collect_expr_caps(
    expr: &Expr,
    caps: &mut BTreeSet<String>,
    prims: &mut BTreeSet<SemanticPrimitive>,
) {
    match &expr.kind {
        ExprKind::ProviderCall { effect, cap_id, args } => {
            caps.insert(cap_id.clone());
            if *effect == Effect::Write {
                prims.insert(SemanticPrimitive::Execute);
            } else {
                prims.insert(SemanticPrimitive::Retrieve);
            }
            for (_, a) in args {
                collect_expr_caps(a, caps, prims);
            }
        }
        ExprKind::Pipe { input, op } => {
            collect_expr_caps(input, caps, prims);
            match op {
                PipeOp::Filter(_) => {
                    prims.insert(SemanticPrimitive::Filter);
                }
                PipeOp::Select(_) => {
                    prims.insert(SemanticPrimitive::Project);
                }
                PipeOp::Sort(_) | PipeOp::Limit(_) | PipeOp::Offset(_) => {
                    prims.insert(SemanticPrimitive::Transform);
                }
                PipeOp::Group(_) | PipeOp::Agg(_) | PipeOp::Count => {
                    prims.insert(SemanticPrimitive::Aggregate);
                }
                PipeOp::Keep { .. } => {
                    prims.insert(SemanticPrimitive::Reference);
                }
            }
        }
        ExprKind::Join { left, right, .. } => {
            prims.insert(SemanticPrimitive::Join);
            collect_expr_caps(left, caps, prims);
            collect_expr_caps(right, caps, prims);
        }
        ExprKind::Compare { left, right, .. } => {
            prims.insert(SemanticPrimitive::Compare);
            collect_expr_caps(left, caps, prims);
            collect_expr_caps(right, caps, prims);
        }
        ExprKind::RefLookup { .. } => {
            prims.insert(SemanticPrimitive::Reference);
        }
        _ => {}
    }
}

// ============================================================================
// Small Self-Contained Top-Level Lexical Splitting Helpers
// ============================================================================

fn split_top_level_statements(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    for ch in s.chars() {
        if in_str {
            cur.push(ch);
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_str = true;
                cur.push(ch);
            }
            '(' | '{' | '[' => {
                depth += 1;
                cur.push(ch);
            }
            ')' | '}' | ']' => {
                depth -= 1;
                cur.push(ch);
            }
            ';' | '\n' if depth == 0 => {
                if !cur.trim().is_empty() {
                    out.push(cur.trim().to_string());
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

fn split_top_level_pipes(s: &str) -> Vec<String> {
    split_top_level_sep(s, '|')
}

fn split_top_level_commas(s: &str) -> Vec<String> {
    split_top_level_sep(s, ',')
}

fn split_top_level_sep(s: &str, sep: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    for ch in s.chars() {
        if in_str {
            cur.push(ch);
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_str = true;
                cur.push(ch);
            }
            '(' | '{' | '[' => {
                depth += 1;
                cur.push(ch);
            }
            ')' | '}' | ']' => {
                depth -= 1;
                cur.push(ch);
            }
            c if c == sep && depth == 0 => {
                out.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

fn split_assignment(line: &str) -> Option<(String, String)> {
    let bytes = line.as_bytes();
    let mut depth = 0i32;
    let mut in_str = false;
    for i in 0..bytes.len() {
        let ch = bytes[i] as char;
        if ch == '"' {
            in_str = !in_str;
            continue;
        }
        if in_str {
            continue;
        }
        match ch {
            '(' | '{' | '[' => depth += 1,
            ')' | '}' | ']' => depth -= 1,
            '=' if depth == 0 => {
                let prev = if i > 0 { bytes[i - 1] as char } else { ' ' };
                let next = if i + 1 < bytes.len() {
                    bytes[i + 1] as char
                } else {
                    ' '
                };
                if prev != '=' && prev != '!' && prev != '<' && prev != '>' && next != '=' {
                    let lhs = line[..i].trim();
                    if is_ident(lhs) {
                        return Some((lhs.to_string(), line[i + 1..].trim().to_string()));
                    }
                }
            }
            _ => {}
        }
    }
    None
}

fn parse_call_syntax(s: &str) -> Option<(String, &str)> {
    let open = s.find('(')?;
    let fname = s[..open].trim();
    if !is_ident(fname) {
        return None;
    }
    let rest = &s[open + 1..];
    let close = find_matching_paren(rest)?;
    if !rest[close + 1..].trim().is_empty() {
        return None;
    }
    Some((fname.to_string(), &rest[..close]))
}

fn find_matching_paren(s: &str) -> Option<usize> {
    let mut depth = 1i32;
    let mut in_str = false;
    let mut esc = false;
    for (i, ch) in s.char_indices() {
        if in_str {
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

fn parse_first_string_or_kwarg(arg_body: &str, keys: &[&str]) -> Option<String> {
    let parts = split_top_level_commas(arg_body);
    for p in &parts {
        let pt = p.trim();
        for k in keys {
            if let Some(rhs) = pt.strip_prefix(&format!("{}=", k)) {
                return unquote_str(rhs.trim());
            }
        }
    }
    parts.first().and_then(|p| unquote_str(p.trim()))
}

fn unquote_str(s: &str) -> Option<String> {
    let t = s.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        Some(t[1..t.len() - 1].to_string())
    } else {
        None
    }
}

fn is_ident(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .enumerate()
            .all(|(i, c)| (i == 0 && (c.is_ascii_alphabetic() || c == '_')) || (i > 0 && (c.is_ascii_alphanumeric() || c == '_')))
}

fn inside_single_line_string_only(s: &str) -> bool {
    let parts = split_top_level_statements(s);
    parts.len() <= 1
}
