//! UEP Semantic Core: provider-independent typed intermediate representation (`SemanticPlan`),
//! deterministic authorized capability resolution (`SemanticResolver`), pre/postcondition checks,
//! and lowering into canonical UEP Core AST / script.

use std::collections::{BTreeMap, BTreeSet};

use crate::ast::{
    AggFn, AggItem, BinOp, BudgetAst, Effect, Expr, ExprKind, JoinKind, PipeOp, Program,
    ReturnStmt, SortItem, Stmt,
};
use crate::budget::BudgetSpec;
use crate::capability::{CapabilityRegistry, CapabilitySpec};
use crate::error::{ErrorCode, Span, UepError, UepResult};
use crate::security::{PermissionEngine, Principal};
use crate::value::{UepType, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsistencyLevel {
    Snapshot,
    ReadYourOwnWrites,
    Eventual,
}

#[derive(Debug, Clone, PartialEq)]
pub enum FailurePolicy {
    FailClosed,
    RetryIdempotent { max_attempts: u8 },
    FallbackValue(Value),
}

#[derive(Debug, Clone, PartialEq)]
pub enum SemanticConstraint {
    NonEmptyResult,
    MinRows(usize),
    MaxRows(usize),
    RequiredInput(String),
    ForbidNullColumns(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemanticSecurityPolicy {
    pub read_only: bool,
    pub forbid_destructive: bool,
    pub required_scopes: BTreeSet<String>,
    pub allowed_tenants: BTreeSet<String>,
}

impl Default for SemanticSecurityPolicy {
    fn default() -> Self {
        Self {
            read_only: false,
            forbid_destructive: true,
            required_scopes: BTreeSet::new(),
            allowed_tenants: BTreeSet::new(),
        }
    }
}

/// Abstract, provider-independent operation intent.
#[derive(Debug, Clone, PartialEq)]
pub enum SemanticOpKind {
    RetrieveDataset {
        collection: String,
    },
    LoadNamedSet {
        dataset: String,
    },
    MutateInsert {
        collection: String,
        row: BTreeMap<String, Value>,
        destructive: bool,
    },
    ReadArtifact {
        path: String,
    },
    WriteArtifact {
        path: String,
        content: String,
        destructive: bool,
    },
    ComputeAggregate {
        metric: String,
        values_from: String,
    },
    FilterEquals {
        source: String,
        column: String,
        equals: Value,
    },
    SelectColumns {
        source: String,
        columns: Vec<String>,
    },
    SortBy {
        source: String,
        column: String,
        descending: bool,
    },
    GroupAgg {
        source: String,
        group_by: Vec<String>,
        aggs: Vec<(String, String, Option<String>)>, // (alias, fn_name, col)
    },
    LimitRows {
        source: String,
        limit: usize,
    },
    CrossJoin {
        left: String,
        right: String,
        left_col: String,
        right_col: String,
        kind: JoinKind,
    },
    CrossCompare {
        left: String,
        right: String,
        by_col: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct SemanticOp {
    pub id: String,
    pub effect: Effect,
    pub kind: SemanticOpKind,
    pub after: Vec<String>,
    pub expected_type: UepType,
    pub sensitive: bool,
}

/// Complete typed Semantic IR describing what an AI agent intends to achieve.
#[derive(Debug, Clone)]
pub struct SemanticPlan {
    pub intent_id: String,
    pub goal: String,
    pub inputs: BTreeMap<String, UepType>,
    pub expected_output: UepType,
    pub ops: Vec<SemanticOp>,
    pub result_binding: String,
    pub return_as_ref: bool,
    pub ref_ttl_secs: Option<u64>,
    pub preconditions: Vec<SemanticConstraint>,
    pub postconditions: Vec<SemanticConstraint>,
    pub security: SemanticSecurityPolicy,
    pub budget: BudgetSpec,
    pub consistency: ConsistencyLevel,
    pub failure_policy: FailurePolicy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClarificationCandidate {
    pub cap_id: String,
    pub effect: Effect,
    pub signature: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClarificationResponse {
    pub op_id: String,
    pub message: String,
    pub candidates: Vec<ClarificationCandidate>,
}

#[derive(Debug, Clone)]
pub struct ResolvedSemanticPlan {
    pub plan: SemanticPlan,
    pub resolved_bindings: BTreeMap<String, String>,
    pub program: Program,
    pub script: String,
}

#[derive(Debug, Clone)]
pub enum ResolutionOutcome {
    Resolved(ResolvedSemanticPlan),
    ClarificationRequired(ClarificationResponse),
}

/// Deterministic capability resolver mapping abstract `SemanticPlan` intents to authorised
/// `CapabilityRegistry` bindings—zero auxiliary LLMs and zero speculative destructive guesses.
pub struct SemanticResolver;

impl SemanticResolver {
    pub fn resolve(
        plan: &SemanticPlan,
        registry: &CapabilityRegistry,
        principal: &Principal,
    ) -> UepResult<ResolutionOutcome> {
        if !plan.security.allowed_tenants.is_empty()
            && !plan.security.allowed_tenants.contains(&principal.tenant)
        {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                format!(
                    "Principal tenant '{}' outside SemanticPlan allowed_tenants",
                    principal.tenant
                ),
            ));
        }

        for req_scope in &plan.security.required_scopes {
            if !PermissionEngine::has_scope(principal, req_scope) {
                return Err(UepError::new(
                    ErrorCode::PermissionDenied,
                    format!("Missing SemanticPlan required scope '{}'", req_scope),
                ));
            }
        }

        for pre in &plan.preconditions {
            if let SemanticConstraint::RequiredInput(name) = pre {
                if !plan.inputs.contains_key(name) {
                    return Err(UepError::new(
                        ErrorCode::ValidationError,
                        format!("Semantic precondition missing input '{}'", name),
                    ));
                }
            }
        }

        let sp = Span::new(1, 1, 0);
        let all_specs = registry.all_specs();
        let mut resolved_bindings = BTreeMap::new();
        let mut stmts = Vec::with_capacity(plan.ops.len());

        for op in &plan.ops {
            if plan.security.read_only && op.effect == Effect::Write {
                return Err(UepError::new(
                    ErrorCode::PermissionDenied,
                    format!(
                        "SemanticOp '{}' attempts Write inside read-only SemanticSecurityPolicy",
                        op.id
                    ),
                ));
            }

            let expr = match &op.kind {
                SemanticOpKind::RetrieveDataset { collection } => {
                    let cap = Self::match_single_cap(
                        &op.id,
                        Effect::Read,
                        &["memdb", "ds"],
                        &["query", "get", "load"],
                        &all_specs,
                        principal,
                        false,
                        "table",
                    );
                    match cap {
                        Ok(spec) => {
                            resolved_bindings.insert(op.id.clone(), spec.id.clone());
                            let arg_name = spec
                                .params
                                .first()
                                .map(|p| p.name.clone())
                                .unwrap_or_else(|| "table".into());
                            Expr {
                                kind: ExprKind::ProviderCall {
                                    effect: Effect::Read,
                                    cap_id: spec.id,
                                    args: vec![(arg_name, str_expr(collection, sp))],
                                },
                                span: sp,
                            }
                        }
                        Err(clar) => return Ok(ResolutionOutcome::ClarificationRequired(clar)),
                    }
                }
                SemanticOpKind::LoadNamedSet { dataset } => {
                    let cap = Self::match_single_cap(
                        &op.id,
                        Effect::Read,
                        &["ds", "memdb"],
                        &["load", "read", "query"],
                        &all_specs,
                        principal,
                        false,
                        "dataset",
                    );
                    match cap {
                        Ok(spec) => {
                            resolved_bindings.insert(op.id.clone(), spec.id.clone());
                            let arg_name = spec
                                .params
                                .first()
                                .map(|p| p.name.clone())
                                .unwrap_or_else(|| "name".into());
                            Expr {
                                kind: ExprKind::ProviderCall {
                                    effect: Effect::Read,
                                    cap_id: spec.id,
                                    args: vec![(arg_name, str_expr(dataset, sp))],
                                },
                                span: sp,
                            }
                        }
                        Err(clar) => return Ok(ResolutionOutcome::ClarificationRequired(clar)),
                    }
                }
                SemanticOpKind::MutateInsert {
                    collection,
                    row,
                    destructive,
                } => {
                    if *destructive && plan.security.forbid_destructive {
                        return Ok(ResolutionOutcome::ClarificationRequired(
                            ClarificationResponse {
                                op_id: op.id.clone(),
                                message: "Destructive write blocked by SemanticSecurityPolicy; explicit approval required".into(),
                                candidates: Vec::new(),
                            },
                        ));
                    }
                    if op.sensitive {
                        return Ok(ResolutionOutcome::ClarificationRequired(
                            ClarificationResponse {
                                op_id: op.id.clone(),
                                message: "Sensitive write intent cannot be implicitly resolved; confirm exact target capability".into(),
                                candidates: Vec::new(),
                            },
                        ));
                    }
                    let cap = Self::match_single_cap(
                        &op.id,
                        Effect::Write,
                        &["memdb"],
                        &["insert", "upsert"],
                        &all_specs,
                        principal,
                        true,
                        "write insert",
                    );
                    match cap {
                        Ok(spec) => {
                            resolved_bindings.insert(op.id.clone(), spec.id.clone());
                            let fields = row
                                .iter()
                                .map(|(k, v)| (k.clone(), value_to_expr(v, sp)))
                                .collect();
                            Expr {
                                kind: ExprKind::ProviderCall {
                                    effect: Effect::Write,
                                    cap_id: spec.id,
                                    args: vec![
                                        ("table".into(), str_expr(collection, sp)),
                                        (
                                            "row".into(),
                                            Expr {
                                                kind: ExprKind::Record(fields),
                                                span: sp,
                                            },
                                        ),
                                    ],
                                },
                                span: sp,
                            }
                        }
                        Err(clar) => return Ok(ResolutionOutcome::ClarificationRequired(clar)),
                    }
                }
                SemanticOpKind::ReadArtifact { path } => {
                    let cap = Self::match_single_cap(
                        &op.id,
                        Effect::Read,
                        &["fs"],
                        &["read"],
                        &all_specs,
                        principal,
                        false,
                        "file read",
                    );
                    match cap {
                        Ok(spec) => {
                            resolved_bindings.insert(op.id.clone(), spec.id.clone());
                            Expr {
                                kind: ExprKind::ProviderCall {
                                    effect: Effect::Read,
                                    cap_id: spec.id,
                                    args: vec![("path".into(), str_expr(path, sp))],
                                },
                                span: sp,
                            }
                        }
                        Err(clar) => return Ok(ResolutionOutcome::ClarificationRequired(clar)),
                    }
                }
                SemanticOpKind::WriteArtifact {
                    path,
                    content,
                    destructive,
                } => {
                    if *destructive && plan.security.forbid_destructive || op.sensitive {
                        return Ok(ResolutionOutcome::ClarificationRequired(
                            ClarificationResponse {
                                op_id: op.id.clone(),
                                message: "Artifact write refused without explicit non-destructive confirmation".into(),
                                candidates: Vec::new(),
                            },
                        ));
                    }
                    let cap = Self::match_single_cap(
                        &op.id,
                        Effect::Write,
                        &["fs"],
                        &["write"],
                        &all_specs,
                        principal,
                        true,
                        "file write",
                    );
                    match cap {
                        Ok(spec) => {
                            resolved_bindings.insert(op.id.clone(), spec.id.clone());
                            Expr {
                                kind: ExprKind::ProviderCall {
                                    effect: Effect::Write,
                                    cap_id: spec.id,
                                    args: vec![
                                        ("path".into(), str_expr(path, sp)),
                                        ("content".into(), str_expr(content, sp)),
                                    ],
                                },
                                span: sp,
                            }
                        }
                        Err(clar) => return Ok(ResolutionOutcome::ClarificationRequired(clar)),
                    }
                }
                SemanticOpKind::ComputeAggregate { metric, values_from } => {
                    let cap = Self::match_single_cap(
                        &op.id,
                        Effect::Read,
                        &["math"],
                        &[metric.as_str()],
                        &all_specs,
                        principal,
                        false,
                        "math aggregate",
                    );
                    match cap {
                        Ok(spec) => {
                            resolved_bindings.insert(op.id.clone(), spec.id.clone());
                            let pname = spec
                                .params
                                .first()
                                .map(|p| p.name.clone())
                                .unwrap_or_else(|| "values".into());
                            Expr {
                                kind: ExprKind::ProviderCall {
                                    effect: Effect::Read,
                                    cap_id: spec.id,
                                    args: vec![(pname, ident_expr(values_from, sp))],
                                },
                                span: sp,
                            }
                        }
                        Err(clar) => return Ok(ResolutionOutcome::ClarificationRequired(clar)),
                    }
                }
                SemanticOpKind::FilterEquals {
                    source,
                    column,
                    equals,
                } => Expr {
                    kind: ExprKind::Pipe {
                        input: Box::new(ident_expr(source, sp)),
                        op: PipeOp::Filter(Box::new(Expr {
                            kind: ExprKind::Binary {
                                op: BinOp::Eq,
                                left: Box::new(ident_expr(column, sp)),
                                right: Box::new(value_to_expr(equals, sp)),
                            },
                            span: sp,
                        })),
                    },
                    span: sp,
                },
                SemanticOpKind::SelectColumns { source, columns } => Expr {
                    kind: ExprKind::Pipe {
                        input: Box::new(ident_expr(source, sp)),
                        op: PipeOp::Select(columns.clone()),
                    },
                    span: sp,
                },
                SemanticOpKind::SortBy {
                    source,
                    column,
                    descending,
                } => Expr {
                    kind: ExprKind::Pipe {
                        input: Box::new(ident_expr(source, sp)),
                        op: PipeOp::Sort(vec![SortItem {
                            column: column.clone(),
                            descending: *descending,
                        }]),
                    },
                    span: sp,
                },
                SemanticOpKind::GroupAgg {
                    source,
                    group_by,
                    aggs,
                } => {
                    let grouped = Expr {
                        kind: ExprKind::Pipe {
                            input: Box::new(ident_expr(source, sp)),
                            op: PipeOp::Group(group_by.clone()),
                        },
                        span: sp,
                    };
                    let mut items = Vec::with_capacity(aggs.len());
                    for (alias, fn_name, col) in aggs {
                        let f = match fn_name.as_str() {
                            "count" => AggFn::Count,
                            "sum" => AggFn::Sum(col.clone().unwrap_or_default()),
                            "avg" => AggFn::Avg(col.clone().unwrap_or_default()),
                            "min" => AggFn::Min(col.clone().unwrap_or_default()),
                            "max" => AggFn::Max(col.clone().unwrap_or_default()),
                            other => {
                                return Err(UepError::new(
                                    ErrorCode::ValidationError,
                                    format!("Unsupported semantic agg function '{}'", other),
                                ))
                            }
                        };
                        items.push(AggItem {
                            alias: alias.clone(),
                            func: f,
                        });
                    }
                    Expr {
                        kind: ExprKind::Pipe {
                            input: Box::new(grouped),
                            op: PipeOp::Agg(items),
                        },
                        span: sp,
                    }
                }
                SemanticOpKind::LimitRows { source, limit } => Expr {
                    kind: ExprKind::Pipe {
                        input: Box::new(ident_expr(source, sp)),
                        op: PipeOp::Limit(*limit),
                    },
                    span: sp,
                },
                SemanticOpKind::CrossJoin {
                    left,
                    right,
                    left_col,
                    right_col,
                    kind,
                } => Expr {
                    kind: ExprKind::Join {
                        left: Box::new(ident_expr(left, sp)),
                        right: Box::new(ident_expr(right, sp)),
                        left_alias: left.clone(),
                        left_col: left_col.clone(),
                        right_alias: right.clone(),
                        right_col: right_col.clone(),
                        kind: *kind,
                    },
                    span: sp,
                },
                SemanticOpKind::CrossCompare {
                    left,
                    right,
                    by_col,
                } => Expr {
                    kind: ExprKind::Compare {
                        left: Box::new(ident_expr(left, sp)),
                        right: Box::new(ident_expr(right, sp)),
                        by_col: by_col.clone(),
                    },
                    span: sp,
                },
            };

            stmts.push(Stmt::Binding {
                name: op.id.clone(),
                ty: Some(op.expected_type.clone()),
                after: op.after.clone(),
                expr,
                span: sp,
            });
        }

        let program = Program {
            version: Some(0.1),
            budget: Some(BudgetAst {
                tokens: Some(plan.budget.tokens),
                ops: Some(plan.budget.ops),
                ms: Some(plan.budget.ms),
                bytes: Some(plan.budget.bytes),
                rows: Some(plan.budget.rows),
                span: sp,
            }),
            inputs: Vec::new(),
            statements: stmts,
            return_stmt: Some(ReturnStmt {
                expr: ident_expr(&plan.result_binding, sp),
                as_ref: plan.return_as_ref,
                ttl_secs: plan.ref_ttl_secs,
                span: sp,
            }),
        };

        let script = render_program_canonical(&program);
        Ok(ResolutionOutcome::Resolved(ResolvedSemanticPlan {
            plan: plan.clone(),
            resolved_bindings,
            program,
            script,
        }))
    }

    /// Evaluates postconditions deterministically against executed values.
    pub fn verify_postconditions(
        postconditions: &[SemanticConstraint],
        value: &Value,
    ) -> UepResult<()> {
        for c in postconditions {
            match c {
                SemanticConstraint::NonEmptyResult => {
                    if matches!(value, Value::Null)
                        || matches!(value, Value::Table(t) if t.rows.is_empty())
                        || matches!(value, Value::List(l) if l.is_empty())
                    {
                        return Err(UepError::new(
                            ErrorCode::ValidationError,
                            "Semantic postcondition failed: NonEmptyResult violated",
                        ));
                    }
                }
                SemanticConstraint::MinRows(min_r) => {
                    if value.row_count() < *min_r {
                        return Err(UepError::new(
                            ErrorCode::ValidationError,
                            format!(
                                "Semantic postcondition failed: {} rows < min {}",
                                value.row_count(),
                                min_r
                            ),
                        ));
                    }
                }
                SemanticConstraint::MaxRows(max_r) => {
                    if value.row_count() > *max_r {
                        return Err(UepError::new(
                            ErrorCode::ValidationError,
                            format!(
                                "Semantic postcondition failed: {} rows > max {}",
                                value.row_count(),
                                max_r
                            ),
                        ));
                    }
                }
                SemanticConstraint::ForbidNullColumns(cols) => {
                    if let Value::Table(t) = value {
                        for col in cols {
                            if let Some(ci) = t.columns.iter().position(|x| x == col) {
                                if t.rows.iter().any(|r| matches!(r.get(ci), Some(Value::Null))) {
                                    return Err(UepError::new(
                                        ErrorCode::ValidationError,
                                        format!(
                                            "Semantic postcondition failed: null value in column '{}'",
                                            col
                                        ),
                                    ));
                                }
                            }
                        }
                    }
                }
                SemanticConstraint::RequiredInput(_) => {}
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn match_single_cap(
        op_id: &str,
        effect: Effect,
        preferred_namespaces: &[&str],
        keywords: &[&str],
        all_specs: &[&CapabilitySpec],
        principal: &Principal,
        is_sensitive_write: bool,
        _desc: &str,
    ) -> Result<CapabilitySpec, ClarificationResponse> {
        let mut authorized: Vec<&CapabilitySpec> = all_specs
            .iter()
            .copied()
            .filter(|s| s.effect == effect && PermissionEngine::check_capability(principal, s).is_ok())
            .collect();

        // Filter to preferred namespaces when available
        let mut candidates: Vec<&CapabilitySpec> = authorized
            .drain(..)
            .filter(|s| {
                let ns = s.id.split('.').next().unwrap_or("");
                preferred_namespaces.contains(&ns)
                    && keywords.iter().any(|kw| s.id.contains(kw))
            })
            .collect();

        if candidates.len() == 1 {
            return Ok(candidates.remove(0).clone());
        }

        // Priority tiebreak for unique namespace match ONLY on safe read queries
        if candidates.len() > 1 && !is_sensitive_write {
            for ns in preferred_namespaces {
                let ns_matches: Vec<&CapabilitySpec> = candidates
                    .iter()
                    .copied()
                    .filter(|s| s.id.starts_with(&format!("{}.", ns)))
                    .collect();
                if ns_matches.len() == 1 {
                    return Ok(ns_matches[0].clone());
                }
            }
        }

        let cand_msgs = candidates
            .into_iter()
            .map(|s| ClarificationCandidate {
                cap_id: s.id.clone(),
                effect: s.effect,
                signature: s.compact_signature(),
                reason: s.summary.clone(),
            })
            .collect::<Vec<_>>();
        let msg = if cand_msgs.is_empty() {
            format!(
                "No authorized {:?} capability matched semantic intent '{}'",
                effect, op_id
            )
        } else {
            format!(
                "Ambiguous capabilities ({}) for semantic intent '{}'; refusal to guess",
                cand_msgs.len(),
                op_id
            )
        };
        Err(ClarificationResponse {
            op_id: op_id.to_string(),
            message: msg,
            candidates: cand_msgs,
        })
    }
}

fn str_expr(s: &str, span: Span) -> Expr {
    Expr {
        kind: ExprKind::Str(s.to_string()),
        span,
    }
}

fn ident_expr(s: &str, span: Span) -> Expr {
    Expr {
        kind: ExprKind::Ident(s.to_string()),
        span,
    }
}

fn value_to_expr(v: &Value, span: Span) -> Expr {
    let kind = match v {
        Value::Null => ExprKind::Null,
        Value::Bool(b) => ExprKind::Bool(*b),
        Value::Int(i) => ExprKind::Int(*i),
        Value::Float(f) => ExprKind::Float(*f),
        Value::Text(s) => ExprKind::Str(s.clone()),
        Value::List(items) => ExprKind::List(items.iter().map(|i| value_to_expr(i, span)).collect()),
        Value::Record(m) => ExprKind::Record(
            m.iter()
                .map(|(k, val)| (k.clone(), value_to_expr(val, span)))
                .collect(),
        ),
        _ => ExprKind::Null,
    };
    Expr { kind, span }
}

/// Renders a canonical UEP Program AST back into clean UEP Language v0.1 syntax.
pub fn render_program_canonical(prog: &Program) -> String {
    let mut out = String::new();
    out.push_str("uep 0.1\n");
    if let Some(b) = &prog.budget {
        out.push_str("budget");
        if let Some(t) = b.tokens {
            out.push_str(&format!(" tokens={}", t));
        }
        if let Some(o) = b.ops {
            out.push_str(&format!(" ops={}", o));
        }
        if let Some(m) = b.ms {
            out.push_str(&format!(" ms={}", m));
        }
        if let Some(by) = b.bytes {
            out.push_str(&format!(" bytes={}", by));
        }
        if let Some(r) = b.rows {
            out.push_str(&format!(" rows={}", r));
        }
        out.push('\n');
    }
    for inp in &prog.inputs {
        out.push_str(&format!("in {}: {}", inp.name, inp.ty));
        if let Some(d) = &inp.default {
            out.push_str(" = ");
            render_expr(&mut out, d);
        }
        out.push('\n');
    }
    for s in &prog.statements {
        render_stmt(&mut out, s);
    }
    if let Some(r) = &prog.return_stmt {
        render_ret(&mut out, r);
    }
    out
}

fn render_ret(out: &mut String, r: &crate::ast::ReturnStmt) {
    out.push_str("return ");
    render_expr(out, &r.expr);
    if r.as_ref {
        out.push_str(" as_ref");
    }
    if let Some(ttl) = r.ttl_secs {
        out.push_str(&format!(" ttl={}", ttl));
    }
    out.push('\n');
}

fn render_stmt(out: &mut String, s: &Stmt) {
    match s {
        Stmt::Binding {
            name, after, expr, ..
        } => {
            out.push_str(name);
            if !after.is_empty() {
                out.push_str(" after ");
                out.push_str(&after.join(", "));
            }
            out.push_str(" = ");
            render_expr(out, expr);
            out.push('\n');
        }
        Stmt::Expr { expr, .. } => {
            render_expr(out, expr);
            out.push('\n');
        }
        Stmt::Par { statements, .. } => {
            out.push_str("par {\n");
            for st in statements {
                render_stmt(out, st);
            }
            out.push_str("}\n");
        }
        Stmt::If {
            cond,
            then_body,
            then_return,
            else_body,
            else_return,
            ..
        } => {
            out.push_str("if ");
            render_expr(out, cond);
            out.push_str(" {\n");
            for st in then_body {
                render_stmt(out, st);
            }
            if let Some(r) = then_return {
                render_ret(out, r);
            }
            out.push('}');
            if !else_body.is_empty() || else_return.is_some() {
                out.push_str(" else {\n");
                for st in else_body {
                    render_stmt(out, st);
                }
                if let Some(r) = else_return {
                    render_ret(out, r);
                }
                out.push('}');
            }
            out.push('\n');
        }
        Stmt::Try {
            try_body,
            try_return,
            catch_var,
            catch_body,
            catch_return,
            ..
        } => {
            out.push_str("try {\n");
            for st in try_body {
                render_stmt(out, st);
            }
            if let Some(r) = try_return {
                render_ret(out, r);
            }
            out.push_str(&format!("}} catch {} {{\n", catch_var));
            for st in catch_body {
                render_stmt(out, st);
            }
            if let Some(r) = catch_return {
                render_ret(out, r);
            }
            out.push_str("}\n");
        }
        Stmt::Drop { target, .. } => {
            out.push_str("drop ");
            render_expr(out, target);
            out.push('\n');
        }
    }
}

fn render_expr(out: &mut String, e: &Expr) {
    match &e.kind {
        ExprKind::Null => out.push_str("null"),
        ExprKind::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        ExprKind::Int(i) => out.push_str(&i.to_string()),
        ExprKind::Float(f) => out.push_str(&f.to_string()),
        ExprKind::Str(s) => out.push_str(&format!("{:?}", s)),
        ExprKind::Ident(s) => out.push_str(s),
        ExprKind::List(items) => {
            out.push('[');
            for (i, it) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                render_expr(out, it);
            }
            out.push(']');
        }
        ExprKind::Record(fields) => {
            out.push('{');
            for (i, (k, v)) in fields.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                out.push_str(k);
                out.push_str(": ");
                render_expr(out, v);
            }
            out.push('}');
        }
        ExprKind::Binary { op, left, right } => {
            render_expr(out, left);
            let sym = match op {
                BinOp::Eq => " == ",
                BinOp::Ne => " != ",
                BinOp::Lt => " < ",
                BinOp::Le => " <= ",
                BinOp::Gt => " > ",
                BinOp::Ge => " >= ",
                BinOp::And => " && ",
                BinOp::Or => " || ",
                BinOp::Add => " + ",
                BinOp::Sub => " - ",
                BinOp::Mul => " * ",
                BinOp::Div => " / ",
                BinOp::Mod => " % ",
                BinOp::Contains => " contains ",
            };
            out.push_str(sym);
            render_expr(out, right);
        }
        ExprKind::ProviderCall {
            effect,
            cap_id,
            args,
        } => {
            out.push_str(match effect {
                Effect::Read => "read ",
                Effect::Write => "write ",
            });
            out.push_str(cap_id);
            out.push('(');
            for (i, (k, v)) in args.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                out.push_str(k);
                out.push('=');
                render_expr(out, v);
            }
            out.push(')');
        }
        ExprKind::Pipe { input, op } => {
            render_expr(out, input);
            match op {
                PipeOp::Filter(p) => {
                    out.push_str(" | filter(");
                    render_expr(out, p);
                    out.push(')');
                }
                PipeOp::Select(cols) => {
                    out.push_str(" | select(");
                    out.push_str(&cols.join(", "));
                    out.push(')');
                }
                PipeOp::Sort(items) => {
                    let s: Vec<String> = items
                        .iter()
                        .map(|it| {
                            if it.descending {
                                format!("{} desc", it.column)
                            } else {
                                it.column.clone()
                            }
                        })
                        .collect();
                    out.push_str(&format!(" | sort({})", s.join(", ")));
                }
                PipeOp::Group(cols) => {
                    out.push_str(&format!(" | group(by=[{}])", cols.join(", ")));
                }
                PipeOp::Agg(items) => {
                    let s: Vec<String> = items
                        .iter()
                        .map(|it| match &it.func {
                            AggFn::Count => format!("{}=count()", it.alias),
                            AggFn::Sum(c) => format!("{}=sum({})", it.alias, c),
                            AggFn::Avg(c) => format!("{}=avg({})", it.alias, c),
                            AggFn::Min(c) => format!("{}=min({})", it.alias, c),
                            AggFn::Max(c) => format!("{}=max({})", it.alias, c),
                        })
                        .collect();
                    out.push_str(&format!(" | agg({})", s.join(", ")));
                }
                PipeOp::Limit(n) => out.push_str(&format!(" | limit({})", n)),
                PipeOp::Offset(n) => out.push_str(&format!(" | offset({})", n)),
                PipeOp::Count => out.push_str(" | count()"),
                PipeOp::Keep { ttl_secs } => {
                    if let Some(t) = ttl_secs {
                        out.push_str(&format!(" | keep(ttl={})", t));
                    } else {
                        out.push_str(" | keep()");
                    }
                }
            }
        }
        ExprKind::Join {
            left,
            right,
            left_alias,
            left_col,
            right_alias,
            right_col,
            kind,
        } => {
            out.push_str("join(");
            render_expr(out, left);
            out.push_str(", ");
            render_expr(out, right);
            let ks = match kind {
                JoinKind::Inner => "inner",
                JoinKind::Left => "left",
            };
            out.push_str(&format!(
                ", on=({}.{} == {}.{}), kind=\"{}\")",
                left_alias, left_col, right_alias, right_col, ks
            ));
        }
        ExprKind::Compare {
            left,
            right,
            by_col,
        } => {
            out.push_str("compare(");
            render_expr(out, left);
            out.push_str(", ");
            render_expr(out, right);
            if let Some(c) = by_col {
                out.push_str(&format!(", by={}", c));
            }
            out.push(')');
        }
        ExprKind::RefLookup { id } => out.push_str(&format!("ref(\"{}\")", id)),
        _ => out.push_str("null"),
    }
}
