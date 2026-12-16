//! UEP Execution Optimiser: AST/Pipeline fusion, predicate & limit pushdown,
//! common subexpression elimination (CSE), and optimisation trace reporting.

use std::collections::{HashMap, HashSet};

use crate::ast::*;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OptimisationStats {
    pub filters_fused: usize,
    pub limits_fused: usize,
    pub predicates_pushed: usize,
    pub limits_pushed: usize,
    pub cse_eliminated: usize,
}

/// Optimises a validated UEP Program without altering semantics, permissions, or side-effect ordering.
pub fn optimise_program(program: &Program) -> (Program, OptimisationStats) {
    let mut stats = OptimisationStats::default();
    let mut out = program.clone();

    let mut read_cse_cache: HashMap<String, String> = HashMap::new();
    let mut dirty_namespaces: HashSet<String> = HashSet::new();

    out.statements = optimise_block(
        &program.statements,
        &mut stats,
        &mut read_cse_cache,
        &mut dirty_namespaces,
    );
    if let Some(ref ret) = program.return_stmt {
        let mut r = ret.clone();
        r.expr = optimise_expr(&ret.expr, &mut stats);
        out.return_stmt = Some(r);
    }
    (out, stats)
}

fn optimise_block(
    stmts: &[Stmt],
    stats: &mut OptimisationStats,
    cse: &mut HashMap<String, String>,
    dirty_ns: &mut HashSet<String>,
) -> Vec<Stmt> {
    let mut out = Vec::with_capacity(stmts.len());
    for stmt in stmts {
        match stmt {
            Stmt::Binding {
                name,
                ty,
                after,
                expr,
                span,
            } => {
                // Any write invalidates CSE entries for that provider namespace.
                invalidate_writes(expr, cse, dirty_ns);
                let opt_expr = optimise_expr(expr, stats);

                // Rebinding `name` invalidates any prior CSE entry referencing `name`.
                cse.retain(|_, v| v != name);

                // Common Subexpression Elimination for identical pure `read` calls with no `after` constraints.
                let final_expr = if after.is_empty() && is_pure_read_expr(&opt_expr) {
                    let sig = expr_signature(&opt_expr);
                    if let Some(prev_var) = cse.get(&sig) {
                        stats.cse_eliminated += 1;
                        Expr {
                            kind: ExprKind::Ident(prev_var.clone()),
                            span: opt_expr.span,
                        }
                    } else {
                        cse.insert(sig, name.clone());
                        opt_expr
                    }
                } else {
                    opt_expr
                };

                out.push(Stmt::Binding {
                    name: name.clone(),
                    ty: ty.clone(),
                    after: after.clone(),
                    expr: final_expr,
                    span: *span,
                });
            }
            Stmt::Par { statements, span } => {
                let mut local_cse = cse.clone();
                let mut local_dirty = dirty_ns.clone();
                let opt_inner =
                    optimise_block(statements, stats, &mut local_cse, &mut local_dirty);
                out.push(Stmt::Par {
                    statements: opt_inner,
                    span: *span,
                });
            }
            Stmt::If {
                cond,
                then_body,
                then_return,
                else_body,
                else_return,
                span,
            } => {
                let mut tc = cse.clone();
                let mut td = dirty_ns.clone();
                let mut ec = cse.clone();
                let mut ed = dirty_ns.clone();
                let tb = optimise_block(then_body, stats, &mut tc, &mut td);
                let eb = optimise_block(else_body, stats, &mut ec, &mut ed);
                // Conservative: clear CSE after conditional write branches.
                cse.clear();
                out.push(Stmt::If {
                    cond: optimise_expr(cond, stats),
                    then_body: tb,
                    then_return: then_return.as_ref().map(|r| {
                        let mut rr = r.clone();
                        rr.expr = optimise_expr(&r.expr, stats);
                        rr
                    }),
                    else_body: eb,
                    else_return: else_return.as_ref().map(|r| {
                        let mut rr = r.clone();
                        rr.expr = optimise_expr(&r.expr, stats);
                        rr
                    }),
                    span: *span,
                });
            }
            Stmt::Try {
                try_body,
                try_return,
                catch_var,
                catch_body,
                catch_return,
                span,
            } => {
                let mut tc = cse.clone();
                let mut td = dirty_ns.clone();
                let mut cc = cse.clone();
                let mut cd = dirty_ns.clone();
                let tb = optimise_block(try_body, stats, &mut tc, &mut td);
                let cb = optimise_block(catch_body, stats, &mut cc, &mut cd);
                cse.clear();
                out.push(Stmt::Try {
                    try_body: tb,
                    try_return: try_return.as_ref().map(|r| {
                        let mut rr = r.clone();
                        rr.expr = optimise_expr(&r.expr, stats);
                        rr
                    }),
                    catch_var: catch_var.clone(),
                    catch_body: cb,
                    catch_return: catch_return.as_ref().map(|r| {
                        let mut rr = r.clone();
                        rr.expr = optimise_expr(&r.expr, stats);
                        rr
                    }),
                    span: *span,
                });
            }
            Stmt::Drop { target, span } => {
                cse.clear();
                out.push(Stmt::Drop {
                    target: optimise_expr(target, stats),
                    span: *span,
                });
            }
            Stmt::Expr { expr, span } => {
                invalidate_writes(expr, cse, dirty_ns);
                out.push(Stmt::Expr {
                    expr: optimise_expr(expr, stats),
                    span: *span,
                });
            }
        }
    }
    out
}

fn optimise_expr(expr: &Expr, stats: &mut OptimisationStats) -> Expr {
    match &expr.kind {
        ExprKind::Pipe { input, op } => {
            let opt_in = optimise_expr(input, stats);
            let opt_op = op.clone();

            // 1. Fuse consecutive `| filter(a) | filter(b)` -> `| filter(a && b)`
            if let PipeOp::Filter(ref pred_b) = opt_op {
                if let ExprKind::Pipe {
                    input: inner_in,
                    op: PipeOp::Filter(ref pred_a),
                } = &opt_in.kind
                {
                    stats.filters_fused += 1;
                    let combined = Expr {
                        kind: ExprKind::Binary {
                            op: BinOp::And,
                            left: pred_a.clone(),
                            right: pred_b.clone(),
                        },
                        span: expr.span,
                    };
                    let fused = Expr {
                        kind: ExprKind::Pipe {
                            input: inner_in.clone(),
                            op: PipeOp::Filter(Box::new(combined)),
                        },
                        span: expr.span,
                    };
                    return try_pushdown_pipe(fused, stats);
                }
            }

            // 2. Fuse consecutive `| limit(a) | limit(b)` -> `| limit(min(a, b))`
            if let PipeOp::Limit(lim_b) = opt_op {
                if let ExprKind::Pipe {
                    input: inner_in,
                    op: PipeOp::Limit(lim_a),
                } = &opt_in.kind
                {
                    stats.limits_fused += 1;
                    let fused = Expr {
                        kind: ExprKind::Pipe {
                            input: inner_in.clone(),
                            op: PipeOp::Limit((*lim_a).min(lim_b)),
                        },
                        span: expr.span,
                    };
                    return try_pushdown_pipe(fused, stats);
                }
            }

            let rebuilt = Expr {
                kind: ExprKind::Pipe {
                    input: Box::new(opt_in),
                    op: opt_op,
                },
                span: expr.span,
            };
            try_pushdown_pipe(rebuilt, stats)
        }
        ExprKind::Join {
            left,
            right,
            left_alias,
            left_col,
            right_alias,
            right_col,
            kind,
        } => Expr {
            kind: ExprKind::Join {
                left: Box::new(optimise_expr(left, stats)),
                right: Box::new(optimise_expr(right, stats)),
                left_alias: left_alias.clone(),
                left_col: left_col.clone(),
                right_alias: right_alias.clone(),
                right_col: right_col.clone(),
                kind: *kind,
            },
            span: expr.span,
        },
        ExprKind::Compare {
            left,
            right,
            by_col,
        } => Expr {
            kind: ExprKind::Compare {
                left: Box::new(optimise_expr(left, stats)),
                right: Box::new(optimise_expr(right, stats)),
                by_col: by_col.clone(),
            },
            span: expr.span,
        },
        ExprKind::Record(entries) => Expr {
            kind: ExprKind::Record(
                entries
                    .iter()
                    .map(|(k, v)| (k.clone(), optimise_expr(v, stats)))
                    .collect(),
            ),
            span: expr.span,
        },
        ExprKind::List(items) => Expr {
            kind: ExprKind::List(items.iter().map(|i| optimise_expr(i, stats)).collect()),
            span: expr.span,
        },
        ExprKind::Fallback { primary, fallback } => Expr {
            kind: ExprKind::Fallback {
                primary: Box::new(optimise_expr(primary, stats)),
                fallback: Box::new(optimise_expr(fallback, stats)),
            },
            span: expr.span,
        },
        _ => expr.clone(),
    }
}

/// Pushes equality predicates (`col == literal`) and `limit(N)` down into `read memdb.query(...)`.
fn try_pushdown_pipe(expr: Expr, stats: &mut OptimisationStats) -> Expr {
    let ExprKind::Pipe { input, op } = &expr.kind else {
        return expr;
    };
    let ExprKind::ProviderCall {
        effect: Effect::Read,
        cap_id,
        args,
    } = &input.kind
    else {
        return expr;
    };
    if cap_id != "memdb.query" {
        return expr;
    }

    match op {
        PipeOp::Filter(pred) => {
            if args.iter().any(|(k, _)| k == "limit") {
                return expr;
            }
            let mut eq_entries: Vec<(String, Expr)> = Vec::new();
            let mut residual: Vec<Expr> = Vec::new();
            split_conjuncts(pred, &mut eq_entries, &mut residual);
            if eq_entries.is_empty() {
                return expr;
            }

            let mut new_args = args.clone();
            if let Some((_, existing_where)) = new_args.iter_mut().find(|(k, _)| k == "where") {
                if let ExprKind::Record(ref mut rec_entries) = existing_where.kind {
                    let mut pushed_now = 0usize;
                    let mut unpushed = Vec::new();
                    for (col, val_expr) in eq_entries {
                        if rec_entries.iter().any(|(ec, _)| ec == &col) {
                            // Keep conflicting equality in residual filter so semantics match `&&`.
                            unpushed.push(Expr {
                                kind: ExprKind::Binary {
                                    op: BinOp::Eq,
                                    left: Box::new(Expr {
                                        kind: ExprKind::Ident(col),
                                        span: pred.span,
                                    }),
                                    right: Box::new(val_expr),
                                },
                                span: pred.span,
                            });
                        } else {
                            rec_entries.push((col, val_expr));
                            pushed_now += 1;
                        }
                    }
                    if pushed_now == 0 {
                        return expr;
                    }
                    stats.predicates_pushed += pushed_now;
                    residual.extend(unpushed);
                } else {
                    return expr;
                }
            } else {
                stats.predicates_pushed += eq_entries.len();
                new_args.push((
                    "where".to_string(),
                    Expr {
                        kind: ExprKind::Record(eq_entries),
                        span: pred.span,
                    },
                ));
            }

            let pushed_call = Expr {
                kind: ExprKind::ProviderCall {
                    effect: Effect::Read,
                    cap_id: cap_id.clone(),
                    args: new_args,
                },
                span: input.span,
            };
            if let Some(rem_pred) = join_conjuncts(residual, pred.span) {
                Expr {
                    kind: ExprKind::Pipe {
                        input: Box::new(pushed_call),
                        op: PipeOp::Filter(Box::new(rem_pred)),
                    },
                    span: expr.span,
                }
            } else {
                pushed_call
            }
        }
        PipeOp::Limit(n) => {
            if args.iter().any(|(k, _)| k == "limit") {
                return expr;
            }
            stats.limits_pushed += 1;
            let mut new_args = args.clone();
            new_args.push((
                "limit".to_string(),
                Expr {
                    kind: ExprKind::Int(*n as i64),
                    span: expr.span,
                },
            ));
            Expr {
                kind: ExprKind::ProviderCall {
                    effect: Effect::Read,
                    cap_id: cap_id.clone(),
                    args: new_args,
                },
                span: expr.span,
            }
        }
        _ => expr,
    }
}

fn split_conjuncts(
    expr: &Expr,
    eq_entries: &mut Vec<(String, Expr)>,
    residual: &mut Vec<Expr>,
) {
    match &expr.kind {
        ExprKind::Binary {
            op: BinOp::And,
            left,
            right,
        } => {
            split_conjuncts(left, eq_entries, residual);
            split_conjuncts(right, eq_entries, residual);
        }
        ExprKind::Binary {
            op: BinOp::Eq,
            left,
            right,
        } => {
            if let (ExprKind::Ident(col), true) = (&left.kind, is_pushdown_literal(right)) {
                if !eq_entries.iter().any(|(c, _)| c == col) {
                    eq_entries.push((col.clone(), (**right).clone()));
                    return;
                }
            }
            if let (true, ExprKind::Ident(col)) = (is_pushdown_literal(left), &right.kind) {
                if !eq_entries.iter().any(|(c, _)| c == col) {
                    eq_entries.push((col.clone(), (**left).clone()));
                    return;
                }
            }
            residual.push(expr.clone());
        }
        _ => residual.push(expr.clone()),
    }
}

fn join_conjuncts(mut items: Vec<Expr>, span: crate::error::Span) -> Option<Expr> {
    if items.is_empty() {
        return None;
    }
    let mut acc = items.remove(0);
    for item in items {
        acc = Expr {
            kind: ExprKind::Binary {
                op: BinOp::And,
                left: Box::new(acc),
                right: Box::new(item),
            },
            span,
        };
    }
    Some(acc)
}

fn expr_signature(expr: &Expr) -> String {
    match &expr.kind {
        ExprKind::Null => "null".to_string(),
        ExprKind::Bool(b) => format!("b:{}", b),
        ExprKind::Int(i) => format!("i:{}", i),
        ExprKind::Float(f) => format!("f:{}", f),
        ExprKind::Str(s) => format!("s:{:?}", s),
        ExprKind::Ident(id) => format!("id:{}", id),
        ExprKind::List(items) => {
            let parts: Vec<String> = items.iter().map(expr_signature).collect();
            format!("[{}]", parts.join(","))
        }
        ExprKind::Record(entries) => {
            let parts: Vec<String> = entries
                .iter()
                .map(|(k, v)| format!("{}:{}", k, expr_signature(v)))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        ExprKind::Binary { op, left, right } => {
            format!("({:?} {} {})", op, expr_signature(left), expr_signature(right))
        }
        ExprKind::Unary { op, expr } => format!("({:?} {})", op, expr_signature(expr)),
        ExprKind::ProviderCall {
            effect,
            cap_id,
            args,
        } => {
            let parts: Vec<String> = args
                .iter()
                .map(|(k, v)| format!("{}={}", k, expr_signature(v)))
                .collect();
            format!("{:?}:{}({})", effect, cap_id, parts.join(","))
        }
        ExprKind::Pipe { input, op } => {
            let op_sig = match op {
                PipeOp::Filter(p) => format!("filter({})", expr_signature(p)),
                other => format!("{:?}", other),
            };
            format!("{}|{}", expr_signature(input), op_sig)
        }
        other => format!("{:?}", other),
    }
}

fn is_pushdown_literal(expr: &Expr) -> bool {
    matches!(
        expr.kind,
        ExprKind::Bool(_) | ExprKind::Int(_) | ExprKind::Str(_)
    )
}

fn is_literal_expr(expr: &Expr) -> bool {
    match &expr.kind {
        ExprKind::Null
        | ExprKind::Bool(_)
        | ExprKind::Int(_)
        | ExprKind::Float(_)
        | ExprKind::Str(_) => true,
        ExprKind::List(items) => items.iter().all(is_literal_expr),
        ExprKind::Record(entries) => entries.iter().all(|(_, v)| is_literal_expr(v)),
        _ => false,
    }
}

fn is_pure_read_expr(expr: &Expr) -> bool {
    match &expr.kind {
        ExprKind::ProviderCall {
            effect: Effect::Read,
            args,
            ..
        } => args.iter().all(|(_, v)| is_literal_expr(v)),
        ExprKind::Pipe { input, op } => {
            !matches!(op, PipeOp::Keep { .. }) && is_pure_read_expr(input)
        }
        _ => false,
    }
}

fn invalidate_writes(
    expr: &Expr,
    cse: &mut HashMap<String, String>,
    dirty_ns: &mut HashSet<String>,
) {
    match &expr.kind {
        ExprKind::ProviderCall {
            effect: Effect::Write,
            cap_id,
            args,
        } => {
            if let Some((ns, _)) = cap_id.split_once('.') {
                dirty_ns.insert(ns.to_string());
                cse.retain(|sig, _| !sig.contains(ns));
            }
            for (_, v) in args {
                invalidate_writes(v, cse, dirty_ns);
            }
        }
        ExprKind::Pipe { input, .. } => invalidate_writes(input, cse, dirty_ns),
        ExprKind::Record(entries) => {
            for (_, v) in entries {
                invalidate_writes(v, cse, dirty_ns);
            }
        }
        ExprKind::List(items) => {
            for i in items {
                invalidate_writes(i, cse, dirty_ns);
            }
        }
        ExprKind::Fallback { primary, fallback } => {
            invalidate_writes(primary, cse, dirty_ns);
            invalidate_writes(fallback, cse, dirty_ns);
        }
        _ => {}
    }
}
