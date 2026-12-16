//! DAG execution graph builder and topological parallel wave planner.

use std::collections::{BTreeSet, HashMap};

use crate::ast::*;
use crate::error::{ErrorCode, UepError, UepResult};

#[derive(Debug, Clone)]
pub struct PlanNode {
    pub id: usize,
    pub label: String,
    pub stmt: Stmt,
    pub deps: Vec<usize>,
    pub wave: usize,
}

#[derive(Debug, Clone)]
pub struct ExecutionPlan {
    pub nodes: Vec<PlanNode>,
    pub waves: Vec<Vec<usize>>,
    pub max_parallelism: usize,
}

pub struct Planner;

impl Planner {
    /// Converts a validated AST statement sequence into a parallel-wave DAG plan.
    pub fn build_plan(statements: &[Stmt]) -> UepResult<ExecutionPlan> {
        let mut nodes: Vec<PlanNode> = Vec::new();
        let mut producer_of: HashMap<String, usize> = HashMap::new();
        let mut last_consumers: HashMap<String, Vec<usize>> = HashMap::new();
        let mut last_control_barrier: Option<usize> = None;

        Self::flatten_stmts(
            statements,
            &mut nodes,
            &mut producer_of,
            &mut last_consumers,
            &mut last_control_barrier,
        )?;

        if nodes.is_empty() {
            return Ok(ExecutionPlan {
                nodes,
                waves: Vec::new(),
                max_parallelism: 0,
            });
        }

        // Compute topological waves: wave(n) = 1 + max(wave(dep)), or 0 if deps empty.
        let mut wave_of = vec![0usize; nodes.len()];
        let mut max_wave = 0usize;
        for idx in 0..nodes.len() {
            let mut w = 0usize;
            for &dep in &nodes[idx].deps {
                if dep >= idx {
                    return Err(UepError::new(
                        ErrorCode::ValidationError,
                        "Cycle detected in execution graph",
                    ));
                }
                w = w.max(wave_of[dep] + 1);
            }
            wave_of[idx] = w;
            nodes[idx].wave = w;
            max_wave = max_wave.max(w);
        }

        let mut waves = vec![Vec::new(); max_wave + 1];
        for (idx, w) in wave_of.iter().enumerate() {
            waves[*w].push(idx);
        }
        let max_parallelism = waves.iter().map(Vec::len).max().unwrap_or(0);

        Ok(ExecutionPlan {
            nodes,
            waves,
            max_parallelism,
        })
    }

    fn flatten_stmts(
        stmts: &[Stmt],
        nodes: &mut Vec<PlanNode>,
        producer_of: &mut HashMap<String, usize>,
        last_consumers: &mut HashMap<String, Vec<usize>>,
        last_control_barrier: &mut Option<usize>,
    ) -> UepResult<()> {
        for stmt in stmts {
            match stmt {
                Stmt::Par { statements, .. } => {
                    // Statements inside `par` only depend on already-bound variables prior to `par`
                    // (or explicit `after` edges) and do not impose sequential control barriers on each other.
                    Self::flatten_stmts(
                        statements,
                        nodes,
                        producer_of,
                        last_consumers,
                        last_control_barrier,
                    )?;
                }
                Stmt::Binding {
                    name, after, expr, ..
                } => {
                    let mut deps = BTreeSet::new();
                    let mut used_vars = BTreeSet::new();
                    collect_expr_vars(expr, &mut used_vars);

                    for v in &used_vars {
                        if let Some(&prod_id) = producer_of.get(v) {
                            deps.insert(prod_id);
                        }
                    }
                    for dep_name in after {
                        if let Some(&prod_id) = producer_of.get(dep_name) {
                            deps.insert(prod_id);
                        }
                    }
                    // Preserve WAW (Write-After-Write) and WAR (Write-After-Read) edges on variable rebinding.
                    if let Some(&prev_prod) = producer_of.get(name) {
                        deps.insert(prev_prod);
                    }
                    if let Some(prev_readers) = last_consumers.get(name) {
                        for &r in prev_readers {
                            deps.insert(r);
                        }
                    }
                    if let Some(barrier) = *last_control_barrier {
                        deps.insert(barrier);
                    }

                    let node_id = nodes.len();
                    for v in used_vars {
                        last_consumers.entry(v).or_default().push(node_id);
                    }

                    nodes.push(PlanNode {
                        id: node_id,
                        label: name.clone(),
                        stmt: stmt.clone(),
                        deps: deps.into_iter().collect(),
                        wave: 0,
                    });
                    producer_of.insert(name.clone(), node_id);
                }
                Stmt::Drop { target, .. } => {
                    let mut deps = BTreeSet::new();
                    let mut used_vars = BTreeSet::new();
                    collect_expr_vars(target, &mut used_vars);
                    for v in &used_vars {
                        if let Some(&prod_id) = producer_of.get(v) {
                            deps.insert(prod_id);
                        }
                        if let Some(readers) = last_consumers.get(v) {
                            for &r in readers {
                                deps.insert(r);
                            }
                        }
                    }
                    if let Some(barrier) = *last_control_barrier {
                        deps.insert(barrier);
                    }
                    let node_id = nodes.len();
                    nodes.push(PlanNode {
                        id: node_id,
                        label: format!("drop#{}", node_id),
                        stmt: stmt.clone(),
                        deps: deps.into_iter().collect(),
                        wave: 0,
                    });
                    *last_control_barrier = Some(node_id);
                }
                Stmt::If { .. } | Stmt::Try { .. } => {
                    // Control blocks depend on all referenced variables and act as a barrier for following statements.
                    let mut deps = BTreeSet::new();
                    let mut used_vars = BTreeSet::new();
                    collect_stmt_vars(stmt, &mut used_vars);
                    for v in &used_vars {
                        if let Some(&prod_id) = producer_of.get(v) {
                            deps.insert(prod_id);
                        }
                    }
                    if let Some(barrier) = *last_control_barrier {
                        deps.insert(barrier);
                    }
                    let node_id = nodes.len();
                    nodes.push(PlanNode {
                        id: node_id,
                        label: format!("ctrl#{}", node_id),
                        stmt: stmt.clone(),
                        deps: deps.into_iter().collect(),
                        wave: 0,
                    });
                    *last_control_barrier = Some(node_id);
                }
                Stmt::Expr { expr, .. } => {
                    let mut deps = BTreeSet::new();
                    let mut used_vars = BTreeSet::new();
                    collect_expr_vars(expr, &mut used_vars);
                    for v in &used_vars {
                        if let Some(&prod_id) = producer_of.get(v) {
                            deps.insert(prod_id);
                        }
                    }
                    if let Some(barrier) = *last_control_barrier {
                        deps.insert(barrier);
                    }
                    let node_id = nodes.len();
                    nodes.push(PlanNode {
                        id: node_id,
                        label: format!("expr#{}", node_id),
                        stmt: stmt.clone(),
                        deps: deps.into_iter().collect(),
                        wave: 0,
                    });
                }
            }
        }
        Ok(())
    }
}

fn collect_stmt_vars(stmt: &Stmt, out: &mut BTreeSet<String>) {
    match stmt {
        Stmt::Binding { after, expr, .. } => {
            for a in after {
                out.insert(a.clone());
            }
            collect_expr_vars(expr, out);
        }
        Stmt::Par { statements, .. } => {
            for s in statements {
                collect_stmt_vars(s, out);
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
            collect_expr_vars(cond, out);
            for s in then_body {
                collect_stmt_vars(s, out);
            }
            if let Some(r) = then_return {
                collect_expr_vars(&r.expr, out);
            }
            for s in else_body {
                collect_stmt_vars(s, out);
            }
            if let Some(r) = else_return {
                collect_expr_vars(&r.expr, out);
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
                collect_stmt_vars(s, out);
            }
            if let Some(r) = try_return {
                collect_expr_vars(&r.expr, out);
            }
            for s in catch_body {
                collect_stmt_vars(s, out);
            }
            if let Some(r) = catch_return {
                collect_expr_vars(&r.expr, out);
            }
        }
        Stmt::Drop { target, .. } => collect_expr_vars(target, out),
        Stmt::Expr { expr, .. } => collect_expr_vars(expr, out),
    }
}

fn collect_expr_vars(expr: &Expr, out: &mut BTreeSet<String>) {
    match &expr.kind {
        ExprKind::Null
        | ExprKind::Bool(_)
        | ExprKind::Int(_)
        | ExprKind::Float(_)
        | ExprKind::Str(_)
        | ExprKind::RefLookup { .. } => {}
        ExprKind::Ident(name) => {
            out.insert(name.clone());
        }
        ExprKind::List(items) => {
            for i in items {
                collect_expr_vars(i, out);
            }
        }
        ExprKind::Record(entries) => {
            for (_, v) in entries {
                collect_expr_vars(v, out);
            }
        }
        ExprKind::FieldAccess { target, .. } => collect_expr_vars(target, out),
        ExprKind::Unary { expr, .. } => collect_expr_vars(expr, out),
        ExprKind::Binary { left, right, .. } => {
            collect_expr_vars(left, out);
            collect_expr_vars(right, out);
        }
        ExprKind::Fallback { primary, fallback } => {
            collect_expr_vars(primary, out);
            collect_expr_vars(fallback, out);
        }
        ExprKind::Pipe { input, .. } => {
            // Note: filter predicate identifiers resolve against row columns, not outer bindings.
            collect_expr_vars(input, out);
        }
        ExprKind::ProviderCall { args, .. } => {
            for (_, v) in args {
                collect_expr_vars(v, out);
            }
        }
        ExprKind::Join { left, right, .. } | ExprKind::Compare { left, right, .. } => {
            collect_expr_vars(left, out);
            collect_expr_vars(right, out);
        }
    }
}
