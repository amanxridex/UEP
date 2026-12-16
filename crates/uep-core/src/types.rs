//! Static type checker for UEP Language v0.1.

use std::collections::HashMap;

use crate::ast::*;
use crate::capability::CapabilityRegistry;
use crate::error::{ErrorCode, UepError, UepResult};
use crate::value::UepType;

pub struct TypeChecker<'a> {
    registry: &'a CapabilityRegistry,
}

impl<'a> TypeChecker<'a> {
    pub fn new(registry: &'a CapabilityRegistry) -> Self {
        Self { registry }
    }

    pub fn check_program(
        &self,
        program: &Program,
        provided_inputs: &HashMap<String, UepType>,
    ) -> UepResult<UepType> {
        let mut env: HashMap<String, UepType> = HashMap::new();

        for input in &program.inputs {
            if let Some(default_expr) = &input.default {
                let dt = self.infer_expr(default_expr, &env, None)?;
                if !dt.is_compatible_with(&input.ty) {
                    return Err(UepError::new(
                        ErrorCode::TypeError,
                        format!(
                            "Default value for input '{}' has type {}, expected {}",
                            input.name, dt, input.ty
                        ),
                    )
                    .with_span(input.span));
                }
            }
            if let Some(actual_ty) = provided_inputs.get(&input.name) {
                if !actual_ty.is_compatible_with(&input.ty) {
                    return Err(UepError::new(
                        ErrorCode::TypeError,
                        format!(
                            "Provided input '{}' has type {}, expected {}",
                            input.name, actual_ty, input.ty
                        ),
                    )
                    .with_span(input.span));
                }
            }
            env.insert(input.name.clone(), input.ty.clone());
        }

        self.check_block(&program.statements, &mut env)?;

        if let Some(ret) = &program.return_stmt {
            let ty = self.infer_expr(&ret.expr, &env, None)?;
            if ret.as_ref {
                Ok(UepType::Ref(Box::new(ty)))
            } else {
                Ok(ty)
            }
        } else {
            Ok(UepType::Null)
        }
    }

    fn check_block(&self, stmts: &[Stmt], env: &mut HashMap<String, UepType>) -> UepResult<()> {
        for stmt in stmts {
            match stmt {
                Stmt::Binding {
                    name,
                    ty,
                    expr,
                    span,
                    ..
                } => {
                    let inferred = self.infer_expr(expr, env, None)?;
                    if let Some(annotated) = ty {
                        if !inferred.is_compatible_with(annotated) {
                            return Err(UepError::new(
                                ErrorCode::TypeError,
                                format!(
                                    "Binding '{}' evaluated to {}, expected {}",
                                    name, inferred, annotated
                                ),
                            )
                            .with_span(*span));
                        }
                        env.insert(name.clone(), annotated.clone());
                    } else {
                        env.insert(name.clone(), inferred);
                    }
                }
                Stmt::Par { statements, .. } => {
                    // Check each branch against outer env; detect duplicate bindings within par.
                    let mut par_bindings: HashMap<String, UepType> = HashMap::new();
                    let mut par_env = env.clone();
                    for inner in statements {
                        if let Stmt::Binding { name, span, .. } = inner {
                            if par_bindings.contains_key(name) {
                                return Err(UepError::new(
                                    ErrorCode::TypeError,
                                    format!(
                                        "Duplicate binding '{}' inside the same 'par' block",
                                        name
                                    ),
                                )
                                .with_span(*span));
                            }
                        }
                        self.check_block(std::slice::from_ref(inner), &mut par_env)?;
                        if let Stmt::Binding { name, .. } = inner {
                            if let Some(t) = par_env.get(name) {
                                par_bindings.insert(name.clone(), t.clone());
                            }
                        }
                    }
                    env.extend(par_bindings);
                }
                Stmt::If {
                    cond,
                    then_body,
                    then_return,
                    else_body,
                    else_return,
                    span,
                } => {
                    let cond_ty = self.infer_expr(cond, env, None)?;
                    if !cond_ty.is_compatible_with(&UepType::Bool) {
                        return Err(UepError::new(
                            ErrorCode::TypeError,
                            format!("'if' condition must be Bool, found {}", cond_ty),
                        )
                        .with_span(*span));
                    }
                    let mut then_env = env.clone();
                    self.check_block(then_body, &mut then_env)?;
                    if let Some(r) = then_return {
                        self.infer_expr(&r.expr, &then_env, None)?;
                    }
                    let mut else_env = env.clone();
                    self.check_block(else_body, &mut else_env)?;
                    if let Some(r) = else_return {
                        self.infer_expr(&r.expr, &else_env, None)?;
                    }
                    // Propagate bindings introduced in both branches cleanly into outer scope.
                    for (k, tt) in &then_env {
                        if !env.contains_key(k) {
                            if let Some(et) = else_env.get(k) {
                                let merged = if tt == et { tt.clone() } else { UepType::Any };
                                env.insert(k.clone(), merged);
                            }
                        }
                    }
                }
                Stmt::Try {
                    try_body,
                    try_return,
                    catch_var,
                    catch_body,
                    catch_return,
                    ..
                } => {
                    let mut try_env = env.clone();
                    self.check_block(try_body, &mut try_env)?;
                    if let Some(r) = try_return {
                        self.infer_expr(&r.expr, &try_env, None)?;
                    }
                    let mut catch_env = env.clone();
                    catch_env.insert(catch_var.clone(), UepType::Record);
                    self.check_block(catch_body, &mut catch_env)?;
                    if let Some(r) = catch_return {
                        self.infer_expr(&r.expr, &catch_env, None)?;
                    }
                    for (k, tt) in &try_env {
                        if !env.contains_key(k) {
                            if let Some(ct) = catch_env.get(k) {
                                let merged = if tt == ct { tt.clone() } else { UepType::Any };
                                env.insert(k.clone(), merged);
                            }
                        }
                    }
                }
                Stmt::Drop { target, span } => {
                    let ty = self.infer_expr(target, env, None)?;
                    match ty {
                        UepType::Ref(_) | UepType::Text | UepType::Any => {}
                        other => {
                            return Err(UepError::new(
                                ErrorCode::TypeError,
                                format!("'drop' expects Ref<T> or Text handle, found {}", other),
                            )
                            .with_span(*span))
                        }
                    }
                }
                Stmt::Expr { expr, .. } => {
                    self.infer_expr(expr, env, None)?;
                }
            }
        }
        Ok(())
    }

    fn infer_expr(
        &self,
        expr: &Expr,
        env: &HashMap<String, UepType>,
        row_scope: Option<()>,
    ) -> UepResult<UepType> {
        match &expr.kind {
            ExprKind::Null => Ok(UepType::Null),
            ExprKind::Bool(_) => Ok(UepType::Bool),
            ExprKind::Int(_) => Ok(UepType::Int),
            ExprKind::Float(_) => Ok(UepType::Float),
            ExprKind::Str(_) => Ok(UepType::Text),
            ExprKind::List(items) => {
                if items.is_empty() {
                    Ok(UepType::List(Box::new(UepType::Any)))
                } else {
                    let first = self.infer_expr(&items[0], env, row_scope)?;
                    for item in &items[1..] {
                        let t = self.infer_expr(item, env, row_scope)?;
                        if !t.is_compatible_with(&first) && !first.is_compatible_with(&t) {
                            return Ok(UepType::List(Box::new(UepType::Any)));
                        }
                    }
                    Ok(UepType::List(Box::new(first)))
                }
            }
            ExprKind::Record(entries) => {
                for (_, v) in entries {
                    self.infer_expr(v, env, row_scope)?;
                }
                Ok(UepType::Record)
            }
            ExprKind::Ident(name) => {
                if let Some(t) = env.get(name) {
                    Ok(t.clone())
                } else if row_scope.is_some() {
                    // Inside a row predicate (`| filter(...)`), bare identifiers refer to row columns.
                    Ok(UepType::Any)
                } else {
                    Err(UepError::new(
                        ErrorCode::TypeError,
                        format!("Undefined identifier '{}'", name),
                    )
                    .with_span(expr.span))
                }
            }
            ExprKind::FieldAccess { target, .. } => {
                let t = self.infer_expr(target, env, row_scope)?;
                match t {
                    UepType::Record | UepType::Any | UepType::Table => Ok(UepType::Any),
                    other => Err(UepError::new(
                        ErrorCode::TypeError,
                        format!("Cannot access field on type {}", other),
                    )
                    .with_span(expr.span)),
                }
            }
            ExprKind::Unary { op, expr: inner } => {
                let t = self.infer_expr(inner, env, row_scope)?;
                match op {
                    UnOp::Not => {
                        if !t.is_compatible_with(&UepType::Bool) {
                            return Err(UepError::new(
                                ErrorCode::TypeError,
                                format!("'!' requires Bool, found {}", t),
                            )
                            .with_span(expr.span));
                        }
                        Ok(UepType::Bool)
                    }
                    UnOp::Neg => match t {
                        UepType::Int | UepType::Float | UepType::Any => Ok(t),
                        other => Err(UepError::new(
                            ErrorCode::TypeError,
                            format!("Unary '-' requires Int or Float, found {}", other),
                        )
                        .with_span(expr.span)),
                    },
                }
            }
            ExprKind::Binary { op, left, right } => {
                let lt = self.infer_expr(left, env, row_scope)?;
                let rt = self.infer_expr(right, env, row_scope)?;
                match op {
                    BinOp::And | BinOp::Or => {
                        if !lt.is_compatible_with(&UepType::Bool)
                            || !rt.is_compatible_with(&UepType::Bool)
                        {
                            return Err(UepError::new(
                                ErrorCode::TypeError,
                                format!("Logical operator requires Bool operands, found {} and {}", lt, rt),
                            )
                            .with_span(expr.span));
                        }
                        Ok(UepType::Bool)
                    }
                    BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                        Ok(UepType::Bool)
                    }
                    BinOp::Contains => Ok(UepType::Bool),
                    BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod => {
                        if matches!(op, BinOp::Add)
                            && (lt == UepType::Text || rt == UepType::Text)
                        {
                            Ok(UepType::Text)
                        } else if lt == UepType::Float || rt == UepType::Float {
                            Ok(UepType::Float)
                        } else if lt == UepType::Any || rt == UepType::Any {
                            Ok(UepType::Any)
                        } else if lt == UepType::Int && rt == UepType::Int {
                            Ok(UepType::Int)
                        } else {
                            Err(UepError::new(
                                ErrorCode::TypeError,
                                format!("Arithmetic operands incompatible: {} and {}", lt, rt),
                            )
                            .with_span(expr.span))
                        }
                    }
                }
            }
            ExprKind::Fallback { primary, fallback } => {
                let pt = self.infer_expr(primary, env, row_scope)?;
                let ft = self.infer_expr(fallback, env, row_scope)?;
                if pt == ft {
                    Ok(pt)
                } else {
                    Ok(UepType::Any)
                }
            }
            ExprKind::Pipe { input, op } => {
                let in_ty = self.infer_expr(input, env, row_scope)?;
                self.check_pipe_op(&in_ty, op, env, expr.span)
            }
            ExprKind::ProviderCall { cap_id, args, .. } => {
                let spec = self.registry.get_spec(cap_id).ok_or_else(|| {
                    UepError::new(
                        ErrorCode::ValidationError,
                        format!("Unknown capability '{}'", cap_id),
                    )
                    .with_span(expr.span)
                })?;
                for (arg_name, arg_expr) in args {
                    let actual = self.infer_expr(arg_expr, env, row_scope)?;
                    if let Some(pspec) = spec.params.iter().find(|p| p.name == *arg_name) {
                        if !actual.is_compatible_with(&pspec.ty) {
                            return Err(UepError::new(
                                ErrorCode::TypeError,
                                format!(
                                    "Argument '{}' to '{}' has type {}, expected {}",
                                    arg_name, cap_id, actual, pspec.ty
                                ),
                            )
                            .with_span(arg_expr.span));
                        }
                    }
                }
                Ok(spec.return_type.clone())
            }
            ExprKind::Join { left, right, .. } => {
                let lt = self.infer_expr(left, env, row_scope)?;
                let rt = self.infer_expr(right, env, row_scope)?;
                if !is_tabular(&lt) || !is_tabular(&rt) {
                    return Err(UepError::new(
                        ErrorCode::TypeError,
                        format!(
                            "'join' requires tabular inputs (Table, List, or Ref<Table>), found {} and {}",
                            lt, rt
                        ),
                    )
                    .with_span(expr.span));
                }
                Ok(UepType::Table)
            }
            ExprKind::Compare { left, right, .. } => {
                let lt = self.infer_expr(left, env, row_scope)?;
                let rt = self.infer_expr(right, env, row_scope)?;
                if !is_tabular(&lt) || !is_tabular(&rt) {
                    return Err(UepError::new(
                        ErrorCode::TypeError,
                        format!(
                            "'compare' requires tabular inputs, found {} and {}",
                            lt, rt
                        ),
                    )
                    .with_span(expr.span));
                }
                Ok(UepType::Record)
            }
            ExprKind::RefLookup { .. } => Ok(UepType::Ref(Box::new(UepType::Any))),
        }
    }

    fn check_pipe_op(
        &self,
        in_ty: &UepType,
        op: &PipeOp,
        env: &HashMap<String, UepType>,
        span: crate::error::Span,
    ) -> UepResult<UepType> {
        match op {
            PipeOp::Keep { .. } => {
                let inner = match in_ty {
                    UepType::Ref(inner) => (**inner).clone(),
                    other => other.clone(),
                };
                Ok(UepType::Ref(Box::new(inner)))
            }
            PipeOp::Count => {
                if !is_tabular(in_ty) {
                    return Err(UepError::new(
                        ErrorCode::TypeError,
                        format!("'| count()' requires Table/List/Ref, found {}", in_ty),
                    )
                    .with_span(span));
                }
                Ok(UepType::Int)
            }
            PipeOp::Filter(pred) => {
                if !is_tabular(in_ty) {
                    return Err(UepError::new(
                        ErrorCode::TypeError,
                        format!("'| filter()' requires Table/List/Ref, found {}", in_ty),
                    )
                    .with_span(span));
                }
                let pt = self.infer_expr(pred, env, Some(()))?;
                if !pt.is_compatible_with(&UepType::Bool) {
                    return Err(UepError::new(
                        ErrorCode::TypeError,
                        format!("'filter' predicate must evaluate to Bool, found {}", pt),
                    )
                    .with_span(pred.span));
                }
                Ok(UepType::Table)
            }
            PipeOp::Select(_)
            | PipeOp::Sort(_)
            | PipeOp::Group(_)
            | PipeOp::Agg(_)
            | PipeOp::Limit(_)
            | PipeOp::Offset(_) => {
                if !is_tabular(in_ty) {
                    return Err(UepError::new(
                        ErrorCode::TypeError,
                        format!("Tabular pipe operator cannot accept {}", in_ty),
                    )
                    .with_span(span));
                }
                Ok(UepType::Table)
            }
        }
    }
}

fn is_tabular(ty: &UepType) -> bool {
    match ty {
        UepType::Table | UepType::List(_) | UepType::Any => true,
        UepType::Ref(inner) => is_tabular(inner),
        _ => false,
    }
}
