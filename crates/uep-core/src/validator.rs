//! Static semantic, security, effect, and budget validator.

use std::collections::HashSet;

use crate::ast::*;
use crate::capability::CapabilityRegistry;
use crate::error::{ErrorCode, UepError, UepResult};
use crate::security::{PermissionEngine, Principal};

pub struct Validator<'a> {
    registry: &'a CapabilityRegistry,
}

impl<'a> Validator<'a> {
    pub fn new(registry: &'a CapabilityRegistry) -> Self {
        Self { registry }
    }

    pub fn validate(&self, program: &Program, principal: &Principal) -> UepResult<()> {
        if let Some(ver) = program.version {
            if (ver - 0.1).abs() > 1e-6 {
                return Err(UepError::new(
                    ErrorCode::UnsupportedVersion,
                    format!("Unsupported script version '{}'; runtime supports 0.1", ver),
                ));
            }
        }

        if let Some(b) = &program.budget {
            for (name, val) in [
                ("tokens", b.tokens),
                ("ops", b.ops),
                ("ms", b.ms),
                ("bytes", b.bytes),
                ("rows", b.rows),
            ] {
                if val == Some(0) {
                    return Err(UepError::new(
                        ErrorCode::ValidationError,
                        format!("Budget '{}' must be greater than zero", name),
                    )
                    .with_span(b.span));
                }
            }
        }

        let mut known_bindings: HashSet<String> =
            program.inputs.iter().map(|i| i.name.clone()).collect();
        self.validate_stmts(&program.statements, principal, &mut known_bindings)?;
        if let Some(ret) = &program.return_stmt {
            self.validate_expr(&ret.expr, principal)?;
        }
        Ok(())
    }

    fn validate_stmts(
        &self,
        stmts: &[Stmt],
        principal: &Principal,
        known_bindings: &mut HashSet<String>,
    ) -> UepResult<()> {
        for stmt in stmts {
            match stmt {
                Stmt::Binding {
                    name,
                    after,
                    expr,
                    span,
                    ..
                } => {
                    for dep in after {
                        if dep == name {
                            return Err(UepError::new(
                                ErrorCode::ValidationError,
                                format!("Binding '{}' cannot depend on itself via 'after'", name),
                            )
                            .with_span(*span));
                        }
                        if !known_bindings.contains(dep) {
                            return Err(UepError::new(
                                ErrorCode::ValidationError,
                                format!("Unknown 'after' dependency '{}'", dep),
                            )
                            .with_span(*span));
                        }
                    }
                    self.validate_expr(expr, principal)?;
                    known_bindings.insert(name.clone());
                }
                Stmt::Par { statements, .. } => {
                    let mut par_added = HashSet::new();
                    for inner in statements {
                        let mut branch_bindings = known_bindings.clone();
                        self.validate_stmts(
                            std::slice::from_ref(inner),
                            principal,
                            &mut branch_bindings,
                        )?;
                        if let Stmt::Binding { name, .. } = inner {
                            par_added.insert(name.clone());
                        }
                    }
                    known_bindings.extend(par_added);
                }
                Stmt::If {
                    cond,
                    then_body,
                    then_return,
                    else_body,
                    else_return,
                    ..
                } => {
                    self.validate_expr(cond, principal)?;
                    let mut t_known = known_bindings.clone();
                    self.validate_stmts(then_body, principal, &mut t_known)?;
                    if let Some(r) = then_return {
                        self.validate_expr(&r.expr, principal)?;
                    }
                    let mut e_known = known_bindings.clone();
                    self.validate_stmts(else_body, principal, &mut e_known)?;
                    if let Some(r) = else_return {
                        self.validate_expr(&r.expr, principal)?;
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
                    let mut t_known = known_bindings.clone();
                    self.validate_stmts(try_body, principal, &mut t_known)?;
                    if let Some(r) = try_return {
                        self.validate_expr(&r.expr, principal)?;
                    }
                    let mut c_known = known_bindings.clone();
                    c_known.insert(catch_var.clone());
                    self.validate_stmts(catch_body, principal, &mut c_known)?;
                    if let Some(r) = catch_return {
                        self.validate_expr(&r.expr, principal)?;
                    }
                }
                Stmt::Drop { target, .. } => {
                    self.validate_expr(target, principal)?;
                }
                Stmt::Expr { expr, .. } => {
                    self.validate_expr(expr, principal)?;
                }
            }
        }
        Ok(())
    }

    fn validate_expr(&self, expr: &Expr, principal: &Principal) -> UepResult<()> {
        match &expr.kind {
            ExprKind::Null
            | ExprKind::Bool(_)
            | ExprKind::Int(_)
            | ExprKind::Float(_)
            | ExprKind::Str(_)
            | ExprKind::Ident(_)
            | ExprKind::RefLookup { .. } => Ok(()),
            ExprKind::List(items) => {
                for item in items {
                    self.validate_expr(item, principal)?;
                }
                Ok(())
            }
            ExprKind::Record(entries) => {
                for (_, val) in entries {
                    self.validate_expr(val, principal)?;
                }
                Ok(())
            }
            ExprKind::FieldAccess { target, .. } => self.validate_expr(target, principal),
            ExprKind::Unary { expr, .. } => self.validate_expr(expr, principal),
            ExprKind::Binary { left, right, .. } => {
                self.validate_expr(left, principal)?;
                self.validate_expr(right, principal)
            }
            ExprKind::Fallback { primary, fallback } => {
                self.validate_expr(primary, principal)?;
                self.validate_expr(fallback, principal)
            }
            ExprKind::Pipe { input, op } => {
                self.validate_expr(input, principal)?;
                match op {
                    PipeOp::Filter(pred) => self.validate_expr(pred, principal)?,
                    PipeOp::Select(cols) | PipeOp::Group(cols) if cols.is_empty() => {
                        return Err(UepError::new(
                            ErrorCode::ValidationError,
                            "Pipe operator column list cannot be empty",
                        )
                        .with_span(expr.span));
                    }
                    PipeOp::Sort(items) if items.is_empty() => {
                        return Err(UepError::new(
                            ErrorCode::ValidationError,
                            "sort() requires at least one column",
                        )
                        .with_span(expr.span));
                    }
                    PipeOp::Agg(items) => {
                        if items.is_empty() {
                            return Err(UepError::new(
                                ErrorCode::ValidationError,
                                "agg() requires at least one aggregation expression",
                            )
                            .with_span(expr.span));
                        }
                        let mut aliases = HashSet::new();
                        for item in items {
                            if !aliases.insert(item.alias.as_str()) {
                                return Err(UepError::new(
                                    ErrorCode::ValidationError,
                                    format!("Duplicate aggregation alias '{}'", item.alias),
                                )
                                .with_span(expr.span));
                            }
                        }
                    }
                    _ => {}
                }
                Ok(())
            }
            ExprKind::Join {
                left,
                right,
                left_alias,
                right_alias,
                ..
            } => {
                if left_alias == right_alias {
                    return Err(UepError::new(
                        ErrorCode::ValidationError,
                        format!(
                            "Join aliases must be distinct, both were '{}'",
                            left_alias
                        ),
                    )
                    .with_span(expr.span));
                }
                self.validate_expr(left, principal)?;
                self.validate_expr(right, principal)
            }
            ExprKind::Compare { left, right, .. } => {
                self.validate_expr(left, principal)?;
                self.validate_expr(right, principal)
            }
            ExprKind::ProviderCall {
                effect,
                cap_id,
                args,
            } => {
                let spec = self.registry.get_spec(cap_id).ok_or_else(|| {
                    UepError::new(
                        ErrorCode::ValidationError,
                        format!("Capability '{}' is not registered", cap_id),
                    )
                    .with_span(expr.span)
                })?;

                if spec.effect != *effect {
                    return Err(UepError::new(
                        ErrorCode::ValidationError,
                        format!(
                            "Effect mismatch for '{}': script used {:?}, capability requires {:?}",
                            cap_id, effect, spec.effect
                        ),
                    )
                    .with_span(expr.span));
                }

                // Static pre-execution scope verification.
                PermissionEngine::check_capability(principal, spec)
                    .map_err(|e| e.with_span(expr.span))?;

                // Validate parameter names and required arguments.
                let mut seen = HashSet::new();
                for (arg_name, arg_val) in args {
                    if !spec.params.iter().any(|p| p.name == *arg_name) {
                        return Err(UepError::new(
                            ErrorCode::ValidationError,
                            format!(
                                "Unknown argument '{}' for capability '{}'",
                                arg_name, cap_id
                            ),
                        )
                        .with_span(arg_val.span));
                    }
                    if !seen.insert(arg_name.clone()) {
                        return Err(UepError::new(
                            ErrorCode::ValidationError,
                            format!("Duplicate argument '{}' for '{}'", arg_name, cap_id),
                        )
                        .with_span(arg_val.span));
                    }
                    self.validate_expr(arg_val, principal)?;
                }
                for p in &spec.params {
                    if p.required && !seen.contains(&p.name) {
                        return Err(UepError::new(
                            ErrorCode::ValidationError,
                            format!(
                                "Missing required argument '{}' for capability '{}'",
                                p.name, cap_id
                            ),
                        )
                        .with_span(expr.span));
                    }
                }
                Ok(())
            }
        }
    }
}
