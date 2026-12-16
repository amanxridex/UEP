//! Recursive-descent parser for UEP Language v0.1.

use crate::ast::*;
use crate::error::{ErrorCode, Span, UepError, UepResult};
use crate::lexer::{tokenize, Token, TokenKind};
use crate::value::UepType;

pub const MAX_PARSE_DEPTH: usize = 48;

pub fn parse_program(source: &str) -> UepResult<Program> {
    let tokens = tokenize(source)?;
    let mut parser = Parser::new(tokens);
    parser.parse_program()
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
}

impl Parser {
    fn new(tokens: Vec<Token>) -> Self {
        Self {
            tokens,
            pos: 0,
            depth: 0,
        }
    }

    fn enter_depth(&mut self, span: Span) -> UepResult<()> {
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH {
            return Err(UepError::new(
                ErrorCode::ParseError,
                format!("Expression/block nesting exceeded max depth {}", MAX_PARSE_DEPTH),
            )
            .with_span(span));
        }
        Ok(())
    }

    fn exit_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn peek(&self) -> &Token {
        self.tokens.get(self.pos).unwrap_or_else(|| self.tokens.last().unwrap())
    }

    fn peek_next(&self) -> Option<&Token> {
        self.tokens.get(self.pos + 1)
    }

    fn advance(&mut self) -> Token {
        let tok = self.peek().clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn eat_semi(&mut self) {
        while matches!(self.peek().kind, TokenKind::Semi) {
            self.advance();
        }
    }

    fn expect(&mut self, expected: TokenKind, label: &str) -> UepResult<Token> {
        if self.peek().kind == expected {
            Ok(self.advance())
        } else {
            Err(UepError::new(
                ErrorCode::ParseError,
                format!("Expected {}, found {:?}", label, self.peek().kind),
            )
            .with_span(self.peek().span))
        }
    }

    fn expect_ident(&mut self, label: &str) -> UepResult<(String, Span)> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Ident(name) => {
                self.advance();
                Ok((name, tok.span))
            }
            _ => Err(UepError::new(
                ErrorCode::ParseError,
                format!("Expected identifier for {}, found {:?}", label, tok.kind),
            )
            .with_span(tok.span)),
        }
    }

    fn parse_program(&mut self) -> UepResult<Program> {
        let mut version = None;
        if matches!(self.peek().kind, TokenKind::Uep) {
            let span = self.advance().span;
            match self.peek().kind {
                TokenKind::Float(v) => {
                    version = Some(v);
                    self.advance();
                }
                _ => {
                    return Err(UepError::new(
                        ErrorCode::ParseError,
                        "Expected version number after 'uep'",
                    )
                    .with_span(span))
                }
            }
            self.eat_semi();
        }

        let mut budget = None;
        if matches!(self.peek().kind, TokenKind::Budget) {
            budget = Some(self.parse_budget()?);
            self.eat_semi();
        }

        let mut inputs = Vec::new();
        while matches!(self.peek().kind, TokenKind::In) {
            inputs.push(self.parse_input_decl()?);
            self.eat_semi();
        }

        let (statements, return_stmt) = self.parse_block_contents(false)?;
        self.expect(TokenKind::Eof, "end of input")?;

        Ok(Program {
            version,
            budget,
            inputs,
            statements,
            return_stmt,
        })
    }

    fn parse_budget(&mut self) -> UepResult<BudgetAst> {
        let span = self.expect(TokenKind::Budget, "'budget'")?.span;
        let mut b = BudgetAst {
            tokens: None,
            ops: None,
            ms: None,
            bytes: None,
            rows: None,
            span,
        };

        let mut parsed_any = false;
        let mut saw_comma = false;
        let mut last_line = span.line;
        while let TokenKind::Ident(ref peek_name) = self.peek().kind {
            let is_known_key = matches!(
                peek_name.as_str(),
                "tokens" | "ops" | "ms" | "bytes" | "rows"
            );
            if parsed_any && !saw_comma && (!is_known_key || self.peek().span.line != last_line) {
                break;
            }
            let (key, kspan) = self.expect_ident("budget key")?;
            self.expect(TokenKind::Eq, "'='")?;
            let val = match self.advance() {
                Token {
                    kind: TokenKind::Int(v),
                    span: vspan,
                } if v >= 0 => {
                    last_line = vspan.line;
                    v as u64
                }
                other => {
                    return Err(UepError::new(
                        ErrorCode::ParseError,
                        format!("Expected non-negative integer for budget '{}'", key),
                    )
                    .with_span(other.span))
                }
            };
            match key.as_str() {
                "tokens" => b.tokens = Some(val),
                "ops" => b.ops = Some(val),
                "ms" => b.ms = Some(val),
                "bytes" => b.bytes = Some(val),
                "rows" => b.rows = Some(val),
                _ => {
                    return Err(UepError::new(
                        ErrorCode::ParseError,
                        format!("Unknown budget key '{}'", key),
                    )
                    .with_span(kspan))
                }
            }
            parsed_any = true;
            if matches!(self.peek().kind, TokenKind::Comma) {
                self.advance();
                saw_comma = true;
            } else {
                saw_comma = false;
            }
        }
        if !parsed_any {
            return Err(
                UepError::new(ErrorCode::ParseError, "Expected at least one budget limit")
                    .with_span(span),
            );
        }
        Ok(b)
    }

    fn parse_input_decl(&mut self) -> UepResult<InputDecl> {
        let span = self.expect(TokenKind::In, "'in'")?.span;
        let (name, _) = self.expect_ident("input parameter")?;
        self.expect(TokenKind::Colon, "':'")?;
        let ty = self.parse_type()?;
        let default = if matches!(self.peek().kind, TokenKind::Eq) {
            self.advance();
            Some(self.parse_expr()?)
        } else {
            None
        };
        Ok(InputDecl {
            name,
            ty,
            default,
            span,
        })
    }

    fn parse_type(&mut self) -> UepResult<UepType> {
        let (name, span) = self.expect_ident("type name")?;
        self.enter_depth(span)?;
        let res = match name.as_str() {
            "List" | "Map" | "Ref" => {
                self.expect(TokenKind::Lt, "'<'")?;
                let inner = self.parse_type()?;
                self.expect(TokenKind::Gt, "'>'")?;
                Ok(match name.as_str() {
                    "List" => UepType::List(Box::new(inner)),
                    "Map" => UepType::Map(Box::new(inner)),
                    "Ref" => UepType::Ref(Box::new(inner)),
                    _ => unreachable!(),
                })
            }
            other => UepType::parse_name(other).ok_or_else(|| {
                UepError::new(ErrorCode::ParseError, format!("Unknown type '{}'", other))
                    .with_span(span)
            }),
        };
        self.exit_depth();
        res
    }

    fn parse_block_contents(
        &mut self,
        stop_at_rbrace: bool,
    ) -> UepResult<(Vec<Stmt>, Option<ReturnStmt>)> {
        let mut stmts = Vec::new();
        let mut ret = None;
        loop {
            self.eat_semi();
            if stop_at_rbrace && matches!(self.peek().kind, TokenKind::RBrace) {
                break;
            }
            if !stop_at_rbrace && matches!(self.peek().kind, TokenKind::Eof) {
                break;
            }
            if matches!(self.peek().kind, TokenKind::Return) {
                ret = Some(self.parse_return_stmt()?);
                self.eat_semi();
                break;
            }
            stmts.push(self.parse_stmt()?);
        }
        Ok((stmts, ret))
    }

    fn parse_return_stmt(&mut self) -> UepResult<ReturnStmt> {
        let span = self.expect(TokenKind::Return, "'return'")?.span;
        let expr = self.parse_expr()?;
        let mut as_ref = false;
        let mut ttl_secs = None;
        if matches!(self.peek().kind, TokenKind::AsRef) {
            as_ref = true;
            self.advance();
            if let TokenKind::Ident(k) = &self.peek().kind {
                if k == "ttl" {
                    self.advance();
                    self.expect(TokenKind::Eq, "'='")?;
                    ttl_secs = Some(self.parse_nonneg_int("ttl")? as u64);
                }
            }
        }
        Ok(ReturnStmt {
            expr,
            as_ref,
            ttl_secs,
            span,
        })
    }

    fn parse_stmt(&mut self) -> UepResult<Stmt> {
        let span = self.peek().span;
        self.enter_depth(span)?;
        let res = match &self.peek().kind {
            TokenKind::Let => {
                self.advance();
                self.parse_binding_rest(span)
            }
            TokenKind::Ident(_) if self.is_binding_start() => self.parse_binding_rest(span),
            TokenKind::Par => {
                self.advance();
                self.expect(TokenKind::LBrace, "'{'")?;
                let (statements, ret) = self.parse_block_contents(true)?;
                if let Some(r) = ret {
                    return Err(UepError::new(
                        ErrorCode::ParseError,
                        "'return' is not allowed inside a 'par' block",
                    )
                    .with_span(r.span));
                }
                self.expect(TokenKind::RBrace, "'}'")?;
                Ok(Stmt::Par { statements, span })
            }
            TokenKind::If => {
                self.advance();
                let cond = self.parse_expr()?;
                self.expect(TokenKind::LBrace, "'{'")?;
                let (then_body, then_return) = self.parse_block_contents(true)?;
                self.expect(TokenKind::RBrace, "'}'")?;
                let (else_body, else_return) = if matches!(self.peek().kind, TokenKind::Else) {
                    self.advance();
                    self.expect(TokenKind::LBrace, "'{'")?;
                    let res = self.parse_block_contents(true)?;
                    self.expect(TokenKind::RBrace, "'}'")?;
                    res
                } else {
                    (Vec::new(), None)
                };
                Ok(Stmt::If {
                    cond,
                    then_body,
                    then_return,
                    else_body,
                    else_return,
                    span,
                })
            }
            TokenKind::Try => {
                self.advance();
                self.expect(TokenKind::LBrace, "'{'")?;
                let (try_body, try_return) = self.parse_block_contents(true)?;
                self.expect(TokenKind::RBrace, "'}'")?;
                self.expect(TokenKind::Catch, "'catch'")?;
                let (catch_var, _) = self.expect_ident("catch variable")?;
                self.expect(TokenKind::LBrace, "'{'")?;
                let (catch_body, catch_return) = self.parse_block_contents(true)?;
                self.expect(TokenKind::RBrace, "'}'")?;
                Ok(Stmt::Try {
                    try_body,
                    try_return,
                    catch_var,
                    catch_body,
                    catch_return,
                    span,
                })
            }
            TokenKind::Drop => {
                self.advance();
                let target = self.parse_expr()?;
                Ok(Stmt::Drop { target, span })
            }
            _ => {
                let expr = self.parse_expr()?;
                Ok(Stmt::Expr { expr, span })
            }
        };
        self.exit_depth();
        res
    }

    fn is_binding_start(&self) -> bool {
        matches!(
            self.peek_next().map(|t| &t.kind),
            Some(TokenKind::Eq | TokenKind::Colon | TokenKind::After)
        )
    }

    fn parse_binding_rest(&mut self, span: Span) -> UepResult<Stmt> {
        let (name, _) = self.expect_ident("binding name")?;
        let ty = if matches!(self.peek().kind, TokenKind::Colon) {
            self.advance();
            Some(self.parse_type()?)
        } else {
            None
        };
        let mut after = Vec::new();
        if matches!(self.peek().kind, TokenKind::After) {
            self.advance();
            let (first, _) = self.expect_ident("dependency name")?;
            after.push(first);
            while matches!(self.peek().kind, TokenKind::Comma) {
                self.advance();
                let (dep, _) = self.expect_ident("dependency name")?;
                after.push(dep);
            }
        }
        self.expect(TokenKind::Eq, "'='")?;
        let expr = self.parse_expr()?;
        if matches!(self.peek().kind, TokenKind::After) {
            self.advance();
            let (first, _) = self.expect_ident("dependency name")?;
            after.push(first);
            while matches!(self.peek().kind, TokenKind::Comma) {
                self.advance();
                let (dep, _) = self.expect_ident("dependency name")?;
                after.push(dep);
            }
        }
        Ok(Stmt::Binding {
            name,
            ty,
            after,
            expr,
            span,
        })
    }

    fn parse_expr(&mut self) -> UepResult<Expr> {
        let span = self.peek().span;
        self.enter_depth(span)?;
        let res = (|| {
            let primary = self.parse_pipe()?;
            if matches!(self.peek().kind, TokenKind::Question) {
                let qspan = self.advance().span;
                let fallback = self.parse_expr()?;
                Ok(Expr {
                    kind: ExprKind::Fallback {
                        primary: Box::new(primary),
                        fallback: Box::new(fallback),
                    },
                    span: qspan,
                })
            } else {
                Ok(primary)
            }
        })();
        self.exit_depth();
        res
    }

    fn parse_pipe(&mut self) -> UepResult<Expr> {
        let mut expr = self.parse_or()?;
        while matches!(self.peek().kind, TokenKind::Pipe) {
            let span = self.advance().span;
            let op = self.parse_pipe_op()?;
            expr = Expr {
                kind: ExprKind::Pipe {
                    input: Box::new(expr),
                    op,
                },
                span,
            };
        }
        Ok(expr)
    }

    fn parse_pipe_op(&mut self) -> UepResult<PipeOp> {
        let (name, span) = self.expect_ident("pipe operator")?;
        self.expect(TokenKind::LParen, "'('")?;
        let op = match name.as_str() {
            "filter" => {
                let pred = self.parse_expr()?;
                PipeOp::Filter(Box::new(pred))
            }
            "select" => {
                let mut cols = Vec::new();
                let (first, _) = self.expect_ident("column name")?;
                cols.push(first);
                while matches!(self.peek().kind, TokenKind::Comma) {
                    self.advance();
                    let (col, _) = self.expect_ident("column name")?;
                    cols.push(col);
                }
                PipeOp::Select(cols)
            }
            "sort" => {
                let mut items = Vec::new();
                loop {
                    let (col, _) = self.expect_ident("sort column")?;
                    let mut descending = false;
                    if let TokenKind::Ident(dir) = &self.peek().kind {
                        if dir == "desc" {
                            descending = true;
                            self.advance();
                        } else if dir == "asc" {
                            self.advance();
                        }
                    }
                    items.push(SortItem {
                        column: col,
                        descending,
                    });
                    if matches!(self.peek().kind, TokenKind::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
                PipeOp::Sort(items)
            }
            "group" => {
                if let TokenKind::Ident(k) = &self.peek().kind {
                    if k == "by" && matches!(self.peek_next().map(|t| &t.kind), Some(TokenKind::Eq))
                    {
                        self.advance();
                        self.advance();
                    }
                }
                let cols = if matches!(self.peek().kind, TokenKind::LBracket) {
                    self.advance();
                    let cols = self.parse_ident_list()?;
                    self.expect(TokenKind::RBracket, "']'")?;
                    cols
                } else {
                    self.parse_ident_list()?
                };
                PipeOp::Group(cols)
            }
            "agg" => {
                let mut items = Vec::new();
                loop {
                    let (alias, _) = self.expect_ident("aggregation alias")?;
                    self.expect(TokenKind::Eq, "'='")?;
                    let (fn_name, fspan) = self.expect_ident("aggregation function")?;
                    self.expect(TokenKind::LParen, "'('")?;
                    let func = match fn_name.as_str() {
                        "count" => AggFn::Count,
                        "sum" => AggFn::Sum(self.expect_ident("column")?.0),
                        "avg" => AggFn::Avg(self.expect_ident("column")?.0),
                        "min" => AggFn::Min(self.expect_ident("column")?.0),
                        "max" => AggFn::Max(self.expect_ident("column")?.0),
                        other => {
                            return Err(UepError::new(
                                ErrorCode::ParseError,
                                format!("Unknown aggregation '{}'", other),
                            )
                            .with_span(fspan))
                        }
                    };
                    self.expect(TokenKind::RParen, "')'")?;
                    items.push(AggItem { alias, func });
                    if matches!(self.peek().kind, TokenKind::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
                PipeOp::Agg(items)
            }
            "limit" => PipeOp::Limit(self.parse_nonneg_int("limit")?),
            "offset" => PipeOp::Offset(self.parse_nonneg_int("offset")?),
            "count" => PipeOp::Count,
            "keep" => {
                let mut ttl_secs = None;
                if let TokenKind::Ident(k) = &self.peek().kind {
                    if k == "ttl" {
                        self.advance();
                        self.expect(TokenKind::Eq, "'='")?;
                        ttl_secs = Some(self.parse_nonneg_int("ttl")? as u64);
                    }
                }
                PipeOp::Keep { ttl_secs }
            }
            other => {
                return Err(UepError::new(
                    ErrorCode::ParseError,
                    format!("Unknown pipe operator '{}'", other),
                )
                .with_span(span))
            }
        };
        self.expect(TokenKind::RParen, "')'")?;
        Ok(op)
    }

    fn parse_ident_list(&mut self) -> UepResult<Vec<String>> {
        let mut cols = Vec::new();
        let (first, _) = self.expect_ident("identifier")?;
        cols.push(first);
        while matches!(self.peek().kind, TokenKind::Comma) {
            self.advance();
            let (next, _) = self.expect_ident("identifier")?;
            cols.push(next);
        }
        Ok(cols)
    }

    fn parse_nonneg_int(&mut self, label: &str) -> UepResult<usize> {
        let tok = self.advance();
        match tok.kind {
            TokenKind::Int(v) if v >= 0 => Ok(v as usize),
            _ => Err(UepError::new(
                ErrorCode::ParseError,
                format!("Expected non-negative integer for {}", label),
            )
            .with_span(tok.span)),
        }
    }

    fn parse_or(&mut self) -> UepResult<Expr> {
        let mut expr = self.parse_and()?;
        while matches!(self.peek().kind, TokenKind::OrOr) {
            let span = self.advance().span;
            let right = self.parse_and()?;
            expr = Expr {
                kind: ExprKind::Binary {
                    op: BinOp::Or,
                    left: Box::new(expr),
                    right: Box::new(right),
                },
                span,
            };
        }
        Ok(expr)
    }

    fn parse_and(&mut self) -> UepResult<Expr> {
        let mut expr = self.parse_equality()?;
        while matches!(self.peek().kind, TokenKind::AndAnd) {
            let span = self.advance().span;
            let right = self.parse_equality()?;
            expr = Expr {
                kind: ExprKind::Binary {
                    op: BinOp::And,
                    left: Box::new(expr),
                    right: Box::new(right),
                },
                span,
            };
        }
        Ok(expr)
    }

    fn parse_equality(&mut self) -> UepResult<Expr> {
        let mut expr = self.parse_comparison()?;
        while let Some(op) = match self.peek().kind {
            TokenKind::EqEq => Some(BinOp::Eq),
            TokenKind::BangEq => Some(BinOp::Ne),
            _ => None,
        } {
            let span = self.advance().span;
            let right = self.parse_comparison()?;
            expr = Expr {
                kind: ExprKind::Binary {
                    op,
                    left: Box::new(expr),
                    right: Box::new(right),
                },
                span,
            };
        }
        Ok(expr)
    }

    fn parse_comparison(&mut self) -> UepResult<Expr> {
        let mut expr = self.parse_additive()?;
        while let Some(op) = match self.peek().kind {
            TokenKind::Lt => Some(BinOp::Lt),
            TokenKind::LtEq => Some(BinOp::Le),
            TokenKind::Gt => Some(BinOp::Gt),
            TokenKind::GtEq => Some(BinOp::Ge),
            TokenKind::Contains => Some(BinOp::Contains),
            _ => None,
        } {
            let span = self.advance().span;
            let right = self.parse_additive()?;
            expr = Expr {
                kind: ExprKind::Binary {
                    op,
                    left: Box::new(expr),
                    right: Box::new(right),
                },
                span,
            };
        }
        Ok(expr)
    }

    fn parse_additive(&mut self) -> UepResult<Expr> {
        let mut expr = self.parse_multiplicative()?;
        while let Some(op) = match self.peek().kind {
            TokenKind::Plus => Some(BinOp::Add),
            TokenKind::Minus => Some(BinOp::Sub),
            _ => None,
        } {
            let span = self.advance().span;
            let right = self.parse_multiplicative()?;
            expr = Expr {
                kind: ExprKind::Binary {
                    op,
                    left: Box::new(expr),
                    right: Box::new(right),
                },
                span,
            };
        }
        Ok(expr)
    }

    fn parse_multiplicative(&mut self) -> UepResult<Expr> {
        let mut expr = self.parse_unary()?;
        while let Some(op) = match self.peek().kind {
            TokenKind::Star => Some(BinOp::Mul),
            TokenKind::Slash => Some(BinOp::Div),
            TokenKind::Percent => Some(BinOp::Mod),
            _ => None,
        } {
            let span = self.advance().span;
            let right = self.parse_unary()?;
            expr = Expr {
                kind: ExprKind::Binary {
                    op,
                    left: Box::new(expr),
                    right: Box::new(right),
                },
                span,
            };
        }
        Ok(expr)
    }

    fn parse_unary(&mut self) -> UepResult<Expr> {
        let mut ops = Vec::new();
        while matches!(self.peek().kind, TokenKind::Bang | TokenKind::Minus) {
            let tok = self.advance();
            let op = match tok.kind {
                TokenKind::Bang => UnOp::Not,
                TokenKind::Minus => UnOp::Neg,
                _ => unreachable!(),
            };
            ops.push((op, tok.span));
            if ops.len() > MAX_PARSE_DEPTH {
                return Err(UepError::new(
                    ErrorCode::ParseError,
                    format!("Unary operator chain exceeded max depth {}", MAX_PARSE_DEPTH),
                )
                .with_span(tok.span));
            }
        }
        let mut expr = self.parse_postfix()?;
        for (op, span) in ops.into_iter().rev() {
            expr = Expr {
                kind: ExprKind::Unary {
                    op,
                    expr: Box::new(expr),
                },
                span,
            };
        }
        Ok(expr)
    }

    fn parse_postfix(&mut self) -> UepResult<Expr> {
        let mut expr = self.parse_primary()?;
        while matches!(self.peek().kind, TokenKind::Dot) {
            let span = self.advance().span;
            let (field, _) = self.expect_ident("field name")?;
            expr = Expr {
                kind: ExprKind::FieldAccess {
                    target: Box::new(expr),
                    field,
                },
                span,
            };
        }
        Ok(expr)
    }

    fn parse_primary(&mut self) -> UepResult<Expr> {
        let tok = self.peek().clone();
        let span = tok.span;
        match tok.kind {
            TokenKind::Null => {
                self.advance();
                Ok(Expr {
                    kind: ExprKind::Null,
                    span,
                })
            }
            TokenKind::True => {
                self.advance();
                Ok(Expr {
                    kind: ExprKind::Bool(true),
                    span,
                })
            }
            TokenKind::False => {
                self.advance();
                Ok(Expr {
                    kind: ExprKind::Bool(false),
                    span,
                })
            }
            TokenKind::Int(v) => {
                self.advance();
                Ok(Expr {
                    kind: ExprKind::Int(v),
                    span,
                })
            }
            TokenKind::Float(v) => {
                self.advance();
                Ok(Expr {
                    kind: ExprKind::Float(v),
                    span,
                })
            }
            TokenKind::Str(s) => {
                self.advance();
                Ok(Expr {
                    kind: ExprKind::Str(s),
                    span,
                })
            }
            TokenKind::LBracket => self.parse_list_lit(),
            TokenKind::LBrace => self.parse_record_lit(),
            TokenKind::Read => {
                self.advance();
                self.parse_provider_call(Effect::Read, span)
            }
            TokenKind::Write => {
                self.advance();
                self.parse_provider_call(Effect::Write, span)
            }
            TokenKind::Join => self.parse_join(),
            TokenKind::Compare => self.parse_compare(),
            TokenKind::Ref => {
                self.advance();
                self.expect(TokenKind::LParen, "'('")?;
                let id = match self.advance() {
                    Token {
                        kind: TokenKind::Str(s),
                        ..
                    } => s,
                    other => {
                        return Err(UepError::new(
                            ErrorCode::ParseError,
                            "Expected string reference ID in ref(...)",
                        )
                        .with_span(other.span))
                    }
                };
                self.expect(TokenKind::RParen, "')'")?;
                Ok(Expr {
                    kind: ExprKind::RefLookup { id },
                    span,
                })
            }
            TokenKind::Ident(name) => {
                self.advance();
                Ok(Expr {
                    kind: ExprKind::Ident(name),
                    span,
                })
            }
            TokenKind::LParen => {
                self.advance();
                let inner = self.parse_expr()?;
                self.expect(TokenKind::RParen, "')'")?;
                Ok(inner)
            }
            other => Err(UepError::new(
                ErrorCode::ParseError,
                format!("Unexpected token {:?} in expression", other),
            )
            .with_span(span)),
        }
    }

    fn parse_list_lit(&mut self) -> UepResult<Expr> {
        let span = self.expect(TokenKind::LBracket, "'['")?.span;
        let mut items = Vec::new();
        if !matches!(self.peek().kind, TokenKind::RBracket) {
            items.push(self.parse_expr()?);
            while matches!(self.peek().kind, TokenKind::Comma) {
                self.advance();
                if matches!(self.peek().kind, TokenKind::RBracket) {
                    break;
                }
                items.push(self.parse_expr()?);
            }
        }
        self.expect(TokenKind::RBracket, "']'")?;
        Ok(Expr {
            kind: ExprKind::List(items),
            span,
        })
    }

    fn parse_record_lit(&mut self) -> UepResult<Expr> {
        let span = self.expect(TokenKind::LBrace, "'{'")?.span;
        let mut entries = Vec::new();
        if !matches!(self.peek().kind, TokenKind::RBrace) {
            loop {
                let key = match self.advance() {
                    Token {
                        kind: TokenKind::Ident(s) | TokenKind::Str(s),
                        ..
                    } => s,
                    other => {
                        return Err(UepError::new(
                            ErrorCode::ParseError,
                            "Expected record key",
                        )
                        .with_span(other.span))
                    }
                };
                self.expect(TokenKind::Colon, "':'")?;
                let val = self.parse_expr()?;
                entries.push((key, val));
                if matches!(self.peek().kind, TokenKind::Comma) {
                    self.advance();
                    if matches!(self.peek().kind, TokenKind::RBrace) {
                        break;
                    }
                } else {
                    break;
                }
            }
        }
        self.expect(TokenKind::RBrace, "'}'")?;
        Ok(Expr {
            kind: ExprKind::Record(entries),
            span,
        })
    }

    fn parse_provider_call(&mut self, effect: Effect, span: Span) -> UepResult<Expr> {
        let (first, _) = self.expect_ident("provider namespace")?;
        let mut cap_parts = vec![first];
        while matches!(self.peek().kind, TokenKind::Dot) {
            self.advance();
            let (part, _) = self.expect_ident("capability segment")?;
            cap_parts.push(part);
        }
        let cap_id = cap_parts.join(".");
        self.expect(TokenKind::LParen, "'('")?;
        let mut args = Vec::new();
        if !matches!(self.peek().kind, TokenKind::RParen) {
            loop {
                let (k, _) = self.expect_ident("argument name")?;
                self.expect(TokenKind::Eq, "'='")?;
                let v = self.parse_expr()?;
                args.push((k, v));
                if matches!(self.peek().kind, TokenKind::Comma) {
                    self.advance();
                    if matches!(self.peek().kind, TokenKind::RParen) {
                        break;
                    }
                } else {
                    break;
                }
            }
        }
        self.expect(TokenKind::RParen, "')'")?;
        Ok(Expr {
            kind: ExprKind::ProviderCall {
                effect,
                cap_id,
                args,
            },
            span,
        })
    }

    fn parse_join(&mut self) -> UepResult<Expr> {
        let span = self.expect(TokenKind::Join, "'join'")?.span;
        self.expect(TokenKind::LParen, "'('")?;
        let left = self.parse_expr()?;
        self.expect(TokenKind::Comma, "','")?;
        let right = self.parse_expr()?;
        self.expect(TokenKind::Comma, "','")?;

        let (on_kw, on_span) = self.expect_ident("'on'")?;
        if on_kw != "on" {
            return Err(UepError::new(ErrorCode::ParseError, "Expected 'on=' in join").with_span(on_span));
        }
        self.expect(TokenKind::Eq, "'='")?;
        self.expect(TokenKind::LParen, "'('")?;
        let (left_alias, _) = self.expect_ident("left alias")?;
        self.expect(TokenKind::Dot, "'.'")?;
        let (left_col, _) = self.expect_ident("left column")?;
        self.expect(TokenKind::EqEq, "'=='")?;
        let (right_alias, _) = self.expect_ident("right alias")?;
        self.expect(TokenKind::Dot, "'.'")?;
        let (right_col, _) = self.expect_ident("right column")?;
        self.expect(TokenKind::RParen, "')'")?;

        let mut kind = JoinKind::Inner;
        if matches!(self.peek().kind, TokenKind::Comma) {
            self.advance();
            let (kw, kspan) = self.expect_ident("'kind'")?;
            if kw != "kind" {
                return Err(UepError::new(ErrorCode::ParseError, "Expected 'kind=' in join").with_span(kspan));
            }
            self.expect(TokenKind::Eq, "'='")?;
            match self.advance() {
                Token {
                    kind: TokenKind::Str(s),
                    span: sspan,
                } => match s.as_str() {
                    "inner" => kind = JoinKind::Inner,
                    "left" => kind = JoinKind::Left,
                    other => {
                        return Err(UepError::new(
                            ErrorCode::ParseError,
                            format!("Unknown join kind '{}'", other),
                        )
                        .with_span(sspan))
                    }
                },
                other => {
                    return Err(UepError::new(
                        ErrorCode::ParseError,
                        "Expected \"inner\" or \"left\" for join kind",
                    )
                    .with_span(other.span))
                }
            }
        }
        self.expect(TokenKind::RParen, "')'")?;

        Ok(Expr {
            kind: ExprKind::Join {
                left: Box::new(left),
                right: Box::new(right),
                left_alias,
                left_col,
                right_alias,
                right_col,
                kind,
            },
            span,
        })
    }

    fn parse_compare(&mut self) -> UepResult<Expr> {
        let span = self.expect(TokenKind::Compare, "'compare'")?.span;
        self.expect(TokenKind::LParen, "'('")?;
        let left = self.parse_expr()?;
        self.expect(TokenKind::Comma, "','")?;
        let right = self.parse_expr()?;
        let mut by_col = None;
        if matches!(self.peek().kind, TokenKind::Comma) {
            self.advance();
            let (kw, kspan) = self.expect_ident("'by'")?;
            if kw != "by" {
                return Err(UepError::new(ErrorCode::ParseError, "Expected 'by=' in compare").with_span(kspan));
            }
            self.expect(TokenKind::Eq, "'='")?;
            by_col = Some(self.expect_ident("compare key column")?.0);
        }
        self.expect(TokenKind::RParen, "')'")?;
        Ok(Expr {
            kind: ExprKind::Compare {
                left: Box::new(left),
                right: Box::new(right),
                by_col,
            },
            span,
        })
    }
}
