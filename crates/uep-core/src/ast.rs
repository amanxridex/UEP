//! Abstract Syntax Tree for UEP Language v0.1.

use crate::error::Span;
use crate::value::UepType;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Effect {
    Read,
    Write,
}

#[derive(Debug, Clone, PartialEq)]
pub struct BudgetAst {
    pub tokens: Option<u64>,
    pub ops: Option<u64>,
    pub ms: Option<u64>,
    pub bytes: Option<u64>,
    pub rows: Option<u64>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct InputDecl {
    pub name: String,
    pub ty: UepType,
    pub default: Option<Expr>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Program {
    pub version: Option<f64>,
    pub budget: Option<BudgetAst>,
    pub inputs: Vec<InputDecl>,
    pub statements: Vec<Stmt>,
    pub return_stmt: Option<ReturnStmt>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ReturnStmt {
    pub expr: Expr,
    pub as_ref: bool,
    pub ttl_secs: Option<u64>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Stmt {
    Binding {
        name: String,
        ty: Option<UepType>,
        after: Vec<String>,
        expr: Expr,
        span: Span,
    },
    Par {
        statements: Vec<Stmt>,
        span: Span,
    },
    If {
        cond: Expr,
        then_body: Vec<Stmt>,
        then_return: Option<ReturnStmt>,
        else_body: Vec<Stmt>,
        else_return: Option<ReturnStmt>,
        span: Span,
    },
    Try {
        try_body: Vec<Stmt>,
        try_return: Option<ReturnStmt>,
        catch_var: String,
        catch_body: Vec<Stmt>,
        catch_return: Option<ReturnStmt>,
        span: Span,
    },
    Drop {
        target: Expr,
        span: Span,
    },
    Expr {
        expr: Expr,
        span: Span,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct Expr {
    pub kind: ExprKind,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ExprKind {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    List(Vec<Expr>),
    Record(Vec<(String, Expr)>),
    Ident(String),
    FieldAccess {
        target: Box<Expr>,
        field: String,
    },
    Unary {
        op: UnOp,
        expr: Box<Expr>,
    },
    Binary {
        op: BinOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    Fallback {
        primary: Box<Expr>,
        fallback: Box<Expr>,
    },
    Pipe {
        input: Box<Expr>,
        op: PipeOp,
    },
    ProviderCall {
        effect: Effect,
        cap_id: String,
        args: Vec<(String, Expr)>,
    },
    Join {
        left: Box<Expr>,
        right: Box<Expr>,
        left_alias: String,
        left_col: String,
        right_alias: String,
        right_col: String,
        kind: JoinKind,
    },
    Compare {
        left: Box<Expr>,
        right: Box<Expr>,
        by_col: Option<String>,
    },
    RefLookup {
        id: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinKind {
    Inner,
    Left,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnOp {
    Neg,
    Not,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Or,
    And,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Contains,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
}

#[derive(Debug, Clone, PartialEq)]
pub enum PipeOp {
    Filter(Box<Expr>),
    Select(Vec<String>),
    Sort(Vec<SortItem>),
    Group(Vec<String>),
    Agg(Vec<AggItem>),
    Limit(usize),
    Offset(usize),
    Count,
    Keep { ttl_secs: Option<u64> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SortItem {
    pub column: String,
    pub descending: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AggItem {
    pub alias: String,
    pub func: AggFn,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AggFn {
    Count,
    Sum(String),
    Avg(String),
    Min(String),
    Max(String),
}
