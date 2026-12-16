//! Structured error system for UEP.

use std::fmt;

/// Source span inside a UEP script.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub line: usize,
    pub column: usize,
    pub offset: usize,
}

impl Span {
    pub fn new(line: usize, column: usize, offset: usize) -> Self {
        Self {
            line,
            column,
            offset,
        }
    }
}

/// Canonical UEP error codes defined in SPECIFICATION.md.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    MalformedFrame,
    UnsupportedVersion,
    LexError,
    ParseError,
    TypeError,
    ValidationError,
    Unauthenticated,
    PermissionDenied,
    ReferenceNotFound,
    DowngradeRejected,
    CryptographicError,
    ReplayDetected,
    BudgetExceeded,
    Cancelled,
    Timeout,
    ProviderError,
    SandboxViolation,
}

impl ErrorCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::MalformedFrame => "UEP-E100",
            Self::UnsupportedVersion => "UEP-E101",
            Self::LexError => "UEP-E200",
            Self::ParseError => "UEP-E201",
            Self::TypeError => "UEP-E202",
            Self::ValidationError => "UEP-E203",
            Self::Unauthenticated => "UEP-E300",
            Self::PermissionDenied => "UEP-E301",
            Self::ReferenceNotFound => "UEP-E302",
            Self::DowngradeRejected => "UEP-E303",
            Self::CryptographicError => "UEP-E304",
            Self::ReplayDetected => "UEP-E305",
            Self::BudgetExceeded => "UEP-E401",
            Self::Cancelled => "UEP-E402",
            Self::Timeout => "UEP-E403",
            Self::ProviderError => "UEP-E500",
            Self::SandboxViolation => "UEP-E501",
        }
    }

    pub fn category(&self) -> &'static str {
        match self {
            Self::MalformedFrame | Self::UnsupportedVersion => "protocol",
            Self::LexError | Self::ParseError | Self::TypeError | Self::ValidationError => "compile",
            Self::Unauthenticated
            | Self::PermissionDenied
            | Self::ReferenceNotFound
            | Self::DowngradeRejected
            | Self::CryptographicError
            | Self::ReplayDetected => "security",
            Self::BudgetExceeded | Self::Cancelled | Self::Timeout => "budget",
            Self::ProviderError | Self::SandboxViolation => "provider",
        }
    }
}

/// Structured UEP error carried across runtime stages and wire responses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UepError {
    pub code: ErrorCode,
    pub message: String,
    pub node_id: Option<String>,
    pub span: Option<Span>,
    pub retryable: bool,
}

impl UepError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        let retryable = matches!(code, ErrorCode::Cancelled | ErrorCode::Timeout);
        Self {
            code,
            message: message.into(),
            node_id: None,
            span: None,
            retryable,
        }
    }

    pub fn with_span(mut self, span: Span) -> Self {
        self.span = Some(span);
        self
    }

    pub fn with_node(mut self, node_id: impl Into<String>) -> Self {
        self.node_id = Some(node_id.into());
        self
    }

    pub fn with_retryable(mut self, retryable: bool) -> Self {
        self.retryable = retryable;
        self
    }
}

impl fmt::Display for UepError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.code.as_str(), self.message)?;
        if let Some(span) = self.span {
            write!(f, " (line {}, col {})", span.line, span.column)?;
        }
        if let Some(node) = &self.node_id {
            write!(f, " [node: {}]", node)?;
        }
        Ok(())
    }
}

impl std::error::Error for UepError {}

pub type UepResult<T> = Result<T, UepError>;
