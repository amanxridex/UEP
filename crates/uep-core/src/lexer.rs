//! Lexer for UEP Language v0.1.

use crate::error::{ErrorCode, Span, UepError, UepResult};

#[derive(Debug, Clone, PartialEq)]
pub enum TokenKind {
    // Keywords
    Uep,
    Budget,
    In,
    Let,
    After,
    Par,
    If,
    Else,
    Try,
    Catch,
    Drop,
    Return,
    AsRef,
    Read,
    Write,
    Join,
    Compare,
    Ref,
    Null,
    True,
    False,
    Contains,

    // Identifiers and Literals
    Ident(String),
    Int(i64),
    Float(f64),
    Str(String),

    // Operators & Punctuation
    EqEq,     // ==
    BangEq,   // !=
    LtEq,     // <=
    GtEq,     // >=
    AndAnd,   // &&
    OrOr,     // ||
    Pipe,     // |
    Question, // ?
    Lt,       // <
    Gt,       // >
    Plus,     // +
    Minus,    // -
    Star,     // *
    Slash,    // /
    Percent,  // %
    Bang,     // !
    Eq,       // =
    Colon,    // :
    Comma,    // ,
    Dot,      // .
    Semi,     // ;
    LParen,   // (
    RParen,   // )
    LBrace,   // {
    RBrace,   // }
    LBracket, // [
    RBracket, // ]

    Eof,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}

pub const MAX_SCRIPT_BYTES: usize = 1_048_576;
pub const MAX_TOKENS: usize = 100_000;

pub fn tokenize(input: &str) -> UepResult<Vec<Token>> {
    if input.len() > MAX_SCRIPT_BYTES {
        return Err(UepError::new(
            ErrorCode::LexError,
            format!(
                "Script size {} bytes exceeds maximum {} bytes",
                input.len(),
                MAX_SCRIPT_BYTES
            ),
        ));
    }
    let mut tokens = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut col = 1usize;

    while i < chars.len() {
        let ch = chars[i];
        let span = Span::new(line, col, i);

        // Whitespace
        if ch.is_whitespace() {
            if ch == '\n' {
                line += 1;
                col = 1;
            } else {
                col += 1;
            }
            i += 1;
            continue;
        }

        // Comments (# ...)
        if ch == '#' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
                col += 1;
            }
            continue;
        }

        // String literal
        if ch == '"' {
            i += 1;
            col += 1;
            let mut s = String::new();
            let mut closed = false;
            while i < chars.len() {
                let c = chars[i];
                if c == '"' {
                    i += 1;
                    col += 1;
                    closed = true;
                    break;
                }
                if c == '\\' {
                    i += 1;
                    col += 1;
                    if i >= chars.len() {
                        return Err(
                            UepError::new(ErrorCode::LexError, "Unterminated escape sequence")
                                .with_span(span),
                        );
                    }
                    let esc = chars[i];
                    match esc {
                        '"' => s.push('"'),
                        '\\' => s.push('\\'),
                        'n' => s.push('\n'),
                        'r' => s.push('\r'),
                        't' => s.push('\t'),
                        other => {
                            return Err(UepError::new(
                                ErrorCode::LexError,
                                format!("Unsupported escape '\\{}'", other),
                            )
                            .with_span(Span::new(line, col, i)))
                        }
                    }
                    i += 1;
                    col += 1;
                } else {
                    if c == '\n' {
                        line += 1;
                        col = 1;
                    } else {
                        col += 1;
                    }
                    s.push(c);
                    i += 1;
                }
            }
            if !closed {
                return Err(
                    UepError::new(ErrorCode::LexError, "Unterminated string literal")
                        .with_span(span),
                );
            }
            tokens.push(Token {
                kind: TokenKind::Str(s),
                span,
            });
            continue;
        }

        // Number literal (int or float)
        if ch.is_ascii_digit() {
            let start = i;
            while i < chars.len() && chars[i].is_ascii_digit() {
                i += 1;
                col += 1;
            }
            let mut is_float = false;
            if i + 1 < chars.len() && chars[i] == '.' && chars[i + 1].is_ascii_digit() {
                is_float = true;
                i += 1;
                col += 1;
                while i < chars.len() && chars[i].is_ascii_digit() {
                    i += 1;
                    col += 1;
                }
            }
            let raw: String = chars[start..i].iter().collect();
            if is_float {
                let val: f64 = raw.parse().map_err(|_| {
                    UepError::new(ErrorCode::LexError, format!("Invalid float '{}'", raw))
                        .with_span(span)
                })?;
                tokens.push(Token {
                    kind: TokenKind::Float(val),
                    span,
                });
            } else {
                let val: i64 = raw.parse().map_err(|_| {
                    UepError::new(ErrorCode::LexError, format!("Invalid integer '{}'", raw))
                        .with_span(span)
                })?;
                tokens.push(Token {
                    kind: TokenKind::Int(val),
                    span,
                });
            }
            continue;
        }

        // Identifier or keyword
        if ch.is_ascii_alphabetic() || ch == '_' {
            let start = i;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
                col += 1;
            }
            let word: String = chars[start..i].iter().collect();
            let kind = match word.as_str() {
                "uep" => TokenKind::Uep,
                "budget" => TokenKind::Budget,
                "in" => TokenKind::In,
                "let" => TokenKind::Let,
                "after" => TokenKind::After,
                "par" => TokenKind::Par,
                "if" => TokenKind::If,
                "else" => TokenKind::Else,
                "try" => TokenKind::Try,
                "catch" => TokenKind::Catch,
                "drop" => TokenKind::Drop,
                "return" => TokenKind::Return,
                "as_ref" => TokenKind::AsRef,
                "read" => TokenKind::Read,
                "write" => TokenKind::Write,
                "join" => TokenKind::Join,
                "compare" => TokenKind::Compare,
                "ref" => TokenKind::Ref,
                "null" => TokenKind::Null,
                "true" => TokenKind::True,
                "false" => TokenKind::False,
                "contains" => TokenKind::Contains,
                _ => TokenKind::Ident(word),
            };
            tokens.push(Token { kind, span });
            continue;
        }

        // Two-character operators
        if i + 1 < chars.len() {
            let two: String = chars[i..i + 2].iter().collect();
            let maybe_two = match two.as_str() {
                "==" => Some(TokenKind::EqEq),
                "!=" => Some(TokenKind::BangEq),
                "<=" => Some(TokenKind::LtEq),
                ">=" => Some(TokenKind::GtEq),
                "&&" => Some(TokenKind::AndAnd),
                "||" => Some(TokenKind::OrOr),
                _ => None,
            };
            if let Some(kind) = maybe_two {
                tokens.push(Token { kind, span });
                i += 2;
                col += 2;
                continue;
            }
        }

        // Single-character operators
        let single = match ch {
            '|' => TokenKind::Pipe,
            '?' => TokenKind::Question,
            '<' => TokenKind::Lt,
            '>' => TokenKind::Gt,
            '+' => TokenKind::Plus,
            '-' => TokenKind::Minus,
            '*' => TokenKind::Star,
            '/' => TokenKind::Slash,
            '%' => TokenKind::Percent,
            '!' => TokenKind::Bang,
            '=' => TokenKind::Eq,
            ':' => TokenKind::Colon,
            ',' => TokenKind::Comma,
            '.' => TokenKind::Dot,
            ';' => TokenKind::Semi,
            '(' => TokenKind::LParen,
            ')' => TokenKind::RParen,
            '{' => TokenKind::LBrace,
            '}' => TokenKind::RBrace,
            '[' => TokenKind::LBracket,
            ']' => TokenKind::RBracket,
            other => {
                return Err(UepError::new(
                    ErrorCode::LexError,
                    format!("Unexpected character '{}'", other),
                )
                .with_span(span))
            }
        };
        tokens.push(Token { kind: single, span });
        if tokens.len() >= MAX_TOKENS {
            return Err(UepError::new(
                ErrorCode::LexError,
                format!("Token count exceeded maximum {}", MAX_TOKENS),
            )
            .with_span(span));
        }
        i += 1;
        col += 1;
    }

    tokens.push(Token {
        kind: TokenKind::Eof,
        span: Span::new(line, col, i),
    });
    Ok(tokens)
}
