//! Strongly-typed runtime values for UEP.

use std::collections::BTreeMap;
use std::fmt;

/// Static type tag attached to references and capability contracts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UepType {
    Null,
    Bool,
    Int,
    Float,
    Text,
    Bytes,
    Record,
    Table,
    Any,
    List(Box<UepType>),
    Map(Box<UepType>),
    Ref(Box<UepType>),
}

impl UepType {
    /// Checks whether a value of `self` satisfies an expected `target` type.
    pub fn is_compatible_with(&self, target: &UepType) -> bool {
        if *target == UepType::Any || *self == UepType::Any {
            return true;
        }
        match (self, target) {
            (UepType::Int, UepType::Float) => true, // safe numeric widening
            (UepType::List(a), UepType::List(b)) => a.is_compatible_with(b),
            (UepType::Map(a), UepType::Map(b)) => a.is_compatible_with(b),
            (UepType::Ref(a), UepType::Ref(b)) => a.is_compatible_with(b),
            _ => self == target,
        }
    }

    pub fn parse_full(input: &str) -> Option<Self> {
        let s = input.trim();
        if let Some(prim) = Self::parse_name(s) {
            return Some(prim);
        }
        if let Some(inner) = s.strip_prefix("List<").and_then(|r| r.strip_suffix('>')) {
            return Some(Self::List(Box::new(Self::parse_full(inner)?)));
        }
        if let Some(inner) = s.strip_prefix("Map<").and_then(|r| r.strip_suffix('>')) {
            return Some(Self::Map(Box::new(Self::parse_full(inner)?)));
        }
        if let Some(inner) = s.strip_prefix("Ref<").and_then(|r| r.strip_suffix('>')) {
            return Some(Self::Ref(Box::new(Self::parse_full(inner)?)));
        }
        None
    }

    pub fn parse_name(name: &str) -> Option<Self> {
        match name {
            "Null" => Some(Self::Null),
            "Bool" => Some(Self::Bool),
            "Int" => Some(Self::Int),
            "Float" => Some(Self::Float),
            "Text" => Some(Self::Text),
            "Bytes" => Some(Self::Bytes),
            "Record" => Some(Self::Record),
            "Table" => Some(Self::Table),
            "Any" => Some(Self::Any),
            _ => None,
        }
    }
}

impl fmt::Display for UepType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => write!(f, "Null"),
            Self::Bool => write!(f, "Bool"),
            Self::Int => write!(f, "Int"),
            Self::Float => write!(f, "Float"),
            Self::Text => write!(f, "Text"),
            Self::Bytes => write!(f, "Bytes"),
            Self::Record => write!(f, "Record"),
            Self::Table => write!(f, "Table"),
            Self::Any => write!(f, "Any"),
            Self::List(inner) => write!(f, "List<{}>", inner),
            Self::Map(inner) => write!(f, "Map<{}>", inner),
            Self::Ref(inner) => write!(f, "Ref<{}>", inner),
        }
    }
}

/// Columnar/row table representation for deterministic transforms.
#[derive(Debug, Clone, PartialEq)]
pub struct TableData {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Value>>,
}

impl TableData {
    pub fn new(columns: Vec<String>, rows: Vec<Vec<Value>>) -> Self {
        let width = columns.len();
        let normalized = rows
            .into_iter()
            .map(|mut r| {
                r.resize(width, Value::Null);
                r
            })
            .collect();
        Self {
            columns,
            rows: normalized,
        }
    }

    pub fn try_new(columns: Vec<String>, rows: Vec<Vec<Value>>) -> crate::error::UepResult<Self> {
        let width = columns.len();
        for (idx, row) in rows.iter().enumerate() {
            if row.len() != width {
                return Err(crate::error::UepError::new(
                    crate::error::ErrorCode::ValidationError,
                    format!(
                        "Table row {} has {} cells, expected {} columns",
                        idx,
                        row.len(),
                        width
                    ),
                ));
            }
        }
        Ok(Self { columns, rows })
    }

    pub fn col_index(&self, name: &str) -> Option<usize> {
        self.columns.iter().position(|c| c == name)
    }

    pub fn row_as_record(&self, row: &[Value]) -> BTreeMap<String, Value> {
        let mut map = BTreeMap::new();
        for (idx, col) in self.columns.iter().enumerate() {
            let val = row.get(idx).cloned().unwrap_or(Value::Null);
            map.insert(col.clone(), val);
        }
        map
    }
}

/// Metadata handle returned to callers when datasets stay inside the runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefHandle {
    pub id: String,
    pub inner_type: UepType,
    pub row_count: usize,
    pub byte_size: usize,
    pub expires_in_ms: u64,
}

/// Runtime value across all UEP operations and wire codecs.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Text(String),
    Bytes(Vec<u8>),
    List(Vec<Value>),
    Record(BTreeMap<String, Value>),
    Table(TableData),
    Ref(RefHandle),
}

impl Value {
    pub fn uep_type(&self) -> UepType {
        match self {
            Self::Null => UepType::Null,
            Self::Bool(_) => UepType::Bool,
            Self::Int(_) => UepType::Int,
            Self::Float(_) => UepType::Float,
            Self::Text(_) => UepType::Text,
            Self::Bytes(_) => UepType::Bytes,
            Self::List(items) => {
                let inner = items
                    .first()
                    .map(Value::uep_type)
                    .unwrap_or(UepType::Any);
                UepType::List(Box::new(inner))
            }
            Self::Record(_) => UepType::Record,
            Self::Table(_) => UepType::Table,
            Self::Ref(handle) => UepType::Ref(Box::new(handle.inner_type.clone())),
        }
    }

    pub fn row_count(&self) -> usize {
        match self {
            Self::Table(t) => t.rows.len(),
            Self::List(items) => items.len(),
            Self::Record(_) => 1,
            Self::Null => 0,
            _ => 1,
        }
    }

    /// Approximate in-memory / serialized footprint used for budget accounting.
    pub fn estimated_bytes(&self) -> usize {
        match self {
            Self::Null => 1,
            Self::Bool(_) => 1,
            Self::Int(_) | Self::Float(_) => 8,
            Self::Text(s) => s.len() + 2,
            Self::Bytes(b) => b.len() + 4,
            Self::List(items) => {
                24 + items
                    .iter()
                    .map(|v| 24 + v.estimated_bytes())
                    .sum::<usize>()
            }
            Self::Record(map) => {
                48 + map
                    .iter()
                    .map(|(k, v)| 48 + k.len() + v.estimated_bytes())
                    .sum::<usize>()
            }
            Self::Table(t) => {
                let col_bytes: usize = t.columns.iter().map(|c| c.len() + 24).sum();
                let row_bytes: usize = t
                    .rows
                    .iter()
                    .map(|r| 24 + r.iter().map(|c| 16 + c.estimated_bytes()).sum::<usize>())
                    .sum();
                48 + col_bytes + row_bytes
            }
            Self::Ref(h) => h.id.len() + 32,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(i) => Some(*i),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Float(f) => Some(*f),
            Self::Int(i) => Some(*i as f64),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Text(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Renders a compact canonical text representation for UCTF/CLI output.
    pub fn to_compact_text(&self) -> String {
        match self {
            Self::Null => "null".to_string(),
            Self::Bool(b) => b.to_string(),
            Self::Int(i) => i.to_string(),
            Self::Float(f) => {
                if f.fract() == 0.0 {
                    format!("{:.1}", f)
                } else {
                    format!("{}", f)
                }
            }
            Self::Text(s) => format!("\"{}\"", escape_text(s)),
            Self::Bytes(b) => format!("bytes({})", b.len()),
            Self::List(items) => {
                let parts: Vec<String> = items.iter().map(Value::to_compact_text).collect();
                format!("[{}]", parts.join(", "))
            }
            Self::Record(map) => {
                let parts: Vec<String> = map
                    .iter()
                    .map(|(k, v)| format!("{}: {}", k, v.to_compact_text()))
                    .collect();
                format!("{{{}}}", parts.join(", "))
            }
            Self::Table(t) => {
                let mut out = format!("table({}; {} rows)[", t.columns.join("|"), t.rows.len());
                for (i, row) in t.rows.iter().enumerate() {
                    if i > 0 {
                        out.push_str("; ");
                    }
                    let cells: Vec<String> = row.iter().map(Value::to_compact_text).collect();
                    out.push_str(&cells.join("|"));
                }
                out.push(']');
                out
            }
            Self::Ref(h) => {
                format!(
                    "@ref(id={}, type={}, rows={}, bytes={}, ttl_ms={})",
                    h.id, h.inner_type, h.row_count, h.byte_size, h.expires_in_ms
                )
            }
        }
    }
}

pub fn escape_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(ch),
        }
    }
    out
}

/// Deterministic structural token approximation (1 token ~= 4 chars, plus punctuation splits).
/// Reported explicitly as a heuristic proxy unless measured with a model tokenizer.
pub fn approx_token_count(text: &str) -> usize {
    if text.is_empty() {
        return 0;
    }
    // Count word/number/symbol chunks, capped reasonably by char length / 4.
    let mut chunks = 0usize;
    let mut in_word = false;
    for ch in text.chars() {
        if ch.is_alphanumeric() || ch == '_' {
            if !in_word {
                chunks += 1;
                in_word = true;
            }
        } else {
            in_word = false;
            if !ch.is_whitespace() {
                chunks += 1;
            }
        }
    }
    let char_est = (text.chars().count() + 3) / 4;
    chunks.max(char_est)
}
