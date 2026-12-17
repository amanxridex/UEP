//! Phase 8C: Incremental JSON & Operation-Contract Grammar State Machine.
//!
//! Inference-layer constrained decoding helper kept strictly outside `uep-core`.
//! Tracks parser-state transitions incrementally so token masks reject malformed syntax,
//! disallowed keys, and unauthorized operation identifiers before generation completes—while
//! leaving semantic authorization enforced independently by `uep-core` & providers.

use std::collections::BTreeSet;

/// Contract-level syntax constraints enforced token-by-token outside the protocol core.
#[derive(Debug, Clone, Default)]
pub struct GrammarContractSchema {
    pub allowed_ops: BTreeSet<String>,
    pub allowed_top_keys: BTreeSet<String>,
    pub required_top_keys: BTreeSet<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObjExpect {
    KeyOrEnd,
    Colon,
    Value,
    CommaOrEnd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArrExpect {
    ValOrEnd,
    CommaOrEnd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Container {
    Obj(ObjExpect),
    Arr(ArrExpect),
}

/// Incremental deterministic pushdown automaton validating prefixes of JSON execution calls.
#[derive(Debug, Clone)]
pub struct IncrementalJsonGrammar {
    schema: GrammarContractSchema,
    stack: Vec<Container>,
    started: bool,
    finished: bool,
    in_str: bool,
    str_is_key: bool,
    str_escape: bool,
    cur_str: String,
    prim_buf: String,
    top_keys_seen: BTreeSet<String>,
    last_top_key: Option<String>,
}

impl IncrementalJsonGrammar {
    pub fn new(schema: GrammarContractSchema) -> Self {
        Self {
            schema,
            stack: Vec::new(),
            started: false,
            finished: false,
            in_str: false,
            str_is_key: false,
            str_escape: false,
            cur_str: String::new(),
            prim_buf: String::new(),
            top_keys_seen: BTreeSet::new(),
            last_top_key: None,
        }
    }

    /// Attempts to advance the parser state over `chunk`. Returns `false` immediately on the
    /// first byte that cannot belong to a valid grammar sentence matching `schema`.
    pub fn accepts_prefix(schema: &GrammarContractSchema, full_prefix: &str) -> bool {
        let mut parser = Self::new(schema.clone());
        parser.feed(full_prefix)
    }

    pub fn is_complete_prefix(schema: &GrammarContractSchema, full_text: &str) -> bool {
        let mut parser = Self::new(schema.clone());
        parser.feed(full_text) && parser.is_complete()
    }

    pub fn is_complete(&self) -> bool {
        self.started
            && self.finished
            && !self.in_str
            && self.prim_buf.is_empty()
            && self.stack.is_empty()
            && self
                .schema
                .required_top_keys
                .is_subset(&self.top_keys_seen)
    }

    pub fn feed(&mut self, chunk: &str) -> bool {
        for ch in chunk.chars() {
            if !self.step(ch) {
                return false;
            }
        }
        true
    }

    fn flush_prim(&mut self) -> bool {
        if self.prim_buf.is_empty() {
            return true;
        }
        let valid = self.prim_buf == "true"
            || self.prim_buf == "false"
            || self.prim_buf == "null"
            || is_complete_json_number(&self.prim_buf);
        if !valid {
            return false;
        }
        self.prim_buf.clear();
        match self.stack.last_mut() {
            Some(Container::Obj(p)) => *p = ObjExpect::CommaOrEnd,
            Some(Container::Arr(p)) => *p = ArrExpect::CommaOrEnd,
            None => {}
        }
        true
    }

    pub fn step(&mut self, ch: char) -> bool {
        if self.finished {
            return ch.is_ascii_whitespace();
        }
        if !self.started {
            if ch.is_ascii_whitespace() {
                return true;
            }
            if ch == '{' {
                self.started = true;
                self.stack.push(Container::Obj(ObjExpect::KeyOrEnd));
                return true;
            }
            return false;
        }

        if self.in_str {
            if self.str_escape {
                self.str_escape = false;
                if matches!(ch, '"' | '\\' | '/' | 'b' | 'f' | 'n' | 'r' | 't' | 'u') {
                    self.cur_str.push(ch);
                    return true;
                }
                return false;
            }
            if ch == '\\' {
                self.str_escape = true;
                return true;
            }
            if ch == '"' {
                self.in_str = false;
                let completed = std::mem::take(&mut self.cur_str);
                let at_top_obj = self.stack.len() == 1;
                if self.str_is_key {
                    if at_top_obj
                        && !self.schema.allowed_top_keys.is_empty()
                        && !self.schema.allowed_top_keys.contains(&completed)
                    {
                        return false;
                    }
                    if at_top_obj {
                        self.top_keys_seen.insert(completed.clone());
                        self.last_top_key = Some(completed);
                    }
                    if let Some(Container::Obj(p)) = self.stack.last_mut() {
                        *p = ObjExpect::Colon;
                    }
                } else {
                    if at_top_obj
                        && matches!(self.last_top_key.as_deref(), Some("op") | Some("intent"))
                        && !self.schema.allowed_ops.is_empty()
                        && !self.schema.allowed_ops.contains(&completed)
                    {
                        return false;
                    }
                    match self.stack.last_mut() {
                        Some(Container::Obj(p)) => *p = ObjExpect::CommaOrEnd,
                        Some(Container::Arr(p)) => *p = ArrExpect::CommaOrEnd,
                        None => {}
                    }
                }
                return true;
            }
            if (ch as u32) < 0x20 {
                return false;
            }
            // Incremental prefix filter while decoding top-level key or `op`/`intent` value!
            let at_top_obj = self.stack.len() == 1;
            let cand = format!("{}{}", self.cur_str, ch);
            if self.str_is_key && at_top_obj && !self.schema.allowed_top_keys.is_empty() {
                if !self
                    .schema
                    .allowed_top_keys
                    .iter()
                    .any(|k| k.starts_with(&cand))
                {
                    return false;
                }
            } else if !self.str_is_key
                && at_top_obj
                && matches!(self.last_top_key.as_deref(), Some("op") | Some("intent"))
                && !self.schema.allowed_ops.is_empty()
                && !self.schema.allowed_ops.iter().any(|o| o.starts_with(&cand))
            {
                return false;
            }
            self.cur_str.push(ch);
            return true;
        }

        // Inside primitive literal (`true`, `false`, `null`, number)
        if !self.prim_buf.is_empty() {
            if is_prim_char(ch) {
                let cand = format!("{}{}", self.prim_buf, ch);
                if is_valid_prim_prefix(&cand) {
                    self.prim_buf.push(ch);
                    return true;
                }
                return false;
            }
            if !self.flush_prim() {
                return false;
            }
            // Fall through to process delimiter `ch`
        }

        if ch.is_ascii_whitespace() {
            return true;
        }

        match self.stack.last().copied() {
            Some(Container::Obj(ObjExpect::KeyOrEnd)) => {
                if ch == '}' {
                    if self.stack.len() == 1
                        && !self
                            .schema
                            .required_top_keys
                            .is_subset(&self.top_keys_seen)
                    {
                        return false;
                    }
                    self.stack.pop();
                    return self.on_container_closed();
                }
                if ch == '"' {
                    self.in_str = true;
                    self.str_is_key = true;
                    self.cur_str.clear();
                    return true;
                }
                false
            }
            Some(Container::Obj(ObjExpect::Colon)) => {
                if ch == ':' {
                    if let Some(Container::Obj(p)) = self.stack.last_mut() {
                        *p = ObjExpect::Value;
                    }
                    return true;
                }
                false
            }
            Some(Container::Obj(ObjExpect::Value)) => self.begin_value(ch),
            Some(Container::Obj(ObjExpect::CommaOrEnd)) => {
                if ch == ',' {
                    if let Some(Container::Obj(p)) = self.stack.last_mut() {
                        *p = ObjExpect::KeyOrEnd;
                    }
                    return true;
                }
                if ch == '}' {
                    if self.stack.len() == 1
                        && !self
                            .schema
                            .required_top_keys
                            .is_subset(&self.top_keys_seen)
                    {
                        return false;
                    }
                    self.stack.pop();
                    return self.on_container_closed();
                }
                false
            }
            Some(Container::Arr(ArrExpect::ValOrEnd)) => {
                if ch == ']' {
                    self.stack.pop();
                    return self.on_container_closed();
                }
                self.begin_value(ch)
            }
            Some(Container::Arr(ArrExpect::CommaOrEnd)) => {
                if ch == ',' {
                    if let Some(Container::Arr(p)) = self.stack.last_mut() {
                        *p = ArrExpect::ValOrEnd;
                    }
                    return true;
                }
                if ch == ']' {
                    self.stack.pop();
                    return self.on_container_closed();
                }
                false
            }
            None => false,
        }
    }

    fn on_container_closed(&mut self) -> bool {
        if self.stack.is_empty() {
            self.finished = true;
            return true;
        }
        match self.stack.last_mut() {
            Some(Container::Obj(p)) => *p = ObjExpect::CommaOrEnd,
            Some(Container::Arr(p)) => *p = ArrExpect::CommaOrEnd,
            None => {}
        }
        true
    }

    fn begin_value(&mut self, ch: char) -> bool {
        match ch {
            '"' => {
                self.in_str = true;
                self.str_is_key = false;
                self.cur_str.clear();
                true
            }
            '{' => {
                self.stack.push(Container::Obj(ObjExpect::KeyOrEnd));
                true
            }
            '[' => {
                self.stack.push(Container::Arr(ArrExpect::ValOrEnd));
                true
            }
            '-' | '0'..='9' | 't' | 'f' | 'n' => {
                self.prim_buf.clear();
                self.prim_buf.push(ch);
                true
            }
            _ => false,
        }
    }
}

fn is_prim_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '.' | '+' | '-')
}

fn is_valid_prim_prefix(s: &str) -> bool {
    if "true".starts_with(s) || "false".starts_with(s) || "null".starts_with(s) {
        return true;
    }
    let bytes = s.as_bytes();
    let mut i = 0;
    if bytes.get(i) == Some(&b'-') {
        i += 1;
        if i == bytes.len() {
            return true;
        }
    }
    let mut saw_digit = false;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        saw_digit = true;
        i += 1;
    }
    if i == bytes.len() {
        return saw_digit;
    }
    if bytes[i] == b'.' && saw_digit {
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        return i == bytes.len();
    }
    false
}

fn is_complete_json_number(s: &str) -> bool {
    let s = s.strip_prefix('-').unwrap_or(s);
    if s.is_empty() || s.ends_with('.') {
        return false;
    }
    let mut parts = s.split('.');
    let int_part = parts.next().unwrap_or("");
    let frac_part = parts.next();
    if parts.next().is_some() || int_part.is_empty() || !int_part.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    if let Some(fp) = frac_part {
        if fp.is_empty() || !fp.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
    }
    true
}
