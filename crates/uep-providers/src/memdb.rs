//! In-memory relational table provider communicating natively over UEP's Provider interface.

use std::collections::{BTreeMap, HashMap};
use std::sync::RwLock;

use uep_core::ast::Effect;
use uep_core::capability::{CapabilitySpec, ParamSpec, Provider};
use uep_core::error::{ErrorCode, UepError, UepResult};
use uep_core::value::{TableData, UepType, Value};

pub struct MemDbProvider {
    tables: RwLock<HashMap<String, TableData>>,
}

impl MemDbProvider {
    pub fn new() -> Self {
        Self {
            tables: RwLock::new(HashMap::new()),
        }
    }

    pub fn seed_table(&self, name: impl Into<String>, table: TableData) {
        if let Ok(mut guard) = self.tables.write() {
            guard.insert(name.into(), table);
        }
    }
}

impl Default for MemDbProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl Provider for MemDbProvider {
    fn namespace(&self) -> &str {
        "memdb"
    }

    fn capabilities(&self) -> Vec<CapabilitySpec> {
        vec![
            CapabilitySpec {
                id: "memdb.query".to_string(),
                version: "0.1".to_string(),
                effect: Effect::Read,
                required_scope: "memdb:read".to_string(),
                params: vec![
                    ParamSpec::required("table", UepType::Text),
                    ParamSpec::optional("where", UepType::Record, Value::Record(BTreeMap::new())),
                    ParamSpec::optional("limit", UepType::Int, Value::Null),
                ],
                return_type: UepType::Table,
                idempotent: true,
                summary: "Query rows from an in-memory table with optional equality filter and limit.".to_string(),
            },
            CapabilitySpec {
                id: "memdb.tables".to_string(),
                version: "0.1".to_string(),
                effect: Effect::Read,
                required_scope: "memdb:read".to_string(),
                params: vec![],
                return_type: UepType::List(Box::new(UepType::Text)),
                idempotent: true,
                summary: "List available table names in memdb.".to_string(),
            },
            CapabilitySpec {
                id: "memdb.insert".to_string(),
                version: "0.1".to_string(),
                effect: Effect::Write,
                required_scope: "memdb:write".to_string(),
                params: vec![
                    ParamSpec::required("table", UepType::Text),
                    ParamSpec::required("row", UepType::Record),
                ],
                return_type: UepType::Record,
                idempotent: false,
                summary: "Insert a record row into a memdb table.".to_string(),
            },
            CapabilitySpec {
                id: "memdb.update".to_string(),
                version: "0.1".to_string(),
                effect: Effect::Write,
                required_scope: "memdb:write".to_string(),
                params: vec![
                    ParamSpec::required("table", UepType::Text),
                    ParamSpec::optional("where", UepType::Record, Value::Record(BTreeMap::new())),
                    ParamSpec::required("set", UepType::Record),
                ],
                return_type: UepType::Int,
                idempotent: true,
                summary: "Update matching rows in a memdb table and return count updated.".to_string(),
            },
            CapabilitySpec {
                id: "memdb.delete".to_string(),
                version: "0.1".to_string(),
                effect: Effect::Write,
                required_scope: "memdb:write".to_string(),
                params: vec![
                    ParamSpec::required("table", UepType::Text),
                    ParamSpec::required("where", UepType::Record),
                ],
                return_type: UepType::Int,
                idempotent: false,
                summary: "Delete matching rows from a memdb table and return count deleted.".to_string(),
            },
        ]
    }

    fn invoke(&self, cap_id: &str, args: BTreeMap<String, Value>) -> UepResult<Value> {
        match cap_id {
            "memdb.tables" => {
                let guard = self.tables.read().map_err(|_| {
                    UepError::new(ErrorCode::ProviderError, "memdb lock poisoned")
                })?;
                let mut names: Vec<String> = guard.keys().cloned().collect();
                names.sort();
                Ok(Value::List(names.into_iter().map(Value::Text).collect()))
            }
            "memdb.query" => {
                let table_name = args
                    .get("table")
                    .and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'table' must be Text"))?;
                let filter_map = match args.get("where") {
                    Some(Value::Record(m)) => m.clone(),
                    _ => BTreeMap::new(),
                };
                let limit = args.get("limit").and_then(Value::as_i64).map(|v| v.max(0) as usize);

                let guard = self.tables.read().map_err(|_| {
                    UepError::new(ErrorCode::ProviderError, "memdb lock poisoned")
                })?;
                let tbl = guard.get(table_name).ok_or_else(|| {
                    UepError::new(
                        ErrorCode::ProviderError,
                        format!("Table '{}' does not exist", table_name),
                    )
                })?;

                let mut matched = Vec::new();
                for row in &tbl.rows {
                    if row_matches(tbl, row, &filter_map) {
                        matched.push(row.clone());
                        if let Some(lim) = limit {
                            if matched.len() >= lim {
                                break;
                            }
                        }
                    }
                }
                Ok(Value::Table(TableData::new(tbl.columns.clone(), matched)))
            }
            "memdb.insert" => {
                let table_name = args
                    .get("table")
                    .and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'table' must be Text"))?;
                let rec = match args.get("row") {
                    Some(Value::Record(m)) => m,
                    _ => {
                        return Err(UepError::new(ErrorCode::TypeError, "'row' must be Record"))
                    }
                };
                let mut guard = self.tables.write().map_err(|_| {
                    UepError::new(ErrorCode::ProviderError, "memdb lock poisoned")
                })?;
                let tbl = guard.get_mut(table_name).ok_or_else(|| {
                    UepError::new(
                        ErrorCode::ProviderError,
                        format!("Table '{}' does not exist", table_name),
                    )
                })?;
                let row: Vec<Value> = tbl
                    .columns
                    .iter()
                    .map(|c| rec.get(c).cloned().unwrap_or(Value::Null))
                    .collect();
                let normalized = tbl.row_as_record(&row);
                tbl.rows.push(row);
                Ok(Value::Record(normalized))
            }
            "memdb.update" => {
                let table_name = args
                    .get("table")
                    .and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'table' must be Text"))?;
                let filter_map = match args.get("where") {
                    Some(Value::Record(m)) => m.clone(),
                    _ => BTreeMap::new(),
                };
                let set_map = match args.get("set") {
                    Some(Value::Record(m)) => m,
                    _ => {
                        return Err(UepError::new(ErrorCode::TypeError, "'set' must be Record"))
                    }
                };
                let mut guard = self.tables.write().map_err(|_| {
                    UepError::new(ErrorCode::ProviderError, "memdb lock poisoned")
                })?;
                let tbl = guard.get_mut(table_name).ok_or_else(|| {
                    UepError::new(
                        ErrorCode::ProviderError,
                        format!("Table '{}' does not exist", table_name),
                    )
                })?;
                let col_indices: Vec<(usize, Value)> = set_map
                    .iter()
                    .filter_map(|(k, v)| tbl.col_index(k).map(|idx| (idx, v.clone())))
                    .collect();

                let mut updated = 0i64;
                let cols_snapshot = tbl.columns.clone();
                for row in &mut tbl.rows {
                    if row_matches_cols(&cols_snapshot, row, &filter_map) {
                        for (idx, val) in &col_indices {
                            row[*idx] = val.clone();
                        }
                        updated += 1;
                    }
                }
                Ok(Value::Int(updated))
            }
            "memdb.delete" => {
                let table_name = args
                    .get("table")
                    .and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'table' must be Text"))?;
                let filter_map = match args.get("where") {
                    Some(Value::Record(m)) => m.clone(),
                    _ => {
                        return Err(UepError::new(ErrorCode::TypeError, "'where' must be Record"))
                    }
                };
                let mut guard = self.tables.write().map_err(|_| {
                    UepError::new(ErrorCode::ProviderError, "memdb lock poisoned")
                })?;
                let tbl = guard.get_mut(table_name).ok_or_else(|| {
                    UepError::new(
                        ErrorCode::ProviderError,
                        format!("Table '{}' does not exist", table_name),
                    )
                })?;
                let before = tbl.rows.len();
                let cols_snapshot = tbl.columns.clone();
                tbl.rows
                    .retain(|row| !row_matches_cols(&cols_snapshot, row, &filter_map));
                let deleted = (before - tbl.rows.len()) as i64;
                Ok(Value::Int(deleted))
            }
            other => Err(UepError::new(
                ErrorCode::ValidationError,
                format!("Unknown memdb capability '{}'", other),
            )),
        }
    }
}

fn row_matches(tbl: &TableData, row: &[Value], filter: &BTreeMap<String, Value>) -> bool {
    row_matches_cols(&tbl.columns, row, filter)
}

fn row_matches_cols(columns: &[String], row: &[Value], filter: &BTreeMap<String, Value>) -> bool {
    for (k, expected) in filter {
        let Some(idx) = columns.iter().position(|c| c == k) else {
            return false;
        };
        if row.get(idx) != Some(expected) {
            return false;
        }
    }
    true
}
