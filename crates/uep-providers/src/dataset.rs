//! Structured dataset provider for large tables, catalog inspection, and cross-source joins.

use std::collections::{BTreeMap, HashMap};
use std::sync::RwLock;

use uep_core::ast::Effect;
use uep_core::capability::{CapabilitySpec, ParamSpec, Provider};
use uep_core::error::{ErrorCode, UepError, UepResult};
use uep_core::value::{TableData, UepType, Value};

pub struct DatasetProvider {
    datasets: RwLock<HashMap<String, TableData>>,
}

impl DatasetProvider {
    pub fn new() -> Self {
        Self {
            datasets: RwLock::new(HashMap::new()),
        }
    }

    pub fn register_dataset(&self, name: impl Into<String>, table: TableData) {
        if let Ok(mut guard) = self.datasets.write() {
            guard.insert(name.into(), table);
        }
    }
}

impl Default for DatasetProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl Provider for DatasetProvider {
    fn namespace(&self) -> &str {
        "ds"
    }

    fn capabilities(&self) -> Vec<CapabilitySpec> {
        vec![
            CapabilitySpec {
                id: "ds.load".to_string(),
                version: "0.1".to_string(),
                effect: Effect::Read,
                required_scope: "ds:read".to_string(),
                params: vec![ParamSpec::required("name", UepType::Text)],
                return_type: UepType::Table,
                idempotent: true,
                summary: "Load a named structured dataset as a Table.".to_string(),
            },
            CapabilitySpec {
                id: "ds.catalog".to_string(),
                version: "0.1".to_string(),
                effect: Effect::Read,
                required_scope: "ds:read".to_string(),
                params: vec![],
                return_type: UepType::Table,
                idempotent: true,
                summary: "Inspect available dataset names, row counts, and column counts.".to_string(),
            },
            CapabilitySpec {
                id: "ds.save".to_string(),
                version: "0.1".to_string(),
                effect: Effect::Write,
                required_scope: "ds:write".to_string(),
                params: vec![
                    ParamSpec::required("name", UepType::Text),
                    ParamSpec::required("data", UepType::Table),
                ],
                return_type: UepType::Int,
                idempotent: true,
                summary: "Save a Table into the structured dataset store and return row count.".to_string(),
            },
        ]
    }

    fn invoke(&self, cap_id: &str, args: BTreeMap<String, Value>) -> UepResult<Value> {
        match cap_id {
            "ds.load" => {
                let name = args
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'name' must be Text"))?;
                let guard = self.datasets.read().map_err(|_| {
                    UepError::new(ErrorCode::ProviderError, "dataset lock poisoned")
                })?;
                let tbl = guard.get(name).ok_or_else(|| {
                    UepError::new(
                        ErrorCode::ProviderError,
                        format!("Dataset '{}' not found", name),
                    )
                })?;
                Ok(Value::Table(tbl.clone()))
            }
            "ds.catalog" => {
                let guard = self.datasets.read().map_err(|_| {
                    UepError::new(ErrorCode::ProviderError, "dataset lock poisoned")
                })?;
                let mut rows: Vec<Vec<Value>> = guard
                    .iter()
                    .map(|(name, t)| {
                        vec![
                            Value::Text(name.clone()),
                            Value::Int(t.rows.len() as i64),
                            Value::Int(t.columns.len() as i64),
                        ]
                    })
                    .collect();
                rows.sort_by(|a, b| a[0].to_compact_text().cmp(&b[0].to_compact_text()));
                Ok(Value::Table(TableData::new(
                    vec!["name".into(), "rows".into(), "columns".into()],
                    rows,
                )))
            }
            "ds.save" => {
                let name = args
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'name' must be Text"))?;
                let tbl = match args.get("data") {
                    Some(Value::Table(t)) => t.clone(),
                    _ => {
                        return Err(UepError::new(ErrorCode::TypeError, "'data' must be Table"))
                    }
                };
                let count = tbl.rows.len() as i64;
                let mut guard = self.datasets.write().map_err(|_| {
                    UepError::new(ErrorCode::ProviderError, "dataset lock poisoned")
                })?;
                guard.insert(name.to_string(), tbl);
                Ok(Value::Int(count))
            }
            other => Err(UepError::new(
                ErrorCode::ValidationError,
                format!("Unknown ds capability '{}'", other),
            )),
        }
    }
}
