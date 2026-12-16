//! Sandboxed local filesystem provider confined strictly to a configured root directory.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use uep_core::ast::Effect;
use uep_core::capability::{CapabilitySpec, ParamSpec, Provider};
use uep_core::error::{ErrorCode, UepError, UepResult};
use uep_core::value::{TableData, UepType, Value};

pub struct SandboxedFsProvider {
    root: PathBuf,
}

impl SandboxedFsProvider {
    pub fn new(root: impl AsRef<Path>) -> UepResult<Self> {
        fs::create_dir_all(root.as_ref()).map_err(|e| {
            UepError::new(
                ErrorCode::ProviderError,
                format!("Failed to initialize sandbox directory: {}", e),
            )
        })?;
        let canonical = fs::canonicalize(root.as_ref()).map_err(|e| {
            UepError::new(
                ErrorCode::ProviderError,
                format!("Failed to canonicalize sandbox directory: {}", e),
            )
        })?;
        Ok(Self { root: canonical })
    }

    fn resolve_confined(&self, rel: &str, must_exist: bool) -> UepResult<PathBuf> {
        let req_path = Path::new(rel);
        if req_path.is_absolute() {
            return Err(UepError::new(
                ErrorCode::SandboxViolation,
                format!("Absolute path '{}' rejected by fs sandbox", rel),
            ));
        }
        for comp in req_path.components() {
            match comp {
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(UepError::new(
                        ErrorCode::SandboxViolation,
                        format!("Path traversal '{}' rejected by fs sandbox", rel),
                    ));
                }
                _ => {}
            }
        }
        if must_exist {
            let canon = fs::canonicalize(&self.root.join(req_path)).map_err(|e| {
                UepError::new(
                    ErrorCode::ProviderError,
                    format!("Cannot access '{}': {}", rel, e),
                )
            })?;
            if !canon.starts_with(&self.root) {
                return Err(UepError::new(
                    ErrorCode::SandboxViolation,
                    format!("Path '{}' resolves outside sandbox root", rel),
                ));
            }
            Ok(canon)
        } else {
            let components: Vec<Component<'_>> = req_path.components().collect();
            let (dir_comps, file_comp) = match components.split_last() {
                Some((Component::Normal(name), dirs)) => (dirs, name),
                _ => {
                    return Err(UepError::new(
                        ErrorCode::ValidationError,
                        "Invalid target file path",
                    ))
                }
            };
            // Walk and verify every existing prefix inside sandbox_root BEFORE creating any directory.
            let mut cur = self.root.clone();
            for comp in dir_comps {
                if let Component::Normal(seg) = comp {
                    cur = cur.join(seg);
                    if cur.exists() {
                        let canon = fs::canonicalize(&cur).map_err(|e| {
                            UepError::new(
                                ErrorCode::ProviderError,
                                format!("Cannot resolve directory '{}': {}", rel, e),
                            )
                        })?;
                        if !canon.starts_with(&self.root) {
                            return Err(UepError::new(
                                ErrorCode::SandboxViolation,
                                format!("Target '{}' escapes sandbox root via link", rel),
                            ));
                        }
                        cur = canon;
                    } else {
                        fs::create_dir(&cur).map_err(|e| {
                            UepError::new(
                                ErrorCode::ProviderError,
                                format!("Cannot create directory inside sandbox: {}", e),
                            )
                        })?;
                    }
                }
            }
            let target = cur.join(file_comp);
            if target.exists() {
                let canon = fs::canonicalize(&target).map_err(|e| {
                    UepError::new(
                        ErrorCode::ProviderError,
                        format!("Cannot resolve target '{}': {}", rel, e),
                    )
                })?;
                if !canon.starts_with(&self.root) {
                    return Err(UepError::new(
                        ErrorCode::SandboxViolation,
                        format!("Target '{}' escapes sandbox root via link", rel),
                    ));
                }
                return Ok(canon);
            }
            Ok(target)
        }
    }
}

impl Provider for SandboxedFsProvider {
    fn namespace(&self) -> &str {
        "fs"
    }

    fn capabilities(&self) -> Vec<CapabilitySpec> {
        vec![
            CapabilitySpec {
                id: "fs.list".to_string(),
                version: "0.1".to_string(),
                effect: Effect::Read,
                required_scope: "fs:read".to_string(),
                params: vec![ParamSpec::optional(
                    "dir",
                    UepType::Text,
                    Value::Text(".".to_string()),
                )],
                return_type: UepType::Table,
                idempotent: true,
                summary: "List files and subdirectories inside the sandbox directory.".to_string(),
            },
            CapabilitySpec {
                id: "fs.read_text".to_string(),
                version: "0.1".to_string(),
                effect: Effect::Read,
                required_scope: "fs:read".to_string(),
                params: vec![ParamSpec::required("path", UepType::Text)],
                return_type: UepType::Text,
                idempotent: true,
                summary: "Read a UTF-8 text file inside the sandbox directory.".to_string(),
            },
            CapabilitySpec {
                id: "fs.write_text".to_string(),
                version: "0.1".to_string(),
                effect: Effect::Write,
                required_scope: "fs:write".to_string(),
                params: vec![
                    ParamSpec::required("path", UepType::Text),
                    ParamSpec::required("content", UepType::Text),
                ],
                return_type: UepType::Int,
                idempotent: true,
                summary: "Write UTF-8 text to a file inside the sandbox directory.".to_string(),
            },
            CapabilitySpec {
                id: "fs.delete".to_string(),
                version: "0.1".to_string(),
                effect: Effect::Write,
                required_scope: "fs:write".to_string(),
                params: vec![ParamSpec::required("path", UepType::Text)],
                return_type: UepType::Bool,
                idempotent: false,
                summary: "Delete a file inside the sandbox directory.".to_string(),
            },
        ]
    }

    fn invoke(&self, cap_id: &str, args: BTreeMap<String, Value>) -> UepResult<Value> {
        match cap_id {
            "fs.list" => {
                let rel = args.get("dir").and_then(Value::as_str).unwrap_or(".");
                let target = self.resolve_confined(rel, true)?;
                let mut rows = Vec::new();
                let entries = fs::read_dir(&target).map_err(|e| {
                    UepError::new(
                        ErrorCode::ProviderError,
                        format!("Failed to list '{}': {}", rel, e),
                    )
                })?;
                for entry in entries.flatten() {
                    let meta = entry.metadata();
                    let name = entry.file_name().to_string_lossy().to_string();
                    let (kind, size) = match meta {
                        Ok(m) => (
                            if m.is_dir() { "dir" } else { "file" }.to_string(),
                            m.len() as i64,
                        ),
                        Err(_) => ("unknown".to_string(), 0),
                    };
                    rows.push(vec![
                        Value::Text(name),
                        Value::Text(kind),
                        Value::Int(size),
                    ]);
                }
                rows.sort_by(|a, b| a[0].to_compact_text().cmp(&b[0].to_compact_text()));
                Ok(Value::Table(TableData::new(
                    vec!["name".into(), "kind".into(), "size_bytes".into()],
                    rows,
                )))
            }
            "fs.read_text" => {
                let rel = args
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'path' must be Text"))?;
                let target = self.resolve_confined(rel, true)?;
                let content = fs::read_to_string(&target).map_err(|e| {
                    UepError::new(
                        ErrorCode::ProviderError,
                        format!("Failed to read '{}': {}", rel, e),
                    )
                })?;
                Ok(Value::Text(content))
            }
            "fs.write_text" => {
                let rel = args
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'path' must be Text"))?;
                let content = args
                    .get("content")
                    .and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'content' must be Text"))?;
                let target = self.resolve_confined(rel, false)?;
                fs::write(&target, content.as_bytes()).map_err(|e| {
                    UepError::new(
                        ErrorCode::ProviderError,
                        format!("Failed to write '{}': {}", rel, e),
                    )
                })?;
                Ok(Value::Int(content.len() as i64))
            }
            "fs.delete" => {
                let rel = args
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'path' must be Text"))?;
                let target = self.resolve_confined(rel, true)?;
                fs::remove_file(&target).map_err(|e| {
                    UepError::new(
                        ErrorCode::ProviderError,
                        format!("Failed to delete '{}': {}", rel, e),
                    )
                })?;
                Ok(Value::Bool(true))
            }
            other => Err(UepError::new(
                ErrorCode::ValidationError,
                format!("Unknown fs capability '{}'", other),
            )),
        }
    }
}
