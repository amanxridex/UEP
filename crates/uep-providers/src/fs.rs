//! Hardened local filesystem and document provider strictly confined to a configured root directory.
//!
//! Phase 4D additions:
//! - Symlink, NTFS junction, and Windows reparse-point rejection on every path segment BEFORE canonicalization.
//! - Post-open handle metadata verification (`open_verified_read`) to mitigate TOCTOU path-swap races.
//! - Recursive discovery, stat/SHA-384 version fingerprinting, deterministic content indexing & search,
//!   chunked range streaming reads, structured extraction, incremental optimistic-CAS updates, and compact doc refs.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::UNIX_EPOCH;

use uep_core::ast::Effect;
use uep_core::capability::{CapabilitySpec, ParamSpec, Provider};
use uep_core::error::{ErrorCode, UepError, UepResult};
use uep_core::quantum::sha384_commit;
use uep_core::value::{TableData, UepType, Value};

const MAX_READ_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_CHUNK_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone)]
struct IndexedDoc {
    rel_path: String,
    size_bytes: i64,
    sha384_hex: String,
    lines: Vec<String>,
    tokens: BTreeSet<String>,
}

pub struct SandboxedFsProvider {
    root: PathBuf,
    index: Arc<RwLock<BTreeMap<String, IndexedDoc>>>,
}

impl SandboxedFsProvider {
    pub fn new(root: impl AsRef<Path>) -> UepResult<Self> {
        fs::create_dir_all(root.as_ref()).map_err(|e| {
            UepError::new(
                ErrorCode::ProviderError,
                format!("Failed to initialize sandbox directory: {}", e),
            )
        })?;
        Self::reject_reparse_or_symlink(root.as_ref(), "sandbox_root")?;
        let canonical = fs::canonicalize(root.as_ref()).map_err(|e| {
            UepError::new(
                ErrorCode::ProviderError,
                format!("Failed to canonicalize sandbox directory: {}", e),
            )
        })?;
        Ok(Self {
            root: canonical,
            index: Arc::new(RwLock::new(BTreeMap::new())),
        })
    }

    fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
        if meta.file_type().is_symlink() {
            return true;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return true;
            }
        }
        false
    }

    fn reject_reparse_or_symlink(path: &Path, label: &str) -> UepResult<()> {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if Self::is_reparse_or_symlink(&meta) {
                    return Err(UepError::new(
                        ErrorCode::SandboxViolation,
                        format!(
                            "Symlink/junction/reparse-point '{}' rejected by fs sandbox",
                            label
                        ),
                    ));
                }
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(UepError::new(
                ErrorCode::ProviderError,
                format!("Failed inspecting metadata for '{}': {}", label, e),
            )),
        }
    }

    fn validate_relative_components<'a>(rel: &'a str) -> UepResult<Vec<Component<'a>>> {
        let req_path = Path::new(rel);
        if req_path.is_absolute() {
            return Err(UepError::new(
                ErrorCode::SandboxViolation,
                format!("Absolute path '{}' rejected by fs sandbox", rel),
            ));
        }
        let mut out = Vec::new();
        for comp in req_path.components() {
            match comp {
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(UepError::new(
                        ErrorCode::SandboxViolation,
                        format!("Path traversal '{}' rejected by fs sandbox", rel),
                    ));
                }
                c => out.push(c),
            }
        }
        Ok(out)
    }

    fn resolve_confined(&self, rel: &str, must_exist: bool) -> UepResult<PathBuf> {
        let components = Self::validate_relative_components(rel)?;

        // Check every existing path prefix for symlinks / junctions / reparse points BEFORE resolving.
        let mut prefix = self.root.clone();
        for comp in &components {
            if let Component::Normal(seg) = comp {
                prefix = prefix.join(seg);
                Self::reject_reparse_or_symlink(&prefix, rel)?;
            }
        }

        if must_exist {
            let req_path = Path::new(rel);
            let canon = fs::canonicalize(self.root.join(req_path)).map_err(|e| {
                UepError::new(
                    ErrorCode::ProviderError,
                    format!("Cannot access '{}': {}", rel, e),
                )
            })?;
            Self::reject_reparse_or_symlink(&canon, rel)?;
            if !canon.starts_with(&self.root) {
                return Err(UepError::new(
                    ErrorCode::SandboxViolation,
                    format!("Path '{}' resolves outside sandbox root", rel),
                ));
            }
            Ok(canon)
        } else {
            let (dir_comps, file_comp) = match components.split_last() {
                Some((Component::Normal(name), dirs)) => (dirs, name),
                _ => {
                    return Err(UepError::new(
                        ErrorCode::ValidationError,
                        "Invalid target file path",
                    ))
                }
            };
            let mut cur = self.root.clone();
            for comp in dir_comps {
                if let Component::Normal(seg) = comp {
                    cur = cur.join(seg);
                    Self::reject_reparse_or_symlink(&cur, rel)?;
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
            Self::reject_reparse_or_symlink(&target, rel)?;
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

    /// Opens an existing file and performs post-open metadata + re-canonicalization checks
    /// on the opened handle to mitigate TOCTOU symlink-swap race windows.
    fn open_verified_read(&self, rel: &str) -> UepResult<(File, fs::Metadata, PathBuf)> {
        let target = self.resolve_confined(rel, true)?;
        let pre_meta = fs::symlink_metadata(&target).map_err(|e| {
            UepError::new(ErrorCode::ProviderError, format!("Stat '{}' failed: {}", rel, e))
        })?;
        if Self::is_reparse_or_symlink(&pre_meta) || pre_meta.is_dir() {
            return Err(UepError::new(
                ErrorCode::SandboxViolation,
                format!("Refusing non-regular or linked file '{}'", rel),
            ));
        }

        let file = OpenOptions::new().read(true).open(&target).map_err(|e| {
            UepError::new(ErrorCode::ProviderError, format!("Failed opening '{}': {}", rel, e))
        })?;
        let handle_meta = file.metadata().map_err(|e| {
            UepError::new(ErrorCode::ProviderError, format!("Handle metadata '{}' failed: {}", rel, e))
        })?;
        if Self::is_reparse_or_symlink(&handle_meta) || !handle_meta.is_file() {
            return Err(UepError::new(
                ErrorCode::SandboxViolation,
                format!("Opened handle for '{}' is not a regular sandboxed file", rel),
            ));
        }
        if handle_meta.len() != pre_meta.len() {
            return Err(UepError::new(
                ErrorCode::SandboxViolation,
                format!("Concurrent file mutation detected during open of '{}'", rel),
            ));
        }
        // Re-verify canonical target post-open hasn't shifted outside sandbox
        let post_canon = fs::canonicalize(&target).map_err(|e| {
            UepError::new(ErrorCode::SandboxViolation, format!("Post-open canonical check failed: {}", e))
        })?;
        if post_canon != target || !post_canon.starts_with(&self.root) {
            return Err(UepError::new(
                ErrorCode::SandboxViolation,
                format!("TOCTOU path deviation detected for '{}'", rel),
            ));
        }
        Ok((file, handle_meta, target))
    }

    fn sha384_hex(bytes: &[u8]) -> String {
        let d = sha384_commit(b"UEP-FS-DOC-V1", &[bytes]);
        d.iter().map(|b| format!("{:02x}", b)).collect()
    }

    fn walk_files(
        &self,
        dir: &Path,
        rel_prefix: &str,
        ext_filter: Option<&str>,
        max_depth: usize,
        depth: usize,
        out: &mut Vec<(String, bool, i64, i64)>,
    ) -> UepResult<()> {
        if depth > max_depth {
            return Ok(());
        }
        let entries = fs::read_dir(dir).map_err(|e| {
            UepError::new(ErrorCode::ProviderError, format!("Directory read failed: {}", e))
        })?;
        for entry in entries.flatten() {
            let p = entry.path();
            if Self::reject_reparse_or_symlink(&p, rel_prefix).is_err() {
                continue; // skip symlinks/junctions safely during traversal
            }
            let name = entry.file_name().to_string_lossy().to_string();
            let rel = if rel_prefix.is_empty() || rel_prefix == "." {
                name.clone()
            } else {
                format!("{}/{}", rel_prefix, name)
            };
            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.is_dir() {
                out.push((rel.clone(), true, 0, Self::mtime_secs(&meta)));
                self.walk_files(&p, &rel, ext_filter, max_depth, depth + 1, out)?;
            } else {
                if let Some(ext) = ext_filter {
                    if !ext.is_empty() && !rel.ends_with(ext) {
                        continue;
                    }
                }
                out.push((rel, false, meta.len() as i64, Self::mtime_secs(&meta)));
            }
        }
        Ok(())
    }

    fn mtime_secs(meta: &fs::Metadata) -> i64 {
        meta.modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }

    fn index_directory(&self, rel_dir: &str) -> UepResult<(usize, usize)> {
        let base = self.resolve_confined(rel_dir, true)?;
        let mut entries = Vec::new();
        self.walk_files(&base, if rel_dir == "." { "" } else { rel_dir }, None, 16, 0, &mut entries)?;
        let mut docs = BTreeMap::new();
        let mut total_tokens = 0usize;
        for (rel, is_dir, size, _) in entries {
            if is_dir || size as u64 > MAX_READ_FILE_BYTES {
                continue;
            }
            if let Ok((mut f, _, _)) = self.open_verified_read(&rel) {
                let mut raw = Vec::new();
                if f.read_to_end(&mut raw).is_ok() {
                    if let Ok(text) = String::from_utf8(raw.clone()) {
                        let sha = Self::sha384_hex(&raw);
                        let lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
                        let mut tokens = BTreeSet::new();
                        for tok in text
                            .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-')
                            .filter(|s| s.len() >= 2)
                        {
                            tokens.insert(tok.to_ascii_lowercase());
                        }
                        total_tokens += tokens.len();
                        docs.insert(
                            rel.clone(),
                            IndexedDoc {
                                rel_path: rel,
                                size_bytes: size,
                                sha384_hex: sha,
                                lines,
                                tokens,
                            },
                        );
                    }
                }
            }
        }
        let doc_count = docs.len();
        if let Ok(mut guard) = self.index.write() {
            *guard = docs;
        }
        Ok((doc_count, total_tokens))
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
                version: "0.2".to_string(),
                effect: Effect::Read,
                required_scope: "fs:read".to_string(),
                params: vec![ParamSpec::optional("dir", UepType::Text, Value::Text(".".into()))],
                return_type: UepType::Table,
                idempotent: true,
                summary: "List files and subdirectories inside the sandbox directory.".to_string(),
            },
            CapabilitySpec {
                id: "fs.discover".to_string(),
                version: "0.2".to_string(),
                effect: Effect::Read,
                required_scope: "fs:read".to_string(),
                params: vec![
                    ParamSpec::optional("dir", UepType::Text, Value::Text(".".into())),
                    ParamSpec::optional("ext", UepType::Text, Value::Text("".into())),
                    ParamSpec::optional("max_depth", UepType::Int, Value::Int(8)),
                ],
                return_type: UepType::Table,
                idempotent: true,
                summary: "Recursively discover sandboxed files/directories with extension and depth bounds.".to_string(),
            },
            CapabilitySpec {
                id: "fs.stat".to_string(),
                version: "0.2".to_string(),
                effect: Effect::Read,
                required_scope: "fs:read".to_string(),
                params: vec![ParamSpec::required("path", UepType::Text)],
                return_type: UepType::Record,
                idempotent: true,
                summary: "Retrieve file metadata and SHA-384 version fingerprint without transferring file body.".to_string(),
            },
            CapabilitySpec {
                id: "fs.read_text".to_string(),
                version: "0.2".to_string(),
                effect: Effect::Read,
                required_scope: "fs:read".to_string(),
                params: vec![ParamSpec::required("path", UepType::Text)],
                return_type: UepType::Text,
                idempotent: true,
                summary: "Read a UTF-8 text file safely inside the sandbox with TOCTOU verification.".to_string(),
            },
            CapabilitySpec {
                id: "fs.read_chunk".to_string(),
                version: "0.2".to_string(),
                effect: Effect::Read,
                required_scope: "fs:read".to_string(),
                params: vec![
                    ParamSpec::required("path", UepType::Text),
                    ParamSpec::optional("offset", UepType::Int, Value::Int(0)),
                    ParamSpec::optional("max_bytes", UepType::Int, Value::Int(4096)),
                ],
                return_type: UepType::Record,
                idempotent: true,
                summary: "Stream a bounded byte range from a large file using offset and max_bytes.".to_string(),
            },
            CapabilitySpec {
                id: "fs.index".to_string(),
                version: "0.2".to_string(),
                effect: Effect::Read,
                required_scope: "fs:read".to_string(),
                params: vec![ParamSpec::optional("dir", UepType::Text, Value::Text(".".into()))],
                return_type: UepType::Record,
                idempotent: true,
                summary: "Build or refresh the deterministic document keyword index inside the sandbox.".to_string(),
            },
            CapabilitySpec {
                id: "fs.search".to_string(),
                version: "0.2".to_string(),
                effect: Effect::Read,
                required_scope: "fs:read".to_string(),
                params: vec![
                    ParamSpec::required("query", UepType::Text),
                    ParamSpec::optional("limit", UepType::Int, Value::Int(50)),
                ],
                return_type: UepType::Table,
                idempotent: true,
                summary: "Search indexed sandbox documents for matching keywords/phrases and line numbers.".to_string(),
            },
            CapabilitySpec {
                id: "fs.extract".to_string(),
                version: "0.2".to_string(),
                effect: Effect::Read,
                required_scope: "fs:read".to_string(),
                params: vec![ParamSpec::required("path", UepType::Text)],
                return_type: UepType::Table,
                idempotent: true,
                summary: "Extract structured headings, key-value properties, or summary sections from a document.".to_string(),
            },
            CapabilitySpec {
                id: "fs.doc_ref".to_string(),
                version: "0.2".to_string(),
                effect: Effect::Read,
                required_scope: "fs:read".to_string(),
                params: vec![ParamSpec::required("path", UepType::Text)],
                return_type: UepType::Record,
                idempotent: true,
                summary: "Create a compact content-addressed persistent document snapshot descriptor.".to_string(),
            },
            CapabilitySpec {
                id: "fs.write_text".to_string(),
                version: "0.2".to_string(),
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
                id: "fs.patch_incremental".to_string(),
                version: "0.2".to_string(),
                effect: Effect::Write,
                required_scope: "fs:write".to_string(),
                params: vec![
                    ParamSpec::required("path", UepType::Text),
                    ParamSpec::required("expected_sha384", UepType::Text),
                    ParamSpec::required("append_text", UepType::Text),
                ],
                return_type: UepType::Record,
                idempotent: false,
                summary: "Optimistic CAS incremental document append guarded by expected SHA-384 digest.".to_string(),
            },
            CapabilitySpec {
                id: "fs.delete".to_string(),
                version: "0.2".to_string(),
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
                    UepError::new(ErrorCode::ProviderError, format!("Failed to list '{}': {}", rel, e))
                })?;
                for entry in entries.flatten() {
                    if Self::reject_reparse_or_symlink(&entry.path(), rel).is_err() {
                        continue;
                    }
                    let meta = entry.metadata();
                    let name = entry.file_name().to_string_lossy().to_string();
                    let (kind, size) = match meta {
                        Ok(m) => (if m.is_dir() { "dir" } else { "file" }.to_string(), m.len() as i64),
                        Err(_) => ("unknown".to_string(), 0),
                    };
                    rows.push(vec![Value::Text(name), Value::Text(kind), Value::Int(size)]);
                }
                rows.sort_by(|a, b| a[0].to_compact_text().cmp(&b[0].to_compact_text()));
                Ok(Value::Table(TableData::new(
                    vec!["name".into(), "kind".into(), "size_bytes".into()],
                    rows,
                )))
            }
            "fs.discover" => {
                let rel = args.get("dir").and_then(Value::as_str).unwrap_or(".");
                let ext = args.get("ext").and_then(Value::as_str).filter(|s| !s.is_empty());
                let max_depth = args.get("max_depth").and_then(Value::as_i64).unwrap_or(8).max(0) as usize;
                let base = self.resolve_confined(rel, true)?;
                let mut items = Vec::new();
                self.walk_files(&base, if rel == "." { "" } else { rel }, ext, max_depth, 0, &mut items)?;
                items.sort_by(|a, b| a.0.cmp(&b.0));
                let rows = items
                    .into_iter()
                    .map(|(p, is_dir, sz, mtime)| {
                        vec![
                            Value::Text(p),
                            Value::Text(if is_dir { "dir" } else { "file" }.into()),
                            Value::Int(sz),
                            Value::Int(mtime),
                        ]
                    })
                    .collect();
                Ok(Value::Table(TableData::new(
                    vec!["path".into(), "kind".into(), "size_bytes".into(), "mtime_unix".into()],
                    rows,
                )))
            }
            "fs.stat" => {
                let rel = args
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'path' must be Text"))?;
                let (mut file, meta, _) = self.open_verified_read(rel)?;
                if meta.len() > MAX_READ_FILE_BYTES {
                    return Err(UepError::new(ErrorCode::BudgetExceeded, "File exceeds 16 MiB stat digest limit"));
                }
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes).map_err(|e| {
                    UepError::new(ErrorCode::ProviderError, format!("Stat read '{}': {}", rel, e))
                })?;
                let sha = Self::sha384_hex(&bytes);
                let lines = bytes.iter().filter(|&&b| b == b'\n').count() as i64 + i64::from(!bytes.is_empty());
                let mut rec = BTreeMap::new();
                rec.insert("path".into(), Value::Text(rel.into()));
                rec.insert("size_bytes".into(), Value::Int(meta.len() as i64));
                rec.insert("mtime_unix".into(), Value::Int(Self::mtime_secs(&meta)));
                rec.insert("sha384".into(), Value::Text(sha));
                rec.insert("lines".into(), Value::Int(lines));
                Ok(Value::Record(rec))
            }
            "fs.read_text" => {
                let rel = args
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'path' must be Text"))?;
                let (mut file, meta, _) = self.open_verified_read(rel)?;
                if meta.len() > MAX_READ_FILE_BYTES {
                    return Err(UepError::new(
                        ErrorCode::BudgetExceeded,
                        format!("File '{}' ({} bytes) exceeds max read budget; use fs.read_chunk", rel, meta.len()),
                    ));
                }
                let mut content = String::new();
                file.read_to_string(&mut content).map_err(|e| {
                    UepError::new(ErrorCode::ProviderError, format!("Failed to read '{}': {}", rel, e))
                })?;
                Ok(Value::Text(content))
            }
            "fs.read_chunk" => {
                let rel = args
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'path' must be Text"))?;
                let offset = args.get("offset").and_then(Value::as_i64).unwrap_or(0).max(0) as u64;
                let max_bytes = (args.get("max_bytes").and_then(Value::as_i64).unwrap_or(4096).max(1) as usize)
                    .min(MAX_CHUNK_BYTES);
                let (mut file, meta, _) = self.open_verified_read(rel)?;
                let total = meta.len();
                let mut buf = vec![0u8; max_bytes];
                let n = if offset >= total {
                    0
                } else {
                    file.seek(SeekFrom::Start(offset)).map_err(|e| {
                        UepError::new(ErrorCode::ProviderError, format!("Seek failed: {}", e))
                    })?;
                    file.read(&mut buf).map_err(|e| {
                        UepError::new(ErrorCode::ProviderError, format!("Chunk read failed: {}", e))
                    })?
                };
                buf.truncate(n);
                let chunk_sha = Self::sha384_hex(&buf);
                let text = String::from_utf8_lossy(&buf).to_string();
                let mut rec = BTreeMap::new();
                rec.insert("path".into(), Value::Text(rel.into()));
                rec.insert("offset".into(), Value::Int(offset as i64));
                rec.insert("bytes_read".into(), Value::Int(n as i64));
                rec.insert("total_bytes".into(), Value::Int(total as i64));
                rec.insert("eof".into(), Value::Bool(offset + n as u64 >= total));
                rec.insert("chunk_sha384_prefix".into(), Value::Text(chunk_sha[..16].to_string()));
                rec.insert("chunk".into(), Value::Text(text));
                Ok(Value::Record(rec))
            }
            "fs.index" => {
                let dir = args.get("dir").and_then(Value::as_str).unwrap_or(".");
                let (docs, terms) = self.index_directory(dir)?;
                let mut rec = BTreeMap::new();
                rec.insert("indexed_docs".into(), Value::Int(docs as i64));
                rec.insert("indexed_terms".into(), Value::Int(terms as i64));
                Ok(Value::Record(rec))
            }
            "fs.search" => {
                let query = args
                    .get("query")
                    .and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'query' must be Text"))?;
                let limit = args.get("limit").and_then(Value::as_i64).unwrap_or(50).clamp(1, 500) as usize;
                let need_index = self.index.read().map(|g| g.is_empty()).unwrap_or(true);
                if need_index {
                    self.index_directory(".")?;
                }
                let q_lower = query.to_ascii_lowercase();
                let mut rows = Vec::new();
                if let Ok(guard) = self.index.read() {
                    for doc in guard.values() {
                        if !doc.tokens.contains(&q_lower) && !doc.lines.iter().any(|l| l.to_ascii_lowercase().contains(&q_lower)) {
                            continue;
                        }
                        for (idx, line) in doc.lines.iter().enumerate() {
                            if line.to_ascii_lowercase().contains(&q_lower) {
                                let excerpt: String = line.chars().take(120).collect();
                                rows.push(vec![
                                    Value::Text(doc.rel_path.clone()),
                                    Value::Int((idx + 1) as i64),
                                    Value::Text(excerpt),
                                    Value::Text(doc.sha384_hex[..16].to_string()),
                                    Value::Int(doc.size_bytes),
                                ]);
                                if rows.len() >= limit {
                                    break;
                                }
                            }
                        }
                        if rows.len() >= limit {
                            break;
                        }
                    }
                }
                Ok(Value::Table(TableData::new(
                    vec![
                        "path".into(),
                        "line".into(),
                        "excerpt".into(),
                        "version_prefix".into(),
                        "size_bytes".into(),
                    ],
                    rows,
                )))
            }
            "fs.extract" => {
                let rel = args
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'path' must be Text"))?;
                let (mut file, _, _) = self.open_verified_read(rel)?;
                let mut content = String::new();
                file.read_to_string(&mut content).map_err(|e| {
                    UepError::new(ErrorCode::ProviderError, format!("Extract failed '{}': {}", rel, e))
                })?;
                let mut rows = Vec::new();
                for (i, line) in content.lines().enumerate() {
                    let trimmed = line.trim();
                    if trimmed.starts_with('#') {
                        rows.push(vec![
                            Value::Text("heading".into()),
                            Value::Int((i + 1) as i64),
                            Value::Text(trimmed.trim_start_matches('#').trim().into()),
                            Value::Text(trimmed.chars().take_while(|&c| c == '#').count().to_string()),
                        ]);
                    } else if let Some((k, v)) = trimmed.split_once(':') {
                        if !k.is_empty() && !k.contains(' ') && !v.is_empty() {
                            rows.push(vec![
                                Value::Text("kv".into()),
                                Value::Int((i + 1) as i64),
                                Value::Text(k.trim().into()),
                                Value::Text(v.trim().into()),
                            ]);
                        }
                    }
                }
                Ok(Value::Table(TableData::new(
                    vec!["kind".into(), "line".into(), "key".into(), "value".into()],
                    rows,
                )))
            }
            "fs.doc_ref" => {
                let rel = args
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'path' must be Text"))?;
                let (mut file, meta, _) = self.open_verified_read(rel)?;
                let mut raw = Vec::new();
                file.read_to_end(&mut raw).map_err(|e| {
                    UepError::new(ErrorCode::ProviderError, format!("DocRef failed '{}': {}", rel, e))
                })?;
                let sha = Self::sha384_hex(&raw);
                let mut rec = BTreeMap::new();
                rec.insert("doc_ref".into(), Value::Text(format!("doc://{}", &sha[..24])));
                rec.insert("path".into(), Value::Text(rel.into()));
                rec.insert("size_bytes".into(), Value::Int(meta.len() as i64));
                rec.insert("sha384".into(), Value::Text(sha));
                rec.insert("approx_tokens".into(), Value::Int(((raw.len() + 3) / 4) as i64));
                Ok(Value::Record(rec))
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
                    UepError::new(ErrorCode::ProviderError, format!("Failed to write '{}': {}", rel, e))
                })?;
                Ok(Value::Int(content.len() as i64))
            }
            "fs.patch_incremental" => {
                let rel = args
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'path' must be Text"))?;
                let expected = args
                    .get("expected_sha384")
                    .and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'expected_sha384' must be Text"))?;
                let append_text = args
                    .get("append_text")
                    .and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'append_text' must be Text"))?;

                let (mut file, _, target) = self.open_verified_read(rel)?;
                let mut current = Vec::new();
                file.read_to_end(&mut current).map_err(|e| {
                    UepError::new(ErrorCode::ProviderError, format!("Read before patch failed: {}", e))
                })?;
                let cur_sha = Self::sha384_hex(&current);
                if cur_sha != expected {
                    return Err(UepError::new(
                        ErrorCode::ValidationError,
                        format!(
                            "Optimistic version mismatch on '{}': expected {}, found {}",
                            rel, expected, cur_sha
                        ),
                    ));
                }
                let mut f = OpenOptions::new().write(true).append(true).open(&target).map_err(|e| {
                    UepError::new(ErrorCode::ProviderError, format!("Append failed '{}': {}", rel, e))
                })?;
                f.write_all(append_text.as_bytes()).map_err(|e| {
                    UepError::new(ErrorCode::ProviderError, format!("Write patch failed: {}", e))
                })?;
                current.extend_from_slice(append_text.as_bytes());
                let new_sha = Self::sha384_hex(&current);
                let mut rec = BTreeMap::new();
                rec.insert("path".into(), Value::Text(rel.into()));
                rec.insert("new_sha384".into(), Value::Text(new_sha));
                rec.insert("new_size_bytes".into(), Value::Int(current.len() as i64));
                Ok(Value::Record(rec))
            }
            "fs.delete" => {
                let rel = args
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'path' must be Text"))?;
                let target = self.resolve_confined(rel, true)?;
                Self::reject_reparse_or_symlink(&target, rel)?;
                fs::remove_file(&target).map_err(|e| {
                    UepError::new(ErrorCode::ProviderError, format!("Failed to delete '{}': {}", rel, e))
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
