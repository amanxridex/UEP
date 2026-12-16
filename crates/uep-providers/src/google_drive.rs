//! Native Google Drive REST v3 UEP Provider (`gdrive.*`).
//!
//! Communicates directly with Google Drive REST v3 semantics (`/drive/v3/files`, `/drive/v3/changes`)
//! using scoped OAuth bearer credentials—ZERO dependency on MCP or third-party AI SDKs.
//!
//! Security & Honesty Notice:
//! - Never connects to a real Google account without explicit OAuth authorisation.
//! - Tested against an isolated local HTTP Drive v3 contract simulator unless live OAuth creds are configured.

use std::collections::{BTreeMap, BTreeSet};

use uep_core::ast::Effect;
use uep_core::capability::{CapabilitySpec, ParamSpec, Provider};
use uep_core::error::{ErrorCode, UepError, UepResult};
use uep_core::quantum::sha384_commit;
use uep_core::value::{TableData, UepType, Value};

use crate::http_wire::{url_encode, HttpEndpoint};

#[derive(Debug, Clone)]
pub struct GoogleDriveOAuthConfig {
    pub base_url: String,
    pub account_email: String,
    pub oauth_scopes: BTreeSet<String>,
    /// OAuth 2.0 access token; never returned to model context or logs.
    access_token: String,
    pub is_simulated_endpoint: bool,
}

impl GoogleDriveOAuthConfig {
    pub fn new(
        base_url: impl Into<String>,
        account_email: impl Into<String>,
        access_token: impl Into<String>,
        scopes: Vec<String>,
        is_simulated_endpoint: bool,
    ) -> UepResult<Self> {
        let tok = access_token.into();
        if tok.is_empty() {
            return Err(UepError::new(
                ErrorCode::Unauthenticated,
                "Google Drive OAuth access token is required",
            ));
        }
        Ok(Self {
            base_url: base_url.into(),
            account_email: account_email.into(),
            oauth_scopes: scopes.into_iter().collect(),
            access_token: tok,
            is_simulated_endpoint,
        })
    }
}

pub struct GoogleDriveProvider {
    cfg: GoogleDriveOAuthConfig,
    endpoint: HttpEndpoint,
}

impl GoogleDriveProvider {
    pub fn new(cfg: GoogleDriveOAuthConfig) -> UepResult<Self> {
        let endpoint = HttpEndpoint::parse(&cfg.base_url)?;
        Ok(Self { cfg, endpoint })
    }

    fn require_oauth_scope(&self, accepted: &[&str]) -> UepResult<()> {
        if self.cfg.oauth_scopes.iter().any(|s| accepted.contains(&s.as_str())) {
            Ok(())
        } else {
            Err(UepError::new(
                ErrorCode::PermissionDenied,
                format!("Google Drive OAuth token lacks required scope (one of {:?})", accepted),
            ))
        }
    }

    fn validate_file_id(id: &str) -> UepResult<()> {
        if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
            return Err(UepError::new(
                ErrorCode::ValidationError,
                format!("Invalid Drive fileId '{}'", id),
            ));
        }
        Ok(())
    }

    fn bearer(&self) -> String {
        format!("Bearer {}", self.cfg.access_token)
    }
}

impl Provider for GoogleDriveProvider {
    fn namespace(&self) -> &str {
        "gdrive"
    }

    fn capabilities(&self) -> Vec<CapabilitySpec> {
        vec![
            CapabilitySpec {
                id: "gdrive.transport_posture".into(),
                version: "0.4".into(),
                effect: Effect::Read,
                required_scope: "gdrive:read".into(),
                params: vec![],
                return_type: UepType::Record,
                idempotent: true,
                summary: "Report Google Drive OAuth account, active scopes, and live vs simulated endpoint posture.".into(),
            },
            CapabilitySpec {
                id: "gdrive.list_files".into(),
                version: "0.4".into(),
                effect: Effect::Read,
                required_scope: "gdrive:read".into(),
                params: vec![
                    ParamSpec::optional("folder_id", UepType::Text, Value::Text("".into())),
                    ParamSpec::optional("query", UepType::Text, Value::Text("".into())),
                    ParamSpec::optional("page_size", UepType::Int, Value::Int(50)),
                    ParamSpec::optional("page_token", UepType::Text, Value::Text("".into())),
                ],
                return_type: UepType::Record,
                idempotent: true,
                summary: "Discover Google Drive files/folders with folder traversal and pagination tokens.".into(),
            },
            CapabilitySpec {
                id: "gdrive.metadata".into(),
                version: "0.4".into(),
                effect: Effect::Read,
                required_scope: "gdrive:read".into(),
                params: vec![ParamSpec::required("file_id", UepType::Text)],
                return_type: UepType::Record,
                idempotent: true,
                summary: "Retrieve Google Drive v3 file metadata, permissions summary, and version.".into(),
            },
            CapabilitySpec {
                id: "gdrive.read_content".into(),
                version: "0.4".into(),
                effect: Effect::Read,
                required_scope: "gdrive:read".into(),
                params: vec![ParamSpec::required("file_id", UepType::Text)],
                return_type: UepType::Text,
                idempotent: true,
                summary: "Retrieve file content via `/drive/v3/files/{id}?alt=media`.".into(),
            },
            CapabilitySpec {
                id: "gdrive.ref".into(),
                version: "0.4".into(),
                effect: Effect::Read,
                required_scope: "gdrive:read".into(),
                params: vec![ParamSpec::required("file_id", UepType::Text)],
                return_type: UepType::Record,
                idempotent: true,
                summary: "Create a compact content-addressed persistent Drive file reference.".into(),
            },
            CapabilitySpec {
                id: "gdrive.start_changes_token".into(),
                version: "0.4".into(),
                effect: Effect::Read,
                required_scope: "gdrive:read".into(),
                params: vec![],
                return_type: UepType::Text,
                idempotent: true,
                summary: "Fetch initial `/drive/v3/changes/startPageToken` cursor for incremental sync.".into(),
            },
            CapabilitySpec {
                id: "gdrive.changes".into(),
                version: "0.4".into(),
                effect: Effect::Read,
                required_scope: "gdrive:read".into(),
                params: vec![ParamSpec::required("page_token", UepType::Text)],
                return_type: UepType::Record,
                idempotent: true,
                summary: "List incremental Google Drive file changes since `page_token`.".into(),
            },
        ]
    }

    fn invoke(&self, cap_id: &str, args: BTreeMap<String, Value>) -> UepResult<Value> {
        let auth = self.bearer();
        let hdrs = [("Authorization", auth.as_str())];
        const READ_SCOPES: &[&str] = &[
            "https://www.googleapis.com/auth/drive.readonly",
            "https://www.googleapis.com/auth/drive.file",
            "https://www.googleapis.com/auth/drive",
        ];

        match cap_id {
            "gdrive.transport_posture" => {
                let mut rec = BTreeMap::new();
                rec.insert("account_email".into(), Value::Text(self.cfg.account_email.clone()));
                rec.insert(
                    "oauth_scopes".into(),
                    Value::List(self.cfg.oauth_scopes.iter().cloned().map(Value::Text).collect()),
                );
                rec.insert("simulated_endpoint".into(), Value::Bool(self.cfg.is_simulated_endpoint));
                rec.insert(
                    "transport_security".into(),
                    Value::Text(self.endpoint.transport_security_report().into()),
                );
                Ok(Value::Record(rec))
            }
            "gdrive.list_files" => {
                self.require_oauth_scope(READ_SCOPES)?;
                let folder_id = args.get("folder_id").and_then(Value::as_str).unwrap_or("").trim();
                let query = args.get("query").and_then(Value::as_str).unwrap_or("").trim();
                let page_size = args.get("page_size").and_then(Value::as_i64).unwrap_or(50).clamp(1, 500);
                let page_token = args.get("page_token").and_then(Value::as_str).unwrap_or("").trim();

                let mut q_parts = Vec::new();
                if !folder_id.is_empty() {
                    Self::validate_file_id(folder_id)?;
                    q_parts.push(format!("'{}' in parents", folder_id));
                }
                if !query.is_empty() {
                    q_parts.push(query.to_string());
                }
                let combined_q = q_parts.join(" and ");
                let mut path = format!("/drive/v3/files?pageSize={}", page_size);
                if !combined_q.is_empty() {
                    path.push_str(&format!("&q={}", url_encode(&combined_q)));
                }
                if !page_token.is_empty() {
                    path.push_str(&format!("&pageToken={}", url_encode(page_token)));
                }

                let resp = self.endpoint.request("GET", &path, &hdrs, &[])?;
                if resp.status == 401 || resp.status == 403 {
                    return Err(UepError::new(ErrorCode::PermissionDenied, format!("Drive OAuth denied: HTTP {}", resp.status)));
                }
                if resp.status >= 400 {
                    return Err(UepError::new(ErrorCode::ProviderError, format!("Drive list HTTP {}", resp.status)));
                }
                let json = resp.json()?;
                let obj = json.as_object().ok_or_else(|| {
                    UepError::new(ErrorCode::ProviderError, "Drive response not a JSON object")
                })?;
                let files = obj.get("files").and_then(|v| v.as_array()).map(|a| a.to_vec()).unwrap_or_default();
                let mut rows = Vec::with_capacity(files.len());
                for f in &files {
                    if let Some(m) = f.as_object() {
                        rows.push(vec![
                            m.get("id").map(|v| v.to_uep_value()).unwrap_or(Value::Null),
                            m.get("name").map(|v| v.to_uep_value()).unwrap_or(Value::Null),
                            m.get("mimeType").map(|v| v.to_uep_value()).unwrap_or(Value::Null),
                            m.get("version").map(|v| v.to_uep_value()).unwrap_or(Value::Text("1".into())),
                        ]);
                    }
                }
                let mut out = BTreeMap::new();
                out.insert(
                    "files".into(),
                    Value::Table(TableData::new(
                        vec!["id".into(), "name".into(), "mimeType".into(), "version".into()],
                        rows,
                    )),
                );
                out.insert(
                    "next_page_token".into(),
                    obj.get("nextPageToken")
                        .map(|v| v.to_uep_value())
                        .unwrap_or(Value::Null),
                );
                Ok(Value::Record(out))
            }
            "gdrive.metadata" => {
                self.require_oauth_scope(READ_SCOPES)?;
                let fid = args.get("file_id").and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'file_id' must be Text"))?;
                Self::validate_file_id(fid)?;
                let resp = self.endpoint.request(
                    "GET",
                    &format!("/drive/v3/files/{}?fields=id,name,mimeType,size,version,permissions", fid),
                    &hdrs,
                    &[],
                )?;
                if resp.status == 403 || resp.status == 401 {
                    return Err(UepError::new(ErrorCode::PermissionDenied, "Drive file metadata permission denied"));
                }
                if resp.status >= 400 {
                    return Err(UepError::new(ErrorCode::ProviderError, format!("Drive metadata HTTP {}", resp.status)));
                }
                Ok(resp.json()?.to_uep_value())
            }
            "gdrive.read_content" => {
                self.require_oauth_scope(READ_SCOPES)?;
                let fid = args.get("file_id").and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'file_id' must be Text"))?;
                Self::validate_file_id(fid)?;
                let resp = self.endpoint.request("GET", &format!("/drive/v3/files/{}?alt=media", fid), &hdrs, &[])?;
                if resp.status == 403 || resp.status == 401 {
                    return Err(UepError::new(ErrorCode::PermissionDenied, "Drive file read permission denied"));
                }
                if resp.status >= 400 {
                    return Err(UepError::new(ErrorCode::ProviderError, format!("Drive content HTTP {}", resp.status)));
                }
                Ok(Value::Text(resp.body_text()))
            }
            "gdrive.ref" => {
                self.require_oauth_scope(READ_SCOPES)?;
                let fid = args.get("file_id").and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'file_id' must be Text"))?;
                Self::validate_file_id(fid)?;
                let meta = self.invoke("gdrive.metadata", args.clone())?;
                let content = self.endpoint.request("GET", &format!("/drive/v3/files/{}?alt=media", fid), &hdrs, &[])?;
                if content.status >= 400 {
                    return Err(UepError::new(ErrorCode::ProviderError, format!("Drive ref HTTP {}", content.status)));
                }
                let digest = sha384_commit(b"UEP-GDRIVE-REF-V1", &[&content.body]);
                let hex: String = digest.iter().map(|b| format!("{:02x}", b)).collect();
                let mut rec = match meta {
                    Value::Record(m) => m,
                    _ => BTreeMap::new(),
                };
                rec.insert("gdrive_ref".into(), Value::Text(format!("gdrive://{}#{}", fid, &hex[..20])));
                rec.insert("sha384".into(), Value::Text(hex));
                Ok(Value::Record(rec))
            }
            "gdrive.start_changes_token" => {
                self.require_oauth_scope(READ_SCOPES)?;
                let resp = self.endpoint.request("GET", "/drive/v3/changes/startPageToken", &hdrs, &[])?;
                if resp.status >= 400 {
                    return Err(UepError::new(ErrorCode::ProviderError, format!("Drive startPageToken HTTP {}", resp.status)));
                }
                let tok = resp
                    .json()?
                    .as_object()
                    .and_then(|m| m.get("startPageToken"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .ok_or_else(|| UepError::new(ErrorCode::ProviderError, "Missing startPageToken"))?;
                Ok(Value::Text(tok))
            }
            "gdrive.changes" => {
                self.require_oauth_scope(READ_SCOPES)?;
                let pt = args.get("page_token").and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'page_token' must be Text"))?;
                let resp = self.endpoint.request(
                    "GET",
                    &format!("/drive/v3/changes?pageToken={}", url_encode(pt)),
                    &hdrs,
                    &[],
                )?;
                if resp.status >= 400 {
                    return Err(UepError::new(ErrorCode::ProviderError, format!("Drive changes HTTP {}", resp.status)));
                }
                Ok(resp.json()?.to_uep_value())
            }
            other => Err(UepError::new(
                ErrorCode::ValidationError,
                format!("Unknown Google Drive capability '{}'", other),
            )),
        }
    }
}
