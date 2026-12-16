//! Native Supabase-compatible UEP Provider (`supa.*`).
//!
//! Communicates over PostgREST (`/rest/v1/...`) and Supabase Storage (`/storage/v1/...`) HTTP APIs
//! without Supabase MCP. Enforces user-scoped JWT Row-Level Security (RLS) context and tenant
//! isolation, and intentionally excludes privileged `service_role` keys from the provider runtime.

use std::collections::{BTreeMap, BTreeSet};

use uep_core::ast::Effect;
use uep_core::capability::{CapabilitySpec, ParamSpec, Provider};
use uep_core::error::{ErrorCode, UepError, UepResult};
use uep_core::value::{TableData, UepType, Value};

use crate::http_wire::{url_encode, HttpEndpoint, JsonVal};

#[derive(Debug, Clone)]
pub struct SupabaseUserContext {
    pub user_id: String,
    pub tenant_id: String,
    pub role: String,
    /// User-scoped JWT (never a service_role secret). Kept private; never returned to model context.
    user_jwt: String,
}

impl SupabaseUserContext {
    pub fn new(
        user_id: impl Into<String>,
        tenant_id: impl Into<String>,
        role: impl Into<String>,
        user_jwt: impl Into<String>,
    ) -> UepResult<Self> {
        let role_s = role.into();
        if role_s == "service_role" {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                "service_role credentials must never be exposed through AI-accessible UEP Supabase provider",
            ));
        }
        let jwt = user_jwt.into();
        if jwt.is_empty() || jwt.contains("service_role") {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                "Invalid or privileged Supabase credential rejected",
            ));
        }
        Ok(Self {
            user_id: user_id.into(),
            tenant_id: tenant_id.into(),
            role: role_s,
            user_jwt: jwt,
        })
    }
}

#[derive(Debug, Clone)]
pub struct SupabaseProviderConfig {
    pub base_url: String,
    pub anon_key: String,
    pub user: SupabaseUserContext,
    pub allowed_tables: BTreeSet<String>,
    pub allowed_buckets: BTreeSet<String>,
    pub readonly: bool,
}

impl SupabaseProviderConfig {
    pub fn new(base_url: impl Into<String>, anon_key: impl Into<String>, user: SupabaseUserContext) -> Self {
        Self {
            base_url: base_url.into(),
            anon_key: anon_key.into(),
            user,
            allowed_tables: BTreeSet::new(),
            allowed_buckets: BTreeSet::new(),
            readonly: false,
        }
    }

    pub fn with_allowed_tables<I, S>(mut self, t: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_tables = t.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_allowed_buckets<I, S>(mut self, b: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_buckets = b.into_iter().map(Into::into).collect();
        self
    }
}

pub struct SupabaseProvider {
    cfg: SupabaseProviderConfig,
    endpoint: HttpEndpoint,
}

impl SupabaseProvider {
    pub fn new(cfg: SupabaseProviderConfig) -> UepResult<Self> {
        let endpoint = HttpEndpoint::parse(&cfg.base_url)?;
        Ok(Self { cfg, endpoint })
    }

    fn validate_ident(name: &str, kind: &str) -> UepResult<()> {
        if name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(UepError::new(
                ErrorCode::ValidationError,
                format!("Invalid Supabase {} '{}'", kind, name),
            ));
        }
        Ok(())
    }

    fn check_table(&self, table: &str) -> UepResult<()> {
        Self::validate_ident(table, "table")?;
        if !self.cfg.allowed_tables.is_empty() && !self.cfg.allowed_tables.contains(table) {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                format!("Supabase table '{}' outside tenant allowlist", table),
            ));
        }
        Ok(())
    }

    fn check_bucket(&self, bucket: &str) -> UepResult<()> {
        Self::validate_ident(bucket, "bucket")?;
        if !self.cfg.allowed_buckets.is_empty() && !self.cfg.allowed_buckets.contains(bucket) {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                format!("Supabase storage bucket '{}' outside allowlist", bucket),
            ));
        }
        Ok(())
    }

    fn auth_headers<'a>(&'a self, content_type: Option<&'a str>, extra: Option<(&'a str, &'a str)>) -> Vec<(&'a str, &'a str)> {
        let mut hdrs = vec![
            ("apikey", self.cfg.anon_key.as_str()),
            ("Authorization", self.cfg.user.user_jwt.as_str()),
            ("X-UEP-User-Id", self.cfg.user.user_id.as_str()),
            ("X-UEP-Tenant-Id", self.cfg.user.tenant_id.as_str()),
        ];
        if let Some(ct) = content_type {
            hdrs.push(("Content-Type", ct));
        }
        if let Some((k, v)) = extra {
            hdrs.push((k, v));
        }
        hdrs
    }

    fn bearer_value(&self) -> String {
        format!("Bearer {}", self.cfg.user.user_jwt)
    }

    fn json_rows_to_table(val: &JsonVal) -> UepResult<TableData> {
        let arr = val.as_array().ok_or_else(|| {
            UepError::new(ErrorCode::ProviderError, "Expected JSON array from PostgREST")
        })?;
        if arr.is_empty() {
            return Ok(TableData::new(Vec::new(), Vec::new()));
        }
        let mut cols = BTreeSet::new();
        for item in arr {
            if let Some(obj) = item.as_object() {
                for k in obj.keys() {
                    cols.insert(k.clone());
                }
            }
        }
        let col_vec: Vec<String> = cols.into_iter().collect();
        let mut rows = Vec::with_capacity(arr.len());
        for item in arr {
            let obj = item.as_object();
            let mut r = Vec::with_capacity(col_vec.len());
            for c in &col_vec {
                let cell = obj
                    .and_then(|m| m.get(c))
                    .map(JsonVal::to_uep_value)
                    .unwrap_or(Value::Null);
                r.push(cell);
            }
            rows.push(r);
        }
        Ok(TableData::new(col_vec, rows))
    }
}

impl Provider for SupabaseProvider {
    fn namespace(&self) -> &str {
        "supa"
    }

    fn capabilities(&self) -> Vec<CapabilitySpec> {
        vec![
            CapabilitySpec {
                id: "supa.auth_context".into(),
                version: "0.4".into(),
                effect: Effect::Read,
                required_scope: "supa:read".into(),
                params: vec![],
                return_type: UepType::Record,
                idempotent: true,
                summary: "Inspect active RLS user identity, tenant, and transport security posture (secrets redacted).".into(),
            },
            CapabilitySpec {
                id: "supa.select".into(),
                version: "0.4".into(),
                effect: Effect::Read,
                required_scope: "supa:read".into(),
                params: vec![
                    ParamSpec::required("table", UepType::Text),
                    ParamSpec::optional("select", UepType::Text, Value::Text("*".into())),
                    ParamSpec::optional("eq_col", UepType::Text, Value::Text("".into())),
                    ParamSpec::optional("eq_val", UepType::Text, Value::Text("".into())),
                    ParamSpec::optional("limit", UepType::Int, Value::Int(100)),
                ],
                return_type: UepType::Table,
                idempotent: true,
                summary: "Query a Supabase PostgREST table with user-scoped JWT RLS enforcement.".into(),
            },
            CapabilitySpec {
                id: "supa.insert".into(),
                version: "0.4".into(),
                effect: Effect::Write,
                required_scope: "supa:write".into(),
                params: vec![
                    ParamSpec::required("table", UepType::Text),
                    ParamSpec::required("record", UepType::Record),
                ],
                return_type: UepType::Table,
                idempotent: false,
                summary: "Insert a tenant-scoped record into Supabase PostgREST under user RLS.".into(),
            },
            CapabilitySpec {
                id: "supa.storage_list".into(),
                version: "0.4".into(),
                effect: Effect::Read,
                required_scope: "supa:read".into(),
                params: vec![
                    ParamSpec::required("bucket", UepType::Text),
                    ParamSpec::optional("prefix", UepType::Text, Value::Text("".into())),
                ],
                return_type: UepType::Table,
                idempotent: true,
                summary: "List Supabase Storage objects within an authorised tenant bucket.".into(),
            },
            CapabilitySpec {
                id: "supa.storage_read".into(),
                version: "0.4".into(),
                effect: Effect::Read,
                required_scope: "supa:read".into(),
                params: vec![
                    ParamSpec::required("bucket", UepType::Text),
                    ParamSpec::required("path", UepType::Text),
                ],
                return_type: UepType::Text,
                idempotent: true,
                summary: "Read a Supabase Storage object under user-scoped RLS policies.".into(),
            },
            CapabilitySpec {
                id: "supa.storage_upload".into(),
                version: "0.4".into(),
                effect: Effect::Write,
                required_scope: "supa:write".into(),
                params: vec![
                    ParamSpec::required("bucket", UepType::Text),
                    ParamSpec::required("path", UepType::Text),
                    ParamSpec::required("content", UepType::Text),
                ],
                return_type: UepType::Record,
                idempotent: true,
                summary: "Upload a scoped object to Supabase Storage under user permissions.".into(),
            },
        ]
    }

    fn invoke(&self, cap_id: &str, args: BTreeMap<String, Value>) -> UepResult<Value> {
        let bearer = self.bearer_value();
        match cap_id {
            "supa.auth_context" => {
                let mut rec = BTreeMap::new();
                rec.insert("user_id".into(), Value::Text(self.cfg.user.user_id.clone()));
                rec.insert("tenant_id".into(), Value::Text(self.cfg.user.tenant_id.clone()));
                rec.insert("role".into(), Value::Text(self.cfg.user.role.clone()));
                rec.insert("rls_enforced".into(), Value::Bool(true));
                rec.insert(
                    "transport_security".into(),
                    Value::Text(self.endpoint.transport_security_report().into()),
                );
                Ok(Value::Record(rec))
            }
            "supa.select" => {
                let tbl = args.get("table").and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'table' must be Text"))?;
                self.check_table(tbl)?;
                let sel = args.get("select").and_then(Value::as_str).unwrap_or("*");
                let eq_col = args.get("eq_col").and_then(Value::as_str).unwrap_or("").trim();
                let eq_val = args.get("eq_val").and_then(Value::as_str).unwrap_or("");
                let limit = args.get("limit").and_then(Value::as_i64).unwrap_or(100).clamp(1, 1000);

                // Always scope to caller's tenant_id via PostgREST filter in addition to server RLS.
                let mut path = format!(
                    "/rest/v1/{}?select={}&tenant_id=eq.{}&limit={}",
                    url_encode(tbl),
                    url_encode(sel),
                    url_encode(&self.cfg.user.tenant_id),
                    limit
                );
                if !eq_col.is_empty() {
                    Self::validate_ident(eq_col, "column")?;
                    path.push_str(&format!("&{}=eq.{}", url_encode(eq_col), url_encode(eq_val)));
                }
                let mut hdrs = self.auth_headers(None, None);
                hdrs[1] = ("Authorization", bearer.as_str());
                let resp = self.endpoint.request("GET", &path, &hdrs, &[])?;
                if resp.status == 401 || resp.status == 403 {
                    return Err(UepError::new(ErrorCode::PermissionDenied, format!("Supabase RLS denied: HTTP {}", resp.status)));
                }
                if resp.status >= 400 {
                    return Err(UepError::new(ErrorCode::ProviderError, format!("Supabase HTTP {}: {}", resp.status, resp.body_text())));
                }
                let json = resp.json()?;
                Ok(Value::Table(Self::json_rows_to_table(&json)?))
            }
            "supa.insert" => {
                if self.cfg.readonly {
                    return Err(UepError::new(ErrorCode::PermissionDenied, "Supabase provider is read-only"));
                }
                let tbl = args.get("table").and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'table' must be Text"))?;
                self.check_table(tbl)?;
                let rec = match args.get("record") {
                    Some(Value::Record(m)) => m.clone(),
                    _ => return Err(UepError::new(ErrorCode::TypeError, "'record' must be Record")),
                };
                // Enforce tenant_id in payload so user cannot spoof another tenant row
                let mut map = match JsonVal::from_uep_value(&Value::Record(rec)) {
                    JsonVal::Object(m) => m,
                    _ => BTreeMap::new(),
                };
                if let Some(existing) = map.get("tenant_id").and_then(JsonVal::as_str) {
                    if existing != self.cfg.user.tenant_id {
                        return Err(UepError::new(
                            ErrorCode::PermissionDenied,
                            format!("Cross-tenant insert blocked: payload tenant '{}' != '{}'", existing, self.cfg.user.tenant_id),
                        ));
                    }
                }
                map.insert("tenant_id".into(), JsonVal::Str(self.cfg.user.tenant_id.clone()));
                let body = JsonVal::Object(map).to_json_string().into_bytes();
                let mut hdrs = self.auth_headers(Some("application/json"), Some(("Prefer", "return=representation")));
                hdrs[1] = ("Authorization", bearer.as_str());
                let resp = self.endpoint.request("POST", &format!("/rest/v1/{}", url_encode(tbl)), &hdrs, &body)?;
                if resp.status == 401 || resp.status == 403 {
                    return Err(UepError::new(ErrorCode::PermissionDenied, format!("Supabase RLS insert denied: HTTP {}", resp.status)));
                }
                if resp.status >= 400 {
                    return Err(UepError::new(ErrorCode::ProviderError, format!("Supabase insert HTTP {}: {}", resp.status, resp.body_text())));
                }
                let json = resp.json()?;
                Ok(Value::Table(Self::json_rows_to_table(&json)?))
            }
            "supa.storage_list" => {
                let bucket = args.get("bucket").and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'bucket' must be Text"))?;
                self.check_bucket(bucket)?;
                let prefix = args.get("prefix").and_then(Value::as_str).unwrap_or("");
                let mut body_obj = BTreeMap::new();
                body_obj.insert("prefix".into(), JsonVal::Str(prefix.into()));
                body_obj.insert("tenant_id".into(), JsonVal::Str(self.cfg.user.tenant_id.clone()));
                let mut hdrs = self.auth_headers(Some("application/json"), None);
                hdrs[1] = ("Authorization", bearer.as_str());
                let resp = self.endpoint.request(
                    "POST",
                    &format!("/storage/v1/object/list/{}", url_encode(bucket)),
                    &hdrs,
                    JsonVal::Object(body_obj).to_json_string().as_bytes(),
                )?;
                if resp.status == 401 || resp.status == 403 {
                    return Err(UepError::new(ErrorCode::PermissionDenied, "Supabase Storage RLS list denied"));
                }
                if resp.status >= 400 {
                    return Err(UepError::new(ErrorCode::ProviderError, format!("Supabase Storage HTTP {}", resp.status)));
                }
                let json = resp.json()?;
                Ok(Value::Table(Self::json_rows_to_table(&json)?))
            }
            "supa.storage_read" => {
                let bucket = args.get("bucket").and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'bucket' must be Text"))?;
                let path = args.get("path").and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'path' must be Text"))?;
                self.check_bucket(bucket)?;
                if path.contains("..") {
                    return Err(UepError::new(ErrorCode::SandboxViolation, "Path traversal rejected"));
                }
                let mut hdrs = self.auth_headers(None, None);
                hdrs[1] = ("Authorization", bearer.as_str());
                let resp = self.endpoint.request(
                    "GET",
                    &format!("/storage/v1/object/{}/{}", url_encode(bucket), path.trim_start_matches('/')),
                    &hdrs,
                    &[],
                )?;
                if resp.status == 401 || resp.status == 403 {
                    return Err(UepError::new(ErrorCode::PermissionDenied, "Supabase Storage RLS object read denied"));
                }
                if resp.status >= 400 {
                    return Err(UepError::new(ErrorCode::ProviderError, format!("Supabase Storage read HTTP {}", resp.status)));
                }
                Ok(Value::Text(resp.body_text()))
            }
            "supa.storage_upload" => {
                if self.cfg.readonly {
                    return Err(UepError::new(ErrorCode::PermissionDenied, "Supabase provider is read-only"));
                }
                let bucket = args.get("bucket").and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'bucket' must be Text"))?;
                let path = args.get("path").and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'path' must be Text"))?;
                let content = args.get("content").and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'content' must be Text"))?;
                self.check_bucket(bucket)?;
                if path.contains("..") {
                    return Err(UepError::new(ErrorCode::SandboxViolation, "Path traversal rejected"));
                }
                let mut hdrs = self.auth_headers(Some("text/plain"), None);
                hdrs[1] = ("Authorization", bearer.as_str());
                let resp = self.endpoint.request(
                    "POST",
                    &format!("/storage/v1/object/{}/{}", url_encode(bucket), path.trim_start_matches('/')),
                    &hdrs,
                    content.as_bytes(),
                )?;
                if resp.status == 401 || resp.status == 403 {
                    return Err(UepError::new(ErrorCode::PermissionDenied, "Supabase Storage upload denied"));
                }
                if resp.status >= 400 {
                    return Err(UepError::new(ErrorCode::ProviderError, format!("Supabase upload HTTP {}", resp.status)));
                }
                Ok(resp.json()?.to_uep_value())
            }
            other => Err(UepError::new(
                ErrorCode::ValidationError,
                format!("Unknown Supabase capability '{}'", other),
            )),
        }
    }
}
