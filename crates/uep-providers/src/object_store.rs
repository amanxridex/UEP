//! Native S3-compatible Generic Object Storage UEP Provider (`obj.*`).
//!
//! Supports bucket/key discovery, HEAD metadata, byte-range streaming reads (`Range: bytes=start-end`),
//! SHA-384 content fingerprints, version references, scoped prefix access, uploads, and deletion.

use std::collections::{BTreeMap, BTreeSet};

use uep_core::ast::Effect;
use uep_core::capability::{CapabilitySpec, ParamSpec, Provider};
use uep_core::error::{ErrorCode, UepError, UepResult};
use uep_core::quantum::sha384_commit;
use uep_core::value::{TableData, UepType, Value};

use crate::http_wire::{url_encode, HttpEndpoint};

#[derive(Debug, Clone)]
pub struct ObjectStoreConfig {
    pub endpoint_url: String,
    pub access_key: String,
    pub allowed_buckets: BTreeSet<String>,
    pub required_prefix: Option<String>,
    pub readonly: bool,
}

impl ObjectStoreConfig {
    pub fn new(endpoint_url: impl Into<String>, access_key: impl Into<String>) -> Self {
        Self {
            endpoint_url: endpoint_url.into(),
            access_key: access_key.into(),
            allowed_buckets: BTreeSet::new(),
            required_prefix: None,
            readonly: false,
        }
    }

    pub fn with_allowed_buckets<I, S>(mut self, buckets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_buckets = buckets.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_required_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.required_prefix = Some(prefix.into());
        self
    }
}

pub struct ObjectStorageProvider {
    cfg: ObjectStoreConfig,
    endpoint: HttpEndpoint,
}

impl ObjectStorageProvider {
    pub fn new(cfg: ObjectStoreConfig) -> UepResult<Self> {
        let endpoint = HttpEndpoint::parse(&cfg.endpoint_url)?;
        Ok(Self { cfg, endpoint })
    }

    fn authorize_bucket(&self, bucket: &str) -> UepResult<()> {
        if bucket.is_empty() || bucket.contains('/') || bucket.contains("..") {
            return Err(UepError::new(ErrorCode::ValidationError, format!("Invalid bucket '{}'", bucket)));
        }
        if !self.cfg.allowed_buckets.is_empty() && !self.cfg.allowed_buckets.contains(bucket) {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                format!("Bucket '{}' outside object store policy", bucket),
            ));
        }
        Ok(())
    }

    fn authorize_key(&self, key: &str) -> UepResult<()> {
        if key.is_empty() || key.contains("..") || key.starts_with('/') {
            return Err(UepError::new(ErrorCode::SandboxViolation, format!("Invalid object key '{}'", key)));
        }
        if let Some(pref) = &self.cfg.required_prefix {
            if !key.starts_with(pref) {
                return Err(UepError::new(
                    ErrorCode::PermissionDenied,
                    format!("Key '{}' outside scoped prefix '{}'", key, pref),
                ));
            }
        }
        Ok(())
    }

    fn sha384_hex(bytes: &[u8]) -> String {
        let d = sha384_commit(b"UEP-OBJ-V1", &[bytes]);
        d.iter().map(|b| format!("{:02x}", b)).collect()
    }
}

impl Provider for ObjectStorageProvider {
    fn namespace(&self) -> &str {
        "obj"
    }

    fn capabilities(&self) -> Vec<CapabilitySpec> {
        vec![
            CapabilitySpec {
                id: "obj.list".into(),
                version: "0.4".into(),
                effect: Effect::Read,
                required_scope: "obj:read".into(),
                params: vec![
                    ParamSpec::required("bucket", UepType::Text),
                    ParamSpec::optional("prefix", UepType::Text, Value::Text("".into())),
                ],
                return_type: UepType::Table,
                idempotent: true,
                summary: "Discover objects, sizes, versions, and ETags in an object bucket.".into(),
            },
            CapabilitySpec {
                id: "obj.head".into(),
                version: "0.4".into(),
                effect: Effect::Read,
                required_scope: "obj:read".into(),
                params: vec![
                    ParamSpec::required("bucket", UepType::Text),
                    ParamSpec::required("key", UepType::Text),
                ],
                return_type: UepType::Record,
                idempotent: true,
                summary: "Retrieve object metadata, ETag, version ID, and size via HTTP HEAD.".into(),
            },
            CapabilitySpec {
                id: "obj.get_range".into(),
                version: "0.4".into(),
                effect: Effect::Read,
                required_scope: "obj:read".into(),
                params: vec![
                    ParamSpec::required("bucket", UepType::Text),
                    ParamSpec::required("key", UepType::Text),
                    ParamSpec::optional("start", UepType::Int, Value::Int(0)),
                    ParamSpec::optional("end", UepType::Int, Value::Int(4095)),
                ],
                return_type: UepType::Record,
                idempotent: true,
                summary: "Perform a streaming HTTP Range read over a bounded byte window.".into(),
            },
            CapabilitySpec {
                id: "obj.ref_descriptor".into(),
                version: "0.4".into(),
                effect: Effect::Read,
                required_scope: "obj:read".into(),
                params: vec![
                    ParamSpec::required("bucket", UepType::Text),
                    ParamSpec::required("key", UepType::Text),
                ],
                return_type: UepType::Record,
                idempotent: true,
                summary: "Generate a compact versioned object reference with SHA-384 fingerprint.".into(),
            },
            CapabilitySpec {
                id: "obj.put".into(),
                version: "0.4".into(),
                effect: Effect::Write,
                required_scope: "obj:write".into(),
                params: vec![
                    ParamSpec::required("bucket", UepType::Text),
                    ParamSpec::required("key", UepType::Text),
                    ParamSpec::required("content", UepType::Text),
                ],
                return_type: UepType::Record,
                idempotent: true,
                summary: "Upload a scoped object and return its ETag, version ID, and SHA-384 digest.".into(),
            },
            CapabilitySpec {
                id: "obj.delete".into(),
                version: "0.4".into(),
                effect: Effect::Write,
                required_scope: "obj:write".into(),
                params: vec![
                    ParamSpec::required("bucket", UepType::Text),
                    ParamSpec::required("key", UepType::Text),
                ],
                return_type: UepType::Bool,
                idempotent: false,
                summary: "Delete a scoped object from an authorised bucket.".into(),
            },
        ]
    }

    fn invoke(&self, cap_id: &str, args: BTreeMap<String, Value>) -> UepResult<Value> {
        let bucket = args
            .get("bucket")
            .and_then(Value::as_str)
            .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'bucket' must be Text"))?;
        self.authorize_bucket(bucket)?;
        let auth_hdr = ("X-UEP-Access-Key", self.cfg.access_key.as_str());

        match cap_id {
            "obj.list" => {
                let prefix = args.get("prefix").and_then(Value::as_str).unwrap_or("");
                if let Some(req_p) = &self.cfg.required_prefix {
                    if !prefix.starts_with(req_p) && !prefix.is_empty() {
                        return Err(UepError::new(ErrorCode::PermissionDenied, "List prefix outside scoped prefix"));
                    }
                }
                let eff_pref = match &self.cfg.required_prefix {
                    Some(rp) if prefix.is_empty() => rp.as_str(),
                    _ => prefix,
                };
                let resp = self.endpoint.request(
                    "GET",
                    &format!("/{}?list-type=2&prefix={}", url_encode(bucket), url_encode(eff_pref)),
                    &[auth_hdr],
                    &[],
                )?;
                if resp.status >= 400 {
                    return Err(UepError::new(ErrorCode::ProviderError, format!("obj.list HTTP {}", resp.status)));
                }
                let json = resp.json()?;
                let items = json
                    .as_object()
                    .and_then(|o| o.get("contents"))
                    .and_then(|v| v.as_array())
                    .ok_or_else(|| UepError::new(ErrorCode::ProviderError, "Missing 'contents' in list response"))?;
                let mut rows = Vec::with_capacity(items.len());
                for it in items {
                    if let Some(m) = it.as_object() {
                        rows.push(vec![
                            m.get("key").map(|v| v.to_uep_value()).unwrap_or(Value::Null),
                            m.get("size").map(|v| v.to_uep_value()).unwrap_or(Value::Int(0)),
                            m.get("etag").map(|v| v.to_uep_value()).unwrap_or(Value::Text("".into())),
                            m.get("version_id").map(|v| v.to_uep_value()).unwrap_or(Value::Text("v1".into())),
                        ]);
                    }
                }
                Ok(Value::Table(TableData::new(
                    vec!["key".into(), "size_bytes".into(), "etag".into(), "version_id".into()],
                    rows,
                )))
            }
            "obj.head" => {
                let key = args.get("key").and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'key' must be Text"))?;
                self.authorize_key(key)?;
                let resp = self.endpoint.request("HEAD", &format!("/{}/{}", bucket, key), &[auth_hdr], &[])?;
                if resp.status == 404 {
                    return Err(UepError::new(ErrorCode::ProviderError, format!("Object '{}/{}' not found", bucket, key)));
                }
                if resp.status >= 400 {
                    return Err(UepError::new(ErrorCode::ProviderError, format!("obj.head HTTP {}", resp.status)));
                }
                let mut rec = BTreeMap::new();
                rec.insert("bucket".into(), Value::Text(bucket.into()));
                rec.insert("key".into(), Value::Text(key.into()));
                rec.insert(
                    "size_bytes".into(),
                    Value::Int(
                        resp.headers
                            .get("x-object-size")
                            .or_else(|| resp.headers.get("content-length"))
                            .and_then(|s| s.parse::<i64>().ok())
                            .unwrap_or(0),
                    ),
                );
                rec.insert("etag".into(), Value::Text(resp.headers.get("etag").cloned().unwrap_or_default()));
                rec.insert("version_id".into(), Value::Text(resp.headers.get("x-amz-version-id").cloned().unwrap_or_else(|| "v1".into())));
                rec.insert("sha384".into(), Value::Text(resp.headers.get("x-uep-sha384").cloned().unwrap_or_default()));
                Ok(Value::Record(rec))
            }
            "obj.get_range" => {
                let key = args.get("key").and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'key' must be Text"))?;
                self.authorize_key(key)?;
                let start = args.get("start").and_then(Value::as_i64).unwrap_or(0).max(0);
                let end = args.get("end").and_then(Value::as_i64).unwrap_or(4095).max(start);
                let range_hdr = format!("bytes={}-{}", start, end);
                let resp = self.endpoint.request(
                    "GET",
                    &format!("/{}/{}", bucket, key),
                    &[auth_hdr, ("Range", range_hdr.as_str())],
                    &[],
                )?;
                if resp.status >= 400 {
                    return Err(UepError::new(ErrorCode::ProviderError, format!("obj.get_range HTTP {}", resp.status)));
                }
                let mut rec = BTreeMap::new();
                rec.insert("bucket".into(), Value::Text(bucket.into()));
                rec.insert("key".into(), Value::Text(key.into()));
                rec.insert("range".into(), Value::Text(range_hdr));
                rec.insert("bytes_read".into(), Value::Int(resp.body.len() as i64));
                rec.insert("sha384_prefix".into(), Value::Text(Self::sha384_hex(&resp.body)[..16].into()));
                rec.insert("data".into(), Value::Text(resp.body_text()));
                Ok(Value::Record(rec))
            }
            "obj.ref_descriptor" => {
                let key = args.get("key").and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'key' must be Text"))?;
                self.authorize_key(key)?;
                let head = self.invoke("obj.head", args.clone())?;
                if let Value::Record(mut rec) = head {
                    let etag = rec.get("etag").and_then(Value::as_str).unwrap_or("none").to_string();
                    let ver = rec.get("version_id").and_then(Value::as_str).unwrap_or("v1").to_string();
                    rec.insert("obj_ref".into(), Value::Text(format!("s3://{}/{}@{}#{}", bucket, key, ver, etag)));
                    Ok(Value::Record(rec))
                } else {
                    Ok(head)
                }
            }
            "obj.put" => {
                if self.cfg.readonly {
                    return Err(UepError::new(ErrorCode::PermissionDenied, "Object storage provider is read-only"));
                }
                let key = args.get("key").and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'key' must be Text"))?;
                let content = args.get("content").and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'content' must be Text"))?;
                self.authorize_key(key)?;
                let digest = Self::sha384_hex(content.as_bytes());
                let resp = self.endpoint.request(
                    "PUT",
                    &format!("/{}/{}", bucket, key),
                    &[auth_hdr, ("Content-Type", "application/octet-stream"), ("X-UEP-SHA384", digest.as_str())],
                    content.as_bytes(),
                )?;
                if resp.status >= 400 {
                    return Err(UepError::new(ErrorCode::ProviderError, format!("obj.put HTTP {}", resp.status)));
                }
                let mut rec = BTreeMap::new();
                rec.insert("bucket".into(), Value::Text(bucket.into()));
                rec.insert("key".into(), Value::Text(key.into()));
                rec.insert("size_bytes".into(), Value::Int(content.len() as i64));
                rec.insert("etag".into(), Value::Text(resp.headers.get("etag").cloned().unwrap_or_else(|| digest[..16].into())));
                rec.insert("version_id".into(), Value::Text(resp.headers.get("x-amz-version-id").cloned().unwrap_or_else(|| "v1".into())));
                rec.insert("sha384".into(), Value::Text(digest));
                Ok(Value::Record(rec))
            }
            "obj.delete" => {
                if self.cfg.readonly {
                    return Err(UepError::new(ErrorCode::PermissionDenied, "Object storage provider is read-only"));
                }
                let key = args.get("key").and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'key' must be Text"))?;
                self.authorize_key(key)?;
                let resp = self.endpoint.request("DELETE", &format!("/{}/{}", bucket, key), &[auth_hdr], &[])?;
                if resp.status >= 400 {
                    return Err(UepError::new(ErrorCode::ProviderError, format!("obj.delete HTTP {}", resp.status)));
                }
                Ok(Value::Bool(true))
            }
            other => Err(UepError::new(
                ErrorCode::ValidationError,
                format!("Unknown object storage capability '{}'", other),
            )),
        }
    }
}
