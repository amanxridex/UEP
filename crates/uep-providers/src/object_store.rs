//! Native S3-compatible Generic Object Storage UEP Provider (`obj.*`).
//!
//! Supports bucket/key discovery, HEAD metadata, byte-range streaming reads (`Range: bytes=start-end`),
//! SHA-384 content fingerprints, version references, scoped prefix access, uploads, and deletion.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

use uep_core::ast::Effect;
use uep_core::capability::{CapabilitySpec, ParamSpec, Provider};
use uep_core::error::{ErrorCode, UepError, UepResult};
use uep_core::quantum::sha384_commit;
use uep_core::value::{TableData, UepType, Value};

use crate::http_wire::{url_encode, HttpEndpoint, HttpResponse};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone)]
pub struct ObjectStoreConfig {
    pub endpoint_url: String,
    pub access_key: String,
    pub secret_key: Option<String>,
    pub region: String,
    pub max_retries: u32,
    pub allowed_buckets: BTreeSet<String>,
    pub required_prefix: Option<String>,
    pub readonly: bool,
}

impl ObjectStoreConfig {
    pub fn new(endpoint_url: impl Into<String>, access_key: impl Into<String>) -> Self {
        Self {
            endpoint_url: endpoint_url.into(),
            access_key: access_key.into(),
            secret_key: None,
            region: "us-east-1".into(),
            max_retries: 2,
            allowed_buckets: BTreeSet::new(),
            required_prefix: None,
            readonly: false,
        }
    }

    pub fn with_secret_key(mut self, secret_key: impl Into<String>) -> Self {
        self.secret_key = Some(secret_key.into());
        self
    }

    pub fn with_region(mut self, region: impl Into<String>) -> Self {
        self.region = region.into();
        self
    }

    pub fn with_retries(mut self, max_retries: u32) -> Self {
        self.max_retries = max_retries;
        self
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

    fn sha256_hex(bytes: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(bytes);
        h.finalize().iter().map(|b| format!("{:02x}", b)).collect()
    }

    fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
        let mut mac = HmacSha256::new_from_slice(key).expect("HMAC key accepts any size");
        mac.update(msg);
        mac.finalize().into_bytes().to_vec()
    }

    fn utc_timestamps() -> (String, String) {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let days = secs.div_euclid(86_400);
        let sod = secs.rem_euclid(86_400);
        let hour = sod / 3600;
        let min = (sod % 3600) / 60;
        let sec = sod % 60;
        // Howard Hinnant civil-from-days algorithm
        let z = days + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = (z - era * 146_097) as u64;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
        let mut year = (yoe as i64) + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        if month <= 2 {
            year += 1;
        }
        let date_stamp = format!("{:04}{:02}{:02}", year, month, day);
        let amz_date = format!("{}T{:02}{:02}{:02}Z", date_stamp, hour, min, sec);
        (date_stamp, amz_date)
    }

    fn canonical_query(raw_query: &str) -> String {
        if raw_query.is_empty() {
            return String::new();
        }
        let mut pairs: Vec<(&str, &str)> = raw_query
            .split('&')
            .filter(|p| !p.is_empty())
            .map(|p| p.split_once('=').unwrap_or((p, "")))
            .collect();
        pairs.sort();
        pairs
            .into_iter()
            .map(|(k, v)| format!("{}={}", k, v))
            .collect::<Vec<_>>()
            .join("&")
    }

    fn send_s3(
        &self,
        method: &str,
        path_and_query: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
        allow_retry: bool,
    ) -> UepResult<HttpResponse> {
        let attempts = if allow_retry {
            self.cfg.max_retries.saturating_add(1)
        } else {
            1
        };
        let mut last_err = None;
        for attempt in 0..attempts {
            let res = self.send_s3_once(method, path_and_query, extra_headers, body);
            match res {
                Ok(r) if r.status < 500 || !allow_retry || attempt + 1 == attempts => return Ok(r),
                Ok(r) => {
                    last_err = Some(UepError::new(
                        ErrorCode::ProviderError,
                        format!("S3 transient HTTP {}", r.status),
                    ));
                }
                Err(e) if e.retryable && attempt + 1 < attempts => {
                    last_err = Some(e);
                }
                Err(e) => return Err(e),
            }
            std::thread::sleep(std::time::Duration::from_millis(25 * (attempt as u64 + 1)));
        }
        Err(last_err.unwrap_or_else(|| UepError::new(ErrorCode::ProviderError, "S3 request exhausted retries")))
    }

    fn send_s3_once(
        &self,
        method: &str,
        path_and_query: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
    ) -> UepResult<HttpResponse> {
        if let Some(ref sk) = self.cfg.secret_key {
            let (raw_path, raw_query) = path_and_query.split_once('?').unwrap_or((path_and_query, ""));
            let canon_uri = if self.endpoint.base_path.is_empty() {
                raw_path.to_string()
            } else {
                format!("{}{}", self.endpoint.base_path, raw_path)
            };
            let canon_query = Self::canonical_query(raw_query);
            let payload_hash = Self::sha256_hex(body);
            let (date_stamp, amz_date) = Self::utc_timestamps();
            let host_hdr = format!("{}:{}", self.endpoint.host, self.endpoint.port);
            let mut to_sign: BTreeMap<String, String> = BTreeMap::new();
            to_sign.insert("host".into(), host_hdr);
            to_sign.insert("x-amz-content-sha256".into(), payload_hash.clone());
            to_sign.insert("x-amz-date".into(), amz_date.clone());
            for (k, v) in extra_headers {
                let low = k.to_ascii_lowercase();
                if low.starts_with("x-amz-") {
                    to_sign.insert(low, v.trim().to_string());
                }
            }
            let mut canon_headers = String::new();
            let mut signed_keys = Vec::with_capacity(to_sign.len());
            for (k, v) in &to_sign {
                canon_headers.push_str(k);
                canon_headers.push(':');
                canon_headers.push_str(v);
                canon_headers.push('\n');
                signed_keys.push(k.as_str());
            }
            let signed_headers = signed_keys.join(";");
            let canon_req = format!(
                "{}\n{}\n{}\n{}\n{}\n{}",
                method, canon_uri, canon_query, canon_headers, signed_headers, payload_hash
            );
            let scope = format!("{}/{}/s3/aws4_request", date_stamp, self.cfg.region);
            let string_to_sign = format!(
                "AWS4-HMAC-SHA256\n{}\n{}\n{}",
                amz_date,
                scope,
                Self::sha256_hex(canon_req.as_bytes())
            );
            let k_date = Self::hmac_sha256(format!("AWS4{}", sk).as_bytes(), date_stamp.as_bytes());
            let k_region = Self::hmac_sha256(&k_date, self.cfg.region.as_bytes());
            let k_service = Self::hmac_sha256(&k_region, b"s3");
            let k_signing = Self::hmac_sha256(&k_service, b"aws4_request");
            let sig: String = Self::hmac_sha256(&k_signing, string_to_sign.as_bytes())
                .iter()
                .map(|b| format!("{:02x}", b))
                .collect();
            let auth_val = format!(
                "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
                self.cfg.access_key, scope, signed_headers, sig
            );
            let mut hdrs: Vec<(&str, &str)> = Vec::with_capacity(extra_headers.len() + 4);
            hdrs.push(("X-UEP-Access-Key", self.cfg.access_key.as_str()));
            hdrs.push(("x-amz-date", amz_date.as_str()));
            hdrs.push(("x-amz-content-sha256", payload_hash.as_str()));
            hdrs.push(("Authorization", auth_val.as_str()));
            hdrs.extend_from_slice(extra_headers);
            let final_pq = if canon_query.is_empty() {
                raw_path.to_string()
            } else {
                format!("{}?{}", raw_path, canon_query)
            };
            self.endpoint.request(method, &final_pq, &hdrs, body)
        } else {
            let mut hdrs: Vec<(&str, &str)> = Vec::with_capacity(extra_headers.len() + 1);
            hdrs.push(("X-UEP-Access-Key", self.cfg.access_key.as_str()));
            hdrs.extend_from_slice(extra_headers);
            self.endpoint.request(method, path_and_query, &hdrs, body)
        }
    }
}

fn unescape_xml(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
}

fn extract_xml_blocks<'a>(xml: &'a str, tag: &str) -> Vec<&'a str> {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    let mut blocks = Vec::new();
    let mut rest = xml;
    while let Some(s) = rest.find(&open) {
        let after_open = &rest[s + open.len()..];
        if let Some(e) = after_open.find(&close) {
            blocks.push(&after_open[..e]);
            rest = &after_open[e + close.len()..];
        } else {
            break;
        }
    }
    blocks
}

fn extract_xml_tag(block: &str, tag: &str) -> Option<String> {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    let s = block.find(&open)?;
    let after = &block[s + open.len()..];
    let e = after.find(&close)?;
    Some(unescape_xml(after[..e].trim()))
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
            CapabilitySpec {
                id: "obj.create_bucket".into(),
                version: "0.6".into(),
                effect: Effect::Write,
                required_scope: "obj:write".into(),
                params: vec![ParamSpec::required("bucket", UepType::Text)],
                return_type: UepType::Bool,
                idempotent: true,
                summary: "Create an S3-compatible bucket if authorized.".into(),
            },
            CapabilitySpec {
                id: "obj.enable_versioning".into(),
                version: "0.6".into(),
                effect: Effect::Write,
                required_scope: "obj:write".into(),
                params: vec![ParamSpec::required("bucket", UepType::Text)],
                return_type: UepType::Bool,
                idempotent: true,
                summary: "Enable S3 object versioning on an authorized bucket.".into(),
            },
            CapabilitySpec {
                id: "obj.list_versions".into(),
                version: "0.6".into(),
                effect: Effect::Read,
                required_scope: "obj:read".into(),
                params: vec![
                    ParamSpec::required("bucket", UepType::Text),
                    ParamSpec::optional("prefix", UepType::Text, Value::Text("".into())),
                ],
                return_type: UepType::Table,
                idempotent: true,
                summary: "List all retained S3 object versions in an authorized bucket.".into(),
            },
        ]
    }

    fn invoke(&self, cap_id: &str, args: BTreeMap<String, Value>) -> UepResult<Value> {
        let bucket = args
            .get("bucket")
            .and_then(Value::as_str)
            .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'bucket' must be Text"))?;
        self.authorize_bucket(bucket)?;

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
                let resp = self.send_s3(
                    "GET",
                    &format!("/{}?list-type=2&prefix={}", url_encode(bucket), url_encode(eff_pref)),
                    &[],
                    &[],
                    true,
                )?;
                if resp.status >= 400 {
                    return Err(UepError::new(ErrorCode::ProviderError, format!("obj.list HTTP {}", resp.status)));
                }
                let body_str = resp.body_text();
                let mut rows = Vec::new();
                if body_str.trim_start().starts_with('<') {
                    for blk in extract_xml_blocks(&body_str, "Contents") {
                        let key = extract_xml_tag(blk, "Key").unwrap_or_default();
                        let size = extract_xml_tag(blk, "Size")
                            .and_then(|s| s.parse::<i64>().ok())
                            .unwrap_or(0);
                        let etag = extract_xml_tag(blk, "ETag")
                            .unwrap_or_default()
                            .trim_matches('"')
                            .to_string();
                        let ver = extract_xml_tag(blk, "VersionId").unwrap_or_else(|| "v1".into());
                        rows.push(vec![
                            Value::Text(key),
                            Value::Int(size),
                            Value::Text(etag),
                            Value::Text(ver),
                        ]);
                    }
                } else {
                    let json = resp.json()?;
                    let items = json
                        .as_object()
                        .and_then(|o| o.get("contents"))
                        .and_then(|v| v.as_array())
                        .ok_or_else(|| UepError::new(ErrorCode::ProviderError, "Missing 'contents' in list response"))?;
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
                let resp = self.send_s3("HEAD", &format!("/{}/{}", bucket, key), &[], &[], true)?;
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
                rec.insert(
                    "etag".into(),
                    Value::Text(resp.headers.get("etag").map(|s| s.trim_matches('"').to_string()).unwrap_or_default()),
                );
                rec.insert(
                    "version_id".into(),
                    Value::Text(resp.headers.get("x-amz-version-id").cloned().unwrap_or_else(|| "v1".into())),
                );
                rec.insert(
                    "sha384".into(),
                    Value::Text(
                        resp.headers
                            .get("x-uep-sha384")
                            .or_else(|| resp.headers.get("x-amz-meta-uep-sha384"))
                            .cloned()
                            .unwrap_or_default(),
                    ),
                );
                Ok(Value::Record(rec))
            }
            "obj.get_range" => {
                let key = args.get("key").and_then(Value::as_str)
                    .ok_or_else(|| UepError::new(ErrorCode::TypeError, "'key' must be Text"))?;
                self.authorize_key(key)?;
                let start = args.get("start").and_then(Value::as_i64).unwrap_or(0).max(0);
                let end = args.get("end").and_then(Value::as_i64).unwrap_or(4095).max(start);
                let range_hdr = format!("bytes={}-{}", start, end);
                let resp = self.send_s3(
                    "GET",
                    &format!("/{}/{}", bucket, key),
                    &[("Range", range_hdr.as_str())],
                    &[],
                    true,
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
                let resp = self.send_s3(
                    "PUT",
                    &format!("/{}/{}", bucket, key),
                    &[
                        ("Content-Type", "application/octet-stream"),
                        ("X-UEP-SHA384", digest.as_str()),
                        ("x-amz-meta-uep-sha384", digest.as_str()),
                    ],
                    content.as_bytes(),
                    true,
                )?;
                if resp.status >= 400 {
                    return Err(UepError::new(ErrorCode::ProviderError, format!("obj.put HTTP {}", resp.status)));
                }
                let mut rec = BTreeMap::new();
                rec.insert("bucket".into(), Value::Text(bucket.into()));
                rec.insert("key".into(), Value::Text(key.into()));
                rec.insert("size_bytes".into(), Value::Int(content.len() as i64));
                rec.insert(
                    "etag".into(),
                    Value::Text(
                        resp.headers
                            .get("etag")
                            .map(|s| s.trim_matches('"').to_string())
                            .unwrap_or_else(|| digest[..16].into()),
                    ),
                );
                rec.insert(
                    "version_id".into(),
                    Value::Text(resp.headers.get("x-amz-version-id").cloned().unwrap_or_else(|| "v1".into())),
                );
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
                let resp = self.send_s3("DELETE", &format!("/{}/{}", bucket, key), &[], &[], false)?;
                if resp.status >= 400 {
                    return Err(UepError::new(ErrorCode::ProviderError, format!("obj.delete HTTP {}", resp.status)));
                }
                Ok(Value::Bool(true))
            }
            "obj.create_bucket" => {
                if self.cfg.readonly {
                    return Err(UepError::new(ErrorCode::PermissionDenied, "Object storage provider is read-only"));
                }
                let resp = self.send_s3("PUT", &format!("/{}", url_encode(bucket)), &[], &[], true)?;
                if resp.status >= 400 && resp.status != 409 {
                    return Err(UepError::new(ErrorCode::ProviderError, format!("obj.create_bucket HTTP {}", resp.status)));
                }
                Ok(Value::Bool(true))
            }
            "obj.enable_versioning" => {
                if self.cfg.readonly {
                    return Err(UepError::new(ErrorCode::PermissionDenied, "Object storage provider is read-only"));
                }
                let xml = b"<VersioningConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Status>Enabled</Status></VersioningConfiguration>";
                let resp = self.send_s3(
                    "PUT",
                    &format!("/{}?versioning=", url_encode(bucket)),
                    &[("Content-Type", "application/xml")],
                    xml,
                    true,
                )?;
                if resp.status >= 400 {
                    return Err(UepError::new(ErrorCode::ProviderError, format!("obj.enable_versioning HTTP {}", resp.status)));
                }
                Ok(Value::Bool(true))
            }
            "obj.list_versions" => {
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
                let resp = self.send_s3(
                    "GET",
                    &format!("/{}?versions=&prefix={}", url_encode(bucket), url_encode(eff_pref)),
                    &[],
                    &[],
                    true,
                )?;
                if resp.status >= 400 {
                    return Err(UepError::new(ErrorCode::ProviderError, format!("obj.list_versions HTTP {}", resp.status)));
                }
                let body_str = resp.body_text();
                let mut rows = Vec::new();
                for blk in extract_xml_blocks(&body_str, "Version") {
                    let key = extract_xml_tag(blk, "Key").unwrap_or_default();
                    let vid = extract_xml_tag(blk, "VersionId").unwrap_or_else(|| "null".into());
                    let is_latest = extract_xml_tag(blk, "IsLatest")
                        .map(|v| v.eq_ignore_ascii_case("true"))
                        .unwrap_or(false);
                    let size = extract_xml_tag(blk, "Size")
                        .and_then(|s| s.parse::<i64>().ok())
                        .unwrap_or(0);
                    let etag = extract_xml_tag(blk, "ETag")
                        .unwrap_or_default()
                        .trim_matches('"')
                        .to_string();
                    rows.push(vec![
                        Value::Text(key),
                        Value::Text(vid),
                        Value::Bool(is_latest),
                        Value::Int(size),
                        Value::Text(etag),
                    ]);
                }
                Ok(Value::Table(TableData::new(
                    vec![
                        "key".into(),
                        "version_id".into(),
                        "is_latest".into(),
                        "size_bytes".into(),
                        "etag".into(),
                    ],
                    rows,
                )))
            }
            other => Err(UepError::new(
                ErrorCode::ValidationError,
                format!("Unknown object storage capability '{}'", other),
            )),
        }
    }
}
