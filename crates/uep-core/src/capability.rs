//! Native capability schema, SHA-256 fingerprints, adaptive indexed registry, and provider interface.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, RwLock};

use sha2::{Digest, Sha256};

use crate::ast::Effect;
use crate::error::{ErrorCode, UepError, UepResult};
use crate::security::{PermissionEngine, Principal};
use crate::value::{UepType, Value};

#[derive(Debug, Clone, PartialEq)]
pub struct ParamSpec {
    pub name: String,
    pub ty: UepType,
    pub required: bool,
    pub default: Option<Value>,
}

impl ParamSpec {
    pub fn required(name: impl Into<String>, ty: UepType) -> Self {
        Self {
            name: name.into(),
            ty,
            required: true,
            default: None,
        }
    }

    pub fn optional(name: impl Into<String>, ty: UepType, default: Value) -> Self {
        Self {
            name: name.into(),
            ty,
            required: false,
            default: Some(default),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct CapabilitySpec {
    pub id: String,
    pub version: String,
    pub effect: Effect,
    pub required_scope: String,
    pub params: Vec<ParamSpec>,
    pub return_type: UepType,
    pub idempotent: bool,
    pub summary: String,
}

impl CapabilitySpec {
    /// Compact single-line signature used in selective discovery.
    pub fn compact_signature(&self) -> String {
        let eff = match self.effect {
            Effect::Read => "read",
            Effect::Write => "write",
        };
        let params: Vec<String> = self
            .params
            .iter()
            .map(|p| {
                if p.required {
                    format!("{}:{}", p.name, p.ty)
                } else {
                    format!("{}?:{}", p.name, p.ty)
                }
            })
            .collect();
        format!(
            "{} {}({}) -> {}",
            eff,
            self.id,
            params.join(", "),
            self.return_type
        )
    }

    /// SHA-256 cryptographic fingerprint (first 128 bits as 32 hex chars) of capability contract.
    pub fn digest(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.version.as_bytes());
        hasher.update(b"|");
        hasher.update(self.required_scope.as_bytes());
        hasher.update(b"|");
        hasher.update(self.compact_signature().as_bytes());
        hasher.update(b"|");
        hasher.update(if self.idempotent { b"1" } else { b"0" });
        let out = hasher.finalize();
        let mut hex = String::with_capacity(32);
        for &b in &out[..16] {
            hex.push_str(&format!("{:02x}", b));
        }
        hex
    }
}

/// Optional rich discovery metadata (aliases, dependencies, sensitivity, tags).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CapabilityMeta {
    pub aliases: Vec<String>,
    pub depends_on: Vec<String>,
    pub tags: Vec<String>,
    pub requires_approval: bool,
}

/// Progressive disclosure depth for capability discovery responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisclosureLevel {
    /// Minimal index: ID + effect + digest + short hint (lowest token cost).
    Minimal = 0,
    /// Compact typed signature + summary (default).
    Signature = 1,
    /// Full parameter defaults, aliases, dependencies, and scope metadata.
    Full = 2,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilitySummary {
    pub id: String,
    pub effect: Effect,
    pub signature: String,
    pub summary: String,
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProgressiveCapability {
    pub id: String,
    pub version: String,
    pub effect: Effect,
    pub digest: String,
    pub signature: Option<String>,
    pub summary: Option<String>,
    pub depends_on: Vec<String>,
    pub aliases: Vec<String>,
    pub requires_approval: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ManifestDelta {
    pub manifest_version: u64,
    pub scoped_digest: String,
    pub added_or_updated: Vec<ProgressiveCapability>,
    pub removed_ids: Vec<String>,
}

/// Native provider trait implemented by every UEP backend (no MCP/OpenAPI wrapper).
pub trait Provider: Send + Sync {
    fn namespace(&self) -> &str;
    fn capabilities(&self) -> Vec<CapabilitySpec>;
    fn invoke(&self, cap_id: &str, args: BTreeMap<String, Value>) -> UepResult<Value>;
}

/// Indexed, permission-aware registry scaling from tens to 100,000+ capabilities.
#[derive(Default)]
pub struct CapabilityRegistry {
    providers: HashMap<String, Arc<dyn Provider>>,
    capabilities: BTreeMap<String, CapabilitySpec>,
    metadata: HashMap<String, CapabilityMeta>,
    aliases: HashMap<String, String>,
    cap_to_provider: HashMap<String, String>,
    /// Inverted token index (`token -> sorted cap_ids`) for fast deterministic O(hits) search.
    token_index: HashMap<String, BTreeSet<String>>,
    /// Namespace prefix index (`ns_prefix -> cap_ids`) for hierarchical lookup.
    ns_index: HashMap<String, BTreeSet<String>>,
    /// Monotonic manifest revision counter for delta updates.
    revision: u64,
    /// Per-revision history (`rev -> (changed_ids, removed_ids)`) for delta sync.
    delta_log: Vec<(u64, Vec<String>, Vec<String>)>,
    /// Cache of `(scope_key -> (revision, sha256_digest))` for O(1) warm-cache discovery at 100k+ scale.
    digest_cache: RwLock<HashMap<String, (u64, String)>>,
}

impl Clone for CapabilityRegistry {
    fn clone(&self) -> Self {
        let dc = self
            .digest_cache
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        Self {
            providers: self.providers.clone(),
            capabilities: self.capabilities.clone(),
            metadata: self.metadata.clone(),
            aliases: self.aliases.clone(),
            cap_to_provider: self.cap_to_provider.clone(),
            token_index: self.token_index.clone(),
            ns_index: self.ns_index.clone(),
            revision: self.revision,
            delta_log: self.delta_log.clone(),
            digest_cache: RwLock::new(dc),
        }
    }
}

impl CapabilityRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn register_provider(&mut self, provider: Arc<dyn Provider>) -> UepResult<()> {
        let ns = provider.namespace().to_string();
        if self.providers.contains_key(&ns) {
            return Err(UepError::new(
                ErrorCode::ValidationError,
                format!("Provider namespace '{}' is already registered", ns),
            ));
        }
        let specs = provider.capabilities();
        let mut added = Vec::with_capacity(specs.len());
        for cap in specs {
            if !cap.id.starts_with(&format!("{}.", ns)) {
                return Err(UepError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "Capability '{}' must be prefixed by provider namespace '{}'",
                        cap.id, ns
                    ),
                ));
            }
            if self.capabilities.contains_key(&cap.id) {
                return Err(UepError::new(
                    ErrorCode::ValidationError,
                    format!("Duplicate capability '{}'", cap.id),
                ));
            }
            added.push(cap.id.clone());
            self.cap_to_provider.insert(cap.id.clone(), ns.clone());
            self.index_capability(&cap, &CapabilityMeta::default());
            self.capabilities.insert(cap.id.clone(), cap);
        }
        self.providers.insert(ns, provider);
        self.revision += 1;
        self.delta_log.push((self.revision, added, Vec::new()));
        Ok(())
    }

    /// Registers a standalone capability specification with optional metadata (used by standalone Registry / scale tests).
    pub fn register_spec(&mut self, cap: CapabilitySpec, meta: CapabilityMeta) -> UepResult<()> {
        if self.capabilities.contains_key(&cap.id) {
            return Err(UepError::new(
                ErrorCode::ValidationError,
                format!("Duplicate capability '{}'", cap.id),
            ));
        }
        for alias in &meta.aliases {
            self.aliases.insert(alias.clone(), cap.id.clone());
        }
        self.index_capability(&cap, &meta);
        let id = cap.id.clone();
        self.metadata.insert(id.clone(), meta);
        self.capabilities.insert(id.clone(), cap);
        self.revision += 1;
        self.delta_log.push((self.revision, vec![id], Vec::new()));
        Ok(())
    }

    /// Bulk-registers many capabilities under a single revision for high-scale discovery benchmarks.
    pub fn register_specs_bulk(&mut self, items: Vec<(CapabilitySpec, CapabilityMeta)>) -> UepResult<()> {
        let mut added = Vec::with_capacity(items.len());
        for (cap, meta) in items {
            if self.capabilities.contains_key(&cap.id) {
                return Err(UepError::new(
                    ErrorCode::ValidationError,
                    format!("Duplicate capability '{}'", cap.id),
                ));
            }
            for alias in &meta.aliases {
                self.aliases.insert(alias.clone(), cap.id.clone());
            }
            self.index_capability(&cap, &meta);
            let id = cap.id.clone();
            self.metadata.insert(id.clone(), meta);
            self.capabilities.insert(id.clone(), cap);
            added.push(id);
        }
        self.revision += 1;
        self.delta_log.push((self.revision, added, Vec::new()));
        Ok(())
    }

    /// Replaces or registers a remote provider's capabilities dynamically.
    pub fn upsert_provider(&mut self, provider: Arc<dyn Provider>) -> UepResult<()> {
        let ns = provider.namespace().to_string();
        let removed = self.remove_namespace_internal(&ns);
        let specs = provider.capabilities();
        let mut added = Vec::with_capacity(specs.len());
        for cap in specs {
            if !cap.id.starts_with(&format!("{}.", ns)) {
                return Err(UepError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "Capability '{}' must be prefixed by provider namespace '{}'",
                        cap.id, ns
                    ),
                ));
            }
            added.push(cap.id.clone());
            self.cap_to_provider.insert(cap.id.clone(), ns.clone());
            self.index_capability(&cap, &CapabilityMeta::default());
            self.capabilities.insert(cap.id.clone(), cap);
        }
        self.providers.insert(ns, provider);
        self.revision += 1;
        self.delta_log.push((self.revision, added, removed));
        Ok(())
    }

    fn remove_namespace_internal(&mut self, ns: &str) -> Vec<String> {
        let prefix = format!("{}.", ns);
        let ids: Vec<String> = self
            .capabilities
            .keys()
            .filter(|id| id.starts_with(&prefix))
            .cloned()
            .collect();
        for id in &ids {
            self.capabilities.remove(id);
            self.metadata.remove(id);
            self.cap_to_provider.remove(id);
        }
        self.providers.remove(ns);
        ids
    }

    fn index_capability(&mut self, cap: &CapabilitySpec, meta: &CapabilityMeta) {
        // Index hierarchical namespace prefixes (e.g. "a.b.c" -> "a", "a.b").
        let parts: Vec<&str> = cap.id.split('.').collect();
        let mut prefix = String::new();
        for (idx, part) in parts.iter().enumerate() {
            if idx + 1 >= parts.len() {
                break;
            }
            if !prefix.is_empty() {
                prefix.push('.');
            }
            prefix.push_str(part);
            self.ns_index
                .entry(prefix.clone())
                .or_default()
                .insert(cap.id.clone());
        }

        // Index tokens from id, summary, aliases, and tags.
        let mut tokens = HashSet::new();
        tokenize_keywords(&cap.id, &mut tokens);
        tokenize_keywords(&cap.summary, &mut tokens);
        for a in &meta.aliases {
            tokenize_keywords(a, &mut tokens);
        }
        for t in &meta.tags {
            tokenize_keywords(t, &mut tokens);
        }
        for tok in tokens {
            self.token_index
                .entry(tok)
                .or_default()
                .insert(cap.id.clone());
        }
    }

    pub fn resolve_alias<'a>(&'a self, id_or_alias: &'a str) -> &'a str {
        self.aliases
            .get(id_or_alias)
            .map(String::as_str)
            .unwrap_or(id_or_alias)
    }

    pub fn get_spec(&self, cap_id: &str) -> Option<&CapabilitySpec> {
        let canonical = self.resolve_alias(cap_id);
        self.capabilities.get(canonical)
    }

    pub fn get_meta(&self, cap_id: &str) -> CapabilityMeta {
        let canonical = self.resolve_alias(cap_id);
        self.metadata.get(canonical).cloned().unwrap_or_default()
    }

    pub fn get_provider_for(&self, cap_id: &str) -> Option<Arc<dyn Provider>> {
        let canonical = self.resolve_alias(cap_id);
        self.cap_to_provider
            .get(canonical)
            .and_then(|ns| self.providers.get(ns))
            .cloned()
    }

    pub fn all_specs(&self) -> Vec<&CapabilitySpec> {
        self.capabilities.values().collect()
    }

    /// Computes a deterministic SHA-256 manifest digest scoped exclusively to capabilities visible to `principal`.
    /// Uses a revision-keyed cache so repeated discovery queries at high registry scale (100k+) are O(1).
    pub fn scoped_digest(&self, principal: &Principal) -> String {
        let scope_key: String = principal.scopes.iter().cloned().collect::<Vec<_>>().join(",");
        if let Ok(guard) = self.digest_cache.read() {
            if let Some((rev, cached)) = guard.get(&scope_key) {
                if *rev == self.revision {
                    return cached.clone();
                }
            }
        }
        let mut hasher = Sha256::new();
        for cap in self.capabilities.values() {
            if PermissionEngine::has_scope(principal, &cap.required_scope) {
                hasher.update(cap.id.as_bytes());
                hasher.update(b":");
                hasher.update(cap.digest().as_bytes());
                hasher.update(b";");
            }
        }
        let out = hasher.finalize();
        let mut hex = String::with_capacity(32);
        for &b in &out[..16] {
            hex.push_str(&format!("{:02x}", b));
        }
        if let Ok(mut guard) = self.digest_cache.write() {
            guard.insert(scope_key, (self.revision, hex.clone()));
        }
        hex
    }

    /// Backward-compatible discovery API returning compact summaries.
    pub fn discover(
        &self,
        principal: &Principal,
        namespace: Option<&str>,
        query: Option<&str>,
        effect: Option<Effect>,
        known_digest: Option<&str>,
    ) -> (String, bool, Vec<CapabilitySummary>) {
        let (digest, unchanged, items) = self.discover_adaptive(
            principal,
            namespace,
            query,
            effect,
            known_digest,
            DisclosureLevel::Signature,
            usize::MAX,
            false,
        );
        let summaries = items
            .into_iter()
            .map(|p| CapabilitySummary {
                id: p.id,
                effect: p.effect,
                signature: p.signature.unwrap_or_default(),
                summary: p.summary.unwrap_or_default(),
                digest: p.digest,
            })
            .collect();
        (digest, unchanged, summaries)
    }

    /// Adaptive indexed discovery supporting hierarchical namespaces, keyword intersection,
    /// dependency closure resolution, progressive disclosure, and result limits.
    #[allow(clippy::too_many_arguments)]
    pub fn discover_adaptive(
        &self,
        principal: &Principal,
        namespace: Option<&str>,
        query: Option<&str>,
        effect: Option<Effect>,
        known_digest: Option<&str>,
        disclosure: DisclosureLevel,
        limit: usize,
        include_dependencies: bool,
    ) -> (String, bool, Vec<ProgressiveCapability>) {
        let current_digest = self.scoped_digest(principal);
        if known_digest == Some(current_digest.as_str()) {
            return (current_digest, true, Vec::new());
        }

        // Candidate selection using inverted keyword index + namespace prefix index (sub-ms even at 100k caps!).
        let candidates: Option<BTreeSet<String>> = self.select_candidates(namespace, query);

        let mut matched_ids = Vec::new();
        let mut seen = HashSet::new();

        let iter_ids: Vec<&String> = match &candidates {
            Some(set) => set.iter().collect(),
            None => self.capabilities.keys().collect(),
        };

        for id in iter_ids {
            if matched_ids.len() >= limit {
                break;
            }
            let Some(cap) = self.capabilities.get(id) else {
                continue;
            };
            if !PermissionEngine::has_scope(principal, &cap.required_scope) {
                continue;
            }
            if let Some(eff) = effect {
                if cap.effect != eff {
                    continue;
                }
            }
            if seen.insert(cap.id.clone()) {
                matched_ids.push(cap.id.clone());
            }
        }

        // Dependency closure resolution (if requested, include prerequisite capabilities permitted to principal).
        if include_dependencies {
            let mut idx = 0;
            while idx < matched_ids.len() && matched_ids.len() < limit {
                let id = matched_ids[idx].clone();
                idx += 1;
                if let Some(meta) = self.metadata.get(&id) {
                    for dep in &meta.depends_on {
                        let resolved_dep = self.resolve_alias(dep).to_string();
                        if !seen.contains(&resolved_dep) {
                            if let Some(dep_cap) = self.capabilities.get(&resolved_dep) {
                                if PermissionEngine::has_scope(principal, &dep_cap.required_scope) {
                                    seen.insert(resolved_dep.clone());
                                    matched_ids.push(resolved_dep);
                                    if matched_ids.len() >= limit {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        let results = matched_ids
            .into_iter()
            .filter_map(|id| self.build_progressive(&id, disclosure))
            .collect();

        (current_digest, false, results)
    }

    /// Computes a permission-filtered manifest delta from `since_revision` to current revision.
    pub fn discover_delta(
        &self,
        principal: &Principal,
        since_revision: u64,
        disclosure: DisclosureLevel,
    ) -> ManifestDelta {
        let mut changed = BTreeSet::new();
        let mut removed = BTreeSet::new();
        for (rev, add_ids, rem_ids) in &self.delta_log {
            if *rev > since_revision {
                for id in add_ids {
                    removed.remove(id);
                    changed.insert(id.clone());
                }
                for id in rem_ids {
                    changed.remove(id);
                    removed.insert(id.clone());
                }
            }
        }

        let added_or_updated = changed
            .into_iter()
            .filter_map(|id| {
                let cap = self.capabilities.get(&id)?;
                if PermissionEngine::has_scope(principal, &cap.required_scope) {
                    self.build_progressive(&id, disclosure)
                } else {
                    None
                }
            })
            .collect();

        ManifestDelta {
            manifest_version: self.revision,
            scoped_digest: self.scoped_digest(principal),
            added_or_updated,
            removed_ids: removed.into_iter().collect(),
        }
    }

    fn select_candidates(
        &self,
        namespace: Option<&str>,
        query: Option<&str>,
    ) -> Option<BTreeSet<String>> {
        let mut set: Option<BTreeSet<String>> = None;

        if let Some(ns) = namespace {
            if let Some(ns_set) = self.ns_index.get(ns) {
                set = Some(ns_set.clone());
            } else {
                // Fallback prefix match if namespace wasn't an exact node
                let prefix = format!("{}.", ns);
                let matched: BTreeSet<String> = self
                    .capabilities
                    .keys()
                    .filter(|id| id.starts_with(&prefix))
                    .cloned()
                    .collect();
                set = Some(matched);
            }
        }

        if let Some(q) = query {
            let mut q_tokens = HashSet::new();
            tokenize_keywords(q, &mut q_tokens);
            if !q_tokens.is_empty() {
                for tok in q_tokens {
                    let hits = self.token_index.get(&tok).cloned().unwrap_or_default();
                    set = Some(match set {
                        Some(existing) => existing.intersection(&hits).cloned().collect(),
                        None => hits,
                    });
                }
            }
        }
        set
    }

    fn build_progressive(
        &self,
        id: &str,
        disclosure: DisclosureLevel,
    ) -> Option<ProgressiveCapability> {
        let cap = self.capabilities.get(id)?;
        let meta = self.metadata.get(id).cloned().unwrap_or_default();
        Some(match disclosure {
            DisclosureLevel::Minimal => ProgressiveCapability {
                id: cap.id.clone(),
                version: cap.version.clone(),
                effect: cap.effect,
                digest: cap.digest(),
                signature: None,
                summary: None,
                depends_on: Vec::new(),
                aliases: Vec::new(),
                requires_approval: meta.requires_approval,
            },
            DisclosureLevel::Signature => ProgressiveCapability {
                id: cap.id.clone(),
                version: cap.version.clone(),
                effect: cap.effect,
                digest: cap.digest(),
                signature: Some(cap.compact_signature()),
                summary: Some(cap.summary.clone()),
                depends_on: meta.depends_on,
                aliases: Vec::new(),
                requires_approval: meta.requires_approval,
            },
            DisclosureLevel::Full => ProgressiveCapability {
                id: cap.id.clone(),
                version: cap.version.clone(),
                effect: cap.effect,
                digest: cap.digest(),
                signature: Some(cap.compact_signature()),
                summary: Some(cap.summary.clone()),
                depends_on: meta.depends_on,
                aliases: meta.aliases,
                requires_approval: meta.requires_approval,
            },
        })
    }

    pub fn count(&self) -> usize {
        self.capabilities.len()
    }
}

fn tokenize_keywords(text: &str, out: &mut HashSet<String>) {
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() {
            cur.push(ch.to_ascii_lowercase());
        } else if !cur.is_empty() {
            out.insert(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.insert(cur);
    }
}

pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}
