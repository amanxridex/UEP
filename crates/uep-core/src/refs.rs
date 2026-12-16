//! UEP Reference Intelligence: typed, scope-tainted, provenance-tracked,
//! revocable, snapshot-capable, lazy-evaluated persistent references.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm,
};
use hkdf::Hkdf;
use sha2::Sha384;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::ast::{BinOp, Expr, ExprKind, PipeOp};
use crate::budget::BudgetController;
use crate::error::{ErrorCode, UepError, UepResult};
use crate::quantum::{constant_time_eq, os_random_32, sha384_commit};
use crate::security::{PermissionEngine, Principal};
use crate::transforms::{apply_pipe, eval_row_expr, into_table, TrackedValue};
use crate::value::{RefHandle, TableData, UepType, Value};
use crate::wire::{decode_value_from_slice, encode_value_to_vec};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefMutability {
    Immutable,
    Mutable,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RefProvenance {
    pub source_capabilities: Vec<String>,
    pub parent_refs: Vec<String>,
    pub transforms_applied: Vec<String>,
    pub created_at_ms: u64,
    pub snapshot_seq: u64,
    /// Domain-separated SHA-384 dataset snapshot commitment verifying content & tenant binding.
    pub snapshot_commitment: Option<[u8; 48]>,
}

#[derive(Debug, Clone)]
pub struct ReferencePolicy {
    pub default_ttl_secs: u64,
    pub max_ttl_secs: u64,
    pub max_refs_per_principal: usize,
    pub max_bytes_per_principal: usize,
    /// Encrypt materialized reference payloads at rest using AES-256-GCM + per-tenant HKDF subkeys.
    pub encrypt_at_rest: bool,
}

impl Default for ReferencePolicy {
    fn default() -> Self {
        Self {
            default_ttl_secs: 300,
            max_ttl_secs: 3_600,
            max_refs_per_principal: 128,
            max_bytes_per_principal: 256 * 1024 * 1024, // 256 MiB for 100k-1M row benchmarks
            encrypt_at_rest: false,
        }
    }
}

impl ReferencePolicy {
    /// Post-quantum / Quantum Guard reference storage policy with AES-256-GCM encryption at rest.
    pub fn quantum_protected() -> Self {
        Self {
            encrypt_at_rest: true,
            ..Self::default()
        }
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct RefKeyring {
    master_key: [u8; 32],
    #[zeroize(skip)]
    key_epoch: u32,
    #[zeroize(skip)]
    nonce_seq: AtomicU64,
}

impl RefKeyring {
    fn new_random() -> UepResult<Self> {
        Ok(Self {
            master_key: os_random_32()?,
            key_epoch: 1,
            nonce_seq: AtomicU64::new(0),
        })
    }

    fn derive_subkey(&self, epoch: u32, tenant: &str, ref_id: &str) -> UepResult<[u8; 32]> {
        let mut info = Vec::with_capacity(tenant.len() + ref_id.len() + 16);
        info.extend_from_slice(b"UEP-REF-SUBKEY-v1|");
        info.extend_from_slice(&epoch.to_be_bytes());
        info.push(b'|');
        info.extend_from_slice(tenant.as_bytes());
        info.push(b'|');
        info.extend_from_slice(ref_id.as_bytes());
        let hk = Hkdf::<Sha384>::new(Some(b"UEP-REF-SALT-v1"), &self.master_key);
        let mut out = [0u8; 32];
        hk.expand(&info, &mut out)
            .map_err(|_| UepError::new(ErrorCode::CryptographicError, "HKDF ref subkey failed"))?;
        Ok(out)
    }

    fn seal_value(
        &self,
        ref_id: &str,
        owner_principal: &str,
        tenant: &str,
        val: &Value,
    ) -> UepResult<(Vec<u8>, [u8; 12], u32, [u8; 48])> {
        let encoded = encode_value_to_vec(val);
        let commitment = sha384_commit(
            b"UEP-REF-SNAP-v1",
            &[
                ref_id.as_bytes(),
                owner_principal.as_bytes(),
                tenant.as_bytes(),
                &encoded,
            ],
        );
        let epoch = self.key_epoch;
        let seq = self
            .nonce_seq
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |x| x.checked_add(1))
            .map_err(|_| UepError::new(ErrorCode::CryptographicError, "Reference nonce overflow; rotate key"))?;
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&epoch.to_be_bytes());
        nonce[4..].copy_from_slice(&seq.to_be_bytes());

        let mut subkey = self.derive_subkey(epoch, tenant, ref_id)?;
        let cipher = Aes256Gcm::new(&subkey.into());
        let aad = sha384_commit(
            b"UEP-REF-AAD-v1",
            &[
                ref_id.as_bytes(),
                owner_principal.as_bytes(),
                tenant.as_bytes(),
                &epoch.to_be_bytes(),
                &commitment,
            ],
        );
        let ct = cipher
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: &encoded,
                    aad: &aad,
                },
            )
            .map_err(|_| UepError::new(ErrorCode::CryptographicError, "Reference encryption failed"))?;
        subkey.zeroize();
        Ok((ct, nonce, epoch, commitment))
    }

    fn open_value(
        &self,
        ref_id: &str,
        owner_principal: &str,
        tenant: &str,
        ciphertext: &[u8],
        nonce: [u8; 12],
        key_epoch: u32,
        commitment: &[u8; 48],
    ) -> UepResult<Value> {
        if key_epoch != self.key_epoch {
            return Err(UepError::new(
                ErrorCode::CryptographicError,
                format!(
                    "Reference key epoch {} mismatch against active epoch {}",
                    key_epoch, self.key_epoch
                ),
            ));
        }
        let mut subkey = self.derive_subkey(key_epoch, tenant, ref_id)?;
        let cipher = Aes256Gcm::new(&subkey.into());
        let aad = sha384_commit(
            b"UEP-REF-AAD-v1",
            &[
                ref_id.as_bytes(),
                owner_principal.as_bytes(),
                tenant.as_bytes(),
                &key_epoch.to_be_bytes(),
                commitment,
            ],
        );
        let pt = cipher
            .decrypt(
                &nonce.into(),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                UepError::new(
                    ErrorCode::CryptographicError,
                    "Reference AEAD authentication or tenant binding failed",
                )
            })?;
        subkey.zeroize();

        let recomputed = sha384_commit(
            b"UEP-REF-SNAP-v1",
            &[
                ref_id.as_bytes(),
                owner_principal.as_bytes(),
                tenant.as_bytes(),
                &pt,
            ],
        );
        if !constant_time_eq(&recomputed, commitment) {
            return Err(UepError::new(
                ErrorCode::CryptographicError,
                "Reference snapshot commitment verification failed",
            ));
        }
        decode_value_from_slice(&pt)
    }
}

#[derive(Debug, Clone)]
enum StoredContent {
    Materialized(Value),
    EncryptedMaterialized {
        ciphertext: Vec<u8>,
        nonce: [u8; 12],
        key_epoch: u32,
        commitment: [u8; 48],
    },
    LazyPlan {
        base_ref_id: String,
        ops: Vec<PipeOp>,
    },
}

#[derive(Debug, Clone)]
struct StoredRef {
    id: String,
    owner_principal: String,
    tenant: String,
    session_id: String,
    inherited_scopes: Vec<String>,
    inner_type: UepType,
    row_count: usize,
    byte_size: usize,
    mutability: RefMutability,
    provenance: RefProvenance,
    content: StoredContent,
    expires_at: Instant,
    last_accessed: Instant,
}

impl StoredRef {
    fn to_handle(&self, now: Instant) -> RefHandle {
        let expires_in_ms = self.expires_at.saturating_duration_since(now).as_millis() as u64;
        RefHandle {
            id: self.id.clone(),
            inner_type: self.inner_type.clone(),
            row_count: self.row_count,
            byte_size: self.byte_size,
            expires_in_ms,
        }
    }
}

/// Thread-safe reference manager supporting lazy composition, provenance, snapshots,
/// revocation, TTL expiration, scope taint, and quota enforcement.
pub struct ReferenceManager {
    policy: ReferencePolicy,
    entries: RwLock<HashMap<String, StoredRef>>,
    revoked_refs: RwLock<HashSet<String>>,
    revoked_principals: RwLock<HashSet<String>>,
    snapshot_seq: AtomicU64,
    keyring: RwLock<RefKeyring>,
    storage_path: Option<PathBuf>,
}

impl ReferenceManager {
    pub fn new(policy: ReferencePolicy) -> Self {
        let keyring = RefKeyring::new_random().expect("OS CSPRNG must succeed for RefKeyring");
        Self {
            policy,
            entries: RwLock::new(HashMap::new()),
            revoked_refs: RwLock::new(HashSet::new()),
            revoked_principals: RwLock::new(HashSet::new()),
            snapshot_seq: AtomicU64::new(1),
            keyring: RwLock::new(keyring),
            storage_path: None,
        }
    }

    pub fn new_encrypted(mut policy: ReferencePolicy) -> Self {
        policy.encrypt_at_rest = true;
        Self::new(policy)
    }

    /// Opens or initializes a durable encrypted reference store on disk (`refs_vault.bin`).
    /// Survives process crashes/restarts while preserving AES-256-GCM ciphertext entries,
    /// epoch master keys, snapshot commitments, and revoked ref/principal tombstones.
    pub fn open_persistent(dir: impl AsRef<Path>, mut policy: ReferencePolicy) -> UepResult<Self> {
        policy.encrypt_at_rest = true;
        std::fs::create_dir_all(dir.as_ref()).map_err(|e| {
            UepError::new(
                ErrorCode::ProviderError,
                format!("Failed creating ref vault dir: {}", e),
            )
        })?;
        let vault_path = dir.as_ref().join("refs_vault.bin");
        let rm = Self {
            policy,
            entries: RwLock::new(HashMap::new()),
            revoked_refs: RwLock::new(HashSet::new()),
            revoked_principals: RwLock::new(HashSet::new()),
            snapshot_seq: AtomicU64::new(1),
            keyring: RwLock::new(RefKeyring::new_random()?),
            storage_path: Some(vault_path.clone()),
        };
        if vault_path.exists() {
            rm.load_vault(&vault_path)?;
        } else {
            rm.persist_vault()?;
        }
        Ok(rm)
    }

    fn now_unix_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    fn persist_vault(&self) -> UepResult<()> {
        let Some(ref path) = self.storage_path else {
            return Ok(());
        };
        let now_inst = Instant::now();
        let now_unix = Self::now_unix_secs();

        let kr = self.keyring.read().map_err(|_| {
            UepError::new(ErrorCode::ProviderError, "Reference keyring lock poisoned")
        })?;
        let rev_refs = self.revoked_refs.read().map_err(|_| {
            UepError::new(ErrorCode::ProviderError, "Revoked refs lock poisoned")
        })?;
        let rev_princ = self.revoked_principals.read().map_err(|_| {
            UepError::new(ErrorCode::ProviderError, "Revoked principals lock poisoned")
        })?;
        let entries = self.entries.read().map_err(|_| {
            UepError::new(ErrorCode::ProviderError, "Entries lock poisoned")
        })?;

        let mut body = Vec::new();
        body.extend_from_slice(b"UEPVLT01");
        body.extend_from_slice(&kr.master_key);
        body.extend_from_slice(&kr.key_epoch.to_be_bytes());
        body.extend_from_slice(&kr.nonce_seq.load(Ordering::Relaxed).to_be_bytes());
        body.extend_from_slice(&self.snapshot_seq.load(Ordering::Relaxed).to_be_bytes());

        body.extend_from_slice(&(rev_refs.len() as u32).to_be_bytes());
        for r in rev_refs.iter() {
            v_write_str(&mut body, r);
        }
        body.extend_from_slice(&(rev_princ.len() as u32).to_be_bytes());
        for p in rev_princ.iter() {
            v_write_str(&mut body, p);
        }

        let mut enc_entries = Vec::new();
        for e in entries.values() {
            if e.expires_at <= now_inst {
                continue;
            }
            if let StoredContent::EncryptedMaterialized {
                ciphertext,
                nonce,
                key_epoch,
                commitment,
            } = &e.content
            {
                enc_entries.push((e, ciphertext, *nonce, *key_epoch, *commitment));
            }
        }
        body.extend_from_slice(&(enc_entries.len() as u32).to_be_bytes());
        for (e, ct, nonce, epoch, comm) in enc_entries {
            v_write_str(&mut body, &e.id);
            v_write_str(&mut body, &e.owner_principal);
            v_write_str(&mut body, &e.tenant);
            v_write_str(&mut body, &e.session_id);
            body.extend_from_slice(&(e.inherited_scopes.len() as u32).to_be_bytes());
            for s in &e.inherited_scopes {
                v_write_str(&mut body, s);
            }
            body.extend_from_slice(&(e.row_count as u64).to_be_bytes());
            body.extend_from_slice(&(e.byte_size as u64).to_be_bytes());
            body.push(match e.mutability {
                RefMutability::Immutable => 0,
                RefMutability::Mutable => 1,
            });
            let rem_secs = e.expires_at.saturating_duration_since(now_inst).as_secs();
            let exp_unix = now_unix.saturating_add(rem_secs);
            body.extend_from_slice(&exp_unix.to_be_bytes());
            body.extend_from_slice(&e.provenance.created_at_ms.to_be_bytes());
            body.extend_from_slice(&e.provenance.snapshot_seq.to_be_bytes());
            body.extend_from_slice(&nonce);
            body.extend_from_slice(&epoch.to_be_bytes());
            body.extend_from_slice(&comm);
            body.extend_from_slice(&(ct.len() as u32).to_be_bytes());
            body.extend_from_slice(ct);
        }

        let mac = sha384_commit(b"UEP-REF-VAULT-v1", &[&body]);
        body.extend_from_slice(&mac);

        let tmp = path.with_extension("tmp");
        {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp).map_err(|e| {
                UepError::new(
                    ErrorCode::ProviderError,
                    format!("Failed creating temp ref vault: {}", e),
                )
            })?;
            f.write_all(&body).and_then(|_| f.sync_all()).map_err(|e| {
                UepError::new(
                    ErrorCode::ProviderError,
                    format!("Failed syncing ref vault: {}", e),
                )
            })?;
        }
        std::fs::rename(&tmp, path).map_err(|e| {
            UepError::new(
                ErrorCode::ProviderError,
                format!("Failed replacing ref vault: {}", e),
            )
        })
    }

    fn load_vault(&self, path: &Path) -> UepResult<()> {
        let raw = std::fs::read(path).map_err(|e| {
            UepError::new(
                ErrorCode::ProviderError,
                format!("Failed reading ref vault: {}", e),
            )
        })?;
        if raw.len() < 8 + 32 + 4 + 8 + 8 + 48 || &raw[0..8] != b"UEPVLT01" {
            return Err(UepError::new(
                ErrorCode::CryptographicError,
                "Invalid persisted reference vault header",
            ));
        }
        let payload_end = raw.len() - 48;
        let mac = sha384_commit(b"UEP-REF-VAULT-v1", &[&raw[..payload_end]]);
        if !constant_time_eq(&mac, &raw[payload_end..]) {
            return Err(UepError::new(
                ErrorCode::CryptographicError,
                "Persisted reference vault integrity verification failed",
            ));
        }
        let d = &raw[..payload_end];
        let mut p = 8usize;
        let mut master = [0u8; 32];
        master.copy_from_slice(v_read_bytes(d, &mut p, 32)?);
        let key_epoch = v_read_u32(d, &mut p)?;
        let nonce_seq = v_read_u64(d, &mut p)?;
        let snap_seq = v_read_u64(d, &mut p)?;

        let n_rr = v_read_u32(d, &mut p)? as usize;
        let mut rr = HashSet::with_capacity(n_rr);
        for _ in 0..n_rr {
            rr.insert(v_read_str(d, &mut p)?);
        }
        let n_rp = v_read_u32(d, &mut p)? as usize;
        let mut rp = HashSet::with_capacity(n_rp);
        for _ in 0..n_rp {
            rp.insert(v_read_str(d, &mut p)?);
        }

        let n_ent = v_read_u32(d, &mut p)? as usize;
        let now_unix = Self::now_unix_secs();
        let now_inst = Instant::now();
        let mut loaded = HashMap::new();
        for _ in 0..n_ent {
            let id = v_read_str(d, &mut p)?;
            let owner_principal = v_read_str(d, &mut p)?;
            let tenant = v_read_str(d, &mut p)?;
            let session_id = v_read_str(d, &mut p)?;
            let sc_n = v_read_u32(d, &mut p)? as usize;
            let mut inherited_scopes = Vec::with_capacity(sc_n);
            for _ in 0..sc_n {
                inherited_scopes.push(v_read_str(d, &mut p)?);
            }
            let row_count = v_read_u64(d, &mut p)? as usize;
            let byte_size = v_read_u64(d, &mut p)? as usize;
            let mutability = if v_read_bytes(d, &mut p, 1)?[0] == 1 {
                RefMutability::Mutable
            } else {
                RefMutability::Immutable
            };
            let exp_unix = v_read_u64(d, &mut p)?;
            let created_at_ms = v_read_u64(d, &mut p)?;
            let snapshot_seq = v_read_u64(d, &mut p)?;
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(v_read_bytes(d, &mut p, 12)?);
            let epoch = v_read_u32(d, &mut p)?;
            let mut commitment = [0u8; 48];
            commitment.copy_from_slice(v_read_bytes(d, &mut p, 48)?);
            let ct_len = v_read_u32(d, &mut p)? as usize;
            let ciphertext = v_read_bytes(d, &mut p, ct_len)?.to_vec();

            if exp_unix > now_unix && !rr.contains(&id) && !rp.contains(&owner_principal) {
                loaded.insert(
                    id.clone(),
                    StoredRef {
                        id,
                        owner_principal,
                        tenant,
                        session_id,
                        inherited_scopes,
                        inner_type: UepType::Table,
                        row_count,
                        byte_size,
                        mutability,
                        provenance: RefProvenance {
                            source_capabilities: Vec::new(),
                            parent_refs: Vec::new(),
                            transforms_applied: Vec::new(),
                            created_at_ms,
                            snapshot_seq,
                            snapshot_commitment: Some(commitment),
                        },
                        content: StoredContent::EncryptedMaterialized {
                            ciphertext,
                            nonce,
                            key_epoch: epoch,
                            commitment,
                        },
                        expires_at: now_inst + Duration::from_secs(exp_unix - now_unix),
                        last_accessed: now_inst,
                    },
                );
            }
        }

        if let Ok(mut kr) = self.keyring.write() {
            kr.master_key = master;
            kr.key_epoch = key_epoch;
            kr.nonce_seq.store(nonce_seq, Ordering::SeqCst);
        }
        self.snapshot_seq.store(snap_seq, Ordering::Relaxed);
        if let Ok(mut g) = self.revoked_refs.write() {
            *g = rr;
        }
        if let Ok(mut g) = self.revoked_principals.write() {
            *g = rp;
        }
        if let Ok(mut g) = self.entries.write() {
            *g = loaded;
        }
        Ok(())
    }

    fn next_opaque_id(&self) -> UepResult<String> {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|e| {
            UepError::new(
                ErrorCode::ProviderError,
                format!("OS CSPRNG failed generating reference ID: {}", e),
            )
        })?;
        let mut hex = String::with_capacity(36);
        hex.push_str("ref_");
        for b in bytes {
            hex.push_str(&format!("{:02x}", b));
        }
        Ok(hex)
    }

    fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    pub fn store(
        &self,
        principal: &Principal,
        session_id: &str,
        value: Value,
        inherited_scopes: BTreeSet<String>,
        ttl_secs: Option<u64>,
    ) -> UepResult<RefHandle> {
        self.store_with_options(
            principal,
            session_id,
            value,
            inherited_scopes,
            ttl_secs,
            RefMutability::Immutable,
            RefProvenance::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn store_with_options(
        &self,
        principal: &Principal,
        session_id: &str,
        value: Value,
        inherited_scopes: BTreeSet<String>,
        ttl_secs: Option<u64>,
        mutability: RefMutability,
        mut provenance: RefProvenance,
    ) -> UepResult<RefHandle> {
        if let Value::Ref(existing) = value {
            return Ok(existing);
        }
        self.check_not_revoked(&principal.id, None)?;

        let ttl = ttl_secs
            .unwrap_or(self.policy.default_ttl_secs)
            .clamp(1, self.policy.max_ttl_secs);
        let now = Instant::now();
        let inner_type = value.uep_type();
        let row_count = value.row_count();
        let byte_size = value.estimated_bytes();

        if byte_size > self.policy.max_bytes_per_principal {
            return Err(UepError::new(
                ErrorCode::BudgetExceeded,
                format!(
                    "Reference size {} bytes exceeds principal max quota {} bytes",
                    byte_size, self.policy.max_bytes_per_principal
                ),
            ));
        }

        provenance.created_at_ms = Self::now_ms();
        provenance.snapshot_seq = self.snapshot_seq.fetch_add(1, Ordering::Relaxed);

        // Perform encoding, SHA-384 hashing, and AES-256-GCM sealing outside `entries.write()`
        // so concurrent threads never serialize on the global reference map lock.
        let id = self.next_opaque_id()?;
        let (content, commitment) = if self.policy.encrypt_at_rest {
            let kr = self.keyring.read().map_err(|_| {
                UepError::new(ErrorCode::ProviderError, "Reference keyring lock poisoned")
            })?;
            let (ciphertext, nonce, key_epoch, commitment) =
                kr.seal_value(&id, &principal.id, &principal.tenant, &value)?;
            (
                StoredContent::EncryptedMaterialized {
                    ciphertext,
                    nonce,
                    key_epoch,
                    commitment,
                },
                commitment,
            )
        } else {
            let encoded = encode_value_to_vec(&value);
            let commitment = sha384_commit(
                b"UEP-REF-SNAP-v1",
                &[
                    id.as_bytes(),
                    principal.id.as_bytes(),
                    principal.tenant.as_bytes(),
                    &encoded,
                ],
            );
            (StoredContent::Materialized(value), commitment)
        };
        provenance.snapshot_commitment = Some(commitment);

        let entry = StoredRef {
            id: id.clone(),
            owner_principal: principal.id.clone(),
            tenant: principal.tenant.clone(),
            session_id: session_id.to_string(),
            inherited_scopes: inherited_scopes.into_iter().collect(),
            inner_type,
            row_count,
            byte_size,
            mutability,
            provenance,
            content,
            expires_at: now + Duration::from_secs(ttl),
            last_accessed: now,
        };
        let handle = entry.to_handle(now);
        {
            let mut guard = self.entries.write().map_err(|_| {
                UepError::new(ErrorCode::ProviderError, "Reference store lock poisoned")
            })?;
            self.gc_and_enforce_quota(&mut guard, principal, byte_size, now);
            guard.insert(id, entry);
        }
        self.persist_vault()?;
        Ok(handle)
    }

    /// Creates a lazy chained transformation reference over an existing reference
    /// without materializing or copying the underlying dataset.
    pub fn store_lazy_plan(
        &self,
        principal: &Principal,
        session_id: &str,
        base_ref_id: &str,
        ops: Vec<PipeOp>,
        ttl_secs: Option<u64>,
    ) -> UepResult<RefHandle> {
        self.check_not_revoked(&principal.id, Some(base_ref_id))?;
        let now = Instant::now();

        let (base_scopes, base_rows, mut prov) = {
            let guard = self.entries.read().map_err(|_| {
                UepError::new(ErrorCode::ProviderError, "Reference store lock poisoned")
            })?;
            let base = guard.get(base_ref_id).ok_or_else(|| {
                UepError::new(
                    ErrorCode::ReferenceNotFound,
                    format!("Base reference '{}' does not exist", base_ref_id),
                )
            })?;
            if base.expires_at <= now {
                return Err(UepError::new(
                    ErrorCode::ReferenceNotFound,
                    format!("Base reference '{}' has expired", base_ref_id),
                ));
            }
            if base.owner_principal != principal.id || base.tenant != principal.tenant {
                return Err(UepError::new(
                    ErrorCode::PermissionDenied,
                    "Cross-principal or cross-tenant lazy composition denied",
                ));
            }
            PermissionEngine::check_all_scopes(principal, &base.inherited_scopes)?;
            (
                base.inherited_scopes.clone(),
                base.row_count,
                base.provenance.clone(),
            )
        };

        let fused_ops = fuse_pipe_ops(ops);
        for op in &fused_ops {
            prov.transforms_applied.push(format!("{:?}", op));
        }
        prov.parent_refs.push(base_ref_id.to_string());
        prov.created_at_ms = Self::now_ms();
        prov.snapshot_seq = self.snapshot_seq.fetch_add(1, Ordering::Relaxed);

        let ttl = ttl_secs
            .unwrap_or(self.policy.default_ttl_secs)
            .clamp(1, self.policy.max_ttl_secs);
        let plan_byte_size = 128 + fused_ops.len() * 64;

        let mut guard = self.entries.write().map_err(|_| {
            UepError::new(ErrorCode::ProviderError, "Reference store lock poisoned")
        })?;
        self.gc_and_enforce_quota(&mut guard, principal, plan_byte_size, now);

        let id = self.next_opaque_id()?;
        let entry = StoredRef {
            id: id.clone(),
            owner_principal: principal.id.clone(),
            tenant: principal.tenant.clone(),
            session_id: session_id.to_string(),
            inherited_scopes: base_scopes,
            inner_type: UepType::Table,
            row_count: base_rows, // upper bound estimate prior to selective materialisation
            byte_size: plan_byte_size,
            mutability: RefMutability::Immutable,
            provenance: prov,
            content: StoredContent::LazyPlan {
                base_ref_id: base_ref_id.to_string(),
                ops: fused_ops,
            },
            expires_at: now + Duration::from_secs(ttl),
            last_accessed: now,
        };
        let handle = entry.to_handle(now);
        guard.insert(id, entry);
        drop(guard);
        self.persist_vault()?;
        Ok(handle)
    }

    /// Creates an immutable snapshot from an existing reference (mutable or immutable).
    pub fn snapshot(
        &self,
        principal: &Principal,
        session_id: &str,
        ref_id: &str,
        ttl_secs: Option<u64>,
    ) -> UepResult<RefHandle> {
        let (val, scopes, _) = self.resolve(principal, ref_id)?;
        let mut prov = self.provenance(principal, ref_id)?;
        prov.parent_refs.push(ref_id.to_string());
        prov.transforms_applied.push("snapshot".to_string());
        self.store_with_options(
            principal,
            session_id,
            val,
            scopes,
            ttl_secs,
            RefMutability::Immutable,
            prov,
        )
    }

    /// Appends rows to an explicitly mutable tabular reference.
    pub fn mutate_append(
        &self,
        principal: &Principal,
        ref_id: &str,
        new_rows: Vec<Vec<Value>>,
    ) -> UepResult<RefHandle> {
        self.check_not_revoked(&principal.id, Some(ref_id))?;
        let now = Instant::now();
        let mut guard = self.entries.write().map_err(|_| {
            UepError::new(ErrorCode::ProviderError, "Reference store lock poisoned")
        })?;
        let entry = guard.get_mut(ref_id).ok_or_else(|| {
            UepError::new(
                ErrorCode::ReferenceNotFound,
                format!("Reference '{}' does not exist", ref_id),
            )
        })?;
        if entry.expires_at <= now {
            guard.remove(ref_id);
            return Err(UepError::new(
                ErrorCode::ReferenceNotFound,
                format!("Reference '{}' has expired", ref_id),
            ));
        }
        if entry.owner_principal != principal.id || entry.tenant != principal.tenant {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                "Cannot mutate reference owned by another principal",
            ));
        }
        PermissionEngine::check_all_scopes(principal, &entry.inherited_scopes)?;
        if entry.mutability != RefMutability::Mutable {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                format!("Reference '{}' is immutable", ref_id),
            ));
        }
        let entry_id = entry.id.clone();
        let entry_owner = entry.owner_principal.clone();
        let entry_tenant = entry.tenant.clone();
        match &mut entry.content {
            StoredContent::Materialized(Value::Table(t)) => {
                let width = t.columns.len();
                for row in new_rows {
                    let mut r = row;
                    r.resize(width, Value::Null);
                    t.rows.push(r);
                }
                entry.row_count = t.rows.len();
                let updated = Value::Table(t.clone());
                entry.byte_size = updated.estimated_bytes();
                let encoded = encode_value_to_vec(&updated);
                entry.provenance.snapshot_commitment = Some(sha384_commit(
                    b"UEP-REF-SNAP-v1",
                    &[
                        entry_id.as_bytes(),
                        entry_owner.as_bytes(),
                        entry_tenant.as_bytes(),
                        &encoded,
                    ],
                ));
                entry.provenance.snapshot_seq = self.snapshot_seq.fetch_add(1, Ordering::Relaxed);
                entry.last_accessed = now;
                Ok(entry.to_handle(now))
            }
            StoredContent::EncryptedMaterialized {
                ciphertext,
                nonce,
                key_epoch,
                commitment,
            } => {
                let kr = self.keyring.read().map_err(|_| {
                    UepError::new(ErrorCode::ProviderError, "Reference keyring lock poisoned")
                })?;
                let val = kr.open_value(
                    &entry_id,
                    &entry_owner,
                    &entry_tenant,
                    ciphertext,
                    *nonce,
                    *key_epoch,
                    commitment,
                )?;
                let mut t = match val {
                    Value::Table(t) => t,
                    _ => {
                        return Err(UepError::new(
                            ErrorCode::TypeError,
                            "mutate_append requires a Table reference",
                        ))
                    }
                };
                let width = t.columns.len();
                for row in new_rows {
                    let mut r = row;
                    r.resize(width, Value::Null);
                    t.rows.push(r);
                }
                entry.row_count = t.rows.len();
                let updated = Value::Table(t);
                entry.byte_size = updated.estimated_bytes();
                let (new_ct, new_nonce, new_epoch, new_comm) =
                    kr.seal_value(&entry_id, &entry_owner, &entry_tenant, &updated)?;
                *ciphertext = new_ct;
                *nonce = new_nonce;
                *key_epoch = new_epoch;
                *commitment = new_comm;
                entry.provenance.snapshot_commitment = Some(new_comm);
                entry.provenance.snapshot_seq = self.snapshot_seq.fetch_add(1, Ordering::Relaxed);
                entry.last_accessed = now;
                Ok(entry.to_handle(now))
            }
            _ => Err(UepError::new(
                ErrorCode::TypeError,
                "mutate_append requires a materialized Table reference",
            )),
        }
    }

    /// Evaluates a single-pass fused query (filter + optional limit) directly over a reference
    /// without cloning intermediate full tables when the reference is materialized.
    pub fn selective_filter_limit(
        &self,
        principal: &Principal,
        ref_id: &str,
        pred: Option<&Expr>,
        limit: Option<usize>,
        budget: &BudgetController,
    ) -> UepResult<(TableData, BTreeSet<String>)> {
        self.check_not_revoked(&principal.id, Some(ref_id))?;
        let now = Instant::now();
        let cap = limit.unwrap_or(usize::MAX);

        // Zero-copy read-lock fast path for materialized Table references.
        {
            let guard = self.entries.read().map_err(|_| {
                UepError::new(ErrorCode::ProviderError, "Reference store lock poisoned")
            })?;
            if let Some(entry) = guard.get(ref_id) {
                if entry.expires_at <= now {
                    return Err(UepError::new(
                        ErrorCode::ReferenceNotFound,
                        format!("Reference '{}' has expired", ref_id),
                    ));
                }
                if entry.owner_principal != principal.id || entry.tenant != principal.tenant {
                    return Err(UepError::new(
                        ErrorCode::PermissionDenied,
                        format!(
                            "Principal '{}' does not own reference '{}'",
                            principal.id, ref_id
                        ),
                    ));
                }
                PermissionEngine::check_all_scopes(principal, &entry.inherited_scopes)?;
                if let StoredContent::Materialized(Value::Table(ref table)) = entry.content {
                    let scopes: BTreeSet<String> = entry.inherited_scopes.iter().cloned().collect();
                    let mut kept = Vec::new();
                    for (idx, row) in table.rows.iter().enumerate() {
                        if idx & 1023 == 0 {
                            budget.check_time_and_cancel()?;
                        }
                        if kept.len() >= cap {
                            break;
                        }
                        if let Some(p) = pred {
                            let row_map = table.row_as_record(row);
                            if eval_row_expr(p, &row_map)?.as_bool() == Some(true) {
                                kept.push(row.clone());
                            }
                        } else {
                            kept.push(row.clone());
                        }
                    }
                    return Ok((TableData::new(table.columns.clone(), kept), scopes));
                }
            }
        }

        // Fallback path for LazyPlan or List<Record> references.
        let (val, scopes, _) = self.resolve_materialized(principal, ref_id, budget)?;
        let table = into_table(val)?;
        let mut kept = Vec::new();
        for (idx, row) in table.rows.iter().enumerate() {
            if idx & 1023 == 0 {
                budget.check_time_and_cancel()?;
            }
            if kept.len() >= cap {
                break;
            }
            if let Some(p) = pred {
                let row_map = table.row_as_record(row);
                if eval_row_expr(p, &row_map)?.as_bool() == Some(true) {
                    kept.push(row.clone());
                }
            } else {
                kept.push(row.clone());
            }
        }
        Ok((TableData::new(table.columns, kept), scopes))
    }

    /// Resolves a reference after checking revocation, existence, TTL, ownership, tenant, and scopes.
    pub fn resolve(
        &self,
        principal: &Principal,
        ref_id: &str,
    ) -> UepResult<(Value, BTreeSet<String>, RefHandle)> {
        let budget = BudgetController::new(principal.budget_ceiling);
        self.resolve_materialized(principal, ref_id, &budget)
    }

    fn resolve_materialized(
        &self,
        principal: &Principal,
        ref_id: &str,
        budget: &BudgetController,
    ) -> UepResult<(Value, BTreeSet<String>, RefHandle)> {
        self.check_not_revoked(&principal.id, Some(ref_id))?;
        let now = Instant::now();

        enum RawStep {
            Ready(Value, BTreeSet<String>, RefHandle),
            Encrypted(String, String, String, Vec<u8>, [u8; 12], u32, [u8; 48], BTreeSet<String>, RefHandle),
            Lazy(String, Vec<PipeOp>, BTreeSet<String>, RefHandle, String),
        }

        enum Step {
            Ready(Value, BTreeSet<String>, RefHandle),
            Lazy(String, Vec<PipeOp>, BTreeSet<String>, RefHandle, String),
        }

        let raw_step = {
            let guard = self.entries.read().map_err(|_| {
                UepError::new(ErrorCode::ProviderError, "Reference store lock poisoned")
            })?;
            let entry = guard.get(ref_id).ok_or_else(|| {
                UepError::new(
                    ErrorCode::ReferenceNotFound,
                    format!("Reference '{}' does not exist", ref_id),
                )
            })?;
            if entry.expires_at <= now {
                drop(guard);
                if let Ok(mut w) = self.entries.write() {
                    w.remove(ref_id);
                }
                return Err(UepError::new(
                    ErrorCode::ReferenceNotFound,
                    format!("Reference '{}' has expired", ref_id),
                ));
            }
            if entry.owner_principal != principal.id || entry.tenant != principal.tenant {
                return Err(UepError::new(
                    ErrorCode::PermissionDenied,
                    format!(
                        "Principal '{}' does not own reference '{}'",
                        principal.id, ref_id
                    ),
                ));
            }
            PermissionEngine::check_all_scopes(principal, &entry.inherited_scopes)?;
            let scopes: BTreeSet<String> = entry.inherited_scopes.iter().cloned().collect();
            let handle = entry.to_handle(now);
            match &entry.content {
                StoredContent::Materialized(val) => RawStep::Ready(val.clone(), scopes, handle),
                StoredContent::EncryptedMaterialized {
                    ciphertext,
                    nonce,
                    key_epoch,
                    commitment,
                } => RawStep::Encrypted(
                    entry.id.clone(),
                    entry.owner_principal.clone(),
                    entry.tenant.clone(),
                    ciphertext.clone(),
                    *nonce,
                    *key_epoch,
                    *commitment,
                    scopes,
                    handle,
                ),
                StoredContent::LazyPlan { base_ref_id, ops } => RawStep::Lazy(
                    base_ref_id.clone(),
                    ops.clone(),
                    scopes,
                    handle,
                    entry.session_id.clone(),
                ),
            }
        };

        let step = match raw_step {
            RawStep::Ready(v, s, h) => Step::Ready(v, s, h),
            RawStep::Encrypted(eid, owner, tenant, ct, nonce, epoch, comm, scopes, handle) => {
                let kr = self.keyring.read().map_err(|_| {
                    UepError::new(ErrorCode::ProviderError, "Reference keyring lock poisoned")
                })?;
                let val = kr.open_value(&eid, &owner, &tenant, &ct, nonce, epoch, &comm)?;
                Step::Ready(val, scopes, handle)
            }
            RawStep::Lazy(b, ops, s, h, sid) => Step::Lazy(b, ops, s, h, sid),
        };

        match step {
            Step::Ready(v, s, h) => Ok((v, s, h)),
            Step::Lazy(base_id, ops, scopes, mut handle, sess_id) => {
                let (base_val, base_scopes, _) =
                    self.resolve_materialized(principal, &base_id, budget)?;
                let mut merged_scopes = scopes;
                merged_scopes.extend(base_scopes);

                // Fast path: if ops starts with [Filter(p), Limit(n)] or [Filter(p)], evaluate in single pass!
                let mut tv = TrackedValue::with_scopes(base_val, merged_scopes);
                let mut idx = 0usize;
                while idx < ops.len() {
                    if let (PipeOp::Filter(p), Some(PipeOp::Limit(n))) =
                        (&ops[idx], ops.get(idx + 1))
                    {
                        if let Value::Table(ref t) = tv.value {
                            let mut kept = Vec::new();
                            for (ri, row) in t.rows.iter().enumerate() {
                                if ri & 1023 == 0 {
                                    budget.check_time_and_cancel()?;
                                }
                                let rm = t.row_as_record(row);
                                if eval_row_expr(p, &rm)?.as_bool() == Some(true) {
                                    kept.push(row.clone());
                                    if kept.len() >= *n {
                                        break;
                                    }
                                }
                            }
                            tv.value = Value::Table(TableData::new(t.columns.clone(), kept));
                            idx += 2;
                            continue;
                        }
                    }
                    tv = apply_pipe(tv, &ops[idx], self, principal, &sess_id, budget)?;
                    idx += 1;
                }
                handle.row_count = tv.value.row_count();
                handle.byte_size = tv.value.estimated_bytes();
                handle.inner_type = tv.value.uep_type();
                Ok((tv.value, tv.scopes, handle))
            }
        }
    }

    pub fn provenance(&self, principal: &Principal, ref_id: &str) -> UepResult<RefProvenance> {
        self.check_not_revoked(&principal.id, Some(ref_id))?;
        let guard = self.entries.read().map_err(|_| {
            UepError::new(ErrorCode::ProviderError, "Reference store lock poisoned")
        })?;
        let entry = guard.get(ref_id).ok_or_else(|| {
            UepError::new(
                ErrorCode::ReferenceNotFound,
                format!("Reference '{}' does not exist", ref_id),
            )
        })?;
        if entry.owner_principal != principal.id || entry.tenant != principal.tenant {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                "Cannot inspect provenance of another principal's reference",
            ));
        }
        Ok(entry.provenance.clone())
    }

    pub fn inspect(&self, principal: &Principal, ref_id: &str) -> UepResult<RefHandle> {
        self.check_not_revoked(&principal.id, Some(ref_id))?;
        let now = Instant::now();
        let guard = self.entries.read().map_err(|_| {
            UepError::new(ErrorCode::ProviderError, "Reference store lock poisoned")
        })?;
        let entry = guard.get(ref_id).ok_or_else(|| {
            UepError::new(
                ErrorCode::ReferenceNotFound,
                format!("Reference '{}' does not exist", ref_id),
            )
        })?;
        if entry.expires_at <= now {
            return Err(UepError::new(
                ErrorCode::ReferenceNotFound,
                format!("Reference '{}' has expired", ref_id),
            ));
        }
        if entry.owner_principal != principal.id || entry.tenant != principal.tenant {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                "Cannot inspect another principal's reference",
            ));
        }
        PermissionEngine::check_all_scopes(principal, &entry.inherited_scopes)?;
        Ok(entry.to_handle(now))
    }

    /// Verifies that the stored reference matches its cryptographic snapshot commitment
    /// and is intact under encryption & tenant binding.
    pub fn verify_snapshot_commitment(&self, principal: &Principal, ref_id: &str) -> UepResult<[u8; 48]> {
        let (val, _, _) = self.resolve(principal, ref_id)?;
        let encoded = encode_value_to_vec(&val);
        let recomputed = sha384_commit(
            b"UEP-REF-SNAP-v1",
            &[
                ref_id.as_bytes(),
                principal.id.as_bytes(),
                principal.tenant.as_bytes(),
                &encoded,
            ],
        );
        let guard = self.entries.read().map_err(|_| {
            UepError::new(ErrorCode::ProviderError, "Reference store lock poisoned")
        })?;
        let entry = guard.get(ref_id).ok_or_else(|| {
            UepError::new(
                ErrorCode::ReferenceNotFound,
                format!("Reference '{}' not found", ref_id),
            )
        })?;
        if let Some(expected) = entry.provenance.snapshot_commitment {
            if !constant_time_eq(&recomputed, &expected) {
                return Err(UepError::new(
                    ErrorCode::CryptographicError,
                    "Dataset snapshot commitment mismatch",
                ));
            }
        }
        Ok(recomputed)
    }

    /// Rotates the AES-256-GCM master encryption key, re-encrypts every active encrypted
    /// reference under `epoch + 1`, and zeroizes the previous master key material.
    pub fn rotate_master_key(&self) -> UepResult<u32> {
        let mut guard = self.entries.write().map_err(|_| {
            UepError::new(ErrorCode::ProviderError, "Reference store lock poisoned")
        })?;
        let mut kr = self.keyring.write().map_err(|_| {
            UepError::new(ErrorCode::ProviderError, "Reference keyring lock poisoned")
        })?;

        let mut decrypted: Vec<(String, Value)> = Vec::new();
        for (id, entry) in guard.iter() {
            if let StoredContent::EncryptedMaterialized {
                ciphertext,
                nonce,
                key_epoch,
                commitment,
            } = &entry.content
            {
                let val = kr.open_value(
                    id,
                    &entry.owner_principal,
                    &entry.tenant,
                    ciphertext,
                    *nonce,
                    *key_epoch,
                    commitment,
                )?;
                decrypted.push((id.clone(), val));
            }
        }

        let new_master = os_random_32()?;
        let next_epoch = kr.key_epoch.checked_add(1).ok_or_else(|| {
            UepError::new(ErrorCode::CryptographicError, "Reference key epoch overflow")
        })?;
        kr.master_key.zeroize();
        kr.master_key = new_master;
        kr.key_epoch = next_epoch;
        kr.nonce_seq.store(0, Ordering::SeqCst);

        for (id, val) in decrypted {
            if let Some(entry) = guard.get_mut(&id) {
                let (ct, nonce, epoch, comm) =
                    kr.seal_value(&id, &entry.owner_principal, &entry.tenant, &val)?;
                entry.provenance.snapshot_commitment = Some(comm);
                entry.content = StoredContent::EncryptedMaterialized {
                    ciphertext: ct,
                    nonce,
                    key_epoch: epoch,
                    commitment: comm,
                };
            }
        }
        drop(kr);
        drop(guard);
        self.persist_vault()?;
        Ok(next_epoch)
    }

    /// Immediately revokes a reference (and removes it from storage).
    pub fn revoke_ref(&self, ref_id: &str) {
        if let Ok(mut rev) = self.revoked_refs.write() {
            rev.insert(ref_id.to_string());
        }
        if let Ok(mut guard) = self.entries.write() {
            guard.remove(ref_id);
        }
        let _ = self.persist_vault();
    }

    /// Revokes all references for a principal immediately.
    pub fn revoke_principal(&self, principal_id: &str) -> usize {
        if let Ok(mut rev) = self.revoked_principals.write() {
            rev.insert(principal_id.to_string());
        }
        let removed = if let Ok(mut guard) = self.entries.write() {
            let before = guard.len();
            guard.retain(|_, v| v.owner_principal != principal_id);
            before - guard.len()
        } else {
            0
        };
        let _ = self.persist_vault();
        removed
    }

    fn check_not_revoked(&self, principal_id: &str, ref_id: Option<&str>) -> UepResult<()> {
        if let Ok(rev_p) = self.revoked_principals.read() {
            if rev_p.contains(principal_id) {
                return Err(UepError::new(
                    ErrorCode::PermissionDenied,
                    format!("Principal '{}' reference access revoked", principal_id),
                ));
            }
        }
        if let Some(id) = ref_id {
            if let Ok(rev_r) = self.revoked_refs.read() {
                if rev_r.contains(id) {
                    return Err(UepError::new(
                        ErrorCode::PermissionDenied,
                        format!("Reference '{}' has been revoked", id),
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn drop_ref(&self, principal: &Principal, ref_id: &str) -> UepResult<bool> {
        let now = Instant::now();
        let mut guard = self.entries.write().map_err(|_| {
            UepError::new(ErrorCode::ProviderError, "Reference store lock poisoned")
        })?;
        let entry = guard.get(ref_id).ok_or_else(|| {
            UepError::new(
                ErrorCode::ReferenceNotFound,
                format!("Reference '{}' does not exist", ref_id),
            )
        })?;
        if entry.expires_at <= now {
            guard.remove(ref_id);
            return Ok(false);
        }
        if entry.owner_principal != principal.id {
            return Err(UepError::new(
                ErrorCode::PermissionDenied,
                format!(
                    "Principal '{}' cannot drop reference '{}' owned by another principal",
                    principal.id, ref_id
                ),
            ));
        }
        PermissionEngine::check_all_scopes(principal, &entry.inherited_scopes)?;
        guard.remove(ref_id);
        drop(guard);
        self.persist_vault()?;
        Ok(true)
    }

    pub fn drop_session_refs(&self, principal_id: &str, session_id: &str) -> usize {
        if let Ok(mut guard) = self.entries.write() {
            let before = guard.len();
            guard.retain(|_, v| !(v.owner_principal == principal_id && v.session_id == session_id));
            before - guard.len()
        } else {
            0
        }
    }

    pub fn active_count(&self) -> usize {
        let now = Instant::now();
        if let Ok(mut guard) = self.entries.write() {
            guard.retain(|_, v| v.expires_at > now);
            guard.len()
        } else {
            0
        }
    }

    pub fn principal_bytes(&self, principal_id: &str) -> usize {
        self.entries
            .read()
            .map(|g| {
                g.values()
                    .filter(|r| r.owner_principal == principal_id)
                    .map(|r| r.byte_size)
                    .sum()
            })
            .unwrap_or(0)
    }

    fn gc_and_enforce_quota(
        &self,
        guard: &mut HashMap<String, StoredRef>,
        principal: &Principal,
        incoming_bytes: usize,
        now: Instant,
    ) {
        guard.retain(|_, v| v.expires_at > now);
        loop {
            let (owned_count, owned_bytes) = guard
                .values()
                .filter(|r| r.owner_principal == principal.id)
                .fold((0usize, 0usize), |(c, b), r| (c + 1, b + r.byte_size));

            if owned_count < self.policy.max_refs_per_principal
                && owned_bytes + incoming_bytes <= self.policy.max_bytes_per_principal
            {
                break;
            }
            let lru_id = guard
                .iter()
                .filter(|(_, r)| r.owner_principal == principal.id)
                .min_by_key(|(_, r)| r.last_accessed)
                .map(|(k, _)| k.clone());
            match lru_id {
                Some(k) => {
                    guard.remove(&k);
                }
                None => break,
            }
        }
    }
}

/// Fuses consecutive filters and limits inside a lazy pipe chain.
fn fuse_pipe_ops(ops: Vec<PipeOp>) -> Vec<PipeOp> {
    let mut out: Vec<PipeOp> = Vec::with_capacity(ops.len());
    for op in ops {
        match (out.last_mut(), &op) {
            (Some(PipeOp::Filter(prev)), PipeOp::Filter(next)) => {
                let combined = Expr {
                    kind: ExprKind::Binary {
                        op: BinOp::And,
                        left: prev.clone(),
                        right: next.clone(),
                    },
                    span: next.span,
                };
                *prev = Box::new(combined);
            }
            (Some(PipeOp::Limit(prev_lim)), PipeOp::Limit(next_lim)) => {
                *prev_lim = (*prev_lim).min(*next_lim);
            }
            _ => out.push(op),
        }
    }
    out
}

fn v_write_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn v_read_u32(d: &[u8], pos: &mut usize) -> UepResult<u32> {
    if *pos + 4 > d.len() {
        return Err(UepError::new(ErrorCode::MalformedFrame, "EOF in ref vault"));
    }
    let v = u32::from_be_bytes(d[*pos..*pos + 4].try_into().unwrap());
    *pos += 4;
    Ok(v)
}

fn v_read_u64(d: &[u8], pos: &mut usize) -> UepResult<u64> {
    if *pos + 8 > d.len() {
        return Err(UepError::new(ErrorCode::MalformedFrame, "EOF in ref vault"));
    }
    let v = u64::from_be_bytes(d[*pos..*pos + 8].try_into().unwrap());
    *pos += 8;
    Ok(v)
}

fn v_read_bytes<'a>(d: &'a [u8], pos: &mut usize, len: usize) -> UepResult<&'a [u8]> {
    if *pos + len > d.len() {
        return Err(UepError::new(ErrorCode::MalformedFrame, "Truncated ref vault"));
    }
    let s = &d[*pos..*pos + len];
    *pos += len;
    Ok(s)
}

fn v_read_str(d: &[u8], pos: &mut usize) -> UepResult<String> {
    let n = v_read_u32(d, pos)? as usize;
    let b = v_read_bytes(d, pos, n)?;
    String::from_utf8(b.to_vec())
        .map_err(|_| UepError::new(ErrorCode::MalformedFrame, "Invalid UTF-8 in ref vault"))
}
