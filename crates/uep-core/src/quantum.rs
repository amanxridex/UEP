//! UEP Quantum Guard: Cryptographic agility, post-quantum KEM/signatures,
//! hybrid combiners, AES-256-GCM epoch-ratcheted session ciphers, and mutual PQ handshake.
//!
//! All cryptographic primitives delegate to audited pure-Rust RustCrypto / dalek crates:
//! `ml-kem` (FIPS 203), `ml-dsa` (FIPS 204), `slh-dsa` (FIPS 205),
//! `x25519-dalek` (RFC 7748), `ed25519-dalek` (RFC 8032),
//! `aes-gcm` (SP 800-38D), `sha2` (FIPS 180-4), `sha3` (FIPS 202), `hkdf` (RFC 5869).

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::{
    aead::{Aead, KeyInit as AeadKeyInit, Payload},
    Aes256Gcm,
};
use ed25519_dalek::{
    Signature as EdSignature, Signer as EdSigner, SigningKey as EdSigningKey,
    Verifier as EdVerifier, VerifyingKey as EdVerifyingKey,
};
use getrandom::{rand_core::UnwrapErr, SysRng};
use hkdf::Hkdf;
use ml_dsa::{
    EncodedSignature as MlDsaEncodedSig, EncodedVerifyingKey as MlDsaEncodedVk, Generate as _,
    Keypair as _, MlDsa65, MlDsa87, Signature as MlDsaSignature, SigningKey as MlDsaSigningKey,
    VerifyingKey as MlDsaVerifyingKey,
};
use ml_kem::{
    kem::{Decapsulate, Encapsulate, Kem, KeyExport as KemKeyExport},
    Ciphertext as MlKemCiphertext, DecapsulationKey as MlKemDk, EncapsulationKey as MlKemEk,
    MlKem1024, MlKem768,
};
use sha2::{Digest as Sha2Digest, Sha384, Sha512};
use shake::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};
use slh_dsa::{
    ParameterSet as SlhParamSet, Shake128f, Shake256f, Signature as SlhSignature,
    SigningKey as SlhSigningKey, VerifyingKey as SlhVerifyingKey,
};
use subtle::ConstantTimeEq;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{ErrorCode, UepError, UepResult};

/// Default maximum frames before an AES-256-GCM session epoch MUST rekey.
pub const DEFAULT_REKEY_MAX_FRAMES: u64 = 1_000_000;
/// Default session TTL (1 hour).
pub const DEFAULT_SESSION_TTL_SECS: u64 = 3600;
/// Handshake clock skew / replay window in seconds.
pub const HANDSHAKE_MAX_SKEW_SECS: u64 = 120;

/// Current unix seconds helper.
pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Fill `buf` from the operating system CSPRNG (`getrandom`).
pub fn os_random_bytes(buf: &mut [u8]) -> UepResult<()> {
    getrandom::fill(buf).map_err(|e| {
        UepError::new(
            ErrorCode::CryptographicError,
            format!("OS CSPRNG failure: {}", e),
        )
    })
}

/// Generate a fixed 32-byte random array from OS CSPRNG.
pub fn os_random_32() -> UepResult<[u8; 32]> {
    let mut out = [0u8; 32];
    os_random_bytes(&mut out)?;
    Ok(out)
}

/// Constant-time slice equality check (`subtle::ConstantTimeEq`).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

/// Versioned cryptographic algorithm identifiers for agility & policy revocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u16)]
pub enum AlgorithmId {
    X25519 = 0x0101,
    MlKem768 = 0x0102,
    MlKem1024 = 0x0103,
    Ed25519 = 0x0201,
    MlDsa65 = 0x0202,
    MlDsa87 = 0x0203,
    SlhDsaShake128f = 0x0204,
    SlhDsaShake256f = 0x0205,
    Aes256Gcm = 0x0301,
    Sha384 = 0x0401,
    Sha512 = 0x0402,
    Shake256 = 0x0403,
    HkdfSha384 = 0x0501,
    HkdfSha512 = 0x0502,
}

impl AlgorithmId {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::X25519 => "X25519",
            Self::MlKem768 => "ML-KEM-768",
            Self::MlKem1024 => "ML-KEM-1024",
            Self::Ed25519 => "Ed25519",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
            Self::SlhDsaShake128f => "SLH-DSA-SHAKE-128f",
            Self::SlhDsaShake256f => "SLH-DSA-SHAKE-256f",
            Self::Aes256Gcm => "AES-256-GCM",
            Self::Sha384 => "SHA-384",
            Self::Sha512 => "SHA-512",
            Self::Shake256 => "SHAKE256",
            Self::HkdfSha384 => "HKDF-SHA384",
            Self::HkdfSha512 => "HKDF-SHA512",
        }
    }

    pub fn is_post_quantum_safe(&self) -> bool {
        !matches!(self, Self::X25519 | Self::Ed25519)
    }
}

/// Cryptographic agility security profiles defined in CRYPTOGRAPHY.md.
/// Note: Profile names do NOT imply external FIPS 140-3 or Common Criteria certification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum SecurityProfile {
    /// X25519 + Ed25519 + AES-256-GCM + SHA-384 (Benchmark/legacy baseline only).
    ClassicalBaseline = 1,
    /// Isolated experimental privacy extensions (disabled in production policy by default).
    ResearchExperimental = 2,
    /// ML-KEM-768 + ML-DSA-65 + AES-256-GCM + SHA-384 + HKDF-SHA384.
    PqStandard = 3,
    /// Hybrid X25519+ML-KEM-768 + Dual Ed25519+ML-DSA-65 + AES-256-GCM + SHA-384.
    PqHybrid = 4,
    /// ML-KEM-1024 + ML-DSA-87 (+ SLH-DSA anchors) + AES-256-GCM + SHA-512 / SHAKE256.
    PqHighAssurance = 5,
}

impl SecurityProfile {
    pub fn id(&self) -> &'static str {
        match self {
            Self::ClassicalBaseline => "UEP-CL-1",
            Self::ResearchExperimental => "UEP-RES-EXP-1",
            Self::PqStandard => "UEP-PQ-STD-1",
            Self::PqHybrid => "UEP-PQ-HYB-1",
            Self::PqHighAssurance => "UEP-PQ-HIGH-1",
        }
    }

    pub fn from_u8(v: u8) -> UepResult<Self> {
        match v {
            1 => Ok(Self::ClassicalBaseline),
            2 => Ok(Self::ResearchExperimental),
            3 => Ok(Self::PqStandard),
            4 => Ok(Self::PqHybrid),
            5 => Ok(Self::PqHighAssurance),
            _ => Err(UepError::new(
                ErrorCode::DowngradeRejected,
                format!("Unknown security profile code: {}", v),
            )),
        }
    }

    /// Strict security assurance rank for anti-downgrade ordering.
    pub fn rank(&self) -> u8 {
        match self {
            Self::ClassicalBaseline => 0,
            Self::ResearchExperimental => 1,
            Self::PqStandard => 2,
            Self::PqHybrid => 3,
            Self::PqHighAssurance => 4,
        }
    }

    pub fn is_post_quantum(&self) -> bool {
        !matches!(self, Self::ClassicalBaseline)
    }

    pub fn kem_scheme(&self) -> KemScheme {
        match self {
            Self::ClassicalBaseline => KemScheme::X25519,
            Self::ResearchExperimental | Self::PqStandard => KemScheme::MlKem768,
            Self::PqHybrid => KemScheme::HybridX25519MlKem768,
            Self::PqHighAssurance => KemScheme::MlKem1024,
        }
    }

    pub fn signature_scheme(&self) -> SignatureScheme {
        match self {
            Self::ClassicalBaseline => SignatureScheme::Ed25519,
            Self::ResearchExperimental | Self::PqStandard => SignatureScheme::MlDsa65,
            Self::PqHybrid => SignatureScheme::HybridEd25519MlDsa65,
            Self::PqHighAssurance => SignatureScheme::MlDsa87,
        }
    }

    pub fn hash_algorithm(&self) -> HashAlgorithm {
        match self {
            Self::ClassicalBaseline | Self::PqStandard | Self::PqHybrid => HashAlgorithm::Sha384,
            Self::ResearchExperimental => HashAlgorithm::Shake256,
            Self::PqHighAssurance => HashAlgorithm::Sha512,
        }
    }

    pub fn required_algorithms(&self) -> &'static [AlgorithmId] {
        match self {
            Self::ClassicalBaseline => &[
                AlgorithmId::X25519,
                AlgorithmId::Ed25519,
                AlgorithmId::Aes256Gcm,
                AlgorithmId::Sha384,
                AlgorithmId::HkdfSha384,
            ],
            Self::ResearchExperimental => &[
                AlgorithmId::MlKem768,
                AlgorithmId::MlDsa65,
                AlgorithmId::Aes256Gcm,
                AlgorithmId::Shake256,
                AlgorithmId::HkdfSha512,
            ],
            Self::PqStandard => &[
                AlgorithmId::MlKem768,
                AlgorithmId::MlDsa65,
                AlgorithmId::Aes256Gcm,
                AlgorithmId::Sha384,
                AlgorithmId::HkdfSha384,
            ],
            Self::PqHybrid => &[
                AlgorithmId::X25519,
                AlgorithmId::MlKem768,
                AlgorithmId::Ed25519,
                AlgorithmId::MlDsa65,
                AlgorithmId::Aes256Gcm,
                AlgorithmId::Sha384,
                AlgorithmId::HkdfSha384,
            ],
            Self::PqHighAssurance => &[
                AlgorithmId::MlKem1024,
                AlgorithmId::MlDsa87,
                AlgorithmId::Aes256Gcm,
                AlgorithmId::Sha512,
                AlgorithmId::HkdfSha512,
            ],
        }
    }
}

/// Distinguishes standardised external hybrid PQ TLS 1.3 from UEP's experimental custom handshake.
/// Unreviewed custom handshakes are rejected when `RequireStandardPqTls` is enforced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportSecurityMode {
    /// Production recommended: delegate transport channel establishment to audited
    /// TLS 1.3 + Hybrid X25519MLKEM768 while enforcing UEP ExecutionAuthority at application layer.
    RequireStandardPqTls,
    /// Experimental lab/research mode permitting UEP's unreviewed custom ML-KEM+ML-DSA handshake.
    ExperimentalCustomHandshake,
}

/// Policy governing cryptographic negotiation, revocation, key rotation, and downgrade prevention.
#[derive(Debug, Clone)]
pub struct CryptoPolicy {
    pub allowed_profiles: Vec<SecurityProfile>,
    pub required_min_profile: SecurityProfile,
    pub revoked_algorithms: BTreeSet<AlgorithmId>,
    pub allow_experimental: bool,
    /// Explicitly controls whether the unreviewed custom `QuantumHandshake` is permitted.
    pub transport_mode: TransportSecurityMode,
    pub session_ttl_secs: u64,
    pub rekey_max_frames: u64,
    pub policy_version: u32,
}

impl Default for CryptoPolicy {
    fn default() -> Self {
        Self::pq_default()
    }
}

impl CryptoPolicy {
    /// Standard PQ policy for test/research environments enabling UEP's custom PQ handshake.
    pub fn pq_default() -> Self {
        Self {
            allowed_profiles: vec![
                SecurityProfile::PqHighAssurance,
                SecurityProfile::PqHybrid,
                SecurityProfile::PqStandard,
            ],
            required_min_profile: SecurityProfile::PqStandard,
            revoked_algorithms: BTreeSet::new(),
            allow_experimental: false,
            transport_mode: TransportSecurityMode::ExperimentalCustomHandshake,
            session_ttl_secs: DEFAULT_SESSION_TTL_SECS,
            rekey_max_frames: DEFAULT_REKEY_MAX_FRAMES,
            policy_version: 1,
        }
    }

    /// Strict policy requiring standardised external PQ TLS (`ExperimentalCustomHandshake` disabled).
    pub fn production_standard_tls_required() -> Self {
        Self {
            transport_mode: TransportSecurityMode::RequireStandardPqTls,
            ..Self::pq_default()
        }
    }

    /// Strict High Assurance PQ policy (`PqHighAssurance` only).
    pub fn pq_high_assurance() -> Self {
        Self {
            allowed_profiles: vec![SecurityProfile::PqHighAssurance],
            required_min_profile: SecurityProfile::PqHighAssurance,
            revoked_algorithms: BTreeSet::new(),
            allow_experimental: false,
            transport_mode: TransportSecurityMode::ExperimentalCustomHandshake,
            session_ttl_secs: 1800,
            rekey_max_frames: 250_000,
            policy_version: 1,
        }
    }

    /// Classical baseline policy for reproducible non-PQ benchmark comparison ONLY.
    pub fn classical_benchmark_only() -> Self {
        Self {
            allowed_profiles: vec![SecurityProfile::ClassicalBaseline],
            required_min_profile: SecurityProfile::ClassicalBaseline,
            revoked_algorithms: BTreeSet::new(),
            allow_experimental: false,
            transport_mode: TransportSecurityMode::ExperimentalCustomHandshake,
            session_ttl_secs: DEFAULT_SESSION_TTL_SECS,
            rekey_max_frames: DEFAULT_REKEY_MAX_FRAMES,
            policy_version: 1,
        }
    }

    /// Revoke an algorithm at runtime (emergency cryptographic agility).
    pub fn revoke_algorithm(&mut self, alg: AlgorithmId) {
        self.revoked_algorithms.insert(alg);
    }

    pub fn is_profile_valid(&self, profile: SecurityProfile) -> bool {
        if profile == SecurityProfile::ResearchExperimental && !self.allow_experimental {
            return false;
        }
        if !self.allowed_profiles.contains(&profile) {
            return false;
        }
        if profile.rank() < self.required_min_profile.rank() {
            return false;
        }
        !profile
            .required_algorithms()
            .iter()
            .any(|alg| self.revoked_algorithms.contains(alg))
    }

    /// Downgrade-resistant profile negotiation with optional peer identity scheme compatibility.
    /// Fails closed with `DowngradeRejected` if no non-revoked profile satisfies both peers
    /// and matches both identity key signature schemes.
    pub fn negotiate(
        &self,
        peer_offered: &[SecurityProfile],
        peer_min: SecurityProfile,
    ) -> UepResult<SecurityProfile> {
        self.negotiate_for_schemes(peer_offered, peer_min, None, None)
    }

    pub fn negotiate_for_schemes(
        &self,
        peer_offered: &[SecurityProfile],
        peer_min: SecurityProfile,
        client_sig: Option<SignatureScheme>,
        server_sig: Option<SignatureScheme>,
    ) -> UepResult<SecurityProfile> {
        let floor_rank = self.required_min_profile.rank().max(peer_min.rank());
        let mut best: Option<SecurityProfile> = None;
        for &p in peer_offered {
            if !self.is_profile_valid(p) || p.rank() < floor_rank {
                continue;
            }
            if let Some(cs) = client_sig {
                if p.signature_scheme() != cs {
                    continue;
                }
            }
            if let Some(ss) = server_sig {
                if p.signature_scheme() != ss {
                    continue;
                }
            }
            if best.map_or(true, |cur| p.rank() > cur.rank()) {
                best = Some(p);
            }
        }
        best.ok_or_else(|| {
            UepError::new(
                ErrorCode::DowngradeRejected,
                format!(
                    "No mutually acceptable security profile meeting minimum rank {} (possible downgrade or revoked suite)",
                    floor_rank
                ),
            )
        })
    }
}

/// Hash algorithms used for domain-separated commitments, HKDF, and Merkle trees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlgorithm {
    Sha384,
    Sha512,
    Shake256,
}

impl HashAlgorithm {
    pub fn digest_len(&self) -> usize {
        match self {
            Self::Sha384 => 48,
            Self::Sha512 | Self::Shake256 => 64,
        }
    }
}

/// Canonical length-prefixed domain-separated cryptographic commitment:
/// `H(domain_tag || len(f_1)_be64 || f_1 || ... || len(f_m)_be64 || f_m)`
/// Eliminates boundary ambiguity / extension collisions.
pub fn commit_fields(alg: HashAlgorithm, domain: &[u8], fields: &[&[u8]]) -> Vec<u8> {
    match alg {
        HashAlgorithm::Sha384 => {
            let mut h = Sha384::new();
            Sha2Digest::update(&mut h, (domain.len() as u64).to_be_bytes());
            Sha2Digest::update(&mut h, domain);
            for f in fields {
                Sha2Digest::update(&mut h, (f.len() as u64).to_be_bytes());
                Sha2Digest::update(&mut h, *f);
            }
            h.finalize().to_vec()
        }
        HashAlgorithm::Sha512 => {
            let mut h = Sha512::new();
            Sha2Digest::update(&mut h, (domain.len() as u64).to_be_bytes());
            Sha2Digest::update(&mut h, domain);
            for f in fields {
                Sha2Digest::update(&mut h, (f.len() as u64).to_be_bytes());
                Sha2Digest::update(&mut h, *f);
            }
            h.finalize().to_vec()
        }
        HashAlgorithm::Shake256 => {
            let mut h = Shake256::default();
            h.update(&(domain.len() as u64).to_be_bytes());
            h.update(domain);
            for f in fields {
                h.update(&(f.len() as u64).to_be_bytes());
                h.update(*f);
            }
            let mut out = vec![0u8; 64];
            h.finalize_xof().read(&mut out);
            out
        }
    }
}

pub fn sha384_commit(domain: &[u8], fields: &[&[u8]]) -> [u8; 48] {
    let v = commit_fields(HashAlgorithm::Sha384, domain, fields);
    let mut out = [0u8; 48];
    out.copy_from_slice(&v);
    out
}

pub fn sha512_commit(domain: &[u8], fields: &[&[u8]]) -> [u8; 64] {
    let v = commit_fields(HashAlgorithm::Sha512, domain, fields);
    let mut out = [0u8; 64];
    out.copy_from_slice(&v);
    out
}

pub fn shake256_commit(domain: &[u8], fields: &[&[u8]]) -> [u8; 64] {
    let v = commit_fields(HashAlgorithm::Shake256, domain, fields);
    let mut out = [0u8; 64];
    out.copy_from_slice(&v);
    out
}

/// Supported signature schemes across classical, lattice PQ, hybrid, and hash-based PQ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SignatureScheme {
    Ed25519 = 1,
    MlDsa65 = 2,
    MlDsa87 = 3,
    HybridEd25519MlDsa65 = 4,
    SlhDsaShake128f = 5,
    SlhDsaShake256f = 6,
}

impl SignatureScheme {
    pub fn from_u8(v: u8) -> UepResult<Self> {
        match v {
            1 => Ok(Self::Ed25519),
            2 => Ok(Self::MlDsa65),
            3 => Ok(Self::MlDsa87),
            4 => Ok(Self::HybridEd25519MlDsa65),
            5 => Ok(Self::SlhDsaShake128f),
            6 => Ok(Self::SlhDsaShake256f),
            _ => Err(UepError::new(
                ErrorCode::CryptographicError,
                format!("Unknown signature scheme ID: {}", v),
            )),
        }
    }
}

/// Serialized public identity verifying key with scheme tag.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IdentityPublicKey {
    pub scheme: SignatureScheme,
    pub bytes: Vec<u8>,
}

impl IdentityPublicKey {
    /// Deterministic SHA-384 fingerprint (32 bytes truncated prefix for display/binding).
    pub fn fingerprint(&self) -> [u8; 32] {
        let h = sha384_commit(b"UEP-ID-FP-v1", &[&[self.scheme as u8], &self.bytes]);
        let mut fp = [0u8; 32];
        fp.copy_from_slice(&h[..32]);
        fp
    }

    pub fn fingerprint_hex(&self) -> String {
        to_hex(&self.fingerprint())
    }

    /// Strict deserialization & signature verification; rejects malformed lengths/bytes.
    pub fn verify(&self, message: &[u8], sig: &QuantumSignature) -> UepResult<()> {
        if sig.scheme != self.scheme {
            return Err(UepError::new(
                ErrorCode::CryptographicError,
                "Signature scheme mismatch against verifying key",
            ));
        }
        match self.scheme {
            SignatureScheme::Ed25519 => verify_ed25519(&self.bytes, message, &sig.bytes),
            SignatureScheme::MlDsa65 => verify_mldsa65(&self.bytes, message, &sig.bytes),
            SignatureScheme::MlDsa87 => verify_mldsa87(&self.bytes, message, &sig.bytes),
            SignatureScheme::HybridEd25519MlDsa65 => {
                if self.bytes.len() <= 32 || sig.bytes.len() <= 64 {
                    return Err(UepError::new(
                        ErrorCode::CryptographicError,
                        "Malformed hybrid verifying key or signature length",
                    ));
                }
                let (ed_pk, pq_pk) = self.bytes.split_at(32);
                let (ed_sig, pq_sig) = sig.bytes.split_at(64);
                verify_ed25519(ed_pk, message, ed_sig)?;
                verify_mldsa65(pq_pk, message, pq_sig)
            }
            SignatureScheme::SlhDsaShake128f => {
                verify_slh::<Shake128f>(&self.bytes, message, &sig.bytes)
            }
            SignatureScheme::SlhDsaShake256f => {
                verify_slh::<Shake256f>(&self.bytes, message, &sig.bytes)
            }
        }
    }
}

/// Digital signature envelope supporting all UEP schemes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuantumSignature {
    pub scheme: SignatureScheme,
    pub bytes: Vec<u8>,
}

/// Private identity key pair with redacted Debug and memory zeroization on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct IdentityKeyPair {
    #[zeroize(skip)]
    scheme: SignatureScheme,
    #[zeroize(skip)]
    public_bytes: Vec<u8>,
    secret_material: Vec<u8>,
}

impl fmt::Debug for IdentityKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityKeyPair")
            .field("scheme", &self.scheme)
            .field("fingerprint", &self.public_key().fingerprint_hex())
            .field("secret_material", &"[REDACTED]")
            .finish()
    }
}

impl IdentityKeyPair {
    /// Generate a fresh keypair from the OS CSPRNG (`getrandom`).
    pub fn generate(scheme: SignatureScheme) -> UepResult<Self> {
        let mut rng = UnwrapErr(SysRng);
        match scheme {
            SignatureScheme::Ed25519 => {
                let sk = EdSigningKey::generate(&mut rng);
                let pk = sk.verifying_key().to_bytes().to_vec();
                Ok(Self {
                    scheme,
                    public_bytes: pk,
                    secret_material: sk.to_bytes().to_vec(),
                })
            }
            SignatureScheme::MlDsa65 => {
                let kp = MlDsaSigningKey::<MlDsa65>::generate();
                let pk = kp.verifying_key().encode().to_vec();
                let seed = kp.to_seed().to_vec();
                Ok(Self {
                    scheme,
                    public_bytes: pk,
                    secret_material: seed,
                })
            }
            SignatureScheme::MlDsa87 => {
                let kp = MlDsaSigningKey::<MlDsa87>::generate();
                let pk = kp.verifying_key().encode().to_vec();
                let seed = kp.to_seed().to_vec();
                Ok(Self {
                    scheme,
                    public_bytes: pk,
                    secret_material: seed,
                })
            }
            SignatureScheme::HybridEd25519MlDsa65 => {
                let ed_sk = EdSigningKey::generate(&mut rng);
                let pq_kp = MlDsaSigningKey::<MlDsa65>::generate();
                let mut pk = ed_sk.verifying_key().to_bytes().to_vec();
                pk.extend_from_slice(&pq_kp.verifying_key().encode());
                let mut sec = ed_sk.to_bytes().to_vec();
                sec.extend_from_slice(&pq_kp.to_seed());
                Ok(Self {
                    scheme,
                    public_bytes: pk,
                    secret_material: sec,
                })
            }
            SignatureScheme::SlhDsaShake128f => {
                let sk = SlhSigningKey::<Shake128f>::new(&mut rng);
                let pk = sk.verifying_key().to_bytes().to_vec();
                let sec = sk.to_bytes().to_vec();
                Ok(Self {
                    scheme,
                    public_bytes: pk,
                    secret_material: sec,
                })
            }
            SignatureScheme::SlhDsaShake256f => {
                let sk = SlhSigningKey::<Shake256f>::new(&mut rng);
                let pk = sk.verifying_key().to_bytes().to_vec();
                let sec = sk.to_bytes().to_vec();
                Ok(Self {
                    scheme,
                    public_bytes: pk,
                    secret_material: sec,
                })
            }
        }
    }

    pub fn scheme(&self) -> SignatureScheme {
        self.scheme
    }

    pub fn public_key(&self) -> IdentityPublicKey {
        IdentityPublicKey {
            scheme: self.scheme,
            bytes: self.public_bytes.clone(),
        }
    }

    pub fn sign(&self, message: &[u8]) -> UepResult<QuantumSignature> {
        let bytes = match self.scheme {
            SignatureScheme::Ed25519 => sign_ed25519(&self.secret_material, message)?,
            SignatureScheme::MlDsa65 => sign_mldsa65(&self.secret_material, message)?,
            SignatureScheme::MlDsa87 => sign_mldsa87(&self.secret_material, message)?,
            SignatureScheme::HybridEd25519MlDsa65 => {
                let (ed_sec, pq_sec) = self.secret_material.split_at(32);
                let mut out = sign_ed25519(ed_sec, message)?;
                out.extend_from_slice(&sign_mldsa65(pq_sec, message)?);
                out
            }
            SignatureScheme::SlhDsaShake128f => {
                sign_slh::<Shake128f>(&self.secret_material, message)?
            }
            SignatureScheme::SlhDsaShake256f => {
                sign_slh::<Shake256f>(&self.secret_material, message)?
            }
        };
        Ok(QuantumSignature {
            scheme: self.scheme,
            bytes,
        })
    }
}

fn sign_ed25519(seed: &[u8], msg: &[u8]) -> UepResult<Vec<u8>> {
    let arr: [u8; 32] = seed.try_into().map_err(|_| {
        UepError::new(ErrorCode::CryptographicError, "Invalid Ed25519 seed length")
    })?;
    let sk = EdSigningKey::from_bytes(&arr);
    Ok(sk.sign(msg).to_bytes().to_vec())
}

fn verify_ed25519(pk_bytes: &[u8], msg: &[u8], sig_bytes: &[u8]) -> UepResult<()> {
    let pk_arr: [u8; 32] = pk_bytes.try_into().map_err(|_| {
        UepError::new(
            ErrorCode::CryptographicError,
            "Invalid Ed25519 public key length",
        )
    })?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
        UepError::new(
            ErrorCode::CryptographicError,
            "Invalid Ed25519 signature length",
        )
    })?;
    let vk = EdVerifyingKey::from_bytes(&pk_arr).map_err(|_| {
        UepError::new(ErrorCode::CryptographicError, "Malformed Ed25519 public key")
    })?;
    let sig = EdSignature::from_bytes(&sig_arr);
    vk.verify(msg, &sig).map_err(|_| {
        UepError::new(
            ErrorCode::Unauthenticated,
            "Ed25519 signature verification failed",
        )
    })
}

fn sign_mldsa65(seed_bytes: &[u8], msg: &[u8]) -> UepResult<Vec<u8>> {
    let seed: ml_dsa::B32 = seed_bytes.try_into().map_err(|_| {
        UepError::new(ErrorCode::CryptographicError, "Invalid ML-DSA-65 seed length")
    })?;
    let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&seed);
    let sig = sk.sign(msg);
    Ok(sig.encode().to_vec())
}

fn verify_mldsa65(pk_bytes: &[u8], msg: &[u8], sig_bytes: &[u8]) -> UepResult<()> {
    let enc_vk = MlDsaEncodedVk::<MlDsa65>::try_from(pk_bytes).map_err(|_| {
        UepError::new(
            ErrorCode::CryptographicError,
            "Invalid ML-DSA-65 verifying key length",
        )
    })?;
    let enc_sig = MlDsaEncodedSig::<MlDsa65>::try_from(sig_bytes).map_err(|_| {
        UepError::new(
            ErrorCode::CryptographicError,
            "Invalid ML-DSA-65 signature length",
        )
    })?;
    let vk = MlDsaVerifyingKey::<MlDsa65>::decode(&enc_vk);
    let sig = MlDsaSignature::<MlDsa65>::decode(&enc_sig).ok_or_else(|| {
        UepError::new(ErrorCode::CryptographicError, "Malformed ML-DSA-65 signature")
    })?;
    vk.verify(msg, &sig).map_err(|_| {
        UepError::new(
            ErrorCode::Unauthenticated,
            "ML-DSA-65 signature verification failed",
        )
    })
}

fn sign_mldsa87(seed_bytes: &[u8], msg: &[u8]) -> UepResult<Vec<u8>> {
    let seed: ml_dsa::B32 = seed_bytes.try_into().map_err(|_| {
        UepError::new(ErrorCode::CryptographicError, "Invalid ML-DSA-87 seed length")
    })?;
    let sk = MlDsaSigningKey::<MlDsa87>::from_seed(&seed);
    let sig = sk.sign(msg);
    Ok(sig.encode().to_vec())
}

fn verify_mldsa87(pk_bytes: &[u8], msg: &[u8], sig_bytes: &[u8]) -> UepResult<()> {
    let enc_vk = MlDsaEncodedVk::<MlDsa87>::try_from(pk_bytes).map_err(|_| {
        UepError::new(
            ErrorCode::CryptographicError,
            "Invalid ML-DSA-87 verifying key length",
        )
    })?;
    let enc_sig = MlDsaEncodedSig::<MlDsa87>::try_from(sig_bytes).map_err(|_| {
        UepError::new(
            ErrorCode::CryptographicError,
            "Invalid ML-DSA-87 signature length",
        )
    })?;
    let vk = MlDsaVerifyingKey::<MlDsa87>::decode(&enc_vk);
    let sig = MlDsaSignature::<MlDsa87>::decode(&enc_sig).ok_or_else(|| {
        UepError::new(ErrorCode::CryptographicError, "Malformed ML-DSA-87 signature")
    })?;
    vk.verify(msg, &sig).map_err(|_| {
        UepError::new(
            ErrorCode::Unauthenticated,
            "ML-DSA-87 signature verification failed",
        )
    })
}

fn sign_slh<P: SlhParamSet>(sk_bytes: &[u8], msg: &[u8]) -> UepResult<Vec<u8>> {
    let sk = SlhSigningKey::<P>::try_from(sk_bytes).map_err(|_| {
        UepError::new(ErrorCode::CryptographicError, "Invalid SLH-DSA signing key")
    })?;
    let sig: SlhSignature<P> = sk.sign(msg);
    Ok(sig.to_vec())
}

fn verify_slh<P: SlhParamSet>(pk_bytes: &[u8], msg: &[u8], sig_bytes: &[u8]) -> UepResult<()> {
    let vk = SlhVerifyingKey::<P>::try_from(pk_bytes).map_err(|_| {
        UepError::new(
            ErrorCode::CryptographicError,
            "Invalid SLH-DSA verifying key length",
        )
    })?;
    let sig = SlhSignature::<P>::try_from(sig_bytes).map_err(|_| {
        UepError::new(
            ErrorCode::CryptographicError,
            "Invalid SLH-DSA signature length",
        )
    })?;
    vk.verify(msg, &sig).map_err(|_| {
        UepError::new(
            ErrorCode::Unauthenticated,
            "SLH-DSA signature verification failed",
        )
    })
}

/// Supported Key Encapsulation / Diffie-Hellman schemes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum KemScheme {
    X25519 = 1,
    MlKem768 = 2,
    MlKem1024 = 3,
    HybridX25519MlKem768 = 4,
}

impl KemScheme {
    pub fn from_u8(v: u8) -> UepResult<Self> {
        match v {
            1 => Ok(Self::X25519),
            2 => Ok(Self::MlKem768),
            3 => Ok(Self::MlKem1024),
            4 => Ok(Self::HybridX25519MlKem768),
            _ => Err(UepError::new(
                ErrorCode::CryptographicError,
                format!("Unknown KEM scheme ID: {}", v),
            )),
        }
    }
}

/// Ephemeral public key sent by client in `QuantumHello`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EphemeralKemPublic {
    pub scheme: KemScheme,
    pub bytes: Vec<u8>,
}

/// Encapsulated ciphertext / server ephemeral share sent in `QuantumServerAuth`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KemCiphertext {
    pub scheme: KemScheme,
    pub bytes: Vec<u8>,
}

/// Zeroized shared secret output from KEM / Hybrid KEM.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SharedSecretBytes {
    bytes: Vec<u8>,
}

impl fmt::Debug for SharedSecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedSecretBytes([REDACTED])")
    }
}

impl SharedSecretBytes {
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }
}

/// Ephemeral KEM secret held by handshake initiator; zeroized on drop.
pub struct EphemeralKemSecret {
    scheme: KemScheme,
    x25519: Option<EphemeralSecret>,
    mlkem768: Option<MlKemDk<MlKem768>>,
    mlkem1024: Option<MlKemDk<MlKem1024>>,
    public_bytes: Vec<u8>,
}

impl Drop for EphemeralKemSecret {
    fn drop(&mut self) {
        self.public_bytes.zeroize();
    }
}

impl EphemeralKemSecret {
    pub fn generate(scheme: KemScheme) -> UepResult<Self> {
        let mut rng = UnwrapErr(SysRng);
        match scheme {
            KemScheme::X25519 => {
                let sk = EphemeralSecret::random_from_rng(&mut rng);
                let pk = X25519PublicKey::from(&sk).to_bytes().to_vec();
                Ok(Self {
                    scheme,
                    x25519: Some(sk),
                    mlkem768: None,
                    mlkem1024: None,
                    public_bytes: pk,
                })
            }
            KemScheme::MlKem768 => {
                let (dk, ek) = MlKem768::generate_keypair();
                let pk = ek.to_bytes().to_vec();
                Ok(Self {
                    scheme,
                    x25519: None,
                    mlkem768: Some(dk),
                    mlkem1024: None,
                    public_bytes: pk,
                })
            }
            KemScheme::MlKem1024 => {
                let (dk, ek) = MlKem1024::generate_keypair();
                let pk = ek.to_bytes().to_vec();
                Ok(Self {
                    scheme,
                    x25519: None,
                    mlkem768: None,
                    mlkem1024: Some(dk),
                    public_bytes: pk,
                })
            }
            KemScheme::HybridX25519MlKem768 => {
                let xsk = EphemeralSecret::random_from_rng(&mut rng);
                let xpk = X25519PublicKey::from(&xsk).to_bytes();
                let (dk, ek) = MlKem768::generate_keypair();
                let mut pk = xpk.to_vec();
                pk.extend_from_slice(&ek.to_bytes());
                Ok(Self {
                    scheme,
                    x25519: Some(xsk),
                    mlkem768: Some(dk),
                    mlkem1024: None,
                    public_bytes: pk,
                })
            }
        }
    }

    pub fn public_key(&self) -> EphemeralKemPublic {
        EphemeralKemPublic {
            scheme: self.scheme,
            bytes: self.public_bytes.clone(),
        }
    }

    /// Consumes the ephemeral secret to decapsulate shared keying material.
    pub fn decapsulate(mut self, ct: &KemCiphertext) -> UepResult<SharedSecretBytes> {
        if ct.scheme != self.scheme {
            return Err(UepError::new(
                ErrorCode::CryptographicError,
                "KEM ciphertext scheme mismatch",
            ));
        }
        match self.scheme {
            KemScheme::X25519 => {
                let pk_arr: [u8; 32] = ct.bytes.as_slice().try_into().map_err(|_| {
                    UepError::new(ErrorCode::CryptographicError, "Invalid X25519 share length")
                })?;
                let their_pk = X25519PublicKey::from(pk_arr);
                let sk = self.x25519.take().ok_or_else(|| {
                    UepError::new(ErrorCode::CryptographicError, "Missing X25519 secret")
                })?;
                let ss = sk.diffie_hellman(&their_pk);
                if ss.as_bytes().iter().all(|&b| b == 0) {
                    return Err(UepError::new(
                        ErrorCode::CryptographicError,
                        "Low-order / all-zero X25519 shared secret rejected",
                    ));
                }
                Ok(SharedSecretBytes {
                    bytes: ss.as_bytes().to_vec(),
                })
            }
            KemScheme::MlKem768 => {
                let c = MlKemCiphertext::<MlKem768>::try_from(ct.bytes.as_slice()).map_err(|_| {
                    UepError::new(
                        ErrorCode::CryptographicError,
                        "Invalid ML-KEM-768 ciphertext length",
                    )
                })?;
                let dk = self.mlkem768.take().ok_or_else(|| {
                    UepError::new(ErrorCode::CryptographicError, "Missing ML-KEM-768 secret")
                })?;
                let ss = dk.decapsulate(&c);
                Ok(SharedSecretBytes { bytes: ss.to_vec() })
            }
            KemScheme::MlKem1024 => {
                let c =
                    MlKemCiphertext::<MlKem1024>::try_from(ct.bytes.as_slice()).map_err(|_| {
                        UepError::new(
                            ErrorCode::CryptographicError,
                            "Invalid ML-KEM-1024 ciphertext length",
                        )
                    })?;
                let dk = self.mlkem1024.take().ok_or_else(|| {
                    UepError::new(ErrorCode::CryptographicError, "Missing ML-KEM-1024 secret")
                })?;
                let ss = dk.decapsulate(&c);
                Ok(SharedSecretBytes { bytes: ss.to_vec() })
            }
            KemScheme::HybridX25519MlKem768 => {
                if ct.bytes.len() <= 32 {
                    return Err(UepError::new(
                        ErrorCode::CryptographicError,
                        "Invalid hybrid KEM ciphertext length",
                    ));
                }
                let (x_bytes, pq_bytes) = ct.bytes.split_at(32);
                let pk_arr: [u8; 32] = x_bytes.try_into().map_err(|_| {
                    UepError::new(ErrorCode::CryptographicError, "Invalid X25519 share")
                })?;
                let sk = self.x25519.take().ok_or_else(|| {
                    UepError::new(ErrorCode::CryptographicError, "Missing hybrid X25519 secret")
                })?;
                let xss = sk.diffie_hellman(&X25519PublicKey::from(pk_arr));
                if xss.as_bytes().iter().all(|&b| b == 0) {
                    return Err(UepError::new(
                        ErrorCode::CryptographicError,
                        "Low-order hybrid X25519 share rejected",
                    ));
                }
                let pq_ct = MlKemCiphertext::<MlKem768>::try_from(pq_bytes).map_err(|_| {
                    UepError::new(
                        ErrorCode::CryptographicError,
                        "Invalid hybrid ML-KEM-768 ciphertext length",
                    )
                })?;
                let dk = self.mlkem768.take().ok_or_else(|| {
                    UepError::new(ErrorCode::CryptographicError, "Missing hybrid ML-KEM secret")
                })?;
                let pq_ss = dk.decapsulate(&pq_ct);
                // Hybrid combiner preserves PQ || Classical secrets cleanly inside HKDF input.
                let mut combined = Vec::with_capacity(64);
                combined.extend_from_slice(pq_ss.as_slice());
                combined.extend_from_slice(xss.as_bytes());
                Ok(SharedSecretBytes { bytes: combined })
            }
        }
    }
}

impl EphemeralKemPublic {
    /// Responder encapsulates a fresh shared secret to this client public key.
    pub fn encapsulate(&self) -> UepResult<(KemCiphertext, SharedSecretBytes)> {
        let mut rng = UnwrapErr(SysRng);
        match self.scheme {
            KemScheme::X25519 => {
                let pk_arr: [u8; 32] = self.bytes.as_slice().try_into().map_err(|_| {
                    UepError::new(
                        ErrorCode::CryptographicError,
                        "Invalid X25519 public key length",
                    )
                })?;
                let their_pk = X25519PublicKey::from(pk_arr);
                let my_sk = EphemeralSecret::random_from_rng(&mut rng);
                let my_pk = X25519PublicKey::from(&my_sk);
                let ss = my_sk.diffie_hellman(&their_pk);
                if ss.as_bytes().iter().all(|&b| b == 0) {
                    return Err(UepError::new(
                        ErrorCode::CryptographicError,
                        "Low-order X25519 peer public key rejected",
                    ));
                }
                Ok((
                    KemCiphertext {
                        scheme: KemScheme::X25519,
                        bytes: my_pk.to_bytes().to_vec(),
                    },
                    SharedSecretBytes {
                        bytes: ss.as_bytes().to_vec(),
                    },
                ))
            }
            KemScheme::MlKem768 => {
                let key_arr = ml_kem::Key::<MlKemEk<MlKem768>>::try_from(self.bytes.as_slice())
                    .map_err(|_| {
                        UepError::new(
                            ErrorCode::CryptographicError,
                            "Invalid ML-KEM-768 encapsulation key length",
                        )
                    })?;
                let ek = MlKemEk::<MlKem768>::new(&key_arr).map_err(|_| {
                    UepError::new(
                        ErrorCode::CryptographicError,
                        "Malformed ML-KEM-768 encapsulation key",
                    )
                })?;
                let (ct, ss) = ek.encapsulate();
                Ok((
                    KemCiphertext {
                        scheme: KemScheme::MlKem768,
                        bytes: ct.to_vec(),
                    },
                    SharedSecretBytes { bytes: ss.to_vec() },
                ))
            }
            KemScheme::MlKem1024 => {
                let key_arr = ml_kem::Key::<MlKemEk<MlKem1024>>::try_from(self.bytes.as_slice())
                    .map_err(|_| {
                        UepError::new(
                            ErrorCode::CryptographicError,
                            "Invalid ML-KEM-1024 encapsulation key length",
                        )
                    })?;
                let ek = MlKemEk::<MlKem1024>::new(&key_arr).map_err(|_| {
                    UepError::new(
                        ErrorCode::CryptographicError,
                        "Malformed ML-KEM-1024 encapsulation key",
                    )
                })?;
                let (ct, ss) = ek.encapsulate();
                Ok((
                    KemCiphertext {
                        scheme: KemScheme::MlKem1024,
                        bytes: ct.to_vec(),
                    },
                    SharedSecretBytes { bytes: ss.to_vec() },
                ))
            }
            KemScheme::HybridX25519MlKem768 => {
                if self.bytes.len() <= 32 {
                    return Err(UepError::new(
                        ErrorCode::CryptographicError,
                        "Invalid hybrid KEM public key length",
                    ));
                }
                let (x_bytes, pq_bytes) = self.bytes.split_at(32);
                let x_arr: [u8; 32] = x_bytes.try_into().map_err(|_| {
                    UepError::new(ErrorCode::CryptographicError, "Invalid X25519 public key")
                })?;
                let my_sk = EphemeralSecret::random_from_rng(&mut rng);
                let my_pk = X25519PublicKey::from(&my_sk);
                let xss = my_sk.diffie_hellman(&X25519PublicKey::from(x_arr));
                if xss.as_bytes().iter().all(|&b| b == 0) {
                    return Err(UepError::new(
                        ErrorCode::CryptographicError,
                        "Low-order hybrid X25519 public key rejected",
                    ));
                }
                let key_arr = ml_kem::Key::<MlKemEk<MlKem768>>::try_from(pq_bytes).map_err(|_| {
                    UepError::new(
                        ErrorCode::CryptographicError,
                        "Invalid hybrid ML-KEM-768 encapsulation key length",
                    )
                })?;
                let ek = MlKemEk::<MlKem768>::new(&key_arr).map_err(|_| {
                    UepError::new(
                        ErrorCode::CryptographicError,
                        "Malformed hybrid ML-KEM-768 encapsulation key",
                    )
                })?;
                let (pq_ct, pq_ss) = ek.encapsulate();

                let mut ct_bytes = my_pk.to_bytes().to_vec();
                ct_bytes.extend_from_slice(&pq_ct);
                let mut combined = Vec::with_capacity(64);
                combined.extend_from_slice(pq_ss.as_slice());
                combined.extend_from_slice(xss.as_bytes());
                Ok((
                    KemCiphertext {
                        scheme: KemScheme::HybridX25519MlKem768,
                        bytes: ct_bytes,
                    },
                    SharedSecretBytes { bytes: combined },
                ))
            }
        }
    }
}

/// Authenticated AES-256-GCM session channel with deterministic `[epoch || seq]` nonces,
/// anti-replay sequence checking, TTL expiration, and forward-secret key rotation.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SessionCipher {
    #[zeroize(skip)]
    pub session_id: String,
    #[zeroize(skip)]
    pub profile: SecurityProfile,
    #[zeroize(skip)]
    pub peer_id: String,
    #[zeroize(skip)]
    pub peer_fingerprint: [u8; 32],
    send_key: [u8; 32],
    recv_key: [u8; 32],
    rekey_root: [u8; 32],
    ref_master_seed: [u8; 32],
    #[zeroize(skip)]
    epoch: u32,
    #[zeroize(skip)]
    send_seq: u64,
    #[zeroize(skip)]
    expected_recv_seq: u64,
    #[zeroize(skip)]
    max_frames_per_epoch: u64,
    #[zeroize(skip)]
    expires_at: u64,
}

impl fmt::Debug for SessionCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionCipher")
            .field("session_id", &self.session_id)
            .field("profile", &self.profile)
            .field("epoch", &self.epoch)
            .field("send_seq", &self.send_seq)
            .field("expected_recv_seq", &self.expected_recv_seq)
            .field("keys", &"[REDACTED]")
            .finish()
    }
}

impl SessionCipher {
    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    pub fn send_seq(&self) -> u64 {
        self.send_seq
    }

    pub fn expected_recv_seq(&self) -> u64 {
        self.expected_recv_seq
    }

    pub fn ref_master_seed(&self) -> [u8; 32] {
        self.ref_master_seed
    }

    pub fn check_not_expired(&self) -> UepResult<()> {
        if current_unix_secs() > self.expires_at {
            return Err(UepError::new(
                ErrorCode::Unauthenticated,
                "UEP Quantum Guard session expired; re-handshake required",
            ));
        }
        Ok(())
    }

    /// Construct deterministic 96-bit nonce `[epoch (4B BE) || seq (8B BE)]`.
    fn make_nonce(epoch: u32, seq: u64) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[..4].copy_from_slice(&epoch.to_be_bytes());
        n[4..].copy_from_slice(&seq.to_be_bytes());
        n
    }

    /// Encrypts plaintext with AEAD AAD binding `(epoch, seq, session_id)` and returns
    /// wire payload `[epoch: u32 BE][seq: u64 BE][ciphertext_and_tag]`.
    pub fn seal(&mut self, plaintext: &[u8]) -> UepResult<Vec<u8>> {
        self.check_not_expired()?;
        if self.send_seq >= self.max_frames_per_epoch {
            return Err(UepError::new(
                ErrorCode::CryptographicError,
                "AES-256-GCM epoch frame ceiling reached; key rotation required before encrypting",
            ));
        }
        let seq = self.send_seq;
        let nonce_bytes = Self::make_nonce(self.epoch, seq);
        let cipher = Aes256Gcm::new(&self.send_key.into());
        let aad = self.build_aad(self.epoch, seq);
        let nonce_arr: [u8; 12] = nonce_bytes;
        let ct = cipher
            .encrypt(
                &nonce_arr.into(),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| UepError::new(ErrorCode::CryptographicError, "AES-256-GCM seal failed"))?;

        self.send_seq = seq.checked_add(1).ok_or_else(|| {
            UepError::new(ErrorCode::CryptographicError, "Session sequence overflow")
        })?;

        let mut out = Vec::with_capacity(12 + ct.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Decrypts wire payload `[epoch: u32 BE][seq: u64 BE][ciphertext_and_tag]`,
    /// enforcing strict monotonic sequence numbers to block replay and out-of-epoch injection.
    pub fn open(&mut self, sealed: &[u8]) -> UepResult<Vec<u8>> {
        self.check_not_expired()?;
        if sealed.len() < 12 + 16 {
            return Err(UepError::new(
                ErrorCode::MalformedFrame,
                "Sealed AEAD frame shorter than minimum header + tag",
            ));
        }
        let frame_epoch = u32::from_be_bytes(sealed[0..4].try_into().unwrap());
        let frame_seq = u64::from_be_bytes(sealed[4..12].try_into().unwrap());
        if frame_epoch != self.epoch {
            return Err(UepError::new(
                ErrorCode::ReplayDetected,
                format!(
                    "AEAD frame epoch {} does not match active session epoch {}",
                    frame_epoch, self.epoch
                ),
            ));
        }
        if frame_seq != self.expected_recv_seq {
            return Err(UepError::new(
                ErrorCode::ReplayDetected,
                format!(
                    "AEAD frame sequence {} rejected (expected {}, replay or out-of-order)",
                    frame_seq, self.expected_recv_seq
                ),
            ));
        }
        let cipher = Aes256Gcm::new(&self.recv_key.into());
        let aad = self.build_aad(frame_epoch, frame_seq);
        let nonce_arr: [u8; 12] = sealed[0..12].try_into().unwrap();
        let pt = cipher
            .decrypt(
                &nonce_arr.into(),
                Payload {
                    msg: &sealed[12..],
                    aad: &aad,
                },
            )
            .map_err(|_| {
                UepError::new(
                    ErrorCode::CryptographicError,
                    "AES-256-GCM authentication tag verification failed",
                )
            })?;

        self.expected_recv_seq = frame_seq.checked_add(1).ok_or_else(|| {
            UepError::new(ErrorCode::CryptographicError, "Receive sequence overflow")
        })?;
        Ok(pt)
    }

    /// Deterministic epoch key rotation (separates AES-256-GCM traffic keys & nonces).
    /// NOTE: Because `rekey()` derives keys deterministically from `rekey_root`, it does NOT
    /// provide Post-Compromise Security (PCS) if `rekey_root` itself leaked. Use `rekey_pcs()`
    /// with a fresh ephemeral KEM exchange whenever PCS healing is required.
    pub fn rekey(&mut self, is_initiator: bool) -> UepResult<u32> {
        self.rekey_with_ikm(None, is_initiator)
    }

    /// Post-Compromise Security (PCS) epoch rekey mixing fresh ephemeral ML-KEM / Hybrid
    /// shared keying material (`fresh_kem_ss`) with the existing `rekey_root`, healing
    /// confidentiality after prior session-state compromise against passive observers.
    pub fn rekey_pcs(&mut self, fresh_kem_ss: &[u8], is_initiator: bool) -> UepResult<u32> {
        if fresh_kem_ss.len() < 32 {
            return Err(UepError::new(
                ErrorCode::CryptographicError,
                "PCS rekey requires >= 32 bytes of fresh ephemeral KEM shared secret",
            ));
        }
        self.rekey_with_ikm(Some(fresh_kem_ss), is_initiator)
    }

    fn rekey_with_ikm(&mut self, fresh_kem_ss: Option<&[u8]>, is_initiator: bool) -> UepResult<u32> {
        self.check_not_expired()?;
        let next_epoch = self.epoch.checked_add(1).ok_or_else(|| {
            UepError::new(ErrorCode::CryptographicError, "Session epoch counter overflow")
        })?;
        let mut info = Vec::new();
        info.extend_from_slice(if fresh_kem_ss.is_some() {
            b"UEP-REKEY-PCS-v1|"
        } else {
            b"UEP-REKEY-v1|"
        });
        info.extend_from_slice(self.session_id.as_bytes());
        info.push(b'|');
        info.extend_from_slice(&next_epoch.to_be_bytes());

        let mut combined = ZeroizeOnDropVec::new(self.rekey_root.to_vec());
        if let Some(ss) = fresh_kem_ss {
            combined.0.extend_from_slice(ss);
        }
        let (k_c2s, k_s2c, next_root, _) =
            derive_traffic_keys(self.profile, &combined.0, &info)?;
        let (new_send, new_recv) = if is_initiator {
            (k_c2s, k_s2c)
        } else {
            (k_s2c, k_c2s)
        };
        self.send_key.zeroize();
        self.recv_key.zeroize();
        self.rekey_root.zeroize();
        self.send_key = new_send;
        self.recv_key = new_recv;
        self.rekey_root = next_root;
        self.epoch = next_epoch;
        self.send_seq = 0;
        self.expected_recv_seq = 0;
        Ok(next_epoch)
    }

    fn build_aad(&self, epoch: u32, seq: u64) -> Vec<u8> {
        let mut aad = Vec::with_capacity(self.session_id.len() + 16);
        aad.extend_from_slice(b"UEP-AEAD|");
        aad.extend_from_slice(&(self.profile as u8).to_be_bytes());
        aad.extend_from_slice(&epoch.to_be_bytes());
        aad.extend_from_slice(&seq.to_be_bytes());
        aad.extend_from_slice(self.session_id.as_bytes());
        aad
    }
}

fn derive_traffic_keys(
    profile: SecurityProfile,
    ikm: &[u8],
    salt_or_info: &[u8],
) -> UepResult<([u8; 32], [u8; 32], [u8; 32], [u8; 32])> {
    let mut c2s = [0u8; 32];
    let mut s2c = [0u8; 32];
    let mut rekey = [0u8; 32];
    let mut ref_seed = [0u8; 32];
    match profile.hash_algorithm() {
        HashAlgorithm::Sha384 => {
            let hk = Hkdf::<Sha384>::new(Some(salt_or_info), ikm);
            hk.expand(b"uep/c2s", &mut c2s)
                .and_then(|_| hk.expand(b"uep/s2c", &mut s2c))
                .and_then(|_| hk.expand(b"uep/rekey", &mut rekey))
                .and_then(|_| hk.expand(b"uep/ref", &mut ref_seed))
                .map_err(|_| UepError::new(ErrorCode::CryptographicError, "HKDF-SHA384 failed"))?;
        }
        HashAlgorithm::Sha512 | HashAlgorithm::Shake256 => {
            let hk = Hkdf::<Sha512>::new(Some(salt_or_info), ikm);
            hk.expand(b"uep/c2s", &mut c2s)
                .and_then(|_| hk.expand(b"uep/s2c", &mut s2c))
                .and_then(|_| hk.expand(b"uep/rekey", &mut rekey))
                .and_then(|_| hk.expand(b"uep/ref", &mut ref_seed))
                .map_err(|_| UepError::new(ErrorCode::CryptographicError, "HKDF-SHA512 failed"))?;
        }
    }
    Ok((c2s, s2c, rekey, ref_seed))
}

/// Replay protection cache for handshake nonces and single-use request nonces.
#[derive(Debug, Default)]
pub struct ReplayCache {
    seen: HashMap<[u8; 32], u64>,
}

impl ReplayCache {
    pub fn check_and_record(&mut self, nonce: [u8; 32], expires_at: u64) -> UepResult<()> {
        let now = current_unix_secs();
        self.seen.retain(|_, &mut exp| exp >= now);
        if self.seen.contains_key(&nonce) {
            return Err(UepError::new(
                ErrorCode::ReplayDetected,
                "Replay nonce already consumed",
            ));
        }
        self.seen.insert(nonce, expires_at);
        Ok(())
    }
}

/// Wire payload 1: ClientHello (`QuantumHello`).
#[derive(Debug, Clone)]
pub struct QuantumHello {
    pub protocol_version: String,
    pub client_id: String,
    pub tenant_id: String,
    pub offered_profiles: Vec<SecurityProfile>,
    pub required_min_profile: SecurityProfile,
    /// Ephemeral KEM shares keyed by KemScheme offered for instant 1-RTT encapsulation.
    pub ephemeral_keys: Vec<EphemeralKemPublic>,
    pub client_pub_key: IdentityPublicKey,
    pub client_nonce: [u8; 32],
    pub timestamp_unix: u64,
    pub signature: QuantumSignature,
}

impl QuantumHello {
    pub fn transcript_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write_len_str(&mut out, &self.protocol_version);
        write_len_str(&mut out, &self.client_id);
        write_len_str(&mut out, &self.tenant_id);
        out.push(self.required_min_profile as u8);
        out.extend_from_slice(&(self.offered_profiles.len() as u32).to_be_bytes());
        for &p in &self.offered_profiles {
            out.push(p as u8);
        }
        out.extend_from_slice(&(self.ephemeral_keys.len() as u32).to_be_bytes());
        for k in &self.ephemeral_keys {
            out.push(k.scheme as u8);
            write_len_bytes(&mut out, &k.bytes);
        }
        out.push(self.client_pub_key.scheme as u8);
        write_len_bytes(&mut out, &self.client_pub_key.bytes);
        out.extend_from_slice(&self.client_nonce);
        out.extend_from_slice(&self.timestamp_unix.to_be_bytes());
        out
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.transcript_bytes();
        out.push(self.signature.scheme as u8);
        write_len_bytes(&mut out, &self.signature.bytes);
        out
    }

    pub fn decode(data: &[u8]) -> UepResult<Self> {
        let mut c = Cursor::new(data);
        let protocol_version = c.read_str()?;
        let client_id = c.read_str()?;
        let tenant_id = c.read_str()?;
        let required_min_profile = SecurityProfile::from_u8(c.read_u8()?)?;
        let prof_count = c.read_u32()? as usize;
        if prof_count > 16 {
            return Err(UepError::new(
                ErrorCode::MalformedFrame,
                "Excessive offered profiles",
            ));
        }
        let mut offered_profiles = Vec::with_capacity(prof_count);
        for _ in 0..prof_count {
            offered_profiles.push(SecurityProfile::from_u8(c.read_u8()?)?);
        }
        let key_count = c.read_u32()? as usize;
        if key_count > 16 {
            return Err(UepError::new(
                ErrorCode::MalformedFrame,
                "Excessive ephemeral KEM keys",
            ));
        }
        let mut ephemeral_keys = Vec::with_capacity(key_count);
        for _ in 0..key_count {
            let scheme = KemScheme::from_u8(c.read_u8()?)?;
            let bytes = c.read_bytes(16_384)?;
            ephemeral_keys.push(EphemeralKemPublic { scheme, bytes });
        }
        let pk_scheme = SignatureScheme::from_u8(c.read_u8()?)?;
        let pk_bytes = c.read_bytes(65_536)?;
        let client_nonce = c.read_arr32()?;
        let timestamp_unix = c.read_u64()?;
        let sig_scheme = SignatureScheme::from_u8(c.read_u8()?)?;
        let sig_bytes = c.read_bytes(131_072)?;
        c.ensure_eof()?;
        Ok(Self {
            protocol_version,
            client_id,
            tenant_id,
            offered_profiles,
            required_min_profile,
            ephemeral_keys,
            client_pub_key: IdentityPublicKey {
                scheme: pk_scheme,
                bytes: pk_bytes,
            },
            client_nonce,
            timestamp_unix,
            signature: QuantumSignature {
                scheme: sig_scheme,
                bytes: sig_bytes,
            },
        })
    }
}

/// Wire payload 2: ServerChallenge & KEM encapsulation (`QuantumServerAuth`).
#[derive(Debug, Clone)]
pub struct QuantumServerAuth {
    pub session_id: String,
    pub selected_profile: SecurityProfile,
    pub kem_ciphertext: KemCiphertext,
    pub server_nonce: [u8; 32],
    pub server_pub_key: IdentityPublicKey,
    pub timestamp_unix: u64,
    pub expires_at: u64,
    pub signature: QuantumSignature,
}

impl QuantumServerAuth {
    pub fn signed_payload(&self, client_hello_transcript: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"UEP-QH-SRV-v1");
        write_len_bytes(&mut out, client_hello_transcript);
        write_len_str(&mut out, &self.session_id);
        out.push(self.selected_profile as u8);
        out.push(self.kem_ciphertext.scheme as u8);
        write_len_bytes(&mut out, &self.kem_ciphertext.bytes);
        out.extend_from_slice(&self.server_nonce);
        out.push(self.server_pub_key.scheme as u8);
        write_len_bytes(&mut out, &self.server_pub_key.bytes);
        out.extend_from_slice(&self.timestamp_unix.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        out
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write_len_str(&mut out, &self.session_id);
        out.push(self.selected_profile as u8);
        out.push(self.kem_ciphertext.scheme as u8);
        write_len_bytes(&mut out, &self.kem_ciphertext.bytes);
        out.extend_from_slice(&self.server_nonce);
        out.push(self.server_pub_key.scheme as u8);
        write_len_bytes(&mut out, &self.server_pub_key.bytes);
        out.extend_from_slice(&self.timestamp_unix.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        out.push(self.signature.scheme as u8);
        write_len_bytes(&mut out, &self.signature.bytes);
        out
    }

    pub fn decode(data: &[u8]) -> UepResult<Self> {
        let mut c = Cursor::new(data);
        let session_id = c.read_str()?;
        let selected_profile = SecurityProfile::from_u8(c.read_u8()?)?;
        let kem_scheme = KemScheme::from_u8(c.read_u8()?)?;
        let kem_bytes = c.read_bytes(16_384)?;
        let server_nonce = c.read_arr32()?;
        let pk_scheme = SignatureScheme::from_u8(c.read_u8()?)?;
        let pk_bytes = c.read_bytes(65_536)?;
        let timestamp_unix = c.read_u64()?;
        let expires_at = c.read_u64()?;
        let sig_scheme = SignatureScheme::from_u8(c.read_u8()?)?;
        let sig_bytes = c.read_bytes(131_072)?;
        c.ensure_eof()?;
        Ok(Self {
            session_id,
            selected_profile,
            kem_ciphertext: KemCiphertext {
                scheme: kem_scheme,
                bytes: kem_bytes,
            },
            server_nonce,
            server_pub_key: IdentityPublicKey {
                scheme: pk_scheme,
                bytes: pk_bytes,
            },
            timestamp_unix,
            expires_at,
            signature: QuantumSignature {
                scheme: sig_scheme,
                bytes: sig_bytes,
            },
        })
    }
}

/// Wire payload 3: Client encrypted KeyConfirm (`QuantumClientConfirm`).
#[derive(Debug, Clone)]
pub struct QuantumClientConfirm {
    pub session_id: String,
    pub sealed_transcript_tag: Vec<u8>,
}

impl QuantumClientConfirm {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write_len_str(&mut out, &self.session_id);
        write_len_bytes(&mut out, &self.sealed_transcript_tag);
        out
    }

    pub fn decode(data: &[u8]) -> UepResult<Self> {
        let mut c = Cursor::new(data);
        let session_id = c.read_str()?;
        let sealed_transcript_tag = c.read_bytes(4096)?;
        c.ensure_eof()?;
        Ok(Self {
            session_id,
            sealed_transcript_tag,
        })
    }
}

/// Pending client handshake state awaiting `QuantumServerAuth`.
pub struct PendingClientHandshake {
    client_id: String,
    policy: CryptoPolicy,
    hello_transcript: Vec<u8>,
    ephemeral_secrets: Vec<EphemeralKemSecret>,
}

/// Initiates a UEP Quantum Handshake (`QuantumHello`).
pub fn begin_client_handshake(
    client_id: impl Into<String>,
    tenant_id: impl Into<String>,
    client_identity: &IdentityKeyPair,
    policy: CryptoPolicy,
) -> UepResult<(QuantumHello, PendingClientHandshake)> {
    let client_id = client_id.into();
    let tenant_id = tenant_id.into();
    let mut offered = Vec::new();
    let mut ephemeral_secrets = Vec::new();
    let mut ephemeral_keys = Vec::new();

    for &p in &policy.allowed_profiles {
        if !policy.is_profile_valid(p) {
            continue;
        }
        offered.push(p);
        let scheme = p.kem_scheme();
        if !ephemeral_secrets
            .iter()
            .any(|s: &EphemeralKemSecret| s.scheme == scheme)
        {
            let sec = EphemeralKemSecret::generate(scheme)?;
            ephemeral_keys.push(sec.public_key());
            ephemeral_secrets.push(sec);
        }
    }
    if offered.is_empty() {
        return Err(UepError::new(
            ErrorCode::DowngradeRejected,
            "Client CryptoPolicy permits zero valid profiles",
        ));
    }

    let client_nonce = os_random_32()?;
    let timestamp_unix = current_unix_secs();
    let mut hello = QuantumHello {
        protocol_version: crate::protocol::PROTOCOL_WIRE_VERSION.to_string(),
        client_id: client_id.clone(),
        tenant_id,
        offered_profiles: offered,
        required_min_profile: policy.required_min_profile,
        ephemeral_keys,
        client_pub_key: client_identity.public_key(),
        client_nonce,
        timestamp_unix,
        signature: QuantumSignature {
            scheme: client_identity.scheme(),
            bytes: Vec::new(),
        },
    };
    let hello_transcript = hello.transcript_bytes();
    let sign_msg = commit_fields(
        HashAlgorithm::Sha384,
        b"UEP-QH-CLI-v1",
        &[&hello_transcript],
    );
    hello.signature = client_identity.sign(&sign_msg)?;

    Ok((
        hello,
        PendingClientHandshake {
            client_id,
            policy,
            hello_transcript,
            ephemeral_secrets,
        },
    ))
}

/// Server processes `QuantumHello`, validates client identity & policy (anti-downgrade),
/// encapsulates shared secret, and emits `QuantumServerAuth` + pending session cipher.
pub fn server_accept_handshake(
    hello: &QuantumHello,
    server_id: impl Into<String>,
    server_identity: &IdentityKeyPair,
    trusted_clients: Option<&BTreeSet<[u8; 32]>>,
    policy: &CryptoPolicy,
    replay_cache: &mut ReplayCache,
) -> UepResult<(QuantumServerAuth, SessionCipher, Vec<u8>)> {
    let server_id = server_id.into();
    let now = current_unix_secs();
    if hello.timestamp_unix.abs_diff(now) > HANDSHAKE_MAX_SKEW_SECS {
        return Err(UepError::new(
            ErrorCode::Unauthenticated,
            "QuantumHello timestamp outside skew window",
        ));
    }
    replay_cache.check_and_record(hello.client_nonce, now + HANDSHAKE_MAX_SKEW_SECS)?;

    let client_fp = hello.client_pub_key.fingerprint();
    if let Some(allowed) = trusted_clients {
        if !allowed.contains(&client_fp) {
            return Err(UepError::new(
                ErrorCode::Unauthenticated,
                "Client public key fingerprint not in trusted registry",
            ));
        }
    }

    let hello_transcript = hello.transcript_bytes();
    let client_sign_msg = commit_fields(
        HashAlgorithm::Sha384,
        b"UEP-QH-CLI-v1",
        &[&hello_transcript],
    );
    hello.client_pub_key.verify(&client_sign_msg, &hello.signature)?;

    let selected = policy.negotiate_for_schemes(
        &hello.offered_profiles,
        hello.required_min_profile,
        Some(hello.client_pub_key.scheme),
        Some(server_identity.scheme()),
    )?;

    let target_kem = selected.kem_scheme();
    let client_eph = hello
        .ephemeral_keys
        .iter()
        .find(|k| k.scheme == target_kem)
        .ok_or_else(|| {
            UepError::new(
                ErrorCode::MalformedFrame,
                "Client did not supply ephemeral share for negotiated KEM scheme",
            )
        })?;
    let (kem_ciphertext, ss) = client_eph.encapsulate()?;

    let mut sid_bytes = [0u8; 16];
    os_random_bytes(&mut sid_bytes)?;
    let session_id = format!("qsess_{}", to_hex(&sid_bytes));
    let server_nonce = os_random_32()?;
    let expires_at = now + policy.session_ttl_secs;

    let mut auth = QuantumServerAuth {
        session_id: session_id.clone(),
        selected_profile: selected,
        kem_ciphertext,
        server_nonce,
        server_pub_key: server_identity.public_key(),
        timestamp_unix: now,
        expires_at,
        signature: QuantumSignature {
            scheme: server_identity.scheme(),
            bytes: Vec::new(),
        },
    };
    let srv_transcript = auth.signed_payload(&hello_transcript);
    let srv_digest = commit_fields(selected.hash_algorithm(), b"UEP-QH-SRV-SIG", &[&srv_transcript]);
    auth.signature = server_identity.sign(&srv_digest)?;

    let transcript_salt = commit_fields(
        selected.hash_algorithm(),
        b"UEP-QH-SALT-v1",
        &[&srv_transcript],
    );
    let (c2s, s2c, rekey_root, ref_master_seed) =
        derive_traffic_keys(selected, ss.as_slice(), &transcript_salt)?;

    let cipher = SessionCipher {
        session_id,
        profile: selected,
        peer_id: if server_id.is_empty() {
            hello.client_id.clone()
        } else {
            hello.client_id.clone()
        },
        peer_fingerprint: client_fp,
        send_key: s2c,
        recv_key: c2s,
        rekey_root,
        ref_master_seed,
        epoch: 0,
        send_seq: 0,
        expected_recv_seq: 0,
        max_frames_per_epoch: policy.rekey_max_frames,
        expires_at,
    };
    Ok((auth, cipher, transcript_salt))
}

/// Client finishes handshake: enforces anti-downgrade, verifies server signature,
/// decapsulates KEM ciphertext, derives identical keys, and produces encrypted `QuantumClientConfirm`.
pub fn client_finish_handshake(
    pending: PendingClientHandshake,
    server_auth: &QuantumServerAuth,
    trusted_servers: Option<&BTreeSet<[u8; 32]>>,
) -> UepResult<(QuantumClientConfirm, SessionCipher)> {
    let selected = server_auth.selected_profile;
    if !pending.policy.is_profile_valid(selected) {
        return Err(UepError::new(
            ErrorCode::DowngradeRejected,
            format!(
                "Server selected disallowed or downgraded profile {}",
                selected.id()
            ),
        ));
    }
    let srv_fp = server_auth.server_pub_key.fingerprint();
    if let Some(allowed) = trusted_servers {
        if !allowed.contains(&srv_fp) {
            return Err(UepError::new(
                ErrorCode::Unauthenticated,
                "Server identity fingerprint not in trusted registry",
            ));
        }
    }
    if server_auth.server_pub_key.scheme != selected.signature_scheme() {
        return Err(UepError::new(
            ErrorCode::DowngradeRejected,
            "Server signature scheme mismatches selected profile",
        ));
    }

    let srv_transcript = server_auth.signed_payload(&pending.hello_transcript);
    let srv_digest = commit_fields(selected.hash_algorithm(), b"UEP-QH-SRV-SIG", &[&srv_transcript]);
    server_auth
        .server_pub_key
        .verify(&srv_digest, &server_auth.signature)?;

    let target_kem = selected.kem_scheme();
    let eph = pending
        .ephemeral_secrets
        .into_iter()
        .find(|s| s.scheme == target_kem)
        .ok_or_else(|| {
            UepError::new(
                ErrorCode::DowngradeRejected,
                "Server responded for an unoffered KEM scheme",
            )
        })?;
    let ss = eph.decapsulate(&server_auth.kem_ciphertext)?;

    let transcript_salt = commit_fields(
        selected.hash_algorithm(),
        b"UEP-QH-SALT-v1",
        &[&srv_transcript],
    );
    let (c2s, s2c, rekey_root, ref_master_seed) =
        derive_traffic_keys(selected, ss.as_slice(), &transcript_salt)?;

    let mut cipher = SessionCipher {
        session_id: server_auth.session_id.clone(),
        profile: selected,
        peer_id: pending.client_id,
        peer_fingerprint: srv_fp,
        send_key: c2s,
        recv_key: s2c,
        rekey_root,
        ref_master_seed,
        epoch: 0,
        send_seq: 0,
        expected_recv_seq: 0,
        max_frames_per_epoch: pending.policy.rekey_max_frames,
        expires_at: server_auth.expires_at,
    };

    let confirm_tag = cipher.seal(&transcript_salt)?;
    let confirm = QuantumClientConfirm {
        session_id: server_auth.session_id.clone(),
        sealed_transcript_tag: confirm_tag,
    };
    Ok((confirm, cipher))
}

/// Server verifies client's encrypted key confirmation (`QuantumClientConfirm`).
pub fn server_verify_confirm(
    cipher: &mut SessionCipher,
    confirm: &QuantumClientConfirm,
    expected_transcript_salt: &[u8],
) -> UepResult<()> {
    if confirm.session_id != cipher.session_id {
        return Err(UepError::new(
            ErrorCode::Unauthenticated,
            "Session ID mismatch in client key confirmation",
        ));
    }
    let pt = cipher.open(&confirm.sealed_transcript_tag)?;
    if !constant_time_eq(&pt, expected_transcript_salt) {
        return Err(UepError::new(
            ErrorCode::Unauthenticated,
            "Transcript key confirmation tag mismatch (possible MITM tampering)",
        ));
    }
    Ok(())
}

/// Convenience helper performing a complete in-memory handshake for tests & benchmarks.
pub fn run_in_memory_handshake(
    client_id: &str,
    tenant_id: &str,
    client_key: &IdentityKeyPair,
    server_key: &IdentityKeyPair,
    client_policy: CryptoPolicy,
    server_policy: CryptoPolicy,
) -> UepResult<(SessionCipher, SessionCipher, usize)> {
    let mut cache = ReplayCache::default();
    let (hello, pending) = begin_client_handshake(client_id, tenant_id, client_key, client_policy)?;
    let hello_bytes = hello.encode();
    let decoded_hello = QuantumHello::decode(&hello_bytes)?;

    let (srv_auth, mut srv_cipher, salt) = server_accept_handshake(
        &decoded_hello,
        "uep-runtime",
        server_key,
        None,
        &server_policy,
        &mut cache,
    )?;
    let auth_bytes = srv_auth.encode();
    let decoded_auth = QuantumServerAuth::decode(&auth_bytes)?;

    let (confirm, cli_cipher) = client_finish_handshake(pending, &decoded_auth, None)?;
    let confirm_bytes = confirm.encode();
    let decoded_confirm = QuantumClientConfirm::decode(&confirm_bytes)?;

    server_verify_confirm(&mut srv_cipher, &decoded_confirm, &salt)?;
    let total_handshake_bytes = hello_bytes.len() + auth_bytes.len() + confirm_bytes.len();
    Ok((cli_cipher, srv_cipher, total_handshake_bytes))
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct ZeroizeOnDropVec(Vec<u8>);

impl ZeroizeOnDropVec {
    fn new(v: Vec<u8>) -> Self {
        Self(v)
    }
}

/// Durable append-only replay protection WAL surviving process crashes & restarts.
/// Format: magic `"UEPRPL01"` (8B) followed by `[nonce: 32B][expires_at_u64_be: 8B]` records,
/// flushed with `sync_data()` prior to accepting a write or handshake operation.
pub struct PersistentReplayLog {
    path: std::path::PathBuf,
    cache: ReplayCache,
}

impl PersistentReplayLog {
    const MAGIC: &'static [u8; 8] = b"UEPRPL01";

    pub fn open(path: impl AsRef<std::path::Path>) -> UepResult<Self> {
        use std::io::Read;
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    UepError::new(
                        ErrorCode::ProviderError,
                        format!("Failed creating replay WAL dir: {}", e),
                    )
                })?;
            }
        }
        let mut cache = ReplayCache::default();
        if path.exists() {
            let mut f = std::fs::File::open(&path).map_err(|e| {
                UepError::new(
                    ErrorCode::ProviderError,
                    format!("Failed opening replay WAL: {}", e),
                )
            })?;
            let mut buf = Vec::new();
            f.read_to_end(&mut buf).map_err(|e| {
                UepError::new(
                    ErrorCode::ProviderError,
                    format!("Failed reading replay WAL: {}", e),
                )
            })?;
            if buf.len() >= 8 {
                if &buf[0..8] != Self::MAGIC {
                    return Err(UepError::new(
                        ErrorCode::CryptographicError,
                        "Corrupted replay WAL magic header",
                    ));
                }
                let now = current_unix_secs();
                let mut pos = 8usize;
                while pos + 40 <= buf.len() {
                    let mut nonce = [0u8; 32];
                    nonce.copy_from_slice(&buf[pos..pos + 32]);
                    let exp = u64::from_be_bytes(buf[pos + 32..pos + 40].try_into().unwrap());
                    if exp >= now {
                        cache.seen.insert(nonce, exp);
                    }
                    pos += 40;
                }
            }
        } else {
            std::fs::write(&path, Self::MAGIC).map_err(|e| {
                UepError::new(
                    ErrorCode::ProviderError,
                    format!("Failed initializing replay WAL: {}", e),
                )
            })?;
        }
        Ok(Self { path, cache })
    }

    /// Atomically checks uniqueness and durably persists `nonce` before returning `Ok(())`.
    pub fn check_and_record(&mut self, nonce: [u8; 32], expires_at: u64) -> UepResult<()> {
        use std::io::Write;
        self.cache.check_and_record(nonce, expires_at)?;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&self.path)
            .map_err(|e| {
                UepError::new(
                    ErrorCode::ProviderError,
                    format!("Failed opening replay WAL for append: {}", e),
                )
            })?;
        let mut rec = [0u8; 40];
        rec[..32].copy_from_slice(&nonce);
        rec[32..].copy_from_slice(&expires_at.to_be_bytes());
        f.write_all(&rec).and_then(|_| f.sync_data()).map_err(|e| {
            UepError::new(
                ErrorCode::ProviderError,
                format!("Failed syncing replay nonce WAL: {}", e),
            )
        })?;
        Ok(())
    }

    pub fn active_count(&self) -> usize {
        self.cache.seen.len()
    }

    /// Rewrites WAL atomically retaining only unexpired nonces.
    pub fn compact(&mut self) -> UepResult<()> {
        let now = current_unix_secs();
        self.cache.seen.retain(|_, &mut exp| exp >= now);
        let mut out = Vec::with_capacity(8 + self.cache.seen.len() * 40);
        out.extend_from_slice(Self::MAGIC);
        for (&nonce, &exp) in &self.cache.seen {
            out.extend_from_slice(&nonce);
            out.extend_from_slice(&exp.to_be_bytes());
        }
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, &out).map_err(|e| {
            UepError::new(
                ErrorCode::ProviderError,
                format!("Failed writing compacted replay WAL: {}", e),
            )
        })?;
        std::fs::rename(&tmp, &self.path).map_err(|e| {
            UepError::new(
                ErrorCode::ProviderError,
                format!("Failed replacing replay WAL: {}", e),
            )
        })
    }
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}

fn write_len_str(out: &mut Vec<u8>, s: &str) {
    write_len_bytes(out, s.as_bytes());
}

fn write_len_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read_u8(&mut self) -> UepResult<u8> {
        if self.pos >= self.data.len() {
            return Err(UepError::new(
                ErrorCode::MalformedFrame,
                "Unexpected EOF reading u8",
            ));
        }
        let b = self.data[self.pos];
        self.pos += 1;
        Ok(b)
    }

    fn read_u32(&mut self) -> UepResult<u32> {
        if self.pos + 4 > self.data.len() {
            return Err(UepError::new(
                ErrorCode::MalformedFrame,
                "Unexpected EOF reading u32",
            ));
        }
        let v = u32::from_be_bytes(self.data[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        Ok(v)
    }

    fn read_u64(&mut self) -> UepResult<u64> {
        if self.pos + 8 > self.data.len() {
            return Err(UepError::new(
                ErrorCode::MalformedFrame,
                "Unexpected EOF reading u64",
            ));
        }
        let v = u64::from_be_bytes(self.data[self.pos..self.pos + 8].try_into().unwrap());
        self.pos += 8;
        Ok(v)
    }

    fn read_arr32(&mut self) -> UepResult<[u8; 32]> {
        if self.pos + 32 > self.data.len() {
            return Err(UepError::new(
                ErrorCode::MalformedFrame,
                "Unexpected EOF reading 32-byte nonce",
            ));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&self.data[self.pos..self.pos + 32]);
        self.pos += 32;
        Ok(out)
    }

    fn read_bytes(&mut self, max_len: usize) -> UepResult<Vec<u8>> {
        let len = self.read_u32()? as usize;
        if len > max_len {
            return Err(UepError::new(
                ErrorCode::MalformedFrame,
                format!("Field byte length {} exceeds cap {}", len, max_len),
            ));
        }
        if self.pos + len > self.data.len() {
            return Err(UepError::new(
                ErrorCode::MalformedFrame,
                "Truncated byte field in Quantum Guard frame",
            ));
        }
        let out = self.data[self.pos..self.pos + len].to_vec();
        self.pos += len;
        Ok(out)
    }

    fn read_str(&mut self) -> UepResult<String> {
        let b = self.read_bytes(1024)?;
        String::from_utf8(b)
            .map_err(|_| UepError::new(ErrorCode::MalformedFrame, "Invalid UTF-8 identifier"))
    }

    fn ensure_eof(&self) -> UepResult<()> {
        if self.pos != self.data.len() {
            return Err(UepError::new(
                ErrorCode::MalformedFrame,
                "Trailing bytes in Quantum Guard handshake message",
            ));
        }
        Ok(())
    }
}
