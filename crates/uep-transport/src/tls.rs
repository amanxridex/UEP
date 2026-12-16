//! Standardised Post-Quantum / Hybrid TLS 1.3 Mutual Authentication (`mTLS`) Layer.
//!
//! Uses `rustls` (RFC 8446 TLS 1.3) with pure-Rust `rustls-rustcrypto` cipher suites and a
//! standard IETF `X25519MLKEM768` (`0x11EC`, NIST FIPS 203 ML-KEM-768 + X25519) & `MLKEM1024`
//! (`0x0202`) key exchange provider, paired with X.509 trust chains, role/tenant/entity
//! binding, live serial revocation, key rotation, and mTLS connection pooling.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::io::Write;
use std::net::TcpStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use ed25519_dalek::pkcs8::EncodePrivateKey;
use ed25519_dalek::{Signer, SigningKey as Ed25519SigningKey};
use getrandom::rand_core::UnwrapErr;
use ml_kem::{
    kem::{Decapsulate, Encapsulate, Kem, KeyExport},
    Ciphertext as MlKemCiphertext, MlKem1024, MlKem768,
};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair as RcgenKeyPair, KeyUsagePurpose, RemoteKeyPair, SanType, PKCS_ED25519,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ClientConfig, ClientConnection, WebPkiServerVerifier};
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ServerConfig, ServerConnection, WebPkiClientVerifier};
use rustls::{
    DigitallySignedStruct, Error as TlsError, NamedGroup, PeerMisbehaved, ProtocolVersion,
    RootCertStore, SignatureScheme, StreamOwned, version::TLS13,
};
use sha2::{Digest, Sha256};
use x25519_dalek::{EphemeralSecret as X25519EphemeralSecret, PublicKey as X25519PublicKey};
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};
use zeroize::Zeroize;

use uep_core::error::{ErrorCode, UepError, UepResult};
use uep_core::protocol::CodecKind;
use uep_core::quantum::{
    IdentityKeyPair, IdentityPublicKey, QuantumSignature, SignatureScheme as UepSigScheme,
};
use uep_core::wire::{read_frame, write_frame, WireEnvelope};

use crate::{FrameTransport, TransportConfig};

type MlKem768Dk = <MlKem768 as Kem>::DecapsulationKey;
type MlKem768Ek = <MlKem768 as Kem>::EncapsulationKey;
type MlKem1024Dk = <MlKem1024 as Kem>::DecapsulationKey;
type MlKem1024Ek = <MlKem1024 as Kem>::EncapsulationKey;

/// Security guarantee classification reported transparently on every transport connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurityGuaranteeLevel {
    /// RFC 8446 TLS 1.3 with mutual X.509 authentication and IETF X25519MLKEM768 / MLKEM1024 hybrid/PQ KX.
    StandardHybridPqMtls13,
    /// RFC 8446 TLS 1.3 with classical ECDHE (X25519) — rejected when PQ transport is mandatory.
    ClassicalTls13,
    /// External third-party service lacking verified PQ KX (reported explicitly rather than overstated).
    ThirdPartyExternalNonPq {
        service: String,
        negotiated_tls: String,
    },
    /// Legacy plaintext loopback TCP (never acceptable for remote or multi-tenant deployment).
    PlaintextLoopbackOnly,
}

/// Cryptographic identity & security properties observed after TLS handshake completion.
///
/// Explicitly distinguishes **post-quantum confidentiality** (RFC 8446 TLS 1.3
/// `X25519MLKEM768` / `MLKEM1024`) from **transport handshake authentication** (`Ed25519`, which
/// remains classical while `rustls-webpki` awaits IETF ML-DSA X.509 OID standardization) and
/// **application-layer channel-bound PQ authentication** (`ML-DSA-65` / `Hybrid-Ed25519+ML-DSA-65`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportSecurityReport {
    pub guarantee: SecurityGuaranteeLevel,
    pub protocol_version: String,
    pub cipher_suite: String,
    pub key_exchange_group: String,
    pub mutual_auth: bool,
    pub transport_auth_scheme: String,
    pub transport_auth_pq_resistant: bool,
    pub app_pq_auth_verified: bool,
    pub app_pq_auth_scheme: Option<String>,
    pub peer_identity: Option<UepCertIdentity>,
}

/// Role bound into an X.509 leaf certificate's SAN / Subject OU.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UepCertRole {
    Client,
    Runtime,
    Provider,
    Registry,
    Admin,
}

impl UepCertRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Runtime => "runtime",
            Self::Provider => "provider",
            Self::Registry => "registry",
            Self::Admin => "admin",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "client" => Some(Self::Client),
            "runtime" => Some(Self::Runtime),
            "provider" => Some(Self::Provider),
            "registry" => Some(Self::Registry),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }
}

/// Verified cryptographic identity extracted from an mTLS X.509 peer certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UepCertIdentity {
    pub role: UepCertRole,
    pub entity_id: String,
    pub tenant_id: String,
    pub san_dns: String,
    pub serial_hex: String,
    pub sha256_fp: String,
}

impl UepCertIdentity {
    /// Expected canonical SAN DNS name for `<role>-<entity>.<tenant>.uep.local`.
    pub fn canonical_san(role: UepCertRole, entity_id: &str, tenant_id: &str) -> String {
        format!("{}-{}.{}.uep.local", role.as_str(), entity_id, tenant_id)
    }
}

/// Live revocation & emergency algorithm deprecation registry checked during handshakes AND pool reuse.
#[derive(Debug, Default)]
pub struct RevocationRegistry {
    revoked_serials: RwLock<BTreeSet<String>>,
    revoked_fps: RwLock<BTreeSet<String>>,
    deprecated_algorithms: RwLock<BTreeSet<String>>,
    min_policy_version: std::sync::atomic::AtomicU32,
    revocation_epoch: AtomicU64,
}

impl RevocationRegistry {
    pub fn new(initial_policy_version: u32) -> Arc<Self> {
        Arc::new(Self {
            revoked_serials: RwLock::new(BTreeSet::new()),
            revoked_fps: RwLock::new(BTreeSet::new()),
            deprecated_algorithms: RwLock::new(BTreeSet::new()),
            min_policy_version: std::sync::atomic::AtomicU32::new(initial_policy_version),
            revocation_epoch: AtomicU64::new(1),
        })
    }

    pub fn deprecate_algorithm(&self, alg: &str) -> u64 {
        if let Ok(mut g) = self.deprecated_algorithms.write() {
            g.insert(alg.to_ascii_lowercase());
        }
        self.revocation_epoch.fetch_add(1, Ordering::SeqCst) + 1
    }

    pub fn is_algorithm_deprecated(&self, alg: &str) -> bool {
        self.deprecated_algorithms
            .read()
            .map(|g| g.contains(&alg.to_ascii_lowercase()))
            .unwrap_or(true)
    }

    pub fn revoke_serial(&self, serial_hex: &str) -> u64 {
        if let Ok(mut g) = self.revoked_serials.write() {
            g.insert(serial_hex.to_ascii_lowercase());
        }
        self.revocation_epoch.fetch_add(1, Ordering::SeqCst) + 1
    }

    pub fn revoke_fingerprint(&self, sha256_fp: &str) -> u64 {
        if let Ok(mut g) = self.revoked_fps.write() {
            g.insert(sha256_fp.to_ascii_lowercase());
        }
        self.revocation_epoch.fetch_add(1, Ordering::SeqCst) + 1
    }

    pub fn is_revoked(&self, serial_hex: &str, sha256_fp: &str) -> bool {
        let s_rev = self
            .revoked_serials
            .read()
            .map(|g| g.contains(&serial_hex.to_ascii_lowercase()))
            .unwrap_or(true);
        let f_rev = self
            .revoked_fps
            .read()
            .map(|g| g.contains(&sha256_fp.to_ascii_lowercase()))
            .unwrap_or(true);
        s_rev || f_rev
    }

    pub fn set_min_policy_version(&self, v: u32) -> u64 {
        self.min_policy_version.store(v, Ordering::SeqCst);
        self.revocation_epoch.fetch_add(1, Ordering::SeqCst) + 1
    }

    pub fn min_policy_version(&self) -> u32 {
        self.min_policy_version.load(Ordering::SeqCst)
    }

    pub fn epoch(&self) -> u64 {
        self.revocation_epoch.load(Ordering::SeqCst)
    }
}

// ============================================================================
// Standard IETF X25519MLKEM768 & MLKEM1024 Key Exchange Groups for rustls 0.23
// ============================================================================

/// IETF `X25519MLKEM768` hybrid key exchange (`NamedGroup::X25519MLKEM768` / `0x11EC`).
///
/// Follows the wire layout in `draft-ietf-tls-ecdhe-mlkem`:
/// - Client key share (`1216 B`): `mlkem768_ek (1184 B) || x25519_pk (32 B)`
/// - Server key share (`1120 B`): `mlkem768_ct (1088 B) || x25519_pk (32 B)`
/// - Combined TLS 1.3 shared secret (`64 B`): `mlkem768_ss (32 B) || x25519_ss (32 B)`
#[derive(Debug)]
pub struct X25519Mlkem768Kx;

pub static X25519_MLKEM768_KX: &dyn SupportedKxGroup = &X25519Mlkem768Kx;

impl SupportedKxGroup for X25519Mlkem768Kx {
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, TlsError> {
        let (dk, ek) = MlKem768::generate_keypair();
        let mut rng = UnwrapErr(getrandom::SysRng);
        let xsk = X25519EphemeralSecret::random_from_rng(&mut rng);
        let xpk = X25519PublicKey::from(&xsk);

        let mut pub_bytes = Vec::with_capacity(1184 + 32);
        pub_bytes.extend_from_slice(&ek.to_bytes());
        pub_bytes.extend_from_slice(xpk.as_bytes());

        Ok(Box::new(X25519Mlkem768Active {
            dk,
            xsk,
            pub_bytes,
        }))
    }

    fn start_and_complete(&self, peer_pub_key: &[u8]) -> Result<CompletedKeyExchange, TlsError> {
        if peer_pub_key.len() != 1184 + 32 {
            return Err(TlsError::from(PeerMisbehaved::InvalidKeyShare));
        }
        let (pq_ek_bytes, x_pk_bytes) = peer_pub_key.split_at(1184);
        let key_arr = ml_kem::Key::<MlKem768Ek>::try_from(pq_ek_bytes)
            .map_err(|_| TlsError::from(PeerMisbehaved::InvalidKeyShare))?;
        let ek = MlKem768Ek::new(&key_arr)
            .map_err(|_| TlsError::from(PeerMisbehaved::InvalidKeyShare))?;
        let (pq_ct, pq_ss) = ek.encapsulate();

        let x_arr: [u8; 32] = x_pk_bytes
            .try_into()
            .map_err(|_| TlsError::from(PeerMisbehaved::InvalidKeyShare))?;
        let mut rng = UnwrapErr(getrandom::SysRng);
        let xsk = X25519EphemeralSecret::random_from_rng(&mut rng);
        let xpk = X25519PublicKey::from(&xsk);
        let x_ss = xsk.diffie_hellman(&X25519PublicKey::from(x_arr));
        if x_ss.as_bytes().iter().all(|&b| b == 0) {
            return Err(TlsError::from(PeerMisbehaved::InvalidKeyShare));
        }

        let mut server_share = Vec::with_capacity(1088 + 32);
        server_share.extend_from_slice(pq_ct.as_slice());
        server_share.extend_from_slice(xpk.as_bytes());

        let mut combined = [0u8; 64];
        combined[..32].copy_from_slice(pq_ss.as_slice());
        combined[32..].copy_from_slice(x_ss.as_bytes());
        let secret = SharedSecret::from(&combined[..]);
        combined.zeroize();

        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key: server_share,
            secret,
        })
    }
}

struct X25519Mlkem768Active {
    dk: MlKem768Dk,
    xsk: X25519EphemeralSecret,
    pub_bytes: Vec<u8>,
}

impl ActiveKeyExchange for X25519Mlkem768Active {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, TlsError> {
        if peer_pub_key.len() != 1088 + 32 {
            return Err(TlsError::from(PeerMisbehaved::InvalidKeyShare));
        }
        let (pq_ct_bytes, x_pk_bytes) = peer_pub_key.split_at(1088);
        let pq_ct = MlKemCiphertext::<MlKem768>::try_from(pq_ct_bytes)
            .map_err(|_| TlsError::from(PeerMisbehaved::InvalidKeyShare))?;
        let pq_ss = self.dk.decapsulate(&pq_ct);

        let x_arr: [u8; 32] = x_pk_bytes
            .try_into()
            .map_err(|_| TlsError::from(PeerMisbehaved::InvalidKeyShare))?;
        let x_ss = self.xsk.diffie_hellman(&X25519PublicKey::from(x_arr));
        if x_ss.as_bytes().iter().all(|&b| b == 0) {
            return Err(TlsError::from(PeerMisbehaved::InvalidKeyShare));
        }

        let mut combined = [0u8; 64];
        combined[..32].copy_from_slice(pq_ss.as_slice());
        combined[32..].copy_from_slice(x_ss.as_bytes());
        let secret = SharedSecret::from(&combined[..]);
        combined.zeroize();
        Ok(secret)
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_bytes
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

/// Pure FIPS 203 `MLKEM1024` (`NamedGroup::MLKEM1024` / `0x0202`) key exchange group.
#[derive(Debug)]
pub struct Mlkem1024Kx;

pub static MLKEM1024_KX: &dyn SupportedKxGroup = &Mlkem1024Kx;

impl SupportedKxGroup for Mlkem1024Kx {
    fn name(&self) -> NamedGroup {
        NamedGroup::MLKEM1024
    }

    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, TlsError> {
        let (dk, ek) = MlKem1024::generate_keypair();
        let pub_bytes = ek.to_bytes().to_vec();
        Ok(Box::new(Mlkem1024Active { dk, pub_bytes }))
    }

    fn start_and_complete(&self, peer_pub_key: &[u8]) -> Result<CompletedKeyExchange, TlsError> {
        if peer_pub_key.len() != 1568 {
            return Err(TlsError::from(PeerMisbehaved::InvalidKeyShare));
        }
        let key_arr = ml_kem::Key::<MlKem1024Ek>::try_from(peer_pub_key)
            .map_err(|_| TlsError::from(PeerMisbehaved::InvalidKeyShare))?;
        let ek = MlKem1024Ek::new(&key_arr)
            .map_err(|_| TlsError::from(PeerMisbehaved::InvalidKeyShare))?;
        let (pq_ct, pq_ss) = ek.encapsulate();
        Ok(CompletedKeyExchange {
            group: NamedGroup::MLKEM1024,
            pub_key: pq_ct.as_slice().to_vec(),
            secret: SharedSecret::from(pq_ss.as_slice()),
        })
    }
}

struct Mlkem1024Active {
    dk: MlKem1024Dk,
    pub_bytes: Vec<u8>,
}

impl ActiveKeyExchange for Mlkem1024Active {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, TlsError> {
        if peer_pub_key.len() != 1568 {
            return Err(TlsError::from(PeerMisbehaved::InvalidKeyShare));
        }
        let pq_ct = MlKemCiphertext::<MlKem1024>::try_from(peer_pub_key)
            .map_err(|_| TlsError::from(PeerMisbehaved::InvalidKeyShare))?;
        let pq_ss = self.dk.decapsulate(&pq_ct);
        Ok(SharedSecret::from(pq_ss.as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_bytes
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::MLKEM1024
    }
}

/// Standardised TLS 1.3 `CryptoProvider` enforcing hybrid/post-quantum key exchange (`X25519MLKEM768`, `MLKEM1024`).
/// Classical-only key exchanges (`X25519`, `secp256r1`) are intentionally excluded so negotiation cannot downgrade.
pub fn uep_pq_tls13_provider() -> Arc<CryptoProvider> {
    let mut base = rustls_rustcrypto::provider();
    base.cipher_suites
        .retain(|cs| matches!(cs, rustls::SupportedCipherSuite::Tls13(_)));
    base.kx_groups = vec![X25519_MLKEM768_KX, MLKEM1024_KX];
    Arc::new(base)
}

/// Classical TLS 1.3 `CryptoProvider` (`X25519` / `secp256r1` only) used solely in negative downgrade tests
/// and external legacy server simulation.
pub fn uep_classical_tls13_provider() -> Arc<CryptoProvider> {
    let mut base = rustls_rustcrypto::provider();
    base.cipher_suites
        .retain(|cs| matches!(cs, rustls::SupportedCipherSuite::Tls13(_)));
    Arc::new(base)
}

// ============================================================================
// Pure-Rust Ed25519 X.509 v3 CA & Identity Certificate Authority (`rcgen` + `ed25519-dalek`)
// ============================================================================

struct DalekRemoteKeyPair {
    signing_key: Ed25519SigningKey,
    pub_bytes: [u8; 32],
}

impl DalekRemoteKeyPair {
    fn generate() -> UepResult<(Self, Vec<u8>)> {
        let mut rng = UnwrapErr(getrandom::SysRng);
        let sk = Ed25519SigningKey::generate(&mut rng);
        let pkcs8 = sk
            .to_pkcs8_der()
            .map_err(|e| UepError::new(ErrorCode::CryptographicError, format!("PKCS8 encode: {}", e)))?;
        let pub_bytes = sk.verifying_key().to_bytes();
        Ok((
            Self {
                signing_key: sk,
                pub_bytes,
            },
            pkcs8.as_bytes().to_vec(),
        ))
    }
}

impl RemoteKeyPair for DalekRemoteKeyPair {
    fn public_key(&self) -> &[u8] {
        &self.pub_bytes
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let sig = self.signing_key.sign(msg);
        Ok(sig.to_bytes().to_vec())
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &PKCS_ED25519
    }
}

/// Issued X.509 leaf credential bundle (cert chain + PKCS#8 private key + parsed identity metadata).
#[derive(Clone)]
pub struct MtlsCredential {
    pub identity: UepCertIdentity,
    pub cert_chain_der: Vec<CertificateDer<'static>>,
    pub key_der: Vec<u8>,
}

impl fmt::Debug for MtlsCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MtlsCredential")
            .field("identity", &self.identity)
            .finish()
    }
}

/// Local or internal cluster CA issuing role/tenant-bound X.509 mTLS credentials.
pub struct UepPkiAuthority {
    ca_cert: rcgen::Certificate,
    ca_key_pair: RcgenKeyPair,
    ca_cert_der: CertificateDer<'static>,
    root_store: Arc<RootCertStore>,
    revocations: Arc<RevocationRegistry>,
    serial_seq: AtomicU64,
}

impl UepPkiAuthority {
    pub fn new(org_name: &str, revocations: Arc<RevocationRegistry>) -> UepResult<Self> {
        let (remote, _pkcs8) = DalekRemoteKeyPair::generate()?;
        let ca_key_pair = RcgenKeyPair::from_remote(Box::new(remote)).map_err(|e| {
            UepError::new(
                ErrorCode::CryptographicError,
                format!("rcgen CA KeyPair init failed: {}", e),
            )
        })?;
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::OrganizationName, org_name);
        dn.push(DnType::CommonName, format!("{} Root CA", org_name));
        params.distinguished_name = dn;
        params.serial_number = Some(rcgen::SerialNumber::from(1u64));

        let ca_cert = params.self_signed(&ca_key_pair).map_err(|e| {
            UepError::new(
                ErrorCode::CryptographicError,
                format!("CA self-sign failed: {}", e),
            )
        })?;
        let ca_cert_der: CertificateDer<'static> = ca_cert.der().clone();
        let mut root_store = RootCertStore::empty();
        root_store.add(ca_cert_der.clone()).map_err(|e| {
            UepError::new(
                ErrorCode::CryptographicError,
                format!("RootCertStore add CA failed: {}", e),
            )
        })?;

        Ok(Self {
            ca_cert,
            ca_key_pair,
            ca_cert_der,
            root_store: Arc::new(root_store),
            revocations,
            serial_seq: AtomicU64::new(100),
        })
    }

    pub fn root_store(&self) -> Arc<RootCertStore> {
        self.root_store.clone()
    }

    pub fn ca_cert_der(&self) -> CertificateDer<'static> {
        self.ca_cert_der.clone()
    }

    pub fn revocations(&self) -> Arc<RevocationRegistry> {
        self.revocations.clone()
    }

    /// Mints a new leaf certificate binding `(role, entity_id, tenant_id)` in Subject OU & SAN DNS.
    pub fn issue_leaf(
        &self,
        role: UepCertRole,
        entity_id: &str,
        tenant_id: &str,
    ) -> UepResult<MtlsCredential> {
        let san = UepCertIdentity::canonical_san(role, entity_id, tenant_id);
        let (remote, pkcs8_der) = DalekRemoteKeyPair::generate()?;
        let leaf_kp = RcgenKeyPair::from_remote(Box::new(remote)).map_err(|e| {
            UepError::new(
                ErrorCode::CryptographicError,
                format!("rcgen leaf KeyPair failed: {}", e),
            )
        })?;
        let mut params = CertificateParams::new(vec![san.clone()]).map_err(|e| {
            UepError::new(ErrorCode::CryptographicError, format!("SAN error: {}", e))
        })?;
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let serial_num = self.serial_seq.fetch_add(1, Ordering::SeqCst);
        params.serial_number = Some(rcgen::SerialNumber::from(serial_num));
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, san.clone());
        dn.push(
            DnType::OrganizationalUnitName,
            format!("role={};tenant={};id={}", role.as_str(), tenant_id, entity_id),
        );
        params.distinguished_name = dn;
        // Include localhost alongside canonical DNS SAN for local multi-process tests.
        params
            .subject_alt_names
            .push(SanType::DnsName("localhost".try_into().map_err(|_| {
                UepError::new(ErrorCode::ValidationError, "Invalid SAN localhost")
            })?));

        let signed = params
            .signed_by(&leaf_kp, &self.ca_cert, &self.ca_key_pair)
            .map_err(|e| {
                UepError::new(
                    ErrorCode::CryptographicError,
                    format!("Leaf cert sign failed: {}", e),
                )
            })?;
        let leaf_der = signed.der().clone();
        let identity = extract_identity_from_der(&leaf_der)?;

        Ok(MtlsCredential {
            identity,
            cert_chain_der: vec![leaf_der, self.ca_cert_der.clone()],
            key_der: pkcs8_der,
        })
    }

    /// Rotates a leaf certificate and optionally revokes the previous certificate's serial immediately.
    pub fn rotate_leaf(
        &self,
        previous: &MtlsCredential,
        revoke_previous: bool,
    ) -> UepResult<MtlsCredential> {
        if revoke_previous {
            self.revocations.revoke_serial(&previous.identity.serial_hex);
        }
        self.issue_leaf(
            previous.identity.role,
            &previous.identity.entity_id,
            &previous.identity.tenant_id,
        )
    }
}

/// Parses and validates UEP identity claims from a verified X.509 DER certificate.
pub fn extract_identity_from_der(der: &[u8]) -> UepResult<UepCertIdentity> {
    let (_, cert) = X509Certificate::from_der(der).map_err(|e| {
        UepError::new(
            ErrorCode::CryptographicError,
            format!("X.509 parse failed: {}", e),
        )
    })?;
    let serial_hex = hex_lower(&cert.raw_serial());
    let fp = Sha256::digest(der);
    let sha256_fp = hex_lower(&fp);

    let mut role = None;
    let mut tenant_id = None;
    let mut entity_id = None;
    for ou in cert.subject().iter_organizational_unit() {
        if let Ok(s) = ou.as_str() {
            for part in s.split(';') {
                if let Some(v) = part.strip_prefix("role=") {
                    role = UepCertRole::from_str(v);
                } else if let Some(v) = part.strip_prefix("tenant=") {
                    tenant_id = Some(v.to_string());
                } else if let Some(v) = part.strip_prefix("id=") {
                    entity_id = Some(v.to_string());
                }
            }
        }
    }

    let mut primary_san = None;
    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for name in &ext.value.general_names {
            if let GeneralName::DNSName(dns) = name {
                if dns.ends_with(".uep.local") {
                    primary_san = Some((*dns).to_string());
                    break;
                }
            }
        }
    }

    let role = role.ok_or_else(|| {
        UepError::new(
            ErrorCode::Unauthenticated,
            "X.509 peer certificate missing UEP role binding",
        )
    })?;
    let tenant_id = tenant_id.ok_or_else(|| {
        UepError::new(
            ErrorCode::Unauthenticated,
            "X.509 peer certificate missing UEP tenant binding",
        )
    })?;
    let entity_id = entity_id.ok_or_else(|| {
        UepError::new(
            ErrorCode::Unauthenticated,
            "X.509 peer certificate missing UEP entity binding",
        )
    })?;
    let san_dns = primary_san.ok_or_else(|| {
        UepError::new(
            ErrorCode::Unauthenticated,
            "X.509 peer certificate missing .uep.local DNS SAN",
        )
    })?;

    // Consistency check between OU claims and SAN DNS to prevent OU spoofing under shared CA.
    let expected = UepCertIdentity::canonical_san(role, &entity_id, &tenant_id);
    if san_dns != expected {
        return Err(UepError::new(
            ErrorCode::Unauthenticated,
            format!("SAN '{}' does not match subject claims '{}'", san_dns, expected),
        ));
    }

    Ok(UepCertIdentity {
        role,
        entity_id,
        tenant_id,
        san_dns,
        serial_hex,
        sha256_fp,
    })
}

// ============================================================================
// Custom mTLS Verifiers Wrapping WebPki + Revocation + Role/Tenant Binding
// ============================================================================

#[derive(Debug)]
struct UepServerCertVerifier {
    inner: Arc<WebPkiServerVerifier>,
    revocations: Arc<RevocationRegistry>,
    expected_role: Option<UepCertRole>,
    expected_tenant: Option<String>,
    expected_entity: Option<String>,
}

impl ServerCertVerifier for UepServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        let id = extract_identity_from_der(end_entity.as_ref())
            .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure))?;
        if self.revocations.is_revoked(&id.serial_hex, &id.sha256_fp) {
            return Err(TlsError::InvalidCertificate(
                rustls::CertificateError::Revoked,
            ));
        }
        if let Some(r) = self.expected_role {
            if id.role != r {
                return Err(TlsError::InvalidCertificate(
                    rustls::CertificateError::ApplicationVerificationFailure,
                ));
            }
        }
        if let Some(t) = &self.expected_tenant {
            if &id.tenant_id != t {
                return Err(TlsError::InvalidCertificate(
                    rustls::CertificateError::ApplicationVerificationFailure,
                ));
            }
        }
        if let Some(e) = &self.expected_entity {
            if &id.entity_id != e {
                return Err(TlsError::InvalidCertificate(
                    rustls::CertificateError::ApplicationVerificationFailure,
                ));
            }
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[derive(Debug)]
struct UepClientCertVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    revocations: Arc<RevocationRegistry>,
    allowed_roles: BTreeSet<UepCertRole>,
    required_tenant: Option<String>,
}

impl ClientCertVerifier for UepClientCertVerifier {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        let verified = self.inner.verify_client_cert(end_entity, intermediates, now)?;
        let id = extract_identity_from_der(end_entity.as_ref())
            .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure))?;
        if self.revocations.is_revoked(&id.serial_hex, &id.sha256_fp) {
            return Err(TlsError::InvalidCertificate(
                rustls::CertificateError::Revoked,
            ));
        }
        if !self.allowed_roles.is_empty() && !self.allowed_roles.contains(&id.role) {
            return Err(TlsError::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        if let Some(t) = &self.required_tenant {
            if &id.tenant_id != t {
                return Err(TlsError::InvalidCertificate(
                    rustls::CertificateError::ApplicationVerificationFailure,
                ));
            }
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }
}

// ============================================================================
// Standardised mTLS Transport Config Builder & Framed Stream Transport
// ============================================================================

/// Configuration for building mutually authenticated TLS 1.3 UEP connections and servers.
#[derive(Clone)]
pub struct MtlsEndpointConfig {
    pub credential: MtlsCredential,
    pub roots: Arc<RootCertStore>,
    pub revocations: Arc<RevocationRegistry>,
    pub require_pq_kx: bool,
    pub allowed_peer_roles: BTreeSet<UepCertRole>,
    pub required_tenant: Option<String>,
}

impl MtlsEndpointConfig {
    pub fn build_server_config(&self) -> UepResult<Arc<ServerConfig>> {
        let provider = if self.require_pq_kx {
            uep_pq_tls13_provider()
        } else {
            uep_classical_tls13_provider()
        };
        let webpki_client = WebPkiClientVerifier::builder_with_provider(
            self.roots.clone(),
            provider.clone(),
        )
        .build()
        .map_err(|e| {
            UepError::new(
                ErrorCode::CryptographicError,
                format!("WebPkiClientVerifier build failed: {}", e),
            )
        })?;
        let verifier = Arc::new(UepClientCertVerifier {
            inner: webpki_client,
            revocations: self.revocations.clone(),
            allowed_roles: self.allowed_peer_roles.clone(),
            required_tenant: self.required_tenant.clone(),
        });

        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.credential.key_der.clone()));
        let cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])
            .map_err(|e| UepError::new(ErrorCode::CryptographicError, format!("TLS13 cfg: {}", e)))?
            .with_client_cert_verifier(verifier)
            .with_single_cert(self.credential.cert_chain_der.clone(), key_der)
            .map_err(|e| {
                UepError::new(
                    ErrorCode::CryptographicError,
                    format!("Server cert config failed: {}", e),
                )
            })?;
        Ok(Arc::new(cfg))
    }

    pub fn build_client_config(
        &self,
        expected_server_role: Option<UepCertRole>,
        expected_server_tenant: Option<String>,
        expected_server_entity: Option<String>,
    ) -> UepResult<Arc<ClientConfig>> {
        let provider = if self.require_pq_kx {
            uep_pq_tls13_provider()
        } else {
            uep_classical_tls13_provider()
        };
        let webpki_server = WebPkiServerVerifier::builder_with_provider(
            self.roots.clone(),
            provider.clone(),
        )
        .build()
        .map_err(|e| {
            UepError::new(
                ErrorCode::CryptographicError,
                format!("WebPkiServerVerifier build failed: {}", e),
            )
        })?;
        let verifier = Arc::new(UepServerCertVerifier {
            inner: webpki_server,
            revocations: self.revocations.clone(),
            expected_role: expected_server_role,
            expected_tenant: expected_server_tenant,
            expected_entity: expected_server_entity,
        });

        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.credential.key_der.clone()));
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])
            .map_err(|e| UepError::new(ErrorCode::CryptographicError, format!("TLS13 cfg: {}", e)))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(self.credential.cert_chain_der.clone(), key_der)
            .map_err(|e| {
                UepError::new(
                    ErrorCode::CryptographicError,
                    format!("Client mTLS cert config failed: {}", e),
                )
            })?;
        // Bounded in-memory TLS 1.3 resumption store.
        cfg.resumption = rustls::client::Resumption::in_memory_sessions(64);
        Ok(Arc::new(cfg))
    }
}

enum TlsStreamInner {
    Client(StreamOwned<ClientConnection, TcpStream>),
    Server(StreamOwned<ServerConnection, TcpStream>),
}

/// Standardised mTLS 1.3 transport implementing UEP's `FrameTransport` trait.
pub struct MtlsFrameTransport {
    inner: TlsStreamInner,
    report: TransportSecurityReport,
    peer_serial: Option<String>,
    peer_fp: Option<String>,
    revocations: Arc<RevocationRegistry>,
    allow_compress: bool,
}

impl MtlsFrameTransport {
    pub fn accept_server(
        stream: TcpStream,
        cfg: &TransportConfig,
        server_cfg: Arc<ServerConfig>,
        revocations: Arc<RevocationRegistry>,
        require_pq: bool,
    ) -> UepResult<Self> {
        stream.set_nonblocking(false).ok();
        stream.set_read_timeout(Some(cfg.read_timeout)).ok();
        stream.set_write_timeout(Some(cfg.write_timeout)).ok();
        stream.set_nodelay(true).ok();

        let conn = ServerConnection::new(server_cfg).map_err(|e| {
            UepError::new(
                ErrorCode::CryptographicError,
                format!("Server TLS conn init failed: {}", e),
            )
        })?;
        let mut owned = StreamOwned::new(conn, stream);
        while owned.conn.is_handshaking() {
            owned.conn.complete_io(&mut owned.sock).map_err(|e| {
                UepError::new(
                    ErrorCode::DowngradeRejected,
                    format!("mTLS server handshake rejected/failed: {}", e),
                )
            })?;
        }

        let report = inspect_server_conn(&owned.conn, require_pq)?;
        let (peer_serial, peer_fp) = report
            .peer_identity
            .as_ref()
            .map(|id| (Some(id.serial_hex.clone()), Some(id.sha256_fp.clone())))
            .unwrap_or((None, None));
        Ok(Self {
            inner: TlsStreamInner::Server(owned),
            report,
            peer_serial,
            peer_fp,
            revocations,
            allow_compress: true,
        })
    }

    pub fn connect_client(
        addr: &str,
        server_san: &str,
        cfg: &TransportConfig,
        client_cfg: Arc<ClientConfig>,
        revocations: Arc<RevocationRegistry>,
        require_pq: bool,
    ) -> UepResult<Self> {
        let stream = TcpStream::connect(addr).map_err(|e| {
            UepError::new(
                ErrorCode::ProviderError,
                format!("mTLS TCP connect to '{}' failed: {}", addr, e),
            )
            .with_retryable(true)
        })?;
        stream.set_nonblocking(false).ok();
        stream.set_read_timeout(Some(cfg.read_timeout)).ok();
        stream.set_write_timeout(Some(cfg.write_timeout)).ok();
        stream.set_nodelay(true).ok();

        let sname = ServerName::try_from(server_san.to_string()).map_err(|_| {
            UepError::new(
                ErrorCode::ValidationError,
                format!("Invalid TLS server SAN '{}'", server_san),
            )
        })?;
        let conn = ClientConnection::new(client_cfg, sname).map_err(|e| {
            UepError::new(
                ErrorCode::CryptographicError,
                format!("Client TLS conn init failed: {}", e),
            )
        })?;
        let mut owned = StreamOwned::new(conn, stream);
        while owned.conn.is_handshaking() {
            owned.conn.complete_io(&mut owned.sock).map_err(|e| {
                UepError::new(
                    ErrorCode::DowngradeRejected,
                    format!("mTLS client handshake rejected/failed: {}", e),
                )
            })?;
        }

        let report = inspect_client_conn(&owned.conn, require_pq)?;
        let (peer_serial, peer_fp) = report
            .peer_identity
            .as_ref()
            .map(|id| (Some(id.serial_hex.clone()), Some(id.sha256_fp.clone())))
            .unwrap_or((None, None));
        Ok(Self {
            inner: TlsStreamInner::Client(owned),
            report,
            peer_serial,
            peer_fp,
            revocations,
            allow_compress: true,
        })
    }

    pub fn security_report(&self) -> &TransportSecurityReport {
        &self.report
    }

    pub fn peer_identity(&self) -> Option<&UepCertIdentity> {
        self.report.peer_identity.as_ref()
    }

    /// Exports 32-byte RFC 8446 TLS 1.3 channel-binding keying material derived from the live handshake transcript.
    pub fn export_tls_channel_binding(&self, context: &[u8]) -> UepResult<[u8; 32]> {
        let mut out = [0u8; 32];
        let res = match &self.inner {
            TlsStreamInner::Client(s) => s.conn.export_keying_material(
                &mut out,
                b"EXPORTER-uep-pq-identity-v1",
                Some(context),
            ),
            TlsStreamInner::Server(s) => s.conn.export_keying_material(
                &mut out,
                b"EXPORTER-uep-pq-identity-v1",
                Some(context),
            ),
        };
        res.map_err(|e| {
            UepError::new(
                ErrorCode::CryptographicError,
                format!("TLS channel exporter failed: {}", e),
            )
        })?;
        Ok(out)
    }

    /// Signs a channel-bound Post-Quantum (`ML-DSA-65` / `Hybrid-Ed25519+ML-DSA-65`) identity proof
    /// bound to this connection's RFC 8446 TLS 1.3 exporter value + leaf cert SHA-256 fingerprint.
    pub fn sign_channel_bound_pq_identity(
        &self,
        local_pq_key: &IdentityKeyPair,
        local_identity: &UepCertIdentity,
        policy_version: u32,
    ) -> UepResult<PqIdentityProof> {
        if !matches!(
            local_pq_key.scheme(),
            UepSigScheme::MlDsa65 | UepSigScheme::MlDsa87 | UepSigScheme::HybridEd25519MlDsa65
        ) {
            return Err(UepError::new(
                ErrorCode::DowngradeRejected,
                "Channel-bound PQ identity proof requires post-quantum ML-DSA or hybrid signature scheme",
            ));
        }
        if self
            .revocations
            .is_algorithm_deprecated(sig_scheme_label(local_pq_key.scheme()))
        {
            return Err(UepError::new(
                ErrorCode::DowngradeRejected,
                format!(
                    "Algorithm '{}' is deprecated by active revocation policy",
                    sig_scheme_label(local_pq_key.scheme())
                ),
            ));
        }
        let binding = self.export_tls_channel_binding(b"uep-pq-id")?;
        let msg = canonical_pq_binding_message(&binding, local_identity, policy_version);
        let sig = local_pq_key.sign(&msg)?;
        Ok(PqIdentityProof {
            role: local_identity.role,
            entity_id: local_identity.entity_id.clone(),
            tenant_id: local_identity.tenant_id.clone(),
            cert_sha256_fp: local_identity.sha256_fp.clone(),
            policy_version,
            scheme: local_pq_key.scheme(),
            public_key: local_pq_key.public_key(),
            signature: sig,
        })
    }

    /// Verifies a peer's channel-bound PQ identity proof against this connection's live TLS exporter,
    /// peer X.509 certificate identity, revocation registry, and minimum policy version.
    pub fn verify_channel_bound_pq_identity(
        &mut self,
        proof: &PqIdentityProof,
        pinned_peer_key: Option<&IdentityPublicKey>,
    ) -> UepResult<()> {
        self.verify_not_revoked_mid_session()?;
        if !matches!(
            proof.scheme,
            UepSigScheme::MlDsa65 | UepSigScheme::MlDsa87 | UepSigScheme::HybridEd25519MlDsa65
        ) {
            return Err(UepError::new(
                ErrorCode::DowngradeRejected,
                "Rejected non-PQ proof scheme on PQ channel-bound identity check",
            ));
        }
        if self
            .revocations
            .is_algorithm_deprecated(sig_scheme_label(proof.scheme))
        {
            return Err(UepError::new(
                ErrorCode::DowngradeRejected,
                format!(
                    "Peer PQ identity scheme '{}' is deprecated",
                    sig_scheme_label(proof.scheme)
                ),
            ));
        }
        let min_pv = self.revocations.min_policy_version();
        if proof.policy_version < min_pv {
            return Err(UepError::new(
                ErrorCode::Unauthenticated,
                format!("Stale PQ identity policy_version {} < {}", proof.policy_version, min_pv),
            ));
        }
        let peer_id = self.report.peer_identity.as_ref().ok_or_else(|| {
            UepError::new(ErrorCode::Unauthenticated, "Missing verified mTLS peer identity")
        })?;
        if proof.role != peer_id.role
            || proof.entity_id != peer_id.entity_id
            || proof.tenant_id != peer_id.tenant_id
            || proof.cert_sha256_fp != peer_id.sha256_fp
        {
            return Err(UepError::new(
                ErrorCode::Unauthenticated,
                "PQ identity proof does not match verified mTLS X.509 peer certificate",
            ));
        }
        if let Some(pinned) = pinned_peer_key {
            if pinned != &proof.public_key {
                return Err(UepError::new(
                    ErrorCode::Unauthenticated,
                    "PQ identity public key does not match pinned trust store key",
                ));
            }
        }
        let binding = self.export_tls_channel_binding(b"uep-pq-id")?;
        let msg = canonical_pq_binding_message(&binding, peer_id, proof.policy_version);
        proof.public_key.verify(&msg, &proof.signature)?;
        self.report.app_pq_auth_verified = true;
        self.report.app_pq_auth_scheme = Some(sig_scheme_label(proof.scheme).to_string());
        Ok(())
    }

    fn verify_not_revoked_mid_session(&self) -> UepResult<()> {
        if self.revocations.is_algorithm_deprecated(&self.report.key_exchange_group)
            || self.revocations.is_algorithm_deprecated(&self.report.transport_auth_scheme)
        {
            return Err(UepError::new(
                ErrorCode::DowngradeRejected,
                "Session relies on an algorithm deprecated by active policy",
            ));
        }
        if let (Some(s), Some(fp)) = (&self.peer_serial, &self.peer_fp) {
            if self.revocations.is_revoked(s, fp) {
                return Err(UepError::new(
                    ErrorCode::Unauthenticated,
                    "Peer certificate was revoked mid-session/pool; connection invalidated",
                ));
            }
        }
        Ok(())
    }
}

/// Application-layer post-quantum identity proof bound to a live TLS 1.3 RFC 8446 exporter transcript.
#[derive(Debug, Clone)]
pub struct PqIdentityProof {
    pub role: UepCertRole,
    pub entity_id: String,
    pub tenant_id: String,
    pub cert_sha256_fp: String,
    pub policy_version: u32,
    pub scheme: UepSigScheme,
    pub public_key: IdentityPublicKey,
    pub signature: QuantumSignature,
}

impl PqIdentityProof {
    pub fn encode(&self) -> Vec<u8> {
        fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
            out.extend_from_slice(&(b.len() as u32).to_be_bytes());
            out.extend_from_slice(b);
        }
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(b"UEP-PQID-V1");
        put_bytes(&mut out, self.role.as_str().as_bytes());
        put_bytes(&mut out, self.entity_id.as_bytes());
        put_bytes(&mut out, self.tenant_id.as_bytes());
        put_bytes(&mut out, self.cert_sha256_fp.as_bytes());
        out.extend_from_slice(&self.policy_version.to_be_bytes());
        out.push(self.scheme as u8);
        out.push(self.public_key.scheme as u8);
        put_bytes(&mut out, &self.public_key.bytes);
        out.push(self.signature.scheme as u8);
        put_bytes(&mut out, &self.signature.bytes);
        out
    }

    pub fn decode(data: &[u8]) -> UepResult<Self> {
        let mut pos = 0usize;
        if data.len() < 11 || &data[..11] != b"UEP-PQID-V1" {
            return Err(UepError::new(
                ErrorCode::MalformedFrame,
                "Invalid PqIdentityProof header",
            ));
        }
        pos += 11;
        let read_bytes = |pos: &mut usize, max_len: usize| -> UepResult<Vec<u8>> {
            if *pos + 4 > data.len() {
                return Err(UepError::new(ErrorCode::MalformedFrame, "Truncated PQ proof length"));
            }
            let len = u32::from_be_bytes([data[*pos], data[*pos + 1], data[*pos + 2], data[*pos + 3]]) as usize;
            *pos += 4;
            if len > max_len || *pos + len > data.len() {
                return Err(UepError::new(ErrorCode::MalformedFrame, "Invalid PQ proof field length"));
            }
            let slice = data[*pos..*pos + len].to_vec();
            *pos += len;
            Ok(slice)
        };
        let role_str = String::from_utf8(read_bytes(&mut pos, 64)?).map_err(|_| {
            UepError::new(ErrorCode::MalformedFrame, "Invalid UTF-8 role in PqIdentityProof")
        })?;
        let role = UepCertRole::from_str(&role_str).ok_or_else(|| {
            UepError::new(ErrorCode::MalformedFrame, "Unknown UepCertRole in PqIdentityProof")
        })?;
        let entity_id = String::from_utf8(read_bytes(&mut pos, 512)?).map_err(|_| {
            UepError::new(ErrorCode::MalformedFrame, "Invalid UTF-8 entity_id")
        })?;
        let tenant_id = String::from_utf8(read_bytes(&mut pos, 512)?).map_err(|_| {
            UepError::new(ErrorCode::MalformedFrame, "Invalid UTF-8 tenant_id")
        })?;
        let cert_sha256_fp = String::from_utf8(read_bytes(&mut pos, 256)?).map_err(|_| {
            UepError::new(ErrorCode::MalformedFrame, "Invalid UTF-8 cert_sha256_fp")
        })?;
        if pos + 6 > data.len() {
            return Err(UepError::new(ErrorCode::MalformedFrame, "Truncated PQ proof policy/scheme"));
        }
        let policy_version = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        pos += 4;
        let scheme = UepSigScheme::from_u8(data[pos])?;
        pos += 1;
        let pk_scheme = UepSigScheme::from_u8(data[pos])?;
        pos += 1;
        let pk_bytes = read_bytes(&mut pos, 65_536)?;
        if pos + 1 > data.len() {
            return Err(UepError::new(ErrorCode::MalformedFrame, "Truncated PQ signature scheme"));
        }
        let sig_scheme = UepSigScheme::from_u8(data[pos])?;
        pos += 1;
        let sig_bytes = read_bytes(&mut pos, 131_072)?;
        if pos != data.len() {
            return Err(UepError::new(ErrorCode::MalformedFrame, "Trailing bytes in PqIdentityProof"));
        }
        Ok(Self {
            role,
            entity_id,
            tenant_id,
            cert_sha256_fp,
            policy_version,
            scheme,
            public_key: IdentityPublicKey {
                scheme: pk_scheme,
                bytes: pk_bytes,
            },
            signature: QuantumSignature {
                scheme: sig_scheme,
                bytes: sig_bytes,
            },
        })
    }
}

fn sig_scheme_label(s: UepSigScheme) -> &'static str {
    match s {
        UepSigScheme::Ed25519 => "Ed25519",
        UepSigScheme::MlDsa65 => "ML-DSA-65",
        UepSigScheme::MlDsa87 => "ML-DSA-87",
        UepSigScheme::HybridEd25519MlDsa65 => "Hybrid-Ed25519+ML-DSA-65",
        UepSigScheme::SlhDsaShake128f => "SLH-DSA-SHAKE-128f",
        UepSigScheme::SlhDsaShake256f => "SLH-DSA-SHAKE-256f",
    }
}

fn canonical_pq_binding_message(
    tls_exporter_32: &[u8; 32],
    id: &UepCertIdentity,
    policy_version: u32,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(128);
    msg.extend_from_slice(b"UEP-PQ-ID-BIND-V1\x00");
    msg.extend_from_slice(tls_exporter_32);
    msg.extend_from_slice(id.role.as_str().as_bytes());
    msg.push(0);
    msg.extend_from_slice(id.entity_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(id.tenant_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(id.sha256_fp.as_bytes());
    msg.extend_from_slice(&policy_version.to_be_bytes());
    msg
}

impl FrameTransport for MtlsFrameTransport {
    fn send_envelope(&mut self, env: &WireEnvelope, codec: CodecKind) -> UepResult<usize> {
        self.verify_not_revoked_mid_session()?;
        let res = match &mut self.inner {
            TlsStreamInner::Client(s) => write_frame(s, env, codec, self.allow_compress),
            TlsStreamInner::Server(s) => write_frame(s, env, codec, self.allow_compress),
        };
        if res.is_ok() {
            match &mut self.inner {
                TlsStreamInner::Client(s) => {
                    s.flush().ok();
                }
                TlsStreamInner::Server(s) => {
                    s.flush().ok();
                }
            }
        }
        res
    }

    fn recv_envelope(&mut self) -> UepResult<Option<WireEnvelope>> {
        self.verify_not_revoked_mid_session()?;
        match &mut self.inner {
            TlsStreamInner::Client(s) => read_frame(s),
            TlsStreamInner::Server(s) => read_frame(s),
        }
    }
}

fn inspect_server_conn(conn: &ServerConnection, require_pq: bool) -> UepResult<TransportSecurityReport> {
    let ver = conn.protocol_version();
    if ver != Some(ProtocolVersion::TLSv1_3) {
        return Err(UepError::new(
            ErrorCode::DowngradeRejected,
            "Only TLS 1.3 is permitted on UEP mTLS sockets",
        ));
    }
    let kx = conn
        .negotiated_key_exchange_group()
        .map(|k| k.name())
        .ok_or_else(|| UepError::new(ErrorCode::CryptographicError, "Missing negotiated KX group"))?;
    let is_pq = matches!(
        kx,
        NamedGroup::X25519MLKEM768 | NamedGroup::MLKEM1024 | NamedGroup::MLKEM768
    );
    if require_pq && !is_pq {
        return Err(UepError::new(
            ErrorCode::DowngradeRejected,
            format!("PQ TLS policy rejected non-PQ key exchange {:?}", kx),
        ));
    }
    let peer_identity = conn
        .peer_certificates()
        .and_then(|c| c.first())
        .map(|leaf| extract_identity_from_der(leaf.as_ref()))
        .transpose()?;
    if peer_identity.is_none() {
        return Err(UepError::new(
            ErrorCode::Unauthenticated,
            "Mutual TLS requires client X.509 certificate",
        ));
    }
    Ok(TransportSecurityReport {
        guarantee: if is_pq {
            SecurityGuaranteeLevel::StandardHybridPqMtls13
        } else {
            SecurityGuaranteeLevel::ClassicalTls13
        },
        protocol_version: "TLSv1.3".into(),
        cipher_suite: conn
            .negotiated_cipher_suite()
            .map(|c| format!("{:?}", c.suite()))
            .unwrap_or_else(|| "UNKNOWN".into()),
        key_exchange_group: format!("{:?}", kx),
        mutual_auth: true,
        transport_auth_scheme: "Ed25519".into(),
        transport_auth_pq_resistant: false,
        app_pq_auth_verified: false,
        app_pq_auth_scheme: None,
        peer_identity,
    })
}

fn inspect_client_conn(conn: &ClientConnection, require_pq: bool) -> UepResult<TransportSecurityReport> {
    let ver = conn.protocol_version();
    if ver != Some(ProtocolVersion::TLSv1_3) {
        return Err(UepError::new(
            ErrorCode::DowngradeRejected,
            "Only TLS 1.3 is permitted on UEP mTLS sockets",
        ));
    }
    let kx = conn
        .negotiated_key_exchange_group()
        .map(|k| k.name())
        .ok_or_else(|| UepError::new(ErrorCode::CryptographicError, "Missing negotiated KX group"))?;
    let is_pq = matches!(
        kx,
        NamedGroup::X25519MLKEM768 | NamedGroup::MLKEM1024 | NamedGroup::MLKEM768
    );
    if require_pq && !is_pq {
        return Err(UepError::new(
            ErrorCode::DowngradeRejected,
            format!("PQ TLS policy rejected non-PQ key exchange {:?}", kx),
        ));
    }
    let peer_identity = conn
        .peer_certificates()
        .and_then(|c| c.first())
        .map(|leaf| extract_identity_from_der(leaf.as_ref()))
        .transpose()?;
    Ok(TransportSecurityReport {
        guarantee: if is_pq {
            SecurityGuaranteeLevel::StandardHybridPqMtls13
        } else {
            SecurityGuaranteeLevel::ClassicalTls13
        },
        protocol_version: "TLSv1.3".into(),
        cipher_suite: conn
            .negotiated_cipher_suite()
            .map(|c| format!("{:?}", c.suite()))
            .unwrap_or_else(|| "UNKNOWN".into()),
        key_exchange_group: format!("{:?}", kx),
        mutual_auth: true,
        transport_auth_scheme: "Ed25519".into(),
        transport_auth_pq_resistant: false,
        app_pq_auth_verified: false,
        app_pq_auth_scheme: None,
        peer_identity,
    })
}

// ============================================================================
// Secure Revocation-Aware mTLS Connection Pool
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PoolKey {
    addr: String,
    san: String,
    expected_role: Option<UepCertRole>,
    expected_tenant: Option<String>,
}

struct PooledEntry {
    tx: MtlsFrameTransport,
    created_epoch: u64,
}

/// Revocation-aware mTLS connection pool reusing TLS 1.3 sessions safely across RPC calls.
/// Automatically evicts connections whenever `RevocationRegistry::epoch()` advances or peer cert is revoked.
pub struct MtlsConnectionPool {
    endpoint_cfg: MtlsEndpointConfig,
    transport_cfg: TransportConfig,
    pool: Mutex<HashMap<PoolKey, Vec<PooledEntry>>>,
    max_per_key: usize,
}

impl MtlsConnectionPool {
    pub fn new(endpoint_cfg: MtlsEndpointConfig, transport_cfg: TransportConfig) -> Arc<Self> {
        Arc::new(Self {
            endpoint_cfg,
            transport_cfg,
            pool: Mutex::new(HashMap::new()),
            max_per_key: 8,
        })
    }

    pub fn checkout(
        &self,
        addr: &str,
        server_san: &str,
        expected_role: Option<UepCertRole>,
        expected_tenant: Option<String>,
        expected_entity: Option<String>,
    ) -> UepResult<(MtlsFrameTransport, bool)> {
        let cur_epoch = self.endpoint_cfg.revocations.epoch();
        let key = PoolKey {
            addr: addr.to_string(),
            san: server_san.to_string(),
            expected_role,
            expected_tenant: expected_tenant.clone(),
        };
        if let Ok(mut guard) = self.pool.lock() {
            if let Some(bucket) = guard.get_mut(&key) {
                while let Some(entry) = bucket.pop() {
                    if entry.created_epoch == cur_epoch
                        && entry.tx.verify_not_revoked_mid_session().is_ok()
                    {
                        return Ok((entry.tx, true));
                    }
                }
            }
        }
        let client_cfg = self.endpoint_cfg.build_client_config(
            expected_role,
            expected_tenant,
            expected_entity,
        )?;
        let tx = MtlsFrameTransport::connect_client(
            addr,
            server_san,
            &self.transport_cfg,
            client_cfg,
            self.endpoint_cfg.revocations.clone(),
            self.endpoint_cfg.require_pq_kx,
        )?;
        Ok((tx, false))
    }

    pub fn checkin(&self, addr: &str, server_san: &str, tx: MtlsFrameTransport) {
        if tx.verify_not_revoked_mid_session().is_err() {
            return;
        }
        let cur_epoch = self.endpoint_cfg.revocations.epoch();
        let peer_role = tx.peer_identity().map(|i| i.role);
        let peer_tenant = tx.peer_identity().map(|i| i.tenant_id.clone());
        let key = PoolKey {
            addr: addr.to_string(),
            san: server_san.to_string(),
            expected_role: peer_role,
            expected_tenant: peer_tenant,
        };
        if let Ok(mut guard) = self.pool.lock() {
            let bucket = guard.entry(key).or_default();
            if bucket.len() < self.max_per_key {
                bucket.push(PooledEntry {
                    tx,
                    created_epoch: cur_epoch,
                });
            }
        }
    }

    pub fn invalidate_all(&self) {
        if let Ok(mut guard) = self.pool.lock() {
            guard.clear();
        }
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}
