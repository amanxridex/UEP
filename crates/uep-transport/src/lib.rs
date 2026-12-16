//! UEP Native Network Transport, Registry Server, Provider Server, Runtime Server, and TCP Client.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufReader, BufWriter};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::Duration;

use uep_core::authority::ExecutionAuthority;
use uep_core::capability::{CapabilitySpec, CapabilitySummary, Provider};
use uep_core::error::{ErrorCode, UepError, UepResult};
use uep_core::protocol::{
    CodecKind, DiscoverRequest, DiscoverResponse, ExecuteRequest, ExecuteResponse,
    ExecutionMetrics, ExecutionStatus, HandshakeAck, HandshakeRequest, PROTOCOL_VERSION,
};
use uep_core::quantum::{
    begin_client_handshake, client_finish_handshake, server_accept_handshake,
    server_verify_confirm, CryptoPolicy, EphemeralKemPublic, EphemeralKemSecret, IdentityKeyPair,
    IdentityPublicKey, KemCiphertext, KemScheme, QuantumClientConfirm, QuantumHello,
    QuantumServerAuth, ReplayCache, SecurityProfile, SessionCipher, TransportSecurityMode,
};
use uep_core::runtime::UepRuntime;
use uep_core::security::{PermissionEngine, Principal, TokenAuthority};
use uep_core::value::Value;
use uep_core::wire::{
    read_maybe_sealed_frame, write_maybe_sealed_frame, ProviderCapabilityWire,
    RegisteredProviderEndpoint, WireEnvelope, WireMessage,
};

/// Transport configuration shared across client, runtime, registry, and provider endpoints.
#[derive(Debug, Clone)]
pub struct TransportConfig {
    pub read_timeout: Duration,
    pub write_timeout: Duration,
    pub initial_credits: u32,
    pub compress_threshold: usize,
    pub max_retries: usize,
    pub retry_backoff_ms: u64,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            read_timeout: Duration::from_secs(10),
            write_timeout: Duration::from_secs(10),
            initial_credits: 64,
            compress_threshold: 256,
            max_retries: 2,
            retry_backoff_ms: 15,
        }
    }
}

/// Transport-independent framed channel abstraction keeping UEP semantics isolated from TCP/IPC/TLS.
pub trait FrameTransport: Send {
    fn send_envelope(&mut self, env: &WireEnvelope, codec: CodecKind) -> UepResult<usize>;
    fn recv_envelope(&mut self) -> UepResult<Option<WireEnvelope>>;
}

/// Concrete TCP framed transport with explicit timeouts, credit-based flow control,
/// optional AES-256-GCM Quantum Guard session cipher, and compression.
pub struct TcpFrameTransport {
    reader: BufReader<TcpStream>,
    writer: BufWriter<TcpStream>,
    peer_addr: SocketAddr,
    credits_available: AtomicU32,
    allow_compress: bool,
    cipher: Option<SessionCipher>,
}

impl TcpFrameTransport {
    pub fn from_stream(stream: TcpStream, cfg: &TransportConfig) -> UepResult<Self> {
        stream.set_nonblocking(false).ok();
        stream.set_read_timeout(Some(cfg.read_timeout)).ok();
        stream.set_write_timeout(Some(cfg.write_timeout)).ok();
        stream.set_nodelay(true).ok();
        let peer_addr = stream
            .peer_addr()
            .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 0)));
        let writer_stream = stream.try_clone().map_err(|e| {
            UepError::new(
                ErrorCode::ProviderError,
                format!("Failed to clone TCP stream: {}", e),
            )
        })?;
        Ok(Self {
            reader: BufReader::new(stream),
            writer: BufWriter::new(writer_stream),
            peer_addr,
            credits_available: AtomicU32::new(cfg.initial_credits),
            allow_compress: true,
            cipher: None,
        })
    }

    pub fn attach_cipher(&mut self, cipher: SessionCipher) {
        self.cipher = Some(cipher);
    }

    pub fn cipher(&self) -> Option<&SessionCipher> {
        self.cipher.as_ref()
    }

    pub fn cipher_mut(&mut self) -> Option<&mut SessionCipher> {
        self.cipher.as_mut()
    }

    pub fn connect(addr: &str, cfg: &TransportConfig) -> UepResult<Self> {
        let stream = TcpStream::connect(addr).map_err(|e| {
            UepError::new(
                ErrorCode::ProviderError,
                format!("TCP connect to '{}' failed: {}", addr, e),
            )
            .with_retryable(true)
        })?;
        Self::from_stream(stream, cfg)
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    pub fn add_credits(&self, n: u32) {
        self.credits_available.fetch_add(n, Ordering::SeqCst);
    }

    pub fn available_credits(&self) -> u32 {
        self.credits_available.load(Ordering::SeqCst)
    }
}

impl FrameTransport for TcpFrameTransport {
    fn send_envelope(&mut self, env: &WireEnvelope, codec: CodecKind) -> UepResult<usize> {
        // Consume a flow-control credit on data-carrying client/server messages.
        if !matches!(
            env.msg,
            WireMessage::FlowCredit { .. }
                | WireMessage::Ping { .. }
                | WireMessage::Pong { .. }
                | WireMessage::Close { .. }
                | WireMessage::Handshake { .. }
                | WireMessage::HandshakeAck { .. }
                | WireMessage::QuantumHello(_)
                | WireMessage::QuantumServerAuth(_)
                | WireMessage::QuantumClientConfirm(_)
                | WireMessage::QuantumRekey { .. }
                | WireMessage::QuantumPcsRekey { .. }
        ) {
            let cur = self.credits_available.load(Ordering::SeqCst);
            if cur == 0 {
                return Err(UepError::new(
                    ErrorCode::BudgetExceeded,
                    "Flow-control backpressure: zero send credits available",
                )
                .with_retryable(true));
            }
            self.credits_available.fetch_sub(1, Ordering::SeqCst);
        }
        write_maybe_sealed_frame(
            &mut self.writer,
            self.cipher.as_mut(),
            env,
            codec,
            self.allow_compress,
        )
    }

    fn recv_envelope(&mut self) -> UepResult<Option<WireEnvelope>> {
        read_maybe_sealed_frame(&mut self.reader, self.cipher.as_mut())
    }
}

// ============================================================================
// Standalone UEP Capability Registry Service
// ============================================================================

/// Independent Registry process storing authenticated provider endpoints and capability manifests.
pub struct RegistryServer {
    listener: TcpListener,
    addr: SocketAddr,
    provider_auth: Arc<TokenAuthority>,
    providers: Arc<RwLock<HashMap<String, RegisteredProviderEndpoint>>>,
    revision: Arc<AtomicU64>,
    running: Arc<AtomicBool>,
}

impl RegistryServer {
    pub fn bind(bind_addr: &str, provider_auth: Arc<TokenAuthority>) -> UepResult<Self> {
        let listener = TcpListener::bind(bind_addr).map_err(|e| {
            UepError::new(
                ErrorCode::ProviderError,
                format!("Registry bind '{}' failed: {}", bind_addr, e),
            )
        })?;
        listener.set_nonblocking(true).ok();
        let addr = listener.local_addr().map_err(|e| {
            UepError::new(ErrorCode::ProviderError, format!("local_addr failed: {}", e))
        })?;
        Ok(Self {
            listener,
            addr,
            provider_auth,
            providers: Arc::new(RwLock::new(HashMap::new())),
            revision: Arc::new(AtomicU64::new(0)),
            running: Arc::new(AtomicBool::new(true)),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
    }

    /// Starts the Registry accept loop in a background thread and returns its join handle.
    pub fn spawn(self) -> Arc<RegistryHandle> {
        let addr = self.addr;
        let running = self.running.clone();
        let revision = self.revision.clone();
        let providers = self.providers.clone();
        let auth = self.provider_auth.clone();
        let listener = self.listener;

        let r_flag = running.clone();
        let rev_arc = revision.clone();
        let thread_handle = thread::spawn(move || {
            let cfg = TransportConfig::default();
            while r_flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let p_clone = providers.clone();
                        let rev_clone = rev_arc.clone();
                        let auth_clone = auth.clone();
                        let cfg_clone = cfg.clone();
                        thread::spawn(move || {
                            let _ = handle_registry_conn(
                                stream, &cfg_clone, &auth_clone, &p_clone, &rev_clone,
                            );
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Arc::new(RegistryHandle {
            addr,
            running,
            revision,
            _thread: Mutex::new(Some(thread_handle)),
        })
    }
}

pub struct RegistryHandle {
    addr: SocketAddr,
    running: Arc<AtomicBool>,
    revision: Arc<AtomicU64>,
    _thread: Mutex<Option<thread::JoinHandle<()>>>,
}

impl RegistryHandle {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn revision(&self) -> u64 {
        self.revision.load(Ordering::SeqCst)
    }

    pub fn shutdown(&self) {
        self.running.store(false, Ordering::SeqCst);
        if let Ok(mut g) = self._thread.lock() {
            if let Some(h) = g.take() {
                let _ = h.join();
            }
        }
    }
}

fn handle_registry_conn(
    stream: TcpStream,
    cfg: &TransportConfig,
    auth: &TokenAuthority,
    providers: &RwLock<HashMap<String, RegisteredProviderEndpoint>>,
    revision: &AtomicU64,
) -> UepResult<()> {
    let mut tx = TcpFrameTransport::from_stream(stream, cfg)?;
    while let Some(env) = tx.recv_envelope()? {
        tx.add_credits(1);
        let resp_msg = match env.msg {
            WireMessage::ProviderRegister {
                provider_id: _,
                namespace,
                endpoint_addr,
                auth_token,
                capabilities,
            } => match auth.verify_token(&auth_token) {
                Ok(principal) => {
                    let required_reg_scope = format!("provider:register:{}", namespace);
                    if !PermissionEngine::has_scope(&principal, &required_reg_scope)
                        && !PermissionEngine::has_scope(&principal, "provider:register:*")
                    {
                        WireMessage::ProviderRegisterAck {
                            accepted: false,
                            registry_revision: revision.load(Ordering::SeqCst),
                            message: format!(
                                "Provider lacks '{}' scope",
                                required_reg_scope
                            ),
                        }
                    } else {
                        if let Ok(mut guard) = providers.write() {
                            guard.insert(
                                namespace.clone(),
                                RegisteredProviderEndpoint {
                                    namespace: namespace.clone(),
                                    endpoint_addr,
                                    capabilities,
                                },
                            );
                        }
                        let new_rev = revision.fetch_add(1, Ordering::SeqCst) + 1;
                        WireMessage::ProviderRegisterAck {
                            accepted: true,
                            registry_revision: new_rev,
                            message: format!("Registered namespace '{}'", namespace),
                        }
                    }
                }
                Err(e) => WireMessage::ProviderRegisterAck {
                    accepted: false,
                    registry_revision: revision.load(Ordering::SeqCst),
                    message: e.message,
                },
            },
            WireMessage::RegistrySync { since_revision: _ } => {
                let list = providers
                    .read()
                    .map(|g| g.values().cloned().collect())
                    .unwrap_or_default();
                WireMessage::RegistrySyncResponse {
                    revision: revision.load(Ordering::SeqCst),
                    providers: list,
                }
            }
            WireMessage::Ping { nonce } => WireMessage::Pong { nonce },
            WireMessage::Close { .. } => break,
            _ => WireMessage::Error {
                error: UepError::new(
                    ErrorCode::ValidationError,
                    "Unsupported message for Registry endpoint",
                ),
            },
        };
        tx.send_envelope(
            &WireEnvelope {
                correlation_id: env.correlation_id,
                msg: resp_msg,
            },
            CodecKind::UbfV2,
        )?;
    }
    Ok(())
}

// ============================================================================
// Standalone UEP Provider Server & Remote Provider Proxy
// ============================================================================

/// Independent provider-side security policy enforcing ExecutionAuthority verification
/// separately from the Runtime (prevents compromised runtime from escalating writes).
pub struct ProviderSecurityConfig {
    pub pinned_authority_key: IdentityPublicKey,
    pub min_policy_version: u32,
    pub require_authority: bool,
    pub replay_cache: Mutex<ReplayCache>,
}

impl ProviderSecurityConfig {
    pub fn new(pinned_authority_key: IdentityPublicKey, min_policy_version: u32) -> Self {
        Self {
            pinned_authority_key,
            min_policy_version,
            require_authority: true,
            replay_cache: Mutex::new(ReplayCache::default()),
        }
    }
}

/// Hosts any `Arc<dyn Provider>` as an independent network process serving `ProviderInvoke`.
pub struct ProviderServer {
    listener: TcpListener,
    addr: SocketAddr,
    provider: Arc<dyn Provider>,
    running: Arc<AtomicBool>,
    security: Option<Arc<ProviderSecurityConfig>>,
}

impl ProviderServer {
    pub fn bind(bind_addr: &str, provider: Arc<dyn Provider>) -> UepResult<Self> {
        Self::bind_internal(bind_addr, provider, None)
    }

    pub fn bind_secured(
        bind_addr: &str,
        provider: Arc<dyn Provider>,
        security: Arc<ProviderSecurityConfig>,
    ) -> UepResult<Self> {
        Self::bind_internal(bind_addr, provider, Some(security))
    }

    fn bind_internal(
        bind_addr: &str,
        provider: Arc<dyn Provider>,
        security: Option<Arc<ProviderSecurityConfig>>,
    ) -> UepResult<Self> {
        let listener = TcpListener::bind(bind_addr).map_err(|e| {
            UepError::new(
                ErrorCode::ProviderError,
                format!("Provider bind '{}' failed: {}", bind_addr, e),
            )
        })?;
        listener.set_nonblocking(true).ok();
        let addr = listener.local_addr().map_err(|e| {
            UepError::new(ErrorCode::ProviderError, format!("local_addr failed: {}", e))
        })?;
        Ok(Self {
            listener,
            addr,
            provider,
            running: Arc::new(AtomicBool::new(true)),
            security,
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Registers this running provider endpoint with a remote RegistryServer.
    pub fn register_with_registry(
        &self,
        registry_addr: &str,
        provider_id: &str,
        auth_token: &str,
    ) -> UepResult<u64> {
        let cfg = TransportConfig::default();
        let mut tx = TcpFrameTransport::connect(registry_addr, &cfg)?;
        let caps: Vec<ProviderCapabilityWire> = self
            .provider
            .capabilities()
            .into_iter()
            .map(|spec| ProviderCapabilityWire {
                spec,
                aliases: Vec::new(),
                depends_on: Vec::new(),
                tags: Vec::new(),
                requires_approval: false,
            })
            .collect();
        tx.send_envelope(
            &WireEnvelope {
                correlation_id: 1,
                msg: WireMessage::ProviderRegister {
                    provider_id: provider_id.to_string(),
                    namespace: self.provider.namespace().to_string(),
                    endpoint_addr: self.addr.to_string(),
                    auth_token: auth_token.to_string(),
                    capabilities: caps,
                },
            },
            CodecKind::UbfV2,
        )?;
        match tx.recv_envelope()? {
            Some(WireEnvelope {
                msg:
                    WireMessage::ProviderRegisterAck {
                        accepted,
                        registry_revision,
                        message,
                    },
                ..
            }) => {
                let _ = tx.send_envelope(
                    &WireEnvelope {
                        correlation_id: 2,
                        msg: WireMessage::Close {
                            reason: "registered".into(),
                        },
                    },
                    CodecKind::UbfV2,
                );
                if accepted {
                    Ok(registry_revision)
                } else {
                    Err(UepError::new(ErrorCode::PermissionDenied, message))
                }
            }
            _ => Err(UepError::new(
                ErrorCode::MalformedFrame,
                "Unexpected response registering with Registry",
            )),
        }
    }

    pub fn spawn(self) -> Arc<ServerHandle> {
        let addr = self.addr;
        let running = self.running.clone();
        let r_flag = running.clone();
        let listener = self.listener;
        let provider = self.provider;
        let sec = self.security;
        let handle = thread::spawn(move || {
            let cfg = TransportConfig::default();
            while r_flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let p = provider.clone();
                        let c = cfg.clone();
                        let s = sec.clone();
                        thread::spawn(move || {
                            let _ = handle_provider_conn(stream, &c, p, s);
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Arc::new(ServerHandle {
            addr,
            running,
            _thread: Mutex::new(Some(handle)),
        })
    }
}

pub struct ServerHandle {
    addr: SocketAddr,
    running: Arc<AtomicBool>,
    _thread: Mutex<Option<thread::JoinHandle<()>>>,
}

impl ServerHandle {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn shutdown(&self) {
        self.running.store(false, Ordering::SeqCst);
        if let Ok(mut g) = self._thread.lock() {
            if let Some(h) = g.take() {
                let _ = h.join();
            }
        }
    }
}

fn handle_provider_conn(
    stream: TcpStream,
    cfg: &TransportConfig,
    provider: Arc<dyn Provider>,
    security: Option<Arc<ProviderSecurityConfig>>,
) -> UepResult<()> {
    let mut tx = TcpFrameTransport::from_stream(stream, cfg)?;
    while let Some(env) = tx.recv_envelope()? {
        tx.add_credits(1);
        let resp_msg = match env.msg {
            WireMessage::ProviderInvoke { cap_id, args, .. } => {
                if security.as_ref().map_or(false, |s| s.require_authority) {
                    WireMessage::ProviderInvokeResult {
                        ok: false,
                        value: None,
                        error: Some(UepError::new(
                            ErrorCode::Unauthenticated,
                            "Provider requires cryptographically signed ExecutionAuthority",
                        )),
                    }
                } else {
                    match provider.invoke(&cap_id, args) {
                        Ok(val) => WireMessage::ProviderInvokeResult {
                            ok: true,
                            value: Some(val),
                            error: None,
                        },
                        Err(err) => WireMessage::ProviderInvokeResult {
                            ok: false,
                            value: None,
                            error: Some(err),
                        },
                    }
                }
            }
            WireMessage::ProviderInvokeAuthorized {
                cap_id,
                args,
                principal_id,
                tenant_id,
                authority_bytes,
                ..
            } => {
                let auth_check = (|| -> UepResult<()> {
                    let sec = security.as_ref().ok_or_else(|| {
                        UepError::new(
                            ErrorCode::Unauthenticated,
                            "ProviderSecurityConfig not set on provider",
                        )
                    })?;
                    let auth = ExecutionAuthority::decode(&authority_bytes)?;
                    auth.verify_envelope_only(
                        &sec.pinned_authority_key,
                        sec.min_policy_version,
                        &principal_id,
                        &tenant_id,
                    )?;
                    let spec = provider
                        .capabilities()
                        .into_iter()
                        .find(|c| c.id == cap_id)
                        .ok_or_else(|| {
                            UepError::new(
                                ErrorCode::ValidationError,
                                format!("Unknown capability '{}'", cap_id),
                            )
                        })?;
                    let req_scopes: Vec<String> = if spec.required_scope.is_empty() {
                        Vec::new()
                    } else {
                        vec![spec.required_scope.clone()]
                    };
                    auth.authorize_capability_call(
                        provider.namespace(),
                        &cap_id,
                        spec.effect,
                        &req_scopes,
                    )?;
                    if spec.effect == uep_core::ast::Effect::Write || auth.requires_approval {
                        let mut rc = sec.replay_cache.lock().map_err(|_| {
                            UepError::new(ErrorCode::ProviderError, "Replay cache poisoned")
                        })?;
                        rc.check_and_record(auth.replay_nonce, auth.expires_at)?;
                    }
                    Ok(())
                })();

                match auth_check {
                    Ok(()) => match provider.invoke(&cap_id, args) {
                        Ok(val) => WireMessage::ProviderInvokeResult {
                            ok: true,
                            value: Some(val),
                            error: None,
                        },
                        Err(err) => WireMessage::ProviderInvokeResult {
                            ok: false,
                            value: None,
                            error: Some(err),
                        },
                    },
                    Err(err) => WireMessage::ProviderInvokeResult {
                        ok: false,
                        value: None,
                        error: Some(err),
                    },
                }
            }
            WireMessage::Ping { nonce } => WireMessage::Pong { nonce },
            WireMessage::Close { .. } => break,
            _ => WireMessage::Error {
                error: UepError::new(
                    ErrorCode::ValidationError,
                    "Unsupported message on ProviderServer",
                ),
            },
        };
        tx.send_envelope(
            &WireEnvelope {
                correlation_id: env.correlation_id,
                msg: resp_msg,
            },
            CodecKind::UbfV2,
        )?;
    }
    Ok(())
}

/// Proxy implementing UEP `Provider` over TCP `ProviderInvoke` with retry for idempotent capabilities.
pub struct RemoteProviderProxy {
    namespace: String,
    endpoint_addr: String,
    specs: Vec<CapabilitySpec>,
    cfg: TransportConfig,
    corr: AtomicU64,
}

impl RemoteProviderProxy {
    pub fn new(endpoint: RegisteredProviderEndpoint, cfg: TransportConfig) -> Self {
        Self {
            namespace: endpoint.namespace,
            endpoint_addr: endpoint.endpoint_addr,
            specs: endpoint.capabilities.into_iter().map(|c| c.spec).collect(),
            cfg,
            corr: AtomicU64::new(1),
        }
    }
}

impl Provider for RemoteProviderProxy {
    fn namespace(&self) -> &str {
        &self.namespace
    }

    fn capabilities(&self) -> Vec<CapabilitySpec> {
        self.specs.clone()
    }

    fn invoke(&self, cap_id: &str, args: BTreeMap<String, Value>) -> UepResult<Value> {
        let idempotent = self
            .specs
            .iter()
            .find(|s| s.id == cap_id)
            .map(|s| s.idempotent)
            .unwrap_or(false);
        let attempts = if idempotent {
            self.cfg.max_retries + 1
        } else {
            1
        };

        let mut last_err = None;
        for attempt in 0..attempts {
            if attempt > 0 {
                thread::sleep(Duration::from_millis(self.cfg.retry_backoff_ms * attempt as u64));
            }
            let corr_id = self.corr.fetch_add(1, Ordering::Relaxed);
            match invoke_remote_once(
                &self.endpoint_addr,
                &self.cfg,
                corr_id,
                cap_id,
                args.clone(),
            ) {
                Ok(v) => return Ok(v),
                Err(e) if e.retryable && attempt + 1 < attempts => {
                    last_err = Some(e);
                }
                Err(e) => return Err(e),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            UepError::new(ErrorCode::ProviderError, "Remote provider invocation failed")
        }))
    }
}

/// Invokes a remote `ProviderServer` passing a cryptographically signed `ExecutionAuthority`
/// for independent provider-side verification.
pub fn invoke_remote_authorized(
    endpoint_addr: &str,
    cfg: &TransportConfig,
    cap_id: &str,
    args: BTreeMap<String, Value>,
    principal_id: &str,
    tenant_id: &str,
    authority: &ExecutionAuthority,
) -> UepResult<Value> {
    let mut tx = TcpFrameTransport::connect(endpoint_addr, cfg)?;
    tx.send_envelope(
        &WireEnvelope {
            correlation_id: 1,
            msg: WireMessage::ProviderInvokeAuthorized {
                cap_id: cap_id.to_string(),
                args,
                deadline_ms: cfg.read_timeout.as_millis() as u64,
                principal_id: principal_id.to_string(),
                tenant_id: tenant_id.to_string(),
                authority_bytes: authority.encode(),
            },
        },
        CodecKind::UbfV2,
    )?;
    let resp = tx.recv_envelope()?.ok_or_else(|| {
        UepError::new(
            ErrorCode::ProviderError,
            "Remote provider closed connection unexpectedly",
        )
    })?;
    let _ = tx.send_envelope(
        &WireEnvelope {
            correlation_id: 2,
            msg: WireMessage::Close {
                reason: "done".into(),
            },
        },
        CodecKind::UbfV2,
    );
    match resp.msg {
        WireMessage::ProviderInvokeResult {
            ok: true,
            value: Some(v),
            ..
        } => Ok(v),
        WireMessage::ProviderInvokeResult {
            error: Some(err), ..
        }
        | WireMessage::Error { error: err } => Err(err),
        _ => Err(UepError::new(
            ErrorCode::MalformedFrame,
            "Unexpected response from authorized RemoteProvider",
        )),
    }
}

fn invoke_remote_once(
    endpoint_addr: &str,
    cfg: &TransportConfig,
    corr_id: u64,
    cap_id: &str,
    args: BTreeMap<String, Value>,
) -> UepResult<Value> {
    let mut tx = TcpFrameTransport::connect(endpoint_addr, cfg)?;
    tx.send_envelope(
        &WireEnvelope {
            correlation_id: corr_id,
            msg: WireMessage::ProviderInvoke {
                cap_id: cap_id.to_string(),
                args,
                deadline_ms: cfg.read_timeout.as_millis() as u64,
                principal_id: "runtime".to_string(),
            },
        },
        CodecKind::UbfV2,
    )?;
    let resp = tx.recv_envelope()?.ok_or_else(|| {
        UepError::new(
            ErrorCode::ProviderError,
            "Remote provider closed connection unexpectedly",
        )
        .with_retryable(true)
    })?;
    let _ = tx.send_envelope(
        &WireEnvelope {
            correlation_id: corr_id + 1,
            msg: WireMessage::Close {
                reason: "done".into(),
            },
        },
        CodecKind::UbfV2,
    );
    match resp.msg {
        WireMessage::ProviderInvokeResult {
            ok: true,
            value: Some(v),
            ..
        } => Ok(v),
        WireMessage::ProviderInvokeResult {
            ok: false,
            error: Some(err),
            ..
        } => Err(err),
        _ => Err(UepError::new(
            ErrorCode::MalformedFrame,
            "Unexpected response from RemoteProvider",
        )),
    }
}

// ============================================================================
// Standalone UEP Runtime Server
// ============================================================================

/// Quantum Guard configuration for `RuntimeServer`.
pub struct QuantumGuardServerConfig {
    pub server_id: String,
    pub server_identity: Arc<IdentityKeyPair>,
    pub policy: CryptoPolicy,
    pub trusted_clients: Option<BTreeSet<[u8; 32]>>,
    pub principal_directory: RwLock<HashMap<[u8; 32], Principal>>,
    pub replay_cache: Mutex<ReplayCache>,
    /// When true, unencrypted cleartext handshakes are rejected.
    pub require_quantum_handshake: bool,
}

impl QuantumGuardServerConfig {
    pub fn new(
        server_id: impl Into<String>,
        server_identity: IdentityKeyPair,
        policy: CryptoPolicy,
    ) -> Self {
        Self {
            server_id: server_id.into(),
            server_identity: Arc::new(server_identity),
            policy,
            trusted_clients: None,
            principal_directory: RwLock::new(HashMap::new()),
            replay_cache: Mutex::new(ReplayCache::default()),
            require_quantum_handshake: true,
        }
    }

    pub fn register_trusted_client(&self, client_fp: [u8; 32], principal: Principal) {
        if let Ok(mut dir) = self.principal_directory.write() {
            dir.insert(client_fp, principal);
        }
    }
}

/// Standalone TCP Runtime server synchronizing remote providers from Registry and serving clients.
pub struct RuntimeServer {
    listener: TcpListener,
    addr: SocketAddr,
    runtime: Arc<UepRuntime>,
    running: Arc<AtomicBool>,
    quantum_cfg: Option<Arc<QuantumGuardServerConfig>>,
}

impl RuntimeServer {
    pub fn bind(bind_addr: &str, runtime: Arc<UepRuntime>) -> UepResult<Self> {
        Self::bind_internal(bind_addr, runtime, None)
    }

    pub fn bind_with_quantum_guard(
        bind_addr: &str,
        runtime: Arc<UepRuntime>,
        quantum_cfg: Arc<QuantumGuardServerConfig>,
    ) -> UepResult<Self> {
        Self::bind_internal(bind_addr, runtime, Some(quantum_cfg))
    }

    fn bind_internal(
        bind_addr: &str,
        runtime: Arc<UepRuntime>,
        quantum_cfg: Option<Arc<QuantumGuardServerConfig>>,
    ) -> UepResult<Self> {
        let listener = TcpListener::bind(bind_addr).map_err(|e| {
            UepError::new(
                ErrorCode::ProviderError,
                format!("Runtime bind '{}' failed: {}", bind_addr, e),
            )
        })?;
        listener.set_nonblocking(true).ok();
        let addr = listener.local_addr().map_err(|e| {
            UepError::new(ErrorCode::ProviderError, format!("local_addr failed: {}", e))
        })?;
        Ok(Self {
            listener,
            addr,
            runtime,
            running: Arc::new(AtomicBool::new(true)),
            quantum_cfg,
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Pulls registered provider endpoints from a standalone `RegistryServer` and wires proxies.
    pub fn sync_from_registry(&self, registry_addr: &str) -> UepResult<usize> {
        let cfg = TransportConfig::default();
        let mut tx = TcpFrameTransport::connect(registry_addr, &cfg)?;
        tx.send_envelope(
            &WireEnvelope {
                correlation_id: 1,
                msg: WireMessage::RegistrySync { since_revision: 0 },
            },
            CodecKind::UbfV2,
        )?;
        match tx.recv_envelope()? {
            Some(WireEnvelope {
                msg: WireMessage::RegistrySyncResponse { providers, .. },
                ..
            }) => {
                let count = providers.len();
                for ep in providers {
                    let proxy = Arc::new(RemoteProviderProxy::new(ep, cfg.clone()));
                    self.runtime.upsert_provider(proxy)?;
                }
                let _ = tx.send_envelope(
                    &WireEnvelope {
                        correlation_id: 2,
                        msg: WireMessage::Close {
                            reason: "synced".into(),
                        },
                    },
                    CodecKind::UbfV2,
                );
                Ok(count)
            }
            _ => Err(UepError::new(
                ErrorCode::MalformedFrame,
                "Unexpected response syncing from Registry",
            )),
        }
    }

    pub fn spawn(self) -> Arc<ServerHandle> {
        let addr = self.addr;
        let running = self.running.clone();
        let r_flag = running.clone();
        let listener = self.listener;
        let runtime = self.runtime;
        let qcfg = self.quantum_cfg;
        let handle = thread::spawn(move || {
            let cfg = TransportConfig::default();
            while r_flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let rt = runtime.clone();
                        let c = cfg.clone();
                        let qc = qcfg.clone();
                        thread::spawn(move || {
                            let _ = handle_runtime_conn(stream, &c, rt, qc);
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Arc::new(ServerHandle {
            addr,
            running,
            _thread: Mutex::new(Some(handle)),
        })
    }
}

fn handle_runtime_conn(
    stream: TcpStream,
    cfg: &TransportConfig,
    rt: Arc<UepRuntime>,
    quantum_cfg: Option<Arc<QuantumGuardServerConfig>>,
) -> UepResult<()> {
    let mut tx = TcpFrameTransport::from_stream(stream, cfg)?;
    let mut negotiated_codec = CodecKind::UbfV2;
    let mut active_session: Option<String> = None;

    while let Some(env) = tx.recv_envelope()? {
        tx.add_credits(1);
        let corr = env.correlation_id;
        match env.msg {
            WireMessage::QuantumHello(hello_bytes) => {
                let qcfg = match quantum_cfg.as_ref() {
                    Some(q) => {
                        if q.policy.transport_mode == TransportSecurityMode::RequireStandardPqTls {
                            tx.send_envelope(
                                &WireEnvelope {
                                    correlation_id: corr,
                                    msg: WireMessage::Error {
                                        error: UepError::new(
                                            ErrorCode::DowngradeRejected,
                                            "Unreviewed ExperimentalCustomHandshake disabled; standard PQ TLS required",
                                        ),
                                    },
                                },
                                negotiated_codec,
                            )?;
                            continue;
                        }
                        q
                    }
                    None => {
                        tx.send_envelope(
                            &WireEnvelope {
                                correlation_id: corr,
                                msg: WireMessage::Error {
                                    error: UepError::new(
                                        ErrorCode::UnsupportedVersion,
                                        "Quantum Guard is not configured on this runtime server",
                                    ),
                                },
                            },
                            negotiated_codec,
                        )?;
                        continue;
                    }
                };

                let step = (|| -> UepResult<(QuantumHello, QuantumServerAuth, SessionCipher, Vec<u8>)> {
                    let hello = QuantumHello::decode(&hello_bytes)?;
                    let mut cache = qcfg.replay_cache.lock().map_err(|_| {
                        UepError::new(ErrorCode::ProviderError, "Replay cache lock poisoned")
                    })?;
                    let (srv_auth, cipher, salt) = server_accept_handshake(
                        &hello,
                        &qcfg.server_id,
                        &qcfg.server_identity,
                        qcfg.trusted_clients.as_ref(),
                        &qcfg.policy,
                        &mut cache,
                    )?;
                    Ok((hello, srv_auth, cipher, salt))
                })();

                match step {
                    Ok((hello, srv_auth, mut cipher, salt)) => {
                        let auth_bytes = srv_auth.encode();
                        tx.send_envelope(
                            &WireEnvelope {
                                correlation_id: corr,
                                msg: WireMessage::QuantumServerAuth(auth_bytes),
                            },
                            negotiated_codec,
                        )?;
                        match tx.recv_envelope()? {
                            Some(WireEnvelope {
                                correlation_id: c_corr,
                                msg: WireMessage::QuantumClientConfirm(conf_bytes),
                            }) => {
                                let confirm = QuantumClientConfirm::decode(&conf_bytes)?;
                                server_verify_confirm(&mut cipher, &confirm, &salt)?;
                                let q_session_id = cipher.session_id.clone();
                                let client_fp = hello.client_pub_key.fingerprint();
                                let principal = qcfg
                                    .principal_directory
                                    .read()
                                    .ok()
                                    .and_then(|d| d.get(&client_fp).cloned())
                                    .unwrap_or_else(|| Principal {
                                        id: hello.client_id.clone(),
                                        tenant: hello.tenant_id.clone(),
                                        scopes: ["memdb:read", "math:read", "dataset:read"]
                                            .iter()
                                            .map(|s| s.to_string())
                                            .collect(),
                                        budget_ceiling: Default::default(),
                                    });
                                let manifest_digest = rt.register_quantum_session(
                                    q_session_id.clone(),
                                    principal.clone(),
                                    CodecKind::UbfV2,
                                )?;
                                tx.attach_cipher(cipher);
                                active_session = Some(q_session_id.clone());
                                tx.send_envelope(
                                    &WireEnvelope {
                                        correlation_id: c_corr,
                                        msg: WireMessage::HandshakeAck {
                                            session_id: q_session_id,
                                            negotiated_version: PROTOCOL_VERSION.to_string(),
                                            negotiated_codec: CodecKind::UbfV2,
                                            principal_id: principal.id,
                                            granted_scopes: principal.scopes.into_iter().collect(),
                                            manifest_digest,
                                            manifest_revision: rt.manifest_revision(),
                                            granted_credits: cfg.initial_credits,
                                        },
                                    },
                                    negotiated_codec,
                                )?;
                            }
                            _ => {
                                return Err(UepError::new(
                                    ErrorCode::Unauthenticated,
                                    "Expected QuantumClientConfirm after QuantumServerAuth",
                                ));
                            }
                        }
                    }
                    Err(error) => {
                        tx.send_envelope(
                            &WireEnvelope {
                                correlation_id: corr,
                                msg: WireMessage::Error { error },
                            },
                            negotiated_codec,
                        )?;
                    }
                }
            }
            WireMessage::QuantumRekey { next_epoch } => {
                if let Some(c) = tx.cipher_mut() {
                    let rotated = c.rekey(false)?;
                    if rotated != next_epoch {
                        return Err(UepError::new(
                            ErrorCode::CryptographicError,
                            "Rekey epoch mismatch",
                        ));
                    }
                    tx.send_envelope(
                        &WireEnvelope {
                            correlation_id: corr,
                            msg: WireMessage::QuantumRekey {
                                next_epoch: rotated,
                            },
                        },
                        negotiated_codec,
                    )?;
                } else {
                    tx.send_envelope(
                        &WireEnvelope {
                            correlation_id: corr,
                            msg: WireMessage::Error {
                                error: UepError::new(
                                    ErrorCode::Unauthenticated,
                                    "Cannot rekey unencrypted session",
                                ),
                            },
                        },
                        negotiated_codec,
                    )?;
                }
            }
            WireMessage::QuantumPcsRekey {
                next_epoch,
                kem_scheme,
                kem_payload,
            } => {
                if tx.cipher().is_some() {
                    let scheme = KemScheme::from_u8(kem_scheme)?;
                    let pub_k = EphemeralKemPublic {
                        scheme,
                        bytes: kem_payload,
                    };
                    let (ct, ss) = pub_k.encapsulate()?;
                    tx.send_envelope(
                        &WireEnvelope {
                            correlation_id: corr,
                            msg: WireMessage::QuantumPcsRekey {
                                next_epoch,
                                kem_scheme,
                                kem_payload: ct.bytes,
                            },
                        },
                        negotiated_codec,
                    )?;
                    let rotated = tx.cipher_mut().unwrap().rekey_pcs(ss.as_slice(), false)?;
                    if rotated != next_epoch {
                        return Err(UepError::new(
                            ErrorCode::CryptographicError,
                            "PCS rekey epoch mismatch",
                        ));
                    }
                } else {
                    tx.send_envelope(
                        &WireEnvelope {
                            correlation_id: corr,
                            msg: WireMessage::Error {
                                error: UepError::new(
                                    ErrorCode::Unauthenticated,
                                    "Cannot PCS rekey unencrypted session",
                                ),
                            },
                        },
                        negotiated_codec,
                    )?;
                }
            }
            WireMessage::Handshake {
                client_id,
                supported_versions,
                auth_token,
                requested_codec,
                initial_credits,
                session_id,
            } => {
                if quantum_cfg
                    .as_ref()
                    .map_or(false, |q| q.require_quantum_handshake)
                {
                    tx.send_envelope(
                        &WireEnvelope {
                            correlation_id: corr,
                            msg: WireMessage::Error {
                                error: UepError::new(
                                    ErrorCode::DowngradeRejected,
                                    "Server requires UEP Quantum Handshake; cleartext Handshake rejected",
                                ),
                            },
                        },
                        negotiated_codec,
                    )?;
                    continue;
                }
                negotiated_codec = requested_codec;
                if initial_credits > 0 {
                    tx.add_credits(initial_credits);
                }
                let res = rt.handshake(HandshakeRequest {
                    client_id,
                    supported_versions,
                    auth_token,
                    requested_codec,
                    session_id,
                });
                let reply = match res {
                    Ok(ack) => {
                        active_session = Some(ack.session_id.clone());
                        WireMessage::HandshakeAck {
                            session_id: ack.session_id,
                            negotiated_version: ack.negotiated_version,
                            negotiated_codec: ack.negotiated_codec,
                            principal_id: ack.principal_id,
                            granted_scopes: ack.granted_scopes,
                            manifest_digest: ack.manifest_digest,
                            manifest_revision: rt.manifest_revision(),
                            granted_credits: cfg.initial_credits,
                        }
                    }
                    Err(error) => WireMessage::Error { error },
                };
                tx.send_envelope(
                    &WireEnvelope {
                        correlation_id: corr,
                        msg: reply,
                    },
                    negotiated_codec,
                )?;
            }
            WireMessage::Discover {
                session_id,
                namespace,
                query,
                effect,
                known_digest,
                disclosure,
                limit,
                include_dependencies,
            } => {
                let reply = match rt.discover_adaptive(
                    &session_id,
                    namespace.as_deref(),
                    query.as_deref(),
                    effect,
                    known_digest.as_deref(),
                    disclosure,
                    limit as usize,
                    include_dependencies,
                ) {
                    Ok((digest, rev, unchanged, caps)) => WireMessage::DiscoverResponse {
                        manifest_digest: digest,
                        manifest_revision: rev,
                        unchanged,
                        capabilities: caps,
                    },
                    Err(error) => WireMessage::Error { error },
                };
                tx.send_envelope(
                    &WireEnvelope {
                        correlation_id: corr,
                        msg: reply,
                    },
                    negotiated_codec,
                )?;
            }
            WireMessage::Execute {
                request_id,
                session_id,
                idempotency_key,
                script,
                inputs,
                budget_override,
                async_mode,
                stream_chunks,
            } => {
                let req = ExecuteRequest {
                    request_id,
                    session_id,
                    idempotency_key,
                    script,
                    inputs,
                    budget_override,
                    async_mode,
                };
                let resp = rt.execute(req);
                if stream_chunks && resp.status == ExecutionStatus::Completed {
                    // Emit incremental streaming chunks (metadata + rows chunked if tabular) before final ExecuteResponse.
                    if let Some(Value::Table(ref t)) = resp.value {
                        let chunk_size = 50usize;
                        let mut seq = 0u32;
                        for chunk_rows in t.rows.chunks(chunk_size.max(1)) {
                            let chunk_val = Value::Table(uep_core::value::TableData::new(
                                t.columns.clone(),
                                chunk_rows.to_vec(),
                            ));
                            tx.send_envelope(
                                &WireEnvelope {
                                    correlation_id: corr,
                                    msg: WireMessage::StreamChunk {
                                        execution_id: resp.execution_id.clone(),
                                        seq,
                                        kind: "table_chunk".to_string(),
                                        payload: chunk_val,
                                        is_final: false,
                                    },
                                },
                                negotiated_codec,
                            )?;
                            seq += 1;
                            tx.add_credits(1);
                        }
                    } else if let Some(ref val) = resp.value {
                        tx.send_envelope(
                            &WireEnvelope {
                                correlation_id: corr,
                                msg: WireMessage::StreamChunk {
                                    execution_id: resp.execution_id.clone(),
                                    seq: 0,
                                    kind: "value".to_string(),
                                    payload: val.clone(),
                                    is_final: true,
                                },
                            },
                            negotiated_codec,
                        )?;
                        tx.add_credits(1);
                    }
                }
                tx.send_envelope(
                    &WireEnvelope {
                        correlation_id: corr,
                        msg: WireMessage::ExecuteResponse {
                            request_id: resp.request_id,
                            execution_id: resp.execution_id,
                            status: resp.status,
                            value: resp.value,
                            created_refs: resp.created_refs,
                            error: resp.error,
                            metrics: resp.metrics,
                        },
                    },
                    negotiated_codec,
                )?;
            }
            WireMessage::StatusRequest {
                session_id: _,
                execution_id,
            } => {
                let reply = match rt.poll_execution(&execution_id) {
                    Ok(Some(resp)) => WireMessage::ExecuteResponse {
                        request_id: resp.request_id,
                        execution_id: resp.execution_id,
                        status: resp.status,
                        value: resp.value,
                        created_refs: resp.created_refs,
                        error: resp.error,
                        metrics: resp.metrics,
                    },
                    Ok(None) => WireMessage::ExecuteResponse {
                        request_id: String::new(),
                        execution_id,
                        status: ExecutionStatus::Accepted,
                        value: None,
                        created_refs: Vec::new(),
                        error: None,
                        metrics: ExecutionMetrics::default(),
                    },
                    Err(error) => WireMessage::Error { error },
                };
                tx.send_envelope(
                    &WireEnvelope {
                        correlation_id: corr,
                        msg: reply,
                    },
                    negotiated_codec,
                )?;
            }
            WireMessage::CancelRequest {
                session_id: _,
                execution_id,
            } => {
                let cancelled = rt.cancel_execution(&execution_id).is_ok();
                tx.send_envelope(
                    &WireEnvelope {
                        correlation_id: corr,
                        msg: WireMessage::CancelAck {
                            execution_id,
                            cancelled,
                        },
                    },
                    negotiated_codec,
                )?;
            }
            WireMessage::RefInspect { session_id, ref_id } => {
                let reply = match rt.inspect_ref(&session_id, &ref_id) {
                    Ok(handle) => WireMessage::RefAck {
                        ok: true,
                        handle: Some(handle),
                        dropped: false,
                    },
                    Err(error) => WireMessage::Error { error },
                };
                tx.send_envelope(
                    &WireEnvelope {
                        correlation_id: corr,
                        msg: reply,
                    },
                    negotiated_codec,
                )?;
            }
            WireMessage::RefDrop { session_id, ref_id } => {
                let reply = match rt.drop_ref(&session_id, &ref_id) {
                    Ok(dropped) => WireMessage::RefAck {
                        ok: true,
                        handle: None,
                        dropped,
                    },
                    Err(error) => WireMessage::Error { error },
                };
                tx.send_envelope(
                    &WireEnvelope {
                        correlation_id: corr,
                        msg: reply,
                    },
                    negotiated_codec,
                )?;
            }
            WireMessage::FlowCredit { credits } => {
                tx.add_credits(credits);
            }
            WireMessage::Ping { nonce } => {
                tx.send_envelope(
                    &WireEnvelope {
                        correlation_id: corr,
                        msg: WireMessage::Pong { nonce },
                    },
                    negotiated_codec,
                )?;
            }
            WireMessage::Close { .. } => {
                if let Some(sid) = active_session.take() {
                    let _ = rt.close_session(&sid);
                }
                break;
            }
            _ => {
                tx.send_envelope(
                    &WireEnvelope {
                        correlation_id: corr,
                        msg: WireMessage::Error {
                            error: UepError::new(
                                ErrorCode::ValidationError,
                                "Unsupported message on RuntimeServer",
                            ),
                        },
                    },
                    negotiated_codec,
                )?;
            }
        }
    }
    if let Some(sid) = active_session {
        let _ = rt.close_session(&sid);
    }
    Ok(())
}

// ============================================================================
// Native UEP TCP Client
// ============================================================================

/// Standalone UEP client communicating strictly over UEP wire frames.
pub struct UepTcpClient {
    tx: TcpFrameTransport,
    codec: CodecKind,
    session_id: Option<String>,
    corr: AtomicU64,
}

impl UepTcpClient {
    pub fn connect(addr: &str, cfg: TransportConfig) -> UepResult<Self> {
        let tx = TcpFrameTransport::connect(addr, &cfg)?;
        Ok(Self {
            tx,
            codec: CodecKind::UbfV2,
            session_id: None,
            corr: AtomicU64::new(1),
        })
    }

    /// Connects to a Quantum Guard runtime server and executes the mutual PQ/Hybrid
    /// `QuantumHello -> QuantumServerAuth -> QuantumClientConfirm` handshake over TCP.
    pub fn connect_quantum(
        addr: &str,
        client_id: &str,
        tenant_id: &str,
        client_identity: &IdentityKeyPair,
        policy: CryptoPolicy,
        trusted_servers: Option<&BTreeSet<[u8; 32]>>,
        cfg: TransportConfig,
    ) -> UepResult<(Self, HandshakeAck, SecurityProfile)> {
        let mut client = Self::connect(addr, cfg)?;
        let (hello, pending) =
            begin_client_handshake(client_id, tenant_id, client_identity, policy)?;
        let corr1 = client.next_corr();
        client.tx.send_envelope(
            &WireEnvelope {
                correlation_id: corr1,
                msg: WireMessage::QuantumHello(hello.encode()),
            },
            CodecKind::UbfV2,
        )?;
        let srv_auth_bytes = match client.tx.recv_envelope()? {
            Some(WireEnvelope {
                msg: WireMessage::QuantumServerAuth(b),
                ..
            }) => b,
            Some(WireEnvelope {
                msg: WireMessage::Error { error },
                ..
            }) => return Err(error),
            _ => {
                return Err(UepError::new(
                    ErrorCode::MalformedFrame,
                    "Expected QuantumServerAuth",
                ))
            }
        };
        let srv_auth = QuantumServerAuth::decode(&srv_auth_bytes)?;
        let profile = srv_auth.selected_profile;
        let (confirm, cipher) = client_finish_handshake(pending, &srv_auth, trusted_servers)?;
        let corr2 = client.next_corr();
        client.tx.send_envelope(
            &WireEnvelope {
                correlation_id: corr2,
                msg: WireMessage::QuantumClientConfirm(confirm.encode()),
            },
            CodecKind::UbfV2,
        )?;
        client.tx.attach_cipher(cipher);

        let ack = match client.tx.recv_envelope()? {
            Some(WireEnvelope {
                msg:
                    WireMessage::HandshakeAck {
                        session_id,
                        negotiated_version,
                        negotiated_codec,
                        principal_id,
                        granted_scopes,
                        manifest_digest,
                        granted_credits,
                        ..
                    },
                ..
            }) => {
                client.tx.add_credits(granted_credits);
                client.codec = negotiated_codec;
                client.session_id = Some(session_id.clone());
                HandshakeAck {
                    session_id,
                    negotiated_version,
                    negotiated_codec,
                    principal_id,
                    granted_scopes,
                    manifest_digest,
                }
            }
            Some(WireEnvelope {
                msg: WireMessage::Error { error },
                ..
            }) => return Err(error),
            _ => {
                return Err(UepError::new(
                    ErrorCode::MalformedFrame,
                    "Expected encrypted HandshakeAck after QuantumClientConfirm",
                ))
            }
        };
        Ok((client, ack, profile))
    }

    pub fn quantum_epoch(&self) -> Option<u32> {
        self.tx.cipher().map(|c| c.epoch())
    }

    /// Performs forward-secret AEAD session key rotation mid-connection over encrypted transport.
    pub fn rekey_quantum(&mut self) -> UepResult<u32> {
        let next_epoch = self
            .tx
            .cipher()
            .map(|c| c.epoch() + 1)
            .ok_or_else(|| UepError::new(ErrorCode::Unauthenticated, "No active Quantum Guard session"))?;
        let corr = self.next_corr();
        self.tx.send_envelope(
            &WireEnvelope {
                correlation_id: corr,
                msg: WireMessage::QuantumRekey { next_epoch },
            },
            self.codec,
        )?;
        if let Some(c) = self.tx.cipher_mut() {
            let rotated = c.rekey(true)?;
            if rotated != next_epoch {
                return Err(UepError::new(
                    ErrorCode::CryptographicError,
                    "Client rekey epoch mismatch",
                ));
            }
        }
        match self.tx.recv_envelope()? {
            Some(WireEnvelope {
                msg: WireMessage::QuantumRekey { next_epoch: ack_ep },
                ..
            }) if ack_ep == next_epoch => Ok(ack_ep),
            Some(WireEnvelope {
                msg: WireMessage::Error { error },
                ..
            }) => Err(error),
            _ => Err(UepError::new(
                ErrorCode::CryptographicError,
                "Unexpected response during QuantumRekey",
            )),
        }
    }

    /// Performs a true Post-Compromise Security (PCS) rekey over TCP by exchanging fresh
    /// ephemeral ML-KEM / Hybrid shared keying material and ratcheting `rekey_root`.
    pub fn rekey_quantum_pcs(&mut self) -> UepResult<u32> {
        let (next_epoch, scheme) = {
            let c = self.tx.cipher().ok_or_else(|| {
                UepError::new(ErrorCode::Unauthenticated, "No active Quantum Guard session")
            })?;
            (c.epoch() + 1, c.profile.kem_scheme())
        };
        let eph = EphemeralKemSecret::generate(scheme)?;
        let pub_k = eph.public_key();
        let corr = self.next_corr();
        self.tx.send_envelope(
            &WireEnvelope {
                correlation_id: corr,
                msg: WireMessage::QuantumPcsRekey {
                    next_epoch,
                    kem_scheme: scheme as u8,
                    kem_payload: pub_k.bytes,
                },
            },
            self.codec,
        )?;
        let ct_bytes = match self.tx.recv_envelope()? {
            Some(WireEnvelope {
                msg:
                    WireMessage::QuantumPcsRekey {
                        next_epoch: ack_ep,
                        kem_payload,
                        ..
                    },
                ..
            }) if ack_ep == next_epoch => kem_payload,
            Some(WireEnvelope {
                msg: WireMessage::Error { error },
                ..
            }) => return Err(error),
            _ => {
                return Err(UepError::new(
                    ErrorCode::CryptographicError,
                    "Unexpected response during QuantumPcsRekey",
                ))
            }
        };
        let ss = eph.decapsulate(&KemCiphertext {
            scheme,
            bytes: ct_bytes,
        })?;
        let c = self.tx.cipher_mut().ok_or_else(|| {
            UepError::new(ErrorCode::Unauthenticated, "Lost cipher during PCS rekey")
        })?;
        let rotated = c.rekey_pcs(ss.as_slice(), true)?;
        if rotated != next_epoch {
            return Err(UepError::new(
                ErrorCode::CryptographicError,
                "Client PCS rekey epoch mismatch",
            ));
        }
        Ok(rotated)
    }

    fn next_corr(&self) -> u64 {
        self.corr.fetch_add(1, Ordering::Relaxed)
    }

    pub fn handshake(
        &mut self,
        client_id: &str,
        auth_token: &str,
        requested_codec: CodecKind,
    ) -> UepResult<HandshakeAck> {
        let corr = self.next_corr();
        self.tx.send_envelope(
            &WireEnvelope {
                correlation_id: corr,
                msg: WireMessage::Handshake {
                    client_id: client_id.to_string(),
                    supported_versions: vec![PROTOCOL_VERSION.to_string()],
                    auth_token: auth_token.to_string(),
                    requested_codec,
                    initial_credits: 64,
                    session_id: None,
                },
            },
            CodecKind::UbfV2,
        )?;
        match self.tx.recv_envelope()? {
            Some(WireEnvelope {
                msg:
                    WireMessage::HandshakeAck {
                        session_id,
                        negotiated_version,
                        negotiated_codec,
                        principal_id,
                        granted_scopes,
                        manifest_digest,
                        granted_credits,
                        ..
                    },
                ..
            }) => {
                self.tx.add_credits(granted_credits);
                self.codec = negotiated_codec;
                self.session_id = Some(session_id.clone());
                Ok(HandshakeAck {
                    session_id,
                    negotiated_version,
                    negotiated_codec,
                    principal_id,
                    granted_scopes,
                    manifest_digest,
                })
            }
            Some(WireEnvelope {
                msg: WireMessage::Error { error },
                ..
            }) => Err(error),
            _ => Err(UepError::new(
                ErrorCode::MalformedFrame,
                "Unexpected handshake reply",
            )),
        }
    }

    pub fn discover(&mut self, req: DiscoverRequest) -> UepResult<DiscoverResponse> {
        let corr = self.next_corr();
        self.tx.send_envelope(
            &WireEnvelope {
                correlation_id: corr,
                msg: WireMessage::Discover {
                    session_id: req.session_id,
                    namespace: req.namespace,
                    query: req.query,
                    effect: req.effect,
                    known_digest: req.known_digest,
                    disclosure: uep_core::capability::DisclosureLevel::Signature,
                    limit: 100,
                    include_dependencies: false,
                },
            },
            self.codec,
        )?;
        match self.tx.recv_envelope()? {
            Some(WireEnvelope {
                msg:
                    WireMessage::DiscoverResponse {
                        manifest_digest,
                        unchanged,
                        capabilities,
                        ..
                    },
                ..
            }) => Ok(DiscoverResponse {
                manifest_digest,
                unchanged,
                capabilities: capabilities
                    .into_iter()
                    .map(|p| CapabilitySummary {
                        id: p.id,
                        effect: p.effect,
                        signature: p.signature.unwrap_or_default(),
                        summary: p.summary.unwrap_or_default(),
                        digest: p.digest,
                    })
                    .collect(),
            }),
            Some(WireEnvelope {
                msg: WireMessage::Error { error },
                ..
            }) => Err(error),
            _ => Err(UepError::new(
                ErrorCode::MalformedFrame,
                "Unexpected discover reply",
            )),
        }
    }

    pub fn execute(&mut self, req: ExecuteRequest) -> UepResult<ExecuteResponse> {
        let (resp, _) = self.execute_with_stream(req, false)?;
        Ok(resp)
    }

    pub fn execute_with_stream(
        &mut self,
        req: ExecuteRequest,
        stream_chunks: bool,
    ) -> UepResult<(ExecuteResponse, Vec<Value>)> {
        let corr = self.next_corr();
        self.tx.send_envelope(
            &WireEnvelope {
                correlation_id: corr,
                msg: WireMessage::Execute {
                    request_id: req.request_id,
                    session_id: req.session_id,
                    idempotency_key: req.idempotency_key,
                    script: req.script,
                    inputs: req.inputs,
                    budget_override: req.budget_override,
                    async_mode: req.async_mode,
                    stream_chunks,
                },
            },
            self.codec,
        )?;
        let mut chunks = Vec::new();
        loop {
            match self.tx.recv_envelope()? {
                Some(WireEnvelope {
                    msg: WireMessage::StreamChunk { payload, .. },
                    ..
                }) => {
                    chunks.push(payload);
                    self.tx.add_credits(1);
                }
                Some(WireEnvelope {
                    msg:
                        WireMessage::ExecuteResponse {
                            request_id,
                            execution_id,
                            status,
                            value,
                            created_refs,
                            error,
                            metrics,
                        },
                    ..
                }) => {
                    return Ok((
                        ExecuteResponse {
                            request_id,
                            execution_id,
                            status,
                            value,
                            created_refs,
                            error,
                            metrics,
                        },
                        chunks,
                    ));
                }
                Some(WireEnvelope {
                    msg: WireMessage::Error { error },
                    ..
                }) => return Err(error),
                _ => {
                    return Err(UepError::new(
                        ErrorCode::MalformedFrame,
                        "Unexpected execute reply",
                    ))
                }
            }
        }
    }

    pub fn status(&mut self, session_id: &str, execution_id: &str) -> UepResult<ExecuteResponse> {
        let corr = self.next_corr();
        self.tx.send_envelope(
            &WireEnvelope {
                correlation_id: corr,
                msg: WireMessage::StatusRequest {
                    session_id: session_id.to_string(),
                    execution_id: execution_id.to_string(),
                },
            },
            self.codec,
        )?;
        match self.tx.recv_envelope()? {
            Some(WireEnvelope {
                msg:
                    WireMessage::ExecuteResponse {
                        request_id,
                        execution_id,
                        status,
                        value,
                        created_refs,
                        error,
                        metrics,
                    },
                ..
            }) => Ok(ExecuteResponse {
                request_id,
                execution_id,
                status,
                value,
                created_refs,
                error,
                metrics,
            }),
            Some(WireEnvelope {
                msg: WireMessage::Error { error },
                ..
            }) => Err(error),
            _ => Err(UepError::new(
                ErrorCode::MalformedFrame,
                "Unexpected status reply",
            )),
        }
    }

    pub fn cancel(&mut self, session_id: &str, execution_id: &str) -> UepResult<bool> {
        let corr = self.next_corr();
        self.tx.send_envelope(
            &WireEnvelope {
                correlation_id: corr,
                msg: WireMessage::CancelRequest {
                    session_id: session_id.to_string(),
                    execution_id: execution_id.to_string(),
                },
            },
            self.codec,
        )?;
        match self.tx.recv_envelope()? {
            Some(WireEnvelope {
                msg: WireMessage::CancelAck { cancelled, .. },
                ..
            }) => Ok(cancelled),
            _ => Err(UepError::new(
                ErrorCode::MalformedFrame,
                "Unexpected cancel reply",
            )),
        }
    }

    pub fn drop_ref(&mut self, session_id: &str, ref_id: &str) -> UepResult<bool> {
        let corr = self.next_corr();
        self.tx.send_envelope(
            &WireEnvelope {
                correlation_id: corr,
                msg: WireMessage::RefDrop {
                    session_id: session_id.to_string(),
                    ref_id: ref_id.to_string(),
                },
            },
            self.codec,
        )?;
        match self.tx.recv_envelope()? {
            Some(WireEnvelope {
                msg: WireMessage::RefAck { dropped, .. },
                ..
            }) => Ok(dropped),
            Some(WireEnvelope {
                msg: WireMessage::Error { error },
                ..
            }) => Err(error),
            _ => Err(UepError::new(
                ErrorCode::MalformedFrame,
                "Unexpected ref_drop reply",
            )),
        }
    }

    pub fn ping(&mut self, nonce: u64) -> UepResult<u64> {
        let corr = self.next_corr();
        self.tx.send_envelope(
            &WireEnvelope {
                correlation_id: corr,
                msg: WireMessage::Ping { nonce },
            },
            self.codec,
        )?;
        match self.tx.recv_envelope()? {
            Some(WireEnvelope {
                msg: WireMessage::Pong { nonce },
                ..
            }) => Ok(nonce),
            _ => Err(UepError::new(ErrorCode::MalformedFrame, "Expected Pong")),
        }
    }

    pub fn close(mut self) -> UepResult<()> {
        let corr = self.next_corr();
        self.tx.send_envelope(
            &WireEnvelope {
                correlation_id: corr,
                msg: WireMessage::Close {
                    reason: "client_close".into(),
                },
            },
            self.codec,
        )?;
        Ok(())
    }
}
