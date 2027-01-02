//! Authenticated local host for isolated Sparkflow WASM plugins.
//!
//! The transport is deliberately a small, bounded JSON protocol over a private
//! local IPC endpoint (Unix domain socket on Unix, local-only Named Pipe on
//! Windows). The process owns the endpoint and runtime state, so the trusted
//! bar never loads a WASM engine or accepts unauthenticated localhost traffic.

use serde::{Deserialize, Serialize};
use sparkflow_core_audit::AuditLog;
use sparkflow_core_capability::{CapabilityBroker, EffectClass as CoreEffectClass, TrustBinding};
use sparkflow_core_protocol::SessionToken;
use sparkflow_plugin_sdk::{
    ExecutionEvent, ExecutionRequest, PluginManifest, QueryItem, QueryRequest,
};
use sparkflow_wasm_runtime::{EngineConfig, PoolConfig, WasmEngine, WorkerPool};
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use thiserror::Error;

mod dispatch;
mod grant_token;
mod helpers;
mod transport;
mod windows_irp;
mod windows_transport;

pub use dispatch::{
    canonical_dependency_lock_hash, canonical_module_hash, canonical_workflow_hash,
    clamp_query_timeout, validate_workflow_hash,
};
pub use grant_token::{
    APPROVAL_SOURCE_STATIC_ALLOWED, APPROVAL_SOURCE_USER_APPROVED, APPROVED_GRANT_TOKEN_VERSION,
    ApprovedGrantError, ApprovedGrantPayload, ApprovedGrantToken, ExpectedGrantContext,
    GRANT_NONCE_BYTES, GrantVerificationContext, MAX_APPROVED_GRANT_CLOCK_SKEW_MS,
    MAX_APPROVED_GRANT_TTL_MS, MAX_APPROVED_GRANTS_PER_INVOKE, compute_approved_grant_mac,
    compute_canonical_params_digest, effect_class_name, generate_grant_nonce,
    is_valid_approval_source, is_valid_effect_name, verify_approved_grant_token,
};
pub use windows_irp::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, IrpReaperFull, IrpReaperPool, IrpSlotReservation,
    MAX_PENDING_CANCELLED_IRPS, OVERLAPPED_CANCEL_WAIT_MS,
};
pub use windows_transport::validate_windows_pipe_name;

use dispatch::{build_trust_binding, dispatch_request};
use grant_token::{GrantReplayCache, RedactedSessionSecret};
use helpers::{SessionCredential, encode_hex, generate_session, unix_now_ms};
#[cfg(test)]
use transport::connect_stream;
use transport::{
    HostListener, HostStream, bind_listener, cleanup_endpoint, connect_stream_with_deadline,
    deadline_exceeded_error, decode_token, is_timeout_io_error, prepare_socket_parent, read_frame,
    read_frame_with_deadline, read_json_frame, read_json_frame_with_deadline, remaining_until,
    wake_listener, write_frame, write_frame_with_deadline, write_json_frame,
    write_json_frame_with_deadline,
};

/// Hard wall-clock ceiling (in milliseconds) enforced on every warm-path query.
pub const MAX_QUERY_DURATION_MS: u32 = 120;
/// The query deadline required by the warm-path contract.
pub const QUERY_TIMEOUT: Duration = Duration::from_millis(MAX_QUERY_DURATION_MS as u64);
/// Hard wall-clock ceiling (in milliseconds) enforced on every warm-path invoke.
pub const MAX_INVOKE_TIMEOUT_MS: u64 = MAX_QUERY_DURATION_MS as u64;
/// The invoke deadline required by the warm-path contract.
pub const INVOKE_TIMEOUT: Duration = Duration::from_millis(MAX_INVOKE_TIMEOUT_MS);
/// Default explicit capability policy version for the isolated WASM host.
pub const DEFAULT_POLICY_VERSION: &str = "sparkflow.wasm-host.policy.v1";
/// Handshake I/O is short enough to reject probes without tying up a worker.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);
/// A frame is checked before allocation. This also bounds a malicious probe.
pub const DEFAULT_MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
const MAX_AUTH_FAILURES_PER_CONNECTION: usize = 4;
const MAX_CONNECTIONS: usize = 32;
const MAX_PLUGINS: usize = 128;
const MAX_AUDIT_ENTRIES: usize = 4096;
const CONNECTION_IO_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Error)]
pub enum HostError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("JSON protocol error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("frame exceeds {limit} bytes")]
    FrameTooLarge { limit: usize },
    #[error("truncated frame")]
    TruncatedFrame,
    #[error("invalid frame length")]
    InvalidFrameLength,
    #[error("authentication failed: {0}")]
    Authentication(String),
    #[error("handshake rejected: {0}")]
    HandshakeRejected(String),
    #[error("unsafe socket path")]
    UnsafeSocketPath,
    #[error("socket is not available on this platform")]
    UnsupportedPlatform,
    #[error("host state is unavailable")]
    StateUnavailable,
    #[error("plugin is not registered: {0}")]
    UnknownPlugin(String),
    #[error("capability denied: {0}")]
    CapabilityDenied(String),
    #[error("runtime error: {0}")]
    Runtime(String),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Handshake {
    Hello { token: Vec<u8>, session_id: Vec<u8> },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum HandshakeReply {
    Accepted { session_id: Vec<u8> },
    Rejected { reason: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum HostRequest {
    Ping,
    Register {
        plugin_id: String,
        wasm: Vec<u8>,
        manifest: PluginManifest,
        #[serde(default)]
        expected_workflow_hash: Option<String>,
        #[serde(default)]
        dependency_lock_hash: Option<String>,
        #[serde(default)]
        policy_version: Option<String>,
        #[serde(default)]
        declared_effect: Option<CoreEffectClass>,
    },
    Query {
        plugin_id: String,
        request: QueryRequest,
        #[serde(default)]
        timeout_ms: Option<u32>,
    },
    Invoke {
        plugin_id: String,
        request: ExecutionRequest,
        grant_id: Option<String>,
        effect: CoreEffectClass,
        sensitive: bool,
        batch: bool,
        cross_boundary_write: bool,
        #[serde(default)]
        resource: Option<String>,
        #[serde(default)]
        expected_workflow_hash: Option<String>,
        #[serde(default)]
        dependency_lock_hash: Option<String>,
        #[serde(default)]
        policy_version: Option<String>,
        #[serde(default)]
        approved_grants: Vec<ApprovedGrantToken>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum HostReply {
    Pong,
    Registered,
    Query {
        sequence: u64,
        items: Vec<QueryItem>,
        stale: bool,
    },
    Invoke {
        events: Vec<ExecutionEvent>,
    },
    Error {
        message: String,
    },
}

/// Optional registration metadata overriding computed or default trust fields.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginRegistrationMetadata {
    #[serde(default)]
    pub expected_workflow_hash: Option<String>,
    #[serde(default)]
    pub dependency_lock_hash: Option<String>,
    #[serde(default)]
    pub policy_version: Option<String>,
    #[serde(default)]
    pub declared_effect: Option<CoreEffectClass>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityAuthorization {
    pub grant_id: Option<String>,
    pub effect: CoreEffectClass,
    pub sensitive: bool,
    pub batch: bool,
    pub cross_boundary_write: bool,
    #[serde(default)]
    pub resource: Option<String>,
    #[serde(default)]
    pub expected_workflow_hash: Option<String>,
    #[serde(default)]
    pub dependency_lock_hash: Option<String>,
    #[serde(default)]
    pub policy_version: Option<String>,
    #[serde(default)]
    pub approved_grants: Vec<ApprovedGrantToken>,
}

#[derive(Debug)]
struct HostState {
    pool: WorkerPool,
    engine_config: EngineConfig,
    plugins: HashMap<String, RegisteredPlugin>,
    latest_query: HashMap<String, u64>,
    brokers: HashMap<String, CapabilityBroker>,
    audit: AuditLog,
    session: Option<SessionCredential>,
    session_token: Option<RedactedSessionSecret>,
    grant_replay_cache: GrantReplayCache,
    audit_entries: usize,
}

#[derive(Debug)]
struct RegisteredPlugin {
    wasm: Vec<u8>,
    manifest: PluginManifest,
    module_hash: String,
    workflow_hash: String,
    dependency_lock_hash: String,
    policy_version: String,
    declared_effect: CoreEffectClass,
    is_pure_query_allowed: bool,
}

#[derive(Clone, Debug)]
pub struct WasmHostServer {
    path: PathBuf,
    max_frame_bytes: usize,
    token: Arc<SessionToken>,
    state: Arc<Mutex<HostState>>,
}

#[derive(Debug)]
pub struct WasmHostServerHandle {
    join: Option<thread::JoinHandle<()>>,
    path: PathBuf,
    stop: Arc<AtomicBool>,
}

impl WasmHostServerHandle {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn stop(mut self) {
        self.stop.store(true, Ordering::Release);
        wake_listener(&self.path);
        cleanup_endpoint(&self.path);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl Drop for WasmHostServerHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        wake_listener(&self.path);
        cleanup_endpoint(&self.path);
    }
}

impl WasmHostServer {
    pub fn new(path: impl Into<PathBuf>, token: SessionToken) -> Result<Self, HostError> {
        let engine = WasmEngine::new(Default::default())
            .map_err(|error| HostError::Runtime(error.to_string()))?;
        Self::with_engine(path, token, engine)
    }

    pub fn with_engine(
        path: impl Into<PathBuf>,
        token: SessionToken,
        engine: WasmEngine,
    ) -> Result<Self, HostError> {
        let path = path.into();
        prepare_socket_parent(&path)?;
        let audit =
            AuditLog::open_in_memory().map_err(|error| HostError::Runtime(error.to_string()))?;
        let mut engine_config = engine.config().clone();
        engine_config.max_duration = clamp_query_timeout(engine_config.max_duration);
        let pool = WorkerPool::new(engine_config.clone(), PoolConfig::default())
            .map_err(|error| HostError::Runtime(error.to_string()))?;
        let state = HostState {
            pool,
            engine_config,
            plugins: HashMap::new(),
            latest_query: HashMap::new(),
            brokers: HashMap::new(),
            audit,
            session: None,
            session_token: None,
            grant_replay_cache: GrantReplayCache::default(),
            audit_entries: 0,
        };
        Ok(Self {
            path,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            token: Arc::new(token),
            state: Arc::new(Mutex::new(state)),
        })
    }

    pub fn max_frame_bytes(mut self, max_bytes: usize) -> Result<Self, HostError> {
        if max_bytes == 0 || max_bytes > u32::MAX as usize {
            return Err(HostError::InvalidFrameLength);
        }
        self.max_frame_bytes = max_bytes;
        Ok(self)
    }

    /// Builds the canonical `TrustBinding` for a registered plugin capability
    /// and optional explicit resource scope.
    pub fn plugin_trust_binding(
        &self,
        plugin_id: &str,
        capability_name: &str,
        resource: Option<&str>,
    ) -> Result<TrustBinding, HostError> {
        let state = self.state.lock().map_err(|_| HostError::StateUnavailable)?;
        let plugin = state
            .plugins
            .get(plugin_id)
            .ok_or_else(|| HostError::UnknownPlugin(plugin_id.to_owned()))?;
        build_trust_binding(plugin, capability_name, resource).map_err(HostError::CapabilityDenied)
    }

    /// Installs a cryptographically bound `ScopedTrust` grant on a registered
    /// plugin's capability broker.
    pub fn grant_scoped_trust(
        &self,
        plugin_id: &str,
        grant_id: impl Into<String>,
        binding: TrustBinding,
    ) -> Result<(), HostError> {
        let mut state = self.state.lock().map_err(|_| HostError::StateUnavailable)?;
        let broker = state
            .brokers
            .get_mut(plugin_id)
            .ok_or_else(|| HostError::UnknownPlugin(plugin_id.to_owned()))?;
        broker
            .grant_scoped_trust(grant_id, binding)
            .map_err(|error| HostError::CapabilityDenied(error.to_string()))
    }

    pub fn start(&self) -> Result<WasmHostServerHandle, HostError> {
        let listener = bind_listener(&self.path)?;
        let max_frame_bytes = self.max_frame_bytes;
        let token = Arc::clone(&self.token);
        let state = Arc::clone(&self.state);
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let path_for_cleanup = self.path.clone();
        let active_connections = Arc::new(AtomicUsize::new(0));
        let worker_connections = Arc::clone(&active_connections);
        let join = thread::Builder::new()
            .name("sparkflow-wasm-host".to_owned())
            .spawn(move || {
                let result = accept_loop(
                    listener,
                    max_frame_bytes,
                    token,
                    state,
                    worker_stop,
                    worker_connections,
                );
                cleanup_endpoint(&path_for_cleanup);
                if let Err(error) = result {
                    eprintln!("sparkflow-wasm-host stopped: {error}");
                }
            })
            .map_err(HostError::Io)?;
        Ok(WasmHostServerHandle {
            join: Some(join),
            path: self.path.clone(),
            stop,
        })
    }

    /// Runs the server on the current thread. Invalid authentication attempts
    /// are dropped and the accept loop continues, preventing probe-based DoS.
    pub fn serve(&self) -> Result<(), HostError> {
        let listener = bind_listener(&self.path)?;
        let result = accept_loop(
            listener,
            self.max_frame_bytes,
            Arc::clone(&self.token),
            Arc::clone(&self.state),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicUsize::new(0)),
        );
        cleanup_endpoint(&self.path);
        result
    }
}

#[derive(Debug)]
pub struct WasmHostClient {
    path: PathBuf,
    token: Vec<u8>,
    session_id: Vec<u8>,
    max_frame_bytes: usize,
    stream: Option<HostStream>,
    next_sequence: u64,
    retry_limit: usize,
}

fn clamp_client_timeout(timeout: Duration, max_ms: u64) -> Duration {
    timeout.clamp(Duration::from_millis(1), Duration::from_millis(max_ms))
}

impl WasmHostClient {
    pub fn connect(path: impl Into<PathBuf>, token: &str) -> Result<Self, HostError> {
        Self::connect_with_deadline(path, token, Instant::now() + HANDSHAKE_TIMEOUT)
    }

    pub fn connect_with_deadline(
        path: impl Into<PathBuf>,
        token: &str,
        deadline: Instant,
    ) -> Result<Self, HostError> {
        let token = decode_token(token)?;
        let mut client = Self {
            path: path.into(),
            token,
            session_id: Vec::new(),
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            stream: None,
            next_sequence: 0,
            retry_limit: 4,
        };
        client.reconnect_with_deadline(true, deadline)?;
        Ok(client)
    }

    pub fn with_retry_limit(mut self, retry_limit: usize) -> Self {
        self.retry_limit = retry_limit.min(16);
        self
    }

    pub fn ping(&mut self) -> Result<(), HostError> {
        match self.request_with_deadline(HostRequest::Ping, Instant::now() + HANDSHAKE_TIMEOUT)? {
            HostReply::Pong => Ok(()),
            HostReply::Error { message } => Err(HostError::Runtime(message)),
            _ => Err(HostError::HandshakeRejected(
                "unexpected ping reply".to_owned(),
            )),
        }
    }

    pub fn register(
        &mut self,
        plugin_id: impl Into<String>,
        wasm: Vec<u8>,
        manifest: PluginManifest,
    ) -> Result<(), HostError> {
        self.register_with_metadata(
            plugin_id,
            wasm,
            manifest,
            PluginRegistrationMetadata::default(),
        )
    }

    pub fn register_with_trust(
        &mut self,
        plugin_id: impl Into<String>,
        wasm: Vec<u8>,
        manifest: PluginManifest,
        expected_workflow_hash: impl Into<Option<String>>,
    ) -> Result<(), HostError> {
        self.register_with_metadata(
            plugin_id,
            wasm,
            manifest,
            PluginRegistrationMetadata {
                expected_workflow_hash: expected_workflow_hash.into(),
                ..PluginRegistrationMetadata::default()
            },
        )
    }

    pub fn register_with_metadata(
        &mut self,
        plugin_id: impl Into<String>,
        wasm: Vec<u8>,
        manifest: PluginManifest,
        metadata: PluginRegistrationMetadata,
    ) -> Result<(), HostError> {
        self.register_with_deadline(
            plugin_id,
            wasm,
            manifest,
            metadata,
            Instant::now() + HANDSHAKE_TIMEOUT,
        )
    }

    pub fn register_with_deadline(
        &mut self,
        plugin_id: impl Into<String>,
        wasm: Vec<u8>,
        manifest: PluginManifest,
        metadata: PluginRegistrationMetadata,
        deadline: Instant,
    ) -> Result<(), HostError> {
        match self.request_with_deadline(
            HostRequest::Register {
                plugin_id: plugin_id.into(),
                wasm,
                manifest,
                expected_workflow_hash: metadata.expected_workflow_hash,
                dependency_lock_hash: metadata.dependency_lock_hash,
                policy_version: metadata.policy_version,
                declared_effect: metadata.declared_effect,
            },
            deadline,
        )? {
            HostReply::Registered => Ok(()),
            HostReply::Error { message } => Err(HostError::Runtime(message)),
            _ => Err(HostError::Runtime("unexpected register reply".to_owned())),
        }
    }

    pub fn query(
        &mut self,
        plugin_id: impl Into<String>,
        request: QueryRequest,
    ) -> Result<Vec<QueryItem>, HostError> {
        self.query_internal(
            plugin_id,
            request,
            None,
            Duration::from_millis(u64::from(MAX_QUERY_DURATION_MS)),
        )
    }

    pub fn query_with_timeout(
        &mut self,
        plugin_id: impl Into<String>,
        request: QueryRequest,
        timeout: Duration,
    ) -> Result<Vec<QueryItem>, HostError> {
        let bounded_timeout = clamp_client_timeout(timeout, u64::from(MAX_QUERY_DURATION_MS));
        let clamped_ms = u32::try_from(bounded_timeout.as_millis())
            .unwrap_or(MAX_QUERY_DURATION_MS)
            .clamp(1, MAX_QUERY_DURATION_MS);
        self.query_internal(plugin_id, request, Some(clamped_ms), bounded_timeout)
    }

    fn query_internal(
        &mut self,
        plugin_id: impl Into<String>,
        mut request: QueryRequest,
        timeout_ms: Option<u32>,
        bounded_timeout: Duration,
    ) -> Result<Vec<QueryItem>, HostError> {
        self.next_sequence = self.next_sequence.saturating_add(1);
        request.sequence = self.next_sequence;
        let deadline = Instant::now() + bounded_timeout;
        match self.request_with_deadline(
            HostRequest::Query {
                plugin_id: plugin_id.into(),
                request,
                timeout_ms,
            },
            deadline,
        )? {
            HostReply::Query { items, stale, .. } if !stale => Ok(items),
            HostReply::Query { .. } => Ok(Vec::new()),
            HostReply::Error { message } => Err(HostError::Runtime(message)),
            _ => Err(HostError::Runtime("unexpected query reply".to_owned())),
        }
    }

    pub fn invoke(
        &mut self,
        plugin_id: impl Into<String>,
        request: ExecutionRequest,
    ) -> Result<Vec<ExecutionEvent>, HostError> {
        self.invoke_with_authorization(plugin_id, request, CapabilityAuthorization::default())
    }

    pub fn invoke_with_timeout(
        &mut self,
        plugin_id: impl Into<String>,
        request: ExecutionRequest,
        timeout: Duration,
    ) -> Result<Vec<ExecutionEvent>, HostError> {
        self.invoke_with_authorization_and_timeout(
            plugin_id,
            request,
            CapabilityAuthorization::default(),
            timeout,
        )
    }

    pub fn invoke_with_authorization(
        &mut self,
        plugin_id: impl Into<String>,
        request: ExecutionRequest,
        authorization: CapabilityAuthorization,
    ) -> Result<Vec<ExecutionEvent>, HostError> {
        self.invoke_with_authorization_and_timeout(
            plugin_id,
            request,
            authorization,
            Duration::from_millis(MAX_INVOKE_TIMEOUT_MS),
        )
    }

    pub fn invoke_with_authorization_and_timeout(
        &mut self,
        plugin_id: impl Into<String>,
        request: ExecutionRequest,
        authorization: CapabilityAuthorization,
        timeout: Duration,
    ) -> Result<Vec<ExecutionEvent>, HostError> {
        let bounded_timeout = clamp_client_timeout(timeout, MAX_INVOKE_TIMEOUT_MS);
        let deadline = Instant::now() + bounded_timeout;
        match self.request_with_deadline(
            HostRequest::Invoke {
                plugin_id: plugin_id.into(),
                request,
                grant_id: authorization.grant_id,
                effect: authorization.effect,
                sensitive: authorization.sensitive,
                batch: authorization.batch,
                cross_boundary_write: authorization.cross_boundary_write,
                resource: authorization.resource,
                expected_workflow_hash: authorization.expected_workflow_hash,
                dependency_lock_hash: authorization.dependency_lock_hash,
                policy_version: authorization.policy_version,
                approved_grants: authorization.approved_grants,
            },
            deadline,
        )? {
            HostReply::Invoke { events } => Ok(events),
            HostReply::Error { message } => Err(HostError::Runtime(message)),
            _ => Err(HostError::Runtime("unexpected invoke reply".to_owned())),
        }
    }

    fn request_with_deadline(
        &mut self,
        request: HostRequest,
        deadline: Instant,
    ) -> Result<HostReply, HostError> {
        let payload = serde_json::to_vec(&request)?;
        let mut last_error = None;
        for attempt in 0..=self.retry_limit {
            remaining_until(deadline)?;
            if let Err(error) = self.ensure_connected_with_deadline(deadline) {
                if is_timeout_io_error(&error) {
                    return Err(deadline_exceeded_error());
                }
                if matches!(error, HostError::Authentication(_)) {
                    return Err(error);
                }
                last_error = Some(error);
            } else if let Some(stream) = self.stream.as_mut() {
                let result =
                    write_frame_with_deadline(stream, &payload, self.max_frame_bytes, deadline)
                        .and_then(|()| {
                            read_frame_with_deadline(stream, self.max_frame_bytes, deadline)
                        })
                        .and_then(|bytes| serde_json::from_slice(&bytes).map_err(HostError::Json));
                match result {
                    Ok(reply) => return Ok(reply),
                    Err(error) => {
                        self.stream = None;
                        if is_timeout_io_error(&error) {
                            return Err(deadline_exceeded_error());
                        }
                        last_error = Some(error);
                    }
                }
            }
            if attempt < self.retry_limit {
                let rem = remaining_until(deadline)?;
                let delay = Duration::from_millis(10_u64.saturating_mul(1_u64 << attempt.min(6)));
                thread::sleep(delay.min(rem));
                remaining_until(deadline)?;
            }
        }
        Err(last_error.unwrap_or_else(|| HostError::Io(io::Error::other("request failed"))))
    }

    fn ensure_connected_with_deadline(&mut self, deadline: Instant) -> Result<(), HostError> {
        if self.stream.is_none() {
            self.reconnect_with_deadline(false, deadline)?;
        }
        Ok(())
    }

    fn reconnect_with_deadline(
        &mut self,
        initial: bool,
        deadline: Instant,
    ) -> Result<(), HostError> {
        remaining_until(deadline)?;
        let mut stream = connect_stream_with_deadline(&self.path, deadline)?;
        let hello = Handshake::Hello {
            token: if initial {
                self.token.clone()
            } else {
                Vec::new()
            },
            session_id: if initial {
                Vec::new()
            } else {
                self.session_id.clone()
            },
        };
        write_json_frame_with_deadline(&mut stream, &hello, self.max_frame_bytes, deadline)?;
        let reply: HandshakeReply =
            read_json_frame_with_deadline(&mut stream, self.max_frame_bytes, deadline)?;
        match reply {
            HandshakeReply::Accepted { session_id } => {
                self.session_id = session_id;
                if let Ok(rem) = remaining_until(deadline) {
                    stream.set_timeouts(Some(rem), Some(rem))?;
                }
                self.stream = Some(stream);
                Ok(())
            }
            HandshakeReply::Rejected { reason } => Err(HostError::Authentication(reason)),
        }
    }
}

fn accept_loop(
    mut listener: HostListener,
    max_frame_bytes: usize,
    token: Arc<SessionToken>,
    state: Arc<Mutex<HostState>>,
    stop: Arc<AtomicBool>,
    active_connections: Arc<AtomicUsize>,
) -> Result<(), HostError> {
    loop {
        if stop.load(Ordering::Acquire) {
            return Ok(());
        }
        let Some(stream) = listener.accept(&stop)? else {
            return Ok(());
        };
        if active_connections
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < MAX_CONNECTIONS).then_some(count + 1)
            })
            .is_err()
        {
            drop(stream);
            continue;
        }
        let token = Arc::clone(&token);
        let state = Arc::clone(&state);
        let active = Arc::clone(&active_connections);
        thread::spawn(move || {
            if let Err(error) = handle_connection(stream, max_frame_bytes, token, state)
                && !matches!(error, HostError::Authentication(_))
            {
                eprintln!("sparkflow-wasm-host connection ended: {error}");
            }
            active.fetch_sub(1, Ordering::AcqRel);
        });
    }
}

fn handle_connection(
    mut stream: HostStream,
    max_frame_bytes: usize,
    token: Arc<SessionToken>,
    state: Arc<Mutex<HostState>>,
) -> Result<(), HostError> {
    stream.set_timeouts(Some(HANDSHAKE_TIMEOUT), Some(HANDSHAKE_TIMEOUT))?;
    let mut failures = 0;
    let session_id = loop {
        let handshake: Handshake = read_json_frame(&mut stream, max_frame_bytes)?;
        let Handshake::Hello {
            token: candidate,
            session_id,
        } = handshake;
        let rotated = if session_id.is_empty() {
            if token.consume(&candidate).is_err() {
                None
            } else {
                let generated = generate_session(unix_now_ms())
                    .map_err(|error| HostError::Runtime(error.to_string()))?;
                let mut guard = state.lock().map_err(|_| HostError::StateUnavailable)?;
                guard.session = Some(generated.1.clone());
                guard.session_token = Some(RedactedSessionSecret::new(encode_hex(&candidate)));
                Some(generated)
            }
        } else {
            let mut guard = state.lock().map_err(|_| HostError::StateUnavailable)?;
            let valid = guard
                .session
                .as_ref()
                .is_some_and(|credential| credential.matches(&session_id, unix_now_ms()));
            if valid {
                let generated = generate_session(unix_now_ms())
                    .map_err(|error| HostError::Runtime(error.to_string()))?;
                guard.session = Some(generated.1.clone());
                Some(generated)
            } else {
                None
            }
        };
        if let Some((id, _credential)) = rotated {
            let reply = HandshakeReply::Accepted {
                session_id: id.clone(),
            };
            write_json_frame(&mut stream, &reply, max_frame_bytes)?;
            stream.set_timeouts(Some(CONNECTION_IO_TIMEOUT), Some(CONNECTION_IO_TIMEOUT))?;
            break id;
        }
        failures += 1;
        let reply = HandshakeReply::Rejected {
            reason: "invalid or expired session token".to_owned(),
        };
        write_json_frame(&mut stream, &reply, max_frame_bytes)?;
        if failures >= MAX_AUTH_FAILURES_PER_CONNECTION {
            return Err(HostError::Authentication("probe limit exceeded".to_owned()));
        }
    };

    let _session_id = session_id;
    loop {
        let bytes = match read_frame(&mut stream, max_frame_bytes) {
            Ok(bytes) => bytes,
            Err(HostError::Io(error))
                if matches!(
                    error.kind(),
                    io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::BrokenPipe
                ) =>
            {
                break;
            }
            Err(HostError::TruncatedFrame) => break,
            Err(HostError::Io(error))
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        };
        let request: HostRequest = serde_json::from_slice(&bytes)?;
        let reply = dispatch_request(request, &state);
        let payload = serde_json::to_vec(&reply)?;
        write_frame(&mut stream, &payload, max_frame_bytes)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_deadline;
#[cfg(test)]
mod tests_effect_floor;
#[cfg(test)]
mod tests_grant_token;
