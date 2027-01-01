//! Authenticated local host for isolated Sparkflow WASM plugins.
//!
//! The transport is deliberately a small, bounded JSON protocol over a private
//! Unix domain socket.  The process owns the socket and runtime state, so the
//! trusted bar never loads a WASM engine or accepts unauthenticated localhost
//! traffic.

use serde::{Deserialize, Serialize};
#[cfg(unix)]
use sparkflow_core_audit::AuditLog;
#[cfg(unix)]
use sparkflow_core_capability::CapabilityBroker;
use sparkflow_core_capability::EffectClass as CoreEffectClass;
use sparkflow_core_protocol::SessionToken;
use sparkflow_plugin_sdk::{
    ExecutionEvent, ExecutionRequest, PluginManifest, QueryItem, QueryRequest,
};
use sparkflow_wasm_runtime::WasmEngine;
#[cfg(unix)]
use sparkflow_wasm_runtime::{EngineConfig, PoolConfig, WorkerPool};
#[cfg(unix)]
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, atomic::AtomicUsize};
use std::time::Duration;

mod helpers;
mod transport;
#[cfg(unix)]
use helpers::{SessionCredential, generate_session, unix_now_ms};
use std::thread;
use thiserror::Error;
use transport::UnixStreamCompat;
#[cfg(unix)]
use transport::bind_listener;
use transport::{decode_token, prepare_socket_parent, read_frame, write_frame};
#[cfg(unix)]
use transport::{read_json_frame, write_json_frame};

/// The query deadline required by the warm-path contract.
pub const QUERY_TIMEOUT: Duration = Duration::from_millis(120);
/// Handshake I/O is short enough to reject probes without tying up a worker.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);
/// A frame is checked before allocation. This also bounds a malicious probe.
pub const DEFAULT_MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
#[cfg(unix)]
const MAX_AUTH_FAILURES_PER_CONNECTION: usize = 4;
#[cfg(unix)]
const MAX_CONNECTIONS: usize = 32;
#[cfg(unix)]
const MAX_PLUGINS: usize = 128;
#[cfg(unix)]
const MAX_AUDIT_ENTRIES: usize = 4096;
#[cfg(unix)]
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

#[cfg(unix)]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Handshake {
    Hello { token: Vec<u8>, session_id: Vec<u8> },
}

#[cfg(unix)]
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
    },
    Query {
        plugin_id: String,
        request: QueryRequest,
    },
    Invoke {
        plugin_id: String,
        request: ExecutionRequest,
        grant_id: Option<String>,
        effect: CoreEffectClass,
        sensitive: bool,
        batch: bool,
        cross_boundary_write: bool,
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

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityAuthorization {
    pub grant_id: Option<String>,
    pub effect: CoreEffectClass,
    pub sensitive: bool,
    pub batch: bool,
    pub cross_boundary_write: bool,
}

#[cfg(unix)]
#[derive(Debug)]
struct HostState {
    pool: WorkerPool,
    engine_config: EngineConfig,
    plugins: HashMap<String, RegisteredPlugin>,
    latest_query: HashMap<String, u64>,
    brokers: HashMap<String, CapabilityBroker>,
    audit: AuditLog,
    session: Option<SessionCredential>,
    audit_entries: usize,
}

#[cfg(unix)]
#[derive(Debug)]
struct RegisteredPlugin {
    wasm: Vec<u8>,
    manifest: PluginManifest,
}

#[cfg(not(unix))]
#[derive(Debug)]
struct HostState;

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
    stop: Arc<std::sync::atomic::AtomicBool>,
}

impl WasmHostServerHandle {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn stop(mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        #[cfg(unix)]
        let _ = std::os::unix::net::UnixStream::connect(&self.path);
        let _ = std::fs::remove_file(&self.path);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl Drop for WasmHostServerHandle {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        #[cfg(unix)]
        let _ = std::os::unix::net::UnixStream::connect(&self.path);
        let _ = std::fs::remove_file(&self.path);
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
        #[cfg(not(unix))]
        let _ = engine;
        #[cfg(unix)]
        let audit =
            AuditLog::open_in_memory().map_err(|error| HostError::Runtime(error.to_string()))?;
        #[cfg(unix)]
        let engine_config = engine.config().clone();
        #[cfg(unix)]
        let pool = WorkerPool::new(engine_config.clone(), PoolConfig::default())
            .map_err(|error| HostError::Runtime(error.to_string()))?;
        #[cfg(unix)]
        let state = HostState {
            pool,
            engine_config,
            plugins: HashMap::new(),
            latest_query: HashMap::new(),
            brokers: HashMap::new(),
            audit,
            session: None,
            audit_entries: 0,
        };
        #[cfg(not(unix))]
        let state = HostState;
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

    pub fn start(&self) -> Result<WasmHostServerHandle, HostError> {
        #[cfg(unix)]
        let listener = bind_listener(&self.path)?;
        #[cfg(not(unix))]
        let path = self.path.clone();
        let max_frame_bytes = self.max_frame_bytes;
        let token = Arc::clone(&self.token);
        let state = Arc::clone(&self.state);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let path_for_cleanup = self.path.clone();
        let active_connections = Arc::new(AtomicUsize::new(0));
        let worker_connections = Arc::clone(&active_connections);
        let join = thread::Builder::new()
            .name("sparkflow-wasm-host".to_owned())
            .spawn(move || {
                #[cfg(unix)]
                let result = accept_loop(
                    listener,
                    max_frame_bytes,
                    token,
                    state,
                    worker_stop,
                    worker_connections,
                );
                #[cfg(not(unix))]
                let result = accept_loop(
                    &path,
                    max_frame_bytes,
                    token,
                    state,
                    worker_stop,
                    worker_connections,
                );
                let _ = std::fs::remove_file(&path_for_cleanup);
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
        #[cfg(unix)]
        let listener = bind_listener(&self.path)?;
        #[cfg(unix)]
        let result = accept_loop(
            listener,
            self.max_frame_bytes,
            Arc::clone(&self.token),
            Arc::clone(&self.state),
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
            Arc::new(AtomicUsize::new(0)),
        );
        #[cfg(not(unix))]
        let result = accept_loop(
            &self.path,
            self.max_frame_bytes,
            Arc::clone(&self.token),
            Arc::clone(&self.state),
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
            Arc::new(AtomicUsize::new(0)),
        );
        let _ = std::fs::remove_file(&self.path);
        result
    }
}

#[derive(Debug)]
pub struct WasmHostClient {
    path: PathBuf,
    token: Vec<u8>,
    session_id: Vec<u8>,
    max_frame_bytes: usize,
    stream: Option<UnixStreamCompat>,
    next_sequence: u64,
    retry_limit: usize,
}

impl WasmHostClient {
    pub fn connect(path: impl Into<PathBuf>, token: &str) -> Result<Self, HostError> {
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
        client.reconnect(true)?;
        Ok(client)
    }

    pub fn with_retry_limit(mut self, retry_limit: usize) -> Self {
        self.retry_limit = retry_limit.min(16);
        self
    }

    pub fn ping(&mut self) -> Result<(), HostError> {
        match self.request(HostRequest::Ping)? {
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
        match self.request(HostRequest::Register {
            plugin_id: plugin_id.into(),
            wasm,
            manifest,
        })? {
            HostReply::Registered => Ok(()),
            HostReply::Error { message } => Err(HostError::Runtime(message)),
            _ => Err(HostError::Runtime("unexpected register reply".to_owned())),
        }
    }

    pub fn query(
        &mut self,
        plugin_id: impl Into<String>,
        mut request: QueryRequest,
    ) -> Result<Vec<QueryItem>, HostError> {
        self.next_sequence = self.next_sequence.saturating_add(1);
        request.sequence = self.next_sequence;
        match self.request(HostRequest::Query {
            plugin_id: plugin_id.into(),
            request,
        })? {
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

    pub fn invoke_with_authorization(
        &mut self,
        plugin_id: impl Into<String>,
        request: ExecutionRequest,
        authorization: CapabilityAuthorization,
    ) -> Result<Vec<ExecutionEvent>, HostError> {
        match self.request(HostRequest::Invoke {
            plugin_id: plugin_id.into(),
            request,
            grant_id: authorization.grant_id,
            effect: authorization.effect,
            sensitive: authorization.sensitive,
            batch: authorization.batch,
            cross_boundary_write: authorization.cross_boundary_write,
        })? {
            HostReply::Invoke { events } => Ok(events),
            HostReply::Error { message } => Err(HostError::Runtime(message)),
            _ => Err(HostError::Runtime("unexpected invoke reply".to_owned())),
        }
    }

    fn request(&mut self, request: HostRequest) -> Result<HostReply, HostError> {
        let payload = serde_json::to_vec(&request)?;
        let mut last_error = None;
        for attempt in 0..=self.retry_limit {
            if let Err(error) = self.ensure_connected() {
                last_error = Some(error);
            } else if let Some(stream) = self.stream.as_mut() {
                let result = write_frame(stream, &payload, self.max_frame_bytes)
                    .and_then(|()| read_frame(stream, self.max_frame_bytes))
                    .and_then(|bytes| serde_json::from_slice(&bytes).map_err(HostError::Json));
                match result {
                    Ok(reply) => return Ok(reply),
                    Err(error) => {
                        self.stream = None;
                        last_error = Some(error);
                    }
                }
            }
            if attempt < self.retry_limit {
                let delay_ms = 10_u64.saturating_mul(1_u64 << attempt.min(6));
                thread::sleep(Duration::from_millis(delay_ms));
                let _ = self.reconnect(false);
            }
        }
        Err(last_error.unwrap_or_else(|| HostError::Io(io::Error::other("request failed"))))
    }

    fn ensure_connected(&mut self) -> Result<(), HostError> {
        if self.stream.is_none() {
            self.reconnect(false)?;
        }
        Ok(())
    }

    fn reconnect(&mut self, initial: bool) -> Result<(), HostError> {
        #[cfg(unix)]
        {
            let stream = std::os::unix::net::UnixStream::connect(&self.path)?;
            stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
            stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;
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
            let mut compat = UnixStreamCompat::Unix(stream);
            write_json_frame(&mut compat, &hello, self.max_frame_bytes)?;
            let reply: HandshakeReply = read_json_frame(&mut compat, self.max_frame_bytes)?;
            match reply {
                HandshakeReply::Accepted { session_id } => {
                    self.session_id = session_id;
                    let UnixStreamCompat::Unix(stream) = &compat;
                    stream.set_read_timeout(Some(CONNECTION_IO_TIMEOUT))?;
                    stream.set_write_timeout(Some(CONNECTION_IO_TIMEOUT))?;
                    self.stream = Some(compat);
                    Ok(())
                }
                HandshakeReply::Rejected { reason } => Err(HostError::Authentication(reason)),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (initial, &self.path, &self.token, &self.session_id);
            let _ = UnixStreamCompat::NamedPipeUnsupported;
            Err(HostError::UnsupportedPlatform)
        }
    }
}

#[cfg(unix)]
fn accept_loop(
    listener: std::os::unix::net::UnixListener,
    max_frame_bytes: usize,
    token: Arc<SessionToken>,
    state: Arc<Mutex<HostState>>,
    stop: Arc<std::sync::atomic::AtomicBool>,
    active_connections: Arc<AtomicUsize>,
) -> Result<(), HostError> {
    loop {
        if stop.load(std::sync::atomic::Ordering::Acquire) {
            return Ok(());
        }
        match listener.accept() {
            Ok((stream, _)) => {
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
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        }
    }
}

#[cfg(not(unix))]
fn accept_loop(
    _path: &Path,
    _max_frame_bytes: usize,
    _token: Arc<SessionToken>,
    _state: Arc<Mutex<HostState>>,
    _stop: Arc<std::sync::atomic::AtomicBool>,
    _active_connections: Arc<AtomicUsize>,
) -> Result<(), HostError> {
    Err(HostError::UnsupportedPlatform)
}

#[cfg(unix)]
fn handle_connection(
    stream: std::os::unix::net::UnixStream,
    max_frame_bytes: usize,
    token: Arc<SessionToken>,
    state: Arc<Mutex<HostState>>,
) -> Result<(), HostError> {
    stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;
    let mut failures = 0;
    let session_id = loop {
        let handshake: Handshake = read_json_frame(
            &mut UnixStreamCompat::Unix(stream.try_clone()?),
            max_frame_bytes,
        )?;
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
                state
                    .lock()
                    .map_err(|_| HostError::StateUnavailable)?
                    .session = Some(generated.1.clone());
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
            write_json_frame(
                &mut UnixStreamCompat::Unix(stream.try_clone()?),
                &reply,
                max_frame_bytes,
            )?;
            stream.set_read_timeout(Some(CONNECTION_IO_TIMEOUT))?;
            stream.set_write_timeout(Some(CONNECTION_IO_TIMEOUT))?;
            break id;
        }
        failures += 1;
        let reply = HandshakeReply::Rejected {
            reason: "invalid or expired session token".to_owned(),
        };
        write_json_frame(
            &mut UnixStreamCompat::Unix(stream.try_clone()?),
            &reply,
            max_frame_bytes,
        )?;
        if failures >= MAX_AUTH_FAILURES_PER_CONNECTION {
            return Err(HostError::Authentication("probe limit exceeded".to_owned()));
        }
    };

    let _session_id = session_id;
    loop {
        let bytes = match read_frame(
            &mut UnixStreamCompat::Unix(stream.try_clone()?),
            max_frame_bytes,
        ) {
            Ok(bytes) => bytes,
            Err(HostError::Io(error))
                if matches!(
                    error.kind(),
                    io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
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
        write_frame(
            &mut UnixStreamCompat::Unix(stream.try_clone()?),
            &payload,
            max_frame_bytes,
        )?;
    }
    Ok(())
}

#[cfg(unix)]
mod dispatch;
#[cfg(unix)]
use dispatch::dispatch_request;

#[cfg(test)]
mod tests;
