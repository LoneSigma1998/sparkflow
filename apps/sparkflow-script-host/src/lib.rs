//! Isolated Unix-domain-socket host for external scripts.
//!
//! The transport authenticates once per connection with a one-time token and
//! uses bounded length-prefixed JSON frames. Script execution is deliberately
//! kept behind this process boundary. On Unix the fallback executor places the
//! complete child tree in its own process group and kills that group on timeout.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sparkflow_core_audit::AuditLog;
use sparkflow_core_capability::{
    AuthorizationDecision, AuthorizationRequest, Capability, CapabilityBroker, EffectClass, Policy,
    Signature,
};
use sparkflow_core_protocol::SessionToken;
use sparkflow_script_runtime::{
    AlfredLimits, AlfredResponse, CancellationToken, FrameMode, PersistentJsonRpcWorker,
    ProcessSpec, RunnerConfig, ScriptProcessRunner, parse_alfred_filter,
};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;

mod client;
mod helpers;
pub use client::ScriptHostClient;
use helpers::{
    execute, now_ms, read_frame, remove_stale_socket, script_resource, unique_suffix, write_frame,
};

#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};

pub const MAX_FRAME_BYTES: usize = 1024 * 1024;
pub const MAX_OUTPUT_BYTES: usize = 256 * 1024;
pub const QUERY_TIMEOUT: Duration = Duration::from_millis(120);
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_ACTIVE_REQUESTS: usize = 8;
const MAX_WORKERS: usize = 8;
const WORKER_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
static HOST_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Error)]
pub enum HostError {
    #[error("host is supported only on Unix in this build")]
    UnsupportedPlatform,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("session authentication failed: {0}")]
    Authentication(String),
    #[error("frame exceeds {MAX_FRAME_BYTES} bytes")]
    FrameTooLarge,
    #[error("invalid frame")]
    InvalidFrame,
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("capability denied: {0}")]
    CapabilityDenied(String),
    #[error("audit error: {0}")]
    Audit(String),
    #[error("script execution failed: {0}")]
    Execution(String),
}

#[derive(Clone, Debug)]
pub struct HostConfig {
    pub parent_dir: Option<PathBuf>,
    pub max_frame_bytes: usize,
    pub max_output_bytes: usize,
    pub timeout: Duration,
}

impl Default for HostConfig {
    fn default() -> Self {
        Self {
            parent_dir: None,
            max_frame_bytes: MAX_FRAME_BYTES,
            max_output_bytes: MAX_OUTPUT_BYTES,
            timeout: QUERY_TIMEOUT,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScriptSpec {
    pub program: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub quarantined: bool,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub explicitly_allowed: bool,
}

fn default_enabled() -> bool {
    true
}

impl ScriptSpec {
    pub fn new(program: impl Into<String>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            env: BTreeMap::new(),
            query: None,
            timeout_ms: None,
            quarantined: false,
            enabled: true,
            explicitly_allowed: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScriptOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub status: Option<i32>,
    pub timed_out: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Request {
    Handshake {
        token: String,
    },
    Ping,
    RunOneshot {
        request_id: String,
        spec: ScriptSpec,
    },
    QueryAlfredFilter {
        request_id: String,
        spec: ScriptSpec,
    },
    QueryPersistentWorker {
        request_id: String,
        worker_id: String,
        spec: ScriptSpec,
    },
    Cancel {
        request_id: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Response {
    Handshake {
        accepted: bool,
        error: Option<String>,
    },
    Pong,
    Result {
        request_id: String,
        output: ScriptOutput,
        alfred: Option<Value>,
    },
    Cancelled {
        request_id: String,
    },
    Error {
        request_id: Option<String>,
        message: String,
    },
}

struct WorkerEntry {
    worker: PersistentJsonRpcWorker,
    fingerprint: String,
    last_used: Instant,
}

struct HostState {
    broker: CapabilityBroker,
    audit: AuditLog,
    workers: BTreeMap<String, WorkerEntry>,
    active_requests: BTreeMap<String, CancellationToken>,
}

pub struct ScriptHostServer {
    #[cfg(unix)]
    listener: UnixListener,
    socket_path: PathBuf,
    token: SessionToken,
    config: HostConfig,
    state: Arc<Mutex<HostState>>,
}

impl ScriptHostServer {
    /// Binds a private socket and returns the plaintext token exactly once.
    /// The caller should pass the token to the child process through a pipe or
    /// inherited launch argument, then erase its own copy after connecting.
    #[cfg(unix)]
    pub fn bind(config: HostConfig) -> Result<(Self, String), HostError> {
        if config.max_frame_bytes == 0 || config.max_frame_bytes > MAX_FRAME_BYTES {
            return Err(HostError::Protocol("invalid frame limit".into()));
        }
        if config.max_output_bytes == 0 {
            return Err(HostError::Protocol("invalid output limit".into()));
        }
        let parent = config.parent_dir.clone().unwrap_or_else(|| {
            std::env::temp_dir().join(format!(
                "sfsh-{}-{}",
                std::process::id(),
                (unique_suffix() as u64).wrapping_add(HOST_COUNTER.fetch_add(1, Ordering::Relaxed))
            ))
        });
        if parent.exists() {
            let metadata = fs::symlink_metadata(&parent)?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(HostError::Protocol(
                    "socket parent must be a real directory".into(),
                ));
            }
            #[cfg(unix)]
            // SAFETY: geteuid only reads the current process credentials.
            if metadata.uid() != unsafe { libc::geteuid() } {
                return Err(HostError::Protocol("socket parent owner mismatch".into()));
            }
        }
        fs::create_dir_all(&parent)?;
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700))?;
        let socket_path = parent.join("host.sock");
        remove_stale_socket(&socket_path)?;
        let listener = UnixListener::bind(&socket_path)?;
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))?;
        let (token_text, token) = SessionToken::generate()
            .map_err(|error| HostError::Authentication(error.to_string()))?;
        let mut broker = CapabilityBroker::new(
            Signature {
                signer: "sparkflow-script-host".into(),
                algorithm: "internal".into(),
                value: "local".into(),
            },
            Policy {
                version: "1".into(),
                allow_pure: true,
                allow_reversible: false,
                sensitive_capabilities: Vec::new(),
            },
        );
        broker.register_capability(Capability {
            name: "script.execute".into(),
            parameters: Value::Null,
        });
        let audit =
            AuditLog::open_in_memory().map_err(|error| HostError::Audit(error.to_string()))?;
        Ok((
            Self {
                listener,
                socket_path,
                token,
                config,
                state: Arc::new(Mutex::new(HostState {
                    broker,
                    audit,
                    workers: BTreeMap::new(),
                    active_requests: BTreeMap::new(),
                })),
            },
            token_text,
        ))
    }

    #[cfg(not(unix))]
    pub fn bind(_config: HostConfig) -> Result<(Self, String), HostError> {
        Err(HostError::UnsupportedPlatform)
    }

    pub fn new(config: HostConfig) -> Result<(Self, String), HostError> {
        Self::bind(config)
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }
    /// Accepts authenticated clients until the listener is closed. Invalid
    /// probes are dropped and the loop continues, preventing one bad client
    /// from becoming a denial of service for the real client.
    #[cfg(unix)]
    pub fn serve(&self) -> Result<(), HostError> {
        loop {
            let (stream, _) = self.listener.accept()?;
            if let Err(error) = self.handle_connection(stream)
                && matches!(error, HostError::Authentication(_))
            {
                continue;
            }
        }
    }

    #[cfg(unix)]
    pub fn serve_once(&self) -> Result<(), HostError> {
        let (stream, _) = self.listener.accept()?;
        self.handle_connection(stream)
    }

    #[cfg(unix)]
    fn handle_connection(&self, mut stream: UnixStream) -> Result<(), HostError> {
        stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
        let request: Request = read_frame(&mut stream, self.config.max_frame_bytes)?;
        let Request::Handshake { token } = request else {
            return Err(HostError::Authentication("handshake required".into()));
        };
        let bytes =
            hex::decode(token).map_err(|_| HostError::Authentication("malformed token".into()))?;
        self.token
            .consume(&bytes)
            .map_err(|error| HostError::Authentication(error.to_string()))?;
        write_frame(
            &mut stream,
            self.config.max_frame_bytes,
            &Response::Handshake {
                accepted: true,
                error: None,
            },
        )?;
        stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
        stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;
        let writer = Arc::new(Mutex::new(stream.try_clone()?));
        std::thread::scope(|scope| -> Result<(), HostError> {
            loop {
                let request = match read_frame::<Request>(&mut stream, self.config.max_frame_bytes)
                {
                    Ok(request) => request,
                    Err(HostError::Io(error))
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        break;
                    }
                    Err(error) => return Err(error),
                };
                if let Request::Cancel { request_id } = request {
                    let _ = self.cancel(request_id);
                    continue;
                }
                let writer = Arc::clone(&writer);
                let max_frame = self.config.max_frame_bytes;
                scope.spawn(move || {
                    let response = self.dispatch(request);
                    if let Ok(mut output) = writer.lock() {
                        let _ = write_frame(&mut *output, max_frame, &response);
                    }
                });
            }
            Ok(())
        })?;
        self.cancel_all();
        Ok(())
    }

    fn dispatch(&self, request: Request) -> Response {
        match request {
            Request::Ping => Response::Pong,
            Request::Handshake { .. } => Response::Error {
                request_id: None,
                message: "handshake already completed".into(),
            },
            Request::Cancel { request_id } => self.cancel(request_id),
            Request::RunOneshot { request_id, spec } => self.run(request_id, spec, false),
            Request::QueryAlfredFilter { request_id, spec } => self.run(request_id, spec, true),
            Request::QueryPersistentWorker {
                request_id,
                worker_id,
                spec,
            } => self.run_persistent(request_id, worker_id, spec),
        }
    }

    fn run(&self, request_id: String, spec: ScriptSpec, alfred: bool) -> Response {
        if request_id.trim().is_empty() {
            return Response::Error {
                request_id: Some(request_id),
                message: "request id is required".into(),
            };
        }
        if let Err(error) = self.authorize(&spec) {
            return Response::Error {
                request_id: Some(request_id),
                message: error.to_string(),
            };
        }
        let token = match self.begin_request(&request_id) {
            Ok(token) => token,
            Err(response) => return response,
        };
        let output = match execute(
            &spec,
            self.config.timeout,
            self.config.max_output_bytes,
            Some(&token),
        ) {
            Ok(output) => output,
            Err(error) => {
                self.end_request(&request_id);
                return Response::Error {
                    request_id: Some(request_id),
                    message: error.to_string(),
                };
            }
        };
        self.end_request(&request_id);
        let parsed = if alfred {
            match parse_alfred_filter(&output.stdout, AlfredLimits::default()) {
                Ok(response) => serde_json::to_value(response).ok(),
                Err(error) => {
                    return Response::Error {
                        request_id: Some(request_id),
                        message: error.to_string(),
                    };
                }
            }
        } else {
            None
        };
        let audit_payload = serde_json::json!({"request_id": request_id, "program": spec.program, "timed_out": output.timed_out, "status": output.status});
        if let Ok(state) = self.state.lock() {
            let _ = state.audit.append("script_execution", &audit_payload);
        }
        Response::Result {
            request_id,
            output,
            alfred: parsed,
        }
    }

    fn run_persistent(&self, request_id: String, worker_id: String, spec: ScriptSpec) -> Response {
        if request_id.trim().is_empty() || worker_id.trim().is_empty() {
            return Response::Error {
                request_id: Some(request_id),
                message: "request and worker ids are required".into(),
            };
        }
        if let Err(error) = self.authorize(&spec) {
            return Response::Error {
                request_id: Some(request_id),
                message: error.to_string(),
            };
        }
        let token = match self.begin_request(&request_id) {
            Ok(token) => token,
            Err(response) => return response,
        };
        let fingerprint = match serde_json::to_string(&(&spec.program, &spec.args, &spec.env)) {
            Ok(value) => value,
            Err(error) => {
                self.end_request(&request_id);
                return Response::Error {
                    request_id: Some(request_id),
                    message: error.to_string(),
                };
            }
        };
        let worker = match self.take_worker(&worker_id, &fingerprint) {
            Ok(Some(worker)) => worker,
            Ok(None) => match PersistentJsonRpcWorker::spawn_with_env(
                &spec.program,
                &spec.args,
                FrameMode::Ndjson,
                self.config.max_frame_bytes,
                &spec.env,
            ) {
                Ok(worker) => worker,
                Err(error) => {
                    self.end_request(&request_id);
                    return Response::Error {
                        request_id: Some(request_id),
                        message: error.to_string(),
                    };
                }
            },
            Err(error) => {
                self.end_request(&request_id);
                return Response::Error {
                    request_id: Some(request_id),
                    message: error,
                };
            }
        };
        let params = serde_json::json!({ "query": spec.query, "args": spec.args });
        let result = worker.query_with_cancellation::<Value, Value>(
            "query",
            params,
            self.config.timeout,
            Some(&token),
        );
        self.end_request(&request_id);
        let value = match result {
            Ok(value) => value,
            Err(error) => {
                worker.terminate();
                return Response::Error {
                    request_id: Some(request_id),
                    message: error.to_string(),
                };
            }
        };
        let stdout = match serde_json::to_vec(&value) {
            Ok(bytes) => bytes,
            Err(error) => {
                return Response::Error {
                    request_id: Some(request_id),
                    message: error.to_string(),
                };
            }
        };
        self.return_worker(worker_id.clone(), fingerprint, worker);
        if let Ok(state) = self.state.lock() {
            let audit_payload =
                serde_json::json!({"request_id": request_id, "worker_id": worker_id});
            let _ = state.audit.append("script_worker_query", &audit_payload);
        }
        Response::Result {
            request_id,
            output: ScriptOutput {
                stdout,
                stderr: Vec::new(),
                status: Some(0),
                timed_out: false,
            },
            alfred: Some(value),
        }
    }

    fn take_worker(
        &self,
        worker_id: &str,
        fingerprint: &str,
    ) -> Result<Option<PersistentJsonRpcWorker>, String> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| "host state lock poisoned".to_owned())?;
        state
            .workers
            .retain(|_, entry| entry.last_used.elapsed() <= WORKER_IDLE_TIMEOUT);
        Ok(state.workers.remove(worker_id).and_then(|entry| {
            if entry.fingerprint == fingerprint {
                Some(entry.worker)
            } else {
                drop(entry.worker);
                None
            }
        }))
    }

    fn return_worker(
        &self,
        worker_id: String,
        fingerprint: String,
        worker: PersistentJsonRpcWorker,
    ) {
        if let Ok(mut state) = self.state.lock() {
            state
                .workers
                .retain(|_, entry| entry.last_used.elapsed() <= WORKER_IDLE_TIMEOUT);
            if state.workers.len() < MAX_WORKERS {
                state.workers.insert(
                    worker_id,
                    WorkerEntry {
                        worker,
                        fingerprint,
                        last_used: Instant::now(),
                    },
                );
            }
        }
    }

    fn authorize(&self, spec: &ScriptSpec) -> Result<(), HostError> {
        if spec.quarantined || !spec.enabled || spec.explicitly_allowed {
            return Err(HostError::CapabilityDenied(
                "client trust claims cannot change host policy".into(),
            ));
        }
        let resource = script_resource(&spec.program)?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| HostError::Protocol("host state lock poisoned".into()))?;
        let request = AuthorizationRequest {
            capability: Capability {
                name: "script.execute".into(),
                parameters: Value::Null,
            },
            resource,
            effect: EffectClass::Reversible,
            sensitive: false,
            batch: false,
            cross_boundary_write: false,
            workflow_hash: "script-host".into(),
            dependency_lock_hash: "local".into(),
            signer: "sparkflow-script-host".into(),
            policy_version: "1".into(),
        };
        state
            .broker
            .grant_allow_once_for("internal-script", &request)
            .map_err(|error| HostError::CapabilityDenied(error.to_string()))?;
        match state
            .broker
            .authorize("internal-script", &request, now_ms())
        {
            AuthorizationDecision::Allowed => Ok(()),
            decision => Err(HostError::CapabilityDenied(format!("{decision:?}"))),
        }
    }

    fn begin_request(&self, request_id: &str) -> Result<CancellationToken, Response> {
        let mut state = self.state.lock().map_err(|_| Response::Error {
            request_id: Some(request_id.to_owned()),
            message: "host state lock poisoned".into(),
        })?;
        if state.active_requests.len() >= MAX_ACTIVE_REQUESTS
            || state.active_requests.contains_key(request_id)
        {
            return Err(Response::Error {
                request_id: Some(request_id.to_owned()),
                message: "active request limit reached or duplicate request id".into(),
            });
        }
        let token = CancellationToken::new();
        state
            .active_requests
            .insert(request_id.to_owned(), token.clone());
        Ok(token)
    }

    fn end_request(&self, request_id: &str) {
        if let Ok(mut state) = self.state.lock() {
            state.active_requests.remove(request_id);
        }
    }

    fn cancel(&self, request_id: String) -> Response {
        let found = self
            .state
            .lock()
            .ok()
            .and_then(|state| state.active_requests.get(&request_id).cloned())
            .map(|token| token.cancel())
            .is_some();
        Response::Cancelled {
            request_id: if found {
                request_id
            } else {
                format!("unknown:{request_id}")
            },
        }
    }

    fn cancel_all(&self) {
        if let Ok(state) = self.state.lock() {
            for token in state.active_requests.values() {
                token.cancel();
            }
        }
    }
}

#[cfg(unix)]
impl Drop for ScriptHostServer {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.socket_path);
        if self
            .socket_path
            .file_name()
            .is_some_and(|name| name == "host.sock")
            && let Some(parent) = self.socket_path.parent()
            && parent
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("sfsh-"))
        {
            let _ = fs::remove_dir(parent);
        }
    }
}

#[cfg(not(unix))]
impl ScriptHostServer {
    pub fn serve(&self) -> Result<(), HostError> {
        Err(HostError::UnsupportedPlatform)
    }
}
