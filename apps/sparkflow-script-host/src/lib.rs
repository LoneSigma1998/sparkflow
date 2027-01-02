//! Isolated Unix-domain-socket host for external scripts.
//!
//! The transport authenticates once per connection with a one-time token and
//! uses bounded length-prefixed JSON frames. Script execution is strictly
//! separated into read-only pure queries (`QueryAlfredFilter` / explicit
//! `effect = "pure"` + `request_mode = "query"`) and explicitly authorized
//! non-pure executions requiring a valid pre-registered grant or HMAC-signed
//! Core grant token. Request deadlines start at request receipt before trust
//! verification, hashing, and spawn.

use serde::{Deserialize, Serialize};
#[cfg(unix)]
use serde_json::Value;
#[cfg(unix)]
use sparkflow_core_audit::AuditLog;
#[cfg(unix)]
use sparkflow_core_capability::CapabilityBroker;
use sparkflow_core_capability::EffectClass;
#[cfg(unix)]
use sparkflow_core_protocol::SessionToken;
use sparkflow_script_runtime::default_controlled_path;
#[cfg(unix)]
use sparkflow_script_runtime::{
    AlfredLimits, AlfredResponse, CancellationToken, FrameMode, PersistentJsonRpcWorker,
    PersistentWorkerConfig, ProcessSpec, RunnerConfig, ScriptProcessRunner, parse_alfred_filter,
};
use std::collections::BTreeMap;
#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(unix)]
use std::sync::{Arc, Mutex};
use std::time::Duration;
#[cfg(unix)]
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;

#[cfg(unix)]
mod auth;
mod client;
mod grant_token;
#[cfg(unix)]
mod helpers;
#[cfg(unix)]
mod sha256;
#[cfg(unix)]
mod trust;

pub use client::ScriptHostClient;
#[cfg(unix)]
pub use grant_token::build_core_grant_claims;
#[cfg(unix)]
use grant_token::verify_core_grant_token;
pub use grant_token::{
    CoreGrantClaims, CoreGrantToken, MAX_CORE_GRANT_TTL_MS, derive_grant_mac_key,
    sign_core_grant_token,
};
#[cfg(unix)]
use helpers::{
    execute, now_ms, read_frame, read_request_frame, remove_stale_socket, unique_suffix,
    write_frame,
};
#[cfg(unix)]
pub use trust::{
    AuthorizedExecutionSpec, DEFAULT_LOCAL_SIGNER, DEFAULT_POLICY_VERSION,
    SCRIPT_EXECUTE_CAPABILITY, build_authorized_execution_spec,
    build_authorized_execution_spec_with_path, build_script_authorization_request,
    build_script_trust_binding, resolve_controlled_program,
};
#[cfg(unix)]
use trust::{
    broker_for_binding, build_authorized_execution_spec_for_effect, trust_binding_from_request,
};

#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};

pub const MAX_FRAME_BYTES: usize = 1024 * 1024;
pub const MAX_OUTPUT_BYTES: usize = 256 * 1024;
pub const QUERY_TIMEOUT: Duration = Duration::from_millis(120);
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);
pub const AUTHORIZATION_DENIED_CODE: &str = "authorization_denied";
pub const TIMEOUT_ERROR_CODE: &str = "timeout";
#[cfg(unix)]
const MAX_ACTIVE_REQUESTS: usize = 8;
#[cfg(unix)]
const MAX_WORKERS: usize = 8;
#[cfg(unix)]
const MAX_GRANTS: usize = 256;
#[cfg(unix)]
const WORKER_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
#[cfg(unix)]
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestMode {
    Query,
    Execute,
}

#[derive(Clone, Debug)]
pub struct HostConfig {
    pub parent_dir: Option<PathBuf>,
    pub max_frame_bytes: usize,
    pub max_output_bytes: usize,
    pub timeout: Duration,
    pub controlled_path: String,
}

impl Default for HostConfig {
    fn default() -> Self {
        Self {
            parent_dir: None,
            max_frame_bytes: MAX_FRAME_BYTES,
            max_output_bytes: MAX_OUTPUT_BYTES,
            timeout: QUERY_TIMEOUT,
            controlled_path: default_controlled_path(),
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
    #[serde(default)]
    pub dependency_lock_hash: Option<String>,
    #[serde(default)]
    pub signer: Option<String>,
    #[serde(default)]
    pub policy_version: Option<String>,
    #[serde(default)]
    pub grant_id: Option<String>,
    #[serde(default)]
    pub effect: Option<EffectClass>,
    #[serde(default)]
    pub request_mode: Option<RequestMode>,
    #[serde(default)]
    pub sensitive: bool,
    #[serde(default)]
    pub batch: bool,
    #[serde(default)]
    pub cross_boundary_write: bool,
    #[serde(default)]
    pub grant_token: Option<CoreGrantToken>,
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
            dependency_lock_hash: None,
            signer: None,
            policy_version: None,
            grant_id: None,
            effect: None,
            request_mode: None,
            sensitive: false,
            batch: false,
            cross_boundary_write: false,
            grant_token: None,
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

#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EndpointKind {
    AlfredQuery,
    PersistentWorker,
    OneshotExecute,
}

#[cfg(unix)]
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

#[cfg(unix)]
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
        #[serde(default)]
        denied: bool,
    },
}

#[cfg(unix)]
impl Response {
    fn error(request_id: Option<String>, message: impl Into<String>) -> Self {
        Self::Error {
            request_id,
            message: message.into(),
            code: None,
            denied: false,
        }
    }

    fn authorization_denied(request_id: Option<String>, message: impl Into<String>) -> Self {
        Self::Error {
            request_id,
            message: message.into(),
            code: Some(AUTHORIZATION_DENIED_CODE.to_owned()),
            denied: true,
        }
    }

    fn timeout(request_id: Option<String>, message: impl Into<String>) -> Self {
        Self::Error {
            request_id,
            message: message.into(),
            code: Some(TIMEOUT_ERROR_CODE.to_owned()),
            denied: false,
        }
    }

    fn from_host_error(request_id: Option<String>, error: HostError) -> Self {
        match error {
            HostError::CapabilityDenied(_) => {
                Self::authorization_denied(request_id, error.to_string())
            }
            other => Self::error(request_id, other.to_string()),
        }
    }
}

#[cfg(unix)]
struct WorkerEntry {
    worker: PersistentJsonRpcWorker,
    fingerprint: String,
    last_used: Instant,
}

#[cfg(unix)]
struct HostState {
    grant_brokers: BTreeMap<String, CapabilityBroker>,
    used_nonces: BTreeMap<String, u64>,
    audit: AuditLog,
    workers: BTreeMap<String, WorkerEntry>,
    active_requests: BTreeMap<String, CancellationToken>,
}

#[cfg(unix)]
struct CancelAllGuard<'a>(&'a ScriptHostServer);

#[cfg(unix)]
impl Drop for CancelAllGuard<'_> {
    fn drop(&mut self) {
        self.0.cancel_all();
    }
}

pub struct ScriptHostServer {
    #[cfg(unix)]
    listener: UnixListener,
    socket_path: PathBuf,
    #[cfg(unix)]
    token: SessionToken,
    #[cfg(unix)]
    grant_mac_key: [u8; 32],
    #[cfg(unix)]
    config: HostConfig,
    #[cfg(unix)]
    state: Arc<Mutex<HostState>>,
    #[cfg(unix)]
    active_slots: AtomicU64,
    #[cfg(unix)]
    shutdown: Arc<AtomicBool>,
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
        if config.controlled_path.trim().is_empty() {
            return Err(HostError::Protocol(
                "controlled_path must not be empty".into(),
            ));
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
        let grant_mac_key = derive_grant_mac_key(&token_text)?;
        let audit =
            AuditLog::open_in_memory().map_err(|error| HostError::Audit(error.to_string()))?;
        Ok((
            Self {
                listener,
                socket_path,
                token,
                grant_mac_key,
                config,
                state: Arc::new(Mutex::new(HostState {
                    grant_brokers: BTreeMap::new(),
                    used_nonces: BTreeMap::new(),
                    audit,
                    workers: BTreeMap::new(),
                    active_requests: BTreeMap::new(),
                })),
                active_slots: AtomicU64::new(0),
                shutdown: Arc::new(AtomicBool::new(false)),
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

    /// Signals the host to stop accepting requests, immediately cancels every
    /// active child process group and persistent worker, and wakes `serve()`.
    #[cfg(unix)]
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        self.cancel_all();
        // Wake a blocking `listener.accept()` cleanly if running.
        let _ = UnixStream::connect(&self.socket_path);
    }

    /// Accepts authenticated clients until shutdown or listener error. Invalid
    /// probes are dropped and the loop continues, preventing one bad client
    /// from becoming a denial of service for the real client.
    #[cfg(unix)]
    pub fn serve(&self) -> Result<(), HostError> {
        while !self.shutdown.load(Ordering::Acquire) {
            let (stream, _) = self.listener.accept()?;
            if self.shutdown.load(Ordering::Acquire) {
                break;
            }
            if let Err(error) = self.handle_connection(stream)
                && matches!(error, HostError::Authentication(_))
            {
                continue;
            }
        }
        self.cancel_all();
        Ok(())
    }

    #[cfg(unix)]
    pub fn serve_once(&self) -> Result<(), HostError> {
        let (stream, _) = self.listener.accept()?;
        if self.shutdown.load(Ordering::Acquire) {
            self.cancel_all();
            return Ok(());
        }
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
            // Dropped when the read loop exits (EOF, reset, shutdown, or error),
            // BEFORE `std::thread::scope` joins worker threads, so active child
            // process groups are immediately SIGKILLed and reaped before exit.
            let _cancel_on_exit = CancelAllGuard(self);
            while let Some(request) =
                read_request_frame(&mut stream, self.config.max_frame_bytes, &self.shutdown)?
            {
                let request_started = Instant::now();
                if let Request::Cancel { request_id } = request {
                    let _ = self.cancel(request_id);
                    continue;
                }
                if !self.try_acquire_slot() {
                    let request_id = match &request {
                        Request::RunOneshot { request_id, .. }
                        | Request::QueryAlfredFilter { request_id, .. }
                        | Request::QueryPersistentWorker { request_id, .. } => {
                            Some(request_id.clone())
                        }
                        Request::Ping | Request::Handshake { .. } | Request::Cancel { .. } => None,
                    };
                    let response = Response::error(request_id, "active request limit reached");
                    let mut output = writer
                        .lock()
                        .map_err(|_| HostError::Protocol("response writer lock poisoned".into()))?;
                    write_frame(&mut *output, self.config.max_frame_bytes, &response)?;
                    continue;
                }
                let writer = Arc::clone(&writer);
                let max_frame = self.config.max_frame_bytes;
                scope.spawn(move || {
                    let response = self.dispatch(request, request_started);
                    if let Ok(mut output) = writer.lock() {
                        let _ = write_frame(&mut *output, max_frame, &response);
                    }
                    self.release_slot();
                });
            }
            Ok(())
        })?;
        Ok(())
    }

    #[cfg(unix)]
    fn try_acquire_slot(&self) -> bool {
        loop {
            let current = self.active_slots.load(Ordering::Acquire);
            if current >= MAX_ACTIVE_REQUESTS as u64 {
                return false;
            }
            if self
                .active_slots
                .compare_exchange(current, current + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return true;
            }
        }
    }

    #[cfg(unix)]
    fn release_slot(&self) {
        self.active_slots.fetch_sub(1, Ordering::AcqRel);
    }

    #[cfg(unix)]
    fn dispatch(&self, request: Request, request_started: Instant) -> Response {
        match request {
            Request::Ping => Response::Pong,
            Request::Handshake { .. } => Response::error(None, "handshake already completed"),
            Request::Cancel { request_id } => self.cancel(request_id),
            Request::RunOneshot { request_id, spec } => self.run(
                request_id,
                spec,
                EndpointKind::OneshotExecute,
                request_started,
            ),
            Request::QueryAlfredFilter { request_id, spec } => {
                self.run(request_id, spec, EndpointKind::AlfredQuery, request_started)
            }
            Request::QueryPersistentWorker {
                request_id,
                worker_id,
                spec,
            } => self.run_persistent(request_id, worker_id, spec, request_started),
        }
    }

    #[cfg(unix)]
    fn compute_deadline(&self, spec: &ScriptSpec, request_started: Instant) -> Option<Instant> {
        let budget = spec
            .timeout_ms
            .map(Duration::from_millis)
            .unwrap_or(self.config.timeout)
            .min(self.config.timeout);
        if budget.is_zero() {
            return None;
        }
        let deadline = request_started + budget;
        if deadline.saturating_duration_since(Instant::now()).is_zero() {
            return None;
        }
        Some(deadline)
    }

    #[cfg(unix)]
    fn run(
        &self,
        request_id: String,
        spec: ScriptSpec,
        endpoint: EndpointKind,
        request_started: Instant,
    ) -> Response {
        if request_id.trim().is_empty() {
            return Response::error(Some(request_id), "request id is required");
        }
        let Some(deadline) = self.compute_deadline(&spec, request_started) else {
            return Response::timeout(Some(request_id), "script timed out before authorization");
        };
        let authorized = match self.authorize_for_endpoint(&spec, endpoint) {
            Ok(authorized) => authorized,
            Err(error) => return Response::from_host_error(Some(request_id), error),
        };
        if deadline.saturating_duration_since(Instant::now()).is_zero() {
            return Response::timeout(
                Some(request_id),
                "script timed out during verification/authorization",
            );
        }
        let token = match self.begin_request(&request_id) {
            Ok(token) => token,
            Err(response) => return response,
        };
        let output = match execute(
            &spec,
            &authorized,
            deadline,
            self.config.max_output_bytes,
            &self.config.controlled_path,
            Some(&token),
        ) {
            Ok(output) => output,
            Err(error) => {
                self.end_request(&request_id);
                return Response::from_host_error(Some(request_id), error);
            }
        };
        self.end_request(&request_id);
        let parsed = if endpoint == EndpointKind::AlfredQuery {
            match parse_alfred_filter(&output.stdout, AlfredLimits::default()) {
                Ok(response) => serde_json::to_value(response).ok(),
                Err(error) => return Response::error(Some(request_id), error.to_string()),
            }
        } else {
            None
        };
        let audit_payload = serde_json::json!({
            "request_id": request_id,
            "program": authorized.resolved_program.to_string_lossy(),
            "program_identity": authorized.program_identity,
            "script_identity": authorized.script_identity,
            "effect": authorized.request.effect,
            "workflow_hash": authorized.request.workflow_hash,
            "dependency_lock_hash": authorized.request.dependency_lock_hash,
            "signer": authorized.request.signer,
            "resource": authorized.request.resource,
            "policy_version": authorized.request.policy_version,
            "timed_out": output.timed_out,
            "status": output.status,
        });
        if let Ok(state) = self.state.lock() {
            let _ = state.audit.append("script_execution", &audit_payload);
        }
        Response::Result {
            request_id,
            output,
            alfred: parsed,
        }
    }

    #[cfg(unix)]
    fn run_persistent(
        &self,
        request_id: String,
        worker_id: String,
        spec: ScriptSpec,
        request_started: Instant,
    ) -> Response {
        if request_id.trim().is_empty() || worker_id.trim().is_empty() {
            return Response::error(Some(request_id), "request and worker ids are required");
        }
        let Some(deadline) = self.compute_deadline(&spec, request_started) else {
            return Response::timeout(
                Some(request_id),
                "script worker timed out before authorization",
            );
        };
        let authorized = match self.authorize_for_endpoint(&spec, EndpointKind::PersistentWorker) {
            Ok(authorized) => authorized,
            Err(error) => return Response::from_host_error(Some(request_id), error),
        };
        if deadline.saturating_duration_since(Instant::now()).is_zero() {
            return Response::timeout(
                Some(request_id),
                "script worker timed out during authorization",
            );
        }
        let token = match self.begin_request(&request_id) {
            Ok(token) => token,
            Err(response) => return response,
        };
        let binding_digest = trust_binding_from_request(&authorized.request)
            .ok()
            .map(|binding| binding.digest());
        let resolved_program_str = authorized.resolved_program.to_string_lossy().into_owned();
        let fingerprint = match serde_json::to_string(&(
            &resolved_program_str,
            authorized.program_identity,
            &authorized.program_digest,
            &spec.args,
            &spec.env,
            binding_digest,
        )) {
            Ok(value) => value,
            Err(error) => {
                self.end_request(&request_id);
                return Response::error(Some(request_id), error.to_string());
            }
        };
        let worker = match self.take_worker(&worker_id, &fingerprint) {
            Ok(Some(worker)) => worker,
            Ok(None) => {
                let worker_config = PersistentWorkerConfig {
                    program: resolved_program_str.clone(),
                    args: spec.args.clone(),
                    mode: FrameMode::Ndjson,
                    max_frame_bytes: self.config.max_frame_bytes,
                    controlled_path: self.config.controlled_path.clone(),
                    require_absolute_program: true,
                    expected_program_identity: Some(authorized.program_identity),
                    expected_program_sha256: Some(authorized.program_digest.clone()),
                    verified_program_file: Some(Arc::clone(&authorized.verified_program_file)),
                };
                match PersistentJsonRpcWorker::spawn_config_with_env(worker_config, &spec.env) {
                    Ok(worker) => worker,
                    Err(error) => {
                        self.end_request(&request_id);
                        return Response::error(Some(request_id), error.to_string());
                    }
                }
            }
            Err(error) => {
                self.end_request(&request_id);
                return Response::error(Some(request_id), error);
            }
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            worker.terminate();
            self.end_request(&request_id);
            return Response::timeout(Some(request_id), "script worker timed out before query");
        }
        let params = serde_json::json!({ "query": spec.query, "args": spec.args });
        let result = worker.query_with_cancellation::<Value, Value>(
            "query",
            params,
            remaining,
            Some(&token),
        );
        self.end_request(&request_id);
        let value = match result {
            Ok(value) => value,
            Err(error) => {
                worker.terminate();
                return Response::error(Some(request_id), error.to_string());
            }
        };
        let stdout = match serde_json::to_vec(&value) {
            Ok(bytes) => bytes,
            Err(error) => return Response::error(Some(request_id), error.to_string()),
        };
        self.return_worker(worker_id.clone(), fingerprint, worker);
        if let Ok(state) = self.state.lock() {
            let audit_payload = serde_json::json!({
                "request_id": request_id,
                "worker_id": worker_id,
                "program": resolved_program_str,
                "program_identity": authorized.program_identity,
            });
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

    #[cfg(unix)]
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

    #[cfg(unix)]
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

    #[cfg(unix)]
    fn begin_request(&self, request_id: &str) -> Result<CancellationToken, Response> {
        let mut state = self.state.lock().map_err(|_| {
            Response::error(Some(request_id.to_owned()), "host state lock poisoned")
        })?;
        if state.active_requests.len() >= MAX_ACTIVE_REQUESTS
            || state.active_requests.contains_key(request_id)
        {
            return Err(Response::error(
                Some(request_id.to_owned()),
                "active request limit reached or duplicate request id",
            ));
        }
        let token = CancellationToken::new();
        state
            .active_requests
            .insert(request_id.to_owned(), token.clone());
        Ok(token)
    }

    #[cfg(unix)]
    fn end_request(&self, request_id: &str) {
        if let Ok(mut state) = self.state.lock() {
            state.active_requests.remove(request_id);
        }
    }

    #[cfg(unix)]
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

    #[cfg(unix)]
    fn cancel_all(&self) {
        if let Ok(mut state) = self.state.lock() {
            for token in state.active_requests.values() {
                token.cancel();
            }
            for (_, entry) in std::mem::take(&mut state.workers) {
                entry.worker.terminate();
            }
        }
    }
}

#[cfg(unix)]
impl Drop for ScriptHostServer {
    fn drop(&mut self) {
        self.cancel_all();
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
