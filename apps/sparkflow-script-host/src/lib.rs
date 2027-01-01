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
    AlfredLimits, AlfredResponse, FrameMode, PersistentJsonRpcWorker, ScriptEligibility,
    parse_alfred_filter,
};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};

pub const MAX_FRAME_BYTES: usize = 1024 * 1024;
pub const MAX_OUTPUT_BYTES: usize = 256 * 1024;
pub const QUERY_TIMEOUT: Duration = Duration::from_millis(120);
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);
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

struct HostState {
    broker: CapabilityBroker,
    audit: AuditLog,
    workers: BTreeMap<String, PersistentJsonRpcWorker>,
}

pub struct ScriptHostServer {
    #[cfg(unix)]
    listener: UnixListener,
    socket_path: PathBuf,
    token: SessionToken,
    token_text: String,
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
            PathBuf::from("/tmp").join(format!(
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
        }
        fs::create_dir_all(&parent)?;
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700))?;
        let socket_path = parent.join("host.sock");
        let _ = fs::remove_file(&socket_path);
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
                token_text: token_text.clone(),
                config,
                state: Arc::new(Mutex::new(HostState {
                    broker,
                    audit,
                    workers: BTreeMap::new(),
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
    pub fn token(&self) -> &str {
        &self.token_text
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
        stream.set_read_timeout(None)?;
        loop {
            let request = match read_frame::<Request>(&mut stream, self.config.max_frame_bytes) {
                Ok(request) => request,
                Err(HostError::Io(error)) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                    return Ok(());
                }
                Err(error) => return Err(error),
            };
            let response = self.dispatch(request);
            write_frame(&mut stream, self.config.max_frame_bytes, &response)?;
        }
    }

    fn dispatch(&self, request: Request) -> Response {
        match request {
            Request::Ping => Response::Pong,
            Request::Handshake { .. } => Response::Error {
                request_id: None,
                message: "handshake already completed".into(),
            },
            Request::Cancel { request_id } => Response::Cancelled { request_id },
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
        let output = match execute(&spec, self.config.timeout, self.config.max_output_bytes) {
            Ok(output) => output,
            Err(error) => {
                return Response::Error {
                    request_id: Some(request_id),
                    message: error.to_string(),
                };
            }
        };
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
        let mut state = match self.state.lock() {
            Ok(state) => state,
            Err(_) => {
                return Response::Error {
                    request_id: Some(request_id),
                    message: "host state lock poisoned".into(),
                };
            }
        };
        if !state.workers.contains_key(&worker_id) {
            let worker = match PersistentJsonRpcWorker::spawn_with_env(
                &spec.program,
                &spec.args,
                FrameMode::Ndjson,
                self.config.max_frame_bytes,
                &spec.env,
            ) {
                Ok(worker) => worker,
                Err(error) => {
                    return Response::Error {
                        request_id: Some(request_id),
                        message: error.to_string(),
                    };
                }
            };
            state.workers.insert(worker_id.clone(), worker);
        }
        let params = serde_json::json!({ "query": spec.query, "args": spec.args });
        let result = match state.workers.get(&worker_id) {
            Some(worker) => worker.query::<Value, Value>("query", params, self.config.timeout),
            None => {
                return Response::Error {
                    request_id: Some(request_id),
                    message: "worker unavailable".into(),
                };
            }
        };
        let value = match result {
            Ok(value) => value,
            Err(error) => {
                if let Some(worker) = state.workers.remove(&worker_id) {
                    worker.terminate();
                }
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
        let audit_payload = serde_json::json!({"request_id": request_id, "worker_id": worker_id});
        let _ = state.audit.append("script_worker_query", &audit_payload);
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

    fn authorize(&self, spec: &ScriptSpec) -> Result<(), HostError> {
        ScriptEligibility {
            quarantined: spec.quarantined,
            enabled: spec.enabled,
            explicitly_allowed: spec.explicitly_allowed,
        }
        .ensure_runnable()
        .map_err(|error| HostError::CapabilityDenied(error.to_string()))?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| HostError::Protocol("host state lock poisoned".into()))?;
        let request = AuthorizationRequest {
            capability: Capability {
                name: "script.execute".into(),
                parameters: Value::Null,
            },
            resource: spec.program.clone(),
            effect: EffectClass::Pure,
            sensitive: false,
            batch: false,
            cross_boundary_write: false,
            workflow_hash: "script-host".into(),
            dependency_lock_hash: "local".into(),
            signer: "sparkflow-script-host".into(),
            policy_version: "1".into(),
        };
        match state
            .broker
            .authorize("internal-script", &request, now_ms())
        {
            AuthorizationDecision::Allowed => Ok(()),
            decision => Err(HostError::CapabilityDenied(format!("{decision:?}"))),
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

#[derive(Debug)]
pub struct ScriptHostClient {
    #[cfg(unix)]
    stream: UnixStream,
    max_frame_bytes: usize,
}

impl ScriptHostClient {
    #[cfg(unix)]
    pub fn connect(path: impl AsRef<Path>, token: &str) -> Result<Self, HostError> {
        let mut stream = UnixStream::connect(path)?;
        stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
        write_frame(
            &mut stream,
            MAX_FRAME_BYTES,
            &Request::Handshake {
                token: token.to_owned(),
            },
        )?;
        let response: Response = read_frame(&mut stream, MAX_FRAME_BYTES)?;
        match response {
            Response::Handshake { accepted: true, .. } => {
                stream.set_read_timeout(None)?;
                Ok(Self {
                    stream,
                    max_frame_bytes: MAX_FRAME_BYTES,
                })
            }
            Response::Handshake { error, .. } => Err(HostError::Authentication(
                error.unwrap_or_else(|| "rejected".into()),
            )),
            _ => Err(HostError::InvalidFrame),
        }
    }

    #[cfg(not(unix))]
    pub fn connect(_path: impl AsRef<Path>, _token: &str) -> Result<Self, HostError> {
        Err(HostError::UnsupportedPlatform)
    }

    #[cfg(unix)]
    fn request(&mut self, request: Request) -> Result<Response, HostError> {
        write_frame(&mut self.stream, self.max_frame_bytes, &request)?;
        read_frame(&mut self.stream, self.max_frame_bytes)
    }
    #[cfg(unix)]
    pub fn ping(&mut self) -> Result<(), HostError> {
        match self.request(Request::Ping)? {
            Response::Pong => Ok(()),
            Response::Error { message, .. } => Err(HostError::Protocol(message)),
            _ => Err(HostError::InvalidFrame),
        }
    }
    #[cfg(unix)]
    pub fn run_oneshot(
        &mut self,
        request_id: impl Into<String>,
        spec: ScriptSpec,
    ) -> Result<ScriptOutput, HostError> {
        self.result(Request::RunOneshot {
            request_id: request_id.into(),
            spec,
        })
    }
    #[cfg(unix)]
    pub fn query_alfred_filter(
        &mut self,
        request_id: impl Into<String>,
        spec: ScriptSpec,
    ) -> Result<(ScriptOutput, AlfredResponse), HostError> {
        match self.request(Request::QueryAlfredFilter {
            request_id: request_id.into(),
            spec,
        })? {
            Response::Result {
                output,
                alfred: Some(value),
                ..
            } => {
                let bytes = serde_json::to_vec(&value)?;
                let response = parse_alfred_filter(&bytes, AlfredLimits::default())
                    .map_err(|error| HostError::Protocol(error.to_string()))?;
                Ok((output, response))
            }
            Response::Result { .. } => Err(HostError::Protocol(
                "Alfred output is not valid JSON".into(),
            )),
            Response::Error { message, .. } => Err(HostError::Execution(message)),
            _ => Err(HostError::InvalidFrame),
        }
    }
    #[cfg(unix)]
    pub fn query_persistent_worker(
        &mut self,
        worker_id: impl Into<String>,
        request_id: impl Into<String>,
        spec: ScriptSpec,
    ) -> Result<(ScriptOutput, Option<AlfredResponse>), HostError> {
        match self.request(Request::QueryPersistentWorker {
            worker_id: worker_id.into(),
            request_id: request_id.into(),
            spec,
        })? {
            Response::Result {
                output,
                alfred: Some(value),
                ..
            } => {
                let bytes = serde_json::to_vec(&value)?;
                let response = parse_alfred_filter(&bytes, AlfredLimits::default())
                    .map_err(|error| HostError::Protocol(error.to_string()))?;
                Ok((output, Some(response)))
            }
            Response::Result { output, .. } => Ok((output, None)),
            Response::Error { message, .. } => Err(HostError::Execution(message)),
            _ => Err(HostError::InvalidFrame),
        }
    }
    #[cfg(unix)]
    pub fn cancel(&mut self, request_id: impl Into<String>) -> Result<(), HostError> {
        match self.request(Request::Cancel {
            request_id: request_id.into(),
        })? {
            Response::Cancelled { .. } => Ok(()),
            Response::Error { message, .. } => Err(HostError::Protocol(message)),
            _ => Err(HostError::InvalidFrame),
        }
    }
    #[cfg(unix)]
    fn result(&mut self, request: Request) -> Result<ScriptOutput, HostError> {
        match self.request(request)? {
            Response::Result { output, .. } => Ok(output),
            Response::Error { message, .. } => Err(HostError::Execution(message)),
            _ => Err(HostError::InvalidFrame),
        }
    }
}

fn write_frame<T: Serialize>(
    stream: &mut impl Write,
    max: usize,
    value: &T,
) -> Result<(), HostError> {
    let data = serde_json::to_vec(value)?;
    if data.len() > max || data.len() > u32::MAX as usize {
        return Err(HostError::FrameTooLarge);
    }
    stream.write_all(&(data.len() as u32).to_be_bytes())?;
    stream.write_all(&data)?;
    stream.flush()?;
    Ok(())
}

fn read_frame<T: for<'de> Deserialize<'de>>(
    stream: &mut impl Read,
    max: usize,
) -> Result<T, HostError> {
    let mut length = [0_u8; 4];
    stream.read_exact(&mut length)?;
    let size = u32::from_be_bytes(length) as usize;
    if size > max {
        return Err(HostError::FrameTooLarge);
    }
    let mut data = vec![0_u8; size];
    stream.read_exact(&mut data)?;
    serde_json::from_slice(&data).map_err(HostError::Json)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            duration.as_millis().min(u64::MAX as u128) as u64
        })
}

fn unique_suffix() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos())
}

fn execute(
    spec: &ScriptSpec,
    default_timeout: Duration,
    max_output: usize,
) -> Result<ScriptOutput, HostError> {
    use sparkflow_script_runtime::{ProcessSpec, RunnerConfig, ScriptProcessRunner};
    let timeout = spec
        .timeout_ms
        .map(Duration::from_millis)
        .unwrap_or(default_timeout)
        .min(default_timeout);
    let mut process = ProcessSpec::new(spec.program.clone());
    process.args = spec.args.clone();
    if let Some(query) = &spec.query {
        process.args.push(query.clone());
    }
    process.env = spec.env.clone();
    let runner = ScriptProcessRunner::new(RunnerConfig {
        timeout,
        max_stdout_bytes: max_output,
        max_stderr_bytes: max_output,
        ..RunnerConfig::default()
    });
    let output = runner
        .run(&process, None)
        .map_err(|error| HostError::Execution(error.to_string()))?;
    Ok(ScriptOutput {
        stdout: output.stdout,
        stderr: output.stderr,
        status: output.status.and_then(|status| status.code()),
        timed_out: output.timed_out,
    })
}
