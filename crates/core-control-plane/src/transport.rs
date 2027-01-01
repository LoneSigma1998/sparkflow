use prost::Message;
use sparkflow_core_protocol::{
    CancelToken, CapabilitySet, ControlPlaneRpcEnvelope, ExecuteRequest, ExecutionCompleted,
    ExecutionEvent, Hello, HelloAck, PROTOCOL_MAJOR, PROTOCOL_MINOR, ProtocolVersion, RpcLimits,
    RpcReply, SessionToken, decode_bounded_message, execution_event,
};
use std::io::{self, Read, Write};
use std::path::Path;
#[cfg(any(unix, windows))]
use std::path::PathBuf;
use std::sync::Arc;
#[cfg(any(unix, windows))]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use thiserror::Error;

use crate::service::ControlPlaneService;
use crate::session::{SESSION_BYTES, SessionStore};
#[cfg(unix)]
use crate::unix::{
    prepare_socket_parent, prepare_socket_path, set_socket_permissions, verify_peer_uid,
};
#[cfg(windows)]
use crate::windows_pipe::{NamedPipeStream, WindowsPipeListener};

pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_CONNECTIONS: usize = 8;
const FRAME_PREFIX_BYTES: usize = 4;
const DEFAULT_SESSION_TTL: Duration = Duration::from_secs(300);
const FRAME_DEADLINE: Duration = Duration::from_secs(2);
#[cfg(any(unix, windows))]
const FRAME_TIMEOUT: Duration = Duration::from_secs(2);

fn session_matches(candidate: &[u8], expected: &[u8]) -> bool {
    candidate.len() == SESSION_BYTES
        && expected.len() == SESSION_BYTES
        && bool::from(candidate.ct_eq(expected))
}

fn write_reply<W: Write>(
    stream: &mut W,
    reply: &RpcReply,
    max_frame_bytes: usize,
) -> Result<(), ControlPlaneError> {
    let mut encoded = Vec::new();
    reply
        .encode(&mut encoded)
        .map_err(|error| ControlPlaneError::Decode(error.to_string()))?;
    write_frame(stream, &encoded, max_frame_bytes)
}

fn execution_events(reply: &RpcReply, fallback_id: &str, max_events: u32) -> Vec<ExecutionEvent> {
    let limit = usize::try_from(max_events).unwrap_or(usize::MAX).max(1);
    let payload = serde_json::from_slice::<serde_json::Value>(&reply.payload).unwrap_or_default();
    let execution_id = payload
        .get("execution_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or(fallback_id)
        .to_owned();
    let outcome = payload
        .get("outcome")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("completed");
    let success = outcome == "completed" || outcome == "simulated";
    if limit == 1 {
        return vec![ExecutionEvent {
            execution_id: execution_id.clone(),
            sequence: 1,
            event: Some(execution_event::Event::Completed(ExecutionCompleted {
                execution_id,
                success,
                error_code: if success {
                    String::new()
                } else {
                    outcome.to_owned()
                },
                summary: outcome.to_owned(),
            })),
        }];
    }
    let mut events = Vec::with_capacity(limit.min(3));
    events.push(ExecutionEvent {
        execution_id: execution_id.clone(),
        sequence: 1,
        event: Some(execution_event::Event::Started(
            sparkflow_core_protocol::ExecutionStarted {
                execution_id: execution_id.clone(),
                started_at_unix_ms: crate::session::unix_now_ms(),
            },
        )),
    });
    if let Some(items) = payload.get("events").and_then(serde_json::Value::as_array) {
        for item in items.iter().take(limit.saturating_sub(2)) {
            let sequence = item
                .get("sequence")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or((events.len() + 1) as u64);
            let message = item
                .get("message")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("execution progress")
                .to_owned();
            events.push(ExecutionEvent {
                execution_id: execution_id.clone(),
                sequence,
                event: Some(execution_event::Event::Progress(
                    sparkflow_core_protocol::ExecutionProgress {
                        execution_id: execution_id.clone(),
                        completed: sequence as u32,
                        total: 0,
                        message,
                    },
                )),
            });
        }
    }
    if events.len() < limit {
        events.push(ExecutionEvent {
            execution_id: execution_id.clone(),
            sequence: events.len() as u64 + 1,
            event: Some(execution_event::Event::Completed(ExecutionCompleted {
                execution_id,
                success,
                error_code: if success {
                    String::new()
                } else {
                    outcome.to_owned()
                },
                summary: payload
                    .get("outcome")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("execution completed")
                    .to_owned(),
            })),
        });
    }
    events.truncate(limit);
    events
}

#[derive(Debug, Error)]
pub enum ControlPlaneError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("frame length prefix is truncated")]
    TruncatedLength,
    #[error("frame is truncated: expected {expected} bytes, received {received}")]
    TruncatedFrame { expected: usize, received: usize },
    #[error("frame exceeds {limit} bytes")]
    FrameTooLarge { limit: usize },
    #[error("frame read deadline exceeded")]
    FrameTimeout,
    #[error("protobuf frame rejected: {0}")]
    Decode(String),
    #[error("invalid control-plane configuration: {0}")]
    InvalidConfiguration(&'static str),
    #[error("handshake rejected: {0}")]
    HandshakeRejected(String),
    #[error("session authentication failed")]
    Authentication,
    #[error("unsafe control-plane socket or pipe path")]
    UnsafeSocketPath,
    #[error("local control-plane IPC transport is unavailable on this platform")]
    UnsupportedPlatform,
    #[error("service error: {0}")]
    Service(String),
}

#[derive(Clone, Debug, PartialEq)]
pub struct ControlPlaneConfig {
    pub max_frame_bytes: usize,
    pub session_ttl: Duration,
    pub rpc_limits: RpcLimits,
    pub capabilities: CapabilitySet,
}

impl Default for ControlPlaneConfig {
    fn default() -> Self {
        Self {
            max_frame_bytes: MAX_FRAME_BYTES,
            session_ttl: DEFAULT_SESSION_TTL,
            rpc_limits: RpcLimits::default(),
            capabilities: CapabilitySet {
                capabilities: vec!["rpc".into(), "execute".into(), "cancel".into()],
                max_message_bytes: MAX_FRAME_BYTES as u32,
                max_stream_events: 4_096,
                supports_cancellation: true,
                supports_resume: true,
            },
        }
    }
}

impl ControlPlaneConfig {
    fn validate(&self) -> Result<(), ControlPlaneError> {
        if self.max_frame_bytes == 0 || self.max_frame_bytes > u32::MAX as usize {
            return Err(ControlPlaneError::InvalidConfiguration(
                "max_frame_bytes must fit in a non-zero u32",
            ));
        }
        if self.capabilities.max_message_bytes == 0
            || self.capabilities.max_message_bytes as usize > self.max_frame_bytes
        {
            return Err(ControlPlaneError::InvalidConfiguration(
                "capability max_message_bytes exceeds frame bound",
            ));
        }
        if self.rpc_limits.max_payload_bytes == 0
            || self.rpc_limits.max_payload_bytes as usize > self.max_frame_bytes
        {
            return Err(ControlPlaneError::InvalidConfiguration(
                "RPC payload limit exceeds frame bound",
            ));
        }
        Ok(())
    }
}

pub fn write_frame<W: Write>(
    writer: &mut W,
    payload: &[u8],
    max_bytes: usize,
) -> Result<(), ControlPlaneError> {
    if max_bytes == 0 || payload.len() > max_bytes || payload.len() > u32::MAX as usize {
        return Err(ControlPlaneError::FrameTooLarge { limit: max_bytes });
    }
    writer.write_all(&(payload.len() as u32).to_be_bytes())?;
    writer.write_all(payload)?;
    writer.flush()?;
    Ok(())
}

pub fn read_frame<R: Read>(reader: &mut R, max_bytes: usize) -> Result<Vec<u8>, ControlPlaneError> {
    if max_bytes == 0 || max_bytes > u32::MAX as usize {
        return Err(ControlPlaneError::FrameTooLarge { limit: max_bytes });
    }
    let mut prefix = [0_u8; FRAME_PREFIX_BYTES];
    let mut received = 0;
    let mut deadline = None;
    while received < FRAME_PREFIX_BYTES {
        if let Some(limit) = deadline
            && Instant::now() >= limit
        {
            return Err(ControlPlaneError::FrameTimeout);
        }
        match reader.read(&mut prefix[received..]) {
            Ok(0) if received == 0 => return Err(ControlPlaneError::TruncatedLength),
            Ok(0) => return Err(ControlPlaneError::TruncatedLength),
            Ok(count) => {
                received += count;
                if deadline.is_none() {
                    deadline = Some(Instant::now() + FRAME_DEADLINE);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) && received == 0 =>
            {
                continue;
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(ControlPlaneError::FrameTimeout);
            }
            Err(error) => return Err(ControlPlaneError::Io(error)),
        }
    }
    let length = u32::from_be_bytes(prefix) as usize;
    if length > max_bytes {
        return Err(ControlPlaneError::FrameTooLarge { limit: max_bytes });
    }
    let mut payload = vec![0_u8; length];
    read_exact(
        reader,
        &mut payload,
        ControlPlaneError::TruncatedFrame {
            expected: length,
            received: 0,
        },
        deadline.unwrap_or_else(|| Instant::now() + FRAME_DEADLINE),
    )?;
    Ok(payload)
}

fn read_exact<R: Read>(
    reader: &mut R,
    destination: &mut [u8],
    truncated: ControlPlaneError,
    deadline: Instant,
) -> Result<(), ControlPlaneError> {
    let mut received = 0;
    while received < destination.len() {
        if Instant::now() >= deadline {
            return Err(ControlPlaneError::FrameTimeout);
        }
        match reader.read(&mut destination[received..]) {
            Ok(0) => {
                return match truncated {
                    ControlPlaneError::TruncatedFrame { expected, .. } => {
                        Err(ControlPlaneError::TruncatedFrame { expected, received })
                    }
                    other => Err(other),
                };
            }
            Ok(count) => {
                received += count;
                if Instant::now() >= deadline {
                    return Err(ControlPlaneError::FrameTimeout);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                if received == 0 {
                    return Err(ControlPlaneError::FrameTimeout);
                }
                return Err(ControlPlaneError::FrameTimeout);
            }
            Err(error) => return Err(ControlPlaneError::Io(error)),
        }
    }
    Ok(())
}

#[cfg(any(unix, windows))]
struct ActiveConnectionGuard {
    active_connections: Arc<AtomicUsize>,
}

#[cfg(any(unix, windows))]
impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        self.active_connections.fetch_sub(1, Ordering::AcqRel);
    }
}

pub struct ControlPlaneServer {
    #[cfg(unix)]
    listener: std::os::unix::net::UnixListener,
    #[cfg(windows)]
    listener: WindowsPipeListener,
    #[cfg(any(unix, windows))]
    path: PathBuf,
    config: ControlPlaneConfig,
    launch_token: Arc<SessionToken>,
    sessions: Arc<SessionStore>,
    service: Arc<ControlPlaneService>,
    #[cfg(any(unix, windows))]
    active_connections: Arc<AtomicUsize>,
    stopped: Arc<AtomicBool>,
}

impl std::fmt::Debug for ControlPlaneServer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ControlPlaneServer")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl ControlPlaneServer {
    pub fn new(path: impl AsRef<Path>, token: SessionToken) -> Result<Self, ControlPlaneError> {
        Self::with_service(path, token, Arc::new(ControlPlaneService::default()))
    }

    pub fn bind(path: impl AsRef<Path>, token: SessionToken) -> Result<Self, ControlPlaneError> {
        Self::new(path, token)
    }

    pub fn with_service(
        path: impl AsRef<Path>,
        token: SessionToken,
        service: Arc<ControlPlaneService>,
    ) -> Result<Self, ControlPlaneError> {
        Self::bind_with_config(path, token, service, ControlPlaneConfig::default())
    }

    pub fn bind_with_config(
        path: impl AsRef<Path>,
        token: SessionToken,
        service: Arc<ControlPlaneService>,
        config: ControlPlaneConfig,
    ) -> Result<Self, ControlPlaneError> {
        #[cfg(unix)]
        {
            config.validate()?;
            let path = path.as_ref().to_path_buf();
            prepare_socket_parent(
                path.parent()
                    .filter(|parent| !parent.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new(".")),
            )?;
            prepare_socket_path(&path)?;
            let listener = std::os::unix::net::UnixListener::bind(&path)?;
            set_socket_permissions(&path)?;
            Ok(Self {
                listener,
                path,
                config: config.clone(),
                launch_token: Arc::new(token),
                sessions: Arc::new(SessionStore::new(config.session_ttl)),
                service,
                active_connections: Arc::new(AtomicUsize::new(0)),
                stopped: Arc::new(AtomicBool::new(false)),
            })
        }
        #[cfg(windows)]
        {
            config.validate()?;
            let path = path.as_ref().to_path_buf();
            let listener = WindowsPipeListener::bind(&path)?;
            Ok(Self {
                listener,
                path,
                config: config.clone(),
                launch_token: Arc::new(token),
                sessions: Arc::new(SessionStore::new(config.session_ttl)),
                service,
                active_connections: Arc::new(AtomicUsize::new(0)),
                stopped: Arc::new(AtomicBool::new(false)),
            })
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (path, token, service, config);
            Err(ControlPlaneError::UnsupportedPlatform)
        }
    }

    #[cfg(any(unix, windows))]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[cfg(any(unix, windows))]
    pub fn socket_path(&self) -> &Path {
        &self.path
    }

    #[cfg(any(unix, windows))]
    pub fn endpoint(&self) -> &Path {
        &self.path
    }

    pub fn service(&self) -> &Arc<ControlPlaneService> {
        &self.service
    }

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        #[cfg(unix)]
        {
            if let Ok(stream) = std::os::unix::net::UnixStream::connect(&self.path) {
                let _ = stream.shutdown(std::net::Shutdown::Both);
            }
        }
        #[cfg(windows)]
        {
            self.listener.stop();
        }
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    pub fn serve_once(&self) -> Result<(), ControlPlaneError> {
        #[cfg(unix)]
        {
            if self.stopped.load(Ordering::Acquire) {
                return Ok(());
            }
            let (stream, _) = self.listener.accept()?;
            if self.stopped.load(Ordering::Acquire) {
                return Ok(());
            }
            self.serve_unix_stream(stream)
        }
        #[cfg(windows)]
        {
            if self.stopped.load(Ordering::Acquire) {
                return Ok(());
            }
            let Some(stream) = self.listener.accept()? else {
                return Ok(());
            };
            if self.stopped.load(Ordering::Acquire) {
                return Ok(());
            }
            self.serve_pipe_stream(stream)
        }
        #[cfg(not(any(unix, windows)))]
        {
            Err(ControlPlaneError::UnsupportedPlatform)
        }
    }

    pub fn serve_connection(&self) -> Result<(), ControlPlaneError> {
        self.serve_once()
    }

    pub fn serve_connections(&self, count: usize) -> Result<(), ControlPlaneError> {
        #[cfg(unix)]
        {
            for _ in 0..count {
                if self.stopped.load(Ordering::Acquire) {
                    break;
                }
                let (stream, _) = self.listener.accept()?;
                if self.stopped.load(Ordering::Acquire) {
                    break;
                }
                match self.serve_unix_stream(stream) {
                    Ok(())
                    | Err(ControlPlaneError::TruncatedLength)
                    | Err(ControlPlaneError::TruncatedFrame { .. })
                    | Err(ControlPlaneError::HandshakeRejected(_)) => {}
                    Err(error) => return Err(error),
                }
            }
            Ok(())
        }
        #[cfg(windows)]
        {
            for _ in 0..count {
                if self.stopped.load(Ordering::Acquire) {
                    break;
                }
                let Some(stream) = self.listener.accept()? else {
                    break;
                };
                if self.stopped.load(Ordering::Acquire) {
                    break;
                }
                match self.serve_pipe_stream(stream) {
                    Ok(())
                    | Err(ControlPlaneError::TruncatedLength)
                    | Err(ControlPlaneError::TruncatedFrame { .. })
                    | Err(ControlPlaneError::HandshakeRejected(_)) => {}
                    Err(error) => return Err(error),
                }
            }
            Ok(())
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = count;
            Err(ControlPlaneError::UnsupportedPlatform)
        }
    }

    pub fn serve(&self) -> Result<(), ControlPlaneError> {
        #[cfg(unix)]
        {
            for accepted in self.listener.incoming() {
                if self.stopped.load(Ordering::Acquire) {
                    break;
                }
                let stream = accepted?;
                if self.stopped.load(Ordering::Acquire) {
                    break;
                }
                if self.active_connections.fetch_add(1, Ordering::AcqRel) >= MAX_CONNECTIONS {
                    self.active_connections.fetch_sub(1, Ordering::AcqRel);
                    continue;
                }
                let guard = ActiveConnectionGuard {
                    active_connections: Arc::clone(&self.active_connections),
                };
                let this = self.clone_handle();
                std::thread::spawn(move || {
                    let _guard = guard;
                    let _ = this.serve_unix_stream(stream);
                });
            }
            Ok(())
        }
        #[cfg(windows)]
        {
            while !self.stopped.load(Ordering::Acquire) {
                let Some(stream) = self.listener.accept()? else {
                    break;
                };
                if self.stopped.load(Ordering::Acquire) {
                    break;
                }
                if self.active_connections.fetch_add(1, Ordering::AcqRel) >= MAX_CONNECTIONS {
                    self.active_connections.fetch_sub(1, Ordering::AcqRel);
                    continue;
                }
                let guard = ActiveConnectionGuard {
                    active_connections: Arc::clone(&self.active_connections),
                };
                let this = self.clone_handle();
                std::thread::spawn(move || {
                    let _guard = guard;
                    let _ = this.serve_pipe_stream(stream);
                });
            }
            Ok(())
        }
        #[cfg(not(any(unix, windows)))]
        {
            Err(ControlPlaneError::UnsupportedPlatform)
        }
    }

    #[cfg(unix)]
    fn serve_unix_stream(
        &self,
        stream: std::os::unix::net::UnixStream,
    ) -> Result<(), ControlPlaneError> {
        self.clone_handle().serve_unix_stream(stream)
    }

    #[cfg(windows)]
    fn serve_pipe_stream(&self, stream: NamedPipeStream) -> Result<(), ControlPlaneError> {
        self.clone_handle().serve_pipe_stream(stream)
    }

    fn clone_handle(&self) -> ServerHandle {
        ServerHandle {
            config: self.config.clone(),
            launch_token: Arc::clone(&self.launch_token),
            sessions: Arc::clone(&self.sessions),
            service: Arc::clone(&self.service),
        }
    }

    pub fn serve_stream<S: Read + Write>(&self, stream: &mut S) -> Result<(), ControlPlaneError> {
        self.clone_handle().serve_stream(stream)
    }
}

#[allow(dead_code)]
pub struct GenericControlPlaneServer {
    handle: ServerHandle,
}

#[allow(dead_code)]
impl GenericControlPlaneServer {
    pub fn new(
        token: SessionToken,
        service: Arc<ControlPlaneService>,
        config: ControlPlaneConfig,
    ) -> Result<Self, ControlPlaneError> {
        config.validate()?;
        Ok(Self {
            handle: ServerHandle {
                config: config.clone(),
                launch_token: Arc::new(token),
                sessions: Arc::new(SessionStore::new(config.session_ttl)),
                service,
            },
        })
    }

    pub fn serve_stream<S: Read + Write>(&self, stream: &mut S) -> Result<(), ControlPlaneError> {
        self.handle.serve_stream(stream)
    }
}

#[derive(Clone)]
struct ServerHandle {
    config: ControlPlaneConfig,
    launch_token: Arc<SessionToken>,
    sessions: Arc<SessionStore>,
    service: Arc<ControlPlaneService>,
}

impl ServerHandle {
    #[cfg(unix)]
    fn serve_unix_stream(
        &self,
        mut stream: std::os::unix::net::UnixStream,
    ) -> Result<(), ControlPlaneError> {
        verify_peer_uid(&stream)?;
        stream.set_read_timeout(Some(FRAME_TIMEOUT))?;
        stream.set_write_timeout(Some(FRAME_TIMEOUT))?;
        let result = self.serve_stream(&mut stream);
        let _ = stream.set_read_timeout(None);
        let _ = stream.set_write_timeout(None);
        result
    }

    #[cfg(windows)]
    fn serve_pipe_stream(&self, mut stream: NamedPipeStream) -> Result<(), ControlPlaneError> {
        stream.set_read_timeout(Some(FRAME_TIMEOUT));
        stream.set_write_timeout(Some(FRAME_TIMEOUT));
        let result = self.serve_stream(&mut stream);
        stream.set_read_timeout(None);
        stream.set_write_timeout(None);
        result
    }

    fn serve_stream<S: Read + Write>(&self, stream: &mut S) -> Result<(), ControlPlaneError> {
        let hello_bytes = read_frame(stream, self.config.max_frame_bytes)?;
        let hello: Hello = decode_bounded_message(&hello_bytes, self.config.max_frame_bytes)
            .map_err(|error| ControlPlaneError::Decode(error.to_string()))?;
        let version = hello.version.clone().unwrap_or(ProtocolVersion {
            major: 0,
            minor: 0,
            revision: String::new(),
        });
        let caps = hello.capabilities.clone().unwrap_or_default();
        let compatible = version.major == PROTOCOL_MAJOR
            && version.minor == PROTOCOL_MINOR
            && caps.max_message_bytes > 0
            && caps.max_message_bytes <= self.config.capabilities.max_message_bytes;
        let session = if compatible {
            self.authenticate(&hello)?
        } else {
            None
        };
        let accepted = session.is_some() && compatible;
        let ack = HelloAck {
            negotiated_version: Some(ProtocolVersion {
                major: PROTOCOL_MAJOR,
                minor: PROTOCOL_MINOR,
                revision: String::new(),
            }),
            negotiated_capabilities: Some(self.config.capabilities.clone()),
            session_id: session.clone().unwrap_or_default(),
            accepted,
            rejection_reason: if session.is_none() {
                "invalid session token".into()
            } else if !accepted {
                "unsupported protocol or capability bounds".into()
            } else {
                String::new()
            },
        };
        let mut encoded = Vec::new();
        ack.encode(&mut encoded)
            .map_err(|error| ControlPlaneError::Decode(error.to_string()))?;
        write_frame(stream, &encoded, self.config.max_frame_bytes)?;
        if !ack.accepted {
            return Err(ControlPlaneError::HandshakeRejected(ack.rejection_reason));
        }
        let session = session.ok_or(ControlPlaneError::Authentication)?;
        loop {
            let bytes = match read_frame(stream, self.config.max_frame_bytes) {
                Ok(bytes) => bytes,
                Err(ControlPlaneError::Io(error))
                    if matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            };
            if let Ok(execute) =
                decode_bounded_message::<ExecuteRequest>(&bytes, self.config.max_frame_bytes)
                && let Some(mut envelope) = execute.envelope
            {
                if !execute.canonical_workflow_hash.is_empty() {
                    let mut payload =
                        serde_json::from_slice::<serde_json::Value>(&envelope.payload)
                            .unwrap_or_else(|_| serde_json::json!({}));
                    if let Some(object) = payload.as_object_mut() {
                        object.insert(
                            "canonical_workflow_hash".into(),
                            serde_json::Value::String(
                                String::from_utf8_lossy(&execute.canonical_workflow_hash)
                                    .into_owned(),
                            ),
                        );
                        envelope.payload = serde_json::to_vec(&payload)
                            .map_err(|error| ControlPlaneError::Decode(error.to_string()))?;
                    }
                }
                let authorized = session_matches(&envelope.session_id, &session)
                    && self.sessions.validate(&envelope.session_token)
                    && envelope.validate(&self.config.rpc_limits).is_ok();
                if !authorized {
                    write_reply(
                        stream,
                        &RpcReply {
                            request_id: envelope.request_id,
                            status_code: 401,
                            error_code: "unauthorized".into(),
                            error_message: "session credential rejected".into(),
                            payload: Vec::new(),
                        },
                        self.config.max_frame_bytes,
                    )?;
                    continue;
                }
                let reply = self
                    .service
                    .call_with_limits(&envelope, &self.config.rpc_limits)
                    .map_err(|error| ControlPlaneError::Service(error.to_string()))?;
                if reply.status_code >= 400 {
                    write_reply(stream, &reply, self.config.max_frame_bytes)?;
                    continue;
                }
                for event in execution_events(
                    &reply,
                    &execute.workflow_id,
                    self.config.capabilities.max_stream_events,
                ) {
                    let mut encoded = Vec::new();
                    event
                        .encode(&mut encoded)
                        .map_err(|error| ControlPlaneError::Decode(error.to_string()))?;
                    write_frame(stream, &encoded, self.config.max_frame_bytes)?;
                }
                continue;
            }
            if let Ok(cancel) =
                decode_bounded_message::<CancelToken>(&bytes, self.config.max_frame_bytes)
                && !cancel.token_id.is_empty()
            {
                let authorized = self.sessions.validate(&session);
                let reply = if !authorized {
                    RpcReply {
                        request_id: cancel.request_id.clone(),
                        status_code: 401,
                        error_code: "unauthorized".into(),
                        error_message: "session credential expired or rotated".into(),
                        payload: Vec::new(),
                    }
                } else {
                    let envelope = ControlPlaneRpcEnvelope {
                    request_id: cancel.request_id.clone(),
                    version: Some(ProtocolVersion {
                        major: PROTOCOL_MAJOR,
                        minor: PROTOCOL_MINOR,
                        revision: String::new(),
                    }),
                    session_id: session.clone(),
                    session_token: session.clone(),
                    method: "workflow.cancel".into(),
                    payload: serde_json::to_vec(
                        &serde_json::json!({"execution_id":cancel.token_id,"reason":cancel.reason}),
                    )
                    .map_err(|error| ControlPlaneError::Decode(error.to_string()))?,
                    limit: None,
                };
                    self.service
                        .call_with_limits(&envelope, &self.config.rpc_limits)
                        .map_err(|error| ControlPlaneError::Service(error.to_string()))?
                };
                let mut encoded = Vec::new();
                reply
                    .encode(&mut encoded)
                    .map_err(|error| ControlPlaneError::Decode(error.to_string()))?;
                write_frame(stream, &encoded, self.config.max_frame_bytes)?;
                continue;
            }
            let envelope: ControlPlaneRpcEnvelope =
                decode_bounded_message(&bytes, self.config.max_frame_bytes)
                    .map_err(|error| ControlPlaneError::Decode(error.to_string()))?;
            let reply = if !session_matches(&envelope.session_id, &session)
                || !self.sessions.validate(&envelope.session_token)
            {
                RpcReply {
                    request_id: envelope.request_id,
                    status_code: 401,
                    error_code: "unauthorized".into(),
                    error_message: "session credential rejected".into(),
                    payload: Vec::new(),
                }
            } else {
                self.service
                    .call_with_limits(&envelope, &self.config.rpc_limits)
                    .map_err(|error| ControlPlaneError::Service(error.to_string()))?
            };
            let mut encoded = Vec::new();
            reply
                .encode(&mut encoded)
                .map_err(|error| ControlPlaneError::Decode(error.to_string()))?;
            write_frame(stream, &encoded, self.config.max_frame_bytes)?;
        }
    }

    fn authenticate(&self, hello: &Hello) -> Result<Option<Vec<u8>>, ControlPlaneError> {
        if let Ok(()) = self.launch_token.consume(&hello.one_time_session_token) {
            return self.sessions.issue().map(Some);
        }
        self.sessions.rotate_if_valid(&hello.one_time_session_token)
    }
}

pub struct ControlPlaneClient<S> {
    stream: S,
    max_frame_bytes: usize,
    session_id: Vec<u8>,
    token: Vec<u8>,
}

impl<S: Read + Write> ControlPlaneClient<S> {
    pub fn from_stream(mut stream: S, token: impl AsRef<[u8]>) -> Result<Self, ControlPlaneError> {
        let token = token.as_ref().to_vec();
        if token.len() != SESSION_BYTES {
            return Err(ControlPlaneError::Authentication);
        }
        let hello = Hello {
            version: Some(ProtocolVersion {
                major: PROTOCOL_MAJOR,
                minor: PROTOCOL_MINOR,
                revision: String::new(),
            }),
            peer_id: "sparkflow-studio".into(),
            capabilities: Some(ControlPlaneConfig::default().capabilities),
            one_time_session_token: token.clone(),
        };
        let mut encoded = Vec::new();
        hello
            .encode(&mut encoded)
            .map_err(|error| ControlPlaneError::Decode(error.to_string()))?;
        write_frame(&mut stream, &encoded, MAX_FRAME_BYTES)?;
        let bytes = read_frame(&mut stream, MAX_FRAME_BYTES)?;
        let ack: HelloAck = decode_bounded_message(&bytes, MAX_FRAME_BYTES)
            .map_err(|error| ControlPlaneError::Decode(error.to_string()))?;
        if !ack.accepted || ack.session_id.len() != SESSION_BYTES {
            return Err(ControlPlaneError::HandshakeRejected(ack.rejection_reason));
        }
        Ok(Self {
            stream,
            max_frame_bytes: MAX_FRAME_BYTES,
            session_id: ack.session_id,
            token,
        })
    }

    pub fn call(
        &mut self,
        request_id: impl Into<String>,
        method: impl Into<String>,
        payload: serde_json::Value,
    ) -> Result<RpcReply, ControlPlaneError> {
        let payload = serde_json::to_vec(&payload)
            .map_err(|error| ControlPlaneError::Decode(error.to_string()))?;
        let envelope = ControlPlaneRpcEnvelope {
            request_id: request_id.into(),
            version: Some(ProtocolVersion {
                major: PROTOCOL_MAJOR,
                minor: PROTOCOL_MINOR,
                revision: String::new(),
            }),
            session_id: self.session_id.clone(),
            session_token: self.session_id.clone(),
            method: method.into(),
            payload,
            limit: None,
        };
        let mut encoded = Vec::new();
        envelope
            .encode(&mut encoded)
            .map_err(|error| ControlPlaneError::Decode(error.to_string()))?;
        write_frame(&mut self.stream, &encoded, self.max_frame_bytes)?;
        let bytes = read_frame(&mut self.stream, self.max_frame_bytes)?;
        decode_bounded_message(&bytes, self.max_frame_bytes)
            .map_err(|error| ControlPlaneError::Decode(error.to_string()))
    }

    pub fn execute_request(
        &mut self,
        mut request: ExecuteRequest,
    ) -> Result<Vec<ExecutionEvent>, ControlPlaneError> {
        let mut envelope =
            request
                .envelope
                .take()
                .ok_or(ControlPlaneError::InvalidConfiguration(
                    "execute request envelope is required",
                ))?;
        envelope.session_id = self.session_id.clone();
        envelope.session_token = self.session_id.clone();
        envelope.version = Some(ProtocolVersion {
            major: PROTOCOL_MAJOR,
            minor: PROTOCOL_MINOR,
            revision: String::new(),
        });
        if envelope.method.is_empty() {
            envelope.method = "workflow.execute".into();
        }
        let mut payload: serde_json::Value = if envelope.payload.is_empty() {
            serde_json::json!({})
        } else {
            serde_json::from_slice(&envelope.payload)
                .map_err(|error| ControlPlaneError::Decode(error.to_string()))?
        };
        if let Some(object) = payload.as_object_mut() {
            object
                .entry("id")
                .or_insert_with(|| serde_json::Value::String(request.workflow_id.clone()));
            object
                .entry("dry_run")
                .or_insert(serde_json::Value::Bool(request.dry_run));
            if !request.canonical_workflow_hash.is_empty() {
                object.insert(
                    "canonical_workflow_hash".into(),
                    serde_json::Value::String(
                        String::from_utf8_lossy(&request.canonical_workflow_hash).into_owned(),
                    ),
                );
            }
        }
        envelope.payload = serde_json::to_vec(&payload)
            .map_err(|error| ControlPlaneError::Decode(error.to_string()))?;
        request.envelope = Some(envelope);
        let mut encoded = Vec::new();
        request
            .encode(&mut encoded)
            .map_err(|error| ControlPlaneError::Decode(error.to_string()))?;
        write_frame(&mut self.stream, &encoded, self.max_frame_bytes)?;
        let bytes = read_frame(&mut self.stream, self.max_frame_bytes)?;
        if let Ok(reply) = decode_bounded_message::<RpcReply>(&bytes, self.max_frame_bytes)
            && reply.status_code >= 400
        {
            return Err(ControlPlaneError::Service(format!(
                "{}: {}",
                reply.error_code, reply.error_message
            )));
        }
        let event: ExecutionEvent = decode_bounded_message(&bytes, self.max_frame_bytes)
            .map_err(|error| ControlPlaneError::Decode(error.to_string()))?;
        let mut events = vec![event];
        while events
            .last()
            .and_then(|item| item.event.as_ref())
            .is_some_and(|event| !matches!(event, execution_event::Event::Completed(_)))
        {
            let bytes = read_frame(&mut self.stream, self.max_frame_bytes)?;
            let event = decode_bounded_message::<ExecutionEvent>(&bytes, self.max_frame_bytes)
                .map_err(|error| ControlPlaneError::Decode(error.to_string()))?;
            events.push(event);
            if events.len() >= 4_096 {
                break;
            }
        }
        Ok(events)
    }

    pub fn cancel(&mut self, token: CancelToken) -> Result<RpcReply, ControlPlaneError> {
        self.call(
            token.request_id,
            "workflow.cancel",
            serde_json::json!({"execution_id":token.token_id,"reason":token.reason}),
        )
    }

    pub fn session_id(&self) -> &[u8] {
        &self.session_id
    }
    pub fn token(&self) -> &[u8] {
        &self.token
    }
}

#[cfg(unix)]
impl ControlPlaneClient<std::os::unix::net::UnixStream> {
    pub fn connect(
        path: impl AsRef<Path>,
        token: impl AsRef<[u8]>,
    ) -> Result<Self, ControlPlaneError> {
        let stream = std::os::unix::net::UnixStream::connect(path)?;
        stream.set_read_timeout(Some(FRAME_TIMEOUT))?;
        stream.set_write_timeout(Some(FRAME_TIMEOUT))?;
        let client = Self::from_stream(stream, token)?;
        client.stream.set_read_timeout(None)?;
        client.stream.set_write_timeout(None)?;
        Ok(client)
    }
}

#[cfg(windows)]
impl ControlPlaneClient<NamedPipeStream> {
    pub fn connect(
        path: impl AsRef<Path>,
        token: impl AsRef<[u8]>,
    ) -> Result<Self, ControlPlaneError> {
        let mut stream = NamedPipeStream::connect(path)?;
        stream.set_read_timeout(Some(FRAME_TIMEOUT));
        stream.set_write_timeout(Some(FRAME_TIMEOUT));
        let mut client = Self::from_stream(stream, token)?;
        client.stream.set_read_timeout(None);
        client.stream.set_write_timeout(None);
        Ok(client)
    }
}

#[cfg(unix)]
impl Drop for ControlPlaneServer {
    fn drop(&mut self) {
        use std::os::unix::fs::FileTypeExt;
        if let Ok(metadata) = std::fs::symlink_metadata(&self.path)
            && !metadata.file_type().is_symlink()
            && metadata.file_type().is_socket()
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(windows)]
impl Drop for ControlPlaneServer {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        self.listener.stop();
    }
}
