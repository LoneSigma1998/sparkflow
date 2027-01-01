//! Versioned protobuf control-plane client and strict JSON-lines frontend bridge.

use prost::Message;
use serde::Deserialize;
use serde_json::{Value, json};
use sparkflow_core_protocol::{
    CapabilitySet, ControlPlaneRpcEnvelope, Hello, HelloAck, PROTOCOL_MAJOR, PROTOCOL_MINOR,
    ProtocolVersion, ResourceLimit, RpcReply,
};
use std::fmt;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;

const DEFAULT_MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
const FRAME_PREFIX_BYTES: usize = 4;
const ALLOWED_METHODS: [&str; 36] = [
    "workflow.list",
    "workflow.get",
    "workflow.save",
    "workflow.validate",
    "workflow.simulate",
    "workflow.execute",
    "workflow.cancel",
    "ai.draft",
    "ai.typecheck",
    "ai.permission_diff",
    "ai.simulate",
    "ai.install",
    "ai.rewrite_platform",
    "capability.list_grants",
    "capability.revoke",
    "capability.kill_switch",
    "audit.query",
    "audit.verify_chain",
    "audit.export_jsonl",
    "theme.get_tokens",
    "theme.set_tokens",
    "hotkey.list_leases",
    "hotkey.check_conflicts",
    "studio.close",
    "store.list_sources",
    "store.search",
    "store.preview_upgrade",
    "store.install",
    "store.rollback",
    "sync.status",
    "sync.list_conflicts",
    "sync.resolve_conflict",
    "sync.trigger_sync",
    "updater.check",
    "updater.stage_and_apply",
    "updater.rollback",
];

#[derive(Debug, Error)]
pub enum BridgeError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("protobuf encode failed: {0}")]
    Encode(#[from] prost::EncodeError),
    #[error("protobuf decode failed: {0}")]
    Decode(#[from] prost::DecodeError),
    #[error("frame length {length} exceeds limit {limit}")]
    FrameTooLarge { length: usize, limit: usize },
    #[error("frame length does not fit in a 32-bit prefix")]
    FrameLengthOverflow,
    #[error("unexpected end of stream while reading a frame")]
    UnexpectedEof,
    #[error("control-plane rejected the Studio handshake: {0}")]
    HandshakeRejected(String),
    #[error("control-plane handshake omitted negotiated capabilities")]
    MissingCapabilities,
    #[error("control-plane handshake omitted a session id")]
    MissingSessionId,
    #[error("unsupported protocol version {major}.{minor}")]
    UnsupportedVersion { major: u32, minor: u32 },
    #[error("control-plane RPC failed with status {status}: {message}")]
    RpcRejected { status: u32, message: String },
    #[error("protocol validation failed: {0}")]
    Protocol(String),
    #[error("frontend method is not allowlisted: {0}")]
    MethodNotAllowed(String),
    #[error("frontend payload exceeds limit {limit} bytes")]
    PayloadTooLarge { limit: usize },
    #[error("invalid JSON-lines request: {0}")]
    InvalidJson(String),
    #[error("transport is unavailable on this platform")]
    UnsupportedPlatform,
    #[error("control-plane connection is closed")]
    Disconnected,
}

pub fn encode_frame(payload: &[u8], max: usize) -> Result<Vec<u8>, BridgeError> {
    if max == 0 || payload.len() > max {
        return Err(BridgeError::FrameTooLarge {
            length: payload.len(),
            limit: max,
        });
    }
    let length = u32::try_from(payload.len()).map_err(|_| BridgeError::FrameLengthOverflow)?;
    let mut frame = Vec::with_capacity(FRAME_PREFIX_BYTES + payload.len());
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

pub fn write_frame<W: Write>(
    writer: &mut W,
    payload: &[u8],
    max: usize,
) -> Result<(), BridgeError> {
    writer.write_all(&encode_frame(payload, max)?)?;
    writer.flush()?;
    Ok(())
}

pub fn decode_frame<R: Read>(reader: &mut R, max: usize) -> Result<Vec<u8>, BridgeError> {
    if max == 0 || max > u32::MAX as usize {
        return Err(BridgeError::FrameTooLarge {
            length: 0,
            limit: max,
        });
    }
    let mut prefix = [0_u8; FRAME_PREFIX_BYTES];
    reader.read_exact(&mut prefix).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            BridgeError::UnexpectedEof
        } else {
            BridgeError::Io(error)
        }
    })?;
    let length = u32::from_be_bytes(prefix) as usize;
    if length > max {
        return Err(BridgeError::FrameTooLarge { length, limit: max });
    }
    let mut payload = vec![0_u8; length];
    reader.read_exact(&mut payload).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            BridgeError::UnexpectedEof
        } else {
            BridgeError::Io(error)
        }
    })?;
    Ok(payload)
}

enum LocalStream {
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixStream),
    #[cfg(windows)]
    NamedPipe(std::fs::File),
    Closed,
}

impl Read for LocalStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            #[cfg(unix)]
            Self::Unix(stream) => stream.read(buffer),
            #[cfg(windows)]
            Self::NamedPipe(stream) => stream.read(buffer),
            Self::Closed => Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "stream is closed",
            )),
        }
    }
}
impl Write for LocalStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        match self {
            #[cfg(unix)]
            Self::Unix(stream) => stream.write(buffer),
            #[cfg(windows)]
            Self::NamedPipe(stream) => stream.write(buffer),
            Self::Closed => Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "stream is closed",
            )),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            #[cfg(unix)]
            Self::Unix(stream) => stream.flush(),
            #[cfg(windows)]
            Self::NamedPipe(stream) => stream.flush(),
            Self::Closed => Ok(()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpcResponse {
    pub request_id: String,
    pub status_code: u32,
    pub error_code: String,
    pub error_message: String,
    pub payload: Vec<u8>,
}
impl From<RpcReply> for RpcResponse {
    fn from(reply: RpcReply) -> Self {
        Self {
            request_id: reply.request_id,
            status_code: reply.status_code,
            error_code: reply.error_code,
            error_message: reply.error_message,
            payload: reply.payload,
        }
    }
}

pub struct StudioControlClient {
    socket_path: PathBuf,
    stream: LocalStream,
    session_id: Vec<u8>,
    max_message_bytes: usize,
    next_request_id: AtomicU64,
}
impl fmt::Debug for StudioControlClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StudioControlClient")
            .field("session_id_len", &self.session_id.len())
            .field("max_message_bytes", &self.max_message_bytes)
            .finish_non_exhaustive()
    }
}

impl StudioControlClient {
    pub fn connect(path: impl AsRef<Path>, token: &[u8]) -> Result<Self, BridgeError> {
        if token.len() != 32 {
            return Err(BridgeError::HandshakeRejected(
                "session token must be exactly 32 bytes".into(),
            ));
        }
        let socket_path = path.as_ref().to_path_buf();
        let (stream, session_id, max_message_bytes) =
            Self::open_authenticated_stream(&socket_path, token)?;
        Ok(Self {
            socket_path,
            stream,
            session_id,
            max_message_bytes,
            next_request_id: AtomicU64::new(1),
        })
    }

    fn open_authenticated_stream(
        path: &Path,
        candidate: &[u8],
    ) -> Result<(LocalStream, Vec<u8>, usize), BridgeError> {
        let mut stream = connect_local(path)?;
        set_handshake_timeouts(&mut stream)?;
        let mut hello = Hello {
            version: Some(ProtocolVersion {
                major: PROTOCOL_MAJOR,
                minor: PROTOCOL_MINOR,
                revision: String::new(),
            }),
            peer_id: "sparkflow-studio".into(),
            capabilities: Some(CapabilitySet {
                capabilities: vec![
                    "workflow.*".into(),
                    "ai.*".into(),
                    "capability.*".into(),
                    "audit.*".into(),
                    "theme.*".into(),
                    "hotkey.*".into(),
                    "studio.close".into(),
                    "store.*".into(),
                    "sync.*".into(),
                    "updater.*".into(),
                ],
                max_message_bytes: DEFAULT_MAX_MESSAGE_BYTES as u32,
                max_stream_events: 64,
                supports_cancellation: true,
                supports_resume: false,
            }),
            one_time_session_token: candidate.to_vec(),
        };
        send_message(&mut stream, &hello, DEFAULT_MAX_MESSAGE_BYTES)?;
        hello.one_time_session_token.fill(0);
        let ack: HelloAck = receive_message(&mut stream, DEFAULT_MAX_MESSAGE_BYTES)?;
        if !ack.accepted {
            return Err(BridgeError::HandshakeRejected(ack.rejection_reason));
        }
        let version = ack
            .negotiated_version
            .ok_or(BridgeError::UnsupportedVersion { major: 0, minor: 0 })?;
        if version.major != PROTOCOL_MAJOR || version.minor > PROTOCOL_MINOR {
            return Err(BridgeError::UnsupportedVersion {
                major: version.major,
                minor: version.minor,
            });
        }
        let capabilities = ack
            .negotiated_capabilities
            .ok_or(BridgeError::MissingCapabilities)?;
        if ack.session_id.len() != 32 {
            return Err(BridgeError::Protocol(
                "session id must be exactly 32 bytes".to_owned(),
            ));
        }
        let max_message_bytes = usize::try_from(capabilities.max_message_bytes)
            .map_err(|_| BridgeError::MissingCapabilities)?
            .min(DEFAULT_MAX_MESSAGE_BYTES);
        if max_message_bytes == 0 {
            return Err(BridgeError::MissingCapabilities);
        }
        clear_handshake_timeouts(&mut stream)?;
        Ok((stream, ack.session_id, max_message_bytes))
    }

    pub fn session_id(&self) -> &[u8] {
        &self.session_id
    }
    pub fn max_message_bytes(&self) -> usize {
        self.max_message_bytes
    }

    pub fn call(&mut self, method: &str, payload: &[u8]) -> Result<RpcResponse, BridgeError> {
        let response = self.call_once(method, payload)?;
        if response.status_code == 401 && is_idempotent_method(method) {
            self.rotate_session()?;
            return self.call_once(method, payload);
        }
        Ok(response)
    }

    fn call_once(&mut self, method: &str, payload: &[u8]) -> Result<RpcResponse, BridgeError> {
        if method.trim().is_empty() {
            return Err(BridgeError::InvalidJson("method is required".into()));
        }
        if payload.len() > self.max_message_bytes {
            return Err(BridgeError::PayloadTooLarge {
                limit: self.max_message_bytes,
            });
        }
        let request_id = format!(
            "studio-{}",
            self.next_request_id.fetch_add(1, Ordering::Relaxed)
        );
        let envelope = ControlPlaneRpcEnvelope {
            request_id: request_id.clone(),
            version: Some(ProtocolVersion {
                major: PROTOCOL_MAJOR,
                minor: PROTOCOL_MINOR,
                revision: String::new(),
            }),
            session_id: self.session_id.clone(),
            session_token: self.session_id.clone(),
            method: method.into(),
            payload: payload.to_vec(),
            limit: Some(ResourceLimit {
                max_bytes: self.max_message_bytes as u64,
                max_items: 0,
                timeout_ms: 30_000,
            }),
        };
        let mut encoded = Vec::new();
        envelope.encode(&mut encoded)?;
        write_frame(&mut self.stream, &encoded, self.max_message_bytes)?;
        let reply: RpcReply = receive_message(&mut self.stream, self.max_message_bytes)?;
        if reply.request_id != request_id {
            return Err(BridgeError::Protocol(
                "RPC reply request id mismatch".to_owned(),
            ));
        }
        Ok(reply.into())
    }

    pub fn rotate_session(&mut self) -> Result<(), BridgeError> {
        if self.session_id.len() != 32 {
            return Err(BridgeError::MissingSessionId);
        }
        let candidate = self.session_id.clone();
        let old_stream = std::mem::replace(&mut self.stream, LocalStream::Closed);
        drop(old_stream);
        let result = Self::open_authenticated_stream(&self.socket_path, &candidate);
        let mut candidate = candidate;
        candidate.fill(0);
        let (stream, session_id, max_message_bytes) = result?;
        self.stream = stream;
        self.session_id.fill(0);
        self.session_id = session_id;
        self.max_message_bytes = max_message_bytes;
        Ok(())
    }

    pub fn close(&mut self) {
        self.session_id.fill(0);
        self.session_id.clear();
    }
}
impl Drop for StudioControlClient {
    fn drop(&mut self) {
        self.close();
    }
}

fn is_idempotent_method(method: &str) -> bool {
    matches!(
        method,
        "workflow.list"
            | "workflow.get"
            | "workflow.validate"
            | "workflow.simulate"
            | "ai.typecheck"
            | "ai.permission_diff"
            | "ai.simulate"
            | "ai.rewrite_platform"
            | "capability.list_grants"
            | "audit.query"
            | "audit.verify_chain"
            | "audit.export_jsonl"
            | "theme.get_tokens"
            | "hotkey.list_leases"
            | "hotkey.check_conflicts"
            | "store.list_sources"
            | "store.search"
            | "store.preview_upgrade"
            | "sync.status"
            | "sync.list_conflicts"
            | "updater.check"
    )
}

fn connect_local(path: &Path) -> Result<LocalStream, BridgeError> {
    #[cfg(unix)]
    {
        return Ok(LocalStream::Unix(std::os::unix::net::UnixStream::connect(
            path,
        )?));
    }
    #[cfg(windows)]
    {
        return Ok(LocalStream::NamedPipe(
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)?,
        ));
    }
    #[allow(unreachable_code)]
    Err(BridgeError::UnsupportedPlatform)
}
fn set_handshake_timeouts(stream: &mut LocalStream) -> Result<(), BridgeError> {
    #[cfg(unix)]
    if let LocalStream::Unix(inner) = stream {
        inner.set_read_timeout(Some(std::time::Duration::from_secs(2)))?;
        inner.set_write_timeout(Some(std::time::Duration::from_secs(2)))?;
    }
    let _ = stream;
    Ok(())
}
fn clear_handshake_timeouts(stream: &mut LocalStream) -> Result<(), BridgeError> {
    #[cfg(unix)]
    if let LocalStream::Unix(inner) = stream {
        inner.set_read_timeout(None)?;
        inner.set_write_timeout(None)?;
    }
    let _ = stream;
    Ok(())
}
fn send_message<M: Message>(
    stream: &mut LocalStream,
    message: &M,
    max: usize,
) -> Result<(), BridgeError> {
    let mut encoded = Vec::new();
    message.encode(&mut encoded)?;
    write_frame(stream, &encoded, max)
}
fn receive_message<M: Message + Default>(
    stream: &mut LocalStream,
    max: usize,
) -> Result<M, BridgeError> {
    let bytes = decode_frame(stream, max)?;
    let message = M::decode(bytes.as_slice())?;
    let mut canonical = Vec::with_capacity(bytes.len());
    message.encode(&mut canonical)?;
    if canonical != bytes {
        return Err(BridgeError::Protocol(
            "unknown or non-canonical protobuf field".to_owned(),
        ));
    }
    Ok(message)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FrontendRequest {
    #[serde(default = "default_id")]
    id: Value,
    #[serde(default)]
    jsonrpc: Option<String>,
    method: String,
    #[serde(default)]
    params: Value,
}
fn default_id() -> Value {
    Value::Null
}

#[derive(Debug)]
pub struct FrontendBridge {
    max_payload_bytes: usize,
}

impl FrontendBridge {
    pub const fn new(max_payload_bytes: usize) -> Self {
        Self { max_payload_bytes }
    }
    pub const fn max_payload_bytes(&self) -> usize {
        self.max_payload_bytes
    }
    pub fn is_allowed_method(method: &str) -> bool {
        ALLOWED_METHODS.contains(&method)
    }
    pub fn handle_json_line(
        &mut self,
        line: &str,
        client: &mut StudioControlClient,
    ) -> Result<String, BridgeError> {
        let request: FrontendRequest = serde_json::from_str(line)
            .map_err(|error| BridgeError::InvalidJson(error.to_string()))?;
        if let Some(version) = request.jsonrpc.as_deref()
            && version != "2.0"
        {
            return Err(BridgeError::InvalidJson(
                "unsupported JSON-RPC version".to_owned(),
            ));
        }
        if !Self::is_allowed_method(&request.method) {
            return Err(BridgeError::MethodNotAllowed(request.method));
        }
        let params = if request.params.is_null() {
            json!({})
        } else {
            request.params
        };
        let payload = serde_json::to_vec(&params)
            .map_err(|error| BridgeError::InvalidJson(error.to_string()))?;
        if payload.len() > self.max_payload_bytes || payload.len() > client.max_message_bytes() {
            return Err(BridgeError::PayloadTooLarge {
                limit: self.max_payload_bytes.min(client.max_message_bytes()),
            });
        }
        let response = client.call(&request.method, &payload)?;
        if response.status_code >= 400 {
            return Ok(json!({"jsonrpc":"2.0", "id":request.id, "error":{
                "code":response.error_code, "message":response.error_message, "status":response.status_code
            }}).to_string());
        }
        let result = if response.payload.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&response.payload)
                .unwrap_or_else(|_| json!({"payload_hex":hex::encode(response.payload)}))
        };
        Ok(json!({"jsonrpc":"2.0", "id":request.id, "result":result}).to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    #[test]
    fn frames_are_bounded_big_endian() {
        let frame = encode_frame(b"abc", 8).expect("frame");
        assert_eq!(&frame[..4], &[0, 0, 0, 3]);
        assert_eq!(
            decode_frame(&mut Cursor::new(frame), 8).expect("decode"),
            b"abc"
        );
        assert!(matches!(
            encode_frame(&[0; 9], 8),
            Err(BridgeError::FrameTooLarge { .. })
        ));
    }
    #[test]
    fn allowlist_rejects_unknown_methods() {
        assert!(FrontendBridge::is_allowed_method("workflow.list"));
        assert!(FrontendBridge::is_allowed_method("studio.close"));
        assert!(!FrontendBridge::is_allowed_method("filesystem.read"));
        assert!(!FrontendBridge::is_allowed_method("workflow."));
        assert!(!FrontendBridge::is_allowed_method("workflow.list/evil"));
    }
}
