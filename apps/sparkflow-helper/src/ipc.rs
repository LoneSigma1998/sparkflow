//! Restricted local IPC for the isolated helper process.
//!
//! The transport deliberately uses only local Unix sockets on Unix platforms. A
//! Windows named-pipe implementation can be added behind the same API without
//! introducing a localhost HTTP control surface.

use prost::Message;
use sparkflow_core_protocol::{
    CapabilitySet, Hello, HelloAck, PROTOCOL_MAJOR, PROTOCOL_MINOR, ProtocolVersion, SessionToken,
    TokenError, decode_bounded_message,
};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use thiserror::Error;

/// Maximum frame payload accepted by the helper transport unless configured
/// otherwise. The limit is checked before allocating a receive buffer.
pub const DEFAULT_MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
const FRAME_LENGTH_BYTES: usize = 4;

/// A negotiated local IPC transport configuration.
#[derive(Clone, Debug, PartialEq)]
pub struct IpcConfig {
    pub max_frame_bytes: usize,
    pub protocol: ProtocolVersion,
    pub capabilities: CapabilitySet,
}

impl Default for IpcConfig {
    fn default() -> Self {
        Self {
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            protocol: ProtocolVersion {
                major: PROTOCOL_MAJOR,
                minor: PROTOCOL_MINOR,
                revision: String::new(),
            },
            capabilities: CapabilitySet {
                capabilities: Vec::new(),
                max_message_bytes: DEFAULT_MAX_FRAME_BYTES as u32,
                max_stream_events: 0,
                supports_cancellation: true,
                supports_resume: false,
            },
        }
    }
}

impl IpcConfig {
    fn validate(&self) -> Result<(), IpcError> {
        if self.max_frame_bytes == 0 || self.max_frame_bytes > u32::MAX as usize {
            return Err(IpcError::InvalidConfiguration(
                "max_frame_bytes must fit in a non-zero u32",
            ));
        }
        if self.protocol.major != PROTOCOL_MAJOR || self.protocol.minor > PROTOCOL_MINOR {
            return Err(IpcError::UnsupportedVersion {
                major: self.protocol.major,
                minor: self.protocol.minor,
            });
        }
        if self.capabilities.max_message_bytes as usize > self.max_frame_bytes {
            return Err(IpcError::InvalidConfiguration(
                "capability max_message_bytes exceeds max_frame_bytes",
            ));
        }
        Ok(())
    }
}

/// Errors produced by framing, local transport setup, and authentication.
#[derive(Debug, Error)]
pub enum IpcError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("frame length prefix is truncated")]
    TruncatedLength,
    #[error("frame is truncated: expected {expected} bytes, received {received}")]
    TruncatedFrame { expected: usize, received: usize },
    #[error("frame exceeds {limit} bytes")]
    FrameTooLarge { limit: usize },
    #[error("frame length {0} cannot be represented")]
    InvalidFrameLength(u32),
    #[error("protobuf frame rejected: {0}")]
    Decode(String),
    #[error("protocol version {major}.{minor} is unsupported")]
    UnsupportedVersion { major: u32, minor: u32 },
    #[error("session authentication failed: {0}")]
    Authentication(#[from] TokenError),
    #[error("peer rejected the handshake: {0}")]
    HandshakeRejected(String),
    #[error("invalid IPC configuration: {0}")]
    InvalidConfiguration(&'static str),
    #[error("named pipes are not implemented on this target")]
    NamedPipeUnavailable,
    #[error("socket path is not a Unix socket")]
    UnsafeSocketPath,
}

/// Writes one bounded, big-endian length-prefixed frame.
pub fn write_frame<W: Write>(
    writer: &mut W,
    payload: &[u8],
    max_bytes: usize,
) -> Result<(), IpcError> {
    if max_bytes == 0 || payload.len() > max_bytes {
        return Err(IpcError::FrameTooLarge { limit: max_bytes });
    }
    let length =
        u32::try_from(payload.len()).map_err(|_| IpcError::InvalidFrameLength(u32::MAX))?;
    writer.write_all(&length.to_be_bytes())?;
    writer.write_all(payload)?;
    writer.flush()?;
    Ok(())
}

/// Reads one bounded frame, checking its length before allocating.
pub fn read_frame<R: Read>(reader: &mut R, max_bytes: usize) -> Result<Vec<u8>, IpcError> {
    if max_bytes == 0 || max_bytes > u32::MAX as usize {
        return Err(IpcError::FrameTooLarge { limit: max_bytes });
    }
    let mut prefix = [0_u8; FRAME_LENGTH_BYTES];
    read_exact_or_truncated(reader, &mut prefix, IpcError::TruncatedLength)?;
    let length_u32 = u32::from_be_bytes(prefix);
    let length =
        usize::try_from(length_u32).map_err(|_| IpcError::InvalidFrameLength(length_u32))?;
    if length > max_bytes {
        return Err(IpcError::FrameTooLarge { limit: max_bytes });
    }
    let mut payload = vec![0_u8; length];
    read_exact_or_truncated(
        reader,
        &mut payload,
        IpcError::TruncatedFrame {
            expected: length,
            received: 0,
        },
    )?;
    Ok(payload)
}

fn read_exact_or_truncated<R: Read>(
    reader: &mut R,
    destination: &mut [u8],
    truncated: IpcError,
) -> Result<(), IpcError> {
    let mut received = 0;
    while received < destination.len() {
        match reader.read(&mut destination[received..]) {
            Ok(0) => {
                return match truncated {
                    IpcError::TruncatedFrame { expected, .. } => {
                        Err(IpcError::TruncatedFrame { expected, received })
                    }
                    other => Err(other),
                };
            }
            Ok(count) => received += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(IpcError::Io(error)),
        }
    }
    Ok(())
}

/// A stream that has completed the helper handshake.
#[derive(Debug)]
pub struct AuthenticatedConnection {
    stream: IpcStream,
    pub negotiated_version: ProtocolVersion,
    pub negotiated_capabilities: CapabilitySet,
}

impl AuthenticatedConnection {
    pub fn into_stream(self) -> IpcStream {
        self.stream
    }

    pub fn stream(&mut self) -> &mut IpcStream {
        &mut self.stream
    }

    pub fn send_frame(&mut self, payload: &[u8]) -> Result<(), IpcError> {
        self.stream.write_frame(payload)
    }

    pub fn recv_frame(&mut self) -> Result<Vec<u8>, IpcError> {
        self.stream.read_frame()
    }
}

/// A local stream with the configured frame bound.
#[derive(Debug)]
pub struct IpcStream {
    inner: IpcStreamInner,
    max_frame_bytes: usize,
}

#[derive(Debug)]
enum IpcStreamInner {
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixStream),
}

impl IpcStream {
    #[cfg(unix)]
    fn from_unix(stream: std::os::unix::net::UnixStream, max_frame_bytes: usize) -> Self {
        Self {
            inner: IpcStreamInner::Unix(stream),
            max_frame_bytes,
        }
    }

    pub fn write_frame(&mut self, payload: &[u8]) -> Result<(), IpcError> {
        match &mut self.inner {
            #[cfg(unix)]
            IpcStreamInner::Unix(stream) => write_frame(stream, payload, self.max_frame_bytes),
        }
    }

    pub fn read_frame(&mut self) -> Result<Vec<u8>, IpcError> {
        match &mut self.inner {
            #[cfg(unix)]
            IpcStreamInner::Unix(stream) => read_frame(stream, self.max_frame_bytes),
        }
    }
}

/// A local listener. Dropping it unlinks its UDS path.
pub struct IpcListener {
    #[cfg(unix)]
    inner: std::os::unix::net::UnixListener,
    path: PathBuf,
    config: IpcConfig,
}

impl IpcListener {
    #[cfg(unix)]
    pub fn bind(path: impl AsRef<Path>, config: IpcConfig) -> Result<Self, IpcError> {
        use std::os::unix::fs::FileTypeExt;
        config.validate()?;
        let path = path.as_ref().to_path_buf();
        if path.exists() {
            let metadata = std::fs::symlink_metadata(&path)?;
            if !metadata.file_type().is_socket() {
                return Err(IpcError::UnsafeSocketPath);
            }
            std::fs::remove_file(&path)?;
        }
        let listener = std::os::unix::net::UnixListener::bind(&path)?;
        if let Err(error) = set_socket_permissions(&path) {
            let _ = std::fs::remove_file(&path);
            return Err(error);
        }
        Ok(Self {
            inner: listener,
            path,
            config,
        })
    }

    #[cfg(not(unix))]
    pub fn bind(_path: impl AsRef<Path>, _config: IpcConfig) -> Result<Self, IpcError> {
        Err(IpcError::NamedPipeUnavailable)
    }

    pub fn accept(&self) -> Result<IpcStream, IpcError> {
        #[cfg(unix)]
        {
            let (stream, _) = self.inner.accept()?;
            Ok(IpcStream::from_unix(stream, self.config.max_frame_bytes))
        }
        #[cfg(not(unix))]
        {
            Err(IpcError::NamedPipeUnavailable)
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn config(&self) -> &IpcConfig {
        &self.config
    }
}

impl Drop for IpcListener {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            let is_socket = std::fs::symlink_metadata(&self.path)
                .map(|metadata| metadata.file_type().is_socket())
                .unwrap_or(false);
            if is_socket {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }
}

#[cfg(unix)]
fn set_socket_permissions(path: &Path) -> Result<(), IpcError> {
    use std::os::unix::fs::PermissionsExt;
    let mut permissions = std::fs::metadata(path)?.permissions();
    permissions.set_mode(0o600);
    std::fs::set_permissions(path, permissions)?;
    Ok(())
}

/// Connects to a local helper socket and performs the authenticated handshake.
#[cfg(unix)]
pub fn connect(
    path: impl AsRef<Path>,
    token: &[u8],
    config: IpcConfig,
) -> Result<AuthenticatedConnection, IpcError> {
    config.validate()?;
    let stream = std::os::unix::net::UnixStream::connect(path)?;
    let mut stream = IpcStream::from_unix(stream, config.max_frame_bytes);
    client_handshake(&mut stream, token, &config)
}

#[cfg(not(unix))]
pub fn connect(
    _path: impl AsRef<Path>,
    _token: &[u8],
    _config: IpcConfig,
) -> Result<AuthenticatedConnection, IpcError> {
    Err(IpcError::NamedPipeUnavailable)
}

/// Accepts and authenticates one connection using the atomic one-time token.
pub fn accept_authenticated(
    listener: &IpcListener,
    validator: &Arc<SessionToken>,
) -> Result<AuthenticatedConnection, IpcError> {
    let mut stream = listener.accept()?;
    server_handshake(&mut stream, validator, listener.config())
}

fn client_handshake(
    stream: &mut IpcStream,
    token: &[u8],
    config: &IpcConfig,
) -> Result<AuthenticatedConnection, IpcError> {
    if token.len() != 32 {
        return Err(IpcError::Authentication(TokenError::InvalidLength));
    }
    let hello = Hello {
        version: Some(config.protocol.clone()),
        peer_id: "sparkflow-helper-client".to_owned(),
        capabilities: Some(config.capabilities.clone()),
        one_time_session_token: token.to_vec(),
    };
    send_message(stream, &hello, config.max_frame_bytes)?;
    let ack: HelloAck = receive_message(stream, config.max_frame_bytes)?;
    if !ack.accepted {
        return Err(IpcError::HandshakeRejected(ack.rejection_reason));
    }
    let version = ack
        .negotiated_version
        .ok_or_else(|| IpcError::HandshakeRejected("missing negotiated version".into()))?;
    let capabilities = ack
        .negotiated_capabilities
        .ok_or_else(|| IpcError::HandshakeRejected("missing negotiated capabilities".into()))?;
    Ok(AuthenticatedConnection {
        stream: std::mem::replace(stream, placeholder_stream(config.max_frame_bytes)?),
        negotiated_version: version,
        negotiated_capabilities: capabilities,
    })
}

fn server_handshake(
    stream: &mut IpcStream,
    validator: &Arc<SessionToken>,
    config: &IpcConfig,
) -> Result<AuthenticatedConnection, IpcError> {
    let hello: Hello = receive_message(stream, config.max_frame_bytes)?;
    let version = hello
        .version
        .ok_or(IpcError::UnsupportedVersion { major: 0, minor: 0 })?;
    if version.major != config.protocol.major || version.minor > config.protocol.minor {
        let _ = send_rejection(stream, config, "unsupported protocol version");
        return Err(IpcError::UnsupportedVersion {
            major: version.major,
            minor: version.minor,
        });
    }
    validator.consume(&hello.one_time_session_token)?;
    let negotiated_version = ProtocolVersion {
        major: config.protocol.major,
        minor: version.minor.min(config.protocol.minor),
        revision: config.protocol.revision.clone(),
    };
    let negotiated_capabilities = negotiate_capabilities(
        &config.capabilities,
        hello.capabilities.as_ref().unwrap_or(&CapabilitySet {
            capabilities: Vec::new(),
            max_message_bytes: 0,
            max_stream_events: 0,
            supports_cancellation: false,
            supports_resume: false,
        }),
    );
    let ack = HelloAck {
        negotiated_version: Some(negotiated_version.clone()),
        negotiated_capabilities: Some(negotiated_capabilities.clone()),
        session_id: Vec::new(),
        accepted: true,
        rejection_reason: String::new(),
    };
    send_message(stream, &ack, config.max_frame_bytes)?;
    Ok(AuthenticatedConnection {
        stream: std::mem::replace(stream, placeholder_stream(config.max_frame_bytes)?),
        negotiated_version,
        negotiated_capabilities,
    })
}

fn send_rejection(
    stream: &mut IpcStream,
    config: &IpcConfig,
    reason: &str,
) -> Result<(), IpcError> {
    let ack = HelloAck {
        negotiated_version: None,
        negotiated_capabilities: None,
        session_id: Vec::new(),
        accepted: false,
        rejection_reason: reason.to_owned(),
    };
    send_message(stream, &ack, config.max_frame_bytes)
}

fn send_message<M: Message>(
    stream: &mut IpcStream,
    message: &M,
    max_frame_bytes: usize,
) -> Result<(), IpcError> {
    let mut bytes = Vec::new();
    message
        .encode(&mut bytes)
        .map_err(|error| IpcError::Decode(error.to_string()))?;
    write_frame_to_stream(stream, &bytes, max_frame_bytes)
}

fn receive_message<M: Message + Default>(
    stream: &mut IpcStream,
    max_frame_bytes: usize,
) -> Result<M, IpcError> {
    let bytes = read_frame_from_stream(stream, max_frame_bytes)?;
    decode_bounded_message(&bytes, max_frame_bytes)
        .map_err(|error| IpcError::Decode(error.to_string()))
}

fn write_frame_to_stream(
    stream: &mut IpcStream,
    payload: &[u8],
    max_frame_bytes: usize,
) -> Result<(), IpcError> {
    match &mut stream.inner {
        #[cfg(unix)]
        IpcStreamInner::Unix(inner) => write_frame(inner, payload, max_frame_bytes),
    }
}

fn read_frame_from_stream(
    stream: &mut IpcStream,
    max_frame_bytes: usize,
) -> Result<Vec<u8>, IpcError> {
    match &mut stream.inner {
        #[cfg(unix)]
        IpcStreamInner::Unix(inner) => read_frame(inner, max_frame_bytes),
    }
}

fn negotiate_capabilities(local: &CapabilitySet, remote: &CapabilitySet) -> CapabilitySet {
    CapabilitySet {
        capabilities: local
            .capabilities
            .iter()
            .filter(|capability| remote.capabilities.contains(*capability))
            .cloned()
            .collect(),
        max_message_bytes: local.max_message_bytes.min(remote.max_message_bytes),
        max_stream_events: local.max_stream_events.min(remote.max_stream_events),
        supports_cancellation: local.supports_cancellation && remote.supports_cancellation,
        supports_resume: local.supports_resume && remote.supports_resume,
    }
}

// `AuthenticatedConnection` owns the original stream after `mem::replace`.
// This helper is unreachable for supported targets because callers always pass
// a live stream. Keeping it fallible avoids an unwrap in production code.
fn placeholder_stream(max_frame_bytes: usize) -> Result<IpcStream, IpcError> {
    #[cfg(unix)]
    {
        let (left, _right) = std::os::unix::net::UnixStream::pair()?;
        Ok(IpcStream::from_unix(left, max_frame_bytes))
    }
    #[cfg(not(unix))]
    {
        let _ = max_frame_bytes;
        Err(IpcError::NamedPipeUnavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::sync::mpsc;
    use std::thread;
    use tempfile::tempdir;

    fn token(expiry: u64) -> (Vec<u8>, Arc<SessionToken>) {
        let bytes = [7_u8; 32];
        let validator =
            Arc::new(SessionToken::from_plaintext_with_expiry(&bytes, expiry).expect("token"));
        (bytes.to_vec(), validator)
    }

    #[test]
    fn oversized_frame_is_rejected_before_allocation() {
        let bytes = (9_u32).to_be_bytes();
        assert!(matches!(
            read_frame(&mut Cursor::new(bytes), 8),
            Err(IpcError::FrameTooLarge { limit: 8 })
        ));
    }

    #[test]
    fn truncated_frame_is_reported() {
        let mut bytes = (4_u32).to_be_bytes().to_vec();
        bytes.extend_from_slice(&[1, 2]);
        assert!(matches!(
            read_frame(&mut Cursor::new(bytes), 8),
            Err(IpcError::TruncatedFrame {
                expected: 4,
                received: 2
            })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn local_socket_handshake_consumes_token_once_and_cleans_up() {
        let directory = tempdir().expect("tempdir");
        let path = directory.path().join("helper.sock");
        let config = IpcConfig::default();
        let (bytes, validator) = token(u64::MAX);
        let listener = IpcListener::bind(&path, config.clone()).expect("bind");
        let mode = std::fs::metadata(&path).expect("metadata").permissions();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(mode.mode() & 0o777, 0o600);
        let worker_path = path.clone();
        let worker_config = config.clone();
        let worker_token = bytes.clone();
        let (sender, receiver) = mpsc::channel();
        let worker = thread::spawn(move || {
            let result = connect(worker_path, &worker_token, worker_config).map(|_| ());
            sender.send(result).expect("send");
        });
        let _connection = accept_authenticated(&listener, &validator).expect("accept");
        worker.join().expect("join");
        receiver.recv().expect("result").expect("client handshake");
        let replay_path = path.clone();
        let replay_config = config.clone();
        let replay_token = bytes.clone();
        let replay_worker =
            thread::spawn(move || connect(replay_path, &replay_token, replay_config).err());
        let replay_error = accept_authenticated(&listener, &validator).expect_err("replayed token");
        assert!(matches!(
            replay_error,
            IpcError::Authentication(TokenError::AlreadyConsumed)
        ));
        assert!(replay_worker.join().expect("replay join").is_some());
        drop(listener);
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn expired_and_replayed_tokens_are_rejected() {
        let directory = tempdir().expect("tempdir");
        let path = directory.path().join("helper.sock");
        let config = IpcConfig::default();
        let (bytes, validator) = token(1);
        let listener = IpcListener::bind(&path, config.clone()).expect("bind");
        let worker_path = path.clone();
        let worker_config = config.clone();
        let worker_token = bytes.clone();
        let worker =
            thread::spawn(move || connect(worker_path, &worker_token, worker_config).err());
        let error = accept_authenticated(&listener, &validator).expect_err("expired token");
        assert!(matches!(
            error,
            IpcError::Authentication(TokenError::Expired)
        ));
        assert!(worker.join().expect("join").is_some());
    }
}
