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
#[cfg(unix)]
const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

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
        if self.capabilities.max_message_bytes == 0 {
            return Err(IpcError::InvalidConfiguration(
                "capability max_message_bytes must be non-zero",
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
    #[cfg(not(unix))]
    #[allow(dead_code)]
    Unsupported,
}

impl IpcStream {
    #[cfg(unix)]
    fn from_unix(stream: std::os::unix::net::UnixStream, max_frame_bytes: usize) -> Self {
        Self {
            inner: IpcStreamInner::Unix(stream),
            max_frame_bytes,
        }
    }

    #[cfg(unix)]
    fn set_timeouts(&self, timeout: std::time::Duration) -> Result<(), IpcError> {
        match &self.inner {
            IpcStreamInner::Unix(stream) => {
                stream.set_read_timeout(Some(timeout))?;
                stream.set_write_timeout(Some(timeout))?;
                Ok(())
            }
        }
    }

    #[cfg(unix)]
    fn clear_timeouts(&self) -> Result<(), IpcError> {
        match &self.inner {
            IpcStreamInner::Unix(stream) => {
                stream.set_read_timeout(None)?;
                stream.set_write_timeout(None)?;
                Ok(())
            }
        }
    }

    #[cfg(not(unix))]
    fn clear_timeouts(&self) -> Result<(), IpcError> {
        Ok(())
    }

    fn set_max_frame_bytes(&mut self, max_frame_bytes: usize) -> Result<(), IpcError> {
        if max_frame_bytes == 0 || max_frame_bytes > u32::MAX as usize {
            return Err(IpcError::InvalidConfiguration(
                "negotiated max_message_bytes must fit in a non-zero u32",
            ));
        }
        self.max_frame_bytes = max_frame_bytes;
        Ok(())
    }

    pub fn write_frame(&mut self, payload: &[u8]) -> Result<(), IpcError> {
        match &mut self.inner {
            #[cfg(unix)]
            IpcStreamInner::Unix(stream) => write_frame(stream, payload, self.max_frame_bytes),
            #[cfg(not(unix))]
            IpcStreamInner::Unsupported => {
                let _ = payload;
                Err(IpcError::NamedPipeUnavailable)
            }
        }
    }

    pub fn read_frame(&mut self) -> Result<Vec<u8>, IpcError> {
        match &mut self.inner {
            #[cfg(unix)]
            IpcStreamInner::Unix(stream) => read_frame(stream, self.max_frame_bytes),
            #[cfg(not(unix))]
            IpcStreamInner::Unsupported => Err(IpcError::NamedPipeUnavailable),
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
        config.validate()?;
        let path = path.as_ref().to_path_buf();
        ensure_private_parent(path.parent().unwrap_or_else(|| Path::new(".")))?;
        use std::os::unix::fs::FileTypeExt;
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    return Err(IpcError::UnsafeSocketPath);
                }
                if !metadata.file_type().is_socket() {
                    return Err(IpcError::UnsafeSocketPath);
                }
                if std::os::unix::net::UnixStream::connect(&path).is_ok() {
                    return Err(IpcError::UnsafeSocketPath);
                }
                std::fs::remove_file(&path)?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(IpcError::Io(error)),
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
    pub fn bind(_path: impl AsRef<Path>, config: IpcConfig) -> Result<Self, IpcError> {
        config.validate()?;
        Err(IpcError::NamedPipeUnavailable)
    }

    pub fn accept(&self) -> Result<IpcStream, IpcError> {
        #[cfg(unix)]
        {
            let (stream, _) = self.inner.accept()?;
            let stream = IpcStream::from_unix(stream, self.config.max_frame_bytes);
            stream.set_timeouts(HANDSHAKE_TIMEOUT)?;
            Ok(stream)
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

#[cfg(unix)]
fn ensure_private_parent(parent: &Path) -> Result<(), IpcError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    if parent.as_os_str().is_empty() {
        return Err(IpcError::InvalidConfiguration("socket parent is empty"));
    }
    if !parent.exists() {
        std::fs::create_dir_all(parent)?;
        let mut permissions = std::fs::metadata(parent)?.permissions();
        permissions.set_mode(0o700);
        std::fs::set_permissions(parent, permissions)?;
    }
    let metadata = std::fs::symlink_metadata(parent)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(IpcError::UnsafeSocketPath);
    }
    let mode = metadata.permissions().mode() & 0o777;
    let current_uid = unsafe { libc::geteuid() };
    if metadata.uid() != current_uid || mode != 0o700 {
        return Err(IpcError::InvalidConfiguration(
            "socket parent must be current-user-owned and mode 0700",
        ));
    }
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
    let stream = IpcStream::from_unix(stream, config.max_frame_bytes);
    stream.set_timeouts(HANDSHAKE_TIMEOUT)?;
    client_handshake(stream, token, &config)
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
    let stream = listener.accept()?;
    server_handshake(stream, validator, listener.config())
}

#[cfg(unix)]
fn client_handshake(
    mut stream: IpcStream,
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
    send_message(&mut stream, &hello, config.max_frame_bytes)?;
    let ack: HelloAck = receive_message(&mut stream, config.max_frame_bytes)?;
    if !ack.accepted {
        return Err(IpcError::HandshakeRejected(ack.rejection_reason));
    }
    let version = ack
        .negotiated_version
        .ok_or_else(|| IpcError::HandshakeRejected("missing negotiated version".into()))?;
    let capabilities = ack
        .negotiated_capabilities
        .ok_or_else(|| IpcError::HandshakeRejected("missing negotiated capabilities".into()))?;
    let max_frame_bytes = negotiated_frame_limit(&capabilities, config.max_frame_bytes)?;
    let mut negotiated_capabilities = capabilities;
    negotiated_capabilities.max_message_bytes =
        u32::try_from(max_frame_bytes).map_err(|_| IpcError::InvalidFrameLength(u32::MAX))?;
    stream.set_max_frame_bytes(max_frame_bytes)?;
    stream.clear_timeouts()?;
    Ok(AuthenticatedConnection {
        stream,
        negotiated_version: version,
        negotiated_capabilities,
    })
}

fn server_handshake(
    mut stream: IpcStream,
    validator: &Arc<SessionToken>,
    config: &IpcConfig,
) -> Result<AuthenticatedConnection, IpcError> {
    let hello: Hello = receive_message(&mut stream, config.max_frame_bytes)?;
    let version = hello
        .version
        .ok_or(IpcError::UnsupportedVersion { major: 0, minor: 0 })?;
    if version.major != config.protocol.major || version.minor > config.protocol.minor {
        let _ = send_rejection(&mut stream, config, "unsupported protocol version");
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
    let remote_capabilities = hello.capabilities.as_ref().unwrap_or(&config.capabilities);
    let mut negotiated_capabilities =
        negotiate_capabilities(&config.capabilities, remote_capabilities);
    let effective_limit = usize::try_from(negotiated_capabilities.max_message_bytes)
        .map_err(|_| IpcError::InvalidFrameLength(negotiated_capabilities.max_message_bytes))?
        .min(config.max_frame_bytes);
    negotiated_capabilities.max_message_bytes =
        u32::try_from(effective_limit).map_err(|_| IpcError::InvalidFrameLength(u32::MAX))?;
    let ack = HelloAck {
        negotiated_version: Some(negotiated_version.clone()),
        negotiated_capabilities: Some(negotiated_capabilities.clone()),
        session_id: Vec::new(),
        accepted: true,
        rejection_reason: String::new(),
    };
    send_message(&mut stream, &ack, config.max_frame_bytes)?;
    let max_frame_bytes = negotiated_frame_limit(&negotiated_capabilities, config.max_frame_bytes)?;
    stream.set_max_frame_bytes(max_frame_bytes)?;
    stream.clear_timeouts()?;
    Ok(AuthenticatedConnection {
        stream,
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
        #[cfg(not(unix))]
        IpcStreamInner::Unsupported => {
            let _ = (payload, max_frame_bytes);
            Err(IpcError::NamedPipeUnavailable)
        }
    }
}

fn read_frame_from_stream(
    stream: &mut IpcStream,
    max_frame_bytes: usize,
) -> Result<Vec<u8>, IpcError> {
    match &mut stream.inner {
        #[cfg(unix)]
        IpcStreamInner::Unix(inner) => read_frame(inner, max_frame_bytes),
        #[cfg(not(unix))]
        IpcStreamInner::Unsupported => {
            let _ = max_frame_bytes;
            Err(IpcError::NamedPipeUnavailable)
        }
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

fn negotiated_frame_limit(
    capabilities: &CapabilitySet,
    server_limit: usize,
) -> Result<usize, IpcError> {
    let limit = usize::try_from(capabilities.max_message_bytes)
        .map_err(|_| IpcError::InvalidFrameLength(capabilities.max_message_bytes))?;
    if limit == 0 || limit > server_limit {
        return Err(IpcError::InvalidConfiguration(
            "negotiated max_message_bytes must be non-zero and within server limit",
        ));
    }
    Ok(limit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    #[cfg(unix)]
    use std::sync::mpsc;
    #[cfg(unix)]
    use std::thread;
    #[cfg(unix)]
    use tempfile::tempdir;

    #[cfg(unix)]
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
        set_directory_mode(&directory);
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
        set_directory_mode(&directory);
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

    #[cfg(unix)]
    #[test]
    fn shared_parent_directory_is_rejected() {
        let directory = tempdir().expect("tempdir");
        let path = directory.path().join("helper.sock");
        let error = match IpcListener::bind(&path, IpcConfig::default()) {
            Ok(_) => panic!("shared parent accepted"),
            Err(error) => error,
        };
        assert!(matches!(error, IpcError::InvalidConfiguration(_)));
    }

    #[cfg(unix)]
    #[test]
    fn symlink_parent_directory_is_rejected() {
        let directory = tempdir().expect("tempdir");
        let target = directory.path().join("target");
        std::fs::create_dir(&target).expect("target directory");
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(&target, &link).expect("parent symlink");
        let path = link.join("helper.sock");
        let error = match IpcListener::bind(&path, IpcConfig::default()) {
            Ok(_) => panic!("symlink parent accepted"),
            Err(error) => error,
        };
        assert!(matches!(error, IpcError::UnsafeSocketPath));
    }

    #[cfg(unix)]
    #[test]
    fn invalid_probe_does_not_prevent_later_valid_handshake() {
        let directory = tempdir().expect("tempdir");
        set_directory_mode(&directory);
        let path = directory.path().join("helper.sock");
        let config = IpcConfig::default();
        let (token_bytes, validator) = token(u64::MAX);
        let listener = IpcListener::bind(&path, config.clone()).expect("bind");

        let bad_path = path.clone();
        let bad_config = config.clone();
        let bad = thread::spawn(move || connect(bad_path, &[8_u8; 32], bad_config).err());
        let bad_error = accept_authenticated(&listener, &validator).expect_err("bad token");
        assert!(matches!(
            bad_error,
            IpcError::Authentication(TokenError::Mismatch)
        ));
        assert!(bad.join().expect("bad join").is_some());

        let good_path = path.clone();
        let good_config = config.clone();
        let good_token = token_bytes.clone();
        let good = thread::spawn(move || connect(good_path, &good_token, good_config).map(|_| ()));
        let _connection = accept_authenticated(&listener, &validator).expect("good handshake");
        assert!(good.join().expect("good join").is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn negotiated_frame_limit_is_enforced_after_handshake() {
        let directory = tempdir().expect("tempdir");
        set_directory_mode(&directory);
        let path = directory.path().join("helper.sock");
        let config = IpcConfig {
            max_frame_bytes: 1024,
            capabilities: CapabilitySet {
                max_message_bytes: 16,
                ..IpcConfig::default().capabilities
            },
            ..IpcConfig::default()
        };
        let (token_bytes, validator) = token(u64::MAX);
        let listener = IpcListener::bind(&path, config.clone()).expect("bind");
        let client_path = path.clone();
        let client_config = config.clone();
        let (ready_tx, ready_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let client = thread::spawn(move || {
            let result = connect(client_path, &token_bytes, client_config);
            ready_tx.send(result.is_ok()).expect("ready send");
            let _ = release_rx.recv();
        });
        let mut server = accept_authenticated(&listener, &validator).expect("accept");
        assert!(ready_rx.recv().expect("ready"));
        assert_eq!(server.negotiated_capabilities.max_message_bytes, 16);
        assert!(matches!(
            server.send_frame(&[0_u8; 17]),
            Err(IpcError::FrameTooLarge { limit: 16 })
        ));
        release_tx.send(()).expect("release send");
        client.join().expect("client join");
    }

    #[cfg(unix)]
    fn set_directory_mode(directory: &tempfile::TempDir) {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = std::fs::metadata(directory.path())
            .expect("metadata")
            .permissions();
        permissions.set_mode(0o700);
        std::fs::set_permissions(directory.path(), permissions).expect("permissions");
    }
}
