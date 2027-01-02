use super::HostError;
#[cfg(windows)]
use crate::windows_transport::{
    WindowsNamedPipeListener, WindowsNamedPipeStream, connect_windows_pipe,
    validate_windows_pipe_name,
};
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

const FRAME_PREFIX_BYTES: usize = 4;

#[derive(Debug)]
pub(crate) enum HostStream {
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixStream),
    #[cfg(windows)]
    NamedPipe(WindowsNamedPipeStream),
    #[cfg(not(any(unix, windows)))]
    Unsupported,
}

impl HostStream {
    pub(crate) fn set_timeouts(
        &mut self,
        read: Option<Duration>,
        write: Option<Duration>,
    ) -> Result<(), HostError> {
        match self {
            #[cfg(unix)]
            Self::Unix(stream) => {
                stream.set_read_timeout(read.map(|d| d.max(Duration::from_micros(1))))?;
                stream.set_write_timeout(write.map(|d| d.max(Duration::from_micros(1))))?;
                Ok(())
            }
            #[cfg(windows)]
            Self::NamedPipe(stream) => {
                stream.set_timeouts(read, write);
                Ok(())
            }
            #[cfg(not(any(unix, windows)))]
            Self::Unsupported => {
                let _ = (read, write);
                Err(HostError::UnsupportedPlatform)
            }
        }
    }
}

impl Read for HostStream {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        match self {
            #[cfg(unix)]
            Self::Unix(stream) => stream.read(bytes),
            #[cfg(windows)]
            Self::NamedPipe(stream) => stream.read(bytes),
            #[cfg(not(any(unix, windows)))]
            Self::Unsupported => {
                let _ = bytes;
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "local IPC transport is unavailable on this platform",
                ))
            }
        }
    }
}

impl Write for HostStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self {
            #[cfg(unix)]
            Self::Unix(stream) => stream.write(bytes),
            #[cfg(windows)]
            Self::NamedPipe(stream) => stream.write(bytes),
            #[cfg(not(any(unix, windows)))]
            Self::Unsupported => {
                let _ = bytes;
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "local IPC transport is unavailable on this platform",
                ))
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            #[cfg(unix)]
            Self::Unix(stream) => stream.flush(),
            #[cfg(windows)]
            Self::NamedPipe(stream) => stream.flush(),
            #[cfg(not(any(unix, windows)))]
            Self::Unsupported => Ok(()),
        }
    }
}

#[derive(Debug)]
pub(crate) enum HostListener {
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixListener),
    #[cfg(windows)]
    NamedPipe(WindowsNamedPipeListener),
    #[cfg(not(any(unix, windows)))]
    Unsupported,
}

impl HostListener {
    pub(crate) fn accept(&mut self, stop: &AtomicBool) -> Result<Option<HostStream>, HostError> {
        match self {
            #[cfg(unix)]
            Self::Unix(listener) => loop {
                if stop.load(std::sync::atomic::Ordering::Acquire) {
                    return Ok(None);
                }
                match listener.accept() {
                    Ok((stream, _)) => return Ok(Some(HostStream::Unix(stream))),
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error.into()),
                }
            },
            #[cfg(windows)]
            Self::NamedPipe(listener) => Ok(listener.accept(stop)?.map(HostStream::NamedPipe)),
            #[cfg(not(any(unix, windows)))]
            Self::Unsupported => {
                let _ = stop;
                Err(HostError::UnsupportedPlatform)
            }
        }
    }
}

pub(crate) fn deadline_exceeded_error() -> HostError {
    HostError::Io(io::Error::new(
        io::ErrorKind::TimedOut,
        "wasm host request exceeded deadline",
    ))
}

pub(crate) fn remaining_until(deadline: Instant) -> Result<Duration, HostError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or_else(deadline_exceeded_error)
}

pub(crate) fn is_timeout_io_error(error: &HostError) -> bool {
    matches!(
        error,
        HostError::Io(io_error)
            if matches!(
                io_error.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            )
    )
}

pub(crate) fn write_json_frame<W: Write>(
    stream: &mut W,
    value: &impl Serialize,
    max: usize,
) -> Result<(), HostError> {
    let payload = serde_json::to_vec(value)?;
    write_frame(stream, &payload, max)
}

pub(crate) fn read_json_frame<R: Read, T: for<'de> Deserialize<'de>>(
    stream: &mut R,
    max: usize,
) -> Result<T, HostError> {
    let payload = read_frame(stream, max)?;
    Ok(serde_json::from_slice(&payload)?)
}

pub(crate) fn write_frame<W: Write>(
    stream: &mut W,
    payload: &[u8],
    max: usize,
) -> Result<(), HostError> {
    if payload.len() > max {
        return Err(HostError::FrameTooLarge { limit: max });
    }
    let length = u32::try_from(payload.len()).map_err(|_| HostError::InvalidFrameLength)?;
    stream.write_all(&length.to_be_bytes())?;
    stream.write_all(payload)?;
    stream.flush()?;
    Ok(())
}

pub(crate) fn read_frame<R: Read>(stream: &mut R, max: usize) -> Result<Vec<u8>, HostError> {
    let mut prefix = [0_u8; FRAME_PREFIX_BYTES];
    read_exact(stream, &mut prefix)?;
    let length =
        usize::try_from(u32::from_be_bytes(prefix)).map_err(|_| HostError::InvalidFrameLength)?;
    if length > max {
        return Err(HostError::FrameTooLarge { limit: max });
    }
    let mut payload = vec![0_u8; length];
    read_exact(stream, &mut payload)?;
    Ok(payload)
}

fn read_exact<R: Read>(stream: &mut R, destination: &mut [u8]) -> Result<(), HostError> {
    let mut offset = 0;
    while offset < destination.len() {
        let count = stream.read(&mut destination[offset..])?;
        if count == 0 {
            return Err(HostError::TruncatedFrame);
        }
        offset += count;
    }
    Ok(())
}

pub(crate) fn write_json_frame_with_deadline(
    stream: &mut HostStream,
    value: &impl Serialize,
    max: usize,
    deadline: Instant,
) -> Result<(), HostError> {
    let payload = serde_json::to_vec(value)?;
    write_frame_with_deadline(stream, &payload, max, deadline)
}

pub(crate) fn read_json_frame_with_deadline<T: for<'de> Deserialize<'de>>(
    stream: &mut HostStream,
    max: usize,
    deadline: Instant,
) -> Result<T, HostError> {
    let payload = read_frame_with_deadline(stream, max, deadline)?;
    Ok(serde_json::from_slice(&payload)?)
}

pub(crate) fn write_frame_with_deadline(
    stream: &mut HostStream,
    payload: &[u8],
    max: usize,
    deadline: Instant,
) -> Result<(), HostError> {
    if payload.len() > max {
        return Err(HostError::FrameTooLarge { limit: max });
    }
    let length = u32::try_from(payload.len()).map_err(|_| HostError::InvalidFrameLength)?;
    write_all_with_deadline(stream, &length.to_be_bytes(), deadline)?;
    write_all_with_deadline(stream, payload, deadline)?;
    let rem = remaining_until(deadline)?;
    stream.set_timeouts(Some(rem), Some(rem))?;
    match stream.flush() {
        Ok(()) => Ok(()),
        Err(err) if is_timeout_kind(err.kind()) => Err(deadline_exceeded_error()),
        Err(err) => Err(HostError::Io(err)),
    }
}

pub(crate) fn read_frame_with_deadline(
    stream: &mut HostStream,
    max: usize,
    deadline: Instant,
) -> Result<Vec<u8>, HostError> {
    let mut prefix = [0_u8; FRAME_PREFIX_BYTES];
    read_exact_with_deadline(stream, &mut prefix, deadline)?;
    let length =
        usize::try_from(u32::from_be_bytes(prefix)).map_err(|_| HostError::InvalidFrameLength)?;
    if length > max {
        return Err(HostError::FrameTooLarge { limit: max });
    }
    let mut payload = vec![0_u8; length];
    read_exact_with_deadline(stream, &mut payload, deadline)?;
    Ok(payload)
}

fn write_all_with_deadline(
    stream: &mut HostStream,
    mut data: &[u8],
    deadline: Instant,
) -> Result<(), HostError> {
    while !data.is_empty() {
        let rem = remaining_until(deadline)?;
        stream.set_timeouts(Some(rem), Some(rem))?;
        match stream.write(data) {
            Ok(0) => {
                return Err(HostError::Io(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write frame to wasm host",
                )));
            }
            Ok(count) => data = &data[count..],
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) if is_timeout_kind(err.kind()) => return Err(deadline_exceeded_error()),
            Err(err) => return Err(HostError::Io(err)),
        }
    }
    Ok(())
}

fn read_exact_with_deadline(
    stream: &mut HostStream,
    destination: &mut [u8],
    deadline: Instant,
) -> Result<(), HostError> {
    let mut offset = 0;
    while offset < destination.len() {
        let rem = remaining_until(deadline)?;
        stream.set_timeouts(Some(rem), Some(rem))?;
        match stream.read(&mut destination[offset..]) {
            Ok(0) => return Err(HostError::TruncatedFrame),
            Ok(count) => offset += count,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) if is_timeout_kind(err.kind()) => return Err(deadline_exceeded_error()),
            Err(err) => return Err(HostError::Io(err)),
        }
    }
    Ok(())
}

fn is_timeout_kind(kind: io::ErrorKind) -> bool {
    matches!(kind, io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)
}

pub(crate) fn decode_token(token: &str) -> Result<Vec<u8>, HostError> {
    if token.len() != 64 {
        return Err(HostError::Authentication(
            "token must be 32-byte hex".to_owned(),
        ));
    }
    let mut bytes = Vec::with_capacity(32);
    let chars = token.as_bytes();
    let mut index = 0;
    while index < chars.len() {
        let high = hex_nibble(chars[index])
            .ok_or_else(|| HostError::Authentication("invalid token".to_owned()))?;
        let low = hex_nibble(chars[index + 1])
            .ok_or_else(|| HostError::Authentication("invalid token".to_owned()))?;
        bytes.push((high << 4) | low);
        index += 2;
    }
    Ok(bytes)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(unix)]
pub(crate) fn prepare_socket_parent(path: &Path) -> Result<(), HostError> {
    let parent = path.parent().ok_or(HostError::UnsafeSocketPath)?;
    std::fs::create_dir_all(parent)?;
    let metadata = std::fs::symlink_metadata(parent)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(HostError::UnsafeSocketPath);
    }
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let uid = unsafe { libc::geteuid() };
    if metadata.uid() != uid {
        return Err(HostError::UnsafeSocketPath);
    }
    if metadata.permissions().mode() & 0o777 != 0o700 {
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn prepare_socket_parent(path: &Path) -> Result<(), HostError> {
    validate_windows_pipe_name(path)?;
    Ok(())
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn prepare_socket_parent(_path: &Path) -> Result<(), HostError> {
    Err(HostError::UnsupportedPlatform)
}

#[cfg(all(unix, test))]
pub(crate) fn bind_private_socket(path: &Path) -> Result<(), HostError> {
    let listener = bind_listener(path)?;
    drop(listener);
    Ok(())
}

#[cfg(unix)]
pub(crate) fn bind_listener(path: &Path) -> Result<HostListener, HostError> {
    prepare_socket_parent(path)?;
    use std::os::unix::fs::FileTypeExt;
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        if metadata.file_type().is_symlink() || !metadata.file_type().is_socket() {
            return Err(HostError::UnsafeSocketPath);
        }
        if std::os::unix::net::UnixStream::connect(path).is_ok() {
            return Err(HostError::UnsafeSocketPath);
        }
        std::fs::remove_file(path)?;
    }
    let listener = std::os::unix::net::UnixListener::bind(path)?;
    set_socket_permissions(path)?;
    Ok(HostListener::Unix(listener))
}

#[cfg(windows)]
pub(crate) fn bind_listener(path: &Path) -> Result<HostListener, HostError> {
    Ok(HostListener::NamedPipe(WindowsNamedPipeListener::bind(
        path,
    )?))
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn bind_listener(_path: &Path) -> Result<HostListener, HostError> {
    Err(HostError::UnsupportedPlatform)
}

#[cfg(test)]
pub(crate) fn connect_stream(path: &Path) -> Result<HostStream, HostError> {
    connect_stream_with_deadline(path, Instant::now() + crate::HANDSHAKE_TIMEOUT)
}

#[cfg(unix)]
pub(crate) fn connect_stream_with_deadline(
    path: &Path,
    deadline: Instant,
) -> Result<HostStream, HostError> {
    remaining_until(deadline)?;
    Ok(HostStream::Unix(std::os::unix::net::UnixStream::connect(
        path,
    )?))
}

#[cfg(windows)]
pub(crate) fn connect_stream_with_deadline(
    path: &Path,
    deadline: Instant,
) -> Result<HostStream, HostError> {
    remaining_until(deadline)?;
    Ok(HostStream::NamedPipe(connect_windows_pipe(path, deadline)?))
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn connect_stream_with_deadline(
    _path: &Path,
    deadline: Instant,
) -> Result<HostStream, HostError> {
    let _ = deadline;
    Err(HostError::UnsupportedPlatform)
}

pub(crate) fn cleanup_endpoint(path: &Path) {
    #[cfg(unix)]
    let _ = std::fs::remove_file(path);
    #[cfg(not(unix))]
    let _ = path;
}

pub(crate) fn wake_listener(path: &Path) {
    #[cfg(unix)]
    let _ = std::os::unix::net::UnixStream::connect(path);
    #[cfg(not(unix))]
    let _ = path;
}

#[cfg(unix)]
fn set_socket_permissions(path: &Path) -> Result<(), HostError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}
