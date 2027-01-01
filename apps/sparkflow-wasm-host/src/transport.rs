use super::HostError;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::Path;

const FRAME_PREFIX_BYTES: usize = 4;

#[derive(Debug)]
pub(crate) enum UnixStreamCompat {
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixStream),
}

pub(crate) fn write_json_frame(
    stream: &mut UnixStreamCompat,
    value: &impl Serialize,
    max: usize,
) -> Result<(), HostError> {
    let payload = serde_json::to_vec(value)?;
    write_frame(stream, &payload, max)
}

pub(crate) fn read_json_frame<T: for<'de> Deserialize<'de>>(
    stream: &mut UnixStreamCompat,
    max: usize,
) -> Result<T, HostError> {
    let payload = read_frame(stream, max)?;
    Ok(serde_json::from_slice(&payload)?)
}

pub(crate) fn write_frame(
    stream: &mut UnixStreamCompat,
    payload: &[u8],
    max: usize,
) -> Result<(), HostError> {
    if payload.len() > max {
        return Err(HostError::FrameTooLarge { limit: max });
    }
    let length = u32::try_from(payload.len()).map_err(|_| HostError::InvalidFrameLength)?;
    match stream {
        #[cfg(unix)]
        UnixStreamCompat::Unix(stream) => {
            stream.write_all(&length.to_be_bytes())?;
            stream.write_all(payload)?;
            stream.flush()?;
        }
    }
    Ok(())
}

pub(crate) fn read_frame(stream: &mut UnixStreamCompat, max: usize) -> Result<Vec<u8>, HostError> {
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

fn read_exact(stream: &mut UnixStreamCompat, destination: &mut [u8]) -> Result<(), HostError> {
    let mut offset = 0;
    while offset < destination.len() {
        let count = match stream {
            #[cfg(unix)]
            UnixStreamCompat::Unix(stream) => stream.read(&mut destination[offset..])?,
        };
        if count == 0 {
            return Err(HostError::TruncatedFrame);
        }
        offset += count;
    }
    Ok(())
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
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(not(unix))]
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
pub(crate) fn bind_listener(path: &Path) -> Result<std::os::unix::net::UnixListener, HostError> {
    prepare_socket_parent(path)?;
    use std::os::unix::fs::FileTypeExt;
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        if metadata.file_type().is_symlink() || !metadata.file_type().is_socket() {
            return Err(HostError::UnsafeSocketPath);
        }
        std::fs::remove_file(path)?;
    }
    let listener = std::os::unix::net::UnixListener::bind(path)?;
    set_socket_permissions(path)?;
    Ok(listener)
}

#[cfg(unix)]
fn set_socket_permissions(path: &Path) -> Result<(), HostError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}
