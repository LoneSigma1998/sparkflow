use super::HostError;
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

const FRAME_PREFIX_BYTES: usize = 4;
const WINDOWS_PIPE_PREFIX: &str = r"\\.\pipe\";
const MAX_WINDOWS_PIPE_PATH_CHARS: usize = 256;

#[cfg(windows)]
const WINDOWS_PIPE_BUFFER_BYTES: u32 = 64 * 1024;
#[cfg(windows)]
const CONNECT_POLL_INTERVAL_MS: u32 = 20;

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
                stream.set_read_timeout(read)?;
                stream.set_write_timeout(write)?;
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
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ) =>
        {
            Err(deadline_exceeded_error())
        }
        Err(error) => Err(HostError::Io(error)),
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
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(deadline_exceeded_error());
            }
            Err(error) => return Err(HostError::Io(error)),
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
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(deadline_exceeded_error());
            }
            Err(error) => return Err(HostError::Io(error)),
        }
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

/// Validates that a Windows Named Pipe endpoint stays strictly in the local
/// `\\.\pipe\<name>` namespace with a bounded, safe pipe name.
pub fn validate_windows_pipe_name(path: &Path) -> Result<String, HostError> {
    let raw = path.to_str().ok_or(HostError::UnsafeSocketPath)?;
    if raw.len() > MAX_WINDOWS_PIPE_PATH_CHARS {
        return Err(HostError::UnsafeSocketPath);
    }
    let Some(suffix) = raw.strip_prefix(WINDOWS_PIPE_PREFIX) else {
        return Err(HostError::UnsafeSocketPath);
    };
    if suffix.is_empty()
        || suffix.starts_with('.')
        || suffix.ends_with('.')
        || suffix.contains("..")
    {
        return Err(HostError::UnsafeSocketPath);
    }
    if !suffix
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(HostError::UnsafeSocketPath);
    }
    Ok(raw.to_owned())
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

#[cfg(windows)]
mod windows_pipe {
    use super::{
        CONNECT_POLL_INTERVAL_MS, HostError, WINDOWS_PIPE_BUFFER_BYTES, validate_windows_pipe_name,
    };
    use std::io::{self, Read, Write};
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA,
        ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, GetLastError, HANDLE,
        INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FlushFileBuffers,
        OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
    };
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT, WaitNamedPipeW,
    };
    use windows_sys::Win32::System::Threading::{CreateEventW, INFINITE, WaitForSingleObject};

    #[derive(Debug)]
    struct OwnedHandle(HANDLE);

    // SAFETY: `OwnedHandle` exclusively owns a Win32 kernel handle and closes it
    // once on Drop, so transferring ownership across threads is sound.
    unsafe impl Send for OwnedHandle {}

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    #[derive(Debug)]
    pub(crate) struct WindowsNamedPipeListener {
        wide_name: Vec<u16>,
        pending_instance: Option<OwnedHandle>,
    }

    impl WindowsNamedPipeListener {
        pub(crate) fn bind(path: &Path) -> Result<Self, HostError> {
            let name = validate_windows_pipe_name(path)?;
            let wide_name = to_wide_null(&name);
            let first = match create_pipe_instance(&wide_name, true) {
                Ok(handle) => handle,
                Err(error) if error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => {
                    return Err(HostError::UnsafeSocketPath);
                }
                Err(error) => return Err(HostError::Io(error)),
            };
            Ok(Self {
                wide_name,
                pending_instance: Some(first),
            })
        }

        pub(crate) fn accept(
            &mut self,
            stop: &AtomicBool,
        ) -> Result<Option<WindowsNamedPipeStream>, HostError> {
            loop {
                if stop.load(Ordering::Acquire) {
                    return Ok(None);
                }
                let instance = match self.pending_instance.take() {
                    Some(handle) => handle,
                    None => match create_pipe_instance(&self.wide_name, false) {
                        Ok(handle) => handle,
                        Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                            thread::sleep(Duration::from_millis(10));
                            continue;
                        }
                        Err(error) => return Err(HostError::Io(error)),
                    },
                };
                if !wait_for_pipe_client(&instance, stop)? {
                    return Ok(None);
                }
                if !stop.load(Ordering::Acquire)
                    && let Ok(next) = create_pipe_instance(&self.wide_name, false)
                {
                    self.pending_instance = Some(next);
                }
                return Ok(Some(WindowsNamedPipeStream::new(instance, true)));
            }
        }
    }

    #[derive(Debug)]
    pub(crate) struct WindowsNamedPipeStream {
        handle: OwnedHandle,
        is_server_end: bool,
        read_timeout: Option<Duration>,
        write_timeout: Option<Duration>,
    }

    impl WindowsNamedPipeStream {
        fn new(handle: OwnedHandle, is_server_end: bool) -> Self {
            Self {
                handle,
                is_server_end,
                read_timeout: None,
                write_timeout: None,
            }
        }

        pub(crate) fn set_timeouts(&mut self, read: Option<Duration>, write: Option<Duration>) {
            self.read_timeout = read;
            self.write_timeout = write;
        }
    }

    impl Drop for WindowsNamedPipeStream {
        fn drop(&mut self) {
            if self.is_server_end {
                unsafe {
                    let _ = DisconnectNamedPipe(self.handle.0);
                }
            }
        }
    }

    impl Read for WindowsNamedPipeStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
            let event = create_manual_reset_event()?;
            let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
            overlapped.hEvent = event.0;
            let mut transferred: u32 = 0;
            let ok = unsafe {
                ReadFile(
                    self.handle.0,
                    buf.as_mut_ptr(),
                    len,
                    &mut transferred,
                    &mut overlapped,
                )
            };
            if ok != 0 {
                return Ok(transferred as usize);
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA {
                return Ok(0);
            }
            if err == ERROR_IO_PENDING {
                return finish_overlapped(
                    self.handle.0,
                    event.0,
                    &overlapped,
                    self.read_timeout,
                    true,
                );
            }
            Err(io::Error::from_raw_os_error(err as i32))
        }
    }

    impl Write for WindowsNamedPipeStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
            let event = create_manual_reset_event()?;
            let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
            overlapped.hEvent = event.0;
            let mut transferred: u32 = 0;
            let ok = unsafe {
                WriteFile(
                    self.handle.0,
                    buf.as_ptr(),
                    len,
                    &mut transferred,
                    &mut overlapped,
                )
            };
            if ok != 0 {
                return Ok(transferred as usize);
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "named pipe disconnected",
                ));
            }
            if err == ERROR_IO_PENDING {
                return finish_overlapped(
                    self.handle.0,
                    event.0,
                    &overlapped,
                    self.write_timeout,
                    false,
                );
            }
            Err(io::Error::from_raw_os_error(err as i32))
        }

        fn flush(&mut self) -> io::Result<()> {
            let ok = unsafe { FlushFileBuffers(self.handle.0) };
            if ok != 0 {
                return Ok(());
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "named pipe disconnected",
                ));
            }
            Err(io::Error::from_raw_os_error(err as i32))
        }
    }

    pub(crate) fn connect_windows_pipe(
        path: &Path,
        deadline: Instant,
    ) -> Result<WindowsNamedPipeStream, HostError> {
        let name = validate_windows_pipe_name(path)?;
        let wide = to_wide_null(&name);
        loop {
            super::remaining_until(deadline)?;
            let handle = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED,
                    std::ptr::null_mut(),
                )
            };
            if handle != INVALID_HANDLE_VALUE && !handle.is_null() {
                return Ok(WindowsNamedPipeStream::new(OwnedHandle(handle), false));
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_PIPE_BUSY {
                let remaining = super::remaining_until(deadline)?;
                let wait_ms = u32::try_from(remaining.as_millis())
                    .unwrap_or(250)
                    .clamp(1, 250);
                let _ = unsafe { WaitNamedPipeW(wide.as_ptr(), wait_ms) };
                continue;
            }
            return Err(HostError::Io(io::Error::from_raw_os_error(err as i32)));
        }
    }

    fn create_pipe_instance(wide_name: &[u16], first_instance: bool) -> io::Result<OwnedHandle> {
        let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
        if first_instance {
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        let pipe_mode =
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
        let max_instances = u32::try_from(crate::MAX_CONNECTIONS)
            .unwrap_or(32)
            .clamp(1, 254);
        let handle = unsafe {
            CreateNamedPipeW(
                wide_name.as_ptr(),
                open_mode,
                pipe_mode,
                max_instances,
                WINDOWS_PIPE_BUFFER_BYTES,
                WINDOWS_PIPE_BUFFER_BYTES,
                0,
                std::ptr::null(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(io::Error::from_raw_os_error(unsafe {
                GetLastError() as i32
            }));
        }
        Ok(OwnedHandle(handle))
    }

    fn wait_for_pipe_client(handle: &OwnedHandle, stop: &AtomicBool) -> Result<bool, HostError> {
        let event = create_manual_reset_event()?;
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        overlapped.hEvent = event.0;
        let ok = unsafe { ConnectNamedPipe(handle.0, &mut overlapped) };
        if ok != 0 {
            return Ok(true);
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_PIPE_CONNECTED {
            return Ok(true);
        }
        if err != ERROR_IO_PENDING {
            return Err(HostError::Io(io::Error::from_raw_os_error(err as i32)));
        }
        loop {
            match unsafe { WaitForSingleObject(event.0, CONNECT_POLL_INTERVAL_MS) } {
                WAIT_OBJECT_0 => {
                    let mut transferred: u32 = 0;
                    let done =
                        unsafe { GetOverlappedResult(handle.0, &overlapped, &mut transferred, 0) };
                    if done != 0 {
                        return Ok(true);
                    }
                    let last = unsafe { GetLastError() };
                    return Err(HostError::Io(io::Error::from_raw_os_error(last as i32)));
                }
                WAIT_TIMEOUT => {
                    if stop.load(Ordering::Acquire) {
                        unsafe {
                            let _ = CancelIoEx(handle.0, &overlapped);
                        }
                        let mut transferred: u32 = 0;
                        let _ = unsafe {
                            GetOverlappedResult(handle.0, &overlapped, &mut transferred, 1)
                        };
                        return Ok(false);
                    }
                }
                _ => {
                    let last = unsafe { GetLastError() };
                    unsafe {
                        let _ = CancelIoEx(handle.0, &overlapped);
                    }
                    let mut transferred: u32 = 0;
                    let _ =
                        unsafe { GetOverlappedResult(handle.0, &overlapped, &mut transferred, 1) };
                    return Err(HostError::Io(io::Error::from_raw_os_error(last as i32)));
                }
            }
        }
    }

    fn finish_overlapped(
        handle: HANDLE,
        event: HANDLE,
        overlapped: &OVERLAPPED,
        timeout: Option<Duration>,
        eof_on_broken_pipe: bool,
    ) -> io::Result<usize> {
        let wait_ms = timeout.map_or(INFINITE, |duration| {
            u32::try_from(duration.as_millis())
                .unwrap_or(INFINITE - 1)
                .clamp(1, INFINITE - 1)
        });
        let mut transferred: u32 = 0;
        match unsafe { WaitForSingleObject(event, wait_ms) } {
            WAIT_OBJECT_0 => {
                let ok = unsafe { GetOverlappedResult(handle, overlapped, &mut transferred, 0) };
                if ok != 0 {
                    return Ok(transferred as usize);
                }
                let err = unsafe { GetLastError() };
                if err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA {
                    if eof_on_broken_pipe {
                        return Ok(0);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "named pipe disconnected",
                    ));
                }
                Err(io::Error::from_raw_os_error(err as i32))
            }
            WAIT_TIMEOUT => {
                unsafe {
                    let _ = CancelIoEx(handle, overlapped);
                }
                let ok = unsafe { GetOverlappedResult(handle, overlapped, &mut transferred, 1) };
                if ok != 0 {
                    return Ok(transferred as usize);
                }
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "named pipe I/O timed out",
                ))
            }
            _ => {
                let err = unsafe { GetLastError() };
                unsafe {
                    let _ = CancelIoEx(handle, overlapped);
                }
                let _ = unsafe { GetOverlappedResult(handle, overlapped, &mut transferred, 1) };
                Err(io::Error::from_raw_os_error(err as i32))
            }
        }
    }

    fn create_manual_reset_event() -> io::Result<OwnedHandle> {
        let handle = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::from_raw_os_error(unsafe {
                GetLastError() as i32
            }));
        }
        Ok(OwnedHandle(handle))
    }

    fn to_wide_null(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }
}

#[cfg(windows)]
use windows_pipe::{WindowsNamedPipeListener, WindowsNamedPipeStream, connect_windows_pipe};
