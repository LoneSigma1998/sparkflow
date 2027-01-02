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

/// Win32 `FILE_FLAG_FIRST_PIPE_INSTANCE` (`0x0008_0000`) — enforces exclusive
/// creation of the initial named pipe instance so pre-created squatter pipes
/// fail closed with `ERROR_ACCESS_DENIED`.
#[cfg(any(windows, test))]
pub(crate) const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;

/// Bounded wait (in milliseconds) after `CancelIoEx` before detaching a
/// still-pending heap-boxed overlapped I/O operation. Never `INFINITE`.
#[cfg(any(windows, test))]
pub(crate) const OVERLAPPED_CANCEL_WAIT_MS: u32 = 25;

#[cfg(any(windows, test))]
mod win_helpers {
    use super::FILE_FLAG_FIRST_PIPE_INSTANCE;
    #[cfg(test)]
    use super::OVERLAPPED_CANCEL_WAIT_MS;
    use std::time::Duration;

    pub(crate) const WIN32_INFINITE: u32 = 0xFFFF_FFFF;
    pub(crate) const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
    pub(crate) const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
    pub(crate) const ERROR_OPERATION_ABORTED: u32 = 995;
    pub(crate) const ERROR_IO_INCOMPLETE: u32 = 996;
    pub(crate) const ERROR_IO_PENDING: u32 = 997;

    pub(crate) const fn pipe_open_mode(first_instance: bool) -> u32 {
        let base = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
        if first_instance {
            base | FILE_FLAG_FIRST_PIPE_INSTANCE
        } else {
            base
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum CancelDrainResult {
        Completed,
        Aborted,
        StillPending,
        Failed(u32),
    }

    pub(crate) const fn classify_cancel_result(ok: i32, last_error: u32) -> CancelDrainResult {
        if ok != 0 {
            CancelDrainResult::Completed
        } else if last_error == ERROR_IO_INCOMPLETE || last_error == ERROR_IO_PENDING {
            CancelDrainResult::StillPending
        } else if last_error == ERROR_OPERATION_ABORTED {
            CancelDrainResult::Aborted
        } else {
            CancelDrainResult::Failed(last_error)
        }
    }

    pub(crate) fn duration_to_win32_ms(timeout: Option<Duration>) -> u32 {
        match timeout {
            None => WIN32_INFINITE,
            Some(d) if d.as_millis() == 0 && !d.is_zero() => 1,
            Some(d) => u32::try_from(d.as_millis())
                .unwrap_or(WIN32_INFINITE - 1)
                .min(WIN32_INFINITE - 1),
        }
    }

    #[cfg(test)]
    pub(crate) const fn cancel_wait_is_bounded() -> bool {
        OVERLAPPED_CANCEL_WAIT_MS > 0
            && OVERLAPPED_CANCEL_WAIT_MS <= 25
            && OVERLAPPED_CANCEL_WAIT_MS != WIN32_INFINITE
    }
}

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
    use super::win_helpers::{
        CancelDrainResult, classify_cancel_result, duration_to_win32_ms, pipe_open_mode,
    };
    use super::{
        CONNECT_POLL_INTERVAL_MS, HostError, OVERLAPPED_CANCEL_WAIT_MS, WINDOWS_PIPE_BUFFER_BYTES,
        validate_windows_pipe_name,
    };
    use std::io::{self, Read, Write};
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_IO_INCOMPLETE, ERROR_IO_PENDING,
        ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE,
        GetLastError, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, ReadFile, WriteFile,
    };
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT, WaitNamedPipeW,
    };
    use windows_sys::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};

    fn last_os_err() -> io::Error {
        io::Error::from_raw_os_error(unsafe { GetLastError() as i32 })
    }

    #[derive(Debug)]
    struct EventHandle(HANDLE);

    // SAFETY: Win32 manual-reset events are thread-safe kernel synchronization objects.
    unsafe impl Send for EventHandle {}
    unsafe impl Sync for EventHandle {}

    impl EventHandle {
        fn new_manual_reset() -> io::Result<Self> {
            let handle = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                return Err(last_os_err());
            }
            Ok(Self(handle))
        }

        fn reset(&self) -> io::Result<()> {
            if unsafe { ResetEvent(self.0) } == 0 {
                return Err(last_os_err());
            }
            Ok(())
        }

        fn raw(&self) -> HANDLE {
            self.0
        }
    }

    impl Drop for EventHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                let _ = unsafe { CloseHandle(self.0) };
                self.0 = std::ptr::null_mut();
            }
        }
    }

    #[derive(Debug)]
    struct RawPipeHandle {
        raw: HANDLE,
        is_server: bool,
        connected: bool,
    }

    // SAFETY: `RawPipeHandle` exclusively owns a Win32 pipe handle and closes it
    // once on `cancel_and_close` / `Drop`, so transferring ownership across threads is sound.
    unsafe impl Send for RawPipeHandle {}

    impl RawPipeHandle {
        fn raw(&self) -> HANDLE {
            self.raw
        }

        fn is_open(&self) -> bool {
            !self.raw.is_null() && self.raw != INVALID_HANDLE_VALUE
        }

        fn cancel_and_close(&mut self) {
            if self.is_open() {
                unsafe {
                    let _ = CancelIoEx(self.raw, std::ptr::null());
                    if self.is_server && self.connected {
                        let _ = DisconnectNamedPipe(self.raw);
                    }
                    let _ = CloseHandle(self.raw);
                }
                self.raw = INVALID_HANDLE_VALUE;
                self.connected = false;
            }
        }
    }

    impl Drop for RawPipeHandle {
        fn drop(&mut self) {
            self.cancel_and_close();
        }
    }

    struct BoxedOverlapped {
        ov_ptr: *mut OVERLAPPED,
        event: EventHandle,
        buf: Vec<u8>,
    }

    impl BoxedOverlapped {
        fn new(event: EventHandle, buf: Vec<u8>) -> Self {
            let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
            overlapped.hEvent = event.raw();
            let ov_ptr = Box::into_raw(Box::new(overlapped));
            Self { ov_ptr, event, buf }
        }

        fn reclaim(self) -> (EventHandle, Vec<u8>) {
            // SAFETY: Caller verified kernel completed/aborted the IRP for `self.ov_ptr`.
            unsafe { drop(Box::from_raw(self.ov_ptr)) };
            (self.event, self.buf)
        }

        fn detach(self) {
            // Kernel still holds `ov_ptr`, `event`, and `buf`'s backing allocation; leak
            // all three intentionally so neither stack nor freed memory can be aliased.
            std::mem::forget(self.event);
            std::mem::forget(self.buf);
        }
    }

    fn timeout_or_os_err(timed_out: bool, wait_err: u32, msg: &'static str) -> io::Error {
        if timed_out {
            io::Error::new(io::ErrorKind::TimedOut, msg)
        } else {
            io::Error::from_raw_os_error(wait_err as i32)
        }
    }

    fn cancel_pending_overlapped(handle: HANDLE, op: &BoxedOverlapped) -> (CancelDrainResult, u32) {
        // SAFETY: `op.ov_ptr` is heap-allocated and live; wait boundedly (25ms)
        // and poll non-blocking GetOverlappedResult(..., 0) — never INFINITE or bWait=1.
        let _ = unsafe { CancelIoEx(handle, op.ov_ptr) };
        let _ = unsafe { WaitForSingleObject(op.event.raw(), OVERLAPPED_CANCEL_WAIT_MS) };
        let mut transferred: u32 = 0;
        let ok = unsafe { GetOverlappedResult(handle, op.ov_ptr, &mut transferred, 0) };
        let err = if ok == 0 {
            unsafe { GetLastError() }
        } else {
            0
        };
        (classify_cancel_result(ok, err), transferred)
    }

    #[derive(Debug)]
    pub(crate) struct WindowsNamedPipeListener {
        wide_name: Vec<u16>,
        pending_instance: Option<RawPipeHandle>,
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
                let mut instance = match self.pending_instance.take() {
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
                if !wait_for_pipe_client(&mut instance, stop)? {
                    return Ok(None);
                }
                if !stop.load(Ordering::Acquire)
                    && let Ok(next) = create_pipe_instance(&self.wide_name, false)
                {
                    self.pending_instance = Some(next);
                }
                return Ok(Some(WindowsNamedPipeStream::new(instance)?));
            }
        }
    }

    #[derive(Debug)]
    pub(crate) struct WindowsNamedPipeStream {
        handle: RawPipeHandle,
        io_event: Option<EventHandle>,
        read_timeout: Option<Duration>,
        write_timeout: Option<Duration>,
    }

    impl WindowsNamedPipeStream {
        fn new(handle: RawPipeHandle) -> io::Result<Self> {
            Ok(Self {
                handle,
                io_event: Some(EventHandle::new_manual_reset()?),
                read_timeout: None,
                write_timeout: None,
            })
        }

        pub(crate) fn set_timeouts(&mut self, read: Option<Duration>, write: Option<Duration>) {
            self.read_timeout = read;
            self.write_timeout = write;
        }

        fn ensure_open(&self) -> io::Result<()> {
            if self.handle.is_open() {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "named pipe stream is closed",
                ))
            }
        }

        fn start_op(&mut self, buf: Vec<u8>) -> io::Result<BoxedOverlapped> {
            let event = match self.io_event.take() {
                Some(event) => event,
                None => EventHandle::new_manual_reset()?,
            };
            event.reset()?;
            Ok(BoxedOverlapped::new(event, buf))
        }

        fn finish_error(
            &mut self,
            op: BoxedOverlapped,
            is_read: bool,
            err: u32,
        ) -> io::Result<(usize, Option<Vec<u8>>)> {
            let (event, _) = op.reclaim();
            self.io_event = Some(event);
            if err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA {
                if is_read {
                    Ok((0, None))
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "named pipe disconnected",
                    ))
                }
            } else {
                Err(io::Error::from_raw_os_error(err as i32))
            }
        }

        fn cancel_and_drain(
            &mut self,
            op: BoxedOverlapped,
            is_read: bool,
            timed_out: bool,
            wait_err: u32,
        ) -> io::Result<(usize, Option<Vec<u8>>)> {
            let (outcome, transferred) = cancel_pending_overlapped(self.handle.raw(), &op);
            match outcome {
                CancelDrainResult::Completed => {
                    let (event, buf) = op.reclaim();
                    self.io_event = Some(event);
                    Ok((transferred as usize, Some(buf)))
                }
                CancelDrainResult::StillPending => {
                    op.detach();
                    self.handle.cancel_and_close();
                    Err(timeout_or_os_err(
                        timed_out,
                        wait_err,
                        "named pipe operation timed out (overlapped cancel still pending)",
                    ))
                }
                CancelDrainResult::Aborted => {
                    let (event, _) = op.reclaim();
                    self.io_event = Some(event);
                    Err(timeout_or_os_err(
                        timed_out,
                        wait_err,
                        "named pipe operation timed out",
                    ))
                }
                CancelDrainResult::Failed(code) => self.finish_error(op, is_read, code),
            }
        }

        fn complete_overlapped_io(
            &mut self,
            started_ok: i32,
            op: BoxedOverlapped,
            timeout: Option<Duration>,
            is_read: bool,
        ) -> io::Result<(usize, Option<Vec<u8>>)> {
            if started_ok != 0 {
                let mut transferred: u32 = 0;
                let res = unsafe {
                    GetOverlappedResult(self.handle.raw(), op.ov_ptr, &mut transferred, 0)
                };
                if res == 0 {
                    let ov_err = unsafe { GetLastError() };
                    if ov_err == ERROR_IO_INCOMPLETE || ov_err == ERROR_IO_PENDING {
                        return self.cancel_and_drain(op, is_read, true, ov_err);
                    }
                    return self.finish_error(op, is_read, ov_err);
                }
                let (event, buf) = op.reclaim();
                self.io_event = Some(event);
                return Ok((transferred as usize, Some(buf)));
            }
            let err = unsafe { GetLastError() };
            if err != ERROR_IO_PENDING {
                return self.finish_error(op, is_read, err);
            }
            match unsafe { WaitForSingleObject(op.event.raw(), duration_to_win32_ms(timeout)) } {
                WAIT_OBJECT_0 => {
                    let mut transferred: u32 = 0;
                    let ok = unsafe {
                        GetOverlappedResult(self.handle.raw(), op.ov_ptr, &mut transferred, 0)
                    };
                    if ok != 0 {
                        let (event, buf) = op.reclaim();
                        self.io_event = Some(event);
                        return Ok((transferred as usize, Some(buf)));
                    }
                    let ov_err = unsafe { GetLastError() };
                    if ov_err == ERROR_IO_INCOMPLETE || ov_err == ERROR_IO_PENDING {
                        self.cancel_and_drain(op, is_read, true, ov_err)
                    } else {
                        self.finish_error(op, is_read, ov_err)
                    }
                }
                WAIT_TIMEOUT => self.cancel_and_drain(op, is_read, true, 0),
                _ => self.cancel_and_drain(op, is_read, false, unsafe { GetLastError() }),
            }
        }
    }

    impl Read for WindowsNamedPipeStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            self.ensure_open()?;
            let chunk_len = buf.len().min(WINDOWS_PIPE_BUFFER_BYTES as usize);
            let mut op = self.start_op(vec![0_u8; chunk_len])?;
            let ok = unsafe {
                ReadFile(
                    self.handle.raw(),
                    op.buf.as_mut_ptr(),
                    chunk_len as u32,
                    std::ptr::null_mut(),
                    op.ov_ptr,
                )
            };
            let (n, maybe_buf) = self.complete_overlapped_io(ok, op, self.read_timeout, true)?;
            if let Some(filled) = maybe_buf {
                let n = n.min(chunk_len);
                buf[..n].copy_from_slice(&filled[..n]);
                Ok(n)
            } else {
                Ok(0)
            }
        }
    }

    impl Write for WindowsNamedPipeStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            self.ensure_open()?;
            let chunk_len = buf.len().min(WINDOWS_PIPE_BUFFER_BYTES as usize);
            let op = self.start_op(buf[..chunk_len].to_vec())?;
            let ok = unsafe {
                WriteFile(
                    self.handle.raw(),
                    op.buf.as_ptr(),
                    chunk_len as u32,
                    std::ptr::null_mut(),
                    op.ov_ptr,
                )
            };
            let (n, _) = self.complete_overlapped_io(ok, op, self.write_timeout, false)?;
            Ok(n)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.ensure_open()?;
            // WriteFile on an unbuffered Named Pipe writes directly into the kernel pipe
            // buffer; FlushFileBuffers would block indefinitely on a stalled peer.
            Ok(())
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
                let raw = RawPipeHandle {
                    raw: handle,
                    is_server: false,
                    connected: true,
                };
                return Ok(WindowsNamedPipeStream::new(raw)?);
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

    fn create_pipe_instance(wide_name: &[u16], first_instance: bool) -> io::Result<RawPipeHandle> {
        let open_mode = pipe_open_mode(first_instance);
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
            return Err(last_os_err());
        }
        Ok(RawPipeHandle {
            raw: handle,
            is_server: true,
            connected: false,
        })
    }

    fn cancel_connect_op(pipe: &mut RawPipeHandle, op: BoxedOverlapped) {
        match cancel_pending_overlapped(pipe.raw(), &op).0 {
            CancelDrainResult::Completed => {
                let _ = op.reclaim();
                pipe.connected = true;
            }
            CancelDrainResult::StillPending => {
                op.detach();
                pipe.cancel_and_close();
            }
            CancelDrainResult::Aborted | CancelDrainResult::Failed(_) => {
                let _ = op.reclaim();
            }
        }
    }

    fn wait_for_pipe_client(
        pipe: &mut RawPipeHandle,
        stop: &AtomicBool,
    ) -> Result<bool, HostError> {
        let op = BoxedOverlapped::new(EventHandle::new_manual_reset()?, Vec::new());
        let ok = unsafe { ConnectNamedPipe(pipe.raw(), op.ov_ptr) };
        if ok != 0 {
            let _ = op.reclaim();
            pipe.connected = true;
            return Ok(true);
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_PIPE_CONNECTED {
            let _ = op.reclaim();
            pipe.connected = true;
            return Ok(true);
        }
        if err != ERROR_IO_PENDING {
            let _ = op.reclaim();
            return Err(HostError::Io(io::Error::from_raw_os_error(err as i32)));
        }
        loop {
            match unsafe { WaitForSingleObject(op.event.raw(), CONNECT_POLL_INTERVAL_MS) } {
                WAIT_OBJECT_0 => {
                    let mut transferred: u32 = 0;
                    let done =
                        unsafe { GetOverlappedResult(pipe.raw(), op.ov_ptr, &mut transferred, 0) };
                    if done != 0 {
                        let _ = op.reclaim();
                        pipe.connected = true;
                        return Ok(true);
                    }
                    let last = unsafe { GetLastError() };
                    if last == ERROR_IO_INCOMPLETE || last == ERROR_IO_PENDING {
                        cancel_connect_op(pipe, op);
                        return Err(HostError::Io(io::Error::from_raw_os_error(last as i32)));
                    }
                    let _ = op.reclaim();
                    if last == ERROR_PIPE_CONNECTED {
                        pipe.connected = true;
                        return Ok(true);
                    }
                    return Err(HostError::Io(io::Error::from_raw_os_error(last as i32)));
                }
                WAIT_TIMEOUT => {
                    if stop.load(Ordering::Acquire) {
                        cancel_connect_op(pipe, op);
                        return Ok(false);
                    }
                }
                _ => {
                    let last = unsafe { GetLastError() };
                    cancel_connect_op(pipe, op);
                    return Err(HostError::Io(io::Error::from_raw_os_error(last as i32)));
                }
            }
        }
    }

    fn to_wide_null(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }
}

#[cfg(windows)]
use windows_pipe::{WindowsNamedPipeListener, WindowsNamedPipeStream, connect_windows_pipe};

#[cfg(test)]
mod tests {
    use super::win_helpers::*;
    use super::{FILE_FLAG_FIRST_PIPE_INSTANCE, OVERLAPPED_CANCEL_WAIT_MS};
    use std::time::Duration;

    #[test]
    fn windows_pipe_overlapped_cancel_wait_is_bounded_and_first_instance_flag_is_set() {
        assert_eq!(OVERLAPPED_CANCEL_WAIT_MS, 25);
        assert!(cancel_wait_is_bounded());
        assert_ne!(OVERLAPPED_CANCEL_WAIT_MS, WIN32_INFINITE);

        assert_eq!(FILE_FLAG_FIRST_PIPE_INSTANCE, 0x0008_0000);
        let initial_flags = pipe_open_mode(true);
        let subsequent_flags = pipe_open_mode(false);
        assert_ne!(initial_flags & FILE_FLAG_FIRST_PIPE_INSTANCE, 0);
        assert_eq!(subsequent_flags & FILE_FLAG_FIRST_PIPE_INSTANCE, 0);
        assert_eq!(
            initial_flags & (PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED
        );
        assert_eq!(
            subsequent_flags & (PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED
        );

        for (ok, err, expected) in [
            (1, 0, CancelDrainResult::Completed),
            (0, ERROR_IO_INCOMPLETE, CancelDrainResult::StillPending),
            (0, ERROR_IO_PENDING, CancelDrainResult::StillPending),
            (0, ERROR_OPERATION_ABORTED, CancelDrainResult::Aborted),
            (0, 5, CancelDrainResult::Failed(5)),
        ] {
            assert_eq!(classify_cancel_result(ok, err), expected);
        }

        for (input, expected) in [
            (None, WIN32_INFINITE),
            (Some(Duration::ZERO), 0),
            (Some(Duration::from_nanos(100)), 1),
            (Some(Duration::from_millis(60)), 60),
            (Some(Duration::from_secs(u64::MAX)), WIN32_INFINITE - 1),
        ] {
            assert_eq!(duration_to_win32_ms(input), expected);
        }
    }
}
