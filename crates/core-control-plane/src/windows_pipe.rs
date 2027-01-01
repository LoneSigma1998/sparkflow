//! Windows Named Pipe transport for the authenticated local control plane.
//!
//! Uses direct `kernel32` FFI (`CreateNamedPipeW`, `ConnectNamedPipe`, `ReadFile`,
//! `WriteFile`, `CancelIoEx`, `GetOverlappedResult`, `DisconnectNamedPipe`,
//! `CloseHandle`) with overlapped I/O so `sparkflow-core-control-plane` stays
//! free of `windows-sys` and UI/platform crate dependencies
//! (`core-no-ui-platform-dependency`).

use std::path::Path;
#[cfg(any(windows, test))]
use std::time::{Duration, Instant};

use crate::transport::ControlPlaneError;

/// Required prefix for all Sparkflow Windows Named Pipe endpoints.
pub const WINDOWS_PIPE_PREFIX: &str = r"\\.\pipe\sparkflow-";

/// Maximum Windows Named Pipe name length in UTF-16 code units (Win32 limit is 256).
pub const MAX_WINDOWS_PIPE_NAME_LEN: usize = 256;

#[cfg(any(windows, test))]
const WIN32_INFINITE: u32 = 0xFFFF_FFFF;

#[cfg(any(windows, test))]
const CONNECT_WAIT_SLICE_MS: u32 = 50;

#[cfg(any(windows, test))]
fn duration_to_win32_ms(timeout: Option<Duration>) -> u32 {
    match timeout {
        None => WIN32_INFINITE,
        Some(duration) => {
            let millis = duration.as_millis();
            if millis == 0 && !duration.is_zero() {
                1
            } else {
                u32::try_from(millis)
                    .unwrap_or(WIN32_INFINITE - 1)
                    .min(WIN32_INFINITE - 1)
            }
        }
    }
}

#[cfg(any(windows, test))]
fn clamped_wait_named_pipe_ms(remaining: Duration) -> u32 {
    // WaitNamedPipeW treats 0 as NMPWAIT_USE_DEFAULT_WAIT (server default, e.g. 2000ms),
    // so clamp to 1..=50ms to avoid ever overshooting <= 120ms deadlines.
    duration_to_win32_ms(Some(remaining)).clamp(1, CONNECT_WAIT_SLICE_MS)
}

#[cfg(any(windows, test))]
fn bounded_connect_deadline(now: Instant, timeout: Duration) -> Instant {
    now + timeout.max(Duration::from_millis(1))
}

/// Validates that a control-plane Windows Named Pipe endpoint strictly matches
/// `\\.\pipe\sparkflow-<name>` with no traversal, remote UNC host, NUL bytes,
/// wildcards, or path separators.
pub fn validate_windows_pipe_name(path: &Path) -> Result<String, ControlPlaneError> {
    let raw = path.to_str().ok_or(ControlPlaneError::UnsafeSocketPath)?;
    if raw.len() > MAX_WINDOWS_PIPE_NAME_LEN || raw.contains('\0') {
        return Err(ControlPlaneError::UnsafeSocketPath);
    }
    let Some(suffix) = raw.strip_prefix(WINDOWS_PIPE_PREFIX) else {
        return Err(ControlPlaneError::UnsafeSocketPath);
    };
    if suffix.is_empty()
        || suffix.starts_with('.')
        || suffix.ends_with('.')
        || suffix.contains("..")
    {
        return Err(ControlPlaneError::UnsafeSocketPath);
    }
    if !suffix
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(ControlPlaneError::UnsafeSocketPath);
    }
    Ok(raw.to_owned())
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::io::{self, Read, Write};
    use std::path::Path;
    use std::ptr;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use crate::transport::{ControlPlaneError, MAX_CONNECTIONS};
    use crate::windows_pipe::{
        WIN32_INFINITE, bounded_connect_deadline, clamped_wait_named_pipe_ms, duration_to_win32_ms,
        validate_windows_pipe_name,
    };

    type Handle = *mut c_void;

    const INVALID_HANDLE_VALUE: Handle = (-1_isize) as Handle;

    const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
    const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
    const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;

    const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
    const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
    const PIPE_WAIT: u32 = 0x0000_0000;
    const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const OPEN_EXISTING: u32 = 3;
    const SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;

    const ERROR_FILE_NOT_FOUND: u32 = 2;
    const ERROR_BROKEN_PIPE: u32 = 109;
    const ERROR_SEM_TIMEOUT: u32 = 121;
    const ERROR_PIPE_BUSY: u32 = 231;
    const ERROR_NO_DATA: u32 = 232;
    const ERROR_PIPE_CONNECTED: u32 = 535;
    const ERROR_OPERATION_ABORTED: u32 = 995;
    const ERROR_IO_PENDING: u32 = 997;

    const WAIT_OBJECT_0: u32 = 0x0000_0000;
    const WAIT_TIMEOUT: u32 = 0x0000_0102;

    const PIPE_BUFFER_BYTES: u32 = 64 * 1024;
    const PIPE_DEFAULT_TIMEOUT_MS: u32 = 2_000;
    const PIPE_MAX_INSTANCES: u32 = (MAX_CONNECTIONS as u32) + 2;
    const CONNECT_RETRY_TIMEOUT: Duration = Duration::from_secs(2);
    const CONNECT_NOT_FOUND_SLEEP: Duration = Duration::from_millis(5);

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: Handle,
    }

    impl Overlapped {
        fn with_event(h_event: Handle) -> Self {
            Self {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                h_event,
            }
        }
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateNamedPipeW(
            lp_name: *const u16,
            dw_open_mode: u32,
            dw_pipe_mode: u32,
            n_max_instances: u32,
            n_out_buffer_size: u32,
            n_in_buffer_size: u32,
            n_default_time_out: u32,
            lp_security_attributes: *mut SecurityAttributes,
        ) -> Handle;

        fn ConnectNamedPipe(h_named_pipe: Handle, lp_overlapped: *mut Overlapped) -> i32;

        fn DisconnectNamedPipe(h_named_pipe: Handle) -> i32;

        fn WaitNamedPipeW(lp_named_pipe_name: *const u16, n_time_out: u32) -> i32;

        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *mut SecurityAttributes,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: Handle,
        ) -> Handle;

        fn ReadFile(
            h_file: Handle,
            lp_buffer: *mut c_void,
            n_number_of_bytes_to_read: u32,
            lp_number_of_bytes_read: *mut u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;

        fn WriteFile(
            h_file: Handle,
            lp_buffer: *const c_void,
            n_number_of_bytes_to_write: u32,
            lp_number_of_bytes_written: *mut u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;

        fn CloseHandle(h_object: Handle) -> i32;

        fn CreateEventW(
            lp_event_attributes: *mut SecurityAttributes,
            b_manual_reset: i32,
            b_initial_state: i32,
            lp_name: *const u16,
        ) -> Handle;

        fn SetEvent(h_event: Handle) -> i32;

        fn ResetEvent(h_event: Handle) -> i32;

        fn WaitForSingleObject(h_handle: Handle, dw_milliseconds: u32) -> u32;

        fn WaitForMultipleObjects(
            n_count: u32,
            lp_handles: *const Handle,
            b_wait_all: i32,
            dw_milliseconds: u32,
        ) -> u32;

        fn GetOverlappedResult(
            h_file: Handle,
            lp_overlapped: *mut Overlapped,
            lp_number_of_bytes_transferred: *mut u32,
            b_wait: i32,
        ) -> i32;

        fn CancelIoEx(h_file: Handle, lp_overlapped: *const Overlapped) -> i32;

        fn GetLastError() -> u32;
    }

    fn non_inheritable_security_attributes() -> SecurityAttributes {
        SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: ptr::null_mut(),
            b_inherit_handle: 0,
        }
    }

    fn encode_wide_nul(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    struct EventHandle(Handle);

    // SAFETY: Win32 event handles are thread-safe kernel synchronization objects.
    unsafe impl Send for EventHandle {}
    // SAFETY: Win32 event handles support concurrent SetEvent/WaitForMultipleObjects calls.
    unsafe impl Sync for EventHandle {}

    impl EventHandle {
        fn new_manual_reset() -> io::Result<Self> {
            let mut sa = non_inheritable_security_attributes();
            // SAFETY: Valid pointers and flags for an unnamed manual-reset event.
            let handle = unsafe { CreateEventW(&mut sa, 1, 0, ptr::null()) };
            if handle.is_null() {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(handle))
        }

        fn set(&self) {
            // SAFETY: `self.0` is a valid open Win32 event handle until Drop.
            let _ = unsafe { SetEvent(self.0) };
        }

        fn reset(&self) -> io::Result<()> {
            // SAFETY: `self.0` is a valid open Win32 event handle until Drop.
            if unsafe { ResetEvent(self.0) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        fn raw(&self) -> Handle {
            self.0
        }
    }

    impl Drop for EventHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is uniquely owned by this EventHandle.
                let _ = unsafe { CloseHandle(self.0) };
                self.0 = ptr::null_mut();
            }
        }
    }

    struct RawPipeHandle {
        raw: Handle,
        is_server: bool,
        connected: bool,
    }

    // SAFETY: Ownership of a Win32 pipe handle can be transferred across threads.
    unsafe impl Send for RawPipeHandle {}

    impl RawPipeHandle {
        fn raw(&self) -> Handle {
            self.raw
        }

        fn is_open(&self) -> bool {
            !self.raw.is_null() && self.raw != INVALID_HANDLE_VALUE
        }

        fn cancel_and_close(&mut self) {
            if self.is_open() {
                // SAFETY: Cancel any pending overlapped I/O on this handle before closing.
                let _ = unsafe { CancelIoEx(self.raw, ptr::null()) };
                if self.is_server && self.connected {
                    // SAFETY: `self.raw` is a connected server named pipe handle.
                    let _ = unsafe { DisconnectNamedPipe(self.raw) };
                }
                // SAFETY: `self.raw` is uniquely owned by this RawPipeHandle.
                let _ = unsafe { CloseHandle(self.raw) };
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

    fn create_pipe_instance(
        pipe_name_utf16: &[u16],
        first_instance: bool,
    ) -> io::Result<RawPipeHandle> {
        let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
        if first_instance {
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        let pipe_mode =
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
        let mut sa = non_inheritable_security_attributes();
        // SAFETY: `pipe_name_utf16` is NUL-terminated UTF-16 and `sa` is valid for the call.
        let handle = unsafe {
            CreateNamedPipeW(
                pipe_name_utf16.as_ptr(),
                open_mode,
                pipe_mode,
                PIPE_MAX_INSTANCES,
                PIPE_BUFFER_BYTES,
                PIPE_BUFFER_BYTES,
                PIPE_DEFAULT_TIMEOUT_MS,
                &mut sa,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            // SAFETY: Immediately retrieves the Win32 error from CreateNamedPipeW.
            let err = unsafe { GetLastError() };
            return Err(io::Error::from_raw_os_error(err as i32));
        }
        Ok(RawPipeHandle {
            raw: handle,
            is_server: true,
            connected: false,
        })
    }

    /// Authenticated local Windows Named Pipe stream with RAII teardown and
    /// bounded overlapped read/write timeout support.
    pub struct NamedPipeStream {
        handle: RawPipeHandle,
        io_event: EventHandle,
        read_timeout: Option<Duration>,
        write_timeout: Option<Duration>,
    }

    impl std::fmt::Debug for NamedPipeStream {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter
                .debug_struct("NamedPipeStream")
                .field("is_server", &self.handle.is_server)
                .field("read_timeout", &self.read_timeout)
                .field("write_timeout", &self.write_timeout)
                .finish_non_exhaustive()
        }
    }

    impl NamedPipeStream {
        fn from_raw(handle: RawPipeHandle) -> io::Result<Self> {
            Ok(Self {
                handle,
                io_event: EventHandle::new_manual_reset()?,
                read_timeout: None,
                write_timeout: None,
            })
        }

        /// Connects as a client to an existing validated Sparkflow Windows Named Pipe
        /// using the default retry timeout.
        pub fn connect(path: impl AsRef<Path>) -> Result<Self, ControlPlaneError> {
            Self::connect_with_timeout(path, CONNECT_RETRY_TIMEOUT)
        }

        /// Connects as a client to an existing validated Sparkflow Windows Named Pipe,
        /// strictly bounding `ERROR_PIPE_BUSY` retries to `timeout`.
        ///
        /// Fails fast on `ERROR_FILE_NOT_FOUND` and returns `io::ErrorKind::TimedOut`
        /// if the pipe remains busy past `timeout`.
        pub fn connect_with_timeout(
            path: impl AsRef<Path>,
            timeout: Duration,
        ) -> Result<Self, ControlPlaneError> {
            Self::connect_internal(path.as_ref(), timeout, false)
        }

        /// Connects as a client to a validated Sparkflow Windows Named Pipe, retrying
        /// both `ERROR_FILE_NOT_FOUND` (during brief host startup) and `ERROR_PIPE_BUSY`
        /// strictly up to `timeout`, returning `io::ErrorKind::TimedOut` on expiry.
        pub fn connect_or_wait(
            path: impl AsRef<Path>,
            timeout: Duration,
        ) -> Result<Self, ControlPlaneError> {
            Self::connect_internal(path.as_ref(), timeout, true)
        }

        fn connect_internal(
            path: &Path,
            timeout: Duration,
            wait_for_not_found: bool,
        ) -> Result<Self, ControlPlaneError> {
            let canonical = validate_windows_pipe_name(path)?;
            let pipe_name_utf16 = encode_wide_nul(&canonical);
            let deadline = bounded_connect_deadline(Instant::now(), timeout);

            loop {
                let mut sa = non_inheritable_security_attributes();
                // SAFETY: `pipe_name_utf16` is NUL-terminated UTF-16 and `sa` is valid.
                let handle = unsafe {
                    CreateFileW(
                        pipe_name_utf16.as_ptr(),
                        GENERIC_READ | GENERIC_WRITE,
                        0,
                        &mut sa,
                        OPEN_EXISTING,
                        FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT,
                        ptr::null_mut(),
                    )
                };
                if handle != INVALID_HANDLE_VALUE {
                    let raw = RawPipeHandle {
                        raw: handle,
                        is_server: false,
                        connected: true,
                    };
                    return Self::from_raw(raw).map_err(ControlPlaneError::Io);
                }

                // SAFETY: Immediately retrieves the Win32 error from CreateFileW.
                let err = unsafe { GetLastError() };
                match err {
                    ERROR_PIPE_BUSY => {
                        let now = Instant::now();
                        if now >= deadline {
                            return Err(ControlPlaneError::Io(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "timed out waiting for busy Windows named pipe",
                            )));
                        }
                        let wait_ms =
                            clamped_wait_named_pipe_ms(deadline.saturating_duration_since(now));
                        // SAFETY: `pipe_name_utf16` is NUL-terminated UTF-16 and `wait_ms >= 1`.
                        let waited = unsafe { WaitNamedPipeW(pipe_name_utf16.as_ptr(), wait_ms) };
                        if waited == 0 {
                            // SAFETY: Immediately retrieves the Win32 error from WaitNamedPipeW.
                            let wait_err = unsafe { GetLastError() };
                            if wait_err == ERROR_FILE_NOT_FOUND && !wait_for_not_found {
                                return Err(ControlPlaneError::Io(io::Error::from_raw_os_error(
                                    wait_err as i32,
                                )));
                            }
                            let after = Instant::now();
                            if after >= deadline {
                                return Err(ControlPlaneError::Io(io::Error::new(
                                    io::ErrorKind::TimedOut,
                                    "timed out waiting for busy Windows named pipe",
                                )));
                            }
                            if wait_err != ERROR_SEM_TIMEOUT {
                                let nap = deadline
                                    .saturating_duration_since(after)
                                    .min(CONNECT_NOT_FOUND_SLEEP);
                                if !nap.is_zero() {
                                    std::thread::sleep(nap);
                                }
                            }
                        }
                    }
                    ERROR_FILE_NOT_FOUND if wait_for_not_found => {
                        let now = Instant::now();
                        if now >= deadline {
                            return Err(ControlPlaneError::Io(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "timed out waiting for Windows named pipe to appear",
                            )));
                        }
                        let nap = deadline
                            .saturating_duration_since(now)
                            .min(CONNECT_NOT_FOUND_SLEEP);
                        if !nap.is_zero() {
                            std::thread::sleep(nap);
                        }
                    }
                    other => {
                        return Err(ControlPlaneError::Io(io::Error::from_raw_os_error(
                            other as i32,
                        )));
                    }
                }
            }
        }

        pub fn set_read_timeout(&mut self, timeout: Option<Duration>) {
            self.read_timeout = timeout;
        }

        pub fn set_write_timeout(&mut self, timeout: Option<Duration>) {
            self.write_timeout = timeout;
        }

        pub fn read_timeout(&self) -> Option<Duration> {
            self.read_timeout
        }

        pub fn write_timeout(&self) -> Option<Duration> {
            self.write_timeout
        }

        /// Cancels any pending overlapped I/O on this handle and closes it immediately.
        pub fn cancel_and_close(&mut self) {
            self.handle.cancel_and_close();
        }

        fn finish_overlapped(
            &self,
            overlapped: &mut Overlapped,
            timeout: Option<Duration>,
            is_read: bool,
        ) -> io::Result<usize> {
            let timeout_ms = duration_to_win32_ms(timeout);
            // SAFETY: `self.io_event` is a valid event handle associated with `overlapped`.
            let wait = unsafe { WaitForSingleObject(self.io_event.raw(), timeout_ms) };
            let mut transferred = 0_u32;

            if wait == WAIT_OBJECT_0 {
                // SAFETY: `overlapped` is valid and its event has been signaled.
                let ok = unsafe {
                    GetOverlappedResult(self.handle.raw(), overlapped, &mut transferred, 1)
                };
                if ok != 0 {
                    return Ok(transferred as usize);
                }
                // SAFETY: Immediately retrieves the Win32 error from GetOverlappedResult.
                let err = unsafe { GetLastError() };
                if is_read && (err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA) {
                    return Ok(0);
                }
                return Err(io::Error::from_raw_os_error(err as i32));
            }

            if wait == WAIT_TIMEOUT {
                // SAFETY: Cancel pending I/O and block until the kernel stops touching
                // `overlapped` and the caller's buffer before returning.
                let _ = unsafe { CancelIoEx(self.handle.raw(), overlapped) };
                let ok = unsafe {
                    GetOverlappedResult(self.handle.raw(), overlapped, &mut transferred, 1)
                };
                if ok != 0 {
                    return Ok(transferred as usize);
                }
                let err = unsafe { GetLastError() };
                if err == ERROR_OPERATION_ABORTED {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "named pipe operation timed out",
                    ));
                }
                if is_read && (err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA) {
                    return Ok(0);
                }
                return Err(io::Error::from_raw_os_error(err as i32));
            }

            // SAFETY: Retrieve wait error, then cancel and drain overlapped I/O before returning.
            let wait_err = unsafe { GetLastError() };
            let _ = unsafe { CancelIoEx(self.handle.raw(), overlapped) };
            let _ =
                unsafe { GetOverlappedResult(self.handle.raw(), overlapped, &mut transferred, 1) };
            Err(io::Error::from_raw_os_error(wait_err as i32))
        }
    }

    impl Read for NamedPipeStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            if !self.handle.is_open() {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "named pipe stream is closed",
                ));
            }
            let to_read = u32::try_from(buf.len()).unwrap_or(u32::MAX);
            self.io_event.reset()?;
            let mut overlapped = Overlapped::with_event(self.io_event.raw());

            // SAFETY: `buf` remains live until ReadFile completes or finish_overlapped drains I/O.
            let ok = unsafe {
                ReadFile(
                    self.handle.raw(),
                    buf.as_mut_ptr().cast(),
                    to_read,
                    ptr::null_mut(),
                    &mut overlapped,
                )
            };
            if ok != 0 {
                let mut transferred = 0_u32;
                // SAFETY: Synchronous completion; retrieve exact byte count from overlapped result.
                if unsafe {
                    GetOverlappedResult(self.handle.raw(), &mut overlapped, &mut transferred, 1)
                } == 0
                {
                    let err = unsafe { GetLastError() };
                    if err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA {
                        return Ok(0);
                    }
                    return Err(io::Error::from_raw_os_error(err as i32));
                }
                return Ok(transferred as usize);
            }

            // SAFETY: Immediately retrieves the Win32 error from ReadFile.
            let err = unsafe { GetLastError() };
            if err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA {
                return Ok(0);
            }
            if err != ERROR_IO_PENDING {
                return Err(io::Error::from_raw_os_error(err as i32));
            }
            self.finish_overlapped(&mut overlapped, self.read_timeout, true)
        }
    }

    impl Write for NamedPipeStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            if !self.handle.is_open() {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "named pipe stream is closed",
                ));
            }
            let to_write = u32::try_from(buf.len()).unwrap_or(u32::MAX);
            self.io_event.reset()?;
            let mut overlapped = Overlapped::with_event(self.io_event.raw());

            // SAFETY: `buf` remains live until WriteFile completes or finish_overlapped drains I/O.
            let ok = unsafe {
                WriteFile(
                    self.handle.raw(),
                    buf.as_ptr().cast(),
                    to_write,
                    ptr::null_mut(),
                    &mut overlapped,
                )
            };
            if ok != 0 {
                let mut transferred = 0_u32;
                // SAFETY: Synchronous completion; retrieve exact byte count from overlapped result.
                if unsafe {
                    GetOverlappedResult(self.handle.raw(), &mut overlapped, &mut transferred, 1)
                } == 0
                {
                    let err = unsafe { GetLastError() };
                    return Err(io::Error::from_raw_os_error(err as i32));
                }
                return Ok(transferred as usize);
            }

            // SAFETY: Immediately retrieves the Win32 error from WriteFile.
            let err = unsafe { GetLastError() };
            if err != ERROR_IO_PENDING {
                return Err(io::Error::from_raw_os_error(err as i32));
            }
            self.finish_overlapped(&mut overlapped, self.write_timeout, false)
        }

        fn flush(&mut self) -> io::Result<()> {
            if !self.handle.is_open() {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "named pipe stream is closed",
                ));
            }
            // WriteFile on an unbuffered Named Pipe writes directly into the kernel pipe
            // buffer. Calling synchronous FlushFileBuffers would block indefinitely waiting
            // for a stalled peer to drain the pipe and bypass `write_timeout`.
            Ok(())
        }
    }

    pub(crate) struct WindowsPipeListener {
        pipe_name_utf16: Vec<u16>,
        pending_instance: Mutex<Option<RawPipeHandle>>,
        accept_lock: Mutex<()>,
        stop_event: EventHandle,
        stopped: AtomicBool,
    }

    impl WindowsPipeListener {
        pub(crate) fn bind(path: &Path) -> Result<Self, ControlPlaneError> {
            let canonical = validate_windows_pipe_name(path)?;
            let pipe_name_utf16 = encode_wide_nul(&canonical);
            let stop_event = EventHandle::new_manual_reset()?;
            // First instance requires FILE_FLAG_FIRST_PIPE_INSTANCE to block pipe squatting.
            let first = create_pipe_instance(&pipe_name_utf16, true)?;
            Ok(Self {
                pipe_name_utf16,
                pending_instance: Mutex::new(Some(first)),
                accept_lock: Mutex::new(()),
                stop_event,
                stopped: AtomicBool::new(false),
            })
        }

        pub(crate) fn stop(&self) {
            self.stopped.store(true, Ordering::Release);
            self.stop_event.set();
        }

        pub(crate) fn accept(&self) -> Result<Option<NamedPipeStream>, ControlPlaneError> {
            if self.stopped.load(Ordering::Acquire) {
                return Ok(None);
            }
            let _accept_guard = self
                .accept_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if self.stopped.load(Ordering::Acquire) {
                return Ok(None);
            }

            let mut pipe = match self.take_pending_instance() {
                Some(handle) => handle,
                None => create_pipe_instance(&self.pipe_name_utf16, false)?,
            };

            let connect_event = EventHandle::new_manual_reset()?;
            let mut overlapped = Overlapped::with_event(connect_event.raw());

            // SAFETY: `pipe` and `overlapped` remain live until ConnectNamedPipe completes
            // or CancelIoEx + GetOverlappedResult finishes draining the operation.
            let ok = unsafe { ConnectNamedPipe(pipe.raw(), &mut overlapped) };
            if ok == 0 {
                // SAFETY: Immediately retrieves the Win32 error from ConnectNamedPipe.
                let err = unsafe { GetLastError() };
                match err {
                    ERROR_PIPE_CONNECTED => {}
                    ERROR_IO_PENDING => {
                        let handles = [connect_event.raw(), self.stop_event.raw()];
                        // SAFETY: Both handles are valid manual-reset events.
                        let wait = unsafe {
                            WaitForMultipleObjects(2, handles.as_ptr(), 0, WIN32_INFINITE)
                        };
                        if wait == WAIT_OBJECT_0 {
                            let mut transferred = 0_u32;
                            // SAFETY: Connect event was signaled; fetch completion status.
                            let res = unsafe {
                                GetOverlappedResult(
                                    pipe.raw(),
                                    &mut overlapped,
                                    &mut transferred,
                                    1,
                                )
                            };
                            if res == 0 {
                                let ov_err = unsafe { GetLastError() };
                                if ov_err != ERROR_PIPE_CONNECTED {
                                    return Err(ControlPlaneError::Io(
                                        io::Error::from_raw_os_error(ov_err as i32),
                                    ));
                                }
                            }
                        } else if wait == WAIT_OBJECT_0 + 1 {
                            // Stop requested: cancel pending ConnectNamedPipe and drain before drop.
                            let _ = unsafe { CancelIoEx(pipe.raw(), &overlapped) };
                            let mut transferred = 0_u32;
                            let res = unsafe {
                                GetOverlappedResult(
                                    pipe.raw(),
                                    &mut overlapped,
                                    &mut transferred,
                                    1,
                                )
                            };
                            if res != 0 {
                                pipe.connected = true;
                            }
                            return Ok(None);
                        } else {
                            let wait_err = unsafe { GetLastError() };
                            let _ = unsafe { CancelIoEx(pipe.raw(), &overlapped) };
                            let mut transferred = 0_u32;
                            let _ = unsafe {
                                GetOverlappedResult(
                                    pipe.raw(),
                                    &mut overlapped,
                                    &mut transferred,
                                    1,
                                )
                            };
                            return Err(ControlPlaneError::Io(io::Error::from_raw_os_error(
                                wait_err as i32,
                            )));
                        }
                    }
                    other => {
                        return Err(ControlPlaneError::Io(io::Error::from_raw_os_error(
                            other as i32,
                        )));
                    }
                }
            }

            pipe.connected = true;
            if self.stopped.load(Ordering::Acquire) {
                return Ok(None);
            }

            // Pre-create the next listening instance while the connected pipe keeps the
            // kernel pipe object alive so sequential/concurrent clients never race against
            // ERROR_FILE_NOT_FOUND.
            if let Ok(next_instance) = create_pipe_instance(&self.pipe_name_utf16, false) {
                let mut guard = self
                    .pending_instance
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                *guard = Some(next_instance);
            }

            Ok(Some(NamedPipeStream::from_raw(pipe)?))
        }

        fn take_pending_instance(&self) -> Option<RawPipeHandle> {
            self.pending_instance
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take()
        }
    }

    impl Drop for WindowsPipeListener {
        fn drop(&mut self) {
            self.stop();
        }
    }
}

#[cfg(windows)]
pub use imp::NamedPipeStream;
#[cfg(windows)]
pub(crate) use imp::WindowsPipeListener;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wait_named_pipe_slice_is_clamped_between_1ms_and_50ms() {
        assert_eq!(duration_to_win32_ms(None), WIN32_INFINITE);
        assert_eq!(duration_to_win32_ms(Some(Duration::ZERO)), 0);
        assert_eq!(duration_to_win32_ms(Some(Duration::from_nanos(100))), 1);
        assert_eq!(duration_to_win32_ms(Some(Duration::from_millis(60))), 60);
        assert_eq!(
            duration_to_win32_ms(Some(Duration::from_secs(u64::MAX))),
            WIN32_INFINITE - 1
        );

        // Must never pass 0 (NMPWAIT_USE_DEFAULT_WAIT) or overshoot 50ms slices.
        assert_eq!(clamped_wait_named_pipe_ms(Duration::ZERO), 1);
        assert_eq!(clamped_wait_named_pipe_ms(Duration::from_nanos(1)), 1);
        assert_eq!(clamped_wait_named_pipe_ms(Duration::from_millis(12)), 12);
        assert_eq!(clamped_wait_named_pipe_ms(Duration::from_millis(50)), 50);
        assert_eq!(clamped_wait_named_pipe_ms(Duration::from_millis(120)), 50);
        assert_eq!(clamped_wait_named_pipe_ms(Duration::from_secs(2)), 50);

        let now = Instant::now();
        assert_eq!(
            bounded_connect_deadline(now, Duration::ZERO),
            now + Duration::from_millis(1)
        );
        assert_eq!(
            bounded_connect_deadline(now, Duration::from_millis(80)),
            now + Duration::from_millis(80)
        );
    }

    #[cfg(windows)]
    mod windows_overlapped_tests {
        use super::*;
        use std::io::{self, Read, Write};
        use std::path::PathBuf;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU64, Ordering};

        static OVERLAPPED_PIPE_COUNTER: AtomicU64 = AtomicU64::new(1);

        fn unique_wasm_pipe_path(label: &str) -> PathBuf {
            let pid = std::process::id();
            let seq = OVERLAPPED_PIPE_COUNTER.fetch_add(1, Ordering::Relaxed);
            PathBuf::from(format!(r"\\.\pipe\sparkflow-wasm-test-{label}-{pid}-{seq}"))
        }

        #[test]
        fn connect_with_timeout_bounds_busy_pipe_and_fails_fast_on_missing() {
            let pipe_path = unique_wasm_pipe_path("busy");
            let listener = WindowsPipeListener::bind(&pipe_path).expect("bind pipe");
            // Occupy the single pre-created pipe instance without calling accept(), so
            // subsequent CreateFileW calls hit ERROR_PIPE_BUSY until the deadline expires.
            let _occupier =
                NamedPipeStream::connect_with_timeout(&pipe_path, Duration::from_millis(120))
                    .expect("occupy first pipe instance");

            let start = Instant::now();
            let err = NamedPipeStream::connect_with_timeout(&pipe_path, Duration::from_millis(60))
                .expect_err("busy pipe must time out");
            let elapsed = start.elapsed();
            assert!(
                matches!(
                    err,
                    ControlPlaneError::Io(ref io_err) if io_err.kind() == io::ErrorKind::TimedOut
                ),
                "expected TimedOut for busy pipe, got: {err:?}"
            );
            assert!(
                elapsed >= Duration::from_millis(30),
                "busy connect returned too early: {elapsed:?}"
            );
            assert!(
                elapsed <= Duration::from_millis(250),
                "busy connect exceeded bounded timeout: {elapsed:?}"
            );
            drop(_occupier);
            drop(listener);

            // Missing pipe fails fast on connect_with_timeout (ERROR_FILE_NOT_FOUND).
            let missing_path = unique_wasm_pipe_path("missing");
            let err =
                NamedPipeStream::connect_with_timeout(&missing_path, Duration::from_millis(120))
                    .expect_err("missing pipe must fail fast");
            assert!(
                matches!(
                    err,
                    ControlPlaneError::Io(ref io_err) if io_err.kind() == io::ErrorKind::NotFound
                ),
                "expected NotFound for missing pipe, got: {err:?}"
            );

            // connect_or_wait retries missing pipes up to timeout and returns TimedOut.
            let start = Instant::now();
            let err = NamedPipeStream::connect_or_wait(&missing_path, Duration::from_millis(60))
                .expect_err("missing pipe must time out on connect_or_wait");
            let elapsed = start.elapsed();
            assert!(
                matches!(
                    err,
                    ControlPlaneError::Io(ref io_err) if io_err.kind() == io::ErrorKind::TimedOut
                ),
                "expected TimedOut on connect_or_wait, got: {err:?}"
            );
            assert!(
                elapsed <= Duration::from_millis(250),
                "connect_or_wait exceeded bounded timeout: {elapsed:?}"
            );

            // connect_or_wait succeeds when the server binds slightly after the client starts.
            let delayed_path = unique_wasm_pipe_path("delayed");
            let server_path = delayed_path.clone();
            let (accepted_tx, accepted_rx) = std::sync::mpsc::channel::<()>();
            let server = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(20));
                let listener = WindowsPipeListener::bind(&server_path).expect("delayed bind");
                let _stream = listener.accept().expect("accept");
                let _ = accepted_tx.send(());
            });
            let mut client =
                NamedPipeStream::connect_or_wait(&delayed_path, Duration::from_millis(500))
                    .expect("connect_or_wait should attach after delayed bind");
            accepted_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("server should complete accept before client closes");
            client.cancel_and_close();
            server.join().expect("delayed server thread");
        }

        #[test]
        fn overlapped_read_timeout_cancels_cleanly_via_cancel_io_ex_on_silent_server() {
            let pipe_path = unique_wasm_pipe_path("silent-read");
            let listener = Arc::new(WindowsPipeListener::bind(&pipe_path).expect("bind pipe"));
            let (allow_reply_tx, allow_reply_rx) = std::sync::mpsc::channel::<()>();
            let server_listener = Arc::clone(&listener);
            let server = std::thread::spawn(move || {
                let mut stream = server_listener
                    .accept()
                    .expect("accept")
                    .expect("connected server stream");
                let _ = allow_reply_rx.recv();
                let mut req = [0_u8; 4];
                stream.read_exact(&mut req).expect("read ping");
                assert_eq!(&req, b"ping");
                stream.write_all(b"pong").expect("write pong");
                stream.flush().expect("flush pong");
            });

            let mut client =
                NamedPipeStream::connect_with_timeout(&pipe_path, Duration::from_millis(120))
                    .expect("connect to silent server");
            client.set_read_timeout(Some(Duration::from_millis(60)));
            client.set_write_timeout(Some(Duration::from_millis(60)));
            assert_eq!(client.read_timeout(), Some(Duration::from_millis(60)));
            assert_eq!(client.write_timeout(), Some(Duration::from_millis(60)));

            // Writing + flushing against a silent server must never deadlock in FlushFileBuffers.
            client.write_all(b"ping").expect("write ping");
            client.flush().expect("flush ping");

            let mut buf = [0_u8; 32];
            let start = Instant::now();
            let err = client
                .read(&mut buf)
                .expect_err("overlapped read against silent server must time out");
            let elapsed = start.elapsed();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert!(
                elapsed >= Duration::from_millis(30),
                "read timeout returned too early: {elapsed:?}"
            );
            assert!(
                elapsed <= Duration::from_millis(250),
                "read timeout exceeded bounded deadline: {elapsed:?}"
            );

            // Prove CancelIoEx + GetOverlappedResult left the pipe handle intact.
            allow_reply_tx.send(()).expect("signal server to reply");
            client.set_read_timeout(Some(Duration::from_millis(500)));
            let mut reply = [0_u8; 4];
            client
                .read_exact(&mut reply)
                .expect("stream must remain healthy after read timeout");
            assert_eq!(&reply, b"pong");

            // cancel_and_close closes cleanly and prevents further I/O on the closed handle.
            client.cancel_and_close();
            let closed_err = client
                .read(&mut buf)
                .expect_err("read after cancel_and_close must fail");
            assert_eq!(closed_err.kind(), io::ErrorKind::BrokenPipe);

            listener.stop();
            server.join().expect("silent server thread");
        }
    }
}
