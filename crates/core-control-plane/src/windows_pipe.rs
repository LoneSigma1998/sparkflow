//! Windows Named Pipe transport for the authenticated local control plane.
//!
//! Uses direct `kernel32` FFI (`CreateNamedPipeW`, `ConnectNamedPipe`, `ReadFile`,
//! `WriteFile`, `CancelIoEx`, `GetOverlappedResult`, `DisconnectNamedPipe`,
//! `CloseHandle`) with overlapped I/O so `sparkflow-core-control-plane` stays
//! free of `windows-sys` and UI/platform crate dependencies
//! (`core-no-ui-platform-dependency`).

use std::path::Path;

use crate::transport::ControlPlaneError;

/// Required prefix for all Sparkflow Windows Named Pipe endpoints.
pub const WINDOWS_PIPE_PREFIX: &str = r"\\.\pipe\sparkflow-";

/// Maximum Windows Named Pipe name length in UTF-16 code units (Win32 limit is 256).
pub const MAX_WINDOWS_PIPE_NAME_LEN: usize = 256;

/// Win32 `FILE_FLAG_FIRST_PIPE_INSTANCE` (`0x0008_0000`) — enforces exclusive
/// creation of the initial named pipe instance so pre-created squatter pipes
/// fail closed with `ERROR_ACCESS_DENIED`.
pub const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;

/// Bounded wait (in milliseconds) after `CancelIoEx` before detaching a
/// still-pending heap-boxed overlapped I/O operation. Never `INFINITE`.
pub const OVERLAPPED_CANCEL_WAIT_MS: u32 = 25;

#[cfg(any(windows, test))]
mod win_helpers {
    use std::time::{Duration, Instant};

    use super::FILE_FLAG_FIRST_PIPE_INSTANCE;
    #[cfg(test)]
    use super::OVERLAPPED_CANCEL_WAIT_MS;

    pub(crate) const WIN32_INFINITE: u32 = 0xFFFF_FFFF;
    pub(crate) const CONNECT_WAIT_SLICE_MS: u32 = 50;
    pub(crate) const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
    pub(crate) const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
    pub(crate) const ERROR_ACCESS_DENIED: u32 = 5;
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

    pub(crate) fn clamped_wait_named_pipe_ms(remaining: Duration) -> u32 {
        duration_to_win32_ms(Some(remaining)).clamp(1, CONNECT_WAIT_SLICE_MS)
    }

    pub(crate) fn bounded_connect_deadline(now: Instant, timeout: Duration) -> Instant {
        now + timeout.max(Duration::from_millis(1))
    }

    #[cfg(test)]
    pub(crate) const fn cancel_wait_is_bounded() -> bool {
        OVERLAPPED_CANCEL_WAIT_MS > 0
            && OVERLAPPED_CANCEL_WAIT_MS <= 25
            && OVERLAPPED_CANCEL_WAIT_MS != WIN32_INFINITE
    }
}

#[cfg(test)]
use win_helpers::*;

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
        OVERLAPPED_CANCEL_WAIT_MS, validate_windows_pipe_name, win_helpers::*,
    };

    type Handle = *mut c_void;
    const INVALID_HANDLE_VALUE: Handle = (-1_isize) as Handle;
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
        const fn with_event(h_event: Handle) -> Self {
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
        fn GetNamedPipeServerProcessId(pipe: Handle, server_process_id: *mut u32) -> i32;
        fn GetNamedPipeClientProcessId(pipe: Handle, client_process_id: *mut u32) -> i32;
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
    // SAFETY: Win32 manual-reset events are thread-safe kernel synchronization objects.
    unsafe impl Send for EventHandle {}
    unsafe impl Sync for EventHandle {}

    impl EventHandle {
        fn new_manual_reset() -> io::Result<Self> {
            let mut sa = non_inheritable_security_attributes();
            let handle = unsafe { CreateEventW(&mut sa, 1, 0, ptr::null()) };
            if handle.is_null() {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(handle))
        }
        fn set(&self) {
            let _ = unsafe { SetEvent(self.0) };
        }
        fn reset(&self) -> io::Result<()> {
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
                let _ = unsafe { CancelIoEx(self.raw, ptr::null()) };
                if self.is_server && self.connected {
                    let _ = unsafe { DisconnectNamedPipe(self.raw) };
                }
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
        let open_mode = pipe_open_mode(first_instance);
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
            if first_instance && err == ERROR_ACCESS_DENIED {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "named pipe already exists (FILE_FLAG_FIRST_PIPE_INSTANCE rejected squatter)",
                ));
            }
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
        io_event: Option<EventHandle>,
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
                io_event: Some(EventHandle::new_manual_reset()?),
                read_timeout: None,
                write_timeout: None,
            })
        }

        /// Connects as a client to a validated Sparkflow Windows Named Pipe.
        pub fn connect(path: impl AsRef<Path>) -> Result<Self, ControlPlaneError> {
            Self::connect_with_timeout(path, CONNECT_RETRY_TIMEOUT)
        }

        /// Connects as a client, bounding `ERROR_PIPE_BUSY` retries to `timeout`
        /// and failing fast on `ERROR_FILE_NOT_FOUND`.
        pub fn connect_with_timeout(
            path: impl AsRef<Path>,
            timeout: Duration,
        ) -> Result<Self, ControlPlaneError> {
            Self::connect_internal(path.as_ref(), timeout, false)
        }

        /// Connects as a client, retrying `ERROR_FILE_NOT_FOUND` and
        /// `ERROR_PIPE_BUSY` strictly up to `timeout`.
        pub fn connect_or_wait(
            path: impl AsRef<Path>,
            timeout: Duration,
        ) -> Result<Self, ControlPlaneError> {
            Self::connect_internal(path.as_ref(), timeout, true)
        }

        fn create_err(err: u32) -> ControlPlaneError {
            ControlPlaneError::Io(io::Error::from_raw_os_error(err as i32))
        }

        fn connect_internal(
            path: &Path,
            timeout: Duration,
            wait_for_not_found: bool,
        ) -> Result<Self, ControlPlaneError> {
            let pipe_name_utf16 = encode_wide_nul(&validate_windows_pipe_name(path)?);
            let deadline = bounded_connect_deadline(Instant::now(), timeout);
            let timed_out =
                |msg| ControlPlaneError::Io(io::Error::new(io::ErrorKind::TimedOut, msg));

            loop {
                let mut sa = non_inheritable_security_attributes();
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
                    return Self::from_raw(RawPipeHandle {
                        raw: handle,
                        is_server: false,
                        connected: true,
                    })
                    .map_err(ControlPlaneError::Io);
                }

                match unsafe { GetLastError() } {
                    ERROR_PIPE_BUSY => {
                        let now = Instant::now();
                        if now >= deadline {
                            return Err(timed_out("timed out waiting for busy Windows named pipe"));
                        }
                        let wait_ms =
                            clamped_wait_named_pipe_ms(deadline.saturating_duration_since(now));
                        if unsafe { WaitNamedPipeW(pipe_name_utf16.as_ptr(), wait_ms) } == 0 {
                            let wait_err = unsafe { GetLastError() };
                            if wait_err == ERROR_FILE_NOT_FOUND && !wait_for_not_found {
                                return Err(Self::create_err(wait_err));
                            }
                            let after = Instant::now();
                            if after >= deadline {
                                return Err(timed_out(
                                    "timed out waiting for busy Windows named pipe",
                                ));
                            }
                            if wait_err != ERROR_SEM_TIMEOUT {
                                sleep_bounded(deadline, after);
                            }
                        }
                    }
                    ERROR_FILE_NOT_FOUND if wait_for_not_found => {
                        let now = Instant::now();
                        if now >= deadline {
                            return Err(timed_out(
                                "timed out waiting for Windows named pipe to appear",
                            ));
                        }
                        sleep_bounded(deadline, now);
                    }
                    other => return Err(Self::create_err(other)),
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

        /// Queries the OS process ID of the Named Pipe server (`GetNamedPipeServerProcessId`)
        /// so clients can verify the server PID before sending a session token.
        pub fn pipe_server_pid(&self) -> Result<u32, ControlPlaneError> {
            self.query_peer_pid(GetNamedPipeServerProcessId, "server")
        }

        /// Queries the OS process ID of the connected Named Pipe client
        /// (`GetNamedPipeClientProcessId`) on server-side streams.
        pub fn pipe_client_pid(&self) -> Result<u32, ControlPlaneError> {
            self.query_peer_pid(GetNamedPipeClientProcessId, "client")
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

        fn query_peer_pid(
            &self,
            query_fn: unsafe extern "system" fn(Handle, *mut u32) -> i32,
            role: &str,
        ) -> Result<u32, ControlPlaneError> {
            self.ensure_open()?;
            let mut pid: u32 = 0;
            // SAFETY: `self.handle.raw()` is an open Named Pipe handle and `pid` is valid.
            if unsafe { query_fn(self.handle.raw(), &mut pid) } == 0 {
                return Err(Self::create_err(unsafe { GetLastError() }));
            }
            if pid == 0 {
                return Err(ControlPlaneError::Io(io::Error::other(format!(
                    "kernel reported invalid zero named pipe {role} PID"
                ))));
            }
            Ok(pid)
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
            if is_read && (err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA) {
                Ok((0, None))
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
                let mut transferred = 0_u32;
                let res = unsafe {
                    GetOverlappedResult(self.handle.raw(), op.ov_ptr, &mut transferred, 0)
                };
                if res == 0 {
                    return self.finish_error(op, is_read, unsafe { GetLastError() });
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
                    let mut transferred = 0_u32;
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

    struct BoxedOverlapped {
        ov_ptr: *mut Overlapped,
        event: EventHandle,
        buf: Vec<u8>,
    }

    impl BoxedOverlapped {
        fn new(event: EventHandle, buf: Vec<u8>) -> Self {
            let ov_ptr = Box::into_raw(Box::new(Overlapped::with_event(event.raw())));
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

    fn sleep_bounded(deadline: Instant, now: Instant) {
        let nap = deadline
            .saturating_duration_since(now)
            .min(CONNECT_NOT_FOUND_SLEEP);
        if !nap.is_zero() {
            std::thread::sleep(nap);
        }
    }

    fn timeout_or_os_err(timed_out: bool, wait_err: u32, msg: &'static str) -> io::Error {
        if timed_out {
            io::Error::new(io::ErrorKind::TimedOut, msg)
        } else {
            io::Error::from_raw_os_error(wait_err as i32)
        }
    }

    fn cancel_pending_overlapped(handle: Handle, op: &BoxedOverlapped) -> (CancelDrainResult, u32) {
        // SAFETY: `op.ov_ptr` is heap-allocated and live; wait boundedly (25ms)
        // and poll non-blocking GetOverlappedResult(..., FALSE) — never INFINITE.
        let _ = unsafe { CancelIoEx(handle, op.ov_ptr) };
        let _ = unsafe { WaitForSingleObject(op.event.raw(), OVERLAPPED_CANCEL_WAIT_MS) };
        let mut transferred = 0_u32;
        let ok = unsafe { GetOverlappedResult(handle, op.ov_ptr, &mut transferred, 0) };
        let err = if ok == 0 {
            unsafe { GetLastError() }
        } else {
            0
        };
        (classify_cancel_result(ok, err), transferred)
    }

    impl Read for NamedPipeStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            self.ensure_open()?;
            let chunk_len = buf.len().min(PIPE_BUFFER_BYTES as usize);
            let mut op = self.start_op(vec![0_u8; chunk_len])?;
            let ok = unsafe {
                ReadFile(
                    self.handle.raw(),
                    op.buf.as_mut_ptr().cast(),
                    chunk_len as u32,
                    ptr::null_mut(),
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

    impl Write for NamedPipeStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            self.ensure_open()?;
            let chunk_len = buf.len().min(PIPE_BUFFER_BYTES as usize);
            let op = self.start_op(buf[..chunk_len].to_vec())?;
            let ok = unsafe {
                WriteFile(
                    self.handle.raw(),
                    op.buf.as_ptr().cast(),
                    chunk_len as u32,
                    ptr::null_mut(),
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

            let op = BoxedOverlapped::new(EventHandle::new_manual_reset()?, Vec::new());
            let ok = unsafe { ConnectNamedPipe(pipe.raw(), op.ov_ptr) };
            if ok != 0 {
                let _ = op.reclaim();
            } else {
                match unsafe { GetLastError() } {
                    ERROR_PIPE_CONNECTED => {
                        let _ = op.reclaim();
                    }
                    ERROR_IO_PENDING => {
                        let handles = [op.event.raw(), self.stop_event.raw()];
                        let wait = unsafe {
                            WaitForMultipleObjects(2, handles.as_ptr(), 0, WIN32_INFINITE)
                        };
                        if wait == WAIT_OBJECT_0 {
                            let mut transferred = 0_u32;
                            let res = unsafe {
                                GetOverlappedResult(pipe.raw(), op.ov_ptr, &mut transferred, 0)
                            };
                            let ov_err = if res == 0 {
                                unsafe { GetLastError() }
                            } else {
                                0
                            };
                            if res == 0
                                && (ov_err == ERROR_IO_INCOMPLETE || ov_err == ERROR_IO_PENDING)
                            {
                                cancel_connect_op(&mut pipe, op);
                                return Err(ControlPlaneError::Io(io::Error::from_raw_os_error(
                                    ov_err as i32,
                                )));
                            }
                            let _ = op.reclaim();
                            if res == 0 && ov_err != ERROR_PIPE_CONNECTED {
                                return Err(ControlPlaneError::Io(io::Error::from_raw_os_error(
                                    ov_err as i32,
                                )));
                            }
                        } else {
                            let wait_err = if wait == WAIT_OBJECT_0 + 1 {
                                0
                            } else {
                                unsafe { GetLastError() }
                            };
                            cancel_connect_op(&mut pipe, op);
                            if wait == WAIT_OBJECT_0 + 1 {
                                return Ok(None);
                            }
                            return Err(ControlPlaneError::Io(io::Error::from_raw_os_error(
                                wait_err as i32,
                            )));
                        }
                    }
                    other => {
                        let _ = op.reclaim();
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
                .unwrap_or_else(|p| p.into_inner())
                .take()
        }
    }

    impl Drop for WindowsPipeListener {
        fn drop(&mut self) {
            self.stop();
        }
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
}

#[cfg(not(windows))]
mod stub {
    use crate::transport::ControlPlaneError;

    /// Non-Windows compile-time stub exposing peer PID helper signatures.
    #[derive(Debug)]
    pub struct NamedPipeStream {
        _private: (),
    }

    impl NamedPipeStream {
        pub fn pipe_server_pid(&self) -> Result<u32, ControlPlaneError> {
            Err(ControlPlaneError::UnsupportedPlatform)
        }
        pub fn pipe_client_pid(&self) -> Result<u32, ControlPlaneError> {
            Err(ControlPlaneError::UnsupportedPlatform)
        }
        #[cfg(test)]
        pub(crate) fn stub_for_test() -> Self {
            Self { _private: () }
        }
    }
}

#[cfg(windows)]
pub use imp::NamedPipeStream;
#[cfg(windows)]
pub(crate) use imp::WindowsPipeListener;
#[cfg(not(windows))]
pub use stub::NamedPipeStream;

/// Alias for [`NamedPipeStream`] for cross-crate call sites.
pub type WindowsPipeStream = NamedPipeStream;

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn first_instance_flag_bounded_cancel_and_peer_pid_stubs() {
        assert_eq!(FILE_FLAG_FIRST_PIPE_INSTANCE, 0x0008_0000);
        assert_ne!(pipe_open_mode(true) & FILE_FLAG_FIRST_PIPE_INSTANCE, 0);
        assert_eq!(pipe_open_mode(false) & FILE_FLAG_FIRST_PIPE_INSTANCE, 0);
        assert_ne!(
            pipe_open_mode(true) & (FILE_FLAG_OVERLAPPED | PIPE_ACCESS_DUPLEX),
            0
        );
        assert!(cancel_wait_is_bounded());
        for (ok, err, expected) in [
            (1, 0, CancelDrainResult::Completed),
            (0, ERROR_IO_INCOMPLETE, CancelDrainResult::StillPending),
            (0, ERROR_IO_PENDING, CancelDrainResult::StillPending),
            (0, ERROR_OPERATION_ABORTED, CancelDrainResult::Aborted),
            (
                0,
                ERROR_ACCESS_DENIED,
                CancelDrainResult::Failed(ERROR_ACCESS_DENIED),
            ),
        ] {
            assert_eq!(classify_cancel_result(ok, err), expected);
        }
        #[cfg(not(windows))]
        {
            let stream = WindowsPipeStream::stub_for_test();
            assert!(matches!(
                stream.pipe_server_pid(),
                Err(ControlPlaneError::UnsupportedPlatform)
            ));
            assert!(matches!(
                stream.pipe_client_pid(),
                Err(ControlPlaneError::UnsupportedPlatform)
            ));
        }
    }

    #[test]
    fn wait_named_pipe_slice_is_clamped_between_1ms_and_50ms() {
        for (input, expected) in [
            (None, WIN32_INFINITE),
            (Some(Duration::ZERO), 0),
            (Some(Duration::from_nanos(100)), 1),
            (Some(Duration::from_millis(60)), 60),
            (Some(Duration::from_secs(u64::MAX)), WIN32_INFINITE - 1),
        ] {
            assert_eq!(duration_to_win32_ms(input), expected);
        }
        for (rem, expected) in [
            (Duration::ZERO, 1),
            (Duration::from_nanos(1), 1),
            (Duration::from_millis(12), 12),
            (Duration::from_millis(50), 50),
            (Duration::from_millis(120), 50),
            (Duration::from_secs(2), 50),
        ] {
            assert_eq!(clamped_wait_named_pipe_ms(rem), expected);
        }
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
            let dup = WindowsPipeListener::bind(&pipe_path);
            assert!(
                matches!(dup, Err(ControlPlaneError::Io(ref e)) if e.kind() == io::ErrorKind::PermissionDenied)
            );
            let _occupier =
                NamedPipeStream::connect_with_timeout(&pipe_path, Duration::from_millis(120))
                    .expect("occupy");

            let start = Instant::now();
            let err = NamedPipeStream::connect_with_timeout(&pipe_path, Duration::from_millis(60))
                .expect_err("busy");
            assert!(
                matches!(err, ControlPlaneError::Io(ref e) if e.kind() == io::ErrorKind::TimedOut)
            );
            assert!(
                (Duration::from_millis(30)..=Duration::from_millis(250)).contains(&start.elapsed())
            );
            drop(_occupier);
            drop(listener);

            let missing_path = unique_wasm_pipe_path("missing");
            let err =
                NamedPipeStream::connect_with_timeout(&missing_path, Duration::from_millis(120))
                    .expect_err("missing");
            assert!(
                matches!(err, ControlPlaneError::Io(ref e) if e.kind() == io::ErrorKind::NotFound)
            );

            let start = Instant::now();
            let err = NamedPipeStream::connect_or_wait(&missing_path, Duration::from_millis(60))
                .expect_err("wait missing");
            assert!(
                matches!(err, ControlPlaneError::Io(ref e) if e.kind() == io::ErrorKind::TimedOut)
            );
            assert!(start.elapsed() <= Duration::from_millis(250));

            let delayed_path = unique_wasm_pipe_path("delayed");
            let server_path = delayed_path.clone();
            let (tx, rx) = std::sync::mpsc::channel::<()>();
            let server = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(20));
                let listener = WindowsPipeListener::bind(&server_path).expect("delayed bind");
                let stream = listener.accept().expect("accept").expect("server stream");
                assert_eq!(
                    stream.pipe_client_pid().expect("client pid"),
                    std::process::id()
                );
                let _ = tx.send(());
            });
            let mut client =
                NamedPipeStream::connect_or_wait(&delayed_path, Duration::from_millis(500))
                    .expect("delayed");
            assert_eq!(
                client.pipe_server_pid().expect("server pid"),
                std::process::id()
            );
            rx.recv_timeout(Duration::from_secs(2))
                .expect("server accept");
            client.cancel_and_close();
            server.join().expect("delayed server thread");
        }

        #[test]
        fn overlapped_read_timeout_cancels_cleanly_via_cancel_io_ex_on_silent_server() {
            let pipe_path = unique_wasm_pipe_path("silent-read");
            let listener = Arc::new(WindowsPipeListener::bind(&pipe_path).expect("bind pipe"));
            let (tx, rx) = std::sync::mpsc::channel::<()>();
            let server_listener = Arc::clone(&listener);
            let server = std::thread::spawn(move || {
                let mut stream = server_listener
                    .accept()
                    .expect("accept")
                    .expect("server stream");
                let _ = rx.recv();
                let mut req = [0_u8; 4];
                stream.read_exact(&mut req).expect("read ping");
                assert_eq!(&req, b"ping");
                stream.write_all(b"pong").expect("write pong");
                stream.flush().expect("flush pong");
            });

            let mut client =
                NamedPipeStream::connect_with_timeout(&pipe_path, Duration::from_millis(120))
                    .expect("connect");
            client.set_read_timeout(Some(Duration::from_millis(60)));
            client.set_write_timeout(Some(Duration::from_millis(60)));
            assert_eq!(client.read_timeout(), Some(Duration::from_millis(60)));
            assert_eq!(client.write_timeout(), Some(Duration::from_millis(60)));

            client.write_all(b"ping").expect("write ping");
            client.flush().expect("flush ping");

            let mut buf = [0_u8; 32];
            let start = Instant::now();
            let err = client.read(&mut buf).expect_err("read timeout");
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert!(
                (Duration::from_millis(30)..=Duration::from_millis(250)).contains(&start.elapsed())
            );

            tx.send(()).expect("signal server");
            client.set_read_timeout(Some(Duration::from_millis(500)));
            let mut reply = [0_u8; 4];
            client
                .read_exact(&mut reply)
                .expect("stream healthy after timeout");
            assert_eq!(&reply, b"pong");

            client.cancel_and_close();
            assert_eq!(
                client.read(&mut buf).expect_err("closed").kind(),
                io::ErrorKind::BrokenPipe
            );
            listener.stop();
            server.join().expect("silent server thread");
        }
    }
}
