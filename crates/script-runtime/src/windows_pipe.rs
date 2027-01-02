//! Hardened local Windows Named Pipe transport for `sparkflow-script-host`.
//!
//! Enforces strict `\\.\pipe\sparkflow-*` naming, `FILE_FLAG_FIRST_PIPE_INSTANCE`
//! squatter rejection, `PIPE_REJECT_REMOTE_CLIENTS`, an explicit owner-only DACL
//! (current user SID only — never NULL DACL), and bounded overlapped I/O timeouts
//! with bounded `CancelIoEx` teardown.

use std::io;
use std::path::{Path, PathBuf};

/// Required prefix for all Sparkflow Windows Named Pipe endpoints.
pub const WINDOWS_PIPE_PREFIX: &str = r"\\.\pipe\sparkflow-";

/// Maximum Windows Named Pipe name length in UTF-16 code units (Win32 limit is 256).
pub const MAX_WINDOWS_PIPE_NAME_LEN: usize = 256;

/// Win32 `FILE_FLAG_FIRST_PIPE_INSTANCE` (`0x0008_0000`).
pub const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;

/// Bounded wait (ms) after `CancelIoEx` before detaching a still-pending IRP.
pub const OVERLAPPED_CANCEL_WAIT_MS: u32 = 25;

/// Validates that a Windows Named Pipe endpoint strictly matches
/// `\\.\pipe\sparkflow-<name>` with no traversal, remote UNC host, NUL bytes,
/// wildcards, or path separators.
pub fn validate_windows_pipe_name(path: &Path) -> io::Result<String> {
    let raw = path
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "pipe path must be UTF-8"))?;
    if raw.len() > MAX_WINDOWS_PIPE_NAME_LEN || raw.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "pipe name exceeds 256 chars or contains NUL",
        ));
    }
    let Some(suffix) = raw.strip_prefix(WINDOWS_PIPE_PREFIX) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "pipe name must start with \\\\.\\pipe\\sparkflow-",
        ));
    };
    if suffix.is_empty()
        || suffix.starts_with('.')
        || suffix.ends_with('.')
        || suffix.contains("..")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "pipe suffix is empty or contains invalid dot traversal",
        ));
    }
    if !suffix
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "pipe suffix contains forbidden characters",
        ));
    }
    Ok(raw.to_owned())
}

/// Resolves a validated Sparkflow Windows Named Pipe endpoint from an optional
/// `parent_dir` config field.
///
/// - `None`: generates a unique `\\.\pipe\sparkflow-script-host-<pid>-<unique_id>`.
/// - `Some(\\.\pipe\...)`: validates strictly via [`validate_windows_pipe_name`].
/// - `Some(<dir_path>)`: deterministically hashes the normalized directory path
///   into `\\.\pipe\sparkflow-script-host-dir-<hex>` so duplicate binds targeting
///   the same directory collide on `FILE_FLAG_FIRST_PIPE_INSTANCE`.
pub fn resolve_script_host_pipe_path(
    parent_dir: Option<&Path>,
    pid: u32,
    unique_id: u64,
) -> io::Result<PathBuf> {
    let Some(parent) = parent_dir else {
        return Ok(PathBuf::from(format!(
            "{WINDOWS_PIPE_PREFIX}script-host-{pid}-{unique_id:x}"
        )));
    };
    let raw = parent
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "parent path must be UTF-8"))?;
    if raw.starts_with(r"\\") {
        let validated = validate_windows_pipe_name(parent)?;
        return Ok(PathBuf::from(validated));
    }
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "pipe parent path must not be empty or contain NUL",
        ));
    }
    // Deterministic 64-bit FNV-1a + Sip-style double hash across normalized lowercase
    // path so two servers binding the same directory produce the same pipe name.
    let normalized = raw
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    let (h1, h2) = stable_path_hash(&normalized);
    let candidate = PathBuf::from(format!(
        "{WINDOWS_PIPE_PREFIX}script-host-dir-{h1:016x}{h2:016x}"
    ));
    validate_windows_pipe_name(&candidate)?;
    Ok(candidate)
}

fn stable_path_hash(text: &str) -> (u64, u64) {
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x1000_0000_01b3_9997;
    for &b in text.as_bytes() {
        h1 ^= b as u64;
        h1 = h1.wrapping_mul(0x0000_0100_0000_01b3);
        h2 = h2.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ ((b as u64).wrapping_add(0x517c_c1b7));
        h2 = h2.rotate_left(13);
    }
    (h1, h2)
}

#[cfg(any(windows, test))]
mod win_helpers {
    use super::FILE_FLAG_FIRST_PIPE_INSTANCE;
    use std::time::{Duration, Instant};

    pub(crate) const WIN32_INFINITE: u32 = 0xFFFF_FFFF;
    pub(crate) const CONNECT_WAIT_SLICE_MS: u32 = 50;
    pub(crate) const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
    pub(crate) const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
    #[cfg(windows)]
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
}

#[cfg(windows)]
mod imp {
    use super::win_helpers::*;
    use super::{OVERLAPPED_CANCEL_WAIT_MS, validate_windows_pipe_name};
    use std::{
        ffi::c_void,
        io::{self, Read, Write},
        path::Path,
        ptr::{self, null_mut},
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        },
        time::{Duration, Instant},
    };
    use windows_sys::Win32::{
        Foundation::{
            CloseHandle, GENERIC_READ, GENERIC_WRITE, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
        },
        Security::{
            ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, AddAccessAllowedAce, GetLengthSid,
            GetTokenInformation, InitializeAcl, InitializeSecurityDescriptor, SECURITY_ATTRIBUTES,
            SECURITY_DESCRIPTOR, SetSecurityDescriptorDacl, TOKEN_QUERY, TOKEN_USER, TokenUser,
        },
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };

    const SECURITY_DESCRIPTOR_REVISION: u32 = 1;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
    const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
    const PIPE_WAIT: u32 = 0x0000_0000;
    const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;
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
    const PIPE_MAX_INSTANCES: u32 = 16;
    const CONNECT_RETRY_TIMEOUT: Duration = Duration::from_secs(2);
    const CONNECT_NOT_FOUND_SLEEP: Duration = Duration::from_millis(5);

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: HANDLE,
    }

    impl Overlapped {
        const fn with_event(h_event: HANDLE) -> Self {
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
            lp_security_attributes: *mut SECURITY_ATTRIBUTES,
        ) -> HANDLE;
        fn ConnectNamedPipe(h_named_pipe: HANDLE, lp_overlapped: *mut Overlapped) -> i32;
        fn DisconnectNamedPipe(h_named_pipe: HANDLE) -> i32;
        fn WaitNamedPipeW(lp_named_pipe_name: *const u16, n_time_out: u32) -> i32;
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *mut SECURITY_ATTRIBUTES,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: HANDLE,
        ) -> HANDLE;
        fn ReadFile(
            h_file: HANDLE,
            lp_buffer: *mut c_void,
            n_number_of_bytes_to_read: u32,
            lp_number_of_bytes_read: *mut u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;
        fn WriteFile(
            h_file: HANDLE,
            lp_buffer: *const c_void,
            n_number_of_bytes_to_write: u32,
            lp_number_of_bytes_written: *mut u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;
        fn CreateEventW(
            lp_event_attributes: *mut SECURITY_ATTRIBUTES,
            b_manual_reset: i32,
            b_initial_state: i32,
            lp_name: *const u16,
        ) -> HANDLE;
        fn SetEvent(h_event: HANDLE) -> i32;
        fn ResetEvent(h_event: HANDLE) -> i32;
        fn WaitForSingleObject(h_handle: HANDLE, dw_milliseconds: u32) -> u32;
        fn WaitForMultipleObjects(
            n_count: u32,
            lp_handles: *const HANDLE,
            b_wait_all: i32,
            dw_milliseconds: u32,
        ) -> u32;
        fn GetOverlappedResult(
            h_file: HANDLE,
            lp_overlapped: *mut Overlapped,
            lp_number_of_bytes_transferred: *mut u32,
            b_wait: i32,
        ) -> i32;
        fn CancelIoEx(h_file: HANDLE, lp_overlapped: *const Overlapped) -> i32;
        fn GetNamedPipeServerProcessId(pipe: HANDLE, server_process_id: *mut u32) -> i32;
        fn GetNamedPipeClientProcessId(pipe: HANDLE, client_process_id: *mut u32) -> i32;
    }

    fn encode_wide_nul(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn non_inheritable_sa() -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: null_mut(),
            bInheritHandle: 0,
        }
    }

    /// Explicit owner-only DACL granting pipe read/write ONLY to the current user SID.
    struct OwnerOnlySecurityDescriptor {
        _token_user_buf: Vec<u8>,
        _dacl_buf: Vec<u8>,
        sd: SECURITY_DESCRIPTOR,
    }

    impl OwnerOnlySecurityDescriptor {
        fn build_for_current_user() -> io::Result<Self> {
            let mut token: HANDLE = null_mut();
            if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut needed: u32 = 0;
            unsafe {
                let _ = GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed);
            }
            if needed == 0 {
                let err = io::Error::last_os_error();
                unsafe { CloseHandle(token) };
                return Err(err);
            }
            let mut token_user_buf = vec![0u8; needed as usize];
            let ok = unsafe {
                GetTokenInformation(
                    token,
                    TokenUser,
                    token_user_buf.as_mut_ptr().cast(),
                    needed,
                    &mut needed,
                )
            };
            unsafe { CloseHandle(token) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: GetTokenInformation(TokenUser) writes a valid TOKEN_USER header.
            let sid = unsafe { (*(token_user_buf.as_ptr().cast::<TOKEN_USER>())).User.Sid };
            if sid.is_null() {
                return Err(io::Error::other("current user SID is null"));
            }
            let sid_len = unsafe { GetLengthSid(sid) } as usize;
            let acl_size = std::mem::size_of::<ACL>()
                + std::mem::size_of::<ACCESS_ALLOWED_ACE>()
                + sid_len
                + 16;
            let aligned_size = (acl_size + 3) & !3;
            let mut dacl_buf = vec![0u8; aligned_size];
            let acl_ptr: *mut ACL = dacl_buf.as_mut_ptr().cast();
            if unsafe { InitializeAcl(acl_ptr, aligned_size as u32, ACL_REVISION) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let access_mask = GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE;
            if unsafe { AddAccessAllowedAce(acl_ptr, ACL_REVISION, access_mask, sid) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut sd: SECURITY_DESCRIPTOR = unsafe { std::mem::zeroed() };
            if unsafe {
                InitializeSecurityDescriptor(
                    (&mut sd as *mut SECURITY_DESCRIPTOR).cast(),
                    SECURITY_DESCRIPTOR_REVISION,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            if unsafe {
                SetSecurityDescriptorDacl(
                    (&mut sd as *mut SECURITY_DESCRIPTOR).cast(),
                    1,
                    acl_ptr,
                    0,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(Self {
                _token_user_buf: token_user_buf,
                _dacl_buf: dacl_buf,
                sd,
            })
        }

        fn as_security_attributes(&mut self) -> SECURITY_ATTRIBUTES {
            SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: (&mut self.sd as *mut SECURITY_DESCRIPTOR).cast(),
                bInheritHandle: 0,
            }
        }
    }

    struct EventHandle(HANDLE);
    unsafe impl Send for EventHandle {}
    unsafe impl Sync for EventHandle {}

    impl EventHandle {
        fn new_manual_reset() -> io::Result<Self> {
            let mut sa = non_inheritable_sa();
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
        fn raw(&self) -> HANDLE {
            self.0
        }
    }

    impl Drop for EventHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                let _ = unsafe { CloseHandle(self.0) };
                self.0 = null_mut();
            }
        }
    }

    struct RawPipeHandle {
        raw: HANDLE,
        is_server: bool,
        connected: AtomicBool,
        closed: AtomicBool,
    }
    // SAFETY: Overlapped Win32 Named Pipe handles support concurrent ReadFile + WriteFile
    // with separate OVERLAPPED events; CloseHandle runs only in Drop when refcount == 0.
    unsafe impl Send for RawPipeHandle {}
    unsafe impl Sync for RawPipeHandle {}

    impl RawPipeHandle {
        fn raw(&self) -> HANDLE {
            self.raw
        }
        fn is_open(&self) -> bool {
            !self.closed.load(Ordering::Acquire)
                && !self.raw.is_null()
                && self.raw != INVALID_HANDLE_VALUE
        }
        fn mark_connected(&self) {
            self.connected.store(true, Ordering::Release);
        }
        fn cancel_io(&self) {
            if !self.raw.is_null() && self.raw != INVALID_HANDLE_VALUE {
                let _ = unsafe { CancelIoEx(self.raw, ptr::null()) };
            }
        }
        fn mark_closed_and_cancel(&self) {
            self.closed.store(true, Ordering::Release);
            self.cancel_io();
        }
    }

    impl Drop for RawPipeHandle {
        fn drop(&mut self) {
            if !self.raw.is_null() && self.raw != INVALID_HANDLE_VALUE {
                let _ = unsafe { CancelIoEx(self.raw, ptr::null()) };
                if self.is_server && self.connected.load(Ordering::Acquire) {
                    let _ = unsafe { DisconnectNamedPipe(self.raw) };
                }
                let _ = unsafe { CloseHandle(self.raw) };
                self.raw = INVALID_HANDLE_VALUE;
            }
        }
    }

    fn create_pipe_instance(
        pipe_name_utf16: &[u16],
        first_instance: bool,
    ) -> io::Result<RawPipeHandle> {
        let open_mode = pipe_open_mode(first_instance);
        let pipe_mode =
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
        let mut owner_sd = OwnerOnlySecurityDescriptor::build_for_current_user()?;
        let mut sa = owner_sd.as_security_attributes();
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
            let err = unsafe { GetLastError() };
            if first_instance && err == ERROR_ACCESS_DENIED {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "an active script host already owns the named pipe (FILE_FLAG_FIRST_PIPE_INSTANCE)",
                ));
            }
            return Err(io::Error::from_raw_os_error(err as i32));
        }
        Ok(RawPipeHandle {
            raw: handle,
            is_server: true,
            connected: AtomicBool::new(false),
            closed: AtomicBool::new(false),
        })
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
            unsafe { drop(Box::from_raw(self.ov_ptr)) };
            (self.event, self.buf)
        }
        fn detach(self) {
            std::mem::forget(self.event);
            std::mem::forget(self.buf);
        }
    }

    fn cancel_pending_overlapped(handle: HANDLE, op: &BoxedOverlapped) -> (CancelDrainResult, u32) {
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

    fn timeout_or_os_err(timed_out: bool, wait_err: u32, msg: &'static str) -> io::Error {
        if timed_out {
            io::Error::new(io::ErrorKind::TimedOut, msg)
        } else {
            io::Error::from_raw_os_error(wait_err as i32)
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

    /// Authenticated local Windows Named Pipe stream with RAII teardown,
    /// `try_clone` full-duplex support, and bounded overlapped I/O timeouts.
    pub struct NamedPipeStream {
        handle: Arc<RawPipeHandle>,
        io_event: Option<EventHandle>,
        read_timeout: Option<Duration>,
        write_timeout: Option<Duration>,
    }

    impl std::fmt::Debug for NamedPipeStream {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("NamedPipeStream")
                .field("is_server", &self.handle.is_server)
                .field("read_timeout", &self.read_timeout)
                .field("write_timeout", &self.write_timeout)
                .finish_non_exhaustive()
        }
    }

    impl NamedPipeStream {
        fn from_raw(handle: RawPipeHandle) -> io::Result<Self> {
            Ok(Self {
                handle: Arc::new(handle),
                io_event: Some(EventHandle::new_manual_reset()?),
                read_timeout: None,
                write_timeout: None,
            })
        }

        pub fn connect(path: impl AsRef<Path>) -> io::Result<Self> {
            Self::connect_with_timeout(path, CONNECT_RETRY_TIMEOUT)
        }

        pub fn connect_with_timeout(path: impl AsRef<Path>, timeout: Duration) -> io::Result<Self> {
            let pipe_name_utf16 = encode_wide_nul(&validate_windows_pipe_name(path.as_ref())?);
            let deadline = bounded_connect_deadline(Instant::now(), timeout);
            loop {
                let mut sa = non_inheritable_sa();
                let handle = unsafe {
                    CreateFileW(
                        pipe_name_utf16.as_ptr(),
                        GENERIC_READ | GENERIC_WRITE,
                        0,
                        &mut sa,
                        OPEN_EXISTING,
                        FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT,
                        null_mut(),
                    )
                };
                if handle != INVALID_HANDLE_VALUE {
                    return Self::from_raw(RawPipeHandle {
                        raw: handle,
                        is_server: false,
                        connected: AtomicBool::new(true),
                        closed: AtomicBool::new(false),
                    });
                }
                match unsafe { GetLastError() } {
                    ERROR_PIPE_BUSY => {
                        let now = Instant::now();
                        if now >= deadline {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "timed out waiting for busy Windows named pipe",
                            ));
                        }
                        let wait_ms =
                            clamped_wait_named_pipe_ms(deadline.saturating_duration_since(now));
                        if unsafe { WaitNamedPipeW(pipe_name_utf16.as_ptr(), wait_ms) } == 0 {
                            let wait_err = unsafe { GetLastError() };
                            if wait_err == ERROR_FILE_NOT_FOUND {
                                return Err(io::Error::from_raw_os_error(wait_err as i32));
                            }
                            let after = Instant::now();
                            if after >= deadline {
                                return Err(io::Error::new(
                                    io::ErrorKind::TimedOut,
                                    "timed out waiting for busy Windows named pipe",
                                ));
                            }
                            if wait_err != ERROR_SEM_TIMEOUT {
                                sleep_bounded(deadline, after);
                            }
                        }
                    }
                    other => return Err(io::Error::from_raw_os_error(other as i32)),
                }
            }
        }

        pub fn try_clone(&self) -> io::Result<Self> {
            self.ensure_open()?;
            Ok(Self {
                handle: Arc::clone(&self.handle),
                io_event: Some(EventHandle::new_manual_reset()?),
                read_timeout: self.read_timeout,
                write_timeout: self.write_timeout,
            })
        }

        pub fn set_read_timeout(&mut self, timeout: Option<Duration>) {
            self.read_timeout = timeout;
        }

        pub fn set_write_timeout(&mut self, timeout: Option<Duration>) {
            self.write_timeout = timeout;
        }

        pub fn pipe_server_pid(&self) -> io::Result<u32> {
            self.query_peer_pid(GetNamedPipeServerProcessId)
        }

        pub fn pipe_client_pid(&self) -> io::Result<u32> {
            self.query_peer_pid(GetNamedPipeClientProcessId)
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
            query_fn: unsafe extern "system" fn(HANDLE, *mut u32) -> i32,
        ) -> io::Result<u32> {
            self.ensure_open()?;
            let mut pid: u32 = 0;
            if unsafe { query_fn(self.handle.raw(), &mut pid) } == 0 {
                return Err(io::Error::from_raw_os_error(
                    unsafe { GetLastError() } as i32
                ));
            }
            if pid == 0 {
                return Err(io::Error::other(
                    "kernel reported invalid zero named pipe PID",
                ));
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
                    self.handle.mark_closed_and_cancel();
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
            self.ensure_open()
        }
    }

    /// Hardened Windows Named Pipe listener enforcing `FILE_FLAG_FIRST_PIPE_INSTANCE`,
    /// `PIPE_REJECT_REMOTE_CLIENTS`, and an explicit owner-only DACL.
    pub struct WindowsPipeListener {
        pipe_name_utf16: Vec<u16>,
        pending_instance: Mutex<Option<RawPipeHandle>>,
        accept_lock: Mutex<()>,
        stop_event: EventHandle,
        stopped: AtomicBool,
    }

    impl WindowsPipeListener {
        pub fn bind(path: &Path) -> io::Result<Self> {
            let canonical = validate_windows_pipe_name(path)?;
            let pipe_name_utf16 = encode_wide_nul(&canonical);
            let stop_event = EventHandle::new_manual_reset()?;
            let first = create_pipe_instance(&pipe_name_utf16, true)?;
            Ok(Self {
                pipe_name_utf16,
                pending_instance: Mutex::new(Some(first)),
                accept_lock: Mutex::new(()),
                stop_event,
                stopped: AtomicBool::new(false),
            })
        }

        pub fn stop(&self) {
            self.stopped.store(true, Ordering::Release);
            self.stop_event.set();
        }

        pub fn accept(&self) -> io::Result<Option<NamedPipeStream>> {
            if self.stopped.load(Ordering::Acquire) {
                return Ok(None);
            }
            let _guard = self
                .accept_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if self.stopped.load(Ordering::Acquire) {
                return Ok(None);
            }

            let pipe = match self.take_pending_instance() {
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
                                cancel_connect_op(&pipe, op);
                                return Err(io::Error::from_raw_os_error(ov_err as i32));
                            }
                            let _ = op.reclaim();
                            if res == 0 && ov_err != ERROR_PIPE_CONNECTED {
                                return Err(io::Error::from_raw_os_error(ov_err as i32));
                            }
                        } else {
                            let wait_err = if wait == WAIT_OBJECT_0 + 1 {
                                0
                            } else {
                                unsafe { GetLastError() }
                            };
                            cancel_connect_op(&pipe, op);
                            if wait == WAIT_OBJECT_0 + 1 {
                                return Ok(None);
                            }
                            return Err(io::Error::from_raw_os_error(wait_err as i32));
                        }
                    }
                    other => {
                        let _ = op.reclaim();
                        return Err(io::Error::from_raw_os_error(other as i32));
                    }
                }
            }

            pipe.mark_connected();
            // Pre-create next listening instance so rapid sequential clients do not see
            // ERROR_FILE_NOT_FOUND while this connection is being handled.
            if !self.stopped.load(Ordering::Acquire)
                && let Ok(next) = create_pipe_instance(&self.pipe_name_utf16, false)
            {
                let mut slot = self
                    .pending_instance
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                *slot = Some(next);
            }
            NamedPipeStream::from_raw(pipe).map(Some)
        }

        fn take_pending_instance(&self) -> Option<RawPipeHandle> {
            self.pending_instance
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take()
        }
    }

    fn cancel_connect_op(pipe: &RawPipeHandle, op: BoxedOverlapped) {
        let (outcome, _) = cancel_pending_overlapped(pipe.raw(), &op);
        match outcome {
            CancelDrainResult::StillPending => {
                op.detach();
                pipe.mark_closed_and_cancel();
            }
            CancelDrainResult::Completed
            | CancelDrainResult::Aborted
            | CancelDrainResult::Failed(_) => {
                let _ = op.reclaim();
            }
        }
    }
}

#[cfg(windows)]
pub use imp::{NamedPipeStream, WindowsPipeListener};

#[cfg(test)]
mod tests {
    use super::win_helpers::*;
    use super::*;
    use std::time::Duration;

    #[test]
    fn windows_pipe_name_validation_accepts_valid_and_rejects_unsafe_names() {
        assert_eq!(
            validate_windows_pipe_name(Path::new(r"\\.\pipe\sparkflow-script-host-42"))
                .expect("valid"),
            r"\\.\pipe\sparkflow-script-host-42"
        );
        for rejected in [
            r"\\.\pipe\other-host",
            r"\\remote-host\pipe\sparkflow-script-host",
            r"\\.\pipe\sparkflow-",
            r"\\.\pipe\sparkflow-..",
            r"\\.\pipe\sparkflow-a..b",
            r"\\.\pipe\sparkflow-.hidden",
            r"\\.\pipe\sparkflow-trailing.",
            r"\\.\pipe\sparkflow-bad\slash",
            r"\\.\pipe\sparkflow-bad/slash",
            r"\\.\pipe\sparkflow-bad*glob",
            "/tmp/host.sock",
        ] {
            assert!(
                validate_windows_pipe_name(Path::new(rejected)).is_err(),
                "expected rejection for {rejected}"
            );
        }
    }

    #[test]
    fn resolve_script_host_pipe_path_supports_default_explicit_and_directory_modes() {
        let default = resolve_script_host_pipe_path(None, 1234, 7).expect("default");
        assert!(
            default
                .to_string_lossy()
                .starts_with(r"\\.\pipe\sparkflow-script-host-1234-")
        );

        let explicit = resolve_script_host_pipe_path(
            Some(Path::new(r"\\.\pipe\sparkflow-explicit-1")),
            1234,
            7,
        )
        .expect("explicit");
        assert_eq!(explicit, PathBuf::from(r"\\.\pipe\sparkflow-explicit-1"));

        assert!(
            resolve_script_host_pipe_path(Some(Path::new(r"\\.\pipe\squatter")), 1, 1).is_err()
        );

        let dir_a = resolve_script_host_pipe_path(Some(Path::new(r"C:\Temp\MyHost\")), 1, 1)
            .expect("dir a");
        let dir_b =
            resolve_script_host_pipe_path(Some(Path::new(r"c:/temp/myhost")), 2, 9).expect("dir b");
        assert_eq!(dir_a, dir_b, "same directory must map to same pipe name");
        validate_windows_pipe_name(&dir_a).expect("derived pipe name must validate");
    }

    #[test]
    fn win32_pipe_helper_invariants_hold() {
        assert_eq!(
            pipe_open_mode(true) & FILE_FLAG_FIRST_PIPE_INSTANCE,
            FILE_FLAG_FIRST_PIPE_INSTANCE
        );
        assert_eq!(pipe_open_mode(false) & FILE_FLAG_FIRST_PIPE_INSTANCE, 0);
        assert_eq!(
            classify_cancel_result(0, ERROR_IO_PENDING),
            CancelDrainResult::StillPending
        );
        assert_eq!(
            classify_cancel_result(0, ERROR_OPERATION_ABORTED),
            CancelDrainResult::Aborted
        );
        assert_eq!(duration_to_win32_ms(Some(Duration::from_millis(50))), 50);
        assert_eq!(
            clamped_wait_named_pipe_ms(Duration::from_secs(5)),
            CONNECT_WAIT_SLICE_MS
        );
        let now = std::time::Instant::now();
        assert!(bounded_connect_deadline(now, Duration::ZERO) > now);
        const {
            assert!(OVERLAPPED_CANCEL_WAIT_MS > 0 && OVERLAPPED_CANCEL_WAIT_MS <= 25);
        }
    }
}
