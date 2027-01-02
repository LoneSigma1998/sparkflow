//! Hardened local Windows Named Pipe transport for `sparkflow-script-host`.
//!
//! Enforces strict `\\.\pipe\sparkflow-*` naming, `FILE_FLAG_FIRST_PIPE_INSTANCE`
//! squatter rejection, `PIPE_REJECT_REMOTE_CLIENTS`, an explicit owner-only DACL
//! (current user SID only — never NULL DACL), persistent interruptible overlapped
//! reads (single IRP across idle poll slices), and a bounded 64-slot async IRP
//! completion reaper with 0ms non-blocking cancel handoff and fail-safe `Drop`
//! reclamation guards.

pub use crate::windows_irp::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, IrpReaperFull, IrpReaperPool, IrpReaperStats,
    IrpSlotReservation, MAX_PENDING_CANCELLED_IRPS, OVERLAPPED_CANCEL_WAIT_MS,
};

use std::io;
use std::path::Path;
#[cfg(test)]
use std::path::PathBuf;

/// Required prefix for all Sparkflow Windows Named Pipe endpoints.
pub const WINDOWS_PIPE_PREFIX: &str = r"\\.\pipe\sparkflow-";

/// Maximum Windows Named Pipe name length in UTF-16 code units (Win32 limit is 256).
pub const MAX_WINDOWS_PIPE_NAME_LEN: usize = 256;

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

/// Generates an unpredictable 128-bit CSPRNG Windows Named Pipe name under
/// `\\.\pipe\sparkflow-<prefix>-<32-hex-chars>`.
///
/// Uses OS kernel CSPRNG (`BCryptGenRandom` on Windows, `SYS_getrandom` on
/// Linux, `getentropy` on macOS/BSD) and validates the resulting name with
/// [`validate_windows_pipe_name`].
pub fn generate_random_pipe_name(prefix: &str) -> io::Result<String> {
    let stripped = prefix
        .strip_prefix(WINDOWS_PIPE_PREFIX)
        .unwrap_or(prefix)
        .trim_end_matches('-');
    if stripped.is_empty()
        || !stripped
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "random pipe prefix must be non-empty ASCII alphanumeric, '-', or '_'",
        ));
    }
    let mut entropy = [0u8; 16];
    fill_os_csprng(&mut entropy)?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hex = String::with_capacity(32);
    for byte in entropy {
        hex.push(HEX[(byte >> 4) as usize] as char);
        hex.push(HEX[(byte & 0x0f) as usize] as char);
    }
    let candidate = format!("{WINDOWS_PIPE_PREFIX}{stripped}-{hex}");
    validate_windows_pipe_name(Path::new(&candidate))
}

fn fill_os_csprng(buf: &mut [u8]) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let mut filled = 0usize;
        while filled < buf.len() {
            // SAFETY: writes into the unfilled tail of `buf` via Linux `getrandom(2)`.
            let n = unsafe {
                libc::syscall(
                    libc::SYS_getrandom,
                    buf[filled..].as_mut_ptr(),
                    buf.len() - filled,
                    0u32,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err);
            }
            if n == 0 {
                return Err(io::Error::other("OS getrandom returned zero bytes"));
            }
            filled += n as usize;
        }
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        // SAFETY: `buf.len() <= 256` (16 bytes), valid writable slice for `getentropy`.
        let res = unsafe { libc::getentropy(buf.as_mut_ptr().cast(), buf.len()) };
        if res != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
        #[link(name = "bcrypt")]
        unsafe extern "system" {
            fn BCryptGenRandom(
                h_algorithm: *mut std::ffi::c_void,
                pb_buffer: *mut u8,
                cb_buffer: u32,
                dw_flags: u32,
            ) -> i32;
        }
        let len = u32::try_from(buf.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "buffer too large"))?;
        // SAFETY: fills `buf` with `len` cryptographically secure random bytes.
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                buf.as_mut_ptr(),
                len,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status < 0 {
            return Err(io::Error::other(format!(
                "BCryptGenRandom failed with NTSTATUS 0x{:08x}",
                status as u32
            )));
        }
        Ok(())
    }
}

/// Resolves a validated Sparkflow Windows Named Pipe endpoint from an optional
/// `parent_dir` config field.
#[cfg(test)]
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

#[cfg(test)]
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

#[cfg(windows)]
mod imp {
    use super::validate_windows_pipe_name;
    use crate::windows_irp::runtime::*;
    use crate::windows_irp::win_helpers::*;
    use std::{
        io::{self, Read, Write},
        path::Path,
        ptr::{self, null_mut},
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        },
        time::{Duration, Instant},
    };
    use windows_sys::Win32::Foundation::{
        GENERIC_READ, GENERIC_WRITE, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
    };

    const OPEN_EXISTING: u32 = 3;
    const SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;
    const ERROR_FILE_NOT_FOUND: u32 = 2;
    const ERROR_BROKEN_PIPE: u32 = 109;
    const ERROR_SEM_TIMEOUT: u32 = 121;
    const ERROR_PIPE_BUSY: u32 = 231;
    const ERROR_NO_DATA: u32 = 232;
    const ERROR_PIPE_CONNECTED: u32 = 535;
    const CONNECT_RETRY_TIMEOUT: Duration = Duration::from_secs(2);
    const CONNECT_NOT_FOUND_SLEEP: Duration = Duration::from_millis(5);

    fn encode_wide_nul(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    #[derive(Clone, Copy)]
    enum CancelReason {
        TimedOut,
        Interrupted,
        OsError(u32),
    }

    fn cancel_reason_to_io_error(reason: CancelReason, queued: bool) -> io::Error {
        match reason {
            CancelReason::TimedOut => io::Error::new(
                io::ErrorKind::TimedOut,
                if queued {
                    "named pipe operation timed out (overlapped IRP queued for async reap)"
                } else {
                    "named pipe operation timed out"
                },
            ),
            CancelReason::Interrupted => io::Error::new(
                io::ErrorKind::Interrupted,
                if queued {
                    "named pipe read interrupted (overlapped IRP queued for async reap)"
                } else {
                    "named pipe read interrupted"
                },
            ),
            CancelReason::OsError(code) => io::Error::from_raw_os_error(code as i32),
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
    /// `try_clone` full-duplex support, persistent interruptible overlapped reads,
    /// and bounded 0ms async IRP reaping.
    pub struct NamedPipeStream {
        handle: Arc<RawPipeHandle>,
        io_event: Mutex<Option<EventHandle>>,
        read_timeout: Option<Duration>,
        write_timeout: Option<Duration>,
    }

    /// Alias for [`NamedPipeStream`] for cross-crate call sites.
    pub type WindowsPipeStream = NamedPipeStream;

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
        fn from_raw(handle: Arc<RawPipeHandle>) -> io::Result<Self> {
            Ok(Self {
                handle,
                io_event: Mutex::new(Some(EventHandle::new_manual_reset()?)),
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
                    return Self::from_raw(RawPipeHandle::new(handle, false, true));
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
                io_event: Mutex::new(Some(EventHandle::new_manual_reset()?)),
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

        /// Queries the Win32 kernel for the server process ID owning this pipe
        /// (`GetNamedPipeServerProcessId`), enabling PID verification before
        /// transmitting session credentials.
        pub fn server_pid(&self) -> io::Result<u32> {
            self.pipe_server_pid()
        }

        pub fn pipe_server_pid(&self) -> io::Result<u32> {
            self.query_peer_pid(GetNamedPipeServerProcessId)
        }

        pub fn pipe_client_pid(&self) -> io::Result<u32> {
            self.query_peer_pid(GetNamedPipeClientProcessId)
        }

        /// Issues ONE single persistent overlapped `ReadFile` IRP and loops
        /// `WaitForSingleObject(event, poll_slice)` checking `should_stop()`
        /// without cancelling or reissuing the IRP on idle slices.
        pub fn read_interruptible(
            &self,
            buf: &mut [u8],
            poll_slice: Duration,
            should_stop: impl Fn() -> bool,
        ) -> io::Result<usize> {
            let deadline = self.read_timeout.map(|timeout| Instant::now() + timeout);
            self.read_interruptible_until(buf, poll_slice, deadline, should_stop)
        }

        /// Same as [`Self::read_interruptible`], with an explicit optional
        /// overall deadline instead of reading `self.read_timeout`.
        pub fn read_interruptible_until(
            &self,
            buf: &mut [u8],
            poll_slice: Duration,
            deadline: Option<Instant>,
            should_stop: impl Fn() -> bool,
        ) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            if should_stop() {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "named pipe read interrupted",
                ));
            }
            self.ensure_open()?;
            let chunk_len = buf.len().min(PIPE_BUFFER_BYTES as usize);
            let mut op = self.start_op(vec![0_u8; chunk_len])?;
            let ok = unsafe {
                ReadFile(
                    self.handle.raw(),
                    op.buf_mut_ptr().cast(),
                    chunk_len as u32,
                    ptr::null_mut(),
                    op.ov_ptr,
                )
            };
            let (n, maybe_buf) =
                self.complete_interruptible_read(ok, op, poll_slice, deadline, &should_stop)?;
            if let Some(filled) = maybe_buf {
                let n = n.min(chunk_len);
                buf[..n].copy_from_slice(&filled[..n]);
                Ok(n)
            } else {
                Ok(0)
            }
        }

        /// Reads the exact number of bytes required to fill `buf` using
        /// persistent interruptible overlapped reads without IRP churn on idle slices.
        pub fn read_exact_interruptible(
            &self,
            mut buf: &mut [u8],
            poll_slice: Duration,
            should_stop: impl Fn() -> bool,
        ) -> io::Result<()> {
            let deadline = self.read_timeout.map(|timeout| Instant::now() + timeout);
            while !buf.is_empty() {
                match self.read_interruptible_until(buf, poll_slice, deadline, &should_stop)? {
                    0 => {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "named pipe closed before filling buffer",
                        ));
                    }
                    n => buf = &mut buf[n..],
                }
            }
            Ok(())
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

        fn take_event(&self) -> io::Result<EventHandle> {
            let cached = self
                .io_event
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take();
            match cached {
                Some(event) => Ok(event),
                None => EventHandle::new_manual_reset(),
            }
        }

        fn put_event(&self, event: EventHandle) {
            let mut slot = self
                .io_event
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if slot.is_none() {
                *slot = Some(event);
            }
        }

        fn start_op(&self, buf: Vec<u8>) -> io::Result<BoxedOverlapped> {
            let slot = reserve_irp_slot()?;
            let event = self.take_event()?;
            event.reset()?;
            Ok(BoxedOverlapped::new(event, buf, slot))
        }

        fn finish_error(
            &self,
            op: BoxedOverlapped,
            is_read: bool,
            err: u32,
        ) -> io::Result<(usize, Option<Vec<u8>>)> {
            let (event, _) = op.reclaim_immediate();
            self.put_event(event);
            if is_read && (err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA) {
                Ok((0, None))
            } else {
                Err(io::Error::from_raw_os_error(err as i32))
            }
        }

        fn cancel_and_drain(
            &self,
            op: BoxedOverlapped,
            is_read: bool,
            reason: CancelReason,
        ) -> io::Result<(usize, Option<Vec<u8>>)> {
            let (outcome, transferred) = cancel_pending_overlapped(self.handle.raw(), &op);
            match outcome {
                CancelDrainResult::Completed => {
                    let (event, buf) = op.reclaim_immediate();
                    self.put_event(event);
                    Ok((transferred as usize, Some(buf)))
                }
                CancelDrainResult::StillPending => {
                    submit_pending_irp(op, Arc::clone(&self.handle));
                    Err(cancel_reason_to_io_error(reason, true))
                }
                CancelDrainResult::Aborted => {
                    let (event, _) = op.reclaim_immediate();
                    self.put_event(event);
                    Err(cancel_reason_to_io_error(reason, false))
                }
                CancelDrainResult::Failed(code) => self.finish_error(op, is_read, code),
            }
        }

        fn complete_interruptible_read(
            &self,
            started_ok: i32,
            op: BoxedOverlapped,
            poll_slice: Duration,
            deadline: Option<Instant>,
            should_stop: &dyn Fn() -> bool,
        ) -> io::Result<(usize, Option<Vec<u8>>)> {
            if started_ok != 0 {
                let mut transferred = 0_u32;
                let res = unsafe {
                    GetOverlappedResult(self.handle.raw(), op.ov_ptr, &mut transferred, 0)
                };
                if res == 0 {
                    let err = unsafe { GetLastError() };
                    if err != ERROR_IO_INCOMPLETE && err != ERROR_IO_PENDING {
                        return self.finish_error(op, true, err);
                    }
                } else {
                    let (event, buf) = op.reclaim_immediate();
                    self.put_event(event);
                    return Ok((transferred as usize, Some(buf)));
                }
            } else {
                let err = unsafe { GetLastError() };
                if err != ERROR_IO_PENDING {
                    return self.finish_error(op, true, err);
                }
            }

            let slice = poll_slice.max(Duration::from_millis(1));
            loop {
                let wait_dur = if let Some(dl) = deadline {
                    let remaining = dl.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return self.cancel_and_drain(op, true, CancelReason::TimedOut);
                    }
                    slice.min(remaining)
                } else {
                    slice
                };
                let wait_ms = duration_to_win32_ms(Some(wait_dur)).max(1);
                match unsafe { WaitForSingleObject(op.event_raw(), wait_ms) } {
                    WAIT_OBJECT_0 => {
                        let mut transferred = 0_u32;
                        let ok = unsafe {
                            GetOverlappedResult(self.handle.raw(), op.ov_ptr, &mut transferred, 0)
                        };
                        if ok != 0 {
                            let (event, buf) = op.reclaim_immediate();
                            self.put_event(event);
                            return Ok((transferred as usize, Some(buf)));
                        }
                        let ov_err = unsafe { GetLastError() };
                        if ov_err == ERROR_IO_INCOMPLETE || ov_err == ERROR_IO_PENDING {
                            if should_stop() {
                                return self.cancel_and_drain(op, true, CancelReason::Interrupted);
                            }
                            continue;
                        }
                        return self.finish_error(op, true, ov_err);
                    }
                    WAIT_TIMEOUT => {
                        if should_stop() {
                            return self.cancel_and_drain(op, true, CancelReason::Interrupted);
                        }
                        if deadline.is_some_and(|dl| Instant::now() >= dl) {
                            return self.cancel_and_drain(op, true, CancelReason::TimedOut);
                        }
                    }
                    _ => {
                        let err = unsafe { GetLastError() };
                        return self.cancel_and_drain(op, true, CancelReason::OsError(err));
                    }
                }
            }
        }

        fn complete_overlapped_io(
            &self,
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
                    let ov_err = unsafe { GetLastError() };
                    if ov_err == ERROR_IO_INCOMPLETE || ov_err == ERROR_IO_PENDING {
                        return self.cancel_and_drain(op, is_read, CancelReason::TimedOut);
                    }
                    return self.finish_error(op, is_read, ov_err);
                }
                let (event, buf) = op.reclaim_immediate();
                self.put_event(event);
                return Ok((transferred as usize, Some(buf)));
            }
            let err = unsafe { GetLastError() };
            if err != ERROR_IO_PENDING {
                return self.finish_error(op, is_read, err);
            }
            match unsafe { WaitForSingleObject(op.event_raw(), duration_to_win32_ms(timeout)) } {
                WAIT_OBJECT_0 => {
                    let mut transferred = 0_u32;
                    let ok = unsafe {
                        GetOverlappedResult(self.handle.raw(), op.ov_ptr, &mut transferred, 0)
                    };
                    if ok != 0 {
                        let (event, buf) = op.reclaim_immediate();
                        self.put_event(event);
                        return Ok((transferred as usize, Some(buf)));
                    }
                    let ov_err = unsafe { GetLastError() };
                    if ov_err == ERROR_IO_INCOMPLETE || ov_err == ERROR_IO_PENDING {
                        self.cancel_and_drain(op, is_read, CancelReason::TimedOut)
                    } else {
                        self.finish_error(op, is_read, ov_err)
                    }
                }
                WAIT_TIMEOUT => self.cancel_and_drain(op, is_read, CancelReason::TimedOut),
                _ => self.cancel_and_drain(
                    op,
                    is_read,
                    CancelReason::OsError(unsafe { GetLastError() }),
                ),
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
                    op.buf_mut_ptr().cast(),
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
                    op.buf_ptr().cast(),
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
        pending_instance: Mutex<Option<Arc<RawPipeHandle>>>,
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

            let mut pipe = match self.take_pending_instance() {
                Some(handle) => handle,
                None => create_pipe_instance(&self.pipe_name_utf16, false)?,
            };

            loop {
                if self.stopped.load(Ordering::Acquire) {
                    return Ok(None);
                }
                let slot = reserve_irp_slot()?;
                let op = BoxedOverlapped::new(EventHandle::new_manual_reset()?, Vec::new(), slot);
                let ok = unsafe { ConnectNamedPipe(pipe.raw(), op.ov_ptr) };
                let mut client_disconnected_early = false;
                if ok != 0 {
                    let _ = op.reclaim_immediate();
                } else {
                    match unsafe { GetLastError() } {
                        ERROR_PIPE_CONNECTED => {
                            let _ = op.reclaim_immediate();
                        }
                        ERROR_NO_DATA => {
                            // Client connected and closed before `ConnectNamedPipe` ran;
                            // create the replacement instance before dropping this dead
                            // handle so the pipe name never momentarily disappears.
                            let _ = op.reclaim_immediate();
                            client_disconnected_early = true;
                        }
                        ERROR_IO_PENDING => {
                            let handles = [op.event_raw(), self.stop_event.raw()];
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
                                    cancel_connect_op(pipe, op);
                                    return Err(io::Error::from_raw_os_error(ov_err as i32));
                                }
                                let _ = op.reclaim_immediate();
                                if res == 0 && ov_err == ERROR_NO_DATA {
                                    client_disconnected_early = true;
                                } else if res == 0 && ov_err != ERROR_PIPE_CONNECTED {
                                    return Err(io::Error::from_raw_os_error(ov_err as i32));
                                }
                            } else {
                                let wait_err = if wait == WAIT_OBJECT_0 + 1 {
                                    0
                                } else {
                                    unsafe { GetLastError() }
                                };
                                cancel_connect_op(pipe, op);
                                if wait == WAIT_OBJECT_0 + 1 {
                                    return Ok(None);
                                }
                                return Err(io::Error::from_raw_os_error(wait_err as i32));
                            }
                        }
                        other => {
                            let _ = op.reclaim_immediate();
                            return Err(io::Error::from_raw_os_error(other as i32));
                        }
                    }
                }

                if client_disconnected_early {
                    if self.stopped.load(Ordering::Acquire) {
                        return Ok(None);
                    }
                    let next = create_pipe_instance(&self.pipe_name_utf16, false)?;
                    drop(pipe);
                    pipe = next;
                    continue;
                }

                pipe.mark_connected();
                if !self.stopped.load(Ordering::Acquire)
                    && let Ok(next) = create_pipe_instance(&self.pipe_name_utf16, false)
                {
                    let mut slot = self
                        .pending_instance
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    *slot = Some(next);
                }
                return NamedPipeStream::from_raw(pipe).map(Some);
            }
        }

        fn take_pending_instance(&self) -> Option<Arc<RawPipeHandle>> {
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

    fn cancel_connect_op(pipe: Arc<RawPipeHandle>, op: BoxedOverlapped) {
        let (outcome, _) = cancel_pending_overlapped(pipe.raw(), &op);
        match outcome {
            CancelDrainResult::StillPending => submit_pending_irp(op, pipe),
            CancelDrainResult::Completed => {
                let _ = op.reclaim_immediate();
                pipe.mark_connected();
            }
            CancelDrainResult::Aborted | CancelDrainResult::Failed(_) => {
                let _ = op.reclaim_immediate();
            }
        }
    }
}

#[cfg(windows)]
pub use imp::{NamedPipeStream, WindowsPipeListener, WindowsPipeStream};

#[cfg(test)]
mod tests {
    use super::*;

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
    fn generate_random_pipe_name_produces_valid_128_bit_csprng_names() {
        let first = generate_random_pipe_name("script-host").expect("random pipe 1");
        let second = generate_random_pipe_name("script-host").expect("random pipe 2");
        assert_ne!(first, second, "128-bit CSPRNG pipe names must not collide");
        let suffix = first
            .strip_prefix(r"\\.\pipe\sparkflow-script-host-")
            .expect("expected sparkflow-script-host prefix");
        assert_eq!(suffix.len(), 32, "expected 128-bit hex suffix");
        assert!(
            suffix
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        );
        validate_windows_pipe_name(Path::new(&first)).expect("generated name must validate");

        let full_prefix =
            generate_random_pipe_name(r"\\.\pipe\sparkflow-script-host-").expect("full prefix");
        assert!(full_prefix.starts_with(r"\\.\pipe\sparkflow-script-host-"));
        validate_windows_pipe_name(Path::new(&full_prefix)).expect("full prefix must validate");

        for bad in [
            "",
            "../escape",
            r"bad\slash",
            "bad/slash",
            "bad space",
            "a.b",
        ] {
            assert!(
                generate_random_pipe_name(bad).is_err(),
                "invalid prefix `{bad}` must fail closed"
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

    #[cfg(windows)]
    mod windows_pipe_tests {
        use super::*;
        use std::io::Write;
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        use std::time::{Duration, Instant};

        #[test]
        fn persistent_interruptible_read_waits_without_churn_and_exposes_server_pid() {
            let pipe_name = generate_random_pipe_name("rt-int-test").expect("pipe name");
            let pipe_path = PathBuf::from(&pipe_name);
            let listener = Arc::new(WindowsPipeListener::bind(&pipe_path).expect("bind"));
            let stop = Arc::new(AtomicBool::new(false));

            let srv_listener = Arc::clone(&listener);
            let srv = std::thread::spawn(move || {
                let mut server = srv_listener.accept().expect("accept").expect("stream");
                assert_eq!(
                    server.pipe_client_pid().expect("client pid"),
                    std::process::id()
                );
                std::thread::sleep(Duration::from_millis(75));
                server.write_all(b"hello").expect("write");
                server.flush().expect("flush");
                std::thread::sleep(Duration::from_millis(120));
            });

            let client = WindowsPipeStream::connect(&pipe_path).expect("connect");
            assert_eq!(client.server_pid().expect("server pid"), std::process::id());

            let mut buf = [0u8; 5];
            client
                .read_exact_interruptible(&mut buf, Duration::from_millis(20), || {
                    stop.load(Ordering::Acquire)
                })
                .expect("read_exact_interruptible must receive delayed payload");
            assert_eq!(&buf, b"hello");

            let stop_trigger = Arc::clone(&stop);
            let stopper = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(45));
                stop_trigger.store(true, Ordering::Release);
            });
            let started = Instant::now();
            let err = client
                .read_interruptible(&mut buf, Duration::from_millis(15), || {
                    stop.load(Ordering::Acquire)
                })
                .expect_err("must stop cleanly when should_stop becomes true");
            assert_eq!(err.kind(), io::ErrorKind::Interrupted);
            assert!(started.elapsed() < Duration::from_millis(400));

            stopper.join().expect("stopper");
            listener.stop();
            srv.join().expect("server");
        }
    }
}
