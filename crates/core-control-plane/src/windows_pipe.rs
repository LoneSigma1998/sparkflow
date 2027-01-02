//! Windows Named Pipe transport for the authenticated local control plane.
//!
//! Direct `kernel32` FFI with overlapped I/O (no `windows-sys` or platform-crate
//! dependency). Cancelled IRPs probe completion with a **0ms non-blocking wait**
//! (`CancelIoEx` + `WaitForSingleObject(0)`) and hand still-pending
//! `(BoxedOverlapped, Option<RawPipeHandle>)` to a bounded background IRP reaper
//! (`MAX_PENDING_CANCELLED_IRPS = 64`) — zero 25ms caller stall (`P1-2`) and
//! zero permanent memory/handle leaks (`P1-3`).

use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use crate::transport::ControlPlaneError;

/// Required prefix for all Sparkflow Windows Named Pipe endpoints.
pub const WINDOWS_PIPE_PREFIX: &str = r"\\.\pipe\sparkflow-";
/// Maximum Windows Named Pipe name length in UTF-16 code units (Win32 limit is 256).
pub const MAX_WINDOWS_PIPE_NAME_LEN: usize = 256;
/// Win32 `FILE_FLAG_FIRST_PIPE_INSTANCE` (`0x0008_0000`) blocking pre-created squatters.
pub const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
/// Non-blocking cancel poll timeout (0ms — zero synchronous caller stall).
pub const OVERLAPPED_CANCEL_WAIT_MS: u32 = 0;
/// Hard upper bound on concurrently reserved overlapped IRP slots / pending cancelled IRPs.
pub const MAX_PENDING_CANCELLED_IRPS: usize = 64;

/// Fail-closed error returned when all [`MAX_PENDING_CANCELLED_IRPS`] slots are occupied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IrpReaperFull;

/// Snapshot of [`IrpReaperPool`] slot counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IrpReaperStats {
    pub max_slots: usize,
    pub in_flight: usize,
    pub available_slots: usize,
    pub reclaimed_total: u64,
    pub rejected_total: u64,
}

/// Cross-platform bounded atomic slot pool backing the Windows IRP completion reaper.
#[derive(Debug)]
pub struct IrpReaperPool {
    max_slots: usize,
    in_flight: AtomicUsize,
    reclaimed_total: AtomicU64,
    rejected_total: AtomicU64,
}
impl IrpReaperPool {
    pub const fn new(max_slots: usize) -> Self {
        Self {
            max_slots,
            in_flight: AtomicUsize::new(0),
            reclaimed_total: AtomicU64::new(0),
            rejected_total: AtomicU64::new(0),
        }
    }
    pub fn try_reserve(&self) -> Result<IrpSlotReservation<'_>, IrpReaperFull> {
        self.in_flight
            .try_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                (c < self.max_slots).then_some(c + 1)
            })
            .map(|_| IrpSlotReservation {
                pool: self,
                reaped: false,
            })
            .map_err(|_| {
                self.rejected_total.fetch_add(1, Ordering::Relaxed);
                IrpReaperFull
            })
    }
    pub fn stats(&self) -> IrpReaperStats {
        let in_flight = self.in_flight.load(Ordering::Acquire);
        IrpReaperStats {
            max_slots: self.max_slots,
            in_flight,
            available_slots: self.max_slots.saturating_sub(in_flight),
            reclaimed_total: self.reclaimed_total.load(Ordering::Relaxed),
            rejected_total: self.rejected_total.load(Ordering::Relaxed),
        }
    }
}
/// RAII lease representing one reserved slot in [`IrpReaperPool`].
#[derive(Debug)]
pub struct IrpSlotReservation<'a> {
    pool: &'a IrpReaperPool,
    reaped: bool,
}
impl IrpSlotReservation<'_> {
    /// Marks this reservation as asynchronously reclaimed by the background IRP reaper.
    pub fn mark_reaped(mut self) {
        self.reaped = true;
        drop(self);
    }
}
impl Drop for IrpSlotReservation<'_> {
    fn drop(&mut self) {
        if self.reaped {
            self.pool.reclaimed_total.fetch_add(1, Ordering::Relaxed);
        }
        self.pool.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(any(windows, test))]
mod win_helpers {
    use super::FILE_FLAG_FIRST_PIPE_INSTANCE;
    use std::time::{Duration, Instant};

    pub(crate) const WIN32_INFINITE: u32 = 0xFFFF_FFFF;
    pub(crate) const WAIT_OBJECT_0: u32 = 0x0000_0000;
    pub(crate) const WAIT_TIMEOUT: u32 = 0x0000_0102;
    pub(crate) const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
    pub(crate) const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
    pub(crate) const ERROR_ACCESS_DENIED: u32 = 5;
    pub(crate) const ERROR_OPERATION_ABORTED: u32 = 995;
    pub(crate) const ERROR_IO_INCOMPLETE: u32 = 996;
    pub(crate) const ERROR_IO_PENDING: u32 = 997;

    pub(crate) const fn pipe_open_mode(first: bool) -> u32 {
        PIPE_ACCESS_DUPLEX
            | FILE_FLAG_OVERLAPPED
            | if first {
                FILE_FLAG_FIRST_PIPE_INSTANCE
            } else {
                0
            }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum CancelDrainResult {
        Completed,
        Aborted,
        StillPending,
        Failed(u32),
    }

    /// Pure 0ms non-blocking cancel decision: only classifies `probe` when
    /// `WaitForSingleObject(event, 0)` immediately returned `WAIT_OBJECT_0`.
    pub(crate) const fn decide_nonblocking_cancel(
        wait_status: u32,
        probe: Option<(i32, u32)>,
    ) -> CancelDrainResult {
        if wait_status != WAIT_OBJECT_0 {
            return CancelDrainResult::StillPending;
        }
        match probe {
            Some((ok, _)) if ok != 0 => CancelDrainResult::Completed,
            Some((_, e)) if e == ERROR_IO_INCOMPLETE || e == ERROR_IO_PENDING => {
                CancelDrainResult::StillPending
            }
            Some((_, ERROR_OPERATION_ABORTED)) => CancelDrainResult::Aborted,
            Some((_, e)) => CancelDrainResult::Failed(e),
            None => CancelDrainResult::StillPending,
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

    pub(crate) fn clamped_wait_named_pipe_ms(rem: Duration) -> u32 {
        duration_to_win32_ms(Some(rem)).clamp(1, 50)
    }

    pub(crate) fn bounded_connect_deadline(now: Instant, timeout: Duration) -> Instant {
        now + timeout.max(Duration::from_millis(1))
    }
}

/// Validates that a control-plane Windows Named Pipe endpoint strictly matches
/// `\\.\pipe\sparkflow-<name>` with no traversal, remote UNC host, NUL, or wildcards.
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
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ControlPlaneError::UnsafeSocketPath);
    }
    Ok(raw.to_owned())
}

#[cfg(windows)]
mod imp {
    use super::win_helpers::*;
    use super::*;
    use crate::transport::MAX_CONNECTIONS;
    use std::ffi::c_void;
    use std::io::{self, Read, Write};
    use std::ptr;
    use std::sync::atomic::AtomicBool;
    use std::sync::{Mutex, OnceLock, mpsc};
    use std::time::{Duration, Instant};

    type Handle = *mut c_void;
    type PendingIrp = (BoxedOverlapped, Option<RawPipeHandle>);
    type IoOut = io::Result<(usize, Option<Vec<u8>>)>;
    type Sa = SecurityAttributes;
    type Ov = Overlapped;

    const INVALID_HANDLE: Handle = (-1_isize) as Handle;
    const PIPE_MODE: u32 = 0x0000_0008;
    const GENERIC_RW: u32 = 0xC000_0000;
    const OPEN_EXISTING: u32 = 3;
    const SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;
    const ERROR_FILE_NOT_FOUND: u32 = 2;
    const ERROR_BROKEN_PIPE: u32 = 109;
    const ERROR_SEM_TIMEOUT: u32 = 121;
    const ERROR_PIPE_BUSY: u32 = 231;
    const ERROR_NO_DATA: u32 = 232;
    const ERROR_PIPE_CONNECTED: u32 = 535;
    const PIPE_BUF: u32 = 64 * 1024;
    const PIPE_MAX_INST: u32 = (MAX_CONNECTIONS as u32) + 2;
    const CONNECT_NAP: Duration = Duration::from_millis(5);
    const REAPER_MAX_WAIT: usize = 64;

    static IRP_POOL: IrpReaperPool = IrpReaperPool::new(MAX_PENDING_CANCELLED_IRPS);
    static IRP_REAPER: OnceLock<Result<WindowsIrpReaper, String>> = OnceLock::new();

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

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateNamedPipeW(
            n: *const u16,
            o: u32,
            m: u32,
            i: u32,
            ob: u32,
            ib: u32,
            t: u32,
            sa: *mut Sa,
        ) -> Handle;
        fn ConnectNamedPipe(p: Handle, ov: *mut Ov) -> i32;
        fn DisconnectNamedPipe(p: Handle) -> i32;
        fn WaitNamedPipeW(n: *const u16, t: u32) -> i32;
        fn CreateFileW(
            n: *const u16,
            a: u32,
            s: u32,
            sa: *mut Sa,
            d: u32,
            f: u32,
            t: Handle,
        ) -> Handle;
        fn ReadFile(f: Handle, b: *mut c_void, l: u32, r: *mut u32, ov: *mut Ov) -> i32;
        fn WriteFile(f: Handle, b: *const c_void, l: u32, w: *mut u32, ov: *mut Ov) -> i32;
        fn CloseHandle(o: Handle) -> i32;
        fn CreateEventW(sa: *mut Sa, m: i32, i: i32, n: *const u16) -> Handle;
        fn SetEvent(ev: Handle) -> i32;
        fn ResetEvent(ev: Handle) -> i32;
        fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
        fn WaitForMultipleObjects(n: u32, h: *const Handle, all: i32, ms: u32) -> u32;
        fn GetOverlappedResult(f: Handle, ov: *mut Ov, x: *mut u32, wait: i32) -> i32;
        fn CancelIoEx(f: Handle, ov: *const Ov) -> i32;
        fn GetNamedPipeServerProcessId(p: Handle, pid: *mut u32) -> i32;
        fn GetNamedPipeClientProcessId(p: Handle, pid: *mut u32) -> i32;
        fn GetLastError() -> u32;
    }

    const fn private_sa() -> SecurityAttributes {
        SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: ptr::null_mut(),
            b_inherit_handle: 0,
        }
    }
    fn os_err(e: u32) -> ControlPlaneError {
        ControlPlaneError::Io(io::Error::from_raw_os_error(e as i32))
    }
    fn wide_nul(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }
    fn poll_ov(h: Handle, ov: *mut Overlapped) -> Result<u32, u32> {
        let mut xfer = 0_u32;
        if unsafe { GetOverlappedResult(h, ov, &mut xfer, 0) } != 0 {
            Ok(xfer)
        } else {
            Err(unsafe { GetLastError() })
        }
    }
    fn reserve_irp_slot() -> io::Result<IrpSlotReservation<'static>> {
        let _ = IRP_REAPER
            .get_or_init(WindowsIrpReaper::spawn)
            .as_ref()
            .map_err(|m| io::Error::other(m.clone()))?;
        IRP_POOL.try_reserve().map_err(|_| {
            io::Error::other(format!(
                "windows overlapped IRP reaper pool at capacity ({MAX_PENDING_CANCELLED_IRPS})"
            ))
        })
    }
    fn submit_pending_irp(op: BoxedOverlapped, handle: Option<RawPipeHandle>) {
        if let Ok(reaper) = IRP_REAPER.get_or_init(WindowsIrpReaper::spawn)
            && reaper
                .tx
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .send((op, handle))
                .is_ok()
        {
            let _ = unsafe { SetEvent(reaper.wake.0) };
        }
    }

    #[derive(Debug)]
    struct EventHandle(Handle);
    unsafe impl Send for EventHandle {}
    unsafe impl Sync for EventHandle {}

    impl EventHandle {
        fn new_manual() -> io::Result<Self> {
            let mut sa = private_sa();
            let h = unsafe { CreateEventW(&mut sa, 1, 0, ptr::null()) };
            (!h.is_null())
                .then_some(Self(h))
                .ok_or_else(io::Error::last_os_error)
        }
        fn reset(&self) -> io::Result<()> {
            (unsafe { ResetEvent(self.0) } != 0)
                .then_some(())
                .ok_or_else(io::Error::last_os_error)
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
    #[derive(Debug)]
    struct RawPipeHandle {
        raw: Handle,
        is_server: bool,
        connected: bool,
    }
    unsafe impl Send for RawPipeHandle {}

    impl RawPipeHandle {
        fn is_open(&self) -> bool {
            !self.raw.is_null() && self.raw != INVALID_HANDLE
        }
        fn take_owned(&mut self) -> Option<Self> {
            self.is_open().then(|| {
                std::mem::replace(
                    self,
                    Self {
                        raw: INVALID_HANDLE,
                        is_server: false,
                        connected: false,
                    },
                )
            })
        }
        fn cancel_and_close(&mut self) {
            if self.is_open() {
                let _ = unsafe { CancelIoEx(self.raw, ptr::null()) };
                if self.is_server && self.connected {
                    let _ = unsafe { DisconnectNamedPipe(self.raw) };
                }
                let _ = unsafe { CloseHandle(self.raw) };
                self.raw = INVALID_HANDLE;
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
        ov_ptr: *mut Overlapped,
        event: EventHandle,
        buf: Vec<u8>,
        slot: IrpSlotReservation<'static>,
    }
    unsafe impl Send for BoxedOverlapped {}
    impl BoxedOverlapped {
        fn new(event: EventHandle, buf: Vec<u8>, slot: IrpSlotReservation<'static>) -> Self {
            let mut ov: Overlapped = unsafe { std::mem::zeroed() };
            ov.h_event = event.0;
            Self {
                ov_ptr: Box::into_raw(Box::new(ov)),
                event,
                buf,
                slot,
            }
        }
        fn reclaim_immediate(self) -> (EventHandle, Vec<u8>) {
            unsafe { drop(Box::from_raw(self.ov_ptr)) };
            drop(self.slot);
            (self.event, self.buf)
        }
        fn reclaim_in_reaper(self) {
            unsafe { drop(Box::from_raw(self.ov_ptr)) };
            drop((self.event, self.buf));
            self.slot.mark_reaped();
        }
    }
    struct WindowsIrpReaper {
        tx: Mutex<mpsc::Sender<PendingIrp>>,
        wake: EventHandle,
    }
    impl WindowsIrpReaper {
        fn spawn() -> Result<Self, String> {
            let wake = EventHandle::new_manual().map_err(|e| format!("reaper event: {e}"))?;
            let wake_raw = wake.0 as usize;
            let (tx, rx) = mpsc::channel::<PendingIrp>();
            std::thread::Builder::new()
                .name("sparkflow-cp-irp-reaper".to_owned())
                .spawn(move || irp_reaper_loop(rx, wake_raw as Handle))
                .map_err(|e| format!("reaper thread: {e}"))?;
            Ok(Self {
                tx: Mutex::new(tx),
                wake,
            })
        }
    }

    fn irp_reaper_loop(rx: mpsc::Receiver<PendingIrp>, wake_raw: Handle) {
        let (mut pending, mut handles) = (
            Vec::<PendingIrp>::with_capacity(MAX_PENDING_CANCELLED_IRPS),
            [ptr::null_mut(); REAPER_MAX_WAIT],
        );
        loop {
            let _ = unsafe { ResetEvent(wake_raw) };
            while let Ok((op, handle)) = rx.try_recv() {
                if let Some(ref p) = handle
                    && p.is_open()
                {
                    let _ = unsafe { CancelIoEx(p.raw, op.ov_ptr) };
                }
                pending.push((op, handle));
            }
            let mut i = 0;
            while i < pending.len() {
                if unsafe { WaitForSingleObject(pending[i].0.event.0, 0) } != WAIT_OBJECT_0 {
                    i += 1;
                    continue;
                }
                let (op, handle) = pending.swap_remove(i);
                if let Some(ref p) = handle
                    && p.is_open()
                {
                    let _ = poll_ov(p.raw, op.ov_ptr);
                }
                op.reclaim_in_reaper();
                drop(handle);
            }
            if pending.is_empty() {
                let _ = unsafe { WaitForSingleObject(wake_raw, WIN32_INFINITE) };
                continue;
            }
            handles[0] = wake_raw;
            let watched = pending.len().min(REAPER_MAX_WAIT - 1);
            for (slot, (op, _)) in pending.iter().take(watched).enumerate() {
                handles[slot + 1] = op.event.0;
            }
            let ms = if pending.len() > watched {
                50
            } else {
                WIN32_INFINITE
            };
            let _ =
                unsafe { WaitForMultipleObjects((watched + 1) as u32, handles.as_ptr(), 0, ms) };
        }
    }

    fn create_pipe_instance(wide: &[u16], first: bool) -> io::Result<RawPipeHandle> {
        let mut sa = private_sa();
        let h = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                pipe_open_mode(first),
                PIPE_MODE,
                PIPE_MAX_INST,
                PIPE_BUF,
                PIPE_BUF,
                2_000,
                &mut sa,
            )
        };
        if h == INVALID_HANDLE {
            let err = unsafe { GetLastError() };
            return Err(if first && err == ERROR_ACCESS_DENIED {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "named pipe already exists (FILE_FLAG_FIRST_PIPE_INSTANCE rejected squatter)",
                )
            } else {
                io::Error::from_raw_os_error(err as i32)
            });
        }
        Ok(RawPipeHandle {
            raw: h,
            is_server: true,
            connected: false,
        })
    }

    /// Authenticated local Windows Named Pipe stream with bounded overlapped I/O.
    #[derive(Debug)]
    pub struct NamedPipeStream {
        handle: RawPipeHandle,
        io_event: Option<EventHandle>,
        read_timeout: Option<Duration>,
        write_timeout: Option<Duration>,
    }

    impl NamedPipeStream {
        fn from_raw(handle: RawPipeHandle) -> io::Result<Self> {
            Ok(Self {
                handle,
                io_event: Some(EventHandle::new_manual()?),
                read_timeout: None,
                write_timeout: None,
            })
        }
        pub fn connect(path: impl AsRef<Path>) -> Result<Self, ControlPlaneError> {
            Self::connect_with_timeout(path, Duration::from_secs(2))
        }
        pub fn connect_with_timeout(
            path: impl AsRef<Path>,
            timeout: Duration,
        ) -> Result<Self, ControlPlaneError> {
            Self::connect_internal(path.as_ref(), timeout, false)
        }
        pub fn connect_or_wait(
            path: impl AsRef<Path>,
            timeout: Duration,
        ) -> Result<Self, ControlPlaneError> {
            Self::connect_internal(path.as_ref(), timeout, true)
        }

        fn connect_internal(
            path: &Path,
            timeout: Duration,
            wait_not_found: bool,
        ) -> Result<Self, ControlPlaneError> {
            let wide = wide_nul(&validate_windows_pipe_name(path)?);
            let deadline = bounded_connect_deadline(Instant::now(), timeout);
            let to = |m| ControlPlaneError::Io(io::Error::new(io::ErrorKind::TimedOut, m));
            loop {
                let mut sa = private_sa();
                let h = unsafe {
                    CreateFileW(
                        wide.as_ptr(),
                        GENERIC_RW,
                        0,
                        &mut sa,
                        OPEN_EXISTING,
                        FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT,
                        ptr::null_mut(),
                    )
                };
                if h != INVALID_HANDLE {
                    return Self::from_raw(RawPipeHandle {
                        raw: h,
                        is_server: false,
                        connected: true,
                    })
                    .map_err(ControlPlaneError::Io);
                }
                let err = unsafe { GetLastError() };
                let rem = || deadline.saturating_duration_since(Instant::now());
                let (busy, not_found) = (
                    err == ERROR_PIPE_BUSY,
                    err == ERROR_FILE_NOT_FOUND && wait_not_found,
                );
                if !busy && !not_found {
                    return Err(os_err(err));
                }
                let r = rem();
                if r.is_zero() {
                    return Err(to("timed out waiting for Windows named pipe"));
                }
                if busy {
                    if unsafe { WaitNamedPipeW(wide.as_ptr(), clamped_wait_named_pipe_ms(r)) } != 0
                    {
                        continue;
                    }
                    let we = unsafe { GetLastError() };
                    if we == ERROR_FILE_NOT_FOUND && !wait_not_found {
                        return Err(os_err(we));
                    }
                    let after = rem();
                    if after.is_zero() {
                        return Err(to("timed out waiting for busy Windows named pipe"));
                    }
                    if we != ERROR_SEM_TIMEOUT {
                        std::thread::sleep(after.min(CONNECT_NAP));
                    }
                } else {
                    std::thread::sleep(r.min(CONNECT_NAP));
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
        pub fn cancel_and_close(&mut self) {
            self.handle.cancel_and_close();
        }
        pub fn pipe_server_pid(&self) -> Result<u32, ControlPlaneError> {
            self.query_peer_pid(GetNamedPipeServerProcessId, "server")
        }
        pub fn pipe_client_pid(&self) -> Result<u32, ControlPlaneError> {
            self.query_peer_pid(GetNamedPipeClientProcessId, "client")
        }

        fn ensure_open(&self) -> io::Result<()> {
            self.handle.is_open().then_some(()).ok_or_else(|| {
                io::Error::new(io::ErrorKind::BrokenPipe, "named pipe stream is closed")
            })
        }

        fn query_peer_pid(
            &self,
            f: unsafe extern "system" fn(Handle, *mut u32) -> i32,
            role: &str,
        ) -> Result<u32, ControlPlaneError> {
            self.ensure_open()?;
            let mut pid = 0_u32;
            if unsafe { f(self.handle.raw, &mut pid) } == 0 {
                return Err(os_err(unsafe { GetLastError() }));
            }
            (pid != 0).then_some(pid).ok_or_else(|| {
                ControlPlaneError::Io(io::Error::other(format!("zero named pipe {role} PID")))
            })
        }

        fn start_op(&mut self, buf: Vec<u8>) -> io::Result<BoxedOverlapped> {
            let slot = reserve_irp_slot()?;
            let ev = self
                .io_event
                .take()
                .map_or_else(EventHandle::new_manual, Ok)?;
            ev.reset()?;
            Ok(BoxedOverlapped::new(ev, buf, slot))
        }
        fn finish_ok(&mut self, op: BoxedOverlapped, xfer: u32) -> IoOut {
            let (ev, buf) = op.reclaim_immediate();
            self.io_event = Some(ev);
            Ok((xfer as usize, Some(buf)))
        }
        fn finish_error(&mut self, op: BoxedOverlapped, is_read: bool, err: u32) -> IoOut {
            self.io_event = Some(op.reclaim_immediate().0);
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
        ) -> IoOut {
            let err = |m| {
                if timed_out {
                    io::Error::new(io::ErrorKind::TimedOut, m)
                } else {
                    io::Error::from_raw_os_error(wait_err as i32)
                }
            };
            match cancel_pending_overlapped(self.handle.raw, &op) {
                (CancelDrainResult::Completed, xfer) => self.finish_ok(op, xfer),
                (CancelDrainResult::StillPending, _) => {
                    submit_pending_irp(op, self.handle.take_owned());
                    Err(err("named pipe timed out (overlapped IRP queued for reap)"))
                }
                (CancelDrainResult::Aborted, _) => {
                    self.io_event = Some(op.reclaim_immediate().0);
                    Err(err("named pipe operation timed out"))
                }
                (CancelDrainResult::Failed(code), _) => self.finish_error(op, is_read, code),
            }
        }
        fn complete_io(
            &mut self,
            started_ok: i32,
            op: BoxedOverlapped,
            timeout: Option<Duration>,
            is_read: bool,
        ) -> IoOut {
            if started_ok != 0 {
                return match poll_ov(self.handle.raw, op.ov_ptr) {
                    Ok(xfer) => self.finish_ok(op, xfer),
                    Err(e) => self.finish_error(op, is_read, e),
                };
            }
            let err = unsafe { GetLastError() };
            if err != ERROR_IO_PENDING {
                return self.finish_error(op, is_read, err);
            }
            match unsafe { WaitForSingleObject(op.event.0, duration_to_win32_ms(timeout)) } {
                WAIT_OBJECT_0 => match poll_ov(self.handle.raw, op.ov_ptr) {
                    Ok(xfer) => self.finish_ok(op, xfer),
                    Err(e) if e == ERROR_IO_INCOMPLETE || e == ERROR_IO_PENDING => {
                        self.cancel_and_drain(op, is_read, true, e)
                    }
                    Err(e) => self.finish_error(op, is_read, e),
                },
                WAIT_TIMEOUT => self.cancel_and_drain(op, is_read, true, 0),
                _ => self.cancel_and_drain(op, is_read, false, unsafe { GetLastError() }),
            }
        }
        fn run_overlapped(&mut self, buf: Vec<u8>, is_read: bool) -> IoOut {
            self.ensure_open()?;
            let mut op = self.start_op(buf)?;
            let (h, p, l, ov) = (
                self.handle.raw,
                op.buf.as_mut_ptr().cast(),
                op.buf.len() as u32,
                op.ov_ptr,
            );
            let ok = unsafe {
                if is_read {
                    ReadFile(h, p, l, ptr::null_mut(), ov)
                } else {
                    WriteFile(h, p, l, ptr::null_mut(), ov)
                }
            };
            let to = if is_read {
                self.read_timeout
            } else {
                self.write_timeout
            };
            self.complete_io(ok, op, to, is_read)
        }
    }

    fn cancel_pending_overlapped(handle: Handle, op: &BoxedOverlapped) -> (CancelDrainResult, u32) {
        let _ = unsafe { CancelIoEx(handle, op.ov_ptr) };
        let wait = unsafe { WaitForSingleObject(op.event.0, OVERLAPPED_CANCEL_WAIT_MS) };
        let mut xfer = 0_u32;
        let probe = (wait == WAIT_OBJECT_0).then(|| match poll_ov(handle, op.ov_ptr) {
            Ok(n) => {
                xfer = n;
                (1, 0)
            }
            Err(e) => (0, e),
        });
        (decide_nonblocking_cancel(wait, probe), xfer)
    }

    impl Read for NamedPipeStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let len = buf.len().min(PIPE_BUF as usize);
            let (n, filled) = self.run_overlapped(vec![0_u8; len], true)?;
            Ok(filled.map_or(0, |b| {
                let n = n.min(len);
                buf[..n].copy_from_slice(&b[..n]);
                n
            }))
        }
    }
    impl Write for NamedPipeStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let len = buf.len().min(PIPE_BUF as usize);
            Ok(self.run_overlapped(buf[..len].to_vec(), false)?.0)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.ensure_open()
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
            let wide = wide_nul(&validate_windows_pipe_name(path)?);
            let stop_event = EventHandle::new_manual()?;
            let first = create_pipe_instance(&wide, true)?;
            Ok(Self {
                pipe_name_utf16: wide,
                pending_instance: Mutex::new(Some(first)),
                accept_lock: Mutex::new(()),
                stop_event,
                stopped: AtomicBool::new(false),
            })
        }
        pub(crate) fn stop(&self) {
            self.stopped.store(true, Ordering::Release);
            let _ = unsafe { SetEvent(self.stop_event.0) };
        }
        fn wait_connect(&self, pipe: &mut RawPipeHandle) -> Result<bool, ControlPlaneError> {
            let op =
                BoxedOverlapped::new(EventHandle::new_manual()?, Vec::new(), reserve_irp_slot()?);
            let ok = unsafe { ConnectNamedPipe(pipe.raw, op.ov_ptr) };
            let err = if ok != 0 {
                0
            } else {
                unsafe { GetLastError() }
            };
            if ok != 0 || err == ERROR_PIPE_CONNECTED {
                let _ = op.reclaim_immediate();
                return Ok(true);
            }
            if err != ERROR_IO_PENDING {
                let _ = op.reclaim_immediate();
                return Err(os_err(err));
            }
            let handles = [op.event.0, self.stop_event.0];
            let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, WIN32_INFINITE) };
            if wait == WAIT_OBJECT_0 {
                return match poll_ov(pipe.raw, op.ov_ptr) {
                    Ok(_) | Err(ERROR_PIPE_CONNECTED) => {
                        let _ = op.reclaim_immediate();
                        Ok(true)
                    }
                    Err(e) if e == ERROR_IO_INCOMPLETE || e == ERROR_IO_PENDING => {
                        cancel_connect(pipe, op);
                        Err(os_err(e))
                    }
                    Err(e) => {
                        let _ = op.reclaim_immediate();
                        Err(os_err(e))
                    }
                };
            }
            let stopped = wait == WAIT_OBJECT_0 + 1;
            let werr = if stopped {
                0
            } else {
                unsafe { GetLastError() }
            };
            cancel_connect(pipe, op);
            if stopped {
                Ok(false)
            } else {
                Err(os_err(werr))
            }
        }
        pub(crate) fn accept(&self) -> Result<Option<NamedPipeStream>, ControlPlaneError> {
            let lock_pending = || {
                self.pending_instance
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
            };
            if self.stopped.load(Ordering::Acquire) {
                return Ok(None);
            }
            let _guard = self.accept_lock.lock().unwrap_or_else(|p| p.into_inner());
            if self.stopped.load(Ordering::Acquire) {
                return Ok(None);
            }
            let mut pipe = match lock_pending().take() {
                Some(h) => h,
                None => create_pipe_instance(&self.pipe_name_utf16, false)?,
            };
            if !self.wait_connect(&mut pipe)? || self.stopped.load(Ordering::Acquire) {
                return Ok(None);
            }
            pipe.connected = true;
            if let Ok(next) = create_pipe_instance(&self.pipe_name_utf16, false) {
                *lock_pending() = Some(next);
            }
            Ok(Some(NamedPipeStream::from_raw(pipe)?))
        }
    }

    impl Drop for WindowsPipeListener {
        fn drop(&mut self) {
            self.stop();
        }
    }
    fn cancel_connect(pipe: &mut RawPipeHandle, op: BoxedOverlapped) {
        match cancel_pending_overlapped(pipe.raw, &op).0 {
            CancelDrainResult::Completed => {
                let _ = op.reclaim_immediate();
                pipe.connected = true;
            }
            CancelDrainResult::StillPending => submit_pending_irp(op, pipe.take_owned()),
            CancelDrainResult::Aborted | CancelDrainResult::Failed(_) => {
                let _ = op.reclaim_immediate();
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
    use super::win_helpers::*;
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn first_instance_flag_nonblocking_cancel_timeouts_and_peer_pid_stubs() {
        let (ms, now) = (Duration::from_millis, Instant::now());
        assert_eq!(FILE_FLAG_FIRST_PIPE_INSTANCE, 0x0008_0000);
        assert_ne!(pipe_open_mode(true) & FILE_FLAG_FIRST_PIPE_INSTANCE, 0);
        assert_eq!(pipe_open_mode(false) & FILE_FLAG_FIRST_PIPE_INSTANCE, 0);
        assert_ne!(
            pipe_open_mode(true) & (FILE_FLAG_OVERLAPPED | PIPE_ACCESS_DUPLEX),
            0
        );
        assert_eq!(
            (OVERLAPPED_CANCEL_WAIT_MS, MAX_PENDING_CANCELLED_IRPS),
            (0, 64)
        );
        use CancelDrainResult as R;
        let (o, to, ab, inc, pnd, den) = (
            WAIT_OBJECT_0,
            WAIT_TIMEOUT,
            ERROR_OPERATION_ABORTED,
            ERROR_IO_INCOMPLETE,
            ERROR_IO_PENDING,
            ERROR_ACCESS_DENIED,
        );
        for (w, p, exp) in [
            (to, None, R::StillPending),
            (o, None, R::StillPending),
            (o, Some((1, 0)), R::Completed),
            (o, Some((0, ab)), R::Aborted),
            (o, Some((0, inc)), R::StillPending),
            (o, Some((0, pnd)), R::StillPending),
            (o, Some((0, den)), R::Failed(den)),
        ] {
            assert_eq!(decide_nonblocking_cancel(w, p), exp);
        }
        for (inp, exp) in [
            (None, WIN32_INFINITE),
            (Some(Duration::ZERO), 0),
            (Some(Duration::from_nanos(100)), 1),
            (Some(ms(60)), 60),
            (Some(Duration::from_secs(u64::MAX)), WIN32_INFINITE - 1),
        ] {
            assert_eq!(duration_to_win32_ms(inp), exp);
        }
        for (rem, exp) in [
            (Duration::ZERO, 1),
            (Duration::from_nanos(1), 1),
            (ms(12), 12),
            (ms(50), 50),
            (ms(120), 50),
            (Duration::from_secs(2), 50),
        ] {
            assert_eq!(clamped_wait_named_pipe_ms(rem), exp);
        }
        assert_eq!(bounded_connect_deadline(now, Duration::ZERO), now + ms(1));
        assert_eq!(bounded_connect_deadline(now, ms(80)), now + ms(80));
        #[cfg(not(windows))]
        {
            let s = WindowsPipeStream::stub_for_test();
            assert!(matches!(
                s.pipe_server_pid(),
                Err(ControlPlaneError::UnsupportedPlatform)
            ));
            assert!(matches!(
                s.pipe_client_pid(),
                Err(ControlPlaneError::UnsupportedPlatform)
            ));
        }
    }

    #[test]
    fn irp_reaper_pool_enforces_bounded_slots_reclamation_and_fail_closed_capacity() {
        let pool = IrpReaperPool::new(4);
        assert_eq!(pool.stats().available_slots, 4);
        let mut leases: Vec<_> = (0..4).map(|_| pool.try_reserve().unwrap()).collect();
        assert_eq!(pool.try_reserve().unwrap_err(), IrpReaperFull);
        let s = pool.stats();
        assert_eq!((s.in_flight, s.rejected_total), (4, 1));
        drop(leases.pop().unwrap());
        let s = pool.stats();
        assert_eq!((s.in_flight, s.reclaimed_total), (3, 0));
        leases.pop().unwrap().mark_reaped();
        let s = pool.stats();
        assert_eq!((s.in_flight, s.reclaimed_total), (2, 1));
        leases.push(pool.try_reserve().unwrap());
        leases.into_iter().for_each(IrpSlotReservation::mark_reaped);
        let s = pool.stats();
        assert_eq!(
            (
                s.max_slots,
                s.in_flight,
                s.available_slots,
                s.reclaimed_total
            ),
            (4, 0, 4, 4)
        );
        let prod = IrpReaperPool::new(MAX_PENDING_CANCELLED_IRPS);
        let held: Vec<_> = (0..MAX_PENDING_CANCELLED_IRPS)
            .map(|_| prod.try_reserve().unwrap())
            .collect();
        assert_eq!(prod.try_reserve().unwrap_err(), IrpReaperFull);
        held.into_iter().for_each(IrpSlotReservation::mark_reaped);
        let s = prod.stats();
        assert_eq!((s.in_flight, s.reclaimed_total), (0, 64));
    }

    #[cfg(windows)]
    mod windows_overlapped_tests {
        use super::*;
        use std::io::{self, Read, Write};
        use std::path::PathBuf;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU64, Ordering};

        static PIPE_SEQ: AtomicU64 = AtomicU64::new(1);

        fn unique_pipe(label: &str) -> PathBuf {
            let seq = PIPE_SEQ.fetch_add(1, Ordering::Relaxed);
            PathBuf::from(format!(
                r"\\.\pipe\sparkflow-wasm-test-{label}-{}-{seq}",
                std::process::id()
            ))
        }

        fn assert_io_err<T>(res: Result<T, ControlPlaneError>, kind: io::ErrorKind) {
            assert!(matches!(res, Err(ControlPlaneError::Io(ref e)) if e.kind() == kind));
        }

        #[test]
        fn connect_with_timeout_bounds_busy_pipe_and_fails_fast_on_missing() {
            let ms = Duration::from_millis;
            let pipe = unique_pipe("busy");
            let l = WindowsPipeListener::bind(&pipe).unwrap();
            assert_io_err(
                WindowsPipeListener::bind(&pipe),
                io::ErrorKind::PermissionDenied,
            );
            let occ = NamedPipeStream::connect_with_timeout(&pipe, ms(120)).unwrap();
            let t = Instant::now();
            assert_io_err(
                NamedPipeStream::connect_with_timeout(&pipe, ms(60)),
                io::ErrorKind::TimedOut,
            );
            assert!((ms(30)..=ms(250)).contains(&t.elapsed()));
            drop((occ, l));

            let missing = unique_pipe("missing");
            assert_io_err(
                NamedPipeStream::connect_with_timeout(&missing, ms(120)),
                io::ErrorKind::NotFound,
            );
            let t = Instant::now();
            assert_io_err(
                NamedPipeStream::connect_or_wait(&missing, ms(60)),
                io::ErrorKind::TimedOut,
            );
            assert!(t.elapsed() <= ms(250));

            let (delayed, (tx, rx)) = (unique_pipe("delayed"), std::sync::mpsc::channel::<()>());
            let sp = delayed.clone();
            let srv = std::thread::spawn(move || {
                std::thread::sleep(ms(20));
                let l = WindowsPipeListener::bind(&sp).unwrap();
                let s = l.accept().unwrap().unwrap();
                assert_eq!(s.pipe_client_pid().unwrap(), std::process::id());
                let _ = tx.send(());
            });
            let mut cli = NamedPipeStream::connect_or_wait(&delayed, ms(500)).unwrap();
            assert_eq!(cli.pipe_server_pid().unwrap(), std::process::id());
            rx.recv_timeout(Duration::from_secs(2)).unwrap();
            cli.cancel_and_close();
            srv.join().unwrap();
        }

        #[test]
        fn overlapped_read_timeout_cancels_cleanly_via_cancel_io_ex_on_silent_server() {
            let ms = Duration::from_millis;
            let pipe = unique_pipe("silent-read");
            let listener = Arc::new(WindowsPipeListener::bind(&pipe).unwrap());
            let (tx, rx) = std::sync::mpsc::channel::<()>();
            let sl = Arc::clone(&listener);
            let srv = std::thread::spawn(move || {
                let mut s = sl.accept().unwrap().unwrap();
                let _ = rx.recv();
                let mut req = [0_u8; 4];
                s.read_exact(&mut req).unwrap();
                assert_eq!(&req, b"ping");
                s.write_all(b"pong").unwrap();
                s.flush().unwrap();
            });
            let mut cli = NamedPipeStream::connect_with_timeout(&pipe, ms(120)).unwrap();
            cli.set_read_timeout(Some(ms(60)));
            cli.set_write_timeout(Some(ms(60)));
            assert_eq!(
                (cli.read_timeout(), cli.write_timeout()),
                (Some(ms(60)), Some(ms(60)))
            );
            cli.write_all(b"ping").unwrap();
            cli.flush().unwrap();
            let (mut buf, t) = ([0_u8; 32], Instant::now());
            assert_eq!(
                cli.read(&mut buf).unwrap_err().kind(),
                io::ErrorKind::TimedOut
            );
            assert!((ms(30)..=ms(250)).contains(&t.elapsed()));
            tx.send(()).unwrap();
            cli.set_read_timeout(Some(ms(500)));
            let mut reply = [0_u8; 4];
            cli.read_exact(&mut reply).unwrap();
            assert_eq!(&reply, b"pong");
            cli.cancel_and_close();
            assert_eq!(
                cli.read(&mut buf).unwrap_err().kind(),
                io::ErrorKind::BrokenPipe
            );
            listener.stop();
            srv.join().unwrap();
        }
    }
}
