//! Cross-platform bounded Windows overlapped IRP completion reaper pool,
//! 0ms non-blocking cancel decision logic, and Win32 overlapped handle/reaper
//! runtime primitives.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// Win32 `FILE_FLAG_FIRST_PIPE_INSTANCE` (`0x0008_0000`).
pub const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;

/// Non-blocking cancel poll timeout (0ms — zero synchronous caller stall).
pub const OVERLAPPED_CANCEL_WAIT_MS: u32 = 0;

/// Hard upper bound on concurrently reserved overlapped IRP slots / pending
/// cancelled IRPs tracked by the background completion reaper.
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
    /// Creates a bounded slot pool with capacity `max_slots`.
    pub const fn new(max_slots: usize) -> Self {
        Self {
            max_slots,
            in_flight: AtomicUsize::new(0),
            reclaimed_total: AtomicU64::new(0),
            rejected_total: AtomicU64::new(0),
        }
    }

    /// Atomically reserves one IRP slot, failing closed with [`IrpReaperFull`]
    /// if `in_flight >= max_slots`.
    pub fn try_reserve(&self) -> Result<IrpSlotReservation<'_>, IrpReaperFull> {
        self.in_flight
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                (current < self.max_slots).then_some(current + 1)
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

    /// Returns a point-in-time snapshot of slot usage and lifetime counters.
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
pub(crate) mod win_helpers {
    use super::FILE_FLAG_FIRST_PIPE_INSTANCE;
    use std::time::{Duration, Instant};

    pub(crate) const WIN32_INFINITE: u32 = 0xFFFF_FFFF;
    pub(crate) const WAIT_OBJECT_0: u32 = 0x0000_0000;
    pub(crate) const WAIT_TIMEOUT: u32 = 0x0000_0102;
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
            Some((ok, last_error)) => classify_cancel_result(ok, last_error),
            None => CancelDrainResult::StillPending,
        }
    }

    /// Returns `true` when `GetOverlappedResult(..., bWait = FALSE)` indicates
    /// the kernel still owns the overlapped structure/buffer, so the background
    /// reaper MUST keep the entry in `pending` instead of reclaiming it.
    pub(crate) const fn should_keep_pending_in_reaper(ok: i32, last_error: u32) -> bool {
        ok == 0 && (last_error == ERROR_IO_INCOMPLETE || last_error == ERROR_IO_PENDING)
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
pub(crate) mod runtime {
    use super::win_helpers::*;
    use super::{
        IrpReaperPool, IrpSlotReservation, MAX_PENDING_CANCELLED_IRPS, OVERLAPPED_CANCEL_WAIT_MS,
    };
    use std::{
        ffi::c_void,
        io,
        ptr::{self, null_mut},
        sync::{
            Arc, Mutex, OnceLock,
            atomic::{AtomicBool, Ordering},
            mpsc,
        },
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
    pub(crate) const PIPE_BUFFER_BYTES: u32 = 64 * 1024;
    const PIPE_DEFAULT_TIMEOUT_MS: u32 = 2_000;
    const PIPE_MAX_INSTANCES: u32 = 16;
    const REAPER_MAX_WAIT_OBJECTS: usize = 64;
    const REAPER_SATURATED_POLL_MS: u32 = 50;
    const REAPER_SIGNALED_RETRY_MS: u32 = 5;

    type PendingIrp = (BoxedOverlapped, Arc<RawPipeHandle>);

    static IRP_POOL: IrpReaperPool = IrpReaperPool::new(MAX_PENDING_CANCELLED_IRPS);
    static IRP_REAPER: OnceLock<Result<WindowsIrpReaper, String>> = OnceLock::new();

    #[repr(C)]
    pub(crate) struct Overlapped {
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
        pub(crate) fn CreateNamedPipeW(
            lp_name: *const u16,
            dw_open_mode: u32,
            dw_pipe_mode: u32,
            n_max_instances: u32,
            n_out_buffer_size: u32,
            n_in_buffer_size: u32,
            n_default_time_out: u32,
            lp_security_attributes: *mut SECURITY_ATTRIBUTES,
        ) -> HANDLE;
        pub(crate) fn ConnectNamedPipe(h_named_pipe: HANDLE, lp_overlapped: *mut Overlapped)
        -> i32;
        pub(crate) fn DisconnectNamedPipe(h_named_pipe: HANDLE) -> i32;
        pub(crate) fn WaitNamedPipeW(lp_named_pipe_name: *const u16, n_time_out: u32) -> i32;
        pub(crate) fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *mut SECURITY_ATTRIBUTES,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: HANDLE,
        ) -> HANDLE;
        pub(crate) fn ReadFile(
            h_file: HANDLE,
            lp_buffer: *mut c_void,
            n_number_of_bytes_to_read: u32,
            lp_number_of_bytes_read: *mut u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;
        pub(crate) fn WriteFile(
            h_file: HANDLE,
            lp_buffer: *const c_void,
            n_number_of_bytes_to_write: u32,
            lp_number_of_bytes_written: *mut u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;
        pub(crate) fn CreateEventW(
            lp_event_attributes: *mut SECURITY_ATTRIBUTES,
            b_manual_reset: i32,
            b_initial_state: i32,
            lp_name: *const u16,
        ) -> HANDLE;
        pub(crate) fn SetEvent(h_event: HANDLE) -> i32;
        pub(crate) fn ResetEvent(h_event: HANDLE) -> i32;
        pub(crate) fn WaitForSingleObject(h_handle: HANDLE, dw_milliseconds: u32) -> u32;
        pub(crate) fn WaitForMultipleObjects(
            n_count: u32,
            lp_handles: *const HANDLE,
            b_wait_all: i32,
            dw_milliseconds: u32,
        ) -> u32;
        pub(crate) fn GetOverlappedResult(
            h_file: HANDLE,
            lp_overlapped: *mut Overlapped,
            lp_number_of_bytes_transferred: *mut u32,
            b_wait: i32,
        ) -> i32;
        pub(crate) fn CancelIoEx(h_file: HANDLE, lp_overlapped: *const Overlapped) -> i32;
        pub(crate) fn GetNamedPipeServerProcessId(pipe: HANDLE, server_process_id: *mut u32)
        -> i32;
        pub(crate) fn GetNamedPipeClientProcessId(pipe: HANDLE, client_process_id: *mut u32)
        -> i32;
    }

    pub(crate) fn non_inheritable_sa() -> SECURITY_ATTRIBUTES {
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
            let err = (ok == 0).then(io::Error::last_os_error);
            unsafe { CloseHandle(token) };
            if let Some(err) = err {
                return Err(err);
            }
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

    pub(crate) struct EventHandle(HANDLE);
    unsafe impl Send for EventHandle {}
    unsafe impl Sync for EventHandle {}

    impl EventHandle {
        pub(crate) fn new_manual_reset() -> io::Result<Self> {
            let mut sa = non_inheritable_sa();
            let handle = unsafe { CreateEventW(&mut sa, 1, 0, ptr::null()) };
            if handle.is_null() {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(handle))
        }
        pub(crate) fn set(&self) {
            let _ = unsafe { SetEvent(self.0) };
        }
        pub(crate) fn reset(&self) -> io::Result<()> {
            if unsafe { ResetEvent(self.0) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
        pub(crate) fn raw(&self) -> HANDLE {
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

    pub(crate) struct RawPipeHandle {
        raw: HANDLE,
        pub(crate) is_server: bool,
        connected: AtomicBool,
    }
    // SAFETY: Overlapped Win32 Named Pipe handles support concurrent ReadFile + WriteFile
    // with separate OVERLAPPED events; CloseHandle runs only in Drop when refcount == 0
    // (including any in-flight PendingIrp references held by the background reaper).
    unsafe impl Send for RawPipeHandle {}
    unsafe impl Sync for RawPipeHandle {}

    impl RawPipeHandle {
        pub(crate) fn new(raw: HANDLE, is_server: bool, connected: bool) -> Arc<Self> {
            Arc::new(Self {
                raw,
                is_server,
                connected: AtomicBool::new(connected),
            })
        }
        pub(crate) fn raw(&self) -> HANDLE {
            self.raw
        }
        pub(crate) fn is_open(&self) -> bool {
            !self.raw.is_null() && self.raw != INVALID_HANDLE_VALUE
        }
        pub(crate) fn mark_connected(&self) {
            self.connected.store(true, Ordering::Release);
        }
    }

    impl Drop for RawPipeHandle {
        fn drop(&mut self) {
            if self.is_open() {
                let _ = unsafe { CancelIoEx(self.raw, ptr::null()) };
                if self.is_server && self.connected.load(Ordering::Acquire) {
                    let _ = unsafe { DisconnectNamedPipe(self.raw) };
                }
                let _ = unsafe { CloseHandle(self.raw) };
                self.raw = INVALID_HANDLE_VALUE;
            }
        }
    }

    /// Overlapped I/O state with a fail-safe `reclaimed` `Drop` guard so kernel-owned
    /// `OVERLAPPED` pointers, event handles, and data buffers are NEVER freed while
    /// an IRP may still be in flight.
    pub(crate) struct BoxedOverlapped {
        pub(crate) ov_ptr: *mut Overlapped,
        event: Option<EventHandle>,
        buf: Option<Vec<u8>>,
        slot: Option<IrpSlotReservation<'static>>,
        reclaimed: bool,
    }

    // SAFETY: Exclusively owns heap `OVERLAPPED`, event, buffer, and static slot lease.
    unsafe impl Send for BoxedOverlapped {}

    impl BoxedOverlapped {
        pub(crate) fn new(
            event: EventHandle,
            buf: Vec<u8>,
            slot: IrpSlotReservation<'static>,
        ) -> Self {
            let ov_ptr = Box::into_raw(Box::new(Overlapped::with_event(event.raw())));
            Self {
                ov_ptr,
                event: Some(event),
                buf: Some(buf),
                slot: Some(slot),
                reclaimed: false,
            }
        }

        pub(crate) fn event_raw(&self) -> HANDLE {
            self.event.as_ref().map_or(null_mut(), EventHandle::raw)
        }

        pub(crate) fn buf_mut_ptr(&mut self) -> *mut u8 {
            self.buf.as_mut().map_or(null_mut(), Vec::as_mut_ptr)
        }

        pub(crate) fn buf_ptr(&self) -> *const u8 {
            self.buf.as_ref().map_or(ptr::null(), Vec::as_ptr)
        }

        pub(crate) fn reclaim_immediate(mut self) -> (EventHandle, Vec<u8>) {
            self.reclaimed = true;
            // SAFETY: caller verified the kernel completed or aborted this IRP.
            unsafe { drop(Box::from_raw(self.ov_ptr)) };
            drop(self.slot.take());
            let event = self
                .event
                .take()
                .expect("BoxedOverlapped event present on immediate reclaim");
            let buf = self.buf.take().unwrap_or_default();
            (event, buf)
        }

        fn reclaim_in_reaper(mut self) {
            self.reclaimed = true;
            // SAFETY: reaper confirmed `GetOverlappedResult` is no longer pending.
            unsafe { drop(Box::from_raw(self.ov_ptr)) };
            drop(self.event.take());
            drop(self.buf.take());
            if let Some(slot) = self.slot.take() {
                slot.mark_reaped();
            }
        }
    }

    impl Drop for BoxedOverlapped {
        fn drop(&mut self) {
            if !self.reclaimed {
                // Fail-safe guard: never free kernel-owned `ov_ptr`, event, or buffer
                // during unexpected unwinding or reaper teardown while IRP may be active.
                if let Some(event) = self.event.take() {
                    std::mem::forget(event);
                }
                if let Some(buf) = self.buf.take() {
                    std::mem::forget(buf);
                }
                if let Some(slot) = self.slot.take() {
                    std::mem::forget(slot);
                }
            }
        }
    }

    struct WindowsIrpReaper {
        tx: Mutex<mpsc::Sender<PendingIrp>>,
        wake: EventHandle,
    }

    impl WindowsIrpReaper {
        fn spawn() -> Result<Self, String> {
            let wake = EventHandle::new_manual_reset()
                .map_err(|e| format!("failed to create IRP reaper wake event: {e}"))?;
            let wake_raw = wake.raw() as usize;
            let (tx, rx) = mpsc::channel::<PendingIrp>();
            std::thread::Builder::new()
                .name("sparkflow-script-irp-reaper".to_owned())
                .spawn(move || irp_reaper_loop(rx, wake_raw as HANDLE))
                .map_err(|e| format!("failed to spawn IRP reaper thread: {e}"))?;
            Ok(Self {
                tx: Mutex::new(tx),
                wake,
            })
        }
    }

    pub(crate) fn reserve_irp_slot() -> io::Result<IrpSlotReservation<'static>> {
        let _ = IRP_REAPER
            .get_or_init(WindowsIrpReaper::spawn)
            .as_ref()
            .map_err(|msg| io::Error::other(msg.clone()))?;
        IRP_POOL.try_reserve().map_err(|_| {
            io::Error::other(format!(
                "windows overlapped IRP reaper pool at capacity ({MAX_PENDING_CANCELLED_IRPS})"
            ))
        })
    }

    pub(crate) fn submit_pending_irp(op: BoxedOverlapped, handle: Arc<RawPipeHandle>) {
        if let Ok(reaper) = IRP_REAPER.get_or_init(WindowsIrpReaper::spawn)
            && reaper
                .tx
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .send((op, handle))
                .is_ok()
        {
            reaper.wake.set();
        }
    }

    fn irp_reaper_loop(rx: mpsc::Receiver<PendingIrp>, wake_raw: HANDLE) {
        let mut pending: Vec<PendingIrp> = Vec::with_capacity(MAX_PENDING_CANCELLED_IRPS);
        let mut handles: [HANDLE; REAPER_MAX_WAIT_OBJECTS] = [null_mut(); REAPER_MAX_WAIT_OBJECTS];
        loop {
            let _ = unsafe { ResetEvent(wake_raw) };
            while let Ok((op, handle)) = rx.try_recv() {
                if handle.is_open() {
                    let _ = unsafe { CancelIoEx(handle.raw(), op.ov_ptr) };
                }
                pending.push((op, handle));
            }
            let mut idx = 0;
            let mut kept_signaled_pending = false;
            while idx < pending.len() {
                if unsafe { WaitForSingleObject(pending[idx].0.event_raw(), 0) } != WAIT_OBJECT_0 {
                    idx += 1;
                    continue;
                }
                if pending[idx].1.is_open() {
                    let mut transferred = 0_u32;
                    let ok = unsafe {
                        GetOverlappedResult(
                            pending[idx].1.raw(),
                            pending[idx].0.ov_ptr,
                            &mut transferred,
                            0,
                        )
                    };
                    let err = if ok == 0 {
                        unsafe { GetLastError() }
                    } else {
                        0
                    };
                    if should_keep_pending_in_reaper(ok, err) {
                        let _ = unsafe { CancelIoEx(pending[idx].1.raw(), pending[idx].0.ov_ptr) };
                        kept_signaled_pending = true;
                        idx += 1;
                        continue;
                    }
                }
                let (op, handle) = pending.swap_remove(idx);
                op.reclaim_in_reaper();
                drop(handle);
            }
            if pending.is_empty() {
                let _ = unsafe { WaitForSingleObject(wake_raw, WIN32_INFINITE) };
                continue;
            }
            if kept_signaled_pending {
                let _ = unsafe { WaitForSingleObject(wake_raw, REAPER_SIGNALED_RETRY_MS) };
                continue;
            }
            handles[0] = wake_raw;
            let watched = pending.len().min(REAPER_MAX_WAIT_OBJECTS - 1);
            for (slot, (op, _)) in pending.iter().take(watched).enumerate() {
                handles[slot + 1] = op.event_raw();
            }
            let wait_ms = if pending.len() > watched {
                REAPER_SATURATED_POLL_MS
            } else {
                WIN32_INFINITE
            };
            let _ = unsafe {
                WaitForMultipleObjects((watched + 1) as u32, handles.as_ptr(), 0, wait_ms)
            };
        }
    }

    pub(crate) fn create_pipe_instance(
        pipe_name_utf16: &[u16],
        first_instance: bool,
    ) -> io::Result<Arc<RawPipeHandle>> {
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
        Ok(RawPipeHandle::new(handle, true, false))
    }

    pub(crate) fn cancel_pending_overlapped(
        handle: HANDLE,
        op: &BoxedOverlapped,
    ) -> (CancelDrainResult, u32) {
        let _ = unsafe { CancelIoEx(handle, op.ov_ptr) };
        let wait_status = unsafe { WaitForSingleObject(op.event_raw(), OVERLAPPED_CANCEL_WAIT_MS) };
        let mut transferred = 0_u32;
        let probe = (wait_status == WAIT_OBJECT_0).then(|| {
            let ok = unsafe { GetOverlappedResult(handle, op.ov_ptr, &mut transferred, 0) };
            let err = if ok == 0 {
                unsafe { GetLastError() }
            } else {
                0
            };
            (ok, err)
        });
        (decide_nonblocking_cancel(wait_status, probe), transferred)
    }
}

#[cfg(test)]
mod tests {
    use super::win_helpers::*;
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn nonblocking_cancel_and_reaper_keep_pending_rules_hold() {
        assert_eq!(OVERLAPPED_CANCEL_WAIT_MS, 0);
        assert_eq!(MAX_PENDING_CANCELLED_IRPS, 64);
        assert_eq!(
            pipe_open_mode(true) & FILE_FLAG_FIRST_PIPE_INSTANCE,
            FILE_FLAG_FIRST_PIPE_INSTANCE
        );
        assert_eq!(pipe_open_mode(false) & FILE_FLAG_FIRST_PIPE_INSTANCE, 0);

        assert_eq!(
            decide_nonblocking_cancel(WAIT_TIMEOUT, None),
            CancelDrainResult::StillPending
        );
        assert_eq!(
            decide_nonblocking_cancel(WAIT_OBJECT_0, None),
            CancelDrainResult::StillPending
        );
        for (ok, err, expected) in [
            (1, 0, CancelDrainResult::Completed),
            (0, ERROR_IO_INCOMPLETE, CancelDrainResult::StillPending),
            (0, ERROR_IO_PENDING, CancelDrainResult::StillPending),
            (0, ERROR_OPERATION_ABORTED, CancelDrainResult::Aborted),
            (0, ERROR_ACCESS_DENIED, CancelDrainResult::Failed(5)),
        ] {
            assert_eq!(
                decide_nonblocking_cancel(WAIT_OBJECT_0, Some((ok, err))),
                expected
            );
        }

        assert!(should_keep_pending_in_reaper(0, ERROR_IO_INCOMPLETE));
        assert!(should_keep_pending_in_reaper(0, ERROR_IO_PENDING));
        assert!(!should_keep_pending_in_reaper(0, ERROR_OPERATION_ABORTED));
        assert!(!should_keep_pending_in_reaper(1, 0));

        assert_eq!(duration_to_win32_ms(None), WIN32_INFINITE);
        assert_eq!(duration_to_win32_ms(Some(Duration::from_nanos(100))), 1);
        assert_eq!(duration_to_win32_ms(Some(Duration::from_millis(50))), 50);
        assert_eq!(
            clamped_wait_named_pipe_ms(Duration::from_secs(5)),
            CONNECT_WAIT_SLICE_MS
        );
        let now = Instant::now();
        assert!(bounded_connect_deadline(now, Duration::ZERO) > now);
    }

    #[test]
    fn irp_reaper_pool_enforces_64_slot_cap_reclamation_and_fail_closed_backpressure() {
        let pool = IrpReaperPool::new(4);
        assert_eq!(pool.stats().available_slots, 4);
        let mut leases: Vec<_> = (0..4).map(|_| pool.try_reserve().unwrap()).collect();
        assert_eq!(pool.try_reserve().unwrap_err(), IrpReaperFull);
        assert_eq!(pool.stats().rejected_total, 1);

        drop(leases.pop().unwrap());
        assert_eq!(pool.stats().in_flight, 3);
        assert_eq!(pool.stats().reclaimed_total, 0);

        leases.pop().unwrap().mark_reaped();
        assert_eq!(pool.stats().in_flight, 2);
        assert_eq!(pool.stats().reclaimed_total, 1);

        leases.push(pool.try_reserve().unwrap());
        leases.into_iter().for_each(IrpSlotReservation::mark_reaped);
        let stats = pool.stats();
        assert_eq!(
            (
                stats.max_slots,
                stats.in_flight,
                stats.available_slots,
                stats.reclaimed_total
            ),
            (4, 0, 4, 4)
        );

        let prod = IrpReaperPool::new(MAX_PENDING_CANCELLED_IRPS);
        let held: Vec<_> = (0..MAX_PENDING_CANCELLED_IRPS)
            .map(|_| prod.try_reserve().unwrap())
            .collect();
        assert_eq!(prod.try_reserve().unwrap_err(), IrpReaperFull);
        held.into_iter().for_each(IrpSlotReservation::mark_reaped);
        let prod_stats = prod.stats();
        assert_eq!((prod_stats.in_flight, prod_stats.reclaimed_total), (0, 64));
    }
}
