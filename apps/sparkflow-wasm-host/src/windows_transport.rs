//! Windows Named Pipe transport for `sparkflow-wasm-host` backed by the bounded
//! async IRP completion reaper (`windows_irp`).

use crate::HostError;
use std::path::Path;

const WINDOWS_PIPE_PREFIX: &str = r"\\.\pipe\";
const MAX_WINDOWS_PIPE_PATH_CHARS: usize = 256;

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

#[cfg(windows)]
mod windows_pipe {
    use super::validate_windows_pipe_name;
    use crate::HostError;
    use crate::transport::remaining_until;
    use crate::windows_irp::win_helpers::{
        CancelDrainResult, OverlappedGuard, WIN32_INFINITE, decide_nonblocking_cancel,
        duration_to_win32_ms, is_still_in_flight, pipe_open_mode, should_reclaim_in_reaper,
    };
    use crate::windows_irp::{
        IrpReaperFull, IrpReaperPool, IrpSlotReservation, MAX_PENDING_CANCELLED_IRPS,
        OVERLAPPED_CANCEL_WAIT_MS,
    };
    use std::io::{self, Read, Write};
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex, OnceLock, mpsc};
    use std::thread;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA,
        ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, GetLastError, HANDLE,
        INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, ReadFile, WriteFile,
    };
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT, WaitNamedPipeW,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, ResetEvent, SetEvent, WaitForMultipleObjects, WaitForSingleObject,
    };

    const WINDOWS_PIPE_BUFFER_BYTES: u32 = 64 * 1024;
    const CONNECT_POLL_INTERVAL_MS: u32 = 20;
    const REAPER_MAX_WAIT_OBJECTS: usize = 64;
    const REAPER_SATURATED_POLL_MS: u32 = 50;
    const REAPER_RETRY_POLL_MS: u32 = 5;

    static GLOBAL_IRP_POOL: IrpReaperPool = IrpReaperPool::new(MAX_PENDING_CANCELLED_IRPS);
    static GLOBAL_IRP_REAPER: OnceLock<Result<WindowsIrpReaper, String>> = OnceLock::new();

    fn last_os_err() -> io::Error {
        io::Error::from_raw_os_error(unsafe { GetLastError() as i32 })
    }

    fn irp_reaper_full_err(_: IrpReaperFull) -> io::Error {
        io::Error::other(format!(
            "windows overlapped IRP reaper pool at capacity ({MAX_PENDING_CANCELLED_IRPS})"
        ))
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
        fn set(&self) {
            let _ = unsafe { SetEvent(self.0) };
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

    // SAFETY: `RawPipeHandle` exclusively owns a Win32 pipe handle and closes it once.
    unsafe impl Send for RawPipeHandle {}

    impl RawPipeHandle {
        const fn closed() -> Self {
            Self {
                raw: INVALID_HANDLE_VALUE,
                is_server: false,
                connected: false,
            }
        }
        fn raw(&self) -> HANDLE {
            self.raw
        }
        fn is_open(&self) -> bool {
            !self.raw.is_null() && self.raw != INVALID_HANDLE_VALUE
        }
        fn take_owned(&mut self) -> Option<Self> {
            self.is_open()
                .then(|| std::mem::replace(self, Self::closed()))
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

    #[repr(transparent)]
    struct SendOverlapped(OVERLAPPED);

    // SAFETY: `SendOverlapped` is exclusively owned inside `BoxedOverlapped`
    // and only transferred to the IRP reaper thread after cancelling the IRP.
    unsafe impl Send for SendOverlapped {}

    struct BoxedOverlapped(OverlappedGuard<'static, SendOverlapped, EventHandle>);

    impl BoxedOverlapped {
        fn new(event: EventHandle, buf: Vec<u8>, slot: IrpSlotReservation<'static>) -> Self {
            let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
            overlapped.hEvent = event.raw();
            Self(OverlappedGuard::new(
                SendOverlapped(overlapped),
                event,
                buf,
                slot,
            ))
        }
        fn raw_ov_ptr(&self) -> *mut OVERLAPPED {
            self.0.ov_ptr().cast::<OVERLAPPED>()
        }
        fn event(&self) -> &EventHandle {
            self.0.event()
        }
        fn buf(&self) -> &[u8] {
            self.0.buf()
        }
        fn buf_mut(&mut self) -> &mut [u8] {
            self.0.buf_mut()
        }
        fn reclaim_immediate(self) -> (EventHandle, Vec<u8>) {
            self.0.reclaim_immediate()
        }
        fn reclaim_in_reaper(self) {
            self.0.reclaim_in_reaper();
        }
    }

    struct PendingCancelledIrp {
        op: BoxedOverlapped,
        handle: Option<RawPipeHandle>,
    }

    struct WindowsIrpReaper {
        tx: Mutex<mpsc::Sender<PendingCancelledIrp>>,
        wake: EventHandle,
    }

    impl WindowsIrpReaper {
        fn global() -> io::Result<&'static Self> {
            GLOBAL_IRP_REAPER
                .get_or_init(Self::spawn)
                .as_ref()
                .map_err(|msg| io::Error::other(msg.clone()))
        }

        fn spawn() -> Result<Self, String> {
            let wake_handle = EventHandle::new_manual_reset()
                .map_err(|e| format!("failed to create IRP reaper wake event: {e}"))?;
            let wake_raw = wake_handle.raw() as usize;
            let (tx, rx) = mpsc::channel::<PendingCancelledIrp>();
            thread::Builder::new()
                .name("sparkflow-wasm-irp-reaper".to_owned())
                .spawn(move || irp_reaper_loop(rx, wake_raw as HANDLE))
                .map_err(|e| format!("failed to spawn IRP reaper thread: {e}"))?;
            Ok(Self {
                tx: Mutex::new(tx),
                wake: wake_handle,
            })
        }

        fn submit(&self, op: BoxedOverlapped, handle: Option<RawPipeHandle>) {
            match self
                .tx
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .send(PendingCancelledIrp { op, handle })
            {
                Ok(()) => self.wake.set(),
                Err(mpsc::SendError(pending)) => {
                    // Fail-safe against Kernel UAF: reaper thread is gone, so leak
                    // un-reaped IRP buffers/OVERLAPPED/event/handle instead of freeing.
                    std::mem::forget(pending);
                }
            }
        }
    }

    fn irp_reaper_loop(rx: mpsc::Receiver<PendingCancelledIrp>, wake_raw: HANDLE) {
        let mut pending: Vec<PendingCancelledIrp> = Vec::with_capacity(MAX_PENDING_CANCELLED_IRPS);
        let mut handles: [HANDLE; REAPER_MAX_WAIT_OBJECTS] =
            [std::ptr::null_mut(); REAPER_MAX_WAIT_OBJECTS];
        loop {
            let _ = unsafe { ResetEvent(wake_raw) };
            while let Ok(item) = rx.try_recv() {
                if let Some(ref pipe) = item.handle
                    && pipe.is_open()
                {
                    let _ = unsafe { CancelIoEx(pipe.raw(), item.op.raw_ov_ptr()) };
                }
                pending.push(item);
            }
            let mut idx = 0;
            let mut any_signaled_still_in_flight = false;
            while idx < pending.len() {
                if unsafe { WaitForSingleObject(pending[idx].op.event().raw(), 0) } == WAIT_OBJECT_0
                {
                    let can_reclaim = if let Some(ref pipe) = pending[idx].handle
                        && pipe.is_open()
                    {
                        let mut transferred: u32 = 0;
                        let ok = unsafe {
                            GetOverlappedResult(
                                pipe.raw(),
                                pending[idx].op.raw_ov_ptr(),
                                &mut transferred,
                                0,
                            )
                        };
                        let probe = if ok != 0 {
                            Ok(transferred)
                        } else {
                            Err(unsafe { GetLastError() })
                        };
                        if should_reclaim_in_reaper(probe) {
                            true
                        } else {
                            let _ = unsafe { CancelIoEx(pipe.raw(), pending[idx].op.raw_ov_ptr()) };
                            any_signaled_still_in_flight = true;
                            false
                        }
                    } else {
                        true
                    };
                    if can_reclaim {
                        let item = pending.swap_remove(idx);
                        item.op.reclaim_in_reaper();
                        drop(item.handle);
                    } else {
                        idx += 1;
                    }
                } else {
                    idx += 1;
                }
            }
            if pending.is_empty() {
                let _ = unsafe { WaitForSingleObject(wake_raw, WIN32_INFINITE) };
                continue;
            }
            if any_signaled_still_in_flight {
                // Avoid busy-spinning on an already-signaled manual-reset event
                // while waiting for `GetOverlappedResult` to report completion.
                let _ = unsafe { WaitForSingleObject(wake_raw, REAPER_RETRY_POLL_MS) };
                continue;
            }
            handles[0] = wake_raw;
            let watched = pending.len().min(REAPER_MAX_WAIT_OBJECTS - 1);
            for (i, item) in pending.iter().take(watched).enumerate() {
                handles[i + 1] = item.op.event().raw();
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

    fn timeout_or_os_err(timed_out: bool, wait_err: u32, msg: &'static str) -> io::Error {
        if timed_out {
            io::Error::new(io::ErrorKind::TimedOut, msg)
        } else {
            io::Error::from_raw_os_error(wait_err as i32)
        }
    }

    fn cancel_pending_overlapped(handle: HANDLE, op: &BoxedOverlapped) -> (CancelDrainResult, u32) {
        let _ = unsafe { CancelIoEx(handle, op.raw_ov_ptr()) };
        let wait_status =
            unsafe { WaitForSingleObject(op.event().raw(), OVERLAPPED_CANCEL_WAIT_MS) };
        let mut transferred: u32 = 0;
        let probe = if wait_status == WAIT_OBJECT_0 {
            let ok = unsafe { GetOverlappedResult(handle, op.raw_ov_ptr(), &mut transferred, 0) };
            let err = if ok == 0 {
                unsafe { GetLastError() }
            } else {
                0
            };
            Some((ok, err))
        } else {
            None
        };
        (decide_nonblocking_cancel(wait_status, probe), transferred)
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
            let _ = WindowsIrpReaper::global()?;
            let slot = GLOBAL_IRP_POOL.try_reserve().map_err(irp_reaper_full_err)?;
            let event = match self.io_event.take() {
                Some(event) => event,
                None => EventHandle::new_manual_reset()?,
            };
            event.reset()?;
            Ok(BoxedOverlapped::new(event, buf, slot))
        }

        fn finish_error(
            &mut self,
            op: BoxedOverlapped,
            is_read: bool,
            err: u32,
        ) -> io::Result<(usize, Option<Vec<u8>>)> {
            let (event, _) = op.reclaim_immediate();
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
                    let (event, buf) = op.reclaim_immediate();
                    self.io_event = Some(event);
                    Ok((transferred as usize, Some(buf)))
                }
                CancelDrainResult::StillPending => {
                    let owned_handle = self.handle.take_owned();
                    match WindowsIrpReaper::global() {
                        Ok(reaper) => reaper.submit(op, owned_handle),
                        Err(_) => std::mem::forget((op, owned_handle)),
                    }
                    Err(timeout_or_os_err(
                        timed_out,
                        wait_err,
                        "named pipe operation timed out (overlapped IRP queued for async reap)",
                    ))
                }
                CancelDrainResult::Aborted => {
                    let (event, _) = op.reclaim_immediate();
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
                    GetOverlappedResult(self.handle.raw(), op.raw_ov_ptr(), &mut transferred, 0)
                };
                if res == 0 {
                    let ov_err = unsafe { GetLastError() };
                    if is_still_in_flight(ov_err) {
                        return self.cancel_and_drain(op, is_read, false, ov_err);
                    }
                    return self.finish_error(op, is_read, ov_err);
                }
                let (event, buf) = op.reclaim_immediate();
                self.io_event = Some(event);
                return Ok((transferred as usize, Some(buf)));
            }
            let err = unsafe { GetLastError() };
            if err != ERROR_IO_PENDING {
                return self.finish_error(op, is_read, err);
            }
            match unsafe { WaitForSingleObject(op.event().raw(), duration_to_win32_ms(timeout)) } {
                WAIT_OBJECT_0 => {
                    let mut transferred: u32 = 0;
                    let ok = unsafe {
                        GetOverlappedResult(self.handle.raw(), op.raw_ov_ptr(), &mut transferred, 0)
                    };
                    if ok != 0 {
                        let (event, buf) = op.reclaim_immediate();
                        self.io_event = Some(event);
                        return Ok((transferred as usize, Some(buf)));
                    }
                    let ov_err = unsafe { GetLastError() };
                    if is_still_in_flight(ov_err) {
                        self.cancel_and_drain(op, is_read, false, ov_err)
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
            let buf_ptr = op.buf_mut().as_mut_ptr();
            let ov_ptr = op.raw_ov_ptr();
            let ok = unsafe {
                ReadFile(
                    self.handle.raw(),
                    buf_ptr,
                    chunk_len as u32,
                    std::ptr::null_mut(),
                    ov_ptr,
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
                    op.buf().as_ptr(),
                    chunk_len as u32,
                    std::ptr::null_mut(),
                    op.raw_ov_ptr(),
                )
            };
            let (n, _) = self.complete_overlapped_io(ok, op, self.write_timeout, false)?;
            Ok(n)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.ensure_open()?;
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
            remaining_until(deadline)?;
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
                let remaining = remaining_until(deadline)?;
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
                let _ = op.reclaim_immediate();
                pipe.connected = true;
            }
            CancelDrainResult::StillPending => {
                let owned_pipe = pipe.take_owned();
                match WindowsIrpReaper::global() {
                    Ok(reaper) => reaper.submit(op, owned_pipe),
                    Err(_) => std::mem::forget((op, owned_pipe)),
                }
            }
            CancelDrainResult::Aborted | CancelDrainResult::Failed(_) => {
                let _ = op.reclaim_immediate();
            }
        }
    }

    fn wait_for_pipe_client(
        pipe: &mut RawPipeHandle,
        stop: &AtomicBool,
    ) -> Result<bool, HostError> {
        let _ = WindowsIrpReaper::global()?;
        let slot = GLOBAL_IRP_POOL.try_reserve().map_err(irp_reaper_full_err)?;
        let op = BoxedOverlapped::new(EventHandle::new_manual_reset()?, Vec::new(), slot);
        let ok = unsafe { ConnectNamedPipe(pipe.raw(), op.raw_ov_ptr()) };
        if ok != 0 {
            let _ = op.reclaim_immediate();
            pipe.connected = true;
            return Ok(true);
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_PIPE_CONNECTED {
            let _ = op.reclaim_immediate();
            pipe.connected = true;
            return Ok(true);
        }
        if err != ERROR_IO_PENDING {
            let _ = op.reclaim_immediate();
            return Err(HostError::Io(io::Error::from_raw_os_error(err as i32)));
        }
        loop {
            match unsafe { WaitForSingleObject(op.event().raw(), CONNECT_POLL_INTERVAL_MS) } {
                WAIT_OBJECT_0 => {
                    let mut transferred: u32 = 0;
                    let done = unsafe {
                        GetOverlappedResult(pipe.raw(), op.raw_ov_ptr(), &mut transferred, 0)
                    };
                    if done != 0 {
                        let _ = op.reclaim_immediate();
                        pipe.connected = true;
                        return Ok(true);
                    }
                    let last = unsafe { GetLastError() };
                    if is_still_in_flight(last) {
                        cancel_connect_op(pipe, op);
                        return Err(HostError::Io(io::Error::from_raw_os_error(last as i32)));
                    }
                    let _ = op.reclaim_immediate();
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
pub(crate) use windows_pipe::{
    WindowsNamedPipeListener, WindowsNamedPipeStream, connect_windows_pipe,
};
