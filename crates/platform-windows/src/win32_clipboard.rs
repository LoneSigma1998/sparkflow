//! Off-UI-thread Windows clipboard worker (`WindowsClipboardWorker` /
//! `ClipboardTickSender`), Win32 live clipboard reader (`WM_CLIPBOARDUPDATE`),
//! and focus-safe `paste_to_previous_app` implementation.
//!
//! Architecture & privacy boundary:
//! - On `WM_CLIPBOARDUPDATE`, the Win32 UI message thread ONLY performs an O(1)
//!   `GetClipboardSequenceNumber()` check, internal echo suppression, and a
//!   non-blocking [`ClipboardTickSender::try_notify`] enqueue into a bounded
//!   `sync_channel(4)`.
//! - All blocking Win32 clipboard and process inspection calls (`OpenClipboard`
//!   with bounded retry on transient contention, `GetClipboardData`,
//!   `GlobalLock`, `DragQueryFileW`, `OpenProcess`, `QueryFullProcessImageNameW`)
//!   run strictly off the UI thread on the dedicated
//!   `"sparkflow-windows-clipboard"` worker thread.
//! - Rejects and drops `ExcludeClipboardContentFromMonitorProcessing`,
//!   `Clipboard Viewer Ignore`, `CanIncludeInClipboardHistory != 1`, and copies
//!   originating from known password manager processes before invoking the sink.
//! - Suppresses self-echo when Sparkflow writes to the clipboard via
//!   [`paste_to_previous_app`] or copy commands.

use std::fmt;
#[cfg(any(windows, test))]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::types::{ClipboardEventSink, NativeClipboardEvent};

/// Bounded tick queue depth between `WM_CLIPBOARDUPDATE` on the UI thread and
/// the background clipboard worker thread.
pub(crate) const CLIPBOARD_TICK_CHANNEL_CAPACITY: usize = 4;
/// Dedicated OS thread name for off-UI-thread Windows clipboard capture.
pub(crate) const CLIPBOARD_WORKER_THREAD_NAME: &str = "sparkflow-windows-clipboard";
/// Default bounded wait used by [`WindowsClipboardWorker::shutdown`] and `Drop`
/// when [`WindowsClipboardWorker::shutdown_bounded`] was not called explicitly.
const CLIPBOARD_DROP_SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(100);

struct WorkerExitGuard {
    finished: Arc<(Mutex<bool>, Condvar)>,
}

impl Drop for WorkerExitGuard {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.finished;
        let mut done = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        *done = true;
        cvar.notify_all();
    }
}

/// Sentinel indicating no internal Sparkflow clipboard sequence has been
/// recorded yet (outside the `u32` range so `0` and `u32::MAX` are valid).
#[cfg(any(windows, test))]
const NO_INTERNAL_CLIPBOARD_SEQUENCE: u64 = u64::MAX;

/// Tracks the Win32 clipboard sequence number written by Sparkflow itself so
/// `WM_CLIPBOARDUPDATE` ignores internal paste/copy echoes.
#[cfg(any(windows, test))]
static LAST_INTERNAL_CLIPBOARD_SEQ: AtomicU64 = AtomicU64::new(NO_INTERNAL_CLIPBOARD_SEQUENCE);

/// Records the Win32 clipboard sequence number written by Sparkflow itself so
/// `WM_CLIPBOARDUPDATE` ignores internal paste echoes.
#[cfg(any(windows, test))]
pub(crate) fn record_internal_clipboard_sequence(seq: u32) {
    LAST_INTERNAL_CLIPBOARD_SEQ.store(u64::from(seq), Ordering::Release);
}

/// Returns `true` when `seq` matches the last clipboard sequence number written
/// by Sparkflow itself.
#[cfg(any(windows, test))]
#[must_use]
pub(crate) fn is_internal_clipboard_sequence(seq: u32) -> bool {
    LAST_INTERNAL_CLIPBOARD_SEQ.load(Ordering::Acquire) == u64::from(seq)
}

#[cfg(test)]
pub(crate) static INTERNAL_SEQ_TEST_LOCK: Mutex<()> = Mutex::new(());

#[cfg(test)]
pub(crate) fn reset_internal_clipboard_sequence() {
    LAST_INTERNAL_CLIPBOARD_SEQ.store(NO_INTERNAL_CLIPBOARD_SEQUENCE, Ordering::Release);
}

/// Outcome of attempting to enqueue a clipboard sequence tick from the Win32 UI
/// message thread without ever blocking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TickDispatch {
    /// Tick was placed into the bounded channel for the worker thread.
    Queued,
    /// Bounded channel was full (or sender lock momentarily contended); the
    /// latest sequence number was coalesced without blocking the UI thread.
    Coalesced,
    /// Worker has been shut down and no longer accepts ticks.
    Closed,
}

/// O(1), strictly non-blocking handle used by `WM_CLIPBOARDUPDATE` on the Win32
/// UI thread to notify [`WindowsClipboardWorker`] of clipboard sequence changes.
///
/// Holds an `Arc<Mutex<Option<SyncSender<u32>>>>` rather than a cloned
/// `SyncSender` directly so [`WindowsClipboardWorker::shutdown`] can drop the
/// sole channel sender synchronously on `Drop` even if a handle clone still
/// exists.
#[derive(Clone)]
pub struct ClipboardTickSender {
    sender_slot: Arc<Mutex<Option<SyncSender<u32>>>>,
    latest_sequence: Arc<AtomicU32>,
}

impl fmt::Debug for ClipboardTickSender {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClipboardTickSender")
            .field(
                "latest_sequence",
                &self.latest_sequence.load(Ordering::Relaxed),
            )
            .finish()
    }
}

impl ClipboardTickSender {
    /// Records `sequence` and attempts a non-blocking `try_send` to wake the
    /// background clipboard worker thread. Never blocks the calling UI thread.
    #[must_use]
    pub fn try_notify(&self, sequence: u32) -> TickDispatch {
        let Ok(guard) = self.sender_slot.try_lock() else {
            return TickDispatch::Coalesced;
        };
        let Some(tx) = guard.as_ref() else {
            return TickDispatch::Closed;
        };
        self.latest_sequence.store(sequence, Ordering::Release);
        match tx.try_send(sequence) {
            Ok(()) => TickDispatch::Queued,
            Err(TrySendError::Full(_)) => TickDispatch::Coalesced,
            Err(TrySendError::Disconnected(_)) => TickDispatch::Closed,
        }
    }
}

/// Dedicated background worker thread (`sparkflow-windows-clipboard`) that
/// coalesces `WM_CLIPBOARDUPDATE` sequence ticks, executes all Win32 clipboard
/// and process queries off the UI thread, filters concealed/transient/password
/// manager entries, and shuts down cleanly without deadlocking on `Drop`.
pub struct WindowsClipboardWorker {
    sender_slot: Arc<Mutex<Option<SyncSender<u32>>>>,
    latest_sequence: Arc<AtomicU32>,
    stop_flag: Arc<AtomicBool>,
    finished: Arc<(Mutex<bool>, Condvar)>,
    shutdown_attempted: bool,
    join_handle: Option<JoinHandle<()>>,
}

impl fmt::Debug for WindowsClipboardWorker {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WindowsClipboardWorker")
            .field("running", &self.join_handle.is_some())
            .field("stopped", &self.stop_flag.load(Ordering::Relaxed))
            .finish()
    }
}

impl WindowsClipboardWorker {
    /// Spawns the dedicated background clipboard worker thread using a custom
    /// capture function (used by cross-platform unit tests and native hooks).
    pub fn spawn<F>(mut capture: F, on_event: ClipboardEventSink) -> Result<Self, String>
    where
        F: FnMut(u32) -> Option<NativeClipboardEvent> + Send + 'static,
    {
        Self::spawn_with_stop(move |sequence, _stop_flag| capture(sequence), on_event)
    }

    fn spawn_with_stop<F>(capture: F, on_event: ClipboardEventSink) -> Result<Self, String>
    where
        F: FnMut(u32, &AtomicBool) -> Option<NativeClipboardEvent> + Send + 'static,
    {
        let (tx, rx) = mpsc::sync_channel::<u32>(CLIPBOARD_TICK_CHANNEL_CAPACITY);
        let sender_slot = Arc::new(Mutex::new(Some(tx)));
        let latest_sequence = Arc::new(AtomicU32::new(0));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let finished = Arc::new((Mutex::new(false), Condvar::new()));

        let worker_latest = Arc::clone(&latest_sequence);
        let worker_stop = Arc::clone(&stop_flag);
        let worker_finished = Arc::clone(&finished);

        let join_handle = thread::Builder::new()
            .name(CLIPBOARD_WORKER_THREAD_NAME.to_owned())
            .spawn(move || {
                // Declared first so `_exit_guard` drops last (after `capture`
                // and `on_event`), signaling completion even on panic unwind.
                let _exit_guard = WorkerExitGuard {
                    finished: worker_finished,
                };
                let mut capture = capture;
                let on_event = on_event;
                let mut last_processed: Option<u32> = None;
                while let Ok(_initial_seq) = rx.recv() {
                    if worker_stop.load(Ordering::Acquire) {
                        break;
                    }
                    // Drain any already-queued ticks so rapid bursts coalesce
                    // into a single capture of the latest sequence number.
                    while rx.try_recv().is_ok() {}
                    if worker_stop.load(Ordering::Acquire) {
                        break;
                    }
                    let effective_sequence = worker_latest.load(Ordering::Acquire);
                    if last_processed == Some(effective_sequence) {
                        continue;
                    }
                    last_processed = Some(effective_sequence);

                    if let Some(event) = capture(effective_sequence, &worker_stop)
                        && !event.should_ignore()
                        && !worker_stop.load(Ordering::Acquire)
                    {
                        on_event(event);
                    }
                }
            })
            .map_err(|error| format!("failed to spawn Windows clipboard worker thread: {error}"))?;

        Ok(Self {
            sender_slot,
            latest_sequence,
            stop_flag,
            finished,
            shutdown_attempted: false,
            join_handle: Some(join_handle),
        })
    }

    /// Returns a cheap, non-blocking [`ClipboardTickSender`] clone for the UI
    /// message loop.
    #[must_use]
    pub fn tick_sender(&self) -> ClipboardTickSender {
        ClipboardTickSender {
            sender_slot: Arc::clone(&self.sender_slot),
            latest_sequence: Arc::clone(&self.latest_sequence),
        }
    }

    /// Signals stop, synchronously drops the sole `SyncSender<u32>`, and waits
    /// up to `timeout` for the worker thread to finish before joining it.
    ///
    /// Returns `true` when the worker exited within `timeout` and was joined
    /// cleanly, or `false` promptly when `timeout` elapsed while an OS call was
    /// still blocked in kernel so UI teardown (`WM_DESTROY`) never stalls.
    pub fn shutdown_bounded(&mut self, timeout: Duration) -> bool {
        self.shutdown_attempted = true;
        self.stop_flag.store(true, Ordering::Release);
        {
            let mut guard = self
                .sender_slot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.take();
        }

        let Some(handle_ref) = self.join_handle.as_ref() else {
            let (lock, _) = &*self.finished;
            return *lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        };
        if handle_ref.thread().id() == thread::current().id() {
            let _ = self.join_handle.take();
            return false;
        }

        let (lock, cvar) = &*self.finished;
        let done = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let (done, _) = cvar
            .wait_timeout_while(done, timeout, |finished| !*finished)
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let is_finished = *done;
        drop(done);

        if is_finished {
            if let Some(handle) = self.join_handle.take() {
                let _ = handle.join();
            }
            true
        } else {
            false
        }
    }

    /// Signals stop, synchronously drops the sole `SyncSender<u32>`, and waits
    /// up to the default bounded timeout (`100ms`) to join the worker thread.
    pub fn shutdown(&mut self) {
        let _ = self.shutdown_bounded(CLIPBOARD_DROP_SHUTDOWN_TIMEOUT);
    }
}

impl Drop for WindowsClipboardWorker {
    fn drop(&mut self) {
        if !self.shutdown_attempted {
            let _ = self.shutdown_bounded(CLIPBOARD_DROP_SHUTDOWN_TIMEOUT);
        }
    }
}

#[cfg(windows)]
pub use native::paste_to_previous_app;
#[cfg(windows)]
pub(crate) use native::{record_previous_foreground, write_clipboard_unicode_text};

#[cfg(windows)]
mod native {
    use std::ptr::null_mut;
    use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{CloseHandle, GlobalFree, HANDLE, HWND};
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, EnumClipboardFormats, GetClipboardData,
        GetClipboardFormatNameW, GetClipboardSequenceNumber, IsClipboardFormatAvailable,
        OpenClipboard, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{
        GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP, SendInput, VK_CONTROL,
    };
    use windows_sys::Win32::UI::Shell::{DragQueryFileW, HDROP};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetForegroundWindow, GetWindowThreadProcessId, IsWindow, SetForegroundWindow,
    };

    use super::{
        WindowsClipboardWorker, is_internal_clipboard_sequence, record_internal_clipboard_sequence,
    };
    use crate::types::{
        ClipboardEventSink, MAX_CLIPBOARD_TEXT_BYTES, NativeClipboardEvent,
        is_password_manager_process, is_supported_media_file_path,
    };

    /// Standard Win32 clipboard format IDs (`WinUser.h`).
    const CF_UNICODETEXT: u32 = 13;
    const CF_HDROP: u32 = 15;
    /// Bound format enumeration so pathological clipboard owners cannot stall the worker.
    const MAX_ENUMERATED_FORMATS: usize = 256;
    /// Bounded off-UI-thread retry budget for transient `OpenClipboard` contention (up to 3 × 10ms).
    const CLIPBOARD_OPEN_MAX_RETRIES: usize = 3;
    const CLIPBOARD_OPEN_RETRY_DELAY: Duration = Duration::from_millis(10);
    /// Poll interval during `OpenClipboard` retry sleeps so shutdown aborts promptly.
    const CLIPBOARD_OPEN_RETRY_POLL_SLICE: Duration = Duration::from_millis(2);

    /// Tracks the last non-Sparkflow foreground `HWND` captured before showing the panel.
    static LAST_PREVIOUS_FOREGROUND: AtomicIsize = AtomicIsize::new(0);

    /// Records the previously active foreground window handle for safe focus
    /// restoration during hide / [`paste_to_previous_app`].
    pub(crate) fn record_previous_foreground(hwnd: HWND) {
        let raw = hwnd as isize;
        if raw != 0 {
            LAST_PREVIOUS_FOREGROUND.store(raw, Ordering::Release);
        }
    }

    /// Returns the most recently recorded non-Sparkflow foreground `HWND`, if any.
    #[must_use]
    fn last_previous_foreground() -> Option<HWND> {
        let raw = LAST_PREVIOUS_FOREGROUND.load(Ordering::Acquire);
        (raw != 0).then_some(raw as HWND)
    }

    impl WindowsClipboardWorker {
        /// Spawns the production Win32 clipboard worker thread that performs all
        /// `OpenClipboard` / `GetClipboardData` / `OpenProcess` reads off the
        /// Win32 UI message thread.
        pub(crate) fn spawn_native(on_event: ClipboardEventSink) -> Result<Self, String> {
            Self::spawn_with_stop(
                |tick_sequence, stop| {
                    if stop.load(Ordering::Acquire) || is_internal_clipboard_sequence(tick_sequence)
                    {
                        return None;
                    }
                    read_win32_clipboard_event_off_thread(stop)
                },
                on_event,
            )
        }
    }

    #[inline]
    fn stopped(stop: &AtomicBool) -> bool {
        stop.load(Ordering::Acquire)
    }

    struct ProcessHandle(HANDLE);
    impl Drop for ProcessHandle {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }

    fn sleep_interruptible(duration: Duration, stop: &AtomicBool) -> bool {
        let deadline = Instant::now() + duration;
        while !stopped(stop) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return !stopped(stop);
            }
            std::thread::sleep(remaining.min(CLIPBOARD_OPEN_RETRY_POLL_SLICE));
        }
        false
    }

    struct ClipboardLock;
    impl ClipboardLock {
        fn try_open() -> Option<Self> {
            (unsafe { OpenClipboard(null_mut()) } != 0).then_some(Self)
        }

        /// Attempts `OpenClipboard` with bounded backoff (up to 3 × 10ms in 2ms
        /// interruptible slices) for transient contention on the worker thread.
        fn open_clipboard_with_retry(stop: &AtomicBool) -> Option<Self> {
            for attempt in 0..=CLIPBOARD_OPEN_MAX_RETRIES {
                if stopped(stop) {
                    return None;
                }
                if let Some(lock) = Self::try_open() {
                    return Some(lock);
                }
                if attempt < CLIPBOARD_OPEN_MAX_RETRIES
                    && !sleep_interruptible(CLIPBOARD_OPEN_RETRY_DELAY, stop)
                {
                    return None;
                }
            }
            None
        }
    }
    impl Drop for ClipboardLock {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseClipboard();
            }
        }
    }

    /// Reads the current Win32 clipboard payload strictly on the background
    /// clipboard worker thread and returns a privacy-filtered
    /// [`NativeClipboardEvent`], or `None` if stopped, internal, concealed,
    /// transient, from a password manager, empty, or oversized.
    fn read_win32_clipboard_event_off_thread(stop: &AtomicBool) -> Option<NativeClipboardEvent> {
        if stopped(stop) {
            return None;
        }
        let seq = unsafe { GetClipboardSequenceNumber() };
        if is_internal_clipboard_sequence(seq) || stopped(stop) {
            return None;
        }

        let (source_app, source_bundle_id) = foreground_process_identity(stop)?;
        if stopped(stop)
            || is_password_manager_process(&source_app)
            || source_bundle_id
                .as_deref()
                .is_some_and(is_password_manager_process)
        {
            return None;
        }

        let _lock = ClipboardLock::open_clipboard_with_retry(stop)?;
        if stopped(stop) {
            return None;
        }
        let locked_seq = unsafe { GetClipboardSequenceNumber() };
        if is_internal_clipboard_sequence(locked_seq) || stopped(stop) {
            return None;
        }

        let (is_concealed, is_transient) = inspect_clipboard_sensitivity(stop)?;
        if is_concealed || is_transient || stopped(stop) {
            return None;
        }

        let text = read_clipboard_unicode_text(stop);
        if stopped(stop) {
            return None;
        }
        let media_path = read_clipboard_media_path(stop);
        if stopped(stop) || (text.is_none() && media_path.is_none()) {
            return None;
        }

        Some(NativeClipboardEvent {
            source_app,
            source_bundle_id,
            text,
            media_path,
            is_concealed: false,
            is_transient: false,
        })
    }

    /// Inspects registered Win32 clipboard formats for sensitivity/history opt-out flags.
    /// Returns `Some((is_concealed, is_transient))`, or `None` if stopped.
    fn inspect_clipboard_sensitivity(stop: &AtomicBool) -> Option<(bool, bool)> {
        let (mut is_concealed, mut is_transient, mut format) = (false, false, 0u32);
        let mut name_buf = [0u16; 256];

        for _ in 0..MAX_ENUMERATED_FORMATS {
            if stopped(stop) {
                return None;
            }
            format = unsafe { EnumClipboardFormats(format) };
            if format == 0 {
                break;
            }
            if format < 0xC000 {
                continue;
            }
            if stopped(stop) {
                return None;
            }
            let len = unsafe {
                GetClipboardFormatNameW(format, name_buf.as_mut_ptr(), name_buf.len() as i32)
            };
            if len <= 0 {
                continue;
            }
            let lower = String::from_utf16_lossy(&name_buf[..len as usize])
                .trim()
                .to_ascii_lowercase();
            match lower.as_str() {
                "excludeclipboardcontentfrommonitorprocessing"
                | "clipboard viewer ignore"
                | "org.nspasteboard.concealedtype"
                | "password"
                | "authenticationtoken" => is_concealed = true,
                "canincludeinclipboardhistory" => {
                    // Fail closed if the DWORD cannot be read or is != 1.
                    if stopped(stop) {
                        return None;
                    }
                    if read_clipboard_dword(format, stop) != Some(1) {
                        is_transient = true;
                    }
                }
                "org.nspasteboard.transienttype" | "org.nspasteboard.autogeneratedtype" => {
                    is_transient = true;
                }
                _ if lower.contains("concealedtype") => is_concealed = true,
                _ if lower.contains("transienttype") => is_transient = true,
                _ => {}
            }
        }

        (!stopped(stop)).then_some((is_concealed, is_transient))
    }

    fn read_clipboard_dword(format: u32, stop: &AtomicBool) -> Option<u32> {
        if stopped(stop) {
            return None;
        }
        let handle = unsafe { GetClipboardData(format) };
        if handle.is_null() || stopped(stop) {
            return None;
        }
        let size = unsafe { GlobalSize(handle) };
        if size < std::mem::size_of::<u32>() || stopped(stop) {
            return None;
        }
        let ptr = unsafe { GlobalLock(handle) };
        if ptr.is_null() {
            return None;
        }
        let value = unsafe { std::ptr::read_unaligned(ptr.cast::<u32>()) };
        unsafe {
            let _ = GlobalUnlock(handle);
        }
        Some(value)
    }

    fn read_clipboard_unicode_text(stop: &AtomicBool) -> Option<String> {
        if stopped(stop)
            || unsafe { IsClipboardFormatAvailable(CF_UNICODETEXT) } == 0
            || stopped(stop)
        {
            return None;
        }
        let handle = unsafe { GetClipboardData(CF_UNICODETEXT) };
        if handle.is_null() || stopped(stop) {
            return None;
        }
        let byte_size = unsafe { GlobalSize(handle) };
        if byte_size < std::mem::size_of::<u16>() || stopped(stop) {
            return None;
        }
        let ptr = unsafe { GlobalLock(handle) } as *const u16;
        if ptr.is_null() {
            return None;
        }
        let max_units = (MAX_CLIPBOARD_TEXT_BYTES / 2).min(byte_size / std::mem::size_of::<u16>());
        let mut len = 0usize;
        while len < max_units && unsafe { *ptr.add(len) } != 0 {
            len += 1;
        }
        let text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(ptr, len) });
        unsafe {
            let _ = GlobalUnlock(handle);
        }
        (!text.is_empty() && text.len() <= MAX_CLIPBOARD_TEXT_BYTES).then_some(text)
    }

    fn read_clipboard_media_path(stop: &AtomicBool) -> Option<String> {
        if stopped(stop) || unsafe { IsClipboardFormatAvailable(CF_HDROP) } == 0 || stopped(stop) {
            return None;
        }
        let handle = unsafe { GetClipboardData(CF_HDROP) };
        if handle.is_null() || stopped(stop) {
            return None;
        }
        let hdrop = handle as HDROP;
        if unsafe { DragQueryFileW(hdrop, u32::MAX, null_mut(), 0) } == 0 || stopped(stop) {
            return None;
        }
        let needed = unsafe { DragQueryFileW(hdrop, 0, null_mut(), 0) };
        if needed == 0 || needed > 4096 || stopped(stop) {
            return None;
        }
        let mut buf = vec![0u16; (needed as usize) + 1];
        let written = unsafe { DragQueryFileW(hdrop, 0, buf.as_mut_ptr(), buf.len() as u32) };
        if written == 0 || stopped(stop) {
            return None;
        }
        let path = String::from_utf16_lossy(&buf[..written as usize]);
        is_supported_media_file_path(&path).then_some(path)
    }

    fn foreground_process_identity(stop: &AtomicBool) -> Option<(String, Option<String>)> {
        if stopped(stop) {
            return None;
        }
        let fg = unsafe { GetForegroundWindow() };
        if fg.is_null() {
            return Some(("Unknown".to_owned(), None));
        }
        if stopped(stop) {
            return None;
        }
        let mut pid = 0u32;
        unsafe {
            let _ = GetWindowThreadProcessId(fg, &mut pid);
        }
        if pid == 0 {
            return Some(("Unknown".to_owned(), None));
        }
        if stopped(stop) {
            return None;
        }
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return Some(("Unknown".to_owned(), None));
        }
        let _guard = ProcessHandle(handle);
        if stopped(stop) {
            return None;
        }
        let mut path_buf = vec![0u16; 1024];
        let mut size = path_buf.len() as u32;
        let ok = unsafe {
            QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, path_buf.as_mut_ptr(), &mut size)
        };
        if stopped(stop) {
            return None;
        }
        if ok == 0 || size == 0 {
            return Some(("Unknown".to_owned(), None));
        }
        let full_path = String::from_utf16_lossy(&path_buf[..size as usize]);
        let exe_name = full_path
            .rsplit(['\\', '/'])
            .next()
            .filter(|name| !name.is_empty())
            .unwrap_or("Unknown")
            .to_owned();
        Some((exe_name, Some(full_path)))
    }

    /// Writes `text` to the Windows clipboard as `CF_UNICODETEXT` (without pasting).
    pub(crate) fn write_clipboard_unicode_text(text: &str) -> Result<(), String> {
        let mut utf16: Vec<u16> = text.encode_utf16().collect();
        utf16.push(0);
        let byte_len = utf16
            .len()
            .checked_mul(std::mem::size_of::<u16>())
            .ok_or_else(|| "clipboard text length overflow".to_owned())?;

        let hmem = unsafe { GlobalAlloc(GMEM_MOVEABLE, byte_len) };
        if hmem.is_null() {
            return Err("GlobalAlloc failed for clipboard text".to_owned());
        }
        let locked = unsafe { GlobalLock(hmem) } as *mut u16;
        if locked.is_null() {
            unsafe {
                let _ = GlobalFree(hmem);
            }
            return Err("GlobalLock failed for clipboard text".to_owned());
        }
        unsafe {
            std::ptr::copy_nonoverlapping(utf16.as_ptr(), locked, utf16.len());
            let _ = GlobalUnlock(hmem);
        }

        let Some(_lock) = ClipboardLock::try_open() else {
            unsafe {
                let _ = GlobalFree(hmem);
            }
            return Err("OpenClipboard failed".to_owned());
        };
        if unsafe { EmptyClipboard() } == 0 {
            unsafe {
                let _ = GlobalFree(hmem);
            }
            return Err("EmptyClipboard failed".to_owned());
        }
        let placed = unsafe { SetClipboardData(CF_UNICODETEXT, hmem) };
        if placed.is_null() {
            unsafe {
                let _ = GlobalFree(hmem);
            }
            return Err("SetClipboardData(CF_UNICODETEXT) failed".to_owned());
        }
        // Ownership of `hmem` now belongs to Windows; record sequence number to prevent self-echo.
        record_internal_clipboard_sequence(unsafe { GetClipboardSequenceNumber() });
        Ok(())
    }

    /// Writes `text` to the Windows clipboard (`CF_UNICODETEXT`), restores focus to
    /// the previously active foreground window (`SetForegroundWindow`), and
    /// synthesizes `Ctrl+V` via `SendInput`.
    pub fn paste_to_previous_app(text: &str) -> Result<(), String> {
        write_clipboard_unicode_text(text)?;

        if let Some(previous) = last_previous_foreground()
            && !previous.is_null()
            && unsafe { IsWindow(previous) } != 0
        {
            unsafe {
                let _ = SetForegroundWindow(previous);
            }
        }

        let inputs = [
            key_input(VK_CONTROL, 0),
            key_input(u16::from(b'V'), 0),
            key_input(u16::from(b'V'), KEYEVENTF_KEYUP),
            key_input(VK_CONTROL, KEYEVENTF_KEYUP),
        ];
        let sent = unsafe {
            SendInput(
                inputs.len() as u32,
                inputs.as_ptr(),
                std::mem::size_of::<INPUT>() as i32,
            )
        };
        if sent != inputs.len() as u32 {
            return Err(format!(
                "SendInput delivered {sent} of {} Ctrl+V events",
                inputs.len()
            ));
        }
        Ok(())
    }

    const fn key_input(vk: u16, flags: u32) -> INPUT {
        INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: vk,
                    wScan: 0,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use std::thread::ThreadId;
    use std::time::Instant;

    use super::*;
    use crate::types::{MAX_CLIPBOARD_TEXT_BYTES, build_clipboard_event};

    #[test]
    fn burst_ticks_coalesce_without_blocking_when_worker_is_slow() {
        let entered_first = Arc::new((Mutex::new(false), Condvar::new()));
        let release_first = Arc::new((Mutex::new(false), Condvar::new()));
        let captured_sequences = Arc::new(Mutex::new(Vec::<u32>::new()));
        let (event_tx, event_rx) = mpsc::channel::<NativeClipboardEvent>();

        let entered_for_worker = Arc::clone(&entered_first);
        let release_for_worker = Arc::clone(&release_first);
        let seqs_for_worker = Arc::clone(&captured_sequences);

        let worker = WindowsClipboardWorker::spawn(
            move |seq| {
                seqs_for_worker.lock().expect("lock").push(seq);
                if seq == 1 {
                    let (lock, cvar) = &*entered_for_worker;
                    *lock.lock().expect("lock") = true;
                    cvar.notify_all();

                    // Simulate slow / delayed Win32 clipboard rendering while the UI
                    // thread continues receiving burst WM_CLIPBOARDUPDATE messages.
                    let (gate_lock, gate_cvar) = &*release_for_worker;
                    let mut released = gate_lock.lock().expect("lock");
                    while !*released {
                        released = gate_cvar.wait(released).expect("wait");
                    }
                }
                Some(build_clipboard_event(
                    "Code.exe",
                    Some(r"C:\Program Files\Microsoft VS Code\Code.exe".to_owned()),
                    &["CF_UNICODETEXT"],
                    Some(format!("clip-{seq}")),
                    None,
                ))
            },
            Arc::new(move |event| {
                let _ = event_tx.send(event);
            }),
        )
        .expect("spawn Windows clipboard worker");

        let sender = worker.tick_sender();
        assert_eq!(sender.try_notify(1), TickDispatch::Queued);

        // Wait until the worker is actively blocked inside tick 1.
        {
            let (lock, cvar) = &*entered_first;
            let mut entered = lock.lock().expect("lock");
            while !*entered {
                let (guard, timeout) = cvar
                    .wait_timeout(entered, Duration::from_secs(2))
                    .expect("wait");
                assert!(!timeout.timed_out(), "worker did not start first tick");
                entered = guard;
            }
        }

        // Burst 20 ticks while the worker is stalled; every try_notify MUST be O(1)
        // and non-blocking (< 5ms total for the entire burst).
        let burst_started = Instant::now();
        let mut queued = 0usize;
        let mut coalesced = 0usize;
        for seq in 2..=21u32 {
            match sender.try_notify(seq) {
                TickDispatch::Queued => queued += 1,
                TickDispatch::Coalesced => coalesced += 1,
                TickDispatch::Closed => panic!("worker closed unexpectedly"),
            }
        }
        let burst_elapsed = burst_started.elapsed();
        assert!(
            burst_elapsed < Duration::from_millis(5),
            "try_notify burst blocked caller thread for {burst_elapsed:?}"
        );
        assert_eq!(queued, CLIPBOARD_TICK_CHANNEL_CAPACITY);
        assert_eq!(coalesced, 20 - CLIPBOARD_TICK_CHANNEL_CAPACITY);

        // Release tick 1 and verify burst ticks coalesced to the latest sequence (21).
        {
            let (lock, cvar) = &*release_first;
            *lock.lock().expect("lock") = true;
            cvar.notify_all();
        }

        let first = event_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("first event");
        let second = event_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("coalesced latest event");
        assert_eq!(first.text.as_deref(), Some("clip-1"));
        assert_eq!(second.text.as_deref(), Some("clip-21"));
        assert!(event_rx.recv_timeout(Duration::from_millis(80)).is_err());

        drop(worker);
        assert_eq!(*captured_sequences.lock().expect("lock"), vec![1, 21]);
    }

    #[test]
    fn capture_and_sink_callback_execute_strictly_off_caller_thread() {
        let caller_id = thread::current().id();
        let (capture_info_tx, capture_info_rx) = mpsc::channel::<(ThreadId, Option<String>)>();
        let (callback_id_tx, callback_id_rx) = mpsc::channel::<ThreadId>();

        let worker = WindowsClipboardWorker::spawn(
            move |seq| {
                let current = thread::current();
                let _ = capture_info_tx.send((current.id(), current.name().map(str::to_owned)));
                Some(build_clipboard_event(
                    "notepad.exe",
                    Some(r"C:\Windows\System32\notepad.exe".to_owned()),
                    &["CF_UNICODETEXT"],
                    Some(format!("off-ui-{seq}")),
                    None,
                ))
            },
            Arc::new(move |_event| {
                let _ = callback_id_tx.send(thread::current().id());
            }),
        )
        .expect("spawn Windows clipboard worker");

        let sender = worker.tick_sender();
        assert_eq!(sender.try_notify(7), TickDispatch::Queued);

        let (capture_id, thread_name) = capture_info_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("capture ran on worker thread");
        let callback_id = callback_id_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("callback ran on worker thread");

        assert_ne!(capture_id, caller_id);
        assert_ne!(callback_id, caller_id);
        assert_eq!(capture_id, callback_id);
        assert_eq!(thread_name.as_deref(), Some(CLIPBOARD_WORKER_THREAD_NAME));
    }

    #[test]
    fn privacy_concealed_transient_and_password_manager_entries_are_dropped() {
        let (processed_tx, processed_rx) = mpsc::channel::<u32>();
        let (delivered_tx, delivered_rx) = mpsc::channel::<()>();
        let emitted = Arc::new(Mutex::new(Vec::<NativeClipboardEvent>::new()));
        let emitted_for_sink = Arc::clone(&emitted);

        let worker = WindowsClipboardWorker::spawn(
            move |seq| {
                let event = match seq {
                    1 => build_clipboard_event(
                        "notepad.exe",
                        None,
                        &[
                            "CF_UNICODETEXT",
                            "ExcludeClipboardContentFromMonitorProcessing",
                        ],
                        Some("excluded-secret".to_owned()),
                        None,
                    ),
                    2 => build_clipboard_event(
                        "notepad.exe",
                        None,
                        &["CF_UNICODETEXT", "Clipboard Viewer Ignore"],
                        Some("ignored-secret".to_owned()),
                        None,
                    ),
                    3 => build_clipboard_event(
                        "WindowsTerminal.exe",
                        None,
                        &["CF_UNICODETEXT", "CanIncludeInClipboardHistory"],
                        Some("transient-snippet".to_owned()),
                        None,
                    ),
                    4 => build_clipboard_event(
                        "1Password.exe",
                        Some(r"C:\Program Files\1Password\1Password.exe".to_owned()),
                        &["CF_UNICODETEXT"],
                        Some("vault-password".to_owned()),
                        None,
                    ),
                    5 => build_clipboard_event(
                        "Bitwarden.exe",
                        Some(r"C:\Program Files\Bitwarden\Bitwarden.exe".to_owned()),
                        &["CF_UNICODETEXT"],
                        Some("bitwarden-secret".to_owned()),
                        None,
                    ),
                    6 => build_clipboard_event(
                        "notepad.exe",
                        None,
                        &["CF_UNICODETEXT"],
                        Some("x".repeat(MAX_CLIPBOARD_TEXT_BYTES + 1)),
                        None,
                    ),
                    7 => build_clipboard_event(
                        "Code.exe",
                        Some(r"C:\Program Files\Microsoft VS Code\Code.exe".to_owned()),
                        &["CF_UNICODETEXT"],
                        Some("https://sparkflow.dev".to_owned()),
                        None,
                    ),
                    _ => unreachable!("unexpected sequence {seq}"),
                };
                let _ = processed_tx.send(seq);
                Some(event)
            },
            Arc::new(move |event| {
                emitted_for_sink.lock().expect("lock").push(event);
                let _ = delivered_tx.send(());
            }),
        )
        .expect("spawn Windows clipboard worker");

        let sender = worker.tick_sender();
        // Process ticks sequentially so every sensitive entry is actively evaluated
        // and dropped rather than skipped via burst coalescing.
        for seq in 1..=7u32 {
            assert_eq!(sender.try_notify(seq), TickDispatch::Queued);
            let done = processed_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("worker processed tick");
            assert_eq!(done, seq);
        }
        delivered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("worker delivered non-sensitive seq 7");

        // Joining on drop guarantees all callback deliveries have completed.
        drop(worker);

        let delivered = emitted.lock().expect("lock");
        assert_eq!(delivered.len(), 1);
        assert_eq!(delivered[0].source_app, "Code.exe");
        assert_eq!(delivered[0].text.as_deref(), Some("https://sparkflow.dev"));
        assert!(!delivered[0].is_concealed);
        assert!(!delivered[0].is_transient);
    }

    #[test]
    fn worker_shuts_down_cleanly_on_drop_even_with_live_sender_clone() {
        struct ExitGuard(Arc<AtomicBool>);
        impl Drop for ExitGuard {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        let worker_exited = Arc::new(AtomicBool::new(false));
        let guard = ExitGuard(Arc::clone(&worker_exited));
        let (event_tx, event_rx) = mpsc::channel::<NativeClipboardEvent>();

        let worker = WindowsClipboardWorker::spawn(
            move |seq| {
                let _keep_alive = &guard;
                Some(build_clipboard_event(
                    "WindowsTerminal.exe",
                    None,
                    &["CF_UNICODETEXT"],
                    Some(format!("tick-{seq}")),
                    None,
                ))
            },
            Arc::new(move |event| {
                let _ = event_tx.send(event);
            }),
        )
        .expect("spawn Windows clipboard worker");

        let sender = worker.tick_sender();
        assert_eq!(sender.try_notify(1), TickDispatch::Queued);
        let event = event_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("event delivered before shutdown");
        assert_eq!(event.text.as_deref(), Some("tick-1"));
        assert!(!worker_exited.load(Ordering::Acquire));

        let drop_started = Instant::now();
        drop(worker);
        assert!(
            drop_started.elapsed() < Duration::from_secs(2),
            "worker drop hung during shutdown"
        );
        assert!(worker_exited.load(Ordering::Acquire));
        assert_eq!(sender.try_notify(2), TickDispatch::Closed);
    }

    #[test]
    fn internal_clipboard_sequence_suppression_covers_full_u32_range() {
        let _seq_guard = INTERNAL_SEQ_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        reset_internal_clipboard_sequence();
        assert!(!is_internal_clipboard_sequence(0));
        assert!(!is_internal_clipboard_sequence(u32::MAX));

        for seq in [0u32, 42, u32::MAX] {
            record_internal_clipboard_sequence(seq);
            assert!(is_internal_clipboard_sequence(seq));
            assert!(!is_internal_clipboard_sequence(seq.wrapping_add(1)));
        }

        reset_internal_clipboard_sequence();
        assert!(!is_internal_clipboard_sequence(u32::MAX));
    }

    #[test]
    fn shutdown_bounded_returns_promptly_when_capture_is_stalled() {
        let entered = Arc::new((Mutex::new(false), Condvar::new()));
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let saw_stop = Arc::new(AtomicBool::new(false));
        let sink_called = Arc::new(AtomicBool::new(false));

        let (entered_w, release_w) = (Arc::clone(&entered), Arc::clone(&release));
        let (saw_stop_w, sink_called_cb) = (Arc::clone(&saw_stop), Arc::clone(&sink_called));
        let mut stalled_worker = WindowsClipboardWorker::spawn_with_stop(
            move |seq, stop| {
                *entered_w.0.lock().expect("lock") = true;
                entered_w.1.notify_all();
                let released = release_w.0.lock().expect("lock");
                let _ = release_w
                    .1
                    .wait_timeout_while(released, Duration::from_millis(500), |done| !*done)
                    .expect("wait");
                saw_stop_w.store(stop.load(Ordering::Acquire), Ordering::Release);
                Some(build_clipboard_event(
                    "notepad.exe",
                    None,
                    &["CF_UNICODETEXT"],
                    Some(format!("stalled-{seq}")),
                    None,
                ))
            },
            Arc::new(move |_| sink_called_cb.store(true, Ordering::Release)),
        )
        .expect("spawn stalled worker");

        let sender = stalled_worker.tick_sender();
        assert_eq!(sender.try_notify(1), TickDispatch::Queued);
        let (guard, timeout) = entered
            .1
            .wait_timeout_while(
                entered.0.lock().expect("lock"),
                Duration::from_secs(2),
                |started| !*started,
            )
            .expect("wait");
        assert!(
            !timeout.timed_out() && *guard,
            "worker never entered capture"
        );
        drop(guard);

        let started = Instant::now();
        assert!(!stalled_worker.shutdown_bounded(Duration::from_millis(40)));
        assert!(started.elapsed() < Duration::from_millis(100));
        assert_eq!(sender.try_notify(2), TickDispatch::Closed);

        *release.0.lock().expect("lock") = true;
        release.1.notify_all();
        assert!(stalled_worker.shutdown_bounded(Duration::from_secs(2)));
        assert!(saw_stop.load(Ordering::Acquire));
        assert!(!sink_called.load(Ordering::Acquire));

        let (normal_tx, normal_rx) = mpsc::channel::<NativeClipboardEvent>();
        let mut normal_worker = WindowsClipboardWorker::spawn(
            move |seq| {
                Some(build_clipboard_event(
                    "Code.exe",
                    None,
                    &["CF_UNICODETEXT"],
                    Some(format!("normal-{seq}")),
                    None,
                ))
            },
            Arc::new(move |event| {
                let _ = normal_tx.send(event);
            }),
        )
        .expect("spawn normal worker");
        let normal_sender = normal_worker.tick_sender();
        assert_eq!(normal_sender.try_notify(1), TickDispatch::Queued);
        assert_eq!(
            normal_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("event")
                .text
                .as_deref(),
            Some("normal-1")
        );
        assert!(normal_worker.shutdown_bounded(Duration::from_millis(100)));
        assert_eq!(normal_sender.try_notify(2), TickDispatch::Closed);
    }
}
