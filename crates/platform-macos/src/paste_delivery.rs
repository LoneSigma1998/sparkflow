//! Focus-safe macOS paste-to-frontmost delivery with Accessibility trust
//! checking and verified frontmost PID matching before posting `⌘V`.
//!
//! Safety invariants:
//! 1. Always write the payload to `NSPasteboard` first.
//! 2. Check `AXIsProcessTrusted()`; if untrusted, return
//!    [`PasteDeliveryOutcome::CopiedOnlyNeedsAccessibility`] without sending
//!    any synthetic keystroke.
//! 3. Reactivate the recorded previous application PID and verify that
//!    `NSWorkspace::sharedWorkspace().frontmostApplication().processIdentifier()`
//!    matches `target_pid` (using a short bounded poll on a **background**
//!    thread — NEVER sleeping on the AppKit UI thread).
//! 4. Post synthetic `⌘V` via CoreGraphics ONLY when Accessibility is trusted
//!    AND the frontmost PID matches `target_pid`; otherwise return
//!    [`PasteDeliveryOutcome::CopiedOnlyForegroundLost`] with zero keystroke.

#[cfg(any(target_os = "macos", test))]
use std::time::Duration;

#[cfg(target_os = "macos")]
use crate::clipboard_monitor::{last_previous_app_pid, record_internal_change_count};

/// Bounded number of foreground-verification polls on the background thread.
#[cfg(any(target_os = "macos", test))]
const FOREGROUND_POLL_ATTEMPTS: usize = 25;
/// Interval between foreground PID checks on the background thread (25 * 10ms = 250ms).
#[cfg(target_os = "macos")]
const FOREGROUND_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Result of attempting to deliver clipboard text to the previously frontmost
/// macOS application.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasteDeliveryOutcome {
    /// Text was written to the pasteboard, Accessibility trust was verified,
    /// the target application regained foreground focus, and `⌘V` was posted.
    Pasted,
    /// Text was written to the pasteboard, but the process lacks macOS
    /// Accessibility permission (`AXIsProcessTrusted() == false`); no keystroke
    /// was synthesized.
    CopiedOnlyNeedsAccessibility,
    /// Text was written to the pasteboard, but no valid previous app regained
    /// frontmost focus within the bounded window; no keystroke was synthesized.
    CopiedOnlyForegroundLost,
}

/// Returns `true` when the current macOS process is trusted by Accessibility
/// (`AXIsProcessTrusted()`), allowing synthetic `⌘V` paste delivery.
///
/// Always returns `false` on non-macOS targets.
#[must_use]
pub fn is_accessibility_trusted() -> bool {
    #[cfg(target_os = "macos")]
    {
        native::is_accessibility_trusted()
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

/// Pure decision helper mapping `(ax_trusted, target_pid, frontmost_pid)` to a
/// [`PasteDeliveryOutcome`].
#[must_use]
pub const fn decide_paste_delivery(
    ax_trusted: bool,
    target_pid: Option<i32>,
    frontmost_pid: Option<i32>,
) -> PasteDeliveryOutcome {
    if !ax_trusted {
        return PasteDeliveryOutcome::CopiedOnlyNeedsAccessibility;
    }
    match (target_pid, frontmost_pid) {
        (Some(target), Some(frontmost)) if target > 0 && target == frontmost => {
            PasteDeliveryOutcome::Pasted
        }
        _ => PasteDeliveryOutcome::CopiedOnlyForegroundLost,
    }
}

/// Pure, injectable paste-delivery state machine used by both native macOS
/// delivery and cross-platform unit tests.
#[cfg(any(target_os = "macos", test))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_paste_delivery_state_machine<
    FWrite,
    FTrust,
    FActivate,
    FFrontmost,
    FSleep,
    FSendCmdV,
>(
    text: &str,
    target_pid: Option<i32>,
    max_poll_attempts: usize,
    poll_interval: Duration,
    mut write_pasteboard: FWrite,
    mut is_trusted: FTrust,
    mut activate_target: FActivate,
    mut current_frontmost_pid: FFrontmost,
    mut sleep_step: FSleep,
    mut send_cmd_v: FSendCmdV,
) -> Result<PasteDeliveryOutcome, String>
where
    FWrite: FnMut(&str) -> Result<(), String>,
    FTrust: FnMut() -> bool,
    FActivate: FnMut(i32),
    FFrontmost: FnMut() -> Option<i32>,
    FSleep: FnMut(Duration),
    FSendCmdV: FnMut() -> Result<(), String>,
{
    write_pasteboard(text)?;

    if !is_trusted() {
        return Ok(PasteDeliveryOutcome::CopiedOnlyNeedsAccessibility);
    }

    let Some(pid) = target_pid.filter(|&pid| pid > 0) else {
        return Ok(PasteDeliveryOutcome::CopiedOnlyForegroundLost);
    };

    activate_target(pid);

    let attempts = max_poll_attempts.max(1);
    for attempt in 0..attempts {
        let frontmost = current_frontmost_pid();
        if decide_paste_delivery(true, Some(pid), frontmost) == PasteDeliveryOutcome::Pasted {
            send_cmd_v()?;
            return Ok(PasteDeliveryOutcome::Pasted);
        }
        if attempt + 1 < attempts {
            sleep_step(poll_interval);
        }
    }

    Ok(PasteDeliveryOutcome::CopiedOnlyForegroundLost)
}

/// Writes `text` to the macOS general `NSPasteboard`, hides any visible
/// Sparkflow panel, reactivates the previous app, and — if Accessibility is
/// trusted and the target app verifies as frontmost on a background thread —
/// synthesizes `⌘V` via CoreGraphics without ever blocking the AppKit UI thread.
#[cfg(target_os = "macos")]
pub fn paste_to_previous_app(text: &str) -> Result<(), String> {
    write_pasteboard_only(text)?;
    if !native::is_accessibility_trusted() {
        return Ok(());
    }
    let Some(pid) = last_previous_app_pid().filter(|&pid| pid > 0) else {
        return Ok(());
    };
    hide_panel_and_activate_app_pid(pid);
    if native::frontmost_app_pid() == Some(pid) {
        let _ = native::post_synthetic_cmd_v();
        return Ok(());
    }
    // Offload bounded foreground verification + synthetic ⌘V to a short-lived
    // background thread so the AppKit UI thread NEVER sleeps or blocks.
    let _ = std::thread::Builder::new()
        .name("sparkflow-paste-delivery".to_owned())
        .spawn(move || {
            let _ = verify_foreground_and_paste(pid, FOREGROUND_POLL_ATTEMPTS);
        });
    Ok(())
}

/// Writes `text` to `NSPasteboard` and delivers `⌘V` to the previously active
/// macOS application, returning a precise [`PasteDeliveryOutcome`].
///
/// When called off the AppKit main thread, performs a bounded 250 ms foreground
/// verification poll before posting `⌘V`. When called on the AppKit main
/// thread, NEVER sleeps: it checks immediate frontmost focus and returns
/// [`PasteDeliveryOutcome::CopiedOnlyForegroundLost`] if the target app has not
/// yet regained foreground focus (use [`paste_to_previous_app_async`] to receive
/// the verified outcome asynchronously from a background thread).
#[cfg(target_os = "macos")]
pub fn paste_to_previous_app_detailed(text: &str) -> Result<PasteDeliveryOutcome, String> {
    let on_main_thread = objc2::MainThreadMarker::new().is_some();
    let attempts = if on_main_thread {
        1
    } else {
        FOREGROUND_POLL_ATTEMPTS
    };
    run_paste_delivery_state_machine(
        text,
        last_previous_app_pid(),
        attempts,
        FOREGROUND_POLL_INTERVAL,
        write_pasteboard_only,
        native::is_accessibility_trusted,
        hide_panel_and_activate_app_pid,
        native::frontmost_app_pid,
        std::thread::sleep,
        native::post_synthetic_cmd_v,
    )
}

/// Injectable helper implementing [`paste_to_previous_app_async`] while
/// guaranteeing `on_complete` is invoked **exactly once** even if spawning the
/// background delivery thread fails.
#[cfg(any(target_os = "macos", test))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn paste_to_previous_app_async_with_spawner<
    FWrite,
    FTrust,
    FLastPid,
    FActivate,
    FVerify,
    FSpawn,
    FComplete,
>(
    text: &str,
    write_pasteboard: FWrite,
    is_trusted: FTrust,
    last_pid: FLastPid,
    activate_target: FActivate,
    verify_and_paste: FVerify,
    spawn_worker: FSpawn,
    on_complete: FComplete,
) where
    FWrite: FnOnce(&str) -> Result<(), String>,
    FTrust: FnOnce() -> bool,
    FLastPid: FnOnce() -> Option<i32>,
    FActivate: FnOnce(i32),
    FVerify: FnOnce(i32) -> Result<PasteDeliveryOutcome, String> + Send + 'static,
    FSpawn: FnOnce(Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()>,
    FComplete: FnOnce(Result<PasteDeliveryOutcome, String>) + Send + 'static,
{
    if let Err(error) = write_pasteboard(text) {
        on_complete(Err(error));
        return;
    }
    if !is_trusted() {
        on_complete(Ok(PasteDeliveryOutcome::CopiedOnlyNeedsAccessibility));
        return;
    }
    let Some(pid) = last_pid().filter(|&pid| pid > 0) else {
        on_complete(Ok(PasteDeliveryOutcome::CopiedOnlyForegroundLost));
        return;
    };
    activate_target(pid);

    let callback_slot = std::sync::Arc::new(std::sync::Mutex::new(Some(on_complete)));
    let worker_slot = std::sync::Arc::clone(&callback_slot);
    let spawn = spawn_worker(Box::new(move || {
        let outcome = verify_and_paste(pid);
        if let Some(cb) = worker_slot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            cb(outcome);
        }
    }));
    if let Err(err) = spawn {
        eprintln!("sparkflow-platform-macos: failed to spawn paste delivery thread: {err}");
        if let Some(cb) = callback_slot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            cb(Err(format!("failed to spawn paste delivery thread: {err}")));
        }
    }
}

/// Non-blocking UI-safe variant that writes `NSPasteboard`, verifies
/// Accessibility trust and target PID before hiding the panel or activating the
/// previous app, then runs bounded foreground verification + `⌘V` on a
/// background thread and reports the verified [`PasteDeliveryOutcome`] to
/// `on_complete`.
#[cfg(target_os = "macos")]
pub fn paste_to_previous_app_async<F>(text: &str, on_complete: F)
where
    F: FnOnce(Result<PasteDeliveryOutcome, String>) + Send + 'static,
{
    paste_to_previous_app_async_with_spawner(
        text,
        write_pasteboard_only,
        native::is_accessibility_trusted,
        last_previous_app_pid,
        hide_panel_and_activate_app_pid,
        |pid| verify_foreground_and_paste(pid, FOREGROUND_POLL_ATTEMPTS),
        |task| {
            std::thread::Builder::new()
                .name("sparkflow-paste-delivery".to_owned())
                .spawn(task)
                .map(|_| ())
        },
        on_complete,
    );
}

#[cfg(target_os = "macos")]
fn write_pasteboard_only(text: &str) -> Result<(), String> {
    use objc2_app_kit::{NSPasteboard, NSPasteboardTypeString};
    use objc2_foundation::NSString;

    let pasteboard = NSPasteboard::generalPasteboard();
    pasteboard.clearContents();
    // SAFETY: `NSPasteboardTypeString` is a static AppKit pasteboard type constant.
    let string_type = unsafe { NSPasteboardTypeString };
    if !pasteboard.setString_forType(&NSString::from_str(text), string_type) {
        return Err("failed to write text to macOS general pasteboard".to_owned());
    }
    record_internal_change_count(pasteboard.changeCount());
    Ok(())
}

#[cfg(target_os = "macos")]
fn hide_panel_and_activate_app_pid(pid: i32) {
    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSApplication, NSApplicationActivationOptions, NSRunningApplication};

    if let Some(mtm) = MainThreadMarker::new() {
        let app = NSApplication::sharedApplication(mtm);
        if let Some(window) = app.keyWindow() {
            window.orderOut(None);
        }
    }
    if let Some(previous) = NSRunningApplication::runningApplicationWithProcessIdentifier(pid) {
        #[allow(deprecated)]
        let _ =
            previous.activateWithOptions(NSApplicationActivationOptions::ActivateIgnoringOtherApps);
    }
}

#[cfg(target_os = "macos")]
fn verify_foreground_and_paste(
    target_pid: i32,
    attempts: usize,
) -> Result<PasteDeliveryOutcome, String> {
    let attempts = attempts.max(1);
    for attempt in 0..attempts {
        if decide_paste_delivery(true, Some(target_pid), native::frontmost_app_pid())
            == PasteDeliveryOutcome::Pasted
        {
            native::post_synthetic_cmd_v()?;
            return Ok(PasteDeliveryOutcome::Pasted);
        }
        if attempt + 1 < attempts {
            std::thread::sleep(FOREGROUND_POLL_INTERVAL);
        }
    }
    Ok(PasteDeliveryOutcome::CopiedOnlyForegroundLost)
}

/// Non-macOS compatibility stub for [`paste_to_previous_app`].
#[cfg(not(target_os = "macos"))]
pub fn paste_to_previous_app(_text: &str) -> Result<(), String> {
    Err("paste_to_previous_app is only supported on macOS".to_owned())
}

/// Non-macOS compatibility stub for [`paste_to_previous_app_detailed`].
#[cfg(not(target_os = "macos"))]
pub fn paste_to_previous_app_detailed(_text: &str) -> Result<PasteDeliveryOutcome, String> {
    Err("paste_to_previous_app_detailed is only supported on macOS".to_owned())
}

#[cfg(target_os = "macos")]
mod native {
    use std::ffi::c_void;
    use std::ptr::null;

    use objc2::rc::autoreleasepool;
    use objc2_app_kit::NSWorkspace;

    use crate::shortcuts::KEY_CODE_V;

    /// CoreGraphics `kCGEventFlagMaskCommand` (`1 << 20`).
    const CG_EVENT_FLAG_MASK_COMMAND: u64 = 0x0010_0000;
    /// CoreGraphics `kCGHIDEventTap` (`0`).
    const CG_HID_EVENT_TAP: u32 = 0;

    #[link(name = "ApplicationServices", kind = "framework")]
    unsafe extern "C" {
        // Apple `Boolean` (`MacTypes.h`) is `unsigned char` (`u8`), never Rust `bool`.
        fn AXIsProcessTrusted() -> u8;
    }

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGEventCreateKeyboardEvent(
            source: *const c_void,
            virtual_key: u16,
            key_down: bool,
        ) -> *mut c_void;
        fn CGEventSetFlags(event: *mut c_void, flags: u64);
        fn CGEventPost(tap: u32, event: *mut c_void);
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFRelease(cf: *const c_void);
    }

    pub(super) fn is_accessibility_trusted() -> bool {
        // SAFETY: `AXIsProcessTrusted` is a pure read-only macOS Accessibility API
        // returning Apple `Boolean` (`u8`), where any non-zero byte means trusted.
        unsafe { AXIsProcessTrusted() != 0 }
    }

    pub(super) fn frontmost_app_pid() -> Option<i32> {
        autoreleasepool(|_| {
            NSWorkspace::sharedWorkspace()
                .frontmostApplication()
                .map(|app| app.processIdentifier())
        })
    }

    pub(super) fn post_synthetic_cmd_v() -> Result<(), String> {
        // SAFETY: Creates standard CoreGraphics keyboard down/up events for
        // `kVK_ANSI_V` with Command modifier, posts them to `kCGHIDEventTap`,
        // and releases both non-null `CGEventRef` allocations via `CFRelease`.
        unsafe {
            let key_down = CGEventCreateKeyboardEvent(null(), KEY_CODE_V, true);
            if key_down.is_null() {
                return Err("CGEventCreateKeyboardEvent(down) returned null".to_owned());
            }
            let key_up = CGEventCreateKeyboardEvent(null(), KEY_CODE_V, false);
            if key_up.is_null() {
                CFRelease(key_down);
                return Err("CGEventCreateKeyboardEvent(up) returned null".to_owned());
            }
            CGEventSetFlags(key_down, CG_EVENT_FLAG_MASK_COMMAND);
            CGEventSetFlags(key_up, CG_EVENT_FLAG_MASK_COMMAND);
            CGEventPost(CG_HID_EVENT_TAP, key_down);
            CGEventPost(CG_HID_EVENT_TAP, key_up);
            CFRelease(key_down);
            CFRelease(key_up);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    #[test]
    fn decision_table_covers_trusted_untrusted_and_foreground_mismatch() {
        assert_eq!(
            decide_paste_delivery(true, Some(4242), Some(4242)),
            PasteDeliveryOutcome::Pasted
        );
        assert_eq!(
            decide_paste_delivery(false, Some(4242), Some(4242)),
            PasteDeliveryOutcome::CopiedOnlyNeedsAccessibility
        );
        assert_eq!(
            decide_paste_delivery(true, Some(4242), Some(9999)),
            PasteDeliveryOutcome::CopiedOnlyForegroundLost
        );
        assert_eq!(
            decide_paste_delivery(true, None, Some(4242)),
            PasteDeliveryOutcome::CopiedOnlyForegroundLost
        );
        assert_eq!(
            decide_paste_delivery(true, Some(4242), None),
            PasteDeliveryOutcome::CopiedOnlyForegroundLost
        );
    }

    #[test]
    fn trusted_and_foreground_match_writes_pasteboard_and_posts_cmd_v() {
        let mut wrote = String::new();
        let mut activated = None;
        let polls = Cell::new(0usize);
        let cmd_v_sent = Cell::new(0usize);

        let outcome = run_paste_delivery_state_machine(
            "hello sparkflow",
            Some(1234),
            FOREGROUND_POLL_ATTEMPTS,
            Duration::from_millis(1),
            |text| {
                wrote = text.to_owned();
                Ok(())
            },
            || true,
            |pid| activated = Some(pid),
            || {
                let n = polls.get();
                polls.set(n + 1);
                // Simulate app regaining foreground on the 3rd poll.
                if n >= 2 { Some(1234) } else { Some(777) }
            },
            |_| {},
            || {
                cmd_v_sent.set(cmd_v_sent.get() + 1);
                Ok(())
            },
        )
        .expect("delivery succeeds");

        assert_eq!(outcome, PasteDeliveryOutcome::Pasted);
        assert_eq!(wrote, "hello sparkflow");
        assert_eq!(activated, Some(1234));
        assert_eq!(polls.get(), 3);
        assert_eq!(cmd_v_sent.get(), 1);
    }

    #[test]
    fn untrusted_copies_only_and_never_sends_keystroke() {
        let mut wrote = String::new();
        let activated = Cell::new(false);
        let cmd_v_sent = Cell::new(0usize);

        let outcome = run_paste_delivery_state_machine(
            "secret-safe-copy",
            Some(1234),
            5,
            Duration::from_millis(1),
            |text| {
                wrote = text.to_owned();
                Ok(())
            },
            || false,
            |_| activated.set(true),
            || Some(1234),
            |_| {},
            || {
                cmd_v_sent.set(cmd_v_sent.get() + 1);
                Ok(())
            },
        )
        .expect("untrusted falls back to copy");

        assert_eq!(outcome, PasteDeliveryOutcome::CopiedOnlyNeedsAccessibility);
        assert_eq!(wrote, "secret-safe-copy");
        assert!(!activated.get());
        assert_eq!(cmd_v_sent.get(), 0, "MUST NOT send ⌘V when AX untrusted");
    }

    #[test]
    fn foreground_lost_copies_only_and_never_sends_keystroke() {
        let mut wrote = String::new();
        let polls = Cell::new(0usize);
        let cmd_v_sent = Cell::new(0usize);

        let outcome = run_paste_delivery_state_machine(
            "copied-text",
            Some(1234),
            4,
            Duration::from_millis(1),
            |text| {
                wrote = text.to_owned();
                Ok(())
            },
            || true,
            |_| {},
            || {
                polls.set(polls.get() + 1);
                Some(9999)
            },
            |_| {},
            || {
                cmd_v_sent.set(cmd_v_sent.get() + 1);
                Ok(())
            },
        )
        .expect("foreground lost falls back to copy");

        assert_eq!(outcome, PasteDeliveryOutcome::CopiedOnlyForegroundLost);
        assert_eq!(wrote, "copied-text");
        assert_eq!(polls.get(), 4);
        assert_eq!(cmd_v_sent.get(), 0, "MUST NOT send ⌘V when foreground lost");
    }

    #[test]
    fn accessibility_trust_query_is_exported_and_non_macos_returns_false() {
        let trusted = is_accessibility_trusted();
        #[cfg(not(target_os = "macos"))]
        assert!(!trusted);
        #[cfg(target_os = "macos")]
        let _ = trusted;
    }

    #[test]
    fn async_paste_invokes_on_complete_exactly_once_when_thread_spawn_fails() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        let calls = Arc::new(AtomicUsize::new(0));
        let recorded = Arc::new(Mutex::new(
            Option::<Result<PasteDeliveryOutcome, String>>::None,
        ));
        let calls_cb = Arc::clone(&calls);
        let recorded_cb = Arc::clone(&recorded);

        paste_to_previous_app_async_with_spawner(
            "clipboard payload",
            |_| Ok(()),
            || true,
            || Some(4242),
            |_| {},
            |_| Ok(PasteDeliveryOutcome::Pasted),
            |_task| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "EAGAIN",
                ))
            },
            move |outcome| {
                calls_cb.fetch_add(1, Ordering::AcqRel);
                *recorded_cb.lock().expect("lock") = Some(outcome);
            },
        );

        assert_eq!(
            calls.load(Ordering::Acquire),
            1,
            "on_complete must fire exactly once on spawn failure"
        );
        let err = recorded
            .lock()
            .expect("lock")
            .take()
            .expect("result recorded")
            .expect_err("spawn failure must report Err");
        assert!(
            err.contains("failed to spawn paste delivery thread"),
            "unexpected error message: {err}"
        );
    }

    #[test]
    fn async_paste_invokes_on_complete_exactly_once_on_successful_spawn() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        let calls = Arc::new(AtomicUsize::new(0));
        let recorded = Arc::new(Mutex::new(
            Option::<Result<PasteDeliveryOutcome, String>>::None,
        ));
        let calls_cb = Arc::clone(&calls);
        let recorded_cb = Arc::clone(&recorded);

        paste_to_previous_app_async_with_spawner(
            "clipboard payload",
            |_| Ok(()),
            || true,
            || Some(4242),
            |_| {},
            |pid| {
                assert_eq!(pid, 4242);
                Ok(PasteDeliveryOutcome::Pasted)
            },
            |task| {
                task();
                Ok(())
            },
            move |outcome| {
                calls_cb.fetch_add(1, Ordering::AcqRel);
                *recorded_cb.lock().expect("lock") = Some(outcome);
            },
        );

        assert_eq!(calls.load(Ordering::Acquire), 1);
        assert_eq!(
            recorded.lock().expect("lock").take(),
            Some(Ok(PasteDeliveryOutcome::Pasted))
        );
    }
}
