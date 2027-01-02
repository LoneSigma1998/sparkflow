//! Focus-safe Windows clipboard write ownership (`OpenClipboard(owner_hwnd)`)
//! and verified `SetForegroundWindow` paste delivery (`PasteDeliveryOutcome`).
//!
//! Security & correctness invariants (`P1-12`):
//! 1. Writing to the clipboard (`EmptyClipboard` + `SetClipboardData`) MUST
//!    always pass a valid owned `HWND` (either the live launcher panel `HWND`
//!    or a dedicated hidden `HWND_MESSAGE` owner window) to `OpenClipboard`,
//!    NEVER `NULL`.
//! 2. `SendInput(Ctrl+V)` runs ONLY when ALL three checks succeed:
//!    (a) `prev_hwnd != 0` and `IsWindow(prev_hwnd) != 0`,
//!    (b) `SetForegroundWindow(prev_hwnd) != 0`, AND
//!    (c) `GetForegroundWindow() == prev_hwnd`.
//!    If any check fails, `SendInput` is NOT emitted and
//!    [`PasteDeliveryOutcome::CopiedOnlyForegroundLost`] is returned.

/// Outcome of attempting to copy text and paste it into the previously active
/// Windows foreground window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasteDeliveryOutcome {
    /// Clipboard updated, target window verified in foreground, and `Ctrl+V` emitted.
    Pasted,
    /// Clipboard updated, but target window was missing/invalid or did not become
    /// foreground — `SendInput(Ctrl+V)` was NOT emitted.
    CopiedOnlyForegroundLost,
    /// Writing the payload to the Windows clipboard failed; no focus change or
    /// `SendInput` occurred.
    CopiedOnlyWriteFailed,
}

/// Virtual-key codes used when building the `SendInput(Ctrl+V)` sequence.
#[cfg(any(windows, test))]
pub(crate) mod paste_vk {
    pub const SHIFT: u16 = 0x10;
    pub const CONTROL: u16 = 0x11;
    pub const MENU: u16 = 0x12;
    pub const LSHIFT: u16 = 0xA0;
    pub const RSHIFT: u16 = 0xA1;
    pub const LMENU: u16 = 0xA4;
    pub const RMENU: u16 = 0xA5;
    pub const KEY_V: u16 = b'V' as u16;

    /// Modifiers released before `VK_CONTROL` keydown so physical `Alt`/`Shift`
    /// (e.g. during `Alt+1..9` quick-select) never synthesize `Ctrl+Alt+V` or
    /// `Ctrl+Shift+V`.
    pub const RELEASE_BEFORE_CTRL_V: [u16; 6] = [LMENU, RMENU, MENU, LSHIFT, RSHIFT, SHIFT];
}

/// Platform-independent keyboard input step used to construct the `SendInput`
/// batch for `Ctrl+V` paste delivery.
#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KeyInputStep {
    pub vk: u16,
    pub key_up: bool,
}

/// Builds the ordered `Ctrl+V` keyboard input steps, prepending `KEYUP` events
/// for any currently depressed `Alt`/`Shift` modifiers among
/// `[VK_LMENU, VK_RMENU, VK_MENU, VK_LSHIFT, VK_RSHIFT, VK_SHIFT]` strictly
/// BEFORE pressing `VK_CONTROL`.
#[cfg(any(windows, test))]
#[must_use]
pub(crate) fn build_ctrl_v_inputs(held_modifiers: &[u16]) -> Vec<KeyInputStep> {
    let mut steps = Vec::with_capacity(paste_vk::RELEASE_BEFORE_CTRL_V.len() + 4);
    for &vk in &paste_vk::RELEASE_BEFORE_CTRL_V {
        if held_modifiers.contains(&vk) {
            steps.push(KeyInputStep { vk, key_up: true });
        }
    }
    steps.push(KeyInputStep {
        vk: paste_vk::CONTROL,
        key_up: false,
    });
    steps.push(KeyInputStep {
        vk: paste_vk::KEY_V,
        key_up: false,
    });
    steps.push(KeyInputStep {
        vk: paste_vk::KEY_V,
        key_up: true,
    });
    steps.push(KeyInputStep {
        vk: paste_vk::CONTROL,
        key_up: true,
    });
    steps
}

/// Pure, deterministic paste delivery state machine shared between the native
/// Win32 entrypoint and cross-platform unit tests.
#[cfg(any(windows, test))]
pub(crate) fn deliver_paste_with_ops<W, I, S, G, K>(
    text: &str,
    prev_hwnd: Option<isize>,
    mut write_clipboard: W,
    mut is_window: I,
    mut set_foreground: S,
    mut get_foreground: G,
    mut send_ctrl_v: K,
) -> Result<PasteDeliveryOutcome, String>
where
    W: FnMut(&str) -> Result<(), String>,
    I: FnMut(isize) -> bool,
    S: FnMut(isize) -> bool,
    G: FnMut() -> isize,
    K: FnMut() -> Result<(), String>,
{
    if write_clipboard(text).is_err() {
        return Ok(PasteDeliveryOutcome::CopiedOnlyWriteFailed);
    }

    let Some(target) = prev_hwnd.filter(|&raw| raw != 0) else {
        return Ok(PasteDeliveryOutcome::CopiedOnlyForegroundLost);
    };
    if !is_window(target) {
        return Ok(PasteDeliveryOutcome::CopiedOnlyForegroundLost);
    }
    if !set_foreground(target) {
        return Ok(PasteDeliveryOutcome::CopiedOnlyForegroundLost);
    }
    if get_foreground() != target {
        return Ok(PasteDeliveryOutcome::CopiedOnlyForegroundLost);
    }

    send_ctrl_v()?;
    Ok(PasteDeliveryOutcome::Pasted)
}

#[cfg(windows)]
pub(crate) use native::{
    clear_panel_hwnd, record_panel_hwnd, record_previous_foreground,
    write_clipboard_unicode_text_owned,
};
#[cfg(windows)]
pub use native::{paste_to_previous_app, paste_to_previous_app_detailed};

#[cfg(windows)]
mod native {
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicIsize, Ordering};

    use windows_sys::Win32::Foundation::{GlobalFree, HWND};
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardSequenceNumber, OpenClipboard, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{
        GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock,
    };
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        GetAsyncKeyState, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP, SendInput,
        VK_CONTROL, VK_LMENU, VK_LSHIFT, VK_MENU, VK_RMENU, VK_RSHIFT, VK_SHIFT,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DestroyWindow, GetForegroundWindow, HWND_MESSAGE, IsWindow,
        SetForegroundWindow,
    };

    use super::{PasteDeliveryOutcome, build_ctrl_v_inputs, deliver_paste_with_ops, paste_vk};

    const _: () = {
        assert!(paste_vk::SHIFT == VK_SHIFT);
        assert!(paste_vk::CONTROL == VK_CONTROL);
        assert!(paste_vk::MENU == VK_MENU);
        assert!(paste_vk::LSHIFT == VK_LSHIFT);
        assert!(paste_vk::RSHIFT == VK_RSHIFT);
        assert!(paste_vk::LMENU == VK_LMENU);
        assert!(paste_vk::RMENU == VK_RMENU);
    };
    use crate::win32_clipboard::record_internal_clipboard_sequence;
    use crate::win32_paint::to_wide_null;

    /// Standard Win32 clipboard format ID (`WinUser.h`).
    const CF_UNICODETEXT: u32 = 13;

    /// Tracks the last non-Sparkflow foreground `HWND` captured before showing the panel.
    static LAST_PREVIOUS_FOREGROUND: AtomicIsize = AtomicIsize::new(0);
    /// Tracks the currently alive Sparkflow launcher panel `HWND` for clipboard ownership.
    static LAST_PANEL_HWND: AtomicIsize = AtomicIsize::new(0);

    /// Records the previously active foreground window handle for safe focus
    /// restoration during hide / [`paste_to_previous_app_detailed`].
    pub(crate) fn record_previous_foreground(hwnd: HWND) {
        let raw = hwnd as isize;
        if raw != 0 {
            LAST_PREVIOUS_FOREGROUND.store(raw, Ordering::Release);
        }
    }

    /// Records the live Sparkflow launcher panel `HWND` so clipboard writes
    /// associate ownership with a valid process-owned window.
    pub(crate) fn record_panel_hwnd(hwnd: HWND) {
        let raw = hwnd as isize;
        if raw != 0 {
            LAST_PANEL_HWND.store(raw, Ordering::Release);
        }
    }

    /// Clears the recorded Sparkflow panel `HWND` on `WM_DESTROY`.
    pub(crate) fn clear_panel_hwnd(hwnd: HWND) {
        let raw = hwnd as isize;
        let _ = LAST_PANEL_HWND.compare_exchange(raw, 0, Ordering::AcqRel, Ordering::Acquire);
    }

    #[must_use]
    fn last_previous_foreground_raw() -> Option<isize> {
        let raw = LAST_PREVIOUS_FOREGROUND.load(Ordering::Acquire);
        (raw != 0).then_some(raw)
    }

    #[must_use]
    fn live_panel_hwnd() -> Option<HWND> {
        let raw = LAST_PANEL_HWND.load(Ordering::Acquire);
        if raw == 0 {
            return None;
        }
        let hwnd = raw as HWND;
        (unsafe { IsWindow(hwnd) } != 0).then_some(hwnd)
    }

    /// Guarantees a valid, non-null owned `HWND` for `OpenClipboard(owner_hwnd)`
    /// prior to `EmptyClipboard` + `SetClipboardData`.
    struct ClipboardOwnerWindow {
        hwnd: HWND,
        destroy_on_drop: bool,
    }

    impl ClipboardOwnerWindow {
        fn acquire(preferred: Option<HWND>) -> Result<Self, String> {
            if let Some(hwnd) = preferred
                && !hwnd.is_null()
                && unsafe { IsWindow(hwnd) } != 0
            {
                return Ok(Self {
                    hwnd,
                    destroy_on_drop: false,
                });
            }
            if let Some(panel) = live_panel_hwnd() {
                return Ok(Self {
                    hwnd: panel,
                    destroy_on_drop: false,
                });
            }

            let class = to_wide_null("STATIC");
            let title = to_wide_null("SparkflowClipboardOwner");
            let hwnd = unsafe {
                CreateWindowExW(
                    0,
                    class.as_ptr(),
                    title.as_ptr(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    HWND_MESSAGE,
                    null_mut(),
                    null_mut(),
                    null(),
                )
            };
            if hwnd.is_null() {
                return Err(
                    "CreateWindowExW(HWND_MESSAGE) failed to create clipboard owner window"
                        .to_owned(),
                );
            }
            Ok(Self {
                hwnd,
                destroy_on_drop: true,
            })
        }

        const fn hwnd(&self) -> HWND {
            self.hwnd
        }
    }

    impl Drop for ClipboardOwnerWindow {
        fn drop(&mut self) {
            if self.destroy_on_drop && !self.hwnd.is_null() {
                unsafe {
                    let _ = DestroyWindow(self.hwnd);
                }
            }
        }
    }

    struct ClipboardWriteLock;
    impl ClipboardWriteLock {
        fn open(owner_hwnd: HWND) -> Option<Self> {
            (!owner_hwnd.is_null() && unsafe { OpenClipboard(owner_hwnd) } != 0).then_some(Self)
        }
    }
    impl Drop for ClipboardWriteLock {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseClipboard();
            }
        }
    }

    /// Writes `text` to the Windows clipboard as `CF_UNICODETEXT` using an
    /// explicit owned `HWND` (never `NULL`!).
    pub(crate) fn write_clipboard_unicode_text_owned(
        owner_hwnd: Option<HWND>,
        text: &str,
    ) -> Result<(), String> {
        let mut utf16: Vec<u16> = text.encode_utf16().collect();
        utf16.push(0);
        let byte_len = utf16
            .len()
            .checked_mul(std::mem::size_of::<u16>())
            .ok_or_else(|| "clipboard text length overflow".to_owned())?;

        // Acquire a valid owned HWND before allocating clipboard memory.
        let owner = ClipboardOwnerWindow::acquire(owner_hwnd)?;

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

        let Some(_lock) = ClipboardWriteLock::open(owner.hwnd()) else {
            unsafe {
                let _ = GlobalFree(hmem);
            }
            return Err("OpenClipboard(owner_hwnd) failed".to_owned());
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
        // `_lock` closes the clipboard before `owner` drops any temporary HWND_MESSAGE window.
        Ok(())
    }

    /// Writes `text` to the Windows clipboard as `CF_UNICODETEXT` using the
    /// live launcher window or a dedicated `HWND_MESSAGE` owner window.
    pub(crate) fn write_clipboard_unicode_text(text: &str) -> Result<(), String> {
        write_clipboard_unicode_text_owned(None, text)
    }

    /// Writes `text` to the Windows clipboard (`CF_UNICODETEXT`), verifies the
    /// previously active foreground window is valid and actually becomes the
    /// active foreground window (`SetForegroundWindow` + `GetForegroundWindow`),
    /// and ONLY THEN emits `SendInput(Ctrl+V)`.
    pub fn paste_to_previous_app_detailed(text: &str) -> Result<PasteDeliveryOutcome, String> {
        deliver_paste_with_ops(
            text,
            last_previous_foreground_raw(),
            write_clipboard_unicode_text,
            |raw| unsafe { IsWindow(raw as HWND) != 0 },
            |raw| unsafe { SetForegroundWindow(raw as HWND) != 0 },
            || unsafe { GetForegroundWindow() as isize },
            send_ctrl_v_input,
        )
    }

    /// Backwards-compatible wrapper around [`paste_to_previous_app_detailed`].
    pub fn paste_to_previous_app(text: &str) -> Result<(), String> {
        match paste_to_previous_app_detailed(text)? {
            PasteDeliveryOutcome::Pasted | PasteDeliveryOutcome::CopiedOnlyForegroundLost => Ok(()),
            PasteDeliveryOutcome::CopiedOnlyWriteFailed => {
                Err("failed to write text to Windows clipboard".to_owned())
            }
        }
    }

    fn send_ctrl_v_input() -> Result<(), String> {
        let mut held = Vec::with_capacity(paste_vk::RELEASE_BEFORE_CTRL_V.len());
        for &vk in &paste_vk::RELEASE_BEFORE_CTRL_V {
            // SAFETY: `GetAsyncKeyState` is a pure read-only Win32 key-state query.
            if unsafe { GetAsyncKeyState(i32::from(vk)) } < 0 {
                held.push(vk);
            }
        }
        let inputs: Vec<INPUT> = build_ctrl_v_inputs(&held)
            .into_iter()
            .map(|step| key_input(step.vk, if step.key_up { KEYEVENTF_KEYUP } else { 0 }))
            .collect();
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
    use super::*;

    #[test]
    fn paste_state_machine_never_sends_input_when_write_fails_or_foreground_unverified() {
        // 1. Clipboard write fails -> CopiedOnlyWriteFailed, zero focus/input calls.
        let mut focus_calls = 0usize;
        let mut send_calls = 0usize;
        let outcome = deliver_paste_with_ops(
            "secret",
            Some(0x1001),
            |_| Err("clipboard busy".into()),
            |_| true,
            |_| {
                focus_calls += 1;
                true
            },
            || 0x1001,
            || {
                send_calls += 1;
                Ok(())
            },
        )
        .expect("write failure returns CopiedOnlyWriteFailed");
        assert_eq!(outcome, PasteDeliveryOutcome::CopiedOnlyWriteFailed);
        assert_eq!(focus_calls, 0);
        assert_eq!(send_calls, 0);

        // 2. Missing prev_hwnd (None or 0) -> CopiedOnlyForegroundLost, zero SendInput.
        for missing in [None, Some(0)] {
            let mut sent = 0usize;
            let outcome = deliver_paste_with_ops(
                "hello",
                missing,
                |_| Ok(()),
                |_| true,
                |_| true,
                || 0,
                || {
                    sent += 1;
                    Ok(())
                },
            )
            .expect("missing hwnd");
            assert_eq!(outcome, PasteDeliveryOutcome::CopiedOnlyForegroundLost);
            assert_eq!(sent, 0);
        }

        // 3. Invalid window handle (IsWindow == 0) -> CopiedOnlyForegroundLost, zero SendInput.
        let mut sent = 0usize;
        let outcome = deliver_paste_with_ops(
            "hello",
            Some(0x2002),
            |_| Ok(()),
            |_| false,
            |_| true,
            || 0x2002,
            || {
                sent += 1;
                Ok(())
            },
        )
        .expect("invalid hwnd");
        assert_eq!(outcome, PasteDeliveryOutcome::CopiedOnlyForegroundLost);
        assert_eq!(sent, 0);

        // 4. SetForegroundWindow fails -> CopiedOnlyForegroundLost, zero SendInput.
        let mut sent = 0usize;
        let outcome = deliver_paste_with_ops(
            "hello",
            Some(0x3003),
            |_| Ok(()),
            |_| true,
            |_| false,
            || 0x3003,
            || {
                sent += 1;
                Ok(())
            },
        )
        .expect("set foreground failed");
        assert_eq!(outcome, PasteDeliveryOutcome::CopiedOnlyForegroundLost);
        assert_eq!(sent, 0);

        // 5. SetForegroundWindow returns true, but GetForegroundWindow() != prev_hwnd -> ZERO SendInput!
        let mut sent = 0usize;
        let outcome = deliver_paste_with_ops(
            "hello",
            Some(0x4004),
            |_| Ok(()),
            |_| true,
            |_| true,
            || 0x9999,
            || {
                sent += 1;
                Ok(())
            },
        )
        .expect("foreground mismatch");
        assert_eq!(outcome, PasteDeliveryOutcome::CopiedOnlyForegroundLost);
        assert_eq!(sent, 0);
    }

    #[test]
    fn paste_state_machine_emits_send_input_once_when_foreground_is_verified() {
        let mut written = String::new();
        let mut sent = 0usize;
        let outcome = deliver_paste_with_ops(
            "verified-paste",
            Some(0x5005),
            |text| {
                written = text.to_owned();
                Ok(())
            },
            |h| h == 0x5005,
            |h| h == 0x5005,
            || 0x5005,
            || {
                sent += 1;
                Ok(())
            },
        )
        .expect("verified paste");
        assert_eq!(outcome, PasteDeliveryOutcome::Pasted);
        assert_eq!(written, "verified-paste");
        assert_eq!(sent, 1);
    }

    #[test]
    fn build_ctrl_v_inputs_releases_held_alt_and_shift_strictly_before_ctrl_v() {
        // No held modifiers -> plain Ctrl+V sequence.
        assert_eq!(
            build_ctrl_v_inputs(&[]),
            vec![
                KeyInputStep {
                    vk: paste_vk::CONTROL,
                    key_up: false,
                },
                KeyInputStep {
                    vk: paste_vk::KEY_V,
                    key_up: false,
                },
                KeyInputStep {
                    vk: paste_vk::KEY_V,
                    key_up: true,
                },
                KeyInputStep {
                    vk: paste_vk::CONTROL,
                    key_up: true,
                },
            ]
        );

        // Physical Left Alt held (Alt+1..9 paste) -> VK_LMENU KEYUP strictly before Ctrl+V!
        assert_eq!(
            build_ctrl_v_inputs(&[paste_vk::LMENU]),
            vec![
                KeyInputStep {
                    vk: paste_vk::LMENU,
                    key_up: true,
                },
                KeyInputStep {
                    vk: paste_vk::CONTROL,
                    key_up: false,
                },
                KeyInputStep {
                    vk: paste_vk::KEY_V,
                    key_up: false,
                },
                KeyInputStep {
                    vk: paste_vk::KEY_V,
                    key_up: true,
                },
                KeyInputStep {
                    vk: paste_vk::CONTROL,
                    key_up: true,
                },
            ]
        );

        // Multiple Alt/Shift modifiers held (plus unrelated key ignored).
        let multi = build_ctrl_v_inputs(&[paste_vk::RMENU, paste_vk::LSHIFT, paste_vk::CONTROL]);
        assert_eq!(
            multi,
            vec![
                KeyInputStep {
                    vk: paste_vk::RMENU,
                    key_up: true,
                },
                KeyInputStep {
                    vk: paste_vk::LSHIFT,
                    key_up: true,
                },
                KeyInputStep {
                    vk: paste_vk::CONTROL,
                    key_up: false,
                },
                KeyInputStep {
                    vk: paste_vk::KEY_V,
                    key_up: false,
                },
                KeyInputStep {
                    vk: paste_vk::KEY_V,
                    key_up: true,
                },
                KeyInputStep {
                    vk: paste_vk::CONTROL,
                    key_up: true,
                },
            ]
        );
    }
}
