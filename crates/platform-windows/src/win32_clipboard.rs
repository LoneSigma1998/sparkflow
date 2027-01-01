//! Win32 live clipboard listener reader (`WM_CLIPBOARDUPDATE`) and focus-safe
//! `paste_to_previous_app` implementation.
//!
//! Strictly enforces the privacy boundary:
//! - Never blocks the UI thread if another process holds the clipboard open.
//! - Rejects and redacts `ExcludeClipboardContentFromMonitorProcessing`,
//!   `Clipboard Viewer Ignore`, `CanIncludeInClipboardHistory == 0`, and copies
//!   originating from known password manager processes.
//! - Suppresses self-echo when Sparkflow writes to the clipboard via
//!   [`paste_to_previous_app`].

use std::ptr::null_mut;
use std::sync::atomic::{AtomicIsize, AtomicU32, Ordering};

use windows_sys::Win32::Foundation::{CloseHandle, GlobalFree, HANDLE, HWND};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, EnumClipboardFormats, GetClipboardData,
    GetClipboardFormatNameW, GetClipboardSequenceNumber, IsClipboardFormatAvailable, OpenClipboard,
    SetClipboardData,
};
use windows_sys::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP, SendInput, VK_CONTROL,
};
use windows_sys::Win32::UI::Shell::{DragQueryFileW, HDROP};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetForegroundWindow, GetWindowThreadProcessId, IsWindow, SetForegroundWindow,
};

use crate::types::{
    MAX_CLIPBOARD_TEXT_BYTES, NativeClipboardEvent, is_password_manager_process,
    is_supported_media_file_path,
};

/// Standard Win32 clipboard format IDs (`WinUser.h`).
const CF_UNICODETEXT: u32 = 13;
const CF_HDROP: u32 = 15;
/// Bound format enumeration so pathological clipboard owners can never hang the UI thread.
const MAX_ENUMERATED_FORMATS: usize = 256;

/// Tracks the last non-Sparkflow foreground `HWND` captured before showing the panel.
static LAST_PREVIOUS_FOREGROUND: AtomicIsize = AtomicIsize::new(0);
/// Tracks the Win32 clipboard sequence number written by Sparkflow itself.
static LAST_INTERNAL_CLIPBOARD_SEQ: AtomicU32 = AtomicU32::new(u32::MAX);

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
pub(crate) fn last_previous_foreground() -> Option<HWND> {
    let raw = LAST_PREVIOUS_FOREGROUND.load(Ordering::Acquire);
    (raw != 0).then_some(raw as HWND)
}

/// Records the Win32 clipboard sequence number written by Sparkflow itself so
/// `WM_CLIPBOARDUPDATE` ignores internal paste echoes.
pub(crate) fn record_internal_clipboard_seq(seq: u32) {
    LAST_INTERNAL_CLIPBOARD_SEQ.store(seq, Ordering::Release);
}

#[must_use]
pub(crate) fn is_internal_clipboard_seq(seq: u32) -> bool {
    LAST_INTERNAL_CLIPBOARD_SEQ.load(Ordering::Acquire) == seq
}

struct ClipboardLock;
impl ClipboardLock {
    fn try_open() -> Option<Self> {
        let opened = unsafe { OpenClipboard(null_mut()) };
        (opened != 0).then_some(Self)
    }
}
impl Drop for ClipboardLock {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseClipboard();
        }
    }
}

/// Reads the current Win32 clipboard payload on `WM_CLIPBOARDUPDATE` without
/// blocking and returns a privacy-filtered [`NativeClipboardEvent`].
pub(crate) fn read_win32_clipboard_event() -> Option<NativeClipboardEvent> {
    let seq = unsafe { GetClipboardSequenceNumber() };
    if is_internal_clipboard_seq(seq) {
        return None;
    }

    let (source_app, source_bundle_id) = foreground_process_identity();
    if is_password_manager_process(&source_app)
        || source_bundle_id
            .as_deref()
            .is_some_and(is_password_manager_process)
    {
        return Some(NativeClipboardEvent {
            source_app,
            source_bundle_id,
            text: None,
            media_path: None,
            is_concealed: true,
            is_transient: false,
        });
    }

    let _lock = ClipboardLock::try_open()?;
    let (is_concealed, is_transient) = inspect_clipboard_sensitivity();
    if is_concealed || is_transient {
        return Some(NativeClipboardEvent {
            source_app,
            source_bundle_id,
            text: None,
            media_path: None,
            is_concealed,
            is_transient,
        });
    }

    let text = read_clipboard_unicode_text();
    let media_path = read_clipboard_media_path();
    if text.is_none() && media_path.is_none() {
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
/// Returns `(is_concealed, is_transient)`.
fn inspect_clipboard_sensitivity() -> (bool, bool) {
    let mut is_concealed = false;
    let mut is_transient = false;
    let mut format = 0u32;
    let mut name_buf = [0u16; 256];

    for _ in 0..MAX_ENUMERATED_FORMATS {
        format = unsafe { EnumClipboardFormats(format) };
        if format == 0 {
            break;
        }
        if format < 0xC000 {
            continue;
        }
        let len = unsafe {
            GetClipboardFormatNameW(format, name_buf.as_mut_ptr(), name_buf.len() as i32)
        };
        if len <= 0 {
            continue;
        }
        let name = String::from_utf16_lossy(&name_buf[..len as usize]);
        let lower = name.trim().to_ascii_lowercase();
        match lower.as_str() {
            "excludeclipboardcontentfrommonitorprocessing"
            | "clipboard viewer ignore"
            | "org.nspasteboard.concealedtype"
            | "password"
            | "authenticationtoken" => {
                is_concealed = true;
            }
            "canincludeinclipboardhistory" => {
                // Windows apps set this DWORD format to 0 to forbid history persistence.
                // Fail closed if the DWORD cannot be read or is 0.
                if read_clipboard_dword(format) != Some(1) {
                    is_transient = true;
                }
            }
            "org.nspasteboard.transienttype" | "org.nspasteboard.autogeneratedtype" => {
                is_transient = true;
            }
            _ => {
                if lower.contains("concealedtype") {
                    is_concealed = true;
                } else if lower.contains("transienttype") {
                    is_transient = true;
                }
            }
        }
    }

    (is_concealed, is_transient)
}

fn read_clipboard_dword(format: u32) -> Option<u32> {
    let handle = unsafe { GetClipboardData(format) };
    if handle.is_null() {
        return None;
    }
    let ptr = unsafe { GlobalLock(handle) };
    if ptr.is_null() {
        return None;
    }
    let value = unsafe { *(ptr as *const u32) };
    unsafe {
        let _ = GlobalUnlock(handle);
    }
    Some(value)
}

fn read_clipboard_unicode_text() -> Option<String> {
    if unsafe { IsClipboardFormatAvailable(CF_UNICODETEXT) } == 0 {
        return None;
    }
    let handle = unsafe { GetClipboardData(CF_UNICODETEXT) };
    if handle.is_null() {
        return None;
    }
    let ptr = unsafe { GlobalLock(handle) } as *const u16;
    if ptr.is_null() {
        return None;
    }
    // Bound UTF-16 scan to MAX_CLIPBOARD_TEXT_BYTES / 2 + 1 code units so huge payloads never stall.
    let max_units = MAX_CLIPBOARD_TEXT_BYTES / 2;
    let mut len = 0usize;
    while len < max_units {
        let unit = unsafe { *ptr.add(len) };
        if unit == 0 {
            break;
        }
        len += 1;
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    let text = String::from_utf16_lossy(slice);
    unsafe {
        let _ = GlobalUnlock(handle);
    }
    if text.is_empty() || text.len() > MAX_CLIPBOARD_TEXT_BYTES {
        None
    } else {
        Some(text)
    }
}

fn read_clipboard_media_path() -> Option<String> {
    if unsafe { IsClipboardFormatAvailable(CF_HDROP) } == 0 {
        return None;
    }
    let handle = unsafe { GetClipboardData(CF_HDROP) };
    if handle.is_null() {
        return None;
    }
    let hdrop = handle as HDROP;
    let count = unsafe { DragQueryFileW(hdrop, u32::MAX, null_mut(), 0) };
    if count == 0 {
        return None;
    }
    let needed = unsafe { DragQueryFileW(hdrop, 0, null_mut(), 0) };
    if needed == 0 || needed > 4096 {
        return None;
    }
    let mut buf = vec![0u16; (needed as usize) + 1];
    let written = unsafe { DragQueryFileW(hdrop, 0, buf.as_mut_ptr(), buf.len() as u32) };
    if written == 0 {
        return None;
    }
    let path = String::from_utf16_lossy(&buf[..written as usize]);
    is_supported_media_file_path(&path).then_some(path)
}

fn foreground_process_identity() -> (String, Option<String>) {
    let fg = unsafe { GetForegroundWindow() };
    if fg.is_null() {
        return ("Unknown".to_owned(), None);
    }
    let mut pid = 0u32;
    unsafe {
        let _ = GetWindowThreadProcessId(fg, &mut pid);
    }
    if pid == 0 {
        return ("Unknown".to_owned(), None);
    }
    let handle: HANDLE = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return ("Unknown".to_owned(), None);
    }

    let mut path_buf = vec![0u16; 1024];
    let mut size = path_buf.len() as u32;
    let ok = unsafe {
        QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, path_buf.as_mut_ptr(), &mut size)
    };
    unsafe {
        let _ = CloseHandle(handle);
    }
    if ok == 0 || size == 0 {
        return ("Unknown".to_owned(), None);
    }
    let full_path = String::from_utf16_lossy(&path_buf[..size as usize]);
    let exe_name = full_path
        .rsplit(['\\', '/'])
        .next()
        .filter(|name| !name.is_empty())
        .unwrap_or("Unknown")
        .to_owned();
    (exe_name, Some(full_path))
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
    record_internal_clipboard_seq(unsafe { GetClipboardSequenceNumber() });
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
