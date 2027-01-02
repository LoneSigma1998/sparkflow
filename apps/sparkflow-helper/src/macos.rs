//! macOS system adapters used by the helper control plane.
//!
//! The declarations are kept behind `target_os = "macos"` so the helper keeps
//! compiling on other targets while the signed macOS build links the native
//! Carbon and ApplicationServices frameworks directly.

use crate::focus_and_selection::{
    AccessibilityPermission, BackendRestoreResult, FocusError, FocusSnapshot,
    MacOsAccessibilityBridge, SelectionSnapshot, WindowMetadata,
};
use crate::hotkey::{Hotkey, HotkeyError, HotkeyEvent, OsHotkeyBackend};
use crate::snippet_expander::{MAX_EXPANSION_BYTES, SecureInputDetector, SnippetExpansion};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use thiserror::Error;

#[cfg(target_os = "macos")]
#[link(name = "Carbon", kind = "framework")]
unsafe extern "C" {
    fn IsSecureEventInputEnabled() -> bool;
    fn RegisterEventHotKey(
        hot_key_code: u32,
        hot_key_modifiers: u32,
        hot_key_id: HotKeyId,
        target: *mut std::ffi::c_void,
        options: u32,
        reference: *mut *mut std::ffi::c_void,
    ) -> i32;
    fn UnregisterEventHotKey(reference: *mut std::ffi::c_void) -> i32;
    fn GetApplicationEventTarget() -> *mut std::ffi::c_void;
}

#[cfg(target_os = "macos")]
#[link(name = "ApplicationServices", kind = "framework")]
unsafe extern "C" {
    fn AXIsProcessTrusted() -> bool;
}

#[cfg(target_os = "macos")]
#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    fn CGEventCreateKeyboardEvent(
        source: *const std::ffi::c_void,
        virtual_key: u16,
        key_down: bool,
    ) -> *mut std::ffi::c_void;
    fn CGEventKeyboardSetUnicodeString(
        event: *mut std::ffi::c_void,
        string_length: usize,
        unicode_string: *const u16,
    );
    fn CGEventPost(tap: u32, event: *mut std::ffi::c_void);
}

#[cfg(target_os = "macos")]
#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFRelease(cf: *const std::ffi::c_void);
}

/// macOS TCC & Secure Input capability report suitable for diagnostics and E2E probes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacOsTccReport {
    pub platform: String,
    pub accessibility_trusted: bool,
    pub accessibility_permission: String,
    pub secure_input_enabled: bool,
    pub event_tap_available: bool,
    pub note: String,
}

/// Inspects native macOS Accessibility TCC trust and Secure Input status without side effects.
#[must_use]
pub fn inspect_macos_tcc_status() -> MacOsTccReport {
    let permission = accessibility_permission();
    let secure = secure_input_enabled();
    let accessibility_trusted = permission == AccessibilityPermission::Granted;
    let permission_label = match permission {
        AccessibilityPermission::Granted => "granted",
        AccessibilityPermission::Denied => "denied",
        AccessibilityPermission::Unknown => "unknown",
    };
    let event_tap_available = accessibility_trusted && !secure;
    let note = if !cfg!(target_os = "macos") {
        "non-macOS host; native TCC APIs inactive".to_owned()
    } else if !accessibility_trusted {
        "macOS Accessibility TCC not granted; enable Sparkflow in System Settings -> Privacy & Security -> Accessibility".to_owned()
    } else if secure {
        "macOS Secure Event Input is currently active; snippet monitoring and expansion are paused"
            .to_owned()
    } else {
        "macOS Accessibility TCC granted and Secure Event Input inactive".to_owned()
    };
    MacOsTccReport {
        platform: std::env::consts::OS.to_owned(),
        accessibility_trusted,
        accessibility_permission: permission_label.to_owned(),
        secure_input_enabled: secure,
        event_tap_available,
        note,
    }
}

/// Reads plain clipboard text safely on macOS, refusing when Secure Input is active.
#[must_use]
pub fn read_clipboard_text(secure_input: &dyn SecureInputDetector) -> Option<String> {
    if secure_input.is_secure_input_enabled() {
        return None;
    }
    #[cfg(target_os = "macos")]
    {
        let output = Command::new("/usr/bin/pbpaste").output().ok()?;
        if !output.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let mut bounded = text.as_ref();
        if bounded.len() > MAX_EXPANSION_BYTES {
            let mut end = MAX_EXPANSION_BYTES;
            while end > 0 && !bounded.is_char_boundary(end) {
                end -= 1;
            }
            bounded = &bounded[..end];
        }
        Some(bounded.to_owned())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = MAX_EXPANSION_BYTES;
        None
    }
}

/// Errors returned when delivering a snippet expansion via synthetic keyboard events.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SnippetInjectError {
    #[error("secure event input is active; refusing snippet expansion")]
    SecureInputActive,
    #[error("macOS Accessibility permission is required for snippet injection")]
    PermissionDenied,
    #[error("snippet injection is unsupported on this platform")]
    Unsupported,
    #[error("CoreGraphics keyboard event creation failed")]
    EventCreationFailed,
}

/// Deterministic delivery plan derived from a [`SnippetExpansion`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnippetDeliveryPlan {
    pub backspace_count: usize,
    pub text: String,
    pub cursor_back_steps: usize,
    pub utf16_chunks: usize,
}

const MAX_UNICODE_CHUNK_UTF16: usize = 20;

/// Splits text into CoreGraphics-safe UTF-16 chunks without breaking surrogate pairs.
#[must_use]
pub fn chunk_utf16_for_cgevent(text: &str) -> Vec<Vec<u16>> {
    let mut chunks = Vec::new();
    let mut current = Vec::new();
    for ch in text.chars() {
        let mut buf = [0u16; 2];
        let encoded = ch.encode_utf16(&mut buf);
        if !current.is_empty() && current.len() + encoded.len() > MAX_UNICODE_CHUNK_UTF16 {
            chunks.push(std::mem::take(&mut current));
        }
        current.extend_from_slice(encoded);
    }
    if !current.is_empty() {
        chunks.push(current);
    }
    chunks
}

/// Builds a delivery plan describing exact backspaces, text chunks, and Left-Arrow steps.
#[must_use]
pub fn plan_snippet_delivery(expansion: &SnippetExpansion) -> SnippetDeliveryPlan {
    let chunks = chunk_utf16_for_cgevent(&expansion.text);
    SnippetDeliveryPlan {
        backspace_count: expansion.backspace_count,
        text: expansion.text.clone(),
        cursor_back_steps: expansion.cursor_back_steps,
        utf16_chunks: chunks.len(),
    }
}

/// Trait abstracting synthetic keyboard injection for snippet auto-expansion.
pub trait SnippetInjector {
    fn inject(
        &mut self,
        expansion: &SnippetExpansion,
        secure_input: &dyn SecureInputDetector,
    ) -> Result<SnippetDeliveryPlan, SnippetInjectError>;
}

/// Native macOS CoreGraphics snippet injector that enforces Secure Input & TCC before every phase.
#[derive(Debug, Default)]
pub struct MacOsSnippetInjector;

impl MacOsSnippetInjector {
    #[cfg(target_os = "macos")]
    fn post_virtual_key(virtual_key: u16) -> Result<(), SnippetInjectError> {
        const K_CG_HID_EVENT_TAP: u32 = 0;
        for key_down in [true, false] {
            let event =
                unsafe { CGEventCreateKeyboardEvent(std::ptr::null(), virtual_key, key_down) };
            if event.is_null() {
                return Err(SnippetInjectError::EventCreationFailed);
            }
            unsafe {
                CGEventPost(K_CG_HID_EVENT_TAP, event);
                CFRelease(event.cast_const());
            }
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn post_unicode_chunk(units: &[u16]) -> Result<(), SnippetInjectError> {
        const K_CG_HID_EVENT_TAP: u32 = 0;
        for key_down in [true, false] {
            let event = unsafe { CGEventCreateKeyboardEvent(std::ptr::null(), 0, key_down) };
            if event.is_null() {
                return Err(SnippetInjectError::EventCreationFailed);
            }
            unsafe {
                CGEventKeyboardSetUnicodeString(event, units.len(), units.as_ptr());
                CGEventPost(K_CG_HID_EVENT_TAP, event);
                CFRelease(event.cast_const());
            }
        }
        Ok(())
    }
}

impl SnippetInjector for MacOsSnippetInjector {
    fn inject(
        &mut self,
        expansion: &SnippetExpansion,
        secure_input: &dyn SecureInputDetector,
    ) -> Result<SnippetDeliveryPlan, SnippetInjectError> {
        if secure_input.is_secure_input_enabled() {
            return Err(SnippetInjectError::SecureInputActive);
        }
        match accessibility_permission() {
            AccessibilityPermission::Granted => {}
            AccessibilityPermission::Denied => return Err(SnippetInjectError::PermissionDenied),
            AccessibilityPermission::Unknown => return Err(SnippetInjectError::Unsupported),
        }
        let plan = plan_snippet_delivery(expansion);
        #[cfg(target_os = "macos")]
        {
            const K_VK_DELETE: u16 = 0x33;
            const K_VK_RETURN: u16 = 0x24;
            const K_VK_LEFT_ARROW: u16 = 0x7B;

            for _ in 0..plan.backspace_count {
                if secure_input.is_secure_input_enabled() {
                    return Err(SnippetInjectError::SecureInputActive);
                }
                Self::post_virtual_key(K_VK_DELETE)?;
            }

            for (line_idx, segment) in plan.text.split('\n').enumerate() {
                if line_idx > 0 {
                    if secure_input.is_secure_input_enabled() {
                        return Err(SnippetInjectError::SecureInputActive);
                    }
                    Self::post_virtual_key(K_VK_RETURN)?;
                }
                for chunk in chunk_utf16_for_cgevent(segment) {
                    if secure_input.is_secure_input_enabled() {
                        return Err(SnippetInjectError::SecureInputActive);
                    }
                    Self::post_unicode_chunk(&chunk)?;
                }
            }

            for _ in 0..plan.cursor_back_steps {
                if secure_input.is_secure_input_enabled() {
                    return Err(SnippetInjectError::SecureInputActive);
                }
                Self::post_virtual_key(K_VK_LEFT_ARROW)?;
            }

            Ok(plan)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = plan;
            Err(SnippetInjectError::Unsupported)
        }
    }
}

/// Deterministic mock injector used in unit tests and `--self-test` offline verification.
#[derive(Debug, Default)]
pub struct MockSnippetInjector {
    pub permission_granted: bool,
    pub delivered: Vec<SnippetDeliveryPlan>,
}

impl MockSnippetInjector {
    #[must_use]
    pub fn new(permission_granted: bool) -> Self {
        Self {
            permission_granted,
            delivered: Vec::new(),
        }
    }
}

impl SnippetInjector for MockSnippetInjector {
    fn inject(
        &mut self,
        expansion: &SnippetExpansion,
        secure_input: &dyn SecureInputDetector,
    ) -> Result<SnippetDeliveryPlan, SnippetInjectError> {
        if secure_input.is_secure_input_enabled() {
            return Err(SnippetInjectError::SecureInputActive);
        }
        if !self.permission_granted {
            return Err(SnippetInjectError::PermissionDenied);
        }
        let plan = plan_snippet_delivery(expansion);
        self.delivered.push(plan.clone());
        Ok(plan)
    }
}

#[cfg(target_os = "macos")]
#[repr(C)]
#[derive(Clone, Copy)]
struct HotKeyId {
    signature: u32,
    id: u32,
}

#[cfg(not(target_os = "macos"))]
#[derive(Clone, Copy)]
struct HotKeyId {
    _signature: u32,
    _id: u32,
}

/// Reads the current system Secure Input bit. Tests can override this value.
#[derive(Debug, Default)]
pub struct MacOsSecureInputDetector {
    override_state: AtomicBool,
    has_override: AtomicBool,
}

/// Reads the current native Secure Input state without retaining any key data.
#[must_use]
pub fn secure_input_enabled() -> bool {
    #[cfg(target_os = "macos")]
    unsafe {
        IsSecureEventInputEnabled()
    }
    #[cfg(not(target_os = "macos"))]
    false
}

impl MacOsSecureInputDetector {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_override(&self, enabled: Option<bool>) {
        match enabled {
            Some(value) => {
                self.override_state.store(value, Ordering::Release);
                self.has_override.store(true, Ordering::Release);
            }
            None => self.has_override.store(false, Ordering::Release),
        }
    }
}

impl SecureInputDetector for MacOsSecureInputDetector {
    fn is_secure_input_enabled(&self) -> bool {
        if self.has_override.load(Ordering::Acquire) {
            return self.override_state.load(Ordering::Acquire);
        }
        secure_input_enabled()
    }
}

/// Whether the current process has macOS Accessibility permission.
#[must_use]
pub fn accessibility_permission() -> AccessibilityPermission {
    #[cfg(target_os = "macos")]
    unsafe {
        if AXIsProcessTrusted() {
            AccessibilityPermission::Granted
        } else {
            AccessibilityPermission::Denied
        }
    }
    #[cfg(not(target_os = "macos"))]
    AccessibilityPermission::Unknown
}

/// Carbon global hot-key backend. Event callbacks are delivered through
/// [`dispatch_event`] by the platform event pump, keeping this adapter free of
/// an unbounded queue or a helper-owned run loop.
#[derive(Debug, Default)]
pub struct CarbonHotkeyBackend {
    registered: HashMap<Hotkey, usize>,
    events: VecDeque<HotkeyEvent>,
    next_id: u32,
}

impl CarbonHotkeyBackend {
    pub fn dispatch_event(&mut self, event: HotkeyEvent) {
        if self.events.len() >= 256 {
            self.events.pop_front();
        }
        self.events.push_back(event);
    }

    fn key_code(key: &str) -> Option<u32> {
        match key {
            "A" => Some(0x00),
            "S" => Some(0x01),
            "D" => Some(0x02),
            "F" => Some(0x03),
            "H" => Some(0x04),
            "G" => Some(0x05),
            "Z" => Some(0x06),
            "X" => Some(0x07),
            "C" => Some(0x08),
            "V" => Some(0x09),
            "B" => Some(0x0B),
            "Q" => Some(0x0C),
            "W" => Some(0x0D),
            "E" => Some(0x0E),
            "R" => Some(0x0F),
            "Y" => Some(0x10),
            "T" => Some(0x11),
            "O" => Some(0x1F),
            "U" => Some(0x20),
            "I" => Some(0x22),
            "P" => Some(0x23),
            "L" => Some(0x25),
            "J" => Some(0x26),
            "K" => Some(0x28),
            "N" => Some(0x2D),
            "M" => Some(0x2E),
            "0" => Some(0x1D),
            "1" => Some(0x12),
            "2" => Some(0x13),
            "3" => Some(0x14),
            "4" => Some(0x15),
            "5" => Some(0x17),
            "6" => Some(0x16),
            "7" => Some(0x1A),
            "8" => Some(0x1C),
            "9" => Some(0x19),
            "SPACE" => Some(0x31),
            "RETURN" => Some(0x24),
            "TAB" => Some(0x30),
            "ESCAPE" => Some(0x35),
            "F1" => Some(0x7A),
            "F2" => Some(0x78),
            "F3" => Some(0x63),
            "F4" => Some(0x76),
            "F5" => Some(0x60),
            "F6" => Some(0x61),
            "F7" => Some(0x62),
            "F8" => Some(0x64),
            "F9" => Some(0x65),
            "F10" => Some(0x6D),
            "F11" => Some(0x67),
            "F12" => Some(0x6F),
            "F13" => Some(0x69),
            "F14" => Some(0x6B),
            "F15" => Some(0x71),
            "F16" => Some(0x6A),
            "F17" => Some(0x40),
            "F18" => Some(0x4F),
            "F19" => Some(0x50),
            "F20" => Some(0x5A),
            "F21" => Some(0x48),
            "F22" => Some(0x49),
            "F23" => Some(0x4A),
            "F24" => Some(0x4B),
            _ => None,
        }
    }

    fn modifiers(hotkey: &Hotkey) -> Option<u32> {
        hotkey.modifiers.iter().try_fold(0_u32, |bits, modifier| {
            let bit = match modifier.as_str() {
                "cmd" => 1 << 8,
                "shift" => 1 << 9,
                "opt" => 1 << 11,
                "ctrl" => 1 << 12,
                _ => return None,
            };
            Some(bits | bit)
        })
    }
}

impl OsHotkeyBackend for CarbonHotkeyBackend {
    fn preflight(&self) -> Result<(), HotkeyError> {
        match accessibility_permission() {
            AccessibilityPermission::Granted => Ok(()),
            AccessibilityPermission::Denied => Err(HotkeyError::PermissionDenied),
            AccessibilityPermission::Unknown => Err(HotkeyError::Unsupported),
        }
    }

    fn register(&mut self, hotkey: &Hotkey) -> Result<(), HotkeyError> {
        self.preflight()?;
        if self.registered.contains_key(hotkey) {
            return Err(HotkeyError::Conflict);
        }
        let code = Self::key_code(&hotkey.key).ok_or(HotkeyError::Unsupported)?;
        let modifiers = Self::modifiers(hotkey).ok_or(HotkeyError::Unsupported)?;
        self.next_id = self.next_id.saturating_add(1).max(1);
        #[cfg(target_os = "macos")]
        {
            let mut reference = std::ptr::null_mut();
            let status = unsafe {
                RegisterEventHotKey(
                    code,
                    modifiers,
                    HotKeyId {
                        signature: u32::from_be_bytes(*b"SPKF"),
                        id: self.next_id,
                    },
                    GetApplicationEventTarget(),
                    0,
                    &mut reference,
                )
            };
            if status != 0 || reference.is_null() {
                return Err(HotkeyError::Backend(format!(
                    "RegisterEventHotKey status {status}"
                )));
            }
            self.registered.insert(hotkey.clone(), reference as usize);
            Ok(())
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (
                code,
                modifiers,
                HotKeyId {
                    _signature: 0,
                    _id: self.next_id,
                },
            );
            Err(HotkeyError::Unsupported)
        }
    }

    fn unregister(&mut self, hotkey: &Hotkey) -> Result<(), HotkeyError> {
        let Some(reference) = self.registered.get(hotkey).copied() else {
            return Ok(());
        };
        #[cfg(target_os = "macos")]
        unsafe {
            let reference = reference as *mut std::ffi::c_void;
            let status = UnregisterEventHotKey(reference);
            if status != 0 {
                return Err(HotkeyError::Backend(format!(
                    "UnregisterEventHotKey status {status}"
                )));
            }
        }
        #[cfg(not(target_os = "macos"))]
        let _ = reference;
        self.registered.remove(hotkey);
        Ok(())
    }

    fn next_event(&mut self) -> Result<Option<HotkeyEvent>, HotkeyError> {
        self.preflight()?;
        Ok(self.events.pop_front())
    }
}

/// Accessibility-backed front-window adapter. AppleScript is used only for
/// the small metadata/activation operation, with permission checked first.
#[derive(Debug, Default)]
pub struct MacOsSystemFocusBridge;

impl MacOsSystemFocusBridge {
    fn validate_bundle_id(bundle_id: &str) -> Result<(), FocusError> {
        if bundle_id.is_empty() || bundle_id.len() > 255 {
            return Err(FocusError::Unsupported(
                "invalid bundle identifier length".into(),
            ));
        }
        if !bundle_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
        {
            return Err(FocusError::Unsupported(
                "bundle identifier contains unsupported characters".into(),
            ));
        }
        Ok(())
    }

    fn script(script: &str) -> Result<String, FocusError> {
        let output = Command::new("/usr/bin/osascript")
            .args(["-e", script])
            .output()
            .map_err(|error| FocusError::SnapshotUnavailable(error.to_string()))?;
        if !output.status.success() {
            return Err(FocusError::SnapshotUnavailable(
                String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            ));
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    }

    fn optional_selection() -> SelectionSnapshot {
        let script = r#"
tell application "System Events"
    set frontProcess to first application process whose frontmost is true
    set focusedElement to value of attribute "AXFocusedUIElement" of frontProcess
    set selectedText to ""
    set documentPath to ""
    set selectedUrl to ""
    try
        set selectedText to value of attribute "AXSelectedText" of focusedElement as text
    end try
    try
        set documentPath to value of attribute "AXDocument" of focusedElement as text
    end try
    try
        set selectedUrl to value of attribute "AXURL" of focusedElement as text
    end try
    return selectedText & (ASCII character 31) & documentPath & (ASCII character 31) & selectedUrl
end tell
"#;
        let Ok(output) = Self::script(script) else {
            return SelectionSnapshot::default();
        };
        let mut fields = output.split('\u{1f}');
        let optional = |value: Option<&str>| {
            value
                .map(str::trim)
                .filter(|value| !value.is_empty() && *value != "missing value")
                .map(str::to_owned)
        };
        SelectionSnapshot {
            selected_text: optional(fields.next()),
            file_path: optional(fields.next()),
            url: optional(fields.next()),
        }
    }
}

impl MacOsAccessibilityBridge for MacOsSystemFocusBridge {
    fn accessibility_permission(&self) -> AccessibilityPermission {
        accessibility_permission()
    }

    fn active_window(&mut self) -> Result<FocusSnapshot, FocusError> {
        if self.accessibility_permission() != AccessibilityPermission::Granted {
            return Err(FocusError::PermissionDenied);
        }
        let output = Self::script(
            r#"tell application "System Events"
set frontProcess to first application process whose frontmost is true
set AppleScript's text item delimiters to (ASCII character 31)
return {bundle identifier of frontProcess, unix id of frontProcess, name of front window of frontProcess} as text
end tell"#,
        )?;
        let fields = output.split('\u{1f}').collect::<Vec<_>>();
        if fields.len() < 3 {
            return Err(FocusError::SnapshotUnavailable(
                "front window metadata unavailable".into(),
            ));
        }
        Ok(FocusSnapshot {
            window: WindowMetadata {
                bundle_id: Some(fields[0].to_owned()),
                pid: fields[1].parse::<u32>().ok(),
                title: Some(fields[2].to_owned()),
            },
            selection: Self::optional_selection(),
        })
    }

    fn activate_window(
        &mut self,
        snapshot: &FocusSnapshot,
    ) -> Result<BackendRestoreResult, FocusError> {
        let Some(bundle_id) = snapshot.window.bundle_id.as_deref() else {
            return Err(FocusError::Unsupported(
                "front window has no bundle identifier".into(),
            ));
        };
        Self::validate_bundle_id(bundle_id)?;
        if self.accessibility_permission() != AccessibilityPermission::Granted {
            return Ok(BackendRestoreResult::PermissionDenied);
        }
        let output = Command::new("/usr/bin/osascript")
            .args([
                "-e",
                "on run argv\n tell application id (item 1 of argv) to activate\nend run",
                "--",
                bundle_id,
            ])
            .output()
            .map_err(|error| FocusError::RestoreFailed(error.to_string()))?;
        if output.status.success() {
            Ok(BackendRestoreResult::Restored)
        } else {
            Err(FocusError::RestoreFailed(
                String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn carbon_key_codes_use_hid_physical_constants() {
        for (key, expected) in [
            ("K", 0x28),
            ("P", 0x23),
            ("0", 0x1D),
            ("9", 0x19),
            ("F1", 0x7A),
            ("SPACE", 0x31),
        ] {
            assert_eq!(CarbonHotkeyBackend::key_code(key), Some(expected));
        }
    }

    #[test]
    fn carbon_modifier_masks_use_hitoolbox_constants() {
        for (name, expected) in [
            ("cmd", 0x0100),
            ("shift", 0x0200),
            ("opt", 0x0800),
            ("ctrl", 0x1000),
        ] {
            let hotkey = Hotkey::new([name], "P");
            assert_eq!(CarbonHotkeyBackend::modifiers(&hotkey), Some(expected));
        }
    }

    #[test]
    fn bundle_id_validation_rejects_osascript_injection() {
        for value in [
            "com.evil\"; do shell script \"id\"",
            r#"com.evil\"#,
            r#"com.evil\""#,
            "com.example app",
            "com.example\napp",
            "",
        ] {
            assert!(MacOsSystemFocusBridge::validate_bundle_id(value).is_err());
        }
        assert!(MacOsSystemFocusBridge::validate_bundle_id("com.example.App_1-2").is_ok());
    }

    #[test]
    fn utf16_chunking_preserves_surrogate_pairs_and_bounds_chunk_size() {
        let text = "a".repeat(19) + "🚀" + "中文测试";
        let chunks = chunk_utf16_for_cgevent(&text);
        assert!(chunks.len() >= 2);
        assert!(
            chunks
                .iter()
                .all(|chunk| chunk.len() <= MAX_UNICODE_CHUNK_UTF16)
        );
        let reconstructed: String = chunks
            .iter()
            .map(|chunk| String::from_utf16(chunk).expect("valid utf-16 without split surrogate"))
            .collect();
        assert_eq!(reconstructed, text);
    }

    #[test]
    fn snippet_injector_blocks_when_secure_input_active_or_permission_denied() {
        let expansion = SnippetExpansion {
            trigger: ":sig".into(),
            text: "Best,\n-- 2027-01-02".into(),
            backspace_count: 4,
            cursor_offset: 6,
            cursor_back_steps: 13,
        };
        let secure_on = crate::snippet_expander::SecureInputGuard::new(true);
        let mut mock = MockSnippetInjector::new(true);
        assert_eq!(
            mock.inject(&expansion, &secure_on),
            Err(SnippetInjectError::SecureInputActive)
        );
        assert!(mock.delivered.is_empty());

        let secure_off = crate::snippet_expander::SecureInputGuard::new(false);
        let mut denied = MockSnippetInjector::new(false);
        assert_eq!(
            denied.inject(&expansion, &secure_off),
            Err(SnippetInjectError::PermissionDenied)
        );

        let plan = mock.inject(&expansion, &secure_off).expect("mock inject");
        assert_eq!(plan.backspace_count, 4);
        assert_eq!(plan.cursor_back_steps, 13);
        assert_eq!(mock.delivered.len(), 1);
    }

    #[test]
    fn read_clipboard_refuses_when_secure_input_is_active() {
        let guard = crate::snippet_expander::SecureInputGuard::new(true);
        assert_eq!(read_clipboard_text(&guard), None);
    }
}
