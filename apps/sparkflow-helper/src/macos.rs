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
use crate::snippet_expander::SecureInputDetector;
use std::collections::{HashMap, VecDeque};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};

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
        if key.len() == 1 && key.as_bytes()[0].is_ascii_uppercase() {
            return Some(u32::from(key.as_bytes()[0] - b'A'));
        }
        if key.len() == 1 && key.as_bytes()[0].is_ascii_digit() {
            return key.parse::<u32>().ok().map(|number| number + 29);
        }
        key.strip_prefix('F')
            .and_then(|value| value.parse::<u32>().ok())
            .filter(|number| (1..=24).contains(number))
            .map(|number| 0x7a + number)
    }

    fn modifiers(hotkey: &Hotkey) -> Option<u32> {
        hotkey.modifiers.iter().try_fold(0_u32, |bits, modifier| {
            let bit = match modifier.as_str() {
                "cmd" | "command" | "meta" => 1 << 20,
                "ctrl" | "control" => 1 << 18,
                "alt" | "option" | "opt" => 1 << 19,
                "shift" => 1 << 17,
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
        let Some(reference) = self
            .registered
            .remove(hotkey)
            .map(|value| value as *mut std::ffi::c_void)
        else {
            return Ok(());
        };
        #[cfg(target_os = "macos")]
        unsafe {
            let status = UnregisterEventHotKey(reference);
            if status != 0 {
                return Err(HotkeyError::Backend(format!(
                    "UnregisterEventHotKey status {status}"
                )));
            }
        }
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
        if self.accessibility_permission() != AccessibilityPermission::Granted {
            return Ok(BackendRestoreResult::PermissionDenied);
        }
        let Some(bundle_id) = snapshot.window.bundle_id.as_deref() else {
            return Err(FocusError::Unsupported(
                "front window has no bundle identifier".into(),
            ));
        };
        let escaped = bundle_id.replace('"', "\\\"");
        match Self::script(&format!("tell application id \"{escaped}\" to activate")) {
            Ok(_) => Ok(BackendRestoreResult::Restored),
            Err(error) => Err(FocusError::RestoreFailed(error.to_string())),
        }
    }
}
