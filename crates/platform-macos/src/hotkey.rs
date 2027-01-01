//! macOS Carbon HIToolbox global hotkey registration with RAII cleanup.
//!
//! Uses `RegisterEventHotKey` + `InstallEventHandler` against the application
//! event target so pressing the configured global hotkey (default `⌥Space`)
//! toggles the Sparkflow launcher from any foreground application.

use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::null_mut;

use crate::shortcuts::parse_hotkey;

const K_EVENT_CLASS_KEYBOARD: u32 = u32::from_be_bytes(*b"keyb");
const K_EVENT_HOT_KEY_PRESSED: u32 = 5;
const SPARKFLOW_HOTKEY_SIGNATURE: u32 = u32::from_be_bytes(*b"SPKF");
const SPARKFLOW_HOTKEY_ID: u32 = 1;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct EventHotKeyID {
    signature: u32,
    id: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct EventTypeSpec {
    event_class: u32,
    event_kind: u32,
}

type EventHandlerProc = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> i32;

#[link(name = "Carbon", kind = "framework")]
unsafe extern "C" {
    fn GetApplicationEventTarget() -> *mut c_void;
    fn InstallEventHandler(
        target: *mut c_void,
        handler: EventHandlerProc,
        num_types: usize,
        list: *const EventTypeSpec,
        user_data: *mut c_void,
        out_ref: *mut *mut c_void,
    ) -> i32;
    fn RemoveEventHandler(handler_ref: *mut c_void) -> i32;
    fn RegisterEventHotKey(
        hotkey_code: u32,
        hotkey_modifiers: u32,
        hotkey_id: EventHotKeyID,
        target: *mut c_void,
        options: u32,
        out_ref: *mut *mut c_void,
    ) -> i32;
    fn UnregisterEventHotKey(hotkey_ref: *mut c_void) -> i32;
}

unsafe extern "C" fn hotkey_trampoline(
    _next_handler: *mut c_void,
    _event: *mut c_void,
    user_data: *mut c_void,
) -> i32 {
    if !user_data.is_null() {
        // SAFETY: `user_data` is owned by `GlobalHotKey` and kept alive until
        // after `RemoveEventHandler` runs in `Drop`.
        let callback = unsafe { &*(user_data as *const Box<dyn Fn()>) };
        let _ = catch_unwind(AssertUnwindSafe(callback));
    }
    0
}

/// Active Carbon global hotkey handle that unregisters cleanly on drop.
#[must_use]
pub(crate) struct GlobalHotKey {
    hotkey_ref: *mut c_void,
    handler_ref: *mut c_void,
    callback: *mut Box<dyn Fn()>,
}

impl GlobalHotKey {
    /// Registers a global hotkey such as `"alt+space"` (`⌥Space`).
    /// Returns a descriptive error instead of panicking if registration fails.
    pub(crate) fn register(spec: &str, on_trigger: Box<dyn Fn()>) -> Result<Self, String> {
        let parsed = parse_hotkey(spec)?;
        // SAFETY: `GetApplicationEventTarget` is a standard HIToolbox query
        // called on the main thread during resident startup.
        let target = unsafe { GetApplicationEventTarget() };
        if target.is_null() {
            return Err("Carbon application event target unavailable".to_owned());
        }

        let callback_ptr = Box::into_raw(Box::new(on_trigger));
        let event_type = EventTypeSpec {
            event_class: K_EVENT_CLASS_KEYBOARD,
            event_kind: K_EVENT_HOT_KEY_PRESSED,
        };
        let mut handler_ref: *mut c_void = null_mut();
        // SAFETY: `event_type` points to a single valid `EventTypeSpec`, and
        // `callback_ptr` remains valid until `RemoveEventHandler` completes.
        let handler_status = unsafe {
            InstallEventHandler(
                target,
                hotkey_trampoline,
                1,
                &event_type,
                callback_ptr.cast(),
                &mut handler_ref,
            )
        };
        if handler_status != 0 {
            // SAFETY: Handler installation failed so no external reference exists.
            unsafe {
                drop(Box::from_raw(callback_ptr));
            }
            return Err(format!(
                "InstallEventHandler failed with OSStatus {handler_status}"
            ));
        }

        let hotkey_id = EventHotKeyID {
            signature: SPARKFLOW_HOTKEY_SIGNATURE,
            id: SPARKFLOW_HOTKEY_ID,
        };
        let mut hotkey_ref: *mut c_void = null_mut();
        // SAFETY: `target` is valid and `hotkey_ref` receives the opaque handle.
        let register_status = unsafe {
            RegisterEventHotKey(
                parsed.key_code,
                parsed.carbon_modifiers,
                hotkey_id,
                target,
                0,
                &mut hotkey_ref,
            )
        };
        if register_status != 0 {
            // SAFETY: Clean up the installed handler before dropping `callback_ptr`.
            unsafe {
                if !handler_ref.is_null() {
                    RemoveEventHandler(handler_ref);
                }
                drop(Box::from_raw(callback_ptr));
            }
            return Err(format!(
                "RegisterEventHotKey('{spec}') failed with OSStatus {register_status}"
            ));
        }

        Ok(Self {
            hotkey_ref,
            handler_ref,
            callback: callback_ptr,
        })
    }
}

impl Drop for GlobalHotKey {
    fn drop(&mut self) {
        // SAFETY: Unregister the hotkey and remove the event handler before
        // reclaiming the callback allocation so Carbon can never invoke freed memory.
        unsafe {
            if !self.hotkey_ref.is_null() {
                UnregisterEventHotKey(self.hotkey_ref);
            }
            if !self.handler_ref.is_null() {
                RemoveEventHandler(self.handler_ref);
            }
            if !self.callback.is_null() {
                drop(Box::from_raw(self.callback));
            }
        }
    }
}
