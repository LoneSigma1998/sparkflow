//! macOS Carbon HIToolbox global hotkey registration with RAII cleanup.
//!
//! Uses `RegisterEventHotKey` + `InstallEventHandler` + `GetEventParameter`
//! against the application event target so Sparkflow can simultaneously
//! register a primary launcher hotkey (default `⌥Space`) and an optional
//! secondary Smart Clipboard hotkey (default `⇧⌘V`) without cross-firing.

use std::ffi::c_void;
use std::mem::size_of;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::null_mut;

use crate::shortcuts::parse_hotkey;

const K_EVENT_CLASS_KEYBOARD: u32 = u32::from_be_bytes(*b"keyb");
const K_EVENT_HOT_KEY_PRESSED: u32 = 5;
const K_EVENT_PARAM_DIRECT_OBJECT: u32 = u32::from_be_bytes(*b"----");
const TYPE_EVENT_HOT_KEY_ID: u32 = u32::from_be_bytes(*b"hkid");
const EVENT_NOT_HANDLED_ERR: i32 = -9874;
const SPARKFLOW_HOTKEY_SIGNATURE: u32 = u32::from_be_bytes(*b"SPKF");
const PRIMARY_HOTKEY_ID: u32 = 1;
const SECONDARY_HOTKEY_ID: u32 = 2;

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
    fn GetEventParameter(
        event: *mut c_void,
        name: u32,
        desired_type: u32,
        actual_type: *mut u32,
        buffer_size: usize,
        actual_size: *mut usize,
        data: *mut c_void,
    ) -> i32;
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

struct HotKeyEntry {
    id: u32,
    hotkey_ref: *mut c_void,
}

pub(crate) type HotKeyTrigger = Box<dyn Fn()>;

struct DispatchTable {
    entries: Vec<(u32, HotKeyTrigger)>,
}

unsafe extern "C" fn hotkey_trampoline(
    _next_handler: *mut c_void,
    event: *mut c_void,
    user_data: *mut c_void,
) -> i32 {
    if user_data.is_null() || event.is_null() {
        return EVENT_NOT_HANDLED_ERR;
    }
    let mut fired_id = EventHotKeyID {
        signature: 0,
        id: 0,
    };
    // SAFETY: `event` is a valid Carbon EventRef for the duration of the
    // callback and `fired_id` holds an initialized `EventHotKeyID`.
    let status = unsafe {
        GetEventParameter(
            event,
            K_EVENT_PARAM_DIRECT_OBJECT,
            TYPE_EVENT_HOT_KEY_ID,
            null_mut(),
            size_of::<EventHotKeyID>(),
            null_mut(),
            (&mut fired_id as *mut EventHotKeyID).cast(),
        )
    };
    if status != 0 || fired_id.signature != SPARKFLOW_HOTKEY_SIGNATURE {
        return EVENT_NOT_HANDLED_ERR;
    }
    // SAFETY: `user_data` is owned by `GlobalHotKey` and kept alive until
    // after `RemoveEventHandler` completes in `Drop`.
    let table = unsafe { &*(user_data as *const DispatchTable) };
    if let Some((_, callback)) = table.entries.iter().find(|(id, _)| *id == fired_id.id) {
        let _ = catch_unwind(AssertUnwindSafe(callback));
        return 0;
    }
    EVENT_NOT_HANDLED_ERR
}

/// Active Carbon global hotkey guard supporting primary (`⌥Space`) and optional
/// secondary (`⇧⌘V`) hotkeys with deterministic RAII cleanup on drop.
#[must_use]
pub(crate) struct GlobalHotKey {
    entries: Vec<HotKeyEntry>,
    handler_ref: *mut c_void,
    dispatch_table: *mut DispatchTable,
}

impl GlobalHotKey {
    /// Registers a single global hotkey such as `"alt+space"` (`⌥Space`).
    #[allow(dead_code)]
    pub(crate) fn register(spec: &str, on_trigger: HotKeyTrigger) -> Result<Self, String> {
        Self::register_pair(spec, on_trigger, None)
    }

    /// Registers a primary hotkey (ID 1) and an optional secondary hotkey (ID 2)
    /// sharing a single Carbon application event handler routed by `EventHotKeyID`.
    ///
    /// If the secondary hotkey cannot be registered (for example due to a system
    /// conflict or identical chord), registration degrades gracefully by logging
    /// a diagnostic and keeping the primary hotkey active.
    pub(crate) fn register_pair(
        primary_spec: &str,
        on_primary: HotKeyTrigger,
        secondary: Option<(&str, HotKeyTrigger)>,
    ) -> Result<Self, String> {
        let primary_parsed = parse_hotkey(primary_spec)?;
        // SAFETY: `GetApplicationEventTarget` is a standard HIToolbox query
        // called on the main thread during resident startup.
        let target = unsafe { GetApplicationEventTarget() };
        if target.is_null() {
            return Err("Carbon application event target unavailable".to_owned());
        }

        let mut dispatch_entries: Vec<(u32, HotKeyTrigger)> = Vec::with_capacity(2);
        dispatch_entries.push((PRIMARY_HOTKEY_ID, on_primary));

        let mut secondary_spec_parsed = None;
        if let Some((sec_spec, on_secondary)) = secondary {
            match parse_hotkey(sec_spec) {
                Ok(parsed)
                    if parsed.key_code == primary_parsed.key_code
                        && parsed.carbon_modifiers == primary_parsed.carbon_modifiers =>
                {
                    eprintln!(
                        "sparkflow-platform-macos: secondary hotkey '{sec_spec}' duplicates primary hotkey; skipping"
                    );
                }
                Ok(parsed) => {
                    dispatch_entries.push((SECONDARY_HOTKEY_ID, on_secondary));
                    secondary_spec_parsed = Some((sec_spec.to_owned(), parsed));
                }
                Err(error) => {
                    eprintln!(
                        "sparkflow-platform-macos: invalid secondary hotkey '{sec_spec}' ({error}); continuing with primary hotkey"
                    );
                }
            }
        }

        let dispatch_ptr = Box::into_raw(Box::new(DispatchTable {
            entries: dispatch_entries,
        }));
        let event_type = EventTypeSpec {
            event_class: K_EVENT_CLASS_KEYBOARD,
            event_kind: K_EVENT_HOT_KEY_PRESSED,
        };
        let mut handler_ref: *mut c_void = null_mut();
        // SAFETY: `event_type` points to a valid `EventTypeSpec` and
        // `dispatch_ptr` stays alive until `RemoveEventHandler` finishes.
        let handler_status = unsafe {
            InstallEventHandler(
                target,
                hotkey_trampoline,
                1,
                &event_type,
                dispatch_ptr.cast(),
                &mut handler_ref,
            )
        };
        if handler_status != 0 {
            // SAFETY: Handler installation failed so no external pointer exists.
            unsafe {
                drop(Box::from_raw(dispatch_ptr));
            }
            return Err(format!(
                "InstallEventHandler failed with OSStatus {handler_status}"
            ));
        }

        let mut registered = Vec::with_capacity(2);
        let primary_id = EventHotKeyID {
            signature: SPARKFLOW_HOTKEY_SIGNATURE,
            id: PRIMARY_HOTKEY_ID,
        };
        let mut primary_ref: *mut c_void = null_mut();
        // SAFETY: `target` is valid and `primary_ref` receives the opaque handle.
        let primary_status = unsafe {
            RegisterEventHotKey(
                primary_parsed.key_code,
                primary_parsed.carbon_modifiers,
                primary_id,
                target,
                0,
                &mut primary_ref,
            )
        };
        if primary_status != 0 {
            // SAFETY: Clean up the installed handler before reclaiming `dispatch_ptr`.
            unsafe {
                if !handler_ref.is_null() {
                    RemoveEventHandler(handler_ref);
                }
                drop(Box::from_raw(dispatch_ptr));
            }
            return Err(format!(
                "RegisterEventHotKey('{primary_spec}') failed with OSStatus {primary_status}"
            ));
        }
        registered.push(HotKeyEntry {
            id: PRIMARY_HOTKEY_ID,
            hotkey_ref: primary_ref,
        });

        if let Some((sec_spec, sec_parsed)) = secondary_spec_parsed {
            let sec_id = EventHotKeyID {
                signature: SPARKFLOW_HOTKEY_SIGNATURE,
                id: SECONDARY_HOTKEY_ID,
            };
            let mut sec_ref: *mut c_void = null_mut();
            // SAFETY: `target` is valid and `sec_ref` receives the opaque handle.
            let sec_status = unsafe {
                RegisterEventHotKey(
                    sec_parsed.key_code,
                    sec_parsed.carbon_modifiers,
                    sec_id,
                    target,
                    0,
                    &mut sec_ref,
                )
            };
            if sec_status == 0 {
                registered.push(HotKeyEntry {
                    id: SECONDARY_HOTKEY_ID,
                    hotkey_ref: sec_ref,
                });
            } else {
                eprintln!(
                    "sparkflow-platform-macos: secondary hotkey '{sec_spec}' unavailable (OSStatus {sec_status}); continuing with primary hotkey"
                );
            }
        }

        Ok(Self {
            entries: registered,
            handler_ref,
            dispatch_table: dispatch_ptr,
        })
    }
}

impl Drop for GlobalHotKey {
    fn drop(&mut self) {
        // SAFETY: Unregister every hotkey and remove the event handler before
        // reclaiming the dispatch table so Carbon can never invoke freed memory.
        unsafe {
            for entry in &self.entries {
                if !entry.hotkey_ref.is_null() {
                    let _ = entry.id;
                    UnregisterEventHotKey(entry.hotkey_ref);
                }
            }
            if !self.handler_ref.is_null() {
                RemoveEventHandler(self.handler_ref);
            }
            if !self.dispatch_table.is_null() {
                drop(Box::from_raw(self.dispatch_table));
            }
        }
    }
}
