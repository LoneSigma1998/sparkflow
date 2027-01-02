//! AppKit event forwarding primitives for the Sparkflow bar.
//!
//! Text editing stays owned by the native `NSTextField` field editor so macOS
//! CJK IME composition works natively. This module inspects live field-editor
//! marked-text and cursor positions before delegating shortcut arbitration to
//! the pure Rust `shortcuts::classify_key_event` engine.

#![allow(deprecated)]

use std::cell::{Cell, RefCell};
use std::ptr::{NonNull, null_mut};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use block2::RcBlock;
use objc2::MainThreadMarker;
use objc2::rc::{Retained, autoreleasepool};
use objc2::runtime::AnyObject;
use objc2_app_kit::{
    NSApplicationActivationOptions, NSEvent, NSEventMask, NSEventModifierFlags,
    NSRunningApplication, NSTextField, NSTextInputClient, NSTextView, NSWindow, NSWorkspace,
};
use sparkflow_ui_protocol::{KeyboardMode, UiIntent, UiIntentKind};

use crate::asset_loader::RedrawCallback;
use crate::clipboard_monitor::record_previous_app_pid;
use crate::shortcuts::{CursorState, KeyAction, KeyModifiers, classify_key_event};

pub use crate::types::{IntentSink, RefreshCallback};

pub(crate) type RefreshSink = Rc<dyn Fn()>;

pub(crate) struct FocusTracker {
    previous_app: RefCell<Option<Retained<NSRunningApplication>>>,
}

impl FocusTracker {
    pub(crate) fn new() -> Self {
        Self {
            previous_app: RefCell::new(None),
        }
    }

    pub(crate) fn capture_frontmost(&self) {
        let workspace = NSWorkspace::sharedWorkspace();
        let current_pid = NSRunningApplication::currentApplication().processIdentifier();
        if let Some(frontmost) = workspace.frontmostApplication()
            && frontmost.processIdentifier() != current_pid
        {
            #[cfg(feature = "diag-trace")]
            {
                let bundle_id = frontmost.bundleIdentifier().map(|id| id.to_string());
                crate::diag_trace::focus_capture(bundle_id.as_deref());
            }
            record_previous_app_pid(frontmost.processIdentifier());
            *self.previous_app.borrow_mut() = Some(frontmost);
        }
    }

    pub(crate) fn restore_previous(&self) {
        if let Some(previous) = self.previous_app.borrow_mut().take() {
            #[cfg(feature = "diag-trace")]
            let bundle_id = previous.bundleIdentifier().map(|id| id.to_string());
            let restored = previous
                .activateWithOptions(NSApplicationActivationOptions::ActivateIgnoringOtherApps);
            #[cfg(feature = "diag-trace")]
            crate::diag_trace::focus_restore(bundle_id.as_deref(), restored);
            #[cfg(not(feature = "diag-trace"))]
            let _ = restored;
        }
    }
}

pub(crate) fn make_main_refresh(refresh: RefreshSink, mtm: MainThreadMarker) -> RefreshCallback {
    let bound = Arc::new(dispatch2::MainThreadBound::new(refresh, mtm));
    Arc::new(move || {
        let bound = Arc::clone(&bound);
        dispatch2::DispatchQueue::main().exec_async(move || {
            let mtm = MainThreadMarker::new().expect("main queue must run on the main thread");
            autoreleasepool(|_| {
                (bound.get(mtm))();
            });
        });
    })
}

pub(crate) fn make_coalesced_redraw(refresh: RefreshCallback) -> RedrawCallback {
    let pending = Arc::new(AtomicBool::new(false));
    Arc::new(move || {
        if pending
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let pending_clear = Arc::clone(&pending);
        let refresh = Arc::clone(&refresh);
        dispatch2::DispatchQueue::main().exec_async(move || {
            pending_clear.store(false, Ordering::Release);
            refresh();
        });
    })
}

/// A local monitor token that unregisters itself when the panel closes.
#[must_use]
pub struct EventMonitor {
    token: Retained<AnyObject>,
}

impl std::fmt::Debug for EventMonitor {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("EventMonitor")
    }
}

impl Drop for EventMonitor {
    fn drop(&mut self) {
        // SAFETY: `token` is the object returned by AppKit for this monitor.
        unsafe { NSEvent::removeMonitor(&self.token) };
    }
}

/// Installs an Alfred 6 local `KeyDown` monitor that protects CJK IME
/// composition, respects search-field cursor position for `→`, and consumes
/// handled shortcuts so `NSTextField` neither beeps nor double-dispatches.
pub(crate) fn install_keyboard_monitor(
    panel: Retained<NSWindow>,
    search: Retained<NSTextField>,
    search_focused: Rc<Cell<bool>>,
    current_key_context: Rc<dyn Fn() -> (KeyboardMode, bool)>,
    on_action: Rc<dyn Fn(KeyAction)>,
) -> Option<EventMonitor> {
    let block = RcBlock::new(move |event_ptr: NonNull<NSEvent>| -> *mut NSEvent {
        // SAFETY: AppKit supplies a live event pointer for the duration of the callback.
        let event = unsafe { event_ptr.as_ref() };
        if !panel.isVisible() || !panel.isKeyWindow() {
            return event_ptr.as_ptr();
        }
        let cursor = read_cursor_state(&search, search_focused.get());
        let search_is_empty = search.stringValue().is_empty();
        let (mode, has_overlay) = current_key_context();
        let modifiers = modifiers_from_flags(event.modifierFlags());
        let action = classify_key_event(
            event.keyCode(),
            modifiers,
            cursor,
            mode,
            search_is_empty,
            has_overlay,
        );
        if action == KeyAction::PassThrough {
            return event_ptr.as_ptr();
        }
        on_action(action);
        // Returning NULL consumes the event so NSTextField does not beep or double-fire.
        null_mut()
    });
    let token = unsafe {
        NSEvent::addLocalMonitorForEventsMatchingMask_handler(NSEventMask::KeyDown, &block)
    }?;
    Some(EventMonitor { token })
}

pub(crate) fn read_cursor_state(search: &NSTextField, focused: bool) -> CursorState {
    if let Some(editor) = search.currentEditor() {
        let range = editor.selectedRange();
        let text_len = editor.string().length();
        let has_marked_text = editor
            .downcast::<NSTextView>()
            .is_ok_and(|view| view.hasMarkedText());
        return CursorState {
            focused: true,
            text_len,
            cursor_pos: range.location,
            selection_len: range.length,
            has_marked_text,
        };
    }
    let text_len = search.stringValue().length();
    CursorState {
        focused,
        text_len,
        cursor_pos: text_len,
        selection_len: 0,
        has_marked_text: false,
    }
}

pub(crate) fn modifiers_from_flags(flags: NSEventModifierFlags) -> KeyModifiers {
    KeyModifiers {
        command: flags.contains(NSEventModifierFlags::Command),
        control: flags.contains(NSEventModifierFlags::Control),
        option: flags.contains(NSEventModifierFlags::Option),
        shift: flags.contains(NSEventModifierFlags::Shift),
        fn_key: flags.contains(NSEventModifierFlags::Function),
    }
}

#[must_use]
pub(crate) fn search_intent(sequence: u64, query: String) -> UiIntent {
    UiIntent::new(sequence, UiIntentKind::SearchChanged { query })
}

#[must_use]
pub(crate) fn open_studio_intent(sequence: u64) -> UiIntent {
    UiIntent::new(
        sequence,
        UiIntentKind::OpenStudio {
            workflow_id: String::new(),
        },
    )
}

#[must_use]
pub(crate) fn dismiss_intent(sequence: u64) -> UiIntent {
    UiIntent::new(sequence, UiIntentKind::Dismiss)
}

#[must_use]
#[allow(dead_code)]
pub(crate) fn permission_intent(sequence: u64, allowed: bool) -> UiIntent {
    UiIntent::new(sequence, UiIntentKind::PermissionDecision { allowed })
}

#[must_use]
#[allow(dead_code)]
pub(crate) fn execute_intent(sequence: u64, workflow_id: String) -> UiIntent {
    UiIntent::new(sequence, UiIntentKind::Execute { workflow_id })
}

#[must_use]
pub(crate) fn is_private_function_key(character: char) -> bool {
    ('\u{F700}'..='\u{F8FF}').contains(&character)
}

/// Returns whether a field-editor string is a command/control artifact rather
/// than user text. Arrow/function private-use characters are always ignored.
#[must_use]
pub(crate) fn should_ignore_search_text(value: &str) -> bool {
    value
        .chars()
        .any(|character| character.is_control() || is_private_function_key(character))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_function_keys_are_not_text() {
        assert!(is_private_function_key('\u{F700}'));
        assert!(is_private_function_key('\u{F8FF}'));
        assert!(!is_private_function_key('a'));
    }

    #[test]
    fn delegate_helpers_keep_protocol_intents_typed() {
        assert!(matches!(
            search_intent(1, "sqrt(9)".into()).kind,
            UiIntentKind::SearchChanged { .. }
        ));
        assert!(matches!(
            permission_intent(2, true).kind,
            UiIntentKind::PermissionDecision { allowed: true }
        ));
        assert!(matches!(
            execute_intent(3, "workflow".into()).kind,
            UiIntentKind::Execute { .. }
        ));
        assert!(matches!(dismiss_intent(4).kind, UiIntentKind::Dismiss));
        assert!(matches!(
            open_studio_intent(5).kind,
            UiIntentKind::OpenStudio { .. }
        ));
    }
}
