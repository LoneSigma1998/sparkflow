//! AppKit event forwarding primitives for the Sparkflow bar.
//!
//! Text input is delegated to the native `NSTextField` delegate in the view layer.
//! This module only translates physical command keys and owns the monitor token so
//! closing a panel always unregisters its monitor.

use std::cell::Cell;
use std::ptr::NonNull;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use block2::RcBlock;
use objc2::runtime::AnyObject;
use objc2_app_kit::{NSEvent, NSEventMask, NSEventModifierFlags};
use sparkflow_ui_protocol::{UiIntent, UiIntentKind};

pub type RefreshCallback = Arc<dyn Fn() + Send + Sync + 'static>;
pub type IntentSink = Arc<dyn Fn(UiIntent, RefreshCallback) + Send + Sync + 'static>;

/// A local monitor token that unregisters itself when the panel closes.
#[must_use]
pub struct EventMonitor {
    token: objc2::rc::Retained<AnyObject>,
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

/// Installs a key-only monitor. Search text remains owned by the native field
/// editor and is intentionally excluded here so IME composition is untouched.
pub(crate) fn install_keyboard_monitor(
    sequence: Arc<AtomicU64>,
    sink: IntentSink,
    completion: RefreshCallback,
    search_focused: Rc<Cell<bool>>,
) -> Option<EventMonitor> {
    let block = RcBlock::new(move |event_ptr: NonNull<NSEvent>| -> *mut NSEvent {
        // SAFETY: AppKit supplies a live event pointer for the duration of the callback.
        let event = unsafe { event_ptr.as_ref() };
        if search_focused.get() {
            return event_ptr.as_ptr();
        }
        if let Some(key) = key_name_for_event(event) {
            let next = sequence.fetch_add(1, Ordering::AcqRel).saturating_add(1);
            sink(
                UiIntent::new(next, UiIntentKind::KeyPress { key: key.into() }),
                Arc::clone(&completion),
            );
        }
        event_ptr.as_ptr()
    });
    let token = unsafe {
        NSEvent::addLocalMonitorForEventsMatchingMask_handler(NSEventMask::KeyDown, &block)
    }?;
    Some(EventMonitor { token })
}

/// Converts a native command key to the protocol key name.
///
/// The caller owns sequence allocation because text delegates and button targets
/// share the same monotonic intent stream. Command-modified shortcuts are left to
/// AppKit, and private-use function-key characters never become search text.
pub(crate) fn key_name_for_event(event: &NSEvent) -> Option<&'static str> {
    let flags = event.modifierFlags();
    if flags.intersects(NSEventModifierFlags::Command | NSEventModifierFlags::Control) {
        return None;
    }
    let key = match event.keyCode() {
        126 => "up",
        125 => "down",
        124 => "right",
        53 => "escape",
        48 => "tab",
        36 if flags.contains(NSEventModifierFlags::Shift) => "shift+enter",
        36 => "enter",
        _ => return None,
    };
    Some(key)
}

#[must_use]
pub(crate) fn search_intent(sequence: u64, query: String) -> UiIntent {
    UiIntent::new(sequence, UiIntentKind::SearchChanged { query })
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
#[allow(dead_code)]
pub(crate) fn dismiss_intent(sequence: u64) -> UiIntent {
    UiIntent::new(sequence, UiIntentKind::Dismiss)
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
    }
}
