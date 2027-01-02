//! AppKit event forwarding primitives for the Sparkflow bar.
//!
//! Text editing stays owned by the native `NSTextField` field editor so macOS
//! CJK IME composition works natively. This module inspects live field-editor
//! marked-text and cursor positions before delegating shortcut arbitration to
//! the pure Rust `shortcuts::classify_key_event` engine.

#![allow(deprecated)]

use std::cell::{Cell, RefCell};
use std::ptr::{NonNull, null_mut};
use std::rc::{Rc, Weak};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use block2::RcBlock;
use objc2::MainThreadMarker;
use objc2::rc::{Retained, autoreleasepool};
use objc2::runtime::AnyObject;
use objc2_app_kit::{
    NSApplicationActivationOptions, NSEvent, NSEventMask, NSEventModifierFlags, NSEventType,
    NSRunningApplication, NSTextField, NSTextInputClient, NSTextView, NSWindow, NSWorkspace,
};
use objc2_foundation::NSString;
use sparkflow_ui_protocol::{KeyboardMode, UiIntent, UiIntentKind};

use crate::appkit::{RenderState, refresh_session};
use crate::asset_loader::RedrawCallback;
use crate::clipboard_monitor::record_previous_app_pid;
use crate::compact_list::active_mode_str;
use crate::diag_trace;
use crate::large_type::{extract_large_type_raw_expression, extract_large_type_text};
use crate::quicklook::{ShiftQuickLookTapDetector, extract_quicklook_target_path};
use crate::render_helpers::write_string_to_pasteboard;
use crate::session_state::{SharedSequence, arm_pending_hide, clear_pending_hide};
use crate::shortcuts::{
    CursorState, KeyAction, KeyModifiers, QuickSelectResolution, classify_key_event,
    extract_copy_text, is_executable_key_action, quick_select_digit_from_key,
    resolve_viewport_quick_select,
};
use crate::types::{RenderMode, SnapshotSource};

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

    pub(crate) fn previous_app_pid(&self) -> Option<i32> {
        self.previous_app
            .borrow()
            .as_ref()
            .map(|app| app.processIdentifier())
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

/// Installs the SINGLE Alfred 6 local `KeyDown | FlagsChanged` monitor that:
/// 1. Arbitrates ALL `KeyDown` events while Large Type is visible at the very
///    top (guaranteeing zero FIFO race and zero Esc/key leak-through to search),
/// 2. Protects CJK IME composition (`hasMarkedText()`), while still delivering
///    `FlagsChanged` so modifier preview & Shift-QuickLook state clears cleanly,
/// 3. Respects search-field cursor position for `→`, and consumes handled
///    `KeyDown` shortcuts so `NSTextField` neither beeps nor double-dispatches.
#[allow(clippy::too_many_arguments)]
pub(crate) fn install_keyboard_monitor(
    panel: Retained<NSWindow>,
    search: Retained<NSTextField>,
    search_focused: Rc<Cell<bool>>,
    is_large_type_visible: Rc<dyn Fn() -> bool>,
    on_large_type_key: Rc<dyn Fn(u16, KeyModifiers)>,
    current_key_context: Rc<dyn Fn() -> (KeyboardMode, bool)>,
    on_action: Rc<dyn Fn(KeyAction)>,
    on_flags_changed: Rc<dyn Fn(KeyModifiers, CursorState, KeyboardMode)>,
    on_any_key_down: Rc<dyn Fn()>,
) -> Option<EventMonitor> {
    let block = RcBlock::new(move |event_ptr: NonNull<NSEvent>| -> *mut NSEvent {
        // SAFETY: AppKit supplies a live event pointer for the duration of the callback.
        let event = unsafe { event_ptr.as_ref() };
        let modifiers = modifiers_from_flags(event.modifierFlags());

        // Single-arbiter Large Type intercept: when Large Type is visible,
        // consume EVERY KeyDown right here so Esc never clears the search box
        // and ordinary keys never execute workflows or move selection.
        if is_large_type_visible() {
            if event.r#type() == NSEventType::KeyDown {
                on_large_type_key(event.keyCode(), modifiers);
                return null_mut();
            }
            return event_ptr.as_ptr();
        }

        if !panel.isVisible() || !panel.isKeyWindow() {
            return event_ptr.as_ptr();
        }
        let cursor = read_cursor_state(&search, search_focused.get());
        let (mode, has_overlay) = current_key_context();

        if event.r#type() == NSEventType::FlagsChanged {
            // Always forward `FlagsChanged` even when `cursor.has_marked_text` is true
            // so `ModifierPreviewState` and `ShiftQuickLookTapDetector` can execute their
            // built-in IME reset logic and never leave stale modifier state stuck.
            on_flags_changed(modifiers, cursor, mode);
            return event_ptr.as_ptr();
        }

        on_any_key_down();
        let search_is_empty = search.stringValue().is_empty();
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
    let mask = NSEventMask::KeyDown | NSEventMask::FlagsChanged;
    let token = unsafe { NSEvent::addLocalMonitorForEventsMatchingMask_handler(mask, &block) }?;
    Some(EventMonitor { token })
}

/// Interactive callbacks built for an active macOS launcher session.
pub(crate) struct SessionInputHandlers {
    pub(crate) is_large_type_visible: Rc<dyn Fn() -> bool>,
    pub(crate) on_large_type_key: Rc<dyn Fn(u16, KeyModifiers)>,
    pub(crate) on_key_action: Rc<dyn Fn(KeyAction)>,
    pub(crate) on_flags_changed: Rc<dyn Fn(KeyModifiers, CursorState, KeyboardMode)>,
    pub(crate) on_any_key_down: Rc<dyn Fn()>,
}

/// Builds the interactive Large Type, `KeyAction`, `FlagsChanged` (real-time
/// modifier preview + bare-`Shift` Quick Look tap), and `KeyDown` callbacks for
/// an active macOS launcher session.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_session_input_handlers(
    state_weak: Weak<RenderState>,
    source: SnapshotSource,
    sink: IntentSink,
    sequence: SharedSequence,
    completion: RefreshCallback,
    pending_hide: Rc<Cell<Option<u64>>>,
    focus: Rc<FocusTracker>,
    mode: RenderMode,
    mtm: MainThreadMarker,
) -> SessionInputHandlers {
    let shift_detector = Rc::new(RefCell::new(ShiftQuickLookTapDetector::new()));

    let state_for_keys = state_weak.clone();
    let source_for_keys = Arc::clone(&source);
    let sink_for_keys = Arc::clone(&sink);
    let seq_for_keys = sequence.clone();
    let completion_for_keys = Arc::clone(&completion);
    let pending_for_keys = Rc::clone(&pending_hide);
    let focus_for_keys = Rc::clone(&focus);
    let shift_for_keys = Rc::clone(&shift_detector);

    let hide_now: Rc<dyn Fn()> = {
        let state_hide = state_weak.clone();
        let pending_hide = Rc::clone(&pending_hide);
        let focus_hide = Rc::clone(&focus);
        let sink_hide = Arc::clone(&sink);
        let seq_hide = sequence.clone();
        let completion_hide = Arc::clone(&completion);
        let shift_hide = Rc::clone(&shift_detector);
        Rc::new(move || {
            let Some(state) = state_hide.upgrade() else {
                return;
            };
            state
                .resign_recheck_gen
                .set(state.resign_recheck_gen.get().wrapping_add(1));
            state.large_type.dismiss();
            state.quicklook.close();
            state.held_modifiers.borrow_mut().reset();
            shift_hide.borrow_mut().reset();
            clear_pending_hide(&pending_hide);
            if let Some(window) = state.content.window() {
                window.orderOut(None);
            }
            state.search_focused.set(false);
            diag_trace::panel_hide(active_mode_str(&state));
            focus_hide.restore_previous();
            sink_hide(
                dismiss_intent(seq_hide.next_sequence()),
                Arc::clone(&completion_hide),
            );
        })
    };

    let hide_for_keys = Rc::clone(&hide_now);
    let on_key_action: Rc<dyn Fn(KeyAction)> = Rc::new(move |key_action| {
        let Some(state) = state_for_keys.upgrade() else {
            return;
        };
        let next = || seq_for_keys.next_sequence();
        match key_action {
            KeyAction::PassThrough => {}
            KeyAction::KeyPress("cmd+y") => {
                let latest = source_for_keys();
                seq_for_keys.sync_from_snapshot(latest.sequence);
                if let Some(path) = extract_quicklook_target_path(&latest)
                    && state.quicklook.toggle_path(&path)
                {
                    if !state.quicklook.is_visible()
                        && let Some(window) = state.content.window()
                        && window.isVisible()
                    {
                        window.makeKeyAndOrderFront(None);
                        window.makeFirstResponder(Some(&state.search));
                    }
                    return;
                }
                if state.quicklook.close() {
                    if let Some(window) = state.content.window()
                        && window.isVisible()
                    {
                        window.makeKeyAndOrderFront(None);
                        window.makeFirstResponder(Some(&state.search));
                    }
                    return;
                }
                let seq = next();
                sink_for_keys(
                    UiIntent::new(
                        seq,
                        UiIntentKind::KeyPress {
                            key: "cmd+y".into(),
                        },
                    ),
                    Arc::clone(&completion_for_keys),
                );
            }
            KeyAction::KeyPress(key) => {
                if let Some(digit) = quick_select_digit_from_key(key) {
                    let latest = source_for_keys();
                    seq_for_keys.sync_from_snapshot(latest.sequence);
                    let viewport = *state.viewport.borrow();
                    let rendered_seq = state.rendered_sequence.get();
                    match resolve_viewport_quick_select(
                        &latest,
                        Some(rendered_seq),
                        viewport,
                        digit,
                    ) {
                        QuickSelectResolution::SmartClipboardCategory(cat_key) => {
                            sink_for_keys(
                                UiIntent::new(
                                    next(),
                                    UiIntentKind::KeyPress {
                                        key: cat_key.into(),
                                    },
                                ),
                                Arc::clone(&completion_for_keys),
                            );
                        }
                        QuickSelectResolution::ExecuteItem {
                            global_index,
                            item_id,
                        } => {
                            let select_seq = next();
                            let exec_seq = next();
                            arm_pending_hide(&pending_for_keys, exec_seq);
                            sink_for_keys(
                                UiIntent::new(
                                    select_seq,
                                    UiIntentKind::Select {
                                        index: global_index,
                                    },
                                ),
                                Arc::new(|| {}),
                            );
                            sink_for_keys(
                                UiIntent::new(
                                    exec_seq,
                                    UiIntentKind::Execute {
                                        workflow_id: item_id,
                                    },
                                ),
                                Arc::clone(&completion_for_keys),
                            );
                        }
                        QuickSelectResolution::Ignore => {}
                    }
                    return;
                }
                let seq = next();
                if matches!(key, "tab" | "enter" | "right" | "cmd+backspace")
                    || key.ends_with("+enter")
                {
                    state.search_sync.mark_programmatic_replace(seq);
                }
                if is_executable_key_action(key_action) {
                    arm_pending_hide(&pending_for_keys, seq);
                }
                sink_for_keys(
                    UiIntent::new(seq, UiIntentKind::KeyPress { key: key.into() }),
                    Arc::clone(&completion_for_keys),
                );
            }
            KeyAction::OpenStudio => {
                let seq = next();
                arm_pending_hide(&pending_for_keys, seq);
                sink_for_keys(open_studio_intent(seq), Arc::clone(&completion_for_keys));
            }
            KeyAction::CopySelection => {
                let latest = source_for_keys();
                seq_for_keys.sync_from_snapshot(latest.sequence);
                if let Some(text) = extract_copy_text(&latest) {
                    let _ = write_string_to_pasteboard(&text);
                }
            }
            KeyAction::LargeType | KeyAction::LargeTypeRaw => {
                let latest = source_for_keys();
                seq_for_keys.sync_from_snapshot(latest.sequence);
                let text = if key_action == KeyAction::LargeTypeRaw {
                    extract_large_type_raw_expression(&latest)
                } else {
                    extract_large_type_text(&latest)
                };
                if let Some(text) = text {
                    let restore_window = state.content.window();
                    let restore_search = Some(state.search.clone());
                    state
                        .large_type
                        .show(&text, restore_window, restore_search, mtm);
                }
            }
            KeyAction::ExitModalMode => {
                if state.quicklook.close() {
                    if let Some(window) = state.content.window()
                        && window.isVisible()
                    {
                        window.makeKeyAndOrderFront(None);
                        window.makeFirstResponder(Some(&state.search));
                    }
                    return;
                }
                let seq = next();
                state.search_sync.mark_programmatic_replace(seq);
                sink_for_keys(
                    UiIntent::new(
                        seq,
                        UiIntentKind::KeyPress {
                            key: "escape".into(),
                        },
                    ),
                    Arc::clone(&completion_for_keys),
                );
            }
            KeyAction::ClearSearch => {
                if state.quicklook.close() {
                    return;
                }
                let seq = next();
                state.search_sync.mark_programmatic_replace(seq);
                state.search.setStringValue(&NSString::from_str(""));
                state.hint.setHidden(state.search_focused.get());
                sink_for_keys(
                    search_intent(seq, String::new()),
                    Arc::clone(&completion_for_keys),
                );
            }
            KeyAction::HidePanel => {
                let _ = (&focus_for_keys, &shift_for_keys);
                hide_for_keys();
            }
        }
    });

    let state_for_lt_vis = state_weak.clone();
    let is_large_type_visible: Rc<dyn Fn() -> bool> = Rc::new(move || {
        state_for_lt_vis
            .upgrade()
            .is_some_and(|st| st.large_type.is_visible())
    });

    let state_for_lt_key = state_weak.clone();
    let hide_for_lt = Rc::clone(&hide_now);
    let on_large_type_key: Rc<dyn Fn(u16, KeyModifiers)> = Rc::new(move |key_code, modifiers| {
        if let Some(state) = state_for_lt_key.upgrade() {
            state
                .large_type
                .handle_key_event(key_code, modifiers, &*hide_for_lt, mtm);
        }
    });

    let state_for_flags = state_weak;
    let source_for_flags = Arc::clone(&source);
    let shift_for_flags = Rc::clone(&shift_detector);
    let on_flags_changed: Rc<dyn Fn(KeyModifiers, CursorState, KeyboardMode)> =
        Rc::new(move |modifiers, cursor, kb_mode| {
            let Some(state) = state_for_flags.upgrade() else {
                return;
            };
            let mask_changed = state
                .held_modifiers
                .borrow_mut()
                .on_flags_changed(modifiers, cursor.has_marked_text);
            if mask_changed {
                let latest = source_for_flags();
                refresh_session(&state, &latest, mode, mtm);
            }
            if shift_for_flags
                .borrow_mut()
                .on_flags_changed(modifiers, cursor, kb_mode)
            {
                let latest = source_for_flags();
                if let Some(path) = extract_quicklook_target_path(&latest) {
                    let _ = state.quicklook.toggle_path(&path);
                } else {
                    let _ = state.quicklook.close();
                }
            }
        });

    let shift_for_keydown = Rc::clone(&shift_detector);
    let on_any_key_down: Rc<dyn Fn()> = Rc::new(move || {
        shift_for_keydown.borrow_mut().on_key_down();
    });

    SessionInputHandlers {
        is_large_type_visible,
        on_large_type_key,
        on_key_action,
        on_flags_changed,
        on_any_key_down,
    }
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
