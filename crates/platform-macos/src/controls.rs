//! Main-thread AppKit control, window, and status-bar delegates used by the
//! Plain Surface shell.
#![allow(deprecated)]

use std::cell::Cell;
use std::rc::Rc;
use std::sync::Arc;

use objc2::{
    DefinedClass, MainThreadOnly, define_class, msg_send,
    rc::Retained,
    runtime::{AnyObject, NSObjectProtocol, Sel},
    sel,
};
use objc2_app_kit::{
    NSButton, NSControl, NSControlTextEditingDelegate, NSEvent, NSEventModifierFlags, NSPanel,
    NSTextField, NSTextFieldDelegate, NSTextInputClient, NSTextView, NSWindowDelegate,
};
use objc2_foundation::NSNotification;
use sparkflow_ui_protocol::KeyboardMode;

use crate::appkit::PanelAction;
use crate::events::{IntentSink, RefreshCallback, search_intent, should_ignore_search_text};
use crate::session_state::{SearchSyncGuard, SharedSequence};
use crate::shortcuts::{KeyAction, classify_escape};

pub(crate) const DECISION_TAG_BASE: isize = 50_000;
pub(crate) const CHIP_TAG_BASE: isize = 100_000;
pub(crate) const BUTTON_TARGET_TAG_BASE: isize = 200_000;
pub(crate) const BUFFER_STRIP_TAG_BASE: isize = 300_000;

pub struct PanelIvars {
    pub action: Rc<dyn Fn(PanelAction)>,
}

define_class!(
    #[unsafe(super(NSPanel))]
    #[thread_kind = MainThreadOnly]
    #[ivars = PanelIvars]
    pub struct SparkflowPanel;

    impl SparkflowPanel {
        #[unsafe(method(canBecomeKeyWindow))]
        fn can_become_key_window(&self) -> bool {
            true
        }

        #[unsafe(method(buttonPressed:))]
        fn button_pressed(&self, sender: &NSButton) {
            let tag = sender.tag();
            if tag >= BUFFER_STRIP_TAG_BASE {
                let option_held =
                    NSEvent::modifierFlags_class().contains(NSEventModifierFlags::Option);
                (self.ivars().action)(PanelAction::BufferItem(
                    (tag - BUFFER_STRIP_TAG_BASE) as usize,
                    option_held,
                ));
            } else if tag >= BUTTON_TARGET_TAG_BASE {
                (self.ivars().action)(PanelAction::Button((tag - BUTTON_TARGET_TAG_BASE) as usize));
            } else if tag >= CHIP_TAG_BASE {
                (self.ivars().action)(PanelAction::Chip((tag - CHIP_TAG_BASE) as usize));
            } else if tag >= DECISION_TAG_BASE {
                (self.ivars().action)(PanelAction::Decision((tag - DECISION_TAG_BASE) as usize));
            } else if tag >= 0 {
                (self.ivars().action)(PanelAction::Row(tag as usize));
            }
        }
    }
);

pub struct PanelWindowDelegateIvars {
    pub on_resign_key: Rc<dyn Fn()>,
}

define_class!(
    #[unsafe(super(objc2_foundation::NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = PanelWindowDelegateIvars]
    pub struct PanelWindowDelegate;

    unsafe impl NSObjectProtocol for PanelWindowDelegate {}

    unsafe impl NSWindowDelegate for PanelWindowDelegate {
        #[unsafe(method(windowDidResignKey:))]
        fn window_did_resign_key(&self, _notification: &NSNotification) {
            (self.ivars().on_resign_key)();
        }
    }
);

pub struct StatusMenuTargetIvars {
    pub on_toggle: Rc<dyn Fn()>,
    pub on_open_studio: Rc<dyn Fn()>,
    pub on_quit: Rc<dyn Fn()>,
}

define_class!(
    #[unsafe(super(objc2_foundation::NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = StatusMenuTargetIvars]
    pub struct StatusMenuTarget;

    unsafe impl NSObjectProtocol for StatusMenuTarget {}

    impl StatusMenuTarget {
        #[unsafe(method(togglePanel:))]
        fn toggle_panel(&self, _sender: Option<&AnyObject>) {
            (self.ivars().on_toggle)();
        }

        #[unsafe(method(openStudio:))]
        fn open_studio(&self, _sender: Option<&AnyObject>) {
            (self.ivars().on_open_studio)();
        }

        #[unsafe(method(quitApp:))]
        fn quit_app(&self, _sender: Option<&AnyObject>) {
            (self.ivars().on_quit)();
        }
    }
);

pub struct SearchDelegateIvars {
    pub search: Retained<NSTextField>,
    pub sink: IntentSink,
    pub sequence: SharedSequence,
    pub search_sync: Rc<SearchSyncGuard>,
    pub hint_visibility: Rc<dyn Fn(bool)>,
    pub on_focus_change: Rc<dyn Fn(bool)>,
    pub completion: RefreshCallback,
    pub focused: Rc<Cell<bool>>,
    pub current_key_context: Rc<dyn Fn() -> (KeyboardMode, bool)>,
    pub on_key_action: Rc<dyn Fn(KeyAction)>,
}

define_class!(
    #[unsafe(super(objc2_foundation::NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = SearchDelegateIvars]
    pub struct SearchDelegate;

    unsafe impl NSObjectProtocol for SearchDelegate {}

    unsafe impl NSControlTextEditingDelegate for SearchDelegate {
        #[unsafe(method(controlTextDidBeginEditing:))]
        fn control_text_did_begin_editing(&self, _notification: &NSNotification) {
            self.ivars().focused.set(true);
            (self.ivars().on_focus_change)(true);
            (self.ivars().hint_visibility)(true);
        }

        #[unsafe(method(controlTextDidEndEditing:))]
        fn control_text_did_end_editing(&self, _notification: &NSNotification) {
            self.ivars().focused.set(false);
            (self.ivars().on_focus_change)(false);
            let empty = self.ivars().search.stringValue().is_empty();
            (self.ivars().hint_visibility)(!empty);
        }

        #[unsafe(method(controlTextDidChange:))]
        fn control_text_did_change(&self, _notification: &NSNotification) {
            let Some(editor) = self.ivars().search.currentEditor() else {
                return;
            };
            let marked = editor
                .downcast::<NSTextView>()
                .is_ok_and(|view| view.hasMarkedText());
            if marked {
                return;
            }
            let query = self.ivars().search.stringValue().to_string();
            if should_ignore_search_text(&query) {
                return;
            }
            let sequence = self.ivars().sequence.next_sequence();
            self.ivars().search_sync.record_user_edit(sequence);
            (self.ivars().sink)(
                search_intent(sequence, query),
                Arc::clone(&self.ivars().completion),
            );
            self.ivars().focused.set(true);
            (self.ivars().hint_visibility)(true);
        }

        #[unsafe(method(control:textView:doCommandBySelector:))]
        unsafe fn control_text_view_do_command(
            &self,
            _control: &NSControl,
            text_view: &NSTextView,
            selector: Sel,
        ) -> bool {
            // Strict CJK IME guard: never hijack commands during composition.
            if text_view.hasMarkedText() {
                return false.into();
            }
            let (mode, has_overlay) = (self.ivars().current_key_context)();
            let action = if selector == sel!(moveUp:) {
                Some(KeyAction::KeyPress("up"))
            } else if selector == sel!(moveDown:) {
                Some(KeyAction::KeyPress("down"))
            } else if selector == sel!(moveRight:) {
                let text_len = text_view.string().length();
                let range = text_view.selectedRange();
                let at_end = text_len == 0 || (range.length == 0 && range.location >= text_len);
                (mode != KeyboardMode::List || at_end).then_some(KeyAction::KeyPress("right"))
            } else if selector == sel!(insertTab:) {
                Some(KeyAction::KeyPress("tab"))
            } else if selector == sel!(insertNewline:) {
                Some(KeyAction::KeyPress("enter"))
            } else if selector == sel!(cancelOperation:) {
                let is_empty = self.ivars().search.stringValue().is_empty();
                Some(classify_escape(mode, is_empty, has_overlay))
            } else {
                None
            };
            if let Some(action) = action {
                (self.ivars().on_key_action)(action);
                return true.into();
            }
            false
        }
    }

    unsafe impl NSTextFieldDelegate for SearchDelegate {}
);

impl SparkflowPanel {
    pub fn new(
        mtm: objc2::MainThreadMarker,
        rect: objc2_foundation::NSRect,
        style: objc2_app_kit::NSWindowStyleMask,
        backing: objc2_app_kit::NSBackingStoreType,
        action: Rc<dyn Fn(PanelAction)>,
    ) -> Retained<Self> {
        let this = Self::alloc(mtm).set_ivars(PanelIvars { action });
        // SAFETY: NSPanel's designated initializer is inherited by this subclass.
        unsafe {
            msg_send![super(this), initWithContentRect: rect styleMask: style backing: backing defer: false]
        }
    }
}

impl PanelWindowDelegate {
    pub fn new(mtm: objc2::MainThreadMarker, on_resign_key: Rc<dyn Fn()>) -> Retained<Self> {
        let this = Self::alloc(mtm).set_ivars(PanelWindowDelegateIvars { on_resign_key });
        // SAFETY: NSObject's designated initializer is used for this delegate.
        unsafe { msg_send![super(this), init] }
    }
}

impl StatusMenuTarget {
    pub fn new(
        mtm: objc2::MainThreadMarker,
        on_toggle: Rc<dyn Fn()>,
        on_open_studio: Rc<dyn Fn()>,
        on_quit: Rc<dyn Fn()>,
    ) -> Retained<Self> {
        let this = Self::alloc(mtm).set_ivars(StatusMenuTargetIvars {
            on_toggle,
            on_open_studio,
            on_quit,
        });
        // SAFETY: NSObject's designated initializer is used for this target.
        unsafe { msg_send![super(this), init] }
    }
}

impl SearchDelegate {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        mtm: objc2::MainThreadMarker,
        search: Retained<NSTextField>,
        sink: IntentSink,
        sequence: SharedSequence,
        search_sync: Rc<SearchSyncGuard>,
        hint_visibility: Rc<dyn Fn(bool)>,
        on_focus_change: Rc<dyn Fn(bool)>,
        completion: RefreshCallback,
        focused: Rc<Cell<bool>>,
        current_key_context: Rc<dyn Fn() -> (KeyboardMode, bool)>,
        on_key_action: Rc<dyn Fn(KeyAction)>,
    ) -> Retained<Self> {
        let this = Self::alloc(mtm).set_ivars(SearchDelegateIvars {
            search,
            sink,
            sequence,
            search_sync,
            hint_visibility,
            on_focus_change,
            completion,
            focused,
            current_key_context,
            on_key_action,
        });
        // SAFETY: NSObject's designated initializer is used for this delegate.
        unsafe { msg_send![super(this), init] }
    }
}
