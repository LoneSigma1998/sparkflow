//! Main-thread AppKit control subclasses used by the Plain Surface shell.
#![allow(deprecated)]

use std::cell::Cell;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use objc2::{
    DefinedClass, MainThreadOnly, define_class, msg_send,
    rc::Retained,
    runtime::{NSObjectProtocol, Sel},
    sel,
};
use objc2_app_kit::{
    NSButton, NSControl, NSControlTextEditingDelegate, NSPanel, NSTextField, NSTextFieldDelegate,
    NSTextInputClient, NSTextView,
};
use objc2_foundation::NSNotification;
use sparkflow_ui_protocol::{UiIntent, UiIntentKind};

use crate::appkit::PanelAction;
use crate::events::{IntentSink, RefreshCallback};
use crate::events::{search_intent, should_ignore_search_text};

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
            if tag >= 100 {
                (self.ivars().action)(PanelAction::Decision((tag - 100) as usize));
            } else if tag >= 0 {
                (self.ivars().action)(PanelAction::Row(tag as usize));
            }
        }
    }
);

pub struct SearchDelegateIvars {
    pub search: Retained<NSTextField>,
    pub sink: IntentSink,
    pub sequence: Arc<AtomicU64>,
    pub hint_visibility: Rc<dyn Fn(bool)>,
    pub completion: RefreshCallback,
    pub focused: Rc<Cell<bool>>,
}

define_class!(
    #[unsafe(super(objc2_foundation::NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = SearchDelegateIvars]
    pub struct SearchDelegate;

    unsafe impl NSObjectProtocol for SearchDelegate {}

    unsafe impl NSControlTextEditingDelegate for SearchDelegate {}

    unsafe impl NSTextFieldDelegate for SearchDelegate {
        #[unsafe(method(controlTextDidBeginEditing:))]
        fn control_text_did_begin_editing(&self, _notification: &NSNotification) {
            self.ivars().focused.set(true);
            (self.ivars().hint_visibility)(true);
        }

        #[unsafe(method(controlTextDidEndEditing:))]
        fn control_text_did_end_editing(&self, _notification: &NSNotification) {
            self.ivars().focused.set(false);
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
            let sequence = self.ivars().sequence.fetch_add(1, Ordering::AcqRel) + 1;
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
            if text_view.hasMarkedText() {
                return false.into();
            }
            let key = if selector == sel!(moveUp:) {
                Some("up")
            } else if selector == sel!(moveDown:) {
                Some("down")
            } else if selector == sel!(moveRight:) {
                Some("right")
            } else if selector == sel!(insertTab:) {
                Some("tab")
            } else if selector == sel!(insertNewline:) {
                Some("enter")
            } else if selector == sel!(cancelOperation:) {
                Some("escape")
            } else {
                None
            };
            if let Some(key) = key {
                let sequence = self.ivars().sequence.fetch_add(1, Ordering::AcqRel) + 1;
                (self.ivars().sink)(
                    UiIntent::new(sequence, UiIntentKind::KeyPress { key: key.into() }),
                    Arc::clone(&self.ivars().completion),
                );
                return true.into();
            }
            false
        }
    }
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

impl SearchDelegate {
    pub fn new(
        mtm: objc2::MainThreadMarker,
        search: Retained<NSTextField>,
        sink: IntentSink,
        sequence: Arc<AtomicU64>,
        hint_visibility: Rc<dyn Fn(bool)>,
        completion: RefreshCallback,
        focused: Rc<Cell<bool>>,
    ) -> Retained<Self> {
        let this = Self::alloc(mtm).set_ivars(SearchDelegateIvars {
            search,
            sink,
            sequence,
            hint_visibility,
            completion,
            focused,
        });
        // SAFETY: NSObject's designated initializer is used for this delegate.
        unsafe { msg_send![super(this), init] }
    }
}
