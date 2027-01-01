//! AppKit event forwarding for the Sparkflow bar.
#![allow(deprecated)]

use std::ptr::NonNull;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use block2::RcBlock;
use objc2_app_kit::{NSEvent, NSEventMask, NSEventType, NSInputManager, NSTextInput};
use sparkflow_ui_protocol::{UiIntent, UiIntentKind};

pub type IntentSink = Arc<dyn Fn(UiIntent) + Send + Sync + 'static>;

pub(crate) fn install_keyboard_monitor(
    sequence: u64,
    initial_query: &str,
    sink: IntentSink,
) -> Option<objc2::rc::Retained<objc2::runtime::AnyObject>> {
    let sequence = Arc::new(AtomicU64::new(sequence));
    let query = Arc::new(Mutex::new(initial_query.to_owned()));
    let block = RcBlock::new(move |event_ptr: NonNull<NSEvent>| -> *mut NSEvent {
        let event = unsafe { event_ptr.as_ref() };
        if event.r#type() == NSEventType::LeftMouseUp {
            let point = event.locationInWindow();
            if (54.0..=90.0).contains(&point.y) && point.x >= 550.0 {
                let next = sequence.fetch_add(1, Ordering::AcqRel).saturating_add(1);
                sink(UiIntent::new(
                    next,
                    UiIntentKind::PermissionDecision {
                        allowed: point.x < 645.0,
                    },
                ));
            }
            return event_ptr.as_ptr();
        }
        #[allow(deprecated)]
        let has_marked_text =
            NSInputManager::currentInputManager().is_some_and(|manager| manager.hasMarkedText());
        if has_marked_text {
            return event_ptr.as_ptr();
        }
        if event.keyCode() == 51 {
            if let Ok(mut value) = query.lock() {
                value.pop();
                let next = sequence.fetch_add(1, Ordering::AcqRel).saturating_add(1);
                sink(UiIntent::new(
                    next,
                    UiIntentKind::SearchChanged {
                        query: value.clone(),
                    },
                ));
            }
            return event_ptr.as_ptr();
        }
        if let Some(chars) = event.characters()
            && !chars.is_empty()
        {
            let chars = chars.to_string();
            if chars.chars().any(char::is_control) {
                return event_ptr.as_ptr();
            }
            if let Ok(mut value) = query.lock() {
                value.push_str(&chars);
                let next = sequence.fetch_add(1, Ordering::AcqRel).saturating_add(1);
                sink(UiIntent::new(
                    next,
                    UiIntentKind::SearchChanged {
                        query: value.clone(),
                    },
                ));
            }
        }
        let key = match event.keyCode() {
            126 => Some("up"),
            125 => Some("down"),
            124 => Some("right"),
            53 => Some("escape"),
            48 => Some("tab"),
            36 if event
                .modifierFlags()
                .contains(objc2_app_kit::NSEventModifierFlags::Shift) =>
            {
                Some("shift+enter")
            }
            36 => Some("enter"),
            _ => None,
        };
        if let Some(key) = key {
            let next = sequence.fetch_add(1, Ordering::AcqRel).saturating_add(1);
            sink(UiIntent::new(
                next,
                UiIntentKind::KeyPress { key: key.into() },
            ));
        }
        event_ptr.as_ptr()
    });
    unsafe {
        NSEvent::addLocalMonitorForEventsMatchingMask_handler(
            NSEventMask::KeyDown | NSEventMask::LeftMouseUp,
            &block,
        )
    }
}
