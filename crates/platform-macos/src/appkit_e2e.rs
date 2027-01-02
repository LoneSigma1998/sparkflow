//! Main-thread AppKit E2E verification for Wave 12 macOS fixes:
//! - `P0-1`: single shared monotonic sequence allocator across `⇧⌘V`, CJK input,
//!   arrows, Enter, Esc, runtime sequence sync, and reopen (zero `+2_000_000` jump).
//! - `P1-10`: asset-ready redraws never consume `pending_hide_sequence`;
//!   `should_hide_hook` runs only after intent completion reaches `pending_seq`.
//! - `P1-11`: custom secondary clipboard hotkey always dispatches canonical
//!   `KeyPress { key: "open-smart-clipboard" }`.
//! - `P2-1`: `⌘1..5` row badges are hidden when Smart Clipboard filter bar is open.
#![allow(deprecated)]

use std::ffi::c_void;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use objc2::{MainThreadMarker, MainThreadOnly, sel};
use objc2_app_kit::{
    NSApplication, NSApplicationActivationPolicy, NSControlTextEditingDelegate, NSTextField,
    NSTextView,
};
use objc2_foundation::{NSNotification, NSPoint, NSRect, NSSize, NSString};
use sparkflow_ui_protocol::{
    Chip, ChipTone, Component, KeyboardMode, KeyboardState, List, ListItem, PrimitiveCommon,
    SemanticNode, ThemeTokens, UiCapabilities, UiIntent, UiIntentKind, UiStateSnapshot,
};

use crate::appkit::{
    build_interactive_session_with_hide_for_e2e, make_secondary_clipboard_action, refresh_session,
};
use crate::session_state::CANONICAL_OPEN_SMART_CLIPBOARD_KEY;
use crate::types::{IntentSink, RefreshCallback, RenderMode, ShouldHideHook, SnapshotSource};

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFRunLoopDefaultMode: *const c_void;
    fn CFRunLoopRunInMode(
        mode: *const c_void,
        seconds: f64,
        return_after_source_handled: u8,
    ) -> i32;
}

fn drain_main_queue() {
    // SAFETY: Pumps pending main-queue GCD blocks on the active macOS main RunLoop.
    unsafe {
        for _ in 0..8 {
            CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.005, 0);
        }
    }
}

fn list_snapshot(sequence: u64, count: usize, with_filter_bar: bool) -> UiStateSnapshot {
    let mut items = Vec::with_capacity(count);
    let mut list_items = Vec::with_capacity(count);
    for i in 0..count {
        let title = format!("Entry {}", i + 1);
        let id = format!("sc:entry-{}", i + 1);
        items.push(title.clone());
        list_items.push(SemanticNode::new(
            id.clone(),
            title.clone(),
            Component::ListItem(ListItem {
                common: PrimitiveCommon::new(id, title.clone()),
                title,
                subtitle: None,
                status: None,
            }),
        ));
    }

    let mut children = Vec::new();
    if with_filter_bar {
        children.push(SemanticNode::new(
            "sc-filter-all",
            "全部",
            Component::Chip(Chip {
                common: PrimitiveCommon::new("sc-filter-all", "全部"),
                text: "全部".into(),
                tone: ChipTone::Accent,
                removable: false,
            }),
        ));
    }
    children.push(
        SemanticNode::new(
            "results",
            "Results",
            Component::List(List {
                common: PrimitiveCommon::new("results", "Results"),
                items,
                selected_index: 0,
                empty_label: String::new(),
            }),
        )
        .with_children(list_items),
    );

    UiStateSnapshot {
        protocol_version: 1,
        sequence,
        keyboard: KeyboardState::new(KeyboardMode::List, count, 0),
        capabilities: UiCapabilities {
            theme: ThemeTokens::default(),
            ..UiCapabilities::default()
        },
        root: SemanticNode::new(
            "root",
            "Root",
            Component::List(List {
                common: PrimitiveCommon::new("root", "Root"),
                items: vec![],
                selected_index: 0,
                empty_label: String::new(),
            }),
        )
        .with_children(children),
        execution: None,
    }
}

/// Runs offscreen main-thread AppKit E2E verification covering `P0-1`, `P1-10`,
/// `P1-11`, and `P2-1`.
pub fn verify_native_resident_session_e2e() -> Result<(), String> {
    let mtm = MainThreadMarker::new()
        .ok_or_else(|| "AppKit verification requires the macOS main thread".to_owned())?;
    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);

    verify_monotonic_sequence_and_canonical_clipboard_hotkey(mtm);
    verify_asset_redraw_does_not_consume_pending_hide(mtm);
    verify_filter_bar_suppresses_cmd_1_to_5_row_badges(mtm);
    Ok(())
}

fn verify_monotonic_sequence_and_canonical_clipboard_hotkey(mtm: MainThreadMarker) {
    let initial = Arc::new(list_snapshot(100, 5, false));
    let current_snap = Arc::new(Mutex::new(Arc::clone(&initial)));
    let accepted_intents = Arc::new(Mutex::new(Vec::<UiIntent>::new()));
    let rejected_intents = Arc::new(Mutex::new(Vec::<UiIntent>::new()));

    let snap_for_src = Arc::clone(&current_snap);
    let source: SnapshotSource = Arc::new(move || Arc::clone(&snap_for_src.lock().expect("lock")));

    let snap_for_sink = Arc::clone(&current_snap);
    let accepted_for_sink = Arc::clone(&accepted_intents);
    let rejected_for_sink = Arc::clone(&rejected_intents);
    let sink: IntentSink = Arc::new(move |intent, done| {
        let mut guard = snap_for_sink.lock().expect("lock");
        if intent.sequence <= guard.sequence {
            rejected_for_sink.lock().expect("lock").push(intent);
            return;
        }
        let next_seq = intent.sequence;
        accepted_for_sink.lock().expect("lock").push(intent);
        *guard = Arc::new(list_snapshot(next_seq, 5, false));
        drop(guard);
        done();
    });

    let session = build_interactive_session_with_hide_for_e2e(
        &initial,
        Arc::clone(&source),
        Arc::clone(&sink),
        None,
        None,
        mtm,
    )
    .expect("build resident AppKit session");

    let panel_for_show = session.panel.clone();
    let state_for_show = Rc::clone(&session.state);
    let source_for_show = Arc::clone(&source);
    let show_panel: Rc<dyn Fn()> = Rc::new(move || {
        refresh_session(&state_for_show, &source_for_show(), RenderMode::List, mtm);
        panel_for_show.makeKeyAndOrderFront(None);
        panel_for_show.makeFirstResponder(Some(&state_for_show.search));
        state_for_show.search_focused.set(true);
    });

    // 1. Trigger secondary clipboard hotkey (simulating custom `--clipboard-hotkey ctrl+alt+c`).
    let secondary_action = make_secondary_clipboard_action(
        Rc::clone(&show_panel),
        session.state.sequence.clone(),
        Arc::clone(&sink),
        Arc::new(|| {}),
    );
    secondary_action();

    let delegate = session
        .delegate
        .as_ref()
        .expect("interactive session must install SearchDelegate");
    let text_view = NSTextView::initWithFrame(
        NSTextView::alloc(mtm),
        NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(120.0, 20.0)),
    );
    let notif = unsafe {
        NSNotification::notificationWithName_object(
            &NSString::from_str("NSTextDidChangeNotification"),
            None,
        )
    };

    // 2. Type CJK text in NSTextField (real field editor attached via makeFirstResponder).
    session
        .state
        .search
        .setStringValue(&NSString::from_str("你好世界"));
    delegate.controlTextDidChange(&notif);

    // 3. Press Down arrow -> Enter -> Esc (clear query) -> Esc (hide/dismiss).
    assert!(unsafe {
        delegate.control_textView_doCommandBySelector(
            &session.state.search,
            &text_view,
            sel!(moveDown:),
        )
    });
    assert!(unsafe {
        delegate.control_textView_doCommandBySelector(
            &session.state.search,
            &text_view,
            sel!(insertNewline:),
        )
    });
    assert!(unsafe {
        delegate.control_textView_doCommandBySelector(
            &session.state.search,
            &text_view,
            sel!(cancelOperation:),
        )
    });
    assert!(unsafe {
        delegate.control_textView_doCommandBySelector(
            &session.state.search,
            &text_view,
            sel!(cancelOperation:),
        )
    });

    // 4. Simulate Runtime independently advancing sequence (e.g. dispatch_decision
    //    or PasteDeliveryNotice) to 120 while hidden, then reopen and type again!
    *current_snap.lock().expect("lock") = Arc::new(list_snapshot(120, 5, false));
    show_panel();
    session
        .state
        .search
        .setStringValue(&NSString::from_str("剪贴板"));
    delegate.controlTextDidChange(&notif);

    session.panel.orderOut(None);
    drain_main_queue();

    assert!(
        rejected_intents.lock().expect("lock").is_empty(),
        "ZERO intents may be dropped as stale"
    );

    let accepted = accepted_intents.lock().expect("lock");
    let seqs: Vec<u64> = accepted.iter().map(|i| i.sequence).collect();
    assert_eq!(
        seqs,
        vec![101, 102, 103, 104, 105, 106, 121],
        "expected strictly monotonic sequences with zero +2_000_000 jump"
    );
    assert_eq!(
        accepted[0].kind,
        UiIntentKind::KeyPress {
            key: CANONICAL_OPEN_SMART_CLIPBOARD_KEY.to_owned(),
        },
        "secondary clipboard hotkey must emit canonical 'open-smart-clipboard' key"
    );
    assert_eq!(
        accepted[1].kind,
        UiIntentKind::SearchChanged {
            query: "你好世界".to_owned(),
        }
    );
    assert_eq!(
        accepted[2].kind,
        UiIntentKind::KeyPress {
            key: "down".to_owned(),
        }
    );
    assert_eq!(
        accepted[3].kind,
        UiIntentKind::KeyPress {
            key: "enter".to_owned(),
        }
    );
    assert_eq!(
        accepted[4].kind,
        UiIntentKind::SearchChanged {
            query: String::new(),
        }
    );
    assert_eq!(accepted[5].kind, UiIntentKind::Dismiss);
    assert_eq!(
        accepted[6].kind,
        UiIntentKind::SearchChanged {
            query: "剪贴板".to_owned(),
        }
    );

    let weak_state = Rc::downgrade(&session.state);
    drop(show_panel);
    drop(secondary_action);
    drop(session);
    assert!(weak_state.upgrade().is_none());
}

fn verify_asset_redraw_does_not_consume_pending_hide(mtm: MainThreadMarker) {
    let initial = Arc::new(list_snapshot(10, 5, false));
    let current_snap = Arc::new(Mutex::new(Arc::clone(&initial)));
    let held_completion = Arc::new(Mutex::new(Option::<(u64, RefreshCallback)>::None));
    let hide_calls = Arc::new(AtomicUsize::new(0));

    let snap_for_src = Arc::clone(&current_snap);
    let source: SnapshotSource = Arc::new(move || Arc::clone(&snap_for_src.lock().expect("lock")));

    let held_for_sink = Arc::clone(&held_completion);
    let sink: IntentSink = Arc::new(move |intent, done| {
        *held_for_sink.lock().expect("lock") = Some((intent.sequence, done));
    });

    let hide_calls_for_hook = Arc::clone(&hide_calls);
    let hide_hook: ShouldHideHook = Arc::new(move || {
        hide_calls_for_hook.fetch_add(1, Ordering::AcqRel);
        true
    });

    let session = build_interactive_session_with_hide_for_e2e(
        &initial,
        Arc::clone(&source),
        Arc::clone(&sink),
        None,
        Some(hide_hook),
        mtm,
    )
    .expect("build session with hide hook");

    session.panel.makeKeyAndOrderFront(None);
    assert!(session.panel.isVisible());

    // Dispatch Enter (arms pending_hide_sequence = Some(11)) while Runtime has NOT completed yet.
    let delegate = session.delegate.as_ref().expect("SearchDelegate");
    let text_view = NSTextView::initWithFrame(
        NSTextView::alloc(mtm),
        NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(100.0, 20.0)),
    );
    assert!(unsafe {
        delegate.control_textView_doCommandBySelector(
            &session.state.search,
            &text_view,
            sel!(insertNewline:),
        )
    });

    let (enter_seq, enter_completion) = held_completion
        .lock()
        .expect("lock")
        .take()
        .expect("Enter intent must be dispatched");
    assert_eq!(enter_seq, 11);
    assert_eq!(session.state.pending_hide_sequence.get(), Some(11));

    // Fire an asset-ready redraw BEFORE Runtime completes Enter!
    let asset_redraw = session
        .state
        .asset_redraw
        .borrow()
        .as_ref()
        .map(Arc::clone)
        .expect("asset_redraw must be installed");
    asset_redraw();
    drain_main_queue();

    // Asset redraw MUST NOT clear pending_hide_sequence or invoke should_hide_hook!
    assert_eq!(hide_calls.load(Ordering::Acquire), 0);
    assert!(session.panel.isVisible());
    assert_eq!(session.state.pending_hide_sequence.get(), Some(11));

    // An out-of-order intent completion with snapshot.sequence (10) < enter_seq (11)
    // must ALSO leave pending_hide_sequence armed!
    enter_completion();
    drain_main_queue();
    assert_eq!(hide_calls.load(Ordering::Acquire), 0);
    assert!(session.panel.isVisible());
    assert_eq!(session.state.pending_hide_sequence.get(), Some(11));

    // Now Runtime finishes Enter (snapshot.sequence == 11) and triggers completion.
    *current_snap.lock().expect("lock") = Arc::new(list_snapshot(11, 5, false));
    enter_completion();
    drain_main_queue();

    assert_eq!(hide_calls.load(Ordering::Acquire), 1);
    assert!(!session.panel.isVisible());
    assert_eq!(session.state.pending_hide_sequence.get(), None);

    let weak_state = Rc::downgrade(&session.state);
    drop(asset_redraw);
    drop(enter_completion);
    drop(session);
    assert!(weak_state.upgrade().is_none());
}

fn verify_filter_bar_suppresses_cmd_1_to_5_row_badges(mtm: MainThreadMarker) {
    let filtered = Arc::new(list_snapshot(1, 7, true));
    let source: SnapshotSource = Arc::new({
        let snap = Arc::clone(&filtered);
        move || Arc::clone(&snap)
    });
    let sink: IntentSink = Arc::new(|_, _| {});
    let session =
        build_interactive_session_with_hide_for_e2e(&filtered, source, sink, None, None, mtm)
            .expect("build session with filter bar");

    let collect_badges = |session: &crate::appkit::PanelSession| -> Vec<String> {
        let mut badges = Vec::new();
        for subview in session.state.left.subviews() {
            if let Ok(field) = subview.downcast::<NSTextField>() {
                let text = field.stringValue().to_string();
                if text.starts_with('⌘') {
                    badges.push(text);
                }
            }
        }
        badges
    };

    let badges_with_filter = collect_badges(&session);
    for forbidden in ["⌘1", "⌘2", "⌘3", "⌘4", "⌘5"] {
        assert!(
            !badges_with_filter.iter().any(|b| b == forbidden),
            "conflicting row badge '{forbidden}' must be hidden when filter bar is visible: {badges_with_filter:?}"
        );
    }
    assert!(
        badges_with_filter.iter().any(|b| b == "⌘6"),
        "⌘6 must remain visible when 6+ rows fit: {badges_with_filter:?}"
    );

    // Without filter bar, ⌘1..⌘5 badges render normally.
    let plain = list_snapshot(2, 7, false);
    refresh_session(&session.state, &plain, RenderMode::List, mtm);
    let badges_without_filter = collect_badges(&session);
    for expected in ["⌘1", "⌘2", "⌘3", "⌘4", "⌘5", "⌘6", "⌘7"] {
        assert!(
            badges_without_filter.iter().any(|b| b == expected),
            "expected row badge '{expected}' when filter bar is hidden: {badges_without_filter:?}"
        );
    }

    let weak_state = Rc::downgrade(&session.state);
    drop(session);
    assert!(weak_state.upgrade().is_none());
}
