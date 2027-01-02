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
    NSApplication, NSApplicationActivationPolicy, NSControlTextEditingDelegate, NSFocusRingType,
    NSTextField, NSTextView,
};
use objc2_foundation::{NSNotification, NSPoint, NSRect, NSSize, NSString};
use sparkflow_ui_protocol::{
    Chip, ChipTone, CodeBlock, Component, KeyboardMode, KeyboardState, List, ListItem, Metric,
    PrimitiveCommon, RiskBadge, RiskLevel, SemanticNode, ThemeTokens, UiCapabilities, UiIntent,
    UiIntentKind, UiStateSnapshot,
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
    verify_continuous_refresh_caching_and_stale_search_guard(mtm);
    verify_native_polish_focus_ring_dynamic_badge_and_metric_dedup(mtm);
    verify_adaptive_three_stage_presentation_and_top_edge_anchor(mtm);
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
        Rc::clone(&session.state.search_sync),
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

fn verify_continuous_refresh_caching_and_stale_search_guard(mtm: MainThreadMarker) {
    let initial = Arc::new(list_snapshot(1, 5, false));
    let current_snap = Arc::new(Mutex::new(Arc::clone(&initial)));
    let snap_for_src = Arc::clone(&current_snap);
    let source: SnapshotSource = Arc::new(move || Arc::clone(&snap_for_src.lock().expect("lock")));
    let sink: IntentSink = Arc::new(|_, _| {});

    let session =
        build_interactive_session_with_hide_for_e2e(&initial, source, sink, None, None, mtm)
            .expect("build session for refresh perf & stale guard check");

    // 1. Stale async snapshot must NOT overwrite fresh user typing.
    session
        .state
        .search
        .setStringValue(&NSString::from_str("sparkflow"));
    session.state.search_sync.record_user_edit(10);
    let mut stale = list_snapshot(9, 5, false);
    stale.keyboard.search_query = "spa".into();
    refresh_session(&session.state, &stale, RenderMode::List, mtm);
    assert_eq!(
        session.state.search.stringValue().to_string(),
        "sparkflow",
        "stale async snapshot (seq 9 < edit seq 10) must not clobber search input"
    );

    // 2. Explicit programmatic replacement (Tab completion at seq 11) updates search cleanly.
    session.state.search_sync.mark_programmatic_replace(11);
    let mut completed = list_snapshot(11, 5, false);
    completed.keyboard.search_query = "~/Documents/".into();
    refresh_session(&session.state, &completed, RenderMode::List, mtm);
    assert_eq!(
        session.state.search.stringValue().to_string(),
        "~/Documents/",
        "Tab programmatic completion must sync search field"
    );

    // 3. Continuous refresh benchmark: 30 consecutive refreshes with cached theme/appearance/frame.
    let started = std::time::Instant::now();
    for step in 12..42u64 {
        let mut snap = list_snapshot(step, 5, false);
        snap.keyboard.selected_index = (step as usize) % 5;
        snap.keyboard.search_query = "~/Documents/".into();
        refresh_session(&session.state, &snap, RenderMode::List, mtm);
    }
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    assert!(
        elapsed_ms < 2_500.0,
        "30 continuous refresh_session calls unexpectedly slow: {elapsed_ms:.2}ms"
    );
    assert!(session.state.applied_theme.get().is_some());
    assert!(session.state.applied_appearance_dark.get().is_some());

    // 4. Native Large Type show + Esc dismisses overlay ONLY (does not hide panel),
    //    ⌘C copies + dismisses + invokes hide callback, and drop leaves zero retain cycle.
    let hide_hits = std::cell::Cell::new(0usize);
    session
        .state
        .large_type
        .show("3,072 · HEX 0xC00 · BIN 0b1100", None, None, mtm);
    assert!(session.state.large_type.is_visible());
    session.state.large_type.handle_key_event(
        crate::shortcuts::KEY_CODE_ESCAPE,
        crate::shortcuts::KeyModifiers::none(),
        &|| hide_hits.set(hide_hits.get() + 1),
        mtm,
    );
    assert!(!session.state.large_type.is_visible());
    assert_eq!(
        hide_hits.get(),
        0,
        "Esc in Large Type must NOT hide the main panel"
    );

    session
        .state
        .large_type
        .show("3,072 bytes", None, None, mtm);
    assert!(session.state.large_type.is_visible());
    session.state.large_type.handle_key_event(
        crate::shortcuts::KEY_CODE_C,
        crate::shortcuts::KeyModifiers::command(),
        &|| hide_hits.set(hide_hits.get() + 1),
        mtm,
    );
    assert!(!session.state.large_type.is_visible());
    assert_eq!(
        hide_hits.get(),
        1,
        "⌘C in Large Type must hide the main panel"
    );

    // 5. DualPane dictionary multi-line CodeBlock expands naturally & search box uses calm 1pt border.
    let mut dict_snap = list_snapshot(100, 1, false);
    dict_snap.keyboard.search_query = "define apple".into();
    dict_snap.root.children.push(SemanticNode::new(
        "dict-code",
        "词典释义",
        Component::CodeBlock(CodeBlock {
            common: PrimitiveCommon::new("dict-code", "词典释义"),
            language: "text".into(),
            code: "apple | ˈæpəl |\nnoun\n1. the round fruit of a tree of the rose family, with thin red or green skin and crisp flesh.\n2. 苹果；苹果树。".into(),
            line_numbers: false,
        }),
    ));
    refresh_session(&session.state, &dict_snap, RenderMode::List, mtm);
    crate::compact_list::restyle_search_focus(&session.state, true);
    if let Some(layer) = session.state.search_bg.layer() {
        assert!(
            (layer.borderWidth() - 1.0).abs() < 1e-6,
            "DualPane focused search_bg must use calm 1.0pt neutral border, got {}",
            layer.borderWidth()
        );
    }
    let saw_multiline_dict = session.state.right.subviews().iter().any(|subview| {
        if let Ok(field) = subview.clone().downcast::<NSTextField>() {
            let text = field.stringValue().to_string();
            text.contains("apple | ˈæpəl |")
                && !field.usesSingleLineMode()
                && field.maximumNumberOfLines() > 1
                && field.frame().size.height > 60.0
        } else {
            false
        }
    });
    assert!(
        saw_multiline_dict,
        "dictionary definition CodeBlock must render as an expanded multi-line wrapping NSTextField"
    );

    let weak_state = Rc::downgrade(&session.state);
    drop(session);
    assert!(weak_state.upgrade().is_none());
}

fn verify_native_polish_focus_ring_dynamic_badge_and_metric_dedup(mtm: MainThreadMarker) {
    let mut snap = list_snapshot(1, 2, false);
    // Add long calculator subtitle in left rail, long RiskBadge, Metric("3072"),
    // and duplicate CodeBlock("3072") that must be deduplicated in right pane.
    if let Some(results) = snap.root.children.first_mut()
        && let Some(first_item) = results.children.first_mut()
        && let Component::ListItem(item) = &mut first_item.component
    {
        item.subtitle = Some("按 Enter 复制结果 · 表达式 128*24 = 3072".into());
    }
    snap.root.children.extend([
        SemanticNode::new(
            "calc-badge",
            "纯计算 · 可直接复制",
            Component::RiskBadge(RiskBadge {
                common: PrimitiveCommon::new("calc-badge", "纯计算 · 可直接复制"),
                level: RiskLevel::None,
                text: "纯计算 · 可直接复制".into(),
            }),
        ),
        SemanticNode::new(
            "calc-metric",
            "计算结果",
            Component::Metric(Metric {
                common: PrimitiveCommon::new("calc-metric", "计算结果"),
                label: "计算器".into(),
                value: "3072".into(),
                unit: None,
                trend: None,
            }),
        ),
        SemanticNode::new(
            "dup-code",
            "重复计算结果",
            Component::CodeBlock(CodeBlock {
                common: PrimitiveCommon::new("dup-code", "重复计算结果"),
                language: "text".into(),
                code: "3072".into(),
                line_numbers: false,
            }),
        ),
    ]);

    let snap = Arc::new(snap);
    let source: SnapshotSource = Arc::new({
        let s = Arc::clone(&snap);
        move || Arc::clone(&s)
    });
    let sink: IntentSink = Arc::new(|_, _| {});
    let session = build_interactive_session_with_hide_for_e2e(&snap, source, sink, None, None, mtm)
        .expect("build session for native polish checks");

    // 1. Search field has NO macOS default blue focus ring and no internal chrome.
    assert_eq!(session.state.search.focusRingType(), NSFocusRingType::None);
    assert!(!session.state.search.drawsBackground());
    assert!(!session.state.search.isBezeled());
    assert!(!session.state.search.isBordered());

    // 2. Dynamic RiskBadge width fits "纯计算 · 可直接复制" (> 70pt, <= 140pt) without clipping.
    let mut found_badge_label = false;
    let mut metric_count = 0usize;
    for subview in session.state.right.subviews() {
        if let Ok(field) = subview.downcast::<NSTextField>() {
            let text = field.stringValue().to_string();
            if text == "纯计算 · 可直接复制" {
                let w = field.frame().size.width;
                assert!(
                    w > 70.0 && w <= 140.0,
                    "dynamic badge label width must exceed legacy 70pt cap, got {w}"
                );
                found_badge_label = true;
            }
            if text == "3072" {
                metric_count += 1;
            }
        }
    }
    assert!(
        found_badge_label,
        "expected dynamic RiskBadge label in right pane"
    );
    assert_eq!(
        metric_count, 1,
        "identical CodeBlock('3072') must be deduplicated when Metric('3072') is displayed"
    );

    // 3. Left-rail text fields enforce single-line mode and reserve >= 36pt right clearance.
    let left_width = crate::layout::PanelLayout::plain_surface().left_width;
    let mut saw_subtitle = false;
    for subview in session.state.left.subviews() {
        if let Ok(field) = subview.downcast::<NSTextField>() {
            let text = field.stringValue().to_string();
            if text.starts_with("Entry") || text.starts_with("按 Enter") {
                assert!(field.usesSingleLineMode());
                assert_eq!(field.maximumNumberOfLines(), 1);
                let right_edge = field.frame().origin.x + field.frame().size.width;
                assert!(
                    left_width - right_edge >= 36.0,
                    "left-rail text '{text}' must leave >= 36pt right safety margin (right={right_edge}, left_width={left_width})"
                );
                if text.starts_with("按 Enter") {
                    saw_subtitle = true;
                }
            }
        }
    }
    assert!(saw_subtitle, "expected selected row subtitle in left rail");

    let weak_state = Rc::downgrade(&session.state);
    drop(session);
    assert!(weak_state.upgrade().is_none());
}

fn verify_adaptive_three_stage_presentation_and_top_edge_anchor(mtm: MainThreadMarker) {
    use crate::presentation::{
        COMPACT_BAR_HEIGHT, COMPACT_WIDTH, PanelPresentationMode, dimensions_for_mode,
    };

    let make_app_snap = |seq: u64, query: &str, count: usize, calc: bool| -> UiStateSnapshot {
        let mut items = Vec::with_capacity(count);
        let mut nodes = Vec::with_capacity(count);
        for i in 0..count {
            let (id, title, subtitle) = if calc && i == 0 {
                (
                    "calc:3072".to_owned(),
                    "3072".to_owned(),
                    "128*24".to_owned(),
                )
            } else {
                (
                    format!("app:/Applications/App{i}.app"),
                    format!("App {i}"),
                    format!("/Applications/App{i}.app"),
                )
            };
            items.push(title.clone());
            nodes.push(SemanticNode::new(
                id.clone(),
                title.clone(),
                Component::ListItem(ListItem {
                    common: PrimitiveCommon::new(id, title.clone()),
                    title,
                    subtitle: Some(subtitle),
                    status: Some(if calc && i == 0 { "calculator" } else { "app" }.into()),
                }),
            ));
        }
        let mut keyboard = KeyboardState::new(KeyboardMode::List, count, 0);
        keyboard.search_query = query.into();
        UiStateSnapshot {
            protocol_version: 1,
            sequence: seq,
            keyboard,
            capabilities: UiCapabilities::default(),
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
            .with_children(vec![
                SemanticNode::new(
                    "results",
                    "Results",
                    Component::List(List {
                        common: PrimitiveCommon::new("results", "Results"),
                        items,
                        selected_index: 0,
                        empty_label: "没有匹配结果".into(),
                    }),
                )
                .with_children(nodes),
            ]),
            execution: None,
        }
    };

    // 1. Empty query -> CompactBar (660 x 64), list/right/divider/footer all hidden!
    let empty_snap = Arc::new(make_app_snap(1, "", 5, false));
    let source: SnapshotSource = Arc::new({
        let s = Arc::clone(&empty_snap);
        move || Arc::clone(&s)
    });
    let sink: IntentSink = Arc::new(|_, _| {});
    let session =
        build_interactive_session_with_hide_for_e2e(&empty_snap, source, sink, None, None, mtm)
            .expect("build adaptive session");

    let initial_frame = session.panel.frame();
    let anchor_top = initial_frame.origin.y + initial_frame.size.height;
    assert_eq!(initial_frame.size.width, COMPACT_WIDTH);
    assert_eq!(initial_frame.size.height, COMPACT_BAR_HEIGHT);
    assert_eq!(
        session.state.applied_presentation.get(),
        Some(PanelPresentationMode::CompactBar)
    );
    assert!(!session.state.brand_mark.isHidden());
    assert!(session.state.compact_list.isHidden());
    assert!(session.state.left.isHidden());
    assert!(session.state.right.isHidden());
    assert!(session.state.divider.isHidden());
    assert!(session.state.footer.isHidden());

    // 2. Typing "128*24" -> CompactList (660 x dynamic height for 3 rows), top edge LOCKED!
    let calc_snap = make_app_snap(2, "128*24", 3, true);
    refresh_session(&session.state, &calc_snap, RenderMode::List, mtm);
    let list_frame = session.panel.frame();
    let expected_list = dimensions_for_mode(PanelPresentationMode::CompactList, 3);
    assert_eq!(list_frame.size.width, expected_list.width);
    assert_eq!(list_frame.size.height, expected_list.height);
    assert!(
        ((list_frame.origin.y + list_frame.size.height) - anchor_top).abs() < 1e-6,
        "CompactList transition must keep top edge locked"
    );
    assert_eq!(
        session.state.applied_presentation.get(),
        Some(PanelPresentationMode::CompactList)
    );
    assert!(!session.state.compact_list.isHidden());
    assert!(!session.state.footer.isHidden());
    assert!(session.state.right.isHidden());
    assert!(session.state.divider.isHidden());

    // Verify calculator row 0 shows concise right tag and row 1 shows ⌘2.
    let mut saw_calc_tag = false;
    let mut saw_cmd2 = false;
    for subview in session.state.compact_list.subviews() {
        if let Ok(field) = subview.downcast::<NSTextField>() {
            let text = field.stringValue().to_string();
            if text == "Enter 复制 · ⌘L 大字" {
                saw_calc_tag = true;
            }
            if text == "⌘2" {
                saw_cmd2 = true;
            }
        }
    }
    assert!(saw_calc_tag, "expected calculator row 0 hint tag");
    assert!(saw_cmd2, "expected ⌘2 badge on second compact list row");

    // 2b. Overflow list (> 8 items) renders 4pt vertical scroll position indicator while locking top edge.
    let overflow_snap = make_app_snap(3, "app", 12, false);
    refresh_session(&session.state, &overflow_snap, RenderMode::List, mtm);
    let overflow_frame = session.panel.frame();
    let expected_overflow = dimensions_for_mode(PanelPresentationMode::CompactList, 12);
    assert_eq!(overflow_frame.size.width, expected_overflow.width);
    assert_eq!(overflow_frame.size.height, expected_overflow.height);
    assert!(
        ((overflow_frame.origin.y + overflow_frame.size.height) - anchor_top).abs() < 1e-6,
        "overflow CompactList must keep top edge locked"
    );
    let saw_scrollbar = session.state.compact_list.subviews().iter().any(|subview| {
        (subview.frame().size.width - 4.0).abs() < 1e-6 && subview.frame().size.height >= 24.0
    });
    assert!(
        saw_scrollbar,
        "expected 4pt scrollbar thumb when compact list exceeds 8 rows"
    );

    // 3. Smart Clipboard -> DualPane (760 x 460), top edge STILL LOCKED!
    let cb_snap = list_snapshot(4, 5, false);
    refresh_session(&session.state, &cb_snap, RenderMode::List, mtm);
    let dual_frame = session.panel.frame();
    assert_eq!(dual_frame.size.width, 760.0);
    assert_eq!(dual_frame.size.height, 460.0);
    assert!(
        ((dual_frame.origin.y + dual_frame.size.height) - anchor_top).abs() < 1e-6,
        "DualPane transition must keep top edge locked"
    );
    assert_eq!(
        session.state.applied_presentation.get(),
        Some(PanelPresentationMode::DualPane)
    );
    assert!(session.state.brand_mark.isHidden());
    assert!(session.state.compact_list.isHidden());
    assert!(!session.state.left.isHidden());
    assert!(!session.state.right.isHidden());
    assert!(!session.state.divider.isHidden());

    // 4. Back to empty query -> collapses cleanly back to CompactBar (700 x 72), top edge LOCKED!
    let back_empty = make_app_snap(5, "", 5, false);
    refresh_session(&session.state, &back_empty, RenderMode::List, mtm);
    let collapsed = session.panel.frame();
    assert_eq!(collapsed.size.width, COMPACT_WIDTH);
    assert_eq!(collapsed.size.height, COMPACT_BAR_HEIGHT);
    assert!(
        ((collapsed.origin.y + collapsed.size.height) - anchor_top).abs() < 1e-6,
        "collapsing back to CompactBar must keep top edge locked"
    );

    let weak_state = Rc::downgrade(&session.state);
    drop(session);
    assert!(weak_state.upgrade().is_none());
}
