//! AppKit Plain Surface shell. Objective-C access stays inside this module,
//! controls.rs, events.rs, hotkey.rs, icons.rs, and render_helpers.rs.
#![allow(deprecated)]

use std::cell::{Cell, RefCell};
use std::path::Path;
use std::rc::{Rc, Weak};
use std::sync::Arc;

use objc2::rc::{Retained, autoreleasepool};
use objc2::runtime::{AnyObject, ProtocolObject};
use objc2::{MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{
    NSAccessibility, NSApplication, NSApplicationActivationPolicy, NSBackingStoreType, NSColor,
    NSImage, NSImageView, NSStatusItem, NSTextField, NSView, NSVisualEffectBlendingMode,
    NSVisualEffectMaterial, NSVisualEffectState, NSVisualEffectView, NSWindow,
    NSWindowCollectionBehavior, NSWindowStyleMask,
};
use objc2_foundation::{NSPoint, NSRect, NSSize, NSString};
use sparkflow_ui_protocol::{KeyboardMode, UiIntent, UiIntentKind, UiStateSnapshot};

use crate::appkit_list::render_list;
use crate::asset_loader::{MAX_CACHED_PREVIEWS, MacAssetLoader, RedrawCallback};
use crate::clipboard_monitor::{ClipboardMonitor, DEFAULT_CLIPBOARD_POLL_INTERVAL_SECS};
use crate::compact_list::{
    active_mode_str, apply_anchored_window_resize, apply_presentation_chrome, build_brand_mark,
    position_panel_anchored, render_compact_footer, render_compact_list, restyle_search_focus,
};
use crate::controls::{PanelWindowDelegate, SearchDelegate, SparkflowPanel, StatusMenuTarget};
use crate::diag_trace;
use crate::events::{
    EventMonitor, FocusTracker, RefreshSink, dismiss_intent, install_keyboard_monitor,
    make_coalesced_redraw, make_main_refresh, open_studio_intent, read_cursor_state, search_intent,
};
use crate::hotkey::GlobalHotKey;
use crate::icons::{BoundedIconCache, native::NativeIconResolver};
use crate::large_type::{extract_large_type_text, native::LargeTypeSlot};
use crate::layout::{PanelLayout, ScreenRect, ViewportWindow};
use crate::metrics::RenderMetrics;
use crate::presentation::{
    PanelPresentationMode, classify_presentation_mode, dimensions_for_mode, snapshot_result_count,
};
use crate::render_helpers::*;
use crate::session_state::{
    SearchSyncGuard, SharedSequence, arm_pending_hide, clear_pending_hide,
    open_smart_clipboard_intent, should_consume_pending_hide,
};
use crate::shortcuts::{
    KeyAction, QuickSelectResolution, extract_copy_text, format_hotkey_display,
    is_executable_key_action, quick_select_digit_from_key, resolve_viewport_quick_select,
};
use crate::smart_controls::{
    ButtonTarget, ButtonTargetRegistry, PermissionDecisionTarget, collect_left_rail_chips,
    dispatch_button_target, layout_search_row, snapshot_has_dismissible_overlay,
};
use crate::smart_controls_macos::{render_right, render_search_row_controls};
use crate::theme::{PlainSurfaceTheme, ThemeMode};
pub use crate::types::{
    ClipboardEventSink, DecisionSink, IntentSink, OpenStudioCallback, PanelRefreshHandle,
    RefreshCallback, RenderMode, ResidentOptions, ScreenshotResult, ShouldHideHook, SnapshotSource,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PanelAction {
    Row(usize),
    Decision(usize),
    Chip(usize),
    Button(usize),
}

pub(crate) struct RenderState {
    pub(crate) content: Retained<NSView>,
    pub(crate) effect_view: Option<Retained<NSVisualEffectView>>,
    pub(crate) surface_backdrop: Option<Retained<NSView>>,
    pub(crate) search_controls: Retained<NSView>,
    pub(crate) brand_mark: Retained<NSView>,
    pub(crate) brand_mark_icon: Option<Retained<NSImageView>>,
    pub(crate) compact_separator: Retained<NSView>,
    pub(crate) compact_list: Retained<NSView>,
    pub(crate) left: Retained<NSView>,
    pub(crate) right: Retained<NSView>,
    pub(crate) footer: Retained<NSView>,
    pub(crate) search_bg: Retained<NSView>,
    pub(crate) search_icon: Option<Retained<NSImageView>>,
    pub(crate) divider: Retained<NSView>,
    pub(crate) search: Retained<NSTextField>,
    pub(crate) hint: Retained<NSTextField>,
    pub(crate) search_focused: Rc<Cell<bool>>,
    pub(crate) theme_mode: ThemeMode,
    pub(crate) force_dual_pane: bool,
    pub(crate) anchor_screen: Cell<Option<ScreenRect>>,
    pub(crate) anchor_top_y: Cell<Option<f64>>,
    pub(crate) applied_presentation: Cell<Option<PanelPresentationMode>>,
    pub(crate) applied_panel_size: Cell<Option<(f64, f64)>>,
    pub(crate) viewport: RefCell<ViewportWindow>,
    pub(crate) rendered_sequence: Cell<u64>,
    pub(crate) sequence: SharedSequence,
    pub(crate) search_sync: Rc<SearchSyncGuard>,
    pub(crate) large_type: LargeTypeSlot,
    pub(crate) pending_hide_sequence: Rc<Cell<Option<u64>>>,
    pub(crate) icons: RefCell<NativeIconResolver>,
    pub(crate) asset_loader: Arc<MacAssetLoader>,
    pub(crate) preview_images: RefCell<BoundedIconCache<Retained<NSImage>>>,
    pub(crate) asset_redraw: RefCell<Option<RedrawCallback>>,
    pub(crate) button_targets: Rc<RefCell<ButtonTargetRegistry>>,
    pub(crate) applied_theme: Cell<Option<PlainSurfaceTheme>>,
    pub(crate) applied_appearance_dark: Cell<Option<bool>>,
    pub(crate) applied_search_focused: Cell<Option<bool>>,
    pub(crate) applied_placeholder: RefCell<String>,
    pub(crate) applied_search_frame: Cell<Option<(f64, f64, f64, f64)>>,
    pub(crate) last_refresh_us: Cell<u64>,
}

pub(crate) struct PanelSession {
    pub(crate) panel: Retained<SparkflowPanel>,
    pub(crate) state: Rc<RenderState>,
    pub(crate) delegate: Option<Retained<SearchDelegate>>,
    pub(crate) window_delegate: Option<Retained<PanelWindowDelegate>>,
    pub(crate) monitor: Option<EventMonitor>,
    pub(crate) refresh_slot: Rc<RefCell<Option<RefreshCallback>>>,
}

impl Drop for PanelSession {
    fn drop(&mut self) {
        self.state.large_type.dismiss();
        self.monitor.take();
        self.panel.setDelegate(None);
        unsafe {
            self.state.search.setDelegate(None);
        }
        self.delegate.take();
        self.window_delegate.take();
        *self.state.asset_redraw.borrow_mut() = None;
        *self.refresh_slot.borrow_mut() = None;
    }
}

pub fn measure_panel(
    snapshot: &UiStateSnapshot,
    mode: RenderMode,
) -> Result<RenderMetrics, String> {
    let started = std::time::Instant::now();
    let mtm =
        MainThreadMarker::new().ok_or_else(|| "AppKit requires the main thread".to_owned())?;
    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
    let session = make_session(
        snapshot,
        mode,
        ThemeMode::Auto,
        mtm,
        Rc::new(|_| {}),
        Rc::new(RefCell::new(ButtonTargetRegistry::new())),
        Rc::new(RefCell::new(None)),
        SharedSequence::new(snapshot.sequence),
        Rc::new(Cell::new(None)),
        true,
        false,
        false,
    )?;
    session.panel.center();
    session.panel.makeKeyAndOrderFront(None);
    session.panel.displayIfNeeded();
    let memory = crate::metrics::sample_memory();
    session.panel.orderOut(None);
    Ok(RenderMetrics {
        elapsed: started.elapsed(),
        memory,
    })
}

pub fn run_panel(
    snapshot: &UiStateSnapshot,
    mode: RenderMode,
    screenshot: Option<&Path>,
) -> Result<ScreenshotResult, String> {
    run_panel_with_theme(snapshot, mode, screenshot, ThemeMode::Auto)
}

pub fn run_panel_with_theme(
    snapshot: &UiStateSnapshot,
    mode: RenderMode,
    screenshot: Option<&Path>,
    theme_mode: ThemeMode,
) -> Result<ScreenshotResult, String> {
    run_panel_inner(snapshot, mode, screenshot, theme_mode, None, None, None)
}

pub fn run_panel_with_sink(
    snapshot: &UiStateSnapshot,
    mode: RenderMode,
    screenshot: Option<&Path>,
    sink: Option<IntentSink>,
) -> Result<ScreenshotResult, String> {
    run_panel_with_source(snapshot, mode, screenshot, None, sink, None)
}

pub fn run_panel_with_source(
    snapshot: &UiStateSnapshot,
    mode: RenderMode,
    screenshot: Option<&Path>,
    source: Option<SnapshotSource>,
    sink: Option<IntentSink>,
    decisions: Option<DecisionSink>,
) -> Result<ScreenshotResult, String> {
    run_panel_inner(
        snapshot,
        mode,
        screenshot,
        ThemeMode::Auto,
        source,
        sink,
        decisions,
    )
}

/// Renders an offscreen PNG screenshot using Alfred 6 three-stage adaptive
/// presentation (`CompactBar` / `CompactList` / `DualPane`) for real-machine
/// visual verification.
pub fn export_adaptive_screenshot(
    snapshot: &UiStateSnapshot,
    mode: RenderMode,
    path: &Path,
    theme_mode: ThemeMode,
) -> Result<ScreenshotResult, String> {
    let mtm =
        MainThreadMarker::new().ok_or_else(|| "AppKit requires the main thread".to_owned())?;
    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
    let session = make_session(
        snapshot,
        mode,
        theme_mode,
        mtm,
        Rc::new(|_| {}),
        Rc::new(RefCell::new(ButtonTargetRegistry::new())),
        Rc::new(RefCell::new(None)),
        SharedSequence::new(snapshot.sequence),
        Rc::new(Cell::new(None)),
        true,
        false,
        false,
    )?;
    session.panel.center();
    session.panel.makeKeyAndOrderFront(None);
    session.panel.displayIfNeeded();
    let bytes = export_png(&session.state.content, path)?;
    session.panel.orderOut(None);
    Ok(ScreenshotResult {
        path: Some(path.display().to_string()),
        bytes,
    })
}

fn run_panel_inner(
    snapshot: &UiStateSnapshot,
    mode: RenderMode,
    screenshot: Option<&Path>,
    theme_mode: ThemeMode,
    source: Option<SnapshotSource>,
    sink: Option<IntentSink>,
    decisions: Option<DecisionSink>,
) -> Result<ScreenshotResult, String> {
    let mtm =
        MainThreadMarker::new().ok_or_else(|| "AppKit requires the main thread".to_owned())?;
    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);

    if let Some(path) = screenshot {
        let session = make_session(
            snapshot,
            mode,
            theme_mode,
            mtm,
            Rc::new(|_| {}),
            Rc::new(RefCell::new(ButtonTargetRegistry::new())),
            Rc::new(RefCell::new(None)),
            SharedSequence::new(snapshot.sequence),
            Rc::new(Cell::new(None)),
            true,
            false,
            true,
        )?;
        session.panel.center();
        session.panel.makeKeyAndOrderFront(None);
        session.panel.displayIfNeeded();
        let bytes = export_png(&session.state.content, path)?;
        session.panel.orderOut(None);
        return Ok(ScreenshotResult {
            path: Some(path.display().to_string()),
            bytes,
        });
    }

    let focus = Rc::new(FocusTracker::new());
    let session = build_interactive_session(
        snapshot,
        mode,
        theme_mode,
        source,
        sink,
        decisions,
        None,
        Rc::clone(&focus),
        mtm,
    )?;
    focus.capture_frontmost();
    let (pres_mode, dims, top_y) =
        position_panel_anchored(&session.state, &session.panel, snapshot, mtm);
    session.panel.makeKeyAndOrderFront(None);
    if session.delegate.is_some() {
        session
            .panel
            .makeFirstResponder(Some(&session.state.search));
        session.state.search_focused.set(true);
        session.state.hint.setHidden(true);
        restyle_search_focus(&session.state, true);
    }
    session.panel.displayIfNeeded();
    diag_trace::panel_show(pres_mode.as_str(), dims.width, dims.height, top_y);
    app.run();
    drop(session);
    Ok(ScreenshotResult {
        path: None,
        bytes: 0,
    })
}

/// Runs Sparkflow as a resident macOS accessory launcher with a monochrome
/// `NSStatusBar` icon, menu (`显示 Sparkflow`, `打开 Sparkflow Studio`,
/// `退出 Sparkflow`), optional Carbon global hotkey (default `⌥Space`),
/// auto-hide on resign key or action completion, and multi-monitor cursor placement.
pub fn run_resident_panel(
    snapshot: &UiStateSnapshot,
    mode: RenderMode,
    source: SnapshotSource,
    sink: IntentSink,
    decisions: Option<DecisionSink>,
    options: ResidentOptions,
) -> Result<(), String> {
    let mtm =
        MainThreadMarker::new().ok_or_else(|| "AppKit requires the main thread".to_owned())?;
    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);

    let focus = Rc::new(FocusTracker::new());
    let session = build_interactive_session(
        snapshot,
        mode,
        options.theme_mode,
        Some(Arc::clone(&source)),
        Some(Arc::clone(&sink)),
        decisions,
        options.should_hide_hook.clone(),
        Rc::clone(&focus),
        mtm,
    )?;

    let panel_for_toggle = session.panel.clone();
    let state_for_toggle = Rc::clone(&session.state);
    let source_for_toggle = Arc::clone(&source);
    let focus_for_toggle = Rc::clone(&focus);
    let show_panel: Rc<dyn Fn()> = Rc::new(move || {
        focus_for_toggle.capture_frontmost();
        let snap = source_for_toggle();
        let (pres_mode, dims, top_y) =
            position_panel_anchored(&state_for_toggle, &panel_for_toggle, &snap, mtm);
        refresh_session(&state_for_toggle, &snap, mode, mtm);
        panel_for_toggle.makeKeyAndOrderFront(None);
        panel_for_toggle.makeFirstResponder(Some(&state_for_toggle.search));
        state_for_toggle.search_focused.set(true);
        state_for_toggle.hint.setHidden(true);
        restyle_search_focus(&state_for_toggle, true);
        panel_for_toggle.displayIfNeeded();
        diag_trace::panel_show(pres_mode.as_str(), dims.width, dims.height, top_y);
    });

    let panel_for_hide = session.panel.clone();
    let state_for_hide = Rc::clone(&session.state);
    let focus_for_hide = Rc::clone(&focus);
    let show_for_toggle = Rc::clone(&show_panel);
    let toggle_panel: Rc<dyn Fn()> = Rc::new(move || {
        if panel_for_hide.isVisible() {
            state_for_hide.large_type.dismiss();
            panel_for_hide.orderOut(None);
            state_for_hide.search_focused.set(false);
            restyle_search_focus(&state_for_hide, false);
            diag_trace::panel_hide(active_mode_str(&state_for_hide));
            focus_for_hide.restore_previous();
        } else {
            show_for_toggle();
        }
    });

    let panel_for_studio = session.panel.clone();
    let state_for_studio = Rc::clone(&session.state);
    let open_studio_cb = options.open_studio.clone();
    let sink_for_studio = Arc::clone(&sink);
    let studio_sequence = session.state.sequence.clone();
    let on_open_studio: Rc<dyn Fn()> = Rc::new(move || {
        if panel_for_studio.isVisible() {
            panel_for_studio.orderOut(None);
            state_for_studio.search_focused.set(false);
            diag_trace::panel_hide(active_mode_str(&state_for_studio));
        }
        if let Some(callback) = &open_studio_cb {
            callback();
        } else {
            let next = studio_sequence.next_sequence();
            sink_for_studio(open_studio_intent(next), Arc::new(|| {}));
        }
    });

    let on_quit: Rc<dyn Fn()> = Rc::new(move || {
        NSApplication::sharedApplication(mtm).terminate(None);
    });

    let hotkey_display = format_hotkey_display(&options.hotkey);
    let status_target =
        StatusMenuTarget::new(mtm, Rc::clone(&toggle_panel), on_open_studio, on_quit);
    let _status_item: Retained<NSStatusItem> =
        build_status_bar_item(mtm, &hotkey_display, &status_target);

    let hotkey_guard: Option<GlobalHotKey> = if options.enable_hotkey {
        let toggle_for_hotkey = Rc::clone(&toggle_panel);
        let primary_spec = options.hotkey.clone();
        let secondary = options.secondary_hotkey.as_deref().map(|spec| {
            let show_for_secondary = Rc::clone(&show_panel);
            let state_for_secondary = Rc::clone(&session.state);
            let sync_for_secondary = Rc::clone(&session.state.search_sync);
            let source_for_secondary = Arc::clone(&source);
            let sink_for_secondary = Arc::clone(&sink);
            let seq_for_secondary = session.state.sequence.clone();
            let refresh_cb = make_main_refresh(
                Rc::new(move || {
                    refresh_session(&state_for_secondary, &source_for_secondary(), mode, mtm);
                }),
                mtm,
            );
            let inner_cb = make_secondary_clipboard_action(
                show_for_secondary,
                seq_for_secondary,
                sync_for_secondary,
                sink_for_secondary,
                refresh_cb,
            );
            let sec_label = spec.to_owned();
            let wrapped: Box<dyn Fn()> = Box::new(move || {
                let started = std::time::Instant::now();
                inner_cb();
                diag_trace::hotkey_trigger(&sec_label, started.elapsed().as_secs_f64() * 1000.0);
            });
            (spec, wrapped)
        });
        match GlobalHotKey::register_pair(
            &options.hotkey,
            Box::new(move || {
                let started = std::time::Instant::now();
                toggle_for_hotkey();
                diag_trace::hotkey_trigger(&primary_spec, started.elapsed().as_secs_f64() * 1000.0);
            }),
            secondary,
        ) {
            Ok(guard) => {
                diag_trace::hotkey_register(&options.hotkey, true);
                Some(guard)
            }
            Err(error) => {
                diag_trace::hotkey_register(&options.hotkey, false);
                eprintln!(
                    "sparkflow-platform-macos: global hotkey '{}' unavailable ({error}); continuing with menu bar icon",
                    options.hotkey
                );
                None
            }
        }
    } else {
        None
    };

    let clipboard_monitor: Option<ClipboardMonitor> = match options.on_clipboard_event.clone() {
        Some(sink) => {
            match ClipboardMonitor::start(DEFAULT_CLIPBOARD_POLL_INTERVAL_SECS, sink, mtm) {
                Ok(monitor) => Some(monitor),
                Err(error) => {
                    eprintln!("sparkflow-platform-macos: clipboard monitor unavailable ({error})");
                    None
                }
            }
        }
        None => None,
    };

    let bound_refresh_handle = options.refresh_handle.clone();
    if let Some(handle) = &bound_refresh_handle {
        let state_weak_r = Rc::downgrade(&session.state);
        let source_r = Arc::clone(&source);
        let refresh_only = make_main_refresh(
            Rc::new(move || {
                if let Some(state) = state_weak_r.upgrade() {
                    refresh_session(&state, &source_r(), mode, mtm);
                }
            }),
            mtm,
        );
        let state_weak_s = Rc::downgrade(&session.state);
        let source_s = Arc::clone(&source);
        let show_and_refresh = make_main_refresh(
            Rc::new(move || {
                if let Some(state) = state_weak_s.upgrade() {
                    let snap = source_s();
                    if let Some(window) = state.content.window() {
                        let (pres_mode, dims, top_y) =
                            position_panel_anchored(&state, &window, &snap, mtm);
                        refresh_session(&state, &snap, mode, mtm);
                        window.makeKeyAndOrderFront(None);
                        window.makeFirstResponder(Some(&state.search));
                        state.search_focused.set(true);
                        state.hint.setHidden(true);
                        restyle_search_focus(&state, true);
                        window.displayIfNeeded();
                        diag_trace::panel_show(pres_mode.as_str(), dims.width, dims.height, top_y);
                    } else {
                        refresh_session(&state, &snap, mode, mtm);
                    }
                }
            }),
            mtm,
        );
        handle.bind(refresh_only, show_and_refresh);
    }

    // Show the panel immediately on initial resident launch positioned on the active cursor screen.
    toggle_panel();
    app.run();
    if let Some(handle) = &bound_refresh_handle {
        handle.unbind();
    }
    drop(clipboard_monitor);
    drop(hotkey_guard);
    drop(_status_item);
    drop(status_target);
    drop(session);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_interactive_session(
    snapshot: &UiStateSnapshot,
    mode: RenderMode,
    theme_mode: ThemeMode,
    source: Option<SnapshotSource>,
    sink: Option<IntentSink>,
    decisions: Option<DecisionSink>,
    should_hide_hook: Option<ShouldHideHook>,
    focus: Rc<FocusTracker>,
    mtm: MainThreadMarker,
) -> Result<PanelSession, String> {
    let refresh_slot: Rc<RefCell<Option<RefreshCallback>>> = Rc::new(RefCell::new(None));
    let pending_hide_sequence: Rc<Cell<Option<u64>>> = Rc::new(Cell::new(None));
    let button_targets = Rc::new(RefCell::new(ButtonTargetRegistry::new()));
    let source_for_action = source.clone();
    let sink_for_action = sink.clone();
    let decisions_for_action = decisions.clone();
    let refresh_for_action = Rc::clone(&refresh_slot);
    let pending_for_action = Rc::clone(&pending_hide_sequence);
    let targets_for_action = Rc::clone(&button_targets);
    let event_sequence = SharedSequence::new(snapshot.sequence);
    let action_sequence = event_sequence.clone();
    let action = Rc::new(move |event: PanelAction| {
        let completion = refresh_for_action
            .borrow()
            .as_ref()
            .map(Arc::clone)
            .unwrap_or_else(|| Arc::new(|| {}));
        match event {
            PanelAction::Row(index) => {
                if let Some(sink) = &sink_for_action {
                    let sequence = action_sequence.next_sequence();
                    sink(
                        UiIntent::new(sequence, UiIntentKind::Select { index }),
                        Arc::clone(&completion),
                    );
                }
            }
            PanelAction::Chip(index) => {
                if let Some(sink) = &sink_for_action {
                    let chip_key = source_for_action
                        .as_ref()
                        .and_then(|src| {
                            let snap = src();
                            action_sequence.sync_from_snapshot(snap.sequence);
                            let chips = collect_left_rail_chips(&snap.root);
                            chips
                                .get(index)
                                .map(|chip| format!("chip:{}", chip.common.id))
                        })
                        .unwrap_or_else(|| format!("chip:{index}"));
                    let sequence = action_sequence.next_sequence();
                    sink(
                        UiIntent::new(sequence, UiIntentKind::KeyPress { key: chip_key }),
                        completion,
                    );
                }
            }
            PanelAction::Button(slot) => {
                let target = targets_for_action.borrow().get(slot).cloned();
                if let Some(target) = target {
                    dispatch_target_with_hide(
                        &target,
                        &action_sequence,
                        &pending_for_action,
                        source_for_action.as_ref(),
                        sink_for_action.as_ref(),
                        decisions_for_action.as_ref(),
                        completion,
                    );
                }
            }
            PanelAction::Decision(index) => {
                let target = ButtonTarget::PermissionDecision(PermissionDecisionTarget {
                    decision_index: index,
                    allowed: index != 3,
                });
                dispatch_target_with_hide(
                    &target,
                    &action_sequence,
                    &pending_for_action,
                    source_for_action.as_ref(),
                    sink_for_action.as_ref(),
                    decisions_for_action.as_ref(),
                    completion,
                );
            }
        }
    });

    let mut session = make_session(
        snapshot,
        mode,
        theme_mode,
        mtm,
        action,
        button_targets,
        Rc::clone(&refresh_slot),
        event_sequence.clone(),
        Rc::clone(&pending_hide_sequence),
        false,
        true,
        false,
    )?;

    let state_weak_for_resign: Weak<RenderState> = Rc::downgrade(&session.state);
    let window_delegate = PanelWindowDelegate::new(
        mtm,
        Rc::new(move || {
            if let Some(state) = state_weak_for_resign.upgrade()
                && !state.large_type.is_visible()
                && let Some(window) = state.content.window()
                && window.isVisible()
            {
                window.orderOut(None);
                state.search_focused.set(false);
                diag_trace::panel_hide(active_mode_str(&state));
            }
        }),
    );
    session
        .panel
        .setDelegate(Some(ProtocolObject::from_ref(&*window_delegate)));
    session.window_delegate = Some(window_delegate);

    if let (Some(source), Some(sink)) = (source, sink) {
        let state_weak: Weak<RenderState> = Rc::downgrade(&session.state);
        let source_for_refresh = Arc::clone(&source);
        let focus_for_hide = Rc::clone(&focus);
        let pending_for_refresh = Rc::clone(&pending_hide_sequence);
        let hide_hook_for_refresh = should_hide_hook.clone();
        let refresh: RefreshSink = Rc::new(move || {
            let Some(state) = state_weak.upgrade() else {
                return;
            };
            let latest = source_for_refresh();
            refresh_session(&state, &latest, mode, mtm);
            if should_consume_pending_hide(&pending_for_refresh, latest.sequence)
                && let Some(window) = state.content.window()
                && window.isVisible()
                && latest.keyboard.mode == KeyboardMode::List
                && let Some(hook) = hide_hook_for_refresh.as_ref()
            {
                if hook() {
                    window.orderOut(None);
                    state.search_focused.set(false);
                    diag_trace::panel_hide(active_mode_str(&state));
                    focus_for_hide.restore_previous();
                } else {
                    let after_hook = source_for_refresh();
                    refresh_session(&state, &after_hook, mode, mtm);
                }
            }
        });
        let completion = make_main_refresh(Rc::clone(&refresh), mtm);
        *refresh_slot.borrow_mut() = Some(Arc::clone(&completion));

        // Asset-ready redraws ONLY repaint icons/thumbnails and NEVER touch
        // `pending_hide_sequence` or `should_hide_hook`.
        let state_weak_for_assets: Weak<RenderState> = Rc::downgrade(&session.state);
        let source_for_assets = Arc::clone(&source);
        let asset_only_refresh: RefreshSink = Rc::new(move || {
            let Some(state) = state_weak_for_assets.upgrade() else {
                return;
            };
            let latest = source_for_assets();
            refresh_session(&state, &latest, mode, mtm);
        });
        let asset_completion = make_main_refresh(asset_only_refresh, mtm);
        let asset_redraw = make_coalesced_redraw(asset_completion);
        *session.state.asset_redraw.borrow_mut() = Some(asset_redraw);
        refresh_session(&session.state, snapshot, mode, mtm);

        let source_for_context = Arc::clone(&source);
        let seq_for_context = event_sequence.clone();
        let current_key_context: Rc<dyn Fn() -> (KeyboardMode, bool)> = Rc::new(move || {
            let snap = source_for_context();
            seq_for_context.sync_from_snapshot(snap.sequence);
            (snap.keyboard.mode, snapshot_has_dismissible_overlay(&snap))
        });

        let state_weak_for_keys: Weak<RenderState> = Rc::downgrade(&session.state);
        let source_for_keys = Arc::clone(&source);
        let sink_for_keys = Arc::clone(&sink);
        let seq_for_keys = event_sequence.clone();
        let completion_for_keys = Arc::clone(&completion);
        let pending_for_keys = Rc::clone(&pending_hide_sequence);
        let focus_for_keys = Rc::clone(&focus);

        let on_key_action: Rc<dyn Fn(KeyAction)> = Rc::new(move |key_action| {
            let Some(state) = state_weak_for_keys.upgrade() else {
                return;
            };
            let next = || seq_for_keys.next_sequence();
            match key_action {
                KeyAction::PassThrough => {}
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
                KeyAction::LargeType => {
                    let latest = source_for_keys();
                    seq_for_keys.sync_from_snapshot(latest.sequence);
                    if let Some(text) = extract_large_type_text(&latest) {
                        let restore_window = state.content.window();
                        let restore_search = Some(state.search.clone());
                        state
                            .large_type
                            .show(&text, restore_window, restore_search, mtm);
                    }
                }
                KeyAction::ExitModalMode => {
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
                    state.large_type.dismiss();
                    clear_pending_hide(&pending_for_keys);
                    if let Some(window) = state.content.window() {
                        window.orderOut(None);
                    }
                    state.search_focused.set(false);
                    diag_trace::panel_hide(active_mode_str(&state));
                    focus_for_keys.restore_previous();
                    sink_for_keys(dismiss_intent(next()), Arc::clone(&completion_for_keys));
                }
            }
        });

        let hint = session.state.hint.clone();
        let hint_visibility: Rc<dyn Fn(bool)> = Rc::new(move |hidden| hint.setHidden(hidden));
        let state_weak_for_focus = Rc::downgrade(&session.state);
        let on_focus_change: Rc<dyn Fn(bool)> = Rc::new(move |focused| {
            if let Some(state) = state_weak_for_focus.upgrade() {
                restyle_search_focus(&state, focused);
            }
        });
        let delegate = SearchDelegate::new(
            mtm,
            session.state.search.clone(),
            Arc::clone(&sink),
            event_sequence,
            Rc::clone(&session.state.search_sync),
            hint_visibility,
            on_focus_change,
            Arc::clone(&completion),
            Rc::clone(&session.state.search_focused),
            Rc::clone(&current_key_context),
            Rc::clone(&on_key_action),
        );
        unsafe {
            session
                .state
                .search
                .setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
        }
        session.delegate = Some(delegate);

        let window_ref: Retained<NSWindow> =
            Retained::into_super(Retained::into_super(session.panel.clone()));
        session.monitor = install_keyboard_monitor(
            window_ref,
            session.state.search.clone(),
            Rc::clone(&session.state.search_focused),
            current_key_context,
            on_key_action,
        );
    } else {
        refresh_session(&session.state, snapshot, mode, mtm);
    }

    Ok(session)
}

#[allow(clippy::too_many_arguments)]
fn make_session(
    snapshot: &UiStateSnapshot,
    mode: RenderMode,
    theme_mode: ThemeMode,
    mtm: MainThreadMarker,
    action: Rc<dyn Fn(PanelAction)>,
    button_targets: Rc<RefCell<ButtonTargetRegistry>>,
    refresh_slot: Rc<RefCell<Option<RefreshCallback>>>,
    sequence: SharedSequence,
    pending_hide_sequence: Rc<Cell<Option<u64>>>,
    initial_refresh: bool,
    use_vibrancy: bool,
    force_dual_pane: bool,
) -> Result<PanelSession, String> {
    let layout = PanelLayout::plain_surface();
    let initial_pres = classify_presentation_mode(snapshot, force_dual_pane);
    let initial_dims = dimensions_for_mode(initial_pres, snapshot_result_count(snapshot));
    let panel = SparkflowPanel::new(
        mtm,
        NSRect::new(
            NSPoint::new(0.0, 0.0),
            NSSize::new(initial_dims.width, initial_dims.height),
        ),
        NSWindowStyleMask::Borderless | NSWindowStyleMask::NonactivatingPanel,
        NSBackingStoreType::Buffered,
        action,
    );
    panel.setFloatingPanel(true);
    panel.setHasShadow(true);
    panel.setOpaque(false);
    panel.setBackgroundColor(Some(&NSColor::clearColor()));
    let theme = resolve_panel_theme(theme_mode, &snapshot.capabilities.theme, mtm);
    apply_panel_appearance(&panel, theme);
    panel.setCollectionBehavior(
        NSWindowCollectionBehavior::CanJoinAllSpaces
            | NSWindowCollectionBehavior::FullScreenAuxiliary
            | NSWindowCollectionBehavior::Transient
            | NSWindowCollectionBehavior::IgnoresCycle,
    );
    let content = panel
        .contentView()
        .ok_or_else(|| "AppKit did not provide a content view".to_owned())?;
    let (effect_view, surface_backdrop) = if use_vibrancy {
        let effect = NSVisualEffectView::initWithFrame(
            NSVisualEffectView::alloc(mtm),
            NSRect::new(
                NSPoint::new(0.0, 0.0),
                NSSize::new(initial_dims.width, initial_dims.height),
            ),
        );
        effect.setMaterial(if theme.is_dark() {
            NSVisualEffectMaterial::HUDWindow
        } else {
            NSVisualEffectMaterial::Popover
        });
        effect.setBlendingMode(NSVisualEffectBlendingMode::BehindWindow);
        effect.setState(NSVisualEffectState::Active);
        effect.setWantsLayer(true);
        if let Some(layer) = effect.layer() {
            layer.setCornerRadius(initial_dims.corner_radius);
            layer.setMasksToBounds(true);
        }
        content.addSubview(&effect);

        let backdrop = NSView::initWithFrame(
            NSView::alloc(mtm),
            NSRect::new(
                NSPoint::new(0.0, 0.0),
                NSSize::new(initial_dims.width, initial_dims.height),
            ),
        );
        content.addSubview(&backdrop);
        (Some(effect), Some(backdrop))
    } else {
        (None, None)
    };
    content.setAccessibilityLabel(Some(&NSString::from_str("Sparkflow 主面板")));
    let (search_bg, search, hint, search_icon, divider) =
        render_search_static(&content, snapshot, theme, layout, mtm);
    let (brand_mark, brand_mark_icon) = build_brand_mark(&content, theme, mtm);
    let compact_separator = transparent_container(
        &content,
        NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(initial_dims.width, 1.0)),
        mtm,
        "搜索栏分隔线",
    );
    compact_separator.setHidden(true);
    let compact_list = transparent_container(
        &content,
        NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(initial_dims.width, 0.0)),
        mtm,
        "单栏搜索结果列表容器",
    );
    compact_list.setHidden(true);
    let search_controls = transparent_container(
        &content,
        NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(0.0, 0.0)),
        mtm,
        "搜索栏快捷控制按钮",
    );
    search_controls.setHidden(true);
    let left = transparent_container(
        &content,
        NSRect::new(
            NSPoint::new(0.0, 36.0),
            NSSize::new(layout.left_width, layout.height - 98.0),
        ),
        mtm,
        "工作流列表容器",
    );
    let right = transparent_container(
        &content,
        NSRect::new(
            NSPoint::new(layout.left_width + 1.0, 36.0),
            NSSize::new(layout.right_width(), layout.height - 36.0),
        ),
        mtm,
        "右侧语义内容容器",
    );
    let footer = transparent_container(
        &content,
        NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(layout.width, 35.0)),
        mtm,
        "键盘提示容器",
    );
    let initial_placeholder = find_search_placeholder(&snapshot.root)
        .unwrap_or("搜索应用、文件、命令或工作流")
        .to_owned();
    let state = Rc::new(RenderState {
        content: content.clone(),
        effect_view,
        surface_backdrop,
        search_controls,
        brand_mark,
        brand_mark_icon,
        compact_separator,
        compact_list,
        left,
        right,
        footer,
        search_bg,
        search_icon,
        divider,
        search,
        hint,
        search_focused: Rc::new(Cell::new(false)),
        theme_mode,
        force_dual_pane,
        anchor_screen: Cell::new(None),
        anchor_top_y: Cell::new(None),
        applied_presentation: Cell::new(None),
        applied_panel_size: Cell::new(None),
        viewport: RefCell::new(ViewportWindow::default_plain_surface()),
        rendered_sequence: Cell::new(snapshot.sequence),
        sequence,
        search_sync: Rc::new(SearchSyncGuard::new()),
        large_type: LargeTypeSlot::new(),
        pending_hide_sequence,
        icons: RefCell::new(NativeIconResolver::new()),
        asset_loader: Arc::new(MacAssetLoader::new()),
        preview_images: RefCell::new(BoundedIconCache::new(MAX_CACHED_PREVIEWS)),
        asset_redraw: RefCell::new(None),
        button_targets,
        applied_theme: Cell::new(None),
        applied_appearance_dark: Cell::new(Some(theme.is_dark())),
        applied_search_focused: Cell::new(None),
        applied_placeholder: RefCell::new(initial_placeholder),
        applied_search_frame: Cell::new(None),
        last_refresh_us: Cell::new(0),
    });
    if initial_refresh {
        refresh_session(&state, snapshot, mode, mtm);
    }
    Ok(PanelSession {
        panel,
        state,
        delegate: None,
        window_delegate: None,
        monitor: None,
        refresh_slot,
    })
}

pub(crate) fn refresh_session(
    state: &RenderState,
    snapshot: &UiStateSnapshot,
    mode: RenderMode,
    mtm: MainThreadMarker,
) {
    autoreleasepool(|_| refresh_session_inner(state, snapshot, mode, mtm));
}

fn refresh_session_inner(
    state: &RenderState,
    snapshot: &UiStateSnapshot,
    _mode: RenderMode,
    mtm: MainThreadMarker,
) {
    let started = std::time::Instant::now();
    state.sequence.sync_from_snapshot(snapshot.sequence);
    let layout = PanelLayout::plain_surface();
    let row_layout = layout_search_row(&snapshot.root, layout);
    let next_query = search_query(snapshot);
    let cursor = read_cursor_state(&state.search, state.search_focused.get());
    let is_editing = state.search.currentEditor().is_some();
    let current_text = state.search.stringValue().to_string();
    let synced_query = state.search_sync.should_sync_search_field(
        &current_text,
        next_query,
        snapshot.sequence,
        cursor.has_marked_text,
        is_editing,
    );
    if synced_query {
        state.search.setStringValue(&NSString::from_str(next_query));
    }
    let query_len = if synced_query {
        next_query.chars().count()
    } else {
        current_text.chars().count()
    };
    let query_is_empty = query_len == 0;
    let placeholder =
        find_search_placeholder(&snapshot.root).unwrap_or("搜索应用、文件、命令或工作流");
    if state.applied_placeholder.borrow().as_str() != placeholder {
        state
            .search
            .setPlaceholderString(Some(&NSString::from_str(placeholder)));
        let mut cached = state.applied_placeholder.borrow_mut();
        cached.clear();
        cached.push_str(placeholder);
    }

    let pres_mode = classify_presentation_mode(snapshot, state.force_dual_pane);
    let item_count = snapshot_result_count(snapshot);
    let dims = dimensions_for_mode(pres_mode, item_count);

    let theme = resolve_panel_theme(state.theme_mode, &snapshot.capabilities.theme, mtm);
    let window = state.content.window();
    if let Some(window_ref) = &window
        && state.applied_appearance_dark.get() != Some(theme.is_dark())
    {
        apply_panel_appearance(window_ref, theme);
        state.applied_appearance_dark.set(Some(theme.is_dark()));
    }

    let prev_mode = state.applied_presentation.get();
    let prev_size = state.applied_panel_size.get();
    let mode_changed = prev_mode != Some(pres_mode);
    let size_changed = prev_size != Some((dims.width, dims.height));
    if (mode_changed || size_changed)
        && let Some(window_ref) = window.as_deref()
    {
        let top_y = apply_anchored_window_resize(state, window_ref, dims);
        if let Some(old_mode) = prev_mode
            && old_mode != pres_mode
        {
            diag_trace::panel_presentation_change(
                old_mode.as_str(),
                pres_mode.as_str(),
                dims.width,
                dims.height,
                top_y,
            );
        }
    }
    state.applied_presentation.set(Some(pres_mode));
    state
        .applied_panel_size
        .set(Some((dims.width, dims.height)));

    let target_obj: Option<&AnyObject> = window.as_deref().map(AsRef::as_ref);
    let focused = state.search_focused.get();
    let theme_changed = state.applied_theme.get() != Some(theme);
    let focus_changed = state.applied_search_focused.get() != Some(focused);
    if mode_changed || size_changed || theme_changed {
        apply_presentation_chrome(state, pres_mode, dims, &row_layout, theme, focused);
        state.search.setTextColor(Some(&color(theme.text)));
        state.hint.setTextColor(Some(&color(theme.text_muted)));
        if let Some(icon) = &state.search_icon {
            icon.setContentTintColor(Some(&color(theme.text_muted)));
        }
        style_view(&state.divider, theme.divider, theme.divider, 0.0, false);
        state.applied_theme.set(Some(theme));
        state.applied_search_focused.set(Some(focused));
    } else {
        if pres_mode == PanelPresentationMode::DualPane {
            let next_search_frame = (
                row_layout.search_x,
                row_layout.search_y,
                row_layout.search_width,
                row_layout.search_height,
            );
            if state.applied_search_frame.get() != Some(next_search_frame) {
                state.search.setFrame(NSRect::new(
                    NSPoint::new(row_layout.search_x, row_layout.search_y),
                    NSSize::new(row_layout.search_width, row_layout.search_height),
                ));
                state.applied_search_frame.set(Some(next_search_frame));
            }
        }
        if focus_changed {
            restyle_search_focus(state, focused);
        }
    }

    state.hint.setHidden(
        pres_mode.is_compact()
            || row_layout.hide_shortcut_hint
            || state.search_focused.get()
            || !query_is_empty,
    );

    clear_container(&state.search_controls);
    clear_container(&state.compact_list);
    clear_container(&state.left);
    clear_container(&state.right);
    clear_container(&state.footer);
    let mut registry = state.button_targets.borrow_mut();
    registry.clear();

    let redraw_cb = state
        .asset_redraw
        .borrow()
        .as_ref()
        .map(Arc::clone)
        .unwrap_or_else(|| Arc::new(|| {}));

    match pres_mode {
        PanelPresentationMode::CompactBar => {
            state.rendered_sequence.set(snapshot.sequence);
        }
        PanelPresentationMode::CompactList => {
            render_compact_list(state, snapshot, theme, &redraw_cb, mtm);
            render_compact_footer(&state.footer, snapshot, theme, mtm);
        }
        PanelPresentationMode::DualPane => {
            render_search_row_controls(
                &state.search_controls,
                &row_layout,
                theme,
                &mut registry,
                target_obj,
                mtm,
            );
            render_list(state, snapshot, theme, &redraw_cb, mtm);
            let mut preview_images = state.preview_images.borrow_mut();
            render_right(
                &state.right,
                snapshot,
                theme,
                &mut registry,
                target_obj,
                &state.asset_loader,
                &mut preview_images,
                &redraw_cb,
                mtm,
            );
            drop(preview_images);
            render_footer(&state.footer, snapshot, theme, mtm);
        }
    }
    drop(registry);

    if snapshot.keyboard.mode == KeyboardMode::List
        && !state.large_type.is_visible()
        && let Some(panel) = window.as_deref()
        && panel.isKeyWindow()
        && state.search.currentEditor().is_none()
        && panel.makeFirstResponder(Some(&state.search))
    {
        state.search_focused.set(true);
        state.hint.setHidden(true);
        if state.applied_search_focused.get() != Some(true) {
            restyle_search_focus(state, true);
        }
    }
    state.content.displayIfNeeded();
    let elapsed_us = started.elapsed().as_micros().min(u64::MAX as u128) as u64;
    state.last_refresh_us.set(elapsed_us);

    #[cfg(feature = "diag-trace")]
    {
        let phys = crate::metrics::sample_phys_footprint_bytes();
        diag_trace::refresh_frame(
            elapsed_us as f64 / 1000.0,
            pres_mode.as_str(),
            item_count,
            query_len,
            snapshot.sequence,
            phys,
        );
    }
}

fn dispatch_target_with_hide(
    target: &ButtonTarget,
    action_sequence: &SharedSequence,
    pending_hide_sequence: &Cell<Option<u64>>,
    source: Option<&SnapshotSource>,
    sink: Option<&IntentSink>,
    decisions: Option<&DecisionSink>,
    completion: RefreshCallback,
) {
    let previous_pending = pending_hide_sequence.get();
    let (sequence, hide_target_seq) = match target {
        ButtonTarget::PermissionDecision(_) if decisions.is_some() => {
            let current_snap_seq = source
                .map(|src| {
                    let snap = src();
                    action_sequence.sync_from_snapshot(snap.sequence);
                    snap.sequence
                })
                .unwrap_or_else(|| action_sequence.current());
            let next = action_sequence.next_sequence();
            (next, Some(current_snap_seq.saturating_add(1)))
        }
        ButtonTarget::PermissionDecision(_) => {
            let next = action_sequence.next_sequence();
            (next, Some(next))
        }
        ButtonTarget::ExecuteAction(action) => {
            let next = action_sequence.next_sequence();
            let arm = (!action.trim().is_empty() && !action.starts_with("sc:")).then_some(next);
            (next, arm)
        }
    };
    if let Some(target_seq) = hide_target_seq {
        arm_pending_hide(pending_hide_sequence, target_seq);
    }
    let outcome = dispatch_button_target(target, sequence, sink, decisions, completion);
    if !outcome.dispatched {
        pending_hide_sequence.set(previous_pending);
    }
}

pub(crate) fn make_secondary_clipboard_action(
    show_panel: Rc<dyn Fn()>,
    sequence: SharedSequence,
    search_sync: Rc<SearchSyncGuard>,
    sink: IntentSink,
    refresh_cb: RefreshCallback,
) -> Box<dyn Fn()> {
    Box::new(move || {
        show_panel();
        let intent = open_smart_clipboard_intent(&sequence);
        search_sync.mark_programmatic_replace(intent.sequence);
        sink(intent, Arc::clone(&refresh_cb));
    })
}

pub(crate) fn build_interactive_session_for_e2e(
    snapshot: &UiStateSnapshot,
    source: SnapshotSource,
    sink: IntentSink,
    decisions: Option<DecisionSink>,
    mtm: MainThreadMarker,
) -> Result<PanelSession, String> {
    build_interactive_session_with_hide_for_e2e(snapshot, source, sink, decisions, None, mtm)
}

pub(crate) fn build_interactive_session_with_hide_for_e2e(
    snapshot: &UiStateSnapshot,
    source: SnapshotSource,
    sink: IntentSink,
    decisions: Option<DecisionSink>,
    should_hide_hook: Option<ShouldHideHook>,
    mtm: MainThreadMarker,
) -> Result<PanelSession, String> {
    build_interactive_session(
        snapshot,
        RenderMode::List,
        ThemeMode::Light,
        Some(source),
        Some(sink),
        decisions,
        should_hide_hook,
        Rc::new(FocusTracker::new()),
        mtm,
    )
}

/// Runs the offscreen macOS AppKit Smart Clipboard controls & click-routing E2E
/// check on the OS main thread.
///
/// ```
/// #[cfg(target_os = "macos")]
/// sparkflow_platform_macos::appkit::verify_native_smart_clipboard_e2e().unwrap();
/// ```
#[doc(hidden)]
pub fn verify_native_smart_clipboard_e2e() -> Result<(), String> {
    crate::smart_controls_macos::verify_native_smart_clipboard_controls_e2e()
}

/// Runs the offscreen macOS AppKit resident sequence, asset-redraw hide-gating,
/// canonical clipboard hotkey, and filter-bar row-badge E2E check on the OS
/// main thread.
///
/// ```
/// #[cfg(target_os = "macos")]
/// sparkflow_platform_macos::appkit::verify_native_resident_session_e2e().unwrap();
/// ```
#[doc(hidden)]
pub fn verify_native_resident_session_e2e() -> Result<(), String> {
    crate::appkit_e2e::verify_native_resident_session_e2e()
}
