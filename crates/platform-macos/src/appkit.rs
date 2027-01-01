//! AppKit Plain Surface shell. Objective-C access stays inside this module,
//! controls.rs, events.rs, hotkey.rs, icons.rs, and render_helpers.rs.
#![allow(deprecated)]

use std::cell::{Cell, RefCell};
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use objc2::rc::Retained;
use objc2::runtime::ProtocolObject;
use objc2::{MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{
    NSAccessibility, NSApplication, NSApplicationActivationOptions, NSApplicationActivationPolicy,
    NSBackingStoreType, NSColor, NSFont, NSImage, NSImageScaling, NSImageView,
    NSRunningApplication, NSStatusItem, NSTextAlignment, NSTextField, NSView, NSWindow,
    NSWindowCollectionBehavior, NSWindowStyleMask, NSWorkspace,
};
use objc2_foundation::{NSPoint, NSRect, NSSize, NSString};
use sparkflow_ui_protocol::{
    Chip, Component, KeyboardMode, ListItem, StatusState, UiIntent, UiIntentKind, UiStateSnapshot,
};

use crate::clipboard_monitor::{
    ClipboardMonitor, DEFAULT_CLIPBOARD_POLL_INTERVAL_SECS, record_previous_app_pid,
};
use crate::controls::{PanelWindowDelegate, SearchDelegate, SparkflowPanel, StatusMenuTarget};
use crate::events::{
    EventMonitor, dismiss_intent, install_keyboard_monitor, open_studio_intent, search_intent,
};
use crate::hotkey::GlobalHotKey;
use crate::icons::native::NativeIconResolver;
use crate::layout::{DEFAULT_VISIBLE_ROWS, PanelLayout, ViewportWindow};
use crate::metrics::RenderMetrics;
use crate::preview::layout_chip_bar;
use crate::render_helpers::*;
use crate::shortcuts::{
    KeyAction, extract_copy_text, format_hotkey_display, is_executable_key_action,
};
use crate::theme::{PlainSurfaceTheme, ThemeMode};
pub use crate::types::{
    ClipboardEventSink, DecisionSink, IntentSink, OpenStudioCallback, RefreshCallback, RenderMode,
    ResidentOptions, ScreenshotResult, ShouldHideHook, SnapshotSource,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PanelAction {
    Row(usize),
    Decision(usize),
    Chip(usize),
}

type RefreshSink = Rc<dyn Fn()>;

struct RenderState {
    content: Retained<NSView>,
    left: Retained<NSView>,
    right: Retained<NSView>,
    footer: Retained<NSView>,
    search_bg: Retained<NSView>,
    search_icon: Option<Retained<NSImageView>>,
    divider: Retained<NSView>,
    search: Retained<NSTextField>,
    hint: Retained<NSTextField>,
    search_focused: Rc<Cell<bool>>,
    theme_mode: ThemeMode,
    viewport: RefCell<ViewportWindow>,
    icons: RefCell<NativeIconResolver>,
}

struct PanelSession {
    panel: Retained<SparkflowPanel>,
    state: Rc<RenderState>,
    delegate: Option<Retained<SearchDelegate>>,
    window_delegate: Option<Retained<PanelWindowDelegate>>,
    monitor: Option<EventMonitor>,
}

struct FocusTracker {
    previous_app: RefCell<Option<Retained<NSRunningApplication>>>,
}

impl FocusTracker {
    fn new() -> Self {
        Self {
            previous_app: RefCell::new(None),
        }
    }

    fn capture_frontmost(&self) {
        let workspace = NSWorkspace::sharedWorkspace();
        let current_pid = NSRunningApplication::currentApplication().processIdentifier();
        if let Some(frontmost) = workspace.frontmostApplication()
            && frontmost.processIdentifier() != current_pid
        {
            record_previous_app_pid(frontmost.processIdentifier());
            *self.previous_app.borrow_mut() = Some(frontmost);
        }
    }

    fn restore_previous(&self) {
        if let Some(previous) = self.previous_app.borrow_mut().take() {
            let _ = previous
                .activateWithOptions(NSApplicationActivationOptions::ActivateIgnoringOtherApps);
        }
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
    let session = make_session(snapshot, mode, ThemeMode::Auto, mtm, Rc::new(|_| {}))?;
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
        let session = make_session(snapshot, mode, theme_mode, mtm, Rc::new(|_| {}))?;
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
    position_panel_on_cursor_screen(&session.panel, PanelLayout::plain_surface(), mtm);
    session.panel.makeKeyAndOrderFront(None);
    if session.delegate.is_some() {
        session
            .panel
            .makeFirstResponder(Some(&session.state.search));
        session.state.search_focused.set(true);
        session.state.hint.setHidden(true);
    }
    session.panel.displayIfNeeded();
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
        position_panel_on_cursor_screen(&panel_for_toggle, PanelLayout::plain_surface(), mtm);
        refresh_session(&state_for_toggle, &source_for_toggle(), mode, mtm);
        panel_for_toggle.makeKeyAndOrderFront(None);
        panel_for_toggle.makeFirstResponder(Some(&state_for_toggle.search));
        state_for_toggle.search_focused.set(true);
        state_for_toggle.hint.setHidden(true);
        panel_for_toggle.displayIfNeeded();
    });

    let panel_for_hide = session.panel.clone();
    let state_for_hide = Rc::clone(&session.state);
    let focus_for_hide = Rc::clone(&focus);
    let show_for_toggle = Rc::clone(&show_panel);
    let toggle_panel: Rc<dyn Fn()> = Rc::new(move || {
        if panel_for_hide.isVisible() {
            panel_for_hide.orderOut(None);
            state_for_hide.search_focused.set(false);
            focus_for_hide.restore_previous();
        } else {
            show_for_toggle();
        }
    });

    let panel_for_studio = session.panel.clone();
    let state_for_studio = Rc::clone(&session.state);
    let open_studio_cb = options.open_studio.clone();
    let sink_for_studio = Arc::clone(&sink);
    let studio_sequence = Arc::new(AtomicU64::new(snapshot.sequence.saturating_add(1_000_000)));
    let on_open_studio: Rc<dyn Fn()> = Rc::new(move || {
        if panel_for_studio.isVisible() {
            panel_for_studio.orderOut(None);
            state_for_studio.search_focused.set(false);
        }
        if let Some(callback) = &open_studio_cb {
            callback();
        } else {
            let next = studio_sequence.fetch_add(1, Ordering::AcqRel) + 1;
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

    let secondary_seq = Arc::new(AtomicU64::new(snapshot.sequence.saturating_add(2_000_000)));
    let _hotkey_guard: Option<GlobalHotKey> = if options.enable_hotkey {
        let toggle_for_hotkey = Rc::clone(&toggle_panel);
        let secondary = options.secondary_hotkey.as_deref().map(|spec| {
            let key_value = spec.trim().to_ascii_lowercase();
            let show_for_secondary = Rc::clone(&show_panel);
            let state_for_secondary = Rc::clone(&session.state);
            let source_for_secondary = Arc::clone(&source);
            let sink_for_secondary = Arc::clone(&sink);
            let seq_for_secondary = Arc::clone(&secondary_seq);
            let refresh_cb = make_main_refresh(
                Rc::new(move || {
                    refresh_session(&state_for_secondary, &source_for_secondary(), mode, mtm);
                }),
                mtm,
            );
            let cb: Box<dyn Fn()> = Box::new(move || {
                show_for_secondary();
                let next = seq_for_secondary.fetch_add(1, Ordering::AcqRel) + 1;
                sink_for_secondary(
                    UiIntent::new(
                        next,
                        UiIntentKind::KeyPress {
                            key: key_value.clone(),
                        },
                    ),
                    Arc::clone(&refresh_cb),
                );
            });
            (spec, cb)
        });
        match GlobalHotKey::register_pair(
            &options.hotkey,
            Box::new(move || toggle_for_hotkey()),
            secondary,
        ) {
            Ok(guard) => Some(guard),
            Err(error) => {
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

    let _clipboard_monitor: Option<ClipboardMonitor> =
        options.on_clipboard_event.clone().and_then(|sink| {
            match ClipboardMonitor::start(DEFAULT_CLIPBOARD_POLL_INTERVAL_SECS, sink, mtm) {
                Ok(monitor) => Some(monitor),
                Err(error) => {
                    eprintln!("sparkflow-platform-macos: clipboard monitor unavailable ({error})");
                    None
                }
            }
        });

    // Show the panel immediately on initial resident launch positioned on the active cursor screen.
    toggle_panel();
    app.run();
    drop(_clipboard_monitor);
    drop(_hotkey_guard);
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
    let pending_hide_check = Rc::new(Cell::new(false));
    let source_for_action = source.clone();
    let sink_for_action = sink.clone();
    let decisions_for_action = decisions.clone();
    let refresh_for_action = Rc::clone(&refresh_slot);
    let pending_for_action = Rc::clone(&pending_hide_check);
    let event_sequence = Arc::new(AtomicU64::new(snapshot.sequence));
    let action_sequence = Arc::clone(&event_sequence);
    let action = Rc::new(move |event: PanelAction| {
        let sequence = action_sequence.fetch_add(1, Ordering::AcqRel) + 1;
        let completion = refresh_for_action
            .borrow()
            .as_ref()
            .map(Arc::clone)
            .unwrap_or_else(|| Arc::new(|| {}));
        match event {
            PanelAction::Row(index) => {
                if let Some(sink) = &sink_for_action {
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
                            let chips = collect_components::<Chip>(&snap.root, |c| match c {
                                Component::Chip(chip) => Some(chip),
                                _ => None,
                            });
                            chips
                                .get(index)
                                .map(|chip| format!("chip:{}", chip.common.id))
                        })
                        .unwrap_or_else(|| format!("chip:{index}"));
                    sink(
                        UiIntent::new(sequence, UiIntentKind::KeyPress { key: chip_key }),
                        completion,
                    );
                }
            }
            PanelAction::Decision(index) => {
                pending_for_action.set(true);
                if let Some(decisions) = &decisions_for_action {
                    decisions(index, Arc::clone(&completion));
                } else if let Some(sink) = &sink_for_action {
                    sink(
                        UiIntent::new(
                            sequence,
                            UiIntentKind::PermissionDecision {
                                allowed: index != 3,
                            },
                        ),
                        completion,
                    );
                }
            }
        }
    });

    let mut session = make_session(snapshot, mode, theme_mode, mtm, action)?;

    let panel_for_resign = session.panel.clone();
    let state_for_resign = Rc::clone(&session.state);
    let window_delegate = PanelWindowDelegate::new(
        mtm,
        Rc::new(move || {
            if panel_for_resign.isVisible() {
                panel_for_resign.orderOut(None);
                state_for_resign.search_focused.set(false);
            }
        }),
    );
    session
        .panel
        .setDelegate(Some(ProtocolObject::from_ref(&*window_delegate)));
    session.window_delegate = Some(window_delegate);

    if let (Some(source), Some(sink)) = (source, sink) {
        let state = Rc::clone(&session.state);
        let source_for_refresh = Arc::clone(&source);
        let panel_for_hide = session.panel.clone();
        let focus_for_hide = Rc::clone(&focus);
        let pending_for_refresh = Rc::clone(&pending_hide_check);
        let hide_hook_for_refresh = should_hide_hook.clone();
        let refresh: RefreshSink = Rc::new(move || {
            let latest = source_for_refresh();
            refresh_session(&state, &latest, mode, mtm);
            if pending_for_refresh.replace(false)
                && panel_for_hide.isVisible()
                && latest.keyboard.mode == KeyboardMode::List
                && hide_hook_for_refresh.as_ref().is_some_and(|hook| hook())
            {
                panel_for_hide.orderOut(None);
                state.search_focused.set(false);
                focus_for_hide.restore_previous();
            }
        });
        let completion = make_main_refresh(Rc::clone(&refresh), mtm);
        *refresh_slot.borrow_mut() = Some(Arc::clone(&completion));

        let source_for_mode = Arc::clone(&source);
        let current_mode: Rc<dyn Fn() -> KeyboardMode> =
            Rc::new(move || source_for_mode().keyboard.mode);

        let panel_for_keys = session.panel.clone();
        let search_for_keys = session.state.search.clone();
        let focused_for_keys = Rc::clone(&session.state.search_focused);
        let hint_for_keys = session.state.hint.clone();
        let source_for_keys = Arc::clone(&source);
        let sink_for_keys = Arc::clone(&sink);
        let seq_for_keys = Arc::clone(&event_sequence);
        let completion_for_keys = Arc::clone(&completion);
        let pending_for_keys = Rc::clone(&pending_hide_check);
        let focus_for_keys = Rc::clone(&focus);

        let on_key_action: Rc<dyn Fn(KeyAction)> = Rc::new(move |key_action| {
            let next = || {
                seq_for_keys
                    .fetch_add(1, Ordering::AcqRel)
                    .saturating_add(1)
            };
            match key_action {
                KeyAction::PassThrough => {}
                KeyAction::KeyPress(key) => {
                    if is_executable_key_action(key_action) {
                        pending_for_keys.set(true);
                    }
                    sink_for_keys(
                        UiIntent::new(next(), UiIntentKind::KeyPress { key: key.into() }),
                        Arc::clone(&completion_for_keys),
                    );
                }
                KeyAction::OpenStudio => {
                    pending_for_keys.set(true);
                    sink_for_keys(open_studio_intent(next()), Arc::clone(&completion_for_keys));
                }
                KeyAction::CopySelection => {
                    let latest = source_for_keys();
                    if let Some(text) = extract_copy_text(&latest) {
                        let _ = write_string_to_pasteboard(&text);
                    }
                }
                KeyAction::ExitModalMode => {
                    sink_for_keys(
                        UiIntent::new(
                            next(),
                            UiIntentKind::KeyPress {
                                key: "escape".into(),
                            },
                        ),
                        Arc::clone(&completion_for_keys),
                    );
                }
                KeyAction::ClearSearch => {
                    search_for_keys.setStringValue(&NSString::from_str(""));
                    hint_for_keys.setHidden(focused_for_keys.get());
                    sink_for_keys(
                        search_intent(next(), String::new()),
                        Arc::clone(&completion_for_keys),
                    );
                }
                KeyAction::HidePanel => {
                    panel_for_keys.orderOut(None);
                    focused_for_keys.set(false);
                    focus_for_keys.restore_previous();
                    sink_for_keys(dismiss_intent(next()), Arc::clone(&completion_for_keys));
                }
            }
        });

        let hint = session.state.hint.clone();
        let hint_visibility: Rc<dyn Fn(bool)> = Rc::new(move |hidden| hint.setHidden(hidden));
        let delegate = SearchDelegate::new(
            mtm,
            session.state.search.clone(),
            Arc::clone(&sink),
            Arc::clone(&event_sequence),
            hint_visibility,
            Arc::clone(&completion),
            Rc::clone(&session.state.search_focused),
            Rc::clone(&current_mode),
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
            current_mode,
            on_key_action,
        );
    }

    Ok(session)
}

fn make_main_refresh(refresh: RefreshSink, mtm: MainThreadMarker) -> RefreshCallback {
    let bound = Arc::new(dispatch2::MainThreadBound::new(refresh, mtm));
    Arc::new(move || {
        let bound = Arc::clone(&bound);
        dispatch2::DispatchQueue::main().exec_async(move || {
            let mtm = MainThreadMarker::new().expect("main queue must run on the main thread");
            (bound.get(mtm))();
        });
    })
}

fn make_session(
    snapshot: &UiStateSnapshot,
    mode: RenderMode,
    theme_mode: ThemeMode,
    mtm: MainThreadMarker,
    action: Rc<dyn Fn(PanelAction)>,
) -> Result<PanelSession, String> {
    let layout = PanelLayout::plain_surface();
    let panel = SparkflowPanel::new(
        mtm,
        NSRect::new(
            NSPoint::new(0.0, 0.0),
            NSSize::new(layout.width, layout.height),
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
    style_view(&content, theme.surface, theme.border, 16.0, true);
    content.setAccessibilityLabel(Some(&NSString::from_str("Sparkflow 主面板")));
    let (search_bg, search, hint, search_icon, divider) =
        render_search_static(&content, snapshot, theme, layout, mtm);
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
    let state = Rc::new(RenderState {
        content: content.clone(),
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
        viewport: RefCell::new(ViewportWindow::default_plain_surface()),
        icons: RefCell::new(NativeIconResolver::new()),
    });
    refresh_session(&state, snapshot, mode, mtm);
    Ok(PanelSession {
        panel,
        state,
        delegate: None,
        window_delegate: None,
        monitor: None,
    })
}

fn refresh_session(
    state: &RenderState,
    snapshot: &UiStateSnapshot,
    _mode: RenderMode,
    mtm: MainThreadMarker,
) {
    let next_query = search_query(snapshot);
    if state.search.stringValue().to_string() != next_query {
        state.search.setStringValue(&NSString::from_str(next_query));
    }
    state
        .hint
        .setHidden(state.search_focused.get() || !next_query.is_empty());
    let theme = resolve_panel_theme(state.theme_mode, &snapshot.capabilities.theme, mtm);
    if let Some(window) = state.content.window() {
        apply_panel_appearance(&window, theme);
    }
    style_view(&state.content, theme.surface, theme.border, 16.0, true);
    style_view(
        &state.search_bg,
        theme.surface_subtle,
        theme.border,
        10.0,
        false,
    );
    state.search.setTextColor(Some(&color(theme.text)));
    state.hint.setTextColor(Some(&color(theme.text_muted)));
    if let Some(icon) = &state.search_icon {
        icon.setContentTintColor(Some(&color(theme.text_muted)));
    }
    style_view(&state.divider, theme.divider, theme.divider, 0.0, false);

    clear_container(&state.left);
    clear_container(&state.right);
    clear_container(&state.footer);
    render_list(state, snapshot, theme, mtm);
    render_right(&state.right, snapshot, theme, mtm);
    render_footer(&state.footer, snapshot, theme, mtm);
    state.content.displayIfNeeded();
}

type SearchChrome = (
    Retained<NSView>,
    Retained<NSTextField>,
    Retained<NSTextField>,
    Option<Retained<NSImageView>>,
    Retained<NSView>,
);

fn render_search_static(
    content: &NSView,
    snapshot: &UiStateSnapshot,
    theme: PlainSurfaceTheme,
    layout: PanelLayout,
    mtm: MainThreadMarker,
) -> SearchChrome {
    let background = NSView::initWithFrame(
        NSView::alloc(mtm),
        NSRect::new(
            NSPoint::new(16.0, layout.height - 54.0),
            NSSize::new(layout.left_width - 32.0, 38.0),
        ),
    );
    style_view(&background, theme.surface_subtle, theme.border, 10.0, false);
    background.setAccessibilityLabel(Some(&NSString::from_str("搜索框背景")));
    content.addSubview(&background);
    let search = NSTextField::initWithFrame(
        NSTextField::alloc(mtm),
        NSRect::new(
            NSPoint::new(42.0, layout.height - 46.0),
            NSSize::new(layout.left_width - 88.0, 22.0),
        ),
    );
    let placeholder =
        find_search_placeholder(&snapshot.root).unwrap_or("搜索应用、文件、命令或工作流");
    search.setPlaceholderString(Some(&NSString::from_str(placeholder)));
    search.setStringValue(&NSString::from_str(search_query(snapshot)));
    search.setFont(Some(&NSFont::systemFontOfSize(13.5)));
    search.setTextColor(Some(&color(theme.text)));
    search.setDrawsBackground(false);
    search.setBezeled(false);
    search.setBordered(false);
    search.setEditable(true);
    search.setSelectable(true);
    search.setUsesSingleLineMode(true);
    search.setAccessibilityLabel(Some(&NSString::from_str(placeholder)));
    search.setAccessibilityHelp(Some(&NSString::from_str(
        "原生输入框，支持 macOS 中文输入法",
    )));
    content.addSubview(&search);
    let hint = label(
        "⌘K",
        NSRect::new(
            NSPoint::new(layout.left_width - 44.0, layout.height - 44.0),
            NSSize::new(26.0, 18.0),
        ),
        11.0,
        theme.text_muted,
        "搜索快捷键",
        mtm,
    );
    hint.setAlignment(NSTextAlignment::Center);
    hint.setHidden(!search_query(snapshot).is_empty());
    content.addSubview(&hint);
    let search_icon = NSImage::imageWithSystemSymbolName_accessibilityDescription(
        &NSString::from_str("magnifyingglass"),
        Some(&NSString::from_str("搜索图标")),
    )
    .map(|image| {
        let view = NSImageView::initWithFrame(
            NSImageView::alloc(mtm),
            NSRect::new(
                NSPoint::new(22.0, layout.height - 43.0),
                NSSize::new(16.0, 16.0),
            ),
        );
        view.setImage(Some(&image));
        view.setImageScaling(NSImageScaling::ScaleProportionallyUpOrDown);
        view.setContentTintColor(Some(&color(theme.text_muted)));
        view.setAccessibilityLabel(Some(&NSString::from_str("搜索图标")));
        content.addSubview(&view);
        view
    });
    let divider = NSView::initWithFrame(
        NSView::alloc(mtm),
        NSRect::new(
            NSPoint::new(layout.left_width, 0.0),
            NSSize::new(1.0, layout.height),
        ),
    );
    style_view(&divider, theme.divider, theme.divider, 0.0, false);
    divider.setAccessibilityLabel(Some(&NSString::from_str("左栏与右栏分隔线")));
    content.addSubview(&divider);
    (background, search, hint, search_icon, divider)
}

fn render_list(
    state: &RenderState,
    snapshot: &UiStateSnapshot,
    theme: PlainSurfaceTheme,
    mtm: MainThreadMarker,
) {
    let container = &state.left;
    let chips = collect_components::<Chip>(&snapshot.root, |component| match component {
        Component::Chip(chip) => Some(chip),
        _ => None,
    });
    let chip_layout = layout_chip_bar(
        &chips,
        PanelLayout::plain_surface().left_width,
        350.0,
        12.0,
        DEFAULT_VISIBLE_ROWS,
    );
    if !chip_layout.placements.is_empty() {
        render_chip_bar(container, &chips, &chip_layout, theme, mtm);
    }

    let Some(list) = find_left_list(&snapshot.root) else {
        return;
    };
    let mut items = list.items.clone();
    let list_items = collect_components::<ListItem>(&snapshot.root, |component| match component {
        Component::ListItem(item) => Some(item),
        _ => None,
    });
    for item in &list_items {
        if !items.iter().any(|title| title == &item.title) {
            items.push(item.title.clone());
        }
    }
    if items.is_empty() {
        return;
    }
    let selected = list.selected_index.min(items.len().saturating_sub(1));
    let mut viewport = state.viewport.borrow_mut();
    if viewport.max_visible() != chip_layout.max_visible_rows {
        *viewport = ViewportWindow::new(chip_layout.max_visible_rows);
    }
    let visible_range = viewport.sync(items.len(), selected);
    let status = first_status(&snapshot.root);
    let status_row = if snapshot.keyboard.mode == KeyboardMode::PermissionConfirm {
        selected
    } else {
        0
    };
    let mut icons = state.icons.borrow_mut();
    let mut top = chip_layout.list_top;

    for (visible_row, global_index) in visible_range.enumerate() {
        let title = &items[global_index];
        let is_selected = global_index == selected;
        let height = if is_selected { 52.0 } else { 38.0 };
        let y = top - height;
        if is_selected {
            let bg = NSView::initWithFrame(
                NSView::alloc(mtm),
                NSRect::new(NSPoint::new(12.0, y), NSSize::new(260.0, height)),
            );
            style_view(&bg, theme.selected, theme.selected, 10.0, false);
            bg.setAccessibilityLabel(Some(&NSString::from_str("当前选中工作流")));
            container.addSubview(&bg);
        }

        let detail = list_items
            .get(global_index)
            .copied()
            .filter(|item| item.title == *title)
            .or_else(|| list_items.iter().copied().find(|item| item.title == *title));

        if let Some(resolved) = icons.resolve(
            title,
            detail.map(|item| item.common.id.as_str()),
            detail.and_then(|item| item.subtitle.as_deref()),
        ) {
            let icon = NSImageView::initWithFrame(
                NSImageView::alloc(mtm),
                NSRect::new(
                    NSPoint::new(24.0, y + if is_selected { 17.0 } else { 10.0 }),
                    NSSize::new(18.0, 18.0),
                ),
            );
            icon.setImage(Some(&resolved.image));
            icon.setImageScaling(NSImageScaling::ScaleProportionallyUpOrDown);
            if !resolved.is_native_file {
                icon.setContentTintColor(Some(&color(theme.text_muted)));
            }
            icon.setAccessibilityLabel(Some(&NSString::from_str("工作流图标")));
            container.addSubview(&icon);
        }

        let title_y = if is_selected { y + 28.0 } else { y + 10.0 };
        container.addSubview(&label(
            title,
            NSRect::new(NSPoint::new(50.0, title_y), NSSize::new(178.0, 18.0)),
            14.0,
            theme.text,
            "工作流项目",
            mtm,
        ));
        if is_selected && let Some(subtitle) = detail.and_then(|item| item.subtitle.as_deref()) {
            container.addSubview(&label(
                subtitle,
                NSRect::new(NSPoint::new(50.0, y + 8.0), NSSize::new(178.0, 15.0)),
                11.5,
                theme.text_muted,
                "选中工作流副信息",
                mtm,
            ));
        }

        let active_status =
            status.filter(|state| *state != StatusState::Idle && global_index == status_row);
        if let Some(dot_state) = active_status {
            let dot = NSView::initWithFrame(
                NSView::alloc(mtm),
                NSRect::new(
                    NSPoint::new(256.0, y + height / 2.0 - 3.0),
                    NSSize::new(6.0, 6.0),
                ),
            );
            let tint = status_color(dot_state, theme);
            style_view(&dot, tint, tint, 3.0, false);
            dot.setAccessibilityLabel(Some(&NSString::from_str("工作流状态")));
            container.addSubview(&dot);
        } else if let Some(badge) = ViewportWindow::shortcut_badge(visible_row) {
            let badge_view = label(
                badge,
                NSRect::new(
                    NSPoint::new(232.0, y + height / 2.0 - 8.0),
                    NSSize::new(32.0, 16.0),
                ),
                11.0,
                theme.text_muted,
                "快捷执行编号",
                mtm,
            );
            badge_view.setAlignment(NSTextAlignment::Right);
            container.addSubview(&badge_view);
        }

        container.addSubview(&transparent_button(
            NSRect::new(NSPoint::new(8.0, y), NSSize::new(268.0, height)),
            global_index as isize,
            mtm,
        ));
        top = y - 2.0;
    }
}

fn render_right(
    container: &NSView,
    snapshot: &UiStateSnapshot,
    theme: PlainSurfaceTheme,
    mtm: MainThreadMarker,
) {
    let components = all_components(&snapshot.root);
    let x = 24.0;
    let width = PanelLayout::plain_surface().right_width() - 48.0;
    let show_metric_primary = snapshot.keyboard.mode != KeyboardMode::PermissionConfirm
        && components.iter().any(|component| {
            matches!(component, Component::Metric(metric) if !metric.value.trim().is_empty())
        });
    let heading = (show_metric_primary
        .then(|| {
            components.iter().find_map(|component| match component {
                Component::Metric(metric) => Some(metric.label.as_str()),
                _ => None,
            })
        })
        .flatten())
    .or_else(|| {
        components.iter().find_map(|component| match component {
            Component::ActionCard(card) => Some(card.title.as_str()),
            Component::Metric(metric) => Some(metric.label.as_str()),
            _ => None,
        })
    })
    .unwrap_or(snapshot.root.accessibility_label.as_str());
    container.addSubview(&label(
        heading,
        NSRect::new(NSPoint::new(x, 384.0), NSSize::new(width - 82.0, 24.0)),
        18.0,
        theme.text,
        "动作标题",
        mtm,
    ));
    if let Some(risk) = components.iter().find_map(|component| match component {
        Component::RiskBadge(value) => Some(value),
        _ => None,
    }) {
        render_badge(
            container,
            &risk.text,
            risk.level,
            x + width - 70.0,
            382.0,
            theme,
            mtm,
        );
    }
    if show_metric_primary
        && let Some(metric) = components.iter().find_map(|component| match component {
            Component::Metric(value) => Some(value),
            _ => None,
        })
    {
        container.addSubview(&label(
            &metric.value,
            NSRect::new(NSPoint::new(x, 300.0), NSSize::new(width, 48.0)),
            34.0,
            theme.text,
            "计算结果",
            mtm,
        ));
        if let Some(unit) = &metric.unit {
            container.addSubview(&label(
                unit,
                NSRect::new(NSPoint::new(x, 278.0), NSSize::new(width, 18.0)),
                12.0,
                theme.text_muted,
                "结果单位",
                mtm,
            ));
        }
    }
    let is_confirm = snapshot.keyboard.mode == KeyboardMode::PermissionConfirm;
    let min_y = if is_confirm { 88.0 } else { 14.0 };
    let code_block = components.iter().find_map(|component| match component {
        Component::CodeBlock(value) => Some(value),
        _ => None,
    });
    let resource_list = components.iter().find_map(|component| match component {
        Component::ResourceList(value) => Some(value),
        _ => None,
    });
    let mut next_y = if show_metric_primary { 268.0 } else { 372.0 };
    if let Some(preview) = components.iter().find_map(|component| match component {
        Component::MediaPreview(value) => Some(value),
        _ => None,
    }) {
        let compact = code_block.is_some() || resource_list.is_some() || is_confirm;
        let box_height = if compact { 104.0 } else { 192.0 };
        next_y = render_media_preview(container, preview, x, next_y, width, box_height, theme, mtm);
    }
    if let Some(code) = code_block {
        let code_height = 48.0;
        let code_y = next_y - code_height;
        if code_y >= min_y {
            let box_view = NSView::initWithFrame(
                NSView::alloc(mtm),
                NSRect::new(NSPoint::new(x, code_y), NSSize::new(width, code_height)),
            );
            style_view(&box_view, theme.surface_subtle, theme.border, 8.0, false);
            box_view
                .setAccessibilityLabel(Some(&NSString::from_str(&code.common.accessibility_label)));
            container.addSubview(&box_view);
            let text = label(
                &code.code,
                NSRect::new(
                    NSPoint::new(x + 12.0, code_y + 15.0),
                    NSSize::new(width - 24.0, 20.0),
                ),
                12.0,
                theme.text,
                "将执行的命令",
                mtm,
            );
            text.setFont(Some(&NSFont::monospacedSystemFontOfSize_weight(12.0, 0.0)));
            container.addSubview(&text);
            next_y = code_y - 12.0;
        }
    }
    if let Some(resources) = resource_list {
        let mut y = next_y - 18.0;
        for resource in &resources.resources {
            if y < min_y {
                break;
            }
            render_resource(container, resource, x, y, width, theme, mtm);
            y -= 22.0;
        }
        next_y = y + 10.0;
    }
    if is_confirm {
        let buttons = components
            .iter()
            .filter_map(|component| match component {
                Component::Button(value) => Some(value),
                _ => None,
            })
            .collect::<Vec<_>>();
        let total_width = buttons
            .iter()
            .enumerate()
            .take(snapshot.keyboard.decision_count)
            .map(|(index, _)| if index == 0 { 84.0 } else { 72.0 })
            .sum::<f64>()
            + 10.0 * snapshot.keyboard.decision_count.saturating_sub(1) as f64;
        let mut x_button = (width - total_width).max(24.0);
        for (index, button) in buttons
            .iter()
            .enumerate()
            .take(snapshot.keyboard.decision_count)
        {
            let button_width = if index == 0 { 84.0 } else { 72.0 };
            let view = native_button(
                &button.label,
                NSRect::new(
                    NSPoint::new(x_button, 42.0),
                    NSSize::new(button_width, 33.0),
                ),
                100 + index as isize,
                button.kind,
                index == snapshot.keyboard.decision_index,
                mtm,
            );
            container.addSubview(&view);
            x_button += button_width + 10.0;
        }
    }
    let aux_top = next_y - 18.0;
    if aux_top >= min_y {
        render_auxiliary_components(
            container,
            &components,
            theme,
            mtm,
            show_metric_primary,
            aux_top,
            min_y,
        );
    }
}
