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
    NSAccessibility, NSAppearance, NSAppearanceCustomization, NSAppearanceNameAqua, NSApplication,
    NSApplicationActivationOptions, NSApplicationActivationPolicy, NSBackingStoreType, NSColor,
    NSFont, NSImage, NSImageScaling, NSImageView, NSRunningApplication, NSStatusItem,
    NSTextAlignment, NSTextField, NSView, NSWindow, NSWindowCollectionBehavior, NSWindowStyleMask,
    NSWorkspace,
};
use objc2_foundation::{NSPoint, NSRect, NSSize, NSString};
use sparkflow_ui_protocol::{
    Component, KeyboardMode, ListItem, StatusState, UiIntent, UiIntentKind, UiStateSnapshot,
};

use crate::controls::{PanelWindowDelegate, SearchDelegate, SparkflowPanel, StatusMenuTarget};
use crate::events::{
    EventMonitor, dismiss_intent, install_keyboard_monitor, open_studio_intent, search_intent,
};
use crate::hotkey::GlobalHotKey;
use crate::icons::native::NativeIconResolver;
use crate::layout::{PanelLayout, ViewportWindow};
use crate::metrics::RenderMetrics;
use crate::render_helpers::*;
use crate::shortcuts::{
    KeyAction, extract_copy_text, format_hotkey_display, is_executable_key_action,
};
use crate::theme::PlainSurfaceTheme;
pub use crate::types::{
    DecisionSink, IntentSink, OpenStudioCallback, RefreshCallback, RenderMode, ResidentOptions,
    ScreenshotResult, ShouldHideHook, SnapshotSource,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PanelAction {
    Row(usize),
    Decision(usize),
}

type RefreshSink = Rc<dyn Fn()>;

struct RenderState {
    content: Retained<NSView>,
    left: Retained<NSView>,
    right: Retained<NSView>,
    footer: Retained<NSView>,
    search: Retained<NSTextField>,
    hint: Retained<NSTextField>,
    search_focused: Rc<Cell<bool>>,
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
    let session = make_session(snapshot, mode, mtm, Rc::new(|_| {}))?;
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
    run_panel_with_source(snapshot, mode, screenshot, None, None, None)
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
    let mtm =
        MainThreadMarker::new().ok_or_else(|| "AppKit requires the main thread".to_owned())?;
    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);

    if let Some(path) = screenshot {
        let session = make_session(snapshot, mode, mtm, Rc::new(|_| {}))?;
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
    let toggle_panel: Rc<dyn Fn()> = Rc::new(move || {
        if panel_for_toggle.isVisible() {
            panel_for_toggle.orderOut(None);
            state_for_toggle.search_focused.set(false);
            focus_for_toggle.restore_previous();
        } else {
            focus_for_toggle.capture_frontmost();
            position_panel_on_cursor_screen(&panel_for_toggle, PanelLayout::plain_surface(), mtm);
            refresh_session(&state_for_toggle, &source_for_toggle(), mode, mtm);
            panel_for_toggle.makeKeyAndOrderFront(None);
            panel_for_toggle.makeFirstResponder(Some(&state_for_toggle.search));
            state_for_toggle.search_focused.set(true);
            state_for_toggle.hint.setHidden(true);
            panel_for_toggle.displayIfNeeded();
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

    let _hotkey_guard: Option<GlobalHotKey> = if options.enable_hotkey {
        let toggle_for_hotkey = Rc::clone(&toggle_panel);
        match GlobalHotKey::register(&options.hotkey, Box::new(move || toggle_for_hotkey())) {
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

    // Show the panel immediately on initial resident launch positioned on the active cursor screen.
    toggle_panel();
    app.run();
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
    source: Option<SnapshotSource>,
    sink: Option<IntentSink>,
    decisions: Option<DecisionSink>,
    should_hide_hook: Option<ShouldHideHook>,
    focus: Rc<FocusTracker>,
    mtm: MainThreadMarker,
) -> Result<PanelSession, String> {
    let refresh_slot: Rc<RefCell<Option<RefreshCallback>>> = Rc::new(RefCell::new(None));
    let pending_hide_check = Rc::new(Cell::new(false));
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

    let mut session = make_session(snapshot, mode, mtm, action)?;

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
    if let Some(aqua) = unsafe { NSAppearance::appearanceNamed(NSAppearanceNameAqua) } {
        panel.setAppearance(Some(&aqua));
    }
    panel.setCollectionBehavior(
        NSWindowCollectionBehavior::CanJoinAllSpaces
            | NSWindowCollectionBehavior::FullScreenAuxiliary
            | NSWindowCollectionBehavior::Transient
            | NSWindowCollectionBehavior::IgnoresCycle,
    );
    let content = panel
        .contentView()
        .ok_or_else(|| "AppKit did not provide a content view".to_owned())?;
    let theme = PlainSurfaceTheme::from_tokens(&snapshot.capabilities.theme);
    style_view(&content, theme.surface, theme.border, 16.0, true);
    content.setAccessibilityLabel(Some(&NSString::from_str("Sparkflow 主面板")));
    let (search, hint) = render_search_static(&content, snapshot, theme, layout, mtm);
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
        search,
        hint,
        search_focused: Rc::new(Cell::new(false)),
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
    clear_container(&state.left);
    clear_container(&state.right);
    clear_container(&state.footer);
    let theme = PlainSurfaceTheme::from_tokens(&snapshot.capabilities.theme);
    render_list(state, snapshot, theme, mtm);
    render_right(&state.right, snapshot, theme, mtm);
    render_footer(&state.footer, snapshot, theme, mtm);
    state.content.displayIfNeeded();
}

fn render_search_static(
    content: &NSView,
    snapshot: &UiStateSnapshot,
    theme: PlainSurfaceTheme,
    layout: PanelLayout,
    mtm: MainThreadMarker,
) -> (Retained<NSTextField>, Retained<NSTextField>) {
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
            NSPoint::new(48.0, layout.height - 47.0),
            NSSize::new(layout.left_width - 96.0, 24.0),
        ),
    );
    let placeholder =
        find_search_placeholder(&snapshot.root).unwrap_or("搜索应用、文件、命令或工作流");
    search.setPlaceholderString(Some(&NSString::from_str(placeholder)));
    search.setStringValue(&NSString::from_str(search_query(snapshot)));
    search.setFont(Some(&NSFont::systemFontOfSize(14.0)));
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
            NSPoint::new(layout.left_width - 52.0, layout.height - 44.0),
            NSSize::new(32.0, 18.0),
        ),
        11.0,
        theme.text_muted,
        "搜索快捷键",
        mtm,
    );
    hint.setAlignment(NSTextAlignment::Center);
    hint.setHidden(!search_query(snapshot).is_empty());
    content.addSubview(&hint);
    if let Some(image) = NSImage::imageWithSystemSymbolName_accessibilityDescription(
        &NSString::from_str("magnifyingglass"),
        Some(&NSString::from_str("搜索图标")),
    ) {
        let view = NSImageView::initWithFrame(
            NSImageView::alloc(mtm),
            NSRect::new(
                NSPoint::new(24.0, layout.height - 44.0),
                NSSize::new(18.0, 18.0),
            ),
        );
        view.setImage(Some(&image));
        view.setImageScaling(NSImageScaling::ScaleProportionallyUpOrDown);
        view.setContentTintColor(Some(&color(theme.text_muted)));
        view.setAccessibilityLabel(Some(&NSString::from_str("搜索图标")));
        content.addSubview(&view);
    }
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
    (search, hint)
}

fn render_list(
    state: &RenderState,
    snapshot: &UiStateSnapshot,
    theme: PlainSurfaceTheme,
    mtm: MainThreadMarker,
) {
    let container = &state.left;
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
    let visible_range = state.viewport.borrow_mut().sync(items.len(), selected);
    let status = first_status(&snapshot.root);
    let status_row = if snapshot.keyboard.mode == KeyboardMode::PermissionConfirm {
        selected
    } else {
        0
    };
    let mut icons = state.icons.borrow_mut();
    let mut top = 350.0;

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
    let code_y = if show_metric_primary { 214.0 } else { 292.0 };
    if let Some(code) = components.iter().find_map(|component| match component {
        Component::CodeBlock(value) => Some(value),
        _ => None,
    }) {
        let box_view = NSView::initWithFrame(
            NSView::alloc(mtm),
            NSRect::new(NSPoint::new(x, code_y), NSSize::new(width, 54.0)),
        );
        style_view(&box_view, theme.surface_subtle, theme.border, 8.0, false);
        box_view.setAccessibilityLabel(Some(&NSString::from_str(&code.common.accessibility_label)));
        container.addSubview(&box_view);
        let text = label(
            &code.code,
            NSRect::new(
                NSPoint::new(x + 12.0, code_y + 18.0),
                NSSize::new(width - 24.0, 20.0),
            ),
            12.0,
            theme.text,
            "将执行的命令",
            mtm,
        );
        text.setFont(Some(&NSFont::monospacedSystemFontOfSize_weight(12.0, 0.0)));
        container.addSubview(&text);
    }
    if let Some(resources) = components.iter().find_map(|component| match component {
        Component::ResourceList(value) => Some(value),
        _ => None,
    }) {
        let mut y = if show_metric_primary { 188.0 } else { 260.0 };
        for resource in &resources.resources {
            render_resource(container, resource, x, y, width, theme, mtm);
            y -= 24.0;
        }
    }
    if snapshot.keyboard.mode == KeyboardMode::PermissionConfirm {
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
    render_auxiliary_components(
        container,
        &components,
        theme,
        mtm,
        show_metric_primary,
        if show_metric_primary { 140.0 } else { 196.0 },
    );
}

fn render_auxiliary_components(
    container: &NSView,
    components: &[&Component],
    theme: PlainSurfaceTheme,
    mtm: MainThreadMarker,
    show_metric_primary: bool,
    top: f64,
) {
    let mut entries = Vec::new();
    for component in components {
        let text = match component {
            Component::ActionCard(card) => Some(format!("{} · {}", card.title, card.summary)),
            Component::Notice(notice) => Some(format!("{} · {}", notice.title, notice.body)),
            Component::Chip(chip) => Some(chip.text.clone()),
            Component::MediaPreview(preview) => {
                Some(format!("{} · {}", preview.mime_type, preview.alt_text))
            }
            Component::Form(form) => Some(format!("{} · {}", form.title, form.submit_label)),
            Component::Field(field) => Some(format!("{}: {}", field.label, field.value)),
            Component::Progress(progress) => Some(format!(
                "{} · {:.0}%",
                progress.label,
                progress.value * 100.0
            )),
            Component::Stream(stream) => {
                Some(format!("{} · {}", stream.label, stream.lines.join(" · ")))
            }
            Component::Metric(metric) if !show_metric_primary => {
                Some(format!("{} · {}", metric.label, metric.value))
            }
            _ => None,
        };
        if let Some(text) = text {
            entries.push(text);
        }
    }
    for (index, text) in entries.iter().enumerate() {
        let column = index % 2;
        let row = index / 2;
        let x = 24.0 + 215.0 * column as f64;
        let y = top - 20.0 * row as f64;
        container.addSubview(&label(
            text,
            NSRect::new(NSPoint::new(x, y), NSSize::new(205.0, 18.0)),
            11.0,
            theme.text_muted,
            "语义组件",
            mtm,
        ));
    }
}

fn render_footer(
    container: &NSView,
    snapshot: &UiStateSnapshot,
    theme: PlainSurfaceTheme,
    mtm: MainThreadMarker,
) {
    let line = NSView::initWithFrame(
        NSView::alloc(mtm),
        NSRect::new(
            NSPoint::new(0.0, 0.0),
            NSSize::new(PanelLayout::plain_surface().width, 1.0),
        ),
    );
    style_view(&line, theme.divider, theme.divider, 0.0, false);
    container.addSubview(&line);
    let hint = snapshot
        .keyboard
        .hint
        .entries
        .iter()
        .map(|entry| format!("{} {}", entry.key, entry.label))
        .collect::<Vec<_>>()
        .join(" · ");
    container.addSubview(&label(
        &hint,
        NSRect::new(
            NSPoint::new(20.0, 14.0),
            NSSize::new(PanelLayout::plain_surface().width - 40.0, 16.0),
        ),
        11.0,
        theme.text_muted,
        "键盘操作提示",
        mtm,
    ));
}
