//! AppKit Plain Surface shell. Objective-C access stays inside this module and controls.rs.
#![allow(deprecated)]

use std::cell::{Cell, RefCell};
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use objc2::runtime::ProtocolObject;
use objc2::{MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{
    NSAccessibility, NSAppearance, NSAppearanceCustomization, NSAppearanceNameAqua, NSApplication,
    NSApplicationActivationPolicy, NSBackingStoreType, NSColor, NSFont, NSImage, NSImageScaling,
    NSImageView, NSTextAlignment, NSTextField, NSView, NSWindowCollectionBehavior,
    NSWindowStyleMask,
};
use objc2_foundation::{NSPoint, NSRect, NSSize, NSString};
use sparkflow_ui_protocol::{
    Component, KeyboardMode, ListItem, StatusState, UiIntent, UiIntentKind, UiStateSnapshot,
};

use crate::controls::{SearchDelegate, SparkflowPanel};
use crate::events::{EventMonitor, install_keyboard_monitor};
use crate::layout::PanelLayout;
use crate::metrics::RenderMetrics;
use crate::render_helpers::*;
use crate::theme::PlainSurfaceTheme;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenderMode {
    List,
    Confirm,
    Calc,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScreenshotResult {
    pub path: Option<String>,
    pub bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PanelAction {
    Row(usize),
    Decision(usize),
}

pub use crate::events::{IntentSink, RefreshCallback};
pub type SnapshotSource = Arc<dyn Fn() -> Arc<UiStateSnapshot> + Send + Sync + 'static>;
pub type DecisionSink = Arc<dyn Fn(usize, RefreshCallback) + Send + Sync + 'static>;
type RefreshSink = Rc<dyn Fn()>;

struct RenderState {
    content: objc2::rc::Retained<NSView>,
    left: objc2::rc::Retained<NSView>,
    right: objc2::rc::Retained<NSView>,
    footer: objc2::rc::Retained<NSView>,
    search: objc2::rc::Retained<NSTextField>,
    hint: objc2::rc::Retained<NSTextField>,
    search_focused: Rc<Cell<bool>>,
}

struct PanelSession {
    panel: objc2::rc::Retained<SparkflowPanel>,
    state: Rc<RenderState>,
    delegate: Option<objc2::rc::Retained<SearchDelegate>>,
    monitor: Option<EventMonitor>,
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
    let refresh_slot: Rc<RefCell<Option<RefreshCallback>>> = Rc::new(RefCell::new(None));
    let sink_for_action = sink.clone();
    let decisions_for_action = decisions.clone();
    let refresh_for_action = Rc::clone(&refresh_slot);
    let event_sequence = Arc::new(AtomicU64::new(snapshot.sequence));
    let action_sequence = Arc::clone(&event_sequence);
    let action = Rc::new(move |event: PanelAction| {
        let sequence = action_sequence.fetch_add(1, std::sync::atomic::Ordering::AcqRel) + 1;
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
    if let (Some(source), Some(sink)) = (source, sink.clone()) {
        let state = Rc::clone(&session.state);
        let source_for_refresh = Arc::clone(&source);
        let refresh: RefreshSink =
            Rc::new(move || refresh_session(&state, &source_for_refresh(), mode, mtm));
        let completion = make_main_refresh(Rc::clone(&refresh), mtm);
        *refresh_slot.borrow_mut() = Some(Arc::clone(&completion));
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
        );
        unsafe {
            session
                .state
                .search
                .setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
        }
        session.delegate = Some(delegate);
        session.monitor = install_keyboard_monitor(
            Arc::clone(&event_sequence),
            sink,
            completion,
            Rc::clone(&session.state.search_focused),
        );
        session
            .panel
            .makeFirstResponder(Some(&session.state.search));
        session.state.search_focused.set(true);
        session.state.hint.setHidden(true);
    }
    session.panel.center();
    session.panel.makeKeyAndOrderFront(None);
    session.panel.displayIfNeeded();
    if let Some(path) = screenshot {
        let bytes = export_png(&session.state.content, path)?;
        session.panel.orderOut(None);
        return Ok(ScreenshotResult {
            path: Some(path.display().to_string()),
            bytes,
        });
    }
    app.run();
    Ok(ScreenshotResult {
        path: None,
        bytes: 0,
    })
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
    });
    refresh_session(&state, snapshot, mode, mtm);
    Ok(PanelSession {
        panel,
        state,
        delegate: None,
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
        .setHidden(state.search_focused.get() || !search_query(snapshot).is_empty());
    clear_container(&state.left);
    clear_container(&state.right);
    clear_container(&state.footer);
    let theme = PlainSurfaceTheme::from_tokens(&snapshot.capabilities.theme);
    render_list(&state.left, snapshot, theme, mtm);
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
) -> (
    objc2::rc::Retained<NSTextField>,
    objc2::rc::Retained<NSTextField>,
) {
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
    search.setPlaceholderString(Some(&NSString::from_str("搜索工作流")));
    search.setStringValue(&NSString::from_str(search_query(snapshot)));
    search.setFont(Some(&NSFont::systemFontOfSize(14.0)));
    search.setTextColor(Some(&color(theme.text)));
    search.setDrawsBackground(false);
    search.setBezeled(false);
    search.setBordered(false);
    search.setEditable(true);
    search.setSelectable(true);
    search.setUsesSingleLineMode(true);
    search.setAccessibilityLabel(Some(&NSString::from_str("搜索工作流")));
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
    container: &NSView,
    snapshot: &UiStateSnapshot,
    theme: PlainSurfaceTheme,
    mtm: MainThreadMarker,
) {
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
    let selected = list.selected_index.min(items.len().saturating_sub(1));
    let status = first_status(&snapshot.root);
    let status_row = if snapshot.keyboard.mode == KeyboardMode::PermissionConfirm {
        selected
    } else {
        0
    };
    let mut top = 350.0;
    for (index, title) in items.iter().take(7).enumerate() {
        let is_selected = index == selected;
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
        if let Some(image) = NSImage::imageWithSystemSymbolName_accessibilityDescription(
            &NSString::from_str(icon_for_title(title)),
            Some(&NSString::from_str("工作流线性图标")),
        ) {
            let icon = NSImageView::initWithFrame(
                NSImageView::alloc(mtm),
                NSRect::new(
                    NSPoint::new(24.0, y + if is_selected { 17.0 } else { 10.0 }),
                    NSSize::new(18.0, 18.0),
                ),
            );
            icon.setImage(Some(&image));
            icon.setImageScaling(NSImageScaling::ScaleProportionallyUpOrDown);
            icon.setContentTintColor(Some(&color(theme.text_muted)));
            icon.setAccessibilityLabel(Some(&NSString::from_str("工作流图标")));
            container.addSubview(&icon);
        }
        let detail = list_items.iter().find(|item| item.title == *title);
        let title_y = if is_selected { y + 28.0 } else { y + 10.0 };
        container.addSubview(&label(
            title,
            NSRect::new(NSPoint::new(50.0, title_y), NSSize::new(190.0, 18.0)),
            14.0,
            theme.text,
            "工作流项目",
            mtm,
        ));
        if is_selected && let Some(subtitle) = detail.and_then(|item| item.subtitle.as_deref()) {
            container.addSubview(&label(
                subtitle,
                NSRect::new(NSPoint::new(50.0, y + 8.0), NSSize::new(190.0, 15.0)),
                11.5,
                theme.text_muted,
                "选中工作流副信息",
                mtm,
            ));
        }
        if let Some(state) = status.filter(|_| index == status_row)
            && state != StatusState::Idle
        {
            let dot = NSView::initWithFrame(
                NSView::alloc(mtm),
                NSRect::new(
                    NSPoint::new(256.0, y + height / 2.0 - 3.0),
                    NSSize::new(6.0, 6.0),
                ),
            );
            let tint = status_color(state, theme);
            style_view(&dot, tint, tint, 3.0, false);
            dot.setAccessibilityLabel(Some(&NSString::from_str("工作流状态")));
            container.addSubview(&dot);
        }
        container.addSubview(&transparent_button(
            NSRect::new(NSPoint::new(8.0, y), NSSize::new(268.0, height)),
            index as isize,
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
