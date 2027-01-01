//! AppKit Plain Surface shell. All Objective-C framework access is confined to this module.
#![allow(deprecated)]

use std::path::Path;
use std::ptr::NonNull;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use block2::RcBlock;
use objc2::{MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{
    NSAccessibility, NSApplication, NSApplicationActivationPolicy, NSBackingStoreType, NSColor,
    NSFocusRingType, NSFont, NSImage, NSImageScaling, NSImageView, NSPanel, NSTextAlignment,
    NSTextField, NSView, NSWindowCollectionBehavior, NSWindowStyleMask,
};
use objc2_foundation::{NSData, NSPoint, NSRect, NSSize, NSString, NSTimer};
use sparkflow_ui_protocol::{Component, KeyboardMode, SemanticNode, UiStateSnapshot};

use crate::layout::PanelLayout;
use crate::metrics::RenderMetrics;
use crate::theme::{PlainSurfaceTheme, RgbColor};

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

pub use crate::events::IntentSink;
use crate::events::install_keyboard_monitor;

pub type SnapshotSource = Arc<dyn Fn() -> Arc<UiStateSnapshot> + Send + Sync + 'static>;

/// Measures a displayed panel without allocating an off-screen bitmap.
pub fn measure_panel(
    snapshot: &UiStateSnapshot,
    mode: RenderMode,
) -> Result<RenderMetrics, String> {
    let started = std::time::Instant::now();
    let mtm =
        MainThreadMarker::new().ok_or_else(|| "AppKit requires the main thread".to_owned())?;
    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
    let panel = make_panel(snapshot, mode, mtm)?;
    panel.center();
    panel.makeKeyAndOrderFront(None);
    panel.displayIfNeeded();
    let memory = crate::metrics::sample_memory();
    panel.orderOut(None);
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
    run_panel_with_sink(snapshot, mode, screenshot, None)
}

pub fn run_panel_with_sink(
    snapshot: &UiStateSnapshot,
    mode: RenderMode,
    screenshot: Option<&Path>,
    sink: Option<IntentSink>,
) -> Result<ScreenshotResult, String> {
    run_panel_with_source(snapshot, mode, screenshot, None, sink)
}

pub fn run_panel_with_source(
    snapshot: &UiStateSnapshot,
    mode: RenderMode,
    screenshot: Option<&Path>,
    source: Option<SnapshotSource>,
    sink: Option<IntentSink>,
) -> Result<ScreenshotResult, String> {
    let mtm =
        MainThreadMarker::new().ok_or_else(|| "AppKit requires the main thread".to_owned())?;
    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
    let panel = make_panel(snapshot, mode, mtm)?;
    let content = panel
        .contentView()
        .ok_or_else(|| "AppKit did not provide a content view".to_owned())?;
    panel.center();
    panel.makeKeyAndOrderFront(None);
    panel.displayIfNeeded();
    let _monitor = sink.as_ref().and_then(|sink| {
        install_keyboard_monitor(snapshot.sequence, search_query(snapshot), Arc::clone(sink))
    });
    let _refresh_timer = source
        .as_ref()
        .map(|source| install_refresh_timer(&content, snapshot.sequence, mode, Arc::clone(source)));
    if let Some(path) = screenshot {
        let bytes = export_png(&content, path)?;
        panel.orderOut(None);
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

fn install_refresh_timer(
    content: &objc2::rc::Retained<NSView>,
    initial_sequence: u64,
    mode: RenderMode,
    source: SnapshotSource,
) -> objc2::rc::Retained<NSTimer> {
    let content = Rc::new(content.clone());
    let sequence = Arc::new(AtomicU64::new(initial_sequence));
    let block = RcBlock::new(move |_timer: NonNull<NSTimer>| {
        let snapshot = source();
        let previous = sequence.load(Ordering::Acquire);
        if snapshot.sequence <= previous {
            return;
        }
        sequence.store(snapshot.sequence, Ordering::Release);
        let mtm = MainThreadMarker::new().expect("refresh timer runs on the main thread");
        let subviews = content.subviews();
        for index in 0..subviews.count() {
            subviews.objectAtIndex(index).removeFromSuperview();
        }
        let layout = PanelLayout::plain_surface();
        let theme = PlainSurfaceTheme::from_tokens(&snapshot.capabilities.theme);
        render(&content, &snapshot, mode, theme, layout, mtm);
        content.displayIfNeeded();
    });
    unsafe { NSTimer::scheduledTimerWithTimeInterval_repeats_block(0.05, true, &block) }
}

fn make_panel(
    snapshot: &UiStateSnapshot,
    mode: RenderMode,
    mtm: MainThreadMarker,
) -> Result<objc2::rc::Retained<NSPanel>, String> {
    let layout = PanelLayout::plain_surface();
    let panel = NSPanel::initWithContentRect_styleMask_backing_defer(
        NSPanel::alloc(mtm),
        NSRect::new(
            NSPoint::new(0.0, 0.0),
            NSSize::new(layout.width, layout.height),
        ),
        NSWindowStyleMask::Borderless | NSWindowStyleMask::NonactivatingPanel,
        NSBackingStoreType::Buffered,
        false,
    );
    panel.setFloatingPanel(true);
    panel.setHasShadow(true);
    panel.setOpaque(false);
    panel.setBackgroundColor(Some(&NSColor::clearColor()));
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
    render(&content, snapshot, mode, theme, layout, mtm);
    Ok(panel)
}

fn render(
    content: &NSView,
    snapshot: &UiStateSnapshot,
    mode: RenderMode,
    theme: PlainSurfaceTheme,
    layout: PanelLayout,
    mtm: MainThreadMarker,
) {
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
    render_search(content, snapshot, theme, layout, mtm);
    render_list(content, snapshot, mode, theme, layout, mtm);
    render_right(content, snapshot, mode, theme, layout, mtm);
    render_hint(content, snapshot.keyboard.mode, theme, layout, mtm);
}

fn render_search(
    content: &NSView,
    snapshot: &UiStateSnapshot,
    theme: PlainSurfaceTheme,
    layout: PanelLayout,
    mtm: MainThreadMarker,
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
            NSPoint::new(48.0, layout.height - 46.0),
            NSSize::new(layout.left_width - 96.0, 22.0),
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
    search.setFocusRingType(NSFocusRingType::Default);
    search.setAlignment(NSTextAlignment::Left);
    search.setAccessibilityLabel(Some(&NSString::from_str("搜索工作流")));
    search.setAccessibilityHelp(Some(&NSString::from_str(
        "原生输入框，支持 macOS 中文输入法",
    )));
    content.addSubview(&search);
    if search_query(snapshot).is_empty() {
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
        content.addSubview(&hint);
    }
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
}

fn render_list(
    content: &NSView,
    snapshot: &UiStateSnapshot,
    mode: RenderMode,
    theme: PlainSurfaceTheme,
    layout: PanelLayout,
    mtm: MainThreadMarker,
) {
    let mut rows = match &snapshot.root.component {
        Component::List(list) => list.items.clone(),
        _ => Vec::new(),
    };
    for node in &snapshot.root.children {
        match &node.component {
            Component::ListItem(item) if !rows.iter().any(|row| row == &item.title) => {
                rows.push(item.title.clone());
            }
            _ => {}
        }
    }
    if rows.is_empty() {
        rows.push("每日工作流".to_owned());
    }
    if matches!(mode, RenderMode::Confirm) && !rows.iter().any(|row| row.contains("高危命令")) {
        rows.push("待确认的高危命令".to_owned());
    }
    let selected_index = if matches!(mode, RenderMode::Confirm) {
        rows.iter()
            .position(|row| row.contains("高危命令"))
            .unwrap_or(snapshot.keyboard.selected_index)
    } else {
        snapshot.keyboard.selected_index
    };
    let mut cursor_top = layout.height - 62.0;
    for (index, row) in rows.iter().take(7).enumerate() {
        let selected = index == selected_index;
        let row_height = if selected { 52.0 } else { layout.row_height };
        let y = cursor_top - row_height;
        if selected {
            let selected = NSView::initWithFrame(
                NSView::alloc(mtm),
                NSRect::new(NSPoint::new(12.0, y), NSSize::new(260.0, row_height)),
            );
            style_view(&selected, theme.selected, theme.selected, 10.0, false);
            selected.setAccessibilityLabel(Some(&NSString::from_str("当前选中工作流")));
            content.addSubview(&selected);
        }
        let symbol = match index {
            1 => "number",
            2 => "doc.on.clipboard",
            3 => "lock.shield",
            _ => "terminal",
        };
        if let Some(image) = NSImage::imageWithSystemSymbolName_accessibilityDescription(
            &NSString::from_str(symbol),
            Some(&NSString::from_str("工作流线性图标")),
        ) {
            let view = NSImageView::initWithFrame(
                NSImageView::alloc(mtm),
                NSRect::new(
                    NSPoint::new(24.0, y + if selected { 17.0 } else { 10.0 }),
                    NSSize::new(18.0, 18.0),
                ),
            );
            view.setImage(Some(&image));
            view.setImageScaling(NSImageScaling::ScaleProportionallyUpOrDown);
            view.setContentTintColor(Some(&color(theme.text_muted)));
            view.setAccessibilityLabel(Some(&NSString::from_str("工作流图标")));
            content.addSubview(&view);
        }
        let title_y = if selected { y + 28.0 } else { y + 10.0 };
        let title = label(
            row,
            NSRect::new(NSPoint::new(50.0, title_y), NSSize::new(190.0, 18.0)),
            14.0,
            theme.text,
            "工作流项目",
            mtm,
        );
        content.addSubview(&title);
        if selected {
            let subtitle_text = if row.contains("高危") {
                "需要确认后执行"
            } else if index == 0 {
                "整理收件箱并打开日报"
            } else {
                "最近使用 · 本地工作流"
            };
            let subtitle = label(
                subtitle_text,
                NSRect::new(NSPoint::new(50.0, y + 8.0), NSSize::new(190.0, 15.0)),
                11.5,
                theme.text_muted,
                "选中工作流副信息",
                mtm,
            );
            content.addSubview(&subtitle);
        }
        if matches!(mode, RenderMode::Confirm) && selected {
            let dot = NSView::initWithFrame(
                NSView::alloc(mtm),
                NSRect::new(
                    NSPoint::new(layout.left_width - 28.0, y + 23.0),
                    NSSize::new(6.0, 6.0),
                ),
            );
            style_view(&dot, theme.risk, theme.risk, 3.0, false);
            dot.setAccessibilityLabel(Some(&NSString::from_str("待确认风险状态")));
            content.addSubview(&dot);
        }
        cursor_top = y - 2.0;
    }
}

fn render_right(
    content: &NSView,
    snapshot: &UiStateSnapshot,
    mode: RenderMode,
    theme: PlainSurfaceTheme,
    layout: PanelLayout,
    mtm: MainThreadMarker,
) {
    let x = layout.left_width + 24.0;
    let width = layout.right_width() - 48.0;
    let title = match mode {
        RenderMode::List => "每日工作流",
        RenderMode::Confirm => "删除临时构建产物",
        RenderMode::Calc => "计算器 · 128 × 24",
    };
    let heading = label(
        title,
        NSRect::new(
            NSPoint::new(x, layout.height - 70.0),
            NSSize::new(width - 82.0, 24.0),
        ),
        18.0,
        theme.text,
        "动作标题",
        mtm,
    );
    content.addSubview(&heading);
    let badge_text = if matches!(mode, RenderMode::Confirm) {
        "高风险"
    } else {
        "本地"
    };
    let badge = NSView::initWithFrame(
        NSView::alloc(mtm),
        NSRect::new(
            NSPoint::new(x + width - 70.0, layout.height - 72.0),
            NSSize::new(70.0, 23.0),
        ),
    );
    let badge_fill = if matches!(mode, RenderMode::Confirm) {
        theme.risk_surface
    } else {
        theme.selected
    };
    style_view(&badge, badge_fill, badge_fill, 9.0, false);
    badge.setAccessibilityLabel(Some(&NSString::from_str("动作风险标签")));
    content.addSubview(&badge);
    let badge_label = label(
        badge_text,
        NSRect::new(
            NSPoint::new(x + width - 70.0, layout.height - 70.0),
            NSSize::new(70.0, 18.0),
        ),
        11.0,
        if matches!(mode, RenderMode::Confirm) {
            theme.risk
        } else {
            theme.text_muted
        },
        "风险语义色胶囊",
        mtm,
    );
    badge_label.setAlignment(NSTextAlignment::Center);
    content.addSubview(&badge_label);
    if matches!(mode, RenderMode::Calc) {
        let metric = label(
            "3,072",
            NSRect::new(
                NSPoint::new(x, layout.height - 150.0),
                NSSize::new(width, 48.0),
            ),
            34.0,
            theme.text,
            "计算结果",
            mtm,
        );
        content.addSubview(&metric);
        let unit = label(
            "bytes · tabular-nums",
            NSRect::new(
                NSPoint::new(x, layout.height - 176.0),
                NSSize::new(width, 18.0),
            ),
            12.0,
            theme.text_muted,
            "结果单位",
            mtm,
        );
        content.addSubview(&unit);
        return;
    }
    let code =
        find_code(&snapshot.root).unwrap_or("find ~/Library/Caches/Sparkflow -type f -delete");
    let code_view = NSView::initWithFrame(
        NSView::alloc(mtm),
        NSRect::new(
            NSPoint::new(x, layout.height - 160.0),
            NSSize::new(width, 54.0),
        ),
    );
    style_view(&code_view, theme.surface_subtle, theme.border, 8.0, false);
    code_view.setAccessibilityLabel(Some(&NSString::from_str("等宽命令代码")));
    content.addSubview(&code_view);
    let code_label = label(
        code,
        NSRect::new(
            NSPoint::new(x + 12.0, layout.height - 142.0),
            NSSize::new(width - 24.0, 20.0),
        ),
        12.0,
        theme.text,
        "将执行的命令",
        mtm,
    );
    code_label.setFont(Some(&NSFont::monospacedSystemFontOfSize_weight(12.0, 0.0)));
    content.addSubview(&code_label);
    render_resource_row(
        content,
        x,
        layout.height - 194.0,
        width,
        "folder",
        "~/Library/Caches/Sparkflow",
        theme,
        "缓存目录资源",
        mtm,
    );
    render_resource_row(
        content,
        x,
        layout.height - 220.0,
        width,
        "doc.on.clipboard",
        "clipboard://selection",
        theme,
        "剪贴板资源",
        mtm,
    );
    let notice = label(
        "此操作会删除本机缓存文件，不会影响工作流配置。",
        NSRect::new(
            NSPoint::new(x, layout.height - 252.0),
            NSSize::new(width, 18.0),
        ),
        12.0,
        theme.text_muted,
        "确认说明",
        mtm,
    );
    content.addSubview(&notice);
    let confirm_frame = NSRect::new(
        NSPoint::new(x + width - 180.0, 54.0),
        NSSize::new(84.0, 30.0),
    );
    let confirm_background = NSView::initWithFrame(NSView::alloc(mtm), confirm_frame);
    style_view(&confirm_background, theme.text, theme.text, 8.0, false);
    confirm_background.setAccessibilityLabel(Some(&NSString::from_str("确认执行主按钮背景")));
    content.addSubview(&confirm_background);
    let confirm = centered_label(
        "确认执行",
        NSRect::new(
            NSPoint::new(confirm_frame.origin.x, confirm_frame.origin.y + 4.0),
            NSSize::new(confirm_frame.size.width, 22.0),
        ),
        13.0,
        theme.surface_subtle,
        "确认执行主按钮",
        mtm,
    );
    content.addSubview(&confirm);
    let reject_frame = NSRect::new(
        NSPoint::new(x + width - 86.0, 54.0),
        NSSize::new(72.0, 30.0),
    );
    let reject_background = NSView::initWithFrame(NSView::alloc(mtm), reject_frame);
    style_view(
        &reject_background,
        theme.surface_subtle,
        theme.border,
        8.0,
        false,
    );
    reject_background.setAccessibilityLabel(Some(&NSString::from_str("拒绝次按钮背景")));
    content.addSubview(&reject_background);
    let reject = centered_label(
        "拒绝",
        NSRect::new(
            NSPoint::new(reject_frame.origin.x, reject_frame.origin.y + 4.0),
            NSSize::new(reject_frame.size.width, 22.0),
        ),
        13.0,
        theme.text,
        "拒绝次按钮",
        mtm,
    );
    content.addSubview(&reject);
}

fn render_hint(
    content: &NSView,
    mode: KeyboardMode,
    theme: PlainSurfaceTheme,
    layout: PanelLayout,
    mtm: MainThreadMarker,
) {
    let line = NSView::initWithFrame(
        NSView::alloc(mtm),
        NSRect::new(NSPoint::new(0.0, 34.0), NSSize::new(layout.width, 1.0)),
    );
    style_view(&line, theme.divider, theme.divider, 0.0, false);
    content.addSubview(&line);
    let text = match mode {
        KeyboardMode::List => "↑↓ 选择 · Enter 执行 · → 更多 · ⇧Enter Studio · Esc 关闭",
        KeyboardMode::PopoverForm => "Tab 下一个字段 · Enter 提交 · Esc 返回",
        KeyboardMode::PermissionConfirm => "Tab 切换决策 · Enter 确认 · Esc 拒绝",
    };
    let hint = label(
        text,
        NSRect::new(
            NSPoint::new(20.0, 14.0),
            NSSize::new(layout.width - 40.0, 16.0),
        ),
        11.0,
        theme.text_muted,
        "键盘操作提示",
        mtm,
    );
    content.addSubview(&hint);
}

#[allow(clippy::too_many_arguments)]
fn render_resource_row(
    content: &NSView,
    x: f64,
    y: f64,
    width: f64,
    symbol: &str,
    path: &str,
    theme: PlainSurfaceTheme,
    accessibility: &str,
    mtm: MainThreadMarker,
) {
    if let Some(image) = NSImage::imageWithSystemSymbolName_accessibilityDescription(
        &NSString::from_str(symbol),
        Some(&NSString::from_str(accessibility)),
    ) {
        let icon = NSImageView::initWithFrame(
            NSImageView::alloc(mtm),
            NSRect::new(NSPoint::new(x, y + 1.0), NSSize::new(14.0, 14.0)),
        );
        icon.setImage(Some(&image));
        icon.setImageScaling(NSImageScaling::ScaleProportionallyUpOrDown);
        icon.setContentTintColor(Some(&color(theme.text_muted)));
        icon.setAccessibilityLabel(Some(&NSString::from_str(accessibility)));
        content.addSubview(&icon);
    }
    let value = label(
        path,
        NSRect::new(NSPoint::new(x + 22.0, y), NSSize::new(width - 22.0, 18.0)),
        11.5,
        theme.text_muted,
        accessibility,
        mtm,
    );
    value.setFont(Some(&NSFont::monospacedSystemFontOfSize_weight(11.5, 0.0)));
    content.addSubview(&value);
}

fn centered_label(
    text: &str,
    frame: NSRect,
    size: f64,
    text_color: RgbColor,
    accessibility: &str,
    mtm: MainThreadMarker,
) -> objc2::rc::Retained<NSTextField> {
    let view = label(text, frame, size, text_color, accessibility, mtm);
    view.setAlignment(NSTextAlignment::Center);
    view
}

fn label(
    text: &str,
    frame: NSRect,
    size: f64,
    text_color: RgbColor,
    accessibility: &str,
    mtm: MainThreadMarker,
) -> objc2::rc::Retained<NSTextField> {
    let view = NSTextField::labelWithString(&NSString::from_str(text), mtm);
    view.setFrame(frame);
    view.setFont(Some(&NSFont::systemFontOfSize(size)));
    view.setTextColor(Some(&color(text_color)));
    view.setAccessibilityLabel(Some(&NSString::from_str(accessibility)));
    view
}

fn style_view(view: &NSView, fill: RgbColor, border: RgbColor, radius: f64, shadow: bool) {
    view.setWantsLayer(true);
    if let Some(layer) = view.layer() {
        layer.setBackgroundColor(Some(&color(fill).CGColor()));
        layer.setCornerRadius(radius);
        layer.setBorderWidth(if radius > 0.0 { 1.0 } else { 0.0 });
        layer.setBorderColor(Some(&color(border).CGColor()));
        if shadow {
            layer.setShadowOpacity(0.12);
            layer.setShadowRadius(18.0);
            layer.setShadowOffset(NSSize::new(0.0, -6.0));
        }
    }
}

fn color(value: RgbColor) -> objc2::rc::Retained<NSColor> {
    NSColor::colorWithSRGBRed_green_blue_alpha(
        f64::from(value.red) / 255.0,
        f64::from(value.green) / 255.0,
        f64::from(value.blue) / 255.0,
        f64::from(value.alpha) / 255.0,
    )
}

fn search_query(snapshot: &UiStateSnapshot) -> &str {
    if !snapshot.keyboard.search_query.is_empty() {
        return &snapshot.keyboard.search_query;
    }
    snapshot
        .root
        .children
        .iter()
        .find_map(|node| match &node.component {
            Component::SearchField(search) => Some(search.query.as_str()),
            _ => None,
        })
        .unwrap_or("")
}

fn find_code(node: &SemanticNode) -> Option<&str> {
    if let Component::CodeBlock(code) = &node.component {
        return Some(code.code.as_str());
    }
    node.children.iter().find_map(find_code)
}

fn export_png(view: &NSView, path: &Path) -> Result<usize, String> {
    let rect = view.bounds();
    let bitmap = view
        .bitmapImageRepForCachingDisplayInRect(rect)
        .ok_or_else(|| "bitmap allocation failed".to_owned())?;
    view.cacheDisplayInRect_toBitmapImageRep(rect, &bitmap);
    let properties = objc2_foundation::NSDictionary::<
        objc2_app_kit::NSBitmapImageRepPropertyKey,
        objc2::runtime::AnyObject,
    >::new();
    let data: objc2::rc::Retained<NSData> = unsafe {
        bitmap
            .representationUsingType_properties(
                objc2_app_kit::NSBitmapImageFileType::PNG,
                &properties,
            )
            .ok_or_else(|| "PNG encoding failed".to_owned())?
    };
    let target = NSString::from_str(&path.to_string_lossy());
    if !data.writeToFile_atomically(&target, true) {
        return Err(format!("could not write screenshot to {}", path.display()));
    }
    Ok(data.length())
}
