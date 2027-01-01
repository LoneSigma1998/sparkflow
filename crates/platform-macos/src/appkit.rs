//! AppKit Plain Surface shell. All Objective-C framework access is confined to this module.

use std::path::Path;

use objc2::{MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{
    NSAccessibility, NSApplication, NSApplicationActivationPolicy, NSBackingStoreType, NSColor,
    NSFont, NSImage, NSImageScaling, NSImageView, NSPanel, NSTextAlignment, NSTextField, NSView,
    NSWindowCollectionBehavior, NSWindowStyleMask,
};
use objc2_foundation::{NSData, NSPoint, NSRect, NSSize, NSString};
use sparkflow_ui_protocol::{Component, KeyboardMode, SemanticNode, UiStateSnapshot};

use crate::layout::PanelLayout;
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

pub fn run_panel(
    snapshot: &UiStateSnapshot,
    mode: RenderMode,
    screenshot: Option<&Path>,
) -> Result<ScreenshotResult, String> {
    let mtm =
        MainThreadMarker::new().ok_or_else(|| "AppKit requires the main thread".to_owned())?;
    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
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
    panel.center();
    panel.makeKeyAndOrderFront(None);
    panel.displayIfNeeded();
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
    render_list(content, snapshot, theme, layout, mtm);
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
            NSPoint::new(48.0, layout.height - 54.0),
            NSSize::new(layout.left_width - 96.0, 38.0),
        ),
    );
    search.setPlaceholderString(Some(&NSString::from_str("搜索工作流")));
    search.setStringValue(&NSString::from_str(search_query(snapshot)));
    search.setFont(Some(&NSFont::systemFontOfSize(14.0)));
    search.setTextColor(Some(&color(theme.text)));
    search.setDrawsBackground(false);
    search.setBezeled(false);
    search.setBordered(false);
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
    let start = layout.height - 100.0;
    for (index, row) in rows.iter().take(7).enumerate() {
        let y = start - index as f64 * layout.row_height;
        if index == snapshot.keyboard.selected_index {
            let selected = NSView::initWithFrame(
                NSView::alloc(mtm),
                NSRect::new(NSPoint::new(12.0, y), NSSize::new(260.0, 38.0)),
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
                NSRect::new(NSPoint::new(24.0, y + 10.0), NSSize::new(18.0, 18.0)),
            );
            view.setImage(Some(&image));
            view.setImageScaling(NSImageScaling::ScaleProportionallyUpOrDown);
            view.setContentTintColor(Some(&color(theme.text_muted)));
            view.setAccessibilityLabel(Some(&NSString::from_str("工作流图标")));
            content.addSubview(&view);
        }
        let title = label(
            row,
            NSRect::new(NSPoint::new(50.0, y + 11.0), NSSize::new(214.0, 18.0)),
            14.0,
            theme.text,
            "工作流项目",
            mtm,
        );
        content.addSubview(&title);
        if index == snapshot.keyboard.selected_index {
            let subtitle_text = if index == 0 {
                "整理收件箱并打开日报"
            } else {
                "最近使用 · 本地工作流"
            };
            let subtitle = label(
                subtitle_text,
                NSRect::new(NSPoint::new(50.0, y - 5.0), NSSize::new(214.0, 15.0)),
                11.5,
                theme.text_muted,
                "选中工作流副信息",
                mtm,
            );
            content.addSubview(&subtitle);
        }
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
    let resources = label(
        "⌁  ~/Library/Caches/Sparkflow   ·   ▣ clipboard://selection",
        NSRect::new(
            NSPoint::new(x, layout.height - 194.0),
            NSSize::new(width, 18.0),
        ),
        11.5,
        theme.text_muted,
        "受影响资源列表",
        mtm,
    );
    content.addSubview(&resources);
    let notice = label(
        "此操作会删除本机缓存文件，不会影响工作流配置。",
        NSRect::new(
            NSPoint::new(x, layout.height - 226.0),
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
    let confirm = label(
        "确认执行",
        confirm_frame,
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
    let reject = label("拒绝", reject_frame, 13.0, theme.text, "拒绝次按钮", mtm);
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
