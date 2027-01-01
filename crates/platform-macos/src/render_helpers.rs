//! Reusable AppKit views, clipboard, multi-monitor positioning, status-bar, and
//! semantic snapshot helpers.
#![allow(deprecated)]

use std::path::Path;

use objc2::rc::Retained;
use objc2::runtime::AnyObject;
use objc2::{MainThreadMarker, MainThreadOnly, sel};
use objc2_app_kit::{
    NSAccessibility, NSButton, NSButtonType, NSColor, NSEvent, NSFont, NSImage, NSImageScaling,
    NSImageView, NSMenu, NSMenuItem, NSPasteboard, NSPasteboardTypeString, NSScreen, NSStatusBar,
    NSStatusItem, NSTextAlignment, NSTextField, NSVariableStatusItemLength, NSView, NSWindow,
};
use objc2_foundation::{NSData, NSPoint, NSRect, NSSize, NSString};
use sparkflow_ui_protocol::{
    ButtonKind, Component, Resource, RiskLevel, SemanticNode, StatusState, UiStateSnapshot,
};

use crate::controls::StatusMenuTarget;
use crate::layout::{
    PanelLayout, ScreenPoint, ScreenRect, panel_origin_for_screen, select_screen_for_cursor,
};
use crate::theme::{PlainSurfaceTheme, RgbColor};

pub(crate) fn render_badge(
    container: &NSView,
    text: &str,
    level: RiskLevel,
    x: f64,
    y: f64,
    theme: PlainSurfaceTheme,
    mtm: MainThreadMarker,
) {
    let fill = if matches!(level, RiskLevel::High | RiskLevel::Critical) {
        theme.risk_surface
    } else {
        theme.selected
    };
    let badge = NSView::initWithFrame(
        NSView::alloc(mtm),
        NSRect::new(NSPoint::new(x, y), NSSize::new(70.0, 23.0)),
    );
    style_view(&badge, fill, fill, 9.0, false);
    badge.setAccessibilityLabel(Some(&NSString::from_str("动作风险标签")));
    container.addSubview(&badge);
    let label_view = label(
        text,
        NSRect::new(NSPoint::new(x, y + 2.0), NSSize::new(70.0, 18.0)),
        11.0,
        if matches!(level, RiskLevel::High | RiskLevel::Critical) {
            theme.risk
        } else {
            theme.text_muted
        },
        "风险语义色胶囊",
        mtm,
    );
    label_view.setAlignment(NSTextAlignment::Center);
    container.addSubview(&label_view);
}

pub(crate) fn render_resource(
    container: &NSView,
    resource: &Resource,
    x: f64,
    y: f64,
    width: f64,
    theme: PlainSurfaceTheme,
    mtm: MainThreadMarker,
) {
    let symbol = if resource.kind.contains("clipboard") {
        "doc.on.clipboard"
    } else if resource.kind.contains("directory") {
        "folder"
    } else {
        "doc.text"
    };
    if let Some(image) = NSImage::imageWithSystemSymbolName_accessibilityDescription(
        &NSString::from_str(symbol),
        Some(&NSString::from_str("资源图标")),
    ) {
        let icon = NSImageView::initWithFrame(
            NSImageView::alloc(mtm),
            NSRect::new(NSPoint::new(x, y + 1.0), NSSize::new(14.0, 14.0)),
        );
        icon.setImage(Some(&image));
        icon.setImageScaling(NSImageScaling::ScaleProportionallyUpOrDown);
        icon.setContentTintColor(Some(&color(theme.text_muted)));
        icon.setAccessibilityLabel(Some(&NSString::from_str(&resource.name)));
        container.addSubview(&icon);
    }
    let path = if resource.scope.is_empty() {
        resource.name.clone()
    } else {
        format!("{} · {}", resource.scope, resource.name)
    };
    let value = label(
        &path,
        NSRect::new(NSPoint::new(x + 22.0, y), NSSize::new(width - 22.0, 18.0)),
        11.5,
        theme.text_muted,
        "受影响资源",
        mtm,
    );
    value.setFont(Some(&NSFont::monospacedSystemFontOfSize_weight(11.5, 0.0)));
    container.addSubview(&value);
}

pub(crate) fn native_button(
    text: &str,
    frame: NSRect,
    tag: isize,
    _kind: ButtonKind,
    focused: bool,
    mtm: MainThreadMarker,
) -> Retained<NSButton> {
    let button = NSButton::initWithFrame(NSButton::alloc(mtm), frame);
    button.setTitle(&NSString::from_str(text));
    button.setButtonType(NSButtonType::MomentaryPushIn);
    button.setBordered(true);
    button.setAlignment(NSTextAlignment::Center);
    button.setFont(Some(&NSFont::systemFontOfSize(13.0)));
    button.setTag(tag);
    button.setAccessibilityLabel(Some(&NSString::from_str(text)));
    if focused {
        button.setKeyEquivalent(&NSString::from_str("\r"));
    }
    unsafe {
        button.setAction(Some(sel!(buttonPressed:)));
    }
    button
}

pub(crate) fn transparent_button(
    frame: NSRect,
    tag: isize,
    mtm: MainThreadMarker,
) -> Retained<NSButton> {
    let button = NSButton::initWithFrame(NSButton::alloc(mtm), frame);
    button.setTitle(&NSString::from_str(""));
    button.setBordered(false);
    button.setTransparent(true);
    button.setTag(tag);
    button.setAccessibilityLabel(Some(&NSString::from_str("选择工作流")));
    unsafe {
        button.setAction(Some(sel!(buttonPressed:)));
    }
    button
}

pub(crate) fn transparent_container(
    content: &NSView,
    frame: NSRect,
    mtm: MainThreadMarker,
    accessibility: &str,
) -> Retained<NSView> {
    let view = NSView::initWithFrame(NSView::alloc(mtm), frame);
    view.setAccessibilityLabel(Some(&NSString::from_str(accessibility)));
    content.addSubview(&view);
    view
}

pub(crate) fn clear_container(container: &NSView) {
    while let Some(view) = container.subviews().lastObject() {
        view.removeFromSuperview();
    }
}

/// Positions the launcher on the display containing the current mouse cursor
/// at the Alfred 6 horizontal-center, upper-middle-third golden origin.
pub(crate) fn position_panel_on_cursor_screen(
    panel: &NSWindow,
    layout: PanelLayout,
    mtm: MainThreadMarker,
) {
    let cursor = NSEvent::mouseLocation();
    let screens = NSScreen::screens(mtm);
    let mut frames = Vec::with_capacity(screens.count());
    let mut visible_frames = Vec::with_capacity(screens.count());
    for screen in screens {
        let frame = screen.frame();
        let visible = screen.visibleFrame();
        frames.push(ScreenRect::new(
            frame.origin.x,
            frame.origin.y,
            frame.size.width,
            frame.size.height,
        ));
        visible_frames.push(ScreenRect::new(
            visible.origin.x,
            visible.origin.y,
            visible.size.width,
            visible.size.height,
        ));
    }
    if let Some(index) = select_screen_for_cursor(&frames, ScreenPoint::new(cursor.x, cursor.y))
        && let Some(visible) = visible_frames.get(index).copied()
    {
        let origin = panel_origin_for_screen(visible, layout);
        panel.setFrameOrigin(NSPoint::new(origin.x, origin.y));
        return;
    }
    panel.center();
}

/// Writes plain UTF-8 text to the macOS general pasteboard (`⌘C`).
pub(crate) fn write_string_to_pasteboard(text: &str) -> bool {
    let pasteboard = NSPasteboard::generalPasteboard();
    pasteboard.clearContents();
    // SAFETY: `NSPasteboardTypeString` is a static AppKit pasteboard type constant.
    let string_type = unsafe { NSPasteboardTypeString };
    pasteboard.setString_forType(&NSString::from_str(text), string_type)
}

/// Creates a restrained monochrome macOS `NSStatusBar` item and menu for
/// resident launcher mode.
pub(crate) fn build_status_bar_item(
    mtm: MainThreadMarker,
    hotkey_display: &str,
    target: &StatusMenuTarget,
) -> Retained<NSStatusItem> {
    let status_bar = NSStatusBar::systemStatusBar();
    let item = status_bar.statusItemWithLength(NSVariableStatusItemLength);
    if let Some(button) = item.button(mtm) {
        let symbol = NSImage::imageWithSystemSymbolName_accessibilityDescription(
            &NSString::from_str("bolt.horizontal.fill"),
            Some(&NSString::from_str("Sparkflow")),
        )
        .or_else(|| {
            NSImage::imageWithSystemSymbolName_accessibilityDescription(
                &NSString::from_str("magnifyingglass"),
                Some(&NSString::from_str("Sparkflow")),
            )
        });
        if let Some(image) = symbol {
            image.setTemplate(true);
            button.setImage(Some(&image));
        } else {
            button.setTitle(&NSString::from_str("SF"));
        }
        button.setAccessibilityLabel(Some(&NSString::from_str("Sparkflow 菜单栏图标")));
    }

    let menu = NSMenu::initWithTitle(NSMenu::alloc(mtm), &NSString::from_str("Sparkflow"));
    let target_obj: &AnyObject = target.as_ref();

    let toggle_title = format!("显示 Sparkflow ({hotkey_display})");
    let show_item = unsafe {
        NSMenuItem::initWithTitle_action_keyEquivalent(
            NSMenuItem::alloc(mtm),
            &NSString::from_str(&toggle_title),
            Some(sel!(togglePanel:)),
            &NSString::from_str(""),
        )
    };
    unsafe { show_item.setTarget(Some(target_obj)) };
    menu.addItem(&show_item);

    let studio_item = unsafe {
        NSMenuItem::initWithTitle_action_keyEquivalent(
            NSMenuItem::alloc(mtm),
            &NSString::from_str("打开 Sparkflow Studio"),
            Some(sel!(openStudio:)),
            &NSString::from_str(""),
        )
    };
    unsafe { studio_item.setTarget(Some(target_obj)) };
    menu.addItem(&studio_item);

    menu.addItem(&NSMenuItem::separatorItem(mtm));

    let quit_item = unsafe {
        NSMenuItem::initWithTitle_action_keyEquivalent(
            NSMenuItem::alloc(mtm),
            &NSString::from_str("退出 Sparkflow"),
            Some(sel!(quitApp:)),
            &NSString::from_str("q"),
        )
    };
    unsafe { quit_item.setTarget(Some(target_obj)) };
    menu.addItem(&quit_item);

    item.setMenu(Some(&menu));
    item
}

pub(crate) fn find_left_list(node: &SemanticNode) -> Option<&sparkflow_ui_protocol::List> {
    if let Some(results) = find_list_by_id(node, "results") {
        return Some(results);
    }
    if let Component::List(list) = &node.component
        && list.common.id != "buttons"
    {
        return Some(list);
    }
    node.children.iter().find_map(find_left_list)
}

fn find_list_by_id<'a>(
    node: &'a SemanticNode,
    id: &str,
) -> Option<&'a sparkflow_ui_protocol::List> {
    if let Component::List(list) = &node.component
        && list.common.id == id
    {
        return Some(list);
    }
    node.children
        .iter()
        .find_map(|child| find_list_by_id(child, id))
}

pub(crate) fn all_components(node: &SemanticNode) -> Vec<&Component> {
    let mut components = Vec::new();
    collect_all(node, &mut components);
    components
}

fn collect_all<'a>(node: &'a SemanticNode, components: &mut Vec<&'a Component>) {
    components.push(&node.component);
    for child in &node.children {
        collect_all(child, components);
    }
}

pub(crate) fn collect_components<'a, T>(
    node: &'a SemanticNode,
    map: fn(&'a Component) -> Option<&'a T>,
) -> Vec<&'a T> {
    let mut found = Vec::new();
    collect_mapped(node, map, &mut found);
    found
}

fn collect_mapped<'a, T>(
    node: &'a SemanticNode,
    map: fn(&'a Component) -> Option<&'a T>,
    found: &mut Vec<&'a T>,
) {
    if let Some(value) = map(&node.component) {
        found.push(value);
    }
    for child in &node.children {
        collect_mapped(child, map, found);
    }
}

pub(crate) fn first_status(node: &SemanticNode) -> Option<StatusState> {
    if let Component::StatusDot(status) = &node.component {
        return Some(status.state);
    }
    node.children.iter().find_map(first_status)
}

pub(crate) fn status_color(state: StatusState, theme: PlainSurfaceTheme) -> RgbColor {
    match state {
        StatusState::Pending | StatusState::Error => theme.risk,
        StatusState::Running | StatusState::Unread => theme.accent,
        StatusState::Success => theme.success,
        StatusState::Idle => theme.text_muted,
    }
}

pub(crate) fn search_query(snapshot: &UiStateSnapshot) -> &str {
    if !snapshot.keyboard.search_query.is_empty() {
        return &snapshot.keyboard.search_query;
    }
    find_search(&snapshot.root).unwrap_or("")
}

pub(crate) fn find_search(node: &SemanticNode) -> Option<&str> {
    if let Component::SearchField(search) = &node.component {
        return Some(search.query.as_str());
    }
    node.children.iter().find_map(find_search)
}

pub(crate) fn find_search_placeholder(node: &SemanticNode) -> Option<&str> {
    if let Component::SearchField(search) = &node.component
        && !search.placeholder.trim().is_empty()
    {
        return Some(search.placeholder.as_str());
    }
    node.children.iter().find_map(find_search_placeholder)
}

pub(crate) fn label(
    text: &str,
    frame: NSRect,
    size: f64,
    text_color: RgbColor,
    accessibility: &str,
    mtm: MainThreadMarker,
) -> Retained<NSTextField> {
    let view = NSTextField::labelWithString(&NSString::from_str(text), mtm);
    view.setFrame(frame);
    view.setFont(Some(&NSFont::systemFontOfSize(size)));
    view.setTextColor(Some(&color(text_color)));
    view.setAccessibilityLabel(Some(&NSString::from_str(accessibility)));
    view
}

pub(crate) fn style_view(
    view: &NSView,
    fill: RgbColor,
    border: RgbColor,
    radius: f64,
    shadow: bool,
) {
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

pub(crate) fn color(value: RgbColor) -> Retained<NSColor> {
    NSColor::colorWithSRGBRed_green_blue_alpha(
        f64::from(value.red) / 255.0,
        f64::from(value.green) / 255.0,
        f64::from(value.blue) / 255.0,
        f64::from(value.alpha) / 255.0,
    )
}

pub(crate) fn export_png(view: &NSView, path: &Path) -> Result<usize, String> {
    let rect = view.bounds();
    let bitmap = view
        .bitmapImageRepForCachingDisplayInRect(rect)
        .ok_or_else(|| "bitmap allocation failed".to_owned())?;
    view.cacheDisplayInRect_toBitmapImageRep(rect, &bitmap);
    let properties = objc2_foundation::NSDictionary::<
        objc2_app_kit::NSBitmapImageRepPropertyKey,
        AnyObject,
    >::new();
    let data: Retained<NSData> = unsafe {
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
