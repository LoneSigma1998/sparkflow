//! Alfred-style `⌘L` Large Type full-screen soft overlay (`NSPanel`).
//!
//! Text extraction, UTF-8-safe truncation, adaptive font sizing, and centered
//! multi-monitor geometry are pure Rust so they are tested deterministically
//! without requiring a GUI session. The macOS AppKit overlay panel sits behind
//! `#[cfg(target_os = "macos")]`.

use sparkflow_ui_protocol::{Component, KeyboardMode, ListItem, SemanticNode, UiStateSnapshot};

use crate::layout::ScreenRect;
use crate::presentation::{effective_search_query, is_calculator_primary_row};
use crate::shortcuts::{KEY_CODE_C, KeyModifiers};
use crate::smart_controls::LARGETYPE_OVERLAY_NODE_ID;

/// Hard character cap so multi-megabyte clipboard entries never stall AppKit
/// text layout.
pub const MAX_LARGE_TYPE_CHARS: usize = 2_048;
/// Smallest adaptive Large Type font size in points.
pub const MIN_FONT_SIZE: f64 = 24.0;
/// Largest adaptive Large Type font size in points.
pub const MAX_FONT_SIZE: f64 = 96.0;
/// Horizontal padding inside the rounded Large Type surface (`40pt` Alfred 6 spec).
pub const HORIZONTAL_PADDING: f64 = 40.0;
/// Vertical padding inside the rounded Large Type surface (`40pt` Alfred 6 spec).
pub const VERTICAL_PADDING: f64 = 40.0;
/// Corner radius for the soft obsidian Large Type overlay (`25pt` Alfred 6 spec).
pub const CORNER_RADIUS: f64 = 25.0;
/// Absolute top-most window level for Large Type (`102`, above launcher `27`).
pub const LARGE_TYPE_WINDOW_LEVEL: isize = 102;

/// Key action classified while the Large Type overlay is visible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LargeTypeKeyAction {
    /// `⌘C`: copy the Large Type text, dismiss Large Type, AND hide main panel.
    CopyAndHidePanel,
    /// Any other key press: dismiss Large Type and restore focus to main panel.
    DismissOnly,
}

/// Classifies a `KeyDown` event while Large Type is open (`⌘C` copies and
/// hides both Large Type and the main panel; any other key dismisses only).
#[must_use]
pub const fn classify_large_type_key_event(
    key_code: u16,
    modifiers: KeyModifiers,
) -> LargeTypeKeyAction {
    if key_code == KEY_CODE_C
        && modifiers.command
        && !modifiers.option
        && !modifiers.control
        && !modifiers.shift
        && !modifiers.fn_key
    {
        LargeTypeKeyAction::CopyAndHidePanel
    } else {
        LargeTypeKeyAction::DismissOnly
    }
}
/// Reserved footer strip height for the subtle dismiss hint.
const FOOTER_HINT_HEIGHT: f64 = 26.0;
const MIN_PANEL_WIDTH: f64 = 340.0;
const MAX_PANEL_WIDTH_CAP: f64 = 1_120.0;
const MIN_PANEL_HEIGHT: f64 = 156.0;
const MAX_PANEL_HEIGHT_CAP: f64 = 720.0;

/// Pure layout geometry and adaptive typography computed for a Large Type panel.
#[derive(Debug, Clone, PartialEq)]
pub struct LargeTypeLayout {
    pub frame: ScreenRect,
    pub text_inset_x: f64,
    pub text_inset_y: f64,
    pub font_size: f64,
    pub display_text: String,
    pub line_count: usize,
}

/// Extracts the best text to present in Large Type (`⌘L`) from a snapshot:
/// 1. Explicit `largetype-overlay` content (`CodeBlock` / `Notice`) if present
/// 2. Primary calculator / non-`detail-metric` `Metric` (with optional unit)
/// 3. Full clipboard / preview body (`CodeBlock` or `Stream`) when the selected
///    row is a clipboard/preview entry
/// 4. Selected `ListItem` full description / title (falling back to subtitle)
#[must_use]
pub fn extract_large_type_text(snapshot: &UiStateSnapshot) -> Option<String> {
    let mut nodes = Vec::new();
    collect_nodes(&snapshot.root, &mut nodes);

    // 1. Explicit Core-provided Large Type overlay node.
    for node in &nodes {
        match &node.component {
            Component::CodeBlock(code)
                if code.language == "largetype" && !code.code.trim().is_empty() =>
            {
                return Some(code.code.trim().to_owned());
            }
            Component::Notice(notice)
                if (node.id == LARGETYPE_OVERLAY_NODE_ID
                    || notice.common.id == LARGETYPE_OVERLAY_NODE_ID)
                    && !notice.body.trim().is_empty() =>
            {
                return Some(notice.body.trim().to_owned());
            }
            _ => {}
        }
    }

    // 2. Primary calculator / metric result (skipping metadata `detail-metric`).
    if snapshot.keyboard.mode != KeyboardMode::PermissionConfirm
        && let Some(metric) = nodes.iter().find_map(|node| match &node.component {
            Component::Metric(metric)
                if node.id != "detail-metric"
                    && metric.common.id != "detail-metric"
                    && !metric.value.trim().is_empty() =>
            {
                Some(metric)
            }
            _ => None,
        })
    {
        let value = metric.value.trim();
        let formatted = match metric
            .unit
            .as_deref()
            .map(str::trim)
            .filter(|unit| !unit.is_empty())
        {
            Some(unit) => format!("{value} {unit}"),
            None => value.to_owned(),
        };
        return Some(formatted);
    }

    // Locate the primary result list and selected item.
    let list = nodes
        .iter()
        .find_map(|node| match &node.component {
            Component::List(list) if list.common.id == "results" => Some(list),
            _ => None,
        })
        .or_else(|| {
            nodes.iter().find_map(|node| match &node.component {
                Component::List(list) if list.common.id != "buttons" => Some(list),
                _ => None,
            })
        });

    let list_items: Vec<&ListItem> = nodes
        .iter()
        .filter_map(|node| match &node.component {
            Component::ListItem(item) => Some(item),
            _ => None,
        })
        .collect();

    let (selected_title, selected_detail) = if let Some(list) = list {
        if list.items.is_empty() {
            return None;
        }
        let selected = list.selected_index.min(list.items.len() - 1);
        let title = list.items[selected].as_str();
        let detail = list_items
            .get(selected)
            .copied()
            .filter(|item| item.title == title)
            .or_else(|| list_items.iter().copied().find(|item| item.title == title));
        (Some(title), detail)
    } else {
        (None, None)
    };

    // 3. Full clipboard / detail body when viewing a Smart Clipboard item.
    let is_clipboard_entry = selected_detail.is_some_and(|item| {
        item.common.id.starts_with("sc:")
            || item.common.id.starts_with("clip")
            || item.common.id.starts_with("clipboard:")
    });
    if is_clipboard_entry {
        if let Some(code) = nodes.iter().find_map(|node| match &node.component {
            Component::CodeBlock(code) if !code.code.trim().is_empty() => Some(code),
            _ => None,
        }) {
            return Some(code.code.trim().to_owned());
        }
        if let Some(stream) = nodes.iter().find_map(|node| match &node.component {
            Component::Stream(stream) => {
                let joined = stream.lines.join("\n");
                (!joined.trim().is_empty()).then_some(joined)
            }
            _ => None,
        }) {
            return Some(stream.trim().to_owned());
        }
    }

    // 4. Selected item primary content.
    if let Some(detail) = selected_detail {
        if let Some(desc) = detail
            .common
            .description
            .as_deref()
            .map(str::trim)
            .filter(|d| !d.is_empty() && d.chars().count() > detail.title.chars().count())
        {
            return Some(desc.to_owned());
        }
        let title = detail.title.trim();
        if !title.is_empty() {
            return Some(title.to_owned());
        }
        if let Some(subtitle) = detail
            .subtitle
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(subtitle.to_owned());
        }
    }

    selected_title
        .map(str::trim)
        .filter(|title| !title.is_empty())
        .map(str::to_owned)
}

/// Extracts the calculator's raw input expression for `⌘⌥L` Large Type
/// (instead of the evaluated result), falling back to [`extract_large_type_text`]
/// when the active snapshot is not a calculator entry.
#[must_use]
pub fn extract_large_type_raw_expression(snapshot: &UiStateSnapshot) -> Option<String> {
    let mut nodes = Vec::new();
    collect_nodes(&snapshot.root, &mut nodes);

    let list = nodes
        .iter()
        .find_map(|node| match &node.component {
            Component::List(list) if list.common.id == "results" => Some(list),
            _ => None,
        })
        .or_else(|| {
            nodes.iter().find_map(|node| match &node.component {
                Component::List(list) if list.common.id != "buttons" => Some(list),
                _ => None,
            })
        });
    let list_items: Vec<&ListItem> = nodes
        .iter()
        .filter_map(|node| match &node.component {
            Component::ListItem(item) => Some(item),
            _ => None,
        })
        .collect();

    let (selected_index, selected_detail) = if let Some(list) = list
        && !list.items.is_empty()
    {
        let idx = list.selected_index.min(list.items.len() - 1);
        let title = list.items[idx].as_str();
        let detail = list_items
            .get(idx)
            .copied()
            .filter(|item| item.title == title)
            .or_else(|| list_items.iter().copied().find(|item| item.title == title));
        (idx, detail)
    } else {
        (0, None)
    };

    let is_calc = is_calculator_primary_row(
        snapshot,
        selected_index,
        selected_detail.map(|item| item.common.id.as_str()),
    );
    if is_calc {
        let query = effective_search_query(snapshot).trim();
        if !query.is_empty() {
            return Some(query.to_owned());
        }
        if let Some(subtitle) = selected_detail.and_then(|item| item.subtitle.as_deref())
            && let Some((_, expr)) = subtitle.split_once("表达式 ")
        {
            let trimmed = expr.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
        if let Some(code) = nodes.iter().find_map(|node| match &node.component {
            Component::CodeBlock(code) if !code.code.trim().is_empty() => Some(code.code.as_str()),
            _ => None,
        }) && let Some((lhs, _)) = code.split_once('=')
        {
            let trimmed = lhs.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }

    extract_large_type_text(snapshot)
}

/// Computes the centered screen frame and adaptive font size for `text` on
/// `screen`.
#[must_use]
pub fn compute_large_type_layout(text: &str, screen: ScreenRect) -> LargeTypeLayout {
    let display_text = sanitize_large_type_text(text, MAX_LARGE_TYPE_CHARS);
    let max_panel_w = (screen.width * 0.82)
        .min(MAX_PANEL_WIDTH_CAP)
        .max(MIN_PANEL_WIDTH.min(screen.width));
    let max_panel_h = (screen.height * 0.72)
        .min(MAX_PANEL_HEIGHT_CAP)
        .max(MIN_PANEL_HEIGHT.min(screen.height));
    let max_text_w = (max_panel_w - HORIZONTAL_PADDING * 2.0).max(120.0);
    let max_text_h = (max_panel_h - VERTICAL_PADDING * 2.0 - FOOTER_HINT_HEIGHT).max(60.0);

    let mut chosen_font = MIN_FONT_SIZE;
    let mut chosen_lines = estimate_wrapped_lines(&display_text, MIN_FONT_SIZE, max_text_w);
    let mut chosen_max_line_w = max_line_em_width(&display_text) * MIN_FONT_SIZE;

    let mut candidate = MAX_FONT_SIZE;
    while candidate >= MIN_FONT_SIZE {
        let lines = estimate_wrapped_lines(&display_text, candidate, max_text_w);
        let line_height = candidate * 1.28;
        let needed_h = (lines as f64) * line_height;
        if needed_h <= max_text_h {
            chosen_font = candidate;
            chosen_lines = lines;
            chosen_max_line_w = max_line_em_width(&display_text) * candidate;
            break;
        }
        candidate -= 4.0;
    }

    let content_w = chosen_max_line_w.min(max_text_w);
    let panel_w =
        (content_w + HORIZONTAL_PADDING * 2.0).clamp(MIN_PANEL_WIDTH.min(max_panel_w), max_panel_w);
    let needed_h = (chosen_lines as f64) * (chosen_font * 1.28);
    let panel_h = (needed_h + VERTICAL_PADDING * 2.0 + FOOTER_HINT_HEIGHT)
        .clamp(MIN_PANEL_HEIGHT.min(max_panel_h), max_panel_h);

    let origin_x = screen.x + ((screen.width - panel_w) / 2.0).max(0.0);
    let origin_y = screen.y + ((screen.height - panel_h) / 2.0).max(0.0);

    LargeTypeLayout {
        frame: ScreenRect::new(origin_x, origin_y, panel_w, panel_h),
        text_inset_x: HORIZONTAL_PADDING,
        text_inset_y: VERTICAL_PADDING + FOOTER_HINT_HEIGHT,
        font_size: chosen_font,
        display_text,
        line_count: chosen_lines,
    }
}

fn sanitize_large_type_text(text: &str, max_chars: usize) -> String {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let count = trimmed.chars().count();
    if count <= max_chars {
        return trimmed.to_owned();
    }
    let keep = max_chars.saturating_sub(1);
    let mut out: String = trimmed.chars().take(keep).collect();
    out.push('…');
    out
}

fn char_em_width(ch: char) -> f64 {
    if ch.is_ascii() {
        match ch {
            'i' | 'l' | 'I' | '.' | ',' | ':' | ';' | '!' | '|' | '\'' => 0.34,
            'm' | 'w' | 'M' | 'W' => 0.82,
            _ => 0.58,
        }
    } else {
        1.02
    }
}

fn max_line_em_width(text: &str) -> f64 {
    text.lines()
        .map(|line| line.chars().map(char_em_width).sum::<f64>())
        .fold(1.0_f64, f64::max)
}

fn estimate_wrapped_lines(text: &str, font_size: f64, max_width: f64) -> usize {
    if text.is_empty() {
        return 1;
    }
    let max_em = (max_width / font_size.max(1.0)).max(1.0);
    let mut total = 0usize;
    for line in text.lines() {
        let em: f64 = line.chars().map(char_em_width).sum();
        let wrapped = (em / max_em).ceil().max(1.0) as usize;
        total = total.saturating_add(wrapped);
    }
    total.max(1)
}

fn collect_nodes<'a>(node: &'a SemanticNode, out: &mut Vec<&'a SemanticNode>) {
    out.push(node);
    for child in &node.children {
        collect_nodes(child, out);
    }
}

#[cfg(target_os = "macos")]
pub(crate) mod native {
    #![allow(deprecated)]

    use std::cell::RefCell;
    use std::ptr::{NonNull, null_mut};
    use std::rc::Rc;

    use block2::RcBlock;
    use objc2::rc::Retained;
    use objc2::runtime::AnyObject;
    use objc2::{MainThreadMarker, MainThreadOnly};
    use objc2_app_kit::{
        NSAccessibility, NSAppearance, NSAppearanceCustomization, NSAppearanceNameDarkAqua,
        NSBackingStoreType, NSColor, NSEvent, NSEventMask, NSEventType, NSFont, NSFontWeightBold,
        NSLineBreakMode, NSPanel, NSScreen, NSTextAlignment, NSTextField, NSWindow,
        NSWindowCollectionBehavior, NSWindowStyleMask,
    };
    use objc2_foundation::{NSPoint, NSRect, NSSize, NSString};

    use crate::events::modifiers_from_flags;
    use crate::large_type::{
        CORNER_RADIUS, FOOTER_HINT_HEIGHT, LARGE_TYPE_WINDOW_LEVEL, LargeTypeKeyAction,
        classify_large_type_key_event, compute_large_type_layout,
    };
    use crate::layout::{ScreenPoint, ScreenRect, select_screen_for_cursor};
    use crate::render_helpers::{color, label, style_view, write_string_to_pasteboard};
    use crate::theme::RgbColor;

    /// Live macOS `NSPanel` overlay for Alfred-style `⌘L` / `⌘⌥L` Large Type.
    pub(crate) struct LargeTypeOverlay {
        panel: Retained<NSPanel>,
        monitor: Option<Retained<AnyObject>>,
    }

    impl LargeTypeOverlay {
        /// Shows a soft obsidian rounded Large Type overlay centered on the
        /// display containing the current mouse cursor.
        ///
        /// Pressing `⌘C` copies the Large Type text to the pasteboard, closes
        /// Large Type, and invokes `on_copy_and_hide` (which hides the main
        /// panel and restores previous-app focus). Any other key press or mouse
        /// click dismisses the overlay and invokes `on_dismiss`.
        pub(crate) fn show(
            text: &str,
            on_dismiss: Rc<dyn Fn()>,
            on_copy_and_hide: Rc<dyn Fn()>,
            mtm: MainThreadMarker,
        ) -> Option<Self> {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return None;
            }
            let screen = active_cursor_screen_rect(mtm);
            let layout = compute_large_type_layout(trimmed, screen);

            let panel = NSPanel::initWithContentRect_styleMask_backing_defer(
                NSPanel::alloc(mtm),
                NSRect::new(
                    NSPoint::new(layout.frame.x, layout.frame.y),
                    NSSize::new(layout.frame.width, layout.frame.height),
                ),
                NSWindowStyleMask::Borderless | NSWindowStyleMask::NonactivatingPanel,
                NSBackingStoreType::Buffered,
                false,
            );
            panel.setFloatingPanel(true);
            panel.setLevel(LARGE_TYPE_WINDOW_LEVEL);
            panel.setHasShadow(true);
            panel.setOpaque(false);
            panel.setBackgroundColor(Some(&NSColor::clearColor()));
            panel.setCollectionBehavior(
                NSWindowCollectionBehavior::CanJoinAllSpaces
                    | NSWindowCollectionBehavior::FullScreenAuxiliary
                    | NSWindowCollectionBehavior::Transient
                    | NSWindowCollectionBehavior::IgnoresCycle,
            );
            // SAFETY: `NSAppearanceNameDarkAqua` is a static AppKit appearance name.
            if let Some(dark) = unsafe { NSAppearance::appearanceNamed(NSAppearanceNameDarkAqua) } {
                panel.setAppearance(Some(&dark));
            }

            let content = panel.contentView()?;
            let bg = RgbColor::rgba(17, 20, 26, 240);
            let border = RgbColor::rgba(255, 255, 255, 42);
            style_view(&content, bg, border, CORNER_RADIUS, true);
            content.setAccessibilityLabel(Some(&NSString::from_str("Large Type 大字浮层")));

            let text_w = (layout.frame.width - layout.text_inset_x * 2.0).max(80.0);
            let text_h = (layout.frame.height - layout.text_inset_y - 24.0).max(40.0);
            let field = NSTextField::wrappingLabelWithString(
                &NSString::from_str(&layout.display_text),
                mtm,
            );
            field.setFrame(NSRect::new(
                NSPoint::new(layout.text_inset_x, FOOTER_HINT_HEIGHT + 18.0),
                NSSize::new(text_w, text_h),
            ));
            field.setAlignment(NSTextAlignment::Center);
            field.setUsesSingleLineMode(false);
            field.setLineBreakMode(NSLineBreakMode::ByWordWrapping);
            field.setTextColor(Some(&color(RgbColor::rgb(248, 250, 252))));
            // SAFETY: `NSFontWeightBold` is a static AppKit font weight constant.
            let weight = unsafe { NSFontWeightBold };
            field.setFont(Some(&NSFont::systemFontOfSize_weight(
                layout.font_size,
                weight,
            )));
            field.setAccessibilityLabel(Some(&NSString::from_str(&layout.display_text)));
            content.addSubview(&field);

            let hint = label(
                "按 ⌘C 复制并隐藏 · 按 Esc、任意键或点击关闭",
                NSRect::new(
                    NSPoint::new(layout.text_inset_x, 12.0),
                    NSSize::new(text_w, 16.0),
                ),
                11.5,
                RgbColor::rgba(148, 163, 184, 215),
                "关闭提示",
                mtm,
            );
            hint.setAlignment(NSTextAlignment::Center);
            content.addSubview(&hint);

            let dismiss_cb = Rc::clone(&on_dismiss);
            let copy_hide_cb = Rc::clone(&on_copy_and_hide);
            let copy_payload = trimmed.to_owned();
            let mask =
                NSEventMask::KeyDown | NSEventMask::LeftMouseDown | NSEventMask::RightMouseDown;
            let block = RcBlock::new(move |event_ptr: NonNull<NSEvent>| -> *mut NSEvent {
                // SAFETY: AppKit supplies a live event pointer for the callback duration.
                let event = unsafe { event_ptr.as_ref() };
                if event.r#type() == NSEventType::KeyDown {
                    let mods = modifiers_from_flags(event.modifierFlags());
                    if classify_large_type_key_event(event.keyCode(), mods)
                        == LargeTypeKeyAction::CopyAndHidePanel
                    {
                        let _ = write_string_to_pasteboard(&copy_payload);
                        copy_hide_cb();
                        return null_mut();
                    }
                }
                dismiss_cb();
                null_mut()
            });
            let monitor =
                unsafe { NSEvent::addLocalMonitorForEventsMatchingMask_handler(mask, &block) };

            panel.orderFrontRegardless();
            panel.displayIfNeeded();

            Some(Self { panel, monitor })
        }

        pub(crate) fn close(&mut self) {
            if let Some(token) = self.monitor.take() {
                // SAFETY: `token` was returned by AppKit `addLocalMonitorForEventsMatchingMask_handler`.
                unsafe { NSEvent::removeMonitor(&token) };
            }
            self.panel.orderOut(None);
        }
    }

    impl Drop for LargeTypeOverlay {
        fn drop(&mut self) {
            self.close();
        }
    }

    /// Holds an optional active [`LargeTypeOverlay`] inside `RenderState` with
    /// safe deferred teardown on the main queue (preventing re-entrant borrow
    /// inside an AppKit event monitor callback).
    #[derive(Default)]
    pub(crate) struct LargeTypeSlot {
        active: Rc<RefCell<Option<LargeTypeOverlay>>>,
    }

    impl LargeTypeSlot {
        pub(crate) fn new() -> Self {
            Self {
                active: Rc::new(RefCell::new(None)),
            }
        }

        pub(crate) fn is_visible(&self) -> bool {
            self.active.borrow().is_some()
        }

        pub(crate) fn dismiss(&self) {
            if let Some(mut overlay) = self.active.borrow_mut().take() {
                overlay.close();
                crate::diag_trace::large_type_hide();
            }
        }

        pub(crate) fn show(
            &self,
            text: &str,
            restore_window: Option<Retained<NSWindow>>,
            restore_search: Option<Retained<NSTextField>>,
            on_hide_panel: Rc<dyn Fn()>,
            mtm: MainThreadMarker,
        ) {
            self.dismiss();
            let slot = Rc::clone(&self.active);
            let on_dismiss: Rc<dyn Fn()> = Rc::new(move || {
                if let Some(mut overlay) = slot.borrow_mut().take() {
                    overlay.close();
                    crate::diag_trace::large_type_hide();
                }
                if let Some(window) = &restore_window
                    && window.isVisible()
                {
                    window.makeKeyAndOrderFront(None);
                    if let Some(search) = &restore_search {
                        window.makeFirstResponder(Some(search));
                    }
                }
            });
            let slot_copy = Rc::clone(&self.active);
            let on_copy_and_hide: Rc<dyn Fn()> = Rc::new(move || {
                if let Some(mut overlay) = slot_copy.borrow_mut().take() {
                    overlay.close();
                    crate::diag_trace::large_type_hide();
                }
                on_hide_panel();
            });
            let overlay = LargeTypeOverlay::show(text, on_dismiss, on_copy_and_hide, mtm);
            if overlay.is_some() {
                crate::diag_trace::large_type_show(text.trim().chars().count());
            }
            *self.active.borrow_mut() = overlay;
        }
    }

    fn active_cursor_screen_rect(mtm: MainThreadMarker) -> ScreenRect {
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
        if let Some(idx) = select_screen_for_cursor(&frames, ScreenPoint::new(cursor.x, cursor.y))
            && let Some(visible) = visible_frames.get(idx).copied()
        {
            return visible;
        }
        visible_frames
            .first()
            .copied()
            .unwrap_or_else(|| ScreenRect::new(0.0, 0.0, 1440.0, 900.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sparkflow_ui_protocol::{
        CodeBlock, KeyboardState, List, Metric, Notice, NoticeTone, PrimitiveCommon, UiCapabilities,
    };

    #[test]
    fn adaptive_font_scales_smoothly_from_short_result_to_long_clipboard_text() {
        let screen = ScreenRect::new(0.0, 0.0, 1920.0, 1080.0);

        let short = compute_large_type_layout("3,072", screen);
        assert!(
            short.font_size >= 72.0,
            "short calc result should use huge font, got {}",
            short.font_size
        );
        assert_eq!(short.display_text, "3,072");
        assert!(short.frame.x > 0.0 && short.frame.y > 0.0);
        assert!(short.frame.x + short.frame.width <= screen.width);
        assert!(short.frame.y + short.frame.height <= screen.height);

        let long_paragraph =
            "Sparkflow 本地优先工作流启动器，支持毫秒级模糊检索与离线大字预览。".repeat(25);
        let long = compute_large_type_layout(&long_paragraph, screen);
        assert!(
            long.font_size < short.font_size,
            "long paragraph ({}) must scale below short text ({})",
            long.font_size,
            short.font_size
        );
        assert!(long.font_size >= MIN_FONT_SIZE);
        assert!(long.frame.width <= screen.width * 0.82 + 1.0);
        assert!(long.frame.height <= screen.height * 0.72 + 1.0);
    }

    #[test]
    fn multi_monitor_centering_and_cjk_truncation_stay_within_bounds() {
        let secondary = ScreenRect::new(1920.0, 120.0, 1440.0, 900.0);
        let huge_cjk = "中文大字预览".repeat(500);
        let layout = compute_large_type_layout(&huge_cjk, secondary);

        assert!(layout.display_text.ends_with('…'));
        assert!(layout.display_text.chars().count() <= MAX_LARGE_TYPE_CHARS);
        assert!(layout.frame.x >= secondary.x);
        assert!(layout.frame.y >= secondary.y);
        assert!(layout.frame.x + layout.frame.width <= secondary.x + secondary.width + 1e-6);
        assert!(layout.frame.y + layout.frame.height <= secondary.y + secondary.height + 1e-6);
        let center_x = layout.frame.x + layout.frame.width / 2.0;
        let expected_cx = secondary.x + secondary.width / 2.0;
        assert!((center_x - expected_cx).abs() < 1.0);
    }

    #[test]
    fn extract_large_type_text_handles_overlay_calc_clipboard_and_list_items() {
        // 1. Explicit largetype-overlay notice wins.
        let overlay_snap = UiStateSnapshot {
            protocol_version: 1,
            sequence: 1,
            keyboard: KeyboardState::new(KeyboardMode::List, 1, 0),
            capabilities: UiCapabilities::default(),
            root: SemanticNode::new(
                "root",
                "Root",
                Component::Notice(Notice {
                    common: PrimitiveCommon::new(LARGETYPE_OVERLAY_NODE_ID, "Large Type"),
                    tone: NoticeTone::Info,
                    title: "Large Type".into(),
                    body: "Plugin Custom Banner".into(),
                }),
            ),
            execution: None,
        };
        assert_eq!(
            extract_large_type_text(&overlay_snap).as_deref(),
            Some("Plugin Custom Banner")
        );

        // 2. Calculator metric with unit wins in calc mode.
        let calc_snap = UiStateSnapshot {
            protocol_version: 1,
            sequence: 2,
            keyboard: KeyboardState::new(KeyboardMode::List, 1, 0),
            capabilities: UiCapabilities::default(),
            root: SemanticNode::new(
                "root",
                "Root",
                Component::Metric(Metric {
                    common: PrimitiveCommon::new("calc", "计算结果"),
                    label: "计算结果".into(),
                    value: "3,072".into(),
                    unit: Some("bytes".into()),
                    trend: None,
                }),
            ),
            execution: None,
        };
        assert_eq!(
            extract_large_type_text(&calc_snap).as_deref(),
            Some("3,072 bytes")
        );

        // 3. Smart Clipboard entry prefers full CodeBlock body over truncated row title.
        let clip_snap = UiStateSnapshot {
            protocol_version: 1,
            sequence: 3,
            keyboard: KeyboardState::new(KeyboardMode::List, 1, 0),
            capabilities: UiCapabilities::default(),
            root: SemanticNode::new(
                "results",
                "Clipboard",
                Component::List(List {
                    common: PrimitiveCommon::new("results", "Clipboard"),
                    items: vec!["First line…".into()],
                    selected_index: 0,
                    empty_label: String::new(),
                }),
            )
            .with_children(vec![
                SemanticNode::new(
                    "sc:clip-1",
                    "First line…",
                    Component::ListItem(ListItem {
                        common: PrimitiveCommon::new("sc:clip-1", "First line…"),
                        title: "First line…".into(),
                        subtitle: Some("Notes · 1m ago".into()),
                        status: None,
                    }),
                ),
                SemanticNode::new(
                    "clip-body",
                    "剪贴板全文",
                    Component::CodeBlock(CodeBlock {
                        common: PrimitiveCommon::new("clip-body", "剪贴板全文"),
                        language: "text".into(),
                        code: "First line\nSecond full clipboard line".into(),
                        line_numbers: false,
                    }),
                ),
            ]),
            execution: None,
        };
        assert_eq!(
            extract_large_type_text(&clip_snap).as_deref(),
            Some("First line\nSecond full clipboard line")
        );

        // 4. Empty list returns None.
        let empty_snap = UiStateSnapshot {
            protocol_version: 1,
            sequence: 4,
            keyboard: KeyboardState::new(KeyboardMode::List, 0, 0),
            capabilities: UiCapabilities::default(),
            root: SemanticNode::new(
                "results",
                "Empty",
                Component::List(List {
                    common: PrimitiveCommon::new("results", "Empty"),
                    items: Vec::new(),
                    selected_index: 0,
                    empty_label: "空".into(),
                }),
            ),
            execution: None,
        };
        assert_eq!(extract_large_type_text(&empty_snap), None);
    }

    #[test]
    fn large_type_constants_cmd_opt_l_raw_expression_and_cmd_c_hide_match_alfred6_spec() {
        assert_eq!(CORNER_RADIUS, 25.0);
        assert_eq!(HORIZONTAL_PADDING, 40.0);
        assert_eq!(VERTICAL_PADDING, 40.0);
        assert_eq!(LARGE_TYPE_WINDOW_LEVEL, 102);

        // ⌘C copies and hides main panel; other keys dismiss Large Type only.
        assert_eq!(
            classify_large_type_key_event(KEY_CODE_C, KeyModifiers::command()),
            LargeTypeKeyAction::CopyAndHidePanel
        );
        assert_eq!(
            classify_large_type_key_event(KEY_CODE_C, KeyModifiers::none()),
            LargeTypeKeyAction::DismissOnly
        );
        assert_eq!(
            classify_large_type_key_event(crate::shortcuts::KEY_CODE_ESCAPE, KeyModifiers::none()),
            LargeTypeKeyAction::DismissOnly
        );

        // Calculator snapshot: ⌘L shows result ("3,072"), ⌘⌥L shows raw expression ("128*24").
        let mut keyboard = KeyboardState::new(KeyboardMode::List, 1, 0);
        keyboard.search_query = "128*24".into();
        let calc_snap = UiStateSnapshot {
            protocol_version: 1,
            sequence: 5,
            keyboard,
            capabilities: UiCapabilities::default(),
            root: SemanticNode::new(
                "root",
                "Root",
                Component::List(List {
                    common: PrimitiveCommon::new("results", "Results"),
                    items: vec!["= 3,072".into()],
                    selected_index: 0,
                    empty_label: String::new(),
                }),
            )
            .with_children(vec![
                SemanticNode::new(
                    "calc:3,072",
                    "= 3,072",
                    Component::ListItem(ListItem {
                        common: PrimitiveCommon::new("calc:3,072", "= 3,072"),
                        title: "= 3,072".into(),
                        subtitle: Some("按 Enter 复制结果 · 表达式 128*24".into()),
                        status: Some("calculator".into()),
                    }),
                ),
                SemanticNode::new(
                    "metric",
                    "计算器",
                    Component::Metric(Metric {
                        common: PrimitiveCommon::new("metric", "计算器"),
                        label: "计算器".into(),
                        value: "3,072".into(),
                        unit: None,
                        trend: None,
                    }),
                ),
            ]),
            execution: None,
        };
        assert_eq!(
            extract_large_type_text(&calc_snap).as_deref(),
            Some("3,072")
        );
        assert_eq!(
            extract_large_type_raw_expression(&calc_snap).as_deref(),
            Some("128*24")
        );

        // Fallback to subtitle "表达式 <expr>" when search_query is empty.
        let mut no_query_calc = calc_snap.clone();
        no_query_calc.keyboard.search_query.clear();
        assert_eq!(
            extract_large_type_raw_expression(&no_query_calc).as_deref(),
            Some("128*24")
        );
    }
}
