//! AppKit compact search header chrome, monochrome Sparkflow geometric mark,
//! Alfred 6 single-column dynamic result list, scroll thumb, and compact footer.
#![allow(deprecated)]

use objc2::rc::Retained;
use objc2::{MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{
    NSAccessibility, NSFont, NSFontWeightMedium, NSFontWeightRegular, NSImage, NSImageScaling,
    NSImageView, NSLineBreakMode, NSTextAlignment, NSView, NSVisualEffectMaterial, NSWindow,
};
use objc2_foundation::{NSPoint, NSRect, NSSize, NSString};
use sparkflow_ui_protocol::{Component, ListItem, UiStateSnapshot};

use crate::appkit::RenderState;
use crate::asset_loader::RedrawCallback;
use crate::buffer_strip::{buffer_strip_height_for_items, extract_file_buffer_items};
use crate::layout::{PanelLayout, ScreenRect, ViewportWindow};
use crate::modifier_preview::resolve_held_modifier_subtitle;
use crate::presentation::{
    COMPACT_BRAND_MARK_SIZE, COMPACT_FOOTER_HEIGHT, COMPACT_LIST_HEADER_HEIGHT,
    COMPACT_LIST_VERTICAL_PADDING, COMPACT_MAX_VISIBLE_ROWS, COMPACT_ROW_HEIGHT,
    COMPACT_SEARCH_WELL_HEIGHT, COMPACT_SEARCH_WELL_MARGIN, COMPACT_WIDTH, PanelDimensions,
    PanelPresentationMode, anchor_top_y_for_screen, anchored_panel_frame_with_buffer,
    classify_presentation_mode, compute_scrollbar_thumb, dimensions_for_mode,
    ensure_hit_test_alpha, is_calculator_primary_row, snapshot_result_count,
};
use crate::render_helpers::{
    collect_components, color, cursor_visible_screen_rect, find_left_list, label, label_styled,
    style_search_bg, style_view, transparent_button,
};
use crate::smart_controls::{SearchRowLayout, looks_like_path_text};
use crate::theme::{PlainSurfaceTheme, RgbColor};

const COMPACT_ROW_INSET_X: f64 = 10.0;
const COMPACT_ICON_SIZE: f64 = 40.0;
const COMPACT_ICON_X: f64 = 20.0;
const COMPACT_TEXT_X: f64 = 72.0;
const COMPACT_SEARCH_FONT_SIZE: f64 = 26.0;
/// AppKit `NSFontWeightLight` numeric value (`-0.4`).
const COMPACT_SEARCH_FONT_WEIGHT_LIGHT: f64 = -0.4;
const CALC_TAG_TEXT: &str = "Enter 复制 · ⌘L 大字";

/// Builds the restrained `32×32` monochrome Sparkflow geometric mark placed on
/// the right side of the compact search bar (echoing Alfred's right-side mark).
pub(crate) fn build_brand_mark(
    content: &NSView,
    theme: PlainSurfaceTheme,
    mtm: MainThreadMarker,
) -> (Retained<NSView>, Option<Retained<NSImageView>>) {
    let badge = NSView::initWithFrame(
        NSView::alloc(mtm),
        NSRect::new(
            NSPoint::new(0.0, 0.0),
            NSSize::new(COMPACT_BRAND_MARK_SIZE, COMPACT_BRAND_MARK_SIZE),
        ),
    );
    badge.setAccessibilityLabel(Some(&NSString::from_str("Sparkflow 标识")));

    let symbol = NSImage::imageWithSystemSymbolName_accessibilityDescription(
        &NSString::from_str("sparkle"),
        Some(&NSString::from_str("Sparkflow")),
    )
    .or_else(|| {
        NSImage::imageWithSystemSymbolName_accessibilityDescription(
            &NSString::from_str("bolt.horizontal.fill"),
            Some(&NSString::from_str("Sparkflow")),
        )
    });

    let icon_view = symbol.map(|image| {
        let icon = NSImageView::initWithFrame(
            NSImageView::alloc(mtm),
            NSRect::new(NSPoint::new(7.0, 7.0), NSSize::new(18.0, 18.0)),
        );
        icon.setImage(Some(&image));
        icon.setImageScaling(NSImageScaling::ScaleProportionallyUpOrDown);
        icon.setAccessibilityLabel(Some(&NSString::from_str("Sparkflow 几何标志")));
        badge.addSubview(&icon);
        icon
    });

    style_brand_mark(&badge, icon_view.as_deref(), theme);
    content.addSubview(&badge);
    (badge, icon_view)
}

/// Restyles the monochrome Sparkflow geometric mark when theme polarity changes.
pub(crate) fn style_brand_mark(
    badge: &NSView,
    icon: Option<&NSImageView>,
    theme: PlainSurfaceTheme,
) {
    let (fill, border, tint) = if theme.is_dark() {
        (
            RgbColor::rgba(255, 255, 255, 0x10),
            RgbColor::rgba(255, 255, 255, 0x1A),
            RgbColor::rgba(241, 245, 249, 0xB8),
        )
    } else {
        (
            RgbColor::rgba(15, 23, 42, 0x08),
            RgbColor::rgba(15, 23, 42, 0x12),
            RgbColor::rgba(51, 65, 85, 0xC4),
        )
    };
    style_view(badge, fill, border, 8.0, false);
    if let Some(icon_view) = icon {
        icon_view.setContentTintColor(Some(&color(tint)));
    }
}

/// Styles the centered `52pt` rounded input well inside `CompactBar` and
/// `CompactList` (`#00000033` dark / `#00000010` light, `10pt` radius, no heavy
/// outer border, and zero macOS system blue focus ring).
pub(crate) fn style_compact_search_bg(view: &NSView, theme: PlainSurfaceTheme, focused: bool) {
    view.setWantsLayer(true);
    if let Some(layer) = view.layer() {
        let (fill, border) = if theme.is_dark() {
            let fill = RgbColor::rgba(0, 0, 0, 0x33);
            let border = if focused {
                RgbColor::rgba(255, 255, 255, 0x18)
            } else {
                RgbColor::rgba(255, 255, 255, 0x0C)
            };
            (fill, border)
        } else {
            let fill = RgbColor::rgba(0, 0, 0, 0x10);
            let border = if focused {
                RgbColor::rgba(0, 0, 0, 0x14)
            } else {
                RgbColor::rgba(0, 0, 0, 0x08)
            };
            (fill, border)
        };
        layer.setBackgroundColor(Some(&color(fill).CGColor()));
        layer.setCornerRadius(10.0);
        layer.setBorderWidth(0.5);
        layer.setBorderColor(Some(&color(border).CGColor()));
    }
}

/// Applies the main panel translucent vibrancy or opaque offscreen surface for
/// the active presentation mode, corner radius, and upward `buffer_height`.
///
/// Enforces `alpha >= 0.01` ([`ensure_hit_test_alpha`]) on translucent frosted-
/// glass backing layers to prevent macOS click-through and window shadow loss.
pub(crate) fn style_panel_surface_for_mode(
    state: &RenderState,
    mode: PanelPresentationMode,
    dims: PanelDimensions,
    buffer_height: f64,
    theme: PlainSurfaceTheme,
) {
    let radius = dims.corner_radius;
    let total_height = dims.height + buffer_height.max(0.0);
    if let Some(effect) = &state.effect_view {
        effect.setFrame(NSRect::new(
            NSPoint::new(0.0, 0.0),
            NSSize::new(dims.width, total_height),
        ));
        effect.setMaterial(if theme.is_dark() {
            NSVisualEffectMaterial::HUDWindow
        } else {
            NSVisualEffectMaterial::Popover
        });
        if let Some(layer) = effect.layer() {
            layer.setCornerRadius(radius);
            layer.setMasksToBounds(true);
        }
    }

    if let Some(backdrop) = &state.surface_backdrop {
        backdrop.setFrame(NSRect::new(
            NSPoint::new(0.0, 0.0),
            NSSize::new(dims.width, total_height),
        ));
        let tint = ensure_hit_test_alpha(match (mode.is_compact(), theme.is_dark()) {
            // Alfred 6 dark vibrancy: HUDWindow + subtle `#00000033` tint.
            (true, true) => RgbColor::rgba(0, 0, 0, 0x33),
            // Alfred 6 light vibrancy: translucent Popover glass.
            (true, false) => RgbColor::rgba(
                theme.surface.red,
                theme.surface.green,
                theme.surface.blue,
                0xB4,
            ),
            (false, true) => RgbColor::rgba(
                theme.surface.red,
                theme.surface.green,
                theme.surface.blue,
                0xCC,
            ),
            (false, false) => RgbColor::rgba(
                theme.surface.red,
                theme.surface.green,
                theme.surface.blue,
                0xDC,
            ),
        });
        style_view(
            &state.content,
            ensure_hit_test_alpha(RgbColor::rgba(0, 0, 0, 0)),
            theme.border,
            radius,
            true,
        );
        style_view(backdrop, tint, theme.border, radius, false);
        if let Some(layer) = backdrop.layer() {
            layer.setMasksToBounds(true);
        }
    } else {
        style_view(&state.content, theme.surface, theme.border, radius, true);
    }
    if let Some(layer) = state.content.layer() {
        layer.setMasksToBounds(true);
    }
}

/// Applies container visibility, subview geometry, and search typography for
/// the active [`PanelPresentationMode`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_presentation_chrome(
    state: &RenderState,
    mode: PanelPresentationMode,
    dims: PanelDimensions,
    buffer_height: f64,
    row_layout: &SearchRowLayout,
    theme: PlainSurfaceTheme,
    focused: bool,
) {
    style_panel_surface_for_mode(state, mode, dims, buffer_height, theme);

    // SAFETY: `NSFontWeightRegular` is a static AppKit font weight constant.
    let regular_weight = unsafe { NSFontWeightRegular };

    if mode.is_compact() {
        // Search well stays locked 10pt below the window top across CompactBar and CompactList.
        let well_y = dims.height - COMPACT_SEARCH_WELL_MARGIN - COMPACT_SEARCH_WELL_HEIGHT;
        let well_w = dims.width - COMPACT_SEARCH_WELL_MARGIN * 2.0;
        state.search_bg.setFrame(NSRect::new(
            NSPoint::new(COMPACT_SEARCH_WELL_MARGIN, well_y),
            NSSize::new(well_w, COMPACT_SEARCH_WELL_HEIGHT),
        ));
        style_compact_search_bg(&state.search_bg, theme, focused);

        if let Some(icon) = &state.search_icon {
            icon.setFrame(NSRect::new(
                NSPoint::new(24.0, well_y + (COMPACT_SEARCH_WELL_HEIGHT - 20.0) / 2.0),
                NSSize::new(20.0, 20.0),
            ));
        }

        let mark_x = dims.width - COMPACT_SEARCH_WELL_MARGIN - 10.0 - COMPACT_BRAND_MARK_SIZE;
        let mark_y = well_y + (COMPACT_SEARCH_WELL_HEIGHT - COMPACT_BRAND_MARK_SIZE) / 2.0;
        state.brand_mark.setFrame(NSRect::new(
            NSPoint::new(mark_x, mark_y),
            NSSize::new(COMPACT_BRAND_MARK_SIZE, COMPACT_BRAND_MARK_SIZE),
        ));
        state.brand_mark.setHidden(false);
        style_brand_mark(&state.brand_mark, state.brand_mark_icon.as_deref(), theme);

        let search_x = 54.0;
        let search_w = (mark_x - search_x - 12.0).max(200.0);
        let search_h = 34.0;
        let search_y = well_y + (COMPACT_SEARCH_WELL_HEIGHT - search_h) / 2.0;
        let next_frame = (search_x, search_y, search_w, search_h);
        if state.applied_search_frame.get() != Some(next_frame) {
            state.search.setFrame(NSRect::new(
                NSPoint::new(search_x, search_y),
                NSSize::new(search_w, search_h),
            ));
            state.applied_search_frame.set(Some(next_frame));
        }
        state.search.setFont(Some(&NSFont::systemFontOfSize_weight(
            COMPACT_SEARCH_FONT_SIZE,
            COMPACT_SEARCH_FONT_WEIGHT_LIGHT,
        )));
        state.hint.setHidden(true);
        state.search_controls.setHidden(true);
        state.left.setHidden(true);
        state.right.setHidden(true);
        state.divider.setHidden(true);
        state.compact_separator.setHidden(true);

        if mode == PanelPresentationMode::CompactBar {
            state.compact_list.setHidden(true);
            state.footer.setHidden(true);
        } else {
            let list_h = (dims.height - COMPACT_LIST_HEADER_HEIGHT - COMPACT_FOOTER_HEIGHT)
                .max(COMPACT_ROW_HEIGHT);
            state.compact_list.setFrame(NSRect::new(
                NSPoint::new(0.0, COMPACT_FOOTER_HEIGHT),
                NSSize::new(dims.width, list_h),
            ));
            state.compact_list.setHidden(false);

            state.footer.setFrame(NSRect::new(
                NSPoint::new(0.0, 0.0),
                NSSize::new(dims.width, COMPACT_FOOTER_HEIGHT),
            ));
            state.footer.setHidden(false);
        }
    } else {
        let plain = PanelLayout::plain_surface();
        state.search_bg.setFrame(NSRect::new(
            NSPoint::new(16.0, plain.height - 54.0),
            NSSize::new(plain.left_width - 32.0, 38.0),
        ));
        style_search_bg(&state.search_bg, theme, focused);

        if let Some(icon) = &state.search_icon {
            icon.setFrame(NSRect::new(
                NSPoint::new(22.0, plain.height - 43.0),
                NSSize::new(16.0, 16.0),
            ));
        }

        let next_frame = (
            row_layout.search_x,
            row_layout.search_y,
            row_layout.search_width,
            row_layout.search_height,
        );
        if state.applied_search_frame.get() != Some(next_frame) {
            state.search.setFrame(NSRect::new(
                NSPoint::new(row_layout.search_x, row_layout.search_y),
                NSSize::new(row_layout.search_width, row_layout.search_height),
            ));
            state.applied_search_frame.set(Some(next_frame));
        }
        state
            .search
            .setFont(Some(&NSFont::systemFontOfSize_weight(14.0, regular_weight)));

        state.brand_mark.setHidden(true);
        state.compact_separator.setHidden(true);
        state.compact_list.setHidden(true);

        state.left.setFrame(NSRect::new(
            NSPoint::new(0.0, 36.0),
            NSSize::new(plain.left_width, plain.height - 98.0),
        ));
        state.right.setFrame(NSRect::new(
            NSPoint::new(plain.left_width + 1.0, 36.0),
            NSSize::new(plain.right_width(), plain.height - 36.0),
        ));
        state.divider.setFrame(NSRect::new(
            NSPoint::new(plain.left_width, 0.0),
            NSSize::new(1.0, plain.height),
        ));
        state.footer.setFrame(NSRect::new(
            NSPoint::new(0.0, 0.0),
            NSSize::new(plain.width, 35.0),
        ));

        state.left.setHidden(false);
        state.right.setHidden(false);
        state.divider.setHidden(false);
        state.footer.setHidden(false);
    }
}

/// Renders the Alfred 6 single-column dynamic result list inside
/// `state.compact_list` (`700pt` wide, `54pt` rows, `40×40` HD native icons,
/// `17.5pt` title + `12pt` subtitle, accent-filled selection capsule with crisp
/// white text, `14.5pt` monospace `⌘1`–`⌘8` right badges, calculator row 0 tag,
/// and a `4pt` rounded translucent scroll indicator when > 8 rows exist).
pub(crate) fn render_compact_list(
    state: &RenderState,
    snapshot: &UiStateSnapshot,
    theme: PlainSurfaceTheme,
    on_ready_redraw: &RedrawCallback,
    mtm: MainThreadMarker,
) {
    state.rendered_sequence.set(snapshot.sequence);
    let container = &state.compact_list;
    let container_h = container.frame().size.height;

    let list = find_left_list(&snapshot.root);
    let mut items = list.map(|l| l.items.clone()).unwrap_or_default();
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
        let empty_text = list
            .map(|l| l.empty_label.trim())
            .filter(|text| !text.is_empty())
            .unwrap_or("没有匹配结果");
        let y = ((container_h - 22.0) / 2.0).max(4.0);
        let empty_label = label(
            empty_text,
            NSRect::new(
                NSPoint::new(24.0, y),
                NSSize::new(COMPACT_WIDTH - 48.0, 22.0),
            ),
            14.5,
            theme.text_muted,
            "空结果提示",
            mtm,
        );
        container.addSubview(&empty_label);
        return;
    }

    let selected = list
        .map(|l| l.selected_index)
        .unwrap_or(snapshot.keyboard.selected_index)
        .min(items.len().saturating_sub(1));
    let mut viewport = state.viewport.borrow_mut();
    if viewport.max_visible() != COMPACT_MAX_VISIBLE_ROWS {
        *viewport = ViewportWindow::new(COMPACT_MAX_VISIBLE_ROWS);
    }
    let visible_range = viewport.sync(items.len(), selected);
    let viewport_offset = viewport.offset();
    let mut icons = state.icons.borrow_mut();
    let mut top = container_h;

    // SAFETY: AppKit font weight constants are immutable statics.
    let (title_selected_w, title_normal_w, sub_w, badge_w) = unsafe {
        (
            NSFontWeightMedium,
            NSFontWeightRegular,
            NSFontWeightRegular,
            NSFontWeightMedium,
        )
    };

    let has_scrollbar = items.len() > COMPACT_MAX_VISIBLE_ROWS;
    let right_edge_pad = if has_scrollbar { 24.0 } else { 20.0 };

    for (visible_row, global_index) in visible_range.enumerate() {
        let title = &items[global_index];
        let is_selected = global_index == selected;
        let row_y = top - COMPACT_ROW_HEIGHT;

        if is_selected {
            let bg = NSView::initWithFrame(
                NSView::alloc(mtm),
                NSRect::new(
                    NSPoint::new(COMPACT_ROW_INSET_X, row_y + 1.0),
                    NSSize::new(
                        COMPACT_WIDTH - COMPACT_ROW_INSET_X * 2.0,
                        COMPACT_ROW_HEIGHT - 2.0,
                    ),
                ),
            );
            style_view(&bg, theme.accent, theme.accent, 10.0, false);
            bg.setAccessibilityLabel(Some(&NSString::from_str("当前选中结果")));
            container.addSubview(&bg);
        }

        let (title_color, subtitle_color, badge_color, symbol_tint) = if is_selected {
            (
                RgbColor::rgb(255, 255, 255),
                RgbColor::rgba(255, 255, 255, 0xDF),
                RgbColor::rgba(255, 255, 255, 0xEC),
                RgbColor::rgba(255, 255, 255, 0xF2),
            )
        } else {
            (
                theme.text,
                theme.text_muted,
                theme.text_muted,
                theme.text_muted,
            )
        };

        let detail = list_items
            .get(global_index)
            .copied()
            .filter(|item| item.title == *title)
            .or_else(|| list_items.iter().copied().find(|item| item.title == *title));

        if let Some(resolved) = icons.resolve(
            title,
            detail.map(|item| item.common.id.as_str()),
            detail.and_then(|item| item.subtitle.as_deref()),
            &state.asset_loader,
            on_ready_redraw,
        ) {
            let icon = NSImageView::initWithFrame(
                NSImageView::alloc(mtm),
                NSRect::new(
                    NSPoint::new(
                        COMPACT_ICON_X,
                        row_y + (COMPACT_ROW_HEIGHT - COMPACT_ICON_SIZE) / 2.0,
                    ),
                    NSSize::new(COMPACT_ICON_SIZE, COMPACT_ICON_SIZE),
                ),
            );
            icon.setImage(Some(&resolved.image));
            icon.setImageScaling(NSImageScaling::ScaleProportionallyUpOrDown);
            if !resolved.is_native_file {
                icon.setContentTintColor(Some(&color(symbol_tint)));
            }
            icon.setAccessibilityLabel(Some(&NSString::from_str("结果图标")));
            container.addSubview(&icon);
        }

        let is_calc_primary = is_calculator_primary_row(
            snapshot,
            global_index,
            detail.map(|item| item.common.id.as_str()),
        );
        let right_clearance = if is_calc_primary {
            let tag_w = 142.0;
            let tag_x = COMPACT_WIDTH - right_edge_pad - tag_w;
            let tag_view = label_styled(
                CALC_TAG_TEXT,
                NSRect::new(NSPoint::new(tag_x, row_y + 17.0), NSSize::new(tag_w, 20.0)),
                12.0,
                badge_w,
                badge_color,
                "计算器快捷提示",
                NSLineBreakMode::ByTruncatingTail,
                mtm,
            );
            tag_view.setAlignment(NSTextAlignment::Right);
            container.addSubview(&tag_view);
            tag_w + right_edge_pad + 14.0
        } else if let Some(badge) = ViewportWindow::shortcut_badge(visible_row) {
            let badge_w_pt = 44.0;
            let badge_x = COMPACT_WIDTH - right_edge_pad - badge_w_pt;
            let badge_view = label(
                badge,
                NSRect::new(
                    NSPoint::new(badge_x, row_y + 17.0),
                    NSSize::new(badge_w_pt, 20.0),
                ),
                14.5,
                badge_color,
                "快捷执行编号",
                mtm,
            );
            badge_view.setFont(Some(&NSFont::monospacedSystemFontOfSize_weight(
                14.5, badge_w,
            )));
            badge_view.setAlignment(NSTextAlignment::Right);
            container.addSubview(&badge_view);
            badge_w_pt + right_edge_pad + 14.0
        } else {
            right_edge_pad
        };

        let text_width = (COMPACT_WIDTH - COMPACT_TEXT_X - right_clearance).max(200.0);
        let original_subtitle = detail
            .and_then(|item| item.subtitle.as_deref())
            .map(str::trim)
            .filter(|sub| !sub.is_empty());
        let held_mods = state.held_modifiers.borrow().active_modifiers();
        let mod_override = is_selected
            .then(|| {
                resolve_held_modifier_subtitle(
                    held_mods,
                    snapshot.keyboard.mode,
                    detail.map(|item| item.common.id.as_str()),
                    original_subtitle,
                    is_calc_primary,
                )
            })
            .flatten();
        let subtitle = mod_override.or(original_subtitle);

        let title_y = if subtitle.is_some() {
            row_y + 26.0
        } else {
            row_y + 15.5
        };
        let title_weight = if is_selected {
            title_selected_w
        } else {
            title_normal_w
        };
        container.addSubview(&label_styled(
            title,
            NSRect::new(
                NSPoint::new(COMPACT_TEXT_X, title_y),
                NSSize::new(text_width, 23.0),
            ),
            17.5,
            title_weight,
            title_color,
            "搜索结果标题",
            NSLineBreakMode::ByTruncatingTail,
            mtm,
        ));

        if let Some(sub_text) = subtitle {
            let line_break = if mod_override.is_none() && looks_like_path_text(sub_text) {
                NSLineBreakMode::ByTruncatingMiddle
            } else {
                NSLineBreakMode::ByTruncatingTail
            };
            container.addSubview(&label_styled(
                sub_text,
                NSRect::new(
                    NSPoint::new(COMPACT_TEXT_X, row_y + 7.0),
                    NSSize::new(text_width, 16.0),
                ),
                12.0,
                sub_w,
                subtitle_color,
                "搜索结果副标题",
                line_break,
                mtm,
            ));
        }

        container.addSubview(&transparent_button(
            NSRect::new(
                NSPoint::new(COMPACT_ROW_INSET_X, row_y),
                NSSize::new(
                    COMPACT_WIDTH - COMPACT_ROW_INSET_X * 2.0,
                    COMPACT_ROW_HEIGHT,
                ),
            ),
            global_index as isize,
            mtm,
        ));
        top = row_y;
    }

    let scroll_track_h = (container_h - COMPACT_LIST_VERTICAL_PADDING).max(0.0);
    if let Some((thumb_y, thumb_h)) = compute_scrollbar_thumb(
        items.len(),
        viewport_offset,
        COMPACT_MAX_VISIBLE_ROWS,
        scroll_track_h,
    ) {
        let thumb_color = if theme.is_dark() {
            RgbColor::rgba(255, 255, 255, 0x38)
        } else {
            RgbColor::rgba(15, 23, 42, 0x28)
        };
        let thumb = NSView::initWithFrame(
            NSView::alloc(mtm),
            NSRect::new(
                NSPoint::new(COMPACT_WIDTH - 7.0, thumb_y + COMPACT_LIST_VERTICAL_PADDING),
                NSSize::new(4.0, thumb_h),
            ),
        );
        style_view(&thumb, thumb_color, RgbColor::rgba(0, 0, 0, 0), 2.0, false);
        thumb.setAccessibilityLabel(Some(&NSString::from_str("滚动位置指示器")));
        container.addSubview(&thumb);
    }
}

/// Renders the restrained `26pt` low-contrast single-line footer with a 1px
/// top hairline in [`PanelPresentationMode::CompactList`].
pub(crate) fn render_compact_footer(
    container: &NSView,
    snapshot: &UiStateSnapshot,
    theme: PlainSurfaceTheme,
    mtm: MainThreadMarker,
) {
    let width = COMPACT_WIDTH;
    let footer_bg = if theme.is_dark() {
        RgbColor::rgba(0, 0, 0, 0x1A)
    } else {
        RgbColor::rgba(15, 23, 42, 0x04)
    };
    let bg_view = NSView::initWithFrame(
        NSView::alloc(mtm),
        NSRect::new(
            NSPoint::new(0.0, 0.0),
            NSSize::new(width, COMPACT_FOOTER_HEIGHT - 1.0),
        ),
    );
    style_view(&bg_view, footer_bg, footer_bg, 0.0, false);
    container.addSubview(&bg_view);

    let hairline = if theme.is_dark() {
        RgbColor::rgba(255, 255, 255, 0x14)
    } else {
        theme.divider
    };
    let line = NSView::initWithFrame(
        NSView::alloc(mtm),
        NSRect::new(
            NSPoint::new(0.0, COMPACT_FOOTER_HEIGHT - 1.0),
            NSSize::new(width, 1.0),
        ),
    );
    style_view(&line, hairline, hairline, 0.0, false);
    line.setAccessibilityLabel(Some(&NSString::from_str("底栏分隔线")));
    container.addSubview(&line);

    let hint = snapshot
        .keyboard
        .hint
        .entries
        .iter()
        .map(|entry| format!("{} {}", entry.key, entry.label))
        .collect::<Vec<_>>()
        .join(" · ");
    let hint_color = if theme.is_dark() {
        RgbColor::rgba(0xB8, 0xC1, 0xCE, 0xC0)
    } else {
        RgbColor::rgba(71, 85, 105, 0xC8)
    };
    container.addSubview(&label(
        &hint,
        NSRect::new(NSPoint::new(18.0, 5.0), NSSize::new(width - 36.0, 16.0)),
        11.0,
        hint_color,
        "键盘操作提示",
        mtm,
    ));
}

pub(crate) fn active_mode_str(state: &RenderState) -> &'static str {
    state
        .applied_presentation
        .get()
        .unwrap_or(PanelPresentationMode::CompactBar)
        .as_str()
}

pub(crate) fn restyle_search_focus(state: &RenderState, focused: bool) {
    if let Some(theme) = state.applied_theme.get() {
        let is_compact = state
            .applied_presentation
            .get()
            .is_none_or(PanelPresentationMode::is_compact);
        if is_compact {
            style_compact_search_bg(&state.search_bg, theme, focused);
        } else {
            style_search_bg(&state.search_bg, theme, focused);
        }
        state.applied_search_focused.set(Some(focused));
    }
}

/// Anchors the panel's top edge (`anchor_top_y`) to the golden upper-third line
/// of the display containing the mouse cursor and sizes it to the active
/// presentation mode.
pub(crate) fn position_panel_anchored(
    state: &RenderState,
    panel: &NSWindow,
    snapshot: &UiStateSnapshot,
    mtm: MainThreadMarker,
) -> (PanelPresentationMode, PanelDimensions, f64) {
    let screen =
        cursor_visible_screen_rect(mtm).unwrap_or_else(|| ScreenRect::new(0.0, 0.0, 1440.0, 875.0));
    let top_y = anchor_top_y_for_screen(screen);
    state.anchor_screen.set(Some(screen));
    state.anchor_top_y.set(Some(top_y));

    let pres_mode = classify_presentation_mode(snapshot, state.force_dual_pane);
    let dims = dimensions_for_mode(pres_mode, snapshot_result_count(snapshot));
    let buffer_height =
        buffer_strip_height_for_items(extract_file_buffer_items(&snapshot.root).len());
    let frame = anchored_panel_frame_with_buffer(screen, top_y, dims, buffer_height);
    panel.setFrame_display(
        NSRect::new(
            NSPoint::new(frame.x, frame.y),
            NSSize::new(frame.width, frame.height),
        ),
        true,
    );
    panel.invalidateShadow();
    (pres_mode, dims, frame.y + frame.height)
}

/// Resizes `window` to `dims` (+ optional upward `buffer_height`) while keeping
/// the search bar's screen Y coordinate locked (`0px` shift) and calling
/// `invalidateShadow()` to eliminate macOS shadow artifacts across mode transitions.
pub(crate) fn apply_anchored_window_resize(
    state: &RenderState,
    window: &NSWindow,
    dims: PanelDimensions,
    buffer_height: f64,
) -> f64 {
    if let (Some(screen), Some(anchor_top)) = (state.anchor_screen.get(), state.anchor_top_y.get())
    {
        let frame = anchored_panel_frame_with_buffer(screen, anchor_top, dims, buffer_height);
        window.setFrame_display(
            NSRect::new(
                NSPoint::new(frame.x, frame.y),
                NSSize::new(frame.width, frame.height),
            ),
            true,
        );
        window.invalidateShadow();
        return frame.y + frame.height;
    }

    let current = window.frame();
    let prev_buffer = state.applied_buffer_height.get().max(0.0);
    let base_top_y = current.origin.y + (current.size.height - prev_buffer);
    let center_x = current.origin.x + current.size.width / 2.0;
    let total_height = dims.height + buffer_height.max(0.0);
    let next_x = (center_x - dims.width / 2.0).floor();
    let next_y = base_top_y - dims.height;
    window.setFrame_display(
        NSRect::new(
            NSPoint::new(next_x, next_y),
            NSSize::new(dims.width, total_height),
        ),
        true,
    );
    window.invalidateShadow();
    next_y + total_height
}
