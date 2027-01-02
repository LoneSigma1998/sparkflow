//! Left-rail list rendering extracted from `appkit.rs` to keep the main AppKit
//! shell module concise and well within the file-size budget.
#![allow(deprecated)]

use objc2::{MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{
    NSAccessibility, NSFontWeightMedium, NSFontWeightRegular, NSFontWeightSemibold, NSImageScaling,
    NSImageView, NSLineBreakMode, NSTextAlignment, NSView,
};
use objc2_foundation::{NSPoint, NSRect, NSSize, NSString};
use sparkflow_ui_protocol::{Component, KeyboardMode, ListItem, StatusState, UiStateSnapshot};

use crate::appkit::RenderState;
use crate::asset_loader::RedrawCallback;
use crate::buffer_strip::is_file_buffer_chip_id;
use crate::layout::{DEFAULT_VISIBLE_ROWS, PanelLayout, ViewportWindow};
use crate::modifier_preview::resolve_held_modifier_subtitle;
use crate::presentation::is_calculator_primary_row;
use crate::preview::layout_chip_bar;
use crate::render_helpers::{
    collect_components, find_left_list, first_status, label, label_styled, render_chip_bar,
    status_color, style_view, transparent_button,
};
use crate::shortcuts::list_row_shortcut_badge;
use crate::smart_controls::{collect_left_rail_chips, looks_like_path_text};
use crate::theme::PlainSurfaceTheme;

pub(crate) fn render_list(
    state: &RenderState,
    snapshot: &UiStateSnapshot,
    theme: PlainSurfaceTheme,
    on_ready_redraw: &RedrawCallback,
    mtm: MainThreadMarker,
) {
    state.rendered_sequence.set(snapshot.sequence);
    let container = &state.left;
    let chips: Vec<_> = collect_left_rail_chips(&snapshot.root)
        .into_iter()
        .filter(|chip| !is_file_buffer_chip_id(&chip.common.id))
        .collect();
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
            &state.asset_loader,
            on_ready_redraw,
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
                icon.setContentTintColor(Some(&crate::render_helpers::color(theme.text_muted)));
            }
            icon.setAccessibilityLabel(Some(&NSString::from_str("工作流图标")));
            container.addSubview(&icon);
        }

        let active_status =
            status.filter(|state| *state != StatusState::Idle && global_index == status_row);
        let row_badge = active_status
            .is_none()
            .then(|| list_row_shortcut_badge(snapshot, visible_row))
            .flatten();

        // Reserve at least 38pt on the right of the left rail (and 48pt when a
        // ⌘1–⌘9 badge is rendered) so titles/subtitles never collide or half-clip.
        let right_safety_margin = if row_badge.is_some() { 58.0 } else { 42.0 };
        let text_x = 50.0;
        let text_width =
            (PanelLayout::plain_surface().left_width - text_x - right_safety_margin).max(120.0);

        let title_y = if is_selected { y + 26.0 } else { y + 9.0 };
        // SAFETY: `NSFontWeightSemibold` and `NSFontWeightMedium` are static AppKit weights.
        let title_weight = unsafe {
            if is_selected {
                NSFontWeightSemibold
            } else {
                NSFontWeightMedium
            }
        };
        container.addSubview(&label_styled(
            title,
            NSRect::new(NSPoint::new(text_x, title_y), NSSize::new(text_width, 20.0)),
            13.5,
            title_weight,
            theme.text,
            "工作流项目",
            NSLineBreakMode::ByTruncatingTail,
            mtm,
        ));
        let held_mods = state.held_modifiers.borrow().active_modifiers();
        let is_calc = is_calculator_primary_row(
            snapshot,
            global_index,
            detail.map(|item| item.common.id.as_str()),
        );
        let original_sub = detail.and_then(|item| item.subtitle.as_deref());
        let mod_override = is_selected
            .then(|| {
                resolve_held_modifier_subtitle(
                    held_mods,
                    snapshot.keyboard.mode,
                    detail.map(|item| item.common.id.as_str()),
                    original_sub,
                    is_calc,
                )
            })
            .flatten();
        if is_selected && let Some(subtitle) = mod_override.or(original_sub) {
            let sub_frame =
                NSRect::new(NSPoint::new(text_x, y + 7.0), NSSize::new(text_width, 16.0));
            let sub_line_break = if mod_override.is_none() && looks_like_path_text(subtitle) {
                NSLineBreakMode::ByTruncatingMiddle
            } else {
                NSLineBreakMode::ByTruncatingTail
            };
            // SAFETY: `NSFontWeightRegular` is a static AppKit font weight constant.
            let sub_weight = unsafe { NSFontWeightRegular };
            let sub_color = if mod_override.is_some() {
                theme.accent
            } else {
                theme.text_muted
            };
            let sub_view = label_styled(
                subtitle,
                sub_frame,
                11.5,
                sub_weight,
                sub_color,
                "选中工作流副信息",
                sub_line_break,
                mtm,
            );
            container.addSubview(&sub_view);
        }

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
        } else if let Some(badge) = row_badge {
            let badge_view = label(
                badge,
                NSRect::new(
                    NSPoint::new(234.0, y + height / 2.0 - 8.0),
                    NSSize::new(30.0, 16.0),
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
