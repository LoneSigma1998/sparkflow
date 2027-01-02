//! Upward-growing `+40pt` native File Buffer icon strip placed directly above
//! the search field (Alfred 6 File Buffer parity).
//!
//! Item extraction, `37pt` slot layout (`32×32` icons), `+N` overflow badge
//! computation, and `⌥+Click` removal routing are pure Rust so all invariants
//! are verified deterministically across platforms.

use std::path::Path;

use sparkflow_ui_protocol::{Component, SemanticNode};

/// Fixed vertical height of the File Buffer strip in points (`+40.0pt` upward).
pub const BUFFER_STRIP_HEIGHT: f64 = 40.0;
/// Fixed horizontal pitch per file slot in points (`37.0pt`).
pub const BUFFER_SLOT_WIDTH: f64 = 37.0;
/// Compact native file icon render size inside each `37pt` slot (`32×32pt`).
pub const BUFFER_ICON_SIZE: f64 = 32.0;
/// Leading horizontal inset before the first buffer icon slot (`8.0pt`).
pub const BUFFER_LEFT_PADDING: f64 = 8.0;
/// Trailing horizontal inset after the last slot or `+N` overflow badge (`8.0pt`).
pub const BUFFER_RIGHT_PADDING: f64 = 8.0;
/// Width of the `+N` overflow counter pill when buffered items exceed strip width.
pub const BUFFER_OVERFLOW_BADGE_WIDTH: f64 = 40.0;
/// Height of the `+N` overflow counter pill.
pub const BUFFER_OVERFLOW_BADGE_HEIGHT: f64 = 22.0;
/// Gap between the last visible icon slot and the `+N` overflow badge.
pub const BUFFER_OVERFLOW_BADGE_GAP: f64 = 4.0;

/// One local path entry extracted from a `buffer-*` semantic `Chip`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BufferStripItem {
    /// Original semantic chip ID (e.g. `"buffer-/Users/dev/a.txt"`).
    pub chip_id: String,
    /// Full local filesystem path shown in the native `toolTip` and used for
    /// icon resolution via the `80×80` PNG `MacAssetLoader` cache.
    pub path: String,
    /// Short display basename for accessibility labeling.
    pub file_name: String,
}

/// Positioned slot inside the `40pt` File Buffer strip (strip-local bottom-left
/// AppKit coordinates).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BufferSlotPlacement {
    pub index: usize,
    pub slot_x: f64,
    pub slot_y: f64,
    pub slot_width: f64,
    pub slot_height: f64,
    pub icon_x: f64,
    pub icon_y: f64,
    pub icon_size: f64,
}

/// Positioned `+N` overflow badge rectangle (strip-local AppKit coordinates).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BufferOverflowBadge {
    pub count: usize,
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

/// Pure layout output for the File Buffer strip.
#[derive(Debug, Clone, PartialEq)]
pub struct BufferStripLayout {
    pub height: f64,
    pub slots: Vec<BufferSlotPlacement>,
    pub overflow: Option<BufferOverflowBadge>,
}

/// Returns whether a semantic chip ID belongs to the upward-growing File Buffer
/// icon strip (so the left-rail pill bar can avoid duplicating it).
#[must_use]
pub fn is_file_buffer_chip_id(id: &str) -> bool {
    id.starts_with("buffer-") || id == "file-buffer-chip"
}

/// Extracts all buffered file entries (`buffer-*` chips) from `root` in order,
/// deduplicating identical paths.
#[must_use]
pub fn extract_file_buffer_items(root: &SemanticNode) -> Vec<BufferStripItem> {
    let mut items = Vec::new();
    collect_buffer_items(root, &mut items);
    items
}

fn collect_buffer_items(node: &SemanticNode, out: &mut Vec<BufferStripItem>) {
    if let Component::Chip(chip) = &node.component {
        let chip_id = if !chip.common.id.is_empty() {
            chip.common.id.as_str()
        } else {
            node.id.as_str()
        };
        if let Some(id_path) = chip_id.strip_prefix("buffer-") {
            let candidate = if !chip.text.trim().is_empty() {
                chip.text.trim()
            } else {
                id_path.trim()
            };
            if !candidate.is_empty()
                && !candidate.contains('\0')
                && !out.iter().any(|existing| existing.path == candidate)
            {
                let file_name = Path::new(candidate)
                    .file_name()
                    .and_then(|name| name.to_str())
                    .filter(|name| !name.is_empty())
                    .unwrap_or(candidate)
                    .to_owned();
                out.push(BufferStripItem {
                    chip_id: chip_id.to_owned(),
                    path: candidate.to_owned(),
                    file_name,
                });
            }
        }
    }
    for child in &node.children {
        collect_buffer_items(child, out);
    }
}

/// Returns the upward strip height (`40.0pt` when `>= 1` buffered item is
/// present, `0.0pt` otherwise).
#[must_use]
pub fn buffer_strip_height_for_items(item_count: usize) -> f64 {
    if item_count > 0 {
        BUFFER_STRIP_HEIGHT
    } else {
        0.0
    }
}

/// Computes `37pt`-wide slot frames (`32×32` centered icons) and an optional
/// `+N` overflow badge for `items` across `strip_width`.
#[must_use]
pub fn layout_buffer_strip(items: &[BufferStripItem], strip_width: f64) -> BufferStripLayout {
    if items.is_empty() {
        return BufferStripLayout {
            height: 0.0,
            slots: Vec::new(),
            overflow: None,
        };
    }

    let usable_width = (strip_width - BUFFER_LEFT_PADDING - BUFFER_RIGHT_PADDING).max(0.0);
    let max_slots_no_badge = (usable_width / BUFFER_SLOT_WIDTH).floor().max(0.0) as usize;

    let (visible_count, overflow_count) = if items.len() <= max_slots_no_badge {
        (items.len(), 0)
    } else {
        let usable_with_badge =
            (usable_width - BUFFER_OVERFLOW_BADGE_WIDTH - BUFFER_OVERFLOW_BADGE_GAP).max(0.0);
        let fit = (usable_with_badge / BUFFER_SLOT_WIDTH).floor().max(0.0) as usize;
        (fit, items.len().saturating_sub(fit))
    };

    let icon_offset_x = (BUFFER_SLOT_WIDTH - BUFFER_ICON_SIZE) / 2.0;
    let icon_offset_y = (BUFFER_STRIP_HEIGHT - BUFFER_ICON_SIZE) / 2.0;
    let mut slots = Vec::with_capacity(visible_count);
    for index in 0..visible_count {
        let slot_x = BUFFER_LEFT_PADDING + (index as f64) * BUFFER_SLOT_WIDTH;
        slots.push(BufferSlotPlacement {
            index,
            slot_x,
            slot_y: 0.0,
            slot_width: BUFFER_SLOT_WIDTH,
            slot_height: BUFFER_STRIP_HEIGHT,
            icon_x: slot_x + icon_offset_x,
            icon_y: icon_offset_y,
            icon_size: BUFFER_ICON_SIZE,
        });
    }

    let overflow = (overflow_count > 0).then(|| BufferOverflowBadge {
        count: overflow_count,
        x: (strip_width - BUFFER_RIGHT_PADDING - BUFFER_OVERFLOW_BADGE_WIDTH)
            .max(BUFFER_LEFT_PADDING),
        y: (BUFFER_STRIP_HEIGHT - BUFFER_OVERFLOW_BADGE_HEIGHT) / 2.0,
        width: BUFFER_OVERFLOW_BADGE_WIDTH,
        height: BUFFER_OVERFLOW_BADGE_HEIGHT,
    });

    BufferStripLayout {
        height: BUFFER_STRIP_HEIGHT,
        slots,
        overflow,
    }
}

/// Resolves a click on a File Buffer slot.
///
/// Only `⌥+Click` (`option_held == true`) emits a per-item removal key intent
/// (`"chip:<chip_id>"`); plain clicks return `None` to prevent accidental
/// eviction.
#[must_use]
pub fn resolve_buffer_slot_click(option_held: bool, chip_id: &str) -> Option<String> {
    if !option_held || chip_id.trim().is_empty() {
        return None;
    }
    Some(format!("chip:{}", chip_id.trim()))
}

#[cfg(target_os = "macos")]
pub(crate) mod native {
    #![allow(deprecated)]

    use objc2::{MainThreadMarker, MainThreadOnly};
    use objc2_app_kit::{
        NSAccessibility, NSFontWeightMedium, NSImageScaling, NSImageView, NSLineBreakMode,
        NSTextAlignment, NSView,
    };
    use objc2_foundation::{NSPoint, NSRect, NSSize, NSString};

    use super::{BufferStripItem, layout_buffer_strip};
    use crate::appkit::RenderState;
    use crate::asset_loader::RedrawCallback;
    use crate::controls::BUFFER_STRIP_TAG_BASE;
    use crate::render_helpers::{color, label_styled, style_view, transparent_button};
    use crate::theme::{PlainSurfaceTheme, RgbColor};

    /// Renders the upward-growing `+40pt` File Buffer native icon strip inside
    /// `state.buffer_strip` directly above the search box.
    pub(crate) fn render_buffer_strip(
        state: &RenderState,
        items: &[BufferStripItem],
        strip_width: f64,
        base_height: f64,
        theme: PlainSurfaceTheme,
        on_ready_redraw: &RedrawCallback,
        mtm: MainThreadMarker,
    ) {
        let container = &state.buffer_strip;
        if items.is_empty() {
            container.setHidden(true);
            return;
        }

        let layout = layout_buffer_strip(items, strip_width);
        container.setFrame(NSRect::new(
            NSPoint::new(0.0, base_height),
            NSSize::new(strip_width, layout.height),
        ));
        container.setHidden(false);

        let strip_bg = if theme.is_dark() {
            RgbColor::rgba(0, 0, 0, 0x1E)
        } else {
            RgbColor::rgba(15, 23, 42, 0x05)
        };
        let bg_view = NSView::initWithFrame(
            NSView::alloc(mtm),
            NSRect::new(
                NSPoint::new(0.0, 1.0),
                NSSize::new(strip_width, (layout.height - 1.0).max(0.0)),
            ),
        );
        style_view(&bg_view, strip_bg, strip_bg, 0.0, false);
        container.addSubview(&bg_view);

        let hairline = if theme.is_dark() {
            RgbColor::rgba(255, 255, 255, 0x16)
        } else {
            theme.divider
        };
        let sep = NSView::initWithFrame(
            NSView::alloc(mtm),
            NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(strip_width, 1.0)),
        );
        style_view(&sep, hairline, hairline, 0.0, false);
        sep.setAccessibilityLabel(Some(&NSString::from_str("文件缓冲区分隔线")));
        container.addSubview(&sep);

        let mut icons = state.icons.borrow_mut();
        for slot in &layout.slots {
            let Some(item) = items.get(slot.index) else {
                continue;
            };
            if let Some(resolved) = icons.resolve(
                &item.file_name,
                Some(&item.chip_id),
                Some(&item.path),
                &state.asset_loader,
                on_ready_redraw,
            ) {
                let icon_view = NSImageView::initWithFrame(
                    NSImageView::alloc(mtm),
                    NSRect::new(
                        NSPoint::new(slot.icon_x, slot.icon_y),
                        NSSize::new(slot.icon_size, slot.icon_size),
                    ),
                );
                icon_view.setImage(Some(&resolved.image));
                icon_view.setImageScaling(NSImageScaling::ScaleProportionallyUpOrDown);
                if !resolved.is_native_file {
                    icon_view.setContentTintColor(Some(&color(theme.text_muted)));
                }
                icon_view.setAccessibilityLabel(Some(&NSString::from_str(&item.file_name)));
                container.addSubview(&icon_view);
            }

            let button = transparent_button(
                NSRect::new(
                    NSPoint::new(slot.slot_x, slot.slot_y),
                    NSSize::new(slot.slot_width, slot.slot_height),
                ),
                BUFFER_STRIP_TAG_BASE + slot.index as isize,
                mtm,
            );
            let tooltip = format!("{} (⌥+单击移除)", item.path);
            button.setToolTip(Some(&NSString::from_str(&tooltip)));
            button.setAccessibilityLabel(Some(&NSString::from_str(&format!(
                "File Buffer: {}",
                item.path
            ))));
            container.addSubview(&button);
        }

        if let Some(badge) = layout.overflow {
            let pill = NSView::initWithFrame(
                NSView::alloc(mtm),
                NSRect::new(
                    NSPoint::new(badge.x, badge.y),
                    NSSize::new(badge.width, badge.height),
                ),
            );
            let (fill, border, text_color) = if theme.is_dark() {
                (
                    RgbColor::rgba(255, 255, 255, 0x18),
                    RgbColor::rgba(255, 255, 255, 0x26),
                    RgbColor::rgb(241, 245, 249),
                )
            } else {
                (
                    RgbColor::rgba(15, 23, 42, 0x0C),
                    theme.border,
                    theme.text_muted,
                )
            };
            style_view(&pill, fill, border, badge.height / 2.0, false);
            let badge_text = format!("+{}", badge.count);
            pill.setAccessibilityLabel(Some(&NSString::from_str(&format!(
                "还有 {} 个已暂存文件",
                badge.count
            ))));
            container.addSubview(&pill);

            // SAFETY: `NSFontWeightMedium` is a static AppKit font weight constant.
            let weight = unsafe { NSFontWeightMedium };
            let lbl = label_styled(
                &badge_text,
                NSRect::new(
                    NSPoint::new(badge.x + 2.0, badge.y + 3.0),
                    NSSize::new((badge.width - 4.0).max(16.0), 16.0),
                ),
                11.5,
                weight,
                text_color,
                "文件缓冲区溢出计数",
                NSLineBreakMode::ByClipping,
                mtm,
            );
            lbl.setAlignment(NSTextAlignment::Center);
            container.addSubview(&lbl);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sparkflow_ui_protocol::{Chip, ChipTone, List, PrimitiveCommon};

    fn make_buffer_root(paths: &[&str]) -> SemanticNode {
        let children = paths
            .iter()
            .map(|path| {
                let id = format!("buffer-{path}");
                SemanticNode::new(
                    id.clone(),
                    "只读文件缓冲区",
                    Component::Chip(Chip {
                        common: PrimitiveCommon::new(id, "只读文件缓冲区"),
                        text: (*path).to_owned(),
                        tone: ChipTone::Accent,
                        removable: false,
                    }),
                )
            })
            .collect();
        SemanticNode::new(
            "root",
            "Root",
            Component::List(List {
                common: PrimitiveCommon::new("root", "Root"),
                items: vec![],
                selected_index: 0,
                empty_label: String::new(),
            }),
        )
        .with_children(children)
    }

    #[test]
    fn extracts_deduplicated_buffer_items_and_rejects_null_paths() {
        let root = make_buffer_root(&[
            "/Users/dev/a.txt",
            "/Users/dev/b.pdf",
            "/Users/dev/a.txt",
            "/Users/dev/bad\0.png",
        ]);
        let items = extract_file_buffer_items(&root);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].chip_id, "buffer-/Users/dev/a.txt");
        assert_eq!(items[0].path, "/Users/dev/a.txt");
        assert_eq!(items[0].file_name, "a.txt");
        assert_eq!(items[1].file_name, "b.pdf");
    }

    #[test]
    fn layout_uses_37pt_slots_32pt_icons_and_shows_overflow_badge() {
        assert_eq!(buffer_strip_height_for_items(0), 0.0);
        assert_eq!(buffer_strip_height_for_items(1), 40.0);

        let empty = layout_buffer_strip(&[], 700.0);
        assert_eq!(empty.height, 0.0);
        assert!(empty.slots.is_empty());
        assert!(empty.overflow.is_none());

        // 3 items on a 700pt strip fit cleanly without overflow badge.
        let three_root = make_buffer_root(&["/tmp/1.txt", "/tmp/2.txt", "/tmp/3.txt"]);
        let three = extract_file_buffer_items(&three_root);
        let layout_3 = layout_buffer_strip(&three, 700.0);
        assert_eq!(layout_3.height, BUFFER_STRIP_HEIGHT);
        assert_eq!(layout_3.slots.len(), 3);
        assert!(layout_3.overflow.is_none());
        assert_eq!(layout_3.slots[0].slot_x, 8.0);
        assert_eq!(layout_3.slots[1].slot_x, 8.0 + 37.0);
        assert_eq!(layout_3.slots[2].slot_x, 8.0 + 74.0);
        assert_eq!(layout_3.slots[0].slot_width, 37.0);
        assert_eq!(layout_3.slots[0].icon_size, 32.0);
        assert!((layout_3.slots[0].icon_x - (8.0 + 2.5)).abs() < 1e-6);
        assert!((layout_3.slots[0].icon_y - 4.0).abs() < 1e-6);

        // 25 items on a 700pt strip overflow cleanly and display `+N` badge without colliding.
        let many_paths: Vec<String> = (0..25).map(|i| format!("/tmp/file_{i}.txt")).collect();
        let refs: Vec<&str> = many_paths.iter().map(String::as_str).collect();
        let many_root = make_buffer_root(&refs);
        let many = extract_file_buffer_items(&many_root);
        let layout_many = layout_buffer_strip(&many, 700.0);
        let overflow = layout_many.overflow.expect("overflow badge must appear");
        assert_eq!(layout_many.slots.len() + overflow.count, 25);
        assert!(overflow.count > 0);
        let last_slot = layout_many.slots.last().expect("at least one slot");
        assert!(
            last_slot.slot_x + last_slot.slot_width <= overflow.x,
            "last icon slot must not collide with +N badge"
        );
    }

    #[test]
    fn option_click_removes_single_item_while_plain_click_is_safe_noop() {
        assert_eq!(resolve_buffer_slot_click(false, "buffer-/tmp/a.txt"), None);
        assert_eq!(resolve_buffer_slot_click(true, "   "), None);
        assert_eq!(
            resolve_buffer_slot_click(true, "buffer-/tmp/a.txt").as_deref(),
            Some("chip:buffer-/tmp/a.txt")
        );
    }
}
