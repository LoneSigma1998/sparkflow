//! Deterministic list viewport windowing and quick-select badge metadata.
//!
//! Aligns Windows list scrolling with macOS (maximum 7 visible rows per screen,
//! automatic viewport tracking around `selected_index`, and `Alt+1`–`Alt+9`
//! quick-select slot mapping).

use serde::{Deserialize, Serialize};
use std::ops::Range;

/// Maximum number of list rows visible in a single Plain Surface viewport.
pub const DEFAULT_MAX_VISIBLE_ROWS: usize = 7;

/// Maximum number of quick-select shortcut badges (`Alt+1`..`Alt+9`).
pub const MAX_QUICK_SELECT_SLOTS: usize = 9;

/// Shortcut badge metadata attached to each visible list row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShortcutBadge {
    /// 1-based visible row slot (`1..=9`).
    pub slot: u8,
    /// Absolute index into the backing result list.
    pub item_index: usize,
    /// Primary Windows badge label shown on the row (e.g. `"Alt+1"`).
    pub label: String,
    /// Secondary quick-select label supported by Windows keyboard mapping (e.g. `"Ctrl+1"`).
    pub alternate_label: String,
    /// Whether this row is currently selected.
    pub selected: bool,
}

/// Bounded scrolling window over an arbitrary-length result list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewportWindow {
    /// Index of the first visible item in the list.
    pub offset: usize,
    /// Number of rows visible in this window (`<= max_visible`).
    pub visible_count: usize,
    /// Total number of items in the list.
    pub total_items: usize,
    /// Clamped absolute index of the selected item.
    pub selected_index: usize,
    /// Maximum rows shown per screen (default `7`).
    pub max_visible: usize,
}

impl Default for ViewportWindow {
    fn default() -> Self {
        Self {
            offset: 0,
            visible_count: 0,
            total_items: 0,
            selected_index: 0,
            max_visible: DEFAULT_MAX_VISIBLE_ROWS,
        }
    }
}

impl ViewportWindow {
    /// Computes a viewport window using the default 7-row Plain Surface capacity.
    #[must_use]
    pub const fn for_selection(total_items: usize, selected_index: usize) -> Self {
        Self::compute(total_items, selected_index, 0, DEFAULT_MAX_VISIBLE_ROWS)
    }

    /// Computes a scrolling viewport window that keeps `selected_index` visible
    /// while preserving `previous_offset` whenever the selection stays in view.
    #[must_use]
    pub const fn compute(
        total_items: usize,
        selected_index: usize,
        previous_offset: usize,
        max_visible: usize,
    ) -> Self {
        if total_items == 0 || max_visible == 0 {
            return Self {
                offset: 0,
                visible_count: 0,
                total_items,
                selected_index: 0,
                max_visible,
            };
        }

        let last_index = total_items - 1;
        let selected = if selected_index > last_index {
            last_index
        } else {
            selected_index
        };

        let max_offset = total_items.saturating_sub(max_visible);
        let mut offset = if previous_offset > max_offset {
            max_offset
        } else {
            previous_offset
        };

        if selected < offset {
            offset = selected;
        } else if selected >= offset.saturating_add(max_visible) {
            offset = selected.saturating_add(1).saturating_sub(max_visible);
        }

        let remaining = total_items.saturating_sub(offset);
        let visible_count = if remaining < max_visible {
            remaining
        } else {
            max_visible
        };

        Self {
            offset,
            visible_count,
            total_items,
            selected_index: selected,
            max_visible,
        }
    }

    /// Returns the half-open index range of visible items.
    #[must_use]
    pub const fn visible_range(&self) -> Range<usize> {
        self.offset..self.offset.saturating_add(self.visible_count)
    }

    /// Returns whether additional items exist above the current viewport.
    #[must_use]
    pub const fn has_items_above(&self) -> bool {
        self.offset > 0
    }

    /// Returns whether additional items exist below the current viewport.
    #[must_use]
    pub const fn has_items_below(&self) -> bool {
        self.offset.saturating_add(self.visible_count) < self.total_items
    }

    /// Resolves a 1-based quick-select slot (`1..=9`) to an absolute item index
    /// within the currently visible viewport.
    #[must_use]
    pub const fn resolve_quick_select(&self, slot_1_based: u8) -> Option<usize> {
        if slot_1_based == 0 || slot_1_based as usize > MAX_QUICK_SELECT_SLOTS {
            return None;
        }
        let relative = (slot_1_based - 1) as usize;
        if relative >= self.visible_count {
            return None;
        }
        let absolute = self.offset.saturating_add(relative);
        if absolute < self.total_items {
            Some(absolute)
        } else {
            None
        }
    }

    /// Produces `Alt+1`..`Alt+9` shortcut badge metadata for each visible row.
    #[must_use]
    pub fn shortcut_badges(&self) -> Vec<ShortcutBadge> {
        let count = self.visible_count.min(MAX_QUICK_SELECT_SLOTS);
        let mut badges = Vec::with_capacity(count);
        for slot_zero in 0..count {
            let slot = (slot_zero + 1) as u8;
            let item_index = self.offset.saturating_add(slot_zero);
            badges.push(ShortcutBadge {
                slot,
                item_index,
                label: format!("Alt+{slot}"),
                alternate_label: format!("Ctrl+{slot}"),
                selected: item_index == self.selected_index,
            });
        }
        badges
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_short_lists_never_underflow_or_overflow() {
        let empty = ViewportWindow::for_selection(0, 5);
        assert_eq!(empty.offset, 0);
        assert_eq!(empty.visible_count, 0);
        assert_eq!(empty.visible_range(), 0..0);
        assert!(!empty.has_items_above());
        assert!(!empty.has_items_below());
        assert!(empty.shortcut_badges().is_empty());
        assert_eq!(empty.resolve_quick_select(1), None);

        let short = ViewportWindow::for_selection(4, 2);
        assert_eq!(short.offset, 0);
        assert_eq!(short.visible_count, 4);
        assert_eq!(short.visible_range(), 0..4);
        assert_eq!(short.shortcut_badges().len(), 4);
        assert_eq!(short.shortcut_badges()[0].label, "Alt+1");
        assert_eq!(short.shortcut_badges()[2].label, "Alt+3");
        assert!(short.shortcut_badges()[2].selected);
        assert_eq!(short.resolve_quick_select(4), Some(3));
        assert_eq!(short.resolve_quick_select(5), None);
    }

    #[test]
    fn long_list_scrolls_smoothly_down_and_up_within_seven_rows() {
        // Initial selection stays at offset 0 through index 6.
        let mut window = ViewportWindow::compute(25, 0, 0, DEFAULT_MAX_VISIBLE_ROWS);
        assert_eq!(window.visible_range(), 0..7);
        assert!(!window.has_items_above());
        assert!(window.has_items_below());

        // Advancing to index 6 keeps offset 0 (no jitter).
        window = ViewportWindow::compute(25, 6, window.offset, DEFAULT_MAX_VISIBLE_ROWS);
        assert_eq!(window.visible_range(), 0..7);

        // Advancing to index 7 shifts viewport to 1..8.
        window = ViewportWindow::compute(25, 7, window.offset, DEFAULT_MAX_VISIBLE_ROWS);
        assert_eq!(window.visible_range(), 1..8);
        assert!(window.has_items_above());
        assert!(window.has_items_below());
        assert_eq!(window.resolve_quick_select(1), Some(1));
        assert_eq!(window.resolve_quick_select(7), Some(7));
        assert_eq!(window.resolve_quick_select(8), None);

        // Jumping to the last item (index 24) pins window to 18..25.
        window = ViewportWindow::compute(25, 24, window.offset, DEFAULT_MAX_VISIBLE_ROWS);
        assert_eq!(window.visible_range(), 18..25);
        assert!(!window.has_items_below());
        assert_eq!(window.resolve_quick_select(1), Some(18));
        assert_eq!(window.resolve_quick_select(7), Some(24));

        // Moving back up within 18..25 does not scroll until below 18.
        window = ViewportWindow::compute(25, 20, window.offset, DEFAULT_MAX_VISIBLE_ROWS);
        assert_eq!(window.visible_range(), 18..25);
        window = ViewportWindow::compute(25, 17, window.offset, DEFAULT_MAX_VISIBLE_ROWS);
        assert_eq!(window.visible_range(), 17..24);

        // Wrapping back to index 0 resets offset to 0.
        window = ViewportWindow::compute(25, 0, window.offset, DEFAULT_MAX_VISIBLE_ROWS);
        assert_eq!(window.visible_range(), 0..7);
    }

    #[test]
    fn nine_row_viewport_exposes_alt_1_through_alt_9_badges() {
        let window = ViewportWindow::compute(15, 10, 5, MAX_QUICK_SELECT_SLOTS);
        assert_eq!(window.visible_range(), 5..14);
        let badges = window.shortcut_badges();
        assert_eq!(badges.len(), 9);
        assert_eq!(badges[0].label, "Alt+1");
        assert_eq!(badges[0].alternate_label, "Ctrl+1");
        assert_eq!(badges[0].item_index, 5);
        assert_eq!(badges[8].label, "Alt+9");
        assert_eq!(badges[8].item_index, 13);
        assert_eq!(window.resolve_quick_select(0), None);
        assert_eq!(window.resolve_quick_select(9), Some(13));
        assert_eq!(window.resolve_quick_select(10), None);
    }
}
