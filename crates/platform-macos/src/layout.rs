//! Fixed geometry, viewport scrolling, and multi-monitor placement math for the
//! macOS Plain Surface launcher.

use std::ops::Range;

/// Default number of visible list rows per screen in the Plain Surface left rail.
pub const DEFAULT_VISIBLE_ROWS: usize = 7;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PanelLayout {
    pub width: f64,
    pub height: f64,
    pub left_width: f64,
    pub divider_width: f64,
    pub search_height: f64,
    pub row_height: f64,
    pub status_height: f64,
    pub corner_radius: f64,
}

pub type WindowGeometry = PanelLayout;

impl PanelLayout {
    #[must_use]
    pub const fn plain_surface() -> Self {
        Self {
            width: 760.0,
            height: 460.0,
            left_width: 284.0,
            divider_width: 1.0,
            search_height: 38.0,
            row_height: 38.0,
            status_height: 34.0,
            corner_radius: 16.0,
        }
    }

    #[must_use]
    pub const fn right_width(self) -> f64 {
        self.width - self.left_width - self.divider_width
    }

    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.width >= 740.0
            && self.width <= 780.0
            && self.height >= 440.0
            && self.height <= 480.0
            && self.left_width == 284.0
            && self.divider_width == 1.0
            && self.search_height == 38.0
            && self.row_height == 38.0
            && self.status_height == 34.0
            && self.corner_radius == 16.0
    }
}

/// Pure scrolling window that keeps `selected_index` visible across arbitrarily
/// long result lists without truncating beyond `max_visible`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewportWindow {
    offset: usize,
    max_visible: usize,
}

impl Default for ViewportWindow {
    fn default() -> Self {
        Self::default_plain_surface()
    }
}

impl ViewportWindow {
    #[must_use]
    pub const fn new(max_visible: usize) -> Self {
        let clamped = if max_visible == 0 { 1 } else { max_visible };
        Self {
            offset: 0,
            max_visible: clamped,
        }
    }

    #[must_use]
    pub const fn default_plain_surface() -> Self {
        Self::new(DEFAULT_VISIBLE_ROWS)
    }

    #[must_use]
    pub const fn offset(self) -> usize {
        self.offset
    }

    #[must_use]
    pub const fn max_visible(self) -> usize {
        self.max_visible
    }

    /// Updates the scroll offset so `selected_index` stays inside the visible
    /// window and returns the visible range `start..end` within `0..total_items`.
    pub fn sync(&mut self, total_items: usize, selected_index: usize) -> Range<usize> {
        if total_items == 0 {
            self.offset = 0;
            return 0..0;
        }
        let visible = total_items.min(self.max_visible);
        let selected = selected_index.min(total_items - 1);
        let max_offset = total_items.saturating_sub(visible);
        if self.offset > max_offset {
            self.offset = max_offset;
        }
        if selected < self.offset {
            self.offset = selected;
        } else if selected >= self.offset + visible {
            self.offset = selected + 1 - visible;
        }
        self.offset..(self.offset + visible)
    }

    /// Returns the currently visible slice range without modifying `offset`.
    #[must_use]
    pub fn visible_range(self, total_items: usize) -> Range<usize> {
        if total_items == 0 {
            return 0..0;
        }
        let visible = total_items.min(self.max_visible);
        let start = self.offset.min(total_items.saturating_sub(visible));
        start..(start + visible)
    }

    /// Returns the monochrome shortcut badge (`⌘1`..`⌘9`) for a 0-based visible row.
    #[must_use]
    pub const fn shortcut_badge(visible_row: usize) -> Option<&'static str> {
        match visible_row {
            0 => Some("⌘1"),
            1 => Some("⌘2"),
            2 => Some("⌘3"),
            3 => Some("⌘4"),
            4 => Some("⌘5"),
            5 => Some("⌘6"),
            6 => Some("⌘7"),
            7 => Some("⌘8"),
            8 => Some("⌘9"),
            _ => None,
        }
    }

    /// Resolves a 1-based shortcut slot (`1..=9`) to its global item index.
    #[must_use]
    pub fn global_index_for_shortcut(self, total_items: usize, slot: usize) -> Option<usize> {
        if !(1..=9).contains(&slot) {
            return None;
        }
        let visible_row = slot - 1;
        let range = self.visible_range(total_items);
        let candidate = range.start.checked_add(visible_row)?;
        (candidate < range.end).then_some(candidate)
    }
}

/// 2D point in AppKit global screen coordinates (origin at bottom-left, +Y up).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ScreenPoint {
    pub x: f64,
    pub y: f64,
}

impl ScreenPoint {
    #[must_use]
    pub const fn new(x: f64, y: f64) -> Self {
        Self { x, y }
    }
}

/// Axis-aligned rectangle in AppKit global screen coordinates (origin at bottom-left, +Y up).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ScreenRect {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

impl ScreenRect {
    #[must_use]
    pub const fn new(x: f64, y: f64, width: f64, height: f64) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    #[must_use]
    pub fn contains(self, point: ScreenPoint) -> bool {
        point.x >= self.x
            && point.x < self.x + self.width
            && point.y >= self.y
            && point.y < self.y + self.height
    }

    #[must_use]
    pub fn contains_inclusive(self, point: ScreenPoint) -> bool {
        point.x >= self.x
            && point.x <= self.x + self.width
            && point.y >= self.y
            && point.y <= self.y + self.height
    }
}

/// Selects the display matching the mouse pointer, falling back to the primary
/// screen (index 0) when the cursor lies outside all reported rects.
#[must_use]
pub fn select_screen_for_cursor(screens: &[ScreenRect], cursor: ScreenPoint) -> Option<usize> {
    screens
        .iter()
        .position(|screen| screen.contains(cursor))
        .or_else(|| {
            screens
                .iter()
                .position(|screen| screen.contains_inclusive(cursor))
        })
        .or_else(|| (!screens.is_empty()).then_some(0))
}

/// Computes the Alfred 6 golden launcher origin in AppKit bottom-left coordinates:
/// horizontally centered and vertically positioned in the upper-middle third
/// (1/3 of available vertical slack above the panel, 2/3 below).
#[must_use]
pub fn panel_origin_for_screen(visible_frame: ScreenRect, panel: PanelLayout) -> ScreenPoint {
    let horizontal_slack = (visible_frame.width - panel.width).max(0.0);
    let vertical_slack = (visible_frame.height - panel.height).max(0.0);
    let x = visible_frame.x + (horizontal_slack / 2.0).floor();
    let y = visible_frame.y + (vertical_slack * (2.0 / 3.0)).floor();
    ScreenPoint::new(x, y)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_surface_dimensions_are_within_acceptance_bounds() {
        let layout = PanelLayout::plain_surface();
        assert!(layout.is_valid());
        assert_eq!(layout.right_width(), 475.0);
    }

    #[test]
    fn viewport_scrolls_smoothly_across_long_lists() {
        let mut viewport = ViewportWindow::default_plain_surface();
        assert_eq!(viewport.sync(0, 0), 0..0);
        assert_eq!(viewport.sync(3, 1), 0..3);

        // 40-item list: stays at 0..7 while moving within first 7 items.
        for selected in 0..7 {
            assert_eq!(viewport.sync(40, selected), 0..7);
        }
        // Moving to index 7 scrolls down by 1 -> 1..8.
        assert_eq!(viewport.sync(40, 7), 1..8);
        // Moving to index 23 scrolls to 17..24.
        assert_eq!(viewport.sync(40, 23), 17..24);
        // Jumping to the last item (index 99 in 100 items) shows 93..100.
        assert_eq!(viewport.sync(100, 99), 93..100);
        // Moving up within 93..100 keeps window stable until crossing top edge.
        assert_eq!(viewport.sync(100, 95), 93..100);
        assert_eq!(viewport.sync(100, 93), 93..100);
        // Moving up past 93 scrolls window up to 92..99.
        assert_eq!(viewport.sync(100, 92), 92..99);
        // Wrapping back to 0 snaps cleanly to 0..7.
        assert_eq!(viewport.sync(100, 0), 0..7);
    }

    #[test]
    fn viewport_clamps_offset_when_result_list_shrinks() {
        let mut viewport = ViewportWindow::new(7);
        assert_eq!(viewport.sync(50, 30), 24..31);
        // User types another character and results shrink to 4 items.
        assert_eq!(viewport.sync(4, 2), 0..4);
        assert_eq!(viewport.offset(), 0);
    }

    #[test]
    fn viewport_shortcut_badges_and_global_indices_align() {
        assert_eq!(ViewportWindow::shortcut_badge(0), Some("⌘1"));
        assert_eq!(ViewportWindow::shortcut_badge(6), Some("⌘7"));
        assert_eq!(ViewportWindow::shortcut_badge(8), Some("⌘9"));
        assert_eq!(ViewportWindow::shortcut_badge(9), None);

        let mut viewport = ViewportWindow::new(7);
        viewport.sync(25, 10); // range 4..11
        assert_eq!(viewport.global_index_for_shortcut(25, 1), Some(4));
        assert_eq!(viewport.global_index_for_shortcut(25, 7), Some(10));
        assert_eq!(viewport.global_index_for_shortcut(25, 8), None);
        assert_eq!(viewport.global_index_for_shortcut(25, 0), None);
    }

    #[test]
    fn multi_monitor_selection_and_upper_third_positioning() {
        let primary = ScreenRect::new(0.0, 0.0, 1440.0, 900.0);
        let left_external = ScreenRect::new(-1920.0, 0.0, 1920.0, 1080.0);
        let right_external = ScreenRect::new(1440.0, -180.0, 2560.0, 1440.0);
        let screens = [primary, left_external, right_external];

        assert_eq!(
            select_screen_for_cursor(&screens, ScreenPoint::new(500.0, 400.0)),
            Some(0)
        );
        assert_eq!(
            select_screen_for_cursor(&screens, ScreenPoint::new(-400.0, 600.0)),
            Some(1)
        );
        assert_eq!(
            select_screen_for_cursor(&screens, ScreenPoint::new(2000.0, 200.0)),
            Some(2)
        );
        // Out-of-bounds cursor safely falls back to primary display.
        assert_eq!(
            select_screen_for_cursor(&screens, ScreenPoint::new(9999.0, 9999.0)),
            Some(0)
        );
        assert_eq!(
            select_screen_for_cursor(&[], ScreenPoint::new(0.0, 0.0)),
            None
        );

        let panel = PanelLayout::plain_surface();
        let origin_primary =
            panel_origin_for_screen(ScreenRect::new(0.0, 0.0, 1440.0, 875.0), panel);
        assert_eq!(origin_primary.x, 340.0);
        // Upper-middle third: bottom margin is 2/3 of (875 - 460) = 276.66 -> floor 276.0.
        assert_eq!(origin_primary.y, 276.0);
        assert!(origin_primary.y + panel.height <= 875.0);

        let origin_left =
            panel_origin_for_screen(ScreenRect::new(-1920.0, 0.0, 1920.0, 1055.0), panel);
        assert_eq!(origin_left.x, -1920.0 + 580.0);
        assert_eq!(origin_left.y, 396.0);

        // Compact screen smaller than panel still clamps cleanly inside visible frame.
        let origin_tiny = panel_origin_for_screen(ScreenRect::new(10.0, 20.0, 640.0, 400.0), panel);
        assert_eq!(origin_tiny, ScreenPoint::new(10.0, 20.0));
    }
}
