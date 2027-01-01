//! Deterministic Plain Surface two-column pixel geometry.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DpiScale {
    pub numerator: u32,
    pub denominator: u32,
}
impl DpiScale {
    #[must_use]
    pub const fn from_percent(percent: u32) -> Option<Self> {
        if percent >= 100 && percent <= 300 {
            Some(Self {
                numerator: percent,
                denominator: 100,
            })
        } else {
            None
        }
    }
    /// Converts a Windows effective DPI (96 = 100%) to a rational scale.
    #[must_use]
    pub const fn from_dpi(dpi: u32) -> Option<Self> {
        if dpi >= 96 && dpi <= 288 {
            Some(Self {
                numerator: dpi,
                denominator: 96,
            })
        } else {
            None
        }
    }

    #[must_use]
    pub const fn standard_100() -> Self {
        Self {
            numerator: 1,
            denominator: 1,
        }
    }
    #[must_use]
    pub const fn as_f32(self) -> f32 {
        self.numerator as f32 / self.denominator as f32
    }
    #[must_use]
    pub const fn logical_to_physical(self, logical: i32) -> i32 {
        ((logical as i64 * self.numerator as i64 + self.denominator as i64 / 2)
            / self.denominator as i64) as i32
    }
    #[must_use]
    pub const fn physical_to_logical(self, physical: i32) -> i32 {
        ((physical as i64 * self.denominator as i64 + self.numerator as i64 / 2)
            / self.numerator as i64) as i32
    }
}
impl Default for DpiScale {
    fn default() -> Self {
        Self::standard_100()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct PixelRect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}
impl PixelRect {
    #[must_use]
    pub const fn new(x: i32, y: i32, width: i32, height: i32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }
    #[must_use]
    pub const fn right(self) -> i32 {
        self.x + self.width
    }
    #[must_use]
    pub const fn bottom(self) -> i32 {
        self.y + self.height
    }
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.width <= 0 || self.height <= 0
    }
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        other.x >= self.x
            && other.y >= self.y
            && other.right() <= self.right()
            && other.bottom() <= self.bottom()
    }
    #[must_use]
    pub const fn intersect(self, clip: Self) -> Self {
        let x = if self.x > clip.x { self.x } else { clip.x };
        let y = if self.y > clip.y { self.y } else { clip.y };
        let right = if self.right() < clip.right() {
            self.right()
        } else {
            clip.right()
        };
        let bottom = if self.bottom() < clip.bottom() {
            self.bottom()
        } else {
            clip.bottom()
        };
        Self::new(
            x,
            y,
            if right - x > 0 { right - x } else { 0 },
            if bottom - y > 0 { bottom - y } else { 0 },
        )
    }
    #[must_use]
    pub fn scale(self, dpi: DpiScale) -> Self {
        Self::new(
            dpi.logical_to_physical(self.x),
            dpi.logical_to_physical(self.y),
            dpi.logical_to_physical(self.width),
            dpi.logical_to_physical(self.height),
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayoutInput {
    pub width: i32,
    pub height: i32,
    pub dpi_percent: u32,
    pub row_count: usize,
    pub focused: bool,
}
impl Default for LayoutInput {
    fn default() -> Self {
        Self {
            width: 900,
            height: 520,
            dpi_percent: 100,
            row_count: 8,
            focused: false,
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum LayoutError {
    #[error("window dimensions must be positive")]
    InvalidWindow,
    #[error("unsupported DPI percent {0}")]
    UnsupportedDpi(u32),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchGeometry {
    pub box_rect: PixelRect,
    pub icon_rect: PixelRect,
    pub icon_viewbox: PixelRect,
    pub text_rect: PixelRect,
    pub shortcut_rect: Option<PixelRect>,
    pub icon_stroke_tenths: u16,
    pub text_gap: i32,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrimitiveGeometry {
    pub id: String,
    pub kind: String,
    pub bounds: PixelRect,
    pub clipped: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayoutGeometry {
    pub window: PixelRect,
    pub left_column: PixelRect,
    pub right_column: PixelRect,
    pub search: SearchGeometry,
    pub rows: Vec<PixelRect>,
    pub right_content: PixelRect,
    pub primitives: BTreeMap<String, PrimitiveGeometry>,
    pub dpi: DpiScale,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PlainSurfaceLayout;
impl PlainSurfaceLayout {
    pub const SEARCH_HEIGHT: i32 = 38;
    pub const SEARCH_ICON_SIZE: i32 = 18;
    pub const SEARCH_VIEWBOX_SIZE: i32 = 20;
    pub const SEARCH_ICON_STROKE_TENTHS: u16 = 18;
    pub const SEARCH_TEXT_GAP: i32 = 8;
    pub const MIN_LEFT_WIDTH: i32 = 272;
    pub const MAX_LEFT_WIDTH: i32 = 296;
    pub const ROW_HEIGHT: i32 = 38;
    pub const COLUMN_GAP: i32 = 1;
    pub fn compute(input: LayoutInput) -> Result<LayoutGeometry, LayoutError> {
        if input.width <= 0 || input.height <= 0 {
            return Err(LayoutError::InvalidWindow);
        };
        let dpi = DpiScale::from_percent(input.dpi_percent)
            .ok_or(LayoutError::UnsupportedDpi(input.dpi_percent))?;
        let logical_w = dpi.physical_to_logical(input.width);
        let logical_h = dpi.physical_to_logical(input.height);
        let left_w = (logical_w / 3).clamp(Self::MIN_LEFT_WIDTH, Self::MAX_LEFT_WIDTH);
        let right_x = left_w + Self::COLUMN_GAP;
        let window = PixelRect::new(0, 0, input.width, input.height);
        let left = PixelRect::new(0, 0, dpi.logical_to_physical(left_w), input.height);
        let right = PixelRect::new(
            dpi.logical_to_physical(right_x),
            0,
            (input.width - dpi.logical_to_physical(right_x)).max(0),
            input.height,
        );
        let pad = 16;
        let search_logical =
            PixelRect::new(pad, 12, (left_w - pad * 2).max(0), Self::SEARCH_HEIGHT);
        let search_box = search_logical.scale(dpi);
        let icon = PixelRect::new(
            search_logical.x + 10,
            search_logical.y + 10,
            Self::SEARCH_ICON_SIZE,
            Self::SEARCH_ICON_SIZE,
        )
        .scale(dpi);
        let viewbox = PixelRect::new(
            search_logical.x + 9,
            search_logical.y + 9,
            Self::SEARCH_VIEWBOX_SIZE,
            Self::SEARCH_VIEWBOX_SIZE,
        )
        .scale(dpi);
        let text_x = search_logical.x + 10 + Self::SEARCH_ICON_SIZE + Self::SEARCH_TEXT_GAP;
        let text = PixelRect::new(
            text_x,
            search_logical.y,
            ((search_logical.right() - text_x) - 44).max(0),
            search_logical.height,
        )
        .scale(dpi);
        let shortcut = (!input.focused).then(|| {
            PixelRect::new(
                search_logical.right() - 36,
                search_logical.y,
                28,
                search_logical.height,
            )
            .scale(dpi)
        });
        let row_start = search_logical.bottom() + 8;
        let mut rows = Vec::with_capacity(input.row_count);
        for idx in 0..input.row_count {
            let y = row_start + (idx as i32 * Self::ROW_HEIGHT);
            rows.push(
                PixelRect::new(pad, y, (left_w - pad * 2).max(0), Self::ROW_HEIGHT)
                    .scale(dpi)
                    .intersect(window),
            );
        }
        let right_content = PixelRect::new(
            right_x + 24,
            24,
            (logical_w - right_x - 48).max(0),
            (logical_h - 48).max(0),
        )
        .scale(dpi);
        let first_row = rows.first().copied().unwrap_or(left);
        let mut geometry = LayoutGeometry {
            window,
            left_column: left,
            right_column: right,
            search: SearchGeometry {
                box_rect: search_box,
                icon_rect: icon,
                icon_viewbox: viewbox,
                text_rect: text,
                shortcut_rect: shortcut,
                icon_stroke_tenths: Self::SEARCH_ICON_STROKE_TENTHS,
                text_gap: dpi.logical_to_physical(Self::SEARCH_TEXT_GAP),
            },
            rows,
            right_content,
            primitives: BTreeMap::new(),
            dpi,
        };
        for (id, kind, bounds) in [
            ("search", "search_field", search_box),
            ("list", "list", left),
            ("action_card", "action_card", right_content),
            ("list_item", "list_item", first_row),
            ("status_dot", "status_dot", first_row),
            ("code_block", "code_block", right_content),
            ("resource_list", "resource_list", right_content),
            ("risk_badge", "risk_badge", right_content),
            ("button", "button", right_content),
            ("keyboard_hint", "keyboard_hint", right_content),
            ("metric", "metric", right_content),
            ("media_preview", "media_preview", right_content),
            ("chip", "chip", right_content),
            ("form", "form", right_content),
            ("field", "field", right_content),
            ("progress", "progress", right_content),
            ("stream", "stream", right_content),
            ("notice", "notice", right_content),
        ] {
            let clipped = bounds.intersect(window);
            geometry.primitives.insert(
                id.into(),
                PrimitiveGeometry {
                    id: id.into(),
                    kind: kind.into(),
                    bounds: clipped,
                    clipped: clipped != bounds,
                },
            );
        }
        Ok(geometry)
    }
    #[must_use]
    pub fn clip_to_window(rect: PixelRect, window: PixelRect) -> PixelRect {
        rect.intersect(window)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scales_and_aligns_required_sizes() {
        for percent in [100, 125, 150, 200] {
            let g = PlainSurfaceLayout::compute(LayoutInput {
                width: (900.0 * percent as f32 / 100.0) as i32,
                height: (520.0 * percent as f32 / 100.0) as i32,
                dpi_percent: percent,
                row_count: 3,
                focused: false,
            })
            .expect("geometry");
            assert_eq!(
                g.search.box_rect.height,
                DpiScale::from_percent(percent)
                    .expect("dpi")
                    .logical_to_physical(38)
            );
            assert_eq!(
                g.search.icon_rect.width,
                DpiScale::from_percent(percent)
                    .expect("dpi")
                    .logical_to_physical(18)
            );
            assert!(g.window.contains(g.left_column));
            assert!(g.window.contains(g.right_column));
        }
    }
    #[test]
    fn focus_hides_shortcut_and_clip_prevents_white_border() {
        let i = LayoutInput {
            focused: true,
            ..LayoutInput::default()
        };
        let g = PlainSurfaceLayout::compute(i).expect("geometry");
        assert!(g.search.shortcut_rect.is_none());
        assert_eq!(
            PlainSurfaceLayout::clip_to_window(PixelRect::new(-5, -5, 20, 20), g.window),
            PixelRect::new(0, 0, 15, 15)
        );
    }
    #[test]
    fn invalid_inputs_fail_closed() {
        assert_eq!(
            PlainSurfaceLayout::compute(LayoutInput {
                width: 0,
                ..LayoutInput::default()
            }),
            Err(LayoutError::InvalidWindow)
        );
        assert!(
            PlainSurfaceLayout::compute(LayoutInput {
                dpi_percent: 175,
                ..LayoutInput::default()
            })
            .is_ok()
        );
        assert!(
            PlainSurfaceLayout::compute(LayoutInput {
                dpi_percent: 300,
                ..LayoutInput::default()
            })
            .is_ok()
        );
        assert_eq!(
            DpiScale::from_dpi(168),
            Some(DpiScale {
                numerator: 168,
                denominator: 96
            })
        );
        assert!(DpiScale::from_dpi(289).is_none());
    }
}
