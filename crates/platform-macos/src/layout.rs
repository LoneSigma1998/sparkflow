//! Fixed geometry for the macOS Plain Surface launcher.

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_surface_dimensions_are_within_acceptance_bounds() {
        let layout = PanelLayout::plain_surface();
        assert!(layout.is_valid());
        assert_eq!(layout.right_width(), 475.0);
    }
}
