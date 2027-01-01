use sparkflow_platform_macos::{PanelLayout, PlainSurfaceTheme};
use sparkflow_platform_windows::{LayoutInput, PlainSurfaceLayout};
use sparkflow_ui_protocol::ThemeTokens;

#[test]
fn dpi_geometry_preserves_plain_surface_invariants() {
    let tokens = ThemeTokens::default();
    assert!(tokens.colors.accent.is_valid());
    assert_eq!(PlainSurfaceTheme::from_tokens(&tokens).accent.red, 37);
    assert!(PanelLayout::plain_surface().is_valid());

    for percent in [100_u32, 150, 200] {
        let width = 900 * percent as i32 / 100;
        let height = 520 * percent as i32 / 100;
        let geometry = PlainSurfaceLayout::compute(LayoutInput {
            width,
            height,
            dpi_percent: percent,
            row_count: 12,
            focused: false,
        })
        .expect("supported DPI geometry");
        assert_eq!(geometry.window.width, width);
        assert_eq!(geometry.window.height, height);
        let percent = percent as i32;
        assert_eq!(geometry.search.box_rect.height, (38 * percent + 50) / 100);
        assert_eq!(geometry.search.icon_rect.width, (18 * percent + 50) / 100);
        assert_eq!(geometry.search.text_gap, (8 * percent + 50) / 100);
        assert_eq!(geometry.search.icon_stroke_tenths, 18);
        assert!(geometry.window.contains(geometry.left_column));
        assert!(geometry.window.contains(geometry.right_column));
        assert!(
            geometry
                .rows
                .iter()
                .all(|row| geometry.window.contains(*row))
        );
        assert!(
            geometry
                .primitives
                .values()
                .all(|primitive| geometry.window.contains(primitive.bounds))
        );
    }
}
