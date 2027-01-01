//! Cross-platform Plain Surface theme values.
//!
//! The AppKit renderer consumes these values, while the parser and defaults stay
//! platform independent so they can be tested on every build host.

use sparkflow_ui_protocol::ThemeTokens;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RgbColor {
    pub red: u8,
    pub green: u8,
    pub blue: u8,
    pub alpha: u8,
}

impl RgbColor {
    #[must_use]
    pub const fn rgb(red: u8, green: u8, blue: u8) -> Self {
        Self {
            red,
            green,
            blue,
            alpha: 255,
        }
    }

    #[must_use]
    pub const fn rgba(red: u8, green: u8, blue: u8, alpha: u8) -> Self {
        Self {
            red,
            green,
            blue,
            alpha,
        }
    }

    #[must_use]
    pub fn from_hex(value: &str) -> Option<Self> {
        let bytes = value.as_bytes();
        if bytes.len() != 7 && bytes.len() != 9 || bytes.first() != Some(&b'#') {
            return None;
        }
        let parse = |slice: &[u8]| {
            std::str::from_utf8(slice)
                .ok()
                .and_then(|part| u8::from_str_radix(part, 16).ok())
        };
        let red = parse(&bytes[1..3])?;
        let green = parse(&bytes[3..5])?;
        let blue = parse(&bytes[5..7])?;
        let alpha = if bytes.len() == 9 {
            parse(&bytes[7..9])?
        } else {
            255
        };
        Some(Self::rgba(red, green, blue, alpha))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlainSurfaceTheme {
    pub surface: RgbColor,
    pub surface_subtle: RgbColor,
    pub text: RgbColor,
    pub text_muted: RgbColor,
    pub accent: RgbColor,
    pub risk: RgbColor,
    pub success: RgbColor,
    pub border: RgbColor,
    pub divider: RgbColor,
    pub selected: RgbColor,
    pub risk_surface: RgbColor,
}

impl PlainSurfaceTheme {
    #[must_use]
    pub const fn light() -> Self {
        Self {
            surface: RgbColor::rgb(250, 251, 252),
            surface_subtle: RgbColor::rgb(255, 255, 255),
            text: RgbColor::rgb(15, 23, 42),
            text_muted: RgbColor::rgb(100, 116, 139),
            accent: RgbColor::rgb(37, 99, 235),
            risk: RgbColor::rgb(220, 38, 38),
            success: RgbColor::rgb(22, 163, 74),
            border: RgbColor::rgb(226, 232, 240),
            divider: RgbColor::rgb(229, 231, 235),
            selected: RgbColor::rgb(238, 242, 246),
            risk_surface: RgbColor::rgb(254, 242, 242),
        }
    }

    #[must_use]
    pub const fn dark() -> Self {
        Self {
            surface: RgbColor::rgb(28, 31, 36),
            surface_subtle: RgbColor::rgb(35, 39, 46),
            text: RgbColor::rgb(241, 245, 249),
            text_muted: RgbColor::rgb(148, 163, 184),
            accent: RgbColor::rgb(96, 165, 250),
            risk: RgbColor::rgb(248, 113, 113),
            success: RgbColor::rgb(74, 222, 128),
            border: RgbColor::rgb(71, 85, 105),
            divider: RgbColor::rgb(51, 65, 85),
            selected: RgbColor::rgb(51, 58, 68),
            risk_surface: RgbColor::rgb(69, 39, 43),
        }
    }

    #[must_use]
    pub fn from_tokens(tokens: &ThemeTokens) -> Self {
        let fallback = Self::light();
        Self {
            surface: parse_or(&tokens.colors.surface.value, fallback.surface),
            surface_subtle: parse_or(&tokens.colors.surface_subtle.value, fallback.surface_subtle),
            text: parse_or(&tokens.colors.text.value, fallback.text),
            text_muted: parse_or(&tokens.colors.text_muted.value, fallback.text_muted),
            accent: parse_or(&tokens.colors.accent.value, fallback.accent),
            risk: parse_or(&tokens.colors.risk.value, fallback.risk),
            success: parse_or(&tokens.colors.success.value, fallback.success),
            border: parse_or(&tokens.colors.border.value, fallback.border),
            divider: fallback.divider,
            selected: fallback.selected,
            risk_surface: fallback.risk_surface,
        }
    }
}

fn parse_or(value: &str, fallback: RgbColor) -> RgbColor {
    RgbColor::from_hex(value).unwrap_or(fallback)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rgb_and_rgba_tokens() {
        assert_eq!(
            RgbColor::from_hex("#FAFBFC"),
            Some(RgbColor::rgb(250, 251, 252))
        );
        assert_eq!(
            RgbColor::from_hex("#10203040"),
            Some(RgbColor::rgba(16, 32, 48, 64))
        );
        assert_eq!(RgbColor::from_hex("rgb(1,2,3)"), None);
    }

    #[test]
    fn light_theme_matches_plain_surface_baseline() {
        let theme = PlainSurfaceTheme::light();
        assert_eq!(theme.surface, RgbColor::rgb(250, 251, 252));
        assert_eq!(theme.border, RgbColor::rgb(226, 232, 240));
        assert_eq!(theme.selected, RgbColor::rgb(238, 242, 246));
    }

    #[test]
    fn protocol_tokens_are_preserved_when_valid() {
        let mut tokens = ThemeTokens::default();
        tokens.colors.accent.value = "#123456".into();
        assert_eq!(
            PlainSurfaceTheme::from_tokens(&tokens).accent,
            RgbColor::rgb(18, 52, 86)
        );
    }
}
