//! Cross-platform Plain Surface theme values and automatic macOS appearance
//! resolution (`ThemeMode::{Auto, Light, Dark}` + Obsidian Dark palette).
//!
//! The AppKit renderer consumes these values, while the parser, polarity guard,
//! and defaults stay platform independent so they can be tested on every host.

use sparkflow_ui_protocol::ThemeTokens;

/// Theme mode for the Plain Surface shell.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ThemeMode {
    /// Follow the host OS appearance (`NSApplication.effectiveAppearance` /
    /// `.GlobalPreferences` `AppleInterfaceStyle == "Dark"` on macOS).
    #[default]
    Auto,
    /// Force the crisp Plain Surface light theme.
    Light,
    /// Force the Obsidian Dark theme.
    Dark,
}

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

    /// Returns whether this color has dark perceived luminance (BT.601 luma < 128).
    #[must_use]
    pub const fn is_dark(self) -> bool {
        let luma = (self.red as u32) * 299 + (self.green as u32) * 587 + (self.blue as u32) * 114;
        luma < 128_000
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

    /// Obsidian Dark high-contrast palette tuned for macOS Dark Aqua.
    #[must_use]
    pub const fn obsidian_dark() -> Self {
        Self {
            surface: RgbColor::rgb(0x15, 0x17, 0x1D),
            surface_subtle: RgbColor::rgb(0x1E, 0x20, 0x28),
            text: RgbColor::rgb(0xF1, 0xF5, 0xF9),
            text_muted: RgbColor::rgb(0x9C, 0xA3, 0xAF),
            accent: RgbColor::rgb(0x3B, 0x82, 0xF6),
            risk: RgbColor::rgb(0xF5, 0x9E, 0x0B),
            success: RgbColor::rgb(0x34, 0xD3, 0x99),
            border: RgbColor::rgba(0xFF, 0xFF, 0xFF, 0x1F),
            divider: RgbColor::rgba(0xFF, 0xFF, 0xFF, 0x14),
            selected: RgbColor::rgb(0x25, 0x28, 0x34),
            risk_surface: RgbColor::rgba(0xF5, 0x9E, 0x0B, 0x24),
        }
    }

    /// Returns whether this theme uses a dark surface polarity.
    #[must_use]
    pub const fn is_dark(self) -> bool {
        self.surface.is_dark()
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

/// Detects whether macOS currently prefers Dark Mode via `.GlobalPreferences`
/// (`AppleInterfaceStyle == "Dark"`). Always returns `false` on non-macOS hosts.
#[cfg(target_os = "macos")]
#[must_use]
pub fn detect_system_dark_mode() -> bool {
    use objc2_foundation::{NSString, NSUserDefaults};

    let defaults = NSUserDefaults::standardUserDefaults();
    let key = NSString::from_str("AppleInterfaceStyle");
    defaults
        .stringForKey(&key)
        .is_some_and(|style| style.to_string().eq_ignore_ascii_case("Dark"))
}

/// Detects whether the host OS prefers Dark Mode (stubbed to `false` off macOS).
#[cfg(not(target_os = "macos"))]
#[must_use]
pub const fn detect_system_dark_mode() -> bool {
    false
}

/// Resolves the active [`PlainSurfaceTheme`] for `mode` and protocol `tokens`
/// using an explicit `system_is_dark` signal.
///
/// Prevents dark/light polarity bleed (for example, default light protocol
/// tokens will never turn an Obsidian Dark surface white or text illegible).
#[must_use]
pub fn resolve_theme_with_system(
    mode: ThemeMode,
    tokens: &ThemeTokens,
    system_is_dark: bool,
) -> PlainSurfaceTheme {
    let use_dark = match mode {
        ThemeMode::Auto => system_is_dark,
        ThemeMode::Light => false,
        ThemeMode::Dark => true,
    };
    let default_tokens = ThemeTokens::default();
    let base = if use_dark {
        PlainSurfaceTheme::obsidian_dark()
    } else {
        PlainSurfaceTheme::light()
    };

    let custom_or = |raw: &str, default_raw: &str, fallback: RgbColor| -> RgbColor {
        if raw == default_raw {
            return fallback;
        }
        RgbColor::from_hex(raw).unwrap_or(fallback)
    };

    let surface_candidate = custom_or(
        &tokens.colors.surface.value,
        &default_tokens.colors.surface.value,
        base.surface,
    );
    let surface_matches_polarity = surface_candidate.is_dark() == use_dark;
    let surface = if surface_matches_polarity {
        surface_candidate
    } else {
        base.surface
    };

    let surface_subtle_candidate = custom_or(
        &tokens.colors.surface_subtle.value,
        &default_tokens.colors.surface_subtle.value,
        base.surface_subtle,
    );
    let surface_subtle = if surface_subtle_candidate.is_dark() == use_dark {
        surface_subtle_candidate
    } else {
        base.surface_subtle
    };

    let text_candidate = custom_or(
        &tokens.colors.text.value,
        &default_tokens.colors.text.value,
        base.text,
    );
    let text = if text_candidate.is_dark() != use_dark {
        text_candidate
    } else {
        base.text
    };

    let text_muted = if surface_matches_polarity {
        custom_or(
            &tokens.colors.text_muted.value,
            &default_tokens.colors.text_muted.value,
            base.text_muted,
        )
    } else {
        base.text_muted
    };

    let border = if surface_matches_polarity {
        custom_or(
            &tokens.colors.border.value,
            &default_tokens.colors.border.value,
            base.border,
        )
    } else {
        base.border
    };

    let risk = if surface_matches_polarity {
        custom_or(
            &tokens.colors.risk.value,
            &default_tokens.colors.risk.value,
            base.risk,
        )
    } else {
        base.risk
    };

    let risk_surface = if risk == base.risk {
        base.risk_surface
    } else {
        RgbColor::rgba(
            risk.red,
            risk.green,
            risk.blue,
            if use_dark { 0x24 } else { 0x1A },
        )
    };

    PlainSurfaceTheme {
        surface,
        surface_subtle,
        text,
        text_muted,
        accent: custom_or(
            &tokens.colors.accent.value,
            &default_tokens.colors.accent.value,
            base.accent,
        ),
        risk,
        success: custom_or(
            &tokens.colors.success.value,
            &default_tokens.colors.success.value,
            base.success,
        ),
        border,
        divider: base.divider,
        selected: base.selected,
        risk_surface,
    }
}

/// Resolves the active [`PlainSurfaceTheme`] against live system appearance.
#[must_use]
pub fn resolve_theme(mode: ThemeMode, tokens: &ThemeTokens) -> PlainSurfaceTheme {
    resolve_theme_with_system(mode, tokens, detect_system_dark_mode())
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
        assert_eq!(
            RgbColor::from_hex("#FFFFFF1F"),
            Some(RgbColor::rgba(255, 255, 255, 31))
        );
        assert_eq!(RgbColor::from_hex("rgb(1,2,3)"), None);
    }

    #[test]
    fn light_theme_matches_plain_surface_baseline() {
        let theme = PlainSurfaceTheme::light();
        assert_eq!(theme.surface, RgbColor::rgb(250, 251, 252));
        assert_eq!(theme.border, RgbColor::rgb(226, 232, 240));
        assert_eq!(theme.selected, RgbColor::rgb(238, 242, 246));
        assert!(!theme.is_dark());
    }

    #[test]
    fn obsidian_dark_palette_matches_exact_spec() {
        let theme = PlainSurfaceTheme::obsidian_dark();
        assert_eq!(theme.surface, RgbColor::from_hex("#15171D").unwrap());
        assert_eq!(theme.surface_subtle, RgbColor::from_hex("#1E2028").unwrap());
        assert_eq!(theme.selected, RgbColor::from_hex("#252834").unwrap());
        assert_eq!(theme.border, RgbColor::from_hex("#FFFFFF1F").unwrap());
        assert_eq!(theme.text, RgbColor::from_hex("#F1F5F9").unwrap());
        assert_eq!(theme.text_muted, RgbColor::from_hex("#9CA3AF").unwrap());
        assert_eq!(theme.accent, RgbColor::from_hex("#3B82F6").unwrap());
        assert_eq!(theme.risk, RgbColor::from_hex("#F59E0B").unwrap());
        assert!(theme.is_dark());
    }

    #[test]
    fn resolve_theme_handles_auto_light_dark_without_polarity_bleed() {
        let defaults = ThemeTokens::default();
        assert_eq!(
            resolve_theme_with_system(ThemeMode::Light, &defaults, true),
            PlainSurfaceTheme::light()
        );
        assert_eq!(
            resolve_theme_with_system(ThemeMode::Dark, &defaults, false),
            PlainSurfaceTheme::obsidian_dark()
        );
        assert_eq!(
            resolve_theme_with_system(ThemeMode::Auto, &defaults, false),
            PlainSurfaceTheme::light()
        );
        assert_eq!(
            resolve_theme_with_system(ThemeMode::Auto, &defaults, true),
            PlainSurfaceTheme::obsidian_dark()
        );

        // Custom light tokens must not wash out Obsidian Dark surface or text.
        let mut mixed = ThemeTokens::default();
        mixed.colors.surface.value = "#F8FAFC".into();
        mixed.colors.text.value = "#0B0E14".into();
        mixed.colors.accent.value = "#8B5CF6".into();
        let dark_resolved = resolve_theme_with_system(ThemeMode::Dark, &mixed, false);
        assert_eq!(
            dark_resolved.surface,
            PlainSurfaceTheme::obsidian_dark().surface
        );
        assert_eq!(dark_resolved.text, PlainSurfaceTheme::obsidian_dark().text);
        assert_eq!(dark_resolved.accent, RgbColor::from_hex("#8B5CF6").unwrap());

        // Custom dark tokens must not make Light mode unreadable.
        let mut dark_tokens = ThemeTokens::default();
        dark_tokens.colors.surface.value = "#101218".into();
        dark_tokens.colors.text.value = "#F9FAFB".into();
        let light_resolved = resolve_theme_with_system(ThemeMode::Light, &dark_tokens, true);
        assert_eq!(light_resolved.surface, PlainSurfaceTheme::light().surface);
        assert_eq!(light_resolved.text, PlainSurfaceTheme::light().text);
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

    #[test]
    fn dark_risk_badge_keeps_consistent_surface_and_ignores_light_polarity_bleed() {
        // Light-surface tokens carrying light red `#DC2626` must not clash with
        // Obsidian Dark's amber risk surface when forced into Dark mode.
        let mut light_tokens = ThemeTokens::default();
        light_tokens.colors.surface.value = "#FAFBFC".into();
        light_tokens.colors.risk.value = "#DC2626".into();
        let resolved_dark = resolve_theme_with_system(ThemeMode::Dark, &light_tokens, false);
        assert_eq!(resolved_dark.risk, PlainSurfaceTheme::obsidian_dark().risk);
        assert_eq!(
            resolved_dark.risk_surface,
            PlainSurfaceTheme::obsidian_dark().risk_surface
        );

        // Dark-surface tokens with a custom risk hue derive a matching risk_surface.
        let mut dark_custom = ThemeTokens::default();
        dark_custom.colors.surface.value = "#15171D".into();
        dark_custom.colors.risk.value = "#F87171".into();
        let custom_resolved = resolve_theme_with_system(ThemeMode::Dark, &dark_custom, true);
        assert_eq!(custom_resolved.risk, RgbColor::rgb(0xF8, 0x71, 0x71));
        assert_eq!(
            custom_resolved.risk_surface,
            RgbColor::rgba(0xF8, 0x71, 0x71, 0x24)
        );
    }
}
