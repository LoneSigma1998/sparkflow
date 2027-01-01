//! Explicit high-contrast Plain Surface color tokens, automatic Light/Dark
//! theme resolution (`ThemeMode::{Auto, Light, Dark}`), Obsidian Dark palette,
//! and WCAG AA contrast checks.
//!
//! Guarantees that rendering either a Light or Obsidian Dark Plain Surface
//! launcher panel never degrades body, muted, placeholder, row, button, or
//! filter chip text below WCAG 2.1 AA (`>= 4.5:1`).

use serde::{Deserialize, Serialize};
use sparkflow_ui_protocol::{ChipTone, ColorToken, ColorTokens, ThemeTokens};

/// WCAG 2.1 AA minimum contrast ratio for normal-size text.
pub const WCAG_AA_NORMAL_TEXT_RATIO: f64 = 4.5;

/// Obsidian Dark canonical surface token (`#15171D`).
pub const OBSIDIAN_DARK_SURFACE: Color = Color::rgba(0x15, 0x17, 0x1D, 255);
/// Obsidian Dark elevated / subtle surface token (`#1E2028`).
pub const OBSIDIAN_DARK_SURFACE_SUBTLE: Color = Color::rgba(0x1E, 0x20, 0x28, 255);
/// Obsidian Dark primary ink token (`#F1F5F9`).
pub const OBSIDIAN_DARK_TEXT: Color = Color::rgba(0xF1, 0xF5, 0xF9, 255);
/// Obsidian Dark muted ink / placeholder token (`#9CA3AF`).
pub const OBSIDIAN_DARK_TEXT_MUTED: Color = Color::rgba(0x9C, 0xA3, 0xAF, 255);
/// Obsidian Dark accent highlight token (`#3B82F6`).
pub const OBSIDIAN_DARK_ACCENT: Color = Color::rgba(0x3B, 0x82, 0xF6, 255);

const LIGHT_INK: Color = Color::rgba(15, 23, 42, 255); // #0F172A
const LIGHT_MUTED_SAFE: Color = Color::rgba(71, 85, 105, 255); // #475569 (>= 7.0:1 on #F5F7FA)
const LIGHT_SELECTED_ROW: Color = Color::rgba(238, 242, 246, 255); // #EEF2F6 (matches macOS)
const LIGHT_CHIP_BG: Color = Color::rgba(226, 232, 240, 255); // #E2E8F0
const LIGHT_CARD_BG: Color = Color::rgba(255, 255, 255, 255); // #FFFFFF
const LIGHT_CODE_BG: Color = Color::rgba(241, 245, 249, 255); // #F1F5F9

const DARK_MUTED_SAFE: Color = Color::rgba(203, 213, 225, 255); // #CBD5E1
const PURE_WHITE: Color = Color::rgba(255, 255, 255, 255);
const DARK_SELECTED_ROW: Color = Color::rgba(37, 41, 54, 255); // #252936
const DARK_CHIP_BG: Color = Color::rgba(38, 42, 54, 255); // #262A36
const DARK_CARD_BG: Color = Color::rgba(30, 32, 40, 255); // #1E2028
const DARK_CODE_BG: Color = Color::rgba(21, 23, 29, 255); // #15171D

/// Theme selection policy shared between the Windows shell and render planner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    /// Follow the Windows system Light/Dark preference.
    #[default]
    Auto,
    /// Pin the Light Plain Surface palette.
    Light,
    /// Pin the Obsidian Dark palette.
    Dark,
}

impl ThemeMode {
    /// Resolves this policy against the host OS dark-mode flag.
    #[must_use]
    pub const fn resolve(self, system_dark: bool) -> ResolvedTheme {
        match self {
            Self::Auto => {
                if system_dark {
                    ResolvedTheme::Dark
                } else {
                    ResolvedTheme::Light
                }
            }
            Self::Light => ResolvedTheme::Light,
            Self::Dark => ResolvedTheme::Dark,
        }
    }

    /// Returns whether the resolved surface uses the dark palette.
    #[must_use]
    pub const fn is_dark(self, system_dark: bool) -> bool {
        matches!(self.resolve(system_dark), ResolvedTheme::Dark)
    }
}

/// Concrete resolved surface appearance after evaluating [`ThemeMode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolvedTheme {
    Light,
    Dark,
}

/// Builds a `ThemeTokens` instance populated with the canonical Obsidian Dark
/// palette (`#15171D` / `#1E2028` / `#F1F5F9` / `#9CA3AF` / `#3B82F6`).
#[must_use]
pub fn obsidian_dark_theme_tokens(base: &ThemeTokens) -> ThemeTokens {
    let mut theme = base.clone();
    theme.colors = ColorTokens {
        surface: ColorToken::new("#15171D"),
        surface_subtle: ColorToken::new("#1E2028"),
        text: ColorToken::new("#F1F5F9"),
        text_muted: ColorToken::new("#9CA3AF"),
        accent: ColorToken::new("#3B82F6"),
        risk: ColorToken::new("#DC2626"),
        success: ColorToken::new("#16A34A"),
        border: ColorToken::new("#2D313D"),
    };
    theme
}

/// Builds a `ThemeTokens` instance populated with the canonical Plain Surface
/// light palette while preserving typography, radii, spacing, and density.
#[must_use]
pub fn light_plain_surface_theme_tokens(base: &ThemeTokens) -> ThemeTokens {
    let mut theme = base.clone();
    theme.colors = ThemeTokens::default().colors;
    theme
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Color {
    pub red: u8,
    pub green: u8,
    pub blue: u8,
    pub alpha: u8,
}

impl Color {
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
    pub fn parse(token: &str) -> Option<Self> {
        let b = token.as_bytes();
        if b.first() != Some(&b'#') || !matches!(b.len(), 7 | 9) {
            return None;
        }
        fn h(x: u8) -> Option<u8> {
            match x {
                b'0'..=b'9' => Some(x - b'0'),
                b'a'..=b'f' => Some(x - b'a' + 10),
                b'A'..=b'F' => Some(x - b'A' + 10),
                _ => None,
            }
        }
        let pair = |i: usize| Some(h(b[i])? * 16 + h(b[i + 1])?);
        Some(Self::rgba(
            pair(1)?,
            pair(3)?,
            pair(5)?,
            if b.len() == 9 { pair(7)? } else { 255 },
        ))
    }

    /// Computes WCAG 2.1 relative luminance in `[0.0, 1.0]`.
    #[must_use]
    pub fn relative_luminance(self) -> f64 {
        fn linearize(channel: u8) -> f64 {
            let s = f64::from(channel) / 255.0;
            if s <= 0.03928 {
                s / 12.92
            } else {
                ((s + 0.055) / 1.055).powf(2.4)
            }
        }
        0.2126 * linearize(self.red)
            + 0.7152 * linearize(self.green)
            + 0.0722 * linearize(self.blue)
    }

    /// Computes the WCAG 2.1 contrast ratio in `[1.0, 21.0]`.
    #[must_use]
    pub fn contrast_ratio(self, other: Self) -> f64 {
        let l1 = self.relative_luminance();
        let l2 = other.relative_luminance();
        let (lighter, darker) = if l1 > l2 { (l1, l2) } else { (l2, l1) };
        (lighter + 0.05) / (darker + 0.05)
    }

    /// Returns whether the pair satisfies WCAG AA normal-text contrast (`>= 4.5:1`).
    #[must_use]
    pub fn meets_wcag_aa(self, other: Self) -> bool {
        self.contrast_ratio(other) >= WCAG_AA_NORMAL_TEXT_RATIO
    }

    /// Ensures a foreground color achieves at least `min_ratio` contrast on `background`,
    /// preventing washed-out light-gray-on-white bleed-through when Windows runs in dark mode.
    #[must_use]
    pub fn ensure_contrast_on(preferred: Self, background: Self, min_ratio: f64) -> Self {
        if preferred.contrast_ratio(background) >= min_ratio {
            return preferred;
        }
        let white_ratio = PURE_WHITE.contrast_ratio(background);
        let dark_ratio = LIGHT_INK.contrast_ratio(background);
        if white_ratio >= dark_ratio {
            PURE_WHITE
        } else {
            LIGHT_INK
        }
    }

    #[must_use]
    fn ensure_muted_contrast_on(preferred: Self, background: Self, min_ratio: f64) -> Self {
        if preferred.contrast_ratio(background) >= min_ratio {
            return preferred;
        }
        let candidate = if background.relative_luminance() >= 0.5 {
            LIGHT_MUTED_SAFE
        } else {
            DARK_MUTED_SAFE
        };
        if candidate.contrast_ratio(background) >= min_ratio {
            return candidate;
        }
        Self::ensure_contrast_on(preferred, background, min_ratio)
    }
}

/// Recorded WCAG contrast audit for one foreground/background token pair.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContrastCheck {
    pub pair: String,
    pub foreground: Color,
    pub background: Color,
    pub ratio: f64,
    pub min_required: f64,
    pub passed: bool,
}

impl ContrastCheck {
    #[must_use]
    pub fn evaluate(
        pair: impl Into<String>,
        foreground: Color,
        background: Color,
        min_required: f64,
    ) -> Self {
        let ratio = foreground.contrast_ratio(background);
        Self {
            pair: pair.into(),
            foreground,
            background,
            ratio,
            min_required,
            passed: ratio >= min_required,
        }
    }
}

/// Explicit high-contrast surface, placeholder, row, button, and filter-chip
/// tokens bound into every `RenderPlan` for both Light and Obsidian Dark modes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SurfaceContrastTokens {
    pub resolved_theme: ResolvedTheme,
    pub surface: Color,
    pub surface_subtle: Color,
    pub card_background: Color,
    pub code_background: Color,
    pub border: Color,
    pub text: Color,
    pub text_muted: Color,
    pub search_background: Color,
    pub search_text: Color,
    pub search_placeholder: Color,
    pub selected_row_background: Color,
    pub selected_row_text: Color,
    pub primary_button_background: Color,
    pub primary_button_text: Color,
    pub secondary_button_background: Color,
    pub secondary_button_text: Color,
    pub destructive_button_background: Color,
    pub destructive_button_text: Color,
    pub chip_background: Color,
    pub chip_text: Color,
    pub chip_active_background: Color,
    pub chip_active_text: Color,
    pub chip_success_background: Color,
    pub chip_success_text: Color,
    pub contrast_checks: Vec<ContrastCheck>,
}

impl SurfaceContrastTokens {
    /// Resolves explicit surface, placeholder, button, and filter-chip tokens
    /// from `ThemeTokens` and verifies every pair against WCAG AA (`>= 4.5:1`).
    #[must_use]
    pub fn from_theme(theme: &ThemeTokens) -> Self {
        let surface = parse_token(&theme.colors.surface);
        let surface_subtle = parse_token(&theme.colors.surface_subtle);
        let raw_text = parse_token(&theme.colors.text);
        let raw_muted = parse_token(&theme.colors.text_muted);
        let primary_button_background = parse_token(&theme.colors.accent);
        let border = parse_token(&theme.colors.border);
        let secondary_button_background = border;
        let destructive_button_background = parse_token(&theme.colors.risk);
        let chip_success_background = parse_token(&theme.colors.success);

        let is_light = surface.relative_luminance() >= 0.5;
        let resolved_theme = if is_light {
            ResolvedTheme::Light
        } else {
            ResolvedTheme::Dark
        };

        let text = Color::ensure_contrast_on(raw_text, surface, WCAG_AA_NORMAL_TEXT_RATIO);
        let text_muted =
            Color::ensure_muted_contrast_on(raw_muted, surface, WCAG_AA_NORMAL_TEXT_RATIO);

        let search_background = surface_subtle;
        let search_text =
            Color::ensure_contrast_on(text, search_background, WCAG_AA_NORMAL_TEXT_RATIO);
        let search_placeholder = Color::ensure_muted_contrast_on(
            raw_muted,
            search_background,
            WCAG_AA_NORMAL_TEXT_RATIO,
        );

        let card_background = if is_light {
            LIGHT_CARD_BG
        } else {
            DARK_CARD_BG
        };
        let code_background = if is_light {
            LIGHT_CODE_BG
        } else {
            DARK_CODE_BG
        };

        let selected_row_background = if is_light {
            LIGHT_SELECTED_ROW
        } else {
            DARK_SELECTED_ROW
        };
        let selected_row_text =
            Color::ensure_contrast_on(text, selected_row_background, WCAG_AA_NORMAL_TEXT_RATIO);

        let primary_button_text = Color::ensure_contrast_on(
            PURE_WHITE,
            primary_button_background,
            WCAG_AA_NORMAL_TEXT_RATIO,
        );
        let secondary_button_text =
            Color::ensure_contrast_on(text, secondary_button_background, WCAG_AA_NORMAL_TEXT_RATIO);
        let destructive_button_text = Color::ensure_contrast_on(
            PURE_WHITE,
            destructive_button_background,
            WCAG_AA_NORMAL_TEXT_RATIO,
        );

        let chip_background = if is_light {
            LIGHT_CHIP_BG
        } else {
            DARK_CHIP_BG
        };
        let chip_text = Color::ensure_contrast_on(text, chip_background, WCAG_AA_NORMAL_TEXT_RATIO);
        let chip_active_background = primary_button_background;
        let chip_active_text = Color::ensure_contrast_on(
            PURE_WHITE,
            chip_active_background,
            WCAG_AA_NORMAL_TEXT_RATIO,
        );
        let chip_success_text = Color::ensure_contrast_on(
            PURE_WHITE,
            chip_success_background,
            WCAG_AA_NORMAL_TEXT_RATIO,
        );

        let contrast_checks = vec![
            ContrastCheck::evaluate(
                "body_text_on_surface",
                text,
                surface,
                WCAG_AA_NORMAL_TEXT_RATIO,
            ),
            ContrastCheck::evaluate(
                "muted_text_on_surface",
                text_muted,
                surface,
                WCAG_AA_NORMAL_TEXT_RATIO,
            ),
            ContrastCheck::evaluate(
                "search_text_on_search_background",
                search_text,
                search_background,
                WCAG_AA_NORMAL_TEXT_RATIO,
            ),
            ContrastCheck::evaluate(
                "search_placeholder_on_search_background",
                search_placeholder,
                search_background,
                WCAG_AA_NORMAL_TEXT_RATIO,
            ),
            ContrastCheck::evaluate(
                "selected_row_text_on_background",
                selected_row_text,
                selected_row_background,
                WCAG_AA_NORMAL_TEXT_RATIO,
            ),
            ContrastCheck::evaluate(
                "primary_button_text_on_background",
                primary_button_text,
                primary_button_background,
                WCAG_AA_NORMAL_TEXT_RATIO,
            ),
            ContrastCheck::evaluate(
                "secondary_button_text_on_background",
                secondary_button_text,
                secondary_button_background,
                WCAG_AA_NORMAL_TEXT_RATIO,
            ),
            ContrastCheck::evaluate(
                "destructive_button_text_on_background",
                destructive_button_text,
                destructive_button_background,
                WCAG_AA_NORMAL_TEXT_RATIO,
            ),
            ContrastCheck::evaluate(
                "chip_text_on_background",
                chip_text,
                chip_background,
                WCAG_AA_NORMAL_TEXT_RATIO,
            ),
            ContrastCheck::evaluate(
                "chip_active_text_on_background",
                chip_active_text,
                chip_active_background,
                WCAG_AA_NORMAL_TEXT_RATIO,
            ),
            ContrastCheck::evaluate(
                "chip_success_text_on_background",
                chip_success_text,
                chip_success_background,
                WCAG_AA_NORMAL_TEXT_RATIO,
            ),
        ];

        Self {
            resolved_theme,
            surface,
            surface_subtle,
            card_background,
            code_background,
            border,
            text,
            text_muted,
            search_background,
            search_text,
            search_placeholder,
            selected_row_background,
            selected_row_text,
            primary_button_background,
            primary_button_text,
            secondary_button_background,
            secondary_button_text,
            destructive_button_background,
            destructive_button_text,
            chip_background,
            chip_text,
            chip_active_background,
            chip_active_text,
            chip_success_background,
            chip_success_text,
            contrast_checks,
        }
    }

    /// Resolves high-contrast tokens for an explicit [`ThemeMode`] and OS
    /// dark-mode preference, selecting Obsidian Dark when dark mode applies.
    #[must_use]
    pub fn for_mode(theme: &ThemeTokens, mode: ThemeMode, system_dark: bool) -> Self {
        match mode.resolve(system_dark) {
            ResolvedTheme::Dark => {
                let dark_theme = obsidian_dark_theme_tokens(theme);
                Self::from_theme(&dark_theme)
            }
            ResolvedTheme::Light => {
                let surface_is_dark = parse_token(&theme.colors.surface).relative_luminance() < 0.5;
                if surface_is_dark && matches!(mode, ThemeMode::Light) {
                    let light_theme = light_plain_surface_theme_tokens(theme);
                    Self::from_theme(&light_theme)
                } else {
                    Self::from_theme(theme)
                }
            }
        }
    }

    /// Returns the Obsidian Dark surface token set derived from default typography.
    #[must_use]
    pub fn obsidian_dark() -> Self {
        let dark = obsidian_dark_theme_tokens(&ThemeTokens::default());
        Self::from_theme(&dark)
    }

    /// Resolves a WCAG AA `(background, foreground)` pair for a filter chip tone.
    #[must_use]
    pub const fn chip_colors(&self, tone: ChipTone) -> (Color, Color) {
        match tone {
            ChipTone::Neutral => (self.chip_background, self.chip_text),
            ChipTone::Accent => (self.chip_active_background, self.chip_active_text),
            ChipTone::Risk => (
                self.destructive_button_background,
                self.destructive_button_text,
            ),
            ChipTone::Success => (self.chip_success_background, self.chip_success_text),
        }
    }

    #[must_use]
    pub fn all_checks_passed(&self) -> bool {
        !self.contrast_checks.is_empty() && self.contrast_checks.iter().all(|check| check.passed)
    }

    #[must_use]
    pub fn minimum_contrast_ratio(&self) -> f64 {
        self.contrast_checks
            .iter()
            .map(|check| check.ratio)
            .fold(f64::INFINITY, f64::min)
    }

    #[must_use]
    pub fn check_for(&self, pair: &str) -> Option<&ContrastCheck> {
        self.contrast_checks.iter().find(|check| check.pair == pair)
    }
}

pub(crate) fn parse_token(token: &ColorToken) -> Color {
    Color::parse(&token.value).unwrap_or(Color::rgba(0, 0, 0, 255))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_theme_meets_wcag_aa_across_all_surface_pairs() {
        let tokens = SurfaceContrastTokens::from_theme(&ThemeTokens::default());
        assert_eq!(tokens.resolved_theme, ResolvedTheme::Light);
        assert!(tokens.all_checks_passed());
        assert!(tokens.minimum_contrast_ratio() >= WCAG_AA_NORMAL_TEXT_RATIO);
        assert!(
            tokens
                .primary_button_text
                .meets_wcag_aa(tokens.primary_button_background)
        );
        assert!(
            tokens
                .secondary_button_text
                .meets_wcag_aa(tokens.secondary_button_background)
        );
        assert!(
            tokens
                .destructive_button_text
                .meets_wcag_aa(tokens.destructive_button_background)
        );
        assert!(tokens.chip_text.meets_wcag_aa(tokens.chip_background));
        assert!(
            tokens
                .chip_active_text
                .meets_wcag_aa(tokens.chip_active_background)
        );
    }

    #[test]
    fn low_contrast_placeholder_and_button_tokens_auto_remediate() {
        let mut theme = ThemeTokens::default();
        theme.colors.surface = ColorToken::new("#FFFFFF");
        theme.colors.surface_subtle = ColorToken::new("#F5F7FA");
        theme.colors.text = ColorToken::new("#E5E7EB");
        theme.colors.text_muted = ColorToken::new("#D4D4D8");
        theme.colors.accent = ColorToken::new("#DBEAFE");
        let tokens = SurfaceContrastTokens::from_theme(&theme);
        assert!(tokens.all_checks_passed());
        assert!(
            tokens
                .search_placeholder
                .meets_wcag_aa(tokens.search_background)
        );
        assert!(
            tokens
                .primary_button_text
                .meets_wcag_aa(tokens.primary_button_background)
        );
    }

    #[test]
    fn obsidian_dark_palette_and_theme_mode_resolution_meet_wcag_aa() {
        assert_eq!(ThemeMode::Auto.resolve(false), ResolvedTheme::Light);
        assert_eq!(ThemeMode::Auto.resolve(true), ResolvedTheme::Dark);
        assert_eq!(ThemeMode::Light.resolve(true), ResolvedTheme::Light);
        assert_eq!(ThemeMode::Dark.resolve(false), ResolvedTheme::Dark);

        let dark = SurfaceContrastTokens::for_mode(&ThemeTokens::default(), ThemeMode::Dark, false);
        assert_eq!(dark.resolved_theme, ResolvedTheme::Dark);
        assert_eq!(dark.surface, OBSIDIAN_DARK_SURFACE);
        assert_eq!(dark.surface_subtle, OBSIDIAN_DARK_SURFACE_SUBTLE);
        assert_eq!(dark.text, OBSIDIAN_DARK_TEXT);
        assert_eq!(dark.text_muted, OBSIDIAN_DARK_TEXT_MUTED);
        assert_eq!(dark.primary_button_background, OBSIDIAN_DARK_ACCENT);
        assert_eq!(dark.search_background, OBSIDIAN_DARK_SURFACE_SUBTLE);
        assert!(dark.all_checks_passed());
        assert!(
            dark.minimum_contrast_ratio() >= WCAG_AA_NORMAL_TEXT_RATIO,
            "obsidian dark contrast ratio dropped below AA: {}",
            dark.minimum_contrast_ratio()
        );

        for tone in [
            ChipTone::Neutral,
            ChipTone::Accent,
            ChipTone::Risk,
            ChipTone::Success,
        ] {
            let (bg, fg) = dark.chip_colors(tone);
            assert!(
                fg.meets_wcag_aa(bg),
                "obsidian dark chip tone {tone:?} failed WCAG AA: {:.2}",
                fg.contrast_ratio(bg)
            );
        }

        // Auto mode follows Windows system dark preference, while Light overrides dark input.
        let auto_dark =
            SurfaceContrastTokens::for_mode(&ThemeTokens::default(), ThemeMode::Auto, true);
        assert_eq!(auto_dark.resolved_theme, ResolvedTheme::Dark);
        assert_eq!(auto_dark.surface, OBSIDIAN_DARK_SURFACE);

        let forced_light = SurfaceContrastTokens::for_mode(
            &obsidian_dark_theme_tokens(&ThemeTokens::default()),
            ThemeMode::Light,
            true,
        );
        assert_eq!(forced_light.resolved_theme, ResolvedTheme::Light);
        assert!(forced_light.all_checks_passed());
    }
}
