//! Explicit high-contrast Plain Surface color tokens and WCAG AA contrast checks.
//!
//! Guarantees that rendering a light Plain Surface launcher panel under a
//! Windows dark system theme never degrades placeholder, row, or button text
//! into unreadable light-gray-on-white contrast.

use serde::{Deserialize, Serialize};
use sparkflow_ui_protocol::{ColorToken, ThemeTokens};

/// WCAG 2.1 AA minimum contrast ratio for normal-size text.
pub const WCAG_AA_NORMAL_TEXT_RATIO: f64 = 4.5;

const LIGHT_INK: Color = Color::rgba(15, 23, 42, 255); // #0F172A
const LIGHT_MUTED_SAFE: Color = Color::rgba(71, 85, 105, 255); // #475569 (>= 7.0:1 on #F5F7FA)
const LIGHT_SELECTED_ROW: Color = Color::rgba(238, 242, 246, 255); // #EEF2F6 (matches macOS)
const DARK_MUTED_SAFE: Color = Color::rgba(203, 213, 225, 255); // #CBD5E1
const PURE_WHITE: Color = Color::rgba(255, 255, 255, 255);
const DARK_SELECTED_ROW: Color = Color::rgba(51, 58, 68, 255); // #333A44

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

/// Explicit high-contrast surface, placeholder, row, and button tokens bound
/// into every `RenderPlan` so Windows dark-mode overrides can never degrade a
/// light Plain Surface panel into low-contrast text.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SurfaceContrastTokens {
    pub surface: Color,
    pub surface_subtle: Color,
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
    pub contrast_checks: Vec<ContrastCheck>,
}

impl SurfaceContrastTokens {
    /// Resolves explicit surface, placeholder, and button tokens from `ThemeTokens`
    /// and verifies every pair against WCAG AA (`>= 4.5:1`).
    #[must_use]
    pub fn from_theme(theme: &ThemeTokens) -> Self {
        let surface = parse_token(&theme.colors.surface);
        let surface_subtle = parse_token(&theme.colors.surface_subtle);
        let raw_text = parse_token(&theme.colors.text);
        let raw_muted = parse_token(&theme.colors.text_muted);
        let primary_button_background = parse_token(&theme.colors.accent);
        let secondary_button_background = parse_token(&theme.colors.border);
        let destructive_button_background = parse_token(&theme.colors.risk);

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

        let selected_row_background = if surface.relative_luminance() >= 0.5 {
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
        ];

        Self {
            surface,
            surface_subtle,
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
            contrast_checks,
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
}
