#![forbid(unsafe_code)]

//! Native shell runtime contracts and a deterministic local presentation adapter.
//!
//! The AppKit and Win32 shells consume [`BarRuntime`] through immutable snapshots.  The
//! adapter in this crate is intentionally side-effect free so a shell can be exercised in
//! screenshot tests without starting Core or touching any storage.

mod demo;
mod plugin_merge;
pub mod plugins;
mod runtime;
mod runtime_worker;
pub mod studio;

// Keep the trusted hot-path kernel linked in this binary. The platform shell receives
// its concrete adapter once the kernel implementation is present.
use sparkflow_core_kernel as _;

pub use demo::{DemoRuntime, demo_runtime, demo_snapshot};
pub use runtime::{BarRuntime, KernelRuntime, LocalSnapshotRuntime, RuntimeCompletion};
pub use studio::{STUDIO_TOKEN_ENV, spawn_studio_from_dir, spawn_studio_on_demand};

use std::path::PathBuf;

/// Default global hotkey combination for resident launcher activation (`⌥Space` / `Alt+Space`).
pub const DEFAULT_HOTKEY: &str = "alt+space";
/// Default secondary global hotkey to open Smart Clipboard (`Ctrl+Shift+V` on Windows).
#[cfg(target_os = "windows")]
pub const DEFAULT_CLIPBOARD_HOTKEY: &str = "ctrl+shift+v";
/// Default secondary global hotkey to open Smart Clipboard (`⇧⌘V` on macOS).
#[cfg(not(target_os = "windows"))]
pub const DEFAULT_CLIPBOARD_HOTKEY: &str = "cmd+shift+v";

/// Screenshot scenes supported by the native shell command line entry point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScreenshotMode {
    #[default]
    List,
    Confirm,
    Calc,
}

/// Appearance theme override selected via `--theme <auto|light|dark>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThemePreference {
    #[default]
    Auto,
    Light,
    Dark,
}

/// Applies an explicit CLI light or Obsidian Dark theme palette onto `snapshot`.
///
/// When `theme == ThemePreference::Auto`, `snapshot` is left untouched so
/// existing golden-UI defaults remain unchanged.
pub fn apply_theme_preference(
    snapshot: &mut sparkflow_ui_protocol::UiStateSnapshot,
    theme: ThemePreference,
) {
    use sparkflow_ui_protocol::ColorToken;

    match theme {
        ThemePreference::Auto => {}
        ThemePreference::Light => {
            let colors = &mut snapshot.capabilities.theme.colors;
            colors.surface = ColorToken::new("#FAFBFC");
            colors.surface_subtle = ColorToken::new("#FFFFFF");
            colors.text = ColorToken::new("#0F172A");
            colors.text_muted = ColorToken::new("#64748B");
            colors.accent = ColorToken::new("#2563EB");
            colors.risk = ColorToken::new("#DC2626");
            colors.success = ColorToken::new("#16A34A");
            colors.border = ColorToken::new("#E2E8F0");
        }
        ThemePreference::Dark => {
            let colors = &mut snapshot.capabilities.theme.colors;
            colors.surface = ColorToken::new("#15171D");
            colors.surface_subtle = ColorToken::new("#1E2028");
            colors.text = ColorToken::new("#F1F5F9");
            colors.text_muted = ColorToken::new("#9CA3AF");
            colors.accent = ColorToken::new("#3B82F6");
            colors.risk = ColorToken::new("#F59E0B");
            colors.success = ColorToken::new("#34D399");
            colors.border = ColorToken::new("#FFFFFF1F");
        }
    }
}

/// Parsed command-line options shared by macOS and non-macOS binaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliOptions {
    pub show_help: bool,
    pub show_version: bool,
    pub resident: bool,
    pub no_hotkey: bool,
    pub hotkey: String,
    pub clipboard_hotkey: String,
    pub theme: ThemePreference,
    pub plugins_dir: Option<PathBuf>,
    pub data_dir: Option<PathBuf>,
    pub demo: bool,
    pub mode: ScreenshotMode,
    pub screenshot: Option<PathBuf>,
    pub measure_rss: bool,
    pub steady: bool,
}

impl Default for CliOptions {
    fn default() -> Self {
        Self {
            show_help: false,
            show_version: false,
            resident: false,
            no_hotkey: false,
            hotkey: DEFAULT_HOTKEY.to_owned(),
            clipboard_hotkey: DEFAULT_CLIPBOARD_HOTKEY.to_owned(),
            theme: ThemePreference::Auto,
            plugins_dir: None,
            data_dir: None,
            demo: false,
            mode: ScreenshotMode::List,
            screenshot: None,
            measure_rss: false,
            steady: false,
        }
    }
}

/// Returns human-readable usage instructions for `sparkflow-bar`.
#[must_use]
pub fn cli_usage() -> &'static str {
    "Usage: sparkflow-bar [OPTIONS]\n\n\
Options:\n\
  -h, --help                      Print help information and exit\n\
  -V, --version                   Print version information and exit\n\
      --resident                  Run as resident menu bar launcher (default in interactive macOS mode)\n\
      --no-hotkey                 Disable global hotkey registration\n\
      --hotkey <combo>            Global hotkey combination (default: alt+space)\n\
      --clipboard-hotkey <combo>  Smart Clipboard global hotkey (default: cmd+shift+v on macOS, ctrl+shift+v on Windows)\n\
      --theme <auto|light|dark>   Appearance theme override (default: auto)\n\
      --plugins-dir <path>        Plugin directory to scan (default: <data-dir>/plugins)\n\
      --data-dir <path>           Sparkflow data directory (default: $SPARKFLOW_DATA_DIR or ~/.sparkflow)\n\
      --demo                      Launch deterministic demo scene without OS side effects\n\
      --mode <mode>               Initial scene mode: list, calc, or confirm (default: list)\n\
      --screenshot <path>         Export a single panel screenshot PNG and exit\n\
      --measure-rss               Measure panel render latency and memory footprint, then exit\n\
      --steady                    Dispatch a warm query before measuring RSS\n"
}

/// Returns the formatted version string for `sparkflow-bar`.
#[must_use]
pub fn cli_version() -> String {
    format!("sparkflow-bar {}", env!("CARGO_PKG_VERSION"))
}

impl CliOptions {
    /// Returns whether the binary should enter interactive resident mode (as opposed to
    /// one-shot screenshot export or RSS measurement).
    #[must_use]
    pub fn is_resident_mode(&self) -> bool {
        self.screenshot.is_none() && !self.measure_rss
    }

    /// Parses shell options without allocating a process-global argument parser.
    pub fn parse<I, S>(args: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut options = Self::default();
        let mut args = args.into_iter().map(Into::into);
        while let Some(argument) = args.next() {
            if let Some(value) = argument.strip_prefix("--screenshot=") {
                options.screenshot = Some(parse_path_value("--screenshot", value)?);
                continue;
            }
            if let Some(value) = argument.strip_prefix("--mode=") {
                options.mode = parse_mode(value)?;
                continue;
            }
            if let Some(value) = argument.strip_prefix("--theme=") {
                options.theme = parse_theme(value)?;
                continue;
            }
            if let Some(value) = argument.strip_prefix("--hotkey=") {
                options.hotkey = parse_hotkey_value("--hotkey", value)?;
                continue;
            }
            if let Some(value) = argument.strip_prefix("--clipboard-hotkey=") {
                options.clipboard_hotkey = parse_hotkey_value("--clipboard-hotkey", value)?;
                continue;
            }
            if let Some(value) = argument.strip_prefix("--plugins-dir=") {
                options.plugins_dir = Some(parse_path_value("--plugins-dir", value)?);
                continue;
            }
            if let Some(value) = argument.strip_prefix("--data-dir=") {
                options.data_dir = Some(parse_path_value("--data-dir", value)?);
                continue;
            }
            match argument.as_str() {
                "-h" | "--help" => {
                    options.show_help = true;
                    return Ok(options);
                }
                "-V" | "--version" => {
                    options.show_version = true;
                    return Ok(options);
                }
                "--resident" => options.resident = true,
                "--no-hotkey" => options.no_hotkey = true,
                "--hotkey" => {
                    let combo = args
                        .next()
                        .ok_or_else(|| "--hotkey requires a key combination".to_owned())?;
                    options.hotkey = parse_hotkey_value("--hotkey", &combo)?;
                }
                "--clipboard-hotkey" => {
                    let combo = args.next().ok_or_else(|| {
                        "--clipboard-hotkey requires a key combination".to_owned()
                    })?;
                    options.clipboard_hotkey = parse_hotkey_value("--clipboard-hotkey", &combo)?;
                }
                "--theme" => {
                    let theme = args
                        .next()
                        .ok_or_else(|| "--theme requires auto, light, or dark".to_owned())?;
                    options.theme = parse_theme(&theme)?;
                }
                "--plugins-dir" => {
                    let path = args
                        .next()
                        .ok_or_else(|| "--plugins-dir requires a directory path".to_owned())?;
                    options.plugins_dir = Some(parse_path_value("--plugins-dir", &path)?);
                }
                "--data-dir" => {
                    let path = args
                        .next()
                        .ok_or_else(|| "--data-dir requires a directory path".to_owned())?;
                    options.data_dir = Some(parse_path_value("--data-dir", &path)?);
                }
                "--screenshot" => {
                    let path = args
                        .next()
                        .ok_or_else(|| "--screenshot requires a PNG path".to_owned())?;
                    options.screenshot = Some(parse_path_value("--screenshot", &path)?);
                }
                "--mode" => {
                    let mode = args
                        .next()
                        .ok_or_else(|| "--mode requires list, confirm, or calc".to_owned())?;
                    options.mode = parse_mode(&mode)?;
                }
                "--measure-rss" => options.measure_rss = true,
                "--steady" => options.steady = true,
                "--demo" => options.demo = true,
                other => return Err(format!("unknown option {other}")),
            }
        }
        Ok(options)
    }
}

fn parse_mode(mode: &str) -> Result<ScreenshotMode, String> {
    match mode {
        "list" => Ok(ScreenshotMode::List),
        "confirm" => Ok(ScreenshotMode::Confirm),
        "calc" => Ok(ScreenshotMode::Calc),
        other => Err(format!(
            "unknown screenshot mode {other}; expected list, confirm, or calc"
        )),
    }
}

fn parse_theme(raw: &str) -> Result<ThemePreference, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(ThemePreference::Auto),
        "light" => Ok(ThemePreference::Light),
        "dark" => Ok(ThemePreference::Dark),
        other => Err(format!(
            "unknown theme {other}; expected auto, light, or dark"
        )),
    }
}

fn parse_hotkey_value(flag: &str, raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.chars().any(char::is_control) {
        return Err(format!("{flag} value cannot be empty"));
    }
    let mut has_modifier = false;
    let mut key_count = 0usize;
    for segment in trimmed.split('+') {
        let token = segment.trim().to_ascii_lowercase();
        if token.is_empty() {
            return Err(format!("invalid {flag} combination `{trimmed}`"));
        }
        if matches!(
            token.as_str(),
            "cmd"
                | "command"
                | "win"
                | "super"
                | "meta"
                | "⌘"
                | "alt"
                | "opt"
                | "option"
                | "⌥"
                | "ctrl"
                | "control"
                | "⌃"
                | "shift"
                | "⇧"
        ) {
            has_modifier = true;
        } else {
            key_count += 1;
        }
    }
    if !has_modifier || key_count != 1 {
        return Err(format!(
            "invalid {flag} combination `{trimmed}`; expected modifier+key (e.g. {DEFAULT_CLIPBOARD_HOTKEY})"
        ));
    }
    Ok(trimmed.to_owned())
}

fn parse_path_value(flag: &str, raw: &str) -> Result<PathBuf, String> {
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err(format!("{flag} path cannot be empty"));
    }
    Ok(PathBuf::from(raw))
}

#[cfg(test)]
mod cli_tests {
    use super::*;

    #[test]
    fn default_clipboard_hotkey_is_platform_specific() {
        let defaults = CliOptions::parse(std::iter::empty::<&str>()).expect("empty args");
        assert_eq!(defaults.hotkey, "alt+space");
        assert_eq!(defaults.clipboard_hotkey, DEFAULT_CLIPBOARD_HOTKEY);

        #[cfg(target_os = "windows")]
        assert_eq!(defaults.clipboard_hotkey, "ctrl+shift+v");
        #[cfg(not(target_os = "windows"))]
        assert_eq!(defaults.clipboard_hotkey, "cmd+shift+v");

        let usage = cli_usage();
        assert!(usage.contains("cmd+shift+v on macOS"));
        assert!(usage.contains("ctrl+shift+v on Windows"));
    }

    #[test]
    fn explicit_clipboard_hotkey_overrides_platform_default() {
        let ctrl_override = CliOptions::parse(["--clipboard-hotkey", "ctrl+shift+v"])
            .expect("explicit ctrl+shift+v");
        assert_eq!(ctrl_override.clipboard_hotkey, "ctrl+shift+v");

        let cmd_override =
            CliOptions::parse(["--clipboard-hotkey=cmd+shift+v"]).expect("explicit cmd+shift+v");
        assert_eq!(cmd_override.clipboard_hotkey, "cmd+shift+v");

        let win_override =
            CliOptions::parse(["--clipboard-hotkey", "win+shift+v"]).expect("explicit win+shift+v");
        assert_eq!(win_override.clipboard_hotkey, "win+shift+v");
    }

    #[test]
    fn parses_screenshot_and_mode() {
        let options = CliOptions::parse([
            "--screenshot",
            "/tmp/preview.png",
            "--mode",
            "calc",
            "--theme",
            "dark",
            "--measure-rss",
        ])
        .expect("valid options");
        assert_eq!(options.screenshot, Some(PathBuf::from("/tmp/preview.png")));
        assert_eq!(options.mode, ScreenshotMode::Calc);
        assert_eq!(options.theme, ThemePreference::Dark);
        assert_eq!(options.clipboard_hotkey, DEFAULT_CLIPBOARD_HOTKEY);
        assert!(options.measure_rss);
        assert!(!options.is_resident_mode());
    }

    #[test]
    fn parses_resident_hotkey_theme_and_directories() {
        let options = CliOptions::parse([
            "--resident",
            "--no-hotkey",
            "--hotkey",
            "cmd+space",
            "--clipboard-hotkey=ctrl+shift+v",
            "--theme=light",
            "--plugins-dir",
            "/tmp/plugins",
            "--data-dir",
            "/tmp/data",
            "--steady",
            "--demo",
        ])
        .expect("valid resident options");
        assert!(options.resident);
        assert!(options.no_hotkey);
        assert_eq!(options.hotkey, "cmd+space");
        assert_eq!(options.clipboard_hotkey, "ctrl+shift+v");
        assert_eq!(options.theme, ThemePreference::Light);
        assert_eq!(options.plugins_dir, Some(PathBuf::from("/tmp/plugins")));
        assert_eq!(options.data_dir, Some(PathBuf::from("/tmp/data")));
        assert!(options.steady);
        assert!(options.demo);
        assert!(options.is_resident_mode());
    }

    #[test]
    fn parses_help_and_version_flags() {
        assert!(CliOptions::parse(["-h"]).expect("short help").show_help);
        assert!(CliOptions::parse(["--help"]).expect("long help").show_help);
        assert!(
            CliOptions::parse(["-V"])
                .expect("short version")
                .show_version
        );
        assert!(
            CliOptions::parse(["--version"])
                .expect("long version")
                .show_version
        );
    }

    #[test]
    fn rejects_missing_values_and_unknown_flags() {
        for bad in [
            vec!["--screenshot"],
            vec!["--mode"],
            vec!["--mode", "invalid"],
            vec!["--theme"],
            vec!["--theme", "obsidian"],
            vec!["--theme="],
            vec!["--hotkey"],
            vec!["--hotkey", "   "],
            vec!["--hotkey", "space"],
            vec!["--clipboard-hotkey"],
            vec!["--clipboard-hotkey", ""],
            vec!["--clipboard-hotkey=cmd+"],
            vec!["--clipboard-hotkey", "v"],
            vec!["--plugins-dir"],
            vec!["--data-dir"],
            vec!["--unknown-flag"],
        ] {
            assert!(
                CliOptions::parse(bad.clone()).is_err(),
                "expected err for {bad:?}"
            );
        }
    }

    #[test]
    fn apply_theme_preference_preserves_auto_and_applies_dark_light() {
        let base = demo_snapshot(ScreenshotMode::List);
        let mut auto_snap = base.clone();
        apply_theme_preference(&mut auto_snap, ThemePreference::Auto);
        assert_eq!(auto_snap.capabilities.theme, base.capabilities.theme);

        let mut dark_snap = base.clone();
        apply_theme_preference(&mut dark_snap, ThemePreference::Dark);
        assert_eq!(dark_snap.capabilities.theme.colors.surface.value, "#15171D");
        assert_eq!(
            dark_snap.capabilities.theme.colors.border.value,
            "#FFFFFF1F"
        );

        let mut light_snap = base;
        apply_theme_preference(&mut light_snap, ThemePreference::Light);
        assert_eq!(
            light_snap.capabilities.theme.colors.surface.value,
            "#FAFBFC"
        );
    }
}
