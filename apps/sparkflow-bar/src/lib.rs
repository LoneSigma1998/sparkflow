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
pub mod studio;

// Keep the trusted hot-path kernel linked in this binary. The platform shell receives
// its concrete adapter once the kernel implementation is present.
use sparkflow_core_kernel as _;

pub use demo::{DemoRuntime, demo_runtime, demo_snapshot};
pub use runtime::{BarRuntime, KernelRuntime, LocalSnapshotRuntime, RuntimeCompletion};
pub use studio::{STUDIO_TOKEN_ENV, spawn_studio_from_dir, spawn_studio_on_demand};

use std::path::PathBuf;

/// Default global hotkey combination for resident launcher activation (`⌥Space`).
pub const DEFAULT_HOTKEY: &str = "alt+space";

/// Screenshot scenes supported by the native shell command line entry point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScreenshotMode {
    #[default]
    List,
    Confirm,
    Calc,
}

/// Parsed command-line options shared by macOS and non-macOS binaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliOptions {
    pub show_help: bool,
    pub show_version: bool,
    pub resident: bool,
    pub no_hotkey: bool,
    pub hotkey: String,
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
  -h, --help                Print help information and exit\n\
  -V, --version             Print version information and exit\n\
      --resident            Run as resident menu bar launcher (default in interactive macOS mode)\n\
      --no-hotkey           Disable global hotkey registration\n\
      --hotkey <combo>      Global hotkey combination (default: alt+space)\n\
      --plugins-dir <path>  Plugin directory to scan (default: <data-dir>/plugins)\n\
      --data-dir <path>     Sparkflow data directory (default: $SPARKFLOW_DATA_DIR or ~/.sparkflow)\n\
      --demo                Launch deterministic demo scene without OS side effects\n\
      --mode <mode>         Initial scene mode: list, calc, or confirm (default: list)\n\
      --screenshot <path>   Export a single panel screenshot PNG and exit\n\
      --measure-rss         Measure panel render latency and memory footprint, then exit\n\
      --steady              Dispatch a warm query before measuring RSS\n"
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
            if let Some(value) = argument.strip_prefix("--hotkey=") {
                options.hotkey = parse_hotkey_value(value)?;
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
                    options.hotkey = parse_hotkey_value(&combo)?;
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

fn parse_hotkey_value(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("--hotkey value cannot be empty".to_owned());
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
    fn parses_screenshot_and_mode() {
        let options = CliOptions::parse([
            "--screenshot",
            "/tmp/preview.png",
            "--mode",
            "calc",
            "--measure-rss",
        ])
        .expect("valid options");
        assert_eq!(options.screenshot, Some(PathBuf::from("/tmp/preview.png")));
        assert_eq!(options.mode, ScreenshotMode::Calc);
        assert!(options.measure_rss);
        assert!(!options.is_resident_mode());
    }

    #[test]
    fn parses_resident_hotkey_and_directories() {
        let options = CliOptions::parse([
            "--resident",
            "--no-hotkey",
            "--hotkey",
            "cmd+space",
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
            vec!["--hotkey"],
            vec!["--hotkey", "   "],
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
}
