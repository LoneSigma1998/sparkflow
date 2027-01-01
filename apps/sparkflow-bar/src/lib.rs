#![forbid(unsafe_code)]

//! Native shell runtime contracts and a deterministic local presentation adapter.
//!
//! The AppKit and Win32 shells consume [`BarRuntime`] through immutable snapshots.  The
//! adapter in this crate is intentionally side-effect free so a shell can be exercised in
//! screenshot tests without starting Core or touching any storage.

mod demo;
pub mod plugins;
mod runtime;

// Keep the trusted hot-path kernel linked in this binary. The platform shell receives
// its concrete adapter once the kernel implementation is present.
use sparkflow_core_kernel as _;

pub use demo::{DemoRuntime, demo_runtime, demo_snapshot};
pub use runtime::{BarRuntime, KernelRuntime, LocalSnapshotRuntime};

use std::path::PathBuf;

/// Screenshot scenes supported by the native shell command line entry point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScreenshotMode {
    #[default]
    List,
    Confirm,
    Calc,
}

/// Parsed command-line options shared by macOS and non-macOS smoke binaries.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CliOptions {
    pub screenshot: Option<PathBuf>,
    pub mode: ScreenshotMode,
    pub measure_rss: bool,
    pub steady: bool,
    pub demo: bool,
}

impl CliOptions {
    /// Parses shell options without allocating a process-global argument parser.
    pub fn parse<I, S>(args: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut options = Self::default();
        let mut args = args.into_iter().map(Into::into);
        while let Some(argument) = args.next() {
            match argument.as_str() {
                "--screenshot" => {
                    let path = args
                        .next()
                        .ok_or_else(|| "--screenshot requires a PNG path".to_owned())?;
                    if path.trim().is_empty() {
                        return Err("--screenshot path cannot be empty".to_owned());
                    }
                    options.screenshot = Some(PathBuf::from(path));
                }
                "--mode" => {
                    let mode = args
                        .next()
                        .ok_or_else(|| "--mode requires list, confirm, or calc".to_owned())?;
                    options.mode = match mode.as_str() {
                        "list" => ScreenshotMode::List,
                        "confirm" => ScreenshotMode::Confirm,
                        "calc" => ScreenshotMode::Calc,
                        other => {
                            return Err(format!(
                                "unknown screenshot mode {other}; expected list, confirm, or calc"
                            ));
                        }
                    };
                }
                "--measure-rss" => options.measure_rss = true,
                "--steady" => options.steady = true,
                "--demo" => options.demo = true,
                "--help" | "-h" => {}
                other => return Err(format!("unknown option {other}")),
            }
        }
        Ok(options)
    }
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
    }

    #[test]
    fn rejects_missing_screenshot_path() {
        assert!(CliOptions::parse(["--screenshot"]).is_err());
    }
}
