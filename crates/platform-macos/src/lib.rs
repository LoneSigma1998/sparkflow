//! Sparkflow macOS Plain Surface platform primitives.
//!
//! Geometry, theme parsing, and metrics are pure Rust and remain testable on
//! non-macOS hosts. The AppKit shell is enabled only when this crate is built
//! for macOS.

pub mod demo;
pub mod layout;
pub mod metrics;
pub mod theme;

pub use demo::demo_snapshot;
pub use layout::{PanelLayout, WindowGeometry};
pub use metrics::{MemorySample, RenderMetrics, measure_render, sample_memory};
pub use theme::{PlainSurfaceTheme, RgbColor};

#[cfg(target_os = "macos")]
pub mod appkit;
#[cfg(target_os = "macos")]
mod events;

#[cfg(target_os = "macos")]
pub use appkit::{
    IntentSink, RenderMode, ScreenshotResult, SnapshotSource, measure_panel, run_panel,
    run_panel_with_sink, run_panel_with_source,
};
