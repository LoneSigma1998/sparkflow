//! Sparkflow macOS Plain Surface platform primitives.
//!
//! Geometry, viewport scrolling, icon path/cache logic, shortcut arbitration,
//! theme parsing, resident options, and metrics are pure Rust and remain
//! testable on non-macOS hosts. The AppKit + Carbon HIToolbox shell is enabled
//! only when this crate is built for macOS.

pub mod icons;
pub mod layout;
pub mod metrics;
pub mod shortcuts;
pub mod theme;
pub mod types;

pub use icons::{
    BoundedIconCache, ICON_CACHE_CAPACITY, IconDescriptor, extract_candidate_path,
    extract_existing_path, fallback_symbol, resolve_icon_descriptor,
};
pub use layout::{
    DEFAULT_VISIBLE_ROWS, PanelLayout, ScreenPoint, ScreenRect, ViewportWindow, WindowGeometry,
    panel_origin_for_screen, select_screen_for_cursor,
};
pub use metrics::{MemorySample, RenderMetrics, measure_render, sample_memory};
pub use shortcuts::{
    CursorState, HotkeySpec, KeyAction, KeyModifiers, classify_escape, classify_key_event,
    extract_copy_text, format_hotkey_display, parse_hotkey,
};
pub use theme::{PlainSurfaceTheme, RgbColor};
pub use types::{
    DecisionSink, IntentSink, OpenStudioCallback, RefreshCallback, RenderMode, ResidentOptions,
    ScreenshotResult, ShouldHideHook, SnapshotSource,
};

#[cfg(target_os = "macos")]
pub mod appkit;
#[cfg(target_os = "macos")]
mod controls;
#[cfg(target_os = "macos")]
mod events;
#[cfg(target_os = "macos")]
mod hotkey;
#[cfg(target_os = "macos")]
mod render_helpers;

#[cfg(target_os = "macos")]
pub use appkit::{
    measure_panel, run_panel, run_panel_with_sink, run_panel_with_source, run_resident_panel,
};

/// Non-macOS compatibility stub for [`run_resident_panel`].
#[cfg(not(target_os = "macos"))]
pub fn run_resident_panel(
    _snapshot: &sparkflow_ui_protocol::UiStateSnapshot,
    _mode: RenderMode,
    _source: SnapshotSource,
    _sink: IntentSink,
    _decisions: Option<DecisionSink>,
    _options: ResidentOptions,
) -> Result<(), String> {
    Err("resident macOS panel is only supported on macOS".to_owned())
}
