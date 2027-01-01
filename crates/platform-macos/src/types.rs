//! Cross-platform types and configuration for the macOS Plain Surface shell.
//!
//! Keeping these types platform-independent allows callers and tests on non-macOS
//! hosts to construct resident options, inspect render modes, and compile against
//! the same public API surface.

use std::fmt;
use std::sync::Arc;

use sparkflow_ui_protocol::{UiIntent, UiStateSnapshot};

/// Visual mode hint for rendering the launcher panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenderMode {
    List,
    Confirm,
    Calc,
}

/// Output metadata returned when exporting a panel screenshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScreenshotResult {
    pub path: Option<String>,
    pub bytes: usize,
}

/// Callback invoked by the runtime when a fresh snapshot is ready to paint.
pub type RefreshCallback = Arc<dyn Fn() + Send + Sync + 'static>;
/// Callback that accepts a user intent and invokes the refresh hook once applied.
pub type IntentSink = Arc<dyn Fn(UiIntent, RefreshCallback) + Send + Sync + 'static>;
/// Pull source for the latest immutable UI snapshot.
pub type SnapshotSource = Arc<dyn Fn() -> Arc<UiStateSnapshot> + Send + Sync + 'static>;
/// Callback for explicit permission confirmation button selection.
pub type DecisionSink = Arc<dyn Fn(usize, RefreshCallback) + Send + Sync + 'static>;
/// Callback invoked to open Sparkflow Studio from the menu bar or shortcut.
pub type OpenStudioCallback = Arc<dyn Fn() + Send + Sync + 'static>;
/// Predicate consulted after executing an action to decide whether to auto-hide the panel.
pub type ShouldHideHook = Arc<dyn Fn() -> bool + Send + Sync + 'static>;

/// Configuration for running Sparkflow as a resident macOS launcher with a
/// monochrome menu bar icon and global hotkey.
#[derive(Clone)]
pub struct ResidentOptions {
    /// Global hotkey specification (default `"alt+space"`, i.e. `⌥Space`).
    pub hotkey: String,
    /// Whether to register the Carbon global hotkey on startup.
    pub enable_hotkey: bool,
    /// Optional callback invoked when the user chooses "打开 Sparkflow Studio".
    pub open_studio: Option<OpenStudioCallback>,
    /// Optional predicate checked after executing an action to auto-hide the panel
    /// and restore focus to the previously active application.
    pub should_hide_hook: Option<ShouldHideHook>,
}

impl Default for ResidentOptions {
    fn default() -> Self {
        Self {
            hotkey: "alt+space".to_owned(),
            enable_hotkey: true,
            open_studio: None,
            should_hide_hook: None,
        }
    }
}

impl ResidentOptions {
    #[must_use]
    pub fn with_hotkey(mut self, hotkey: impl Into<String>) -> Self {
        self.hotkey = hotkey.into();
        self
    }

    #[must_use]
    pub const fn with_enable_hotkey(mut self, enable: bool) -> Self {
        self.enable_hotkey = enable;
        self
    }

    #[must_use]
    pub fn with_open_studio(mut self, open_studio: OpenStudioCallback) -> Self {
        self.open_studio = Some(open_studio);
        self
    }

    #[must_use]
    pub fn with_should_hide_hook(mut self, should_hide_hook: ShouldHideHook) -> Self {
        self.should_hide_hook = Some(should_hide_hook);
        self
    }
}

impl fmt::Debug for ResidentOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentOptions")
            .field("hotkey", &self.hotkey)
            .field("enable_hotkey", &self.enable_hotkey)
            .field("open_studio", &self.open_studio.is_some())
            .field("should_hide_hook", &self.should_hide_hook.is_some())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resident_options_defaults_to_option_space_hotkey() {
        let options = ResidentOptions::default();
        assert_eq!(options.hotkey, "alt+space");
        assert!(options.enable_hotkey);
        assert!(options.open_studio.is_none());
        assert!(options.should_hide_hook.is_none());
    }

    #[test]
    fn resident_options_builders_configure_callbacks() {
        let options = ResidentOptions::default()
            .with_hotkey("cmd+space")
            .with_enable_hotkey(false)
            .with_open_studio(Arc::new(|| {}))
            .with_should_hide_hook(Arc::new(|| true));
        assert_eq!(options.hotkey, "cmd+space");
        assert!(!options.enable_hotkey);
        assert!(options.open_studio.is_some());
        assert!(options.should_hide_hook.as_ref().is_some_and(|hook| hook()));
    }
}
