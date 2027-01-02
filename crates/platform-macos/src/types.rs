//! Cross-platform types and configuration for the macOS Plain Surface shell.
//!
//! Keeping these types platform-independent allows callers and tests on non-macOS
//! hosts to construct resident options, inspect render modes, and compile against
//! the same public API surface.

use std::fmt;
use std::sync::{Arc, Mutex};

use sparkflow_ui_protocol::{UiIntent, UiStateSnapshot};

use crate::clipboard_monitor::NativeClipboardEvent;
use crate::theme::ThemeMode;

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
/// Callback invoked when the live macOS `NSPasteboard` observer captures a change.
pub type ClipboardEventSink = Arc<dyn Fn(NativeClipboardEvent) + Send + Sync + 'static>;

#[derive(Clone)]
struct PanelRefreshCallbacks {
    refresh: RefreshCallback,
    show_and_refresh: RefreshCallback,
}

/// Thread-safe handle allowing background callbacks (such as async paste
/// delivery reporting `CopiedOnlyForegroundLost` after the panel hid) to
/// refresh or re-show the resident macOS panel on the AppKit main thread.
#[derive(Clone, Default)]
pub struct PanelRefreshHandle {
    inner: Arc<Mutex<Option<PanelRefreshCallbacks>>>,
}

impl PanelRefreshHandle {
    /// Creates an unbound handle that can be cloned into callbacks before
    /// passing it to [`ResidentOptions::with_refresh_handle`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Requests a main-thread repaint of the panel from `SnapshotSource`.
    /// Safe no-op if the panel is not yet running or has already exited.
    pub fn refresh(&self) {
        let callback = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .map(|cbs| Arc::clone(&cbs.refresh));
        if let Some(cb) = callback {
            cb();
        }
    }

    /// Re-shows the resident panel and refreshes it from `SnapshotSource` on
    /// the AppKit main thread (used when an async background delivery failure
    /// needs to present an honest copy-only notice after the panel hid).
    pub fn show_and_refresh(&self) {
        let callback = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .map(|cbs| Arc::clone(&cbs.show_and_refresh));
        if let Some(cb) = callback {
            cb();
        }
    }

    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn bind(&self, refresh: RefreshCallback, show_and_refresh: RefreshCallback) {
        *self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(PanelRefreshCallbacks {
            refresh,
            show_and_refresh,
        });
    }

    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn unbind(&self) {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
    }
}

impl fmt::Debug for PanelRefreshHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bound = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some();
        formatter
            .debug_struct("PanelRefreshHandle")
            .field("bound", &bound)
            .finish()
    }
}

/// Configuration for running Sparkflow as a resident macOS launcher with a
/// monochrome menu bar icon, dual global hotkeys, adaptive Dark/Light theming,
/// and live clipboard monitoring.
#[derive(Clone)]
pub struct ResidentOptions {
    /// Global hotkey specification (default `"alt+space"`, i.e. `⌥Space`).
    pub hotkey: String,
    /// Optional secondary global hotkey specification (default `Some("cmd+shift+v")`,
    /// i.e. `⇧⌘V` to open Smart Clipboard directly).
    pub secondary_hotkey: Option<String>,
    /// Whether to register Carbon global hotkeys on startup.
    pub enable_hotkey: bool,
    /// Theme selection (`Auto` tracks macOS Dark/Light appearance dynamically).
    pub theme_mode: ThemeMode,
    /// Optional callback invoked when the user chooses "打开 Sparkflow Studio".
    pub open_studio: Option<OpenStudioCallback>,
    /// Optional predicate checked after executing an action to auto-hide the panel
    /// and restore focus to the previously active application.
    pub should_hide_hook: Option<ShouldHideHook>,
    /// Optional live `NSPasteboard` observer sink pushed to the runtime when
    /// clipboard `changeCount` advances.
    pub on_clipboard_event: Option<ClipboardEventSink>,
    /// Optional thread-safe handle bound by [`crate::run_resident_panel`] so
    /// background tasks (e.g. async paste delivery fallback) can refresh or
    /// re-show the panel on the AppKit main thread.
    pub refresh_handle: Option<PanelRefreshHandle>,
}

impl Default for ResidentOptions {
    fn default() -> Self {
        Self {
            hotkey: "alt+space".to_owned(),
            secondary_hotkey: Some("cmd+shift+v".to_owned()),
            enable_hotkey: true,
            theme_mode: ThemeMode::Auto,
            open_studio: None,
            should_hide_hook: None,
            on_clipboard_event: None,
            refresh_handle: None,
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
    pub fn with_secondary_hotkey(mut self, hotkey: Option<String>) -> Self {
        self.secondary_hotkey = hotkey;
        self
    }

    #[must_use]
    pub const fn with_enable_hotkey(mut self, enable: bool) -> Self {
        self.enable_hotkey = enable;
        self
    }

    #[must_use]
    pub const fn with_theme_mode(mut self, theme_mode: ThemeMode) -> Self {
        self.theme_mode = theme_mode;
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

    #[must_use]
    pub fn with_clipboard_event_sink(mut self, sink: ClipboardEventSink) -> Self {
        self.on_clipboard_event = Some(sink);
        self
    }

    #[must_use]
    pub fn with_refresh_handle(mut self, handle: PanelRefreshHandle) -> Self {
        self.refresh_handle = Some(handle);
        self
    }
}

impl fmt::Debug for ResidentOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentOptions")
            .field("hotkey", &self.hotkey)
            .field("secondary_hotkey", &self.secondary_hotkey)
            .field("enable_hotkey", &self.enable_hotkey)
            .field("theme_mode", &self.theme_mode)
            .field("open_studio", &self.open_studio.is_some())
            .field("should_hide_hook", &self.should_hide_hook.is_some())
            .field("on_clipboard_event", &self.on_clipboard_event.is_some())
            .field("refresh_handle", &self.refresh_handle.is_some())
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
        assert_eq!(options.secondary_hotkey.as_deref(), Some("cmd+shift+v"));
        assert!(options.enable_hotkey);
        assert_eq!(options.theme_mode, ThemeMode::Auto);
        assert!(options.open_studio.is_none());
        assert!(options.should_hide_hook.is_none());
        assert!(options.on_clipboard_event.is_none());
    }

    #[test]
    fn resident_options_builders_configure_callbacks() {
        let options = ResidentOptions::default()
            .with_hotkey("cmd+space")
            .with_secondary_hotkey(Some("ctrl+shift+v".to_owned()))
            .with_enable_hotkey(false)
            .with_theme_mode(ThemeMode::Dark)
            .with_open_studio(Arc::new(|| {}))
            .with_should_hide_hook(Arc::new(|| true))
            .with_clipboard_event_sink(Arc::new(|_| {}));
        assert_eq!(options.hotkey, "cmd+space");
        assert_eq!(options.secondary_hotkey.as_deref(), Some("ctrl+shift+v"));
        assert!(!options.enable_hotkey);
        assert_eq!(options.theme_mode, ThemeMode::Dark);
        assert!(options.open_studio.is_some());
        assert!(options.should_hide_hook.as_ref().is_some_and(|hook| hook()));
        assert!(options.on_clipboard_event.is_some());
    }

    #[test]
    fn panel_refresh_handle_invokes_bound_callbacks_and_unbinds_cleanly() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let handle = PanelRefreshHandle::new();
        // Safe no-op before binding.
        handle.refresh();
        handle.show_and_refresh();

        let refresh_hits = Arc::new(AtomicUsize::new(0));
        let show_hits = Arc::new(AtomicUsize::new(0));
        let r_cb = Arc::clone(&refresh_hits);
        let s_cb = Arc::clone(&show_hits);
        handle.bind(
            Arc::new(move || {
                r_cb.fetch_add(1, Ordering::AcqRel);
            }),
            Arc::new(move || {
                s_cb.fetch_add(1, Ordering::AcqRel);
            }),
        );

        let cloned = handle.clone();
        cloned.refresh();
        cloned.show_and_refresh();
        assert_eq!(refresh_hits.load(Ordering::Acquire), 1);
        assert_eq!(show_hits.load(Ordering::Acquire), 1);

        handle.unbind();
        cloned.refresh();
        cloned.show_and_refresh();
        assert_eq!(refresh_hits.load(Ordering::Acquire), 1);
        assert_eq!(show_hits.load(Ordering::Acquire), 1);
    }
}
