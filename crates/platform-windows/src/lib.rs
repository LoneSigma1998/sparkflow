//! Cross-platform geometry, render planning, accessibility, and Windows shell contracts.
//!
//! The pure Rust modules in this crate are deterministic and can be tested on every host.
//! `win32_clipboard` provides the cross-platform off-UI-thread [`WindowsClipboardWorker`]
//! abstraction alongside its `cfg(windows)` Win32 clipboard reader/writer, while
//! `win32_shell`, `win32_paint`, `win32_window`, and `win32_wndproc` contain the
//! `cfg(windows)` native Win32 Plain Surface shell adapter that owns OS handles.
#![cfg_attr(not(windows), forbid(unsafe_code))]

pub mod button_targets;
pub mod contrast;
pub mod keyboard;
pub mod launcher;
pub mod layout;
pub mod media_cache;
pub mod media_decode;
pub mod os_services;
pub mod panel_state;
pub mod preview;
pub mod render_plan;
pub mod trusted_roots;
pub mod types;
pub mod uia;
pub mod viewport;

mod clipboard_paste;
mod clipboard_reaper;
mod win32_clipboard;
#[cfg(windows)]
mod win32_paint;
#[cfg(windows)]
mod win32_shell;
#[cfg(windows)]
mod win32_window;
#[cfg(windows)]
mod win32_wndproc;

#[cfg(not(windows))]
mod win32_shell {
    //! Non-Windows build stub. The real implementation is compiled on Windows only.
    use std::path::Path;

    use serde::{Deserialize, Serialize};
    use sparkflow_ui_protocol::UiStateSnapshot;

    use crate::contrast::ThemeMode;
    use crate::keyboard::{KeyModifiers, WindowsKeyCommand, WindowsKeyContext, map_windows_key};
    use crate::layout::{PixelRect, compute_active_monitor_bounds_for_size};
    use crate::os_services::FocusRecoveryState;
    use crate::types::{
        DecisionSink, IntentSink, RenderMetrics, RenderMode, ResidentOptions, ScreenshotResult,
        SnapshotSource,
    };

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ImeCompositionState {
        pub composing: bool,
        pub started: bool,
        pub committed_return: bool,
        pub committed_escape: bool,
    }

    impl Default for ImeCompositionState {
        fn default() -> Self {
            Self::new()
        }
    }

    impl ImeCompositionState {
        #[must_use]
        pub const fn new() -> Self {
            Self {
                composing: false,
                started: false,
                committed_return: false,
                committed_escape: false,
            }
        }
        pub fn start(&mut self) {
            self.composing = true;
            self.started = true;
            self.committed_return = false;
            self.committed_escape = false;
        }
        pub fn end(&mut self) {
            self.composing = false;
        }
        #[must_use]
        pub fn should_forward_key(&self, key: ImeKey) -> bool {
            if matches!(key, ImeKey::ProcessKey) {
                return false;
            }
            !(self.composing
                && matches!(
                    key,
                    ImeKey::Up
                        | ImeKey::Down
                        | ImeKey::Left
                        | ImeKey::Right
                        | ImeKey::Tab
                        | ImeKey::Return
                        | ImeKey::Escape
                ))
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ImeKey {
        Up,
        Down,
        Left,
        Right,
        Tab,
        Return,
        Escape,
        ProcessKey,
        Other,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Win32ShellConfig {
        pub width: i32,
        pub height: i32,
        pub dpi: u32,
    }
    impl Default for Win32ShellConfig {
        fn default() -> Self {
            Self {
                width: 640,
                height: 420,
                dpi: 96,
            }
        }
    }

    #[derive(Debug, Default)]
    pub struct Win32Shell {
        pub ime: ImeCompositionState,
        pub config: Win32ShellConfig,
        pub suggested_rect: Option<PixelRect>,
        pub previous_foreground: Option<usize>,
    }
    impl Win32Shell {
        pub fn new(config: Win32ShellConfig) -> Self {
            Self {
                ime: ImeCompositionState::new(),
                config,
                suggested_rect: None,
                previous_foreground: None,
            }
        }
        #[must_use]
        pub const fn focus_edit_on_show() -> bool {
            true
        }
        #[must_use]
        pub fn dpi_scale(&self) -> Option<crate::DpiScale> {
            crate::DpiScale::from_dpi(self.config.dpi)
        }
        pub fn capture_previous_foreground_handle(&mut self, handle: usize) {
            if handle != 0 {
                self.previous_foreground = Some(handle);
            }
        }
        pub fn hide_and_restore_focus(&mut self) -> FocusRecoveryState {
            if self.previous_foreground.take().is_some() {
                FocusRecoveryState::Restored
            } else {
                FocusRecoveryState::Unsupported
            }
        }
        pub fn position_on_work_area(&mut self, work_area: PixelRect) -> PixelRect {
            let dpi = self.dpi_scale().unwrap_or_default();
            let bounds = compute_active_monitor_bounds_for_size(
                work_area,
                dpi,
                self.config.width,
                self.config.height,
            );
            self.suggested_rect = Some(bounds);
            bounds
        }
        #[must_use]
        pub fn dispatch_key(
            &self,
            virtual_key: u32,
            modifiers: KeyModifiers,
            mut context: WindowsKeyContext,
        ) -> WindowsKeyCommand {
            context.ime_composing = context.ime_composing || self.ime.composing;
            map_windows_key(virtual_key, modifiers, context)
        }
        pub fn handle_message(&mut self, message: u32, wparam: usize) -> Option<bool> {
            self.handle_message_with_lparam(message, wparam, 0)
        }
        pub fn handle_message_with_lparam(
            &mut self,
            message: u32,
            wparam: usize,
            _lparam: isize,
        ) -> Option<bool> {
            match message {
                0x010D => {
                    self.ime.start();
                    None
                }
                0x010E => {
                    self.ime.end();
                    None
                }
                0x02E0 => {
                    self.config.dpi = (wparam & 0xffff) as u32;
                    Some(true)
                }
                _ => None,
            }
        }
    }

    /// Non-Windows compatibility stub for [`run_resident_panel`].
    pub fn run_resident_panel(
        _snapshot: &UiStateSnapshot,
        _mode: RenderMode,
        _source: SnapshotSource,
        _sink: IntentSink,
        _decisions: Option<DecisionSink>,
        _options: ResidentOptions,
    ) -> Result<(), String> {
        Err("resident Windows panel is only supported on Windows".to_owned())
    }

    /// Non-Windows compatibility stub for [`run_panel_with_theme`].
    pub fn run_panel_with_theme(
        _snapshot: &UiStateSnapshot,
        _mode: RenderMode,
        _screenshot: Option<&Path>,
        _theme_mode: ThemeMode,
    ) -> Result<ScreenshotResult, String> {
        Err("Windows panel rendering is only supported on Windows".to_owned())
    }

    /// Non-Windows compatibility stub for [`run_panel`].
    pub fn run_panel(
        snapshot: &UiStateSnapshot,
        mode: RenderMode,
        screenshot: Option<&Path>,
    ) -> Result<ScreenshotResult, String> {
        run_panel_with_theme(snapshot, mode, screenshot, ThemeMode::Auto)
    }

    /// Non-Windows compatibility stub for [`measure_panel`].
    pub fn measure_panel(
        _snapshot: &UiStateSnapshot,
        _mode: RenderMode,
    ) -> Result<RenderMetrics, String> {
        Err("Windows panel measurement is only supported on Windows".to_owned())
    }

    /// Non-Windows compatibility stub for [`paste_to_previous_app`].
    pub fn paste_to_previous_app(_text: &str) -> Result<(), String> {
        Err("paste_to_previous_app is only supported on Windows".to_owned())
    }

    /// Non-Windows compatibility stub for [`paste_to_previous_app_detailed`].
    pub fn paste_to_previous_app_detailed(
        _text: &str,
    ) -> Result<crate::PasteDeliveryOutcome, String> {
        Err("paste_to_previous_app_detailed is only supported on Windows".to_owned())
    }

    /// Non-Windows compatibility stub for [`detect_system_dark_mode`].
    #[must_use]
    pub const fn detect_system_dark_mode() -> bool {
        false
    }
}

pub use button_targets::{
    ButtonClickDispatch, ButtonClickTarget, ButtonHitTarget, ButtonSurfaceRole, PermissionDecision,
    SEARCH_ROW_ICON_ACTIVE_OPACITY, SEARCH_ROW_ICON_GLYPH_SIZE_DIP,
    SEARCH_ROW_ICON_INACTIVE_OPACITY, SEARCH_ROW_ICON_SIZE_DIP, blend_with_opacity,
    classify_button_click_target, is_smart_clipboard_search_control_id,
    is_smart_clipboard_snapshot, search_control_icon_name, snapshot_has_dismissible_overlay,
};
pub use clipboard_paste::PasteDeliveryOutcome;
#[cfg(windows)]
pub use clipboard_paste::{paste_to_previous_app, paste_to_previous_app_detailed};
pub use clipboard_reaper::{ClipboardWorkerReaper, ReaperSlotReservation};
pub use keyboard::{
    DateStepDirection, ExecutionModifier, KeyModifiers, SearchInputCursor, WindowsKeyCommand,
    WindowsKeyContext, WindowsKeyboardHint, map_windows_key, vk, windows_keyboard_hints,
    windows_smart_clipboard_hints,
};
pub use launcher::{
    IconEntry, IconFallbackKind, IconPathCache, LaunchError, LaunchMethod, LaunchTarget,
    MAX_ICON_CACHE_ENTRIES, ParameterizedLaunch, ROW_ICON_LEADING_PAD_LOGICAL,
    ROW_ICON_SIZE_LOGICAL, ROW_ICON_TEXT_GAP_LOGICAL, ResolvedRowIcon, classify_icon_fallback,
    resolve_row_icon, row_icon_fallback_name, validate_launch_target, validate_launch_with_args,
};
pub use layout::{
    DpiScale, LayoutError, LayoutGeometry, LayoutInput, PixelRect, PlainSurfaceLayout,
    PrimitiveGeometry, SearchGeometry, compute_active_monitor_bounds,
    compute_active_monitor_bounds_for_size, select_monitor_work_area,
};
pub use media_cache::{
    MAX_CACHED_BITMAPS, MAX_CACHED_BYTES, MEDIA_CACHE_QUEUE_CAPACITY, MEDIA_WORKER_THREAD_NAME,
    MediaLookup, WinMediaCache, composite_render_plan_bgra,
};
pub use media_decode::{
    DecodedBitmap, MAX_DECODED_PIXELS, MAX_MEDIA_FILE_BYTES, MAX_OUTPUT_DIM, MAX_SOURCE_DIM,
    MediaDecodeError, composite_bitmap_over_bgra, decode_media_bytes, decode_media_file,
};
pub use os_services::{
    ClipboardFormat, ClipboardMonitorPolicy, DpapiEnvelope, DpapiError, DpapiProvider,
    EverythingPlugin, FileSearchBackend, FileSearchError, FileSearchPolicy, FileSearchStrategy,
    FocusRecovery, FocusRecoveryState, FocusTarget, ReadDirectoryChangesSearch, UnsupportedDpapi,
    UsnReadOnlyHelper,
};
pub use panel_state::{
    CANONICAL_SMART_CLIPBOARD_KEY, PanelRefreshKind, PanelSyncState,
    secondary_clipboard_hotkey_intent,
};
pub use render_plan::{
    ChipPlan, Color, ContrastCheck, D2dDrawCommand, DrawTextStyle, MediaPreviewPlan,
    MediaPreviewRejection, MediaPreviewStatus, NativeControlKind, NativeControlSync,
    OBSIDIAN_DARK_ACCENT, OBSIDIAN_DARK_SURFACE, OBSIDIAN_DARK_SURFACE_SUBTLE, OBSIDIAN_DARK_TEXT,
    OBSIDIAN_DARK_TEXT_MUTED, RenderPlan, RenderPlanError, RenderPlanOptions, ResolvedTheme,
    SurfaceContrastTokens, ThemeMode, ValidatedMediaSource, WCAG_AA_NORMAL_TEXT_RATIO,
    compile_render_plan, compile_render_plan_with_media, compile_render_plan_with_media_and_icons,
    compile_render_plan_with_options, compile_render_plan_with_theme,
    compile_render_plan_with_viewport, fit_media_rect, is_chip_active,
    light_plain_surface_theme_tokens, obsidian_dark_theme_tokens, validate_media_preview_source,
};
pub use types::{
    ClipboardEventSink, DecisionSink, IntentSink, MAX_CLIPBOARD_TEXT_BYTES, NativeClipboardEvent,
    OpenStudioCallback, PASSWORD_MANAGER_PROCESSES, PanelRefreshHandle, RefreshCallback,
    RenderMetrics, RenderMode, ResidentOptions, SENSITIVE_CLIPBOARD_FORMATS, ScreenshotResult,
    ShouldHideHook, SnapshotSource, Win32HotkeySpec, build_clipboard_event, encode_rgba_png,
    extract_copy_text, hotkey_mod, is_password_manager_process, is_sensitive_clipboard_formats,
    is_supported_media_file_path, parse_hotkey,
};
pub use uia::{UiaControlType, UiaNode, UiaToggleState, UiaTree, build_uia_tree};
pub use viewport::{
    DEFAULT_MAX_VISIBLE_ROWS, MAX_QUICK_SELECT_SLOTS, ShortcutBadge, ViewportWindow,
    collect_snapshot_item_ids, resolve_quick_select_item_id,
};
pub use win32_clipboard::{ClipboardTickSender, TickDispatch, WindowsClipboardWorker};
pub use win32_shell::{
    ImeCompositionState, ImeKey, Win32Shell, Win32ShellConfig, detect_system_dark_mode,
    measure_panel, run_panel, run_panel_with_theme, run_resident_panel,
};
#[cfg(windows)]
pub use win32_shell::{
    SHELL_WINDOW_CLASS, VK_PROCESSKEY, WM_APP_MEDIA_REFRESH, WM_APP_REFRESH,
    query_process_working_set_bytes,
};
#[cfg(not(windows))]
pub use win32_shell::{paste_to_previous_app, paste_to_previous_app_detailed};

#[cfg(all(test, not(windows)))]
mod stub_tests {
    use super::*;
    use sparkflow_ui_protocol::{
        Component, KeyboardMode, KeyboardState, PrimitiveCommon, SearchField, SemanticNode,
        UiCapabilities, UiStateSnapshot,
    };
    use std::sync::Arc;

    #[test]
    fn non_windows_shell_stub_exercises_focus_restore_and_positioning() {
        let mut shell = Win32Shell::new(Win32ShellConfig {
            width: 760,
            height: 460,
            dpi: 144,
        });
        let monitor = PixelRect::new(-1920, 0, 1920, 1040);
        let bounds = shell.position_on_work_area(monitor);
        assert!(monitor.contains(bounds));
        assert_eq!(shell.suggested_rect, Some(bounds));

        assert_eq!(
            shell.hide_and_restore_focus(),
            FocusRecoveryState::Unsupported
        );
        shell.capture_previous_foreground_handle(0x1234);
        assert_eq!(shell.hide_and_restore_focus(), FocusRecoveryState::Restored);

        shell.ime.start();
        let ctx = WindowsKeyContext::list(false, SearchInputCursor::empty());
        assert_eq!(
            shell.dispatch_key(vk::ESCAPE, KeyModifiers::none(), ctx),
            WindowsKeyCommand::PassThroughToEdit
        );
        shell.ime.end();
        assert_eq!(
            shell.dispatch_key(vk::ESCAPE, KeyModifiers::none(), ctx),
            WindowsKeyCommand::HideAndRestoreFocus
        );

        let cb_ctx = WindowsKeyContext::smart_clipboard(false, SearchInputCursor::empty());
        shell.ime.start();
        for (key, mods) in [
            (vk::KEY_F, KeyModifiers::ctrl()),
            (vk::KEY_P, KeyModifiers::ctrl()),
            (vk::KEY_V, KeyModifiers::ctrl_shift()),
            (vk::DELETE, KeyModifiers::none()),
            (vk::LEFT, KeyModifiers::alt()),
            (vk::RETURN, KeyModifiers::ctrl()),
        ] {
            assert_eq!(
                shell.dispatch_key(key, mods, cb_ctx),
                WindowsKeyCommand::PassThroughToEdit
            );
        }
        shell.ime.end();
        assert_eq!(
            shell.dispatch_key(vk::KEY_P, KeyModifiers::ctrl(), cb_ctx),
            WindowsKeyCommand::ToggleQuickLook
        );
        assert_eq!(
            shell.dispatch_key(vk::RETURN, KeyModifiers::alt(), cb_ctx),
            WindowsKeyCommand::ExecuteWithModifier {
                modifier: ExecutionModifier::Alt
            }
        );
    }

    #[test]
    fn non_windows_runtime_stubs_return_clean_errors_and_defaults() {
        let snapshot = UiStateSnapshot {
            protocol_version: 1,
            sequence: 1,
            keyboard: KeyboardState::new(KeyboardMode::List, 0, 0),
            capabilities: UiCapabilities::default(),
            root: SemanticNode::new(
                "search",
                "Search",
                Component::SearchField(SearchField {
                    common: PrimitiveCommon::new("search", "Search"),
                    placeholder: "Search".into(),
                    query: String::new(),
                    shortcut: None,
                }),
            ),
            execution: None,
        };
        let snap_arc = Arc::new(snapshot.clone());
        let source: SnapshotSource = Arc::new(move || Arc::clone(&snap_arc));
        let sink: IntentSink = Arc::new(|_, _| {});
        assert!(
            run_resident_panel(
                &snapshot,
                RenderMode::List,
                source,
                sink,
                None,
                ResidentOptions::default()
            )
            .is_err()
        );
        assert!(run_panel_with_theme(&snapshot, RenderMode::List, None, ThemeMode::Dark).is_err());
        assert!(run_panel(&snapshot, RenderMode::List, None).is_err());
        assert!(measure_panel(&snapshot, RenderMode::List).is_err());
        assert!(paste_to_previous_app("hello").is_err());
        assert!(paste_to_previous_app_detailed("hello").is_err());
        assert!(!detect_system_dark_mode());
    }
}
