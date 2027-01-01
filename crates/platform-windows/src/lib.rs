//! Cross-platform geometry, render planning, accessibility, and Windows shell contracts.
//!
//! The pure Rust modules in this crate are deterministic and can be tested on every host.
//! `win32_shell` contains the small `cfg(windows)` adapter that owns native handles.
#![cfg_attr(not(windows), forbid(unsafe_code))]

pub mod contrast;
pub mod keyboard;
pub mod launcher;
pub mod layout;
pub mod os_services;
pub mod preview;
pub mod render_plan;
pub mod uia;
pub mod viewport;

#[cfg(windows)]
mod win32_shell;
#[cfg(not(windows))]
mod win32_shell {
    //! Non-Windows build stub. The real implementation is compiled on Windows only.
    use crate::keyboard::{KeyModifiers, WindowsKeyCommand, WindowsKeyContext, map_windows_key};
    use crate::layout::{PixelRect, compute_active_monitor_bounds_for_size};
    use crate::os_services::FocusRecoveryState;
    use serde::{Deserialize, Serialize};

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
}

pub use keyboard::{
    DateStepDirection, ExecutionModifier, KeyModifiers, SearchInputCursor, WindowsKeyCommand,
    WindowsKeyContext, WindowsKeyboardHint, map_windows_key, vk, windows_keyboard_hints,
    windows_smart_clipboard_hints,
};
pub use launcher::{
    IconEntry, IconFallbackKind, IconPathCache, LaunchError, LaunchMethod, LaunchTarget,
    MAX_ICON_CACHE_ENTRIES, ParameterizedLaunch, classify_icon_fallback, validate_launch_target,
    validate_launch_with_args,
};
pub use layout::{
    DpiScale, LayoutError, LayoutGeometry, LayoutInput, PixelRect, PlainSurfaceLayout,
    PrimitiveGeometry, SearchGeometry, compute_active_monitor_bounds,
    compute_active_monitor_bounds_for_size, select_monitor_work_area,
};
pub use os_services::{
    ClipboardFormat, ClipboardMonitorPolicy, DpapiEnvelope, DpapiError, DpapiProvider,
    EverythingPlugin, FileSearchBackend, FileSearchError, FileSearchPolicy, FileSearchStrategy,
    FocusRecovery, FocusRecoveryState, FocusTarget, ReadDirectoryChangesSearch, UnsupportedDpapi,
    UsnReadOnlyHelper,
};
pub use render_plan::{
    ChipPlan, Color, ContrastCheck, D2dDrawCommand, DrawTextStyle, MediaPreviewPlan,
    MediaPreviewRejection, MediaPreviewStatus, NativeControlKind, NativeControlSync,
    OBSIDIAN_DARK_ACCENT, OBSIDIAN_DARK_SURFACE, OBSIDIAN_DARK_SURFACE_SUBTLE, OBSIDIAN_DARK_TEXT,
    OBSIDIAN_DARK_TEXT_MUTED, RenderPlan, RenderPlanError, RenderPlanOptions, ResolvedTheme,
    SurfaceContrastTokens, ThemeMode, ValidatedMediaSource, WCAG_AA_NORMAL_TEXT_RATIO,
    compile_render_plan, compile_render_plan_with_options, compile_render_plan_with_theme,
    compile_render_plan_with_viewport, fit_media_rect, is_chip_active,
    light_plain_surface_theme_tokens, obsidian_dark_theme_tokens, validate_media_preview_source,
};
pub use uia::{UiaControlType, UiaNode, UiaToggleState, UiaTree, build_uia_tree};
pub use viewport::{
    DEFAULT_MAX_VISIBLE_ROWS, MAX_QUICK_SELECT_SLOTS, ShortcutBadge, ViewportWindow,
};
pub use win32_shell::{ImeCompositionState, ImeKey, Win32Shell, Win32ShellConfig};
#[cfg(windows)]
pub use win32_shell::{SHELL_WINDOW_CLASS, VK_PROCESSKEY};

#[cfg(all(test, not(windows)))]
mod stub_tests {
    use super::*;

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
}
