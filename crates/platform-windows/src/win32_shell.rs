//! Minimal native Win32 adapter for a non-activating launcher shell.
use crate::contrast::ResolvedTheme;
use crate::keyboard::{KeyModifiers, WindowsKeyCommand, WindowsKeyContext, map_windows_key};
use crate::layout::{PixelRect, compute_active_monitor_bounds_for_size};
use crate::os_services::FocusRecoveryState;
use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::Graphics::Dwm::{
    DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND,
    DwmSetWindowAttribute,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetKeyState, VK_CONTROL, VK_MENU, VK_SHIFT};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetForegroundWindow, IsWindow, SW_HIDE, SWP_NOACTIVATE, SWP_NOZORDER, SetForegroundWindow,
    SetWindowPos, ShowWindow, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW,
};

pub const SHELL_EXTENDED_STYLE: u32 = WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW;
pub const SHELL_WINDOW_CLASS: &str = "SparkflowWindowsShell";
pub const WM_IME_STARTCOMPOSITION_MESSAGE: u32 = 0x010D;
pub const WM_IME_ENDCOMPOSITION_MESSAGE: u32 = 0x010E;
pub const WM_DPICHANGED_MESSAGE: u32 = 0x02E0;
pub const VK_PROCESSKEY: u32 = 0xE5;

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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Debug)]
pub struct Win32Shell {
    pub hwnd: HWND,
    pub config: Win32ShellConfig,
    pub ime: ImeCompositionState,
    pub suggested_rect: Option<PixelRect>,
    pub previous_foreground: Option<HWND>,
}
impl Win32Shell {
    #[must_use]
    pub const fn from_hwnd(hwnd: HWND, config: Win32ShellConfig) -> Self {
        Self {
            hwnd,
            config,
            ime: ImeCompositionState::new(),
            suggested_rect: None,
            previous_foreground: None,
        }
    }
    #[must_use]
    pub const fn extended_style() -> u32 {
        SHELL_EXTENDED_STYLE
    }
    /// The native Edit receives focus immediately after the non-activating
    /// shell is shown, which keeps keyboard input out of the dead focus path.
    #[must_use]
    pub const fn focus_edit_on_show() -> bool {
        true
    }
    #[must_use]
    pub fn dpi_scale(&self) -> Option<crate::DpiScale> {
        crate::DpiScale::from_dpi(self.config.dpi)
    }
    /// Captures the currently active foreground window before showing the panel
    /// so stage-2 Escape can restore focus via `SetForegroundWindow`.
    pub fn capture_previous_foreground(&mut self) {
        let foreground = unsafe { GetForegroundWindow() };
        if !foreground.is_null() && foreground != self.hwnd {
            self.previous_foreground = Some(foreground);
        }
    }
    /// Hides the launcher window and restores focus to the previously active
    /// foreground window via `SetForegroundWindow`.
    pub fn hide_and_restore_focus(&mut self) -> FocusRecoveryState {
        if !self.hwnd.is_null() {
            let _ = unsafe { ShowWindow(self.hwnd, SW_HIDE) };
        }
        let Some(previous) = self.previous_foreground.take() else {
            return FocusRecoveryState::Unsupported;
        };
        if previous.is_null() || unsafe { IsWindow(previous) } == 0 {
            return FocusRecoveryState::Unsupported;
        }
        if unsafe { SetForegroundWindow(previous) } != 0 {
            FocusRecoveryState::Restored
        } else {
            FocusRecoveryState::BestEffort
        }
    }
    /// Positions the launcher horizontally centered in the upper-middle third of
    /// `work_area` at the shell's current DPI scale.
    pub fn position_on_work_area(&mut self, work_area: PixelRect) -> PixelRect {
        let dpi = self.dpi_scale().unwrap_or_default();
        let bounds = compute_active_monitor_bounds_for_size(
            work_area,
            dpi,
            self.config.width,
            self.config.height,
        );
        self.suggested_rect = Some(bounds);
        if !self.hwnd.is_null() && !bounds.is_empty() {
            let _ = unsafe {
                SetWindowPos(
                    self.hwnd,
                    std::ptr::null_mut(),
                    bounds.x,
                    bounds.y,
                    bounds.width,
                    bounds.height,
                    SWP_NOACTIVATE | SWP_NOZORDER,
                )
            };
        }
        bounds
    }
    /// Translates a Win32 key event using the shell's live IME composition state.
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
    /// Queries the current Ctrl/Alt/Shift modifier key state from Win32.
    #[must_use]
    pub fn current_modifiers() -> KeyModifiers {
        KeyModifiers {
            ctrl: unsafe { GetKeyState(i32::from(VK_CONTROL)) } < 0,
            alt: unsafe { GetKeyState(i32::from(VK_MENU)) } < 0,
            shift: unsafe { GetKeyState(i32::from(VK_SHIFT)) } < 0,
        }
    }
    /// Applies rounded corners. The Edit control is focused after this call by the host.
    ///
    /// # Safety
    ///
    /// `hwnd` must be a valid Win32 window handle owned by the calling process.
    pub unsafe fn configure_dwm(hwnd: HWND) -> Result<(), i32> {
        let preference = DWMWCP_ROUND;
        let result = unsafe {
            DwmSetWindowAttribute(
                hwnd,
                DWMWA_WINDOW_CORNER_PREFERENCE as u32,
                std::ptr::from_ref(&preference).cast(),
                std::mem::size_of_val(&preference) as u32,
            )
        };
        if result == 0 { Ok(()) } else { Err(result) }
    }
    /// Applies the resolved Light or Obsidian Dark DWM window chrome appearance.
    ///
    /// # Safety
    ///
    /// `hwnd` must be a valid Win32 window handle owned by the calling process.
    pub unsafe fn apply_theme_appearance(hwnd: HWND, theme: ResolvedTheme) -> Result<(), i32> {
        let use_dark: i32 = i32::from(matches!(theme, ResolvedTheme::Dark));
        let result = unsafe {
            DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
                std::ptr::from_ref(&use_dark).cast(),
                std::mem::size_of_val(&use_dark) as u32,
            )
        };
        if result == 0 { Ok(()) } else { Err(result) }
    }
    /// Pins light Plain Surface window chrome so Windows dark system themes do
    /// not override surface contrast.
    ///
    /// # Safety
    ///
    /// `hwnd` must be a valid Win32 window handle owned by the calling process.
    pub unsafe fn pin_light_surface_appearance(hwnd: HWND) -> Result<(), i32> {
        unsafe { Self::apply_theme_appearance(hwnd, ResolvedTheme::Light) }
    }
    pub fn handle_message(&mut self, message: u32, wparam: usize) -> Option<bool> {
        self.handle_message_with_lparam(message, wparam, 0)
    }
    pub fn handle_message_with_lparam(
        &mut self,
        message: u32,
        wparam: usize,
        lparam: isize,
    ) -> Option<bool> {
        match message {
            WM_IME_STARTCOMPOSITION_MESSAGE => {
                self.ime.start();
                None
            }
            WM_IME_ENDCOMPOSITION_MESSAGE => {
                self.ime.end();
                None
            }
            WM_DPICHANGED_MESSAGE => {
                self.config.dpi = (wparam & 0xffff) as u32;
                if lparam != 0 {
                    let rect = unsafe { *(lparam as *const [i32; 4]) };
                    self.suggested_rect = Some(PixelRect::new(
                        rect[0],
                        rect[1],
                        rect[2].saturating_sub(rect[0]),
                        rect[3].saturating_sub(rect[1]),
                    ));
                }
                Some(true)
            }
            _ => None,
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::keyboard::{SearchInputCursor, vk};

    #[test]
    fn ime_blocks_navigation_and_process_key() {
        let mut ime = ImeCompositionState::new();
        ime.start();
        for key in [
            ImeKey::Up,
            ImeKey::Down,
            ImeKey::Left,
            ImeKey::Right,
            ImeKey::Tab,
            ImeKey::Return,
            ImeKey::Escape,
            ImeKey::ProcessKey,
        ] {
            assert!(!ime.should_forward_key(key));
        }
        ime.end();
        assert!(ime.should_forward_key(ImeKey::Return));
    }

    #[test]
    fn shell_style_is_non_activating_tool_window() {
        assert_ne!(Win32Shell::extended_style() & WS_EX_NOACTIVATE, 0);
        assert_ne!(Win32Shell::extended_style() & WS_EX_TOOLWINDOW, 0);
    }

    #[test]
    fn headless_shell_positions_and_dispatches_two_stage_escape() {
        let mut shell = Win32Shell::from_hwnd(std::ptr::null_mut(), Win32ShellConfig::default());
        let left_monitor = PixelRect::new(-1920, 0, 1920, 1040);
        let bounds = shell.position_on_work_area(left_monitor);
        assert!(left_monitor.contains(bounds));
        assert_eq!(shell.suggested_rect, Some(bounds));

        let empty_ctx = WindowsKeyContext::list(false, SearchInputCursor::empty());
        assert_eq!(
            shell.dispatch_key(vk::ESCAPE, KeyModifiers::none(), empty_ctx),
            WindowsKeyCommand::HideAndRestoreFocus
        );
        assert_eq!(
            shell.hide_and_restore_focus(),
            FocusRecoveryState::Unsupported
        );

        shell.ime.start();
        assert_eq!(
            shell.dispatch_key(vk::ESCAPE, KeyModifiers::none(), empty_ctx),
            WindowsKeyCommand::PassThroughToEdit
        );
    }
}
