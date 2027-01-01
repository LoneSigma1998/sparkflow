//! Minimal native Win32 adapter for a non-activating launcher shell.
use crate::layout::PixelRect;
use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::Graphics::Dwm::{
    DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND, DwmSetWindowAttribute,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW};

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
}
impl Win32Shell {
    #[must_use]
    pub const fn from_hwnd(hwnd: HWND, config: Win32ShellConfig) -> Self {
        Self {
            hwnd,
            config,
            ime: ImeCompositionState::new(),
            suggested_rect: None,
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
}
