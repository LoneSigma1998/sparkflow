//! Minimal native Win32 adapter. All mutable shell state remains outside the render planner.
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
        !(self.composing && matches!(key, ImeKey::Return | ImeKey::Escape))
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImeKey {
    Return,
    Escape,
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
}
impl Win32Shell {
    #[must_use]
    pub const fn from_hwnd(hwnd: HWND, config: Win32ShellConfig) -> Self {
        Self {
            hwnd,
            config,
            ime: ImeCompositionState::new(),
        }
    }
    #[must_use]
    pub const fn extended_style() -> u32 {
        SHELL_EXTENDED_STYLE
    }
    /// Applies the rounded-corner DWM attribute without activating the shell.
    pub fn configure_dwm(hwnd: HWND) -> Result<(), i32> {
        let preference = DWMWCP_ROUND;
        let result = unsafe {
            DwmSetWindowAttribute(
                hwnd,
                DWMWA_WINDOW_CORNER_PREFERENCE,
                (&preference as *const _).cast(),
                std::mem::size_of_val(&preference) as u32,
            )
        };
        if result == 0 { Ok(()) } else { Err(result) }
    }
    pub fn handle_message(&mut self, message: u32, wparam: usize) -> Option<bool> {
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
    fn ime_does_not_submit_during_composition() {
        let mut ime = ImeCompositionState::new();
        ime.start();
        assert!(!ime.should_forward_key(ImeKey::Return));
        assert!(!ime.should_forward_key(ImeKey::Escape));
        ime.end();
        assert!(ime.should_forward_key(ImeKey::Return));
    }
    #[test]
    fn shell_style_is_non_activating_tool_window() {
        assert_ne!(Win32Shell::extended_style() & WS_EX_NOACTIVATE, 0);
        assert_ne!(Win32Shell::extended_style() & WS_EX_TOOLWINDOW, 0);
    }
}
