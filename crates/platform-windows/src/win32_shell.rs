//! Win32 shell adapter, DWM appearance helpers, system Dark-mode / RSS probes,
//! and production entrypoints (`run_resident_panel`, `run_panel_with_theme`,
//! `run_panel`, `measure_panel`).

use std::path::Path;
use std::ptr::null_mut;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use sparkflow_ui_protocol::UiStateSnapshot;
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::Graphics::Dwm::{
    DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND,
    DwmSetWindowAttribute,
};
use windows_sys::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::Threading::GetCurrentProcess;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetKeyState, VK_CONTROL, VK_LCONTROL, VK_LMENU, VK_MENU, VK_RCONTROL, VK_RMENU, VK_SHIFT,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, GetForegroundWindow, GetMessageW, IsWindow, MSG, SW_HIDE, SWP_NOACTIVATE,
    SWP_NOZORDER, SetForegroundWindow, SetWindowPos, ShowWindow, TranslateMessage, WM_APP,
    WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW,
};

use crate::clipboard_paste::record_previous_foreground;
use crate::contrast::{ResolvedTheme, ThemeMode};
use crate::keyboard::{KeyModifiers, WindowsKeyCommand, WindowsKeyContext, map_windows_key};
use crate::layout::{PixelRect, PlainSurfaceLayout, compute_active_monitor_bounds_for_size};
use crate::os_services::FocusRecoveryState;
use crate::types::{
    DecisionSink, IntentSink, RenderMetrics, RenderMode, ResidentOptions, ScreenshotResult,
    SnapshotSource,
};
use crate::win32_paint::{render_plan_to_png_bytes, to_wide_null};
use crate::win32_window::{PanelWindowGuard, compile_snapshot_plan};

pub const SHELL_EXTENDED_STYLE: u32 = WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW;
pub const SHELL_WINDOW_CLASS: &str = "SparkflowWindowsShell";
pub const WM_IME_STARTCOMPOSITION_MESSAGE: u32 = 0x010D;
pub const WM_IME_ENDCOMPOSITION_MESSAGE: u32 = 0x010E;
pub const WM_DPICHANGED_MESSAGE: u32 = 0x02E0;
pub const VK_PROCESSKEY: u32 = 0xE5;

/// Async UI-thread refresh message marshaled via `PostMessageW` from background workers.
pub const WM_APP_REFRESH: u32 = WM_APP + 1;
/// Dedicated media-cache redraw message marshaled via `PostMessageW` from `sf-win-media`.
/// Recompiles the render plan and invalidates the window without touching `pending_hide_sequence`.
pub const WM_APP_MEDIA_REFRESH: u32 = WM_APP + 2;

const HKEY_CURRENT_USER_RAW: *mut core::ffi::c_void =
    -2_147_483_647_i32 as isize as *mut core::ffi::c_void;
const RRF_RT_REG_DWORD: u32 = 0x0000_0010;

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegGetValueW(
        hkey: *mut core::ffi::c_void,
        lpsubkey: *const u16,
        lpvalue: *const u16,
        dwflags: u32,
        pdwtype: *mut u32,
        pvdata: *mut core::ffi::c_void,
        pcbdata: *mut u32,
    ) -> u32;
}

/// Detects whether Windows currently uses Dark mode for applications by reading
/// `HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize\AppsUseLightTheme`.
#[must_use]
pub fn detect_system_dark_mode() -> bool {
    let subkey = to_wide_null(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
    let value_name = to_wide_null("AppsUseLightTheme");
    let mut apps_use_light: u32 = 1;
    let mut size: u32 = std::mem::size_of::<u32>() as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER_RAW,
            subkey.as_ptr(),
            value_name.as_ptr(),
            RRF_RT_REG_DWORD,
            null_mut(),
            std::ptr::from_mut(&mut apps_use_light).cast(),
            &mut size,
        )
    };
    status == 0 && apps_use_light == 0
}

/// Samples the current process's Win32 `WorkingSetSize` via `GetProcessMemoryInfo`.
#[must_use]
pub fn query_process_working_set_bytes() -> Option<u64> {
    let mut counters: PROCESS_MEMORY_COUNTERS = unsafe { std::mem::zeroed() };
    counters.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
    let ok = unsafe { GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb) };
    (ok != 0 && counters.WorkingSetSize > 0).then_some(counters.WorkingSetSize as u64)
}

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
            width: PlainSurfaceLayout::DEFAULT_PANEL_WIDTH,
            height: PlainSurfaceLayout::DEFAULT_PANEL_HEIGHT,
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

    /// The native Edit receives focus immediately after the shell is shown,
    /// keeping keyboard input out of the dead focus path.
    #[must_use]
    pub const fn focus_edit_on_show() -> bool {
        true
    }

    #[must_use]
    pub fn dpi_scale(&self) -> Option<crate::DpiScale> {
        crate::DpiScale::from_dpi(self.config.dpi)
    }

    /// Captures the currently active foreground window before showing the panel
    /// so Escape / hide / paste can restore focus via `SetForegroundWindow`.
    pub fn capture_previous_foreground(&mut self) {
        let foreground = unsafe { GetForegroundWindow() };
        if !foreground.is_null() && foreground != self.hwnd {
            self.previous_foreground = Some(foreground);
            record_previous_foreground(foreground);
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
                    null_mut(),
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

    /// Queries the current Ctrl/Alt/Shift modifier key state from Win32 while
    /// preserving the Windows AltGr (`VK_LCONTROL` + `VK_RMENU`) distinction.
    #[must_use]
    pub fn current_modifiers() -> KeyModifiers {
        let lctrl = unsafe { GetKeyState(i32::from(VK_LCONTROL)) } < 0;
        let rctrl = unsafe { GetKeyState(i32::from(VK_RCONTROL)) } < 0;
        let lalt = unsafe { GetKeyState(i32::from(VK_LMENU)) } < 0;
        let ralt = unsafe { GetKeyState(i32::from(VK_RMENU)) } < 0;
        let ctrl = lctrl || rctrl || unsafe { GetKeyState(i32::from(VK_CONTROL)) } < 0;
        let alt = lalt || ralt || unsafe { GetKeyState(i32::from(VK_MENU)) } < 0;
        let shift = unsafe { GetKeyState(i32::from(VK_SHIFT)) } < 0;
        let alt_gr = lctrl && ralt && !lalt && !rctrl;
        KeyModifiers {
            ctrl,
            alt,
            shift,
            alt_gr,
        }
    }

    /// Applies Windows 11 rounded window corners (`DWMWA_WINDOW_CORNER_PREFERENCE = 33`).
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

    /// Applies Light or Obsidian Dark DWM chrome (`DWMWA_USE_IMMERSIVE_DARK_MODE = 20`).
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

    /// Pins light Plain Surface window chrome.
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

/// Renders a single snapshot with the requested theme, optionally exporting a
/// real offscreen GDI DIB PNG screenshot to `screenshot`, or opening a live window.
pub fn run_panel_with_theme(
    snapshot: &UiStateSnapshot,
    mode: RenderMode,
    screenshot: Option<&Path>,
    theme_mode: ThemeMode,
) -> Result<ScreenshotResult, String> {
    let system_dark = detect_system_dark_mode();
    let (layout, plan) = compile_snapshot_plan(
        snapshot,
        PlainSurfaceLayout::DEFAULT_PANEL_WIDTH,
        PlainSurfaceLayout::DEFAULT_PANEL_HEIGHT,
        100,
        0,
        theme_mode,
        system_dark,
        false,
    )?;

    if let Some(path) = screenshot {
        let png_bytes = render_plan_to_png_bytes(&plan, &layout)?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|err| format!("failed to create screenshot directory: {err}"))?;
        }
        std::fs::write(path, &png_bytes)
            .map_err(|err| format!("failed to write screenshot to {}: {err}", path.display()))?;
        return Ok(ScreenshotResult {
            path: Some(path.display().to_string()),
            bytes: png_bytes.len(),
        });
    }

    let options = ResidentOptions::default()
        .with_enable_hotkey(false)
        .with_theme_mode(theme_mode);
    let mut guard = PanelWindowGuard::create(
        snapshot.clone(),
        mode,
        None,
        None,
        None,
        options,
        false,
        false,
    )?;
    guard.show_panel();
    run_message_loop();
    guard.close_and_destroy();
    Ok(ScreenshotResult {
        path: None,
        bytes: 0,
    })
}

/// Convenience wrapper matching `platform-macos::run_panel`.
pub fn run_panel(
    snapshot: &UiStateSnapshot,
    mode: RenderMode,
    screenshot: Option<&Path>,
) -> Result<ScreenshotResult, String> {
    run_panel_with_theme(snapshot, mode, screenshot, ThemeMode::Auto)
}

/// Measures real Win32 layout + `RenderPlan` compilation + offscreen GDI DIB
/// rendering latency and samples current process working-set RSS via
/// `GetProcessMemoryInfo`.
pub fn measure_panel(
    snapshot: &UiStateSnapshot,
    _mode: RenderMode,
) -> Result<RenderMetrics, String> {
    let started = Instant::now();
    let system_dark = detect_system_dark_mode();
    let (layout, plan) = compile_snapshot_plan(
        snapshot,
        PlainSurfaceLayout::DEFAULT_PANEL_WIDTH,
        PlainSurfaceLayout::DEFAULT_PANEL_HEIGHT,
        100,
        0,
        ThemeMode::Auto,
        system_dark,
        true,
    )?;
    let _rendered = render_plan_to_png_bytes(&plan, &layout)?;
    let elapsed = started.elapsed();
    let rss_bytes = query_process_working_set_bytes();
    Ok(RenderMetrics { elapsed, rss_bytes })
}

/// Runs Sparkflow as a resident Windows launcher with a frameless DWM-rounded
/// topmost popup window, native `EDIT` search input (IME + AltGr safe), system
/// tray icon + context menu, dual global hotkeys (`Alt+Space` / `Ctrl+Shift+V`),
/// live clipboard monitoring (`WM_CLIPBOARDUPDATE`), and `WM_APP + 1` async
/// snapshot refresh marshaling.
pub fn run_resident_panel(
    snapshot: &UiStateSnapshot,
    mode: RenderMode,
    source: SnapshotSource,
    sink: IntentSink,
    decisions: Option<DecisionSink>,
    options: ResidentOptions,
) -> Result<(), String> {
    let mut guard = PanelWindowGuard::create(
        snapshot.clone(),
        mode,
        Some(source),
        Some(sink),
        decisions,
        options,
        true,
        true,
    )?;
    guard.show_panel();
    run_message_loop();
    guard.close_and_destroy();
    Ok(())
}

fn run_message_loop() {
    let mut msg: MSG = unsafe { std::mem::zeroed() };
    loop {
        let result = unsafe { GetMessageW(&mut msg, null_mut(), 0, 0) };
        if result <= 0 {
            break;
        }
        unsafe {
            let _ = TranslateMessage(&msg);
            let _ = DispatchMessageW(&msg);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keyboard::{SearchInputCursor, vk};
    use crate::win32_window::{IDC_SEARCH_EDIT, extract_search_query};
    use sparkflow_ui_protocol::{
        Chip, ChipTone, Component, KeyboardMode, KeyboardState, List, Metric, PrimitiveCommon,
        SearchField, SemanticNode, UiCapabilities, UiIntent, UiIntentKind,
    };
    use std::ptr::null;
    use std::sync::{Arc, Mutex};
    use windows_sys::Win32::Graphics::Gdi::InvalidateRect;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EN_CHANGE, PM_REMOVE, PeekMessageW, SendMessageW, SetWindowTextW, WM_CLOSE, WM_COMMAND,
        WM_KEYDOWN, WM_PAINT,
    };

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
        let mut shell = Win32Shell::from_hwnd(null_mut(), Win32ShellConfig::default());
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

    #[test]
    fn win32_window_lifecycle_types_navigates_renders_and_closes() {
        fn make_snapshot(seq: u64, query: &str, selected_index: usize) -> UiStateSnapshot {
            let root = SemanticNode::new(
                "root",
                "Sparkflow",
                Component::SearchField(SearchField {
                    common: PrimitiveCommon::new("query", "Search"),
                    placeholder: "Search workflows...".into(),
                    query: query.into(),
                    shortcut: Some("Alt+Space".into()),
                }),
            )
            .with_children(vec![
                SemanticNode::new(
                    "chip-all",
                    "All",
                    Component::Chip(Chip {
                        common: PrimitiveCommon::new("chip-all", "All"),
                        text: "All".into(),
                        tone: ChipTone::Accent,
                        removable: false,
                    }),
                ),
                SemanticNode::new(
                    "list",
                    "Results",
                    Component::List(List {
                        common: PrimitiveCommon::new("list", "Results"),
                        items: vec!["Calculator".into(), "Notes".into(), "Settings".into()],
                        selected_index,
                        empty_label: "No results".into(),
                    }),
                ),
                SemanticNode::new(
                    "metric",
                    "Answer",
                    Component::Metric(Metric {
                        common: PrimitiveCommon::new("metric", "Answer"),
                        label: "Result".into(),
                        value: "42".into(),
                        unit: None,
                        trend: None,
                    }),
                ),
            ]);
            UiStateSnapshot {
                protocol_version: 1,
                sequence: seq,
                keyboard: KeyboardState::new(KeyboardMode::List, 3, selected_index),
                capabilities: UiCapabilities::default(),
                root,
                execution: None,
            }
        }

        let initial = make_snapshot(1, "", 0);
        let shared_snapshot = Arc::new(Mutex::new(Arc::new(initial.clone())));
        let intents = Arc::new(Mutex::new(Vec::<UiIntent>::new()));

        let source_state = Arc::clone(&shared_snapshot);
        let source: SnapshotSource = Arc::new(move || Arc::clone(&source_state.lock().unwrap()));

        let sink_state = Arc::clone(&shared_snapshot);
        let sink_intents = Arc::clone(&intents);
        let sink: IntentSink = Arc::new(move |intent, refresh| {
            let mut snap = sink_state.lock().unwrap();
            let current_seq = snap.sequence;
            let current_sel = snap.keyboard.selected_index;
            let current_query = extract_search_query(&snap.root).unwrap_or_default();
            match &intent.kind {
                UiIntentKind::SearchChanged { query } => {
                    *snap = Arc::new(make_snapshot(current_seq + 1, query, current_sel));
                }
                UiIntentKind::KeyPress { key } if key == "down" => {
                    *snap = Arc::new(make_snapshot(
                        current_seq + 1,
                        &current_query,
                        (current_sel + 1) % 3,
                    ));
                }
                UiIntentKind::KeyPress { key } if key == "up" => {
                    *snap = Arc::new(make_snapshot(
                        current_seq + 1,
                        &current_query,
                        if current_sel == 0 { 2 } else { current_sel - 1 },
                    ));
                }
                _ => {}
            }
            drop(snap);
            sink_intents.lock().unwrap().push(intent);
            refresh();
        });

        let options = ResidentOptions::default()
            .with_enable_hotkey(false)
            .with_theme_mode(ThemeMode::Dark);
        let mut guard = PanelWindowGuard::create(
            initial,
            RenderMode::List,
            Some(source),
            Some(sink),
            None,
            options,
            false,
            false,
        )
        .expect("real Win32 panel window should be created");

        let hwnd = guard.state().hwnd;
        let edit_hwnd = guard.state().edit_hwnd;
        assert!(!hwnd.is_null());
        assert!(!edit_hwnd.is_null());
        assert_ne!(unsafe { IsWindow(hwnd) }, 0);
        assert_ne!(unsafe { IsWindow(edit_hwnd) }, 0);

        // 1. Dispatch search text through the real native EDIT control + EN_CHANGE.
        let typed = to_wide_null("calc");
        unsafe {
            let _ = SetWindowTextW(edit_hwnd, typed.as_ptr());
            let wparam = ((EN_CHANGE as usize) << 16) | IDC_SEARCH_EDIT;
            let _ = SendMessageW(hwnd, WM_COMMAND, wparam, edit_hwnd as isize);
        }

        // 2. Dispatch keyboard navigation (Down, Up) through subclassed EDIT proc.
        unsafe {
            let _ = SendMessageW(edit_hwnd, WM_KEYDOWN, vk::DOWN as usize, 0);
            let _ = SendMessageW(edit_hwnd, WM_KEYDOWN, vk::UP as usize, 0);
        }

        // 3. Process posted WM_APP_REFRESH and real WM_PAINT.
        unsafe {
            let _ = SendMessageW(hwnd, WM_APP_REFRESH, 0, 0);
            let _ = InvalidateRect(hwnd, null(), 0);
            let _ = SendMessageW(hwnd, WM_PAINT, 0, 0);
        }

        let recorded = intents.lock().unwrap().clone();
        assert!(
            recorded.iter().any(|i| matches!(
                &i.kind,
                UiIntentKind::SearchChanged { query } if query == "calc"
            )),
            "expected SearchChanged('calc'), got {recorded:?}"
        );
        assert!(
            recorded
                .iter()
                .any(|i| matches!(&i.kind, UiIntentKind::KeyPress { key } if key == "down")),
            "expected KeyPress('down'), got {recorded:?}"
        );
        assert!(
            recorded
                .iter()
                .any(|i| matches!(&i.kind, UiIntentKind::KeyPress { key } if key == "up")),
            "expected KeyPress('up'), got {recorded:?}"
        );
        assert!(guard.state().snapshot.sequence >= 4);
        assert_eq!(guard.state().plan.resolved_theme, ResolvedTheme::Dark);

        // 4. Verify offscreen PNG screenshot export and real working-set RSS measurement.
        let temp_png =
            std::env::temp_dir().join(format!("sparkflow-win32-e2e-{}.png", std::process::id()));
        let shot = run_panel_with_theme(
            &guard.state().snapshot,
            RenderMode::List,
            Some(&temp_png),
            ThemeMode::Dark,
        )
        .expect("offscreen PNG export should succeed");
        assert!(shot.bytes > 64);
        let bytes = std::fs::read(&temp_png).expect("screenshot file should exist");
        assert_eq!(&bytes[0..8], b"\x89PNG\r\n\x1a\n");
        let _ = std::fs::remove_file(&temp_png);

        let metrics = measure_panel(&guard.state().snapshot, RenderMode::List)
            .expect("measure_panel should succeed on Windows");
        assert!(metrics.rss_bytes.is_some_and(|rss| rss > 0));

        // 5. Close via WM_CLOSE and drain any queued quit message; verify HWND is destroyed.
        unsafe {
            let _ = SendMessageW(hwnd, WM_CLOSE, 0, 0);
            let mut msg: MSG = std::mem::zeroed();
            while PeekMessageW(&mut msg, null_mut(), 0, 0, PM_REMOVE) != 0 {}
        }
        assert_eq!(unsafe { IsWindow(hwnd) }, 0);
        guard.close_and_destroy();
    }

    #[test]
    fn wm_clipboardupdate_notifies_off_ui_thread_without_blocking() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Condvar, mpsc};
        use std::thread::ThreadId;
        use std::time::Duration;

        use windows_sys::Win32::System::DataExchange::GetClipboardSequenceNumber;
        use windows_sys::Win32::UI::WindowsAndMessaging::WM_CLIPBOARDUPDATE;

        use crate::types::{NativeClipboardEvent, build_clipboard_event};
        use crate::win32_clipboard::{
            INTERNAL_SEQ_TEST_LOCK, WindowsClipboardWorker, record_internal_clipboard_sequence,
            reset_internal_clipboard_sequence,
        };

        let _seq_guard = INTERNAL_SEQ_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let snapshot = UiStateSnapshot {
            protocol_version: 1,
            sequence: 1,
            keyboard: KeyboardState::new(KeyboardMode::List, 0, 0),
            capabilities: UiCapabilities::default(),
            root: SemanticNode::new(
                "root",
                "Sparkflow",
                Component::SearchField(SearchField {
                    common: PrimitiveCommon::new("query", "Search"),
                    placeholder: "Search workflows...".into(),
                    query: String::new(),
                    shortcut: Some("Alt+Space".into()),
                }),
            ),
            execution: None,
        };

        let options = ResidentOptions::default().with_enable_hotkey(false);
        let mut guard = PanelWindowGuard::create(
            snapshot,
            RenderMode::List,
            None,
            None,
            None,
            options,
            false,
            false,
        )
        .expect("real Win32 panel window should be created");

        let release_gate = Arc::new((Mutex::new(false), Condvar::new()));
        let worker_exited = Arc::new(AtomicBool::new(false));
        let (capture_tid_tx, capture_tid_rx) = mpsc::channel::<ThreadId>();
        let (event_tx, event_rx) = mpsc::channel::<(ThreadId, NativeClipboardEvent)>();

        struct ExitGuard(Arc<AtomicBool>);
        impl Drop for ExitGuard {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        let _reaper_guard = crate::clipboard_reaper::REAPER_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let gate_for_worker = Arc::clone(&release_gate);
        let exit_guard = ExitGuard(Arc::clone(&worker_exited));
        let worker = WindowsClipboardWorker::spawn(
            move |seq| {
                let _keep_alive = &exit_guard;
                let _ = capture_tid_tx.send(std::thread::current().id());
                let (lock, cvar) = &*gate_for_worker;
                let mut released = lock.lock().expect("lock");
                while !*released {
                    released = cvar.wait(released).expect("wait");
                }
                Some(build_clipboard_event(
                    "Code.exe",
                    Some(r"C:\Program Files\Microsoft VS Code\Code.exe".to_owned()),
                    &["CF_UNICODETEXT"],
                    Some(format!("win32-seq-{seq}")),
                    None,
                ))
            },
            Arc::new(move |event| {
                let _ = event_tx.send((std::thread::current().id(), event));
            }),
        )
        .expect("spawn test clipboard worker");
        guard.attach_clipboard_worker(worker);

        let hwnd = guard.state().hwnd;
        let ui_thread_id = std::thread::current().id();
        reset_internal_clipboard_sequence();

        // Dispatch WM_CLIPBOARDUPDATE on the Win32 UI thread while the worker is
        // blocked behind the gate; WndProc MUST return in < 5ms without blocking.
        let started = Instant::now();
        unsafe {
            let _ = SendMessageW(hwnd, WM_CLIPBOARDUPDATE, 0, 0);
        }
        let dispatch_elapsed = started.elapsed();
        assert!(
            dispatch_elapsed < Duration::from_millis(5),
            "WM_CLIPBOARDUPDATE blocked UI thread for {dispatch_elapsed:?}"
        );

        let capture_tid = capture_tid_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("worker received clipboard tick");
        assert_ne!(capture_tid, ui_thread_id);

        // Release worker and verify sink callback also runs strictly off the UI thread.
        {
            let (lock, cvar) = &*release_gate;
            *lock.lock().expect("lock") = true;
            cvar.notify_all();
        }
        let (callback_tid, event) = event_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("sink received clipboard event");
        assert_ne!(callback_tid, ui_thread_id);
        assert_eq!(callback_tid, capture_tid);
        assert!(
            event
                .text
                .as_deref()
                .is_some_and(|t| t.starts_with("win32-seq-"))
        );

        // Verify internal clipboard sequence echo suppression prevents re-notification.
        let current_seq = unsafe { GetClipboardSequenceNumber() };
        record_internal_clipboard_sequence(current_seq);
        unsafe {
            let _ = SendMessageW(hwnd, WM_CLIPBOARDUPDATE, 0, 0);
        }
        assert!(
            capture_tid_rx
                .recv_timeout(Duration::from_millis(60))
                .is_err()
        );
        reset_internal_clipboard_sequence();

        // Closing the window hands the background worker to the reaper without blocking UI.
        unsafe {
            let _ = SendMessageW(hwnd, WM_CLOSE, 0, 0);
            let mut msg: MSG = std::mem::zeroed();
            while PeekMessageW(&mut msg, null_mut(), 0, 0, PM_REMOVE) != 0 {}
        }
        guard.close_and_destroy();
        assert!(
            crate::clipboard_reaper::ClipboardWorkerReaper::global()
                .wait_until_idle(Duration::from_secs(2))
        );
        assert!(worker_exited.load(Ordering::Acquire));
    }
}
