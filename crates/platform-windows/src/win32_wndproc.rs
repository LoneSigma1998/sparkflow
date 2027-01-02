//! Win32 window procedures (`panel_wnd_proc`, `edit_subclass_proc`), class
//! registration, system tray installation, global hotkey registration, and
//! multi-monitor work-area / DPI queries.

use std::ptr::{null, null_mut};
use std::sync::Once;

use sparkflow_ui_protocol::UiIntentKind;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    GetDC, GetDeviceCaps, GetMonitorInfoW, HDC, InvalidateRect, LOGPIXELSX,
    MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromPoint, ReleaseDC, SetBkColor, SetTextColor,
};
use windows_sys::Win32::System::DataExchange::GetClipboardSequenceNumber;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    RegisterHotKey, VK_ESCAPE, VK_RETURN, VK_TAB,
};
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CS_HREDRAW, CS_VREDRAW, CallWindowProcW, DLGC_WANTALLKEYS, DefWindowProcW, DestroyWindow,
    EN_CHANGE, GWLP_USERDATA, GetCursorPos, GetSystemMetrics, IDC_ARROW, IDI_APPLICATION,
    LoadCursorW, LoadIconW, PostQuitMessage, RegisterClassExW, SM_CXSCREEN, SM_CYSCREEN,
    SWP_NOACTIVATE, SWP_NOZORDER, SetWindowPos, WA_INACTIVE, WM_ACTIVATE, WM_CHAR,
    WM_CLIPBOARDUPDATE, WM_CLOSE, WM_COMMAND, WM_CONTEXTMENU, WM_CTLCOLOREDIT, WM_DESTROY,
    WM_ERASEBKGND, WM_GETDLGCODE, WM_HOTKEY, WM_KEYDOWN, WM_LBUTTONDBLCLK, WM_LBUTTONDOWN,
    WM_LBUTTONUP, WM_PAINT, WM_RBUTTONUP, WM_SETTINGCHANGE, WM_SIZE, WM_SYSKEYDOWN, WNDCLASSEXW,
    WNDPROC,
};

use crate::button_targets::{ButtonClickTarget, is_smart_clipboard_snapshot};
use crate::contrast::ThemeMode;
use crate::keyboard::{WindowsKeyCommand, WindowsKeyContext};
use crate::layout::PixelRect;
use crate::types::parse_hotkey;
use crate::win32_clipboard::is_internal_clipboard_sequence;
use crate::win32_paint::{color_to_colorref, paint_window, to_wide_null};
use crate::win32_shell::{
    SHELL_WINDOW_CLASS, WM_APP_REFRESH, WM_DPICHANGED_MESSAGE, WM_IME_ENDCOMPOSITION_MESSAGE,
    WM_IME_STARTCOMPOSITION_MESSAGE, Win32Shell, detect_system_dark_mode,
};
use crate::win32_window::{
    HOTKEY_ID_CLIPBOARD, HOTKEY_ID_TOGGLE, IDC_SEARCH_EDIT, IDM_TRAY_QUIT, IDM_TRAY_SHOW,
    IDM_TRAY_STUDIO, PanelRuntimeState, TRAY_ICON_ID, WM_APP_TRAY, get_window_long_ptr,
    read_edit_cursor, read_window_text, set_window_long_ptr,
};

static REGISTER_CLASS_ONCE: Once = Once::new();

pub(crate) fn ensure_window_class_registered() -> Result<(), String> {
    let mut reg_error: Option<String> = None;
    REGISTER_CLASS_ONCE.call_once(|| {
        let hinstance = unsafe { GetModuleHandleW(null()) };
        let class_name = to_wide_null(SHELL_WINDOW_CLASS);
        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(panel_wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: unsafe { LoadIconW(null_mut(), IDI_APPLICATION) },
            hCursor: unsafe { LoadCursorW(null_mut(), IDC_ARROW) },
            hbrBackground: null_mut(),
            lpszMenuName: null(),
            lpszClassName: class_name.as_ptr(),
            hIconSm: null_mut(),
        };
        let atom = unsafe { RegisterClassExW(&wc) };
        if atom == 0 {
            reg_error = Some("RegisterClassExW failed for SparkflowWindowsShell".to_owned());
        }
    });
    if let Some(err) = reg_error {
        return Err(err);
    }
    Ok(())
}

pub(crate) fn install_tray_icon(state: &mut PanelRuntimeState) {
    let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = state.hwnd;
    nid.uID = TRAY_ICON_ID;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WM_APP_TRAY;
    nid.hIcon = unsafe { LoadIconW(null_mut(), IDI_APPLICATION) };
    let tip = to_wide_null("Sparkflow");
    let copy_len = tip.len().min(nid.szTip.len());
    nid.szTip[..copy_len].copy_from_slice(&tip[..copy_len]);
    if unsafe { Shell_NotifyIconW(NIM_ADD, &nid) } != 0 {
        state.tray_installed = true;
    }
}

pub(crate) fn register_hotkey_spec(state: &mut PanelRuntimeState, id: i32, spec: &str) {
    let Ok(parsed) = parse_hotkey(spec) else {
        return;
    };
    if unsafe { RegisterHotKey(state.hwnd, id, parsed.modifiers, parsed.vk) } != 0 {
        state.registered_hotkeys.push(id);
    }
}

pub(crate) fn query_system_dpi() -> u32 {
    let hdc = unsafe { GetDC(null_mut()) };
    if hdc.is_null() {
        return 96;
    }
    let dpi = unsafe { GetDeviceCaps(hdc, LOGPIXELSX as i32) };
    unsafe {
        let _ = ReleaseDC(null_mut(), hdc);
    }
    if dpi >= 96 { dpi as u32 } else { 96 }
}

pub(crate) fn active_cursor_monitor_work_area() -> PixelRect {
    let mut pt = POINT { x: 0, y: 0 };
    unsafe {
        let _ = GetCursorPos(&mut pt);
    }
    let hmon = unsafe { MonitorFromPoint(pt, MONITOR_DEFAULTTONEAREST) };
    if !hmon.is_null() {
        let mut info: MONITORINFO = unsafe { std::mem::zeroed() };
        info.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
        if unsafe { GetMonitorInfoW(hmon, &mut info) } != 0 {
            let rc = info.rcWork;
            return PixelRect::new(
                rc.left,
                rc.top,
                rc.right.saturating_sub(rc.left),
                rc.bottom.saturating_sub(rc.top),
            );
        }
    }
    let w = unsafe { GetSystemMetrics(SM_CXSCREEN) }.max(800);
    let h = unsafe { GetSystemMetrics(SM_CYSCREEN) }.max(600);
    PixelRect::new(0, 0, w, h)
}

pub(crate) unsafe extern "system" fn panel_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let ptr = unsafe { get_window_long_ptr(hwnd, GWLP_USERDATA) } as *mut PanelRuntimeState;
    if ptr.is_null() {
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }
    let state = unsafe { &mut *ptr };

    match msg {
        WM_ERASEBKGND => 1,
        WM_PAINT => {
            paint_window(hwnd, &state.plan, &state.layout, !state.edit_hwnd.is_null());
            0
        }
        WM_CTLCOLOREDIT => {
            let hdc = wparam as HDC;
            unsafe {
                let _ = SetTextColor(
                    hdc,
                    color_to_colorref(state.plan.surface_tokens.search_text),
                );
                let _ = SetBkColor(
                    hdc,
                    color_to_colorref(state.plan.surface_tokens.search_background),
                );
            }
            state.edit_bg_brush as isize
        }
        WM_COMMAND => {
            let control_id = wparam & 0xFFFF;
            let notify_code = ((wparam >> 16) & 0xFFFF) as u32;
            if control_id == IDC_SEARCH_EDIT
                && notify_code == EN_CHANGE
                && !state.suppress_edit_change
            {
                let query = read_window_text(state.edit_hwnd);
                state.dispatch_intent(UiIntentKind::SearchChanged { query }, false);
                return 0;
            }
            match control_id {
                IDM_TRAY_SHOW => {
                    state.show_and_focus();
                    0
                }
                IDM_TRAY_STUDIO => {
                    state.trigger_open_studio();
                    0
                }
                IDM_TRAY_QUIT => {
                    state.allow_destroy = true;
                    unsafe {
                        let _ = DestroyWindow(hwnd);
                    }
                    0
                }
                _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
            }
        }
        WM_APP_REFRESH => {
            state.handle_refresh();
            0
        }
        WM_HOTKEY => {
            let id = wparam as i32;
            if id == HOTKEY_ID_TOGGLE {
                state.toggle_panel();
            } else if id == HOTKEY_ID_CLIPBOARD {
                state.show_and_focus();
                let key = state
                    .secondary_hotkey_key
                    .clone()
                    .unwrap_or_else(|| "ctrl+shift+v".to_owned());
                state.dispatch_intent(UiIntentKind::KeyPress { key }, false);
            }
            0
        }
        WM_CLIPBOARDUPDATE => {
            if let Some(tick_sender) = &state.clipboard_tick_sender {
                let seq = unsafe { GetClipboardSequenceNumber() };
                if !is_internal_clipboard_sequence(seq) {
                    let _ = tick_sender.try_notify(seq);
                }
            }
            0
        }
        WM_APP_TRAY => {
            match (lparam & 0xFFFF) as u32 {
                WM_LBUTTONUP | WM_LBUTTONDBLCLK => state.toggle_panel(),
                WM_RBUTTONUP | WM_CONTEXTMENU => state.show_tray_context_menu(),
                _ => {}
            }
            0
        }
        WM_LBUTTONDOWN => {
            let x = i32::from((lparam & 0xFFFF) as i16);
            let y = i32::from(((lparam >> 16) & 0xFFFF) as i16);
            if let Some(button) = state.hit_targets.hit_button(x, y).cloned() {
                match button.target {
                    ButtonClickTarget::ExecuteAction(action) => {
                        state.dispatch_intent(
                            UiIntentKind::Execute {
                                workflow_id: action,
                            },
                            false,
                        );
                    }
                    ButtonClickTarget::PermissionDecision(decision) => {
                        state.dispatch_decision(decision);
                    }
                }
            } else if let Some((_, chip_id)) = state.hit_targets.hit_chip(x, y) {
                let key = format!("chip:{chip_id}");
                state.dispatch_intent(UiIntentKind::KeyPress { key }, false);
            } else if let Some(row_idx) = state.hit_targets.hit_row(x, y) {
                state.dispatch_intent(UiIntentKind::Select { index: row_idx }, false);
            }
            0
        }
        WM_ACTIVATE => {
            if (wparam & 0xFFFF) as u32 == WA_INACTIVE
                && state.resident
                && state.visible
                && !state.in_tray_menu
            {
                state.hide_panel(false);
            }
            0
        }
        WM_SIZE => {
            state.recompile_plan();
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_DPICHANGED_MESSAGE => {
            let _ = state.shell.handle_message_with_lparam(msg, wparam, lparam);
            if let Some(suggested) = state.shell.suggested_rect {
                unsafe {
                    let _ = SetWindowPos(
                        hwnd,
                        null_mut(),
                        suggested.x,
                        suggested.y,
                        suggested.width,
                        suggested.height,
                        SWP_NOACTIVATE | SWP_NOZORDER,
                    );
                }
            }
            state.recompile_plan();
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_SETTINGCHANGE => {
            if state.theme_mode == ThemeMode::Auto {
                state.system_dark = detect_system_dark_mode();
                state.recompile_plan();
                unsafe {
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
            }
            0
        }
        WM_IME_STARTCOMPOSITION_MESSAGE | WM_IME_ENDCOMPOSITION_MESSAGE => {
            let _ = state.shell.handle_message_with_lparam(msg, wparam, lparam);
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_CLOSE => {
            if state.resident && !state.allow_destroy {
                state.hide_panel(true);
            } else {
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
            }
            0
        }
        WM_DESTROY => {
            state.cleanup_resources();
            unsafe {
                let _ = set_window_long_ptr(hwnd, GWLP_USERDATA, 0);
            }
            if state.resident || state.allow_destroy {
                unsafe {
                    PostQuitMessage(0);
                }
            }
            0
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

pub(crate) unsafe extern "system" fn edit_subclass_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let ptr = unsafe { get_window_long_ptr(hwnd, GWLP_USERDATA) } as *mut PanelRuntimeState;
    if ptr.is_null() {
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }
    let state = unsafe { &mut *ptr };
    let orig_proc = state.edit_orig_proc;

    match msg {
        WM_IME_STARTCOMPOSITION_MESSAGE => {
            state.shell.ime.start();
            call_orig_proc(orig_proc, hwnd, msg, wparam, lparam)
        }
        WM_IME_ENDCOMPOSITION_MESSAGE => {
            state.shell.ime.end();
            call_orig_proc(orig_proc, hwnd, msg, wparam, lparam)
        }
        WM_GETDLGCODE => DLGC_WANTALLKEYS as LRESULT,
        WM_KEYDOWN | WM_SYSKEYDOWN => {
            let vk = wparam as u32;
            let modifiers = Win32Shell::current_modifiers();
            let cursor = read_edit_cursor(hwnd);
            let ctx = WindowsKeyContext {
                mode: state.snapshot.keyboard.mode,
                ime_composing: state.shell.ime.composing,
                cursor,
                smart_clipboard: is_smart_clipboard_snapshot(&state.snapshot.root),
            };
            let command = state.shell.dispatch_key(vk, modifiers, ctx);
            if matches!(
                command,
                WindowsKeyCommand::PassThroughToEdit | WindowsKeyCommand::Ignored
            ) {
                call_orig_proc(orig_proc, hwnd, msg, wparam, lparam)
            } else {
                state.handle_key_command(command);
                0
            }
        }
        WM_CHAR => {
            let ch = wparam as u16;
            if !state.shell.ime.composing && (ch == VK_RETURN || ch == VK_ESCAPE || ch == VK_TAB) {
                return 0;
            }
            call_orig_proc(orig_proc, hwnd, msg, wparam, lparam)
        }
        _ => call_orig_proc(orig_proc, hwnd, msg, wparam, lparam),
    }
}

fn call_orig_proc(orig: WNDPROC, hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if orig.is_some() {
        unsafe { CallWindowProcW(orig, hwnd, msg, wparam, lparam) }
    } else {
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }
}
