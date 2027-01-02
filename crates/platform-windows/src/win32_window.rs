//! Win32 live panel runtime state (`PanelRuntimeState`), RAII window guard
//! (`PanelWindowGuard`), `RenderPlan` compilation helper, and native `EDIT`
//! text/cursor helpers.

use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::sync::atomic::{AtomicIsize, Ordering};

use sparkflow_ui_protocol::{Component, SemanticNode, UiIntent, UiIntentKind, UiStateSnapshot};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    CreateSolidBrush, DeleteObject, HBRUSH, HFONT, HGDIOBJ, InvalidateRect,
};
use windows_sys::Win32::System::DataExchange::{
    AddClipboardFormatListener, RemoveClipboardFormatListener,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::{EM_GETSEL, EM_SETSEL};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{SetFocus, UnregisterHotKey};
use windows_sys::Win32::UI::Shell::{NIM_DELETE, NOTIFYICONDATAW, Shell_NotifyIconW};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DestroyMenu, DestroyWindow, ES_AUTOHSCROLL,
    ES_LEFT, GWLP_USERDATA, GWLP_WNDPROC, GetClientRect, GetCursorPos, GetWindowTextLengthW,
    GetWindowTextW, HWND_TOPMOST, IsWindow, MF_SEPARATOR, MF_STRING, PostMessageW, SW_HIDE,
    SW_SHOW, SWP_NOACTIVATE, SWP_NOZORDER, SWP_SHOWWINDOW, SendMessageW, SetForegroundWindow,
    SetWindowPos, SetWindowTextW, ShowWindow, TPM_BOTTOMALIGN, TPM_RIGHTBUTTON, TrackPopupMenu,
    WM_APP, WM_SETFONT, WNDPROC, WS_CHILD, WS_CLIPCHILDREN, WS_EX_TOOLWINDOW, WS_EX_TOPMOST,
    WS_POPUP, WS_VISIBLE,
};

use crate::button_targets::{
    PermissionDecision, is_smart_clipboard_snapshot, snapshot_has_dismissible_overlay,
};
use crate::clipboard_paste::{
    clear_panel_hwnd, record_panel_hwnd, write_clipboard_unicode_text_owned,
};
use crate::contrast::ThemeMode;
use crate::keyboard::{SearchInputCursor, WindowsKeyCommand, WindowsKeyContext};
use crate::launcher::IconPathCache;
use crate::layout::{LayoutGeometry, LayoutInput, PlainSurfaceLayout};
use crate::media_cache::{MediaLookup, WinMediaCache};
use crate::panel_state::{PanelRefreshKind, PanelSyncState};
use crate::render_plan::{RenderPlan, RenderPlanOptions, compile_render_plan_with_media_and_icons};
use crate::types::{
    DecisionSink, IntentSink, OpenStudioCallback, RefreshCallback, RenderMode, ResidentOptions,
    ShouldHideHook, SnapshotSource, extract_copy_text,
};
use crate::viewport::resolve_quick_select_item_id;
use crate::win32_clipboard::{ClipboardTickSender, WindowsClipboardWorker};
use crate::win32_paint::{
    PaintHitTargets, color_to_colorref, compute_hit_targets, create_gdi_font, to_wide_null,
};
use crate::win32_shell::{
    SHELL_WINDOW_CLASS, WM_APP_MEDIA_REFRESH, WM_APP_REFRESH, Win32Shell, Win32ShellConfig,
    detect_system_dark_mode,
};
use crate::win32_wndproc::{
    active_cursor_monitor_work_area, edit_subclass_proc, ensure_window_class_registered,
    install_tray_icon, query_system_dpi, register_hotkey_spec,
};

/// System tray icon callback message (`NOTIFYICONDATAW.uCallbackMessage`).
pub(crate) const WM_APP_TRAY: u32 = WM_APP + 3;

pub(crate) const IDC_SEARCH_EDIT: usize = 101;
pub(crate) const TRAY_ICON_ID: u32 = 1;
pub(crate) const IDM_TRAY_SHOW: usize = 1001;
pub(crate) const IDM_TRAY_STUDIO: usize = 1002;
pub(crate) const IDM_TRAY_QUIT: usize = 1003;
pub(crate) const HOTKEY_ID_TOGGLE: i32 = 1;
pub(crate) const HOTKEY_ID_CLIPBOARD: i32 = 2;

#[cfg(target_pointer_width = "64")]
pub(crate) unsafe fn get_window_long_ptr(hwnd: HWND, index: i32) -> isize {
    use windows_sys::Win32::UI::WindowsAndMessaging::GetWindowLongPtrW;
    unsafe { GetWindowLongPtrW(hwnd, index) }
}

#[cfg(target_pointer_width = "32")]
pub(crate) unsafe fn get_window_long_ptr(hwnd: HWND, index: i32) -> isize {
    use windows_sys::Win32::UI::WindowsAndMessaging::GetWindowLongW;
    unsafe { GetWindowLongW(hwnd, index) as isize }
}

#[cfg(target_pointer_width = "64")]
pub(crate) unsafe fn set_window_long_ptr(hwnd: HWND, index: i32, value: isize) -> isize {
    use windows_sys::Win32::UI::WindowsAndMessaging::SetWindowLongPtrW;
    unsafe { SetWindowLongPtrW(hwnd, index, value) }
}

#[cfg(target_pointer_width = "32")]
pub(crate) unsafe fn set_window_long_ptr(hwnd: HWND, index: i32, value: isize) -> isize {
    use windows_sys::Win32::UI::WindowsAndMessaging::SetWindowLongW;
    unsafe { SetWindowLongW(hwnd, index, value as i32) as isize }
}

pub(crate) struct PanelRuntimeState {
    pub(crate) hwnd: HWND,
    hwnd_atomic: Arc<AtomicIsize>,
    pub(crate) edit_hwnd: HWND,
    pub(crate) edit_orig_proc: WNDPROC,
    pub(crate) shell: Win32Shell,
    _mode: RenderMode,
    pub(crate) theme_mode: ThemeMode,
    pub(crate) system_dark: bool,
    pub(crate) snapshot: Arc<UiStateSnapshot>,
    pub(crate) layout: LayoutGeometry,
    pub(crate) plan: RenderPlan,
    pub(crate) hit_targets: PaintHitTargets,
    source: Option<SnapshotSource>,
    sink: Option<IntentSink>,
    decisions: Option<DecisionSink>,
    open_studio: Option<OpenStudioCallback>,
    should_hide_hook: Option<ShouldHideHook>,
    refresh_handle: Option<crate::types::PanelRefreshHandle>,
    pub(crate) clipboard_worker: Option<WindowsClipboardWorker>,
    pub(crate) clipboard_tick_sender: Option<ClipboardTickSender>,
    pub(crate) media_cache: WinMediaCache,
    pub(crate) icon_cache: IconPathCache,
    pub(crate) sync_state: PanelSyncState,
    viewport_offset: usize,
    pub(crate) suppress_edit_change: bool,
    pub(crate) visible: bool,
    pub(crate) resident: bool,
    pub(crate) allow_destroy: bool,
    pub(crate) in_tray_menu: bool,
    pub(crate) tray_installed: bool,
    pub(crate) clipboard_listener_installed: bool,
    pub(crate) registered_hotkeys: Vec<i32>,
    edit_font: HFONT,
    pub(crate) edit_bg_brush: HBRUSH,
}

impl PanelRuntimeState {
    fn refresh_callback(&self) -> RefreshCallback {
        let hwnd_atomic = Arc::clone(&self.hwnd_atomic);
        Arc::new(move || {
            let raw = hwnd_atomic.load(Ordering::Acquire);
            if raw != 0 {
                unsafe {
                    let _ = PostMessageW(raw as HWND, WM_APP_REFRESH, 0, 0);
                }
            }
        })
    }

    fn media_refresh_callback(&self) -> RefreshCallback {
        let hwnd_atomic = Arc::clone(&self.hwnd_atomic);
        Arc::new(move || {
            let raw = hwnd_atomic.load(Ordering::Acquire);
            if raw != 0 {
                unsafe {
                    let _ = PostMessageW(raw as HWND, WM_APP_MEDIA_REFRESH, 0, 0);
                }
            }
        })
    }

    fn next_sequence(&self) -> u64 {
        self.sync_state.next_sequence()
    }

    pub(crate) fn recompile_plan(&mut self) {
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        let (width, height) =
            if !self.hwnd.is_null() && unsafe { GetClientRect(self.hwnd, &mut rect) } != 0 {
                (
                    (rect.right - rect.left).max(1),
                    (rect.bottom - rect.top).max(1),
                )
            } else {
                let dpi = self.shell.dpi_scale().unwrap_or_default();
                (
                    dpi.logical_to_physical(self.shell.config.width),
                    dpi.logical_to_physical(self.shell.config.height),
                )
            };
        let dpi_percent = ((self.shell.config.dpi.clamp(96, 288) * 100) / 96).clamp(100, 300);
        let refresh = self.media_refresh_callback();
        if let Ok((layout, plan)) = compile_snapshot_plan_with_media(
            &self.snapshot,
            width,
            height,
            dpi_percent,
            self.viewport_offset,
            self.theme_mode,
            self.system_dark,
            self.visible,
            &mut self.icon_cache,
            Some((&self.media_cache, refresh)),
        ) {
            if let Some(vp) = plan.viewport {
                self.viewport_offset = vp.offset;
            }
            self.hit_targets = compute_hit_targets(&plan, &layout);
            self.layout = layout;
            self.plan = plan;
            self.sync_edit_geometry_and_theme();
        }
    }

    fn sync_edit_geometry_and_theme(&mut self) {
        if self.edit_hwnd.is_null() {
            return;
        }
        let tr = self.plan.search_edit_rect;
        let font_px = self.layout.dpi.logical_to_physical(15).max(12);
        let top_pad = (tr.height.saturating_sub(font_px + 4)) / 2;
        unsafe {
            let _ = SetWindowPos(
                self.edit_hwnd,
                null_mut(),
                tr.x,
                tr.y.saturating_add(top_pad.max(0)),
                tr.width.max(1),
                (font_px + 6).min(tr.height.max(16)),
                SWP_NOACTIVATE | SWP_NOZORDER,
            );
        }

        if !self.edit_bg_brush.is_null() {
            unsafe {
                let _ = DeleteObject(self.edit_bg_brush as HGDIOBJ);
            }
        }
        self.edit_bg_brush = unsafe {
            CreateSolidBrush(color_to_colorref(
                self.plan.surface_tokens.search_background,
            ))
        };

        if !self.edit_font.is_null() {
            unsafe {
                let _ = DeleteObject(self.edit_font as HGDIOBJ);
            }
        }
        self.edit_font = create_gdi_font(
            "Segoe UI",
            font_px,
            sparkflow_ui_protocol::FontWeight::Regular,
        );
        if !self.edit_font.is_null() {
            unsafe {
                let _ = SendMessageW(self.edit_hwnd, WM_SETFONT, self.edit_font as usize, 1);
            }
        }

        if !self.hwnd.is_null() {
            unsafe {
                let _ = Win32Shell::apply_theme_appearance(self.hwnd, self.plan.resolved_theme);
            }
        }
    }

    fn sync_edit_text_from_snapshot(&mut self) {
        if self.edit_hwnd.is_null() {
            return;
        }
        let Some(expected) = extract_search_query(&self.snapshot.root) else {
            return;
        };
        if read_window_text(self.edit_hwnd) == expected {
            return;
        }
        self.suppress_edit_change = true;
        let wide = to_wide_null(&expected);
        unsafe {
            let _ = SetWindowTextW(self.edit_hwnd, wide.as_ptr());
            let end = expected.encode_utf16().count();
            let _ = SendMessageW(self.edit_hwnd, EM_SETSEL, end, end as isize);
        }
        self.suppress_edit_change = false;
    }

    pub(crate) fn show_and_focus(&mut self) {
        if !self.visible {
            self.shell.capture_previous_foreground();
        }
        let work_area = active_cursor_monitor_work_area();
        let bounds = self.shell.position_on_work_area(work_area);
        if let Some(source) = &self.source {
            self.snapshot = source();
            self.sync_state.sync_from_snapshot(self.snapshot.sequence);
        }
        self.visible = true;
        self.recompile_plan();
        self.sync_edit_text_from_snapshot();
        unsafe {
            let _ = SetWindowPos(
                self.hwnd,
                HWND_TOPMOST,
                bounds.x,
                bounds.y,
                bounds.width,
                bounds.height,
                SWP_SHOWWINDOW,
            );
            let _ = ShowWindow(self.hwnd, SW_SHOW);
            let _ = SetForegroundWindow(self.hwnd);
            if Win32Shell::focus_edit_on_show() && !self.edit_hwnd.is_null() {
                let _ = SetFocus(self.edit_hwnd);
            }
            let _ = InvalidateRect(self.hwnd, null(), 0);
        }
    }

    pub(crate) fn hide_panel(&mut self, restore_focus: bool) {
        self.visible = false;
        self.sync_state.clear_pending_hide();
        if restore_focus {
            let _ = self.shell.hide_and_restore_focus();
        } else if !self.hwnd.is_null() {
            unsafe {
                let _ = ShowWindow(self.hwnd, SW_HIDE);
            }
        }
    }

    pub(crate) fn toggle_panel(&mut self) {
        if self.visible {
            self.hide_panel(true);
        } else {
            self.show_and_focus();
        }
    }

    pub(crate) fn dispatch_intent(&mut self, kind: UiIntentKind, check_auto_hide: bool) {
        if self.sink.is_some() {
            let seq = self.next_sequence();
            if check_auto_hide {
                self.sync_state.arm_pending_hide(seq);
            }
            let refresh = self.refresh_callback();
            if let Some(sink) = &self.sink {
                sink(UiIntent::new(seq, kind), refresh);
            }
        }
    }

    pub(crate) fn dispatch_decision(&mut self, decision: PermissionDecision) {
        let refresh = self.refresh_callback();
        if self.decisions.is_some() {
            let seq = self.next_sequence();
            self.sync_state.arm_pending_hide(seq);
            if let Some(decisions) = &self.decisions {
                decisions(decision.decision_index(), refresh);
            }
        } else if self.sink.is_some() {
            let seq = self.next_sequence();
            self.sync_state.arm_pending_hide(seq);
            if let Some(sink) = &self.sink {
                sink(
                    UiIntent::new(
                        seq,
                        UiIntentKind::PermissionDecision {
                            allowed: decision.is_allowed(),
                        },
                    ),
                    refresh,
                );
            }
        }
    }

    pub(crate) fn trigger_open_studio(&mut self) {
        self.hide_panel(false);
        if let Some(cb) = &self.open_studio {
            cb();
        } else {
            self.dispatch_intent(
                UiIntentKind::OpenStudio {
                    workflow_id: String::new(),
                },
                false,
            );
        }
    }

    pub(crate) fn current_key_context(&self, cursor: SearchInputCursor) -> WindowsKeyContext {
        WindowsKeyContext {
            mode: self.snapshot.keyboard.mode,
            ime_composing: self.shell.ime.composing,
            cursor,
            smart_clipboard: is_smart_clipboard_snapshot(&self.snapshot.root),
            has_dismissible_overlay: snapshot_has_dismissible_overlay(&self.snapshot),
        }
    }

    pub(crate) fn handle_key_command(&mut self, command: WindowsKeyCommand) {
        match command {
            WindowsKeyCommand::PassThroughToEdit | WindowsKeyCommand::Ignored => {}
            WindowsKeyCommand::HideAndRestoreFocus => {
                self.dispatch_intent(UiIntentKind::Dismiss, false);
                self.hide_panel(true);
            }
            WindowsKeyCommand::ClearSearchQuery => {
                if !self.edit_hwnd.is_null() {
                    self.suppress_edit_change = true;
                    let empty = to_wide_null("");
                    unsafe {
                        let _ = SetWindowTextW(self.edit_hwnd, empty.as_ptr());
                    }
                    self.suppress_edit_change = false;
                }
                self.dispatch_intent(
                    UiIntentKind::SearchChanged {
                        query: String::new(),
                    },
                    false,
                );
            }
            WindowsKeyCommand::OpenStudio => self.trigger_open_studio(),
            WindowsKeyCommand::QuickSelect { slot } => {
                if let Some(item_id) = resolve_quick_select_item_id(
                    &self.snapshot,
                    self.plan.viewport,
                    self.plan.sequence,
                    slot,
                ) {
                    self.dispatch_intent(
                        UiIntentKind::Execute {
                            workflow_id: item_id,
                        },
                        true,
                    );
                }
            }
            WindowsKeyCommand::CopySelectedResult => {
                if self.sink.is_some() {
                    self.dispatch_intent(
                        UiIntentKind::KeyPress {
                            key: "ctrl+c".to_owned(),
                        },
                        false,
                    );
                } else if let Some(text) = extract_copy_text(&self.snapshot) {
                    let _ = write_clipboard_unicode_text_owned(Some(self.hwnd), &text);
                }
            }
            WindowsKeyCommand::CopyWithoutClosing => {
                if self.sink.is_some() {
                    self.dispatch_intent(
                        UiIntentKind::KeyPress {
                            key: "ctrl+shift+c".to_owned(),
                        },
                        false,
                    );
                } else if let Some(text) = extract_copy_text(&self.snapshot) {
                    let _ = write_clipboard_unicode_text_owned(Some(self.hwnd), &text);
                }
            }
            other => {
                if self.sink.is_some() {
                    let seq = self.next_sequence();
                    if let Some(intent) = other.to_ui_intent(seq) {
                        if matches!(
                            other,
                            WindowsKeyCommand::ExecuteSelected
                                | WindowsKeyCommand::ExecuteWithModifier { .. }
                        ) {
                            self.sync_state.arm_pending_hide(seq);
                        }
                        let refresh = self.refresh_callback();
                        if let Some(sink) = &self.sink {
                            sink(intent, refresh);
                        }
                    }
                }
            }
        }
    }

    pub(crate) fn handle_media_refresh(&mut self) {
        self.recompile_plan();
        if !self.hwnd.is_null() {
            unsafe {
                let _ = InvalidateRect(self.hwnd, null(), 0);
            }
        }
    }

    pub(crate) fn handle_refresh(&mut self) {
        if let Some(source) = &self.source {
            self.snapshot = source();
            self.sync_state.sync_from_snapshot(self.snapshot.sequence);
        }
        self.recompile_plan();
        self.sync_edit_text_from_snapshot();
        if !self.hwnd.is_null() {
            unsafe {
                let _ = InvalidateRect(self.hwnd, null(), 0);
            }
        }
        if self.sync_state.take_hide_check_if_ready(
            PanelRefreshKind::Snapshot,
            self.visible,
            self.snapshot.keyboard.mode,
        ) && self.should_hide_hook.as_ref().is_some_and(|hook| hook())
        {
            self.hide_panel(true);
        }
    }

    pub(crate) fn show_tray_context_menu(&mut self) {
        let menu = unsafe { CreatePopupMenu() };
        if menu.is_null() {
            return;
        }
        let show_label = to_wide_null("显示 Sparkflow");
        let studio_label = to_wide_null("打开 Sparkflow Studio");
        let quit_label = to_wide_null("退出 Sparkflow");
        unsafe {
            let _ = AppendMenuW(menu, MF_STRING, IDM_TRAY_SHOW, show_label.as_ptr());
            let _ = AppendMenuW(menu, MF_STRING, IDM_TRAY_STUDIO, studio_label.as_ptr());
            let _ = AppendMenuW(menu, MF_SEPARATOR, 0, null());
            let _ = AppendMenuW(menu, MF_STRING, IDM_TRAY_QUIT, quit_label.as_ptr());
        }

        let mut pt = POINT { x: 0, y: 0 };
        unsafe {
            let _ = GetCursorPos(&mut pt);
        }
        self.in_tray_menu = true;
        unsafe {
            let _ = SetForegroundWindow(self.hwnd);
            let _ = TrackPopupMenu(
                menu,
                TPM_RIGHTBUTTON | TPM_BOTTOMALIGN,
                pt.x,
                pt.y,
                0,
                self.hwnd,
                null(),
            );
            let _ = DestroyMenu(menu);
        }
        self.in_tray_menu = false;
    }

    pub(crate) fn cleanup_resources(&mut self) {
        if let Some(handle) = self.refresh_handle.take() {
            handle.unbind();
        }
        self.hwnd_atomic.store(0, Ordering::Release);
        if !self.hwnd.is_null() {
            clear_panel_hwnd(self.hwnd);
        }

        if self.clipboard_listener_installed && !self.hwnd.is_null() {
            unsafe {
                let _ = RemoveClipboardFormatListener(self.hwnd);
            }
            self.clipboard_listener_installed = false;
        }
        self.clipboard_tick_sender = None;
        if let Some(mut worker) = self.clipboard_worker.take() {
            // Strictly non-blocking UI-thread handoff: zero condvar wait, zero .join().
            worker.shutdown_nonblocking();
        }

        for id in self.registered_hotkeys.drain(..) {
            if !self.hwnd.is_null() {
                unsafe {
                    let _ = UnregisterHotKey(self.hwnd, id);
                }
            }
        }

        if self.tray_installed && !self.hwnd.is_null() {
            let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
            nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
            nid.hWnd = self.hwnd;
            nid.uID = TRAY_ICON_ID;
            unsafe {
                let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
            }
            self.tray_installed = false;
        }

        if !self.edit_hwnd.is_null()
            && let Some(orig) = self.edit_orig_proc
        {
            unsafe {
                let _ =
                    set_window_long_ptr(self.edit_hwnd, GWLP_WNDPROC, orig as *const () as isize);
                let _ = set_window_long_ptr(self.edit_hwnd, GWLP_USERDATA, 0);
            }
            self.edit_orig_proc = None;
        }

        if !self.edit_font.is_null() {
            unsafe {
                let _ = DeleteObject(self.edit_font as HGDIOBJ);
            }
            self.edit_font = null_mut();
        }
        if !self.edit_bg_brush.is_null() {
            unsafe {
                let _ = DeleteObject(self.edit_bg_brush as HGDIOBJ);
            }
            self.edit_bg_brush = null_mut();
        }
    }
}

pub(crate) struct PanelWindowGuard {
    state_ptr: *mut PanelRuntimeState,
}

impl PanelWindowGuard {
    pub(crate) fn state(&self) -> &PanelRuntimeState {
        // SAFETY: `state_ptr` is uniquely owned by `PanelWindowGuard` until `Drop`.
        unsafe { &*self.state_ptr }
    }

    fn state_mut(&mut self) -> &mut PanelRuntimeState {
        // SAFETY: `state_ptr` is uniquely owned by `PanelWindowGuard` until `Drop`.
        unsafe { &mut *self.state_ptr }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn create(
        initial_snapshot: UiStateSnapshot,
        mode: RenderMode,
        source: Option<SnapshotSource>,
        sink: Option<IntentSink>,
        decisions: Option<DecisionSink>,
        options: ResidentOptions,
        resident: bool,
        install_os_hooks: bool,
    ) -> Result<Self, String> {
        ensure_window_class_registered()?;
        let hinstance = unsafe { GetModuleHandleW(null()) };
        let class_name = to_wide_null(SHELL_WINDOW_CLASS);
        let title = to_wide_null("Sparkflow");

        let dpi = query_system_dpi();
        let dpi_percent = ((dpi.clamp(96, 288) * 100) / 96).clamp(100, 300);
        let system_dark = detect_system_dark_mode();
        let scale = crate::DpiScale::from_dpi(dpi).unwrap_or_default();
        let init_w = scale.logical_to_physical(PlainSurfaceLayout::DEFAULT_PANEL_WIDTH);
        let init_h = scale.logical_to_physical(PlainSurfaceLayout::DEFAULT_PANEL_HEIGHT);

        let (layout, plan) = compile_snapshot_plan(
            &initial_snapshot,
            init_w,
            init_h,
            dpi_percent,
            0,
            options.theme_mode,
            system_dark,
            false,
        )?;
        let hit_targets = compute_hit_targets(&plan, &layout);
        let seq = initial_snapshot.sequence;

        let hwnd = unsafe {
            CreateWindowExW(
                WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
                class_name.as_ptr(),
                title.as_ptr(),
                WS_POPUP | WS_CLIPCHILDREN,
                0,
                0,
                init_w,
                init_h,
                null_mut(),
                null_mut(),
                hinstance,
                null(),
            )
        };
        if hwnd.is_null() {
            return Err("CreateWindowExW failed to create Sparkflow panel window".to_owned());
        }
        record_panel_hwnd(hwnd);

        let media_cache = match WinMediaCache::new() {
            Ok(cache) => cache,
            Err(err) => {
                clear_panel_hwnd(hwnd);
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
                return Err(err);
            }
        };

        unsafe {
            let _ = Win32Shell::configure_dwm(hwnd);
            let _ = Win32Shell::apply_theme_appearance(hwnd, plan.resolved_theme);
        }

        let edit_class = to_wide_null("EDIT");
        let initial_query = extract_search_query(&initial_snapshot.root).unwrap_or_default();
        let edit_text = to_wide_null(&initial_query);
        let tr = plan.search_edit_rect;
        let edit_hwnd = unsafe {
            CreateWindowExW(
                0,
                edit_class.as_ptr(),
                edit_text.as_ptr(),
                WS_CHILD | WS_VISIBLE | (ES_LEFT as u32) | (ES_AUTOHSCROLL as u32),
                tr.x,
                tr.y,
                tr.width.max(1),
                tr.height.max(20),
                hwnd,
                IDC_SEARCH_EDIT as *mut core::ffi::c_void,
                hinstance,
                null(),
            )
        };
        if edit_hwnd.is_null() {
            unsafe {
                let _ = DestroyWindow(hwnd);
            }
            return Err("CreateWindowExW failed to create native EDIT control".to_owned());
        }

        let shell = Win32Shell::from_hwnd(
            hwnd,
            Win32ShellConfig {
                width: PlainSurfaceLayout::DEFAULT_PANEL_WIDTH,
                height: PlainSurfaceLayout::DEFAULT_PANEL_HEIGHT,
                dpi,
            },
        );
        let on_clipboard_event = options.on_clipboard_event;

        let state_ptr = Box::into_raw(Box::new(PanelRuntimeState {
            hwnd,
            hwnd_atomic: Arc::new(AtomicIsize::new(hwnd as isize)),
            edit_hwnd,
            edit_orig_proc: None,
            shell,
            _mode: mode,
            theme_mode: options.theme_mode,
            system_dark,
            snapshot: Arc::new(initial_snapshot),
            layout,
            plan,
            hit_targets,
            source,
            sink,
            decisions,
            open_studio: options.open_studio,
            should_hide_hook: options.should_hide_hook,
            refresh_handle: options.refresh_handle,
            clipboard_worker: None,
            clipboard_tick_sender: None,
            media_cache,
            icon_cache: IconPathCache::new(),
            sync_state: PanelSyncState::new(seq),
            viewport_offset: 0,
            suppress_edit_change: false,
            visible: false,
            resident,
            allow_destroy: !resident,
            in_tray_menu: false,
            tray_installed: false,
            clipboard_listener_installed: false,
            registered_hotkeys: Vec::new(),
            edit_font: null_mut(),
            edit_bg_brush: null_mut(),
        }));

        let mut guard = Self { state_ptr };
        let bound_refresh = guard.state().refresh_callback();
        if let Some(handle) = guard.state().refresh_handle.as_ref() {
            handle.bind(bound_refresh);
        }
        unsafe {
            let _ = set_window_long_ptr(hwnd, GWLP_USERDATA, state_ptr as isize);
            let _ = set_window_long_ptr(edit_hwnd, GWLP_USERDATA, state_ptr as isize);
            let prev = set_window_long_ptr(
                edit_hwnd,
                GWLP_WNDPROC,
                edit_subclass_proc as *const () as isize,
            );
            if prev != 0 {
                let proc_fn = std::mem::transmute::<
                    *const (),
                    unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT,
                >(prev as *const ());
                guard.state_mut().edit_orig_proc = Some(proc_fn);
            }
        }
        guard.state_mut().sync_edit_geometry_and_theme();

        if install_os_hooks {
            if resident {
                install_tray_icon(guard.state_mut());
            }
            if options.enable_hotkey {
                register_hotkey_spec(guard.state_mut(), HOTKEY_ID_TOGGLE, &options.hotkey);
                if let Some(secondary) = options.secondary_hotkey.as_deref() {
                    register_hotkey_spec(guard.state_mut(), HOTKEY_ID_CLIPBOARD, secondary);
                }
            }
            if let Some(clipboard_sink) = on_clipboard_event {
                let worker = WindowsClipboardWorker::spawn_native(clipboard_sink)?;
                let tick_sender = worker.tick_sender();
                {
                    let state = guard.state_mut();
                    state.clipboard_tick_sender = Some(tick_sender);
                    state.clipboard_worker = Some(worker);
                }
                if unsafe { AddClipboardFormatListener(hwnd) } != 0 {
                    guard.state_mut().clipboard_listener_installed = true;
                } else {
                    let state = guard.state_mut();
                    state.clipboard_tick_sender = None;
                    if let Some(mut worker) = state.clipboard_worker.take() {
                        worker.shutdown_nonblocking();
                    }
                }
            }
        }

        Ok(guard)
    }

    #[cfg(test)]
    pub(crate) fn attach_clipboard_worker(&mut self, worker: WindowsClipboardWorker) {
        let tick_sender = worker.tick_sender();
        let state = self.state_mut();
        state.clipboard_tick_sender = Some(tick_sender);
        if let Some(mut previous) = state.clipboard_worker.replace(worker) {
            previous.shutdown_nonblocking();
        }
    }

    pub(crate) fn show_panel(&mut self) {
        self.state_mut().show_and_focus();
    }

    pub(crate) fn close_and_destroy(&mut self) {
        if self.state_ptr.is_null() {
            return;
        }
        self.state_mut().allow_destroy = true;
        let hwnd = self.state().hwnd;
        if !hwnd.is_null() && unsafe { IsWindow(hwnd) } != 0 {
            unsafe {
                let _ = DestroyWindow(hwnd);
            }
        }
        self.state_mut().cleanup_resources();
        if !hwnd.is_null() && unsafe { IsWindow(hwnd) } != 0 {
            unsafe {
                let _ = set_window_long_ptr(hwnd, GWLP_USERDATA, 0);
            }
        }
        self.state_mut().hwnd = null_mut();
    }
}

impl Drop for PanelWindowGuard {
    fn drop(&mut self) {
        self.close_and_destroy();
        if !self.state_ptr.is_null() {
            unsafe {
                drop(Box::from_raw(self.state_ptr));
            }
            self.state_ptr = null_mut();
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn compile_snapshot_plan(
    snapshot: &UiStateSnapshot,
    width: i32,
    height: i32,
    dpi_percent: u32,
    previous_viewport_offset: usize,
    theme_mode: ThemeMode,
    system_dark: bool,
    focused: bool,
) -> Result<(LayoutGeometry, RenderPlan), String> {
    let mut icon_cache = IconPathCache::new();
    compile_snapshot_plan_with_media(
        snapshot,
        width,
        height,
        dpi_percent,
        previous_viewport_offset,
        theme_mode,
        system_dark,
        focused,
        &mut icon_cache,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn compile_snapshot_plan_with_media(
    snapshot: &UiStateSnapshot,
    width: i32,
    height: i32,
    dpi_percent: u32,
    previous_viewport_offset: usize,
    theme_mode: ThemeMode,
    system_dark: bool,
    focused: bool,
    icon_cache: &mut IconPathCache,
    media_cache: Option<(&WinMediaCache, RefreshCallback)>,
) -> Result<(LayoutGeometry, RenderPlan), String> {
    let layout = PlainSurfaceLayout::compute(LayoutInput {
        width: width.max(320),
        height: height.max(240),
        dpi_percent: dpi_percent.clamp(100, 300),
        row_count: crate::viewport::DEFAULT_MAX_VISIBLE_ROWS,
        focused,
    })
    .map_err(|err| format!("layout computation failed: {err}"))?;
    let options = RenderPlanOptions {
        previous_viewport_offset,
        theme_mode,
        system_dark,
    };
    let plan =
        compile_render_plan_with_media_and_icons(snapshot, &layout, options, icon_cache, |path| {
            match &media_cache {
                Some((cache, refresh)) => cache.lookup_or_enqueue(path, Some(Arc::clone(refresh))),
                None => MediaLookup::Loading,
            }
        })
        .map_err(|err| format!("render plan compilation failed: {err}"))?;
    Ok((layout, plan))
}

pub(crate) fn read_window_text(hwnd: HWND) -> String {
    let len = unsafe { GetWindowTextLengthW(hwnd) };
    if len <= 0 {
        return String::new();
    }
    let mut buf = vec![0u16; (len as usize) + 1];
    let copied = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    if copied <= 0 {
        return String::new();
    }
    String::from_utf16_lossy(&buf[..copied as usize])
}

pub(crate) fn read_edit_cursor(edit_hwnd: HWND) -> SearchInputCursor {
    let text_len = unsafe { GetWindowTextLengthW(edit_hwnd) }.max(0) as usize;
    let mut start: u32 = 0;
    let mut end: u32 = 0;
    unsafe {
        let _ = SendMessageW(
            edit_hwnd,
            EM_GETSEL,
            std::ptr::from_mut(&mut start) as usize,
            std::ptr::from_mut(&mut end) as isize,
        );
    }
    let start_usize = (start as usize).min(text_len);
    let end_usize = (end as usize).min(text_len);
    SearchInputCursor {
        text_len,
        cursor_pos: end_usize,
        has_selection: start_usize != end_usize,
    }
}

pub(crate) fn extract_search_query(node: &SemanticNode) -> Option<String> {
    if let Component::SearchField(field) = &node.component {
        return Some(field.query.clone());
    }
    for child in &node.children {
        if let Some(found) = extract_search_query(child) {
            return Some(found);
        }
    }
    None
}
