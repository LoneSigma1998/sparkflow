//! Third-party CJK IME candidate-window guard (`WeType` / `Sogou` / `IMK`) and
//! `NSWorkspaceDidActivateApplicationNotification` app-switch arbitration for
//! Quick Look and the main launcher panel.
//!
//! All decision rules are pure cross-platform Rust so CI verifies every
//! resign-key, 80ms deferred recheck, and app-switch transition on all hosts.

use crate::presentation::should_exempt_resign_key;

/// Delay in milliseconds before rechecking whether the panel truly lost focus
/// when a third-party CJK IME (e.g. WeType / Sogou) may have opened a floating
/// candidate window.
pub const IME_RESIGN_RECHECK_DELAY_MS: u64 = 80;

/// Immediate action taken when `PanelWindowDelegate::windowDidResignKey` fires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResignKeyAction {
    /// Keep the panel visible immediately (active Large Type, Quick Look, or
    /// active CJK IME marked text composition).
    KeepVisible,
    /// Defer hiding by [`IME_RESIGN_RECHECK_DELAY_MS`] ms and recheck focus &
    /// IME state (protects WeType / Sogou floating candidate windows).
    DeferRecheck,
    /// Hide the panel immediately (user switched to an unrelated application).
    HideNow,
}

/// Action taken when macOS broadcasts `NSWorkspaceDidActivateApplicationNotification`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceActivationDecision {
    /// Keep current panel and Quick Look state untouched.
    Ignore,
    /// User switched to another app: close Quick Look (if any) and hide panel.
    CloseQuickLookAndHidePanel,
    /// Managed `qlmanage` exited externally and macOS fell back to `previous_app`:
    /// restore key focus to the still-visible launcher panel.
    RestoreLauncherFocus,
}

/// Returns `true` when `bundle_id` belongs to a known macOS input method or
/// IMK candidate-window host (Apple IMK, WeType / 微信输入法, Sogou, Baidu,
/// Rime / Squirrel, QQInput, PressAndHold, CharacterPalette, etc.).
#[must_use]
pub fn is_ime_bundle_id(bundle_id: Option<&str>) -> bool {
    let Some(raw) = bundle_id.map(str::trim).filter(|id| !id.is_empty()) else {
        return false;
    };
    let lower = raw.to_ascii_lowercase();
    [
        "inputmethod",
        "imk",
        "wetype",
        "sogou",
        "baidu.input",
        "qqinput",
        "rime",
        "squirrel",
        "fcitx",
        "ibus",
        "pressandhold",
        "characterpalette",
        "textinput",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// Returns `true` when `bundle_id` identifies macOS Quick Look (`qlmanage` or
/// its XPC `QuickLookUIService`).
#[must_use]
pub fn is_quicklook_bundle_id(bundle_id: Option<&str>) -> bool {
    let Some(raw) = bundle_id.map(str::trim).filter(|id| !id.is_empty()) else {
        return false;
    };
    let lower = raw.to_ascii_lowercase();
    lower.contains("qlmanage") || lower.contains("quicklook")
}

/// Classifies how `PanelWindowDelegate::windowDidResignKey` should respond,
/// preventing third-party CJK IME candidate windows (WeType, Sogou, etc.) from
/// prematurely dismissing the launcher panel.
#[must_use]
pub fn classify_resign_key(
    large_type_visible: bool,
    quicklook_visible: bool,
    has_marked_text: bool,
    self_pid: i32,
    previous_app_pid: Option<i32>,
    frontmost_pid: Option<i32>,
    frontmost_bundle_id: Option<&str>,
) -> ResignKeyAction {
    if should_exempt_resign_key(large_type_visible, quicklook_visible) || has_marked_text {
        return ResignKeyAction::KeepVisible;
    }
    if is_ime_bundle_id(frontmost_bundle_id) || frontmost_pid == Some(self_pid) {
        return ResignKeyAction::DeferRecheck;
    }
    if previous_app_pid.is_some() && frontmost_pid == previous_app_pid {
        return ResignKeyAction::DeferRecheck;
    }
    ResignKeyAction::HideNow
}

/// Decides whether the panel should be hidden after the 80ms deferred IME
/// focus recheck completes.
#[must_use]
pub fn should_hide_after_ime_recheck(
    window_visible: bool,
    window_is_key: bool,
    large_type_visible: bool,
    quicklook_visible: bool,
    has_marked_text: bool,
    frontmost_bundle_id: Option<&str>,
) -> bool {
    if !window_visible || window_is_key {
        return false;
    }
    if should_exempt_resign_key(large_type_visible, quicklook_visible) || has_marked_text {
        return false;
    }
    if is_ime_bundle_id(frontmost_bundle_id) {
        return false;
    }
    true
}

/// Classifies `NSWorkspaceDidActivateApplicationNotification` so switching to
/// another app closes Quick Look and hides the main panel, while `qlmanage`
/// closing on its own restores focus to `SparkflowPanel`.
#[must_use]
pub fn classify_workspace_activation(
    self_pid: i32,
    previous_app_pid: Option<i32>,
    quicklook_visible: bool,
    quicklook_pid: Option<i32>,
    quicklook_process_alive: bool,
    activated_pid: Option<i32>,
    activated_bundle_id: Option<&str>,
) -> WorkspaceActivationDecision {
    if activated_pid == Some(self_pid) || is_ime_bundle_id(activated_bundle_id) {
        return WorkspaceActivationDecision::Ignore;
    }

    if quicklook_visible {
        if (quicklook_pid.is_some() && activated_pid == quicklook_pid)
            || is_quicklook_bundle_id(activated_bundle_id)
        {
            return WorkspaceActivationDecision::Ignore;
        }
        if !quicklook_process_alive
            && previous_app_pid.is_some()
            && activated_pid == previous_app_pid
        {
            return WorkspaceActivationDecision::RestoreLauncherFocus;
        }
        return WorkspaceActivationDecision::CloseQuickLookAndHidePanel;
    }

    if previous_app_pid.is_some() && activated_pid == previous_app_pid {
        return WorkspaceActivationDecision::Ignore;
    }
    WorkspaceActivationDecision::CloseQuickLookAndHidePanel
}

#[cfg(target_os = "macos")]
pub(crate) mod native {
    use std::ptr::NonNull;
    use std::rc::{Rc, Weak};
    use std::sync::Arc;

    use block2::RcBlock;
    use dispatch2::{DispatchQueue, DispatchTime, MainThreadBound};
    use objc2::MainThreadMarker;
    use objc2::rc::Retained;
    use objc2::runtime::{NSObjectProtocol, ProtocolObject};
    use objc2_app_kit::{
        NSRunningApplication, NSWorkspace, NSWorkspaceApplicationKey,
        NSWorkspaceDidActivateApplicationNotification,
    };
    use objc2_foundation::{NSNotification, NSOperationQueue};

    use crate::appkit::RenderState;
    use crate::compact_list::active_mode_str;
    use crate::diag_trace;
    use crate::events::{FocusTracker, read_cursor_state};

    use super::{
        IME_RESIGN_RECHECK_DELAY_MS, ResignKeyAction, WorkspaceActivationDecision,
        classify_resign_key, classify_workspace_activation, is_ime_bundle_id,
        should_hide_after_ime_recheck,
    };

    fn current_frontmost_info() -> (Option<i32>, Option<String>) {
        NSWorkspace::sharedWorkspace()
            .frontmostApplication()
            .map(|app| {
                (
                    Some(app.processIdentifier()),
                    app.bundleIdentifier().map(|id| id.to_string()),
                )
            })
            .unwrap_or((None, None))
    }

    fn hide_panel_without_restoring_previous(state: &RenderState) {
        state.large_type.dismiss();
        state.quicklook.close();
        state.held_modifiers.borrow_mut().reset();
        if let Some(window) = state.content.window()
            && window.isVisible()
        {
            window.orderOut(None);
            state.search_focused.set(false);
            diag_trace::panel_hide(active_mode_str(state));
        }
    }

    /// Handles `PanelWindowDelegate::windowDidResignKey` with third-party CJK
    /// IME candidate-window protection (`WeType`, `Sogou`, `IMK`).
    pub(crate) fn handle_window_did_resign_key(
        state: &RenderState,
        state_weak: &Weak<RenderState>,
        focus: &FocusTracker,
        mtm: MainThreadMarker,
    ) {
        let Some(window) = state.content.window() else {
            return;
        };
        if !window.isVisible() {
            return;
        }
        let cursor = read_cursor_state(&state.search, state.search_focused.get());
        let self_pid = NSRunningApplication::currentApplication().processIdentifier();
        let previous_pid = focus.previous_app_pid();
        let (frontmost_pid, frontmost_bundle) = current_frontmost_info();

        match classify_resign_key(
            state.large_type.is_visible(),
            state.quicklook.is_visible(),
            cursor.has_marked_text,
            self_pid,
            previous_pid,
            frontmost_pid,
            frontmost_bundle.as_deref(),
        ) {
            ResignKeyAction::KeepVisible => {}
            ResignKeyAction::HideNow => {
                hide_panel_without_restoring_previous(state);
            }
            ResignKeyAction::DeferRecheck => {
                let recheck_gen = state.resign_recheck_gen.get().wrapping_add(1);
                state.resign_recheck_gen.set(recheck_gen);
                let bound_weak = MainThreadBound::new(state_weak.clone(), mtm);
                let delta_ns = (IME_RESIGN_RECHECK_DELAY_MS as i64) * 1_000_000;
                let when = DispatchTime::NOW.time(delta_ns);
                let _ = DispatchQueue::main().after(when, move || {
                    let Some(mtm) = MainThreadMarker::new() else {
                        return;
                    };
                    let weak = bound_weak.into_inner(mtm);
                    let Some(state) = weak.upgrade() else {
                        return;
                    };
                    if state.resign_recheck_gen.get() != recheck_gen {
                        return;
                    }
                    let Some(window) = state.content.window() else {
                        return;
                    };
                    let cursor = read_cursor_state(&state.search, state.search_focused.get());
                    let (_, frontmost_bundle) = current_frontmost_info();
                    if should_hide_after_ime_recheck(
                        window.isVisible(),
                        window.isKeyWindow(),
                        state.large_type.is_visible(),
                        state.quicklook.is_visible(),
                        cursor.has_marked_text,
                        frontmost_bundle.as_deref(),
                    ) {
                        hide_panel_without_restoring_previous(&state);
                    }
                });
            }
        }
    }

    /// Wires `QuickLookSlot::set_on_external_exit` so when `qlmanage` exits on
    /// its own (and the user has not switched to another app), `SparkflowPanel`
    /// automatically reclaims key focus and search-field first responder.
    pub(crate) fn install_quicklook_exit_focus_restore(
        state: &Rc<RenderState>,
        focus: &Rc<FocusTracker>,
        mtm: MainThreadMarker,
    ) {
        let bound = Arc::new(MainThreadBound::new(
            (Rc::downgrade(state), Rc::downgrade(focus)),
            mtm,
        ));
        state.quicklook.set_on_external_exit(Some(Arc::new(move || {
            let bound_main = Arc::clone(&bound);
            DispatchQueue::main().exec_async(move || {
                let Some(mtm) = MainThreadMarker::new() else {
                    return;
                };
                let (state_weak, focus_weak) = bound_main.get(mtm);
                let Some(state) = state_weak.upgrade() else {
                    return;
                };
                let Some(window) = state.content.window() else {
                    return;
                };
                if !window.isVisible() || state.large_type.is_visible() {
                    return;
                }
                let self_pid = NSRunningApplication::currentApplication().processIdentifier();
                let previous_pid = focus_weak.upgrade().and_then(|f| f.previous_app_pid());
                let (frontmost_pid, frontmost_bundle) = current_frontmost_info();
                let still_in_context = frontmost_pid == Some(self_pid)
                    || (previous_pid.is_some() && frontmost_pid == previous_pid)
                    || is_ime_bundle_id(frontmost_bundle.as_deref());
                if still_in_context {
                    window.makeKeyAndOrderFront(None);
                    window.makeFirstResponder(Some(&state.search));
                    state.search_focused.set(true);
                    state.hint.setHidden(true);
                }
            });
        })));
    }

    /// RAII observer for `NSWorkspaceDidActivateApplicationNotification`,
    /// strictly unregistered when `PanelSession` drops.
    pub(crate) struct WorkspaceActivationObserver {
        token: Retained<ProtocolObject<dyn NSObjectProtocol>>,
    }

    impl WorkspaceActivationObserver {
        pub(crate) fn install(
            state_weak: Weak<RenderState>,
            focus_weak: Weak<FocusTracker>,
            mtm: MainThreadMarker,
        ) -> Self {
            let bound = MainThreadBound::new((state_weak, focus_weak), mtm);
            let block = RcBlock::new(move |notification_ptr: NonNull<NSNotification>| {
                let Some(mtm) = MainThreadMarker::new() else {
                    return;
                };
                let (state_weak, focus_weak) = bound.get(mtm);
                let Some(state) = state_weak.upgrade() else {
                    return;
                };
                let Some(window) = state.content.window() else {
                    return;
                };
                let ql_visible = state.quicklook.is_visible();
                if !window.isVisible() && !ql_visible {
                    return;
                }

                // SAFETY: AppKit supplies a live NSNotification pointer for the callback.
                let notification = unsafe { notification_ptr.as_ref() };
                let activated_app = notification
                    .userInfo()
                    .and_then(|info| {
                        // SAFETY: `NSWorkspaceApplicationKey` is a static AppKit key constant.
                        let key = unsafe { NSWorkspaceApplicationKey };
                        info.objectForKey(key)
                    })
                    .and_then(|obj| obj.downcast::<NSRunningApplication>().ok())
                    .or_else(|| NSWorkspace::sharedWorkspace().frontmostApplication());

                let activated_pid = activated_app.as_ref().map(|a| a.processIdentifier());
                let activated_bundle = activated_app
                    .as_ref()
                    .and_then(|a| a.bundleIdentifier())
                    .map(|id| id.to_string());

                let self_pid = NSRunningApplication::currentApplication().processIdentifier();
                let previous_pid = focus_weak.upgrade().and_then(|f| f.previous_app_pid());
                let ql_pid = state.quicklook.active_pid();
                let ql_alive = ql_pid.is_some_and(|pid| {
                    NSRunningApplication::runningApplicationWithProcessIdentifier(pid)
                        .is_some_and(|app| !app.isTerminated())
                });

                match classify_workspace_activation(
                    self_pid,
                    previous_pid,
                    ql_visible,
                    ql_pid,
                    ql_alive,
                    activated_pid,
                    activated_bundle.as_deref(),
                ) {
                    WorkspaceActivationDecision::Ignore => {}
                    WorkspaceActivationDecision::CloseQuickLookAndHidePanel => {
                        hide_panel_without_restoring_previous(&state);
                    }
                    WorkspaceActivationDecision::RestoreLauncherFocus => {
                        if window.isVisible() && !state.large_type.is_visible() {
                            window.makeKeyAndOrderFront(None);
                            window.makeFirstResponder(Some(&state.search));
                            state.search_focused.set(true);
                            state.hint.setHidden(true);
                        }
                    }
                }
            });

            let center = NSWorkspace::sharedWorkspace().notificationCenter();
            let main_queue = NSOperationQueue::mainQueue();
            // SAFETY: `NSWorkspaceDidActivateApplicationNotification` is a static AppKit constant;
            // `main_queue` guarantees the block executes strictly on the main thread; the returned
            // observer token is removed in `Drop`.
            let token = unsafe {
                center.addObserverForName_object_queue_usingBlock(
                    Some(NSWorkspaceDidActivateApplicationNotification),
                    None,
                    Some(&main_queue),
                    &block,
                )
            };
            Self { token }
        }
    }

    impl Drop for WorkspaceActivationObserver {
        fn drop(&mut self) {
            // SAFETY: `self.token` was returned by `NSWorkspace.notificationCenter().addObserverForName...`.
            unsafe {
                NSWorkspace::sharedWorkspace()
                    .notificationCenter()
                    .removeObserver(self.token.as_ref());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ime_bundle_detection_recognizes_wetype_sogou_and_apple_imk_and_ignores_regular_apps() {
        for ime in [
            "com.tencent.inputmethod.wetype",
            "com.sogou.inputmethod.sogou",
            "com.apple.inputmethod.SCIM",
            "com.apple.PressAndHold",
            "com.apple.CharacterPaletteIM",
            "im.rime.inputmethod.Squirrel",
            "com.baidu.inputmethod.BaiduIM",
            "com.apple.TextInputMenuAgent",
            "com.example.CustomIMKHelper",
        ] {
            assert!(
                is_ime_bundle_id(Some(ime)),
                "expected IME bundle '{ime}' to be recognized"
            );
        }

        for regular in [
            "com.apple.Safari",
            "com.apple.Terminal",
            "com.apple.finder",
            "com.microsoft.VSCode",
            "",
        ] {
            assert!(
                !is_ime_bundle_id(Some(regular)),
                "regular app '{regular}' must NOT be misclassified as IME"
            );
        }
        assert!(!is_ime_bundle_id(None));
    }

    #[test]
    fn resign_key_guard_protects_marked_text_wetype_sogou_and_previous_app_candidate_windows() {
        // Active CJK marked text -> NEVER hide!
        assert_eq!(
            classify_resign_key(
                false,
                false,
                true,
                100,
                Some(200),
                Some(300),
                Some("com.apple.Safari")
            ),
            ResignKeyAction::KeepVisible
        );
        // Active Large Type or Quick Look -> NEVER hide!
        assert_eq!(
            classify_resign_key(
                true,
                false,
                false,
                100,
                Some(200),
                Some(300),
                Some("com.apple.Safari")
            ),
            ResignKeyAction::KeepVisible
        );
        assert_eq!(
            classify_resign_key(
                false,
                true,
                false,
                100,
                Some(200),
                Some(300),
                Some("com.apple.Safari")
            ),
            ResignKeyAction::KeepVisible
        );
        // WeType / Sogou candidate window takes focus -> defer 80ms recheck!
        assert_eq!(
            classify_resign_key(
                false,
                false,
                false,
                100,
                Some(200),
                Some(450),
                Some("com.tencent.inputmethod.wetype")
            ),
            ResignKeyAction::DeferRecheck
        );
        assert_eq!(
            classify_resign_key(
                false,
                false,
                false,
                100,
                Some(200),
                Some(451),
                Some("com.sogou.inputmethod.sogou")
            ),
            ResignKeyAction::DeferRecheck
        );
        // Non-activating panel resigns key while frontmost is still previous_app -> defer 80ms recheck!
        assert_eq!(
            classify_resign_key(
                false,
                false,
                false,
                100,
                Some(200),
                Some(200),
                Some("com.apple.Terminal")
            ),
            ResignKeyAction::DeferRecheck
        );
        // Switching to a completely different app -> hide immediately!
        assert_eq!(
            classify_resign_key(
                false,
                false,
                false,
                100,
                Some(200),
                Some(999),
                Some("com.apple.Safari")
            ),
            ResignKeyAction::HideNow
        );
    }

    #[test]
    fn deferred_recheck_keeps_panel_visible_during_ime_and_hides_when_user_clicked_away() {
        // Still composing marked text -> keep visible.
        assert!(!should_hide_after_ime_recheck(
            true,
            false,
            false,
            false,
            true,
            Some("com.apple.Terminal")
        ));
        // Focus bounced back to panel -> keep visible.
        assert!(!should_hide_after_ime_recheck(
            true,
            true,
            false,
            false,
            false,
            Some("com.apple.Terminal")
        ));
        // Frontmost is WeType IME -> keep visible.
        assert!(!should_hide_after_ime_recheck(
            true,
            false,
            false,
            false,
            false,
            Some("com.tencent.inputmethod.wetype")
        ));
        // Panel is not key, no marked text, regular app frontmost -> hide!
        assert!(should_hide_after_ime_recheck(
            true,
            false,
            false,
            false,
            false,
            Some("com.apple.Terminal")
        ));
    }

    #[test]
    fn workspace_activation_closes_quicklook_on_app_switch_and_restores_focus_on_ql_exit() {
        // Activating managed qlmanage or QuickLookUIService -> ignore.
        assert_eq!(
            classify_workspace_activation(
                100,
                Some(200),
                true,
                Some(500),
                true,
                Some(500),
                Some("com.apple.quicklook.qlmanage")
            ),
            WorkspaceActivationDecision::Ignore
        );
        assert_eq!(
            classify_workspace_activation(
                100,
                Some(200),
                true,
                Some(500),
                true,
                Some(501),
                Some("com.apple.quicklook.QuickLookUIService")
            ),
            WorkspaceActivationDecision::Ignore
        );
        // Switching to Safari while qlmanage is still alive -> close Quick Look AND hide panel!
        assert_eq!(
            classify_workspace_activation(
                100,
                Some(200),
                true,
                Some(500),
                true,
                Some(999),
                Some("com.apple.Safari")
            ),
            WorkspaceActivationDecision::CloseQuickLookAndHidePanel
        );
        // Switching back to previous_app while qlmanage is STILL alive -> close Quick Look AND hide panel!
        assert_eq!(
            classify_workspace_activation(
                100,
                Some(200),
                true,
                Some(500),
                true,
                Some(200),
                Some("com.apple.Terminal")
            ),
            WorkspaceActivationDecision::CloseQuickLookAndHidePanel
        );
        // qlmanage exited normally (!ql_alive) and macOS fell back to previous_app -> restore panel focus!
        assert_eq!(
            classify_workspace_activation(
                100,
                Some(200),
                true,
                Some(500),
                false,
                Some(200),
                Some("com.apple.Terminal")
            ),
            WorkspaceActivationDecision::RestoreLauncherFocus
        );
        // IME activation never hides panel.
        assert_eq!(
            classify_workspace_activation(
                100,
                Some(200),
                false,
                None,
                false,
                Some(600),
                Some("com.tencent.inputmethod.wetype")
            ),
            WorkspaceActivationDecision::Ignore
        );
    }
}
