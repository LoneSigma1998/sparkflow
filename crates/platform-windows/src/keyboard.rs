//! Pure-Rust Windows keyboard mapping, cursor-aware Universal Actions,
//! Smart Clipboard shortcuts, Alfred v2 `mods` execution keys, two-stage
//! Escape state transitions, and mode-local keyboard hints.

use serde::{Deserialize, Serialize};
use sparkflow_ui_protocol::{KeyboardMode, UiIntent, UiIntentKind};

/// Win32 virtual-key constants used by the launcher shell.
pub mod vk {
    pub const BACK: u32 = 0x08;
    pub const TAB: u32 = 0x09;
    pub const RETURN: u32 = 0x0D;
    pub const ESCAPE: u32 = 0x1B;
    pub const LEFT: u32 = 0x25;
    pub const UP: u32 = 0x26;
    pub const RIGHT: u32 = 0x27;
    pub const DOWN: u32 = 0x28;
    pub const DELETE: u32 = 0x2E;
    pub const KEY_1: u32 = 0x31;
    pub const KEY_9: u32 = 0x39;
    pub const KEY_C: u32 = 0x43;
    pub const KEY_D: u32 = 0x44;
    pub const KEY_F: u32 = 0x46;
    pub const KEY_K: u32 = 0x4B;
    pub const KEY_N: u32 = 0x4E;
    pub const KEY_P: u32 = 0x50;
    pub const KEY_V: u32 = 0x56;
    pub const NUMPAD_1: u32 = 0x61;
    pub const NUMPAD_9: u32 = 0x69;
    pub const PROCESSKEY: u32 = 0xE5;
}

/// Active modifier flags for a Win32 key event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyModifiers {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
}

impl KeyModifiers {
    #[must_use]
    pub const fn none() -> Self {
        Self {
            ctrl: false,
            alt: false,
            shift: false,
        }
    }

    #[must_use]
    pub const fn ctrl() -> Self {
        Self {
            ctrl: true,
            alt: false,
            shift: false,
        }
    }

    #[must_use]
    pub const fn alt() -> Self {
        Self {
            ctrl: false,
            alt: true,
            shift: false,
        }
    }

    #[must_use]
    pub const fn shift() -> Self {
        Self {
            ctrl: false,
            alt: false,
            shift: true,
        }
    }

    #[must_use]
    pub const fn ctrl_shift() -> Self {
        Self {
            ctrl: true,
            alt: false,
            shift: true,
        }
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        !self.ctrl && !self.alt && !self.shift
    }
}

/// Caret and selection state inside the native Win32 search Edit control.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchInputCursor {
    /// Length of the search input text (in code units matching `cursor_pos`).
    pub text_len: usize,
    /// Current caret offset within `0..=text_len`.
    pub cursor_pos: usize,
    /// Whether the user currently has a non-empty text selection in the Edit box.
    pub has_selection: bool,
}

impl SearchInputCursor {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            text_len: 0,
            cursor_pos: 0,
            has_selection: false,
        }
    }

    #[must_use]
    pub const fn at_end(text_len: usize) -> Self {
        Self {
            text_len,
            cursor_pos: text_len,
            has_selection: false,
        }
    }

    #[must_use]
    pub const fn at(text_len: usize, cursor_pos: usize) -> Self {
        let clamped = if cursor_pos > text_len {
            text_len
        } else {
            cursor_pos
        };
        Self {
            text_len,
            cursor_pos: clamped,
            has_selection: false,
        }
    }

    #[must_use]
    pub const fn with_selection(mut self) -> Self {
        self.has_selection = true;
        self
    }

    /// Returns true only when the search field is empty OR the caret is at the
    /// end of the input with no active selection.
    #[must_use]
    pub const fn can_open_universal_actions(self) -> bool {
        !self.has_selection && (self.text_len == 0 || self.cursor_pos >= self.text_len)
    }

    /// Returns whether the search input currently has non-empty text.
    #[must_use]
    pub const fn is_non_empty(self) -> bool {
        self.text_len > 0
    }
}

/// Shell context evaluated when mapping a Windows key event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsKeyContext {
    pub mode: KeyboardMode,
    pub ime_composing: bool,
    pub cursor: SearchInputCursor,
    /// True when the Smart Clipboard view is active so `Ctrl+P` triggers
    /// QuickLook while normal List mode retains `Ctrl+P` upward navigation.
    #[serde(default)]
    pub smart_clipboard: bool,
    /// True when a dismissible overlay (`sc-calendar`, `sc-filter-*` category
    /// filter bar, or `largetype-overlay` Large Type presentation) is currently
    /// mounted so `Esc` dismisses the overlay first instead of wiping search
    /// text or hiding.
    #[serde(default)]
    pub has_dismissible_overlay: bool,
}

impl WindowsKeyContext {
    #[must_use]
    pub const fn list(ime_composing: bool, cursor: SearchInputCursor) -> Self {
        Self {
            mode: KeyboardMode::List,
            ime_composing,
            cursor,
            smart_clipboard: false,
            has_dismissible_overlay: false,
        }
    }

    #[must_use]
    pub const fn smart_clipboard(ime_composing: bool, cursor: SearchInputCursor) -> Self {
        Self {
            mode: KeyboardMode::List,
            ime_composing,
            cursor,
            smart_clipboard: true,
            has_dismissible_overlay: false,
        }
    }

    #[must_use]
    pub const fn with_smart_clipboard(mut self, smart_clipboard: bool) -> Self {
        self.smart_clipboard = smart_clipboard;
        self
    }

    #[must_use]
    pub const fn with_dismissible_overlay(mut self, has_dismissible_overlay: bool) -> Self {
        self.has_dismissible_overlay = has_dismissible_overlay;
        self
    }

    #[must_use]
    pub const fn popover_form(ime_composing: bool) -> Self {
        Self {
            mode: KeyboardMode::PopoverForm,
            ime_composing,
            cursor: SearchInputCursor::empty(),
            smart_clipboard: false,
            has_dismissible_overlay: false,
        }
    }

    #[must_use]
    pub const fn permission_confirm(ime_composing: bool) -> Self {
        Self {
            mode: KeyboardMode::PermissionConfirm,
            ime_composing,
            cursor: SearchInputCursor::empty(),
            smart_clipboard: false,
            has_dismissible_overlay: false,
        }
    }
}

/// Direction for Smart Clipboard date-filter stepping (`Alt+Arrow`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DateStepDirection {
    Left,
    Right,
    Up,
    Down,
}

impl DateStepDirection {
    #[must_use]
    pub const fn protocol_key(self) -> &'static str {
        match self {
            Self::Left => "alt+left",
            Self::Right => "alt+right",
            Self::Up => "alt+up",
            Self::Down => "alt+down",
        }
    }
}

/// Alfred v2 Script Filter `mods` execution modifier (`Ctrl+Enter` / `Alt+Enter`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionModifier {
    Ctrl,
    Alt,
}

impl ExecutionModifier {
    /// Returns the Alfred v2 `mods` object key (`"ctrl"` or `"alt"`).
    #[must_use]
    pub const fn alfred_mod_key(self) -> &'static str {
        match self {
            Self::Ctrl => "ctrl",
            Self::Alt => "alt",
        }
    }

    #[must_use]
    pub const fn protocol_key(self) -> &'static str {
        match self {
            Self::Ctrl => "ctrl+enter",
            Self::Alt => "alt+enter",
        }
    }
}

/// Deterministic command emitted by the Windows key mapper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum WindowsKeyCommand {
    MoveUp,
    MoveDown,
    ExecuteSelected,
    ExecuteWithModifier { modifier: ExecutionModifier },
    QuickSelect { slot: u8 },
    CopySelectedResult,
    CopyWithoutClosing,
    OpenUniversalActions,
    TabAction,
    OpenStudio,
    OpenSmartClipboard,
    CycleCategoryChip,
    ToggleDateFilter,
    StepDateFilter { direction: DateStepDirection },
    ToggleSemanticSearch,
    ToggleQuickLook,
    DeleteSelectedAndAdvance,
    ResetFilters,
    ReturnToList,
    ClearSearchQuery,
    HideAndRestoreFocus,
    PassThroughToEdit,
    Ignored,
}

impl WindowsKeyCommand {
    /// Returns the canonical protocol key name when this command maps to a
    /// `UiIntentKind::KeyPress`.
    #[must_use]
    pub fn protocol_key(&self) -> Option<String> {
        match self {
            Self::MoveUp => Some("up".into()),
            Self::MoveDown => Some("down".into()),
            Self::ExecuteSelected => Some("enter".into()),
            Self::ExecuteWithModifier { modifier } => Some(modifier.protocol_key().into()),
            Self::QuickSelect { slot } => Some(format!("alt+{slot}")),
            Self::CopySelectedResult => Some("ctrl+c".into()),
            Self::CopyWithoutClosing => Some("ctrl+shift+c".into()),
            Self::OpenUniversalActions => Some("right".into()),
            Self::TabAction => Some("tab".into()),
            Self::OpenStudio => Some("shift+enter".into()),
            Self::OpenSmartClipboard => Some("ctrl+shift+v".into()),
            Self::CycleCategoryChip => Some("ctrl+f".into()),
            Self::ToggleDateFilter => Some("ctrl+d".into()),
            Self::StepDateFilter { direction } => Some(direction.protocol_key().into()),
            Self::ToggleSemanticSearch => Some("ctrl+k".into()),
            Self::ToggleQuickLook => Some("ctrl+p".into()),
            Self::DeleteSelectedAndAdvance => Some("delete".into()),
            Self::ResetFilters => Some("ctrl+backspace".into()),
            Self::ReturnToList | Self::ClearSearchQuery => Some("escape".into()),
            Self::HideAndRestoreFocus | Self::PassThroughToEdit | Self::Ignored => None,
        }
    }

    /// Converts the mapped command into a typed `UiIntent` when it should be
    /// forwarded to Core.
    #[must_use]
    pub fn to_ui_intent(&self, sequence: u64) -> Option<UiIntent> {
        match self {
            Self::HideAndRestoreFocus => Some(UiIntent::new(sequence, UiIntentKind::Dismiss)),
            Self::PassThroughToEdit | Self::Ignored => None,
            _ => self
                .protocol_key()
                .map(|key| UiIntent::new(sequence, UiIntentKind::KeyPress { key })),
        }
    }

    /// Returns whether this command requires the native Win32 shell to hide the
    /// panel and restore focus to the previous foreground window (`SetForegroundWindow`).
    #[must_use]
    pub const fn should_hide_and_restore_focus(&self) -> bool {
        matches!(self, Self::HideAndRestoreFocus)
    }
}

/// Mode-local Windows keyboard hint entry embedded in `RenderPlan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsKeyboardHint {
    pub mode: KeyboardMode,
    pub key: String,
    pub label: String,
}

/// Returns mode-local Windows keyboard hints with zero conflicting semantics
/// across List, PopoverForm, and PermissionConfirm modes.
#[must_use]
pub fn windows_keyboard_hints(mode: KeyboardMode) -> Vec<WindowsKeyboardHint> {
    let pairs: &[(&str, &str)] = match mode {
        KeyboardMode::List => &[
            ("↑/↓ / Ctrl+N/P", "选择"),
            ("Alt+1–9 / Ctrl+1–9", "直达"),
            ("Enter", "执行"),
            ("Ctrl+Enter / Alt+Enter", "修饰键执行"),
            ("Ctrl+C", "复制结果"),
            ("Ctrl+Shift+V", "Smart Clipboard"),
            ("→", "操作菜单"),
            ("Tab", "补全"),
            ("Shift+Enter", "进入 Studio"),
            ("Esc", "清空/隐藏"),
        ],
        KeyboardMode::PopoverForm => &[
            ("Tab", "下一个字段"),
            ("Enter", "提交"),
            ("Esc", "返回列表"),
        ],
        KeyboardMode::PermissionConfirm => &[
            ("Tab", "切换决策"),
            ("Enter", "确认决策"),
            ("Esc", "拒绝并返回"),
        ],
    };
    pairs
        .iter()
        .map(|(key, label)| WindowsKeyboardHint {
            mode,
            key: (*key).to_owned(),
            label: (*label).to_owned(),
        })
        .collect()
}

/// Returns dedicated Smart Clipboard mode hints (list context) with unique keys.
#[must_use]
pub fn windows_smart_clipboard_hints() -> Vec<WindowsKeyboardHint> {
    const PAIRS: &[(&str, &str)] = &[
        ("Ctrl+F", "分类胶囊"),
        ("Ctrl+D", "日期筛选"),
        ("Alt+←/→/↑/↓", "日期步进"),
        ("Ctrl+K", "脱敏语义搜索"),
        ("Ctrl+P", "QuickLook"),
        ("Ctrl+Shift+C", "复制不关窗"),
        ("Delete", "删除并续选"),
        ("Ctrl+Backspace", "重置筛选"),
    ];
    PAIRS
        .iter()
        .map(|(key, label)| WindowsKeyboardHint {
            mode: KeyboardMode::List,
            key: (*key).to_owned(),
            label: (*label).to_owned(),
        })
        .collect()
}

/// Maps a Win32 virtual key + modifier state + shell context into a deterministic
/// Alfred 6 + Smart Clipboard launcher command.
#[must_use]
pub fn map_windows_key(
    virtual_key: u32,
    modifiers: KeyModifiers,
    context: WindowsKeyContext,
) -> WindowsKeyCommand {
    if virtual_key == vk::PROCESSKEY {
        return WindowsKeyCommand::Ignored;
    }

    // Protect CJK IME composition: navigation, shortcuts, Enter, Tab, Esc, and
    // composition input remain owned by the native Edit control and IME.
    if context.ime_composing {
        return WindowsKeyCommand::PassThroughToEdit;
    }

    // Progressive Escape handling across all modes.
    if virtual_key == vk::ESCAPE && modifiers.is_empty() {
        return match context.mode {
            KeyboardMode::PermissionConfirm | KeyboardMode::PopoverForm => {
                WindowsKeyCommand::ReturnToList
            }
            KeyboardMode::List if context.has_dismissible_overlay => {
                WindowsKeyCommand::ReturnToList
            }
            KeyboardMode::List if context.cursor.is_non_empty() => {
                WindowsKeyCommand::ClearSearchQuery
            }
            KeyboardMode::List => WindowsKeyCommand::HideAndRestoreFocus,
        };
    }

    match context.mode {
        KeyboardMode::List => map_list_key(
            virtual_key,
            modifiers,
            context.cursor,
            context.smart_clipboard,
        ),
        KeyboardMode::PopoverForm => map_popover_form_key(virtual_key, modifiers),
        KeyboardMode::PermissionConfirm => map_permission_confirm_key(virtual_key, modifiers),
    }
}

fn map_list_key(
    virtual_key: u32,
    modifiers: KeyModifiers,
    cursor: SearchInputCursor,
    smart_clipboard: bool,
) -> WindowsKeyCommand {
    // Alt+1..9 or Ctrl+1..9 quick select (XOR prevents hijacking European AltGr = Ctrl+Alt).
    if (modifiers.alt ^ modifiers.ctrl)
        && !modifiers.shift
        && let Some(slot) = digit_slot(virtual_key)
    {
        return WindowsKeyCommand::QuickSelect { slot };
    }

    // Ctrl+Shift shortcuts: Smart Clipboard entry & copy without closing.
    if modifiers.ctrl && modifiers.shift && !modifiers.alt {
        return match virtual_key {
            vk::KEY_C => WindowsKeyCommand::CopyWithoutClosing,
            vk::KEY_V => WindowsKeyCommand::OpenSmartClipboard,
            _ => WindowsKeyCommand::Ignored,
        };
    }

    // Ctrl-only shortcuts (never collides with AltGr = Ctrl+Alt).
    if modifiers.ctrl && !modifiers.alt && !modifiers.shift {
        return match virtual_key {
            vk::KEY_N => WindowsKeyCommand::MoveDown,
            vk::KEY_P => {
                if smart_clipboard {
                    WindowsKeyCommand::ToggleQuickLook
                } else {
                    WindowsKeyCommand::MoveUp
                }
            }
            vk::KEY_C => {
                if cursor.has_selection {
                    WindowsKeyCommand::PassThroughToEdit
                } else {
                    WindowsKeyCommand::CopySelectedResult
                }
            }
            vk::KEY_F => WindowsKeyCommand::CycleCategoryChip,
            vk::KEY_D => WindowsKeyCommand::ToggleDateFilter,
            vk::KEY_K => WindowsKeyCommand::ToggleSemanticSearch,
            vk::BACK => WindowsKeyCommand::ResetFilters,
            vk::RETURN => WindowsKeyCommand::ExecuteWithModifier {
                modifier: ExecutionModifier::Ctrl,
            },
            _ => WindowsKeyCommand::Ignored,
        };
    }

    // Alt-only shortcuts: date stepping & Alfred v2 Alt+Enter modifier execution.
    if modifiers.alt && !modifiers.ctrl && !modifiers.shift {
        return match virtual_key {
            vk::LEFT => WindowsKeyCommand::StepDateFilter {
                direction: DateStepDirection::Left,
            },
            vk::RIGHT => WindowsKeyCommand::StepDateFilter {
                direction: DateStepDirection::Right,
            },
            vk::UP => WindowsKeyCommand::StepDateFilter {
                direction: DateStepDirection::Up,
            },
            vk::DOWN => WindowsKeyCommand::StepDateFilter {
                direction: DateStepDirection::Down,
            },
            vk::RETURN => WindowsKeyCommand::ExecuteWithModifier {
                modifier: ExecutionModifier::Alt,
            },
            _ => WindowsKeyCommand::Ignored,
        };
    }

    // Shift+Enter opens Studio.
    if modifiers.shift && !modifiers.ctrl && !modifiers.alt && virtual_key == vk::RETURN {
        return WindowsKeyCommand::OpenStudio;
    }

    if !modifiers.is_empty() {
        return WindowsKeyCommand::Ignored;
    }

    match virtual_key {
        vk::UP => WindowsKeyCommand::MoveUp,
        vk::DOWN => WindowsKeyCommand::MoveDown,
        vk::RETURN => WindowsKeyCommand::ExecuteSelected,
        vk::TAB => WindowsKeyCommand::TabAction,
        vk::RIGHT => {
            if cursor.can_open_universal_actions() {
                WindowsKeyCommand::OpenUniversalActions
            } else {
                WindowsKeyCommand::PassThroughToEdit
            }
        }
        vk::LEFT => WindowsKeyCommand::PassThroughToEdit,
        vk::DELETE => {
            if cursor.can_open_universal_actions() {
                WindowsKeyCommand::DeleteSelectedAndAdvance
            } else {
                WindowsKeyCommand::PassThroughToEdit
            }
        }
        _ => WindowsKeyCommand::Ignored,
    }
}

fn map_popover_form_key(virtual_key: u32, modifiers: KeyModifiers) -> WindowsKeyCommand {
    if modifiers.ctrl && !modifiers.alt && !modifiers.shift {
        return match virtual_key {
            vk::KEY_N => WindowsKeyCommand::MoveDown,
            vk::KEY_P => WindowsKeyCommand::MoveUp,
            _ => WindowsKeyCommand::Ignored,
        };
    }
    if !modifiers.is_empty() {
        return WindowsKeyCommand::Ignored;
    }
    match virtual_key {
        vk::TAB => WindowsKeyCommand::TabAction,
        vk::UP => WindowsKeyCommand::MoveUp,
        vk::DOWN => WindowsKeyCommand::MoveDown,
        vk::RETURN => WindowsKeyCommand::ExecuteSelected,
        vk::LEFT | vk::RIGHT => WindowsKeyCommand::PassThroughToEdit,
        _ => WindowsKeyCommand::Ignored,
    }
}

fn map_permission_confirm_key(virtual_key: u32, modifiers: KeyModifiers) -> WindowsKeyCommand {
    if !modifiers.is_empty() {
        return WindowsKeyCommand::Ignored;
    }
    match virtual_key {
        vk::TAB => WindowsKeyCommand::TabAction,
        vk::RETURN => WindowsKeyCommand::ExecuteSelected,
        _ => WindowsKeyCommand::Ignored,
    }
}

const fn digit_slot(virtual_key: u32) -> Option<u8> {
    if virtual_key >= vk::KEY_1 && virtual_key <= vk::KEY_9 {
        Some((virtual_key - vk::KEY_1 + 1) as u8)
    } else if virtual_key >= vk::NUMPAD_1 && virtual_key <= vk::NUMPAD_9 {
        Some((virtual_key - vk::NUMPAD_1 + 1) as u8)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn ctrl_n_p_and_quick_select_alt_ctrl_1_to_9_work_in_list_mode() {
        let ctx = WindowsKeyContext::list(false, SearchInputCursor::at_end(3));
        assert_eq!(
            map_windows_key(vk::KEY_N, KeyModifiers::ctrl(), ctx),
            WindowsKeyCommand::MoveDown
        );
        assert_eq!(
            map_windows_key(vk::KEY_P, KeyModifiers::ctrl(), ctx),
            WindowsKeyCommand::MoveUp
        );

        for slot in 1..=9_u8 {
            let key = vk::KEY_1 + u32::from(slot - 1);
            let numpad = vk::NUMPAD_1 + u32::from(slot - 1);
            assert_eq!(
                map_windows_key(key, KeyModifiers::alt(), ctx),
                WindowsKeyCommand::QuickSelect { slot }
            );
            assert_eq!(
                map_windows_key(key, KeyModifiers::ctrl(), ctx),
                WindowsKeyCommand::QuickSelect { slot }
            );
            assert_eq!(
                map_windows_key(numpad, KeyModifiers::alt(), ctx),
                WindowsKeyCommand::QuickSelect { slot }
            );
            // AltGr (Ctrl+Alt) must never hijack quick-select.
            assert_eq!(
                map_windows_key(
                    key,
                    KeyModifiers {
                        ctrl: true,
                        alt: true,
                        shift: false,
                    },
                    ctx
                ),
                WindowsKeyCommand::Ignored
            );
        }
    }

    #[test]
    fn cursor_aware_right_arrow_only_opens_universal_actions_when_empty_or_at_end() {
        let empty = WindowsKeyContext::list(false, SearchInputCursor::empty());
        assert_eq!(
            map_windows_key(vk::RIGHT, KeyModifiers::none(), empty),
            WindowsKeyCommand::OpenUniversalActions
        );

        let at_end = WindowsKeyContext::list(false, SearchInputCursor::at_end(5));
        assert_eq!(
            map_windows_key(vk::RIGHT, KeyModifiers::none(), at_end),
            WindowsKeyCommand::OpenUniversalActions
        );

        let mid_text = WindowsKeyContext::list(false, SearchInputCursor::at(5, 2));
        assert_eq!(
            map_windows_key(vk::RIGHT, KeyModifiers::none(), mid_text),
            WindowsKeyCommand::PassThroughToEdit
        );

        let selected =
            WindowsKeyContext::list(false, SearchInputCursor::at_end(5).with_selection());
        assert_eq!(
            map_windows_key(vk::RIGHT, KeyModifiers::none(), selected),
            WindowsKeyCommand::PassThroughToEdit
        );
    }

    #[test]
    fn ctrl_c_tab_and_shift_enter_match_alfred6_contract() {
        let ctx = WindowsKeyContext::list(false, SearchInputCursor::at_end(4));
        assert_eq!(
            map_windows_key(vk::KEY_C, KeyModifiers::ctrl(), ctx),
            WindowsKeyCommand::CopySelectedResult
        );
        assert_eq!(
            map_windows_key(vk::TAB, KeyModifiers::none(), ctx),
            WindowsKeyCommand::TabAction
        );
        let studio = map_windows_key(vk::RETURN, KeyModifiers::shift(), ctx);
        assert_eq!(studio, WindowsKeyCommand::OpenStudio);
        assert_eq!(studio.protocol_key().as_deref(), Some("shift+enter"));

        // When query text is actively highlighted, Ctrl+C passes through to the Edit control.
        let selected_ctx =
            WindowsKeyContext::list(false, SearchInputCursor::at_end(4).with_selection());
        assert_eq!(
            map_windows_key(vk::KEY_C, KeyModifiers::ctrl(), selected_ctx),
            WindowsKeyCommand::PassThroughToEdit
        );
    }

    #[test]
    fn two_stage_escape_transitions_confirm_popover_nonempty_and_empty_list() {
        let confirm = WindowsKeyContext::permission_confirm(false);
        assert_eq!(
            map_windows_key(vk::ESCAPE, KeyModifiers::none(), confirm),
            WindowsKeyCommand::ReturnToList
        );

        let popover = WindowsKeyContext::popover_form(false);
        assert_eq!(
            map_windows_key(vk::ESCAPE, KeyModifiers::none(), popover),
            WindowsKeyCommand::ReturnToList
        );

        let non_empty_list = WindowsKeyContext::list(false, SearchInputCursor::at_end(7));
        let stage1 = map_windows_key(vk::ESCAPE, KeyModifiers::none(), non_empty_list);
        assert_eq!(stage1, WindowsKeyCommand::ClearSearchQuery);
        assert!(!stage1.should_hide_and_restore_focus());
        assert_eq!(stage1.protocol_key().as_deref(), Some("escape"));

        let empty_list = WindowsKeyContext::list(false, SearchInputCursor::empty());
        let stage2 = map_windows_key(vk::ESCAPE, KeyModifiers::none(), empty_list);
        assert_eq!(stage2, WindowsKeyCommand::HideAndRestoreFocus);
        assert!(stage2.should_hide_and_restore_focus());
        assert!(matches!(
            stage2.to_ui_intent(9),
            Some(UiIntent {
                sequence: 9,
                kind: UiIntentKind::Dismiss,
            })
        ));
    }

    #[test]
    fn ime_composing_and_process_key_never_trigger_launcher_actions() {
        let composing = WindowsKeyContext::list(true, SearchInputCursor::empty());
        for key in [vk::ESCAPE, vk::RETURN, vk::TAB, vk::RIGHT, vk::UP, vk::DOWN] {
            assert_eq!(
                map_windows_key(key, KeyModifiers::none(), composing),
                WindowsKeyCommand::PassThroughToEdit
            );
        }
        assert_eq!(
            map_windows_key(
                vk::PROCESSKEY,
                KeyModifiers::none(),
                WindowsKeyContext::list(false, SearchInputCursor::empty())
            ),
            WindowsKeyCommand::Ignored
        );
    }

    #[test]
    fn keyboard_hints_are_mode_local_with_unique_keys() {
        for mode in [
            KeyboardMode::List,
            KeyboardMode::PopoverForm,
            KeyboardMode::PermissionConfirm,
        ] {
            let hints = windows_keyboard_hints(mode);
            assert!(!hints.is_empty());
            let mut seen = BTreeSet::new();
            for hint in &hints {
                assert_eq!(hint.mode, mode);
                assert!(seen.insert(hint.key.as_str()));
                assert!(!hint.label.trim().is_empty());
            }
            if !matches!(mode, KeyboardMode::List) {
                assert!(!seen.contains("Alt+1–9 / Ctrl+1–9"));
                assert!(!seen.contains("Shift+Enter"));
                assert!(!seen.contains("Ctrl+C"));
            }
        }
        let cb_hints = windows_smart_clipboard_hints();
        assert_eq!(cb_hints.len(), 8);
        let mut cb_keys = BTreeSet::new();
        for hint in &cb_hints {
            assert_eq!(hint.mode, KeyboardMode::List);
            assert!(cb_keys.insert(hint.key.as_str()));
        }
    }

    #[test]
    fn smart_clipboard_and_alfred_v2_modifier_shortcuts_map_cleanly_under_ime_guard() {
        let cb = WindowsKeyContext::smart_clipboard(false, SearchInputCursor::at_end(2));

        let cases = [
            (
                vk::KEY_F,
                KeyModifiers::ctrl(),
                WindowsKeyCommand::CycleCategoryChip,
                "ctrl+f",
            ),
            (
                vk::KEY_D,
                KeyModifiers::ctrl(),
                WindowsKeyCommand::ToggleDateFilter,
                "ctrl+d",
            ),
            (
                vk::KEY_K,
                KeyModifiers::ctrl(),
                WindowsKeyCommand::ToggleSemanticSearch,
                "ctrl+k",
            ),
            (
                vk::KEY_P,
                KeyModifiers::ctrl(),
                WindowsKeyCommand::ToggleQuickLook,
                "ctrl+p",
            ),
            (
                vk::KEY_C,
                KeyModifiers::ctrl_shift(),
                WindowsKeyCommand::CopyWithoutClosing,
                "ctrl+shift+c",
            ),
            (
                vk::KEY_V,
                KeyModifiers::ctrl_shift(),
                WindowsKeyCommand::OpenSmartClipboard,
                "ctrl+shift+v",
            ),
            (
                vk::DELETE,
                KeyModifiers::none(),
                WindowsKeyCommand::DeleteSelectedAndAdvance,
                "delete",
            ),
            (
                vk::BACK,
                KeyModifiers::ctrl(),
                WindowsKeyCommand::ResetFilters,
                "ctrl+backspace",
            ),
            (
                vk::LEFT,
                KeyModifiers::alt(),
                WindowsKeyCommand::StepDateFilter {
                    direction: DateStepDirection::Left,
                },
                "alt+left",
            ),
            (
                vk::RIGHT,
                KeyModifiers::alt(),
                WindowsKeyCommand::StepDateFilter {
                    direction: DateStepDirection::Right,
                },
                "alt+right",
            ),
            (
                vk::UP,
                KeyModifiers::alt(),
                WindowsKeyCommand::StepDateFilter {
                    direction: DateStepDirection::Up,
                },
                "alt+up",
            ),
            (
                vk::DOWN,
                KeyModifiers::alt(),
                WindowsKeyCommand::StepDateFilter {
                    direction: DateStepDirection::Down,
                },
                "alt+down",
            ),
            (
                vk::RETURN,
                KeyModifiers::ctrl(),
                WindowsKeyCommand::ExecuteWithModifier {
                    modifier: ExecutionModifier::Ctrl,
                },
                "ctrl+enter",
            ),
            (
                vk::RETURN,
                KeyModifiers::alt(),
                WindowsKeyCommand::ExecuteWithModifier {
                    modifier: ExecutionModifier::Alt,
                },
                "alt+enter",
            ),
        ];

        let ime_cb = WindowsKeyContext::smart_clipboard(true, SearchInputCursor::at_end(2));
        for (key, mods, expected_cmd, expected_protocol) in cases {
            let cmd = map_windows_key(key, mods, cb);
            assert_eq!(cmd, expected_cmd);
            assert_eq!(cmd.protocol_key().as_deref(), Some(expected_protocol));
            assert!(!cmd.should_hide_and_restore_focus());
            assert!(matches!(
                cmd.to_ui_intent(42),
                Some(UiIntent {
                    sequence: 42,
                    kind: UiIntentKind::KeyPress { ref key },
                }) if key == expected_protocol
            ));
            // Strict IME protection blocks every Smart Clipboard & Alfred v2 shortcut.
            assert_eq!(
                map_windows_key(key, mods, ime_cb),
                WindowsKeyCommand::PassThroughToEdit
            );
        }

        assert_eq!(ExecutionModifier::Ctrl.alfred_mod_key(), "ctrl");
        assert_eq!(ExecutionModifier::Alt.alfred_mod_key(), "alt");

        // Mid-text Delete keeps editing the query rather than deleting a clipboard item.
        let mid_edit = WindowsKeyContext::smart_clipboard(false, SearchInputCursor::at(5, 2));
        assert_eq!(
            map_windows_key(vk::DELETE, KeyModifiers::none(), mid_edit),
            WindowsKeyCommand::PassThroughToEdit
        );

        // AltGr (Ctrl+Alt) never hijacks Alt+Arrows or Ctrl/Alt+Enter.
        let altgr = KeyModifiers {
            ctrl: true,
            alt: true,
            shift: false,
        };
        for key in [vk::LEFT, vk::RIGHT, vk::UP, vk::DOWN, vk::RETURN] {
            assert_eq!(map_windows_key(key, altgr, cb), WindowsKeyCommand::Ignored);
        }
    }

    #[test]
    fn progressive_escape_dismisses_smart_clipboard_overlays_before_clearing_or_hiding() {
        // 1. List + dismissible overlay + empty query -> ReturnToList (NEVER HideAndRestoreFocus).
        let overlay_empty = WindowsKeyContext::smart_clipboard(false, SearchInputCursor::empty())
            .with_dismissible_overlay(true);
        let cmd_empty = map_windows_key(vk::ESCAPE, KeyModifiers::none(), overlay_empty);
        assert_eq!(cmd_empty, WindowsKeyCommand::ReturnToList);
        assert!(!cmd_empty.should_hide_and_restore_focus());
        assert!(matches!(
            cmd_empty.to_ui_intent(1),
            Some(UiIntent {
                sequence: 1,
                kind: UiIntentKind::KeyPress { ref key },
            }) if key == "escape"
        ));

        // 2. List + dismissible overlay + non-empty query -> ReturnToList (NEVER ClearSearchQuery).
        let overlay_non_empty =
            WindowsKeyContext::smart_clipboard(false, SearchInputCursor::at_end(6))
                .with_dismissible_overlay(true);
        let cmd_non_empty = map_windows_key(vk::ESCAPE, KeyModifiers::none(), overlay_non_empty);
        assert_eq!(cmd_non_empty, WindowsKeyCommand::ReturnToList);
        assert!(!cmd_non_empty.should_hide_and_restore_focus());

        // 3. List + no dismissible overlay -> preserves ClearSearchQuery / HideAndRestoreFocus.
        let no_overlay_non_empty =
            WindowsKeyContext::smart_clipboard(false, SearchInputCursor::at_end(6))
                .with_dismissible_overlay(false);
        assert_eq!(
            map_windows_key(vk::ESCAPE, KeyModifiers::none(), no_overlay_non_empty),
            WindowsKeyCommand::ClearSearchQuery
        );

        let no_overlay_empty =
            WindowsKeyContext::smart_clipboard(false, SearchInputCursor::empty())
                .with_dismissible_overlay(false);
        assert_eq!(
            map_windows_key(vk::ESCAPE, KeyModifiers::none(), no_overlay_empty),
            WindowsKeyCommand::HideAndRestoreFocus
        );
    }

    #[test]
    fn progressive_escape_dismisses_largetype_overlay_in_list_mode_for_empty_and_non_empty_query() {
        for (query, seq) in [("", 101_u64), ("v2 run", 102_u64)] {
            let ctx = WindowsKeyContext::list(false, SearchInputCursor::at_end(query.len()))
                .with_dismissible_overlay(true);
            let cmd = map_windows_key(vk::ESCAPE, KeyModifiers::none(), ctx);
            assert_eq!(cmd, WindowsKeyCommand::ReturnToList, "query={query:?}");
            assert!(!cmd.should_hide_and_restore_focus());
            assert_eq!(cmd.protocol_key().as_deref(), Some("escape"));
            assert!(matches!(
                cmd.to_ui_intent(seq),
                Some(UiIntent {
                    sequence,
                    kind: UiIntentKind::KeyPress { ref key },
                }) if sequence == seq && key == "escape"
            ));
        }

        // Once the overlay is dismissed, Escape reverts to ClearSearchQuery / HideAndRestoreFocus.
        let non_empty = WindowsKeyContext::list(false, SearchInputCursor::at_end("v2 run".len()))
            .with_dismissible_overlay(false);
        assert_eq!(
            map_windows_key(vk::ESCAPE, KeyModifiers::none(), non_empty),
            WindowsKeyCommand::ClearSearchQuery
        );

        let empty = WindowsKeyContext::list(false, SearchInputCursor::at_end("".len()))
            .with_dismissible_overlay(false);
        let hide = map_windows_key(vk::ESCAPE, KeyModifiers::none(), empty);
        assert_eq!(hide, WindowsKeyCommand::HideAndRestoreFocus);
        assert!(hide.should_hide_and_restore_focus());

        // Active IME composition still wins over overlay Escape routing.
        let ime_ctx = WindowsKeyContext::list(true, SearchInputCursor::at_end("v2 run".len()))
            .with_dismissible_overlay(true);
        assert_eq!(
            map_windows_key(vk::ESCAPE, KeyModifiers::none(), ime_ctx),
            WindowsKeyCommand::PassThroughToEdit
        );
    }
}
