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
    pub const KEY_5: u32 = 0x35;
    pub const KEY_9: u32 = 0x39;
    pub const KEY_C: u32 = 0x43;
    pub const KEY_D: u32 = 0x44;
    pub const KEY_F: u32 = 0x46;
    pub const KEY_K: u32 = 0x4B;
    pub const KEY_L: u32 = 0x4C;
    pub const KEY_N: u32 = 0x4E;
    pub const KEY_P: u32 = 0x50;
    pub const KEY_V: u32 = 0x56;
    pub const KEY_Y: u32 = 0x59;
    pub const NUMPAD_1: u32 = 0x61;
    pub const NUMPAD_5: u32 = 0x65;
    pub const NUMPAD_9: u32 = 0x69;
    pub const PROCESSKEY: u32 = 0xE5;
}

/// Active modifier flags for a Win32 key event.
///
/// `alt_gr` distinguishes European Windows keyboard AltGr (`VK_LCONTROL` +
/// `VK_RMENU`) from an explicit `Ctrl+Alt` shortcut chord.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyModifiers {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
    #[serde(default)]
    pub alt_gr: bool,
}

impl KeyModifiers {
    #[must_use]
    pub const fn none() -> Self {
        Self {
            ctrl: false,
            alt: false,
            shift: false,
            alt_gr: false,
        }
    }

    #[must_use]
    pub const fn ctrl() -> Self {
        Self {
            ctrl: true,
            alt: false,
            shift: false,
            alt_gr: false,
        }
    }

    #[must_use]
    pub const fn alt() -> Self {
        Self {
            ctrl: false,
            alt: true,
            shift: false,
            alt_gr: false,
        }
    }

    #[must_use]
    pub const fn shift() -> Self {
        Self {
            ctrl: false,
            alt: false,
            shift: true,
            alt_gr: false,
        }
    }

    #[must_use]
    pub const fn ctrl_shift() -> Self {
        Self {
            ctrl: true,
            alt: false,
            shift: true,
            alt_gr: false,
        }
    }

    #[must_use]
    pub const fn alt_shift() -> Self {
        Self {
            ctrl: false,
            alt: true,
            shift: true,
            alt_gr: false,
        }
    }

    #[must_use]
    pub const fn ctrl_alt() -> Self {
        Self {
            ctrl: true,
            alt: true,
            shift: false,
            alt_gr: false,
        }
    }

    #[must_use]
    pub const fn ctrl_alt_shift() -> Self {
        Self {
            ctrl: true,
            alt: true,
            shift: true,
            alt_gr: false,
        }
    }

    /// Represents Windows AltGr (`VK_LCONTROL` + `VK_RMENU`) on international
    /// keyboard layouts so shortcuts never hijack AltGr character composition.
    #[must_use]
    pub const fn alt_gr() -> Self {
        Self {
            ctrl: true,
            alt: true,
            shift: false,
            alt_gr: true,
        }
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        !self.ctrl && !self.alt && !self.shift && !self.alt_gr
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
    /// True when the Smart Clipboard view is active.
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

/// Alfred v2 Script Filter `mods` execution modifier chord (canonically sorted
/// alphabetically: `alt`, `ctrl`, `shift`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionModifier {
    Alt,
    Ctrl,
    AltCtrl,
    AltShift,
    CtrlShift,
    AltCtrlShift,
}

impl ExecutionModifier {
    /// Returns the canonically sorted Alfred v2 `mods` object key.
    #[must_use]
    pub const fn alfred_mod_key(self) -> &'static str {
        match self {
            Self::Alt => "alt",
            Self::Ctrl => "ctrl",
            Self::AltCtrl => "alt+ctrl",
            Self::AltShift => "alt+shift",
            Self::CtrlShift => "ctrl+shift",
            Self::AltCtrlShift => "alt+ctrl+shift",
        }
    }

    /// Returns the canonically sorted `<mods>+enter` protocol key.
    #[must_use]
    pub const fn protocol_key(self) -> &'static str {
        match self {
            Self::Alt => "alt+enter",
            Self::Ctrl => "ctrl+enter",
            Self::AltCtrl => "alt+ctrl+enter",
            Self::AltShift => "alt+shift+enter",
            Self::CtrlShift => "ctrl+shift+enter",
            Self::AltCtrlShift => "alt+ctrl+shift+enter",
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
    SelectCategory { slot: u8 },
    CopySelectedResult,
    CopyWithoutClosing,
    ShowLargeType,
    OpenUniversalActions,
    TabAction,
    OpenStudio,
    OpenSmartClipboard,
    CycleCategoryChip,
    ToggleDateFilter,
    StepDateFilter { direction: DateStepDirection },
    ToggleSemanticSearch,
    ToggleQuickLook,
    QuickLook,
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
            Self::SelectCategory { slot } => Some(format!("ctrl+{slot}")),
            Self::CopySelectedResult => Some("ctrl+c".into()),
            Self::CopyWithoutClosing => Some("ctrl+shift+c".into()),
            Self::ShowLargeType => Some("ctrl+l".into()),
            Self::OpenUniversalActions => Some("right".into()),
            Self::TabAction => Some("tab".into()),
            Self::OpenStudio => Some("shift+enter".into()),
            Self::OpenSmartClipboard => Some("ctrl+shift+v".into()),
            Self::CycleCategoryChip => Some("ctrl+f".into()),
            Self::ToggleDateFilter => Some("ctrl+d".into()),
            Self::StepDateFilter { direction } => Some(direction.protocol_key().into()),
            Self::ToggleSemanticSearch => Some("ctrl+k".into()),
            Self::ToggleQuickLook => Some("ctrl+p".into()),
            Self::QuickLook => Some("ctrl+y".into()),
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
            ("↑/↓ / Ctrl+N", "选择"),
            ("Alt+1–9", "直达"),
            ("Enter", "执行"),
            ("Ctrl+Enter / Alt+Enter", "修饰键执行"),
            ("Ctrl+L", "大字预览"),
            ("Ctrl+Y / Ctrl+P", "QuickLook"),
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
        ("Ctrl+F / Ctrl+1–5", "分类筛选"),
        ("Ctrl+D", "日期筛选"),
        ("Alt+←/→/↑/↓", "日期步进"),
        ("Ctrl+K", "脱敏语义搜索"),
        ("Ctrl+P / Ctrl+Y", "QuickLook"),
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
        KeyboardMode::List => map_list_key(virtual_key, modifiers, context.cursor),
        KeyboardMode::PopoverForm => map_popover_form_key(virtual_key, modifiers),
        KeyboardMode::PermissionConfirm => map_permission_confirm_key(virtual_key, modifiers),
    }
}

fn map_list_key(
    virtual_key: u32,
    modifiers: KeyModifiers,
    cursor: SearchInputCursor,
) -> WindowsKeyCommand {
    // Never hijack Windows European AltGr (`VK_LCONTROL` + `VK_RMENU`).
    if modifiers.alt_gr {
        return WindowsKeyCommand::Ignored;
    }

    // Multi-modifier Enter chords (canonically sorted: alt, ctrl, shift).
    // Plain Shift+Enter stays OpenStudio; non-AltGr Ctrl+Alt+Enter & others route
    // to Alfred v2 Script Filter `mods`.
    if virtual_key == vk::RETURN && !modifiers.is_empty() {
        return match (modifiers.alt, modifiers.ctrl, modifiers.shift) {
            (false, false, true) => WindowsKeyCommand::OpenStudio,
            (true, false, false) => WindowsKeyCommand::ExecuteWithModifier {
                modifier: ExecutionModifier::Alt,
            },
            (false, true, false) => WindowsKeyCommand::ExecuteWithModifier {
                modifier: ExecutionModifier::Ctrl,
            },
            (true, true, false) => WindowsKeyCommand::ExecuteWithModifier {
                modifier: ExecutionModifier::AltCtrl,
            },
            (true, false, true) => WindowsKeyCommand::ExecuteWithModifier {
                modifier: ExecutionModifier::AltShift,
            },
            (false, true, true) => WindowsKeyCommand::ExecuteWithModifier {
                modifier: ExecutionModifier::CtrlShift,
            },
            (true, true, true) => WindowsKeyCommand::ExecuteWithModifier {
                modifier: ExecutionModifier::AltCtrlShift,
            },
            (false, false, false) => WindowsKeyCommand::ExecuteSelected,
        };
    }

    // Alt+1..9 viewport-aware quick select (NEVER collides with Ctrl+1..5 categories).
    if modifiers.alt
        && !modifiers.ctrl
        && !modifiers.shift
        && let Some(slot) = digit_slot(virtual_key)
    {
        return WindowsKeyCommand::QuickSelect { slot };
    }

    // Preserve Ctrl+1..5 with `ctrl` modifier so Smart Clipboard category tabs work.
    if modifiers.ctrl
        && !modifiers.alt
        && !modifiers.shift
        && let Some(slot) = digit_slot(virtual_key)
        && (1..=5).contains(&slot)
    {
        return WindowsKeyCommand::SelectCategory { slot };
    }

    // Ctrl+Shift shortcuts: Smart Clipboard entry & copy without closing.
    if modifiers.ctrl && modifiers.shift && !modifiers.alt {
        return match virtual_key {
            vk::KEY_C => WindowsKeyCommand::CopyWithoutClosing,
            vk::KEY_V => WindowsKeyCommand::OpenSmartClipboard,
            _ => WindowsKeyCommand::Ignored,
        };
    }

    // Ctrl-only shortcuts (never collides with AltGr).
    if modifiers.ctrl && !modifiers.alt && !modifiers.shift {
        return match virtual_key {
            vk::KEY_N => WindowsKeyCommand::MoveDown,
            // Preserve `ctrl+p` so Core dispatches plugin/Smart Clipboard QuickLook
            // first and falls back to moving selection up on plain items.
            vk::KEY_P => WindowsKeyCommand::ToggleQuickLook,
            vk::KEY_Y => WindowsKeyCommand::QuickLook,
            vk::KEY_L => WindowsKeyCommand::ShowLargeType,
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
            _ => WindowsKeyCommand::Ignored,
        };
    }

    // Alt-only shortcuts: date stepping.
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
            _ => WindowsKeyCommand::Ignored,
        };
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
    if modifiers.alt_gr {
        return WindowsKeyCommand::Ignored;
    }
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
#[path = "keyboard_tests.rs"]
mod tests;
