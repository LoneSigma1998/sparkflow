//! Pure Rust Alfred 6 keyboard arbitration, clipboard extraction, and global
//! hotkey parsing.
//!
//! All decision logic is platform-independent so macOS and non-macOS CI both
//! exercise every shortcut, IME protection rule, cursor-aware right arrow, and
//! two-stage Escape transition deterministically.

use sparkflow_ui_protocol::{Component, KeyboardMode, ListItem, SemanticNode, UiStateSnapshot};

use crate::icons::extract_candidate_path;
pub use crate::key_routing::{
    HotkeySpec, QuickSelectResolution, collect_snapshot_item_ids, enter_chord_key,
    format_hotkey_display, list_row_shortcut_badge, parse_hotkey, quick_select_digit_from_key,
    resolve_viewport_quick_select, snapshot_has_smart_clipboard_filter_bar,
};

// macOS Carbon virtual key codes (HIToolbox/Events.h).
pub const KEY_CODE_A: u16 = 0;
pub const KEY_CODE_S: u16 = 1;
pub const KEY_CODE_D: u16 = 2;
pub const KEY_CODE_F: u16 = 3;
pub const KEY_CODE_H: u16 = 4;
pub const KEY_CODE_G: u16 = 5;
pub const KEY_CODE_Z: u16 = 6;
pub const KEY_CODE_X: u16 = 7;
pub const KEY_CODE_C: u16 = 8;
pub const KEY_CODE_V: u16 = 9;
pub const KEY_CODE_B: u16 = 11;
pub const KEY_CODE_Q: u16 = 12;
pub const KEY_CODE_W: u16 = 13;
pub const KEY_CODE_E: u16 = 14;
pub const KEY_CODE_R: u16 = 15;
pub const KEY_CODE_Y: u16 = 16;
pub const KEY_CODE_T: u16 = 17;
pub const KEY_CODE_1: u16 = 18;
pub const KEY_CODE_2: u16 = 19;
pub const KEY_CODE_3: u16 = 20;
pub const KEY_CODE_4: u16 = 21;
pub const KEY_CODE_6: u16 = 22;
pub const KEY_CODE_5: u16 = 23;
pub const KEY_CODE_9: u16 = 25;
pub const KEY_CODE_7: u16 = 26;
pub const KEY_CODE_8: u16 = 28;
pub const KEY_CODE_0: u16 = 29;
pub const KEY_CODE_O: u16 = 31;
pub const KEY_CODE_U: u16 = 32;
pub const KEY_CODE_I: u16 = 34;
pub const KEY_CODE_P: u16 = 35;
pub const KEY_CODE_RETURN: u16 = 36;
pub const KEY_CODE_L: u16 = 37;
pub const KEY_CODE_J: u16 = 38;
pub const KEY_CODE_K: u16 = 40;
pub const KEY_CODE_N: u16 = 45;
pub const KEY_CODE_M: u16 = 46;
pub const KEY_CODE_TAB: u16 = 48;
pub const KEY_CODE_SPACE: u16 = 49;
pub const KEY_CODE_DELETE: u16 = 51;
pub const KEY_CODE_ESCAPE: u16 = 53;
pub const KEY_CODE_KEYPAD_ENTER: u16 = 76;
pub const KEY_CODE_FORWARD_DELETE: u16 = 0x75;
pub const KEY_CODE_LEFT: u16 = 123;
pub const KEY_CODE_RIGHT: u16 = 124;
pub const KEY_CODE_DOWN: u16 = 125;
pub const KEY_CODE_UP: u16 = 126;

// Carbon HIToolbox modifier bitmasks (Events.h).
pub const CARBON_CMD_KEY: u32 = 1 << 8;
pub const CARBON_SHIFT_KEY: u32 = 1 << 9;
pub const CARBON_OPTION_KEY: u32 = 1 << 11;
pub const CARBON_CONTROL_KEY: u32 = 1 << 12;

/// Normalized modifier flags for a key event.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KeyModifiers {
    pub command: bool,
    pub control: bool,
    pub option: bool,
    pub shift: bool,
    pub fn_key: bool,
}

impl KeyModifiers {
    #[must_use]
    pub const fn none() -> Self {
        Self {
            command: false,
            control: false,
            option: false,
            shift: false,
            fn_key: false,
        }
    }

    #[must_use]
    pub const fn command() -> Self {
        Self {
            command: true,
            ..Self::none()
        }
    }

    #[must_use]
    pub const fn control() -> Self {
        Self {
            control: true,
            ..Self::none()
        }
    }

    #[must_use]
    pub const fn option() -> Self {
        Self {
            option: true,
            ..Self::none()
        }
    }

    #[must_use]
    pub const fn shift() -> Self {
        Self {
            shift: true,
            ..Self::none()
        }
    }

    #[must_use]
    pub const fn function() -> Self {
        Self {
            fn_key: true,
            ..Self::none()
        }
    }

    #[must_use]
    pub const fn command_shift() -> Self {
        Self {
            command: true,
            shift: true,
            ..Self::none()
        }
    }

    #[must_use]
    pub const fn any_primary_modifier(self) -> bool {
        self.command || self.control || self.option
    }
}

/// Snapshot of the search field editor state at the instant a key is pressed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CursorState {
    pub focused: bool,
    pub text_len: usize,
    pub cursor_pos: usize,
    pub selection_len: usize,
    pub has_marked_text: bool,
}

impl CursorState {
    /// Returns true when the search field is unfocused, empty, or has a collapsed
    /// caret at the end of the text.
    #[must_use]
    pub const fn is_at_end(self) -> bool {
        !self.focused
            || self.text_len == 0
            || (self.selection_len == 0 && self.cursor_pos >= self.text_len)
    }
}

/// Action chosen by the Alfred 6 keyboard arbiter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAction {
    /// Forward the event untouched to AppKit / `NSTextField`.
    PassThrough,
    /// Emit `UiIntentKind::KeyPress { key }`.
    KeyPress(&'static str),
    /// Emit `UiIntentKind::OpenStudio { workflow_id: String::new() }`.
    OpenStudio,
    /// Copy the current calculation result or selected item text/path to pasteboard.
    CopySelection,
    /// Present the selected result or calculation in Alfred-style `⌘L` Large Type.
    LargeType,
    /// Present the calculator's raw input expression (instead of its result) in
    /// Alfred-style `⌘⌥L` Large Type, falling back to [`Self::LargeType`] for
    /// non-calculator items.
    LargeTypeRaw,
    /// Stage 1 of Escape: exit Confirm / Popover mode back to List mode.
    ExitModalMode,
    /// Stage 2a of Escape: in List mode with non-empty query, clear the search box.
    ClearSearch,
    /// Stage 2b of Escape: in List mode with empty query, hide panel and restore previous app.
    HidePanel,
}

/// Classifies a physical key-down event according to Alfred 6 rules while
/// strictly protecting CJK IME composition (`has_marked_text`).
#[must_use]
pub fn classify_key_event(
    key_code: u16,
    modifiers: KeyModifiers,
    cursor: CursorState,
    mode: KeyboardMode,
    search_is_empty: bool,
    has_dismissible_overlay: bool,
) -> KeyAction {
    // Strict CJK IME guard: never hijack any key while composition is active.
    if cursor.has_marked_text {
        return KeyAction::PassThrough;
    }

    // Enter / Keypad Enter: route bare Enter, Shift+Enter (Open Studio), and ALL
    // canonical multi-modifier Script Filter v2 chords (cmd+enter, alt+cmd+enter,
    // fn+enter, cmd+shift+enter, etc.).
    if matches!(key_code, KEY_CODE_RETURN | KEY_CODE_KEYPAD_ENTER) {
        if let Some(chord) = enter_chord_key(modifiers) {
            return KeyAction::KeyPress(chord);
        }
        if modifiers.shift {
            return KeyAction::OpenStudio;
        }
        return KeyAction::KeyPress("enter");
    }

    // ⌘1–⌘9 viewport quick-select, ⌘C copy (routed to Core so plugin text.copy
    // takes precedence when search field has no selection), ⌘L Large Type,
    // ⌘Y / ⌘P Quick Look, and Smart Clipboard filters/date/semantic/reset.
    if modifiers.command
        && !modifiers.control
        && !modifiers.option
        && !modifiers.shift
        && !modifiers.fn_key
    {
        if let Some(cmd_key) = cmd_digit_key(key_code) {
            return KeyAction::KeyPress(cmd_key);
        }
        return match key_code {
            KEY_CODE_C => {
                if !cursor.focused || cursor.selection_len == 0 {
                    KeyAction::KeyPress("cmd+c")
                } else {
                    KeyAction::PassThrough
                }
            }
            KEY_CODE_F => KeyAction::KeyPress("cmd+f"),
            KEY_CODE_D => KeyAction::KeyPress("cmd+d"),
            KEY_CODE_K => KeyAction::KeyPress("cmd+k"),
            KEY_CODE_L => {
                if mode == KeyboardMode::List && (!cursor.focused || cursor.selection_len == 0) {
                    KeyAction::LargeType
                } else {
                    KeyAction::PassThrough
                }
            }
            KEY_CODE_P => KeyAction::KeyPress("cmd+p"),
            KEY_CODE_S => KeyAction::KeyPress("cmd+s"),
            KEY_CODE_Y => KeyAction::KeyPress("cmd+y"),
            KEY_CODE_DELETE => KeyAction::KeyPress("cmd+backspace"),
            _ => KeyAction::PassThrough,
        };
    }

    // ⌘⌥L presents the calculator's raw expression in Large Type.
    if modifiers.command
        && modifiers.option
        && !modifiers.control
        && !modifiers.shift
        && !modifiers.fn_key
    {
        return match key_code {
            KEY_CODE_L => {
                if mode == KeyboardMode::List && (!cursor.focused || cursor.selection_len == 0) {
                    KeyAction::LargeTypeRaw
                } else {
                    KeyAction::PassThrough
                }
            }
            _ => KeyAction::PassThrough,
        };
    }

    // ⇧⌘C copies the selected item without dismissing the panel.
    if modifiers.command
        && modifiers.shift
        && !modifiers.control
        && !modifiers.option
        && !modifiers.fn_key
    {
        return match key_code {
            KEY_CODE_C => KeyAction::KeyPress("shift+cmd+c"),
            _ => KeyAction::PassThrough,
        };
    }

    // Fn+L (Large Type mod) and Fn+C (plugin copy mod).
    if modifiers.fn_key
        && !modifiers.command
        && !modifiers.control
        && !modifiers.option
        && !modifiers.shift
    {
        match key_code {
            KEY_CODE_L => return KeyAction::KeyPress("fn+l"),
            KEY_CODE_C => {
                if !cursor.focused || cursor.selection_len == 0 {
                    return KeyAction::KeyPress("fn+c");
                }
                return KeyAction::PassThrough;
            }
            _ => {}
        }
    }

    // ⌥Arrow date/calendar stepping. Note: AppKit automatically sets the
    // `Function` modifier flag on arrow keys, so do not gate on `!fn_key`.
    if modifiers.option && !modifiers.command && !modifiers.control && !modifiers.shift {
        return match key_code {
            KEY_CODE_LEFT => KeyAction::KeyPress("alt+left"),
            KEY_CODE_RIGHT => KeyAction::KeyPress("alt+right"),
            KEY_CODE_UP => KeyAction::KeyPress("alt+up"),
            KEY_CODE_DOWN => KeyAction::KeyPress("alt+down"),
            _ => KeyAction::PassThrough,
        };
    }

    // Ctrl+P / Ctrl+N row navigation.
    if modifiers.control && !modifiers.command && !modifiers.option && !modifiers.shift {
        return match key_code {
            KEY_CODE_P => KeyAction::KeyPress("up"),
            KEY_CODE_N => KeyAction::KeyPress("down"),
            _ => KeyAction::PassThrough,
        };
    }

    if modifiers.any_primary_modifier() || modifiers.shift {
        return KeyAction::PassThrough;
    }

    match key_code {
        KEY_CODE_UP => KeyAction::KeyPress("up"),
        KEY_CODE_DOWN => KeyAction::KeyPress("down"),
        KEY_CODE_RIGHT => {
            if mode != KeyboardMode::List || cursor.is_at_end() {
                KeyAction::KeyPress("right")
            } else {
                KeyAction::PassThrough
            }
        }
        KEY_CODE_TAB => KeyAction::KeyPress("tab"),
        KEY_CODE_FORWARD_DELETE => KeyAction::KeyPress("delete"),
        KEY_CODE_ESCAPE => classify_escape(mode, search_is_empty, has_dismissible_overlay),
        _ => KeyAction::PassThrough,
    }
}

/// Progressive Escape state transition:
/// - Modal (`PermissionConfirm` / `PopoverForm`) -> return to List
/// - List with an open dismissible overlay (`sc-calendar`, `sc-filter-*`, or
///   Large Type `largetype-overlay`) -> dispatch `escape` to Core
///   (`ExitModalMode`) without hiding or clearing
/// - List with non-empty query -> clear search text
/// - List with empty query -> hide panel and restore previous app
#[must_use]
pub const fn classify_escape(
    mode: KeyboardMode,
    search_is_empty: bool,
    has_dismissible_overlay: bool,
) -> KeyAction {
    if !matches!(mode, KeyboardMode::List) || has_dismissible_overlay {
        KeyAction::ExitModalMode
    } else if !search_is_empty {
        KeyAction::ClearSearch
    } else {
        KeyAction::HidePanel
    }
}

#[must_use]
pub const fn cmd_digit_key(key_code: u16) -> Option<&'static str> {
    match key_code {
        KEY_CODE_1 => Some("cmd+1"),
        KEY_CODE_2 => Some("cmd+2"),
        KEY_CODE_3 => Some("cmd+3"),
        KEY_CODE_4 => Some("cmd+4"),
        KEY_CODE_5 => Some("cmd+5"),
        KEY_CODE_6 => Some("cmd+6"),
        KEY_CODE_7 => Some("cmd+7"),
        KEY_CODE_8 => Some("cmd+8"),
        KEY_CODE_9 => Some("cmd+9"),
        _ => None,
    }
}

/// Returns whether a key action represents an execution/decision intent that may
/// auto-hide the panel once the runtime finishes applying it.
#[must_use]
pub fn is_executable_key_action(action: KeyAction) -> bool {
    match action {
        KeyAction::KeyPress(key) => {
            key == "enter" || key.ends_with("+enter") || quick_select_digit_from_key(key).is_some()
        }
        KeyAction::OpenStudio => true,
        KeyAction::PassThrough
        | KeyAction::CopySelection
        | KeyAction::LargeType
        | KeyAction::LargeTypeRaw
        | KeyAction::ExitModalMode
        | KeyAction::ClearSearch
        | KeyAction::HidePanel => false,
    }
}

/// Extracts the most useful text to copy on `⌘C`:
/// 1. Calculator / primary metric value (when not in confirmation mode; skips `detail-metric`)
/// 2. Selected item's filesystem path (from `subtitle` or `id`)
/// 3. Selected item's title
/// 4. First non-empty code block
#[must_use]
pub fn extract_copy_text(snapshot: &UiStateSnapshot) -> Option<String> {
    let mut nodes = Vec::new();
    collect_nodes(&snapshot.root, &mut nodes);

    if snapshot.keyboard.mode != KeyboardMode::PermissionConfirm
        && let Some(metric) = nodes.iter().find_map(|node| match &node.component {
            Component::Metric(metric)
                if node.id != "detail-metric"
                    && metric.common.id != "detail-metric"
                    && !metric.value.trim().is_empty() =>
            {
                Some(metric)
            }
            _ => None,
        })
    {
        return Some(metric.value.trim().to_owned());
    }

    let list_items: Vec<&ListItem> = nodes
        .iter()
        .filter_map(|node| match &node.component {
            Component::ListItem(item) => Some(item),
            _ => None,
        })
        .collect();
    let list = nodes.iter().find_map(|node| match &node.component {
        Component::List(list) if list.common.id != "buttons" => Some(list),
        _ => None,
    });

    if let Some(list) = list
        && !list.items.is_empty()
    {
        let selected = list.selected_index.min(list.items.len() - 1);
        let title = &list.items[selected];
        let detail = list_items
            .get(selected)
            .copied()
            .filter(|item| item.title == *title)
            .or_else(|| list_items.iter().copied().find(|item| item.title == *title));
        if let Some(detail) = detail
            && let Some(path) =
                extract_candidate_path(Some(&detail.common.id), detail.subtitle.as_deref())
        {
            return Some(path);
        }
        if !title.trim().is_empty() {
            return Some(title.trim().to_owned());
        }
    }

    nodes.iter().find_map(|node| match &node.component {
        Component::CodeBlock(code) if !code.code.trim().is_empty() => {
            Some(code.code.trim().to_owned())
        }
        _ => None,
    })
}

fn collect_nodes<'a>(node: &'a SemanticNode, out: &mut Vec<&'a SemanticNode>) {
    out.push(node);
    for child in &node.children {
        collect_nodes(child, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::smart_controls::snapshot_has_dismissible_overlay;
    use sparkflow_ui_protocol::{
        KeyboardState, List, Metric, Notice, NoticeTone, PrimitiveCommon, UiCapabilities,
        UiStateSnapshot,
    };

    #[test]
    fn ime_marked_text_blocks_all_key_interception() {
        let ime_cursor = CursorState {
            focused: true,
            text_len: 4,
            cursor_pos: 4,
            selection_len: 0,
            has_marked_text: true,
        };
        for key_code in [
            KEY_CODE_RETURN,
            KEY_CODE_ESCAPE,
            KEY_CODE_UP,
            KEY_CODE_DOWN,
            KEY_CODE_LEFT,
            KEY_CODE_RIGHT,
            KEY_CODE_TAB,
        ] {
            assert_eq!(
                classify_key_event(
                    key_code,
                    KeyModifiers::none(),
                    ime_cursor,
                    KeyboardMode::List,
                    false,
                    false,
                ),
                KeyAction::PassThrough
            );
        }
        assert_eq!(
            classify_key_event(
                KEY_CODE_ESCAPE,
                KeyModifiers::none(),
                ime_cursor,
                KeyboardMode::List,
                true,
                true,
            ),
            KeyAction::PassThrough
        );
        assert_eq!(
            classify_key_event(
                KEY_CODE_N,
                KeyModifiers::control(),
                ime_cursor,
                KeyboardMode::List,
                false,
                false,
            ),
            KeyAction::PassThrough
        );
    }

    #[test]
    fn cmd_1_through_cmd_9_and_ctrl_n_p_and_shift_enter_dispatch_cleanly() {
        let cursor = CursorState {
            focused: true,
            text_len: 3,
            cursor_pos: 3,
            selection_len: 0,
            has_marked_text: false,
        };
        let expected = [
            (KEY_CODE_1, "cmd+1"),
            (KEY_CODE_2, "cmd+2"),
            (KEY_CODE_3, "cmd+3"),
            (KEY_CODE_4, "cmd+4"),
            (KEY_CODE_5, "cmd+5"),
            (KEY_CODE_6, "cmd+6"),
            (KEY_CODE_7, "cmd+7"),
            (KEY_CODE_8, "cmd+8"),
            (KEY_CODE_9, "cmd+9"),
        ];
        for (code, key) in expected {
            assert_eq!(
                classify_key_event(
                    code,
                    KeyModifiers::command(),
                    cursor,
                    KeyboardMode::List,
                    false,
                    false,
                ),
                KeyAction::KeyPress(key)
            );
        }
        assert_eq!(
            classify_key_event(
                KEY_CODE_P,
                KeyModifiers::control(),
                cursor,
                KeyboardMode::List,
                false,
                false,
            ),
            KeyAction::KeyPress("up")
        );
        assert_eq!(
            classify_key_event(
                KEY_CODE_N,
                KeyModifiers::control(),
                cursor,
                KeyboardMode::List,
                false,
                false,
            ),
            KeyAction::KeyPress("down")
        );
        assert_eq!(
            classify_key_event(
                KEY_CODE_RETURN,
                KeyModifiers::shift(),
                cursor,
                KeyboardMode::List,
                false,
                false,
            ),
            KeyAction::OpenStudio
        );
        assert_eq!(
            classify_key_event(
                KEY_CODE_TAB,
                KeyModifiers::none(),
                cursor,
                KeyboardMode::List,
                false,
                false,
            ),
            KeyAction::KeyPress("tab")
        );
    }

    #[test]
    fn right_arrow_is_cursor_aware_and_cmd_c_respects_text_selection() {
        let mid_cursor = CursorState {
            focused: true,
            text_len: 5,
            cursor_pos: 2,
            selection_len: 0,
            has_marked_text: false,
        };
        assert_eq!(
            classify_key_event(
                KEY_CODE_RIGHT,
                KeyModifiers::none(),
                mid_cursor,
                KeyboardMode::List,
                false,
                false,
            ),
            KeyAction::PassThrough
        );

        let end_cursor = CursorState {
            focused: true,
            text_len: 5,
            cursor_pos: 5,
            selection_len: 0,
            has_marked_text: false,
        };
        assert_eq!(
            classify_key_event(
                KEY_CODE_RIGHT,
                KeyModifiers::none(),
                end_cursor,
                KeyboardMode::List,
                false,
                false,
            ),
            KeyAction::KeyPress("right")
        );

        let empty_cursor = CursorState {
            focused: true,
            text_len: 0,
            cursor_pos: 0,
            selection_len: 0,
            has_marked_text: false,
        };
        assert_eq!(
            classify_key_event(
                KEY_CODE_RIGHT,
                KeyModifiers::none(),
                empty_cursor,
                KeyboardMode::List,
                true,
                false,
            ),
            KeyAction::KeyPress("right")
        );

        // ⌘C routes to Core ("cmd+c") when no search text is highlighted so plugin text.copy fires.
        assert_eq!(
            classify_key_event(
                KEY_CODE_C,
                KeyModifiers::command(),
                end_cursor,
                KeyboardMode::List,
                false,
                false,
            ),
            KeyAction::KeyPress("cmd+c")
        );
        // ⌘C passes through when user selected text in the search field.
        let selected_cursor = CursorState {
            selection_len: 3,
            ..mid_cursor
        };
        assert_eq!(
            classify_key_event(
                KEY_CODE_C,
                KeyModifiers::command(),
                selected_cursor,
                KeyboardMode::List,
                false,
                false,
            ),
            KeyAction::PassThrough
        );
    }

    #[test]
    fn two_stage_escape_handles_modal_nonempty_and_empty_states() {
        let cursor = CursorState::default();
        assert_eq!(
            classify_key_event(
                KEY_CODE_ESCAPE,
                KeyModifiers::none(),
                cursor,
                KeyboardMode::PermissionConfirm,
                true,
                false,
            ),
            KeyAction::ExitModalMode
        );
        assert_eq!(
            classify_key_event(
                KEY_CODE_ESCAPE,
                KeyModifiers::none(),
                cursor,
                KeyboardMode::PopoverForm,
                false,
                false,
            ),
            KeyAction::ExitModalMode
        );
        assert_eq!(
            classify_key_event(
                KEY_CODE_ESCAPE,
                KeyModifiers::none(),
                cursor,
                KeyboardMode::List,
                false,
                false,
            ),
            KeyAction::ClearSearch
        );
        assert_eq!(
            classify_key_event(
                KEY_CODE_ESCAPE,
                KeyModifiers::none(),
                cursor,
                KeyboardMode::List,
                true,
                false,
            ),
            KeyAction::HidePanel
        );
    }

    #[test]
    fn progressive_escape_dismisses_smart_clipboard_overlay_before_clearing_or_hiding() {
        let cursor = CursorState::default();
        // Overlay open + empty query -> ExitModalMode (dispatches `escape`, NOT HidePanel).
        assert_eq!(
            classify_escape(KeyboardMode::List, true, true),
            KeyAction::ExitModalMode
        );
        assert_eq!(
            classify_key_event(
                KEY_CODE_ESCAPE,
                KeyModifiers::none(),
                cursor,
                KeyboardMode::List,
                true,
                true,
            ),
            KeyAction::ExitModalMode
        );
        // Overlay open + non-empty query ("rust") -> ExitModalMode (preserves query).
        assert_eq!(
            classify_escape(KeyboardMode::List, false, true),
            KeyAction::ExitModalMode
        );
        assert_eq!(
            classify_key_event(
                KEY_CODE_ESCAPE,
                KeyModifiers::none(),
                cursor,
                KeyboardMode::List,
                false,
                true,
            ),
            KeyAction::ExitModalMode
        );
        // Overlay closed -> ClearSearch when query non-empty, HidePanel when empty.
        assert_eq!(
            classify_escape(KeyboardMode::List, false, false),
            KeyAction::ClearSearch
        );
        assert_eq!(
            classify_escape(KeyboardMode::List, true, false),
            KeyAction::HidePanel
        );
    }

    #[test]
    fn progressive_escape_dismisses_largetype_overlay_for_empty_and_nonempty_queries() {
        let mut snapshot = UiStateSnapshot {
            protocol_version: 1,
            sequence: 10,
            keyboard: KeyboardState::new(KeyboardMode::List, 1, 0),
            capabilities: UiCapabilities::default(),
            root: SemanticNode::new(
                "root",
                "Root",
                Component::List(List {
                    common: PrimitiveCommon::new("results", "Results"),
                    items: vec!["V2 Item".into()],
                    selected_index: 0,
                    empty_label: String::new(),
                }),
            )
            .with_children(vec![SemanticNode::new(
                "largetype-overlay",
                "大字预览 (Large Type)",
                Component::Notice(Notice {
                    common: PrimitiveCommon::new("largetype-overlay", "大字预览 (Large Type)"),
                    tone: NoticeTone::Info,
                    title: "Large Type · 按 Esc 退出".into(),
                    body: "Large Banner V2".into(),
                }),
            )]),
            execution: None,
        };

        let has_overlay = snapshot_has_dismissible_overlay(&snapshot);
        assert!(has_overlay);

        for search_query in ["", "v2 run"] {
            let cursor = CursorState {
                focused: true,
                text_len: search_query.len(),
                cursor_pos: search_query.len(),
                selection_len: 0,
                has_marked_text: false,
            };
            assert_eq!(
                classify_escape(snapshot.keyboard.mode, search_query.is_empty(), has_overlay),
                KeyAction::ExitModalMode,
                "classify_escape must dismiss largetype-overlay for query {search_query:?}"
            );
            assert_eq!(
                classify_key_event(
                    KEY_CODE_ESCAPE,
                    KeyModifiers::none(),
                    cursor,
                    snapshot.keyboard.mode,
                    search_query.is_empty(),
                    has_overlay,
                ),
                KeyAction::ExitModalMode,
                "Escape key must emit ExitModalMode for query {search_query:?}"
            );
        }

        // After Large Type is dismissed, Esc resumes ClearSearch ("v2 run") / HidePanel ("").
        snapshot.root.children.clear();
        let after_dismiss = snapshot_has_dismissible_overlay(&snapshot);
        assert!(!after_dismiss);
        assert_eq!(
            classify_key_event(
                KEY_CODE_ESCAPE,
                KeyModifiers::none(),
                CursorState {
                    focused: true,
                    text_len: "v2 run".len(),
                    cursor_pos: "v2 run".len(),
                    selection_len: 0,
                    has_marked_text: false,
                },
                snapshot.keyboard.mode,
                false,
                after_dismiss,
            ),
            KeyAction::ClearSearch
        );
        assert_eq!(
            classify_key_event(
                KEY_CODE_ESCAPE,
                KeyModifiers::none(),
                CursorState::default(),
                snapshot.keyboard.mode,
                true,
                after_dismiss,
            ),
            KeyAction::HidePanel
        );
    }

    #[test]
    fn parses_and_formats_global_hotkeys() {
        let opt_space = parse_hotkey("alt+space").expect("alt+space parses");
        assert_eq!(opt_space.key_code, u32::from(KEY_CODE_SPACE));
        assert_eq!(opt_space.carbon_modifiers, CARBON_OPTION_KEY);
        assert_eq!(format_hotkey_display("alt+space"), "⌥Space");

        let cmd_space = parse_hotkey("cmd+space").expect("cmd+space parses");
        assert_eq!(cmd_space.carbon_modifiers, CARBON_CMD_KEY);
        assert_eq!(format_hotkey_display("cmd+space"), "⌘Space");

        let ctrl_space = parse_hotkey("ctrl+space").expect("ctrl+space parses");
        assert_eq!(ctrl_space.carbon_modifiers, CARBON_CONTROL_KEY);
        assert_eq!(format_hotkey_display("ctrl+space"), "⌃Space");

        assert_eq!(format_hotkey_display("cmd+shift+k"), "⇧⌘K");
        let secondary = parse_hotkey("cmd+shift+v").expect("cmd+shift+v parses");
        assert_eq!(secondary.key_code, u32::from(KEY_CODE_V));
        assert_eq!(
            secondary.carbon_modifiers,
            CARBON_CMD_KEY | CARBON_SHIFT_KEY
        );
        assert_eq!(format_hotkey_display("cmd+shift+v"), "⇧⌘V");
        assert!(parse_hotkey("space").is_err());
        assert!(parse_hotkey("alt+").is_err());
        assert!(parse_hotkey("alt+unknownkey").is_err());
        assert!(parse_hotkey("").is_err());
    }

    #[test]
    fn smart_clipboard_and_alfred_mod_shortcuts_respect_ime_guard() {
        let normal = CursorState {
            focused: true,
            text_len: 4,
            cursor_pos: 4,
            selection_len: 0,
            has_marked_text: false,
        };
        let ime = CursorState {
            has_marked_text: true,
            ..normal
        };
        let cases = [
            (KEY_CODE_F, KeyModifiers::command(), "cmd+f", false),
            (KEY_CODE_D, KeyModifiers::command(), "cmd+d", false),
            (KEY_CODE_K, KeyModifiers::command(), "cmd+k", false),
            (KEY_CODE_P, KeyModifiers::command(), "cmd+p", false),
            (KEY_CODE_S, KeyModifiers::command(), "cmd+s", false),
            (KEY_CODE_Y, KeyModifiers::command(), "cmd+y", false),
            (
                KEY_CODE_C,
                KeyModifiers::command_shift(),
                "shift+cmd+c",
                false,
            ),
            (
                KEY_CODE_DELETE,
                KeyModifiers::command(),
                "cmd+backspace",
                false,
            ),
            (
                KEY_CODE_FORWARD_DELETE,
                KeyModifiers::none(),
                "delete",
                false,
            ),
            (KEY_CODE_LEFT, KeyModifiers::option(), "alt+left", false),
            (KEY_CODE_RIGHT, KeyModifiers::option(), "alt+right", false),
            (KEY_CODE_UP, KeyModifiers::option(), "alt+up", false),
            (KEY_CODE_DOWN, KeyModifiers::option(), "alt+down", false),
            (KEY_CODE_RETURN, KeyModifiers::command(), "cmd+enter", true),
            (
                KEY_CODE_KEYPAD_ENTER,
                KeyModifiers::command(),
                "cmd+enter",
                true,
            ),
            (KEY_CODE_RETURN, KeyModifiers::option(), "alt+enter", true),
            (KEY_CODE_RETURN, KeyModifiers::control(), "ctrl+enter", true),
        ];
        for (code, mods, expected_key, executable) in cases {
            let action = classify_key_event(code, mods, normal, KeyboardMode::List, false, false);
            assert_eq!(action, KeyAction::KeyPress(expected_key));
            assert_eq!(is_executable_key_action(action), executable);
            assert_eq!(
                classify_key_event(code, mods, ime, KeyboardMode::List, false, false),
                KeyAction::PassThrough,
                "IME composition must block {expected_key}"
            );
        }
        // Standard text-editing Command shortcuts remain untouched.
        for edit_key in [KEY_CODE_A, KEY_CODE_V, KEY_CODE_X, KEY_CODE_Z] {
            assert_eq!(
                classify_key_event(
                    edit_key,
                    KeyModifiers::command(),
                    normal,
                    KeyboardMode::List,
                    false,
                    false,
                ),
                KeyAction::PassThrough
            );
        }

        // ⌘L triggers native LargeType in List mode (when no selection/IME conflict),
        // and passes through during IME composition, search selection, or modal modes.
        assert_eq!(
            classify_key_event(
                KEY_CODE_L,
                KeyModifiers::command(),
                normal,
                KeyboardMode::List,
                false,
                false,
            ),
            KeyAction::LargeType
        );
        assert!(!is_executable_key_action(KeyAction::LargeType));
        assert_eq!(
            classify_key_event(
                KEY_CODE_L,
                KeyModifiers::command(),
                ime,
                KeyboardMode::List,
                false,
                false,
            ),
            KeyAction::PassThrough
        );
        assert_eq!(
            classify_key_event(
                KEY_CODE_L,
                KeyModifiers::command(),
                CursorState {
                    selection_len: 2,
                    ..normal
                },
                KeyboardMode::List,
                false,
                false,
            ),
            KeyAction::PassThrough
        );
        assert_eq!(
            classify_key_event(
                KEY_CODE_L,
                KeyModifiers::command(),
                normal,
                KeyboardMode::PermissionConfirm,
                false,
                false,
            ),
            KeyAction::PassThrough
        );

        // ⌘⌥L triggers LargeTypeRaw in List mode (when no IME/selection conflict).
        let cmd_opt = KeyModifiers {
            command: true,
            option: true,
            ..KeyModifiers::none()
        };
        assert_eq!(
            classify_key_event(
                KEY_CODE_L,
                cmd_opt,
                normal,
                KeyboardMode::List,
                false,
                false
            ),
            KeyAction::LargeTypeRaw
        );
        assert!(!is_executable_key_action(KeyAction::LargeTypeRaw));
        assert_eq!(
            classify_key_event(KEY_CODE_L, cmd_opt, ime, KeyboardMode::List, false, false),
            KeyAction::PassThrough
        );
        assert_eq!(
            classify_key_event(
                KEY_CODE_L,
                cmd_opt,
                CursorState {
                    selection_len: 2,
                    ..normal
                },
                KeyboardMode::List,
                false,
                false,
            ),
            KeyAction::PassThrough
        );
        assert_eq!(
            classify_key_event(
                KEY_CODE_L,
                cmd_opt,
                normal,
                KeyboardMode::PermissionConfirm,
                false,
                false,
            ),
            KeyAction::PassThrough
        );
    }

    #[test]
    fn extract_copy_text_prefers_calc_metric_then_selected_path_then_title() {
        let calc_snapshot = UiStateSnapshot {
            protocol_version: 1,
            sequence: 1,
            keyboard: KeyboardState::new(KeyboardMode::List, 1, 0),
            capabilities: UiCapabilities::default(),
            root: SemanticNode::new(
                "root",
                "Root",
                Component::Metric(Metric {
                    common: PrimitiveCommon::new("calc", "Calc"),
                    label: "计算器".into(),
                    value: "3,072".into(),
                    unit: None,
                    trend: None,
                }),
            ),
            execution: None,
        };
        assert_eq!(extract_copy_text(&calc_snapshot).as_deref(), Some("3,072"));

        let app_snapshot = UiStateSnapshot {
            protocol_version: 1,
            sequence: 2,
            keyboard: KeyboardState::new(KeyboardMode::List, 2, 1),
            capabilities: UiCapabilities::default(),
            root: SemanticNode::new(
                "results",
                "Results",
                Component::List(List {
                    common: PrimitiveCommon::new("results", "Results"),
                    items: vec!["Notes".into(), "Safari".into()],
                    selected_index: 1,
                    empty_label: "Empty".into(),
                }),
            )
            .with_children(vec![
                SemanticNode::new(
                    "item-0",
                    "Notes",
                    Component::ListItem(ListItem {
                        common: PrimitiveCommon::new("app:notes", "Notes"),
                        title: "Notes".into(),
                        subtitle: Some("/System/Applications/Notes.app".into()),
                        status: None,
                    }),
                ),
                SemanticNode::new(
                    "item-1",
                    "Safari",
                    Component::ListItem(ListItem {
                        common: PrimitiveCommon::new("app:safari", "Safari"),
                        title: "Safari".into(),
                        subtitle: Some("/Applications/Safari.app".into()),
                        status: None,
                    }),
                ),
            ]),
            execution: None,
        };
        assert_eq!(
            extract_copy_text(&app_snapshot).as_deref(),
            Some("/Applications/Safari.app")
        );
    }

    #[test]
    fn extract_copy_text_skips_detail_metric_and_preserves_calc_metric_and_selected_item() {
        let smart_clip_snapshot = UiStateSnapshot {
            protocol_version: 1,
            sequence: 3,
            keyboard: KeyboardState::new(KeyboardMode::List, 2, 0),
            capabilities: UiCapabilities::default(),
            root: SemanticNode::new(
                "results",
                "Clipboard",
                Component::List(List {
                    common: PrimitiveCommon::new("results", "Clipboard"),
                    items: vec!["Copied paragraph".into(), "Second entry".into()],
                    selected_index: 0,
                    empty_label: "Empty".into(),
                }),
            )
            .with_children(vec![
                SemanticNode::new(
                    "detail-metric",
                    "字符与行数统计",
                    Component::Metric(Metric {
                        common: PrimitiveCommon::new("detail-metric", "字符与行数统计"),
                        label: "统计".into(),
                        value: "16 字符 · 1 行".into(),
                        unit: None,
                        trend: None,
                    }),
                ),
                SemanticNode::new(
                    "clip-0",
                    "Copied paragraph",
                    Component::ListItem(ListItem {
                        common: PrimitiveCommon::new("clip-0", "Copied paragraph"),
                        title: "Copied paragraph".into(),
                        subtitle: Some("Notes · 2m ago".into()),
                        status: None,
                    }),
                ),
            ]),
            execution: None,
        };
        assert_eq!(
            extract_copy_text(&smart_clip_snapshot).as_deref(),
            Some("Copied paragraph"),
            "detail-metric metadata badge must not shadow selected list item text"
        );

        let calc_snapshot = UiStateSnapshot {
            protocol_version: 1,
            sequence: 4,
            keyboard: KeyboardState::new(KeyboardMode::List, 1, 0),
            capabilities: UiCapabilities::default(),
            root: SemanticNode::new(
                "results",
                "Results",
                Component::List(List {
                    common: PrimitiveCommon::new("results", "Results"),
                    items: vec!["6*7 = 42".into()],
                    selected_index: 0,
                    empty_label: "Empty".into(),
                }),
            )
            .with_children(vec![
                SemanticNode::new(
                    "meta-node",
                    "Stats",
                    Component::Metric(Metric {
                        common: PrimitiveCommon::new("detail-metric", "Stats"),
                        label: "统计".into(),
                        value: "8 字符 · 1 行".into(),
                        unit: None,
                        trend: None,
                    }),
                ),
                SemanticNode::new(
                    "calc-result",
                    "Calc",
                    Component::Metric(Metric {
                        common: PrimitiveCommon::new("calc-result", "Calc"),
                        label: "计算器".into(),
                        value: "42".into(),
                        unit: None,
                        trend: None,
                    }),
                ),
            ]),
            execution: None,
        };
        assert_eq!(
            extract_copy_text(&calc_snapshot).as_deref(),
            Some("42"),
            "calculator metric must still be returned even when a detail-metric is present"
        );
    }
}
