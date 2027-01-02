//! Pure Rust Script Filter v2 multi-modifier Enter chord normalization and
//! viewport-aware `⌘1..9` stable `item_id` resolution.
//!
//! Extracted from `shortcuts.rs` to keep keyboard arbitration modules small,
//! focused, and independently testable on all platforms.

use sparkflow_ui_protocol::{Component, KeyboardMode, SemanticNode, UiStateSnapshot};

use crate::layout::ViewportWindow;
use crate::shortcuts::{
    CARBON_CMD_KEY, CARBON_CONTROL_KEY, CARBON_OPTION_KEY, CARBON_SHIFT_KEY, KEY_CODE_0,
    KEY_CODE_1, KEY_CODE_2, KEY_CODE_3, KEY_CODE_4, KEY_CODE_5, KEY_CODE_6, KEY_CODE_7, KEY_CODE_8,
    KEY_CODE_9, KEY_CODE_A, KEY_CODE_B, KEY_CODE_C, KEY_CODE_D, KEY_CODE_E, KEY_CODE_ESCAPE,
    KEY_CODE_F, KEY_CODE_G, KEY_CODE_H, KEY_CODE_I, KEY_CODE_J, KEY_CODE_K, KEY_CODE_L, KEY_CODE_M,
    KEY_CODE_N, KEY_CODE_O, KEY_CODE_P, KEY_CODE_Q, KEY_CODE_R, KEY_CODE_RETURN, KEY_CODE_S,
    KEY_CODE_SPACE, KEY_CODE_T, KEY_CODE_TAB, KEY_CODE_U, KEY_CODE_V, KEY_CODE_W, KEY_CODE_X,
    KEY_CODE_Y, KEY_CODE_Z, KeyModifiers,
};

/// Canonical alphabetically sorted Script Filter v2 `Enter` chord string for
/// any non-empty modifier combination (excluding bare `shift`, which opens
/// Sparkflow Studio).
///
/// Modifier order strictly matches `apps/sparkflow-bar/src/plugin_merge.rs`'s
/// `normalize_modifier_key`: `alt`, `cmd`, `ctrl`, `fn`, `shift`.
#[must_use]
pub const fn enter_chord_key(mods: KeyModifiers) -> Option<&'static str> {
    match (
        mods.option,
        mods.command,
        mods.control,
        mods.fn_key,
        mods.shift,
    ) {
        // Bare Enter (no modifiers) and Shift+Enter (OpenStudio) are handled directly.
        (false, false, false, false, false) | (false, false, false, false, true) => None,

        // Single modifiers
        (true, false, false, false, false) => Some("alt+enter"),
        (false, true, false, false, false) => Some("cmd+enter"),
        (false, false, true, false, false) => Some("ctrl+enter"),
        (false, false, false, true, false) => Some("fn+enter"),

        // Two modifiers
        (true, true, false, false, false) => Some("alt+cmd+enter"),
        (true, false, true, false, false) => Some("alt+ctrl+enter"),
        (true, false, false, true, false) => Some("alt+fn+enter"),
        (true, false, false, false, true) => Some("alt+shift+enter"),
        (false, true, true, false, false) => Some("cmd+ctrl+enter"),
        (false, true, false, true, false) => Some("cmd+fn+enter"),
        (false, true, false, false, true) => Some("cmd+shift+enter"),
        (false, false, true, true, false) => Some("ctrl+fn+enter"),
        (false, false, true, false, true) => Some("ctrl+shift+enter"),
        (false, false, false, true, true) => Some("fn+shift+enter"),

        // Three modifiers
        (true, true, true, false, false) => Some("alt+cmd+ctrl+enter"),
        (true, true, false, true, false) => Some("alt+cmd+fn+enter"),
        (true, true, false, false, true) => Some("alt+cmd+shift+enter"),
        (true, false, true, true, false) => Some("alt+ctrl+fn+enter"),
        (true, false, true, false, true) => Some("alt+ctrl+shift+enter"),
        (true, false, false, true, true) => Some("alt+fn+shift+enter"),
        (false, true, true, true, false) => Some("cmd+ctrl+fn+enter"),
        (false, true, true, false, true) => Some("cmd+ctrl+shift+enter"),
        (false, true, false, true, true) => Some("cmd+fn+shift+enter"),
        (false, false, true, true, true) => Some("ctrl+fn+shift+enter"),

        // Four modifiers
        (true, true, true, true, false) => Some("alt+cmd+ctrl+fn+enter"),
        (true, true, true, false, true) => Some("alt+cmd+ctrl+shift+enter"),
        (true, true, false, true, true) => Some("alt+cmd+fn+shift+enter"),
        (true, false, true, true, true) => Some("alt+ctrl+fn+shift+enter"),
        (false, true, true, true, true) => Some("cmd+ctrl+fn+shift+enter"),

        // All five modifiers
        (true, true, true, true, true) => Some("alt+cmd+ctrl+fn+shift+enter"),
    }
}

/// Parses a `KeyAction::KeyPress` key string (`"cmd+1"` .. `"cmd+9"`) into its
/// 1-based quick-select slot (`1..=9`).
#[must_use]
pub const fn quick_select_digit_from_key(key: &str) -> Option<usize> {
    let bytes = key.as_bytes();
    if bytes.len() == 5
        && bytes[0] == b'c'
        && bytes[1] == b'm'
        && bytes[2] == b'd'
        && bytes[3] == b'+'
        && bytes[4] >= b'1'
        && bytes[4] <= b'9'
    {
        Some((bytes[4] - b'0') as usize)
    } else {
        None
    }
}

/// Outcome of resolving a `⌘1..9` quick-select key press against the currently
/// rendered scrolled viewport and snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuickSelectResolution {
    /// Smart Clipboard category filter bar is open and digit is `1..=5`: keep
    /// forwarding the raw category shortcut (`"cmd+1"` .. `"cmd+5"`).
    SmartClipboardCategory(&'static str),
    /// Resolved the exact visible row at `viewport.offset() + (digit - 1)` to
    /// its stable `item_id`.
    ExecuteItem {
        global_index: usize,
        item_id: String,
    },
    /// Digit is out of bounds for the visible slice, the snapshot is empty, or
    /// the snapshot sequence drifted since rendering: safe no-op.
    Ignore,
}

/// Returns `true` when the Smart Clipboard category filter bar (`sc-filter-*`)
/// is mounted, so `⌘1..5` selects clipboard categories rather than executing
/// result rows.
#[must_use]
pub fn snapshot_has_smart_clipboard_filter_bar(snapshot: &UiStateSnapshot) -> bool {
    node_has_filter_bar(&snapshot.root)
}

/// Returns the monochrome shortcut badge (`⌘1`..`⌘9`) to draw on a 0-based
/// visible list row, or `None` when quick-select is inactive or conflicts with
/// an active overlay (such as `⌘1..5` when the Smart Clipboard category filter
/// bar is expanded).
#[must_use]
pub fn list_row_shortcut_badge(
    snapshot: &UiStateSnapshot,
    visible_row: usize,
) -> Option<&'static str> {
    if snapshot.keyboard.mode != KeyboardMode::List {
        return None;
    }
    if visible_row < 5 && snapshot_has_smart_clipboard_filter_bar(snapshot) {
        return None;
    }
    ViewportWindow::shortcut_badge(visible_row)
}

fn node_has_filter_bar(node: &SemanticNode) -> bool {
    if node.id.starts_with("sc-filter-") {
        return true;
    }
    if matches!(
        &node.component,
        Component::Chip(chip) if chip.common.id.starts_with("sc-filter-")
    ) {
        return true;
    }
    node.children.iter().any(node_has_filter_bar)
}

/// Collects the ordered list of stable `item_id`s from `snapshot` matching
/// `apps/sparkflow-bar/src/plugin_merge.rs::collect_result_items`.
#[must_use]
pub fn collect_snapshot_item_ids(snapshot: &UiStateSnapshot) -> Vec<String> {
    fn walk(node: &SemanticNode, out: &mut Vec<String>) {
        if let Component::ListItem(item) = &node.component {
            let id = if !node.id.is_empty() {
                node.id.clone()
            } else {
                item.common.id.clone()
            };
            out.push(id);
        }
        for child in &node.children {
            walk(child, out);
        }
    }

    let mut ids = Vec::new();
    if let Some(results) = find_results_node(&snapshot.root) {
        walk(results, &mut ids);
    }
    if ids.is_empty() {
        walk(&snapshot.root, &mut ids);
    }
    ids
}

fn find_results_node(node: &SemanticNode) -> Option<&SemanticNode> {
    if node.id == "results" {
        return Some(node);
    }
    node.children.iter().find_map(find_results_node)
}

/// Resolves a `⌘1..9` keypress (`digit` in `1..=9`) against the scrolled
/// [`ViewportWindow`] and current [`UiStateSnapshot`], returning the exact
/// stable `item_id` of the visible row (or `SmartClipboardCategory` when the
/// Smart Clipboard category filter bar owns `⌘1..5`, or `Ignore` when out of
/// bounds or stale).
#[must_use]
pub fn resolve_viewport_quick_select(
    snapshot: &UiStateSnapshot,
    rendered_sequence: Option<u64>,
    viewport: ViewportWindow,
    digit: usize,
) -> QuickSelectResolution {
    if snapshot.keyboard.mode != KeyboardMode::List {
        return QuickSelectResolution::Ignore;
    }
    if !(1..=9).contains(&digit) {
        return QuickSelectResolution::Ignore;
    }

    if snapshot_has_smart_clipboard_filter_bar(snapshot)
        && let Some(cat_key) = match digit {
            1 => Some("cmd+1"),
            2 => Some("cmd+2"),
            3 => Some("cmd+3"),
            4 => Some("cmd+4"),
            5 => Some("cmd+5"),
            _ => None,
        }
    {
        return QuickSelectResolution::SmartClipboardCategory(cat_key);
    }

    if let Some(rendered_seq) = rendered_sequence
        && rendered_seq != snapshot.sequence
    {
        return QuickSelectResolution::Ignore;
    }

    let item_ids = collect_snapshot_item_ids(snapshot);
    if item_ids.is_empty() {
        return QuickSelectResolution::Ignore;
    }

    let Some(global_index) = viewport.global_index_for_shortcut(item_ids.len(), digit) else {
        return QuickSelectResolution::Ignore;
    };
    let Some(item_id) = item_ids
        .get(global_index)
        .filter(|id| !id.trim().is_empty())
    else {
        return QuickSelectResolution::Ignore;
    };

    QuickSelectResolution::ExecuteItem {
        global_index,
        item_id: item_id.clone(),
    }
}

/// Parsed macOS Carbon global hotkey specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HotkeySpec {
    pub key_code: u32,
    pub carbon_modifiers: u32,
    pub modifiers: KeyModifiers,
}

/// Parses a human-readable hotkey string such as `"alt+space"`, `"option+space"`,
/// `"cmd+space"`, `"ctrl+space"`, or `"cmd+shift+k"` into a Carbon `HotkeySpec`.
pub fn parse_hotkey(spec: &str) -> Result<HotkeySpec, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("hotkey specification must not be empty".to_owned());
    }
    let mut modifiers = KeyModifiers::none();
    let mut carbon_modifiers = 0u32;
    let mut key_code: Option<u32> = None;

    for raw_part in trimmed.split('+') {
        let token = raw_part.trim().to_ascii_lowercase();
        if token.is_empty() {
            return Err(format!("invalid empty token in hotkey '{spec}'"));
        }
        match token.as_str() {
            "alt" | "opt" | "option" | "⌥" => {
                modifiers.option = true;
                carbon_modifiers |= CARBON_OPTION_KEY;
            }
            "cmd" | "command" | "super" | "meta" | "⌘" => {
                modifiers.command = true;
                carbon_modifiers |= CARBON_CMD_KEY;
            }
            "ctrl" | "control" | "⌃" => {
                modifiers.control = true;
                carbon_modifiers |= CARBON_CONTROL_KEY;
            }
            "shift" | "⇧" => {
                modifiers.shift = true;
                carbon_modifiers |= CARBON_SHIFT_KEY;
            }
            key_token => {
                if key_code.is_some() {
                    return Err(format!("hotkey '{spec}' specifies multiple keys"));
                }
                let parsed = parse_key_token(key_token)
                    .ok_or_else(|| format!("unsupported hotkey key '{key_token}' in '{spec}'"))?;
                key_code = Some(u32::from(parsed));
            }
        }
    }

    let key_code = key_code.ok_or_else(|| format!("hotkey '{spec}' is missing a key"))?;
    if carbon_modifiers == 0 {
        return Err(format!(
            "global hotkey '{spec}' must include at least one modifier"
        ));
    }
    Ok(HotkeySpec {
        key_code,
        carbon_modifiers,
        modifiers,
    })
}

/// Formats a hotkey spec into native macOS glyph notation (e.g. `"alt+space"` -> `"⌥Space"`).
#[must_use]
pub fn format_hotkey_display(spec: &str) -> String {
    let Ok(parsed) = parse_hotkey(spec) else {
        return "⌥Space".to_owned();
    };
    let mut out = String::new();
    if parsed.modifiers.control {
        out.push('⌃');
    }
    if parsed.modifiers.option {
        out.push('⌥');
    }
    if parsed.modifiers.shift {
        out.push('⇧');
    }
    if parsed.modifiers.command {
        out.push('⌘');
    }
    out.push_str(key_code_label(parsed.key_code as u16));
    out
}

fn parse_key_token(token: &str) -> Option<u16> {
    Some(match token {
        "space" => KEY_CODE_SPACE,
        "return" | "enter" => KEY_CODE_RETURN,
        "tab" => KEY_CODE_TAB,
        "esc" | "escape" => KEY_CODE_ESCAPE,
        "a" => KEY_CODE_A,
        "b" => KEY_CODE_B,
        "c" => KEY_CODE_C,
        "d" => KEY_CODE_D,
        "e" => KEY_CODE_E,
        "f" => KEY_CODE_F,
        "g" => KEY_CODE_G,
        "h" => KEY_CODE_H,
        "i" => KEY_CODE_I,
        "j" => KEY_CODE_J,
        "k" => KEY_CODE_K,
        "l" => KEY_CODE_L,
        "m" => KEY_CODE_M,
        "n" => KEY_CODE_N,
        "o" => KEY_CODE_O,
        "p" => KEY_CODE_P,
        "q" => KEY_CODE_Q,
        "r" => KEY_CODE_R,
        "s" => KEY_CODE_S,
        "t" => KEY_CODE_T,
        "u" => KEY_CODE_U,
        "v" => KEY_CODE_V,
        "w" => KEY_CODE_W,
        "x" => KEY_CODE_X,
        "y" => KEY_CODE_Y,
        "z" => KEY_CODE_Z,
        "0" => KEY_CODE_0,
        "1" => KEY_CODE_1,
        "2" => KEY_CODE_2,
        "3" => KEY_CODE_3,
        "4" => KEY_CODE_4,
        "5" => KEY_CODE_5,
        "6" => KEY_CODE_6,
        "7" => KEY_CODE_7,
        "8" => KEY_CODE_8,
        "9" => KEY_CODE_9,
        _ => return None,
    })
}

fn key_code_label(key_code: u16) -> &'static str {
    match key_code {
        KEY_CODE_SPACE => "Space",
        KEY_CODE_RETURN => "↩",
        KEY_CODE_TAB => "⇥",
        KEY_CODE_ESCAPE => "⎋",
        KEY_CODE_A => "A",
        KEY_CODE_B => "B",
        KEY_CODE_C => "C",
        KEY_CODE_D => "D",
        KEY_CODE_E => "E",
        KEY_CODE_F => "F",
        KEY_CODE_G => "G",
        KEY_CODE_H => "H",
        KEY_CODE_I => "I",
        KEY_CODE_J => "J",
        KEY_CODE_K => "K",
        KEY_CODE_L => "L",
        KEY_CODE_M => "M",
        KEY_CODE_N => "N",
        KEY_CODE_O => "O",
        KEY_CODE_P => "P",
        KEY_CODE_Q => "Q",
        KEY_CODE_R => "R",
        KEY_CODE_S => "S",
        KEY_CODE_T => "T",
        KEY_CODE_U => "U",
        KEY_CODE_V => "V",
        KEY_CODE_W => "W",
        KEY_CODE_X => "X",
        KEY_CODE_Y => "Y",
        KEY_CODE_Z => "Z",
        KEY_CODE_0 => "0",
        KEY_CODE_1 => "1",
        KEY_CODE_2 => "2",
        KEY_CODE_3 => "3",
        KEY_CODE_4 => "4",
        KEY_CODE_5 => "5",
        KEY_CODE_6 => "6",
        KEY_CODE_7 => "7",
        KEY_CODE_8 => "8",
        KEY_CODE_9 => "9",
        _ => "?",
    }
}

#[cfg(test)]
mod tests {
    use sparkflow_ui_protocol::{
        Chip, ChipTone, KeyboardMode, KeyboardState, List, ListItem, PrimitiveCommon,
        UiCapabilities,
    };

    use super::*;
    use crate::shortcuts::{
        CursorState, KEY_CODE_C, KEY_CODE_L, KEY_CODE_RETURN, KEY_CODE_Y, KeyAction,
        classify_key_event, is_executable_key_action,
    };

    fn snapshot_with_items(sequence: u64, count: usize) -> UiStateSnapshot {
        let mut items = Vec::with_capacity(count);
        let mut list_items = Vec::with_capacity(count);
        for i in 0..count {
            let title = format!("Item {}", i + 1);
            let id = format!("wf:item-{}", i + 1);
            items.push(title.clone());
            list_items.push(SemanticNode::new(
                id.clone(),
                title.clone(),
                Component::ListItem(ListItem {
                    common: PrimitiveCommon::new(id, title.clone()),
                    title,
                    subtitle: None,
                    status: None,
                }),
            ));
        }
        let results = SemanticNode::new(
            "results",
            "Results",
            Component::List(List {
                common: PrimitiveCommon::new("results", "Results"),
                items,
                selected_index: 0,
                empty_label: String::new(),
            }),
        )
        .with_children(list_items);

        UiStateSnapshot {
            protocol_version: 1,
            sequence,
            keyboard: KeyboardState::new(KeyboardMode::List, count, 0),
            capabilities: UiCapabilities::default(),
            root: SemanticNode::new(
                "root",
                "Root",
                Component::List(List {
                    common: PrimitiveCommon::new("root", "Root"),
                    items: vec![],
                    selected_index: 0,
                    empty_label: String::new(),
                }),
            )
            .with_children(vec![results]),
            execution: None,
        }
    }

    #[test]
    fn viewport_quick_select_resolves_scrolled_visible_item_id_and_ignores_oob() {
        let snap = snapshot_with_items(42, 10);
        // Scroll viewport so offset == 3 (visible rows are indices 3..10: Item 4 .. Item 10).
        let mut viewport = ViewportWindow::new(7);
        let range = viewport.sync(10, 9);
        assert_eq!(range, 3..10);
        assert_eq!(viewport.offset(), 3);

        // Pressing ⌘1 MUST target Item #4's exact stable item_id ("wf:item-4"), NOT Item #1!
        assert_eq!(
            resolve_viewport_quick_select(&snap, Some(42), viewport, 1),
            QuickSelectResolution::ExecuteItem {
                global_index: 3,
                item_id: "wf:item-4".to_owned(),
            }
        );
        // Pressing ⌘7 targets Item #10 ("wf:item-10").
        assert_eq!(
            resolve_viewport_quick_select(&snap, Some(42), viewport, 7),
            QuickSelectResolution::ExecuteItem {
                global_index: 9,
                item_id: "wf:item-10".to_owned(),
            }
        );
        // Pressing ⌘8 / ⌘9 beyond visible rows is safely ignored.
        assert_eq!(
            resolve_viewport_quick_select(&snap, Some(42), viewport, 8),
            QuickSelectResolution::Ignore
        );
        assert_eq!(
            resolve_viewport_quick_select(&snap, Some(42), viewport, 9),
            QuickSelectResolution::Ignore
        );

        // Stale snapshot (rendered_sequence != snapshot.sequence) fails closed to Ignore.
        assert_eq!(
            resolve_viewport_quick_select(&snap, Some(41), viewport, 1),
            QuickSelectResolution::Ignore
        );

        // 5-item tail page: ⌘9 is safely ignored while ⌘5 targets Item #5.
        let tail_snap = snapshot_with_items(50, 5);
        let mut tail_vp = ViewportWindow::new(7);
        tail_vp.sync(5, 4);
        assert_eq!(
            resolve_viewport_quick_select(&tail_snap, Some(50), tail_vp, 5),
            QuickSelectResolution::ExecuteItem {
                global_index: 4,
                item_id: "wf:item-5".to_owned(),
            }
        );
        assert_eq!(
            resolve_viewport_quick_select(&tail_snap, Some(50), tail_vp, 9),
            QuickSelectResolution::Ignore
        );
    }

    #[test]
    fn smart_clipboard_filter_bar_preserves_cmd_1_to_5_category_shortcuts() {
        let mut snap = snapshot_with_items(7, 8);
        snap.root.children.push(SemanticNode::new(
            "sc-filter-all",
            "全部",
            Component::Chip(Chip {
                common: PrimitiveCommon::new("sc-filter-all", "全部"),
                text: "全部".into(),
                tone: ChipTone::Accent,
                removable: false,
            }),
        ));
        let mut vp = ViewportWindow::new(7);
        vp.sync(8, 0);

        for (digit, expected) in [
            (1, "cmd+1"),
            (2, "cmd+2"),
            (3, "cmd+3"),
            (4, "cmd+4"),
            (5, "cmd+5"),
        ] {
            assert_eq!(
                resolve_viewport_quick_select(&snap, Some(7), vp, digit),
                QuickSelectResolution::SmartClipboardCategory(expected)
            );
        }
        // ⌘6 still resolves viewport item #6 when filter bar only owns ⌘1..5.
        assert_eq!(
            resolve_viewport_quick_select(&snap, Some(7), vp, 6),
            QuickSelectResolution::ExecuteItem {
                global_index: 5,
                item_id: "wf:item-6".to_owned(),
            }
        );
    }

    #[test]
    fn list_row_badges_suppress_cmd_1_to_5_when_smart_clipboard_filter_bar_visible() {
        let plain = snapshot_with_items(1, 9);
        assert_eq!(list_row_shortcut_badge(&plain, 0), Some("⌘1"));
        assert_eq!(list_row_shortcut_badge(&plain, 4), Some("⌘5"));
        assert_eq!(list_row_shortcut_badge(&plain, 5), Some("⌘6"));
        assert_eq!(list_row_shortcut_badge(&plain, 8), Some("⌘9"));

        let mut filtered = snapshot_with_items(2, 9);
        filtered.root.children.push(SemanticNode::new(
            "sc-filter-all",
            "全部",
            Component::Chip(Chip {
                common: PrimitiveCommon::new("sc-filter-all", "全部"),
                text: "全部".into(),
                tone: ChipTone::Accent,
                removable: false,
            }),
        ));
        for row in 0..5 {
            assert_eq!(
                list_row_shortcut_badge(&filtered, row),
                None,
                "row {row} must hide ⌘1..5 badge when filter bar owns category shortcuts"
            );
        }
        assert_eq!(list_row_shortcut_badge(&filtered, 5), Some("⌘6"));
        assert_eq!(list_row_shortcut_badge(&filtered, 6), Some("⌘7"));
        assert_eq!(list_row_shortcut_badge(&filtered, 8), Some("⌘9"));

        let mut confirm = snapshot_with_items(3, 9);
        confirm.keyboard = KeyboardState::permission_confirm(4);
        for row in 0..9 {
            assert_eq!(list_row_shortcut_badge(&confirm, row), None);
        }
    }

    #[test]
    fn viewport_quick_select_returns_ignore_outside_list_mode() {
        let mut popover_snap = snapshot_with_items(11, 5);
        popover_snap.keyboard.mode = KeyboardMode::PopoverForm;
        let mut vp = ViewportWindow::new(7);
        vp.sync(5, 0);

        for digit in 1..=9 {
            assert_eq!(
                resolve_viewport_quick_select(&popover_snap, Some(11), vp, digit),
                QuickSelectResolution::Ignore,
                "⌘{digit} must be ignored in PopoverForm mode"
            );
        }

        let mut confirm_snap = snapshot_with_items(12, 5);
        confirm_snap.keyboard = KeyboardState::permission_confirm(4);
        confirm_snap.root.children.push(SemanticNode::new(
            "sc-filter-all",
            "全部",
            Component::Chip(Chip {
                common: PrimitiveCommon::new("sc-filter-all", "全部"),
                text: "全部".into(),
                tone: ChipTone::Accent,
                removable: false,
            }),
        ));
        for digit in 1..=9 {
            assert_eq!(
                resolve_viewport_quick_select(&confirm_snap, Some(12), vp, digit),
                QuickSelectResolution::Ignore,
                "⌘{digit} must be ignored in PermissionConfirm mode"
            );
        }
    }

    #[test]
    fn script_filter_v2_fn_and_multi_modifier_chords_route_canonically() {
        let cursor = CursorState {
            focused: true,
            text_len: 5,
            cursor_pos: 5,
            selection_len: 0,
            has_marked_text: false,
        };
        let cases = [
            (KeyModifiers::function(), "fn+enter"),
            (
                KeyModifiers {
                    command: true,
                    option: true,
                    ..KeyModifiers::none()
                },
                "alt+cmd+enter",
            ),
            (
                KeyModifiers {
                    command: true,
                    shift: true,
                    ..KeyModifiers::none()
                },
                "cmd+shift+enter",
            ),
            (
                KeyModifiers {
                    fn_key: true,
                    shift: true,
                    ..KeyModifiers::none()
                },
                "fn+shift+enter",
            ),
            (
                KeyModifiers {
                    control: true,
                    fn_key: true,
                    shift: true,
                    ..KeyModifiers::none()
                },
                "ctrl+fn+shift+enter",
            ),
        ];
        for (mods, expected) in cases {
            let action = classify_key_event(
                KEY_CODE_RETURN,
                mods,
                cursor,
                KeyboardMode::List,
                false,
                false,
            );
            assert_eq!(action, KeyAction::KeyPress(expected));
            assert!(is_executable_key_action(action));
        }

        // ⌘L -> Large Type, ⌘Y -> Quick Look, ⌘C (no selection) -> cmd+c, ⌘C (selected) -> PassThrough.
        assert_eq!(
            classify_key_event(
                KEY_CODE_L,
                KeyModifiers::command(),
                cursor,
                KeyboardMode::List,
                false,
                false,
            ),
            KeyAction::KeyPress("cmd+l")
        );
        assert_eq!(
            classify_key_event(
                KEY_CODE_Y,
                KeyModifiers::command(),
                cursor,
                KeyboardMode::List,
                false,
                false,
            ),
            KeyAction::KeyPress("cmd+y")
        );
        assert_eq!(
            classify_key_event(
                KEY_CODE_C,
                KeyModifiers::command(),
                cursor,
                KeyboardMode::List,
                false,
                false,
            ),
            KeyAction::KeyPress("cmd+c")
        );
        assert_eq!(
            classify_key_event(
                KEY_CODE_C,
                KeyModifiers::command(),
                CursorState {
                    selection_len: 2,
                    ..cursor
                },
                KeyboardMode::List,
                false,
                false,
            ),
            KeyAction::PassThrough
        );
    }
}
