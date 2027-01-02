//! Pure Rust `FlagsChanged` real-time modifier hold-to-preview state machine
//! and dynamic subtitle / footer resolution (Alfred 6 hold-to-preview micro-interaction).
//!
//! All decision logic is platform-independent so macOS and non-macOS CI verify
//! every modifier mask transition, IME guard, subtitle override, and Smart
//! Clipboard / Snippets footer override deterministically.

use sparkflow_ui_protocol::{Component, KeyboardMode, SemanticNode, UiStateSnapshot};

use crate::icons::extract_candidate_path;
use crate::presentation::effective_search_query;
use crate::shortcuts::KeyModifiers;
use crate::smart_controls::{CALENDAR_NODE_ID, SEARCH_ROW_CONTROL_IDS};

/// Subtitle shown while holding `⌘` on a local application, file, or directory.
pub const MOD_SUBTITLE_CMD_REVEAL: &str = "在访达中显示 (⌘↩)";
/// Subtitle shown while holding `⌥` on a calculator result row.
pub const MOD_SUBTITLE_ALT_CALC_PASTE: &str = "直接粘贴计算结果到前序应用 (⌥↩)";
/// Subtitle shown while holding `⌥` on an ordinary result row.
pub const MOD_SUBTITLE_ALT_FINDER_SEARCH: &str = "在访达中搜索 (⌥↩)";
/// Subtitle shown while holding `⌃` on any list row.
pub const MOD_SUBTITLE_CTRL_WEB_SEARCH: &str = "强制使用默认搜索引擎搜索 (⌃↩)";
/// Footer hint shown while holding `⌘` in Smart Clipboard / Snippets DualPane mode.
pub const MOD_FOOTER_CMD_CLIPBOARD_SNIPPETS: &str = "⌘S 存为片段 · ⌘C 仅复制";

// Canonical 5-bit modifier bitmask constants (`alt`, `cmd`, `ctrl`, `fn`, `shift`).
pub const MOD_MASK_NONE: u8 = 0;
pub const MOD_MASK_CMD: u8 = 1 << 0;
pub const MOD_MASK_OPT: u8 = 1 << 1;
pub const MOD_MASK_CTRL: u8 = 1 << 2;
pub const MOD_MASK_SHIFT: u8 = 1 << 3;
pub const MOD_MASK_FN: u8 = 1 << 4;

/// Converts [`KeyModifiers`] into a compact 5-bit mask for O(1) change detection.
#[must_use]
pub const fn modifiers_to_mask(mods: KeyModifiers) -> u8 {
    let mut mask = MOD_MASK_NONE;
    if mods.command {
        mask |= MOD_MASK_CMD;
    }
    if mods.option {
        mask |= MOD_MASK_OPT;
    }
    if mods.control {
        mask |= MOD_MASK_CTRL;
    }
    if mods.shift {
        mask |= MOD_MASK_SHIFT;
    }
    if mods.fn_key {
        mask |= MOD_MASK_FN;
    }
    mask
}

/// Reconstructs [`KeyModifiers`] from a 5-bit modifier mask.
#[must_use]
pub const fn mask_to_modifiers(mask: u8) -> KeyModifiers {
    KeyModifiers {
        command: (mask & MOD_MASK_CMD) != 0,
        option: (mask & MOD_MASK_OPT) != 0,
        control: (mask & MOD_MASK_CTRL) != 0,
        shift: (mask & MOD_MASK_SHIFT) != 0,
        fn_key: (mask & MOD_MASK_FN) != 0,
    }
}

/// Stateful tracker for live `FlagsChanged` modifier updates that enforces the
/// CJK IME `hasMarkedText` guard and suppresses redundant repaints when the
/// effective modifier mask has not changed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ModifierPreviewState {
    active_mask: u8,
}

impl ModifierPreviewState {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            active_mask: MOD_MASK_NONE,
        }
    }

    #[must_use]
    pub const fn active_mask(self) -> u8 {
        self.active_mask
    }

    #[must_use]
    pub const fn active_modifiers(self) -> KeyModifiers {
        mask_to_modifiers(self.active_mask)
    }

    /// Processes a live `FlagsChanged` modifier update.
    ///
    /// Returns `true` when the held modifier state changed and a lightweight
    /// visual repaint should be triggered.
    ///
    /// Strictly protects IME composition: when `has_marked_text` is `true`,
    /// never triggers a preview update (and clears any previously held mask so
    /// stale hints never linger during composition).
    pub fn on_flags_changed(&mut self, modifiers: KeyModifiers, has_marked_text: bool) -> bool {
        if has_marked_text {
            let had_active = self.active_mask != MOD_MASK_NONE;
            self.active_mask = MOD_MASK_NONE;
            return had_active;
        }
        let next_mask = modifiers_to_mask(modifiers);
        if next_mask == self.active_mask {
            return false;
        }
        self.active_mask = next_mask;
        true
    }

    /// Clears any active modifier preview state (for example on panel hide or
    /// key-window resignation). Returns `true` if a non-empty mask was cleared.
    pub fn reset(&mut self) -> bool {
        if self.active_mask == MOD_MASK_NONE {
            return false;
        }
        self.active_mask = MOD_MASK_NONE;
        true
    }
}

/// Returns whether a list row represents a local application, file, or
/// directory eligible for `⌘↩` ("在访达中显示").
#[must_use]
pub fn is_local_path_item(item_id: Option<&str>, subtitle: Option<&str>) -> bool {
    if extract_candidate_path(item_id, subtitle).is_some() {
        return true;
    }
    item_id.is_some_and(|id| {
        let lower = id.to_ascii_lowercase();
        lower.starts_with("app:")
            || lower.starts_with("file:")
            || lower.starts_with("path:")
            || lower.starts_with("dir:")
    })
}

/// Returns whether `snapshot` represents Smart Clipboard or Snippets DualPane
/// mode.
#[must_use]
pub fn is_clipboard_or_snippets_snapshot(snapshot: &UiStateSnapshot) -> bool {
    let trimmed = effective_search_query(snapshot).trim().to_ascii_lowercase();
    if trimmed == "cb"
        || trimmed.starts_with("cb ")
        || trimmed == "sn"
        || trimmed.starts_with("sn ")
        || trimmed == "clipboard"
        || trimmed.starts_with("clipboard ")
        || trimmed == "snip"
        || trimmed.starts_with("snip ")
    {
        return true;
    }
    node_is_clipboard_or_snippets(&snapshot.root)
}

fn node_is_clipboard_or_snippets(node: &SemanticNode) -> bool {
    let id = node.id.as_str();
    if id == CALENDAR_NODE_ID
        || SEARCH_ROW_CONTROL_IDS.contains(&id)
        || id.starts_with("sc-btn-")
        || id.starts_with("sc-filter-")
        || id.starts_with("sc-date-")
        || id.starts_with("sc-semantic-")
        || id.starts_with("clipboard:")
        || id.starts_with("sc:")
        || id.starts_with("snippet:")
    {
        return true;
    }
    match &node.component {
        Component::Button(button)
            if SEARCH_ROW_CONTROL_IDS.contains(&button.common.id.as_str())
                || button.common.id.starts_with("sc-btn-") =>
        {
            return true;
        }
        Component::ListItem(item) => {
            let item_id = item.common.id.as_str();
            if item_id.starts_with("clipboard:")
                || item_id.starts_with("sc:")
                || item_id.starts_with("snippet:")
            {
                return true;
            }
            if item
                .status
                .as_deref()
                .is_some_and(|s| s.to_ascii_lowercase().starts_with("snippet:"))
            {
                return true;
            }
        }
        _ => {}
    }
    node.children.iter().any(node_is_clipboard_or_snippets)
}

/// Computes the real-time dynamic subtitle override for the currently selected
/// row when the user holds `⌘`, `⌥`, or `⌃` in `CompactList` / `DualPane`.
///
/// Returns `None` when no override applies so the caller instantaneously
/// restores the original subtitle with zero flicker.
#[must_use]
pub fn resolve_held_modifier_subtitle(
    modifiers: KeyModifiers,
    mode: KeyboardMode,
    item_id: Option<&str>,
    original_subtitle: Option<&str>,
    is_calculator: bool,
) -> Option<&'static str> {
    if mode != KeyboardMode::List {
        return None;
    }

    // Holding ⌘ (without ⌥/⌃): reveal local app/file/directory in Finder.
    if modifiers.command && !modifiers.option && !modifiers.control {
        if is_local_path_item(item_id, original_subtitle) {
            return Some(MOD_SUBTITLE_CMD_REVEAL);
        }
        return None;
    }

    // Holding ⌥ (without ⌘/⌃): direct paste for calculator, Finder search otherwise.
    if modifiers.option && !modifiers.command && !modifiers.control {
        return if is_calculator {
            Some(MOD_SUBTITLE_ALT_CALC_PASTE)
        } else {
            Some(MOD_SUBTITLE_ALT_FINDER_SEARCH)
        };
    }

    // Holding ⌃ (without ⌘/⌥): force default web search engine.
    if modifiers.control && !modifiers.command && !modifiers.option {
        return Some(MOD_SUBTITLE_CTRL_WEB_SEARCH);
    }

    None
}

/// Computes the real-time dynamic footer override in Smart Clipboard / Snippets
/// DualPane mode when the user holds `⌘`.
///
/// Returns `None` when released or outside Smart Clipboard / Snippets mode so
/// the normal keyboard hint renders untouched.
#[must_use]
pub fn resolve_held_modifier_footer(
    modifiers: KeyModifiers,
    snapshot: &UiStateSnapshot,
) -> Option<&'static str> {
    if snapshot.keyboard.mode != KeyboardMode::List {
        return None;
    }
    if modifiers.command
        && !modifiers.option
        && !modifiers.control
        && is_clipboard_or_snippets_snapshot(snapshot)
    {
        return Some(MOD_FOOTER_CMD_CLIPBOARD_SNIPPETS);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use sparkflow_ui_protocol::{
        Button, ButtonKind, KeyboardState, List, ListItem, PrimitiveCommon, SearchField,
        UiCapabilities,
    };

    fn make_snapshot(
        query: &str,
        items: &[(&str, &str)],
        extra: Vec<SemanticNode>,
    ) -> UiStateSnapshot {
        let mut children = vec![
            SemanticNode::new(
                "query",
                "搜索",
                Component::SearchField(SearchField {
                    common: PrimitiveCommon::new("query", "搜索"),
                    placeholder: "搜索".into(),
                    query: query.into(),
                    shortcut: None,
                }),
            ),
            SemanticNode::new(
                "results",
                "结果",
                Component::List(List {
                    common: PrimitiveCommon::new("results", "结果"),
                    items: items.iter().map(|(_, title)| (*title).to_owned()).collect(),
                    selected_index: 0,
                    empty_label: String::new(),
                }),
            )
            .with_children(
                items
                    .iter()
                    .map(|(id, title)| {
                        SemanticNode::new(
                            *id,
                            *title,
                            Component::ListItem(ListItem {
                                common: PrimitiveCommon::new(*id, *title),
                                title: (*title).to_owned(),
                                subtitle: None,
                                status: None,
                            }),
                        )
                    })
                    .collect(),
            ),
        ];
        children.extend(extra);
        let mut keyboard = KeyboardState::new(KeyboardMode::List, items.len(), 0);
        keyboard.search_query = query.into();
        UiStateSnapshot {
            protocol_version: 1,
            sequence: 1,
            keyboard,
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
            .with_children(children),
            execution: None,
        }
    }

    #[test]
    fn modifier_state_machine_deduplicates_tracks_all_5_bits_and_guards_ime() {
        let mut state = ModifierPreviewState::new();
        assert_eq!(state.active_mask(), MOD_MASK_NONE);

        // No-op when still none.
        assert!(!state.on_flags_changed(KeyModifiers::none(), false));

        // Pressing ⌘ triggers update; repeating ⌘ does not trigger redundant repaint.
        assert!(state.on_flags_changed(KeyModifiers::command(), false));
        assert_eq!(state.active_mask(), MOD_MASK_CMD);
        assert!(!state.on_flags_changed(KeyModifiers::command(), false));

        // Combining ⌘ + ⌥ + ⌃ + ⇧ + fn tracks full 5-bit mask round-trip.
        let all_five = KeyModifiers {
            command: true,
            option: true,
            control: true,
            shift: true,
            fn_key: true,
        };
        assert!(state.on_flags_changed(all_five, false));
        assert_eq!(
            state.active_mask(),
            MOD_MASK_CMD | MOD_MASK_OPT | MOD_MASK_CTRL | MOD_MASK_SHIFT | MOD_MASK_FN
        );
        assert_eq!(state.active_modifiers(), all_five);

        // Entering IME composition clears active mask and ignores subsequent flags.
        assert!(state.on_flags_changed(KeyModifiers::command(), true));
        assert_eq!(state.active_mask(), MOD_MASK_NONE);
        assert!(!state.on_flags_changed(KeyModifiers::option(), true));
        assert_eq!(state.active_mask(), MOD_MASK_NONE);

        // Releasing after holding restores to none cleanly.
        assert!(state.on_flags_changed(KeyModifiers::control(), false));
        assert!(state.on_flags_changed(KeyModifiers::none(), false));
        assert_eq!(state.active_mask(), MOD_MASK_NONE);
        assert!(!state.reset());
    }

    #[test]
    fn held_modifier_subtitles_match_alfred6_spec_and_restore_on_release() {
        // ⌘ on local app / file / directory -> "在访达中显示 (⌘↩)"
        assert_eq!(
            resolve_held_modifier_subtitle(
                KeyModifiers::command(),
                KeyboardMode::List,
                Some("app:/Applications/Safari.app"),
                Some("/Applications/Safari.app"),
                false,
            ),
            Some(MOD_SUBTITLE_CMD_REVEAL)
        );
        assert_eq!(
            resolve_held_modifier_subtitle(
                KeyModifiers::command(),
                KeyboardMode::List,
                Some("file:/Users/dev/notes.md"),
                Some("/Users/dev/notes.md"),
                false,
            ),
            Some(MOD_SUBTITLE_CMD_REVEAL)
        );
        // ⌘ on non-local item (e.g. web search or calculator) -> None (keep original).
        assert_eq!(
            resolve_held_modifier_subtitle(
                KeyModifiers::command(),
                KeyboardMode::List,
                Some("web:google"),
                Some("https://google.com"),
                false,
            ),
            None
        );

        // ⌥ on calculator -> direct paste; on ordinary item -> Finder search.
        assert_eq!(
            resolve_held_modifier_subtitle(
                KeyModifiers::option(),
                KeyboardMode::List,
                Some("calc:3072"),
                Some("按 Enter 复制结果 · 表达式 128*24"),
                true,
            ),
            Some(MOD_SUBTITLE_ALT_CALC_PASTE)
        );
        assert_eq!(
            resolve_held_modifier_subtitle(
                KeyModifiers::option(),
                KeyboardMode::List,
                Some("app:/Applications/Safari.app"),
                Some("/Applications/Safari.app"),
                false,
            ),
            Some(MOD_SUBTITLE_ALT_FINDER_SEARCH)
        );

        // ⌃ -> force default search engine.
        assert_eq!(
            resolve_held_modifier_subtitle(
                KeyModifiers::control(),
                KeyboardMode::List,
                Some("app:/Applications/Safari.app"),
                Some("/Applications/Safari.app"),
                false,
            ),
            Some(MOD_SUBTITLE_CTRL_WEB_SEARCH)
        );

        // Release -> None (instant restore).
        assert_eq!(
            resolve_held_modifier_subtitle(
                KeyModifiers::none(),
                KeyboardMode::List,
                Some("app:/Applications/Safari.app"),
                Some("/Applications/Safari.app"),
                false,
            ),
            None
        );

        // Modal modes (PermissionConfirm / PopoverForm) do not override subtitles.
        assert_eq!(
            resolve_held_modifier_subtitle(
                KeyModifiers::control(),
                KeyboardMode::PermissionConfirm,
                Some("sys:empty_trash"),
                Some("清空废纸篓"),
                false,
            ),
            None
        );
    }

    #[test]
    fn held_cmd_overrides_footer_only_in_smart_clipboard_and_snippets_mode() {
        let sc_snap = make_snapshot(
            "",
            &[("sc:rec-1", "Hello")],
            vec![SemanticNode::new(
                "sc-btn-filter",
                "筛选",
                Component::Button(Button {
                    common: PrimitiveCommon::new("sc-btn-filter", "筛选"),
                    label: "筛选".into(),
                    action: "sc:toggle:filter".into(),
                    kind: ButtonKind::Secondary,
                    disabled: false,
                }),
            )],
        );
        assert_eq!(
            resolve_held_modifier_footer(KeyModifiers::command(), &sc_snap),
            Some(MOD_FOOTER_CMD_CLIPBOARD_SNIPPETS)
        );
        assert_eq!(
            resolve_held_modifier_footer(KeyModifiers::none(), &sc_snap),
            None
        );
        assert_eq!(
            resolve_held_modifier_footer(KeyModifiers::option(), &sc_snap),
            None
        );

        let snippet_snap =
            make_snapshot("sn email", &[("snippet:email", "Email signature")], vec![]);
        assert_eq!(
            resolve_held_modifier_footer(KeyModifiers::command(), &snippet_snap),
            Some(MOD_FOOTER_CMD_CLIPBOARD_SNIPPETS)
        );

        let normal_snap = make_snapshot(
            "safari",
            &[("app:/Applications/Safari.app", "Safari")],
            vec![],
        );
        assert_eq!(
            resolve_held_modifier_footer(KeyModifiers::command(), &normal_snap),
            None
        );
    }
}
