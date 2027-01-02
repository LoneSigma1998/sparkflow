use super::*;
use std::collections::BTreeSet;

#[test]
fn alt_1_to_9_quick_select_and_ctrl_1_to_5_categories_stay_distinct() {
    let ctx = WindowsKeyContext::list(false, SearchInputCursor::at_end(3));
    assert_eq!(
        map_windows_key(vk::KEY_N, KeyModifiers::ctrl(), ctx),
        WindowsKeyCommand::MoveDown
    );
    // Ctrl+P preserves `ctrl+p` in normal List mode for plugin QuickLook + Core fallback.
    let ctrl_p = map_windows_key(vk::KEY_P, KeyModifiers::ctrl(), ctx);
    assert_eq!(ctrl_p, WindowsKeyCommand::ToggleQuickLook);
    assert_eq!(ctrl_p.protocol_key().as_deref(), Some("ctrl+p"));

    for slot in 1..=9_u8 {
        let key = vk::KEY_1 + u32::from(slot - 1);
        let numpad = vk::NUMPAD_1 + u32::from(slot - 1);
        assert_eq!(
            map_windows_key(key, KeyModifiers::alt(), ctx),
            WindowsKeyCommand::QuickSelect { slot }
        );
        assert_eq!(
            map_windows_key(numpad, KeyModifiers::alt(), ctx),
            WindowsKeyCommand::QuickSelect { slot }
        );

        // Ctrl+1..5 MUST preserve `ctrl+1`..`ctrl+5` for Smart Clipboard category tabs!
        if slot <= 5 {
            let cat = map_windows_key(key, KeyModifiers::ctrl(), ctx);
            assert_eq!(cat, WindowsKeyCommand::SelectCategory { slot });
            assert_eq!(
                cat.protocol_key().as_deref(),
                Some(format!("ctrl+{slot}").as_str())
            );
            assert_eq!(
                map_windows_key(numpad, KeyModifiers::ctrl(), ctx),
                WindowsKeyCommand::SelectCategory { slot }
            );
        } else {
            assert_eq!(
                map_windows_key(key, KeyModifiers::ctrl(), ctx),
                WindowsKeyCommand::Ignored
            );
        }

        // AltGr must never hijack quick-select or category digits.
        assert_eq!(
            map_windows_key(key, KeyModifiers::alt_gr(), ctx),
            WindowsKeyCommand::Ignored
        );
    }
}

#[test]
fn script_filter_v2_ctrl_l_ctrl_y_ctrl_c_and_multi_modifier_enter_chords() {
    let empty_sel = WindowsKeyContext::list(false, SearchInputCursor::at_end(4));
    let with_sel = WindowsKeyContext::list(false, SearchInputCursor::at_end(4).with_selection());

    // Ctrl+L -> Large Type ("ctrl+l")
    let largetype = map_windows_key(vk::KEY_L, KeyModifiers::ctrl(), empty_sel);
    assert_eq!(largetype, WindowsKeyCommand::ShowLargeType);
    assert_eq!(largetype.protocol_key().as_deref(), Some("ctrl+l"));

    // Ctrl+Y -> QuickLook ("ctrl+y")
    let quicklook_y = map_windows_key(vk::KEY_Y, KeyModifiers::ctrl(), empty_sel);
    assert_eq!(quicklook_y, WindowsKeyCommand::QuickLook);
    assert_eq!(quicklook_y.protocol_key().as_deref(), Some("ctrl+y"));

    // Ctrl+C with NO edit selection -> "ctrl+c"; WITH edit selection -> native Copy pass-through!
    let copy = map_windows_key(vk::KEY_C, KeyModifiers::ctrl(), empty_sel);
    assert_eq!(copy, WindowsKeyCommand::CopySelectedResult);
    assert_eq!(copy.protocol_key().as_deref(), Some("ctrl+c"));
    assert_eq!(
        map_windows_key(vk::KEY_C, KeyModifiers::ctrl(), with_sel),
        WindowsKeyCommand::PassThroughToEdit
    );

    // Multi-modifier Enter chords route canonically sorted (alt, ctrl, shift).
    let enter_cases = [
        (
            KeyModifiers::alt(),
            ExecutionModifier::Alt,
            "alt",
            "alt+enter",
        ),
        (
            KeyModifiers::ctrl(),
            ExecutionModifier::Ctrl,
            "ctrl",
            "ctrl+enter",
        ),
        (
            KeyModifiers::ctrl_alt(),
            ExecutionModifier::AltCtrl,
            "alt+ctrl",
            "alt+ctrl+enter",
        ),
        (
            KeyModifiers::alt_shift(),
            ExecutionModifier::AltShift,
            "alt+shift",
            "alt+shift+enter",
        ),
        (
            KeyModifiers::ctrl_shift(),
            ExecutionModifier::CtrlShift,
            "ctrl+shift",
            "ctrl+shift+enter",
        ),
        (
            KeyModifiers::ctrl_alt_shift(),
            ExecutionModifier::AltCtrlShift,
            "alt+ctrl+shift",
            "alt+ctrl+shift+enter",
        ),
    ];

    for (mods, expected_mod, alfred_key, protocol) in enter_cases {
        let cmd = map_windows_key(vk::RETURN, mods, empty_sel);
        assert_eq!(
            cmd,
            WindowsKeyCommand::ExecuteWithModifier {
                modifier: expected_mod
            }
        );
        assert_eq!(expected_mod.alfred_mod_key(), alfred_key);
        assert_eq!(cmd.protocol_key().as_deref(), Some(protocol));
    }

    // Shift+Enter alone still opens Studio.
    let studio = map_windows_key(vk::RETURN, KeyModifiers::shift(), empty_sel);
    assert_eq!(studio, WindowsKeyCommand::OpenStudio);
    assert_eq!(studio.protocol_key().as_deref(), Some("shift+enter"));

    // Windows AltGr (VK_LCONTROL + VK_RMENU) is preserved and never hijacks Enter or arrows.
    for key in [vk::LEFT, vk::RIGHT, vk::UP, vk::DOWN, vk::RETURN] {
        assert_eq!(
            map_windows_key(key, KeyModifiers::alt_gr(), empty_sel),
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

    let selected = WindowsKeyContext::list(false, SearchInputCursor::at_end(5).with_selection());
    assert_eq!(
        map_windows_key(vk::RIGHT, KeyModifiers::none(), selected),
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
            assert!(!seen.contains("Alt+1–9"));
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
            vk::KEY_Y,
            KeyModifiers::ctrl(),
            WindowsKeyCommand::QuickLook,
            "ctrl+y",
        ),
        (
            vk::KEY_L,
            KeyModifiers::ctrl(),
            WindowsKeyCommand::ShowLargeType,
            "ctrl+l",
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
        assert_eq!(
            map_windows_key(key, mods, ime_cb),
            WindowsKeyCommand::PassThroughToEdit
        );
    }

    let mid_edit = WindowsKeyContext::smart_clipboard(false, SearchInputCursor::at(5, 2));
    assert_eq!(
        map_windows_key(vk::DELETE, KeyModifiers::none(), mid_edit),
        WindowsKeyCommand::PassThroughToEdit
    );
}

#[test]
fn progressive_escape_dismisses_smart_clipboard_and_largetype_overlays_first() {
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

    let overlay_empty = WindowsKeyContext::smart_clipboard(false, SearchInputCursor::empty())
        .with_dismissible_overlay(true);
    assert_eq!(
        map_windows_key(vk::ESCAPE, KeyModifiers::none(), overlay_empty),
        WindowsKeyCommand::ReturnToList
    );

    let non_empty = WindowsKeyContext::list(false, SearchInputCursor::at_end(6))
        .with_dismissible_overlay(false);
    assert_eq!(
        map_windows_key(vk::ESCAPE, KeyModifiers::none(), non_empty),
        WindowsKeyCommand::ClearSearchQuery
    );

    let empty =
        WindowsKeyContext::list(false, SearchInputCursor::empty()).with_dismissible_overlay(false);
    assert_eq!(
        map_windows_key(vk::ESCAPE, KeyModifiers::none(), empty),
        WindowsKeyCommand::HideAndRestoreFocus
    );
}
