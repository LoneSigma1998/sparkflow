use super::*;
use crate::layout::{LayoutInput, PlainSurfaceLayout};
use sparkflow_ui_protocol::{
    ActionCard, Button, Chip, ChipTone, CodeBlock, ColorToken, Component, KeyboardMode,
    KeyboardState, List, ListItem, MediaPreview, PrimitiveCommon, RiskLevel, SearchField,
    SemanticNode, UiCapabilities, UiStateSnapshot,
};

#[test]
fn plan_uses_component_search_id_and_clip() {
    let root = SemanticNode::new(
        "query",
        "Search",
        Component::SearchField(SearchField {
            common: PrimitiveCommon::new("query", "Search"),
            placeholder: "Find".into(),
            query: "abc".into(),
            shortcut: Some("Ctrl+K".into()),
        }),
    );
    let snapshot = UiStateSnapshot {
        protocol_version: 1,
        sequence: 7,
        keyboard: KeyboardState::new(KeyboardMode::List, 1, 0),
        capabilities: UiCapabilities::default(),
        root,
        execution: None,
    };
    let layout = PlainSurfaceLayout::compute(LayoutInput::default()).expect("layout");
    let plan = compile_render_plan(&snapshot, &layout).expect("plan");
    assert!(
        plan.commands
            .iter()
            .any(|command| matches!(command, D2dDrawCommand::Clip { .. }))
    );
    assert!(plan.native_controls.iter().any(|control| control.focused));
    assert!(plan.surface_tokens.all_checks_passed());
    assert!(!plan.keyboard_hints.is_empty());
}

#[test]
fn render_plan_scrolls_long_list_to_seven_rows_with_alt_badges() {
    let items = (0..18).map(|i| format!("Workflow {i}")).collect::<Vec<_>>();
    let list = SemanticNode::new(
        "list",
        "Results",
        Component::List(List {
            common: PrimitiveCommon::new("list", "Results"),
            items,
            selected_index: 11,
            empty_label: "None".into(),
        }),
    );
    let root = SemanticNode::new(
        "query",
        "Search",
        Component::SearchField(SearchField {
            common: PrimitiveCommon::new("query", "Search"),
            placeholder: "搜索应用、文件、命令或工作流".into(),
            query: String::new(),
            shortcut: None,
        }),
    )
    .with_children(vec![list]);
    let snapshot = UiStateSnapshot {
        protocol_version: 1,
        sequence: 12,
        keyboard: KeyboardState::new(KeyboardMode::List, 18, 11),
        capabilities: UiCapabilities::default(),
        root,
        execution: None,
    };
    let layout = PlainSurfaceLayout::compute(LayoutInput {
        row_count: 10,
        ..LayoutInput::default()
    })
    .expect("layout");
    let plan = compile_render_plan(&snapshot, &layout).expect("plan");
    let viewport = plan.viewport.expect("viewport populated");
    assert_eq!(viewport.visible_count, DEFAULT_MAX_VISIBLE_ROWS);
    assert_eq!(viewport.visible_range(), 5..12);
    assert_eq!(plan.shortcut_badges.len(), DEFAULT_MAX_VISIBLE_ROWS);
    assert_eq!(plan.shortcut_badges[0].label, "Alt+1");
    assert_eq!(plan.shortcut_badges[0].item_index, 5);
    assert_eq!(plan.shortcut_badges[6].label, "Alt+7");
    assert_eq!(plan.shortcut_badges[6].item_index, 11);
    assert!(plan.shortcut_badges[6].selected);

    let placeholder_cmd = plan.commands.iter().find_map(|cmd| match cmd {
        D2dDrawCommand::DrawText { text, style, .. } if text == "搜索应用、文件、命令或工作流" => {
            Some(style.color)
        }
        _ => None,
    });
    assert_eq!(
        placeholder_cmd,
        Some(plan.surface_tokens.search_placeholder)
    );
}

#[test]
fn high_contrast_tokens_prevent_light_gray_on_white_under_dark_mode_bleed() {
    let mut capabilities = UiCapabilities::default();
    capabilities.theme.colors.surface = ColorToken::new("#FFFFFF");
    capabilities.theme.colors.surface_subtle = ColorToken::new("#F5F7FA");
    capabilities.theme.colors.text_muted = ColorToken::new("#D4D4D8");

    let primary = SemanticNode::new(
        "allow",
        "Allow",
        Component::Button(Button {
            common: PrimitiveCommon::new("allow", "Allow"),
            label: "Allow".into(),
            action: "allow".into(),
            kind: ButtonKind::Primary,
            disabled: false,
        }),
    );
    let secondary = SemanticNode::new(
        "cancel",
        "Cancel",
        Component::Button(Button {
            common: PrimitiveCommon::new("cancel", "Cancel"),
            label: "Cancel".into(),
            action: "cancel".into(),
            kind: ButtonKind::Secondary,
            disabled: false,
        }),
    );
    let root = SemanticNode::new(
        "query",
        "Search",
        Component::SearchField(SearchField {
            common: PrimitiveCommon::new("query", "Search"),
            placeholder: "Search".into(),
            query: String::new(),
            shortcut: None,
        }),
    )
    .with_children(vec![primary, secondary]);

    let snapshot = UiStateSnapshot {
        protocol_version: 1,
        sequence: 3,
        keyboard: KeyboardState::permission_confirm(2),
        capabilities,
        root,
        execution: None,
    };
    let layout = PlainSurfaceLayout::compute(LayoutInput::default()).expect("layout");
    let plan = compile_render_plan(&snapshot, &layout).expect("plan");

    assert!(plan.surface_tokens.all_checks_passed());
    assert!(
        plan.surface_tokens.minimum_contrast_ratio() >= WCAG_AA_NORMAL_TEXT_RATIO,
        "minimum contrast dropped below WCAG AA: {}",
        plan.surface_tokens.minimum_contrast_ratio()
    );
    let placeholder_check = plan
        .surface_tokens
        .check_for("search_placeholder_on_search_background")
        .expect("placeholder contrast check");
    assert!(placeholder_check.passed);
    assert!(placeholder_check.ratio >= WCAG_AA_NORMAL_TEXT_RATIO);

    let primary_text = plan.commands.iter().find_map(|cmd| match cmd {
        D2dDrawCommand::DrawText { text, style, .. } if text == "Allow" => Some(style.color),
        _ => None,
    });
    assert_eq!(primary_text, Some(plan.surface_tokens.primary_button_text));
    assert!(
        plan.surface_tokens
            .primary_button_text
            .meets_wcag_aa(plan.surface_tokens.primary_button_background)
    );

    let secondary_text = plan.commands.iter().find_map(|cmd| match cmd {
        D2dDrawCommand::DrawText { text, style, .. } if text == "Cancel" => Some(style.color),
        _ => None,
    });
    assert_eq!(
        secondary_text,
        Some(plan.surface_tokens.secondary_button_text)
    );
    assert!(
        plan.surface_tokens
            .secondary_button_text
            .meets_wcag_aa(plan.surface_tokens.secondary_button_background)
    );
}

#[test]
fn chip_bar_shifts_list_without_overlap_and_plans_media_preview_in_obsidian_dark() {
    let chips = vec![
        SemanticNode::new(
            "chip-all",
            "全部",
            Component::Chip(Chip {
                common: PrimitiveCommon::new("chip-all", "全部"),
                text: "全部".into(),
                tone: ChipTone::Accent,
                removable: false,
            }),
        ),
        SemanticNode::new(
            "chip-image",
            "图片",
            Component::Chip(Chip {
                common: PrimitiveCommon::new("chip-image", "图片"),
                text: "图片".into(),
                tone: ChipTone::Neutral,
                removable: false,
            }),
        ),
    ];
    let list = SemanticNode::new(
        "results",
        "剪贴板历史",
        Component::List(List {
            common: PrimitiveCommon::new("results", "剪贴板历史"),
            items: vec!["Clip A".into(), "Clip B".into()],
            selected_index: 0,
            empty_label: "无历史".into(),
        }),
    );
    let safe_media = SemanticNode::new(
        "preview-asset",
        "截图预览",
        Component::MediaPreview(MediaPreview {
            common: PrimitiveCommon::new("preview-asset", "截图预览"),
            source: "asset:clip-thumb".into(),
            alt_text: "PNG 截图".into(),
            width: 640,
            height: 360,
            mime_type: "image/png".into(),
        }),
    );
    let unsafe_media = SemanticNode::new(
        "preview-unsafe",
        "危险预览",
        Component::MediaPreview(MediaPreview {
            common: PrimitiveCommon::new("preview-unsafe", "危险预览"),
            source: "https://evil.example/leak.png".into(),
            alt_text: "外链图片".into(),
            width: 200,
            height: 200,
            mime_type: "image/png".into(),
        }),
    );
    let mut children = chips;
    children.extend([list, safe_media, unsafe_media]);
    let root = SemanticNode::new(
        "query",
        "Search",
        Component::SearchField(SearchField {
            common: PrimitiveCommon::new("query", "Search"),
            placeholder: "搜索剪贴板".into(),
            query: String::new(),
            shortcut: None,
        }),
    )
    .with_children(children);

    let snapshot = UiStateSnapshot {
        protocol_version: 1,
        sequence: 21,
        keyboard: KeyboardState::new(KeyboardMode::List, 2, 0),
        capabilities: UiCapabilities::default(),
        root,
        execution: None,
    };
    let layout = PlainSurfaceLayout::compute(LayoutInput::default()).expect("layout");
    let plan = compile_render_plan_with_theme(&snapshot, &layout, 0, ThemeMode::Auto, true)
        .expect("dark plan");

    assert_eq!(plan.theme_mode, ThemeMode::Auto);
    assert_eq!(plan.resolved_theme, ResolvedTheme::Dark);
    assert_eq!(plan.surface_tokens.surface, OBSIDIAN_DARK_SURFACE);
    assert!(plan.surface_tokens.all_checks_passed());

    let bar_rect = plan.chip_bar_rect.expect("chip bar rect");
    assert_eq!(plan.chips.len(), 2);
    assert!(plan.chips[0].active);
    assert!(!plan.chips[1].active);
    assert_eq!(plan.chips[0].id, "chip-all");
    assert_eq!(plan.chips[1].id, "chip-image");
    for chip in &plan.chips {
        assert!(chip.text_color.meets_wcag_aa(chip.background));
        assert!(layout.left_column.contains(chip.rect));
    }

    // First list row text must be pushed strictly below the chip bar (no overlap).
    let first_row_rect = plan
        .commands
        .iter()
        .find_map(|cmd| match cmd {
            D2dDrawCommand::DrawText { rect, text, .. } if text == "Clip A" => Some(*rect),
            _ => None,
        })
        .expect("Clip A drawn");
    assert!(
        first_row_rect.y >= bar_rect.bottom(),
        "list row y={} overlapped chip bar bottom={}",
        first_row_rect.y,
        bar_rect.bottom()
    );
    assert!(first_row_rect.y > layout.rows[0].y);

    // Structured MediaPreview entries in right pane (asset ready + unsafe rejected).
    assert_eq!(plan.media_previews.len(), 2);
    assert_eq!(plan.media_previews[0].status, MediaPreviewStatus::Asset);
    assert!(
        layout
            .right_column
            .contains(plan.media_previews[0].container_rect)
    );
    assert_eq!(plan.media_previews[1].status, MediaPreviewStatus::Rejected);
    assert_eq!(
        plan.media_previews[1].rejection,
        Some(MediaPreviewRejection::UnsupportedScheme)
    );
    assert!(plan.media_previews[1].fallback_label.is_some());
}

#[test]
fn real_kernel_smart_clipboard_snapshot_avoids_duplicate_rows_and_keeps_detail_preview_visible() {
    let make_btn = |id: &str, label: &str, action: &str, kind: ButtonKind| {
        SemanticNode::new(
            id,
            label,
            Component::Button(Button {
                common: PrimitiveCommon::new(id, label),
                label: label.into(),
                action: action.into(),
                kind,
                disabled: false,
            }),
        )
    };

    let item_count = 25usize;
    let items: Vec<String> = (1..=item_count).map(|i| format!("Clip Item {i}")).collect();
    let list_item_children: Vec<SemanticNode> = (1..=item_count)
        .map(|i| {
            let id = format!("clip-{i}");
            let title = format!("Clip Item {i}");
            SemanticNode::new(
                id.clone(),
                title.clone(),
                Component::ListItem(ListItem {
                    common: PrimitiveCommon::new(id, title.clone()),
                    title,
                    subtitle: Some(format!("Subtitle payload {i}")),
                    status: Some("文本 · Code.exe".into()),
                }),
            )
        })
        .collect();

    let mut cal_children = vec![
        make_btn(
            "sc-date-preset-today",
            "今天",
            "sc:date:preset:today",
            ButtonKind::Primary,
        ),
        make_btn(
            "sc-date-preset-last3d",
            "最近3天",
            "sc:date:preset:last3d",
            ButtonKind::Secondary,
        ),
        make_btn(
            "sc-date-preset-last7d",
            "最近7天",
            "sc:date:preset:last7d",
            ButtonKind::Secondary,
        ),
        make_btn(
            "sc-date-preset-month",
            "本月",
            "sc:date:preset:month",
            ButtonKind::Secondary,
        ),
        make_btn(
            "sc-date-preset-all",
            "全部日期",
            "sc:date:preset:all",
            ButtonKind::Secondary,
        ),
        make_btn(
            "sc-cal-prev",
            "◀",
            "sc:cal:prev-month",
            ButtonKind::Secondary,
        ),
        SemanticNode::new(
            "sc-cal-month",
            "当前月份 2027年01月",
            Component::Chip(Chip {
                common: PrimitiveCommon::new("sc-cal-month", "当前月份 2027年01月"),
                text: "2027年01月".into(),
                tone: ChipTone::Neutral,
                removable: false,
            }),
        ),
        make_btn(
            "sc-cal-next",
            "▶",
            "sc:cal:next-month",
            ButtonKind::Secondary,
        ),
    ];
    for day in 1..=31u8 {
        let iso = format!("2027-01-{day:02}");
        cal_children.push(make_btn(
            &format!("sc-cal-day-{iso}"),
            &day.to_string(),
            &format!("sc:cal:day:{iso}"),
            if day == 2 {
                ButtonKind::Primary
            } else {
                ButtonKind::Secondary
            },
        ));
    }

    let snapshot = UiStateSnapshot {
        protocol_version: sparkflow_ui_protocol::UI_PROTOCOL_VERSION,
        sequence: 30,
        keyboard: KeyboardState::new(KeyboardMode::List, item_count, 0),
        capabilities: UiCapabilities::default(),
        root: SemanticNode::new(
            "root",
            "Smart Clipboard",
            Component::List(List {
                common: PrimitiveCommon::new("root", "Smart Clipboard"),
                items: vec!["Smart Clipboard".into()],
                selected_index: 0,
                empty_label: String::new(),
            }),
        )
        .with_children(vec![
            SemanticNode::new(
                "query",
                "Smart Clipboard 搜索",
                Component::SearchField(SearchField {
                    common: PrimitiveCommon::new("query", "Smart Clipboard 搜索"),
                    placeholder: "搜索剪贴板历史…".into(),
                    query: String::new(),
                    shortcut: Some("⌘⇧V".into()),
                }),
            ),
            make_btn(
                "sc-btn-filter",
                "筛选",
                "sc:toggle:filter",
                ButtonKind::Secondary,
            ),
            make_btn("sc-btn-date", "日期", "sc:toggle:date", ButtonKind::Primary),
            make_btn(
                "sc-btn-semantic",
                "语义",
                "sc:toggle:semantic",
                ButtonKind::Secondary,
            ),
            SemanticNode::new(
                "sc-calendar",
                "月历筛选 2027年01月",
                Component::ActionCard(ActionCard {
                    common: PrimitiveCommon::new("sc-calendar", "月历筛选 2027年01月"),
                    title: "2027年01月".into(),
                    summary: "快捷日期预设与月历筛选".into(),
                    risk: RiskLevel::None,
                }),
            )
            .with_children(cal_children),
            SemanticNode::new(
                "results",
                "Smart Clipboard 列表",
                Component::List(List {
                    common: PrimitiveCommon::new("results", "Smart Clipboard 列表"),
                    items,
                    selected_index: 0,
                    empty_label: "没有匹配的剪贴板条目".into(),
                }),
            )
            .with_children(list_item_children),
            SemanticNode::new(
                "detail-card",
                "文本剪贴板预览",
                Component::ActionCard(ActionCard {
                    common: PrimitiveCommon::new("detail-card", "文本剪贴板预览"),
                    title: "代码剪贴板 · rust".into(),
                    summary: "来源：Code.exe · 刚刚".into(),
                    risk: RiskLevel::None,
                }),
            ),
            SemanticNode::new(
                "detail-code",
                "剪贴板内容预览",
                Component::CodeBlock(CodeBlock {
                    common: PrimitiveCommon::new("detail-code", "剪贴板内容预览"),
                    language: "rust".into(),
                    code: "fn main() { println!(\"hello\"); }".into(),
                    line_numbers: true,
                }),
            ),
        ]),
        execution: None,
    };

    let layout = PlainSurfaceLayout::compute(LayoutInput {
        width: PlainSurfaceLayout::DEFAULT_PANEL_WIDTH,
        height: PlainSurfaceLayout::DEFAULT_PANEL_HEIGHT,
        dpi_percent: 100,
        row_count: DEFAULT_MAX_VISIBLE_ROWS,
        focused: true,
    })
    .expect("layout");
    let plan =
        compile_render_plan_with_theme(&snapshot, &layout, 0, ThemeMode::Dark, true).expect("plan");

    // 1. Left rail shows real clipboard items and NEVER phantom container title "Smart Clipboard".
    let viewport = plan.viewport.expect("results viewport");
    assert_eq!(viewport.total_items, item_count);
    assert!(
        !plan.commands.iter().any(
            |cmd| matches!(cmd, D2dDrawCommand::DrawText { text, .. } if text == "Smart Clipboard")
        ),
        "container list root must never paint phantom 'Smart Clipboard' row"
    );
    let clip1_rects: Vec<PixelRect> = plan
        .commands
        .iter()
        .filter_map(|cmd| match cmd {
            D2dDrawCommand::DrawText { rect, text, .. } if text == "Clip Item 1" => Some(*rect),
            _ => None,
        })
        .collect();
    assert_eq!(
        clip1_rects.len(),
        1,
        "Clip Item 1 must be drawn exactly once"
    );
    assert!(layout.left_column.contains(clip1_rects[0]));

    // 2. Right pane MUST NOT duplicate any of the 25 ListItem rows or subtitles.
    for cmd in &plan.commands {
        if let D2dDrawCommand::DrawText { rect, text, .. } = cmd
            && layout.right_column.contains(*rect)
        {
            assert!(
                !text.starts_with("Clip Item ") && !text.starts_with("Subtitle payload "),
                "ListItem '{text}' leaked into right pane at {rect:?}"
            );
        }
    }

    // 3. Calendar, detail-card, and detail-code all remain visible inside the 460px panel.
    let cal_rect = plan.calendar_rect.expect("calendar visible");
    assert!(cal_rect.height > 0 && cal_rect.bottom() <= PlainSurfaceLayout::DEFAULT_PANEL_HEIGHT);

    let detail_card_rect = plan
        .commands
        .iter()
        .find_map(|cmd| match cmd {
            D2dDrawCommand::DrawText { rect, text, .. } if text == "代码剪贴板 · rust" => {
                Some(*rect)
            }
            _ => None,
        })
        .expect("detail-card drawn");
    assert!(
        detail_card_rect.height > 0
            && detail_card_rect.bottom() <= PlainSurfaceLayout::DEFAULT_PANEL_HEIGHT,
        "detail-card clipped off-screen: {detail_card_rect:?}"
    );
    assert!(detail_card_rect.y >= cal_rect.bottom());

    let detail_code_ctrl = plan
        .native_controls
        .iter()
        .find(|ctrl| ctrl.id == "detail-code")
        .expect("detail-code control");
    assert!(
        detail_code_ctrl.rect.height > 0
            && detail_code_ctrl.rect.bottom() <= PlainSurfaceLayout::DEFAULT_PANEL_HEIGHT,
        "detail-code clipped off-screen: {:?}",
        detail_code_ctrl.rect
    );
    let detail_code_text_rect = plan
        .commands
        .iter()
        .find_map(|cmd| match cmd {
            D2dDrawCommand::DrawText { rect, text, .. }
                if text == "fn main() { println!(\"hello\"); }" =>
            {
                Some(*rect)
            }
            _ => None,
        })
        .expect("detail-code text drawn");
    assert!(
        detail_code_text_rect.height > 0
            && detail_code_text_rect.bottom() <= PlainSurfaceLayout::DEFAULT_PANEL_HEIGHT,
        "detail-code text clipped off-screen: {detail_code_text_rect:?}"
    );

    // 4. Empty Smart Clipboard snapshot renders empty_label, never phantom "Smart Clipboard".
    let empty_snapshot = UiStateSnapshot {
        protocol_version: sparkflow_ui_protocol::UI_PROTOCOL_VERSION,
        sequence: 31,
        keyboard: KeyboardState::new(KeyboardMode::List, 0, 0),
        capabilities: UiCapabilities::default(),
        root: SemanticNode::new(
            "root",
            "Smart Clipboard",
            Component::List(List {
                common: PrimitiveCommon::new("root", "Smart Clipboard"),
                items: vec!["Smart Clipboard".into()],
                selected_index: 0,
                empty_label: String::new(),
            }),
        )
        .with_children(vec![SemanticNode::new(
            "results",
            "Smart Clipboard 列表",
            Component::List(List {
                common: PrimitiveCommon::new("results", "Smart Clipboard 列表"),
                items: Vec::new(),
                selected_index: 0,
                empty_label: "没有匹配的剪贴板条目".into(),
            }),
        )]),
        execution: None,
    };
    let empty_plan =
        compile_render_plan_with_theme(&empty_snapshot, &layout, 0, ThemeMode::Dark, true)
            .expect("empty plan");
    assert!(
        !empty_plan.commands.iter().any(
            |cmd| matches!(cmd, D2dDrawCommand::DrawText { text, .. } if text == "Smart Clipboard")
        ),
        "empty Smart Clipboard must never display phantom 'Smart Clipboard' row"
    );
    assert!(empty_plan.commands.iter().any(|cmd| matches!(
        cmd,
        D2dDrawCommand::DrawText { rect, text, .. }
            if text == "没有匹配的剪贴板条目" && layout.left_column.contains(*rect)
    )));

    // 5. PermissionConfirm container list (`id = "buttons"`) never paints "AllowOnce" into left rail.
    let confirm_snapshot = UiStateSnapshot {
        protocol_version: sparkflow_ui_protocol::UI_PROTOCOL_VERSION,
        sequence: 32,
        keyboard: KeyboardState::permission_confirm(0),
        capabilities: UiCapabilities::default(),
        root: SemanticNode::new(
            "root",
            "权限确认",
            Component::ActionCard(ActionCard {
                common: PrimitiveCommon::new("root", "权限确认"),
                title: "权限确认".into(),
                summary: "请选择一个授权范围".into(),
                risk: RiskLevel::Critical,
            }),
        )
        .with_children(vec![
            SemanticNode::new(
                "buttons",
                "授权按钮",
                Component::List(List {
                    common: PrimitiveCommon::new("buttons", "授权按钮"),
                    items: vec![
                        "AllowOnce".into(),
                        "SessionTTL".into(),
                        "ScopedTrust".into(),
                        "Reject".into(),
                    ],
                    selected_index: 0,
                    empty_label: String::new(),
                }),
            )
            .with_children(vec![
                make_btn(
                    "b0",
                    "仅此一次",
                    "permission:AllowOnce",
                    ButtonKind::Primary,
                ),
                make_btn(
                    "b1",
                    "本次会话",
                    "permission:SessionTTL",
                    ButtonKind::Secondary,
                ),
                make_btn(
                    "b2",
                    "始终允许",
                    "permission:ScopedTrust",
                    ButtonKind::Secondary,
                ),
                make_btn("b3", "拒绝", "permission:Reject", ButtonKind::Destructive),
            ]),
        ]),
        execution: None,
    };
    let confirm_plan =
        compile_render_plan_with_theme(&confirm_snapshot, &layout, 0, ThemeMode::Light, false)
            .expect("confirm plan");
    assert!(confirm_plan.viewport.is_none());
    for forbidden in ["AllowOnce", "SessionTTL", "ScopedTrust", "Reject"] {
        assert!(
            !confirm_plan.commands.iter().any(
                |cmd| matches!(cmd, D2dDrawCommand::DrawText { text, .. } if text == forbidden)
            ),
            "PermissionConfirm container list leaked '{forbidden}' into left rail"
        );
    }
    assert_eq!(confirm_plan.buttons.len(), 4);
    assert!(
        confirm_plan
            .buttons
            .iter()
            .all(|btn| matches!(btn.target, ButtonClickTarget::PermissionDecision(_)))
    );
}

#[test]
fn non_list_modes_emit_zero_alt_quick_select_badges() {
    let layout = PlainSurfaceLayout::compute(LayoutInput::default()).expect("layout");
    let make_snapshot = |mode: KeyboardMode| UiStateSnapshot {
        protocol_version: sparkflow_ui_protocol::UI_PROTOCOL_VERSION,
        sequence: 88,
        keyboard: match mode {
            KeyboardMode::PopoverForm => KeyboardState::popover_form(2),
            KeyboardMode::PermissionConfirm => KeyboardState::permission_confirm(0),
            KeyboardMode::List => KeyboardState::new(KeyboardMode::List, 3, 0),
        },
        capabilities: UiCapabilities::default(),
        root: SemanticNode::new(
            "query",
            "Search",
            Component::SearchField(SearchField {
                common: PrimitiveCommon::new("query", "Search"),
                placeholder: "Search".into(),
                query: String::new(),
                shortcut: None,
            }),
        )
        .with_children(vec![SemanticNode::new(
            "results",
            "Results",
            Component::List(List {
                common: PrimitiveCommon::new("results", "Results"),
                items: vec!["Alpha".into(), "Beta".into(), "Gamma".into()],
                selected_index: 0,
                empty_label: String::new(),
            }),
        )]),
        execution: None,
    };

    for non_list in [KeyboardMode::PopoverForm, KeyboardMode::PermissionConfirm] {
        let plan = compile_render_plan(&make_snapshot(non_list), &layout).expect("plan");
        assert!(
            plan.shortcut_badges.is_empty(),
            "{non_list:?} must emit ZERO Alt+1..9 badges"
        );
        assert!(
            !plan.commands.iter().any(|cmd| matches!(
                cmd,
                D2dDrawCommand::DrawText { text, .. } if text.starts_with("Alt+")
            )),
            "{non_list:?} must draw ZERO Alt+1..9 badge text commands"
        );
    }

    let list_plan = compile_render_plan(&make_snapshot(KeyboardMode::List), &layout).expect("list");
    assert_eq!(list_plan.shortcut_badges.len(), 3);
    assert_eq!(list_plan.shortcut_badges[0].label, "Alt+1");
}

#[test]
fn visible_list_rows_emit_aligned_18x18_bitmap_and_fallback_icons_without_title_overlap() {
    use crate::launcher::{
        IconPathCache, ROW_ICON_LEADING_PAD_LOGICAL, ROW_ICON_SIZE_LOGICAL,
        ROW_ICON_TEXT_GAP_LOGICAL,
    };
    use crate::media_cache::MediaLookup;
    use crate::media_decode::DecodedBitmap;

    let image_path = if cfg!(windows) {
        r"C:\Users\Alice\Pictures\banner.webp"
    } else {
        "/Users/alice/Pictures/banner.webp"
    };
    let unc_image_path = r"\\attacker\share\evil.png";

    let items = vec![
        "Banner Preview".to_owned(),
        "Notepad".to_owned(),
        "Documents".to_owned(),
        "Sparkflow Docs".to_owned(),
        "Untrusted Share".to_owned(),
        "Run Command".to_owned(),
    ];
    let list_children = vec![
        SemanticNode::new(
            "row-0",
            "Banner Preview",
            Component::ListItem(ListItem {
                common: PrimitiveCommon::new("row-0", "Banner Preview"),
                title: "Banner Preview".into(),
                subtitle: Some(image_path.into()),
                status: Some("file".into()),
            }),
        ),
        SemanticNode::new(
            "row-1",
            "Notepad",
            Component::ListItem(ListItem {
                common: PrimitiveCommon::new("row-1", "Notepad"),
                title: "Notepad".into(),
                subtitle: Some(r"C:\Windows\System32\notepad.exe".into()),
                status: Some("app".into()),
            }),
        ),
        SemanticNode::new(
            "row-2",
            "Documents",
            Component::ListItem(ListItem {
                common: PrimitiveCommon::new("row-2", "Documents"),
                title: "Documents".into(),
                subtitle: Some(r"C:\Users\Alice\Documents\".into()),
                status: Some("folder".into()),
            }),
        ),
        SemanticNode::new(
            "row-3",
            "Sparkflow Docs",
            Component::ListItem(ListItem {
                common: PrimitiveCommon::new("row-3", "Sparkflow Docs"),
                title: "Sparkflow Docs".into(),
                subtitle: Some("https://sparkflow.dev/docs".into()),
                status: Some("web".into()),
            }),
        ),
        SemanticNode::new(
            "row-4",
            "Untrusted Share",
            Component::ListItem(ListItem {
                common: PrimitiveCommon::new("row-4", "Untrusted Share"),
                title: "Untrusted Share".into(),
                subtitle: Some(unc_image_path.into()),
                status: Some("file".into()),
            }),
        ),
        SemanticNode::new(
            "row-5",
            "Run Command",
            Component::ListItem(ListItem {
                common: PrimitiveCommon::new("row-5", "Run Command"),
                title: "Run Command".into(),
                subtitle: None,
                status: Some("workflow".into()),
            }),
        ),
    ];

    let snapshot = UiStateSnapshot {
        protocol_version: sparkflow_ui_protocol::UI_PROTOCOL_VERSION,
        sequence: 91,
        keyboard: KeyboardState::new(KeyboardMode::List, items.len(), 0),
        capabilities: UiCapabilities::default(),
        root: SemanticNode::new(
            "query",
            "Search",
            Component::SearchField(SearchField {
                common: PrimitiveCommon::new("query", "Search"),
                placeholder: "Search".into(),
                query: String::new(),
                shortcut: None,
            }),
        )
        .with_children(vec![
            SemanticNode::new(
                "results",
                "Results",
                Component::List(List {
                    common: PrimitiveCommon::new("results", "Results"),
                    items: items.clone(),
                    selected_index: 0,
                    empty_label: String::new(),
                }),
            )
            .with_children(list_children),
        ]),
        execution: None,
    };

    let layout = PlainSurfaceLayout::compute(LayoutInput {
        width: PlainSurfaceLayout::DEFAULT_PANEL_WIDTH,
        height: PlainSurfaceLayout::DEFAULT_PANEL_HEIGHT,
        dpi_percent: 100,
        row_count: DEFAULT_MAX_VISIBLE_ROWS,
        focused: true,
    })
    .expect("layout 100%");
    let loaded_icon = Arc::new(
        DecodedBitmap::from_bgra(18, 18, vec![0xCC; 18 * 18 * 4]).expect("18x18 icon bitmap"),
    );

    let mut icon_cache = IconPathCache::new();
    let mut looked_up_paths = Vec::new();
    let opts = RenderPlanOptions {
        previous_viewport_offset: 0,
        theme_mode: ThemeMode::Light,
        system_dark: false,
    };
    let plan = compile_render_plan_with_media_and_icons(
        &snapshot,
        &layout,
        opts,
        &mut icon_cache,
        |path| {
            looked_up_paths.push(path.to_owned());
            if path == image_path {
                MediaLookup::Ready(Arc::clone(&loaded_icon))
            } else {
                MediaLookup::Loading
            }
        },
    )
    .expect("plan with row icons");

    // Unsafe UNC image path must NEVER be passed to WinMediaCache lookup.
    assert_eq!(looked_up_paths, vec![image_path.to_owned()]);
    assert!(
        icon_cache.len() >= 4,
        "IconPathCache should cache resolved visible row paths"
    );

    // Row 0 (loaded WebP bitmap) emits an 18x18 DrawBitmap aligned inside row 0.
    let row0_bitmap_rect = plan
        .commands
        .iter()
        .find_map(|cmd| match cmd {
            D2dDrawCommand::DrawBitmap {
                rect, asset_key, ..
            } if asset_key == image_path => Some(*rect),
            _ => None,
        })
        .expect("row 0 should emit DrawBitmap for cached image icon");
    assert_eq!(row0_bitmap_rect.width, ROW_ICON_SIZE_LOGICAL);
    assert_eq!(row0_bitmap_rect.height, ROW_ICON_SIZE_LOGICAL);
    assert_eq!(
        row0_bitmap_rect.x,
        layout.rows[0].x + ROW_ICON_LEADING_PAD_LOGICAL
    );
    assert!(layout.rows[0].contains(row0_bitmap_rect));

    // Rows 1..5 emit crisp 18x18 monochrome fallback DrawIcon commands.
    let expected_fallbacks = [
        (1usize, "Notepad", "row-icon-executable"),
        (2usize, "Documents", "row-icon-directory"),
        (3usize, "Sparkflow Docs", "row-icon-web-link"),
        (4usize, "Untrusted Share", "row-icon-document"),
        (5usize, "Run Command", "row-icon-generic"),
    ];
    for (row_idx, title, expected_icon_name) in expected_fallbacks {
        let row_rect = layout.rows[row_idx];
        let icon_rect = plan
            .commands
            .iter()
            .find_map(|cmd| match cmd {
                D2dDrawCommand::DrawIcon {
                    rect,
                    name,
                    stroke_width,
                    ..
                } if name == expected_icon_name && row_rect.contains(*rect) => {
                    assert!((*stroke_width - 1.8).abs() < f32::EPSILON);
                    Some(*rect)
                }
                _ => None,
            })
            .unwrap_or_else(|| {
                panic!("row {row_idx} ({title}) should emit fallback icon '{expected_icon_name}'")
            });
        assert_eq!(icon_rect.width, ROW_ICON_SIZE_LOGICAL);
        assert_eq!(icon_rect.height, ROW_ICON_SIZE_LOGICAL);
        assert_eq!(icon_rect.x, row_rect.x + ROW_ICON_LEADING_PAD_LOGICAL);

        let title_rect = plan
            .commands
            .iter()
            .find_map(|cmd| match cmd {
                D2dDrawCommand::DrawText { rect, text, .. } if text == title => Some(*rect),
                _ => None,
            })
            .unwrap_or_else(|| panic!("row {row_idx} title '{title}' must be drawn"));
        assert!(
            title_rect.x >= icon_rect.right() + ROW_ICON_TEXT_GAP_LOGICAL,
            "row {row_idx} title_rect.x={} overlapped icon right={}",
            title_rect.x,
            icon_rect.right()
        );
        assert!(row_rect.contains(title_rect));
    }

    // Verify Row 0 title also starts cleanly after its 18x18 bitmap icon without overlap.
    let row0_title_rect = plan
        .commands
        .iter()
        .find_map(|cmd| match cmd {
            D2dDrawCommand::DrawText { rect, text, .. } if text == "Banner Preview" => Some(*rect),
            _ => None,
        })
        .expect("row 0 title drawn");
    assert!(row0_title_rect.x >= row0_bitmap_rect.right() + ROW_ICON_TEXT_GAP_LOGICAL);

    // When bitmap is still Loading, row 0 gracefully falls back to an 18x18 DrawIcon.
    let loading_plan =
        compile_render_plan_with_media(&snapshot, &layout, opts, |_| MediaLookup::Loading)
            .expect("loading plan");
    assert!(loading_plan.commands.iter().any(|cmd| matches!(
        cmd,
        D2dDrawCommand::DrawIcon { rect, name, .. }
            if name == "row-icon-document"
                && rect.width == ROW_ICON_SIZE_LOGICAL
                && rect.height == ROW_ICON_SIZE_LOGICAL
                && layout.rows[0].contains(*rect)
    )));

    // At 150% DPI, 18x18 logical icon scales cleanly to 27x27 physical px without overlap.
    let layout_150 = PlainSurfaceLayout::compute(LayoutInput {
        width: (PlainSurfaceLayout::DEFAULT_PANEL_WIDTH * 3) / 2,
        height: (PlainSurfaceLayout::DEFAULT_PANEL_HEIGHT * 3) / 2,
        dpi_percent: 150,
        row_count: DEFAULT_MAX_VISIBLE_ROWS,
        focused: true,
    })
    .expect("layout 150%");
    let plan_150 =
        compile_render_plan_with_media(&snapshot, &layout_150, opts, |_| MediaLookup::Loading)
            .expect("plan 150%");
    let scaled_icon = plan_150
        .commands
        .iter()
        .find_map(|cmd| match cmd {
            D2dDrawCommand::DrawIcon { rect, name, .. }
                if name == "row-icon-executable" && layout_150.rows[1].contains(*rect) =>
            {
                Some(*rect)
            }
            _ => None,
        })
        .expect("150% DPI executable fallback icon");
    assert_eq!((scaled_icon.width, scaled_icon.height), (27, 27));
}
