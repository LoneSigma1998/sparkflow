use super::*;
use crate::layout::{LayoutInput, PlainSurfaceLayout};
use sparkflow_ui_protocol::{
    Button, Chip, ChipTone, ColorToken, Component, KeyboardMode, KeyboardState, List, MediaPreview,
    PrimitiveCommon, SearchField, SemanticNode, UiCapabilities, UiStateSnapshot,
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
