use super::*;
use crate::contrast::ThemeMode;
use crate::keyboard::{
    DateStepDirection, KeyModifiers, SearchInputCursor, WindowsKeyCommand, WindowsKeyContext,
    map_windows_key, vk,
};
use crate::layout::{LayoutInput, PlainSurfaceLayout};
use crate::render_plan::compile_render_plan_with_theme;
use sparkflow_ui_protocol::{
    ActionCard, Chip, ChipTone, List, Notice, NoticeTone, PrimitiveCommon, RiskLevel, SearchField,
    UiCapabilities,
};

fn make_button(id: &str, label: &str, action: &str, kind: ButtonKind) -> SemanticNode {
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
}

fn smart_clipboard_snapshot(
    filter_active: bool,
    date_active: bool,
    semantic_active: bool,
    with_calendar: bool,
) -> UiStateSnapshot {
    let mut children = vec![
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
        make_button(
            "sc-btn-filter",
            "筛选",
            "sc:toggle:filter",
            if filter_active {
                ButtonKind::Primary
            } else {
                ButtonKind::Secondary
            },
        ),
        make_button(
            "sc-btn-date",
            "日期",
            "sc:toggle:date",
            if date_active {
                ButtonKind::Primary
            } else {
                ButtonKind::Secondary
            },
        ),
        make_button(
            "sc-btn-semantic",
            "语义",
            "sc:toggle:semantic",
            if semantic_active {
                ButtonKind::Primary
            } else {
                ButtonKind::Secondary
            },
        ),
    ];

    if with_calendar {
        let mut cal_children = vec![
            make_button(
                "sc-date-preset-today",
                "今天",
                "sc:date:preset:today",
                ButtonKind::Primary,
            ),
            make_button(
                "sc-date-preset-last3d",
                "最近3天",
                "sc:date:preset:last3d",
                ButtonKind::Secondary,
            ),
            make_button(
                "sc-date-preset-last7d",
                "最近7天",
                "sc:date:preset:last7d",
                ButtonKind::Secondary,
            ),
            make_button(
                "sc-date-preset-month",
                "本月",
                "sc:date:preset:month",
                ButtonKind::Secondary,
            ),
            make_button(
                "sc-date-preset-all",
                "全部日期",
                "sc:date:preset:all",
                ButtonKind::Secondary,
            ),
            make_button(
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
            make_button(
                "sc-cal-next",
                "▶",
                "sc:cal:next-month",
                ButtonKind::Secondary,
            ),
        ];
        for day in 1..=31u8 {
            let iso = format!("2027-01-{day:02}");
            cal_children.push(make_button(
                &format!("sc-cal-day-{iso}"),
                &if day == 2 {
                    format!("{day}•")
                } else {
                    format!("{day}")
                },
                &format!("sc:cal:day:{iso}"),
                if day == 2 {
                    ButtonKind::Primary
                } else {
                    ButtonKind::Secondary
                },
            ));
        }
        children.push(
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
        );
    }

    children.push(SemanticNode::new(
        "results",
        "Smart Clipboard 列表",
        Component::List(List {
            common: PrimitiveCommon::new("results", "Smart Clipboard 列表"),
            items: vec!["Clip 1".into(), "Clip 2".into()],
            selected_index: 0,
            empty_label: "空".into(),
        }),
    ));

    UiStateSnapshot {
        protocol_version: sparkflow_ui_protocol::UI_PROTOCOL_VERSION,
        sequence: 10,
        keyboard: sparkflow_ui_protocol::KeyboardState::new(KeyboardMode::List, 2, 0),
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
        .with_children(children),
        execution: None,
    }
}

fn center_of(rect: PixelRect) -> (i32, i32) {
    (rect.x + rect.width / 2, rect.y + rect.height / 2)
}

#[test]
fn calendar_grid_aligns_january_2027_day_1_to_friday_column_5_not_column_0() {
    assert_eq!(gregorian_weekday_sun0(2027, 1, 1), 5);
    assert_eq!(gregorian_weekday_sun0(2027, 1, 2), 6);
    assert_eq!(gregorian_weekday_sun0(2027, 1, 3), 0);
    assert_eq!(gregorian_weekday_sun0(2024, 2, 1), 4);

    let layout = PlainSurfaceLayout::compute(LayoutInput {
        width: PlainSurfaceLayout::DEFAULT_PANEL_WIDTH,
        height: PlainSurfaceLayout::DEFAULT_PANEL_HEIGHT,
        dpi_percent: 100,
        row_count: 7,
        focused: true,
    })
    .expect("layout");
    let snap = smart_clipboard_snapshot(false, true, false, true);
    let plan =
        compile_render_plan_with_theme(&snap, &layout, 0, ThemeMode::Dark, true).expect("plan");

    // Extract weekday header x positions (`日` = col 0 .. `五` = col 5 .. `六` = col 6).
    let header_x = |label: &str| {
        plan.commands
            .iter()
            .find_map(|cmd| match cmd {
                D2dDrawCommand::DrawText { rect, text, .. } if text == label => Some(rect.x),
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing weekday header {label}"))
    };
    let sun_x = header_x("日");
    let fri_x = header_x("五");
    let sat_x = header_x("六");
    assert!(sun_x < fri_x && fri_x < sat_x);

    let day1 = plan
        .buttons
        .iter()
        .find(|b| b.id == "sc-cal-day-2027-01-01")
        .expect("Jan 1 button");
    let day2 = plan
        .buttons
        .iter()
        .find(|b| b.id == "sc-cal-day-2027-01-02")
        .expect("Jan 2 button");
    let day3 = plan
        .buttons
        .iter()
        .find(|b| b.id == "sc-cal-day-2027-01-03")
        .expect("Jan 3 button");

    // Jan 1, 2027 MUST align with column 5 (Friday), NEVER column 0 (Sunday)!
    assert_eq!(day1.rect.x, fri_x);
    assert_ne!(day1.rect.x, sun_x);
    // Jan 2, 2027 aligns with column 6 (Saturday) on the same row as Jan 1.
    assert_eq!(day2.rect.x, sat_x);
    assert_eq!(day2.rect.y, day1.rect.y);
    // Jan 3, 2027 wraps to column 0 (Sunday) on the next row.
    assert_eq!(day3.rect.x, sun_x);
    assert!(day3.rect.y > day1.rect.y);

    // Verify Ctrl+D and Alt+Up/Down/Left/Right route cleanly for calendar control.
    let cb = WindowsKeyContext::smart_clipboard(false, SearchInputCursor::empty());
    assert_eq!(
        map_windows_key(vk::KEY_D, KeyModifiers::ctrl(), cb),
        WindowsKeyCommand::ToggleDateFilter
    );
    for (key, dir) in [
        (vk::UP, DateStepDirection::Up),
        (vk::DOWN, DateStepDirection::Down),
        (vk::LEFT, DateStepDirection::Left),
        (vk::RIGHT, DateStepDirection::Right),
    ] {
        assert_eq!(
            map_windows_key(key, KeyModifiers::alt(), cb),
            WindowsKeyCommand::StepDateFilter { direction: dir }
        );
    }
}

#[test]
fn smart_clipboard_search_row_controls_are_28x28_quiet_and_non_overlapping() {
    let layout = PlainSurfaceLayout::compute(LayoutInput {
        width: PlainSurfaceLayout::DEFAULT_PANEL_WIDTH,
        height: PlainSurfaceLayout::DEFAULT_PANEL_HEIGHT,
        dpi_percent: 100,
        row_count: 7,
        focused: true,
    })
    .expect("layout");

    let inactive_snap = smart_clipboard_snapshot(false, false, false, false);
    let plan = compile_render_plan_with_theme(&inactive_snap, &layout, 0, ThemeMode::Dark, true)
        .expect("plan");

    let search_btns: Vec<&ButtonHitTarget> = plan
        .buttons
        .iter()
        .filter(|b| b.role == ButtonSurfaceRole::SearchRowIcon)
        .collect();
    assert_eq!(search_btns.len(), 3);
    assert_eq!(search_btns[0].id, "sc-btn-filter");
    assert_eq!(search_btns[1].id, "sc-btn-date");
    assert_eq!(search_btns[2].id, "sc-btn-semantic");

    for (i, btn) in search_btns.iter().enumerate() {
        assert_eq!(btn.rect.width, 28, "{} width", btn.id);
        assert_eq!(btn.rect.height, 28, "{} height", btn.id);
        assert!((btn.opacity - 0.55).abs() < f32::EPSILON);
        assert!(layout.search.box_rect.contains(btn.rect));
        assert!(plan.search_edit_rect.right() <= btn.rect.x);
        if i > 0 {
            assert!(search_btns[i - 1].rect.right() < btn.rect.x);
        }
    }

    let edit_ctrl = plan
        .native_controls
        .iter()
        .find(|c| c.id == "query")
        .expect("query edit control");
    assert_eq!(edit_ctrl.rect, plan.search_edit_rect);
    assert!(edit_ctrl.rect.right() <= search_btns[0].rect.x);
    assert!(plan.calendar_rect.is_none());

    let active_snap = smart_clipboard_snapshot(true, false, true, false);
    let active_plan =
        compile_render_plan_with_theme(&active_snap, &layout, 0, ThemeMode::Light, false)
            .expect("active plan");
    let filter_btn = active_plan
        .buttons
        .iter()
        .find(|b| b.id == "sc-btn-filter")
        .expect("filter");
    let date_btn = active_plan
        .buttons
        .iter()
        .find(|b| b.id == "sc-btn-date")
        .expect("date");
    let semantic_btn = active_plan
        .buttons
        .iter()
        .find(|b| b.id == "sc-btn-semantic")
        .expect("semantic");
    assert!((filter_btn.opacity - 1.0).abs() < f32::EPSILON);
    assert!((date_btn.opacity - 0.55).abs() < f32::EPSILON);
    assert!((semantic_btn.opacity - 1.0).abs() < f32::EPSILON);

    let expected_quiet_stroke = blend_with_opacity(
        active_plan.surface_tokens.text,
        active_plan.surface_tokens.search_background,
        0.55,
    );
    let date_icon_stroke = active_plan.commands.iter().find_map(|cmd| match cmd {
        D2dDrawCommand::DrawIcon { name, stroke, .. } if name == "sc-date" => Some(*stroke),
        _ => None,
    });
    let filter_icon_stroke = active_plan.commands.iter().find_map(|cmd| match cmd {
        D2dDrawCommand::DrawIcon { name, stroke, .. } if name == "sc-filter" => Some(*stroke),
        _ => None,
    });
    assert_eq!(date_icon_stroke, Some(expected_quiet_stroke));
    assert_eq!(
        filter_icon_stroke,
        Some(active_plan.surface_tokens.primary_button_text)
    );

    let layout_150 = PlainSurfaceLayout::compute(LayoutInput {
        width: PlainSurfaceLayout::DEFAULT_PANEL_WIDTH * 3 / 2,
        height: PlainSurfaceLayout::DEFAULT_PANEL_HEIGHT * 3 / 2,
        dpi_percent: 150,
        row_count: 7,
        focused: true,
    })
    .expect("150% layout");
    let plan_150 =
        compile_render_plan_with_theme(&inactive_snap, &layout_150, 0, ThemeMode::Dark, true)
            .expect("150% plan");
    let btns_150: Vec<&ButtonHitTarget> = plan_150
        .buttons
        .iter()
        .filter(|b| b.role == ButtonSurfaceRole::SearchRowIcon)
        .collect();
    assert_eq!(btns_150.len(), 3);
    for btn in &btns_150 {
        assert_eq!(btn.rect.width, 42);
        assert_eq!(btn.rect.height, 42);
        assert!(plan_150.search_edit_rect.right() <= btn.rect.x);
    }
}

#[test]
fn smart_clipboard_and_calendar_clicks_route_to_execute_never_permission_decision() {
    let layout = PlainSurfaceLayout::compute(LayoutInput {
        width: PlainSurfaceLayout::DEFAULT_PANEL_WIDTH,
        height: PlainSurfaceLayout::DEFAULT_PANEL_HEIGHT,
        dpi_percent: 100,
        row_count: 7,
        focused: true,
    })
    .expect("layout");
    let snap = smart_clipboard_snapshot(false, true, false, true);
    let plan =
        compile_render_plan_with_theme(&snap, &layout, 0, ThemeMode::Dark, true).expect("plan");

    assert!(plan.chips.is_empty());
    assert!(plan.calendar_rect.is_some());

    let expected_actions = [
        ("sc-btn-filter", "sc:toggle:filter"),
        ("sc-btn-date", "sc:toggle:date"),
        ("sc-btn-semantic", "sc:toggle:semantic"),
        ("sc-date-preset-today", "sc:date:preset:today"),
        ("sc-date-preset-last7d", "sc:date:preset:last7d"),
        ("sc-date-preset-all", "sc:date:preset:all"),
        ("sc-cal-prev", "sc:cal:prev-month"),
        ("sc-cal-next", "sc:cal:next-month"),
        ("sc-cal-day-2027-01-01", "sc:cal:day:2027-01-01"),
        ("sc-cal-day-2027-01-02", "sc:cal:day:2027-01-02"),
        ("sc-cal-day-2027-01-31", "sc:cal:day:2027-01-31"),
    ];

    for (btn_id, expected_action) in expected_actions {
        let btn = plan
            .buttons
            .iter()
            .find(|b| b.id == btn_id)
            .unwrap_or_else(|| panic!("missing button {btn_id}"));
        let (cx, cy) = center_of(btn.rect);
        let hit = plan
            .hit_button(cx, cy)
            .unwrap_or_else(|| panic!("hit test failed for {btn_id} at ({cx},{cy})"));
        assert_eq!(hit.id, btn_id);
        assert_eq!(
            hit.target,
            ButtonClickTarget::ExecuteAction(expected_action.to_owned())
        );
        assert_eq!(
            hit.target.to_dispatch(),
            ButtonClickDispatch::Intent(UiIntentKind::Execute {
                workflow_id: expected_action.to_owned(),
            })
        );
    }

    assert!(
        plan.buttons
            .iter()
            .all(|b| matches!(b.target, ButtonClickTarget::ExecuteAction(_)))
    );
}

#[test]
fn permission_confirm_buttons_resolve_to_permission_decision_only_in_confirm_mode() {
    let confirm_buttons = vec![
        make_button("b0", "仅此一次", "approve_once", ButtonKind::Primary),
        make_button("b1", "本次会话", "approve_session", ButtonKind::Secondary),
        make_button("b2", "始终允许", "approve_always", ButtonKind::Secondary),
        make_button("b3", "拒绝", "deny", ButtonKind::Destructive),
        make_button("b4", "帮助", "help:permissions", ButtonKind::Secondary),
    ];

    let confirm_snap = UiStateSnapshot {
        protocol_version: sparkflow_ui_protocol::UI_PROTOCOL_VERSION,
        sequence: 42,
        keyboard: sparkflow_ui_protocol::KeyboardState::permission_confirm(0),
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
        .with_children(confirm_buttons),
        execution: None,
    };
    let layout = PlainSurfaceLayout::compute(LayoutInput::default()).expect("layout");
    let plan = compile_render_plan_with_theme(&confirm_snap, &layout, 0, ThemeMode::Light, false)
        .expect("confirm plan");

    let expected = [
        (
            "b0",
            ButtonClickTarget::PermissionDecision(PermissionDecision::ApproveOnce),
        ),
        (
            "b1",
            ButtonClickTarget::PermissionDecision(PermissionDecision::ApproveSession),
        ),
        (
            "b2",
            ButtonClickTarget::PermissionDecision(PermissionDecision::ApproveAlways),
        ),
        (
            "b3",
            ButtonClickTarget::PermissionDecision(PermissionDecision::Deny),
        ),
        (
            "b4",
            ButtonClickTarget::ExecuteAction("help:permissions".into()),
        ),
    ];

    for (id, expected_target) in expected {
        let btn = plan.buttons.iter().find(|b| b.id == id).expect("btn");
        let (cx, cy) = center_of(btn.rect);
        let hit = plan.hit_button(cx, cy).expect("hit");
        assert_eq!(hit.id, id);
        assert_eq!(hit.target, expected_target);
    }

    let list_snap = UiStateSnapshot {
        keyboard: sparkflow_ui_protocol::KeyboardState::new(KeyboardMode::List, 1, 0),
        ..confirm_snap
    };
    let list_plan = compile_render_plan_with_theme(&list_snap, &layout, 0, ThemeMode::Light, false)
        .expect("list plan");
    for btn in &list_plan.buttons {
        assert_eq!(
            btn.target,
            ButtonClickTarget::ExecuteAction(btn.action.clone()),
        );
    }

    assert_eq!(
        classify_button_click_target(KeyboardMode::PermissionConfirm, "permission:AllowOnce"),
        ButtonClickTarget::PermissionDecision(PermissionDecision::ApproveOnce)
    );
    assert_eq!(
        classify_button_click_target(KeyboardMode::PermissionConfirm, "permission:SessionTTL"),
        ButtonClickTarget::PermissionDecision(PermissionDecision::ApproveSession)
    );
    assert_eq!(
        classify_button_click_target(KeyboardMode::PermissionConfirm, "permission:ScopedTrust"),
        ButtonClickTarget::PermissionDecision(PermissionDecision::ApproveAlways)
    );
    assert_eq!(
        classify_button_click_target(KeyboardMode::PermissionConfirm, "permission:Reject"),
        ButtonClickTarget::PermissionDecision(PermissionDecision::Deny)
    );
}

#[test]
fn dismissible_overlay_detection_matches_calendar_filter_bar_and_largetype() {
    let plain = smart_clipboard_snapshot(false, false, false, false);
    assert!(!snapshot_has_dismissible_overlay(&plain));

    let with_calendar = smart_clipboard_snapshot(false, true, false, true);
    assert!(snapshot_has_dismissible_overlay(&with_calendar));

    let mut with_filter_bar = smart_clipboard_snapshot(true, false, false, false);
    with_filter_bar.root.children.push(SemanticNode::new(
        "sc-filter-all",
        "分类筛选 全部",
        Component::Chip(Chip {
            common: PrimitiveCommon::new("sc-filter-all", "分类筛选 全部"),
            text: "全部".into(),
            tone: ChipTone::Accent,
            removable: false,
        }),
    ));
    assert!(snapshot_has_dismissible_overlay(&with_filter_bar));

    let notice = |node_id: &str, common_id: &str| {
        SemanticNode::new(
            node_id,
            "Large Type",
            Component::Notice(Notice {
                common: PrimitiveCommon::new(common_id, "Large Type"),
                tone: NoticeTone::Info,
                title: "Large Type".into(),
                body: "Preview".into(),
            }),
        )
    };
    let mut snap = smart_clipboard_snapshot(false, false, false, false);
    snap.root.children.clear();
    assert!(!is_smart_clipboard_snapshot(&snap.root));
    assert!(!snapshot_has_dismissible_overlay(&snap));

    snap.root.children = vec![notice("status-notice", "status-notice")];
    assert!(!snapshot_has_dismissible_overlay(&snap));

    snap.root.children = vec![notice("largetype-overlay", "notice-inner")];
    assert!(snapshot_has_dismissible_overlay(&snap));

    snap.root.children = vec![notice("overlay-wrapper", "largetype-overlay")];
    assert!(snapshot_has_dismissible_overlay(&snap));

    let mut other = make_button("largetype-overlay", "LT", "noop", ButtonKind::Secondary);
    other.id = "button-wrapper".into();
    snap.root.children = vec![other];
    assert!(snapshot_has_dismissible_overlay(&snap));
}

#[test]
fn calendar_skips_leading_pad_noop_and_disabled_buttons_so_days_1_to_5_remain_clickable() {
    let layout = PlainSurfaceLayout::compute(LayoutInput {
        width: PlainSurfaceLayout::DEFAULT_PANEL_WIDTH,
        height: PlainSurfaceLayout::DEFAULT_PANEL_HEIGHT,
        dpi_percent: 100,
        row_count: 7,
        focused: true,
    })
    .expect("layout");

    let mut snap = smart_clipboard_snapshot(false, true, false, true);
    let cal = snap
        .root
        .children
        .iter_mut()
        .find(|node| node.id == "sc-calendar")
        .expect("sc-calendar node");

    // Insert leading disabled padding cells `sc-cal-day-pad-0..4` (`sc:cal:noop`)
    // directly before Jan 1..31 2027, matching Core's Smart Clipboard calendar tree.
    let first_day_pos = cal
        .children
        .iter()
        .position(|node| node.id == "sc-cal-day-2027-01-01")
        .expect("Jan 1 position");
    let mut pads: Vec<SemanticNode> = (0..5u8)
        .map(|i| {
            let id = format!("sc-cal-day-pad-{i}");
            SemanticNode::new(
                id.clone(),
                "",
                Component::Button(Button {
                    common: PrimitiveCommon::new(id, ""),
                    label: String::new(),
                    action: "sc:cal:noop".into(),
                    kind: ButtonKind::Secondary,
                    disabled: true,
                }),
            )
        })
        .collect();
    // Also add a non-pad disabled cell to verify disabled filtering independently.
    pads.push(SemanticNode::new(
        "sc-cal-day-disabled-extra",
        "×",
        Component::Button(Button {
            common: PrimitiveCommon::new("sc-cal-day-disabled-extra", "×"),
            label: "×".into(),
            action: "sc:cal:disabled".into(),
            kind: ButtonKind::Secondary,
            disabled: true,
        }),
    ));
    cal.children.splice(first_day_pos..first_day_pos, pads);

    let plan =
        compile_render_plan_with_theme(&snap, &layout, 0, ThemeMode::Dark, true).expect("plan");

    assert!(
        !plan.buttons.iter().any(|b| {
            b.id.starts_with("sc-cal-day-pad-")
                || b.action == "sc:cal:noop"
                || b.id == "sc-cal-day-disabled-extra"
        }),
        "calendar hit targets must never include pad/noop/disabled buttons"
    );

    for day in 1..=5u8 {
        let expected_id = format!("sc-cal-day-2027-01-{day:02}");
        let expected_action = format!("sc:cal:day:2027-01-{day:02}");
        let btn = plan
            .buttons
            .iter()
            .find(|b| b.id == expected_id)
            .unwrap_or_else(|| panic!("missing button {expected_id}"));
        let (cx, cy) = center_of(btn.rect);
        let hit = plan
            .hit_button(cx, cy)
            .unwrap_or_else(|| panic!("hit test failed for {expected_id}"));
        assert_eq!(hit.id, expected_id);
        assert_eq!(hit.action, expected_action);
        assert_ne!(hit.action, "sc:cal:noop");
        assert_eq!(
            hit.target,
            ButtonClickTarget::ExecuteAction(expected_action)
        );
    }
}
