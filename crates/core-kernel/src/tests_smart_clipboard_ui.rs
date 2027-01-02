//! Regression & contract tests for R4-P1-13:
//! Smart Clipboard Alfred 6 default 3 low-distraction control buttons,
//! interactive `sc:*` Execute dispatch, on-demand Month Calendar, two-stage progressive `Esc`,
//! and `UiLimits::default()` snapshot validation under 50+ entries.

use super::*;
use crate::smart_clipboard::{days_in_month, parse_iso_calendar_day};
use sparkflow_ui_protocol::{
    Button, ButtonKind, Component, SemanticNode, UiIntent, UiIntentKind, UiLimits, UiStateSnapshot,
    validate_snapshot,
};
use std::{
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tempfile::tempdir;

fn long_ttl_config(dir: &Path) -> KernelConfig {
    let mut config = KernelConfig::new(dir);
    config.clipboard_ttl = Duration::from_secs(180 * 86_400);
    config
}

fn find_node<'a>(root: &'a SemanticNode, id: &str) -> Option<&'a SemanticNode> {
    if root.id == id {
        return Some(root);
    }
    for child in &root.children {
        if let Some(found) = find_node(child, id) {
            return Some(found);
        }
    }
    None
}

fn find_button<'a>(root: &'a SemanticNode, id: &str) -> Option<&'a Button> {
    let node = find_node(root, id)?;
    match &node.component {
        Component::Button(btn) => Some(btn),
        _ => None,
    }
}

fn count_nodes(node: &SemanticNode) -> usize {
    1 + node.children.iter().map(count_nodes).sum::<usize>()
}

fn list_row_ids(snapshot: &UiStateSnapshot) -> Vec<String> {
    let list = snapshot
        .root
        .children
        .iter()
        .find(|node| node.id == "results")
        .expect("results node present");
    list.children.iter().map(|child| child.id.clone()).collect()
}

fn seed_at(kernel: &SparkflowKernel, text: &str, ts_secs: u64) {
    kernel
        .ingest_clipboard_capture_at(
            ClipboardCapture {
                source_app: "Notes".into(),
                source_bundle_id: None,
                text: Some(text.into()),
                media_path: None,
                is_concealed: false,
                is_transient: false,
            },
            UNIX_EPOCH + Duration::from_secs(ts_secs),
        )
        .expect("seed clipboard capture");
}

#[test]
fn r4_p1_13_default_three_quiet_control_buttons_and_interactive_dispatch() {
    let dir = tempdir().expect("tempdir");
    let kernel = SparkflowKernel::open(long_ttl_config(dir.path())).expect("kernel opens");
    let limits = UiLimits::default();
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    seed_at(&kernel, "alpha deployment checklist", now_secs);

    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::KeyPress {
                key: "cmd+shift+v".into(),
            },
        ))
        .expect("open smart clipboard");

    let snap = kernel.snapshot();
    validate_snapshot(&snap, &limits).expect("default snapshot valid");

    // SearchField is child 0 with minimalist placeholder; 3 control buttons sit directly after it.
    assert_eq!(snap.root.children[0].id, "query");
    match &snap.root.children[0].component {
        Component::SearchField(field) => assert_eq!(field.placeholder, "搜索剪贴板历史…"),
        other => panic!("expected SearchField, got {other:?}"),
    }
    assert_eq!(snap.root.children[1].id, "sc-btn-filter");
    assert_eq!(snap.root.children[2].id, "sc-btn-date");
    assert_eq!(snap.root.children[3].id, "sc-btn-semantic");

    let filter_btn = find_button(&snap.root, "sc-btn-filter").expect("filter btn");
    assert_eq!(filter_btn.label, "筛选");
    assert_eq!(filter_btn.action, "sc:toggle:filter");
    assert_eq!(filter_btn.kind, ButtonKind::Secondary);
    assert!(filter_btn.common.accessibility_label.contains("⌘F"));

    let date_btn = find_button(&snap.root, "sc-btn-date").expect("date btn");
    assert_eq!(date_btn.label, "日期");
    assert_eq!(date_btn.action, "sc:toggle:date");
    assert_eq!(date_btn.kind, ButtonKind::Secondary);
    assert!(date_btn.common.accessibility_label.contains("⌘D"));

    let semantic_btn = find_button(&snap.root, "sc-btn-semantic").expect("semantic btn");
    assert_eq!(semantic_btn.label, "语义");
    assert_eq!(semantic_btn.action, "sc:toggle:semantic");
    assert_eq!(semantic_btn.kind, ButtonKind::Secondary);
    assert!(semantic_btn.common.accessibility_label.contains("⌘K"));

    // Collapsed by default: ZERO calendar nodes and ZERO category filter chips.
    assert!(find_node(&snap.root, "sc-calendar").is_none());
    assert!(find_node(&snap.root, "sc-filter-all").is_none());

    // Click `sc:toggle:filter` -> opens filter bar and highlights `sc-btn-filter`.
    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::Execute {
                workflow_id: "sc:toggle:filter".into(),
            },
        ))
        .expect("toggle filter on");
    let snap = kernel.snapshot();
    validate_snapshot(&snap, &limits).expect("filter open valid");
    assert_eq!(
        find_button(&snap.root, "sc-btn-filter")
            .expect("filter btn")
            .kind,
        ButtonKind::Primary
    );
    assert!(find_node(&snap.root, "sc-filter-all").is_some());

    // Click `sc:toggle:filter` again -> collapses filter bar.
    kernel
        .dispatch(UiIntent::new(
            3,
            UiIntentKind::Execute {
                workflow_id: "sc:toggle:filter".into(),
            },
        ))
        .expect("toggle filter off");
    assert!(find_node(&kernel.snapshot().root, "sc-filter-all").is_none());
    assert_eq!(
        find_button(&kernel.snapshot().root, "sc-btn-filter")
            .expect("filter btn")
            .kind,
        ButtonKind::Secondary
    );

    // Click `sc:toggle:semantic` -> enables semantic mode and highlights `sc-btn-semantic`.
    kernel
        .dispatch(UiIntent::new(
            4,
            UiIntentKind::Execute {
                workflow_id: "sc:toggle:semantic".into(),
            },
        ))
        .expect("toggle semantic on");
    let snap = kernel.snapshot();
    validate_snapshot(&snap, &limits).expect("semantic on valid");
    assert_eq!(
        find_button(&snap.root, "sc-btn-semantic")
            .expect("semantic btn")
            .kind,
        ButtonKind::Primary
    );
    assert!(find_node(&snap.root, "sc-semantic-chip").is_some());

    kernel
        .dispatch(UiIntent::new(
            5,
            UiIntentKind::Execute {
                workflow_id: "sc:toggle:semantic".into(),
            },
        ))
        .expect("toggle semantic off");
    assert!(find_node(&kernel.snapshot().root, "sc-semantic-chip").is_none());
    assert_eq!(
        find_button(&kernel.snapshot().root, "sc-btn-semantic")
            .expect("semantic btn")
            .kind,
        ButtonKind::Secondary
    );

    // Click `sc:toggle:date` -> opens calendar and highlights `sc-btn-date`, click again -> 0 calendar nodes!
    kernel
        .dispatch(UiIntent::new(
            6,
            UiIntentKind::Execute {
                workflow_id: "sc:toggle:date".into(),
            },
        ))
        .expect("toggle date on");
    let snap = kernel.snapshot();
    validate_snapshot(&snap, &limits).expect("calendar open valid");
    assert!(find_node(&snap.root, "sc-calendar").is_some());
    assert_eq!(
        find_button(&snap.root, "sc-btn-date")
            .expect("date btn")
            .kind,
        ButtonKind::Primary
    );

    kernel
        .dispatch(UiIntent::new(
            7,
            UiIntentKind::Execute {
                workflow_id: "sc:toggle:date".into(),
            },
        ))
        .expect("toggle date off");
    assert!(find_node(&kernel.snapshot().root, "sc-calendar").is_none());
    assert_eq!(
        find_button(&kernel.snapshot().root, "sc-btn-date")
            .expect("date btn")
            .kind,
        ButtonKind::Secondary
    );
}

#[test]
fn r4_p1_13_on_demand_month_calendar_presets_day_selection_and_alt_arrow_sync() {
    let dir = tempdir().expect("tempdir");
    let kernel = SparkflowKernel::open(long_ttl_config(dir.path())).expect("kernel opens");
    kernel
        .set_smart_clipboard_tz_offset_secs(0)
        .expect("fixed UTC tz for deterministic seed timestamps");
    let limits = UiLimits::default();
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let today_start = (now_secs / 86_400) * 86_400;

    // Seed entries: today, 2 days ago, 5 days ago, and 35 days ago (guaranteed previous month).
    seed_at(&kernel, "entry-today", today_start + 3_600);
    seed_at(
        &kernel,
        "entry-two-days-ago",
        today_start - 2 * 86_400 + 3_600,
    );
    seed_at(
        &kernel,
        "entry-five-days-ago",
        today_start - 5 * 86_400 + 3_600,
    );
    seed_at(
        &kernel,
        "entry-prev-month",
        today_start - 35 * 86_400 + 3_600,
    );

    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::KeyPress {
                key: "cmd+shift+v".into(),
            },
        ))
        .expect("open smart clipboard");

    // Open calendar via button action.
    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::Execute {
                workflow_id: "sc:toggle:date".into(),
            },
        ))
        .expect("open calendar");
    let state0 = kernel.smart_clipboard_state().expect("state");
    assert!(state0.calendar_visible);
    assert!(state0.calendar_year >= 2020);
    assert!((1..=12).contains(&state0.calendar_month));

    let cal_snap = kernel.snapshot();
    validate_snapshot(&cal_snap, &limits).expect("calendar snapshot valid");
    assert_eq!(
        find_button(&cal_snap.root, "sc-cal-prev")
            .expect("prev")
            .action,
        "sc:cal:prev-month"
    );
    assert_eq!(
        find_button(&cal_snap.root, "sc-cal-next")
            .expect("next")
            .action,
        "sc:cal:next-month"
    );
    let expected_days = days_in_month(state0.calendar_year, state0.calendar_month);
    for day in 1..=expected_days {
        let day_id = format!(
            "sc-cal-day-{:04}-{:02}-{:02}",
            state0.calendar_year, state0.calendar_month, day
        );
        assert!(
            find_button(&cal_snap.root, &day_id).is_some(),
            "missing {day_id}"
        );
    }

    // Preset: today -> 1 entry.
    kernel
        .dispatch(UiIntent::new(
            3,
            UiIntentKind::Execute {
                workflow_id: "sc:date:preset:today".into(),
            },
        ))
        .expect("preset today");
    assert_eq!(list_row_ids(&kernel.snapshot()).len(), 1);
    assert_eq!(
        kernel.smart_clipboard_state().expect("state").date_filter,
        ClipboardDateFilter::Today
    );

    // Preset: last3d -> 2 entries (today + 2 days ago).
    kernel
        .dispatch(UiIntent::new(
            4,
            UiIntentKind::Execute {
                workflow_id: "sc:date:preset:last3d".into(),
            },
        ))
        .expect("preset last3d");
    assert_eq!(list_row_ids(&kernel.snapshot()).len(), 2);
    assert_eq!(
        kernel.smart_clipboard_state().expect("state").date_filter,
        ClipboardDateFilter::Last3Days
    );

    // Preset: last7d -> 3 entries.
    kernel
        .dispatch(UiIntent::new(
            5,
            UiIntentKind::Execute {
                workflow_id: "sc:date:preset:last7d".into(),
            },
        ))
        .expect("preset last7d");
    assert_eq!(list_row_ids(&kernel.snapshot()).len(), 3);

    // Preset: month -> ThisMonth; all -> Off (4 entries).
    kernel
        .dispatch(UiIntent::new(
            6,
            UiIntentKind::Execute {
                workflow_id: "sc:date:preset:month".into(),
            },
        ))
        .expect("preset month");
    assert_eq!(
        kernel.smart_clipboard_state().expect("state").date_filter,
        ClipboardDateFilter::ThisMonth
    );

    kernel
        .dispatch(UiIntent::new(
            7,
            UiIntentKind::Execute {
                workflow_id: "sc:date:preset:all".into(),
            },
        ))
        .expect("preset all");
    assert_eq!(list_row_ids(&kernel.snapshot()).len(), 4);

    // Navigate calendar prev-month & next-month.
    let (init_y, init_m) = (state0.calendar_year, state0.calendar_month);
    kernel
        .dispatch(UiIntent::new(
            8,
            UiIntentKind::Execute {
                workflow_id: "sc:cal:prev-month".into(),
            },
        ))
        .expect("prev month");
    let prev_state = kernel.smart_clipboard_state().expect("state");
    let (exp_prev_y, exp_prev_m) = if init_m == 1 {
        (init_y - 1, 12)
    } else {
        (init_y, init_m - 1)
    };
    assert_eq!(
        (prev_state.calendar_year, prev_state.calendar_month),
        (exp_prev_y, exp_prev_m)
    );

    kernel
        .dispatch(UiIntent::new(
            9,
            UiIntentKind::Execute {
                workflow_id: "sc:cal:next-month".into(),
            },
        ))
        .expect("next month");
    let back_state = kernel.smart_clipboard_state().expect("state");
    assert_eq!(
        (back_state.calendar_year, back_state.calendar_month),
        (init_y, init_m)
    );

    // Step backward to exact day of `entry-prev-month` via `sc:cal:day:YYYY-MM-DD`.
    let prev_day_filter = ClipboardDateFilter::DayOffset(-35);
    let label = prev_day_filter
        .chip_label(now_secs, 0)
        .expect("chip label for -35d");
    let iso_day = label.strip_prefix("日期: ").expect("iso prefix");
    let (py, pm, pd) = parse_iso_calendar_day(iso_day).expect("valid iso day");

    kernel
        .dispatch(UiIntent::new(
            10,
            UiIntentKind::Execute {
                workflow_id: format!("sc:cal:day:{iso_day}"),
            },
        ))
        .expect("select exact calendar day");
    let exact_snap = kernel.snapshot();
    validate_snapshot(&exact_snap, &limits).expect("custom day snapshot valid");
    assert_eq!(list_row_ids(&exact_snap).len(), 1);
    assert!(!kernel.last_outcome().expect("outcome").should_hide_panel);
    let exact_state = kernel.smart_clipboard_state().expect("state");
    assert_eq!(
        exact_state.date_filter,
        ClipboardDateFilter::CustomDay {
            year: py,
            month: pm,
            day: pd,
        }
    );
    assert_eq!(
        (exact_state.calendar_year, exact_state.calendar_month),
        (py, pm)
    );
    let selected_btn =
        find_button(&exact_snap.root, &format!("sc-cal-day-{iso_day}")).expect("day btn");
    assert_eq!(selected_btn.kind, ButtonKind::Primary);
    assert!(selected_btn.label.ends_with('•'));
    assert!(selected_btn.common.accessibility_label.contains("有记录"));

    // Invalid calendar dates fail closed.
    assert!(
        kernel
            .dispatch(UiIntent::new(
                11,
                UiIntentKind::Execute {
                    workflow_id: "sc:cal:day:2026-02-30".into(),
                },
            ))
            .is_err()
    );

    // Alt+Left from CustomDay steps day backward and keeps `(calendar_year, calendar_month)` synced!
    kernel
        .dispatch(UiIntent::new(
            12,
            UiIntentKind::KeyPress {
                key: "alt+left".into(),
            },
        ))
        .expect("alt+left steps CustomDay");
    let stepped = kernel.smart_clipboard_state().expect("state");
    match stepped.date_filter {
        ClipboardDateFilter::CustomDay { year, month, .. } => {
            assert_eq!(
                (stepped.calendar_year, stepped.calendar_month),
                (year, month)
            );
        }
        other => panic!("expected CustomDay after alt+left, got {other:?}"),
    }
}

#[test]
fn r4_p1_13_two_stage_progressive_esc_collapses_controls_before_clearing_or_closing() {
    let dir = tempdir().expect("tempdir");
    let kernel = SparkflowKernel::open(long_ttl_config(dir.path())).expect("kernel opens");
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    seed_at(&kernel, "alpha-item", now_secs);

    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::KeyPress {
                key: "cmd+shift+v".into(),
            },
        ))
        .expect("open smart clipboard");
    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::SearchChanged {
                query: "alpha".into(),
            },
        ))
        .expect("type query");
    kernel
        .dispatch(UiIntent::new(
            3,
            UiIntentKind::Execute {
                workflow_id: "sc:toggle:date".into(),
            },
        ))
        .expect("open calendar");
    assert!(
        kernel
            .smart_clipboard_state()
            .expect("state")
            .calendar_visible
    );

    // Stage 1: Esc collapses open calendar WITHOUT clearing query or closing panel!
    kernel
        .dispatch(UiIntent::new(
            4,
            UiIntentKind::KeyPress {
                key: "Escape".into(),
            },
        ))
        .expect("esc collapses calendar");
    let s1 = kernel.smart_clipboard_state().expect("still active");
    assert!(!s1.calendar_visible);
    assert_eq!(s1.keyword, "alpha");
    assert!(find_node(&kernel.snapshot().root, "sc-calendar").is_none());
    assert!(!kernel.last_outcome().expect("outcome").should_hide_panel);

    // Also verify filter bar collapses on Esc before clearing query.
    kernel
        .dispatch(UiIntent::new(
            5,
            UiIntentKind::Execute {
                workflow_id: "sc:toggle:filter".into(),
            },
        ))
        .expect("open filter bar");
    kernel
        .dispatch(UiIntent::new(
            6,
            UiIntentKind::KeyPress {
                key: "Escape".into(),
            },
        ))
        .expect("esc collapses filter bar");
    let s2 = kernel.smart_clipboard_state().expect("still active");
    assert!(!s2.filter_bar_visible);
    assert_eq!(s2.keyword, "alpha");
    assert!(!kernel.last_outcome().expect("outcome").should_hide_panel);

    // Stage 2: Next Esc clears search query while keeping panel open.
    kernel
        .dispatch(UiIntent::new(
            7,
            UiIntentKind::KeyPress {
                key: "Escape".into(),
            },
        ))
        .expect("esc clears query");
    let s3 = kernel.smart_clipboard_state().expect("still active");
    assert!(s3.keyword.is_empty());
    assert!(!kernel.last_outcome().expect("outcome").should_hide_panel);

    // Stage 3: Final Esc closes Smart Clipboard panel.
    kernel
        .dispatch(UiIntent::new(
            8,
            UiIntentKind::KeyPress {
                key: "Escape".into(),
            },
        ))
        .expect("esc closes panel");
    assert!(!kernel.is_smart_clipboard_active());
    assert!(kernel.last_outcome().expect("outcome").should_hide_panel);
}

#[test]
fn r4_p1_13_validate_snapshot_passes_with_50_entries_filter_bar_and_open_calendar() {
    let dir = tempdir().expect("tempdir");
    let kernel = SparkflowKernel::open(long_ttl_config(dir.path())).expect("kernel opens");
    let limits = UiLimits::default();
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    for i in 0..55_u64 {
        seed_at(
            &kernel,
            &format!("clipboard-history-entry-{i:02}"),
            now_secs.saturating_sub(i * 60),
        );
    }

    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::KeyPress {
                key: "cmd+shift+v".into(),
            },
        ))
        .expect("open smart clipboard");
    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::KeyPress {
                key: "cmd+f".into(),
            },
        ))
        .expect("open filter bar");
    kernel
        .dispatch(UiIntent::new(
            3,
            UiIntentKind::Execute {
                workflow_id: "sc:toggle:date".into(),
            },
        ))
        .expect("open month calendar");
    kernel
        .dispatch(UiIntent::new(
            4,
            UiIntentKind::KeyPress {
                key: "cmd+k".into(),
            },
        ))
        .expect("enable semantic mode");

    let snap = kernel.snapshot();
    validate_snapshot(&snap, &limits).expect("55 entries + filter bar + calendar must validate");
    assert_eq!(list_row_ids(&snap).len(), 55);
    assert!(find_node(&snap.root, "sc-calendar").is_some());
    assert!(find_node(&snap.root, "sc-filter-all").is_some());
    let total_nodes = count_nodes(&snap.root);
    assert!(
        total_nodes <= limits.max_nodes,
        "total nodes {total_nodes} exceeds limit {}",
        limits.max_nodes
    );
}
