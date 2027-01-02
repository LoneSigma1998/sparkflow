//! Cross-platform layout, extraction, and action-preserving click dispatch for
//! Smart Clipboard quiet search-row controls, on-demand month calendar buttons,
//! auxiliary action buttons, and permission confirmation buttons.
//!
//! Keeping snapshot extraction, non-overlapping geometry, and button target
//! routing in pure Rust allows deterministic verification on both macOS and
//! non-macOS hosts while AppKit views stay thin in `smart_controls_macos.rs`.

use sparkflow_ui_protocol::{
    Button, ButtonKind, Chip, Component, KeyboardMode, SemanticNode, UiIntent, UiIntentKind,
    UiStateSnapshot,
};

use crate::layout::PanelLayout;
use crate::types::{DecisionSink, IntentSink, RefreshCallback};

/// Canonical node IDs for the 3 Smart Clipboard quiet search-row controls.
pub const SEARCH_ROW_CONTROL_IDS: [&str; 3] = ["sc-btn-filter", "sc-btn-date", "sc-btn-semantic"];
/// Node ID for the on-demand Smart Clipboard month calendar container.
pub const CALENDAR_NODE_ID: &str = "sc-calendar";
/// Node ID for the on-demand Large Type (`⌘L`) presentation overlay.
pub const LARGETYPE_OVERLAY_NODE_ID: &str = "largetype-overlay";
/// Quiet icon button width & height in points (28×28pt Alfred 6 baseline).
pub const SEARCH_ROW_CONTROL_SIZE: f64 = 28.0;
/// Horizontal spacing between adjacent quiet icon buttons in the search row.
pub const SEARCH_ROW_CONTROL_GAP: f64 = 3.0;
/// Right inset from the search box inner border to the rightmost icon button.
pub const SEARCH_ROW_CONTROL_RIGHT_INSET: f64 = 5.0;
/// Horizontal gap between the search text field and the first icon button.
pub const SEARCH_ROW_TEXT_CONTROL_GAP: f64 = 6.0;
/// Alfred 6 low-opacity styling when a quiet search-row control is inactive.
pub const SEARCH_ROW_INACTIVE_ALPHA: f64 = 0.55;
/// Full opacity when a quiet search-row control is active (`ButtonKind::Primary`).
pub const SEARCH_ROW_ACTIVE_ALPHA: f64 = 1.0;

/// Semantic icon classification for the 3 Smart Clipboard search-row controls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchControlKind {
    Filter,
    Date,
    Semantic,
}

impl SearchControlKind {
    #[must_use]
    pub fn from_id(id: &str) -> Option<Self> {
        match id {
            "sc-btn-filter" => Some(Self::Filter),
            "sc-btn-date" => Some(Self::Date),
            "sc-btn-semantic" => Some(Self::Semantic),
            _ => None,
        }
    }

    /// Crisp macOS SF Symbol name (universally available on macOS 11+).
    #[must_use]
    pub const fn sf_symbol(self) -> &'static str {
        match self {
            Self::Filter => "line.3.horizontal.decrease",
            Self::Date => "calendar",
            Self::Semantic => "sparkles",
        }
    }

    /// Fallback glyph if an SF Symbol fails to load on a custom environment.
    #[must_use]
    pub const fn fallback_glyph(self) -> &'static str {
        match self {
            Self::Filter => "⏷",
            Self::Date => "◫",
            Self::Semantic => "✦",
        }
    }
}

/// Extracted & laid-out 28×28pt quiet icon button positioned inside the search bar.
#[derive(Debug, Clone, PartialEq)]
pub struct SearchRowControlSpec {
    pub id: String,
    pub label: String,
    pub tooltip: String,
    pub accessibility_label: String,
    pub action: String,
    pub active: bool,
    pub opacity: f64,
    pub kind: SearchControlKind,
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

/// Computed geometry for the search text field and any right-aligned quiet
/// icon controls inside the 38pt Plain Surface search row.
#[derive(Debug, Clone, PartialEq)]
pub struct SearchRowLayout {
    pub search_x: f64,
    pub search_y: f64,
    pub search_width: f64,
    pub search_height: f64,
    pub hide_shortcut_hint: bool,
    pub controls: Vec<SearchRowControlSpec>,
}

/// Simple axis-aligned rectangle in AppKit bottom-left coordinates.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ControlRect {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

/// Placed clickable button inside the on-demand `sc-calendar` card.
#[derive(Debug, Clone, PartialEq)]
pub struct CalendarButtonPlacement {
    pub id: String,
    pub label: String,
    pub tooltip: String,
    pub accessibility_label: String,
    pub action: String,
    pub active: bool,
    pub is_day: bool,
    pub rect: ControlRect,
}

/// Computed geometry for the on-demand `sc-calendar` panel in the right pane.
#[derive(Debug, Clone, PartialEq)]
pub struct CalendarCardLayout {
    pub card_rect: ControlRect,
    pub month_title: String,
    pub month_label_rect: ControlRect,
    pub buttons: Vec<CalendarButtonPlacement>,
    pub bottom_y: f64,
}

/// Explicit permission-confirm button target (ONLY for the `PermissionConfirm`
/// modal's decision buttons).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PermissionDecisionTarget {
    pub decision_index: usize,
    pub allowed: bool,
}

/// Action-preserving click target stored for every rendered `NSButton`.
///
/// Strict invariant: ONLY the confirmation buttons rendered when
/// `KeyboardMode::PermissionConfirm` map to [`ButtonTarget::PermissionDecision`].
/// All other `Component::Button` nodes (search-row controls, on-demand calendar
/// buttons, auxiliary action buttons) map to [`ButtonTarget::ExecuteAction`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ButtonTarget {
    ExecuteAction(String),
    PermissionDecision(PermissionDecisionTarget),
}

/// Per-frame registry mapping native button tag offsets to typed [`ButtonTarget`]s.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ButtonTargetRegistry {
    targets: Vec<ButtonTarget>,
}

impl ButtonTargetRegistry {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            targets: Vec::new(),
        }
    }

    pub fn clear(&mut self) {
        self.targets.clear();
    }

    pub fn register(&mut self, target: ButtonTarget) -> usize {
        let slot = self.targets.len();
        self.targets.push(target);
        slot
    }

    #[must_use]
    pub fn get(&self, slot: usize) -> Option<&ButtonTarget> {
        self.targets.get(slot)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.targets.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.targets.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (usize, &ButtonTarget)> {
        self.targets.iter().enumerate()
    }
}

/// Outcome of dispatching a registered button click through the shell sinks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ButtonDispatchOutcome {
    pub dispatched: bool,
    pub should_arm_auto_hide: bool,
}

/// Dispatches a clicked [`ButtonTarget`] without conflating non-confirm
/// `ExecuteAction` buttons with `PermissionDecision`.
pub fn dispatch_button_target(
    target: &ButtonTarget,
    sequence: u64,
    sink: Option<&IntentSink>,
    decisions: Option<&DecisionSink>,
    completion: RefreshCallback,
) -> ButtonDispatchOutcome {
    match target {
        ButtonTarget::ExecuteAction(action) => {
            if action.trim().is_empty() {
                return ButtonDispatchOutcome {
                    dispatched: false,
                    should_arm_auto_hide: false,
                };
            }
            if let Some(sink) = sink {
                sink(
                    UiIntent::new(
                        sequence,
                        UiIntentKind::Execute {
                            workflow_id: action.clone(),
                        },
                    ),
                    completion,
                );
                return ButtonDispatchOutcome {
                    dispatched: true,
                    should_arm_auto_hide: !action.starts_with("sc:"),
                };
            }
            ButtonDispatchOutcome {
                dispatched: false,
                should_arm_auto_hide: false,
            }
        }
        ButtonTarget::PermissionDecision(decision) => {
            if let Some(decisions) = decisions {
                decisions(decision.decision_index, completion);
                return ButtonDispatchOutcome {
                    dispatched: true,
                    should_arm_auto_hide: true,
                };
            }
            if let Some(sink) = sink {
                sink(
                    UiIntent::new(
                        sequence,
                        UiIntentKind::PermissionDecision {
                            allowed: decision.allowed,
                        },
                    ),
                    completion,
                );
                return ButtonDispatchOutcome {
                    dispatched: true,
                    should_arm_auto_hide: true,
                };
            }
            ButtonDispatchOutcome {
                dispatched: false,
                should_arm_auto_hide: false,
            }
        }
    }
}

/// Returns `true` if `id` is one of the 3 Smart Clipboard quiet search-row controls.
#[must_use]
pub fn is_search_row_control_id(id: &str) -> bool {
    SearchControlKind::from_id(id).is_some()
}

/// Extracts the Smart Clipboard search-row `Component::Button` nodes in snapshot
/// order (`sc-btn-filter`, `sc-btn-date`, `sc-btn-semantic`).
#[must_use]
pub fn extract_search_row_controls(root: &SemanticNode) -> Vec<&Button> {
    let mut found = Vec::with_capacity(SEARCH_ROW_CONTROL_IDS.len());
    collect_search_row_controls(root, &mut found);
    found
}

fn collect_search_row_controls<'a>(node: &'a SemanticNode, out: &mut Vec<&'a Button>) {
    if let Component::Button(button) = &node.component
        && is_search_row_control_id(&button.common.id)
    {
        out.push(button);
    }
    for child in &node.children {
        collect_search_row_controls(child, out);
    }
}

/// Computes right-aligned 28×28pt placements for Smart Clipboard search-row
/// controls and shrinks the search text field so it never overlaps them.
#[must_use]
pub fn layout_search_row(root: &SemanticNode, layout: PanelLayout) -> SearchRowLayout {
    let bg_x = 16.0;
    let bg_y = layout.height - 54.0;
    let bg_width = layout.left_width - 32.0;
    let bg_right = bg_x + bg_width;
    let search_x = 42.0;
    let search_y = layout.height - 46.0;
    let search_height = 22.0;

    let raw_controls = extract_search_row_controls(root);
    if raw_controls.is_empty() {
        return SearchRowLayout {
            search_x,
            search_y,
            search_width: layout.left_width - 88.0,
            search_height,
            hide_shortcut_hint: false,
            controls: Vec::new(),
        };
    }

    let count = raw_controls.len();
    let total_controls_width = (count as f64) * SEARCH_ROW_CONTROL_SIZE
        + (count.saturating_sub(1) as f64) * SEARCH_ROW_CONTROL_GAP;
    let controls_left = bg_right - SEARCH_ROW_CONTROL_RIGHT_INSET - total_controls_width;
    let btn_y = bg_y + (layout.search_height - SEARCH_ROW_CONTROL_SIZE) / 2.0;
    let search_width = (controls_left - SEARCH_ROW_TEXT_CONTROL_GAP - search_x).max(48.0);

    let mut controls = Vec::with_capacity(count);
    for (index, button) in raw_controls.into_iter().enumerate() {
        let Some(kind) = SearchControlKind::from_id(&button.common.id) else {
            continue;
        };
        let active = button.kind == ButtonKind::Primary;
        let opacity = if active {
            SEARCH_ROW_ACTIVE_ALPHA
        } else {
            SEARCH_ROW_INACTIVE_ALPHA
        };
        let tooltip = button_tooltip(button);
        let accessibility_label = if button.common.accessibility_label.trim().is_empty() {
            button.label.clone()
        } else {
            button.common.accessibility_label.clone()
        };
        let x = controls_left + (index as f64) * (SEARCH_ROW_CONTROL_SIZE + SEARCH_ROW_CONTROL_GAP);
        controls.push(SearchRowControlSpec {
            id: button.common.id.clone(),
            label: button.label.clone(),
            tooltip,
            accessibility_label,
            action: button.action.clone(),
            active,
            opacity,
            kind,
            x,
            y: btn_y,
            width: SEARCH_ROW_CONTROL_SIZE,
            height: SEARCH_ROW_CONTROL_SIZE,
        });
    }

    SearchRowLayout {
        search_x,
        search_y,
        search_width,
        search_height,
        hide_shortcut_hint: true,
        controls,
    }
}

/// Finds the on-demand `sc-calendar` container node if currently present.
#[must_use]
pub fn find_calendar_node(root: &SemanticNode) -> Option<&SemanticNode> {
    if is_calendar_node(root) {
        return Some(root);
    }
    root.children.iter().find_map(find_calendar_node)
}

/// Returns `true` when the snapshot currently mounts a dismissible overlay:
/// Smart Clipboard (`sc-calendar` or `sc-filter-*`) or Large Type (`largetype-overlay`).
#[must_use]
pub fn snapshot_has_dismissible_overlay(snapshot: &UiStateSnapshot) -> bool {
    has_dismissible_overlay_node(&snapshot.root)
}

fn has_dismissible_overlay_node(node: &SemanticNode) -> bool {
    if is_calendar_node(node) || is_largetype_overlay_node(node) {
        return true;
    }
    if node.id.starts_with("sc-filter-") {
        return true;
    }
    if matches!(
        &node.component,
        Component::Chip(chip) if chip.common.id.starts_with("sc-filter-")
    ) {
        return true;
    }
    node.children.iter().any(has_dismissible_overlay_node)
}

fn is_largetype_overlay_node(node: &SemanticNode) -> bool {
    node.id == LARGETYPE_OVERLAY_NODE_ID
        || node
            .component
            .common()
            .is_some_and(|common| common.id == LARGETYPE_OVERLAY_NODE_ID)
}

fn is_calendar_node(node: &SemanticNode) -> bool {
    if node.id == CALENDAR_NODE_ID {
        return true;
    }
    matches!(
        &node.component,
        Component::ActionCard(card) if card.common.id == CALENDAR_NODE_ID
    )
}

/// Collects left-rail filter/status `Component::Chip` nodes while excluding
/// chips embedded inside the on-demand `sc-calendar` card (such as `sc-cal-month`).
#[must_use]
pub fn collect_left_rail_chips(root: &SemanticNode) -> Vec<&Chip> {
    let mut chips = Vec::new();
    collect_left_rail_chips_rec(root, &mut chips);
    chips
}

fn collect_left_rail_chips_rec<'a>(node: &'a SemanticNode, out: &mut Vec<&'a Chip>) {
    if is_calendar_node(node) {
        return;
    }
    if let Component::Chip(chip) = &node.component {
        out.push(chip);
    }
    for child in &node.children {
        collect_left_rail_chips_rec(child, out);
    }
}

/// Collects ONLY the confirmation dialog buttons when the snapshot is in
/// `KeyboardMode::PermissionConfirm` (capped at `decision_count`).
#[must_use]
pub fn collect_confirm_buttons(snapshot: &UiStateSnapshot) -> Vec<&Button> {
    if snapshot.keyboard.mode != KeyboardMode::PermissionConfirm {
        return Vec::new();
    }
    let mut buttons = Vec::new();
    collect_confirm_buttons_rec(
        &snapshot.root,
        snapshot.keyboard.decision_count,
        &mut buttons,
    );
    buttons
}

fn collect_confirm_buttons_rec<'a>(
    node: &'a SemanticNode,
    limit: usize,
    out: &mut Vec<&'a Button>,
) {
    if out.len() >= limit || is_calendar_node(node) {
        return;
    }
    if let Component::Button(button) = &node.component
        && !is_search_row_control_id(&button.common.id)
    {
        out.push(button);
        if out.len() >= limit {
            return;
        }
    }
    for child in &node.children {
        collect_confirm_buttons_rec(child, limit, out);
        if out.len() >= limit {
            return;
        }
    }
}

/// Collects all non-confirm auxiliary `Component::Button` nodes that are not
/// already rendered as search-row controls or inside `sc-calendar`.
#[must_use]
pub fn collect_auxiliary_buttons(snapshot: &UiStateSnapshot) -> Vec<&Button> {
    let is_confirm = snapshot.keyboard.mode == KeyboardMode::PermissionConfirm;
    let skip_confirm_count = if is_confirm {
        snapshot.keyboard.decision_count
    } else {
        0
    };
    let mut skipped_confirm = 0usize;
    let mut out = Vec::new();
    collect_auxiliary_buttons_rec(
        &snapshot.root,
        skip_confirm_count,
        &mut skipped_confirm,
        &mut out,
    );
    out
}

fn collect_auxiliary_buttons_rec<'a>(
    node: &'a SemanticNode,
    skip_confirm_count: usize,
    skipped_confirm: &mut usize,
    out: &mut Vec<&'a Button>,
) {
    if is_calendar_node(node) {
        return;
    }
    if let Component::Button(button) = &node.component
        && !is_search_row_control_id(&button.common.id)
    {
        if *skipped_confirm < skip_confirm_count {
            *skipped_confirm += 1;
        } else {
            out.push(button);
        }
    }
    for child in &node.children {
        collect_auxiliary_buttons_rec(child, skip_confirm_count, skipped_confirm, out);
    }
}

/// Computes a compact, non-overlapping native layout for the on-demand
/// `sc-calendar` container (month header + quick presets + 7-column day grid).
#[must_use]
pub fn layout_calendar_card(
    calendar: &SemanticNode,
    x: f64,
    top_y: f64,
    width: f64,
) -> CalendarCardLayout {
    let pad = 10.0;
    let inner_x = x + pad;
    let inner_w = (width - pad * 2.0).max(160.0);
    let header_h = 24.0;
    let preset_h = 24.0;
    let day_h = 22.0;
    let row_gap = 4.0;
    let section_gap = 8.0;

    let mut presets: Vec<&Button> = Vec::new();
    let mut prev_btn: Option<&Button> = None;
    let mut next_btn: Option<&Button> = None;
    let mut days: Vec<&Button> = Vec::new();
    let mut month_title = match &calendar.component {
        Component::ActionCard(card) if !card.title.trim().is_empty() => card.title.clone(),
        _ => calendar.accessibility_label.clone(),
    };

    for child in &calendar.children {
        match &child.component {
            Component::Chip(chip) if chip.common.id == "sc-cal-month" => {
                if !chip.text.trim().is_empty() {
                    month_title = chip.text.clone();
                }
            }
            Component::Button(button) => {
                if button.common.id == "sc-cal-prev" || button.action == "sc:cal:prev-month" {
                    prev_btn = Some(button);
                } else if button.common.id == "sc-cal-next" || button.action == "sc:cal:next-month"
                {
                    next_btn = Some(button);
                } else if button.common.id.starts_with("sc-cal-day-")
                    || button.action.starts_with("sc:cal:day:")
                {
                    days.push(button);
                } else {
                    presets.push(button);
                }
            }
            _ => {}
        }
    }

    let day_rows = if days.is_empty() {
        0
    } else {
        days.len().div_ceil(7)
    };
    let preset_block_h = if presets.is_empty() {
        0.0
    } else {
        section_gap + preset_h
    };
    let days_block_h = if day_rows == 0 {
        0.0
    } else {
        section_gap + (day_rows as f64) * day_h + (day_rows.saturating_sub(1) as f64) * row_gap
    };
    let card_height = pad * 2.0 + header_h + preset_block_h + days_block_h;
    let card_y = top_y - card_height;

    let mut buttons = Vec::with_capacity(presets.len() + days.len() + 2);
    let header_y = top_y - pad - header_h;
    let nav_w = 28.0;
    if let Some(prev) = prev_btn {
        buttons.push(calendar_button(
            prev,
            false,
            ControlRect {
                x: inner_x,
                y: header_y,
                width: nav_w,
                height: header_h,
            },
        ));
    }
    let month_label_rect = ControlRect {
        x: inner_x + nav_w + 6.0,
        y: header_y + 3.0,
        width: (inner_w - (nav_w + 6.0) * 2.0).max(40.0),
        height: 18.0,
    };
    if let Some(next) = next_btn {
        buttons.push(calendar_button(
            next,
            false,
            ControlRect {
                x: inner_x + inner_w - nav_w,
                y: header_y,
                width: nav_w,
                height: header_h,
            },
        ));
    }

    let mut cursor_top = header_y;
    if !presets.is_empty() {
        let preset_y = cursor_top - section_gap - preset_h;
        let col_gap = 4.0;
        let count = presets.len();
        let btn_w =
            ((inner_w - col_gap * (count.saturating_sub(1) as f64)) / count as f64).max(36.0);
        for (index, preset) in presets.iter().enumerate() {
            let bx = inner_x + (index as f64) * (btn_w + col_gap);
            buttons.push(calendar_button(
                preset,
                false,
                ControlRect {
                    x: bx,
                    y: preset_y,
                    width: btn_w,
                    height: preset_h,
                },
            ));
        }
        cursor_top = preset_y;
    }

    if !days.is_empty() {
        let grid_top = cursor_top - section_gap;
        let col_gap = 4.0;
        let day_w = ((inner_w - col_gap * 6.0) / 7.0).max(24.0);
        for (index, day) in days.iter().enumerate() {
            let col = index % 7;
            let row = index / 7;
            let bx = inner_x + (col as f64) * (day_w + col_gap);
            let by = grid_top - day_h - (row as f64) * (day_h + row_gap);
            buttons.push(calendar_button(
                day,
                true,
                ControlRect {
                    x: bx,
                    y: by,
                    width: day_w,
                    height: day_h,
                },
            ));
        }
    }

    CalendarCardLayout {
        card_rect: ControlRect {
            x,
            y: card_y,
            width,
            height: card_height,
        },
        month_title,
        month_label_rect,
        buttons,
        bottom_y: card_y - 10.0,
    }
}

fn calendar_button(button: &Button, is_day: bool, rect: ControlRect) -> CalendarButtonPlacement {
    CalendarButtonPlacement {
        id: button.common.id.clone(),
        label: button.label.clone(),
        tooltip: button_tooltip(button),
        accessibility_label: if button.common.accessibility_label.trim().is_empty() {
            button.label.clone()
        } else {
            button.common.accessibility_label.clone()
        },
        action: button.action.clone(),
        active: button.kind == ButtonKind::Primary,
        is_day,
        rect,
    }
}

pub(crate) fn button_tooltip(button: &Button) -> String {
    button
        .common
        .description
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| button.label.clone())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use sparkflow_ui_protocol::{
        ActionCard, ChipTone, KeyboardState, List, Notice, NoticeTone, PrimitiveCommon, RiskLevel,
        SearchField, ThemeTokens, UiCapabilities,
    };

    use super::*;

    fn make_button(id: &str, label: &str, desc: &str, action: &str, active: bool) -> SemanticNode {
        SemanticNode::new(
            id,
            desc,
            Component::Button(Button {
                common: PrimitiveCommon::new(id, desc).with_description(desc),
                label: label.to_owned(),
                action: action.to_owned(),
                kind: if active {
                    ButtonKind::Primary
                } else {
                    ButtonKind::Secondary
                },
                disabled: false,
            }),
        )
    }

    pub(crate) fn sample_smart_clipboard_snapshot(
        filter_active: bool,
        date_active: bool,
        semantic_active: bool,
        calendar_visible: bool,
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
                "按分类筛选 (⌘F)",
                "sc:toggle:filter",
                filter_active,
            ),
            make_button(
                "sc-btn-date",
                "日期",
                "日期与月历筛选 (⌘D)",
                "sc:toggle:date",
                date_active,
            ),
            make_button(
                "sc-btn-semantic",
                "语义",
                "本地脱敏语义搜索 (⌘K / ?)",
                "sc:toggle:semantic",
                semantic_active,
            ),
        ];

        if calendar_visible {
            let mut cal_children = vec![
                make_button(
                    "sc-date-preset-today",
                    "今天",
                    "快捷日期筛选：今天",
                    "sc:date:preset:today",
                    true,
                ),
                make_button(
                    "sc-date-preset-last3d",
                    "最近3天",
                    "快捷日期筛选：最近3天",
                    "sc:date:preset:last3d",
                    false,
                ),
                make_button(
                    "sc-date-preset-last7d",
                    "最近7天",
                    "快捷日期筛选：最近7天",
                    "sc:date:preset:last7d",
                    false,
                ),
                make_button(
                    "sc-date-preset-month",
                    "本月",
                    "快捷日期筛选：本月",
                    "sc:date:preset:month",
                    false,
                ),
                make_button(
                    "sc-date-preset-all",
                    "全部日期",
                    "快捷日期筛选：全部日期",
                    "sc:date:preset:all",
                    false,
                ),
                make_button("sc-cal-prev", "◀", "上个月", "sc:cal:prev-month", false),
                SemanticNode::new(
                    "sc-cal-month",
                    "当前月份 2026年04月",
                    Component::Chip(Chip {
                        common: PrimitiveCommon::new("sc-cal-month", "当前月份 2026年04月"),
                        text: "2026年04月".into(),
                        tone: ChipTone::Neutral,
                        removable: false,
                    }),
                ),
                make_button("sc-cal-next", "▶", "下个月", "sc:cal:next-month", false),
            ];
            for day in 1..=30 {
                let iso = format!("2026-04-{day:02}");
                cal_children.push(make_button(
                    &format!("sc-cal-day-{iso}"),
                    &format!("{day}"),
                    &iso,
                    &format!("sc:cal:day:{iso}"),
                    day == 15,
                ));
            }
            children.push(
                SemanticNode::new(
                    "sc-calendar",
                    "月历筛选 2026年04月",
                    Component::ActionCard(ActionCard {
                        common: PrimitiveCommon::new("sc-calendar", "月历筛选 2026年04月"),
                        title: "2026年04月".into(),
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
                items: vec!["Clip A".into(), "Clip B".into()],
                selected_index: 0,
                empty_label: "空".into(),
            }),
        ));

        UiStateSnapshot {
            protocol_version: 1,
            sequence: 1,
            keyboard: KeyboardState::new(KeyboardMode::List, 2, 0),
            capabilities: UiCapabilities {
                theme: ThemeTokens::default(),
                ..UiCapabilities::default()
            },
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

    fn rects_overlap(a: ControlRect, b: ControlRect) -> bool {
        a.x < b.x + b.width && a.x + a.width > b.x && a.y < b.y + b.height && a.y + a.height > b.y
    }

    #[test]
    fn search_row_layout_places_three_28x28_quiet_controls_without_overlapping_search_field() {
        let snapshot = sample_smart_clipboard_snapshot(false, true, false, false);
        let panel = PanelLayout::plain_surface();
        let row = layout_search_row(&snapshot.root, panel);

        assert!(row.hide_shortcut_hint);
        assert_eq!(row.controls.len(), 3);

        assert_eq!(row.controls[0].id, "sc-btn-filter");
        assert_eq!(row.controls[0].action, "sc:toggle:filter");
        assert_eq!(row.controls[0].label, "筛选");
        assert!(!row.controls[0].active);
        assert!((row.controls[0].opacity - 0.55).abs() < f64::EPSILON);

        assert_eq!(row.controls[1].id, "sc-btn-date");
        assert_eq!(row.controls[1].action, "sc:toggle:date");
        assert_eq!(row.controls[1].label, "日期");
        assert!(row.controls[1].active);
        assert!((row.controls[1].opacity - 1.0).abs() < f64::EPSILON);

        assert_eq!(row.controls[2].id, "sc-btn-semantic");
        assert_eq!(row.controls[2].action, "sc:toggle:semantic");
        assert_eq!(row.controls[2].label, "语义");
        assert!(!row.controls[2].active);
        assert!((row.controls[2].opacity - 0.55).abs() < f64::EPSILON);

        let search_right = row.search_x + row.search_width;
        let bg_right = 16.0 + (panel.left_width - 32.0);
        assert!(
            search_right + SEARCH_ROW_TEXT_CONTROL_GAP <= row.controls[0].x + 1e-6,
            "search field right ({search_right}) must not overlap first button ({})",
            row.controls[0].x
        );
        for (idx, ctrl) in row.controls.iter().enumerate() {
            assert_eq!(ctrl.width, 28.0);
            assert_eq!(ctrl.height, 28.0);
            assert!(ctrl.x + ctrl.width <= bg_right);
            if idx > 0 {
                assert!(row.controls[idx - 1].x + row.controls[idx - 1].width < ctrl.x);
            }
        }
    }

    #[test]
    fn calendar_layout_places_all_presets_nav_and_days_without_overlap() {
        let snapshot = sample_smart_clipboard_snapshot(false, true, false, true);
        assert!(collect_left_rail_chips(&snapshot.root).is_empty());

        let calendar = find_calendar_node(&snapshot.root).expect("sc-calendar present");
        let card = layout_calendar_card(
            calendar,
            24.0,
            372.0,
            PanelLayout::plain_surface().right_width() - 48.0,
        );

        assert_eq!(card.month_title, "2026年04月");
        // 2 nav + 5 presets + 30 days = 37 clickable buttons.
        assert_eq!(card.buttons.len(), 37);
        assert!(
            card.buttons
                .iter()
                .any(|b| b.action == "sc:date:preset:today" && b.active)
        );
        assert!(card.buttons.iter().any(|b| b.action == "sc:cal:prev-month"));
        assert!(card.buttons.iter().any(|b| b.action == "sc:cal:next-month"));
        assert!(
            card.buttons
                .iter()
                .any(|b| b.action == "sc:cal:day:2026-04-15" && b.active)
        );

        for (i, a) in card.buttons.iter().enumerate() {
            assert!(a.rect.y >= card.card_rect.y);
            assert!(a.rect.x >= card.card_rect.x);
            assert!(a.rect.x + a.rect.width <= card.card_rect.x + card.card_rect.width + 1e-6);
            for b in &card.buttons[i + 1..] {
                assert!(
                    !rects_overlap(a.rect, b.rect),
                    "calendar buttons {} and {} overlapped",
                    a.id,
                    b.id
                );
            }
        }
    }

    #[test]
    fn action_preserving_dispatch_routes_sc_and_calendar_to_execute_and_confirm_to_permission() {
        let recorded_intents = Arc::new(Mutex::new(Vec::<UiIntent>::new()));
        let recorded_decisions = Arc::new(Mutex::new(Vec::<usize>::new()));

        let intents_for_sink = Arc::clone(&recorded_intents);
        let sink: IntentSink = Arc::new(move |intent, done| {
            intents_for_sink.lock().expect("lock").push(intent);
            done();
        });
        let decisions_for_sink = Arc::clone(&recorded_decisions);
        let decisions: DecisionSink = Arc::new(move |idx, done| {
            decisions_for_sink.lock().expect("lock").push(idx);
            done();
        });

        let mut registry = ButtonTargetRegistry::new();
        let filter_slot = registry.register(ButtonTarget::ExecuteAction("sc:toggle:filter".into()));
        let date_slot = registry.register(ButtonTarget::ExecuteAction("sc:toggle:date".into()));
        let sem_slot = registry.register(ButtonTarget::ExecuteAction("sc:toggle:semantic".into()));
        let preset_slot =
            registry.register(ButtonTarget::ExecuteAction("sc:date:preset:today".into()));
        let day_slot =
            registry.register(ButtonTarget::ExecuteAction("sc:cal:day:2026-04-15".into()));
        let allow_slot =
            registry.register(ButtonTarget::PermissionDecision(PermissionDecisionTarget {
                decision_index: 0,
                allowed: true,
            }));
        let deny_slot =
            registry.register(ButtonTarget::PermissionDecision(PermissionDecisionTarget {
                decision_index: 3,
                allowed: false,
            }));

        for (seq, slot) in [
            (1, filter_slot),
            (2, date_slot),
            (3, sem_slot),
            (4, preset_slot),
            (5, day_slot),
        ] {
            let outcome = dispatch_button_target(
                registry.get(slot).unwrap(),
                seq,
                Some(&sink),
                Some(&decisions),
                Arc::new(|| {}),
            );
            assert!(outcome.dispatched);
            assert!(
                !outcome.should_arm_auto_hide,
                "Smart Clipboard inline actions must not auto-hide the panel"
            );
        }

        // Verify ALL 5 Smart Clipboard / calendar clicks produced Execute, NEVER PermissionDecision!
        assert!(recorded_decisions.lock().expect("lock").is_empty());
        let intents = recorded_intents.lock().expect("lock");
        assert_eq!(intents.len(), 5);
        assert_eq!(
            intents
                .iter()
                .map(|i| match &i.kind {
                    UiIntentKind::Execute { workflow_id } => workflow_id.as_str(),
                    other => panic!("expected Execute intent, got {other:?}"),
                })
                .collect::<Vec<_>>(),
            vec![
                "sc:toggle:filter",
                "sc:toggle:date",
                "sc:toggle:semantic",
                "sc:date:preset:today",
                "sc:cal:day:2026-04-15",
            ]
        );
        drop(intents);

        // Now verify PermissionConfirm buttons still dispatch PermissionDecision!
        let allow_outcome = dispatch_button_target(
            registry.get(allow_slot).unwrap(),
            6,
            Some(&sink),
            Some(&decisions),
            Arc::new(|| {}),
        );
        assert!(allow_outcome.dispatched && allow_outcome.should_arm_auto_hide);
        assert_eq!(*recorded_decisions.lock().expect("lock"), vec![0]);

        // Without DecisionSink, PermissionDecision falls back to UiIntentKind::PermissionDecision.
        let deny_outcome = dispatch_button_target(
            registry.get(deny_slot).unwrap(),
            7,
            Some(&sink),
            None,
            Arc::new(|| {}),
        );
        assert!(deny_outcome.dispatched && deny_outcome.should_arm_auto_hide);
        assert!(matches!(
            recorded_intents
                .lock()
                .expect("lock")
                .last()
                .map(|i| &i.kind),
            Some(UiIntentKind::PermissionDecision { allowed: false })
        ));
    }

    #[test]
    fn snapshot_has_dismissible_overlay_detects_calendar_and_filter_bar_only() {
        let chip = |id: &str, text: &str, removable: bool| {
            SemanticNode::new(
                id,
                text,
                Component::Chip(Chip {
                    common: PrimitiveCommon::new(id, text),
                    text: text.into(),
                    tone: ChipTone::Accent,
                    removable,
                }),
            )
        };
        assert!(!snapshot_has_dismissible_overlay(
            &sample_smart_clipboard_snapshot(false, false, false, false)
        ));
        assert!(snapshot_has_dismissible_overlay(
            &sample_smart_clipboard_snapshot(false, true, false, true)
        ));

        let mut with_filter_bar = sample_smart_clipboard_snapshot(true, false, false, false);
        with_filter_bar
            .root
            .children
            .push(chip("sc-filter-all", "全部", false));
        assert!(snapshot_has_dismissible_overlay(&with_filter_bar));

        // Status chips like sc-date-chip / sc-semantic-chip are NOT dismissible overlays.
        let mut with_status_chips = sample_smart_clipboard_snapshot(false, true, true, false);
        with_status_chips
            .root
            .children
            .push(chip("sc-date-chip", "今天", true));
        with_status_chips
            .root
            .children
            .push(chip("sc-semantic-chip", "语义搜索 · 本地脱敏", true));
        assert!(!snapshot_has_dismissible_overlay(&with_status_chips));
    }

    #[test]
    fn snapshot_has_dismissible_overlay_detects_largetype_overlay() {
        let has_overlay = |child: SemanticNode| {
            let mut snap = sample_smart_clipboard_snapshot(false, false, false, false);
            snap.root.children.push(child);
            snapshot_has_dismissible_overlay(&snap)
        };
        let notice = |node_id: &str, common_id: &str| {
            SemanticNode::new(
                node_id,
                "大字预览 (Large Type)",
                Component::Notice(Notice {
                    common: PrimitiveCommon::new(common_id, "大字预览 (Large Type)"),
                    tone: NoticeTone::Info,
                    title: "Large Type · 按 Esc 退出".into(),
                    body: "Hello Large Type".into(),
                }),
            )
        };
        let card = |node_id: &str, common_id: &str| {
            SemanticNode::new(
                node_id,
                "大字预览卡片",
                Component::ActionCard(ActionCard {
                    common: PrimitiveCommon::new(common_id, "大字预览卡片"),
                    title: "Large Type".into(),
                    summary: "body".into(),
                    risk: RiskLevel::None,
                }),
            )
        };

        // Normal list (and non-overlay Notice) must return false.
        assert!(!has_overlay(notice("status-notice", "status-notice")));
        // Canonical `build_largetype_snapshot`: node.id + Notice common.id.
        assert!(has_overlay(notice(
            LARGETYPE_OVERLAY_NODE_ID,
            LARGETYPE_OVERLAY_NODE_ID
        )));
        // SemanticNode id alone (`node.id == "largetype-overlay"`).
        assert!(has_overlay(card(LARGETYPE_OVERLAY_NODE_ID, "detail-card")));
        // Nested Component::Notice common.id alone.
        assert!(has_overlay(
            card("overlay-container", "overlay-container")
                .with_children(vec![notice("notice-wrapper", LARGETYPE_OVERLAY_NODE_ID)])
        ));
        // Non-Notice component carrying common.id == "largetype-overlay".
        assert!(has_overlay(card("card-wrapper", LARGETYPE_OVERLAY_NODE_ID)));
    }
}
