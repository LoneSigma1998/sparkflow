//! Cross-platform layout, extraction, and action-preserving click dispatch for
//! Smart Clipboard quiet search-row controls, on-demand month calendar buttons,
//! auxiliary action buttons, and permission confirmation buttons.
//!
//! Keeping snapshot extraction, non-overlapping geometry, and button target
//! routing in pure Rust allows deterministic verification on both macOS and
//! non-macOS hosts while AppKit views stay thin in `smart_controls_macos.rs`.

use sparkflow_ui_protocol::{
    Button, ButtonKind, Chip, Component, FieldType, KeyboardMode, SemanticNode, UiIntent,
    UiIntentKind, UiStateSnapshot,
};

pub use crate::calendar_grid::{
    CALENDAR_WEEKDAY_HEADERS, CalendarButtonPlacement, CalendarCardLayout, WeekdayHeaderPlacement,
    gregorian_weekday, layout_calendar_card,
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

/// Minimum and maximum dynamic capsule widths for the right-pane `RiskBadge`.
pub const RISK_BADGE_MIN_WIDTH: f64 = 56.0;
pub const RISK_BADGE_MAX_WIDTH: f64 = 140.0;
/// Horizontal padding (left + right = 20pt) inside the `RiskBadge` capsule.
pub const RISK_BADGE_HORIZONTAL_PADDING: f64 = 20.0;
/// Minimum horizontal gap between the right-pane heading and the `RiskBadge`.
pub const RIGHT_HEADER_BADGE_GAP: f64 = 12.0;

/// Computes an accurate fallback capsule width for a 11pt Medium `RiskBadge`
/// label, clamped to `[56pt, 140pt]` so labels like `"纯计算 · 可直接复制"`
/// never get chopped off at 70pt.
#[must_use]
pub fn compute_badge_width(text: &str) -> f64 {
    let trimmed = text.trim();
    let text_width: f64 = trimmed
        .chars()
        .map(|ch| {
            if ch.is_ascii() {
                match ch {
                    ' ' | '.' | ',' | ':' | ';' | '!' | '|' | '\'' | 'i' | 'l' | 'I' => 4.2,
                    'M' | 'W' | 'm' | 'w' => 8.8,
                    _ => 6.6,
                }
            } else if ch == '·' {
                5.4
            } else {
                11.4
            }
        })
        .sum();
    (text_width.ceil() + RISK_BADGE_HORIZONTAL_PADDING)
        .clamp(RISK_BADGE_MIN_WIDTH, RISK_BADGE_MAX_WIDTH)
}

/// Computes `(heading_width, Option<(badge_x, badge_width)>)` for the right-pane
/// header so the badge sits flush at `x + width` and the heading never overlaps it.
#[must_use]
pub fn layout_right_header(
    x: f64,
    width: f64,
    measured_badge_width: Option<f64>,
) -> (f64, Option<(f64, f64)>) {
    let Some(raw_badge_w) = measured_badge_width else {
        return (width, None);
    };
    let badge_w = raw_badge_w.clamp(RISK_BADGE_MIN_WIDTH, RISK_BADGE_MAX_WIDTH);
    let badge_x = x + width - badge_w;
    let heading_w = (width - badge_w - RIGHT_HEADER_BADGE_GAP).max(80.0);
    (heading_w, Some((badge_x, badge_w)))
}

/// Returns `true` when `code` merely duplicates the primary `Metric` value
/// already rendered in giant display type in the right pane (for example
/// calculator result `"3072"` or comma-formatted `"3,072"`).
#[must_use]
pub fn code_block_duplicates_primary_metric(
    show_metric_primary: bool,
    metric_value: Option<&str>,
    code: &str,
) -> bool {
    if !show_metric_primary {
        return false;
    }
    let Some(metric) = metric_value else {
        return false;
    };
    let metric_trimmed = metric.trim();
    let code_trimmed = code.trim();
    if metric_trimmed.is_empty() || code_trimmed.is_empty() {
        return false;
    }
    if code_trimmed == metric_trimmed {
        return true;
    }
    let strip_commas = |s: &str| s.chars().filter(|&c| c != ',').collect::<String>();
    strip_commas(code_trimmed) == strip_commas(metric_trimmed)
}

/// Returns `true` when `button` is a `PermissionConfirm` decision control
/// (e.g. `confirm-button`, `decision-session`, `permission_confirm`, `confirm:*`)
/// that must ONLY appear in `KeyboardMode::PermissionConfirm`, never in the
/// auxiliary metadata footer of `List` or `Calc` modes.
#[must_use]
pub fn is_permission_decision_button(button: &Button) -> bool {
    button.action.starts_with("permission_")
        || button.action.starts_with("confirm:")
        || button.common.id.starts_with("confirm-")
        || button.common.id.starts_with("decision-")
}

/// Computes right-aligned `(x, width)` frames for `PermissionConfirm` buttons
/// flush with the right edge `card_x + card_width` of the right detail card.
#[must_use]
pub fn layout_confirm_buttons(
    card_x: f64,
    card_width: f64,
    decision_count: usize,
) -> Vec<(f64, f64)> {
    if decision_count == 0 {
        return Vec::new();
    }
    let gap = 10.0;
    let total_width = (0..decision_count)
        .map(|index| if index == 0 { 84.0 } else { 72.0 })
        .sum::<f64>()
        + gap * decision_count.saturating_sub(1) as f64;
    let mut cursor_x = (card_x + card_width - total_width).max(card_x);
    let mut placements = Vec::with_capacity(decision_count);
    for index in 0..decision_count {
        let button_width = if index == 0 { 84.0 } else { 72.0 };
        placements.push((cursor_x, button_width));
        cursor_x += button_width + gap;
    }
    placements
}

/// Returns `true` when `text` looks like a filesystem path or URI that should
/// truncate in the middle (`NSLineBreakMode::ByTruncatingMiddle`) rather than
/// chopping off the filename tail.
#[must_use]
pub fn looks_like_path_text(text: &str) -> bool {
    let trimmed = text.trim();
    trimmed.starts_with('/')
        || trimmed.starts_with("~/")
        || trimmed.contains("://")
        || trimmed.contains(" · ~/")
        || trimmed.contains(" · /")
}

fn join_non_empty(left: &str, right: &str, sep: &str) -> Option<String> {
    let left = left.trim();
    let right = right.trim();
    match (left.is_empty(), right.is_empty()) {
        (true, true) => None,
        (false, true) => Some(left.to_owned()),
        (true, false) => Some(right.to_owned()),
        (false, false) => Some(format!("{left}{sep}{right}")),
    }
}

/// Formats an auxiliary right-pane semantic component into a single clean line
/// `(text, is_path_like)` without ever emitting orphan `" ·"` separators for
/// empty values.
#[must_use]
pub fn format_auxiliary_entry(
    component: &Component,
    show_metric_primary: bool,
) -> Option<(String, bool)> {
    match component {
        Component::ActionCard(card) if card.common.id != CALENDAR_NODE_ID => {
            join_non_empty(&card.title, &card.summary, " · ").map(|text| (text, false))
        }
        Component::Notice(notice) => {
            join_non_empty(&notice.title, &notice.body, " · ").map(|text| (text, false))
        }
        Component::Form(form) => {
            join_non_empty(&form.title, &form.submit_label, " · ").map(|text| (text, false))
        }
        Component::Field(field) => {
            let is_path = field.input_type == FieldType::Path || looks_like_path_text(&field.value);
            join_non_empty(&field.label, &field.value, ": ").map(|text| (text, is_path))
        }
        Component::Progress(progress) => {
            let pct = format!("{:.0}%", progress.value * 100.0);
            join_non_empty(&progress.label, &pct, " · ").map(|text| (text, false))
        }
        Component::Stream(stream) => {
            let joined = stream
                .lines
                .iter()
                .map(|line| line.trim())
                .filter(|line| !line.is_empty())
                .collect::<Vec<_>>()
                .join(" · ");
            join_non_empty(&stream.label, &joined, " · ").map(|text| (text, false))
        }
        Component::Metric(metric) if !show_metric_primary => {
            let val = metric.value.trim();
            if val.is_empty() {
                return None;
            }
            let value_with_unit = match metric
                .unit
                .as_deref()
                .map(str::trim)
                .filter(|u| !u.is_empty())
            {
                Some(unit) => format!("{val} {unit}"),
                None => val.to_owned(),
            };
            join_non_empty(&metric.label, &value_with_unit, " · ").map(|text| (text, false))
        }
        _ => None,
    }
}

/// Collects all non-confirm auxiliary `Component::Button` nodes that are not
/// already rendered as search-row controls, inside `sc-calendar`, or reserved
/// for `PermissionConfirm` decisions.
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
        if is_permission_decision_button(button) {
            if *skipped_confirm < skip_confirm_count {
                *skipped_confirm += 1;
            }
        } else if *skipped_confirm < skip_confirm_count {
            *skipped_confirm += 1;
        } else {
            out.push(button);
        }
    }
    for child in &node.children {
        collect_auxiliary_buttons_rec(child, skip_confirm_count, skipped_confirm, out);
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

    #[test]
    fn list_mode_never_collects_permission_decision_buttons_as_auxiliary() {
        let mut snap = sample_smart_clipboard_snapshot(false, false, false, false);
        snap.root.children.extend([
            make_button(
                "confirm-button",
                "确认执行",
                "确认执行",
                "permission_confirm",
                false,
            ),
            make_button(
                "decision-session",
                "本次会话",
                "本次会话",
                "permission_session",
                false,
            ),
            make_button(
                "decision-scoped",
                "限定范围",
                "限定范围",
                "permission_scoped",
                false,
            ),
            make_button(
                "decision-reject",
                "拒绝",
                "拒绝",
                "permission_reject",
                false,
            ),
            make_button("aux-copy-json", "复制 JSON", "复制", "aux:copy-json", false),
        ]);
        let aux = collect_auxiliary_buttons(&snap);
        assert_eq!(aux.len(), 1);
        assert_eq!(aux[0].common.id, "aux-copy-json");
    }

    #[test]
    fn confirm_buttons_align_flush_with_right_card_edge() {
        let x = 24.0;
        let width = PanelLayout::plain_surface().right_width() - 48.0;
        let placements = layout_confirm_buttons(x, width, 4);
        assert_eq!(placements.len(), 4);
        let (last_x, last_w) = placements[3];
        assert!(
            ((last_x + last_w) - (x + width)).abs() < 1e-6,
            "rightmost confirm button must align with card right edge {} (got {})",
            x + width,
            last_x + last_w
        );
        assert!(placements[0].0 >= x);
    }

    #[test]
    fn format_auxiliary_entry_omits_empty_metric_and_orphan_separators() {
        use sparkflow_ui_protocol::{Field, Metric};

        let empty_metric = Component::Metric(Metric {
            common: PrimitiveCommon::new("m1", "最近结果"),
            label: "最近结果".into(),
            value: String::new(),
            unit: None,
            trend: None,
        });
        assert_eq!(format_auxiliary_entry(&empty_metric, false), None);

        let full_metric = Component::Metric(Metric {
            common: PrimitiveCommon::new("m2", "待处理文件"),
            label: "待处理文件".into(),
            value: "42".into(),
            unit: Some("files".into()),
            trend: None,
        });
        assert_eq!(
            format_auxiliary_entry(&full_metric, false),
            Some(("待处理文件 · 42 files".into(), false))
        );

        let title_only_notice = Component::Notice(Notice {
            common: PrimitiveCommon::new("n1", "提示"),
            title: "仅标题".into(),
            body: "   ".into(),
            tone: NoticeTone::Info,
        });
        assert_eq!(
            format_auxiliary_entry(&title_only_notice, false),
            Some(("仅标题".into(), false))
        );

        let path_field = Component::Field(Field {
            common: PrimitiveCommon::new("f1", "路径"),
            name: "path".into(),
            label: "路径".into(),
            value: "~/Library/Caches/Sparkflow".into(),
            input_type: FieldType::Path,
            required: false,
            options: Vec::new(),
            error: None,
        });
        assert_eq!(
            format_auxiliary_entry(&path_field, false),
            Some(("路径: ~/Library/Caches/Sparkflow".into(), true))
        );
    }

    #[test]
    fn badge_width_scales_dynamically_and_shrinks_heading_without_overlap() {
        let x = 24.0;
        let width = PanelLayout::plain_surface().right_width() - 48.0;

        let short_w = compute_badge_width("低风险");
        assert!(short_w >= RISK_BADGE_MIN_WIDTH);
        assert!(short_w <= 64.0);

        let long_calc_label = "纯计算 · 可直接复制";
        let calc_w = compute_badge_width(long_calc_label);
        assert!(
            calc_w > 100.0 && calc_w <= RISK_BADGE_MAX_WIDTH,
            "badge width for '{long_calc_label}' must fit without truncation, got {calc_w}"
        );

        let ultra_long_w = compute_badge_width("这是一个非常非常非常长的自定义风险说明标签文字");
        assert_eq!(ultra_long_w, RISK_BADGE_MAX_WIDTH);

        let (heading_w, badge) = layout_right_header(x, width, Some(calc_w));
        let (badge_x, badge_w) = badge.expect("badge placement");
        assert!(((badge_x + badge_w) - (x + width)).abs() < 1e-6);
        assert!(x + heading_w + RIGHT_HEADER_BADGE_GAP <= badge_x + 1e-6);

        let (full_heading_w, no_badge) = layout_right_header(x, width, None);
        assert_eq!(full_heading_w, width);
        assert!(no_badge.is_none());
    }

    #[test]
    fn code_block_deduplicates_identical_primary_metric_value() {
        assert!(code_block_duplicates_primary_metric(
            true,
            Some("3072"),
            "3072"
        ));
        assert!(code_block_duplicates_primary_metric(
            true,
            Some(" 3,072 "),
            "3072"
        ));
        assert!(!code_block_duplicates_primary_metric(
            true,
            Some("3,072"),
            "128 * 24"
        ));
        assert!(!code_block_duplicates_primary_metric(
            false,
            Some("3072"),
            "3072"
        ));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn smart_clipboard_and_confirm_e2e_snapshots_separate_execute_from_confirm() {
        let snapshot = crate::smart_controls_macos::smart_clipboard_with_calendar_and_aux();
        let row = layout_search_row(&snapshot.root, PanelLayout::plain_surface());
        let calendar = find_calendar_node(&snapshot.root).expect("calendar");
        let card = layout_calendar_card(
            calendar,
            24.0,
            372.0,
            PanelLayout::plain_surface().right_width() - 48.0,
        );
        let aux = collect_auxiliary_buttons(&snapshot);
        assert!(collect_confirm_buttons(&snapshot).is_empty());

        let mut registry = ButtonTargetRegistry::new();
        for ctrl in &row.controls {
            registry.register(ButtonTarget::ExecuteAction(ctrl.action.clone()));
        }
        for cal_btn in &card.buttons {
            registry.register(ButtonTarget::ExecuteAction(cal_btn.action.clone()));
        }
        for aux_btn in &aux {
            registry.register(ButtonTarget::ExecuteAction(aux_btn.action.clone()));
        }
        assert_eq!(registry.len(), 3 + 6 + 1);

        let confirm = crate::smart_controls_macos::permission_confirm_snapshot();
        assert!(
            layout_search_row(&confirm.root, PanelLayout::plain_surface())
                .controls
                .is_empty()
        );
        assert!(collect_auxiliary_buttons(&confirm).is_empty());
        assert_eq!(collect_confirm_buttons(&confirm).len(), 4);
    }
}
