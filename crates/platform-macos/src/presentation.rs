//! Alfred 6 three-stage adaptive window presentation classification and
//! top-edge anchored layout math.
//!
//! Pure cross-platform Rust so every classification rule, dynamic row height,
//! and top-edge `setFrame` coordinate invariant is deterministically tested on
//! all hosts without requiring an AppKit display server.

use sparkflow_ui_protocol::{
    Component, KeyboardMode, List, ListItem, SemanticNode, UiStateSnapshot,
};

use crate::layout::{PanelLayout, ScreenRect, panel_origin_for_screen};
use crate::smart_controls::{CALENDAR_NODE_ID, SEARCH_ROW_CONTROL_IDS, collect_left_rail_chips};
use crate::theme::RgbColor;

/// Alfred 6 empirical main launcher panel window level (`NSStatusWindowLevel + 2 = 27`),
/// sitting cleanly above menu bar dropdowns (`25`) and below Large Type (`102`).
pub const PANEL_WINDOW_LEVEL: isize = 27;

/// Minimum alpha byte (`3 / 255 ≈ 0.0118 >= 0.01`) enforced on frosted-glass
/// backing layers to prevent macOS click-through and window shadow loss.
pub const MIN_GLASS_ALPHA_U8: u8 = 3;

/// Clamps `color.alpha` to at least [`MIN_GLASS_ALPHA_U8`] (`alpha >= 0.01`)
/// for translucent frosted-glass panel surfaces.
#[must_use]
pub const fn ensure_hit_test_alpha(color: RgbColor) -> RgbColor {
    let alpha = if color.alpha < MIN_GLASS_ALPHA_U8 {
        MIN_GLASS_ALPHA_U8
    } else {
        color.alpha
    };
    RgbColor::rgba(color.red, color.green, color.blue, alpha)
}

/// Returns whether `PanelWindowDelegate::windowDidResignKey` must exempt the
/// main launcher window from auto-hiding (active Large Type or Quick Look).
#[must_use]
pub const fn should_exempt_resign_key(large_type_visible: bool, quicklook_visible: bool) -> bool {
    large_type_visible || quicklook_visible
}

/// Adaptive visual presentation of the macOS launcher window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PanelPresentationMode {
    /// Empty search bar (`700 × 72pt`): translucent rounded pill (`16pt` radius)
    /// with `52pt` inner input well, `26pt` Light search input, and restrained
    /// `32×32` right-side Sparkflow geometric mark.
    CompactBar,
    /// Active single-column Alfred result list (`700 × dynamic_height`): top
    /// `52pt` search well (`10pt` top pad) + `8pt` gap + `1..=8` rows (`54pt`
    /// each) + `6pt` bottom pad + `26pt` subtle bottom key-hint strip.
    CompactList,
    /// Plain Surface dual-pane split (`760 × 460pt`): expanded on demand for
    /// Smart Clipboard, Snippets, Universal Actions, Permission Confirm,
    /// Dictionary, MediaPreview, active File Buffer chips, or Notices.
    DualPane,
}

impl PanelPresentationMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CompactBar => "compact_bar",
            Self::CompactList => "compact_list",
            Self::DualPane => "dual_pane",
        }
    }

    #[must_use]
    pub const fn is_compact(self) -> bool {
        matches!(self, Self::CompactBar | Self::CompactList)
    }
}

/// Width in points for [`PanelPresentationMode::CompactBar`] and
/// [`PanelPresentationMode::CompactList`].
pub const COMPACT_WIDTH: f64 = 700.0;
/// Height in points for [`PanelPresentationMode::CompactBar`] (`10 + 52 + 10`).
pub const COMPACT_BAR_HEIGHT: f64 = 72.0;
/// Outer corner radius in points for compact modes.
pub const COMPACT_CORNER_RADIUS: f64 = 16.0;
/// Height in points of the centered inner rounded search well in compact modes.
pub const COMPACT_SEARCH_WELL_HEIGHT: f64 = 52.0;
/// Outer breathing margin around the inner search well (`10pt`).
pub const COMPACT_SEARCH_WELL_MARGIN: f64 = 10.0;
/// Vertical gap between the compact search well and the first result row (`8pt`).
pub const COMPACT_SEPARATOR_HEIGHT: f64 = 8.0;
/// Single result row height in points in [`PanelPresentationMode::CompactList`].
pub const COMPACT_ROW_HEIGHT: f64 = 54.0;
/// Maximum visible result rows before scrolling in [`PanelPresentationMode::CompactList`].
pub const COMPACT_MAX_VISIBLE_ROWS: usize = 8;
/// Bottom breathing padding between the last compact row and the footer (`10pt`).
pub const COMPACT_LIST_VERTICAL_PADDING: f64 = 10.0;
/// Bottom low-contrast single-line key-hint footer height in compact list mode.
pub const COMPACT_FOOTER_HEIGHT: f64 = 26.0;
/// Monochrome Sparkflow geometric mark dimensions (`32 × 32pt`) on the right
/// of the compact search bar.
pub const COMPACT_BRAND_MARK_SIZE: f64 = 32.0;
/// Top header height consumed above the first result row in `CompactList`
/// (`10pt` top pad + `52pt` search well + `8pt` gap = `70pt`).
pub const COMPACT_LIST_HEADER_HEIGHT: f64 =
    COMPACT_SEARCH_WELL_MARGIN + COMPACT_SEARCH_WELL_HEIGHT + COMPACT_SEPARATOR_HEIGHT;

/// Exact outer window dimensions and corner radius for an active presentation.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PanelDimensions {
    pub width: f64,
    pub height: f64,
    pub corner_radius: f64,
    pub visible_rows: usize,
}

/// Extracts the active search query string from a semantic UI snapshot.
#[must_use]
pub fn effective_search_query(snapshot: &UiStateSnapshot) -> &str {
    if !snapshot.keyboard.search_query.is_empty() {
        return &snapshot.keyboard.search_query;
    }
    find_search_query(&snapshot.root).unwrap_or("")
}

/// Counts the number of result items in the primary list of `snapshot`.
#[must_use]
pub fn snapshot_result_count(snapshot: &UiStateSnapshot) -> usize {
    let Some(list) = find_primary_list(&snapshot.root) else {
        return 0;
    };
    let mut count = list.items.len();
    let mut extra = 0usize;
    let mut items = Vec::new();
    collect_list_items(&snapshot.root, &mut items);
    for item in items {
        if !list.items.iter().any(|title| title == &item.title) {
            extra += 1;
        }
    }
    count += extra;
    count
}

/// Determines which of the three Alfred 6 window presentations should render
/// `snapshot`.
///
/// When `force_dual_pane` is `true` (e.g. legacy `--screenshot` exports),
/// always returns [`PanelPresentationMode::DualPane`].
#[must_use]
pub fn classify_presentation_mode(
    snapshot: &UiStateSnapshot,
    force_dual_pane: bool,
) -> PanelPresentationMode {
    if force_dual_pane {
        return PanelPresentationMode::DualPane;
    }

    // 1. PermissionConfirm & Universal Actions PopoverForm always need DualPane.
    if matches!(
        snapshot.keyboard.mode,
        KeyboardMode::PermissionConfirm | KeyboardMode::PopoverForm
    ) {
        return PanelPresentationMode::DualPane;
    }

    let query = effective_search_query(snapshot).trim();

    // 2. Semantic content that genuinely requires a right preview/action pane.
    if snapshot_requires_dual_pane(snapshot, query) {
        return PanelPresentationMode::DualPane;
    }

    // 3. Empty query in List mode -> sleek Alfred 6 CompactBar pill.
    if query.is_empty() {
        return PanelPresentationMode::CompactBar;
    }

    // 4. Active query (apps, calculator, web, files, plugins) -> CompactList.
    PanelPresentationMode::CompactList
}

/// Computes the exact outer panel dimensions for `mode` and `item_count`.
///
/// In [`PanelPresentationMode::CompactList`], height scales dynamically for
/// `1..=8` rows (reserving 1 row when `item_count == 0` for the restrained
/// empty-state prompt).
#[must_use]
pub fn dimensions_for_mode(mode: PanelPresentationMode, item_count: usize) -> PanelDimensions {
    match mode {
        PanelPresentationMode::CompactBar => PanelDimensions {
            width: COMPACT_WIDTH,
            height: COMPACT_BAR_HEIGHT,
            corner_radius: COMPACT_CORNER_RADIUS,
            visible_rows: 0,
        },
        PanelPresentationMode::CompactList => {
            let visible_rows = item_count.clamp(1, COMPACT_MAX_VISIBLE_ROWS);
            let list_height =
                (visible_rows as f64) * COMPACT_ROW_HEIGHT + COMPACT_LIST_VERTICAL_PADDING;
            let height = COMPACT_LIST_HEADER_HEIGHT + list_height + COMPACT_FOOTER_HEIGHT;
            PanelDimensions {
                width: COMPACT_WIDTH,
                height,
                corner_radius: COMPACT_CORNER_RADIUS,
                visible_rows,
            }
        }
        PanelPresentationMode::DualPane => {
            let plain = PanelLayout::plain_surface();
            PanelDimensions {
                width: plain.width,
                height: plain.height,
                corner_radius: plain.corner_radius,
                visible_rows: crate::layout::DEFAULT_VISIBLE_ROWS,
            }
        }
    }
}

/// Computes the golden upper-third top-edge anchor (`max_y` in AppKit global
/// coordinates where +Y points upward) for `visible_frame`.
///
/// Anchoring the top edge (`top_y`) ensures that transitioning between
/// `CompactBar` (`64pt`), `CompactList` (`153..489pt`), and `DualPane`
/// (`460pt`) expands and collapses strictly downward — the search bar never
/// jumps vertically.
#[must_use]
pub fn anchor_top_y_for_screen(visible_frame: ScreenRect) -> f64 {
    let dual = PanelLayout::plain_surface();
    let dual_origin = panel_origin_for_screen(visible_frame, dual);
    let top_y = dual_origin.y + dual.height;
    let screen_top = visible_frame.y + visible_frame.height;
    top_y.min(screen_top)
}

/// Computes the AppKit window frame (`origin.x`, `origin.y`, `width`, `height`)
/// for `dimensions` while keeping the window horizontally centered on
/// `visible_frame` and its top edge (`origin.y + height`) locked to
/// `anchor_top_y`.
#[must_use]
pub fn anchored_panel_frame(
    visible_frame: ScreenRect,
    anchor_top_y: f64,
    dimensions: PanelDimensions,
) -> ScreenRect {
    anchored_panel_frame_with_buffer(visible_frame, anchor_top_y, dimensions, 0.0)
}

/// Computes the AppKit window frame for `dimensions` plus an upward-growing
/// `buffer_height` (e.g. `40.0pt` File Buffer strip above the search box).
///
/// Uses Alfred 6's top-anchor formula `origin.y = anchor_top_y - total_height + buffer_height`
/// so adding or removing the `+40pt` File Buffer strip expands strictly upward
/// while the search field's screen Y coordinate experiences **0.0pt displacement**.
#[must_use]
pub fn anchored_panel_frame_with_buffer(
    visible_frame: ScreenRect,
    anchor_top_y: f64,
    dimensions: PanelDimensions,
    buffer_height: f64,
) -> ScreenRect {
    let extra = if buffer_height.is_finite() && buffer_height > 0.0 {
        buffer_height
    } else {
        0.0
    };
    let total_height = dimensions.height + extra;
    let horizontal_slack = (visible_frame.width - dimensions.width).max(0.0);
    let x = visible_frame.x + (horizontal_slack / 2.0).floor();
    let raw_y = anchor_top_y - total_height + extra;
    let min_y = visible_frame.y;
    let max_y = (visible_frame.y + visible_frame.height - total_height).max(min_y);
    let y = raw_y.clamp(min_y, max_y);
    ScreenRect::new(x, y, dimensions.width, total_height)
}

/// Computes the vertical scrollbar thumb `(y, height)` in AppKit bottom-left
/// coordinates inside a list container of `track_height` when `total_items`
/// exceeds `max_visible`. Returns `None` when all items fit without scrolling.
#[must_use]
pub fn compute_scrollbar_thumb(
    total_items: usize,
    offset: usize,
    max_visible: usize,
    track_height: f64,
) -> Option<(f64, f64)> {
    if total_items <= max_visible || max_visible == 0 || track_height <= 16.0 {
        return None;
    }
    let inset = 4.0;
    let usable = (track_height - inset * 2.0).max(12.0);
    let ratio = (max_visible as f64 / total_items as f64).clamp(0.08, 1.0);
    let thumb_h = (usable * ratio).clamp(24.0, usable);
    let max_offset = total_items.saturating_sub(max_visible);
    let progress = if max_offset == 0 {
        0.0
    } else {
        (offset.min(max_offset) as f64) / (max_offset as f64)
    };
    let travel = (usable - thumb_h).max(0.0);
    // Offset 0 puts the thumb at the top of the track (AppKit +Y up).
    let thumb_y = inset + travel * (1.0 - progress);
    Some((thumb_y, thumb_h))
}

/// Returns whether row `global_index` is the primary inline calculator row
/// eligible for the concise right-aligned `Enter 复制 · ⌘L 大字` tag in
/// [`PanelPresentationMode::CompactList`].
#[must_use]
pub fn is_calculator_primary_row(
    snapshot: &UiStateSnapshot,
    global_index: usize,
    item_id: Option<&str>,
) -> bool {
    if global_index != 0 {
        return false;
    }
    if item_id.is_some_and(|id| id.starts_with("calc:")) {
        return true;
    }
    has_primary_calc_metric(&snapshot.root)
}

fn snapshot_requires_dual_pane(snapshot: &UiStateSnapshot, trimmed_query: &str) -> bool {
    // Active left-rail chips (File Buffer chips `buffer-*`, Smart Clipboard filter/date/semantic chips).
    if !collect_left_rail_chips(&snapshot.root).is_empty() {
        return true;
    }

    // Explicit mode prefixes whose empty-result state still belongs in DualPane.
    if is_keyword_mode_query(trimmed_query, "cb")
        || is_keyword_mode_query(trimmed_query, "sn")
        || is_keyword_mode_query(trimmed_query, "define")
        || is_keyword_mode_query(trimmed_query, "dict")
    {
        return true;
    }

    node_requires_dual_pane(&snapshot.root)
}

fn is_keyword_mode_query(trimmed_query: &str, keyword: &str) -> bool {
    let lower = trimmed_query.to_ascii_lowercase();
    lower == keyword
        || lower
            .strip_prefix(keyword)
            .is_some_and(|rest| rest.starts_with(' '))
}

fn node_requires_dual_pane(node: &SemanticNode) -> bool {
    let id = node.id.as_str();
    if id == CALENDAR_NODE_ID
        || SEARCH_ROW_CONTROL_IDS.contains(&id)
        || id.starts_with("sc-btn-")
        || id.starts_with("sc-filter-")
        || id.starts_with("sc-date-")
        || id.starts_with("sc-semantic-")
    {
        return true;
    }

    match &node.component {
        Component::MediaPreview(_) | Component::Notice(_) => return true,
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
                || item_id.starts_with("dict:")
                || item_id.starts_with("define:")
                || item_id.starts_with("dictionary:")
            {
                return true;
            }
            if let Some(status) = item.status.as_deref() {
                let lower = status.to_ascii_lowercase();
                if lower == "dictionary" || lower == "词典" || lower.starts_with("snippet:") {
                    return true;
                }
            }
        }
        _ => {}
    }

    node.children.iter().any(node_requires_dual_pane)
}

fn find_search_query(node: &SemanticNode) -> Option<&str> {
    if let Component::SearchField(search) = &node.component {
        return Some(search.query.as_str());
    }
    node.children.iter().find_map(find_search_query)
}

fn find_primary_list(node: &SemanticNode) -> Option<&List> {
    if let Some(results) = find_list_by_id(node, "results") {
        return Some(results);
    }
    if let Component::List(list) = &node.component
        && list.common.id != "buttons"
        && list.common.id != "root"
    {
        return Some(list);
    }
    node.children.iter().find_map(find_primary_list)
}

fn find_list_by_id<'a>(node: &'a SemanticNode, id: &str) -> Option<&'a List> {
    if let Component::List(list) = &node.component
        && list.common.id == id
    {
        return Some(list);
    }
    node.children
        .iter()
        .find_map(|child| find_list_by_id(child, id))
}

fn collect_list_items<'a>(node: &'a SemanticNode, out: &mut Vec<&'a ListItem>) {
    if let Component::ListItem(item) = &node.component {
        out.push(item);
    }
    for child in &node.children {
        collect_list_items(child, out);
    }
}

fn has_primary_calc_metric(node: &SemanticNode) -> bool {
    if let Component::Metric(metric) = &node.component
        && node.id != "detail-metric"
        && metric.common.id != "detail-metric"
        && !metric.value.trim().is_empty()
    {
        return true;
    }
    node.children.iter().any(has_primary_calc_metric)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sparkflow_ui_protocol::{
        Button, ButtonKind, Chip, ChipTone, KeyboardState, MediaPreview, Metric, Notice,
        NoticeTone, PrimitiveCommon, SearchField, UiCapabilities,
    };

    fn make_list_snapshot(
        query: &str,
        mode: KeyboardMode,
        items: &[(&str, &str, Option<&str>)],
        extra_children: Vec<SemanticNode>,
    ) -> UiStateSnapshot {
        let mut children = vec![
            SemanticNode::new(
                "query",
                "搜索输入",
                Component::SearchField(SearchField {
                    common: PrimitiveCommon::new("query", "搜索输入"),
                    placeholder: "搜索应用、文件、命令或工作流".into(),
                    query: query.into(),
                    shortcut: Some("⌘K".into()),
                }),
            ),
            SemanticNode::new(
                "results",
                "搜索结果",
                Component::List(List {
                    common: PrimitiveCommon::new("results", "搜索结果"),
                    items: items
                        .iter()
                        .map(|(_, title, _)| (*title).to_owned())
                        .collect(),
                    selected_index: 0,
                    empty_label: "没有匹配结果".into(),
                }),
            )
            .with_children(
                items
                    .iter()
                    .map(|(id, title, status)| {
                        SemanticNode::new(
                            *id,
                            *title,
                            Component::ListItem(ListItem {
                                common: PrimitiveCommon::new(*id, *title),
                                title: (*title).to_owned(),
                                subtitle: Some("subtitle".into()),
                                status: status.map(str::to_owned),
                            }),
                        )
                    })
                    .collect(),
            ),
        ];
        children.extend(extra_children);

        let mut keyboard = KeyboardState::new(mode, items.len(), 0);
        keyboard.search_query = query.into();

        UiStateSnapshot {
            protocol_version: 1,
            sequence: 1,
            keyboard,
            capabilities: UiCapabilities::default(),
            root: SemanticNode::new(
                "root",
                "Sparkflow",
                Component::List(List {
                    common: PrimitiveCommon::new("root", "Sparkflow"),
                    items: vec!["Sparkflow".into()],
                    selected_index: 0,
                    empty_label: String::new(),
                }),
            )
            .with_children(children),
            execution: None,
        }
    }

    #[test]
    fn classification_matrix_covers_compact_bar_compact_list_and_all_dual_pane_triggers() {
        // 1. Empty query with default/frecency apps -> CompactBar (660x64)!
        let empty_apps = make_list_snapshot(
            "",
            KeyboardMode::List,
            &[
                ("app:/Applications/Safari.app", "Safari", Some("app")),
                ("app:/Applications/Notes.app", "Notes", Some("app")),
            ],
            vec![],
        );
        assert_eq!(
            classify_presentation_mode(&empty_apps, false),
            PanelPresentationMode::CompactBar
        );
        // Legacy --screenshot override keeps DualPane compatibility.
        assert_eq!(
            classify_presentation_mode(&empty_apps, true),
            PanelPresentationMode::DualPane
        );

        // 2. App search -> CompactList!
        let app_search = make_list_snapshot(
            "safari",
            KeyboardMode::List,
            &[("app:/Applications/Safari.app", "Safari", Some("app"))],
            vec![],
        );
        assert_eq!(
            classify_presentation_mode(&app_search, false),
            PanelPresentationMode::CompactList
        );

        // 3. Calculator query -> CompactList!
        let calc = make_list_snapshot(
            "128*24",
            KeyboardMode::List,
            &[("calc:3072", "3072", Some("calculator"))],
            vec![SemanticNode::new(
                "metric",
                "计算结果",
                Component::Metric(Metric {
                    common: PrimitiveCommon::new("metric", "计算结果"),
                    label: "结果".into(),
                    value: "3072".into(),
                    unit: None,
                    trend: None,
                }),
            )],
        );
        assert_eq!(
            classify_presentation_mode(&calc, false),
            PanelPresentationMode::CompactList
        );
        assert!(is_calculator_primary_row(&calc, 0, Some("calc:3072")));
        assert!(!is_calculator_primary_row(&calc, 1, Some("calc:3072")));

        // 4. File / plugin search -> CompactList!
        let plugin = make_list_snapshot(
            "gh pr",
            KeyboardMode::List,
            &[
                ("plugin:github:pr-1", "PR #123", Some("plugin")),
                ("file:/tmp/report.pdf", "report.pdf", Some("file")),
            ],
            vec![],
        );
        assert_eq!(
            classify_presentation_mode(&plugin, false),
            PanelPresentationMode::CompactList
        );

        // 5. Smart Clipboard (search-row controls even with empty query) -> DualPane!
        let sc_controls = make_list_snapshot(
            "",
            KeyboardMode::List,
            &[],
            vec![SemanticNode::new(
                "sc-btn-filter",
                "筛选",
                Component::Button(Button {
                    common: PrimitiveCommon::new("sc-btn-filter", "筛选"),
                    label: "筛选".into(),
                    kind: ButtonKind::Secondary,
                    action: "sc:toggle:filter".into(),
                    disabled: false,
                }),
            )],
        );
        assert_eq!(
            classify_presentation_mode(&sc_controls, false),
            PanelPresentationMode::DualPane
        );

        // 6. Smart Clipboard entries (`clipboard:`) -> DualPane!
        let sc_items = make_list_snapshot(
            "",
            KeyboardMode::List,
            &[("clipboard:rec-1", "Hello clipboard", Some("clipboard"))],
            vec![],
        );
        assert_eq!(
            classify_presentation_mode(&sc_items, false),
            PanelPresentationMode::DualPane
        );

        // 7. Smart Clipboard calendar -> DualPane!
        let sc_calendar = make_list_snapshot(
            "",
            KeyboardMode::List,
            &[],
            vec![SemanticNode::new(
                CALENDAR_NODE_ID,
                "月历",
                Component::List(List {
                    common: PrimitiveCommon::new(CALENDAR_NODE_ID, "月历"),
                    items: vec![],
                    selected_index: 0,
                    empty_label: String::new(),
                }),
            )],
        );
        assert_eq!(
            classify_presentation_mode(&sc_calendar, false),
            PanelPresentationMode::DualPane
        );

        // 8. Snippets (`snippet:` or `sn`) -> DualPane!
        let snippets = make_list_snapshot(
            "sn sig",
            KeyboardMode::List,
            &[("snippet:sig", "Signature", Some("snippet:work"))],
            vec![],
        );
        assert_eq!(
            classify_presentation_mode(&snippets, false),
            PanelPresentationMode::DualPane
        );

        // 9. PermissionConfirm -> DualPane!
        let confirm = make_list_snapshot(
            "empty trash",
            KeyboardMode::PermissionConfirm,
            &[("sys:empty_trash", "清空废纸篓", Some("system"))],
            vec![],
        );
        assert_eq!(
            classify_presentation_mode(&confirm, false),
            PanelPresentationMode::DualPane
        );

        // 10. Universal Actions PopoverForm -> DualPane!
        let popover = make_list_snapshot(
            "safari",
            KeyboardMode::PopoverForm,
            &[("ua:reveal", "在访达中显示", Some("通用动作"))],
            vec![],
        );
        assert_eq!(
            classify_presentation_mode(&popover, false),
            PanelPresentationMode::DualPane
        );

        // 11. Dictionary (`dict:` / `define `) -> DualPane!
        let dict_item = make_list_snapshot(
            "define apple",
            KeyboardMode::List,
            &[("dict:apple", "apple", Some("dictionary"))],
            vec![],
        );
        assert_eq!(
            classify_presentation_mode(&dict_item, false),
            PanelPresentationMode::DualPane
        );

        // 12. MediaPreview -> DualPane!
        let media = make_list_snapshot(
            "photo",
            KeyboardMode::List,
            &[("file:/tmp/a.png", "a.png", Some("file"))],
            vec![SemanticNode::new(
                "preview",
                "图片预览",
                Component::MediaPreview(MediaPreview {
                    common: PrimitiveCommon::new("preview", "图片预览"),
                    source: "/tmp/a.png".into(),
                    mime_type: "image/png".into(),
                    alt_text: "a.png".into(),
                    width: 640,
                    height: 480,
                }),
            )],
        );
        assert_eq!(
            classify_presentation_mode(&media, false),
            PanelPresentationMode::DualPane
        );

        // 13. Active File Buffer chip -> DualPane!
        let file_buffer = make_list_snapshot(
            "",
            KeyboardMode::List,
            &[],
            vec![SemanticNode::new(
                "buffer-/tmp/a.txt",
                "只读文件缓冲区",
                Component::Chip(Chip {
                    common: PrimitiveCommon::new("buffer-/tmp/a.txt", "只读文件缓冲区"),
                    text: "/tmp/a.txt".into(),
                    tone: ChipTone::Accent,
                    removable: false,
                }),
            )],
        );
        assert_eq!(
            classify_presentation_mode(&file_buffer, false),
            PanelPresentationMode::DualPane
        );

        // 14. Active Warning/Notice card -> DualPane!
        let notice = make_list_snapshot(
            "",
            KeyboardMode::List,
            &[],
            vec![SemanticNode::new(
                "focus-notice",
                "提示",
                Component::Notice(Notice {
                    common: PrimitiveCommon::new("focus-notice", "提示"),
                    tone: NoticeTone::Warning,
                    title: "未自动粘贴".into(),
                    body: "请手动按 ⌘V".into(),
                }),
            )],
        );
        assert_eq!(
            classify_presentation_mode(&notice, false),
            PanelPresentationMode::DualPane
        );
    }

    #[test]
    fn dynamic_dimensions_scale_smoothly_for_zero_one_eight_and_overflow_rows() {
        let bar = dimensions_for_mode(PanelPresentationMode::CompactBar, 5);
        assert_eq!(bar.width, 700.0);
        assert_eq!(bar.height, 72.0);
        assert_eq!(bar.corner_radius, 16.0);
        assert_eq!(bar.visible_rows, 0);

        let list_0 = dimensions_for_mode(PanelPresentationMode::CompactList, 0);
        let list_1 = dimensions_for_mode(PanelPresentationMode::CompactList, 1);
        let list_4 = dimensions_for_mode(PanelPresentationMode::CompactList, 4);
        let list_8 = dimensions_for_mode(PanelPresentationMode::CompactList, 8);
        let list_40 = dimensions_for_mode(PanelPresentationMode::CompactList, 40);

        // 0 items reserves 1 restrained empty-state row.
        assert_eq!(list_0, list_1);
        assert_eq!(list_1.width, 700.0);
        assert_eq!(list_1.visible_rows, 1);
        assert_eq!(list_1.height, 70.0 + 54.0 + 10.0 + 26.0);
        assert_eq!(list_4.height, 70.0 + 4.0 * 54.0 + 10.0 + 26.0);
        assert_eq!(list_8.visible_rows, 8);
        assert_eq!(list_8.height, 70.0 + 8.0 * 54.0 + 10.0 + 26.0);
        assert_eq!(COMPACT_LIST_VERTICAL_PADDING, 10.0);
        // More than 8 items caps height at 8 rows and scrolls via ViewportWindow.
        assert_eq!(list_40, list_8);

        let dual = dimensions_for_mode(PanelPresentationMode::DualPane, 10);
        assert_eq!(dual.width, 760.0);
        assert_eq!(dual.height, 460.0);
        assert_eq!(dual.corner_radius, 16.0);

        // Scrollbar thumb only appears when total_items > max_visible (8).
        assert_eq!(compute_scrollbar_thumb(8, 0, 8, 438.0), None);
        let (top_y, thumb_h) = compute_scrollbar_thumb(24, 0, 8, 438.0).expect("thumb at top");
        let (bot_y, thumb_h_bot) =
            compute_scrollbar_thumb(24, 16, 8, 438.0).expect("thumb at bottom");
        assert!((thumb_h - thumb_h_bot).abs() < 1e-6);
        assert!(
            top_y > bot_y,
            "AppKit +Y puts offset 0 thumb above bottom offset"
        );
        assert!(bot_y >= 4.0 && top_y + thumb_h <= 434.1);
    }

    #[test]
    fn top_edge_anchor_and_horizontal_center_stay_locked_across_all_transitions() {
        let screens = [
            ScreenRect::new(0.0, 0.0, 1440.0, 875.0),
            ScreenRect::new(-1920.0, 0.0, 1920.0, 1055.0),
            ScreenRect::new(1440.0, 0.0, 2560.0, 1415.0),
        ];

        for screen in screens {
            let anchor_top = anchor_top_y_for_screen(screen);
            let screen_cx = screen.x + screen.width / 2.0;

            let bar_dims = dimensions_for_mode(PanelPresentationMode::CompactBar, 0);
            let list_1_dims = dimensions_for_mode(PanelPresentationMode::CompactList, 1);
            let list_5_dims = dimensions_for_mode(PanelPresentationMode::CompactList, 5);
            let list_8_dims = dimensions_for_mode(PanelPresentationMode::CompactList, 8);
            let dual_dims = dimensions_for_mode(PanelPresentationMode::DualPane, 7);

            for dims in [bar_dims, list_1_dims, list_5_dims, list_8_dims, dual_dims] {
                let frame = anchored_panel_frame(screen, anchor_top, dims);
                let actual_top = frame.y + frame.height;
                assert!(
                    (actual_top - anchor_top).abs() < 1e-6,
                    "top edge drifted on {screen:?} for {dims:?}: actual={actual_top}, expected={anchor_top}"
                );
                let actual_cx = frame.x + frame.width / 2.0;
                assert!(
                    (actual_cx - screen_cx).abs() <= 1.0,
                    "horizontal center drifted on {screen:?} for {dims:?}: actual={actual_cx}, expected={screen_cx}"
                );
                assert!(frame.y >= screen.y);
                assert!(frame.y + frame.height <= screen.y + screen.height);
            }
        }
    }

    #[test]
    fn upward_buffer_strip_keeps_search_bar_screen_y_zero_displacement_and_polish_constants_hold() {
        assert_eq!(PANEL_WINDOW_LEVEL, 27);
        const {
            assert!(PANEL_WINDOW_LEVEL < crate::large_type::LARGE_TYPE_WINDOW_LEVEL);
        }

        // Hit-test alpha guard guarantees >= 0.01 (MIN_GLASS_ALPHA_U8 = 3 -> 0.01176).
        let transparent = ensure_hit_test_alpha(RgbColor::rgba(0, 0, 0, 0));
        assert_eq!(transparent.alpha, MIN_GLASS_ALPHA_U8);
        assert!(f64::from(transparent.alpha) / 255.0 >= 0.01);
        assert_eq!(
            ensure_hit_test_alpha(RgbColor::rgba(10, 20, 30, 0x33)),
            RgbColor::rgba(10, 20, 30, 0x33)
        );

        // windowDidResignKey exemption covers both Large Type and Quick Look.
        assert!(!should_exempt_resign_key(false, false));
        assert!(should_exempt_resign_key(true, false));
        assert!(should_exempt_resign_key(false, true));
        assert!(should_exempt_resign_key(true, true));

        // Adding +40pt upward File Buffer strip grows top edge by +40pt while
        // keeping origin.y (and therefore search bar screen Y) at 0.0pt shift!
        let screen = ScreenRect::new(0.0, 0.0, 1440.0, 875.0);
        let anchor_top = anchor_top_y_for_screen(screen);
        for dims in [
            dimensions_for_mode(PanelPresentationMode::CompactBar, 0),
            dimensions_for_mode(PanelPresentationMode::CompactList, 4),
            dimensions_for_mode(PanelPresentationMode::DualPane, 7),
        ] {
            let without = anchored_panel_frame_with_buffer(screen, anchor_top, dims, 0.0);
            let with = anchored_panel_frame_with_buffer(screen, anchor_top, dims, 40.0);

            assert!((with.y - without.y).abs() < 1e-6, "origin.y must not shift");
            assert!(
                ((with.y + with.height) - (without.y + without.height) - 40.0).abs() < 1e-6,
                "window top edge must grow upward by exactly +40pt"
            );
            // Search bar lives at a constant local Y offset inside `0..dims.height`,
            // so its screen Y coordinate has strictly 0.0pt displacement.
            let search_local_y = dims.height - 54.0;
            let search_screen_y_before = without.y + search_local_y;
            let search_screen_y_after = with.y + search_local_y;
            assert!((search_screen_y_after - search_screen_y_before).abs() < 1e-6);
        }
    }
}
