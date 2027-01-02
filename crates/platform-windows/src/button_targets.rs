//! Typed Windows button click targets, Alfred 6 28×28 DIP low-opacity search-row
//! Smart Clipboard icon controls, and on-demand `sc-calendar` auxiliary strip
//! layout.
//!
//! Pure cross-platform Rust (zero `unsafe`) so macOS, Linux, and Windows CI all
//! compile and test identical layout geometry, opacity blending, hit-testing,
//! and click-to-intent routing rules.

use serde::{Deserialize, Serialize};
use sparkflow_ui_protocol::{
    Button, ButtonKind, Component, FontWeight, KeyboardMode, SemanticNode, ThemeTokens,
    UiIntentKind, UiStateSnapshot,
};

use crate::contrast::{Color, SurfaceContrastTokens};
use crate::layout::{LayoutGeometry, PixelRect};
use crate::render_plan::{D2dDrawCommand, DrawTextStyle};

/// Alfred 6 quiet search-row icon control hit-box size in DIP (`28×28`).
pub const SEARCH_ROW_ICON_SIZE_DIP: i32 = 28;
/// Inner vector glyph size centered inside each `28×28` DIP control (`16×16`).
pub const SEARCH_ROW_ICON_GLYPH_SIZE_DIP: i32 = 16;
/// Quiet inactive opacity for search-row icon buttons (`0.55`).
pub const SEARCH_ROW_ICON_INACTIVE_OPACITY: f32 = 0.55;
/// Active/primary opacity for highlighted search-row icon buttons (`1.0`).
pub const SEARCH_ROW_ICON_ACTIVE_OPACITY: f32 = 1.0;

/// Explicit permission confirmation choice mapped from `KeyboardMode::PermissionConfirm`
/// confirmation buttons only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionDecision {
    ApproveOnce,
    ApproveSession,
    ApproveAlways,
    Deny,
}

impl PermissionDecision {
    /// Returns the runtime decision index expected by `DecisionSink`
    /// (`0 = AllowOnce`, `1 = SessionTtl`, `2 = ScopedTrust`, `3 = Reject`).
    #[must_use]
    pub const fn decision_index(self) -> usize {
        match self {
            Self::ApproveOnce => 0,
            Self::ApproveSession => 1,
            Self::ApproveAlways => 2,
            Self::Deny => 3,
        }
    }

    /// Returns whether this confirmation choice permits execution.
    #[must_use]
    pub const fn is_allowed(self) -> bool {
        !matches!(self, Self::Deny)
    }

    /// Parses one of the 4 permission confirmation button actions into a typed
    /// [`PermissionDecision`].
    ///
    /// Accepts the canonical actions (`approve_once`, `approve_session`,
    /// `approve_always`, `deny`) as well as the existing kernel/demo wire
    /// aliases (`permission:AllowOnce` / `permission_confirm`,
    /// `permission:SessionTTL` / `permission_session`,
    /// `permission:ScopedTrust` / `permission_scoped`,
    /// `permission:Reject` / `permission_reject`).
    #[must_use]
    pub fn from_action(action: &str) -> Option<Self> {
        match action.trim() {
            "approve_once" | "permission:AllowOnce" | "permission_confirm" => {
                Some(Self::ApproveOnce)
            }
            "approve_session" | "permission:SessionTTL" | "permission_session" => {
                Some(Self::ApproveSession)
            }
            "approve_always" | "permission:ScopedTrust" | "permission_scoped" => {
                Some(Self::ApproveAlways)
            }
            "deny" | "permission:Reject" | "permission_reject" => Some(Self::Deny),
            _ => None,
        }
    }
}

/// Typed click target for every rendered button in [`crate::RenderPlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum ButtonClickTarget {
    /// Only produced inside `KeyboardMode::PermissionConfirm` for the 4
    /// confirmation actions.
    PermissionDecision(PermissionDecision),
    /// Produced for all other buttons (`sc:toggle:*`, `sc:date:preset:*`,
    /// `sc:cal:*`, workflow action buttons, etc.).
    ExecuteAction(String),
}

/// Dispatched runtime outcome for a clicked [`ButtonClickTarget`].
#[derive(Debug, Clone, PartialEq)]
pub enum ButtonClickDispatch {
    PermissionDecision(PermissionDecision),
    Intent(UiIntentKind),
}

impl ButtonClickTarget {
    /// Converts this click target into either a [`PermissionDecision`] callback
    /// or a [`UiIntentKind::Execute`] intent for Core.
    #[must_use]
    pub fn to_dispatch(&self) -> ButtonClickDispatch {
        match self {
            Self::PermissionDecision(decision) => {
                ButtonClickDispatch::PermissionDecision(*decision)
            }
            Self::ExecuteAction(action) => ButtonClickDispatch::Intent(UiIntentKind::Execute {
                workflow_id: action.clone(),
            }),
        }
    }
}

/// Placement surface role for a rendered button target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ButtonSurfaceRole {
    /// 28×28 DIP right-aligned quiet icon control inside the search bar row.
    SearchRowIcon,
    /// Compact control inside the on-demand `sc-calendar` auxiliary strip.
    CalendarControl,
    /// Standard flow button in the right detail pane.
    DetailPane,
}

/// Complete hit-test, rendering, and dispatch metadata for one button.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ButtonHitTarget {
    pub id: String,
    pub label: String,
    pub action: String,
    pub rect: PixelRect,
    pub opacity: f32,
    pub kind: ButtonKind,
    pub role: ButtonSurfaceRole,
    pub target: ButtonClickTarget,
}

impl ButtonHitTarget {
    /// Returns whether `(x, y)` lies strictly inside this button's hit rect.
    #[must_use]
    pub const fn contains_point(&self, x: i32, y: i32) -> bool {
        !self.rect.is_empty()
            && x >= self.rect.x
            && x < self.rect.right()
            && y >= self.rect.y
            && y < self.rect.bottom()
    }
}

/// Classifies a button click target strictly by current [`KeyboardMode`] and
/// button `action`.
///
/// Only buttons inside [`KeyboardMode::PermissionConfirm`] matching the 4
/// confirmation actions produce [`ButtonClickTarget::PermissionDecision`];
/// every other button produces [`ButtonClickTarget::ExecuteAction`].
#[must_use]
pub fn classify_button_click_target(mode: KeyboardMode, action: &str) -> ButtonClickTarget {
    if mode == KeyboardMode::PermissionConfirm
        && let Some(decision) = PermissionDecision::from_action(action)
    {
        return ButtonClickTarget::PermissionDecision(decision);
    }
    ButtonClickTarget::ExecuteAction(action.to_owned())
}

/// Returns whether a semantic node ID is one of the 3 Smart Clipboard quiet
/// search-row icon controls.
#[must_use]
pub fn is_smart_clipboard_search_control_id(id: &str) -> bool {
    matches!(id, "sc-btn-filter" | "sc-btn-date" | "sc-btn-semantic")
}

/// Maps a Smart Clipboard search-row button ID to its icon glyph name.
#[must_use]
pub fn search_control_icon_name(id: &str) -> Option<&'static str> {
    match id {
        "sc-btn-filter" => Some("sc-filter"),
        "sc-btn-date" => Some("sc-date"),
        "sc-btn-semantic" => Some("sc-semantic"),
        _ => None,
    }
}

/// Returns whether a snapshot tree represents Smart Clipboard mode (either via
/// its quiet search-row controls, on-demand calendar, or filter chips).
#[must_use]
pub fn is_smart_clipboard_snapshot(node: &SemanticNode) -> bool {
    if matches!(node.component, Component::Chip(_))
        || is_smart_clipboard_search_control_id(&node.id)
        || node.id == "sc-calendar"
    {
        return true;
    }
    node.children.iter().any(is_smart_clipboard_snapshot)
}

/// Returns whether a snapshot currently mounts a dismissible overlay
/// (`sc-calendar` month picker, `sc-filter-*` category filter bar, or
/// `largetype-overlay` Large Type presentation) so progressive `Esc` closes
/// the overlay before wiping query text or hiding.
#[must_use]
pub fn snapshot_has_dismissible_overlay(snapshot: &UiStateSnapshot) -> bool {
    node_has_dismissible_overlay(&snapshot.root)
}

fn is_dismissible_overlay_id(id: &str) -> bool {
    id == "sc-calendar" || id.starts_with("sc-filter-") || id == "largetype-overlay"
}

fn node_has_dismissible_overlay(node: &SemanticNode) -> bool {
    if is_dismissible_overlay_id(&node.id)
        || node
            .component
            .common()
            .is_some_and(|common| is_dismissible_overlay_id(&common.id))
    {
        return true;
    }
    node.children.iter().any(node_has_dismissible_overlay)
}

/// Pre-composites `foreground` over `background` at `opacity` (`0.0..=1.0`) so
/// Win32 GDI pens/brushes faithfully render quiet `0.55` opacity vs `1.0`
/// active contrast in both Light and Obsidian Dark themes.
#[must_use]
pub fn blend_with_opacity(foreground: Color, background: Color, opacity: f32) -> Color {
    let alpha = opacity.clamp(0.0, 1.0);
    let inv = 1.0 - alpha;
    let mix = |fg: u8, bg: u8| -> u8 {
        (f32::from(fg) * alpha + f32::from(bg) * inv)
            .round()
            .clamp(0.0, 255.0) as u8
    };
    Color::rgba(
        mix(foreground.red, background.red),
        mix(foreground.green, background.green),
        mix(foreground.blue, background.blue),
        255,
    )
}

/// Computed layout for the right-aligned Smart Clipboard search-row icon
/// controls and the correspondingly shrunk search Edit rect.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct SearchRowControlsLayout {
    pub edit_rect: PixelRect,
    pub buttons: Vec<ButtonHitTarget>,
    pub commands: Vec<D2dDrawCommand>,
}

/// Lays out `sc-btn-filter`, `sc-btn-date`, and `sc-btn-semantic` right-aligned
/// inside `layout.search.box_rect` at `28×28` DIP (`opacity = 0.55` inactive,
/// `1.0` active/primary) and shrinks the search Edit rect so text never
/// overlaps the buttons.
pub(crate) fn layout_search_row_controls(
    snapshot: &UiStateSnapshot,
    layout: &LayoutGeometry,
    tokens: &SurfaceContrastTokens,
    control_radius: u16,
) -> SearchRowControlsLayout {
    let mut raw = Vec::new();
    collect_search_row_buttons(&snapshot.root, &mut raw);
    if raw.is_empty() {
        return SearchRowControlsLayout {
            edit_rect: layout.search.text_rect,
            buttons: Vec::new(),
            commands: Vec::new(),
        };
    }

    let scale = |logical: i32| layout.dpi.logical_to_physical(logical);
    let box_rect = layout.search.box_rect;
    let btn_size = scale(SEARCH_ROW_ICON_SIZE_DIP)
        .min(box_rect.height.max(1))
        .max(1);
    let gap = scale(4).max(1);
    let right_pad = scale(5).max(1);
    let edit_gap = scale(6).max(2);

    let count = raw.len() as i32;
    let total_w = count
        .saturating_mul(btn_size)
        .saturating_add((count - 1).saturating_mul(gap));
    let min_group_x = layout
        .search
        .icon_rect
        .right()
        .saturating_add(edit_gap)
        .min(box_rect.right());
    let group_x = box_rect
        .right()
        .saturating_sub(right_pad)
        .saturating_sub(total_w)
        .max(min_group_x);
    let btn_y = box_rect
        .y
        .saturating_add((box_rect.height.saturating_sub(btn_size)) / 2);

    let edit_x = layout.search.text_rect.x;
    let edit_right = group_x.saturating_sub(edit_gap).max(edit_x);
    let edit_rect = PixelRect::new(
        edit_x,
        layout.search.text_rect.y,
        edit_right.saturating_sub(edit_x).max(0),
        layout.search.text_rect.height,
    )
    .intersect(box_rect);

    let glyph_size = scale(SEARCH_ROW_ICON_GLYPH_SIZE_DIP).min(btn_size).max(1);

    let mut buttons = Vec::with_capacity(raw.len());
    let mut commands = Vec::with_capacity(raw.len() * 2);

    for (idx, (id, button)) in raw.into_iter().enumerate() {
        let x = group_x.saturating_add((idx as i32).saturating_mul(btn_size.saturating_add(gap)));
        let rect = PixelRect::new(x, btn_y, btn_size, btn_size).intersect(box_rect);
        let active = button.kind == ButtonKind::Primary;
        let opacity = if active {
            SEARCH_ROW_ICON_ACTIVE_OPACITY
        } else {
            SEARCH_ROW_ICON_INACTIVE_OPACITY
        };

        if active && !rect.is_empty() {
            commands.push(D2dDrawCommand::FillRect {
                rect,
                color: tokens.primary_button_background,
                radius: control_radius,
            });
        }

        let glyph_rect = PixelRect::new(
            rect.x
                .saturating_add((rect.width.saturating_sub(glyph_size)) / 2),
            rect.y
                .saturating_add((rect.height.saturating_sub(glyph_size)) / 2),
            glyph_size.min(rect.width).max(0),
            glyph_size.min(rect.height).max(0),
        );
        let stroke = if active {
            tokens.primary_button_text
        } else {
            blend_with_opacity(tokens.text, tokens.search_background, opacity)
        };
        if !glyph_rect.is_empty() {
            commands.push(D2dDrawCommand::DrawIcon {
                rect: glyph_rect,
                name: search_control_icon_name(id)
                    .unwrap_or("sc-filter")
                    .to_owned(),
                stroke,
                stroke_width: 1.8,
            });
        }

        let target = classify_button_click_target(snapshot.keyboard.mode, &button.action);
        buttons.push(ButtonHitTarget {
            id: id.to_owned(),
            label: button.label.clone(),
            action: button.action.clone(),
            rect,
            opacity,
            kind: button.kind,
            role: ButtonSurfaceRole::SearchRowIcon,
            target,
        });
    }

    SearchRowControlsLayout {
        edit_rect,
        buttons,
        commands,
    }
}

fn collect_search_row_buttons<'a>(node: &'a SemanticNode, out: &mut Vec<(&'a str, &'a Button)>) {
    if let Component::Button(button) = &node.component {
        let id = resolve_button_id(node, button);
        if is_smart_clipboard_search_control_id(id) {
            out.push((id, button));
        }
    }
    for child in &node.children {
        collect_search_row_buttons(child, out);
    }
}

/// Computed layout for the on-demand `sc-calendar` auxiliary strip.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct CalendarStripLayout {
    pub card_rect: PixelRect,
    pub next_cursor_y: i32,
    pub buttons: Vec<ButtonHitTarget>,
    pub commands: Vec<D2dDrawCommand>,
}

/// Lays out the on-demand `sc-calendar` auxiliary strip (quick date presets,
/// month navigation header, and 7-column day grid) inside `layout.right_content`
/// so every preset, navigation button, and day button is visible and clickable.
pub(crate) fn layout_calendar_strip(
    node: &SemanticNode,
    snapshot: &UiStateSnapshot,
    layout: &LayoutGeometry,
    theme: &ThemeTokens,
    tokens: &SurfaceContrastTokens,
    cursor_y: i32,
) -> CalendarStripLayout {
    let scale = |logical: i32| layout.dpi.logical_to_physical(logical);
    let pad = scale(8).max(2);
    let gap_x = scale(4).max(1);
    let gap_y = scale(4).max(1);
    let preset_h = scale(24).max(14);
    let header_h = scale(22).max(14);
    let day_h = scale(22).max(14);
    let nav_w = scale(28).max(16);

    let mut presets: Vec<(&str, &Button)> = Vec::new();
    let mut prev_btn: Option<(&str, &Button)> = None;
    let mut next_btn: Option<(&str, &Button)> = None;
    let mut day_btns: Vec<(&str, &Button)> = Vec::new();
    let mut month_label = match &node.component {
        Component::ActionCard(card) => card.title.clone(),
        _ => String::new(),
    };

    for child in &node.children {
        match &child.component {
            Component::Chip(chip) if child.id == "sc-cal-month" => {
                month_label = chip.text.clone();
            }
            Component::Button(button) => {
                let id = resolve_button_id(child, button);
                if id == "sc-cal-prev" || button.action == "sc:cal:prev-month" {
                    prev_btn = Some((id, button));
                } else if id == "sc-cal-next" || button.action == "sc:cal:next-month" {
                    next_btn = Some((id, button));
                } else if id.starts_with("sc-date-preset-")
                    || button.action.starts_with("sc:date:preset:")
                {
                    presets.push((id, button));
                } else {
                    day_btns.push((id, button));
                }
            }
            _ => {}
        }
    }

    let inner_x = layout.right_content.x.saturating_add(pad);
    let inner_w = layout
        .right_content
        .width
        .saturating_sub(pad.saturating_mul(2))
        .max(1);
    let clip_bounds = layout.window;

    let mut y = cursor_y.saturating_add(pad);
    let mut buttons = Vec::with_capacity(presets.len() + day_btns.len() + 2);
    let mut body_commands = Vec::new();

    let caption_style = |color: Color, bold: bool| DrawTextStyle {
        color,
        size: (theme.typography.caption_size as f32 * layout.dpi.as_f32()).max(1.0),
        weight: if bold {
            FontWeight::Semibold
        } else {
            FontWeight::Regular
        },
        family: theme.typography.family.clone(),
    };

    let push_cal_button = |id: &str,
                           button: &Button,
                           rect: PixelRect,
                           body_commands: &mut Vec<D2dDrawCommand>,
                           buttons: &mut Vec<ButtonHitTarget>| {
        let clipped = rect.intersect(clip_bounds);
        if clipped.is_empty() {
            return;
        }
        let active = button.kind == ButtonKind::Primary;
        let (fill, text_color) = if active {
            (tokens.primary_button_background, tokens.primary_button_text)
        } else {
            (
                tokens.secondary_button_background,
                tokens.secondary_button_text,
            )
        };
        body_commands.push(D2dDrawCommand::FillRect {
            rect: clipped,
            color: fill,
            radius: theme.radii.control,
        });
        body_commands.push(D2dDrawCommand::DrawText {
            rect: clipped,
            text: button.label.clone(),
            style: caption_style(text_color, active),
        });
        let target = classify_button_click_target(snapshot.keyboard.mode, &button.action);
        buttons.push(ButtonHitTarget {
            id: id.to_owned(),
            label: button.label.clone(),
            action: button.action.clone(),
            rect: clipped,
            opacity: 1.0,
            kind: button.kind,
            role: ButtonSurfaceRole::CalendarControl,
            target,
        });
    };

    // Row 1: Quick date presets.
    if !presets.is_empty() {
        let n = presets.len() as i32;
        let cell_w = ((inner_w.saturating_sub(gap_x.saturating_mul(n - 1))) / n).max(1);
        for (idx, (id, button)) in presets.into_iter().enumerate() {
            let x = inner_x.saturating_add((idx as i32).saturating_mul(cell_w + gap_x));
            push_cal_button(
                id,
                button,
                PixelRect::new(x, y, cell_w, preset_h),
                &mut body_commands,
                &mut buttons,
            );
        }
        y = y.saturating_add(preset_h.saturating_add(gap_y));
    }

    // Row 2: Month navigation header (`◀`, month label, `▶`).
    if prev_btn.is_some() || next_btn.is_some() || !month_label.is_empty() {
        if let Some((id, button)) = prev_btn {
            push_cal_button(
                id,
                button,
                PixelRect::new(inner_x, y, nav_w, header_h),
                &mut body_commands,
                &mut buttons,
            );
        }
        if let Some((id, button)) = next_btn {
            let next_x = inner_x
                .saturating_add(inner_w)
                .saturating_sub(nav_w)
                .max(inner_x);
            push_cal_button(
                id,
                button,
                PixelRect::new(next_x, y, nav_w, header_h),
                &mut body_commands,
                &mut buttons,
            );
        }
        if !month_label.is_empty() {
            let label_x = inner_x.saturating_add(nav_w.saturating_add(gap_x));
            let label_w = inner_w
                .saturating_sub((nav_w.saturating_add(gap_x)).saturating_mul(2))
                .max(1);
            let label_rect = PixelRect::new(label_x, y, label_w, header_h).intersect(clip_bounds);
            if !label_rect.is_empty() {
                body_commands.push(D2dDrawCommand::DrawText {
                    rect: label_rect,
                    text: month_label,
                    style: caption_style(tokens.text, true),
                });
            }
        }
        y = y.saturating_add(header_h.saturating_add(gap_y));
    }

    // Rows 3..: 7-column day grid.
    if !day_btns.is_empty() {
        const COLS: i32 = 7;
        let cell_w = ((inner_w.saturating_sub(gap_x.saturating_mul(COLS - 1))) / COLS).max(1);
        let rows = (day_btns.len() as i32 + COLS - 1) / COLS;
        for (idx, (id, button)) in day_btns.into_iter().enumerate() {
            let col = (idx as i32) % COLS;
            let row = (idx as i32) / COLS;
            let x = inner_x.saturating_add(col.saturating_mul(cell_w + gap_x));
            let cell_y = y.saturating_add(row.saturating_mul(day_h + gap_y));
            push_cal_button(
                id,
                button,
                PixelRect::new(x, cell_y, cell_w, day_h),
                &mut body_commands,
                &mut buttons,
            );
        }
        y = y.saturating_add(
            rows.saturating_mul(day_h)
                .saturating_add((rows - 1).max(0).saturating_mul(gap_y)),
        );
    }

    let card_bottom = y.saturating_add(pad);
    let card_rect = PixelRect::new(
        layout.right_content.x,
        cursor_y,
        layout.right_content.width,
        card_bottom.saturating_sub(cursor_y).max(0),
    )
    .intersect(clip_bounds);

    let mut commands = Vec::with_capacity(body_commands.len() + 2);
    if !card_rect.is_empty() {
        commands.push(D2dDrawCommand::FillRect {
            rect: card_rect,
            color: tokens.card_background,
            radius: theme.radii.card,
        });
        commands.push(D2dDrawCommand::StrokeRect {
            rect: card_rect,
            color: tokens.border,
            width: scale(1).max(1) as f32,
        });
    }
    commands.extend(body_commands);

    CalendarStripLayout {
        card_rect,
        next_cursor_y: card_rect.bottom().saturating_add(scale(8)),
        buttons,
        commands,
    }
}

/// Resolves a button's canonical semantic identifier (`button.common.id` if
/// non-empty, otherwise `node.id`).
#[must_use]
pub(crate) fn resolve_button_id<'a>(node: &'a SemanticNode, button: &'a Button) -> &'a str {
    if button.common.id.trim().is_empty() {
        node.id.as_str()
    } else {
        button.common.id.as_str()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contrast::ThemeMode;
    use crate::layout::{LayoutInput, PlainSurfaceLayout};
    use crate::render_plan::compile_render_plan_with_theme;
    use sparkflow_ui_protocol::{
        ActionCard, Chip, ChipTone, List, Notice, NoticeTone, PrimitiveCommon, RiskLevel,
        SearchField, UiCapabilities,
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
    fn smart_clipboard_search_row_controls_are_28x28_quiet_and_non_overlapping() {
        let layout = PlainSurfaceLayout::compute(LayoutInput {
            width: PlainSurfaceLayout::DEFAULT_PANEL_WIDTH,
            height: PlainSurfaceLayout::DEFAULT_PANEL_HEIGHT,
            dpi_percent: 100,
            row_count: 7,
            focused: true,
        })
        .expect("layout");

        // Inactive default state: all 3 controls have opacity 0.55.
        let inactive_snap = smart_clipboard_snapshot(false, false, false, false);
        let plan =
            compile_render_plan_with_theme(&inactive_snap, &layout, 0, ThemeMode::Dark, true)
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
            assert!(
                (btn.opacity - 0.55).abs() < f32::EPSILON,
                "expected inactive opacity 0.55, got {}",
                btn.opacity
            );
            assert!(layout.search.box_rect.contains(btn.rect));
            assert!(
                plan.search_edit_rect.right() <= btn.rect.x,
                "search Edit rect {:?} overlapped button {:?}",
                plan.search_edit_rect,
                btn.rect
            );
            if i > 0 {
                assert!(search_btns[i - 1].rect.right() < btn.rect.x);
            }
        }

        // Native Edit control sync uses the shrunk edit rect with zero overlap.
        let edit_ctrl = plan
            .native_controls
            .iter()
            .find(|c| c.id == "query")
            .expect("query edit control");
        assert_eq!(edit_ctrl.rect, plan.search_edit_rect);
        assert!(edit_ctrl.rect.right() <= search_btns[0].rect.x);
        assert!(plan.calendar_rect.is_none());

        // Active state: active button switches to opacity 1.0 while inactive stay 0.55.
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

        // Verify DrawIcon stroke reflects opacity=0.55 quiet blend vs opacity=1.0 active contrast.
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

        // Verify 150% DPI scales the 28x28 DIP buttons cleanly without overlapping the Edit rect.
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

        // Month chip inside sc-calendar must not pollute the top filter chip bar.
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

        // Verify NO button in List mode ever produces PermissionDecision.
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
            .with_children(confirm_buttons.clone()),
            execution: None,
        };
        let layout = PlainSurfaceLayout::compute(LayoutInput::default()).expect("layout");
        let plan =
            compile_render_plan_with_theme(&confirm_snap, &layout, 0, ThemeMode::Light, false)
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

        // Same 4 action names outside PermissionConfirm mode MUST resolve to ExecuteAction!
        let list_snap = UiStateSnapshot {
            keyboard: sparkflow_ui_protocol::KeyboardState::new(KeyboardMode::List, 1, 0),
            ..confirm_snap
        };
        let list_plan =
            compile_render_plan_with_theme(&list_snap, &layout, 0, ThemeMode::Light, false)
                .expect("list plan");
        for btn in &list_plan.buttons {
            assert_eq!(
                btn.target,
                ButtonClickTarget::ExecuteAction(btn.action.clone()),
                "button {} must never become PermissionDecision outside PermissionConfirm",
                btn.id
            );
        }

        // Verify kernel wire aliases (`permission:AllowOnce` .. `permission:Reject`) also map.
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
    fn dismissible_overlay_detection_matches_calendar_and_filter_bar_only() {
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
    }

    #[test]
    fn dismissible_overlay_detection_matches_largetype_overlay_and_ignores_normal_list() {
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
}
