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

/// Returns the Gregorian weekday for `(year, month, day)` where `0 = Sunday .. 6 = Saturday`.
#[must_use]
pub const fn gregorian_weekday_sun0(year: i32, month: u8, day: u8) -> u8 {
    const OFFSETS: [i32; 12] = [0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4];
    let m = if month < 1 {
        1
    } else if month > 12 {
        12
    } else {
        month
    };
    let y = if m < 3 { year - 1 } else { year };
    let w = (y + y / 4 - y / 100 + y / 400 + OFFSETS[(m - 1) as usize] + (day as i32)) % 7;
    let normalized = if w < 0 { w + 7 } else { w };
    normalized as u8
}

fn parse_iso_ymd(value: &str) -> Option<(i32, u8, u8)> {
    let tail = value
        .strip_prefix("sc:cal:day:")
        .or_else(|| value.strip_prefix("sc-cal-day-"))
        .unwrap_or(value);
    let mut parts = tail.split('-');
    let year: i32 = parts.next()?.parse().ok()?;
    let month: u8 = parts.next()?.parse().ok()?;
    let day: u8 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some((year, month, day))
}

fn parse_year_month_from_label(label: &str) -> Option<(i32, u8)> {
    let mut nums = Vec::new();
    let mut cur = String::new();
    for ch in label.chars() {
        if ch.is_ascii_digit() {
            cur.push(ch);
        } else if !cur.is_empty() {
            nums.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        nums.push(cur);
    }
    if nums.len() < 2 {
        return None;
    }
    let year: i32 = nums[0].parse().ok()?;
    let month: u8 = nums[1].parse().ok()?;
    ((1..=12).contains(&month)).then_some((year, month))
}

/// Lays out the on-demand `sc-calendar` auxiliary strip (quick date presets,
/// month navigation header, weekday header row `Sun..Sat`, and Gregorian
/// weekday-aligned 7-column day grid) inside `layout.right_content` so every
/// preset, navigation button, and day button is visible and clickable.
pub(crate) fn layout_calendar_strip(
    node: &SemanticNode,
    snapshot: &UiStateSnapshot,
    layout: &LayoutGeometry,
    theme: &ThemeTokens,
    tokens: &SurfaceContrastTokens,
    cursor_y: i32,
) -> CalendarStripLayout {
    let scale = |logical: i32| layout.dpi.logical_to_physical(logical);
    let pad = scale(6).max(2);
    let gap_x = scale(4).max(1);
    let gap_y = scale(3).max(1);
    let preset_h = scale(22).max(14);
    let header_h = scale(20).max(14);
    let weekday_h = scale(14).max(10);
    let day_h = scale(19).max(14);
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
                } else if id.starts_with("sc-cal-day-pad-")
                    || button.action.trim() == "sc:cal:noop"
                    || button.disabled
                {
                    // Skip leading weekday padding placeholders and disabled cells
                    // so they never shadow clickable Gregorian-aligned day buttons.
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
                    text: month_label.clone(),
                    style: caption_style(tokens.text, true),
                });
            }
        }
        y = y.saturating_add(header_h.saturating_add(gap_y));
    }

    // Rows 3..: Weekday header (`日`..`六`, 0=Sun..6=Sat) + Gregorian weekday-aligned 7-column day grid.
    if !day_btns.is_empty() {
        const COLS: i32 = 7;
        const WEEKDAY_HEADERS: [&str; 7] = ["日", "一", "二", "三", "四", "五", "六"];
        let cell_w = ((inner_w.saturating_sub(gap_x.saturating_mul(COLS - 1))) / COLS).max(1);

        let ym = day_btns
            .iter()
            .find_map(|(id, btn)| parse_iso_ymd(&btn.action).or_else(|| parse_iso_ymd(id)))
            .map(|(y, m, _)| (y, m))
            .or_else(|| parse_year_month_from_label(&month_label));
        let first_weekday = ym
            .map(|(year, month)| i32::from(gregorian_weekday_sun0(year, month, 1)))
            .unwrap_or(0);

        for (col, label) in WEEKDAY_HEADERS.iter().enumerate() {
            let x = inner_x.saturating_add((col as i32).saturating_mul(cell_w + gap_x));
            let hdr_rect = PixelRect::new(x, y, cell_w, weekday_h).intersect(clip_bounds);
            if !hdr_rect.is_empty() {
                body_commands.push(D2dDrawCommand::DrawText {
                    rect: hdr_rect,
                    text: (*label).to_owned(),
                    style: caption_style(tokens.text_muted, false),
                });
            }
        }
        y = y.saturating_add(weekday_h.saturating_add(gap_y.min(2)));

        let mut max_row = 0i32;
        for (idx, (id, button)) in day_btns.into_iter().enumerate() {
            let day_1_based = parse_iso_ymd(&button.action)
                .or_else(|| parse_iso_ymd(id))
                .map_or((idx + 1) as i32, |(_, _, d)| i32::from(d));
            let slot = first_weekday.saturating_add(day_1_based.saturating_sub(1));
            let col = slot % COLS;
            let row = slot / COLS;
            max_row = max_row.max(row);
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
        let rows = max_row + 1;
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
#[path = "button_targets_tests.rs"]
mod tests;
