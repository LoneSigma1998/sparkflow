//! Pure Rust weekday-aligned month calendar layout for the Smart Clipboard
//! on-demand `sc-calendar` card.
//!
//! Uses Tomohiko Sakamoto's Gregorian weekday algorithm so day 1 of every month
//! is placed into its exact Sunday..Saturday column matching the `S M T W T F S`
//! header row.

use sparkflow_ui_protocol::{Button, ButtonKind, Component, SemanticNode};

use crate::smart_controls::{ControlRect, button_tooltip};

/// Seven-column weekday header labels aligned with Sunday = 0 .. Saturday = 6.
pub const CALENDAR_WEEKDAY_HEADERS: [&str; 7] = ["S", "M", "T", "W", "T", "F", "S"];

/// Positioned weekday column header label (`S`, `M`, `T`, `W`, `T`, `F`, `S`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WeekdayHeaderPlacement {
    pub column: usize,
    pub label: &'static str,
    pub rect: ControlRect,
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
    /// 0-based weekday column (`0 = Sunday ..= 6 = Saturday`) for day cells.
    pub column: usize,
    /// 0-based week row within the month grid for day cells.
    pub row: usize,
    pub rect: ControlRect,
}

/// Computed geometry for the on-demand `sc-calendar` panel in the right pane.
#[derive(Debug, Clone, PartialEq)]
pub struct CalendarCardLayout {
    pub card_rect: ControlRect,
    pub month_title: String,
    pub month_label_rect: ControlRect,
    pub weekday_headers: Vec<WeekdayHeaderPlacement>,
    pub buttons: Vec<CalendarButtonPlacement>,
    pub bottom_y: f64,
}

/// Returns the Gregorian weekday for `(year, month, day)` where
/// `0 = Sunday, 1 = Monday, ..., 5 = Friday, 6 = Saturday` using Sakamoto's
/// algorithm.
#[must_use]
pub const fn gregorian_weekday(year: i32, month: u32, day: u32) -> usize {
    const OFFSETS: [i32; 12] = [0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4];
    let y = if month < 3 { year - 1 } else { year };
    let m = if month >= 1 && month <= 12 {
        (month - 1) as usize
    } else {
        0
    };
    let raw = (y + y / 4 - y / 100 + y / 400 + OFFSETS[m] + day as i32) % 7;
    if raw < 0 {
        (raw + 7) as usize
    } else {
        raw as usize
    }
}

/// Extracts `(year, month)` from a calendar title or ISO date string such as
/// `"2027-01"`, `"2027-01-15"`, `"2027年01月"`, or `"sc-cal-day-2027-01-01"`.
#[must_use]
pub fn parse_calendar_year_month(raw: &str) -> Option<(i32, u32)> {
    let bytes = raw.as_bytes();
    for i in 0..bytes.len() {
        if i + 4 > bytes.len() || !bytes[i..i + 4].iter().all(u8::is_ascii_digit) {
            continue;
        }
        let year: i32 = raw[i..i + 4].parse().ok()?;
        if !(1900..=9999).contains(&year) {
            continue;
        }
        let rest = &raw[i + 4..];
        let after_sep = rest
            .strip_prefix('-')
            .or_else(|| rest.strip_prefix('/'))
            .or_else(|| rest.strip_prefix('年'))?;
        let month_digits: String = after_sep
            .chars()
            .take_while(char::is_ascii_digit)
            .take(2)
            .collect();
        if month_digits.is_empty() {
            continue;
        }
        let month: u32 = month_digits.parse().ok()?;
        if (1..=12).contains(&month) {
            return Some((year, month));
        }
    }
    None
}

/// Extracts the 1-based day of month (`1..=31`) from a calendar day button's
/// `id`, `action`, or `label` (e.g. `"sc-cal-day-2027-01-01"`, `"15•"`).
#[must_use]
pub fn parse_calendar_day_number(button: &Button) -> Option<u32> {
    for raw in [button.common.id.as_str(), button.action.as_str()] {
        if let Some(iso) = raw
            .strip_prefix("sc-cal-day-")
            .or_else(|| raw.strip_prefix("sc:cal:day:"))
        {
            let parts: Vec<&str> = iso.split('-').collect();
            if parts.len() == 3
                && let Ok(day) = parts[2].parse::<u32>()
                && (1..=31).contains(&day)
            {
                return Some(day);
            }
        }
    }
    let digits: String = button
        .label
        .trim()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    let day = digits.parse::<u32>().ok()?;
    (1..=31).contains(&day).then_some(day)
}

/// Computes a compact, non-overlapping native layout for the on-demand
/// `sc-calendar` container (month header + quick presets + `S M T W T F S`
/// weekday header + weekday-aligned 7-column day grid).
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
    let weekday_h = 14.0;
    let day_h = 20.0;
    let row_gap = 3.0;
    let section_gap = 6.0;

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
                if button.disabled
                    || button.common.id.starts_with("sc-cal-day-pad-")
                    || button.action == "sc:cal:noop"
                {
                    continue;
                }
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

    let first_weekday = resolve_first_weekday(&month_title, &days);

    // Precompute exact (col, row) for each day cell so card height fits up to 6 rows cleanly.
    let mut placed_days: Vec<(&Button, usize, usize)> = Vec::with_capacity(days.len());
    let mut max_row = 0usize;
    for (index, day) in days.iter().enumerate() {
        let day_offset = parse_calendar_day_number(day)
            .map(|d| d.saturating_sub(1) as usize)
            .unwrap_or(index);
        let slot = first_weekday + day_offset;
        let col = slot % 7;
        let row = slot / 7;
        max_row = max_row.max(row);
        placed_days.push((day, col, row));
    }

    let day_rows = if placed_days.is_empty() {
        0
    } else {
        max_row + 1
    };
    let preset_block_h = if presets.is_empty() {
        0.0
    } else {
        section_gap + preset_h
    };
    let days_block_h = if day_rows == 0 {
        0.0
    } else {
        section_gap
            + weekday_h
            + row_gap
            + (day_rows as f64) * day_h
            + (day_rows.saturating_sub(1) as f64) * row_gap
    };
    let card_height = pad * 2.0 + header_h + preset_block_h + days_block_h;
    let card_y = top_y - card_height;

    let mut buttons = Vec::with_capacity(presets.len() + placed_days.len() + 2);
    let header_y = top_y - pad - header_h;
    let nav_w = 28.0;
    if let Some(prev) = prev_btn {
        buttons.push(calendar_button(
            prev,
            false,
            0,
            0,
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
            0,
            0,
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
                index,
                0,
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

    let mut weekday_headers = Vec::new();
    if !placed_days.is_empty() {
        let col_gap = 4.0;
        let day_w = ((inner_w - col_gap * 6.0) / 7.0).max(24.0);
        let weekday_y = cursor_top - section_gap - weekday_h;
        for (col, &hdr) in CALENDAR_WEEKDAY_HEADERS.iter().enumerate() {
            let hx = inner_x + (col as f64) * (day_w + col_gap);
            weekday_headers.push(WeekdayHeaderPlacement {
                column: col,
                label: hdr,
                rect: ControlRect {
                    x: hx,
                    y: weekday_y,
                    width: day_w,
                    height: weekday_h,
                },
            });
        }

        let grid_top = weekday_y - row_gap;
        for (day, col, row) in placed_days {
            let bx = inner_x + (col as f64) * (day_w + col_gap);
            let by = grid_top - day_h - (row as f64) * (day_h + row_gap);
            buttons.push(calendar_button(
                day,
                true,
                col,
                row,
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
        weekday_headers,
        buttons,
        bottom_y: card_y - 10.0,
    }
}

fn resolve_first_weekday(month_title: &str, days: &[&Button]) -> usize {
    let ym = days
        .iter()
        .find_map(|day| {
            parse_calendar_year_month(&day.common.id)
                .or_else(|| parse_calendar_year_month(&day.action))
        })
        .or_else(|| parse_calendar_year_month(month_title));
    match ym {
        Some((year, month)) => gregorian_weekday(year, month, 1),
        None => 0,
    }
}

fn calendar_button(
    button: &Button,
    is_day: bool,
    column: usize,
    row: usize,
    rect: ControlRect,
) -> CalendarButtonPlacement {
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
        column,
        row,
        rect,
    }
}

#[cfg(test)]
mod tests {
    use sparkflow_ui_protocol::{ActionCard, KeyboardMode, PrimitiveCommon, RiskLevel};

    use super::*;
    use crate::layout::PanelLayout;
    use crate::shortcuts::{
        CursorState, KEY_CODE_D, KEY_CODE_DOWN, KEY_CODE_LEFT, KEY_CODE_RIGHT, KEY_CODE_UP,
        KeyAction, KeyModifiers, classify_key_event,
    };

    fn day_button(year: i32, month: u32, day: u32) -> SemanticNode {
        let iso = format!("{year:04}-{month:02}-{day:02}");
        let id = format!("sc-cal-day-{iso}");
        let action = format!("sc:cal:day:{iso}");
        SemanticNode::new(
            id.clone(),
            iso.clone(),
            Component::Button(Button {
                common: PrimitiveCommon::new(id, iso.clone()).with_description(iso),
                label: day.to_string(),
                action,
                kind: ButtonKind::Secondary,
                disabled: false,
            }),
        )
    }

    #[test]
    fn sakamoto_gregorian_weekday_matches_known_dates() {
        // 2027-01-01 is Friday (column 5 under S M T W T F S).
        assert_eq!(gregorian_weekday(2027, 1, 1), 5);
        // 2027-01-02 is Saturday (column 6), 2027-01-03 is Sunday (column 0).
        assert_eq!(gregorian_weekday(2027, 1, 2), 6);
        assert_eq!(gregorian_weekday(2027, 1, 3), 0);
        // 2026-04-01 is Wednesday (column 3).
        assert_eq!(gregorian_weekday(2026, 4, 1), 3);
        // 2024-02-29 (leap day) is Thursday (column 4).
        assert_eq!(gregorian_weekday(2024, 2, 29), 4);
    }

    #[test]
    fn jan_2027_day_1_is_placed_in_friday_column_5_matching_weekday_headers() {
        let mut children = Vec::new();
        for day in 1..=31 {
            children.push(day_button(2027, 1, day));
        }
        let calendar = SemanticNode::new(
            "sc-calendar",
            "月历筛选 2027-01",
            Component::ActionCard(ActionCard {
                common: PrimitiveCommon::new("sc-calendar", "月历筛选 2027-01"),
                title: "2027-01".into(),
                summary: "月历筛选".into(),
                risk: RiskLevel::None,
            }),
        )
        .with_children(children);

        let card = layout_calendar_card(
            &calendar,
            24.0,
            372.0,
            PanelLayout::plain_surface().right_width() - 48.0,
        );

        assert_eq!(card.weekday_headers.len(), 7);
        assert_eq!(
            card.weekday_headers
                .iter()
                .map(|h| h.label)
                .collect::<Vec<_>>(),
            vec!["S", "M", "T", "W", "T", "F", "S"]
        );

        let day1 = card
            .buttons
            .iter()
            .find(|b| b.id == "sc-cal-day-2027-01-01")
            .expect("day 1");
        assert_eq!(
            day1.column, 5,
            "Jan 1, 2027 MUST be in Friday column 5 (NOT column 0)"
        );
        assert_eq!(day1.row, 0);
        // Day 1's X position must align exactly with the Friday ('F') weekday header!
        assert!((day1.rect.x - card.weekday_headers[5].rect.x).abs() < 1e-6);

        let day2 = card
            .buttons
            .iter()
            .find(|b| b.id == "sc-cal-day-2027-01-02")
            .expect("day 2");
        assert_eq!(day2.column, 6);
        assert_eq!(day2.row, 0);

        let day3 = card
            .buttons
            .iter()
            .find(|b| b.id == "sc-cal-day-2027-01-03")
            .expect("day 3");
        assert_eq!(day3.column, 0);
        assert_eq!(day3.row, 1);
        assert!((day3.rect.x - card.weekday_headers[0].rect.x).abs() < 1e-6);

        let day31 = card
            .buttons
            .iter()
            .find(|b| b.id == "sc-cal-day-2027-01-31")
            .expect("day 31");
        assert_eq!(day31.column, 0);
        assert_eq!(day31.row, 5);
        assert!(day31.rect.y >= card.card_rect.y);
    }

    #[test]
    fn calendar_layout_skips_pad_and_noop_buttons_without_overlapping_jan_1_to_5() {
        let mut children = Vec::new();
        for pad in 0..5 {
            let id = format!("sc-cal-day-pad-{pad}");
            children.push(SemanticNode::new(
                id.clone(),
                "占位",
                Component::Button(Button {
                    common: PrimitiveCommon::new(id, "占位"),
                    label: String::new(),
                    action: "sc:cal:noop".to_owned(),
                    kind: ButtonKind::Secondary,
                    disabled: true,
                }),
            ));
        }
        for day in 1..=31 {
            children.push(day_button(2027, 1, day));
        }
        let calendar = SemanticNode::new(
            "sc-calendar",
            "月历筛选 2027-01",
            Component::ActionCard(ActionCard {
                common: PrimitiveCommon::new("sc-calendar", "月历筛选 2027-01"),
                title: "2027-01".into(),
                summary: "月历筛选".into(),
                risk: RiskLevel::None,
            }),
        )
        .with_children(children);

        let card = layout_calendar_card(
            &calendar,
            24.0,
            372.0,
            PanelLayout::plain_surface().right_width() - 48.0,
        );

        assert_eq!(card.buttons.len(), 31);
        assert!(
            card.buttons
                .iter()
                .all(|b| !b.id.starts_with("sc-cal-day-pad-") && b.action != "sc:cal:noop"),
            "zero pad or noop buttons may appear in laid-out calendar buttons"
        );

        let expected = [
            ("sc-cal-day-2027-01-01", 5usize, 0usize),
            ("sc-cal-day-2027-01-02", 6, 0),
            ("sc-cal-day-2027-01-03", 0, 1),
            ("sc-cal-day-2027-01-04", 1, 1),
            ("sc-cal-day-2027-01-05", 2, 1),
        ];
        for (id, col, row) in expected {
            let btn = card
                .buttons
                .iter()
                .find(|b| b.id == id)
                .unwrap_or_else(|| panic!("missing {id}"));
            assert_eq!((btn.column, btn.row), (col, row), "wrong slot for {id}");
            assert!((btn.rect.x - card.weekday_headers[col].rect.x).abs() < 1e-6);
        }

        // Verify zero pairwise overlapping rectangles across all day buttons.
        for (i, a) in card.buttons.iter().enumerate() {
            for b in card.buttons.iter().skip(i + 1) {
                let overlap_x =
                    a.rect.x < b.rect.x + b.rect.width && a.rect.x + a.rect.width > b.rect.x;
                let overlap_y =
                    a.rect.y < b.rect.y + b.rect.height && a.rect.y + a.rect.height > b.rect.y;
                assert!(
                    !(overlap_x && overlap_y),
                    "overlapping calendar buttons {} ({:?}) and {} ({:?})",
                    a.id,
                    a.rect,
                    b.id,
                    b.rect
                );
            }
        }
    }

    #[test]
    fn calendar_cmd_d_and_alt_arrows_work_even_with_macos_function_flag() {
        let cursor = CursorState::default();
        assert_eq!(
            classify_key_event(
                KEY_CODE_D,
                KeyModifiers::command(),
                cursor,
                KeyboardMode::List,
                true,
                true,
            ),
            KeyAction::KeyPress("cmd+d")
        );
        // macOS AppKit sets NSEventModifierFlags::Function alongside Option on arrow keys!
        let mac_alt_arrow = KeyModifiers {
            option: true,
            fn_key: true,
            ..KeyModifiers::none()
        };
        for (code, expected) in [
            (KEY_CODE_UP, "alt+up"),
            (KEY_CODE_DOWN, "alt+down"),
            (KEY_CODE_LEFT, "alt+left"),
            (KEY_CODE_RIGHT, "alt+right"),
        ] {
            assert_eq!(
                classify_key_event(code, mac_alt_arrow, cursor, KeyboardMode::List, true, true),
                KeyAction::KeyPress(expected)
            );
        }
    }
}
