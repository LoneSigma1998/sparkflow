//! Native macOS AppKit rendering for Smart Clipboard quiet 28×28 search-row
//! icon controls, on-demand month calendar cards, and auxiliary action buttons.
#![allow(deprecated)]

use objc2::rc::Retained;
use objc2::runtime::AnyObject;
use objc2::{MainThreadMarker, MainThreadOnly, sel};
use objc2_app_kit::{
    NSAccessibility, NSButton, NSButtonType, NSCellImagePosition, NSFont, NSImage, NSTextAlignment,
    NSView,
};
use objc2_foundation::{NSPoint, NSRect, NSSize, NSString};
use sparkflow_ui_protocol::{
    Button, ButtonKind, Component, KeyboardMode, SemanticNode, UiStateSnapshot,
};

use crate::controls::BUTTON_TARGET_TAG_BASE;
use crate::layout::PanelLayout;
use crate::render_helpers::{
    all_components, color, label, native_button, render_auxiliary_components, render_badge,
    render_media_preview, render_resource, style_view,
};
use crate::smart_controls::{
    ButtonTarget, ButtonTargetRegistry, CalendarButtonPlacement, PermissionDecisionTarget,
    SearchRowControlSpec, SearchRowLayout, button_tooltip, collect_auxiliary_buttons,
    collect_confirm_buttons, find_calendar_node, layout_calendar_card,
};
use crate::theme::{PlainSurfaceTheme, RgbColor};

/// Renders the right-aligned 28×28pt quiet icon controls (`sc-btn-filter`,
/// `sc-btn-date`, `sc-btn-semantic`) inside the search-row controls container
/// (sized strictly to the button strip so it never intercepts clicks on the
/// search `NSTextField`) and registers each button as [`ButtonTarget::ExecuteAction`].
pub(crate) fn render_search_row_controls(
    container: &NSView,
    row_layout: &SearchRowLayout,
    theme: PlainSurfaceTheme,
    registry: &mut ButtonTargetRegistry,
    target: Option<&AnyObject>,
    mtm: MainThreadMarker,
) {
    let Some(first) = row_layout.controls.first() else {
        container.setHidden(true);
        container.setFrame(NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(0.0, 0.0)));
        return;
    };
    let origin_x = first.x;
    let origin_y = first.y;
    let right_x = row_layout
        .controls
        .iter()
        .map(|ctrl| ctrl.x + ctrl.width)
        .fold(origin_x, f64::max);
    let height = row_layout
        .controls
        .iter()
        .map(|ctrl| ctrl.height)
        .fold(first.height, f64::max);
    container.setHidden(false);
    container.setFrame(NSRect::new(
        NSPoint::new(origin_x, origin_y),
        NSSize::new((right_x - origin_x).max(0.0), height),
    ));

    for control in &row_layout.controls {
        let slot = registry.register(ButtonTarget::ExecuteAction(control.action.clone()));
        let button = build_quiet_icon_button(control, origin_x, origin_y, slot, theme, target, mtm);
        container.addSubview(&button);
    }
}

fn build_quiet_icon_button(
    control: &SearchRowControlSpec,
    origin_x: f64,
    origin_y: f64,
    slot: usize,
    theme: PlainSurfaceTheme,
    target: Option<&AnyObject>,
    mtm: MainThreadMarker,
) -> Retained<NSButton> {
    let frame = NSRect::new(
        NSPoint::new(control.x - origin_x, control.y - origin_y),
        NSSize::new(control.width, control.height),
    );
    let button = NSButton::initWithFrame(NSButton::alloc(mtm), frame);
    button.setButtonType(NSButtonType::MomentaryPushIn);
    button.setBordered(false);
    button.setRefusesFirstResponder(true);
    button.setWantsLayer(true);
    button.setAlphaValue(control.opacity);
    button.setTag(BUTTON_TARGET_TAG_BASE + slot as isize);
    button.setToolTip(Some(&NSString::from_str(&control.tooltip)));
    button.setAccessibilityLabel(Some(&NSString::from_str(&control.accessibility_label)));

    if let Some(layer) = button.layer() {
        layer.setCornerRadius(7.0);
        if control.active {
            let fill = RgbColor::rgba(
                theme.accent.red,
                theme.accent.green,
                theme.accent.blue,
                0x24,
            );
            let border = RgbColor::rgba(
                theme.accent.red,
                theme.accent.green,
                theme.accent.blue,
                0x66,
            );
            layer.setBackgroundColor(Some(&color(fill).CGColor()));
            layer.setBorderWidth(1.0);
            layer.setBorderColor(Some(&color(border).CGColor()));
        } else {
            layer.setBackgroundColor(None);
            layer.setBorderWidth(0.0);
        }
    }

    let tint = if control.active {
        theme.accent
    } else {
        theme.text_muted
    };
    if let Some(image) = NSImage::imageWithSystemSymbolName_accessibilityDescription(
        &NSString::from_str(control.kind.sf_symbol()),
        Some(&NSString::from_str(&control.label)),
    ) {
        image.setTemplate(true);
        button.setImage(Some(&image));
        button.setImagePosition(NSCellImagePosition::ImageOnly);
        button.setTitle(&NSString::from_str(""));
        button.setContentTintColor(Some(&color(tint)));
    } else {
        button.setTitle(&NSString::from_str(control.kind.fallback_glyph()));
        button.setFont(Some(&NSFont::systemFontOfSize(13.0)));
        button.setAlignment(NSTextAlignment::Center);
        button.setContentTintColor(Some(&color(tint)));
    }

    unsafe {
        button.setAction(Some(sel!(buttonPressed:)));
        button.setTarget(target);
    }
    button
}

/// Renders the on-demand `sc-calendar` card (month navigation, quick date
/// presets, and 7-column day grid) in the right pane, registering every button
/// as [`ButtonTarget::ExecuteAction`]. Returns the next available Y coordinate
/// below the card.
#[allow(clippy::too_many_arguments)]
pub(crate) fn render_calendar_card(
    container: &NSView,
    calendar: &SemanticNode,
    x: f64,
    top_y: f64,
    width: f64,
    theme: PlainSurfaceTheme,
    registry: &mut ButtonTargetRegistry,
    target: Option<&AnyObject>,
    mtm: MainThreadMarker,
) -> f64 {
    let layout = layout_calendar_card(calendar, x, top_y, width);
    let card_frame = NSRect::new(
        NSPoint::new(layout.card_rect.x, layout.card_rect.y),
        NSSize::new(layout.card_rect.width, layout.card_rect.height),
    );
    let card_bg = NSView::initWithFrame(NSView::alloc(mtm), card_frame);
    style_view(&card_bg, theme.surface_subtle, theme.border, 10.0, false);
    card_bg.setAccessibilityLabel(Some(&NSString::from_str(&calendar.accessibility_label)));
    container.addSubview(&card_bg);

    let month_label = label(
        &layout.month_title,
        NSRect::new(
            NSPoint::new(layout.month_label_rect.x, layout.month_label_rect.y),
            NSSize::new(
                layout.month_label_rect.width,
                layout.month_label_rect.height,
            ),
        ),
        12.5,
        theme.text,
        "当前月历月份",
        mtm,
    );
    month_label.setAlignment(NSTextAlignment::Center);
    container.addSubview(&month_label);

    for placement in &layout.buttons {
        let slot = registry.register(ButtonTarget::ExecuteAction(placement.action.clone()));
        let button = build_calendar_button(placement, slot, theme, target, mtm);
        container.addSubview(&button);
    }

    layout.bottom_y
}

fn build_calendar_button(
    placement: &CalendarButtonPlacement,
    slot: usize,
    theme: PlainSurfaceTheme,
    target: Option<&AnyObject>,
    mtm: MainThreadMarker,
) -> Retained<NSButton> {
    let frame = NSRect::new(
        NSPoint::new(placement.rect.x, placement.rect.y),
        NSSize::new(placement.rect.width, placement.rect.height),
    );
    let button = NSButton::initWithFrame(NSButton::alloc(mtm), frame);
    button.setButtonType(NSButtonType::MomentaryPushIn);
    button.setBordered(false);
    button.setRefusesFirstResponder(true);
    button.setWantsLayer(true);
    button.setTitle(&NSString::from_str(&placement.label));
    button.setAlignment(NSTextAlignment::Center);
    button.setFont(Some(&NSFont::systemFontOfSize(if placement.is_day {
        11.0
    } else {
        11.5
    })));
    button.setTag(BUTTON_TARGET_TAG_BASE + slot as isize);
    button.setToolTip(Some(&NSString::from_str(&placement.tooltip)));
    button.setAccessibilityLabel(Some(&NSString::from_str(&placement.accessibility_label)));

    let (fill, border, tint) = if placement.active {
        (
            RgbColor::rgba(
                theme.accent.red,
                theme.accent.green,
                theme.accent.blue,
                0x2A,
            ),
            theme.accent,
            theme.accent,
        )
    } else {
        (theme.surface, theme.border, theme.text)
    };
    if let Some(layer) = button.layer() {
        layer.setCornerRadius(6.0);
        layer.setBackgroundColor(Some(&color(fill).CGColor()));
        layer.setBorderWidth(1.0);
        layer.setBorderColor(Some(&color(border).CGColor()));
    }
    button.setContentTintColor(Some(&color(tint)));

    unsafe {
        button.setAction(Some(sel!(buttonPressed:)));
        button.setTarget(target);
    }
    button
}

/// Renders a general non-confirm auxiliary `Component::Button` inside the right
/// detail pane and registers it as [`ButtonTarget::ExecuteAction`].
pub(crate) fn render_auxiliary_action_button(
    container: &NSView,
    button: &Button,
    frame: NSRect,
    theme: PlainSurfaceTheme,
    registry: &mut ButtonTargetRegistry,
    target: Option<&AnyObject>,
    mtm: MainThreadMarker,
) {
    let slot = registry.register(ButtonTarget::ExecuteAction(button.action.clone()));
    let view = NSButton::initWithFrame(NSButton::alloc(mtm), frame);
    view.setButtonType(NSButtonType::MomentaryPushIn);
    view.setBordered(false);
    view.setRefusesFirstResponder(true);
    view.setWantsLayer(true);
    view.setEnabled(!button.disabled);
    view.setTitle(&NSString::from_str(&button.label));
    view.setAlignment(NSTextAlignment::Center);
    view.setFont(Some(&NSFont::systemFontOfSize(11.5)));
    view.setTag(BUTTON_TARGET_TAG_BASE + slot as isize);
    let tooltip = button_tooltip(button);
    view.setToolTip(Some(&NSString::from_str(&tooltip)));
    let a11y = if button.common.accessibility_label.trim().is_empty() {
        button.label.as_str()
    } else {
        button.common.accessibility_label.as_str()
    };
    view.setAccessibilityLabel(Some(&NSString::from_str(a11y)));

    let is_primary = button.kind == ButtonKind::Primary;
    let (fill, border, tint) = if is_primary {
        (
            RgbColor::rgba(
                theme.accent.red,
                theme.accent.green,
                theme.accent.blue,
                0x24,
            ),
            theme.accent,
            theme.accent,
        )
    } else {
        (theme.surface_subtle, theme.border, theme.text)
    };
    if let Some(layer) = view.layer() {
        layer.setCornerRadius(6.0);
        layer.setBackgroundColor(Some(&color(fill).CGColor()));
        layer.setBorderWidth(1.0);
        layer.setBorderColor(Some(&color(border).CGColor()));
    }
    view.setContentTintColor(Some(&color(tint)));

    unsafe {
        view.setAction(Some(sel!(buttonPressed:)));
        view.setTarget(target);
    }
    container.addSubview(&view);
}

/// Renders the right detail pane, including the on-demand `sc-calendar` card,
/// media/code/resource previews, `PermissionConfirm` decision buttons, and
/// non-confirm auxiliary action buttons.
pub(crate) fn render_right(
    container: &NSView,
    snapshot: &UiStateSnapshot,
    theme: PlainSurfaceTheme,
    registry: &mut ButtonTargetRegistry,
    target_obj: Option<&AnyObject>,
    mtm: MainThreadMarker,
) {
    let components = all_components(&snapshot.root);
    let calendar_node = find_calendar_node(&snapshot.root);
    let x = 24.0;
    let width = PanelLayout::plain_surface().right_width() - 48.0;
    let show_metric_primary = snapshot.keyboard.mode != KeyboardMode::PermissionConfirm
        && calendar_node.is_none()
        && components.iter().any(|component| {
            matches!(component, Component::Metric(metric) if !metric.value.trim().is_empty())
        });
    let heading = (show_metric_primary
        .then(|| {
            components.iter().find_map(|component| match component {
                Component::Metric(metric) => Some(metric.label.as_str()),
                _ => None,
            })
        })
        .flatten())
    .or_else(|| {
        components.iter().find_map(|component| match component {
            Component::ActionCard(card) if card.common.id != "sc-calendar" => {
                Some(card.title.as_str())
            }
            _ => None,
        })
    })
    .or_else(|| {
        components.iter().find_map(|component| match component {
            Component::ActionCard(card) => Some(card.title.as_str()),
            Component::Metric(metric) => Some(metric.label.as_str()),
            _ => None,
        })
    })
    .unwrap_or(snapshot.root.accessibility_label.as_str());
    container.addSubview(&label(
        heading,
        NSRect::new(NSPoint::new(x, 384.0), NSSize::new(width - 82.0, 24.0)),
        18.0,
        theme.text,
        "动作标题",
        mtm,
    ));
    if let Some(risk) = components.iter().find_map(|component| match component {
        Component::RiskBadge(value) => Some(value),
        _ => None,
    }) {
        render_badge(
            container,
            &risk.text,
            risk.level,
            x + width - 70.0,
            382.0,
            theme,
            mtm,
        );
    }
    if show_metric_primary
        && let Some(metric) = components.iter().find_map(|component| match component {
            Component::Metric(value) => Some(value),
            _ => None,
        })
    {
        container.addSubview(&label(
            &metric.value,
            NSRect::new(NSPoint::new(x, 300.0), NSSize::new(width, 48.0)),
            34.0,
            theme.text,
            "计算结果",
            mtm,
        ));
        if let Some(unit) = &metric.unit {
            container.addSubview(&label(
                unit,
                NSRect::new(NSPoint::new(x, 278.0), NSSize::new(width, 18.0)),
                12.0,
                theme.text_muted,
                "结果单位",
                mtm,
            ));
        }
    }
    let is_confirm = snapshot.keyboard.mode == KeyboardMode::PermissionConfirm;
    let min_y = if is_confirm { 88.0 } else { 14.0 };
    let code_block = components.iter().find_map(|component| match component {
        Component::CodeBlock(value) => Some(value),
        _ => None,
    });
    let resource_list = components.iter().find_map(|component| match component {
        Component::ResourceList(value) => Some(value),
        _ => None,
    });
    let mut next_y = if show_metric_primary { 268.0 } else { 372.0 };
    if let Some(calendar) = calendar_node {
        next_y = render_calendar_card(
            container, calendar, x, next_y, width, theme, registry, target_obj, mtm,
        );
    }
    if let Some(preview) = components.iter().find_map(|component| match component {
        Component::MediaPreview(value) => Some(value),
        _ => None,
    }) {
        let compact = code_block.is_some()
            || resource_list.is_some()
            || is_confirm
            || calendar_node.is_some();
        let box_height = if compact { 104.0 } else { 192.0 };
        if next_y - box_height - 20.0 >= min_y {
            next_y =
                render_media_preview(container, preview, x, next_y, width, box_height, theme, mtm);
        }
    }
    if let Some(code) = code_block {
        let code_height = 48.0;
        let code_y = next_y - code_height;
        if code_y >= min_y {
            let box_view = NSView::initWithFrame(
                NSView::alloc(mtm),
                NSRect::new(NSPoint::new(x, code_y), NSSize::new(width, code_height)),
            );
            style_view(&box_view, theme.surface_subtle, theme.border, 8.0, false);
            box_view
                .setAccessibilityLabel(Some(&NSString::from_str(&code.common.accessibility_label)));
            container.addSubview(&box_view);
            let text = label(
                &code.code,
                NSRect::new(
                    NSPoint::new(x + 12.0, code_y + 15.0),
                    NSSize::new(width - 24.0, 20.0),
                ),
                12.0,
                theme.text,
                "将执行的命令",
                mtm,
            );
            text.setFont(Some(&NSFont::monospacedSystemFontOfSize_weight(12.0, 0.0)));
            container.addSubview(&text);
            next_y = code_y - 12.0;
        }
    }
    if let Some(resources) = resource_list {
        let mut y = next_y - 18.0;
        for resource in &resources.resources {
            if y < min_y {
                break;
            }
            render_resource(container, resource, x, y, width, theme, mtm);
            y -= 22.0;
        }
        next_y = y + 10.0;
    }
    if is_confirm {
        let buttons = collect_confirm_buttons(snapshot);
        let decision_count = buttons.len().min(snapshot.keyboard.decision_count);
        let effective_total = snapshot.keyboard.decision_count.max(decision_count).max(2);
        let total_width = (0..decision_count)
            .map(|index| if index == 0 { 84.0 } else { 72.0 })
            .sum::<f64>()
            + 10.0 * decision_count.saturating_sub(1) as f64;
        let mut x_button = (width - total_width).max(24.0);
        for (index, button) in buttons.iter().enumerate().take(decision_count) {
            let button_width = if index == 0 { 84.0 } else { 72.0 };
            let allowed = index.saturating_add(1) != effective_total;
            let slot =
                registry.register(ButtonTarget::PermissionDecision(PermissionDecisionTarget {
                    decision_index: index,
                    allowed,
                }));
            let view = native_button(
                &button.label,
                NSRect::new(
                    NSPoint::new(x_button, 42.0),
                    NSSize::new(button_width, 33.0),
                ),
                BUTTON_TARGET_TAG_BASE + slot as isize,
                button.kind,
                index == snapshot.keyboard.decision_index,
                target_obj,
                mtm,
            );
            container.addSubview(&view);
            x_button += button_width + 10.0;
        }
    }
    let aux_top = next_y - 18.0;
    if aux_top >= min_y {
        let auxiliary_buttons = collect_auxiliary_buttons(snapshot);
        render_auxiliary_components(
            container,
            &components,
            &auxiliary_buttons,
            theme,
            registry,
            target_obj,
            mtm,
            show_metric_primary,
            aux_top,
            min_y,
        );
    }
}

/// Runs an offscreen main-thread AppKit E2E verification of Smart Clipboard
/// 28×28 quiet search-row controls, on-demand calendar buttons, auxiliary
/// buttons, and `PermissionConfirm` click routing through real `SparkflowPanel`
/// and `NSButton::performClick(None)`.
#[doc(hidden)]
pub fn verify_native_smart_clipboard_controls_e2e() -> Result<(), String> {
    let mtm = MainThreadMarker::new()
        .ok_or_else(|| "AppKit verification requires the macOS main thread".to_owned())?;
    run_native_appkit_e2e_on_main_thread(mtm);
    Ok(())
}

fn collect_buttons(view: &NSView) -> Vec<Retained<NSButton>> {
    let mut out = Vec::new();
    for subview in view.subviews() {
        if let Ok(btn) = subview.clone().downcast::<NSButton>() {
            out.push(btn);
        }
        out.extend(collect_buttons(&subview));
    }
    out
}

fn make_e2e_btn(id: &str, label: &str, desc: &str, action: &str, kind: ButtonKind) -> SemanticNode {
    SemanticNode::new(
        id,
        desc,
        Component::Button(Button {
            common: sparkflow_ui_protocol::PrimitiveCommon::new(id, desc).with_description(desc),
            label: label.to_owned(),
            action: action.to_owned(),
            kind,
            disabled: false,
        }),
    )
}

fn smart_clipboard_with_calendar_and_aux() -> UiStateSnapshot {
    use sparkflow_ui_protocol::{
        ActionCard, KeyboardState, List, PrimitiveCommon, RiskLevel, ThemeTokens, UiCapabilities,
    };

    let cal_children = vec![
        make_e2e_btn(
            "sc-date-preset-today",
            "今天",
            "快捷日期筛选：今天",
            "sc:date:preset:today",
            ButtonKind::Primary,
        ),
        make_e2e_btn(
            "sc-date-preset-last7d",
            "最近7天",
            "快捷日期筛选：最近7天",
            "sc:date:preset:last7d",
            ButtonKind::Secondary,
        ),
        make_e2e_btn(
            "sc-cal-prev",
            "◀",
            "上个月",
            "sc:cal:prev-month",
            ButtonKind::Secondary,
        ),
        make_e2e_btn(
            "sc-cal-next",
            "▶",
            "下个月",
            "sc:cal:next-month",
            ButtonKind::Secondary,
        ),
        make_e2e_btn(
            "sc-cal-day-2026-04-15",
            "15•",
            "2026-04-15 (已选中 · 有记录)",
            "sc:cal:day:2026-04-15",
            ButtonKind::Primary,
        ),
        make_e2e_btn(
            "sc-cal-day-2026-04-16",
            "16",
            "2026-04-16",
            "sc:cal:day:2026-04-16",
            ButtonKind::Secondary,
        ),
    ];

    let children = vec![
        make_e2e_btn(
            "sc-btn-filter",
            "筛选",
            "按分类筛选 (⌘F)",
            "sc:toggle:filter",
            ButtonKind::Secondary,
        ),
        make_e2e_btn(
            "sc-btn-date",
            "日期",
            "日期与月历筛选 (⌘D)",
            "sc:toggle:date",
            ButtonKind::Primary,
        ),
        make_e2e_btn(
            "sc-btn-semantic",
            "语义",
            "本地脱敏语义搜索 (⌘K / ?)",
            "sc:toggle:semantic",
            ButtonKind::Secondary,
        ),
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
        make_e2e_btn(
            "aux-copy-json",
            "复制 JSON",
            "复制格式化 JSON",
            "aux:copy-json",
            ButtonKind::Secondary,
        ),
        SemanticNode::new(
            "results",
            "Smart Clipboard 列表",
            Component::List(List {
                common: PrimitiveCommon::new("results", "Smart Clipboard 列表"),
                items: vec!["Item 1".into()],
                selected_index: 0,
                empty_label: "空".into(),
            }),
        ),
    ];

    UiStateSnapshot {
        protocol_version: 1,
        sequence: 1,
        keyboard: KeyboardState::new(KeyboardMode::List, 1, 0),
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

fn permission_confirm_snapshot() -> UiStateSnapshot {
    use sparkflow_ui_protocol::{
        KeyboardState, List, PrimitiveCommon, ThemeTokens, UiCapabilities,
    };

    let children = vec![
        make_e2e_btn(
            "confirm-once",
            "允许一次",
            "允许一次",
            "confirm:once",
            ButtonKind::Primary,
        ),
        make_e2e_btn(
            "confirm-session",
            "本次会话",
            "本次会话",
            "confirm:session",
            ButtonKind::Secondary,
        ),
        make_e2e_btn(
            "confirm-always",
            "始终允许",
            "始终允许",
            "confirm:always",
            ButtonKind::Secondary,
        ),
        make_e2e_btn(
            "confirm-deny",
            "拒绝",
            "拒绝",
            "confirm:deny",
            ButtonKind::Destructive,
        ),
    ];
    UiStateSnapshot {
        protocol_version: 1,
        sequence: 2,
        keyboard: KeyboardState::permission_confirm(4),
        capabilities: UiCapabilities {
            theme: ThemeTokens::default(),
            ..UiCapabilities::default()
        },
        root: SemanticNode::new(
            "root",
            "权限确认",
            Component::List(List {
                common: PrimitiveCommon::new("root", "权限确认"),
                items: vec!["删除剪贴板记录".into()],
                selected_index: 0,
                empty_label: String::new(),
            }),
        )
        .with_children(children),
        execution: None,
    }
}

fn find_button_by_action(
    buttons: &[Retained<NSButton>],
    registry: &ButtonTargetRegistry,
    action: &str,
) -> Retained<NSButton> {
    buttons
        .iter()
        .find(|btn| {
            let tag = btn.tag();
            if tag < BUTTON_TARGET_TAG_BASE {
                return false;
            }
            let slot = (tag - BUTTON_TARGET_TAG_BASE) as usize;
            matches!(
                registry.get(slot),
                Some(ButtonTarget::ExecuteAction(act)) if act == action
            )
        })
        .unwrap_or_else(|| panic!("expected native NSButton for action '{action}'"))
        .clone()
}

fn run_native_appkit_e2e_on_main_thread(mtm: MainThreadMarker) {
    use std::sync::{Arc, Mutex};

    use objc2_app_kit::{NSApplication, NSApplicationActivationPolicy};
    use sparkflow_ui_protocol::{UiIntent, UiIntentKind};

    use crate::appkit::{build_interactive_session_for_e2e, refresh_session};
    use crate::smart_controls::SEARCH_ROW_CONTROL_SIZE;
    use crate::types::{DecisionSink, IntentSink, RenderMode, SnapshotSource};

    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);

    let initial = Arc::new(smart_clipboard_with_calendar_and_aux());
    let current_snap = Arc::new(Mutex::new(Arc::clone(&initial)));
    let recorded_intents = Arc::new(Mutex::new(Vec::<UiIntent>::new()));
    let recorded_decisions = Arc::new(Mutex::new(Vec::<usize>::new()));

    let snap_for_src = Arc::clone(&current_snap);
    let source: SnapshotSource = Arc::new(move || Arc::clone(&snap_for_src.lock().expect("lock")));
    let intents_for_sink = Arc::clone(&recorded_intents);
    let sink: IntentSink = Arc::new(move |intent, _done| {
        intents_for_sink.lock().expect("lock").push(intent);
    });
    let decisions_for_sink = Arc::clone(&recorded_decisions);
    let decisions: DecisionSink = Arc::new(move |index, _done| {
        decisions_for_sink.lock().expect("lock").push(index);
    });

    let session = build_interactive_session_for_e2e(
        &initial,
        Arc::clone(&source),
        Arc::clone(&sink),
        Some(decisions),
        mtm,
    )
    .expect("build native AppKit session");

    // 1. Verify search-row quiet 28x28 controls, opacity (0.55 vs 1.0), refusesFirstResponder,
    // and zero overlap.
    let search_frame = session.state.search.frame();
    let controls_frame = session.state.search_controls.frame();
    assert!(!session.state.search_controls.isHidden());
    assert!(session.state.hint.isHidden());
    assert!(
        search_frame.origin.x + search_frame.size.width < controls_frame.origin.x,
        "search NSTextField must not overlap search_controls container"
    );
    let search_buttons = collect_buttons(&session.state.search_controls);
    assert_eq!(search_buttons.len(), 3);
    for (idx, btn) in search_buttons.iter().enumerate() {
        let f = btn.frame();
        assert_eq!(f.size.width, SEARCH_ROW_CONTROL_SIZE);
        assert_eq!(f.size.height, SEARCH_ROW_CONTROL_SIZE);
        let expected_alpha = if idx == 1 { 1.0 } else { 0.55 };
        assert!(
            (btn.alphaValue() - expected_alpha).abs() < 1e-6,
            "button {idx} alpha {} != expected {expected_alpha}",
            btn.alphaValue()
        );
        assert!(
            btn.toolTip().is_some(),
            "quiet icon button must have native tooltip"
        );
        assert!(
            btn.refusesFirstResponder(),
            "quiet icon button {idx} must set refusesFirstResponder(true)"
        );
    }

    // Every non-confirm Smart Clipboard NSButton (search-row, calendar, aux, left-rail rows)
    // must refuse first responder so clicking them never steals NSTextField focus.
    let all_buttons = collect_buttons(&session.state.content);
    assert!(!all_buttons.is_empty());
    for btn in &all_buttons {
        assert!(
            btn.refusesFirstResponder(),
            "non-confirm Smart Clipboard button (tag={}) must refuse first responder",
            btn.tag()
        );
    }

    // 2. Click all 3 search-row controls + calendar preset/nav/day + auxiliary button via performClick!
    let expected_actions = [
        "sc:toggle:filter",
        "sc:toggle:date",
        "sc:toggle:semantic",
        "sc:date:preset:today",
        "sc:cal:prev-month",
        "sc:cal:next-month",
        "sc:cal:day:2026-04-15",
        "aux:copy-json",
    ];
    for action in expected_actions {
        let btn = {
            let reg = session.state.button_targets.borrow();
            find_button_by_action(&all_buttons, &reg, action)
        };
        unsafe { btn.performClick(None) };
    }

    assert!(
        recorded_decisions.lock().expect("lock").is_empty(),
        "non-confirm buttons must NEVER dispatch PermissionDecision"
    );
    let dispatched_actions: Vec<String> = recorded_intents
        .lock()
        .expect("lock")
        .iter()
        .map(|intent| match &intent.kind {
            UiIntentKind::Execute { workflow_id } => workflow_id.clone(),
            other => panic!("expected UiIntentKind::Execute, got {other:?}"),
        })
        .collect();
    assert_eq!(dispatched_actions, expected_actions);

    // 3. Verify progressive Esc in List mode through the live SearchDelegate:
    //    (a) sc-calendar open + empty query -> ExitModalMode (KeyPress "escape", NOT HidePanel)
    //    (b) sc-calendar open + "rust" query -> ExitModalMode (preserves "rust")
    //    (c) overlay closed + "rust" query -> ClearSearch (wipes "rust")
    //    (d) overlay closed + empty query -> HidePanel (dispatches Dismiss)
    {
        use crate::shortcuts::{KeyAction, classify_escape};
        use crate::smart_controls::snapshot_has_dismissible_overlay;
        use objc2_app_kit::{NSControlTextEditingDelegate, NSTextView};

        let delegate = session
            .delegate
            .as_ref()
            .expect("interactive session must have SearchDelegate");
        let text_view = NSTextView::initWithFrame(
            NSTextView::alloc(mtm),
            NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(100.0, 20.0)),
        );

        // (a) Calendar open, empty query -> ExitModalMode (dispatches KeyPress("escape")).
        assert!(snapshot_has_dismissible_overlay(&initial));
        assert_eq!(
            classify_escape(KeyboardMode::List, true, true),
            KeyAction::ExitModalMode
        );
        recorded_intents.lock().expect("lock").clear();
        session.state.search.setStringValue(&NSString::from_str(""));
        let handled = unsafe {
            delegate.control_textView_doCommandBySelector(
                &session.state.search,
                &text_view,
                sel!(cancelOperation:),
            )
        };
        assert!(handled);
        assert!(matches!(
            recorded_intents.lock().expect("lock").as_slice(),
            [UiIntent {
                kind: UiIntentKind::KeyPress { key },
                ..
            }] if key == "escape"
        ));

        // (b) Calendar open, non-empty query ("rust") -> ExitModalMode, query preserved!
        recorded_intents.lock().expect("lock").clear();
        session
            .state
            .search
            .setStringValue(&NSString::from_str("rust"));
        let handled = unsafe {
            delegate.control_textView_doCommandBySelector(
                &session.state.search,
                &text_view,
                sel!(cancelOperation:),
            )
        };
        assert!(handled);
        assert_eq!(session.state.search.stringValue().to_string(), "rust");
        assert!(matches!(
            recorded_intents.lock().expect("lock").as_slice(),
            [UiIntent {
                kind: UiIntentKind::KeyPress { key },
                ..
            }] if key == "escape"
        ));

        // (c) Overlay closed, query "rust" -> ClearSearch (clears query to "").
        let mut closed = smart_clipboard_with_calendar_and_aux();
        closed.root.children.retain(|n| n.id != "sc-calendar");
        assert!(!snapshot_has_dismissible_overlay(&closed));
        let closed = Arc::new(closed);
        *current_snap.lock().expect("lock") = Arc::clone(&closed);
        refresh_session(&session.state, &closed, RenderMode::List, mtm);
        session
            .state
            .search
            .setStringValue(&NSString::from_str("rust"));
        recorded_intents.lock().expect("lock").clear();
        let handled = unsafe {
            delegate.control_textView_doCommandBySelector(
                &session.state.search,
                &text_view,
                sel!(cancelOperation:),
            )
        };
        assert!(handled);
        assert_eq!(session.state.search.stringValue().to_string(), "");
        assert!(matches!(
            recorded_intents.lock().expect("lock").as_slice(),
            [UiIntent {
                kind: UiIntentKind::SearchChanged { query },
                ..
            }] if query.is_empty()
        ));

        // (d) Overlay closed, empty query -> HidePanel (dispatches Dismiss).
        recorded_intents.lock().expect("lock").clear();
        let handled = unsafe {
            delegate.control_textView_doCommandBySelector(
                &session.state.search,
                &text_view,
                sel!(cancelOperation:),
            )
        };
        assert!(handled);
        assert!(matches!(
            recorded_intents.lock().expect("lock").as_slice(),
            [UiIntent {
                kind: UiIntentKind::Dismiss,
                ..
            }]
        ));
    }

    // 4. Refresh to PermissionConfirm mode and verify native clicks dispatch PermissionDecision!
    let confirm = Arc::new(permission_confirm_snapshot());
    *current_snap.lock().expect("lock") = Arc::clone(&confirm);
    refresh_session(&session.state, &confirm, RenderMode::Confirm, mtm);
    assert!(session.state.search_controls.isHidden());

    let confirm_buttons = collect_buttons(&session.state.right);
    assert_eq!(confirm_buttons.len(), 4);
    for btn in &confirm_buttons {
        assert!(
            !btn.refusesFirstResponder(),
            "PermissionConfirm buttons remain keyboard-focusable"
        );
    }
    unsafe {
        confirm_buttons[0].performClick(None);
        confirm_buttons[3].performClick(None);
    }
    assert_eq!(*recorded_decisions.lock().expect("lock"), vec![0, 3]);
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use sparkflow_ui_protocol::{UiIntent, UiIntentKind};

    use super::*;
    use crate::smart_controls::{dispatch_button_target, layout_search_row};
    use crate::types::{DecisionSink, IntentSink};

    #[test]
    fn smart_clipboard_full_snapshot_registers_and_dispatches_every_button_target() {
        let snapshot = smart_clipboard_with_calendar_and_aux();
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

        let intents = Arc::new(Mutex::new(Vec::<UiIntent>::new()));
        let decisions = Arc::new(Mutex::new(Vec::<usize>::new()));
        let intents_cb = Arc::clone(&intents);
        let sink: IntentSink = Arc::new(move |intent, done| {
            intents_cb.lock().expect("lock").push(intent);
            done();
        });
        let decisions_cb = Arc::clone(&decisions);
        let decision_sink: DecisionSink = Arc::new(move |idx, done| {
            decisions_cb.lock().expect("lock").push(idx);
            done();
        });

        for (slot, target) in registry.iter() {
            let outcome = dispatch_button_target(
                target,
                slot as u64 + 1,
                Some(&sink),
                Some(&decision_sink),
                Arc::new(|| {}),
            );
            assert!(outcome.dispatched);
        }
        assert!(decisions.lock().expect("lock").is_empty());
        let actions: Vec<String> = intents
            .lock()
            .expect("lock")
            .iter()
            .map(|i| match &i.kind {
                UiIntentKind::Execute { workflow_id } => workflow_id.clone(),
                other => panic!("expected Execute, got {other:?}"),
            })
            .collect();
        assert!(actions.contains(&"sc:toggle:filter".to_owned()));
        assert!(actions.contains(&"sc:toggle:date".to_owned()));
        assert!(actions.contains(&"sc:toggle:semantic".to_owned()));
        assert!(actions.contains(&"sc:date:preset:today".to_owned()));
        assert!(actions.contains(&"sc:cal:day:2026-04-15".to_owned()));
        assert!(actions.contains(&"aux:copy-json".to_owned()));
    }

    #[test]
    fn permission_confirm_snapshot_separates_confirm_buttons_from_execute() {
        let confirm = permission_confirm_snapshot();
        assert!(
            layout_search_row(&confirm.root, PanelLayout::plain_surface())
                .controls
                .is_empty()
        );
        assert!(collect_auxiliary_buttons(&confirm).is_empty());
        let confirm_btns = collect_confirm_buttons(&confirm);
        assert_eq!(confirm_btns.len(), 4);

        let mut registry = ButtonTargetRegistry::new();
        for (idx, _) in confirm_btns.iter().enumerate() {
            registry.register(ButtonTarget::PermissionDecision(PermissionDecisionTarget {
                decision_index: idx,
                allowed: idx + 1 != confirm_btns.len(),
            }));
        }

        let intents = Arc::new(Mutex::new(Vec::<UiIntent>::new()));
        let intents_cb = Arc::clone(&intents);
        let sink: IntentSink = Arc::new(move |intent, done| {
            intents_cb.lock().expect("lock").push(intent);
            done();
        });

        dispatch_button_target(
            registry.get(0).unwrap(),
            1,
            Some(&sink),
            None,
            Arc::new(|| {}),
        );
        dispatch_button_target(
            registry.get(3).unwrap(),
            2,
            Some(&sink),
            None,
            Arc::new(|| {}),
        );
        let recorded = intents.lock().expect("lock");
        assert!(matches!(
            recorded[0].kind,
            UiIntentKind::PermissionDecision { allowed: true }
        ));
        assert!(matches!(
            recorded[1].kind,
            UiIntentKind::PermissionDecision { allowed: false }
        ));
    }
}
