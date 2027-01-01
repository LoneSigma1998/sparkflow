//! Deterministic Direct2D/DirectWrite command planning from semantic UI state.
//!
//! Binds explicit high-contrast Plain Surface tokens (search placeholder,
//! primary/secondary/destructive button foreground & background, selected rows)
//! with WCAG AA contrast checks, bounded 7-row `ViewportWindow` scrolling,
//! `Alt+1`–`Alt+9` row badges, and mode-local Windows keyboard hints.

use crate::contrast::parse_token;
pub use crate::contrast::{Color, ContrastCheck, SurfaceContrastTokens, WCAG_AA_NORMAL_TEXT_RATIO};
use crate::keyboard::{WindowsKeyboardHint, windows_keyboard_hints};
use crate::layout::{LayoutGeometry, PixelRect};
use crate::viewport::{DEFAULT_MAX_VISIBLE_ROWS, ShortcutBadge, ViewportWindow};
use serde::{Deserialize, Serialize};
use sparkflow_ui_protocol::{
    ButtonKind, Component, FontWeight, SemanticNode, StatusState, ThemeTokens, UiStateSnapshot,
};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DrawTextStyle {
    pub color: Color,
    pub size: f32,
    pub weight: FontWeight,
    pub family: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum D2dDrawCommand {
    FillRect {
        rect: PixelRect,
        color: Color,
        radius: u16,
    },
    StrokeRect {
        rect: PixelRect,
        color: Color,
        width: f32,
    },
    DrawText {
        rect: PixelRect,
        text: String,
        style: DrawTextStyle,
    },
    DrawLine {
        from: (i32, i32),
        to: (i32, i32),
        color: Color,
        width: f32,
    },
    DrawIcon {
        rect: PixelRect,
        name: String,
        stroke: Color,
        stroke_width: f32,
    },
    Clip {
        rect: PixelRect,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeControlKind {
    Edit,
    RichEdit,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeControlSync {
    pub id: String,
    pub kind: NativeControlKind,
    pub rect: PixelRect,
    pub text: String,
    pub visible: bool,
    pub focused: bool,
    pub multiline: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenderPlan {
    pub sequence: u64,
    pub commands: Vec<D2dDrawCommand>,
    pub native_controls: Vec<NativeControlSync>,
    pub viewport: Option<ViewportWindow>,
    pub shortcut_badges: Vec<ShortcutBadge>,
    pub surface_tokens: SurfaceContrastTokens,
    pub keyboard_hints: Vec<WindowsKeyboardHint>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RenderPlanError {
    #[error("snapshot protocol version {0} is unsupported")]
    UnsupportedProtocol(u16),
    #[error("missing layout primitive {0}")]
    MissingPrimitive(String),
}

struct Flow<'a> {
    layout: &'a LayoutGeometry,
    theme: &'a ThemeTokens,
    tokens: &'a SurfaceContrastTokens,
    accent: Color,
    border: Color,
    risk: Color,
    previous_viewport_offset: usize,
    viewport: Option<ViewportWindow>,
    shortcut_badges: Vec<ShortcutBadge>,
    cursor_y: i32,
    button_x: Option<i32>,
}

impl<'a> Flow<'a> {
    fn new(
        layout: &'a LayoutGeometry,
        theme: &'a ThemeTokens,
        tokens: &'a SurfaceContrastTokens,
        accent: Color,
        border: Color,
        risk: Color,
        previous_viewport_offset: usize,
    ) -> Self {
        Self {
            layout,
            theme,
            tokens,
            accent,
            border,
            risk,
            previous_viewport_offset,
            viewport: None,
            shortcut_badges: Vec::new(),
            cursor_y: layout.right_content.y,
            button_x: None,
        }
    }

    fn scale(&self, n: i32) -> i32 {
        self.layout.dpi.logical_to_physical(n)
    }

    fn next(&mut self, logical_height: i32) -> PixelRect {
        self.flush_buttons();
        let height = self.scale(logical_height.max(1));
        let rect = PixelRect::new(
            self.layout.right_content.x,
            self.cursor_y,
            self.layout.right_content.width,
            height,
        )
        .intersect(self.layout.window);
        self.cursor_y = self.cursor_y.saturating_add(height + self.scale(8));
        self.button_x = None;
        rect
    }

    fn button(&mut self) -> PixelRect {
        let gap = self.scale(8);
        let width = ((self.layout.right_content.width - gap) / 2).max(1);
        let x = self.button_x.unwrap_or(self.layout.right_content.x);
        let rect =
            PixelRect::new(x, self.cursor_y, width, self.scale(36)).intersect(self.layout.window);
        if self.button_x.is_some() {
            self.cursor_y = self.cursor_y.saturating_add(self.scale(36) + gap);
            self.button_x = None;
        } else {
            self.button_x = Some(x.saturating_add(width + gap));
        }
        rect
    }

    fn flush_buttons(&mut self) {
        if self.button_x.is_some() {
            self.cursor_y = self.cursor_y.saturating_add(self.scale(36) + self.scale(8));
            self.button_x = None;
        }
    }

    fn style(&self, color: Color, size: u16, weight: FontWeight) -> DrawTextStyle {
        DrawTextStyle {
            color,
            size: (size as f32 * self.layout.dpi.as_f32()).max(1.0),
            weight,
            family: self.theme.typography.family.clone(),
        }
    }

    fn inner(rect: PixelRect, top: i32, height: i32) -> PixelRect {
        PixelRect::new(
            rect.x,
            rect.y.saturating_add(top),
            rect.width,
            height.max(0),
        )
        .intersect(rect)
    }
}

pub fn compile_render_plan(
    snapshot: &UiStateSnapshot,
    layout: &LayoutGeometry,
) -> Result<RenderPlan, RenderPlanError> {
    compile_render_plan_with_viewport(snapshot, layout, 0)
}

pub fn compile_render_plan_with_viewport(
    snapshot: &UiStateSnapshot,
    layout: &LayoutGeometry,
    previous_viewport_offset: usize,
) -> Result<RenderPlan, RenderPlanError> {
    if snapshot.protocol_version != sparkflow_ui_protocol::UI_PROTOCOL_VERSION {
        return Err(RenderPlanError::UnsupportedProtocol(
            snapshot.protocol_version,
        ));
    }
    let theme = &snapshot.capabilities.theme;
    let surface_tokens = SurfaceContrastTokens::from_theme(theme);
    let accent = parse_token(&theme.colors.accent);
    let border = parse_token(&theme.colors.border);
    let risk = parse_token(&theme.colors.risk);
    let mut commands = vec![
        D2dDrawCommand::FillRect {
            rect: layout.window,
            color: surface_tokens.surface,
            radius: theme.radii.window,
        },
        D2dDrawCommand::FillRect {
            rect: layout.left_column,
            color: surface_tokens.surface,
            radius: theme.radii.card,
        },
        D2dDrawCommand::FillRect {
            rect: layout.right_column,
            color: surface_tokens.surface_subtle,
            radius: theme.radii.card,
        },
        D2dDrawCommand::FillRect {
            rect: layout.search.box_rect,
            color: surface_tokens.search_background,
            radius: theme.radii.control,
        },
        D2dDrawCommand::DrawIcon {
            rect: layout.search.icon_rect,
            name: "search".into(),
            stroke: surface_tokens.search_placeholder,
            stroke_width: 1.8,
        },
        D2dDrawCommand::Clip {
            rect: layout.right_content,
        },
    ];
    let mut controls = Vec::new();
    let mut flow = Flow::new(
        layout,
        theme,
        &surface_tokens,
        accent,
        border,
        risk,
        previous_viewport_offset,
    );
    walk(
        &snapshot.root,
        snapshot,
        &mut flow,
        &mut commands,
        &mut controls,
    );
    flow.flush_buttons();
    let viewport = flow.viewport;
    let shortcut_badges = flow.shortcut_badges;
    let keyboard_hints = windows_keyboard_hints(snapshot.keyboard.mode);
    Ok(RenderPlan {
        sequence: snapshot.sequence,
        commands,
        native_controls: controls,
        viewport,
        shortcut_badges,
        surface_tokens,
        keyboard_hints,
    })
}

fn walk(
    node: &SemanticNode,
    snapshot: &UiStateSnapshot,
    flow: &mut Flow<'_>,
    commands: &mut Vec<D2dDrawCommand>,
    controls: &mut Vec<NativeControlSync>,
) {
    match &node.component {
        Component::SearchField(v) => {
            let focused = snapshot.keyboard.mode == sparkflow_ui_protocol::KeyboardMode::List;
            let (display_text, display_color) = if v.query.is_empty() && !v.placeholder.is_empty() {
                (v.placeholder.clone(), flow.tokens.search_placeholder)
            } else {
                (v.query.clone(), flow.tokens.search_text)
            };
            commands.push(D2dDrawCommand::DrawText {
                rect: flow.layout.search.text_rect,
                text: display_text,
                style: flow.style(
                    display_color,
                    flow.theme.typography.body_size,
                    flow.theme.typography.body_weight,
                ),
            });
            if let Some(rect) = flow.layout.search.shortcut_rect
                && let Some(hint) = &v.shortcut
            {
                commands.push(D2dDrawCommand::DrawText {
                    rect,
                    text: hint.clone(),
                    style: flow.style(
                        flow.tokens.search_placeholder,
                        flow.theme.typography.caption_size,
                        FontWeight::Regular,
                    ),
                });
            }
            controls.push(NativeControlSync {
                id: v.common.id.clone(),
                kind: NativeControlKind::Edit,
                rect: flow.layout.search.text_rect,
                text: v.query.clone(),
                visible: true,
                focused,
                multiline: false,
            });
        }
        Component::List(v) => {
            let row_cap = if flow.layout.rows.is_empty() {
                DEFAULT_MAX_VISIBLE_ROWS
            } else {
                DEFAULT_MAX_VISIBLE_ROWS.min(flow.layout.rows.len())
            };
            let viewport = ViewportWindow::compute(
                v.items.len(),
                v.selected_index,
                flow.previous_viewport_offset,
                row_cap,
            );
            let badges = viewport.shortcut_badges();
            let badge_width = flow.scale(48);
            for (slot_zero, item_index) in viewport.visible_range().enumerate() {
                if let (Some(item), Some(rect)) = (
                    v.items.get(item_index),
                    flow.layout.rows.get(slot_zero).copied(),
                ) {
                    let selected = item_index == viewport.selected_index;
                    commands.push(D2dDrawCommand::FillRect {
                        rect,
                        color: if selected {
                            flow.tokens.selected_row_background
                        } else {
                            Color::rgba(0, 0, 0, 0)
                        },
                        radius: flow.theme.radii.control,
                    });
                    let text_width = rect.width.saturating_sub(badge_width).max(0);
                    let text_rect = PixelRect::new(rect.x, rect.y, text_width, rect.height);
                    commands.push(D2dDrawCommand::DrawText {
                        rect: text_rect,
                        text: item.clone(),
                        style: flow.style(
                            if selected {
                                flow.tokens.selected_row_text
                            } else {
                                flow.tokens.text
                            },
                            flow.theme.typography.body_size,
                            flow.theme.typography.body_weight,
                        ),
                    });
                    if let Some(badge) = badges.get(slot_zero) {
                        let badge_rect = PixelRect::new(
                            rect.right().saturating_sub(badge_width).max(rect.x),
                            rect.y,
                            badge_width.min(rect.width),
                            rect.height,
                        );
                        commands.push(D2dDrawCommand::DrawText {
                            rect: badge_rect,
                            text: badge.label.clone(),
                            style: flow.style(
                                if selected {
                                    flow.tokens.selected_row_text
                                } else {
                                    flow.tokens.text_muted
                                },
                                flow.theme.typography.caption_size,
                                FontWeight::Regular,
                            ),
                        });
                    }
                }
            }
            flow.viewport = Some(viewport);
            flow.shortcut_badges = badges;
        }
        Component::ListItem(v) => {
            let rect = flow.next(36);
            commands.push(D2dDrawCommand::DrawText {
                rect: Flow::inner(rect, 0, flow.scale(20)),
                text: v.title.clone(),
                style: flow.style(
                    flow.tokens.text,
                    flow.theme.typography.body_size,
                    flow.theme.typography.body_weight,
                ),
            });
            if let Some(sub) = &v.subtitle {
                commands.push(D2dDrawCommand::DrawText {
                    rect: Flow::inner(rect, flow.scale(20), flow.scale(16)),
                    text: sub.clone(),
                    style: flow.style(
                        flow.tokens.text_muted,
                        flow.theme.typography.caption_size,
                        FontWeight::Regular,
                    ),
                });
            }
        }
        Component::ActionCard(v) => {
            let rect = flow.next(76);
            commands.push(D2dDrawCommand::FillRect {
                rect,
                color: Color::rgba(255, 255, 255, 180),
                radius: flow.theme.radii.card,
            });
            commands.push(D2dDrawCommand::DrawText {
                rect: Flow::inner(rect, flow.scale(8), flow.scale(24)),
                text: v.title.clone(),
                style: flow.style(
                    flow.tokens.text,
                    flow.theme.typography.heading_size,
                    flow.theme.typography.heading_weight,
                ),
            });
            commands.push(D2dDrawCommand::DrawText {
                rect: Flow::inner(rect, flow.scale(36), flow.scale(32)),
                text: v.summary.clone(),
                style: flow.style(
                    flow.tokens.text_muted,
                    flow.theme.typography.body_size,
                    flow.theme.typography.body_weight,
                ),
            });
        }
        Component::CodeBlock(v) => {
            let rect = flow.next(92);
            commands.push(D2dDrawCommand::FillRect {
                rect,
                color: Color::rgba(0, 0, 0, 12),
                radius: flow.theme.radii.control,
            });
            commands.push(D2dDrawCommand::DrawText {
                rect: Flow::inner(rect, flow.scale(8), flow.scale(76)),
                text: v.code.clone(),
                style: flow.style(
                    flow.tokens.text,
                    flow.theme.typography.body_size,
                    FontWeight::Regular,
                ),
            });
            controls.push(NativeControlSync {
                id: v.common.id.clone(),
                kind: NativeControlKind::RichEdit,
                rect,
                text: v.code.clone(),
                visible: true,
                focused: false,
                multiline: true,
            });
        }
        Component::Button(v) => {
            let rect = flow.button();
            let (fill, label_color) = match v.kind {
                ButtonKind::Primary => (
                    flow.tokens.primary_button_background,
                    flow.tokens.primary_button_text,
                ),
                ButtonKind::Destructive => (
                    flow.tokens.destructive_button_background,
                    flow.tokens.destructive_button_text,
                ),
                ButtonKind::Secondary => (
                    flow.tokens.secondary_button_background,
                    flow.tokens.secondary_button_text,
                ),
            };
            commands.push(D2dDrawCommand::FillRect {
                rect,
                color: fill,
                radius: flow.theme.radii.control,
            });
            commands.push(D2dDrawCommand::DrawText {
                rect,
                text: v.label.clone(),
                style: flow.style(
                    label_color,
                    flow.theme.typography.body_size,
                    flow.theme.typography.body_weight,
                ),
            });
        }
        Component::RiskBadge(v) => {
            let rect = flow.next(28);
            commands.push(D2dDrawCommand::FillRect {
                rect,
                color: flow.tokens.destructive_button_background,
                radius: flow.theme.radii.control,
            });
            commands.push(D2dDrawCommand::DrawText {
                rect,
                text: v.text.clone(),
                style: flow.style(
                    flow.tokens.destructive_button_text,
                    flow.theme.typography.caption_size,
                    FontWeight::Semibold,
                ),
            });
        }
        Component::StatusDot(v) => {
            if !matches!(v.state, StatusState::Idle) {
                let rect = flow.next(18);
                let size = flow.scale(6);
                commands.push(D2dDrawCommand::FillRect {
                    rect: PixelRect::new(rect.x, rect.y, size, size),
                    color: if matches!(v.state, StatusState::Running | StatusState::Pending) {
                        flow.accent
                    } else {
                        flow.tokens.text_muted
                    },
                    radius: size as u16 / 2,
                });
            }
        }
        Component::KeyboardHint(v) => {
            let rect = flow.next(24);
            commands.push(D2dDrawCommand::DrawText {
                rect,
                text: format!("{} {}", v.key, v.label),
                style: flow.style(
                    flow.tokens.text_muted,
                    flow.theme.typography.caption_size,
                    FontWeight::Regular,
                ),
            });
        }
        Component::Notice(v) => {
            let rect = flow.next(44);
            let tone = if matches!(
                v.tone,
                sparkflow_ui_protocol::NoticeTone::Warning
                    | sparkflow_ui_protocol::NoticeTone::Error
            ) {
                flow.risk
            } else {
                flow.tokens.text
            };
            commands.push(D2dDrawCommand::DrawText {
                rect,
                text: format!("{}: {}", v.title, v.body),
                style: flow.style(
                    tone,
                    flow.theme.typography.body_size,
                    flow.theme.typography.body_weight,
                ),
            });
        }
        Component::Metric(v) => {
            let rect = flow.next(46);
            commands.push(D2dDrawCommand::DrawText {
                rect,
                text: format!("{} {}", v.value, v.unit.as_deref().unwrap_or_default()),
                style: flow.style(
                    flow.tokens.text,
                    flow.theme.typography.heading_size,
                    flow.theme.typography.heading_weight,
                ),
            });
        }
        Component::MediaPreview(v) => {
            let rect = flow.next(72);
            commands.push(D2dDrawCommand::DrawText {
                rect,
                text: v.alt_text.clone(),
                style: flow.style(
                    flow.tokens.text_muted,
                    flow.theme.typography.caption_size,
                    FontWeight::Regular,
                ),
            });
        }
        Component::Chip(v) => {
            let rect = flow.next(28);
            commands.push(D2dDrawCommand::FillRect {
                rect,
                color: flow.tokens.primary_button_background,
                radius: flow.theme.radii.control,
            });
            commands.push(D2dDrawCommand::DrawText {
                rect,
                text: v.text.clone(),
                style: flow.style(
                    flow.tokens.primary_button_text,
                    flow.theme.typography.caption_size,
                    FontWeight::Regular,
                ),
            });
        }
        Component::Form(v) => {
            let rect = flow.next(32);
            commands.push(D2dDrawCommand::DrawText {
                rect,
                text: v.title.clone(),
                style: flow.style(
                    flow.tokens.text,
                    flow.theme.typography.heading_size,
                    flow.theme.typography.heading_weight,
                ),
            });
        }
        Component::Field(v) => {
            let rect = flow.next(44);
            commands.push(D2dDrawCommand::DrawText {
                rect,
                text: format!("{}: {}", v.label, v.value),
                style: flow.style(
                    flow.tokens.text,
                    flow.theme.typography.body_size,
                    flow.theme.typography.body_weight,
                ),
            });
            controls.push(NativeControlSync {
                id: v.common.id.clone(),
                kind: NativeControlKind::Edit,
                rect,
                text: v.value.clone(),
                visible: true,
                focused: snapshot.keyboard.mode == sparkflow_ui_protocol::KeyboardMode::PopoverForm
                    && v.common.id == format!("field-{}", snapshot.keyboard.field_index),
                multiline: false,
            });
        }
        Component::Progress(v) => {
            let rect = flow.next(24);
            let width = ((rect.width as f32) * v.value.clamp(0.0, 1.0)) as i32;
            commands.push(D2dDrawCommand::StrokeRect {
                rect,
                color: flow.border,
                width: flow.scale(1) as f32,
            });
            commands.push(D2dDrawCommand::FillRect {
                rect: PixelRect::new(rect.x, rect.y, width.max(0), rect.height),
                color: flow.accent,
                radius: flow.theme.radii.control,
            });
        }
        Component::Stream(v) => {
            for line in &v.lines {
                let rect = flow.next(24);
                commands.push(D2dDrawCommand::DrawText {
                    rect,
                    text: line.clone(),
                    style: flow.style(
                        flow.tokens.text,
                        flow.theme.typography.body_size,
                        flow.theme.typography.body_weight,
                    ),
                });
            }
        }
        Component::ResourceList(v) => {
            for resource in &v.resources {
                let rect = flow.next(24);
                commands.push(D2dDrawCommand::DrawText {
                    rect,
                    text: resource.name.clone(),
                    style: flow.style(
                        if resource.sensitive {
                            flow.risk
                        } else {
                            flow.tokens.text
                        },
                        flow.theme.typography.body_size,
                        flow.theme.typography.body_weight,
                    ),
                });
            }
        }
        Component::Unknown(_) => {
            let rect = flow.next(24);
            commands.push(D2dDrawCommand::DrawText {
                rect,
                text: node.accessibility_label.clone(),
                style: flow.style(
                    flow.tokens.text_muted,
                    flow.theme.typography.body_size,
                    flow.theme.typography.body_weight,
                ),
            });
        }
    }
    for child in &node.children {
        walk(child, snapshot, flow, commands, controls);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::{LayoutInput, PlainSurfaceLayout};
    use sparkflow_ui_protocol::{
        Button, ColorToken, Component, KeyboardMode, KeyboardState, List, PrimitiveCommon,
        SearchField, SemanticNode, UiCapabilities, UiStateSnapshot,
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

        // Placeholder is rendered with explicit high-contrast placeholder token when query is empty.
        let placeholder_cmd = plan.commands.iter().find_map(|cmd| match cmd {
            D2dDrawCommand::DrawText { text, style, .. }
                if text == "搜索应用、文件、命令或工作流" =>
            {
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
        // Simulate dark-mode light-gray placeholder bleeding onto a light Plain Surface.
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
}
