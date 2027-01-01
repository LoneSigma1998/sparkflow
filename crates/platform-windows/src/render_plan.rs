//! Deterministic Direct2D/DirectWrite command planning from semantic UI state.
use crate::layout::{LayoutGeometry, PixelRect};
use serde::{Deserialize, Serialize};
use sparkflow_ui_protocol::{
    ButtonKind, Component, FontWeight, SemanticNode, StatusState, ThemeTokens, UiStateSnapshot,
};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Color {
    pub red: u8,
    pub green: u8,
    pub blue: u8,
    pub alpha: u8,
}
impl Color {
    pub const fn rgba(red: u8, green: u8, blue: u8, alpha: u8) -> Self {
        Self {
            red,
            green,
            blue,
            alpha,
        }
    }
    pub fn parse(token: &str) -> Option<Self> {
        let b = token.as_bytes();
        if b.first() != Some(&b'#') || !matches!(b.len(), 7 | 9) {
            return None;
        }
        fn h(x: u8) -> Option<u8> {
            match x {
                b'0'..=b'9' => Some(x - b'0'),
                b'a'..=b'f' => Some(x - b'a' + 10),
                b'A'..=b'F' => Some(x - b'A' + 10),
                _ => None,
            }
        }
        let pair = |i: usize| Some(h(b[i])? * 16 + h(b[i + 1])?);
        Some(Self::rgba(
            pair(1)?,
            pair(3)?,
            pair(5)?,
            if b.len() == 9 { pair(7)? } else { 255 },
        ))
    }
}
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
    text: Color,
    muted: Color,
    accent: Color,
    border: Color,
    risk: Color,
    cursor_y: i32,
    button_x: Option<i32>,
}
impl<'a> Flow<'a> {
    fn new(
        layout: &'a LayoutGeometry,
        theme: &'a ThemeTokens,
        text: Color,
        muted: Color,
        accent: Color,
        border: Color,
        risk: Color,
    ) -> Self {
        Self {
            layout,
            theme,
            text,
            muted,
            accent,
            border,
            risk,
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
    if snapshot.protocol_version != sparkflow_ui_protocol::UI_PROTOCOL_VERSION {
        return Err(RenderPlanError::UnsupportedProtocol(
            snapshot.protocol_version,
        ));
    }
    let theme = &snapshot.capabilities.theme;
    let surface = color(&theme.colors.surface);
    let subtle = color(&theme.colors.surface_subtle);
    let text = color(&theme.colors.text);
    let muted = color(&theme.colors.text_muted);
    let accent = color(&theme.colors.accent);
    let border = color(&theme.colors.border);
    let risk = color(&theme.colors.risk);
    let mut commands = vec![
        D2dDrawCommand::FillRect {
            rect: layout.window,
            color: surface,
            radius: theme.radii.window,
        },
        D2dDrawCommand::FillRect {
            rect: layout.left_column,
            color: surface,
            radius: theme.radii.card,
        },
        D2dDrawCommand::FillRect {
            rect: layout.right_column,
            color: subtle,
            radius: theme.radii.card,
        },
        D2dDrawCommand::FillRect {
            rect: layout.search.box_rect,
            color: subtle,
            radius: theme.radii.control,
        },
        D2dDrawCommand::DrawIcon {
            rect: layout.search.icon_rect,
            name: "search".into(),
            stroke: muted,
            stroke_width: 1.8,
        },
        D2dDrawCommand::Clip {
            rect: layout.right_content,
        },
    ];
    let mut controls = Vec::new();
    let mut flow = Flow::new(layout, theme, text, muted, accent, border, risk);
    walk(
        &snapshot.root,
        snapshot,
        &mut flow,
        &mut commands,
        &mut controls,
    );
    flow.flush_buttons();
    Ok(RenderPlan {
        sequence: snapshot.sequence,
        commands,
        native_controls: controls,
    })
}
fn color(token: &sparkflow_ui_protocol::ColorToken) -> Color {
    Color::parse(&token.value).unwrap_or(Color::rgba(0, 0, 0, 255))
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
            commands.push(D2dDrawCommand::DrawText {
                rect: flow.layout.search.text_rect,
                text: v.query.clone(),
                style: flow.style(
                    flow.text,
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
                        flow.muted,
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
            for (i, item) in v.items.iter().enumerate() {
                if let Some(rect) = flow.layout.rows.get(i).copied() {
                    let selected = i == v.selected_index;
                    commands.push(D2dDrawCommand::FillRect {
                        rect,
                        color: if selected {
                            flow.accent
                        } else {
                            Color::rgba(0, 0, 0, 0)
                        },
                        radius: flow.theme.radii.control,
                    });
                    commands.push(D2dDrawCommand::DrawText {
                        rect,
                        text: item.clone(),
                        style: flow.style(
                            if selected { flow.text } else { flow.muted },
                            flow.theme.typography.body_size,
                            flow.theme.typography.body_weight,
                        ),
                    });
                }
            }
        }
        Component::ListItem(v) => {
            let rect = flow.next(36);
            commands.push(D2dDrawCommand::DrawText {
                rect: Flow::inner(rect, 0, flow.scale(20)),
                text: v.title.clone(),
                style: flow.style(
                    flow.text,
                    flow.theme.typography.body_size,
                    flow.theme.typography.body_weight,
                ),
            });
            if let Some(sub) = &v.subtitle {
                commands.push(D2dDrawCommand::DrawText {
                    rect: Flow::inner(rect, flow.scale(20), flow.scale(16)),
                    text: sub.clone(),
                    style: flow.style(
                        flow.muted,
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
                    flow.text,
                    flow.theme.typography.heading_size,
                    flow.theme.typography.heading_weight,
                ),
            });
            commands.push(D2dDrawCommand::DrawText {
                rect: Flow::inner(rect, flow.scale(36), flow.scale(32)),
                text: v.summary.clone(),
                style: flow.style(
                    flow.muted,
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
                    flow.text,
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
            let fill = match v.kind {
                ButtonKind::Primary => flow.accent,
                ButtonKind::Destructive => flow.risk,
                ButtonKind::Secondary => flow.border,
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
                    flow.text,
                    flow.theme.typography.body_size,
                    flow.theme.typography.body_weight,
                ),
            });
        }
        Component::RiskBadge(v) => {
            let rect = flow.next(28);
            commands.push(D2dDrawCommand::FillRect {
                rect,
                color: flow.risk,
                radius: flow.theme.radii.control,
            });
            commands.push(D2dDrawCommand::DrawText {
                rect,
                text: v.text.clone(),
                style: flow.style(
                    Color::rgba(255, 255, 255, 255),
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
                        flow.muted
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
                    flow.muted,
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
                flow.text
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
                    flow.text,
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
                    flow.muted,
                    flow.theme.typography.caption_size,
                    FontWeight::Regular,
                ),
            });
        }
        Component::Chip(v) => {
            let rect = flow.next(28);
            commands.push(D2dDrawCommand::FillRect {
                rect,
                color: flow.accent,
                radius: flow.theme.radii.control,
            });
            commands.push(D2dDrawCommand::DrawText {
                rect,
                text: v.text.clone(),
                style: flow.style(
                    flow.text,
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
                    flow.text,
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
                    flow.text,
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
                        flow.text,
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
                            flow.text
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
                    flow.muted,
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
        Component, KeyboardMode, KeyboardState, PrimitiveCommon, SearchField, SemanticNode,
        UiCapabilities, UiStateSnapshot,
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
    }
}
