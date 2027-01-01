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
        if b.first() != Some(&b'#') || !(b.len() == 7 || b.len() == 9) {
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
        let byte = |i| Some(h(b[i])? * 16 + h(b[i + 1])?);
        Some(Self::rgba(
            byte(1)?,
            byte(3)?,
            byte(5)?,
            if b.len() == 9 { byte(7)? } else { 255 },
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

#[derive(Debug, Clone, Copy)]
struct RenderContext {
    text: Color,
    muted: Color,
    accent: Color,
    border: Color,
    risk: Color,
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
    let context = RenderContext {
        text,
        muted,
        accent,
        border,
        risk,
    };
    let mut commands = Vec::new();
    let mut controls = Vec::new();
    commands.push(D2dDrawCommand::FillRect {
        rect: layout.window,
        color: surface,
        radius: theme.radii.window,
    });
    commands.push(D2dDrawCommand::FillRect {
        rect: layout.left_column,
        color: surface,
        radius: theme.radii.card,
    });
    commands.push(D2dDrawCommand::FillRect {
        rect: layout.right_column,
        color: subtle,
        radius: theme.radii.card,
    });
    commands.push(D2dDrawCommand::FillRect {
        rect: layout.search.box_rect,
        color: subtle,
        radius: theme.radii.control,
    });
    commands.push(D2dDrawCommand::DrawIcon {
        rect: layout.search.icon_rect,
        name: "search".into(),
        stroke: context.muted,
        stroke_width: 1.8,
    });
    walk_node(
        &snapshot.root,
        layout,
        theme,
        context,
        &mut commands,
        &mut controls,
    );
    Ok(RenderPlan {
        sequence: snapshot.sequence,
        commands,
        native_controls: controls,
    })
}
fn color(token: &sparkflow_ui_protocol::ColorToken) -> Color {
    Color::parse(&token.value).unwrap_or(Color::rgba(0, 0, 0, 255))
}
fn style(theme: &ThemeTokens, color: Color, size: u16, weight: FontWeight) -> DrawTextStyle {
    DrawTextStyle {
        color,
        size: size as f32,
        weight,
        family: theme.typography.family.clone(),
    }
}
fn walk_node(
    node: &SemanticNode,
    layout: &LayoutGeometry,
    theme: &ThemeTokens,
    context: RenderContext,
    commands: &mut Vec<D2dDrawCommand>,
    controls: &mut Vec<NativeControlSync>,
) {
    let bounds = layout
        .primitives
        .get(&node.id)
        .map(|p| p.bounds)
        .unwrap_or(layout.right_content);
    let label = node.accessibility_label.clone();

    match &node.component {
        Component::SearchField(v) => {
            commands.push(D2dDrawCommand::DrawText {
                rect: layout.search.text_rect,
                text: v.query.clone(),
                style: style(
                    theme,
                    context.text,
                    theme.typography.body_size,
                    theme.typography.body_weight,
                ),
            });
            if let Some(shortcut) = layout.search.shortcut_rect
                && let Some(hint) = &v.shortcut
            {
                commands.push(D2dDrawCommand::DrawText {
                    rect: shortcut,
                    text: hint.clone(),
                    style: style(
                        theme,
                        context.muted,
                        theme.typography.caption_size,
                        FontWeight::Regular,
                    ),
                });
            }
            controls.push(NativeControlSync {
                id: v.common.id.clone(),
                kind: NativeControlKind::Edit,
                rect: layout.search.text_rect,
                text: v.query.clone(),
                visible: true,
                focused: node.id == "search",
                multiline: false,
            });
        }
        Component::List(v) => {
            for (idx, item) in v.items.iter().enumerate() {
                if let Some(rect) = layout.rows.get(idx) {
                    let selected = idx == v.selected_index;
                    commands.push(D2dDrawCommand::FillRect {
                        rect: *rect,
                        color: if selected {
                            context.accent
                        } else {
                            Color::rgba(0, 0, 0, 0)
                        },
                        radius: theme.radii.control,
                    });
                    commands.push(D2dDrawCommand::DrawText {
                        rect: *rect,
                        text: item.clone(),
                        style: style(
                            theme,
                            if selected {
                                context.text
                            } else {
                                context.muted
                            },
                            theme.typography.body_size,
                            theme.typography.body_weight,
                        ),
                    });
                }
            }
        }
        Component::ListItem(v) => {
            commands.push(D2dDrawCommand::DrawText {
                rect: bounds,
                text: v.title.clone(),
                style: style(
                    theme,
                    context.text,
                    theme.typography.body_size,
                    theme.typography.body_weight,
                ),
            });
            if let Some(sub) = &v.subtitle {
                commands.push(D2dDrawCommand::DrawText {
                    rect: bounds,
                    text: sub.clone(),
                    style: style(
                        theme,
                        context.muted,
                        theme.typography.caption_size,
                        FontWeight::Regular,
                    ),
                });
            }
        }
        Component::ActionCard(v) => {
            commands.push(D2dDrawCommand::FillRect {
                rect: bounds,
                color: Color::rgba(255, 255, 255, 180),
                radius: theme.radii.card,
            });
            commands.push(D2dDrawCommand::DrawText {
                rect: bounds,
                text: v.title.clone(),
                style: style(
                    theme,
                    context.text,
                    theme.typography.heading_size,
                    theme.typography.heading_weight,
                ),
            });
            commands.push(D2dDrawCommand::DrawText {
                rect: bounds,
                text: v.summary.clone(),
                style: style(
                    theme,
                    context.muted,
                    theme.typography.body_size,
                    theme.typography.body_weight,
                ),
            });
        }
        Component::CodeBlock(v) => {
            commands.push(D2dDrawCommand::FillRect {
                rect: bounds,
                color: Color::rgba(0, 0, 0, 12),
                radius: theme.radii.control,
            });
            commands.push(D2dDrawCommand::DrawText {
                rect: bounds,
                text: v.code.clone(),
                style: style(
                    theme,
                    context.text,
                    theme.typography.body_size,
                    FontWeight::Regular,
                ),
            });
            controls.push(NativeControlSync {
                id: v.common.id.clone(),
                kind: NativeControlKind::RichEdit,
                rect: bounds,
                text: v.code.clone(),
                visible: true,
                focused: false,
                multiline: true,
            });
        }
        Component::Button(v) => {
            let fill = match v.kind {
                ButtonKind::Primary => context.accent,
                ButtonKind::Destructive => context.risk,
                ButtonKind::Secondary => context.border,
            };
            commands.push(D2dDrawCommand::FillRect {
                rect: bounds,
                color: fill,
                radius: theme.radii.control,
            });
            commands.push(D2dDrawCommand::DrawText {
                rect: bounds,
                text: v.label.clone(),
                style: style(
                    theme,
                    context.text,
                    theme.typography.body_size,
                    theme.typography.body_weight,
                ),
            });
        }
        Component::RiskBadge(v) => {
            commands.push(D2dDrawCommand::FillRect {
                rect: bounds,
                color: context.risk,
                radius: theme.radii.control,
            });
            commands.push(D2dDrawCommand::DrawText {
                rect: bounds,
                text: v.text.clone(),
                style: style(
                    theme,
                    Color::rgba(255, 255, 255, 255),
                    theme.typography.caption_size,
                    FontWeight::Semibold,
                ),
            });
        }
        Component::StatusDot(v) => {
            let c = if matches!(v.state, StatusState::Running | StatusState::Pending) {
                context.accent
            } else {
                context.muted
            };
            commands.push(D2dDrawCommand::FillRect {
                rect: PixelRect::new(bounds.x, bounds.y, 6, 6),
                color: c,
                radius: 3,
            });
        }
        Component::KeyboardHint(v) => commands.push(D2dDrawCommand::DrawText {
            rect: bounds,
            text: format!("{} {}", v.key, v.label),
            style: style(
                theme,
                context.muted,
                theme.typography.caption_size,
                FontWeight::Regular,
            ),
        }),
        Component::Notice(v) => commands.push(D2dDrawCommand::DrawText {
            rect: bounds,
            text: format!("{}: {}", v.title, v.body),
            style: style(
                theme,
                if matches!(
                    v.tone,
                    sparkflow_ui_protocol::NoticeTone::Error
                        | sparkflow_ui_protocol::NoticeTone::Warning
                ) {
                    context.risk
                } else {
                    context.text
                },
                theme.typography.body_size,
                theme.typography.body_weight,
            ),
        }),
        Component::Metric(v) => commands.push(D2dDrawCommand::DrawText {
            rect: bounds,
            text: format!("{} {}", v.value, v.unit.clone().unwrap_or_default()),
            style: style(
                theme,
                context.text,
                theme.typography.heading_size,
                theme.typography.heading_weight,
            ),
        }),
        Component::MediaPreview(v) => commands.push(D2dDrawCommand::DrawText {
            rect: bounds,
            text: v.alt_text.clone(),
            style: style(
                theme,
                context.muted,
                theme.typography.caption_size,
                FontWeight::Regular,
            ),
        }),
        Component::Chip(_v) => commands.push(D2dDrawCommand::FillRect {
            rect: bounds,
            color: context.accent,
            radius: theme.radii.control,
        }),
        Component::Form(v) => commands.push(D2dDrawCommand::DrawText {
            rect: bounds,
            text: v.title.clone(),
            style: style(
                theme,
                context.text,
                theme.typography.heading_size,
                theme.typography.heading_weight,
            ),
        }),
        Component::Field(v) => {
            commands.push(D2dDrawCommand::DrawText {
                rect: bounds,
                text: format!("{}: {}", v.label, v.value),
                style: style(
                    theme,
                    context.text,
                    theme.typography.body_size,
                    theme.typography.body_weight,
                ),
            });
            controls.push(NativeControlSync {
                id: v.common.id.clone(),
                kind: NativeControlKind::Edit,
                rect: bounds,
                text: v.value.clone(),
                visible: true,
                focused: false,
                multiline: false,
            });
        }
        Component::Progress(_v) => commands.push(D2dDrawCommand::FillRect {
            rect: bounds,
            color: context.accent,
            radius: theme.radii.control,
        }),
        Component::Stream(v) => {
            for line in &v.lines {
                commands.push(D2dDrawCommand::DrawText {
                    rect: bounds,
                    text: line.clone(),
                    style: style(
                        theme,
                        context.text,
                        theme.typography.body_size,
                        theme.typography.body_weight,
                    ),
                });
            }
        }
        Component::ResourceList(v) => {
            for resource in &v.resources {
                commands.push(D2dDrawCommand::DrawText {
                    rect: bounds,
                    text: resource.name.clone(),
                    style: style(
                        theme,
                        if resource.sensitive {
                            context.risk
                        } else {
                            context.text
                        },
                        theme.typography.body_size,
                        theme.typography.body_weight,
                    ),
                });
            }
        }
        Component::Unknown(_) => commands.push(D2dDrawCommand::DrawText {
            rect: bounds,
            text: label,
            style: style(
                theme,
                context.muted,
                theme.typography.body_size,
                theme.typography.body_weight,
            ),
        }),
    }
    for child in &node.children {
        walk_node(child, layout, theme, context, commands, controls);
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
    fn plan_is_deterministic_and_has_native_edit() {
        let root = SemanticNode::new(
            "search",
            "Search",
            Component::SearchField(SearchField {
                common: PrimitiveCommon::new("search", "Search"),
                placeholder: "Find".into(),
                query: "abc".into(),
                shortcut: Some("Ctrl+K".into()),
            }),
        );
        let snap = UiStateSnapshot {
            protocol_version: 1,
            sequence: 7,
            keyboard: KeyboardState::new(KeyboardMode::List, 1, 0),
            capabilities: UiCapabilities::default(),
            root,
            execution: None,
        };
        let layout = PlainSurfaceLayout::compute(LayoutInput::default()).expect("layout");
        let p = compile_render_plan(&snap, &layout).expect("plan");
        assert_eq!(p.sequence, 7);
        assert!(
            p.native_controls
                .iter()
                .any(|c| matches!(c.kind, NativeControlKind::Edit))
        );
    }
}
