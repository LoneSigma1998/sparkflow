//! Deterministic Direct2D/DirectWrite command planning from semantic UI state.
//!
//! Binds explicit high-contrast Light & Obsidian Dark Plain Surface tokens
//! (`ThemeMode::{Auto, Light, Dark}`) with WCAG AA contrast checks, structured
//! `Chip` filter bar layout (shifting the list downward to prevent overlap),
//! safe right-pane `MediaPreview` planning with missing-file fallback, bounded
//! 7-row `ViewportWindow` scrolling, `Alt+1`–`Alt+9` row badges, and mode-local
//! Windows keyboard hints.

pub use crate::button_targets::{
    ButtonClickDispatch, ButtonClickTarget, ButtonHitTarget, ButtonSurfaceRole, PermissionDecision,
    SEARCH_ROW_ICON_ACTIVE_OPACITY, SEARCH_ROW_ICON_INACTIVE_OPACITY, SEARCH_ROW_ICON_SIZE_DIP,
    blend_with_opacity, classify_button_click_target,
};
use crate::button_targets::{
    is_smart_clipboard_search_control_id, layout_calendar_strip, layout_search_row_controls,
    resolve_button_id,
};
pub use crate::contrast::{
    Color, ContrastCheck, OBSIDIAN_DARK_ACCENT, OBSIDIAN_DARK_SURFACE,
    OBSIDIAN_DARK_SURFACE_SUBTLE, OBSIDIAN_DARK_TEXT, OBSIDIAN_DARK_TEXT_MUTED, ResolvedTheme,
    SurfaceContrastTokens, ThemeMode, WCAG_AA_NORMAL_TEXT_RATIO, light_plain_surface_theme_tokens,
    obsidian_dark_theme_tokens,
};
use std::sync::Arc;

use crate::keyboard::{WindowsKeyboardHint, windows_keyboard_hints};
use crate::launcher::{
    IconPathCache, ROW_ICON_LEADING_PAD_LOGICAL, ROW_ICON_SIZE_LOGICAL, ROW_ICON_TEXT_GAP_LOGICAL,
    resolve_row_icon,
};
use crate::layout::{LayoutGeometry, PixelRect};
use crate::media_cache::MediaLookup;
use crate::media_decode::DecodedBitmap;
pub use crate::preview::{
    ChipPlan, MediaPreviewPlan, MediaPreviewRejection, MediaPreviewStatus, ValidatedMediaSource,
    fit_media_rect, is_chip_active, validate_media_preview_source,
};
use crate::preview::{layout_chip_bar, plan_media_preview};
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
    DrawBitmap {
        rect: PixelRect,
        asset_key: String,
        #[serde(with = "crate::media_decode::arc_bitmap_serde")]
        bitmap: Arc<DecodedBitmap>,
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

/// Optional planner settings for viewport scrolling and automatic Light/Dark
/// theme selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenderPlanOptions {
    pub previous_viewport_offset: usize,
    pub theme_mode: ThemeMode,
    pub system_dark: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenderPlan {
    pub sequence: u64,
    pub theme_mode: ThemeMode,
    pub resolved_theme: ResolvedTheme,
    pub commands: Vec<D2dDrawCommand>,
    pub native_controls: Vec<NativeControlSync>,
    pub search_edit_rect: PixelRect,
    pub viewport: Option<ViewportWindow>,
    pub shortcut_badges: Vec<ShortcutBadge>,
    pub chip_bar_rect: Option<PixelRect>,
    pub chips: Vec<ChipPlan>,
    pub calendar_rect: Option<PixelRect>,
    pub buttons: Vec<ButtonHitTarget>,
    pub media_previews: Vec<MediaPreviewPlan>,
    pub surface_tokens: SurfaceContrastTokens,
    pub keyboard_hints: Vec<WindowsKeyboardHint>,
}

impl RenderPlan {
    /// Returns the typed button target covering `(x, y)`, if any.
    #[must_use]
    pub fn hit_button(&self, x: i32, y: i32) -> Option<&ButtonHitTarget> {
        self.buttons
            .iter()
            .find(|button| button.contains_point(x, y))
    }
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
    rows: &'a [PixelRect],
    theme: &'a ThemeTokens,
    tokens: &'a SurfaceContrastTokens,
    icon_cache: &'a mut IconPathCache,
    accent: Color,
    border: Color,
    risk: Color,
    previous_viewport_offset: usize,
    search_edit_rect: PixelRect,
    has_search_row_buttons: bool,
    viewport: Option<ViewportWindow>,
    shortcut_badges: Vec<ShortcutBadge>,
    calendar_rect: Option<PixelRect>,
    buttons: Vec<ButtonHitTarget>,
    media_previews: Vec<MediaPreviewPlan>,
    cursor_y: i32,
    button_x: Option<i32>,
}

impl<'a> Flow<'a> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        layout: &'a LayoutGeometry,
        rows: &'a [PixelRect],
        theme: &'a ThemeTokens,
        tokens: &'a SurfaceContrastTokens,
        icon_cache: &'a mut IconPathCache,
        accent: Color,
        border: Color,
        risk: Color,
        previous_viewport_offset: usize,
        search_edit_rect: PixelRect,
        buttons: Vec<ButtonHitTarget>,
    ) -> Self {
        let has_search_row_buttons = !buttons.is_empty();
        Self {
            layout,
            rows,
            theme,
            tokens,
            icon_cache,
            accent,
            border,
            risk,
            previous_viewport_offset,
            search_edit_rect,
            has_search_row_buttons,
            viewport: None,
            shortcut_badges: Vec::new(),
            calendar_rect: None,
            buttons,
            media_previews: Vec::new(),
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
    compile_render_plan_with_options(
        snapshot,
        layout,
        RenderPlanOptions {
            previous_viewport_offset,
            theme_mode: ThemeMode::Auto,
            system_dark: false,
        },
    )
}

/// Compiles a deterministic `RenderPlan` using an explicit [`ThemeMode`] and
/// Windows system dark-mode flag.
pub fn compile_render_plan_with_theme(
    snapshot: &UiStateSnapshot,
    layout: &LayoutGeometry,
    previous_viewport_offset: usize,
    theme_mode: ThemeMode,
    system_dark: bool,
) -> Result<RenderPlan, RenderPlanError> {
    compile_render_plan_with_options(
        snapshot,
        layout,
        RenderPlanOptions {
            previous_viewport_offset,
            theme_mode,
            system_dark,
        },
    )
}

/// Compiles a deterministic `RenderPlan` with full viewport and theme options
/// without touching the filesystem (local media files resolve to `Loading`
/// unless resolved via [`compile_render_plan_with_media`]).
pub fn compile_render_plan_with_options(
    snapshot: &UiStateSnapshot,
    layout: &LayoutGeometry,
    options: RenderPlanOptions,
) -> Result<RenderPlan, RenderPlanError> {
    compile_render_plan_with_media(snapshot, layout, options, |_| MediaLookup::Loading)
}

/// Compiles a deterministic `RenderPlan` using an explicit non-blocking
/// in-memory media lookup callback (`WinMediaCache::lookup_or_enqueue`).
pub fn compile_render_plan_with_media<F>(
    snapshot: &UiStateSnapshot,
    layout: &LayoutGeometry,
    options: RenderPlanOptions,
    media_lookup: F,
) -> Result<RenderPlan, RenderPlanError>
where
    F: FnMut(&str) -> MediaLookup,
{
    let mut icon_cache = IconPathCache::new();
    compile_render_plan_with_media_and_icons(
        snapshot,
        layout,
        options,
        &mut icon_cache,
        media_lookup,
    )
}

/// Compiles a deterministic `RenderPlan` using a persistent bounded
/// [`IconPathCache`] for visible-row icons alongside a non-blocking
/// [`WinMediaCache`](crate::WinMediaCache) lookup callback.
pub fn compile_render_plan_with_media_and_icons<F>(
    snapshot: &UiStateSnapshot,
    layout: &LayoutGeometry,
    options: RenderPlanOptions,
    icon_cache: &mut IconPathCache,
    mut media_lookup: F,
) -> Result<RenderPlan, RenderPlanError>
where
    F: FnMut(&str) -> MediaLookup,
{
    if snapshot.protocol_version != sparkflow_ui_protocol::UI_PROTOCOL_VERSION {
        return Err(RenderPlanError::UnsupportedProtocol(
            snapshot.protocol_version,
        ));
    }
    let theme = &snapshot.capabilities.theme;
    let surface_tokens =
        SurfaceContrastTokens::for_mode(theme, options.theme_mode, options.system_dark);
    let resolved_theme = surface_tokens.resolved_theme;
    let accent = surface_tokens.primary_button_background;
    let border = surface_tokens.border;
    let risk = surface_tokens.destructive_button_background;

    let chip_bar = layout_chip_bar(snapshot, layout, &surface_tokens);
    let search_controls =
        layout_search_row_controls(snapshot, layout, &surface_tokens, theme.radii.control);
    let search_edit_rect = search_controls.edit_rect;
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
    ];
    commands.extend(search_controls.commands);

    for chip in &chip_bar.chips {
        if !chip.rect.is_empty() {
            commands.push(D2dDrawCommand::FillRect {
                rect: chip.rect,
                color: chip.background,
                radius: theme.radii.control,
            });
            commands.push(D2dDrawCommand::DrawText {
                rect: chip.rect,
                text: chip.text.clone(),
                style: DrawTextStyle {
                    color: chip.text_color,
                    size: (theme.typography.caption_size as f32 * layout.dpi.as_f32()).max(1.0),
                    weight: if chip.active {
                        FontWeight::Semibold
                    } else {
                        FontWeight::Regular
                    },
                    family: theme.typography.family.clone(),
                },
            });
        }
    }

    commands.push(D2dDrawCommand::Clip {
        rect: layout.right_content,
    });

    let mut controls = Vec::new();
    let mut flow = Flow::new(
        layout,
        &chip_bar.shifted_rows,
        theme,
        &surface_tokens,
        icon_cache,
        accent,
        border,
        risk,
        options.previous_viewport_offset,
        search_edit_rect,
        search_controls.buttons,
    );
    walk(
        &snapshot.root,
        snapshot,
        &mut flow,
        &mut commands,
        &mut controls,
        &mut media_lookup,
    );
    flow.flush_buttons();

    let viewport = flow.viewport;
    let shortcut_badges = flow.shortcut_badges;
    let calendar_rect = flow.calendar_rect;
    let buttons = flow.buttons;
    let media_previews = flow.media_previews;
    let keyboard_hints = windows_keyboard_hints(snapshot.keyboard.mode);
    Ok(RenderPlan {
        sequence: snapshot.sequence,
        theme_mode: options.theme_mode,
        resolved_theme,
        commands,
        native_controls: controls,
        search_edit_rect,
        viewport,
        shortcut_badges,
        chip_bar_rect: chip_bar.bar_rect,
        chips: chip_bar.chips,
        calendar_rect,
        buttons,
        media_previews,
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
    media_lookup: &mut dyn FnMut(&str) -> MediaLookup,
) {
    if node.id == "sc-calendar" {
        flow.flush_buttons();
        let cal = layout_calendar_strip(
            node,
            snapshot,
            flow.layout,
            flow.theme,
            flow.tokens,
            flow.cursor_y,
        );
        commands.extend(cal.commands);
        flow.buttons.extend(cal.buttons);
        if !cal.card_rect.is_empty() {
            flow.calendar_rect = Some(cal.card_rect);
            flow.cursor_y = cal.next_cursor_y;
        }
        return;
    }

    match &node.component {
        Component::SearchField(v) => {
            let focused = snapshot.keyboard.mode == sparkflow_ui_protocol::KeyboardMode::List;
            let (display_text, display_color) = if v.query.is_empty() && !v.placeholder.is_empty() {
                (v.placeholder.clone(), flow.tokens.search_placeholder)
            } else {
                (v.query.clone(), flow.tokens.search_text)
            };
            commands.push(D2dDrawCommand::DrawText {
                rect: flow.search_edit_rect,
                text: display_text,
                style: flow.style(
                    display_color,
                    flow.theme.typography.body_size,
                    flow.theme.typography.body_weight,
                ),
            });
            if !flow.has_search_row_buttons
                && let Some(rect) = flow.layout.search.shortcut_rect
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
                rect: flow.search_edit_rect,
                text: v.query.clone(),
                visible: true,
                focused,
                multiline: false,
            });
        }
        Component::List(v) => {
            // Container lists (`root`, `buttons`) wrap semantic subtrees and
            // must never paint their synthetic labels into the left rail.
            if matches!(node.id.as_str(), "root" | "buttons")
                || matches!(v.common.id.as_str(), "root" | "buttons")
            {
                for child in &node.children {
                    walk(child, snapshot, flow, commands, controls, media_lookup);
                }
                return;
            }

            let row_cap = if flow.rows.is_empty() {
                DEFAULT_MAX_VISIBLE_ROWS
            } else {
                DEFAULT_MAX_VISIBLE_ROWS.min(flow.rows.len())
            };
            let viewport = ViewportWindow::compute(
                v.items.len(),
                v.selected_index,
                flow.previous_viewport_offset,
                row_cap,
            );
            let badges = if snapshot.keyboard.mode == sparkflow_ui_protocol::KeyboardMode::List {
                viewport.shortcut_badges()
            } else {
                Vec::new()
            };
            let badge_width = if badges.is_empty() { 0 } else { flow.scale(48) };
            if v.items.is_empty() {
                if !v.empty_label.is_empty()
                    && let Some(rect) = flow.rows.first().copied()
                {
                    commands.push(D2dDrawCommand::DrawText {
                        rect,
                        text: v.empty_label.clone(),
                        style: flow.style(
                            flow.tokens.text_muted,
                            flow.theme.typography.body_size,
                            flow.theme.typography.body_weight,
                        ),
                    });
                }
            } else {
                let list_items: Vec<&sparkflow_ui_protocol::ListItem> = node
                    .children
                    .iter()
                    .filter_map(|child| match &child.component {
                        Component::ListItem(item) => Some(item),
                        _ => None,
                    })
                    .collect();
                let icon_size = flow.scale(ROW_ICON_SIZE_LOGICAL);
                let icon_pad_x = flow.scale(ROW_ICON_LEADING_PAD_LOGICAL);
                let icon_gap = flow.scale(ROW_ICON_TEXT_GAP_LOGICAL);

                for (slot_zero, item_index) in viewport.visible_range().enumerate() {
                    if let (Some(item), Some(rect)) =
                        (v.items.get(item_index), flow.rows.get(slot_zero).copied())
                    {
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

                        let detail = list_items
                            .get(item_index)
                            .copied()
                            .filter(|li| li.title == *item)
                            .or_else(|| list_items.iter().copied().find(|li| li.title == *item));
                        let resolved_icon = resolve_row_icon(
                            flow.icon_cache,
                            item,
                            detail.and_then(|li| li.subtitle.as_deref()),
                            detail.and_then(|li| li.status.as_deref()),
                        );
                        let clamped_icon_size = icon_size.min(rect.height).min(rect.width).max(0);
                        let icon_x = rect.x.saturating_add(icon_pad_x);
                        let icon_y = rect
                            .y
                            .saturating_add((rect.height - clamped_icon_size).max(0) / 2);
                        let icon_rect =
                            PixelRect::new(icon_x, icon_y, clamped_icon_size, clamped_icon_size)
                                .intersect(rect);
                        if !icon_rect.is_empty() {
                            if let Some(media_path) = resolved_icon.media_path
                                && let MediaLookup::Ready(bitmap) = media_lookup(&media_path)
                            {
                                commands.push(D2dDrawCommand::DrawBitmap {
                                    rect: icon_rect,
                                    asset_key: media_path,
                                    bitmap,
                                });
                            } else {
                                commands.push(D2dDrawCommand::DrawIcon {
                                    rect: icon_rect,
                                    name: resolved_icon.fallback_icon_name.to_owned(),
                                    stroke: if selected {
                                        flow.tokens.selected_row_text
                                    } else {
                                        flow.tokens.text_muted
                                    },
                                    stroke_width: 1.8,
                                });
                            }
                        }

                        let text_x = if icon_rect.is_empty() {
                            rect.x
                        } else {
                            icon_rect.right().saturating_add(icon_gap)
                        };
                        let text_right = rect.right().saturating_sub(badge_width).max(text_x);
                        let text_rect = PixelRect::new(
                            text_x,
                            rect.y,
                            text_right.saturating_sub(text_x),
                            rect.height,
                        );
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
            }
            flow.viewport = Some(viewport);
            flow.shortcut_badges = badges;

            // Left-rail result lists already painted their rows above; skip
            // `Component::ListItem` children so they never duplicate into
            // `right_content` or push detail cards off-screen.
            for child in &node.children {
                if !matches!(child.component, Component::ListItem(_)) {
                    walk(child, snapshot, flow, commands, controls, media_lookup);
                }
            }
            return;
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
                color: flow.tokens.card_background,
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
                color: flow.tokens.code_background,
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
            let id = resolve_button_id(node, v);
            if is_smart_clipboard_search_control_id(id) {
                // Laid out and painted right-aligned in the search bar row.
                return;
            }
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
            flow.buttons.push(ButtonHitTarget {
                id: id.to_owned(),
                label: v.label.clone(),
                action: v.action.clone(),
                rect,
                opacity: 1.0,
                kind: v.kind,
                role: ButtonSurfaceRole::DetailPane,
                target: classify_button_click_target(snapshot.keyboard.mode, &v.action),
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
            let container_rect = flow.next(132);
            let (preview_plan, decoded_bitmap) = plan_media_preview(
                &node.id,
                v,
                container_rect,
                flow.scale(22),
                flow.scale(8),
                snapshot.capabilities.max_image_pixels,
                media_lookup,
            );
            commands.push(D2dDrawCommand::FillRect {
                rect: preview_plan.container_rect,
                color: flow.tokens.card_background,
                radius: flow.theme.radii.card,
            });
            commands.push(D2dDrawCommand::StrokeRect {
                rect: preview_plan.container_rect,
                color: flow.border,
                width: flow.scale(1).max(1) as f32,
            });
            let is_fallback = matches!(
                preview_plan.status,
                MediaPreviewStatus::MissingFile | MediaPreviewStatus::Rejected
            );
            if !preview_plan.image_rect.is_empty() {
                if let Some(bitmap) = decoded_bitmap {
                    commands.push(D2dDrawCommand::DrawBitmap {
                        rect: preview_plan.image_rect,
                        asset_key: preview_plan
                            .resolved_path
                            .clone()
                            .unwrap_or_else(|| preview_plan.source.clone()),
                        bitmap,
                    });
                } else {
                    commands.push(D2dDrawCommand::DrawIcon {
                        rect: preview_plan.image_rect,
                        name: if is_fallback {
                            "media-fallback".into()
                        } else {
                            "media-preview".into()
                        },
                        stroke: if is_fallback {
                            flow.tokens.text_muted
                        } else {
                            flow.accent
                        },
                        stroke_width: 1.8,
                    });
                }
            }
            let caption = preview_plan.fallback_label.clone().unwrap_or_else(|| {
                format!(
                    "{} · {}×{} · {}",
                    preview_plan.alt_text,
                    preview_plan.intrinsic_width,
                    preview_plan.intrinsic_height,
                    preview_plan.mime_type
                )
            });
            commands.push(D2dDrawCommand::DrawText {
                rect: preview_plan.caption_rect,
                text: caption,
                style: flow.style(
                    flow.tokens.text_muted,
                    flow.theme.typography.caption_size,
                    FontWeight::Regular,
                ),
            });
            flow.media_previews.push(preview_plan);
        }
        Component::Chip(_) => {
            // Laid out and painted in the dedicated left-column filter chip bar
            // above the result list so chips never overlap list rows or repeat.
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
        walk(child, snapshot, flow, commands, controls, media_lookup);
    }
}

#[cfg(test)]
#[path = "render_plan_tests.rs"]
mod tests;
