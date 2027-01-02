//! Reusable AppKit views, clipboard, multi-monitor positioning, status-bar, and
//! semantic snapshot helpers.
#![allow(deprecated)]

use std::path::Path;
use std::sync::Arc;

use objc2::rc::Retained;
use objc2::runtime::AnyObject;
use objc2::{AnyThread, MainThreadMarker, MainThreadOnly, sel};
use objc2_app_kit::{
    NSAccessibility, NSAppearance, NSAppearanceCustomization, NSAppearanceNameAqua,
    NSAppearanceNameDarkAqua, NSApplication, NSButton, NSButtonType, NSColor, NSEvent,
    NSFocusRingType, NSFont, NSFontWeight, NSFontWeightMedium, NSFontWeightRegular, NSImage,
    NSImageScaling, NSImageView, NSLineBreakMode, NSMenu, NSMenuItem, NSPasteboard,
    NSPasteboardTypeString, NSScreen, NSStatusBar, NSStatusItem, NSTextAlignment, NSTextField,
    NSVariableStatusItemLength, NSView, NSWindow,
};
use objc2_foundation::{NSArray, NSData, NSPoint, NSRect, NSSize, NSString};
use sparkflow_ui_protocol::{
    Button, ButtonKind, Chip, ChipTone, Component, MediaPreview, Resource, RiskLevel, SemanticNode,
    StatusState, ThemeTokens, UiStateSnapshot,
};

use crate::asset_loader::{AssetKey, AssetLookup, MacAssetLoader, RedrawCallback};
use crate::controls::{CHIP_TAG_BASE, StatusMenuTarget};
use crate::icons::BoundedIconCache;
use crate::layout::{
    PanelLayout, ScreenPoint, ScreenRect, panel_origin_for_screen, select_screen_for_cursor,
};
use crate::modifier_preview::resolve_held_modifier_footer;
use crate::preview::{ChipBarLayout, MediaPreviewSyntax, classify_media_preview_syntax};
use crate::shortcuts::KeyModifiers;
use crate::smart_controls::{
    ButtonTargetRegistry, RISK_BADGE_HORIZONTAL_PADDING, RISK_BADGE_MAX_WIDTH,
    RISK_BADGE_MIN_WIDTH, compute_badge_width, format_auxiliary_entry,
};
use crate::smart_controls_macos::render_auxiliary_action_button;
use crate::theme::{
    PlainSurfaceTheme, RgbColor, ThemeMode, detect_system_dark_mode, resolve_theme_with_system,
};

/// Resolves the live theme on the AppKit main thread using `NSApplication.effectiveAppearance`
/// (with `.GlobalPreferences` fallback) when `mode == ThemeMode::Auto`.
pub(crate) fn resolve_panel_theme(
    mode: ThemeMode,
    tokens: &ThemeTokens,
    mtm: MainThreadMarker,
) -> PlainSurfaceTheme {
    let system_is_dark = match mode {
        ThemeMode::Dark => true,
        ThemeMode::Light => false,
        ThemeMode::Auto => {
            let app = NSApplication::sharedApplication(mtm);
            let effective = app.effectiveAppearance();
            // SAFETY: `NSAppearanceNameAqua` and `NSAppearanceNameDarkAqua` are static AppKit names.
            let (aqua, dark_aqua) = unsafe { (NSAppearanceNameAqua, NSAppearanceNameDarkAqua) };
            let candidates = NSArray::from_slice(&[aqua, dark_aqua]);
            effective
                .bestMatchFromAppearancesWithNames(&candidates)
                .map(|matched| matched.to_string() == dark_aqua.to_string())
                .unwrap_or_else(detect_system_dark_mode)
        }
    };
    resolve_theme_with_system(mode, tokens, system_is_dark)
}

/// Applies explicit `NSAppearanceNameDarkAqua` or `NSAppearanceNameAqua` to the
/// panel so native AppKit subviews never exhibit light/dark bleed.
pub(crate) fn apply_panel_appearance(panel: &NSWindow, theme: PlainSurfaceTheme) {
    // SAFETY: `NSAppearanceNameDarkAqua` and `NSAppearanceNameAqua` are static AppKit names.
    let appearance_name = unsafe {
        if theme.is_dark() {
            NSAppearanceNameDarkAqua
        } else {
            NSAppearanceNameAqua
        }
    };
    if let Some(appearance) = NSAppearance::appearanceNamed(appearance_name) {
        panel.setAppearance(Some(&appearance));
    }
}

/// Renders compact horizontal rounded filter capsules (`Component::Chip`) inside
/// the left rail above the result list.
pub(crate) fn render_chip_bar(
    container: &NSView,
    chips: &[&Chip],
    layout: &ChipBarLayout,
    theme: PlainSurfaceTheme,
    mtm: MainThreadMarker,
) {
    for placement in &layout.placements {
        let Some(chip) = chips.get(placement.index) else {
            continue;
        };
        let (fill, border, text_color) = chip_colors(chip.tone, theme);
        let frame = NSRect::new(
            NSPoint::new(placement.x, placement.y),
            NSSize::new(placement.width, placement.height),
        );
        let pill = NSView::initWithFrame(NSView::alloc(mtm), frame);
        style_view(&pill, fill, border, placement.height / 2.0, false);
        pill.setAccessibilityLabel(Some(&NSString::from_str(&chip.common.accessibility_label)));
        container.addSubview(&pill);

        let text = label(
            &chip.text,
            NSRect::new(
                NSPoint::new(placement.x + 4.0, placement.y + 3.0),
                NSSize::new((placement.width - 8.0).max(12.0), 15.0),
            ),
            11.0,
            text_color,
            &chip.common.accessibility_label,
            mtm,
        );
        text.setAlignment(NSTextAlignment::Center);
        container.addSubview(&text);

        let button = transparent_button(frame, CHIP_TAG_BASE + placement.index as isize, mtm);
        button.setAccessibilityLabel(Some(&NSString::from_str(&chip.common.accessibility_label)));
        container.addSubview(&button);
    }
}

fn chip_colors(tone: ChipTone, theme: PlainSurfaceTheme) -> (RgbColor, RgbColor, RgbColor) {
    match tone {
        ChipTone::Accent => (theme.accent, theme.accent, RgbColor::rgb(255, 255, 255)),
        ChipTone::Neutral => (theme.surface_subtle, theme.border, theme.text_muted),
        ChipTone::Risk => (theme.risk_surface, theme.risk, theme.risk),
        ChipTone::Success => {
            let fill = if theme.is_dark() {
                RgbColor::rgba(
                    theme.success.red,
                    theme.success.green,
                    theme.success.blue,
                    0x24,
                )
            } else {
                RgbColor::rgba(
                    theme.success.red,
                    theme.success.green,
                    theme.success.blue,
                    0x1A,
                )
            };
            (fill, theme.success, theme.success)
        }
    }
}

/// Renders a `Component::MediaPreview` in the right detail pane without
/// performing any synchronous filesystem I/O or full-resolution image decoding
/// on the AppKit UI thread.
///
/// Only already-downscaled (`<= 640px`) compact thumbnail bytes produced off
/// the UI thread by [`MacAssetLoader`] are wrapped into `NSImage::initWithData`;
/// cache misses enqueue a non-blocking background decode and render a clean
/// semantic placeholder until the background loader triggers an asset redraw.
#[allow(clippy::too_many_arguments)]
pub(crate) fn render_media_preview(
    container: &NSView,
    preview: &MediaPreview,
    x: f64,
    top_y: f64,
    width: f64,
    box_height: f64,
    theme: PlainSurfaceTheme,
    asset_loader: &MacAssetLoader,
    preview_cache: &mut BoundedIconCache<Retained<NSImage>>,
    on_ready_redraw: &RedrawCallback,
    mtm: MainThreadMarker,
) -> f64 {
    let box_y = top_y - box_height;
    let box_frame = NSRect::new(NSPoint::new(x, box_y), NSSize::new(width, box_height));
    let frame_view = NSView::initWithFrame(NSView::alloc(mtm), box_frame);
    style_view(&frame_view, theme.surface_subtle, theme.border, 10.0, false);
    if let Some(layer) = frame_view.layer() {
        layer.setMasksToBounds(true);
    }
    frame_view.setAccessibilityLabel(Some(&NSString::from_str(
        &preview.common.accessibility_label,
    )));
    container.addSubview(&frame_view);

    let syntax = classify_media_preview_syntax(&preview.source, &preview.mime_type);
    let mut rendered_native = false;
    if let MediaPreviewSyntax::CandidateLocalImage(candidate_path) = &syntax {
        let cache_key = format!("{}\0{}", preview.mime_type, candidate_path);
        let ready_image = if let Some(cached) = preview_cache.get(&cache_key) {
            Some(cached.clone())
        } else {
            let key = AssetKey::MediaPreview {
                source: preview.source.clone(),
                mime_type: preview.mime_type.clone(),
            };
            match asset_loader.lookup_or_enqueue(&key, Arc::clone(on_ready_redraw)) {
                AssetLookup::Ready(bytes) => {
                    let data = NSData::with_bytes(&bytes);
                    NSImage::initWithData(NSImage::alloc(), &data).inspect(|decoded| {
                        preview_cache.insert(cache_key, decoded.clone());
                    })
                }
                AssetLookup::Pending | AssetLookup::Unavailable => None,
            }
        };

        if let Some(image) = ready_image {
            let inset = 6.0;
            let img_view = NSImageView::initWithFrame(
                NSImageView::alloc(mtm),
                NSRect::new(
                    NSPoint::new(x + inset, box_y + inset),
                    NSSize::new((width - inset * 2.0).max(20.0), box_height - inset * 2.0),
                ),
            );
            img_view.setImage(Some(&image));
            img_view.setImageScaling(NSImageScaling::ScaleProportionallyUpOrDown);
            img_view.setWantsLayer(true);
            if let Some(layer) = img_view.layer() {
                layer.setCornerRadius(6.0);
                layer.setMasksToBounds(true);
            }
            img_view.setAccessibilityLabel(Some(&NSString::from_str(&preview.alt_text)));
            container.addSubview(&img_view);
            rendered_native = true;
        }
    }

    if !rendered_native {
        let compact = box_height <= 120.0;
        let icon_size = if compact { 24.0 } else { 36.0 };
        let icon_y = if compact {
            box_y + box_height - icon_size - 14.0
        } else {
            box_y + box_height / 2.0 + 4.0
        };
        let title_y = if compact {
            box_y + 34.0
        } else {
            box_y + box_height / 2.0 - 22.0
        };
        let sub_y = if compact {
            box_y + 14.0
        } else {
            box_y + box_height / 2.0 - 42.0
        };
        let symbol = match syntax {
            MediaPreviewSyntax::VideoPlaceholder => "film",
            MediaPreviewSyntax::CandidateLocalImage(_)
            | MediaPreviewSyntax::FallbackPlaceholder => "photo",
        };
        if let Some(icon_img) = NSImage::imageWithSystemSymbolName_accessibilityDescription(
            &NSString::from_str(symbol),
            Some(&NSString::from_str(&preview.alt_text)),
        ) {
            let icon_view = NSImageView::initWithFrame(
                NSImageView::alloc(mtm),
                NSRect::new(
                    NSPoint::new(x + (width - icon_size) / 2.0, icon_y),
                    NSSize::new(icon_size, icon_size),
                ),
            );
            icon_view.setImage(Some(&icon_img));
            icon_view.setImageScaling(NSImageScaling::ScaleProportionallyUpOrDown);
            icon_view.setContentTintColor(Some(&color(theme.text_muted)));
            container.addSubview(&icon_view);
        }
        let title_text = if preview.alt_text.trim().is_empty() {
            "媒体预览"
        } else {
            preview.alt_text.as_str()
        };
        let placeholder_title = label(
            title_text,
            NSRect::new(
                NSPoint::new(x + 16.0, title_y),
                NSSize::new((width - 32.0).max(40.0), 18.0),
            ),
            12.5,
            theme.text,
            "媒体预览标题",
            mtm,
        );
        placeholder_title.setAlignment(NSTextAlignment::Center);
        container.addSubview(&placeholder_title);

        let sub_text = preview
            .common
            .description
            .as_deref()
            .filter(|desc| !desc.trim().is_empty())
            .unwrap_or(preview.mime_type.as_str());
        let placeholder_sub = label(
            sub_text,
            NSRect::new(
                NSPoint::new(x + 16.0, sub_y),
                NSSize::new((width - 32.0).max(40.0), 16.0),
            ),
            11.0,
            theme.text_muted,
            "媒体预览说明",
            mtm,
        );
        placeholder_sub.setAlignment(NSTextAlignment::Center);
        container.addSubview(&placeholder_sub);
    }

    let caption_y = box_y - 20.0;
    let meta = build_media_caption(preview);
    container.addSubview(&label(
        &meta,
        NSRect::new(NSPoint::new(x, caption_y), NSSize::new(width, 16.0)),
        11.0,
        theme.text_muted,
        "媒体元信息",
        mtm,
    ));
    caption_y - 8.0
}

fn build_media_caption(preview: &MediaPreview) -> String {
    let mut parts = Vec::with_capacity(3);
    if !preview.alt_text.trim().is_empty() {
        parts.push(preview.alt_text.trim().to_owned());
    }
    if let Some(description) = preview
        .common
        .description
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        && parts.first().map(String::as_str) != Some(description)
    {
        parts.push(description.to_owned());
    }
    if preview.width > 0 && preview.height > 0 {
        parts.push(format!(
            "{}×{} · {}",
            preview.width, preview.height, preview.mime_type
        ));
    } else if !preview.mime_type.trim().is_empty() {
        parts.push(preview.mime_type.trim().to_owned());
    }
    parts.join(" · ")
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn render_auxiliary_components(
    container: &NSView,
    components: &[&Component],
    auxiliary_buttons: &[&Button],
    theme: PlainSurfaceTheme,
    registry: &mut ButtonTargetRegistry,
    target: Option<&AnyObject>,
    mtm: MainThreadMarker,
    show_metric_primary: bool,
    top: f64,
    min_y: f64,
) {
    let mut entries = Vec::new();
    for component in components {
        if let Some(entry) = format_auxiliary_entry(component, show_metric_primary) {
            entries.push(entry);
        }
    }
    let full_width = PanelLayout::plain_surface().right_width() - 48.0;
    let mut cursor_y = top;
    let mut pending_col: usize = 0;
    let mut last_row_y: Option<f64> = None;

    for (text, is_path) in &entries {
        let is_long_prose = !*is_path && (text.contains('\n') || text.chars().count() > 36);
        if is_long_prose {
            if pending_col != 0 {
                cursor_y -= 22.0;
                pending_col = 0;
            }
            let max_block_h = (cursor_y - min_y).min(58.0);
            if max_block_h < 18.0 {
                break;
            }
            // SAFETY: `NSFontWeightRegular` is a static AppKit font weight constant.
            let regular = unsafe { NSFontWeightRegular };
            let font = NSFont::systemFontOfSize_weight(11.5, regular);
            let field = multiline_label(
                text,
                NSRect::new(
                    NSPoint::new(24.0, cursor_y - max_block_h + 18.0),
                    NSSize::new(full_width, max_block_h),
                ),
                &font,
                theme.text_muted,
                "语义说明详情",
                3,
                mtm,
            );
            let fit = field.sizeThatFits(NSSize::new(full_width, max_block_h));
            let actual_h = fit.height.ceil().clamp(18.0, max_block_h);
            let field_y = cursor_y + 18.0 - actual_h;
            if field_y < min_y {
                break;
            }
            field.setFrame(NSRect::new(
                NSPoint::new(24.0, field_y),
                NSSize::new(full_width, actual_h),
            ));
            container.addSubview(&field);
            last_row_y = Some(field_y);
            cursor_y = field_y - 24.0;
            continue;
        }

        let x = 24.0 + 215.0 * pending_col as f64;
        let y = cursor_y;
        if y < min_y {
            break;
        }
        let field = if *is_path {
            path_label(
                text,
                NSRect::new(NSPoint::new(x, y), NSSize::new(205.0, 18.0)),
                11.0,
                theme.text_muted,
                "语义路径组件",
                mtm,
            )
        } else {
            label(
                text,
                NSRect::new(NSPoint::new(x, y), NSSize::new(205.0, 18.0)),
                11.0,
                theme.text_muted,
                "语义组件",
                mtm,
            )
        };
        container.addSubview(&field);
        last_row_y = Some(y);
        if pending_col == 0 {
            pending_col = 1;
        } else {
            pending_col = 0;
            cursor_y -= 22.0;
        }
    }

    if !auxiliary_buttons.is_empty() {
        let btn_h = 24.0;
        let btn_w = 100.0;
        let gap = 8.0;
        let max_cols = 4usize;
        let first_btn_y = match last_row_y {
            Some(row_y) => row_y - 14.0 - btn_h,
            None => top - btn_h,
        };
        if first_btn_y >= min_y {
            for (index, button) in auxiliary_buttons.iter().enumerate() {
                let col = index % max_cols;
                let row = index / max_cols;
                let x = 24.0 + (col as f64) * (btn_w + gap);
                let y = first_btn_y - (row as f64) * (btn_h + 8.0);
                if y < min_y {
                    break;
                }
                render_auxiliary_action_button(
                    container,
                    button,
                    NSRect::new(NSPoint::new(x, y), NSSize::new(btn_w, btn_h)),
                    theme,
                    registry,
                    target,
                    mtm,
                );
            }
        }
    }
}

pub(crate) fn render_footer(
    container: &NSView,
    snapshot: &UiStateSnapshot,
    held_modifiers: KeyModifiers,
    theme: PlainSurfaceTheme,
    mtm: MainThreadMarker,
) {
    let width = PanelLayout::plain_surface().width;
    let footer_bg = if theme.is_dark() {
        RgbColor::rgba(255, 255, 255, 0x07)
    } else {
        RgbColor::rgba(15, 23, 42, 0x05)
    };
    let bg_view = NSView::initWithFrame(
        NSView::alloc(mtm),
        NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(width, 34.0)),
    );
    style_view(&bg_view, footer_bg, footer_bg, 0.0, false);
    container.addSubview(&bg_view);

    let hairline = if theme.is_dark() {
        RgbColor::rgba(255, 255, 255, 0x20)
    } else {
        theme.divider
    };
    let line = NSView::initWithFrame(
        NSView::alloc(mtm),
        NSRect::new(NSPoint::new(0.0, 34.0), NSSize::new(width, 1.0)),
    );
    style_view(&line, hairline, hairline, 0.0, false);
    line.setAccessibilityLabel(Some(&NSString::from_str("底栏分隔线")));
    container.addSubview(&line);

    let dynamic_override = resolve_held_modifier_footer(held_modifiers, snapshot);
    let hint = dynamic_override.map(str::to_owned).unwrap_or_else(|| {
        snapshot
            .keyboard
            .hint
            .entries
            .iter()
            .map(|entry| format!("{} {}", entry.key, entry.label))
            .collect::<Vec<_>>()
            .join(" · ")
    });
    let hint_color = if dynamic_override.is_some() {
        theme.accent
    } else if theme.is_dark() {
        RgbColor::rgb(0xB8, 0xC1, 0xCE)
    } else {
        RgbColor::rgb(71, 85, 105)
    };
    container.addSubview(&label(
        &hint,
        NSRect::new(NSPoint::new(20.0, 9.0), NSSize::new(width - 40.0, 17.0)),
        11.0,
        hint_color,
        "键盘操作提示",
        mtm,
    ));
}

/// Measures the exact AppKit capsule width for a 11pt Medium `RiskBadge` label,
/// clamped to `[56pt, 140pt]` so labels such as `"纯计算 · 可直接复制"` never clip.
pub(crate) fn measure_badge_width(text: &str, mtm: MainThreadMarker) -> f64 {
    let field = NSTextField::labelWithString(&NSString::from_str(text.trim()), mtm);
    // SAFETY: `NSFontWeightMedium` is a static AppKit font weight constant.
    let weight = unsafe { NSFontWeightMedium };
    field.setFont(Some(&NSFont::systemFontOfSize_weight(11.0, weight)));
    let fit = field.sizeThatFits(NSSize::new(400.0, 20.0));
    let measured = fit.width.ceil() + RISK_BADGE_HORIZONTAL_PADDING;
    measured
        .max(compute_badge_width(text))
        .clamp(RISK_BADGE_MIN_WIDTH, RISK_BADGE_MAX_WIDTH)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn render_badge(
    container: &NSView,
    text: &str,
    level: RiskLevel,
    x: f64,
    y: f64,
    badge_width: f64,
    theme: PlainSurfaceTheme,
    mtm: MainThreadMarker,
) {
    let is_elevated = matches!(level, RiskLevel::High | RiskLevel::Critical);
    let (fill, border, text_color) = if is_elevated {
        let border = RgbColor::rgba(
            theme.risk.red,
            theme.risk.green,
            theme.risk.blue,
            if theme.is_dark() { 0x52 } else { 0x38 },
        );
        (theme.risk_surface, border, theme.risk)
    } else {
        (theme.selected, theme.border, theme.text_muted)
    };
    let badge = NSView::initWithFrame(
        NSView::alloc(mtm),
        NSRect::new(NSPoint::new(x, y), NSSize::new(badge_width, 23.0)),
    );
    style_view(&badge, fill, border, 9.0, false);
    badge.setAccessibilityLabel(Some(&NSString::from_str("动作风险标签")));
    container.addSubview(&badge);
    // SAFETY: `NSFontWeightMedium` is a static AppKit font weight constant.
    let weight = unsafe { NSFontWeightMedium };
    let label_view = label_styled(
        text,
        NSRect::new(
            NSPoint::new(x + 8.0, y + 3.0),
            NSSize::new((badge_width - 16.0).max(24.0), 17.0),
        ),
        11.0,
        weight,
        text_color,
        "风险语义色胶囊",
        NSLineBreakMode::ByTruncatingTail,
        mtm,
    );
    label_view.setAlignment(NSTextAlignment::Center);
    container.addSubview(&label_view);
}

pub(crate) fn render_resource(
    container: &NSView,
    resource: &Resource,
    x: f64,
    y: f64,
    width: f64,
    theme: PlainSurfaceTheme,
    mtm: MainThreadMarker,
) {
    let symbol = if resource.kind.contains("clipboard") {
        "doc.on.clipboard"
    } else if resource.kind.contains("directory") {
        "folder"
    } else {
        "doc.text"
    };
    if let Some(image) = NSImage::imageWithSystemSymbolName_accessibilityDescription(
        &NSString::from_str(symbol),
        Some(&NSString::from_str("资源图标")),
    ) {
        let icon = NSImageView::initWithFrame(
            NSImageView::alloc(mtm),
            NSRect::new(NSPoint::new(x, y + 1.0), NSSize::new(14.0, 14.0)),
        );
        icon.setImage(Some(&image));
        icon.setImageScaling(NSImageScaling::ScaleProportionallyUpOrDown);
        icon.setContentTintColor(Some(&color(theme.text_muted)));
        icon.setAccessibilityLabel(Some(&NSString::from_str(&resource.name)));
        container.addSubview(&icon);
    }
    let path = if resource.scope.is_empty() {
        resource.name.clone()
    } else {
        format!("{} · {}", resource.scope, resource.name)
    };
    let value = path_label(
        &path,
        NSRect::new(NSPoint::new(x + 22.0, y), NSSize::new(width - 22.0, 18.0)),
        11.5,
        theme.text_muted,
        "受影响资源",
        mtm,
    );
    value.setFont(Some(&NSFont::monospacedSystemFontOfSize_weight(11.5, 0.0)));
    container.addSubview(&value);
}

pub(crate) fn native_button(
    text: &str,
    frame: NSRect,
    tag: isize,
    _kind: ButtonKind,
    focused: bool,
    target: Option<&AnyObject>,
    mtm: MainThreadMarker,
) -> Retained<NSButton> {
    let button = NSButton::initWithFrame(NSButton::alloc(mtm), frame);
    button.setTitle(&NSString::from_str(text));
    button.setButtonType(NSButtonType::MomentaryPushIn);
    button.setBordered(true);
    button.setAlignment(NSTextAlignment::Center);
    button.setFont(Some(&NSFont::systemFontOfSize(13.0)));
    button.setTag(tag);
    button.setAccessibilityLabel(Some(&NSString::from_str(text)));
    if focused {
        button.setKeyEquivalent(&NSString::from_str("\r"));
    }
    unsafe {
        button.setAction(Some(sel!(buttonPressed:)));
        button.setTarget(target);
    }
    button
}

pub(crate) type SearchChrome = (
    Retained<NSView>,
    Retained<NSTextField>,
    Retained<NSTextField>,
    Option<Retained<NSImageView>>,
    Retained<NSView>,
);

/// Styles the DualPane rounded search slot background with a restrained
/// neutral hairline border matching `CompactBar` / `CompactList` (eliminating
/// saturated system-blue focus rings across all three presentation modes).
pub(crate) fn style_search_bg(view: &NSView, theme: PlainSurfaceTheme, focused: bool) {
    view.setWantsLayer(true);
    if let Some(layer) = view.layer() {
        layer.setBackgroundColor(Some(&color(theme.surface_subtle).CGColor()));
        layer.setCornerRadius(10.0);
        let border = if focused {
            if theme.is_dark() {
                RgbColor::rgba(255, 255, 255, 0x22)
            } else {
                RgbColor::rgba(15, 23, 42, 0x1C)
            }
        } else {
            theme.border
        };
        layer.setBorderWidth(1.0);
        layer.setBorderColor(Some(&color(border).CGColor()));
    }
}

pub(crate) fn render_search_static(
    content: &NSView,
    snapshot: &UiStateSnapshot,
    theme: PlainSurfaceTheme,
    layout: PanelLayout,
    mtm: MainThreadMarker,
) -> SearchChrome {
    let background = NSView::initWithFrame(
        NSView::alloc(mtm),
        NSRect::new(
            NSPoint::new(16.0, layout.height - 54.0),
            NSSize::new(layout.left_width - 32.0, 38.0),
        ),
    );
    style_search_bg(&background, theme, false);
    background.setAccessibilityLabel(Some(&NSString::from_str("搜索框背景")));
    content.addSubview(&background);
    let search = NSTextField::initWithFrame(
        NSTextField::alloc(mtm),
        NSRect::new(
            NSPoint::new(42.0, layout.height - 46.0),
            NSSize::new(layout.left_width - 88.0, 22.0),
        ),
    );
    let placeholder =
        find_search_placeholder(&snapshot.root).unwrap_or("搜索应用、文件、命令或工作流");
    search.setPlaceholderString(Some(&NSString::from_str(placeholder)));
    search.setStringValue(&NSString::from_str(search_query(snapshot)));
    // SAFETY: `NSFontWeightRegular` is a static AppKit font weight constant.
    let search_weight = unsafe { NSFontWeightRegular };
    search.setFont(Some(&NSFont::systemFontOfSize_weight(14.0, search_weight)));
    search.setTextColor(Some(&color(theme.text)));
    search.setFocusRingType(NSFocusRingType::None);
    search.setDrawsBackground(false);
    search.setBezeled(false);
    search.setBordered(false);
    search.setEditable(true);
    search.setSelectable(true);
    search.setUsesSingleLineMode(true);
    search.setAccessibilityLabel(Some(&NSString::from_str(placeholder)));
    search.setAccessibilityHelp(Some(&NSString::from_str(
        "原生输入框，支持 macOS 中文输入法",
    )));
    content.addSubview(&search);
    let hint = label(
        "⌘K",
        NSRect::new(
            NSPoint::new(layout.left_width - 44.0, layout.height - 44.0),
            NSSize::new(26.0, 18.0),
        ),
        11.0,
        theme.text_muted,
        "搜索快捷键",
        mtm,
    );
    hint.setAlignment(NSTextAlignment::Center);
    hint.setHidden(!search_query(snapshot).is_empty());
    content.addSubview(&hint);
    let search_icon = NSImage::imageWithSystemSymbolName_accessibilityDescription(
        &NSString::from_str("magnifyingglass"),
        Some(&NSString::from_str("搜索图标")),
    )
    .map(|image| {
        let view = NSImageView::initWithFrame(
            NSImageView::alloc(mtm),
            NSRect::new(
                NSPoint::new(22.0, layout.height - 43.0),
                NSSize::new(16.0, 16.0),
            ),
        );
        view.setImage(Some(&image));
        view.setImageScaling(NSImageScaling::ScaleProportionallyUpOrDown);
        view.setContentTintColor(Some(&color(theme.text_muted)));
        view.setAccessibilityLabel(Some(&NSString::from_str("搜索图标")));
        content.addSubview(&view);
        view
    });
    let divider = NSView::initWithFrame(
        NSView::alloc(mtm),
        NSRect::new(
            NSPoint::new(layout.left_width, 0.0),
            NSSize::new(1.0, layout.height),
        ),
    );
    style_view(&divider, theme.divider, theme.divider, 0.0, false);
    divider.setAccessibilityLabel(Some(&NSString::from_str("左栏与右栏分隔线")));
    content.addSubview(&divider);
    (background, search, hint, search_icon, divider)
}

pub(crate) fn transparent_button(
    frame: NSRect,
    tag: isize,
    mtm: MainThreadMarker,
) -> Retained<NSButton> {
    let button = NSButton::initWithFrame(NSButton::alloc(mtm), frame);
    button.setTitle(&NSString::from_str(""));
    button.setBordered(false);
    button.setTransparent(true);
    button.setRefusesFirstResponder(true);
    button.setTag(tag);
    button.setAccessibilityLabel(Some(&NSString::from_str("选择工作流")));
    unsafe {
        button.setAction(Some(sel!(buttonPressed:)));
    }
    button
}

pub(crate) fn transparent_container(
    content: &NSView,
    frame: NSRect,
    mtm: MainThreadMarker,
    accessibility: &str,
) -> Retained<NSView> {
    let view = NSView::initWithFrame(NSView::alloc(mtm), frame);
    view.setAccessibilityLabel(Some(&NSString::from_str(accessibility)));
    content.addSubview(&view);
    view
}

pub(crate) fn clear_container(container: &NSView) {
    while let Some(view) = container.subviews().lastObject() {
        view.removeFromSuperview();
    }
}

/// Returns the visible frame of the display containing the current mouse
/// cursor (falling back to the primary display if available).
pub(crate) fn cursor_visible_screen_rect(mtm: MainThreadMarker) -> Option<ScreenRect> {
    let cursor = NSEvent::mouseLocation();
    let screens = NSScreen::screens(mtm);
    let mut frames = Vec::with_capacity(screens.count());
    let mut visible_frames = Vec::with_capacity(screens.count());
    for screen in screens {
        let frame = screen.frame();
        let visible = screen.visibleFrame();
        frames.push(ScreenRect::new(
            frame.origin.x,
            frame.origin.y,
            frame.size.width,
            frame.size.height,
        ));
        visible_frames.push(ScreenRect::new(
            visible.origin.x,
            visible.origin.y,
            visible.size.width,
            visible.size.height,
        ));
    }
    select_screen_for_cursor(&frames, ScreenPoint::new(cursor.x, cursor.y))
        .and_then(|index| visible_frames.get(index).copied())
}

/// Positions the launcher on the display containing the current mouse cursor
/// at the Alfred 6 horizontal-center, upper-middle-third golden origin.
#[allow(dead_code)]
pub(crate) fn position_panel_on_cursor_screen(
    panel: &NSWindow,
    layout: PanelLayout,
    mtm: MainThreadMarker,
) {
    if let Some(visible) = cursor_visible_screen_rect(mtm) {
        let origin = panel_origin_for_screen(visible, layout);
        panel.setFrameOrigin(NSPoint::new(origin.x, origin.y));
        return;
    }
    panel.center();
}

/// Writes plain UTF-8 text to the macOS general pasteboard (`⌘C`) and records
/// the resulting `changeCount` so the live clipboard monitor ignores our echo.
pub(crate) fn write_string_to_pasteboard(text: &str) -> bool {
    let pasteboard = NSPasteboard::generalPasteboard();
    pasteboard.clearContents();
    // SAFETY: `NSPasteboardTypeString` is a static AppKit pasteboard type constant.
    let string_type = unsafe { NSPasteboardTypeString };
    let wrote = pasteboard.setString_forType(&NSString::from_str(text), string_type);
    if wrote {
        crate::clipboard_monitor::record_internal_change_count(pasteboard.changeCount());
    }
    wrote
}

/// Creates a restrained monochrome macOS `NSStatusBar` item and menu for
/// resident launcher mode.
pub(crate) fn build_status_bar_item(
    mtm: MainThreadMarker,
    hotkey_display: &str,
    target: &StatusMenuTarget,
) -> Retained<NSStatusItem> {
    let status_bar = NSStatusBar::systemStatusBar();
    let item = status_bar.statusItemWithLength(NSVariableStatusItemLength);
    if let Some(button) = item.button(mtm) {
        let symbol = NSImage::imageWithSystemSymbolName_accessibilityDescription(
            &NSString::from_str("bolt.horizontal.fill"),
            Some(&NSString::from_str("Sparkflow")),
        )
        .or_else(|| {
            NSImage::imageWithSystemSymbolName_accessibilityDescription(
                &NSString::from_str("magnifyingglass"),
                Some(&NSString::from_str("Sparkflow")),
            )
        });
        if let Some(image) = symbol {
            image.setTemplate(true);
            button.setImage(Some(&image));
        } else {
            button.setTitle(&NSString::from_str("SF"));
        }
        button.setAccessibilityLabel(Some(&NSString::from_str("Sparkflow 菜单栏图标")));
    }

    let menu = NSMenu::initWithTitle(NSMenu::alloc(mtm), &NSString::from_str("Sparkflow"));
    let target_obj: &AnyObject = target.as_ref();

    let toggle_title = format!("显示 Sparkflow ({hotkey_display})");
    let show_item = unsafe {
        NSMenuItem::initWithTitle_action_keyEquivalent(
            NSMenuItem::alloc(mtm),
            &NSString::from_str(&toggle_title),
            Some(sel!(togglePanel:)),
            &NSString::from_str(""),
        )
    };
    unsafe { show_item.setTarget(Some(target_obj)) };
    menu.addItem(&show_item);

    let studio_item = unsafe {
        NSMenuItem::initWithTitle_action_keyEquivalent(
            NSMenuItem::alloc(mtm),
            &NSString::from_str("打开 Sparkflow Studio"),
            Some(sel!(openStudio:)),
            &NSString::from_str(""),
        )
    };
    unsafe { studio_item.setTarget(Some(target_obj)) };
    menu.addItem(&studio_item);

    menu.addItem(&NSMenuItem::separatorItem(mtm));

    let quit_item = unsafe {
        NSMenuItem::initWithTitle_action_keyEquivalent(
            NSMenuItem::alloc(mtm),
            &NSString::from_str("退出 Sparkflow"),
            Some(sel!(quitApp:)),
            &NSString::from_str("q"),
        )
    };
    unsafe { quit_item.setTarget(Some(target_obj)) };
    menu.addItem(&quit_item);

    item.setMenu(Some(&menu));
    item
}

pub(crate) fn find_left_list(node: &SemanticNode) -> Option<&sparkflow_ui_protocol::List> {
    if let Some(results) = find_list_by_id(node, "results") {
        return Some(results);
    }
    if let Component::List(list) = &node.component
        && list.common.id != "buttons"
    {
        return Some(list);
    }
    node.children.iter().find_map(find_left_list)
}

fn find_list_by_id<'a>(
    node: &'a SemanticNode,
    id: &str,
) -> Option<&'a sparkflow_ui_protocol::List> {
    if let Component::List(list) = &node.component
        && list.common.id == id
    {
        return Some(list);
    }
    node.children
        .iter()
        .find_map(|child| find_list_by_id(child, id))
}

pub(crate) fn all_components(node: &SemanticNode) -> Vec<&Component> {
    let mut components = Vec::new();
    collect_all(node, &mut components);
    components
}

fn collect_all<'a>(node: &'a SemanticNode, components: &mut Vec<&'a Component>) {
    components.push(&node.component);
    for child in &node.children {
        collect_all(child, components);
    }
}

pub(crate) fn collect_components<'a, T>(
    node: &'a SemanticNode,
    map: fn(&'a Component) -> Option<&'a T>,
) -> Vec<&'a T> {
    let mut found = Vec::new();
    collect_mapped(node, map, &mut found);
    found
}

fn collect_mapped<'a, T>(
    node: &'a SemanticNode,
    map: fn(&'a Component) -> Option<&'a T>,
    found: &mut Vec<&'a T>,
) {
    if let Some(value) = map(&node.component) {
        found.push(value);
    }
    for child in &node.children {
        collect_mapped(child, map, found);
    }
}

pub(crate) fn first_status(node: &SemanticNode) -> Option<StatusState> {
    if let Component::StatusDot(status) = &node.component {
        return Some(status.state);
    }
    node.children.iter().find_map(first_status)
}

pub(crate) fn status_color(state: StatusState, theme: PlainSurfaceTheme) -> RgbColor {
    match state {
        StatusState::Pending | StatusState::Error => theme.risk,
        StatusState::Running | StatusState::Unread => theme.accent,
        StatusState::Success => theme.success,
        StatusState::Idle => theme.text_muted,
    }
}

pub(crate) fn search_query(snapshot: &UiStateSnapshot) -> &str {
    if !snapshot.keyboard.search_query.is_empty() {
        return &snapshot.keyboard.search_query;
    }
    find_search(&snapshot.root).unwrap_or("")
}

pub(crate) fn find_search(node: &SemanticNode) -> Option<&str> {
    if let Component::SearchField(search) = &node.component {
        return Some(search.query.as_str());
    }
    node.children.iter().find_map(find_search)
}

pub(crate) fn find_search_placeholder(node: &SemanticNode) -> Option<&str> {
    if let Component::SearchField(search) = &node.component
        && !search.placeholder.trim().is_empty()
    {
        return Some(search.placeholder.as_str());
    }
    node.children.iter().find_map(find_search_placeholder)
}

pub(crate) fn label(
    text: &str,
    frame: NSRect,
    size: f64,
    text_color: RgbColor,
    accessibility: &str,
    mtm: MainThreadMarker,
) -> Retained<NSTextField> {
    label_with_line_break(
        text,
        frame,
        size,
        text_color,
        accessibility,
        NSLineBreakMode::ByTruncatingTail,
        mtm,
    )
}

pub(crate) fn path_label(
    text: &str,
    frame: NSRect,
    size: f64,
    text_color: RgbColor,
    accessibility: &str,
    mtm: MainThreadMarker,
) -> Retained<NSTextField> {
    label_with_line_break(
        text,
        frame,
        size,
        text_color,
        accessibility,
        NSLineBreakMode::ByTruncatingMiddle,
        mtm,
    )
}

pub(crate) fn label_with_line_break(
    text: &str,
    frame: NSRect,
    size: f64,
    text_color: RgbColor,
    accessibility: &str,
    line_break: NSLineBreakMode,
    mtm: MainThreadMarker,
) -> Retained<NSTextField> {
    // SAFETY: `NSFontWeightRegular` is a static AppKit font weight constant.
    let weight = unsafe { NSFontWeightRegular };
    label_styled(
        text,
        frame,
        size,
        weight,
        text_color,
        accessibility,
        line_break,
        mtm,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn label_styled(
    text: &str,
    frame: NSRect,
    size: f64,
    weight: NSFontWeight,
    text_color: RgbColor,
    accessibility: &str,
    line_break: NSLineBreakMode,
    mtm: MainThreadMarker,
) -> Retained<NSTextField> {
    let view = NSTextField::labelWithString(&NSString::from_str(text), mtm);
    view.setFrame(frame);
    view.setFont(Some(&NSFont::systemFontOfSize_weight(size, weight)));
    view.setTextColor(Some(&color(text_color)));
    view.setUsesSingleLineMode(true);
    view.setMaximumNumberOfLines(1);
    view.setLineBreakMode(line_break);
    view.setAccessibilityLabel(Some(&NSString::from_str(accessibility)));
    view
}

/// Builds a multi-line word-wrapping `NSTextField` with trailing ellipsis on
/// the last visible line (used for dictionary definitions, clipboard/snippet
/// text previews, and long detail summaries).
#[allow(clippy::too_many_arguments)]
pub(crate) fn multiline_label(
    text: &str,
    frame: NSRect,
    font: &NSFont,
    text_color: RgbColor,
    accessibility: &str,
    max_lines: usize,
    mtm: MainThreadMarker,
) -> Retained<NSTextField> {
    let view = NSTextField::wrappingLabelWithString(&NSString::from_str(text), mtm);
    view.setFrame(frame);
    view.setFont(Some(font));
    view.setTextColor(Some(&color(text_color)));
    view.setUsesSingleLineMode(false);
    view.setMaximumNumberOfLines(max_lines.max(1) as isize);
    view.setLineBreakMode(NSLineBreakMode::ByWordWrapping);
    if let Some(cell) = view.cell() {
        cell.setTruncatesLastVisibleLine(true);
    }
    view.setAccessibilityLabel(Some(&NSString::from_str(accessibility)));
    view
}

pub(crate) fn style_view(
    view: &NSView,
    fill: RgbColor,
    border: RgbColor,
    radius: f64,
    shadow: bool,
) {
    view.setWantsLayer(true);
    if let Some(layer) = view.layer() {
        layer.setBackgroundColor(Some(&color(fill).CGColor()));
        layer.setCornerRadius(radius);
        layer.setBorderWidth(if radius > 0.0 { 1.0 } else { 0.0 });
        layer.setBorderColor(Some(&color(border).CGColor()));
        if shadow {
            layer.setShadowOpacity(0.12);
            layer.setShadowRadius(18.0);
            layer.setShadowOffset(NSSize::new(0.0, -6.0));
        }
    }
}

pub(crate) fn color(value: RgbColor) -> Retained<NSColor> {
    NSColor::colorWithSRGBRed_green_blue_alpha(
        f64::from(value.red) / 255.0,
        f64::from(value.green) / 255.0,
        f64::from(value.blue) / 255.0,
        f64::from(value.alpha) / 255.0,
    )
}

pub(crate) fn export_png(view: &NSView, path: &Path) -> Result<usize, String> {
    let rect = view.bounds();
    let bitmap = view
        .bitmapImageRepForCachingDisplayInRect(rect)
        .ok_or_else(|| "bitmap allocation failed".to_owned())?;
    view.cacheDisplayInRect_toBitmapImageRep(rect, &bitmap);
    let properties = objc2_foundation::NSDictionary::<
        objc2_app_kit::NSBitmapImageRepPropertyKey,
        AnyObject,
    >::new();
    let data: Retained<NSData> = unsafe {
        bitmap
            .representationUsingType_properties(
                objc2_app_kit::NSBitmapImageFileType::PNG,
                &properties,
            )
            .ok_or_else(|| "PNG encoding failed".to_owned())?
    };
    let target = NSString::from_str(&path.to_string_lossy());
    if !data.writeToFile_atomically(&target, true) {
        return Err(format!("could not write screenshot to {}", path.display()));
    }
    Ok(data.length())
}
