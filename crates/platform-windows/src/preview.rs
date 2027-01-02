//! Structured filter-chip bar layout and safe right-pane `MediaPreview`
//! validation + graceful missing-file fallback planning.

use std::sync::Arc;

use crate::contrast::{Color, SurfaceContrastTokens};
use crate::layout::{LayoutGeometry, PixelRect};
use crate::media_cache::MediaLookup;
use crate::media_decode::DecodedBitmap;
use serde::{Deserialize, Serialize};
use sparkflow_ui_protocol::{
    Chip, ChipTone, Component, MediaPreview, SemanticNode, UiStateSnapshot,
};

/// Structured layout and WCAG AA color plan for a single filter chip pill.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChipPlan {
    pub id: String,
    pub text: String,
    pub tone: ChipTone,
    pub active: bool,
    pub removable: bool,
    pub rect: PixelRect,
    pub background: Color,
    pub text_color: Color,
}

/// Result of laying out all `Component::Chip` nodes in the left filter bar and
/// shifting the result list down to prevent any visual overlap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ChipBarLayout {
    pub bar_rect: Option<PixelRect>,
    pub chips: Vec<ChipPlan>,
    pub shifted_rows: Vec<PixelRect>,
}

/// Resolution status for a right-pane `MediaPreview` element.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaPreviewStatus {
    /// Decoded bitmap is ready in memory from the off-UI-thread media cache.
    Ready,
    /// Validated local filesystem image currently queued or decoding off-thread.
    Loading,
    /// Built-in `asset:` media identifier.
    Asset,
    /// Validated inline `data:image/*` payload.
    InlineData,
    /// Safe local filesystem path whose backing file is missing or failed decode.
    MissingFile,
    /// Unsafe, malformed, or out-of-policy media source rejected fail-closed.
    Rejected,
}

/// Reason a `MediaPreview` source failed fail-closed safety validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaPreviewRejection {
    EmptySource,
    ControlCharacter,
    UnsupportedScheme,
    UnsupportedMimeType,
    InvalidDimensions,
    PixelLimitExceeded,
    PathTraversal,
    UncOrDevicePath,
    AlternateDataStream,
    RelativePath,
}

/// Validated media source classification produced before any filesystem check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidatedMediaSource {
    Asset(String),
    InlineData { mime_type: String },
    LocalFile { path: String },
}

/// Structured right-pane `MediaPreview` geometry, metadata, and fallback state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaPreviewPlan {
    pub id: String,
    pub source: String,
    pub resolved_path: Option<String>,
    pub alt_text: String,
    pub mime_type: String,
    pub intrinsic_width: u32,
    pub intrinsic_height: u32,
    pub container_rect: PixelRect,
    pub image_rect: PixelRect,
    pub caption_rect: PixelRect,
    pub status: MediaPreviewStatus,
    pub rejection: Option<MediaPreviewRejection>,
    pub fallback_label: Option<String>,
}

/// Returns whether a chip tone represents an active/selected filter chip.
#[must_use]
pub const fn is_chip_active(tone: ChipTone) -> bool {
    !matches!(tone, ChipTone::Neutral)
}

/// Lays out all `Component::Chip` nodes into a horizontal filter bar beneath
/// the search box and shifts `layout.rows` downward so chips and list rows
/// never overlap.
pub(crate) fn layout_chip_bar(
    snapshot: &UiStateSnapshot,
    layout: &LayoutGeometry,
    tokens: &SurfaceContrastTokens,
) -> ChipBarLayout {
    let mut raw_chips = Vec::new();
    collect_chips(&snapshot.root, &mut raw_chips);
    if raw_chips.is_empty() {
        return ChipBarLayout {
            bar_rect: None,
            chips: Vec::new(),
            shifted_rows: layout.rows.clone(),
        };
    }

    let scale = |logical: i32| layout.dpi.logical_to_physical(logical);
    let left_bounds = layout.left_column.intersect(layout.window);
    let start_x = layout.search.box_rect.x;
    let bar_width = layout.search.box_rect.width.max(1);
    let max_x = start_x.saturating_add(bar_width);
    let start_y = layout.search.box_rect.bottom().saturating_add(scale(6));
    let chip_h = scale(24).max(1);
    let gap_x = scale(6);
    let gap_y = scale(6);
    let pad_x = scale(10);

    let mut cursor_x = start_x;
    let mut cursor_y = start_y;
    let mut max_bottom = start_y;
    let mut chips = Vec::with_capacity(raw_chips.len());

    for (node_id, chip) in raw_chips {
        let char_count = chip.text.chars().count().clamp(1, 24) as i32;
        let desired_w = scale(char_count * 7).saturating_add(pad_x * 2);
        let min_w = scale(42).min(bar_width);
        let chip_w = desired_w.clamp(min_w, bar_width);

        if cursor_x > start_x && cursor_x.saturating_add(chip_w) > max_x {
            cursor_x = start_x;
            cursor_y = cursor_y.saturating_add(chip_h.saturating_add(gap_y));
        }

        let rect = PixelRect::new(cursor_x, cursor_y, chip_w, chip_h).intersect(left_bounds);
        if !rect.is_empty() {
            max_bottom = max_bottom.max(rect.bottom());
        }
        let (background, text_color) = tokens.chip_colors(chip.tone);
        let id = if chip.common.id.trim().is_empty() {
            node_id.to_owned()
        } else {
            chip.common.id.clone()
        };
        chips.push(ChipPlan {
            id,
            text: chip.text.clone(),
            tone: chip.tone,
            active: is_chip_active(chip.tone),
            removable: chip.removable,
            rect,
            background,
            text_color,
        });
        cursor_x = cursor_x.saturating_add(chip_w.saturating_add(gap_x));
    }

    let bar_rect = PixelRect::new(
        start_x,
        start_y,
        bar_width,
        max_bottom.saturating_sub(start_y).max(0),
    )
    .intersect(left_bounds);

    let list_start_y = bar_rect.bottom().saturating_add(scale(6));
    let delta_y = layout
        .rows
        .first()
        .map_or(0, |first| list_start_y.saturating_sub(first.y).max(0));
    let min_visible_row_h = scale(16).max(1);
    let shifted_rows = layout
        .rows
        .iter()
        .filter_map(|row| {
            let shifted =
                PixelRect::new(row.x, row.y.saturating_add(delta_y), row.width, row.height)
                    .intersect(left_bounds);
            (shifted.height >= min_visible_row_h && shifted.width > 0).then_some(shifted)
        })
        .collect();

    ChipBarLayout {
        bar_rect: (!bar_rect.is_empty()).then_some(bar_rect),
        chips,
        shifted_rows,
    }
}

fn collect_chips<'a>(node: &'a SemanticNode, out: &mut Vec<(&'a str, &'a Chip)>) {
    if node.id == "sc-calendar" {
        return;
    }
    if let Component::Chip(chip) = &node.component {
        out.push((node.id.as_str(), chip));
    }
    for child in &node.children {
        collect_chips(child, out);
    }
}

/// Validates a `MediaPreview` source URI/path, MIME type, and pixel budget
/// fail-closed before any filesystem lookup.
pub fn validate_media_preview_source(
    source: &str,
    mime_type: &str,
    width: u32,
    height: u32,
    max_image_pixels: u64,
) -> Result<ValidatedMediaSource, MediaPreviewRejection> {
    if width == 0 || height == 0 {
        return Err(MediaPreviewRejection::InvalidDimensions);
    }
    let pixels = u64::from(width).saturating_mul(u64::from(height));
    if max_image_pixels > 0 && pixels > max_image_pixels {
        return Err(MediaPreviewRejection::PixelLimitExceeded);
    }
    if !is_allowed_image_mime(mime_type) {
        return Err(MediaPreviewRejection::UnsupportedMimeType);
    }

    let trimmed = source.trim();
    if trimmed.is_empty() {
        return Err(MediaPreviewRejection::EmptySource);
    }
    if trimmed.chars().any(char::is_control) {
        return Err(MediaPreviewRejection::ControlCharacter);
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("%00") || lower.contains("%0a") || lower.contains("%0d") {
        return Err(MediaPreviewRejection::ControlCharacter);
    }
    if lower.contains("%2e%2e") {
        return Err(MediaPreviewRejection::PathTraversal);
    }

    if let Some(asset_id) = strip_prefix_ignore_ascii_case(trimmed, "asset:") {
        if asset_id.is_empty()
            || asset_id.contains("..")
            || asset_id.contains('\\')
            || !asset_id.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'/')
            })
        {
            return Err(MediaPreviewRejection::PathTraversal);
        }
        return Ok(ValidatedMediaSource::Asset(asset_id.to_owned()));
    }

    if strip_prefix_ignore_ascii_case(trimmed, "data:").is_some() {
        let valid_inline = [
            "data:image/png;",
            "data:image/jpeg;",
            "data:image/gif;",
            "data:image/webp;",
        ]
        .iter()
        .any(|prefix| lower.starts_with(prefix));
        if !valid_inline {
            return Err(MediaPreviewRejection::UnsupportedMimeType);
        }
        return Ok(ValidatedMediaSource::InlineData {
            mime_type: mime_type.to_owned(),
        });
    }

    if let Some(rest) = strip_prefix_ignore_ascii_case(trimmed, "file:") {
        let Some(after_slashes) = rest.strip_prefix("//") else {
            return Err(MediaPreviewRejection::RelativePath);
        };
        let path_part =
            if let Some(local) = strip_prefix_ignore_ascii_case(after_slashes, "localhost/") {
                format!("/{local}")
            } else if after_slashes.starts_with('/') {
                after_slashes.to_owned()
            } else {
                return Err(MediaPreviewRejection::UncOrDevicePath);
            };

        // `file:///C:/Users/Alice/shot.png` -> `C:/Users/Alice/shot.png`
        let candidate = if path_part.len() >= 4
            && path_part.as_bytes()[0] == b'/'
            && path_part.as_bytes()[1].is_ascii_alphabetic()
            && path_part.as_bytes()[2] == b':'
            && matches!(path_part.as_bytes()[3], b'/' | b'\\')
        {
            &path_part[1..]
        } else {
            path_part.as_str()
        };
        let safe_path = validate_local_media_path(candidate)?;
        return Ok(ValidatedMediaSource::LocalFile { path: safe_path });
    }

    if looks_like_uri_scheme(trimmed) {
        return Err(MediaPreviewRejection::UnsupportedScheme);
    }

    let safe_path = validate_local_media_path(trimmed)?;
    Ok(ValidatedMediaSource::LocalFile { path: safe_path })
}

/// Computes an aspect-ratio-preserving destination rectangle centered inside
/// `bounds` without floating-point edge cases or overflow.
#[must_use]
pub fn fit_media_rect(bounds: PixelRect, intrinsic_width: u32, intrinsic_height: u32) -> PixelRect {
    if bounds.is_empty() || intrinsic_width == 0 || intrinsic_height == 0 {
        return PixelRect::new(bounds.x, bounds.y, 0, 0);
    }
    let bw = u64::try_from(bounds.width).unwrap_or(0);
    let bh = u64::try_from(bounds.height).unwrap_or(0);
    let iw = u64::from(intrinsic_width);
    let ih = u64::from(intrinsic_height);

    let (fit_w, fit_h) = if iw.saturating_mul(bh) >= ih.saturating_mul(bw) {
        let w = bw;
        let h = (bw.saturating_mul(ih) / iw).max(1).min(bh);
        (w, h)
    } else {
        let h = bh;
        let w = (bh.saturating_mul(iw) / ih).max(1).min(bw);
        (w, h)
    };

    let fit_w = i32::try_from(fit_w).unwrap_or(bounds.width);
    let fit_h = i32::try_from(fit_h).unwrap_or(bounds.height);
    let offset_x = (bounds.width - fit_w) / 2;
    let offset_y = (bounds.height - fit_h) / 2;
    PixelRect::new(
        bounds.x.saturating_add(offset_x),
        bounds.y.saturating_add(offset_y),
        fit_w,
        fit_h,
    )
    .intersect(bounds)
}

/// Resolves a right-pane `MediaPreview` into its structured [`MediaPreviewPlan`]
/// and optional decoded BGRA bitmap using strictly non-blocking in-memory
/// lookups (ZERO filesystem I/O on the UI thread).
pub(crate) fn plan_media_preview(
    node_id: &str,
    preview: &MediaPreview,
    container_rect: PixelRect,
    caption_height: i32,
    padding: i32,
    max_image_pixels: u64,
    media_lookup: &mut dyn FnMut(&str) -> MediaLookup,
) -> (MediaPreviewPlan, Option<Arc<DecodedBitmap>>) {
    let caption_h = caption_height.clamp(0, container_rect.height);
    let caption_rect = PixelRect::new(
        container_rect.x.saturating_add(padding),
        container_rect.bottom().saturating_sub(caption_h),
        container_rect.width.saturating_sub(padding * 2).max(0),
        caption_h,
    )
    .intersect(container_rect);

    let image_area = PixelRect::new(
        container_rect.x.saturating_add(padding),
        container_rect.y.saturating_add(padding),
        container_rect.width.saturating_sub(padding * 2).max(0),
        container_rect
            .height
            .saturating_sub(caption_h.saturating_add(padding * 2))
            .max(0),
    )
    .intersect(container_rect);

    let mut image_rect = fit_media_rect(image_area, preview.width, preview.height);
    let id = if preview.common.id.trim().is_empty() {
        node_id.to_owned()
    } else {
        preview.common.id.clone()
    };
    let display_alt = if preview.alt_text.trim().is_empty() {
        "媒体预览"
    } else {
        preview.alt_text.trim()
    };

    let (status, resolved_path, rejection, fallback_label, decoded_bitmap) =
        match validate_media_preview_source(
            &preview.source,
            &preview.mime_type,
            preview.width,
            preview.height,
            max_image_pixels,
        ) {
            Ok(ValidatedMediaSource::Asset(asset_name)) => (
                MediaPreviewStatus::Asset,
                Some(format!("asset:{asset_name}")),
                None,
                None,
                None,
            ),
            Ok(ValidatedMediaSource::InlineData { .. }) => {
                (MediaPreviewStatus::InlineData, None, None, None, None)
            }
            Ok(ValidatedMediaSource::LocalFile { path }) => match media_lookup(&path) {
                MediaLookup::Ready(bitmap) => {
                    image_rect = fit_media_rect(image_area, bitmap.width, bitmap.height);
                    (
                        MediaPreviewStatus::Ready,
                        Some(path),
                        None,
                        None,
                        Some(bitmap),
                    )
                }
                MediaLookup::Loading => (MediaPreviewStatus::Loading, Some(path), None, None, None),
                MediaLookup::Failed => (
                    MediaPreviewStatus::MissingFile,
                    Some(path),
                    None,
                    Some(format!("{display_alt}（预览文件不可用）")),
                    None,
                ),
            },
            Err(reason) => (
                MediaPreviewStatus::Rejected,
                None,
                Some(reason),
                Some(format!("{display_alt}（不安全预览路径已拦截）")),
                None,
            ),
        };

    (
        MediaPreviewPlan {
            id,
            source: preview.source.clone(),
            resolved_path,
            alt_text: preview.alt_text.clone(),
            mime_type: preview.mime_type.clone(),
            intrinsic_width: preview.width,
            intrinsic_height: preview.height,
            container_rect,
            image_rect,
            caption_rect,
            status,
            rejection,
            fallback_label,
        },
        decoded_bitmap,
    )
}

pub(crate) fn validate_local_media_path(input: &str) -> Result<String, MediaPreviewRejection> {
    #[cfg(windows)]
    {
        validate_local_media_path_with_mode(input, true)
    }
    #[cfg(not(windows))]
    {
        validate_local_media_path_with_mode(input, false)
    }
}

pub(crate) fn validate_local_media_path_with_mode(
    input: &str,
    windows_rules: bool,
) -> Result<String, MediaPreviewRejection> {
    if input.is_empty() {
        return Err(MediaPreviewRejection::EmptySource);
    }
    if input.chars().any(char::is_control) {
        return Err(MediaPreviewRejection::ControlCharacter);
    }
    if input.starts_with("\\\\") || input.starts_with("//") {
        return Err(MediaPreviewRejection::UncOrDevicePath);
    }
    let bytes = input.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
    {
        if input[2..].contains(':') {
            return Err(MediaPreviewRejection::AlternateDataStream);
        }
        let normalized = input.replace('/', "\\");
        for segment in normalized[3..].split('\\') {
            if segment == ".." {
                return Err(MediaPreviewRejection::PathTraversal);
            }
            if is_reserved_windows_device_name(segment) {
                return Err(MediaPreviewRejection::UncOrDevicePath);
            }
        }
        return Ok(normalized);
    }

    if !windows_rules && let Some(stripped) = input.strip_prefix('/') {
        if input.contains('\\') {
            return Err(MediaPreviewRejection::UncOrDevicePath);
        }
        for segment in stripped.split('/') {
            if segment == ".." {
                return Err(MediaPreviewRejection::PathTraversal);
            }
            if is_reserved_windows_device_name(segment) {
                return Err(MediaPreviewRejection::UncOrDevicePath);
            }
        }
        return Ok(input.to_owned());
    }

    Err(MediaPreviewRejection::RelativePath)
}

fn is_reserved_windows_device_name(component: &str) -> bool {
    let trimmed = component.trim_end_matches([' ', '.']);
    if trimmed.is_empty() {
        return false;
    }
    let stem = trimmed
        .split('.')
        .next()
        .unwrap_or(trimmed)
        .trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "CONIN$"
            | "CONOUT$"
            | "CLOCK$"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn is_allowed_image_mime(mime: &str) -> bool {
    matches!(
        mime.trim().to_ascii_lowercase().as_str(),
        "image/png" | "image/jpeg" | "image/gif" | "image/webp" | "image/bmp" | "image/x-ms-bmp"
    )
}

fn strip_prefix_ignore_ascii_case<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    value
        .get(..prefix.len())
        .filter(|head| head.eq_ignore_ascii_case(prefix))
        .map(|_| &value[prefix.len()..])
}

fn looks_like_uri_scheme(value: &str) -> bool {
    let Some((prefix, _)) = value.split_once(':') else {
        return false;
    };
    prefix.len() >= 2
        && prefix
            .bytes()
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic())
        && prefix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sparkflow_ui_protocol::PrimitiveCommon;

    #[test]
    fn media_source_validator_accepts_safe_sources_and_blocks_attacks() {
        assert_eq!(
            validate_media_preview_source("asset:clip-thumb", "image/png", 320, 180, 20_000_000),
            Ok(ValidatedMediaSource::Asset("clip-thumb".into()))
        );
        assert_eq!(
            validate_media_preview_source(
                "data:image/png;base64,iVBORw0KGgo=",
                "image/png",
                16,
                16,
                20_000_000
            ),
            Ok(ValidatedMediaSource::InlineData {
                mime_type: "image/png".into()
            })
        );
        assert_eq!(
            validate_media_preview_source(
                "file:///C:/Users/Alice/clip.png",
                "image/png",
                640,
                480,
                20_000_000
            ),
            Ok(ValidatedMediaSource::LocalFile {
                path: r"C:\Users\Alice\clip.png".into()
            })
        );

        let rejected = [
            ("", "image/png", MediaPreviewRejection::EmptySource),
            (
                "https://evil.example/track.png",
                "image/png",
                MediaPreviewRejection::UnsupportedScheme,
            ),
            (
                "javascript:alert(1)",
                "image/png",
                MediaPreviewRejection::UnsupportedScheme,
            ),
            (
                r"\\attacker\share\img.png",
                "image/png",
                MediaPreviewRejection::UncOrDevicePath,
            ),
            (
                r"\\attacker\share\x.png",
                "image/png",
                MediaPreviewRejection::UncOrDevicePath,
            ),
            (
                r"C:\Temp\CONIN$",
                "image/png",
                MediaPreviewRejection::UncOrDevicePath,
            ),
            (
                r"C:\Temp\COM1.png",
                "image/png",
                MediaPreviewRejection::UncOrDevicePath,
            ),
            (
                r"C:\Temp\NUL",
                "image/png",
                MediaPreviewRejection::UncOrDevicePath,
            ),
            (
                r"C:\Temp\lpt9\preview.png",
                "image/png",
                MediaPreviewRejection::UncOrDevicePath,
            ),
            (
                r"C:\Temp\clock$.bmp",
                "image/bmp",
                MediaPreviewRejection::UncOrDevicePath,
            ),
            (
                r"C:\Temp\CONOUT$.png",
                "image/png",
                MediaPreviewRejection::UncOrDevicePath,
            ),
            (
                "file://attacker/share/img.png",
                "image/png",
                MediaPreviewRejection::UncOrDevicePath,
            ),
            (
                r"C:\Users\Alice\..\..\Windows\win.ini",
                "image/png",
                MediaPreviewRejection::PathTraversal,
            ),
            (
                "file:///tmp/%2e%2e/secret.png",
                "image/png",
                MediaPreviewRejection::PathTraversal,
            ),
            (
                r"C:\Users\Alice\clip.png:hidden.exe",
                "image/png",
                MediaPreviewRejection::AlternateDataStream,
            ),
            (
                "relative/image.png",
                "image/png",
                MediaPreviewRejection::RelativePath,
            ),
            (
                "asset:ok",
                "image/svg+xml",
                MediaPreviewRejection::UnsupportedMimeType,
            ),
            (
                "asset:bad\0name",
                "image/png",
                MediaPreviewRejection::ControlCharacter,
            ),
        ];

        for (source, mime, expected) in rejected {
            assert_eq!(
                validate_media_preview_source(source, mime, 100, 100, 20_000_000),
                Err(expected),
                "unexpected result for source {source:?} ({mime})"
            );
        }

        assert_eq!(
            validate_media_preview_source("asset:zero", "image/png", 0, 100, 20_000_000),
            Err(MediaPreviewRejection::InvalidDimensions)
        );
        assert_eq!(
            validate_media_preview_source("asset:huge", "image/png", 10_000, 10_000, 20_000_000),
            Err(MediaPreviewRejection::PixelLimitExceeded)
        );

        // Windows rules reject drive-relative leading-'/' paths, UNC paths, and DOS devices.
        assert_eq!(
            validate_local_media_path_with_mode("/drive-relative/x.png", true),
            Err(MediaPreviewRejection::RelativePath)
        );
        assert_eq!(
            validate_local_media_path_with_mode(r"\\attacker\share\x.png", true),
            Err(MediaPreviewRejection::UncOrDevicePath)
        );
        for dev in [
            r"C:\Temp\CONIN$",
            r"C:\Temp\COM1.png",
            r"C:\Temp\NUL",
            r"C:\Temp\aux.bmp",
            r"C:\Temp\PRN\x.png",
        ] {
            assert_eq!(
                validate_local_media_path_with_mode(dev, true),
                Err(MediaPreviewRejection::UncOrDevicePath),
                "Windows rules must reject DOS device path {dev:?}"
            );
        }
        assert_eq!(
            validate_local_media_path_with_mode(r"C:\Temp\console.png", true),
            Ok(r"C:\Temp\console.png".into())
        );
    }

    #[test]
    fn media_preview_resolves_loading_failed_and_ready_strictly_from_in_memory_lookup() {
        let missing_path = std::env::temp_dir()
            .join("sparkflow-definitely-missing-preview-9c438144.png")
            .to_string_lossy()
            .into_owned();
        let preview = MediaPreview {
            common: PrimitiveCommon::new("preview-1", "截图预览"),
            source: missing_path,
            alt_text: "剪贴板截图".into(),
            width: 320,
            height: 180,
            mime_type: "image/png".into(),
        };
        let container = PixelRect::new(320, 24, 520, 160);

        let (loading_plan, loading_bmp) = plan_media_preview(
            "preview-0",
            &preview,
            container,
            22,
            8,
            20_000_000,
            &mut |_| MediaLookup::Loading,
        );
        assert_eq!(loading_plan.status, MediaPreviewStatus::Loading);
        assert!(loading_bmp.is_none());

        let (missing_plan, missing_bmp) = plan_media_preview(
            "preview-1",
            &preview,
            container,
            22,
            8,
            20_000_000,
            &mut |_| MediaLookup::Failed,
        );
        assert_eq!(missing_plan.status, MediaPreviewStatus::MissingFile);
        assert!(missing_bmp.is_none());
        assert!(missing_plan.rejection.is_none());
        assert!(
            missing_plan
                .fallback_label
                .as_deref()
                .is_some_and(|label| label.contains("剪贴板截图"))
        );
        assert!(container.contains(missing_plan.image_rect));
        assert!(container.contains(missing_plan.caption_rect));

        let bitmap = Arc::new(
            DecodedBitmap::from_bgra(16, 9, vec![0xAA; 16 * 9 * 4]).expect("valid bitmap"),
        );
        let ready_bmp_clone = Arc::clone(&bitmap);
        let (ready_plan, ready_bmp) = plan_media_preview(
            "preview-2",
            &preview,
            container,
            22,
            8,
            20_000_000,
            &mut move |_| MediaLookup::Ready(Arc::clone(&ready_bmp_clone)),
        );
        assert_eq!(ready_plan.status, MediaPreviewStatus::Ready);
        assert_eq!(ready_bmp, Some(bitmap));
        assert!(ready_plan.fallback_label.is_none());
        assert_eq!(ready_plan.intrinsic_width, 320);
        assert_eq!(ready_plan.intrinsic_height, 180);
    }

    #[test]
    fn multi_row_chip_bar_wraps_and_shifts_list_at_high_dpi_without_overlap() {
        use crate::contrast::{ResolvedTheme, ThemeMode};
        use crate::layout::{LayoutInput, PlainSurfaceLayout};
        use crate::render_plan::{D2dDrawCommand, compile_render_plan_with_theme};
        use sparkflow_ui_protocol::{
            KeyboardMode, KeyboardState, List, SearchField, UiCapabilities,
        };

        let chip_defs = [
            ("chip-all", "全部", ChipTone::Accent),
            ("chip-text", "文本", ChipTone::Neutral),
            ("chip-image", "图片", ChipTone::Neutral),
            ("chip-link", "链接", ChipTone::Neutral),
            ("chip-file", "文件", ChipTone::Neutral),
            ("chip-date", "最近 7 天", ChipTone::Success),
        ];
        let mut children: Vec<SemanticNode> = chip_defs
            .iter()
            .map(|(id, label, tone)| {
                SemanticNode::new(
                    *id,
                    *label,
                    Component::Chip(Chip {
                        common: PrimitiveCommon::new(*id, *label),
                        text: (*label).into(),
                        tone: *tone,
                        removable: *tone == ChipTone::Success,
                    }),
                )
            })
            .collect();
        children.push(SemanticNode::new(
            "results",
            "剪贴板结果",
            Component::List(List {
                common: PrimitiveCommon::new("results", "剪贴板结果"),
                items: vec!["Entry 1".into(), "Entry 2".into(), "Entry 3".into()],
                selected_index: 0,
                empty_label: "无".into(),
            }),
        ));
        let root = SemanticNode::new(
            "query",
            "搜索",
            Component::SearchField(SearchField {
                common: PrimitiveCommon::new("query", "搜索"),
                placeholder: "搜索剪贴板".into(),
                query: String::new(),
                shortcut: None,
            }),
        )
        .with_children(children);

        let snapshot = UiStateSnapshot {
            protocol_version: 1,
            sequence: 30,
            keyboard: KeyboardState::new(KeyboardMode::List, 3, 0),
            capabilities: UiCapabilities::default(),
            root,
            execution: None,
        };

        for (dpi, mode, sys_dark, expected_theme) in [
            (100_u32, ThemeMode::Light, true, ResolvedTheme::Light),
            (150_u32, ThemeMode::Dark, false, ResolvedTheme::Dark),
            (200_u32, ThemeMode::Auto, true, ResolvedTheme::Dark),
        ] {
            let scale = dpi as f32 / 100.0;
            let layout = PlainSurfaceLayout::compute(LayoutInput {
                width: (900.0 * scale) as i32,
                height: (520.0 * scale) as i32,
                dpi_percent: dpi,
                row_count: 6,
                focused: false,
            })
            .expect("layout");
            let plan = compile_render_plan_with_theme(&snapshot, &layout, 0, mode, sys_dark)
                .expect("plan");
            assert_eq!(plan.resolved_theme, expected_theme);
            assert!(plan.surface_tokens.all_checks_passed());
            assert_eq!(plan.chips.len(), 6);
            let bar_rect = plan.chip_bar_rect.expect("chip bar present");
            // 6 chips wrap across at least two rows in the 272-296px left column.
            assert!(plan.chips.last().expect("last chip").rect.y > plan.chips[0].rect.y);
            for chip in &plan.chips {
                assert!(layout.left_column.contains(chip.rect));
                assert!(chip.text_color.meets_wcag_aa(chip.background));
            }
            let row_y = plan
                .commands
                .iter()
                .find_map(|cmd| match cmd {
                    D2dDrawCommand::DrawText { rect, text, .. } if text == "Entry 1" => {
                        Some(rect.y)
                    }
                    _ => None,
                })
                .expect("Entry 1 rendered");
            assert!(row_y >= bar_rect.bottom());
        }
    }

    #[test]
    fn render_plan_media_preview_emits_draw_bitmap_for_ready_and_fallback_for_missing() {
        use crate::contrast::{
            OBSIDIAN_DARK_ACCENT, OBSIDIAN_DARK_SURFACE, OBSIDIAN_DARK_SURFACE_SUBTLE,
            OBSIDIAN_DARK_TEXT, OBSIDIAN_DARK_TEXT_MUTED, ResolvedTheme, ThemeMode,
        };
        use crate::layout::{LayoutInput, PlainSurfaceLayout};
        use crate::media_cache::WinMediaCache;
        use crate::render_plan::{
            D2dDrawCommand, RenderPlanOptions, compile_render_plan_with_media,
        };
        use crate::types::encode_rgba_png;
        use sparkflow_ui_protocol::{KeyboardMode, KeyboardState, SearchField, UiCapabilities};
        use std::time::Duration;

        let missing = std::env::temp_dir()
            .join("sparkflow-missing-render-plan-preview-9c438144.png")
            .to_string_lossy()
            .into_owned();
        let existing_path = std::env::temp_dir().join(format!(
            "sparkflow-ready-render-plan-preview-{}.png",
            std::process::id()
        ));
        let valid_png = encode_rgba_png(
            2,
            2,
            &[
                255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 255, 255, 0, 255,
            ],
        )
        .expect("encode png");
        std::fs::write(&existing_path, &valid_png).expect("write temp png");
        let existing_str = existing_path.to_string_lossy().into_owned();

        let root = SemanticNode::new(
            "query",
            "Search",
            Component::SearchField(SearchField {
                common: PrimitiveCommon::new("query", "Search"),
                placeholder: "搜索".into(),
                query: String::new(),
                shortcut: None,
            }),
        )
        .with_children(vec![
            SemanticNode::new(
                "missing-img",
                "缺失截图",
                Component::MediaPreview(MediaPreview {
                    common: PrimitiveCommon::new("missing-img", "缺失截图"),
                    source: missing.clone(),
                    alt_text: "旧剪贴板截图".into(),
                    width: 400,
                    height: 200,
                    mime_type: "image/png".into(),
                }),
            ),
            SemanticNode::new(
                "ready-img",
                "真实截图",
                Component::MediaPreview(MediaPreview {
                    common: PrimitiveCommon::new("ready-img", "真实截图"),
                    source: existing_str.clone(),
                    alt_text: "本地截图".into(),
                    width: 320,
                    height: 180,
                    mime_type: "image/png".into(),
                }),
            ),
        ]);

        let snapshot = UiStateSnapshot {
            protocol_version: 1,
            sequence: 31,
            keyboard: KeyboardState::new(KeyboardMode::List, 1, 0),
            capabilities: UiCapabilities::default(),
            root,
            execution: None,
        };
        let layout = PlainSurfaceLayout::compute(LayoutInput::default()).expect("layout");
        let cache = WinMediaCache::new().expect("media cache");
        let opts = RenderPlanOptions {
            previous_viewport_offset: 0,
            theme_mode: ThemeMode::Dark,
            system_dark: false,
        };

        // First compile never touches disk synchronously -> both are Loading.
        let initial_plan = compile_render_plan_with_media(&snapshot, &layout, opts, |p| {
            cache.lookup_or_enqueue(p, None)
        })
        .expect("initial plan");
        assert_eq!(
            initial_plan.media_previews[0].status,
            MediaPreviewStatus::Loading
        );
        assert_eq!(
            initial_plan.media_previews[1].status,
            MediaPreviewStatus::Loading
        );

        // Wait for background worker to settle both paths.
        assert_eq!(
            cache.wait_until_settled(&missing, Duration::from_secs(2)),
            MediaLookup::Failed
        );
        assert!(matches!(
            cache.wait_until_settled(&existing_str, Duration::from_secs(2)),
            MediaLookup::Ready(_)
        ));

        let plan = compile_render_plan_with_media(&snapshot, &layout, opts, |p| {
            cache.lookup_or_enqueue(p, None)
        })
        .expect("settled plan");
        let _ = std::fs::remove_file(&existing_path);

        assert_eq!(plan.resolved_theme, ResolvedTheme::Dark);
        assert_eq!(plan.surface_tokens.surface, OBSIDIAN_DARK_SURFACE);
        assert_eq!(
            plan.surface_tokens.surface_subtle,
            OBSIDIAN_DARK_SURFACE_SUBTLE
        );
        assert_eq!(plan.surface_tokens.text, OBSIDIAN_DARK_TEXT);
        assert_eq!(plan.surface_tokens.text_muted, OBSIDIAN_DARK_TEXT_MUTED);
        assert_eq!(
            plan.surface_tokens.primary_button_background,
            OBSIDIAN_DARK_ACCENT
        );
        assert!(plan.surface_tokens.all_checks_passed());

        assert_eq!(plan.media_previews.len(), 2);
        assert_eq!(
            plan.media_previews[0].status,
            MediaPreviewStatus::MissingFile
        );
        assert!(plan.media_previews[0].fallback_label.is_some());
        assert_eq!(plan.media_previews[1].status, MediaPreviewStatus::Ready);
        assert!(plan.media_previews[1].fallback_label.is_none());

        assert!(plan.commands.iter().any(|cmd| matches!(
            cmd,
            D2dDrawCommand::DrawIcon { name, .. } if name == "media-fallback"
        )));
        assert!(plan.commands.iter().any(|cmd| matches!(
            cmd,
            D2dDrawCommand::DrawBitmap { bitmap, .. } if bitmap.width == 2 && bitmap.height == 2
        )));
    }
}
