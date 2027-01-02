//! Cross-platform layout and safety validation helpers for `Component::Chip`
//! capsule bars and `Component::MediaPreview` local image thumbnails.
//!
//! Keeping geometry and filesystem security checks in pure Rust ensures both
//! macOS and non-macOS test suites verify symlink-escape rejection, the 20 MiB
//! size ceiling, and non-overlapping chip/list layout.

use std::fs;
use std::path::{Component as PathComponent, Path, PathBuf};

use sparkflow_ui_protocol::{Chip, ChipTone};

use crate::theme::RgbColor;

/// Parsed 6-digit Hex color swatch extracted from clipboard preview text
/// matching `^\s*#?([A-Fa-f0-9]{6})\s*$`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HexColorSwatch {
    pub color: RgbColor,
    /// Uppercase canonical `#RRGGBB` string.
    pub hex: String,
    /// Info-bar text rendered below the swatch (`"Hex Color: #RRGGBB"`).
    pub info_label: String,
}

/// Parses clipboard preview text strictly matching `^\s*#?([A-Fa-f0-9]{6})\s*$`
/// into a [`HexColorSwatch`].
#[must_use]
pub fn parse_hex_color_swatch(text: &str) -> Option<HexColorSwatch> {
    let trimmed = text.trim();
    let digits = trimmed.strip_prefix('#').unwrap_or(trimmed);
    if digits.len() != 6 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let red = u8::from_str_radix(&digits[0..2], 16).ok()?;
    let green = u8::from_str_radix(&digits[2..4], 16).ok()?;
    let blue = u8::from_str_radix(&digits[4..6], 16).ok()?;
    let hex = format!("#{}", digits.to_ascii_uppercase());
    let info_label = format!("Hex Color: {hex}");
    Some(HexColorSwatch {
        color: RgbColor::rgb(red, green, blue),
        hex,
        info_label,
    })
}

/// Computed multi-line layout metrics for right-pane `CodeBlock` / dictionary /
/// clipboard / snippet detail cards so long prose expands naturally instead of
/// truncating to a single line.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DetailCodeBoxLayout {
    pub box_height: f64,
    pub max_lines: usize,
    pub font_size: f64,
    pub use_prose_font: bool,
    pub is_multiline: bool,
}

/// Computes the right-pane detail box height and wrapping policy for `code`.
///
/// Short single-line commands/equations stay in a compact `48pt` box, while
/// dictionary definitions (`define apple`), clipboard text, and multi-line
/// snippets expand up to `10` wrapped lines utilizing the remaining right-pane
/// height.
#[must_use]
pub fn layout_detail_code_box(
    code: &str,
    language: &str,
    available_height: f64,
    width: f64,
) -> DetailCodeBoxLayout {
    let trimmed = code.trim();
    let use_prose_font = language.is_empty()
        || language.eq_ignore_ascii_case("text")
        || language.eq_ignore_ascii_case("plain")
        || language.eq_ignore_ascii_case("markdown");
    let font_size = if use_prose_font { 13.0 } else { 12.0 };
    let line_height = if use_prose_font { 19.0 } else { 17.5 };
    let inner_width = (width - 24.0).max(120.0);

    let mut estimated_lines = 0usize;
    for line in trimmed.lines() {
        let line_width: f64 = line
            .chars()
            .map(|ch| {
                if ch.is_ascii() {
                    font_size * 0.58
                } else {
                    font_size * 1.04
                }
            })
            .sum();
        let wrapped = (line_width / inner_width).ceil().max(1.0) as usize;
        estimated_lines = estimated_lines.saturating_add(wrapped);
    }
    let estimated_lines = estimated_lines.max(1);

    let is_short_single_line =
        !trimmed.contains('\n') && estimated_lines <= 1 && trimmed.chars().count() <= 40;
    if is_short_single_line {
        return DetailCodeBoxLayout {
            box_height: 48.0_f64.min(available_height.max(36.0)),
            max_lines: 1,
            font_size: 12.0,
            use_prose_font: false,
            is_multiline: false,
        };
    }

    let vertical_pad = 20.0;
    let max_fit_lines = ((available_height - vertical_pad) / line_height)
        .floor()
        .clamp(2.0, 10.0) as usize;
    let max_lines = max_fit_lines.clamp(2, 10);
    // Reserve one extra line of headroom for word-boundary wrapping without exceeding `max_lines`.
    let target_lines = estimated_lines.saturating_add(1).clamp(2, max_lines);
    let desired_h = (target_lines as f64) * line_height + vertical_pad;
    let box_height = desired_h.clamp(64.0, available_height.max(64.0));

    DetailCodeBoxLayout {
        box_height,
        max_lines,
        font_size,
        use_prose_font,
        is_multiline: true,
    }
}

/// Hard file-size ceiling for native `NSImage` thumbnail previews (20 MiB).
pub const MAX_MEDIA_PREVIEW_BYTES: u64 = 20 * 1024 * 1024;
/// Vertical height of a single filter chip capsule.
pub const CHIP_HEIGHT: f64 = 22.0;
/// Horizontal spacing between adjacent chips.
pub const CHIP_HORIZONTAL_GAP: f64 = 6.0;
/// Vertical spacing between wrapped chip rows.
pub const CHIP_VERTICAL_GAP: f64 = 5.0;
/// Maximum number of wrapped chip rows above the list rail.
pub const MAX_CHIP_ROWS: usize = 2;

/// Validated target for rendering a `Component::MediaPreview`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MediaPreviewTarget {
    /// Verified local regular image file (non-symlink, `<= 20 MiB`).
    LocalImage(PathBuf),
    /// Video media asset rendered with a clean semantic video placeholder.
    VideoPlaceholder,
    /// Missing, remote, unsafe, oversized, or non-image asset rendered as a
    /// semantic fallback placeholder.
    FallbackPlaceholder,
}

/// Positioned chip rectangle inside the left rail (`x`, `y` from bottom-left of
/// the left container, AppKit coordinate system).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ChipPlacement {
    pub index: usize,
    pub tone: ChipTone,
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

/// Computed layout for the chip bar and the adjusted starting `top` coordinate
/// + visible row capacity of the list rail below it.
#[derive(Debug, Clone, PartialEq)]
pub struct ChipBarLayout {
    pub placements: Vec<ChipPlacement>,
    pub bar_height: f64,
    pub list_top: f64,
    pub max_visible_rows: usize,
}

/// Computes compact horizontal rounded-capsule placements for `chips` inside a
/// container spanning `padding_x..(container_width - padding_x)`, anchored at
/// `top_y` (AppKit bottom-left coordinates), and returns the non-overlapping
/// `list_top` and adjusted `max_visible_rows` for the list below.
#[must_use]
pub fn layout_chip_bar(
    chips: &[&Chip],
    container_width: f64,
    top_y: f64,
    padding_x: f64,
    default_max_rows: usize,
) -> ChipBarLayout {
    if chips.is_empty() {
        return ChipBarLayout {
            placements: Vec::new(),
            bar_height: 0.0,
            list_top: top_y,
            max_visible_rows: default_max_rows.max(1),
        };
    }

    let max_x = (container_width - padding_x).max(padding_x + 40.0);
    let mut placements = Vec::with_capacity(chips.len());
    let mut row = 0usize;
    let mut cursor_x = padding_x;

    for (index, chip) in chips.iter().enumerate() {
        let chip_width = estimate_chip_width(&chip.text, max_x - padding_x);
        if cursor_x > padding_x && cursor_x + chip_width > max_x {
            row += 1;
            if row >= MAX_CHIP_ROWS {
                break;
            }
            cursor_x = padding_x;
        }
        let y = top_y - CHIP_HEIGHT - (row as f64) * (CHIP_HEIGHT + CHIP_VERTICAL_GAP);
        placements.push(ChipPlacement {
            index,
            tone: chip.tone,
            x: cursor_x,
            y,
            width: chip_width.min(max_x - cursor_x).max(28.0),
            height: CHIP_HEIGHT,
        });
        cursor_x += chip_width + CHIP_HORIZONTAL_GAP;
    }

    let rows_used = if placements.is_empty() {
        0
    } else {
        row.min(MAX_CHIP_ROWS - 1) + 1
    };
    let bar_height = if rows_used == 0 {
        0.0
    } else {
        (rows_used as f64) * CHIP_HEIGHT + (rows_used.saturating_sub(1) as f64) * CHIP_VERTICAL_GAP
    };
    let gap_below_bar = if bar_height > 0.0 { 8.0 } else { 0.0 };
    let list_top = (top_y - bar_height - gap_below_bar).max(60.0);

    // Selected row is 52px; each unselected row is 38px + 2px gap = 40px.
    let remaining_for_unselected = (list_top - 52.0).max(0.0);
    let fit_rows = 1 + (remaining_for_unselected / 40.0).floor() as usize;
    let max_visible_rows = fit_rows.clamp(1, default_max_rows.max(1));

    ChipBarLayout {
        placements,
        bar_height,
        list_top,
        max_visible_rows,
    }
}

fn estimate_chip_width(text: &str, max_width: f64) -> f64 {
    let text_width: f64 = text
        .chars()
        .map(|ch| if ch.is_ascii() { 6.8 } else { 11.5 })
        .sum();
    (text_width + 18.0).clamp(36.0, max_width.max(36.0))
}

/// Pure syntactic classification of a `Component::MediaPreview` source without
/// touching the filesystem (safe for the Hot Path UI thread).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MediaPreviewSyntax {
    /// Syntactically valid absolute local image path; validate & decode off-thread.
    CandidateLocalImage(String),
    /// Video media asset rendered with a clean semantic video placeholder.
    VideoPlaceholder,
    /// Missing, remote, relative, traversal, or non-image source.
    FallbackPlaceholder,
}

/// Performs pure string-only validation of a `Component::MediaPreview` source
/// with ZERO filesystem syscalls so the AppKit UI thread never blocks on disk.
#[must_use]
pub fn classify_media_preview_syntax(source: &str, mime_type: &str) -> MediaPreviewSyntax {
    let mime_lower = mime_type.trim().to_ascii_lowercase();
    if mime_lower.starts_with("video/") {
        return MediaPreviewSyntax::VideoPlaceholder;
    }

    let trimmed = source.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return MediaPreviewSyntax::FallbackPlaceholder;
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("data:")
        || lower.starts_with("javascript:")
    {
        return MediaPreviewSyntax::FallbackPlaceholder;
    }

    let normalized = trimmed.strip_prefix("file://").unwrap_or(trimmed);
    let expanded = if let Some(rest) = normalized.strip_prefix("~/") {
        let Ok(home) = std::env::var("HOME") else {
            return MediaPreviewSyntax::FallbackPlaceholder;
        };
        if home.is_empty() || home.contains('\0') {
            return MediaPreviewSyntax::FallbackPlaceholder;
        }
        format!("{}/{rest}", home.trim_end_matches('/'))
    } else {
        normalized.to_owned()
    };

    let path = Path::new(&expanded);
    if !path.is_absolute() {
        return MediaPreviewSyntax::FallbackPlaceholder;
    }
    if path
        .components()
        .any(|component| matches!(component, PathComponent::ParentDir))
    {
        return MediaPreviewSyntax::FallbackPlaceholder;
    }
    if is_blocked_special_path(path) {
        return MediaPreviewSyntax::FallbackPlaceholder;
    }

    let is_image_mime = mime_lower.starts_with("image/");
    let is_image_ext = has_image_extension(path);
    if !is_image_mime && !is_image_ext {
        return MediaPreviewSyntax::FallbackPlaceholder;
    }

    MediaPreviewSyntax::CandidateLocalImage(expanded)
}

/// Validates a `Component::MediaPreview` `source` path and `mime_type` on a
/// **background thread** before native `NSImage` decoding.
///
/// MUST NOT be called from the AppKit UI thread (performs `symlink_metadata`
/// and `canonicalize`).
///
/// Security invariants:
/// - Rejects remote URLs (`http://`, `https://`, `data:`, etc.), null bytes,
///   relative paths, and `..` parent traversal segments.
/// - Rejects symlink files and intermediate symlink directories (while allowing
///   macOS system root symlinks `/var`, `/tmp`, `/etc`).
/// - Rejects empty files, directories, and files larger than `MAX_MEDIA_PREVIEW_BYTES`.
#[must_use]
pub fn validate_local_image_source(source: &str, mime_type: &str) -> MediaPreviewTarget {
    validate_local_image_source_with_limit(source, mime_type, MAX_MEDIA_PREVIEW_BYTES)
}

/// Background-thread local image validator with an explicit file-size ceiling.
#[must_use]
pub fn validate_local_image_source_with_limit(
    source: &str,
    mime_type: &str,
    max_bytes: u64,
) -> MediaPreviewTarget {
    let expanded = match classify_media_preview_syntax(source, mime_type) {
        MediaPreviewSyntax::VideoPlaceholder => return MediaPreviewTarget::VideoPlaceholder,
        MediaPreviewSyntax::FallbackPlaceholder => {
            return MediaPreviewTarget::FallbackPlaceholder;
        }
        MediaPreviewSyntax::CandidateLocalImage(path) => path,
    };
    let path = Path::new(&expanded);

    if is_blocked_special_path(path) || has_disallowed_symlink(path) {
        return MediaPreviewTarget::FallbackPlaceholder;
    }

    let Ok(meta) = fs::symlink_metadata(path) else {
        return MediaPreviewTarget::FallbackPlaceholder;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return MediaPreviewTarget::FallbackPlaceholder;
    }
    if meta.len() == 0 || meta.len() > max_bytes {
        return MediaPreviewTarget::FallbackPlaceholder;
    }

    match fs::canonicalize(path) {
        Ok(canonical) if !is_blocked_special_path(&canonical) => {
            MediaPreviewTarget::LocalImage(canonical)
        }
        _ => MediaPreviewTarget::FallbackPlaceholder,
    }
}

fn has_image_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "png" | "jpg" | "jpeg" | "gif" | "webp" | "tiff" | "tif" | "bmp" | "heic" | "icns"
            )
        })
}

/// Returns `true` when `path` targets macOS automounter roots (`/net`,
/// `/Network`) or device nodes (`/dev`) where `lstat`/`open` can hang on
/// network mounts or open unbounded special devices.
#[must_use]
pub(crate) fn is_blocked_special_path(path: &Path) -> bool {
    if let Some(raw) = path.to_str()
        && raw.starts_with('/')
    {
        let first = raw
            .trim_start_matches('/')
            .split(['/', '\\'])
            .next()
            .unwrap_or_default();
        if matches!(
            first.to_ascii_lowercase().as_str(),
            "net" | "network" | "dev"
        ) {
            return true;
        }
    }
    let mut components = path.components();
    if matches!(components.next(), Some(PathComponent::RootDir))
        && let Some(PathComponent::Normal(first)) = components.next()
        && let Some(segment) = first.to_str()
    {
        return matches!(
            segment.to_ascii_lowercase().as_str(),
            "net" | "network" | "dev"
        );
    }
    false
}

pub(crate) fn has_disallowed_symlink(path: &Path) -> bool {
    let mut prefix = PathBuf::new();
    for component in path.components() {
        prefix.push(component.as_os_str());
        if matches!(
            component,
            PathComponent::RootDir | PathComponent::Prefix(_) | PathComponent::CurDir
        ) {
            continue;
        }
        if is_macos_system_root_symlink(&prefix) {
            continue;
        }
        match fs::symlink_metadata(&prefix) {
            Ok(meta) if meta.file_type().is_symlink() => return true,
            Ok(_) => {}
            Err(_) => return true,
        }
    }
    false
}

fn is_macos_system_root_symlink(path: &Path) -> bool {
    matches!(path.to_str(), Some("/var" | "/tmp" | "/etc"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sparkflow_ui_protocol::PrimitiveCommon;

    fn sample_chip(id: &str, text: &str, tone: ChipTone) -> Chip {
        Chip {
            common: PrimitiveCommon::new(id, text),
            text: text.to_owned(),
            tone,
            removable: false,
        }
    }

    #[test]
    fn chip_bar_layout_leaves_non_overlapping_room_for_list() {
        let chips = [
            sample_chip("all", "全部", ChipTone::Accent),
            sample_chip("text", "文本", ChipTone::Neutral),
            sample_chip("img", "图片", ChipTone::Neutral),
            sample_chip("warn", "脱敏", ChipTone::Risk),
        ];
        let refs: Vec<&Chip> = chips.iter().collect();
        let layout = layout_chip_bar(&refs, 284.0, 350.0, 12.0, 7);
        assert_eq!(layout.placements.len(), 4);
        assert!(layout.bar_height >= CHIP_HEIGHT);
        let lowest_chip_y = layout
            .placements
            .iter()
            .map(|item| item.y)
            .fold(f64::INFINITY, f64::min);
        assert!(layout.list_top < lowest_chip_y);
        assert!(layout.max_visible_rows <= 7);
        assert!(layout.max_visible_rows >= 4);

        let empty = layout_chip_bar(&[], 284.0, 350.0, 12.0, 7);
        assert_eq!(empty.bar_height, 0.0);
        assert_eq!(empty.list_top, 350.0);
        assert_eq!(empty.max_visible_rows, 7);
    }

    #[test]
    fn media_preview_rejects_remote_urls_traversal_missing_and_video() {
        assert_eq!(
            validate_local_image_source("https://example.com/a.png", "image/png"),
            MediaPreviewTarget::FallbackPlaceholder
        );
        assert_eq!(
            validate_local_image_source("/tmp/../etc/passwd", "image/png"),
            MediaPreviewTarget::FallbackPlaceholder
        );
        assert_eq!(
            validate_local_image_source("/tmp/nonexistent-sparkflow-img.png", "image/png"),
            MediaPreviewTarget::FallbackPlaceholder
        );
        assert_eq!(
            validate_local_image_source("/tmp/clip.mp4", "video/mp4"),
            MediaPreviewTarget::VideoPlaceholder
        );
        for blocked in [
            "/net",
            "/net/host/img.png",
            "/Network",
            "/Network/Servers/a.png",
            "/dev",
            "/dev/zero",
            "//net/host/img.png",
        ] {
            assert_eq!(
                classify_media_preview_syntax(blocked, "image/png"),
                MediaPreviewSyntax::FallbackPlaceholder,
                "expected syntax rejection for blocked path '{blocked}'"
            );
            assert_eq!(
                validate_local_image_source(blocked, "image/png"),
                MediaPreviewTarget::FallbackPlaceholder,
                "expected validation rejection for blocked path '{blocked}'"
            );
        }
        assert!(!is_blocked_special_path(Path::new("/Users/dev/img.png")));
        assert!(!is_blocked_special_path(Path::new("/netflix/img.png")));
    }

    #[test]
    fn media_preview_accepts_regular_local_image_and_rejects_symlinks() {
        let dir =
            std::env::temp_dir().join(format!("sparkflow-preview-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        let img = dir.join("sample.png");
        fs::write(&img, [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]).expect("write png");

        let resolved = validate_local_image_source(img.to_str().unwrap(), "image/png");
        assert!(matches!(resolved, MediaPreviewTarget::LocalImage(_)));

        let empty_img = dir.join("empty.png");
        fs::write(&empty_img, []).expect("write empty");
        assert_eq!(
            validate_local_image_source(empty_img.to_str().unwrap(), "image/png"),
            MediaPreviewTarget::FallbackPlaceholder
        );

        let oversized_img = dir.join("oversized.png");
        let oversized_file = fs::File::create(&oversized_img).expect("create oversized");
        oversized_file
            .set_len(MAX_MEDIA_PREVIEW_BYTES + 1)
            .expect("extend sparse oversized file");
        drop(oversized_file);
        assert_eq!(
            validate_local_image_source(oversized_img.to_str().unwrap(), "image/png"),
            MediaPreviewTarget::FallbackPlaceholder
        );

        #[cfg(unix)]
        {
            let link = dir.join("escape.png");
            std::os::unix::fs::symlink(&img, &link).expect("create symlink");
            assert_eq!(
                validate_local_image_source(link.to_str().unwrap(), "image/png"),
                MediaPreviewTarget::FallbackPlaceholder
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hex_color_swatch_matches_strict_6_digit_pattern_and_rejects_boundaries() {
        let with_hash = parse_hex_color_swatch("#3b82f6").expect("valid #rrggbb");
        assert_eq!(with_hash.color, RgbColor::rgb(0x3B, 0x82, 0xF6));
        assert_eq!(with_hash.hex, "#3B82F6");
        assert_eq!(with_hash.info_label, "Hex Color: #3B82F6");

        let with_whitespace_and_no_hash =
            parse_hex_color_swatch("  \tff8800 \n").expect("valid padded rrggbb");
        assert_eq!(
            with_whitespace_and_no_hash.color,
            RgbColor::rgb(0xFF, 0x88, 0x00)
        );
        assert_eq!(with_whitespace_and_no_hash.hex, "#FF8800");
        assert_eq!(with_whitespace_and_no_hash.info_label, "Hex Color: #FF8800");

        let black = parse_hex_color_swatch("#000000").expect("black");
        assert_eq!(black.color, RgbColor::rgb(0, 0, 0));
        let white = parse_hex_color_swatch("FFFFFF").expect("white");
        assert_eq!(white.color, RgbColor::rgb(255, 255, 255));

        // DetailCodeBoxLayout keeps short equations compact and expands long definitions to multi-line.
        let short_calc = layout_detail_code_box("128 * 24 = 3,072", "text", 240.0, 427.0);
        assert!(!short_calc.is_multiline);
        assert_eq!(short_calc.box_height, 48.0);
        assert_eq!(short_calc.max_lines, 1);

        let dict_def = layout_detail_code_box(
            "apple | ˈæpəl |\nnoun\n1. the round fruit of a tree of the rose family, which typically has thin red or green skin and crisp flesh.\n2. 苹果；苹果树。常用于日常英语词典释义展示与多行自然换行。",
            "text",
            250.0,
            427.0,
        );
        assert!(dict_def.is_multiline);
        assert!(dict_def.use_prose_font);
        assert!(dict_def.max_lines >= 6 && dict_def.max_lines <= 10);
        assert!(
            dict_def.box_height >= 120.0 && dict_def.box_height <= 250.0,
            "dictionary card should expand naturally into right pane space, got {}",
            dict_def.box_height
        );

        for invalid in [
            "",
            "   ",
            "#fff",
            "fff",
            "#11223344",
            "##112233",
            "#11223G",
            "#11223",
            "#1122334",
            "color: #112233",
            "#112233\n#445566",
            "0x112233",
        ] {
            assert_eq!(
                parse_hex_color_swatch(invalid),
                None,
                "invalid hex input '{invalid}' must not match swatch pattern"
            );
        }
    }
}
