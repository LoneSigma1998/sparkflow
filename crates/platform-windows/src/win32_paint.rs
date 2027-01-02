//! Win32 GDI double-buffered Plain Surface renderer and offscreen DIB PNG
//! exporter driven deterministically by [`RenderPlan`].

use std::ptr::null_mut;

use sparkflow_ui_protocol::FontWeight;
use windows_sys::Win32::Foundation::{COLORREF, HWND, RECT};
use windows_sys::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BeginPaint, BitBlt, CLEARTYPE_QUALITY,
    CLIP_DEFAULT_PRECIS, CreateCompatibleDC, CreateDIBSection, CreateFontW, CreatePen,
    CreateRectRgn, CreateSolidBrush, DEFAULT_CHARSET, DEFAULT_PITCH, DIB_RGB_COLORS, DT_CENTER,
    DT_END_ELLIPSIS, DT_LEFT, DT_NOPREFIX, DT_RIGHT, DT_SINGLELINE, DT_VCENTER, DT_WORDBREAK,
    DeleteDC, DeleteObject, DrawTextW, Ellipse, EndPaint, FF_DONTCARE, FW_BOLD, FW_NORMAL,
    FW_SEMIBOLD, FillRect, GetDC, GetStockObject, HALFTONE, HBITMAP, HBRUSH, HDC, HFONT, HGDIOBJ,
    HPEN, HRGN, LineTo, MoveToEx, NULL_BRUSH, OUT_DEFAULT_PRECIS, PAINTSTRUCT, PS_SOLID, RGBQUAD,
    ReleaseDC, RoundRect, SRCCOPY, SelectClipRgn, SelectObject, SetBkMode, SetBrushOrgEx,
    SetStretchBltMode, SetTextColor, StretchDIBits, TRANSPARENT,
};

use crate::button_targets::ButtonHitTarget;
use crate::contrast::Color;
use crate::layout::{LayoutGeometry, PixelRect};
use crate::media_decode::{DecodedBitmap, composite_bitmap_over_bgra};
use crate::preview::fit_media_rect;
use crate::render_plan::{D2dDrawCommand, DrawTextStyle, RenderPlan};
use crate::types::encode_rgba_png;

/// Clickable hit-test regions computed alongside the rendered frame.
#[derive(Debug, Default, Clone)]
pub(crate) struct PaintHitTargets {
    pub chips: Vec<(usize, String, PixelRect)>,
    pub rows: Vec<(usize, PixelRect)>,
    pub buttons: Vec<ButtonHitTarget>,
}

impl PaintHitTargets {
    pub(crate) fn hit_chip(&self, x: i32, y: i32) -> Option<(usize, &str)> {
        self.chips
            .iter()
            .find(|(_, _, rect)| contains_point(*rect, x, y))
            .map(|(idx, id, _)| (*idx, id.as_str()))
    }

    pub(crate) fn hit_row(&self, x: i32, y: i32) -> Option<usize> {
        self.rows
            .iter()
            .find(|(_, rect)| contains_point(*rect, x, y))
            .map(|(item_index, _)| *item_index)
    }

    pub(crate) fn hit_button(&self, x: i32, y: i32) -> Option<&ButtonHitTarget> {
        self.buttons
            .iter()
            .find(|button| button.contains_point(x, y))
    }
}

#[must_use]
const fn contains_point(rect: PixelRect, x: i32, y: i32) -> bool {
    !rect.is_empty() && x >= rect.x && x < rect.right() && y >= rect.y && y < rect.bottom()
}

/// Converts a platform [`Color`] into a Win32 `COLORREF` (`0x00BBGGRR`).
#[must_use]
pub(crate) const fn color_to_colorref(color: Color) -> COLORREF {
    (color.red as u32) | ((color.green as u32) << 8) | ((color.blue as u32) << 16)
}

/// Encodes a Rust UTF-8 string into a null-terminated UTF-16 buffer for Win32 APIs.
#[must_use]
pub(crate) fn to_wide_null(text: &str) -> Vec<u16> {
    let mut wide: Vec<u16> = text.encode_utf16().collect();
    wide.push(0);
    wide
}

/// Encodes a Rust UTF-8 string into a non-null-terminated UTF-16 slice.
#[must_use]
fn to_wide_chars(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

/// Converts a [`PixelRect`] into a Win32 [`RECT`].
#[must_use]
const fn to_win_rect(rect: PixelRect) -> RECT {
    RECT {
        left: rect.x,
        top: rect.y,
        right: rect.right(),
        bottom: rect.bottom(),
    }
}

/// Builds a GDI `HFONT` matching the requested Plain Surface typography.
#[must_use]
pub(crate) fn create_gdi_font(family: &str, height_px: i32, weight: FontWeight) -> HFONT {
    let face = if family.trim().is_empty() {
        "Segoe UI"
    } else {
        family
    };
    let wide_face = to_wide_null(face);
    let gdi_weight = match weight {
        FontWeight::Bold => FW_BOLD as i32,
        FontWeight::Semibold | FontWeight::Medium => FW_SEMIBOLD as i32,
        FontWeight::Regular => FW_NORMAL as i32,
    };
    unsafe {
        CreateFontW(
            -(height_px.max(8)),
            0,
            0,
            0,
            gdi_weight,
            0,
            0,
            0,
            u32::from(DEFAULT_CHARSET),
            u32::from(OUT_DEFAULT_PRECIS),
            u32::from(CLIP_DEFAULT_PRECIS),
            u32::from(CLEARTYPE_QUALITY),
            u32::from(DEFAULT_PITCH | FF_DONTCARE),
            wide_face.as_ptr(),
        )
    }
}

/// Computes clickable chip, list row, and typed button hit regions from the
/// compiled [`RenderPlan`] and [`LayoutGeometry`].
#[must_use]
pub(crate) fn compute_hit_targets(plan: &RenderPlan, layout: &LayoutGeometry) -> PaintHitTargets {
    let mut targets = PaintHitTargets::default();

    for (index, chip) in plan.chips.iter().enumerate() {
        if !chip.rect.is_empty() {
            targets.chips.push((index, chip.id.clone(), chip.rect));
        }
    }

    if let Some(viewport) = plan.viewport {
        let shift_y = plan.chip_bar_rect.map_or(0, |bar| {
            let gap = layout.dpi.logical_to_physical(6);
            let list_start_y = bar.bottom().saturating_add(gap);
            layout
                .rows
                .first()
                .map_or(0, |first| list_start_y.saturating_sub(first.y).max(0))
        });
        for (slot, item_index) in viewport.visible_range().enumerate() {
            if let Some(base_row) = layout.rows.get(slot).copied() {
                let shifted = PixelRect::new(
                    base_row.x,
                    base_row.y.saturating_add(shift_y),
                    base_row.width,
                    base_row.height,
                )
                .intersect(layout.window);
                if !shifted.is_empty() {
                    targets.rows.push((item_index, shifted));
                }
            }
        }
    }

    targets.buttons = plan
        .buttons
        .iter()
        .filter(|button| !button.rect.is_empty())
        .cloned()
        .collect();

    targets
}

struct OwnedBrush(HBRUSH);
impl OwnedBrush {
    fn solid(color: Color) -> Self {
        Self(unsafe { CreateSolidBrush(color_to_colorref(color)) })
    }
}
impl Drop for OwnedBrush {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = DeleteObject(self.0 as HGDIOBJ);
            }
        }
    }
}

struct OwnedPen(HPEN);
impl OwnedPen {
    fn solid(width: i32, color: Color) -> Self {
        Self(unsafe { CreatePen(PS_SOLID, width.max(1), color_to_colorref(color)) })
    }
}
impl Drop for OwnedPen {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = DeleteObject(self.0 as HGDIOBJ);
            }
        }
    }
}

struct OwnedFont(HFONT);
impl Drop for OwnedFont {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = DeleteObject(self.0 as HGDIOBJ);
            }
        }
    }
}

struct OwnedRgn(HRGN);
impl Drop for OwnedRgn {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = DeleteObject(self.0 as HGDIOBJ);
            }
        }
    }
}

/// Paints the current [`RenderPlan`] onto the window's `WM_PAINT` device context
/// using a flicker-free double-buffered 32bpp DIB backbuffer.
pub(crate) fn paint_window(
    hwnd: HWND,
    plan: &RenderPlan,
    layout: &LayoutGeometry,
    live_edit_visible: bool,
) {
    let mut ps: PAINTSTRUCT = unsafe { std::mem::zeroed() };
    let hdc = unsafe { BeginPaint(hwnd, &mut ps) };
    if hdc.is_null() {
        return;
    }

    let width = layout.window.width.max(1);
    let height = layout.window.height.max(1);
    let mut painted_buffered = false;

    if let Ok((mem_dc, bitmap, _bits)) = create_dib_backbuffer(hdc, width, height) {
        let prev_bitmap = unsafe { SelectObject(mem_dc, bitmap as HGDIOBJ) };
        paint_plan_to_dc(mem_dc, plan, layout, live_edit_visible);
        unsafe {
            let _ = BitBlt(hdc, 0, 0, width, height, mem_dc, 0, 0, SRCCOPY);
            let _ = SelectObject(mem_dc, prev_bitmap);
            let _ = DeleteObject(bitmap as HGDIOBJ);
            let _ = DeleteDC(mem_dc);
        }
        painted_buffered = true;
    }

    if !painted_buffered {
        paint_plan_to_dc(hdc, plan, layout, live_edit_visible);
    }

    unsafe {
        let _ = EndPaint(hwnd, &ps);
    }
}

/// Renders a [`RenderPlan`] into an offscreen 32-bit top-down DIB and encodes
/// it into valid PNG bytes (used by `run_panel_with_theme(..., Some(path), ...)`).
pub(crate) fn render_plan_to_png_bytes(
    plan: &RenderPlan,
    layout: &LayoutGeometry,
) -> Result<Vec<u8>, String> {
    let width = layout.window.width.max(1);
    let height = layout.window.height.max(1);
    let screen_dc = unsafe { GetDC(null_mut()) };
    if screen_dc.is_null() {
        return Err("GetDC(NULL) failed while creating offscreen render target".to_owned());
    }

    let created = create_dib_backbuffer(screen_dc, width, height);
    unsafe {
        let _ = ReleaseDC(null_mut(), screen_dc);
    }
    let (mem_dc, bitmap, bits_ptr) = created?;

    let prev_bitmap = unsafe { SelectObject(mem_dc, bitmap as HGDIOBJ) };
    // Render including search text since there is no live HWND EDIT control in the screenshot.
    paint_plan_to_dc(mem_dc, plan, layout, false);

    let pixel_count = (width as usize).saturating_mul(height as usize);
    let mut rgba = vec![0u8; pixel_count.saturating_mul(4)];
    unsafe {
        let src = std::slice::from_raw_parts(bits_ptr.cast::<u8>(), rgba.len());
        for (dst_px, src_px) in rgba
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(src.as_chunks::<4>().0)
        {
            // Win32 32bpp DIB is BGRA in memory; convert to opaque RGBA for PNG.
            dst_px[0] = src_px[2];
            dst_px[1] = src_px[1];
            dst_px[2] = src_px[0];
            dst_px[3] = 0xFF;
        }
        let _ = SelectObject(mem_dc, prev_bitmap);
        let _ = DeleteObject(bitmap as HGDIOBJ);
        let _ = DeleteDC(mem_dc);
    }

    encode_rgba_png(width as u32, height as u32, &rgba)
}

fn create_dib_backbuffer(
    reference_dc: HDC,
    width: i32,
    height: i32,
) -> Result<(HDC, HBITMAP, *mut core::ffi::c_void), String> {
    let mem_dc = unsafe { CreateCompatibleDC(reference_dc) };
    if mem_dc.is_null() {
        return Err("CreateCompatibleDC failed".to_owned());
    }
    let bmi = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: width,
            biHeight: -height, // top-down DIB so scanline 0 is the top row
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            biSizeImage: 0,
            biXPelsPerMeter: 0,
            biYPelsPerMeter: 0,
            biClrUsed: 0,
            biClrImportant: 0,
        },
        bmiColors: [RGBQUAD {
            rgbBlue: 0,
            rgbGreen: 0,
            rgbRed: 0,
            rgbReserved: 0,
        }],
    };
    let mut bits: *mut core::ffi::c_void = null_mut();
    let bitmap =
        unsafe { CreateDIBSection(mem_dc, &bmi, DIB_RGB_COLORS, &mut bits, null_mut(), 0) };
    if bitmap.is_null() || bits.is_null() {
        unsafe {
            let _ = DeleteDC(mem_dc);
        }
        return Err("CreateDIBSection failed".to_owned());
    }
    Ok((mem_dc, bitmap, bits))
}

fn paint_plan_to_dc(hdc: HDC, plan: &RenderPlan, layout: &LayoutGeometry, live_edit_visible: bool) {
    unsafe {
        let _ = SetBkMode(hdc, TRANSPARENT as i32);
    }

    let footer_height = layout.dpi.logical_to_physical(28);
    let footer_y = layout.window.bottom().saturating_sub(footer_height);

    // Base panel surface fill first so rounded corners and gaps never expose garbage.
    fill_rect_gdi(hdc, layout.window, plan.surface_tokens.surface, 0);

    let mut active_clip: Option<OwnedRgn> = None;
    for command in &plan.commands {
        match command {
            D2dDrawCommand::FillRect {
                rect,
                color,
                radius,
            } => {
                if color.alpha == 0 || rect.is_empty() {
                    continue;
                }
                let scaled_radius = layout.dpi.logical_to_physical(i32::from(*radius));
                fill_rect_gdi(hdc, *rect, *color, scaled_radius);
            }
            D2dDrawCommand::StrokeRect { rect, color, width } => {
                if color.alpha == 0 || rect.is_empty() {
                    continue;
                }
                stroke_rect_gdi(hdc, *rect, *color, width.round() as i32, 0);
            }
            D2dDrawCommand::DrawText { rect, text, style } => {
                if rect.is_empty() || text.is_empty() {
                    continue;
                }
                // Skip drawing duplicate search box text beneath the live native EDIT control.
                if live_edit_visible && *rect == plan.search_edit_rect {
                    continue;
                }
                let centered = is_chip_or_button_rect(*rect, plan, layout);
                let right_aligned = !centered && is_badge_rect(*rect, plan, layout);
                draw_text_gdi(hdc, *rect, text, style, centered, right_aligned);
            }
            D2dDrawCommand::DrawLine {
                from,
                to,
                color,
                width,
            } => {
                if color.alpha == 0 {
                    continue;
                }
                draw_line_gdi(hdc, *from, *to, *color, width.round() as i32);
            }
            D2dDrawCommand::DrawIcon {
                rect,
                name,
                stroke,
                stroke_width,
            } => {
                if !rect.is_empty() {
                    draw_icon_gdi(hdc, *rect, name, *stroke, stroke_width.round() as i32);
                }
            }
            D2dDrawCommand::DrawBitmap { rect, bitmap, .. } => {
                if !rect.is_empty() {
                    let bg = bitmap_background_for_rect(*rect, plan, layout);
                    draw_bitmap_gdi(hdc, *rect, bitmap, bg);
                }
            }
            D2dDrawCommand::Clip { rect } => {
                let clipped = PixelRect::new(
                    rect.x,
                    rect.y,
                    rect.width,
                    rect.height.min(footer_y.saturating_sub(rect.y).max(0)),
                );
                let rgn = OwnedRgn(unsafe {
                    CreateRectRgn(clipped.x, clipped.y, clipped.right(), clipped.bottom())
                });
                unsafe {
                    let _ = SelectClipRgn(hdc, rgn.0);
                }
                active_clip = Some(rgn);
            }
        }
    }

    // Clear right-pane clip region before drawing column divider, search outline, and footer.
    if active_clip.is_some() {
        unsafe {
            let _ = SelectClipRgn(hdc, null_mut());
        }
        drop(active_clip);
    }

    // Subtle vertical divider between left list column and right detail pane.
    let divider_x = layout.left_column.right();
    draw_line_gdi(
        hdc,
        (divider_x, 0),
        (divider_x, footer_y),
        plan.surface_tokens.border,
        1,
    );

    // Search input subtle outline.
    let search_radius = layout.dpi.logical_to_physical(6);
    stroke_rect_gdi(
        hdc,
        layout.search.box_rect,
        plan.surface_tokens.border,
        1,
        search_radius,
    );

    // Outer 1px border around panel.
    stroke_rect_gdi(hdc, layout.window, plan.surface_tokens.border, 1, 0);

    // Bottom mode-local keyboard hint bar.
    paint_keyboard_hint_bar(hdc, plan, layout, footer_y, footer_height);
}

fn paint_keyboard_hint_bar(
    hdc: HDC,
    plan: &RenderPlan,
    layout: &LayoutGeometry,
    footer_y: i32,
    footer_height: i32,
) {
    let footer_rect = PixelRect::new(0, footer_y, layout.window.width, footer_height);
    fill_rect_gdi(hdc, footer_rect, plan.surface_tokens.surface_subtle, 0);
    draw_line_gdi(
        hdc,
        (0, footer_y),
        (layout.window.width, footer_y),
        plan.surface_tokens.border,
        1,
    );

    if plan.keyboard_hints.is_empty() {
        return;
    }

    let summary = plan
        .keyboard_hints
        .iter()
        .take(5)
        .map(|hint| format!("{} {}", hint.key, hint.label))
        .collect::<Vec<_>>()
        .join("   ·   ");

    let pad_x = layout.dpi.logical_to_physical(16);
    let text_rect = PixelRect::new(
        pad_x,
        footer_y,
        layout.window.width.saturating_sub(pad_x * 2).max(1),
        footer_height,
    );
    let style = DrawTextStyle {
        color: plan.surface_tokens.text_muted,
        size: (11.0 * layout.dpi.as_f32()).max(9.0),
        weight: FontWeight::Regular,
        family: "Segoe UI".to_owned(),
    };
    draw_text_gdi(hdc, text_rect, &summary, &style, false, false);
}

fn is_chip_or_button_rect(rect: PixelRect, plan: &RenderPlan, layout: &LayoutGeometry) -> bool {
    if plan.chips.iter().any(|chip| chip.rect == rect)
        || plan.buttons.iter().any(|button| button.rect == rect)
    {
        return true;
    }
    if let Some(cal_rect) = plan.calendar_rect
        && cal_rect.contains(rect)
    {
        return true;
    }
    let button_h = layout.dpi.logical_to_physical(36);
    rect.x >= layout.right_column.x && (rect.height - button_h).abs() <= 2
}

fn is_badge_rect(rect: PixelRect, plan: &RenderPlan, layout: &LayoutGeometry) -> bool {
    let badge_w = layout.dpi.logical_to_physical(56);
    !plan.shortcut_badges.is_empty()
        && rect.width <= badge_w
        && rect.x > 0
        && rect.right() <= layout.left_column.right()
}

fn bitmap_background_for_rect(
    rect: PixelRect,
    plan: &RenderPlan,
    layout: &LayoutGeometry,
) -> Color {
    if layout.left_column.contains(rect) {
        let on_selected_row = plan.commands.iter().any(|cmd| {
            matches!(
                cmd,
                D2dDrawCommand::FillRect {
                    rect: fill_rect,
                    color,
                    ..
                } if *color == plan.surface_tokens.selected_row_background && fill_rect.contains(rect)
            )
        });
        if on_selected_row {
            plan.surface_tokens.selected_row_background
        } else {
            plan.surface_tokens.surface
        }
    } else {
        plan.surface_tokens.card_background
    }
}

fn fill_rect_gdi(hdc: HDC, rect: PixelRect, color: Color, radius: i32) {
    let brush = OwnedBrush::solid(color);
    if radius <= 0 {
        let win_rect = to_win_rect(rect);
        unsafe {
            let _ = FillRect(hdc, &win_rect, brush.0);
        }
        return;
    }
    let pen = OwnedPen::solid(1, color);
    let diameter = (radius * 2).min(rect.width).min(rect.height).max(2);
    unsafe {
        let prev_brush = SelectObject(hdc, brush.0 as HGDIOBJ);
        let prev_pen = SelectObject(hdc, pen.0 as HGDIOBJ);
        let _ = RoundRect(
            hdc,
            rect.x,
            rect.y,
            rect.right(),
            rect.bottom(),
            diameter,
            diameter,
        );
        let _ = SelectObject(hdc, prev_pen);
        let _ = SelectObject(hdc, prev_brush);
    }
}

fn stroke_rect_gdi(hdc: HDC, rect: PixelRect, color: Color, width: i32, radius: i32) {
    let pen = OwnedPen::solid(width, color);
    unsafe {
        let prev_brush = SelectObject(hdc, GetStockObject(NULL_BRUSH));
        let prev_pen = SelectObject(hdc, pen.0 as HGDIOBJ);
        let diameter = if radius > 0 {
            (radius * 2).min(rect.width).min(rect.height).max(2)
        } else {
            0
        };
        let _ = RoundRect(
            hdc,
            rect.x,
            rect.y,
            rect.right(),
            rect.bottom(),
            diameter,
            diameter,
        );
        let _ = SelectObject(hdc, prev_pen);
        let _ = SelectObject(hdc, prev_brush);
    }
}

fn draw_bitmap_gdi(hdc: HDC, rect: PixelRect, bitmap: &DecodedBitmap, background: Color) {
    if rect.is_empty() || bitmap.width == 0 || bitmap.height == 0 {
        return;
    }
    let expected = (bitmap.width as usize)
        .saturating_mul(bitmap.height as usize)
        .saturating_mul(4);
    if bitmap.bgra.len() != expected {
        return;
    }
    let dest = fit_media_rect(rect, bitmap.width, bitmap.height);
    if dest.is_empty() {
        return;
    }

    let composited = composite_bitmap_over_bgra(
        bitmap,
        [
            background.red,
            background.green,
            background.blue,
            background.alpha,
        ],
    );

    let bmi = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: bitmap.width as i32,
            biHeight: -(bitmap.height as i32), // top-down 32bpp BGRA DIB
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            biSizeImage: 0,
            biXPelsPerMeter: 0,
            biYPelsPerMeter: 0,
            biClrUsed: 0,
            biClrImportant: 0,
        },
        bmiColors: [RGBQUAD {
            rgbBlue: 0,
            rgbGreen: 0,
            rgbRed: 0,
            rgbReserved: 0,
        }],
    };

    unsafe {
        let prev_mode = SetStretchBltMode(hdc, HALFTONE);
        let _ = SetBrushOrgEx(hdc, 0, 0, null_mut());
        let _ = StretchDIBits(
            hdc,
            dest.x,
            dest.y,
            dest.width,
            dest.height,
            0,
            0,
            bitmap.width as i32,
            bitmap.height as i32,
            composited.as_ptr().cast(),
            &bmi,
            DIB_RGB_COLORS,
            SRCCOPY,
        );
        if prev_mode != 0 {
            let _ = SetStretchBltMode(hdc, prev_mode);
        }
    }
}

fn draw_line_gdi(hdc: HDC, from: (i32, i32), to: (i32, i32), color: Color, width: i32) {
    let pen = OwnedPen::solid(width, color);
    unsafe {
        let prev_pen = SelectObject(hdc, pen.0 as HGDIOBJ);
        let _ = MoveToEx(hdc, from.0, from.1, null_mut());
        let _ = LineTo(hdc, to.0, to.1);
        let _ = SelectObject(hdc, prev_pen);
    }
}

fn draw_icon_gdi(hdc: HDC, rect: PixelRect, name: &str, color: Color, stroke_width: i32) {
    let pen = OwnedPen::solid(stroke_width.max(1), color);
    unsafe {
        let prev_brush = SelectObject(hdc, GetStockObject(NULL_BRUSH));
        let prev_pen = SelectObject(hdc, pen.0 as HGDIOBJ);
        match name {
            "search" => {
                let circle_d = (rect.width.min(rect.height) * 7) / 10;
                let cx_left = rect.x + 1;
                let cy_top = rect.y + 1;
                let cx_right = cx_left + circle_d;
                let cy_bottom = cy_top + circle_d;
                let _ = Ellipse(hdc, cx_left, cy_top, cx_right, cy_bottom);
                let _ = MoveToEx(hdc, cx_right - 2, cy_bottom - 2, null_mut());
                let _ = LineTo(hdc, rect.right() - 1, rect.bottom() - 1);
            }
            "sc-filter" => {
                // Three descending horizontal filter lines.
                let w = rect.width.max(6);
                let h = rect.height.max(6);
                let y1 = rect.y + h / 4;
                let y2 = rect.y + h / 2;
                let y3 = rect.y + (h * 3) / 4;
                let _ = MoveToEx(hdc, rect.x + 1, y1, null_mut());
                let _ = LineTo(hdc, rect.right() - 1, y1);
                let _ = MoveToEx(hdc, rect.x + w / 5, y2, null_mut());
                let _ = LineTo(hdc, rect.right() - w / 5, y2);
                let _ = MoveToEx(hdc, rect.x + (w * 2) / 5, y3, null_mut());
                let _ = LineTo(hdc, rect.right() - (w * 2) / 5, y3);
            }
            "sc-date" => {
                // Compact calendar outline with header bar and binding pins.
                let w = rect.width.max(8);
                let h = rect.height.max(8);
                let top = rect.y + 2;
                let _ = RoundRect(
                    hdc,
                    rect.x + 1,
                    top,
                    rect.right() - 1,
                    rect.bottom() - 1,
                    3,
                    3,
                );
                let header_y = top + (h - 3) / 3;
                let _ = MoveToEx(hdc, rect.x + 1, header_y, null_mut());
                let _ = LineTo(hdc, rect.right() - 1, header_y);
                let pin_l = rect.x + w / 3;
                let pin_r = rect.right() - w / 3;
                let _ = MoveToEx(hdc, pin_l, rect.y, null_mut());
                let _ = LineTo(hdc, pin_l, top + 2);
                let _ = MoveToEx(hdc, pin_r, rect.y, null_mut());
                let _ = LineTo(hdc, pin_r, top + 2);
            }
            "sc-semantic" => {
                // Crisp 4-point semantic sparkle glyph.
                let cx = rect.x + rect.width / 2;
                let cy = rect.y + rect.height / 2;
                let rx = (rect.width / 2 - 1).max(2);
                let ry = (rect.height / 2 - 1).max(2);
                let diag_x = (rx / 2).max(1);
                let diag_y = (ry / 2).max(1);
                let _ = MoveToEx(hdc, cx, cy - ry, null_mut());
                let _ = LineTo(hdc, cx, cy + ry);
                let _ = MoveToEx(hdc, cx - rx, cy, null_mut());
                let _ = LineTo(hdc, cx + rx, cy);
                let _ = MoveToEx(hdc, cx - diag_x, cy - diag_y, null_mut());
                let _ = LineTo(hdc, cx + diag_x, cy + diag_y);
                let _ = MoveToEx(hdc, cx + diag_x, cy - diag_y, null_mut());
                let _ = LineTo(hdc, cx - diag_x, cy + diag_y);
            }
            "row-icon-executable" | "row-icon-clickonce" => {
                // Rounded 18x18 monochrome app window badge with titlebar divider.
                let _ = RoundRect(
                    hdc,
                    rect.x + 1,
                    rect.y + 1,
                    rect.right() - 1,
                    rect.bottom() - 1,
                    5,
                    5,
                );
                let bar_y = rect.y + (rect.height / 3).max(4);
                let _ = MoveToEx(hdc, rect.x + 2, bar_y, null_mut());
                let _ = LineTo(hdc, rect.right() - 2, bar_y);
            }
            "row-icon-shortcut" => {
                // Rounded monochrome badge with diagonal shortcut arrow.
                let _ = RoundRect(
                    hdc,
                    rect.x + 1,
                    rect.y + 1,
                    rect.right() - 1,
                    rect.bottom() - 1,
                    5,
                    5,
                );
                let pad = (rect.width / 4).max(3);
                let left = rect.x + pad;
                let right = rect.right() - pad;
                let top = rect.y + pad;
                let bottom = rect.bottom() - pad;
                let _ = MoveToEx(hdc, left, bottom, null_mut());
                let _ = LineTo(hdc, right, top);
                let _ = MoveToEx(hdc, right - 3, top, null_mut());
                let _ = LineTo(hdc, right, top);
                let _ = LineTo(hdc, right, top + 3);
            }
            "row-icon-directory" => {
                // Monochrome rounded folder outline.
                let tab_h = (rect.height / 4).max(3);
                let tab_r = rect.x + (rect.width / 2).max(5);
                let _ = RoundRect(
                    hdc,
                    rect.x + 1,
                    rect.y + tab_h,
                    rect.right() - 1,
                    rect.bottom() - 1,
                    4,
                    4,
                );
                let _ = MoveToEx(hdc, rect.x + 2, rect.y + tab_h, null_mut());
                let _ = LineTo(hdc, rect.x + 3, rect.y + 2);
                let _ = LineTo(hdc, tab_r, rect.y + 2);
                let _ = LineTo(hdc, tab_r + 2, rect.y + tab_h);
            }
            "row-icon-document" => {
                // Monochrome rounded page with two crisp text lines.
                let _ = RoundRect(
                    hdc,
                    rect.x + 2,
                    rect.y + 1,
                    rect.right() - 2,
                    rect.bottom() - 1,
                    4,
                    4,
                );
                let y1 = rect.y + (rect.height * 2) / 5;
                let y2 = rect.y + (rect.height * 3) / 5;
                let _ = MoveToEx(hdc, rect.x + 5, y1, null_mut());
                let _ = LineTo(hdc, rect.right() - 5, y1);
                let _ = MoveToEx(hdc, rect.x + 5, y2, null_mut());
                let _ = LineTo(hdc, rect.right() - 6, y2);
            }
            "row-icon-web-link" => {
                // Monochrome globe outline with equator & vertical axis.
                let _ = Ellipse(
                    hdc,
                    rect.x + 1,
                    rect.y + 1,
                    rect.right() - 1,
                    rect.bottom() - 1,
                );
                let cx = rect.x + rect.width / 2;
                let cy = rect.y + rect.height / 2;
                let _ = MoveToEx(hdc, rect.x + 2, cy, null_mut());
                let _ = LineTo(hdc, rect.right() - 2, cy);
                let _ = MoveToEx(hdc, cx, rect.y + 2, null_mut());
                let _ = LineTo(hdc, cx, rect.bottom() - 2);
            }
            "row-icon-generic" => {
                // Rounded monochrome command badge with subtle `>` prompt chevron.
                let _ = RoundRect(
                    hdc,
                    rect.x + 1,
                    rect.y + 1,
                    rect.right() - 1,
                    rect.bottom() - 1,
                    5,
                    5,
                );
                let cx = rect.x + rect.width / 2;
                let cy = rect.y + rect.height / 2;
                let _ = MoveToEx(hdc, cx - 2, cy - 3, null_mut());
                let _ = LineTo(hdc, cx + 2, cy);
                let _ = LineTo(hdc, cx - 2, cy + 3);
            }
            _ => {
                let _ = RoundRect(hdc, rect.x, rect.y, rect.right(), rect.bottom(), 6, 6);
                let _ = MoveToEx(hdc, rect.x + 4, rect.bottom() - 4, null_mut());
                let _ = LineTo(hdc, rect.x + rect.width / 2, rect.y + rect.height / 2);
                let _ = LineTo(hdc, rect.right() - 4, rect.bottom() - 4);
            }
        }
        let _ = SelectObject(hdc, prev_pen);
        let _ = SelectObject(hdc, prev_brush);
    }
}

fn draw_text_gdi(
    hdc: HDC,
    rect: PixelRect,
    text: &str,
    style: &DrawTextStyle,
    centered: bool,
    right_aligned: bool,
) {
    let font = OwnedFont(create_gdi_font(
        &style.family,
        style.size.round() as i32,
        style.weight,
    ));
    let wide = to_wide_chars(text);
    if wide.is_empty() {
        return;
    }

    let pad = if centered || right_aligned { 4 } else { 8 };
    let mut win_rect = to_win_rect(PixelRect::new(
        rect.x.saturating_add(pad),
        rect.y,
        rect.width.saturating_sub(pad * 2).max(1),
        rect.height,
    ));

    let is_single_line = (rect.height as f32) <= style.size * 2.4;
    let mut flags = DT_NOPREFIX | DT_END_ELLIPSIS;
    if centered {
        flags |= DT_CENTER | DT_VCENTER | DT_SINGLELINE;
    } else if right_aligned {
        flags |= DT_RIGHT | DT_VCENTER | DT_SINGLELINE;
    } else if is_single_line {
        flags |= DT_LEFT | DT_VCENTER | DT_SINGLELINE;
    } else {
        flags |= DT_LEFT | DT_WORDBREAK;
    }

    unsafe {
        let prev_font = if font.0.is_null() {
            null_mut()
        } else {
            SelectObject(hdc, font.0 as HGDIOBJ)
        };
        let _ = SetTextColor(hdc, color_to_colorref(style.color));
        let _ = DrawTextW(hdc, wide.as_ptr(), wide.len() as i32, &mut win_rect, flags);
        if !prev_font.is_null() {
            let _ = SelectObject(hdc, prev_font);
        }
    }
}
