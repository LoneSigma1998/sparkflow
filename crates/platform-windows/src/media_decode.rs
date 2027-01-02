//! Bounded, non-reparse pure-Rust PNG and BMP image decoder producing crisp
//! BGRA32 bitmaps (`<= 512×512`) for Windows right-pane media previews.
//!
//! Runs strictly on the background media worker thread (`sf-win-media`), never
//! on the Win32 UI thread. Zero `unsafe` code so macOS, Linux, and Windows CI
//! execute identical decoding and quota tests.

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use flate2::read::ZlibDecoder;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum raw image file size read from disk (10 MiB).
pub const MAX_MEDIA_FILE_BYTES: u64 = 10 * 1024 * 1024;
/// Maximum accepted source image width or height before decoding (4,096 px).
pub const MAX_SOURCE_DIM: u32 = 4_096;
/// Maximum accepted source image pixel count (`width * height <= 4,194,304`).
pub const MAX_DECODED_PIXELS: u64 = 4_194_304;
/// Maximum decoded thumbnail dimension in either axis after downscaling (`512×512`).
pub const MAX_OUTPUT_DIM: u32 = 512;

const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

/// Decoded top-down 32-bit BGRA bitmap ready for Win32 `StretchDIBits` or
/// software compositing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecodedBitmap {
    pub width: u32,
    pub height: u32,
    pub bgra: Vec<u8>,
}

impl DecodedBitmap {
    /// Constructs a validated [`DecodedBitmap`] from raw BGRA32 pixels.
    pub fn from_bgra(width: u32, height: u32, bgra: Vec<u8>) -> Result<Self, MediaDecodeError> {
        if width == 0 || height == 0 {
            return Err(MediaDecodeError::InvalidHeader(
                "bitmap dimensions must be positive".into(),
            ));
        }
        let expected = (width as usize)
            .checked_mul(height as usize)
            .and_then(|px| px.checked_mul(4))
            .ok_or(MediaDecodeError::PixelBudgetExceeded)?;
        if bgra.len() != expected {
            return Err(MediaDecodeError::CorruptData(format!(
                "bgra length {} does not match {}x{}x4",
                bgra.len(),
                width,
                height
            )));
        }
        Ok(Self {
            width,
            height,
            bgra,
        })
    }

    /// Total heap byte footprint of the decoded BGRA pixel buffer.
    #[must_use]
    pub fn byte_len(&self) -> usize {
        self.bgra.len()
    }

    /// Returns the `[B, G, R, A]` pixel at `(x, y)` if in bounds.
    #[must_use]
    pub fn pixel_at(&self, x: u32, y: u32) -> Option<[u8; 4]> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let idx = ((y as usize) * (self.width as usize) + (x as usize)) * 4;
        let slice = self.bgra.get(idx..idx + 4)?;
        Some([slice[0], slice[1], slice[2], slice[3]])
    }
}

/// Serde adapter for `Arc<DecodedBitmap>` (workspace `serde` does not enable `rc`).
pub(crate) mod arc_bitmap_serde {
    use std::sync::Arc;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::DecodedBitmap;

    pub(crate) fn serialize<S>(value: &Arc<DecodedBitmap>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        value.as_ref().serialize(serializer)
    }

    pub(crate) fn deserialize<'de, D>(deserializer: D) -> Result<Arc<DecodedBitmap>, D::Error>
    where
        D: Deserializer<'de>,
    {
        DecodedBitmap::deserialize(deserializer).map(Arc::new)
    }
}

/// Fail-closed media decode rejection reasons.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MediaDecodeError {
    #[error("symlink or reparse point rejected")]
    SymlinkOrReparsePoint,
    #[error("media path is not a regular file")]
    NotRegularFile,
    #[error("media file exceeds {MAX_MEDIA_FILE_BYTES} byte limit")]
    FileTooLarge,
    #[error("media I/O failed: {0}")]
    Io(String),
    #[error("unsupported image format")]
    UnsupportedFormat,
    #[error("invalid image header: {0}")]
    InvalidHeader(String),
    #[error("source dimensions exceed {MAX_SOURCE_DIM}px limit")]
    DimensionsExceeded,
    #[error("source pixel count exceeds {MAX_DECODED_PIXELS} limit")]
    PixelBudgetExceeded,
    #[error("corrupt image data: {0}")]
    CorruptData(String),
}

/// Reads and decodes a local PNG or BMP image file with strict non-reparse and
/// size/dimension/pixel quotas, downscaling to `<= 512×512` BGRA32.
///
/// Must ONLY be called from a background worker thread (never on the UI thread).
pub fn decode_media_file(path: &Path) -> Result<DecodedBitmap, MediaDecodeError> {
    let link_meta =
        fs::symlink_metadata(path).map_err(|err| MediaDecodeError::Io(err.to_string()))?;
    if is_symlink_or_reparse(&link_meta) {
        return Err(MediaDecodeError::SymlinkOrReparsePoint);
    }
    if !link_meta.file_type().is_file() {
        return Err(MediaDecodeError::NotRegularFile);
    }
    if link_meta.len() == 0 {
        return Err(MediaDecodeError::InvalidHeader("empty file".into()));
    }
    if link_meta.len() > MAX_MEDIA_FILE_BYTES {
        return Err(MediaDecodeError::FileTooLarge);
    }

    let file = File::open(path).map_err(|err| MediaDecodeError::Io(err.to_string()))?;
    let opened_meta = file
        .metadata()
        .map_err(|err| MediaDecodeError::Io(err.to_string()))?;
    if !opened_meta.file_type().is_file() {
        return Err(MediaDecodeError::NotRegularFile);
    }
    if opened_meta.len() > MAX_MEDIA_FILE_BYTES {
        return Err(MediaDecodeError::FileTooLarge);
    }

    let mut bytes = Vec::with_capacity((opened_meta.len() as usize).min(64 * 1024));
    file.take(MAX_MEDIA_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|err| MediaDecodeError::Io(err.to_string()))?;
    if bytes.len() as u64 > MAX_MEDIA_FILE_BYTES {
        return Err(MediaDecodeError::FileTooLarge);
    }

    decode_media_bytes(&bytes)
}

#[cfg(windows)]
fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

/// Decodes raw PNG or BMP bytes into a bounded `<= 512×512` BGRA32 [`DecodedBitmap`].
pub fn decode_media_bytes(bytes: &[u8]) -> Result<DecodedBitmap, MediaDecodeError> {
    if bytes.len() as u64 > MAX_MEDIA_FILE_BYTES {
        return Err(MediaDecodeError::FileTooLarge);
    }
    if bytes.starts_with(&PNG_SIGNATURE) {
        return decode_png(bytes);
    }
    if bytes.len() >= 2 && bytes[0] == b'B' && bytes[1] == b'M' {
        return decode_bmp(bytes);
    }
    Err(MediaDecodeError::UnsupportedFormat)
}

fn validate_dimensions(width: u32, height: u32) -> Result<(), MediaDecodeError> {
    if width == 0 || height == 0 {
        return Err(MediaDecodeError::InvalidHeader(
            "zero width or height".into(),
        ));
    }
    if width > MAX_SOURCE_DIM || height > MAX_SOURCE_DIM {
        return Err(MediaDecodeError::DimensionsExceeded);
    }
    let pixels = u64::from(width).saturating_mul(u64::from(height));
    if pixels > MAX_DECODED_PIXELS {
        return Err(MediaDecodeError::PixelBudgetExceeded);
    }
    Ok(())
}

/// Decodes an 8-bit non-interlaced PNG (Grayscale, RGB, Indexed/PLTE,
/// Grayscale+Alpha, RGBA) supporting all 5 scanline filters (None/Sub/Up/Average/Paeth).
fn decode_png(bytes: &[u8]) -> Result<DecodedBitmap, MediaDecodeError> {
    let mut pos = PNG_SIGNATURE.len();
    let mut ihdr: Option<(u32, u32, u8)> = None;
    let mut palette: Option<Vec<[u8; 3]>> = None;
    let mut trns: Option<Vec<u8>> = None;
    let mut idat = Vec::new();
    let mut saw_iend = false;

    while pos < bytes.len() {
        if pos.saturating_add(12) > bytes.len() {
            return Err(MediaDecodeError::CorruptData("truncated PNG chunk".into()));
        }
        let len = u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
            as usize;
        let chunk_type = &bytes[pos + 4..pos + 8];
        let data_start = pos + 8;
        let data_end = data_start
            .checked_add(len)
            .ok_or_else(|| MediaDecodeError::CorruptData("chunk length overflow".into()))?;
        let next_pos = data_end
            .checked_add(4)
            .ok_or_else(|| MediaDecodeError::CorruptData("chunk CRC overflow".into()))?;
        if next_pos > bytes.len() {
            return Err(MediaDecodeError::CorruptData(
                "PNG chunk exceeds file size".into(),
            ));
        }
        let data = &bytes[data_start..data_end];
        pos = next_pos;

        match chunk_type {
            b"IHDR" => {
                if ihdr.is_some() || data.len() != 13 {
                    return Err(MediaDecodeError::InvalidHeader(
                        "invalid or duplicate IHDR".into(),
                    ));
                }
                let width = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                let height = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
                validate_dimensions(width, height)?;
                let bit_depth = data[8];
                let color_type = data[9];
                let compression = data[10];
                let filter_method = data[11];
                let interlace = data[12];
                if bit_depth != 8 {
                    return Err(MediaDecodeError::InvalidHeader(format!(
                        "unsupported PNG bit depth {bit_depth}"
                    )));
                }
                if !matches!(color_type, 0 | 2 | 3 | 4 | 6) {
                    return Err(MediaDecodeError::InvalidHeader(format!(
                        "unsupported PNG color type {color_type}"
                    )));
                }
                if compression != 0 || filter_method != 0 || interlace != 0 {
                    return Err(MediaDecodeError::InvalidHeader(
                        "unsupported PNG compression, filter, or interlace mode".into(),
                    ));
                }
                ihdr = Some((width, height, color_type));
            }
            b"PLTE" => {
                if data.is_empty() || !data.len().is_multiple_of(3) || data.len() > 256 * 3 {
                    return Err(MediaDecodeError::InvalidHeader("invalid PLTE chunk".into()));
                }
                let entries = data.as_chunks::<3>().0.to_vec();
                palette = Some(entries);
            }
            b"tRNS" => {
                if data.len() > 256 {
                    return Err(MediaDecodeError::InvalidHeader("invalid tRNS chunk".into()));
                }
                trns = Some(data.to_vec());
            }
            b"IDAT" => {
                if ihdr.is_none() {
                    return Err(MediaDecodeError::InvalidHeader("IDAT before IHDR".into()));
                }
                if idat.len().saturating_add(data.len()) as u64 > MAX_MEDIA_FILE_BYTES {
                    return Err(MediaDecodeError::FileTooLarge);
                }
                idat.extend_from_slice(data);
            }
            b"IEND" => {
                saw_iend = true;
                break;
            }
            _ => {}
        }
    }

    let Some((width, height, color_type)) = ihdr else {
        return Err(MediaDecodeError::InvalidHeader("missing IHDR".into()));
    };
    if !saw_iend || idat.is_empty() {
        return Err(MediaDecodeError::CorruptData(
            "missing IDAT or IEND chunk".into(),
        ));
    }

    let channels: usize = match color_type {
        0 | 3 => 1,
        2 => 3,
        4 => 2,
        6 => 4,
        _ => unreachable!(),
    };
    if color_type == 3 && palette.is_none() {
        return Err(MediaDecodeError::InvalidHeader(
            "indexed PNG missing PLTE chunk".into(),
        ));
    }

    let row_bytes = (width as usize)
        .checked_mul(channels)
        .ok_or(MediaDecodeError::PixelBudgetExceeded)?;
    let stride = row_bytes
        .checked_add(1)
        .ok_or(MediaDecodeError::PixelBudgetExceeded)?;
    let expected_raw = stride
        .checked_mul(height as usize)
        .ok_or(MediaDecodeError::PixelBudgetExceeded)?;

    let mut raw = Vec::with_capacity(expected_raw.min(256 * 1024));
    ZlibDecoder::new(idat.as_slice())
        .take((expected_raw as u64).saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|err| MediaDecodeError::CorruptData(format!("zlib inflate failed: {err}")))?;
    if raw.len() != expected_raw {
        return Err(MediaDecodeError::CorruptData(format!(
            "inflated PNG length {} != expected {}",
            raw.len(),
            expected_raw
        )));
    }

    let mut prev_row = vec![0u8; row_bytes];
    let mut cur_row = vec![0u8; row_bytes];
    let mut bgra = vec![0u8; (width as usize) * (height as usize) * 4];
    let pal = palette.as_deref().unwrap_or(&[]);
    let alpha_table = trns.as_deref().unwrap_or(&[]);

    for y in 0..height as usize {
        let scanline = &raw[y * stride..(y + 1) * stride];
        let filter = scanline[0];
        let filtered = &scanline[1..];
        unfilter_png_row(filter, filtered, &prev_row, &mut cur_row, channels)?;

        let dst_row = &mut bgra[y * (width as usize) * 4..(y + 1) * (width as usize) * 4];
        match color_type {
            0 => {
                for (x, &gray) in cur_row.iter().enumerate() {
                    let o = x * 4;
                    dst_row[o] = gray;
                    dst_row[o + 1] = gray;
                    dst_row[o + 2] = gray;
                    dst_row[o + 3] = 0xFF;
                }
            }
            2 => {
                for (x, rgb) in cur_row.as_chunks::<3>().0.iter().enumerate() {
                    let o = x * 4;
                    dst_row[o] = rgb[2];
                    dst_row[o + 1] = rgb[1];
                    dst_row[o + 2] = rgb[0];
                    dst_row[o + 3] = 0xFF;
                }
            }
            3 => {
                for (x, &idx) in cur_row.iter().enumerate() {
                    let rgb = *pal.get(usize::from(idx)).ok_or_else(|| {
                        MediaDecodeError::CorruptData(format!("PLTE index {idx} out of range"))
                    })?;
                    let alpha = alpha_table.get(usize::from(idx)).copied().unwrap_or(0xFF);
                    let o = x * 4;
                    dst_row[o] = rgb[2];
                    dst_row[o + 1] = rgb[1];
                    dst_row[o + 2] = rgb[0];
                    dst_row[o + 3] = alpha;
                }
            }
            4 => {
                for (x, ga) in cur_row.as_chunks::<2>().0.iter().enumerate() {
                    let o = x * 4;
                    dst_row[o] = ga[0];
                    dst_row[o + 1] = ga[0];
                    dst_row[o + 2] = ga[0];
                    dst_row[o + 3] = ga[1];
                }
            }
            6 => {
                for (x, rgba) in cur_row.as_chunks::<4>().0.iter().enumerate() {
                    let o = x * 4;
                    dst_row[o] = rgba[2];
                    dst_row[o + 1] = rgba[1];
                    dst_row[o + 2] = rgba[0];
                    dst_row[o + 3] = rgba[3];
                }
            }
            _ => unreachable!(),
        }
        std::mem::swap(&mut prev_row, &mut cur_row);
    }

    Ok(downscale_bgra_if_needed(width, height, bgra))
}

fn unfilter_png_row(
    filter: u8,
    filtered: &[u8],
    prev: &[u8],
    out: &mut [u8],
    bpp: usize,
) -> Result<(), MediaDecodeError> {
    match filter {
        0 => out.copy_from_slice(filtered),
        1 => {
            for i in 0..filtered.len() {
                let left = if i >= bpp { out[i - bpp] } else { 0 };
                out[i] = filtered[i].wrapping_add(left);
            }
        }
        2 => {
            for i in 0..filtered.len() {
                out[i] = filtered[i].wrapping_add(prev[i]);
            }
        }
        3 => {
            for i in 0..filtered.len() {
                let left = if i >= bpp { u16::from(out[i - bpp]) } else { 0 };
                let up = u16::from(prev[i]);
                let avg = ((left + up) >> 1) as u8;
                out[i] = filtered[i].wrapping_add(avg);
            }
        }
        4 => {
            for i in 0..filtered.len() {
                let a = if i >= bpp { out[i - bpp] } else { 0 };
                let b = prev[i];
                let c = if i >= bpp { prev[i - bpp] } else { 0 };
                out[i] = filtered[i].wrapping_add(paeth_predictor(a, b, c));
            }
        }
        other => {
            return Err(MediaDecodeError::CorruptData(format!(
                "unsupported PNG scanline filter {other}"
            )));
        }
    }
    Ok(())
}

#[inline]
fn paeth_predictor(a: u8, b: u8, c: u8) -> u8 {
    let ai = i32::from(a);
    let bi = i32::from(b);
    let ci = i32::from(c);
    let p = ai + bi - ci;
    let pa = (p - ai).abs();
    let pb = (p - bi).abs();
    let pc = (p - ci).abs();
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

/// Decodes a 24-bit or 32-bit uncompressed DIB BMP (`BI_RGB`), supporting both
/// bottom-up (`biHeight > 0`) and top-down (`biHeight < 0`) scanline layouts.
fn decode_bmp(bytes: &[u8]) -> Result<DecodedBitmap, MediaDecodeError> {
    if bytes.len() < 54 {
        return Err(MediaDecodeError::InvalidHeader(
            "BMP header shorter than 54 bytes".into(),
        ));
    }
    let pixel_offset = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]) as usize;
    let dib_size = u32::from_le_bytes([bytes[14], bytes[15], bytes[16], bytes[17]]) as usize;
    if dib_size < 40 || 14usize.saturating_add(dib_size) > bytes.len() {
        return Err(MediaDecodeError::InvalidHeader(
            "unsupported BMP DIB header size".into(),
        ));
    }
    let raw_w = i32::from_le_bytes([bytes[18], bytes[19], bytes[20], bytes[21]]);
    let raw_h = i32::from_le_bytes([bytes[22], bytes[23], bytes[24], bytes[25]]);
    let planes = u16::from_le_bytes([bytes[26], bytes[27]]);
    let bit_count = u16::from_le_bytes([bytes[28], bytes[29]]);
    let compression = u32::from_le_bytes([bytes[30], bytes[31], bytes[32], bytes[33]]);

    if raw_w <= 0 || raw_h == 0 || raw_h == i32::MIN {
        return Err(MediaDecodeError::InvalidHeader(
            "invalid BMP dimensions".into(),
        ));
    }
    if planes != 1 {
        return Err(MediaDecodeError::InvalidHeader(format!(
            "unsupported BMP planes {planes}"
        )));
    }
    if !matches!(bit_count, 24 | 32) {
        return Err(MediaDecodeError::InvalidHeader(format!(
            "unsupported BMP bit depth {bit_count}"
        )));
    }
    if compression != 0 {
        return Err(MediaDecodeError::InvalidHeader(format!(
            "unsupported BMP compression {compression}"
        )));
    }

    let width = raw_w as u32;
    let top_down = raw_h < 0;
    let height = raw_h.unsigned_abs();
    validate_dimensions(width, height)?;

    let bytes_per_pixel = usize::from(bit_count / 8);
    let raw_stride = (width as usize)
        .checked_mul(bytes_per_pixel)
        .ok_or(MediaDecodeError::PixelBudgetExceeded)?;
    let row_stride = (raw_stride
        .checked_add(3)
        .ok_or(MediaDecodeError::PixelBudgetExceeded)?)
        & !3;
    let pixel_bytes = row_stride
        .checked_mul(height as usize)
        .ok_or(MediaDecodeError::PixelBudgetExceeded)?;
    let pixel_end = pixel_offset
        .checked_add(pixel_bytes)
        .ok_or(MediaDecodeError::PixelBudgetExceeded)?;
    if pixel_offset < 14 + dib_size || pixel_end > bytes.len() {
        return Err(MediaDecodeError::CorruptData(
            "BMP pixel payload exceeds file bounds".into(),
        ));
    }

    let mut bgra = vec![0u8; (width as usize) * (height as usize) * 4];
    for y in 0..height as usize {
        let src_row_idx = if top_down {
            y
        } else {
            (height as usize) - 1 - y
        };
        let src_start = pixel_offset + src_row_idx * row_stride;
        let src = &bytes[src_start..src_start + raw_stride];
        let dst = &mut bgra[y * (width as usize) * 4..(y + 1) * (width as usize) * 4];
        if bit_count == 24 {
            for (x, bgr) in src.as_chunks::<3>().0.iter().enumerate() {
                let o = x * 4;
                dst[o] = bgr[0];
                dst[o + 1] = bgr[1];
                dst[o + 2] = bgr[2];
                dst[o + 3] = 0xFF;
            }
        } else {
            dst.copy_from_slice(src);
        }
    }

    Ok(downscale_bgra_if_needed(width, height, bgra))
}

/// Downscales BGRA32 pixels using box averaging when either dimension exceeds
/// [`MAX_OUTPUT_DIM`], preserving aspect ratio inside `<= 512×512`.
fn downscale_bgra_if_needed(src_w: u32, src_h: u32, src: Vec<u8>) -> DecodedBitmap {
    if src_w <= MAX_OUTPUT_DIM && src_h <= MAX_OUTPUT_DIM {
        return DecodedBitmap {
            width: src_w,
            height: src_h,
            bgra: src,
        };
    }

    let (dst_w, dst_h) = if src_w >= src_h {
        let w = MAX_OUTPUT_DIM;
        let h = ((u64::from(src_h) * u64::from(MAX_OUTPUT_DIM)) / u64::from(src_w))
            .clamp(1, u64::from(MAX_OUTPUT_DIM)) as u32;
        (w, h)
    } else {
        let h = MAX_OUTPUT_DIM;
        let w = ((u64::from(src_w) * u64::from(MAX_OUTPUT_DIM)) / u64::from(src_h))
            .clamp(1, u64::from(MAX_OUTPUT_DIM)) as u32;
        (w, h)
    };

    let mut dst = vec![0u8; (dst_w as usize) * (dst_h as usize) * 4];
    for dy in 0..dst_h {
        let y0 = ((u64::from(dy) * u64::from(src_h)) / u64::from(dst_h)) as u32;
        let y1 = (((u64::from(dy + 1) * u64::from(src_h)) / u64::from(dst_h)) as u32)
            .max(y0 + 1)
            .min(src_h);
        for dx in 0..dst_w {
            let x0 = ((u64::from(dx) * u64::from(src_w)) / u64::from(dst_w)) as u32;
            let x1 = (((u64::from(dx + 1) * u64::from(src_w)) / u64::from(dst_w)) as u32)
                .max(x0 + 1)
                .min(src_w);

            let (mut sb, mut sg, mut sr, mut sa, mut count) = (0u64, 0u64, 0u64, 0u64, 0u64);
            for sy in y0..y1 {
                let row_base = (sy as usize) * (src_w as usize);
                for sx in x0..x1 {
                    let o = (row_base + (sx as usize)) * 4;
                    sb += u64::from(src[o]);
                    sg += u64::from(src[o + 1]);
                    sr += u64::from(src[o + 2]);
                    sa += u64::from(src[o + 3]);
                    count += 1;
                }
            }
            let out_o = ((dy as usize) * (dst_w as usize) + (dx as usize)) * 4;
            dst[out_o] = (sb / count) as u8;
            dst[out_o + 1] = (sg / count) as u8;
            dst[out_o + 2] = (sr / count) as u8;
            dst[out_o + 3] = (sa / count) as u8;
        }
    }

    DecodedBitmap {
        width: dst_w,
        height: dst_h,
        bgra: dst,
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::ZlibEncoder;

    use super::*;

    fn write_chunk(out: &mut Vec<u8>, tag: [u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(&tag);
        out.extend_from_slice(data);
        out.extend_from_slice(&[0u8; 4]);
    }

    fn build_png(
        width: u32,
        height: u32,
        color_type: u8,
        plte: Option<&[u8]>,
        trns: Option<&[u8]>,
        raw_scanlines: &[u8],
    ) -> Vec<u8> {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(raw_scanlines).expect("zlib write");
        let compressed = encoder.finish().expect("zlib finish");

        let mut png = Vec::new();
        png.extend_from_slice(&PNG_SIGNATURE);
        let mut ihdr = [0u8; 13];
        ihdr[0..4].copy_from_slice(&width.to_be_bytes());
        ihdr[4..8].copy_from_slice(&height.to_be_bytes());
        ihdr[8] = 8;
        ihdr[9] = color_type;
        write_chunk(&mut png, *b"IHDR", &ihdr);
        if let Some(p) = plte {
            write_chunk(&mut png, *b"PLTE", p);
        }
        if let Some(t) = trns {
            write_chunk(&mut png, *b"tRNS", t);
        }
        write_chunk(&mut png, *b"IDAT", &compressed);
        write_chunk(&mut png, *b"IEND", &[]);
        png
    }

    fn build_bmp_24(width: u32, height: u32, pixels_bgr_top_down: &[[u8; 3]]) -> Vec<u8> {
        let raw_stride = (width as usize) * 3;
        let row_stride = (raw_stride + 3) & !3;
        let pixel_bytes = row_stride * (height as usize);
        let file_size = 54 + pixel_bytes;

        let mut out = vec![0u8; file_size];
        out[0] = b'B';
        out[1] = b'M';
        out[2..6].copy_from_slice(&(file_size as u32).to_le_bytes());
        out[10..14].copy_from_slice(&54u32.to_le_bytes());
        out[14..18].copy_from_slice(&40u32.to_le_bytes());
        out[18..22].copy_from_slice(&(width as i32).to_le_bytes());
        out[22..26].copy_from_slice(&(height as i32).to_le_bytes()); // bottom-up
        out[26..28].copy_from_slice(&1u16.to_le_bytes());
        out[28..30].copy_from_slice(&24u16.to_le_bytes());

        for y in 0..height as usize {
            let dst_row = (height as usize) - 1 - y;
            let row_start = 54 + dst_row * row_stride;
            for x in 0..width as usize {
                let px = pixels_bgr_top_down[y * (width as usize) + x];
                out[row_start + x * 3..row_start + x * 3 + 3].copy_from_slice(&px);
            }
        }
        out
    }

    fn build_bmp_32_top_down(width: u32, height: u32, pixels_bgra: &[[u8; 4]]) -> Vec<u8> {
        let pixel_bytes = (width as usize) * (height as usize) * 4;
        let file_size = 54 + pixel_bytes;
        let mut out = vec![0u8; file_size];
        out[0] = b'B';
        out[1] = b'M';
        out[2..6].copy_from_slice(&(file_size as u32).to_le_bytes());
        out[10..14].copy_from_slice(&54u32.to_le_bytes());
        out[14..18].copy_from_slice(&40u32.to_le_bytes());
        out[18..22].copy_from_slice(&(width as i32).to_le_bytes());
        out[22..26].copy_from_slice(&(-(height as i32)).to_le_bytes()); // top-down
        out[26..28].copy_from_slice(&1u16.to_le_bytes());
        out[28..30].copy_from_slice(&32u16.to_le_bytes());
        for (i, px) in pixels_bgra.iter().enumerate() {
            out[54 + i * 4..54 + i * 4 + 4].copy_from_slice(px);
        }
        out
    }

    #[test]
    fn decodes_all_supported_png_color_types_and_scanline_filters() {
        // 1. RGBA with all 5 filters (None, Sub, Up, Average, Paeth) on a 2x5 image.
        let expected_rgba: Vec<[u8; 4]> = vec![
            [10, 20, 30, 255],
            [40, 50, 60, 250],
            [70, 80, 90, 240],
            [100, 110, 120, 230],
            [130, 140, 150, 220],
            [160, 170, 180, 210],
            [190, 200, 210, 200],
            [220, 230, 240, 190],
            [15, 35, 55, 180],
            [75, 95, 115, 170],
        ];
        let mut raw = Vec::new();
        let bpp = 4usize;
        let row_bytes = 2 * bpp;
        let mut prev = vec![0u8; row_bytes];
        for row in 0..5usize {
            let filter = row as u8;
            raw.push(filter);
            let mut cur = Vec::with_capacity(row_bytes);
            cur.extend_from_slice(&expected_rgba[row * 2]);
            cur.extend_from_slice(&expected_rgba[row * 2 + 1]);
            for i in 0..row_bytes {
                let left = if i >= bpp { cur[i - bpp] } else { 0 };
                let up = prev[i];
                let up_left = if i >= bpp { prev[i - bpp] } else { 0 };
                let encoded = match filter {
                    0 => cur[i],
                    1 => cur[i].wrapping_sub(left),
                    2 => cur[i].wrapping_sub(up),
                    3 => cur[i].wrapping_sub(((u16::from(left) + u16::from(up)) >> 1) as u8),
                    4 => cur[i].wrapping_sub(paeth_predictor(left, up, up_left)),
                    _ => unreachable!(),
                };
                raw.push(encoded);
            }
            prev = cur;
        }
        let rgba_png = build_png(2, 5, 6, None, None, &raw);
        let decoded = decode_media_bytes(&rgba_png).expect("decode RGBA PNG with all 5 filters");
        assert_eq!((decoded.width, decoded.height), (2, 5));
        for y in 0..5u32 {
            for x in 0..2u32 {
                let [r, g, b, a] = expected_rgba[(y * 2 + x) as usize];
                assert_eq!(decoded.pixel_at(x, y), Some([b, g, r, a]));
            }
        }

        // 2. RGB (color type 2)
        let rgb_png = build_png(2, 1, 2, None, None, &[0, 200, 100, 50, 10, 20, 30]);
        let rgb = decode_media_bytes(&rgb_png).expect("decode RGB PNG");
        assert_eq!(rgb.pixel_at(0, 0), Some([50, 100, 200, 255]));
        assert_eq!(rgb.pixel_at(1, 0), Some([30, 20, 10, 255]));

        // 3. Grayscale (color type 0)
        let gray_png = build_png(2, 1, 0, None, None, &[0, 42, 200]);
        let gray = decode_media_bytes(&gray_png).expect("decode Grayscale PNG");
        assert_eq!(gray.pixel_at(0, 0), Some([42, 42, 42, 255]));
        assert_eq!(gray.pixel_at(1, 0), Some([200, 200, 200, 255]));

        // 4. Grayscale+Alpha (color type 4)
        let ga_png = build_png(1, 1, 4, None, None, &[0, 128, 64]);
        let ga = decode_media_bytes(&ga_png).expect("decode Grayscale+Alpha PNG");
        assert_eq!(ga.pixel_at(0, 0), Some([128, 128, 128, 64]));

        // 5. Indexed/PLTE + tRNS (color type 3)
        let plte = [255, 0, 0, 0, 255, 128];
        let trns = [255, 120];
        let idx_png = build_png(2, 1, 3, Some(&plte), Some(&trns), &[0, 0, 1]);
        let idx = decode_media_bytes(&idx_png).expect("decode Indexed PLTE PNG");
        assert_eq!(idx.pixel_at(0, 0), Some([0, 0, 255, 255]));
        assert_eq!(idx.pixel_at(1, 0), Some([128, 255, 0, 120]));
    }

    #[test]
    fn decodes_bmp_24_bottom_up_and_bmp_32_top_down() {
        // 3x2 24-bit BMP tests 4-byte scanline padding (3*3=9 -> stride 12).
        let pixels = [
            [10, 20, 30],
            [40, 50, 60],
            [70, 80, 90],
            [100, 110, 120],
            [130, 140, 150],
            [160, 170, 180],
        ];
        let bmp24 = build_bmp_24(3, 2, &pixels);
        let decoded24 = decode_media_bytes(&bmp24).expect("decode 24-bit BMP");
        assert_eq!((decoded24.width, decoded24.height), (3, 2));
        assert_eq!(decoded24.pixel_at(0, 0), Some([10, 20, 30, 255]));
        assert_eq!(decoded24.pixel_at(2, 1), Some([160, 170, 180, 255]));

        let pixels32 = [[5, 15, 25, 255], [35, 45, 55, 200]];
        let bmp32 = build_bmp_32_top_down(2, 1, &pixels32);
        let decoded32 = decode_media_bytes(&bmp32).expect("decode 32-bit BMP");
        assert_eq!((decoded32.width, decoded32.height), (2, 1));
        assert_eq!(decoded32.pixel_at(0, 0), Some([5, 15, 25, 255]));
        assert_eq!(decoded32.pixel_at(1, 0), Some([35, 45, 55, 200]));
    }

    #[test]
    fn downscales_oversized_images_to_512_max_and_enforces_quotas() {
        // 1024x512 solid green PNG downscales cleanly to 512x256.
        let mut scanline = Vec::with_capacity(1 + 1024 * 3);
        scanline.push(0);
        for _ in 0..1024 {
            scanline.extend_from_slice(&[20, 180, 60]);
        }
        let mut raw = Vec::with_capacity(512 * scanline.len());
        for _ in 0..512 {
            raw.extend_from_slice(&scanline);
        }
        let big_png = build_png(1024, 512, 2, None, None, &raw);
        let scaled = decode_media_bytes(&big_png).expect("downscale 1024x512 PNG");
        assert_eq!((scaled.width, scaled.height), (512, 256));
        assert_eq!(scaled.pixel_at(256, 128), Some([60, 180, 20, 255]));

        // Reject > MAX_SOURCE_DIM (4097x1).
        let too_wide = build_png(MAX_SOURCE_DIM + 1, 1, 0, None, None, &[0]);
        assert_eq!(
            decode_media_bytes(&too_wide),
            Err(MediaDecodeError::DimensionsExceeded)
        );

        // Reject > MAX_DECODED_PIXELS (4096x2048 = 8,388,608 > 4,194,304).
        let too_many_pixels = build_png(4096, 2048, 0, None, None, &[0]);
        assert_eq!(
            decode_media_bytes(&too_many_pixels),
            Err(MediaDecodeError::PixelBudgetExceeded)
        );

        // Reject unsupported format.
        assert_eq!(
            decode_media_bytes(b"GIF89a......"),
            Err(MediaDecodeError::UnsupportedFormat)
        );
    }

    #[cfg(unix)]
    #[test]
    fn decode_media_file_rejects_symlinks_fail_closed() {
        let dir = std::env::temp_dir().join(format!("sf-win-media-sym-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let target = dir.join("real.png");
        let link = dir.join("link.png");
        let _ = fs::remove_file(&link);
        let png = build_png(1, 1, 2, None, None, &[0, 10, 20, 30]);
        fs::write(&target, &png).expect("write real png");
        std::os::unix::fs::symlink(&target, &link).expect("create symlink");

        assert!(decode_media_file(&target).is_ok());
        assert_eq!(
            decode_media_file(&link),
            Err(MediaDecodeError::SymlinkOrReparsePoint)
        );

        let _ = fs::remove_file(&link);
        let _ = fs::remove_file(&target);
        let _ = fs::remove_dir(&dir);
    }
}
