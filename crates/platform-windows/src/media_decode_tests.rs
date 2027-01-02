use std::io::{Cursor, Write};

use flate2::Compression;
use flate2::write::ZlibEncoder;
use image::{ImageFormat, Rgb, RgbImage, Rgba, RgbaImage};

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
fn decodes_real_jpeg_gif_and_webp_payloads_into_bgra_bitmaps() {
    // 1. Real JPEG payload (solid blue RGB = [20, 60, 220] -> BGRA ~ [220, 60, 20, 255]).
    let jpeg_img = RgbImage::from_pixel(16, 12, Rgb([20, 60, 220]));
    let mut jpeg_bytes = Vec::new();
    jpeg_img
        .write_to(&mut Cursor::new(&mut jpeg_bytes), ImageFormat::Jpeg)
        .expect("encode JPEG");
    assert!(jpeg_bytes.starts_with(&[0xFF, 0xD8, 0xFF]));
    let decoded_jpeg = decode_media_bytes(&jpeg_bytes).expect("decode JPEG");
    assert_eq!((decoded_jpeg.width, decoded_jpeg.height), (16, 12));
    let jpx = decoded_jpeg.pixel_at(8, 6).expect("jpeg center pixel");
    assert!(jpx[0] > 190 && jpx[1] < 90 && jpx[2] < 50 && jpx[3] == 255);

    // 2. Real GIF payload (solid emerald RGB = [30, 200, 70] -> BGRA = [70, 200, 30, 255]).
    let gif_img = RgbaImage::from_pixel(8, 6, Rgba([30, 200, 70, 255]));
    let mut gif_bytes = Vec::new();
    gif_img
        .write_to(&mut Cursor::new(&mut gif_bytes), ImageFormat::Gif)
        .expect("encode GIF");
    assert!(gif_bytes.starts_with(b"GIF89a") || gif_bytes.starts_with(b"GIF87a"));
    let decoded_gif = decode_media_bytes(&gif_bytes).expect("decode GIF");
    assert_eq!((decoded_gif.width, decoded_gif.height), (8, 6));
    let gpx = decoded_gif.pixel_at(4, 3).expect("gif center pixel");
    assert!(gpx[0] > 40 && gpx[1] > 170 && gpx[2] < 60 && gpx[3] == 255);

    // 3. Real WebP payload with alpha (left half transparent, right half crimson [220, 30, 50, 255]).
    let mut webp_img = RgbaImage::new(8, 6);
    for y in 0..6u32 {
        for x in 0..8u32 {
            let px = if x < 4 {
                Rgba([0, 0, 0, 0])
            } else {
                Rgba([220, 30, 50, 255])
            };
            webp_img.put_pixel(x, y, px);
        }
    }
    let mut webp_bytes = Vec::new();
    webp_img
        .write_to(&mut Cursor::new(&mut webp_bytes), ImageFormat::WebP)
        .expect("encode WebP");
    assert!(
        webp_bytes.len() >= 12 && &webp_bytes[0..4] == b"RIFF" && &webp_bytes[8..12] == b"WEBP"
    );
    let decoded_webp = decode_media_bytes(&webp_bytes).expect("decode WebP");
    assert_eq!((decoded_webp.width, decoded_webp.height), (8, 6));
    assert_eq!(decoded_webp.pixel_at(1, 2), Some([0, 0, 0, 0]));
    assert_eq!(decoded_webp.pixel_at(6, 2), Some([50, 30, 220, 255]));
}

fn build_gif_header_bomb(width: u16, height: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"GIF89a");
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.push(0x80); // global color table present (2 entries)
    out.push(0x00); // background color index
    out.push(0x00); // pixel aspect ratio
    out.extend_from_slice(&[0, 0, 0, 255, 255, 255]); // 2-entry RGB global palette
    // Image descriptor (header only — no huge pixel payload allocated).
    out.push(0x2C);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.push(0x00);
    out.push(0x02); // LZW min code size
    out.push(0x00); // sub-block terminator
    out.push(0x3B); // GIF trailer
    out
}

#[test]
fn oversized_and_corrupt_jpeg_gif_webp_payloads_fail_closed_before_alloc() {
    // Crafted GIF89a header with 5000x10 (> MAX_SOURCE_DIM = 4096).
    let oversized_dim_gif = build_gif_header_bomb(5000, 10);
    assert_eq!(
        decode_media_bytes(&oversized_dim_gif),
        Err(MediaDecodeError::DimensionsExceeded)
    );

    // Crafted GIF89a header with 4096x2048 (= 8,388,608 > MAX_DECODED_PIXELS = 4,194,304).
    let pixel_bomb_gif = build_gif_header_bomb(4096, 2048);
    assert_eq!(
        decode_media_bytes(&pixel_bomb_gif),
        Err(MediaDecodeError::PixelBudgetExceeded)
    );

    // Crafted WebP VP8X header with 5000x10 canvas (> MAX_SOURCE_DIM = 4096).
    let mut oversized_webp = Vec::new();
    oversized_webp.extend_from_slice(b"RIFF");
    oversized_webp.extend_from_slice(&22u32.to_le_bytes()); // file size - 8
    oversized_webp.extend_from_slice(b"WEBP");
    oversized_webp.extend_from_slice(b"VP8X");
    oversized_webp.extend_from_slice(&10u32.to_le_bytes()); // VP8X chunk size
    oversized_webp.extend_from_slice(&[0u8; 4]); // flags
    let w_minus_1 = 5000u32 - 1;
    let h_minus_1 = 10u32 - 1;
    oversized_webp.extend_from_slice(&w_minus_1.to_le_bytes()[0..3]);
    oversized_webp.extend_from_slice(&h_minus_1.to_le_bytes()[0..3]);
    assert!(matches!(
        decode_media_bytes(&oversized_webp),
        Err(MediaDecodeError::DimensionsExceeded | MediaDecodeError::CorruptData(_))
    ));

    // Crafted JPEG SOF0 header claiming 5000x10 (> MAX_SOURCE_DIM = 4096).
    let oversized_jpeg: [u8; 17] = [
        0xFF, 0xD8, // SOI
        0xFF, 0xC0, // SOF0
        0x00, 0x0B, // length = 11
        0x08, // 8-bit precision
        0x00, 0x0A, // height = 10
        0x13, 0x88, // width = 5000
        0x01, // 1 component
        0x01, 0x11, 0x00, // component spec
        0xFF, 0xD9, // EOI
    ];
    assert!(matches!(
        decode_media_bytes(&oversized_jpeg),
        Err(MediaDecodeError::DimensionsExceeded | MediaDecodeError::CorruptData(_))
    ));

    // Corrupt / truncated payloads for JPEG, GIF, WebP must fail closed cleanly.
    assert!(decode_media_bytes(&[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x02]).is_err());
    assert!(decode_media_bytes(b"GIF89a......").is_err());
    assert!(decode_media_bytes(b"RIFF\x10\x00\x00\x00WEBPcorrupt").is_err());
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
        decode_media_bytes(b"NOT_AN_IMAGE_FORMAT"),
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

    // Symlinked ancestor directory must be rejected fail-closed before opening.
    let link_dir = std::env::temp_dir().join(format!("sf-win-media-symdir-{}", std::process::id()));
    let _ = fs::remove_file(&link_dir);
    std::os::unix::fs::symlink(&dir, &link_dir).expect("create symlink dir");
    assert_eq!(
        decode_media_file(&link_dir.join("real.png")),
        Err(MediaDecodeError::SymlinkOrReparsePoint)
    );

    let _ = fs::remove_file(&link_dir);
    let _ = fs::remove_file(&link);
    let _ = fs::remove_file(&target);
    let _ = fs::remove_dir(&dir);
}

#[test]
fn decode_media_file_rejects_dos_devices_unc_and_validates_local_drive_paths() {
    for bad in [
        r"C:\Temp\CONIN$",
        r"C:\Temp\COM1.png",
        r"C:\Temp\NUL",
        r"\\attacker\share\x.png",
    ] {
        assert!(
            matches!(
                decode_media_file(Path::new(bad)),
                Err(MediaDecodeError::UnsafePath(_))
            ),
            "decode_media_file must reject {bad:?} fail-closed"
        );
    }
    assert!(is_local_windows_drive_path(r"C:\Users\Alice\clip.png"));
    assert!(!is_local_windows_drive_path(r"\\attacker\share\x.png"));
    assert!(!is_local_windows_drive_path(
        r"\\?\UNC\attacker\share\x.png"
    ));
    assert!(!is_local_windows_drive_path(r"UNC\attacker\share\x.png"));
    assert!(!is_local_windows_drive_path("/drive-relative/x.png"));
    assert!(!is_local_windows_drive_path(r"C:\Users\x.png:ads"));
}

#[test]
fn alpha_weighted_downscale_composite_and_legacy_32bpp_bmp_alpha() {
    // 1. Legacy 32bpp BI_RGB BMP with all alpha == 0 normalizes to opaque 0xFF.
    let legacy_bmp = build_bmp_32_top_down(2, 1, &[[10, 20, 30, 0], [40, 50, 60, 0]]);
    let decoded_bmp = decode_media_bytes(&legacy_bmp).expect("decode legacy 32bpp BMP");
    assert_eq!(decoded_bmp.pixel_at(0, 0), Some([10, 20, 30, 255]));
    assert_eq!(decoded_bmp.pixel_at(1, 0), Some([40, 50, 60, 255]));

    // 2. Alpha-weighted downscaling prevents dark halo bleed from alpha==0 pixels.
    // 1024x2 RGBA PNG: even columns transparent black [0,0,0,0], odd columns opaque red [255,0,0,255].
    let mut scanline = Vec::with_capacity(1 + 1024 * 4);
    scanline.push(0);
    for x in 0..1024u32 {
        if x % 2 == 0 {
            scanline.extend_from_slice(&[0, 0, 0, 0]);
        } else {
            scanline.extend_from_slice(&[255, 0, 0, 255]);
        }
    }
    let mut raw = Vec::with_capacity(2 * scanline.len());
    raw.extend_from_slice(&scanline);
    raw.extend_from_slice(&scanline);
    let png = build_png(1024, 2, 6, None, None, &raw);
    let scaled = decode_media_bytes(&png).expect("downscale transparent+red PNG");
    assert_eq!((scaled.width, scaled.height), (512, 1));
    // RGB stays pure red (R=255, G=0, B=0) with ~50% alpha, ZERO black-halo darkening!
    let px = scaled.pixel_at(0, 0).expect("pixel 0,0");
    assert_eq!([px[0], px[1], px[2]], [0, 0, 255]);
    assert!((i16::from(px[3]) - 128).abs() <= 1);

    // 3. composite_bitmap_over_bgra preserves Light & Dark card backgrounds in alpha==0 border.
    let bmp = DecodedBitmap::from_bgra(
        2,
        1,
        vec![
            0, 0, 0, 0, // transparent pixel
            40, 20, 220, 255, // opaque crimson BGRA
        ],
    )
    .expect("bitmap");
    let light_card = [0xF5, 0xF7, 0xFA, 0xFF]; // RGBA
    let dark_card = [0x1E, 0x20, 0x28, 0xFF]; // RGBA
    let over_light = composite_bitmap_over_bgra(&bmp, light_card);
    let over_dark = composite_bitmap_over_bgra(&bmp, dark_card);
    assert_eq!(&over_light[0..4], &[0xFA, 0xF7, 0xF5, 0xFF]);
    assert_eq!(&over_light[4..8], &[40, 20, 220, 0xFF]);
    assert_eq!(&over_dark[0..4], &[0x28, 0x20, 0x1E, 0xFF]);
    assert_eq!(&over_dark[4..8], &[40, 20, 220, 0xFF]);
}
