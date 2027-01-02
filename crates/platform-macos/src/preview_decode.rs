//! Off-UI-thread media preview dimension guard, thumbnail downscaling, and
//! byte-bounded LRU preview cache.
//!
//! Enforces strict memory and decompression-bomb safety for `MacAssetLoader`:
//! - Total cached preview bytes NEVER exceed [`MAX_CACHED_PREVIEW_BYTES`] (16 MiB).
//! - Pixel dimensions are validated BEFORE rasterizing (`<= 8192×8192` and
//!   `<= 33_554_432` total pixels) so decompression bombs are rejected off-thread.
//! - On macOS, images are decoded and downscaled off the UI thread via ImageIO
//!   (`CGImageSourceCreateWithData` + `CGImageSourceCreateThumbnailAtIndex` +
//!   `CGImageDestination`) into compact `<= 640px` PNG thumbnails so the AppKit
//!   UI thread NEVER decodes or caches full-resolution multi-megapixel photos.

use std::collections::HashMap;
use std::sync::Arc;

use crate::asset_loader::LoadedAsset;

/// Hard total byte ceiling across all cached media preview thumbnails (16 MiB).
pub const MAX_CACHED_PREVIEW_BYTES: usize = 16 * 1024 * 1024;
/// Maximum pixel dimension (width or height) for cached preview thumbnails.
pub const MAX_PREVIEW_THUMBNAIL_PX: u32 = 640;
/// Maximum accepted source image width or height before rasterization (px).
pub const MAX_IMAGE_DIMENSION_PX: u32 = 8_192;
/// Maximum accepted source image total pixel count before rasterization (32 Mi pixels).
pub const MAX_IMAGE_TOTAL_PIXELS: u64 = 33_554_432;

const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

/// Validates source image dimensions against the decompression-bomb ceilings
/// (`1..=8192` per axis and `width * height <= 33_554_432`).
#[must_use]
pub const fn validate_image_dimensions(width: u32, height: u32) -> bool {
    if width == 0 || height == 0 {
        return false;
    }
    if width > MAX_IMAGE_DIMENSION_PX || height > MAX_IMAGE_DIMENSION_PX {
        return false;
    }
    let total_pixels = (width as u64).saturating_mul(height as u64);
    total_pixels <= MAX_IMAGE_TOTAL_PIXELS
}

/// Parses `(width, height)` from a PNG `IHDR` chunk header without decoding pixels.
#[must_use]
pub fn parse_png_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 24 || bytes[0..8] != PNG_SIGNATURE || &bytes[12..16] != b"IHDR" {
        return None;
    }
    let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    Some((width, height))
}

#[derive(Debug, Clone)]
struct PreviewCacheEntry {
    value: LoadedAsset,
    byte_len: usize,
    last_used: u64,
}

/// Strictly bounded LRU cache enforcing BOTH a maximum entry count and a hard
/// total byte budget across all stored preview thumbnails.
#[derive(Debug, Clone)]
pub struct ByteBoundedPreviewCache {
    max_entries: usize,
    max_bytes: usize,
    total_bytes: usize,
    tick: u64,
    entries: HashMap<String, PreviewCacheEntry>,
}

impl ByteBoundedPreviewCache {
    #[must_use]
    pub fn new(max_entries: usize, max_bytes: usize) -> Self {
        let cap = max_entries.max(1);
        Self {
            max_entries: cap,
            max_bytes: max_bytes.max(1),
            total_bytes: 0,
            tick: 0,
            entries: HashMap::with_capacity(cap.min(64)),
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub const fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    #[must_use]
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    pub fn get(&mut self, key: &str) -> Option<&LoadedAsset> {
        let entry = self.entries.get_mut(key)?;
        self.tick = self.tick.saturating_add(1);
        entry.last_used = self.tick;
        Some(&entry.value)
    }

    /// Inserts `value` into the cache and returns `true` if `LoadedAsset::Bytes`
    /// was actually cached, or `false` if `value` was `Unavailable` or exceeded
    /// `max_bytes` (in which case `LoadedAsset::Unavailable` is stored to prevent
    /// infinite re-fetch/redraw loops).
    pub fn insert(&mut self, key: String, value: LoadedAsset) -> bool {
        self.tick = self.tick.saturating_add(1);
        if let Some(previous) = self.entries.remove(&key) {
            self.total_bytes = self.total_bytes.saturating_sub(previous.byte_len);
        }

        let (stored_value, incoming_bytes, stored_ready) = match value {
            LoadedAsset::Bytes(bytes) if bytes.len() > self.max_bytes => {
                // Never violate the global byte cap with a single oversized payload,
                // and cache `Unavailable` so callers do not enter an infinite redraw loop.
                (LoadedAsset::Unavailable, 0, false)
            }
            LoadedAsset::Bytes(bytes) => {
                let len = bytes.len();
                (LoadedAsset::Bytes(bytes), len, true)
            }
            LoadedAsset::Unavailable => (LoadedAsset::Unavailable, 0, false),
        };

        while self.entries.len() >= self.max_entries
            || self.total_bytes.saturating_add(incoming_bytes) > self.max_bytes
        {
            let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(entry_key, _)| entry_key.clone())
            else {
                break;
            };
            if let Some(evicted) = self.entries.remove(&oldest_key) {
                self.total_bytes = self.total_bytes.saturating_sub(evicted.byte_len);
            }
        }

        self.total_bytes = self.total_bytes.saturating_add(incoming_bytes);
        self.entries.insert(
            key,
            PreviewCacheEntry {
                value: stored_value,
                byte_len: incoming_bytes,
                last_used: self.tick,
            },
        );
        stored_ready
    }
}

/// Decodes and downscales a validated local image file buffer off the UI thread
/// into compact `<= 640px` thumbnail bytes, rejecting invalid headers and
/// decompression bombs before pixel allocation.
#[must_use]
pub(crate) fn decode_and_downscale_preview(raw_bytes: &[u8]) -> Option<Arc<[u8]>> {
    if raw_bytes.is_empty() {
        return None;
    }
    // Fast cross-platform PNG IHDR bomb guard before touching native decoders.
    if raw_bytes.starts_with(&PNG_SIGNATURE) {
        let (width, height) = parse_png_dimensions(raw_bytes)?;
        if !validate_image_dimensions(width, height) {
            return None;
        }
    }

    #[cfg(target_os = "macos")]
    {
        macos_imageio::decode_and_downscale_imageio(raw_bytes)
    }

    #[cfg(not(target_os = "macos"))]
    {
        if raw_bytes.len() > MAX_CACHED_PREVIEW_BYTES {
            return None;
        }
        Some(Arc::from(raw_bytes.to_vec()))
    }
}

#[cfg(target_os = "macos")]
mod macos_imageio {
    use std::ffi::c_void;
    use std::ptr::{NonNull, null};
    use std::sync::Arc;

    use super::{MAX_CACHED_PREVIEW_BYTES, MAX_PREVIEW_THUMBNAIL_PX, validate_image_dimensions};

    type CFTypeRef = *const c_void;
    type CFDataRef = *const c_void;
    type CFMutableDataRef = *mut c_void;
    type CFStringRef = *const c_void;
    type CFNumberRef = *const c_void;
    type CFDictionaryRef = *const c_void;
    type CGImageSourceRef = *const c_void;
    type CGImageDestinationRef = *mut c_void;
    type CGImageRef = *const c_void;

    const CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const CF_NUMBER_SINT32_TYPE: isize = 3;
    const CF_NUMBER_SINT64_TYPE: isize = 4;
    const CF_NUMBER_FLOAT64_TYPE: isize = 6;

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFBooleanTrue: CFTypeRef;
        static kCFTypeDictionaryKeyCallBacks: u8;
        static kCFTypeDictionaryValueCallBacks: u8;

        fn CFRelease(cf: CFTypeRef);
        fn CFGetTypeID(cf: CFTypeRef) -> usize;
        fn CFNumberGetTypeID() -> usize;
        fn CFDataCreate(allocator: CFTypeRef, bytes: *const u8, length: isize) -> CFDataRef;
        fn CFDataCreateMutable(allocator: CFTypeRef, capacity: isize) -> CFMutableDataRef;
        fn CFDataGetLength(the_data: CFDataRef) -> isize;
        fn CFDataGetBytePtr(the_data: CFDataRef) -> *const u8;
        fn CFStringCreateWithBytes(
            alloc: CFTypeRef,
            bytes: *const u8,
            num_bytes: isize,
            encoding: u32,
            is_external: u8,
        ) -> CFStringRef;
        fn CFNumberCreate(
            allocator: CFTypeRef,
            the_type: isize,
            value_ptr: *const c_void,
        ) -> CFNumberRef;
        fn CFNumberGetValue(number: CFNumberRef, the_type: isize, value_ptr: *mut c_void) -> u8;
        fn CFDictionaryCreate(
            allocator: CFTypeRef,
            keys: *const CFTypeRef,
            values: *const CFTypeRef,
            num_values: isize,
            key_callbacks: *const c_void,
            value_callbacks: *const c_void,
        ) -> CFDictionaryRef;
        fn CFDictionaryGetValue(the_dict: CFDictionaryRef, key: CFTypeRef) -> CFTypeRef;
    }

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGImageGetWidth(image: CGImageRef) -> usize;
        fn CGImageGetHeight(image: CGImageRef) -> usize;
        fn CGColorSpaceCreateDeviceRGB() -> CFTypeRef;
        fn CGBitmapContextCreate(
            data: *mut c_void,
            width: usize,
            height: usize,
            bits_per_component: usize,
            bytes_per_row: usize,
            space: CFTypeRef,
            bitmap_info: u32,
        ) -> CFTypeRef;
        fn CGContextSetInterpolationQuality(context: CFTypeRef, quality: i32);
        fn CGContextDrawImage(context: CFTypeRef, rect: CGRect, image: CGImageRef);
        fn CGBitmapContextCreateImage(context: CFTypeRef) -> CGImageRef;
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CGPoint {
        x: f64,
        y: f64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CGSize {
        width: f64,
        height: f64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CGRect {
        origin: CGPoint,
        size: CGSize,
    }

    /// `kCGBitmapByteOrder32Big | kCGImageAlphaPremultipliedLast` (standard RGBA8888).
    const CG_BITMAP_INFO_RGBA: u32 = (2 << 12) | 1;
    /// `kCGInterpolationHigh`.
    const CG_INTERPOLATION_HIGH: i32 = 3;

    #[link(name = "ImageIO", kind = "framework")]
    unsafe extern "C" {
        static kCGImagePropertyPixelWidth: CFStringRef;
        static kCGImagePropertyPixelHeight: CFStringRef;
        static kCGImageSourceCreateThumbnailFromImageAlways: CFStringRef;
        static kCGImageSourceCreateThumbnailWithTransform: CFStringRef;
        static kCGImageSourceShouldCacheImmediately: CFStringRef;
        static kCGImageSourceThumbnailMaxPixelSize: CFStringRef;

        fn CGImageSourceCreateWithData(
            data: CFDataRef,
            options: CFDictionaryRef,
        ) -> CGImageSourceRef;
        fn CGImageSourceGetCount(isrc: CGImageSourceRef) -> usize;
        fn CGImageSourceCopyPropertiesAtIndex(
            isrc: CGImageSourceRef,
            index: usize,
            options: CFDictionaryRef,
        ) -> CFDictionaryRef;
        fn CGImageSourceCreateThumbnailAtIndex(
            isrc: CGImageSourceRef,
            index: usize,
            options: CFDictionaryRef,
        ) -> CGImageRef;
        fn CGImageDestinationCreateWithData(
            data: CFMutableDataRef,
            uti_type: CFStringRef,
            count: usize,
            options: CFDictionaryRef,
        ) -> CGImageDestinationRef;
        fn CGImageDestinationAddImage(
            idst: CGImageDestinationRef,
            image: CGImageRef,
            properties: CFDictionaryRef,
        );
        fn CGImageDestinationFinalize(idst: CGImageDestinationRef) -> bool;
    }

    struct CfOwned(NonNull<c_void>);

    impl CfOwned {
        fn new(ptr: CFTypeRef) -> Option<Self> {
            NonNull::new(ptr.cast_mut()).map(Self)
        }

        fn as_ptr(&self) -> CFTypeRef {
            self.0.as_ptr().cast_const()
        }

        fn as_mut_ptr(&self) -> *mut c_void {
            self.0.as_ptr()
        }
    }

    impl Drop for CfOwned {
        fn drop(&mut self) {
            // SAFETY: Every `CfOwned` wraps an owned CoreFoundation/CoreGraphics
            // Create/Copy return value released exactly once on drop.
            unsafe { CFRelease(self.0.as_ptr().cast_const()) };
        }
    }

    fn read_cf_dimension(dict: CFDictionaryRef, key: CFStringRef) -> Option<u32> {
        // SAFETY: `dict` is a valid non-null CFDictionaryRef and `key` is a static ImageIO CFStringRef.
        let value = unsafe { CFDictionaryGetValue(dict, key) };
        if value.is_null() {
            return None;
        }
        // SAFETY: Checking `CFGetTypeID` before calling `CFNumberGetValue` ensures type safety.
        if unsafe { CFGetTypeID(value) != CFNumberGetTypeID() } {
            return None;
        }
        let mut int_val: i64 = 0;
        // SAFETY: `value` is verified to be a `CFNumberRef` and `int_val` is valid for SInt64.
        let ok = unsafe {
            CFNumberGetValue(
                value,
                CF_NUMBER_SINT64_TYPE,
                (&mut int_val as *mut i64).cast::<c_void>(),
            )
        };
        if ok != 0 && int_val > 0 {
            return u32::try_from(int_val).ok();
        }
        let mut float_val: f64 = 0.0;
        // SAFETY: `value` is verified to be a `CFNumberRef` and `float_val` is valid for Float64.
        let ok = unsafe {
            CFNumberGetValue(
                value,
                CF_NUMBER_FLOAT64_TYPE,
                (&mut float_val as *mut f64).cast::<c_void>(),
            )
        };
        if ok != 0 && float_val.is_finite() && float_val >= 1.0 && float_val <= f64::from(u32::MAX)
        {
            return Some(float_val.round() as u32);
        }
        None
    }

    pub(super) fn decode_and_downscale_imageio(raw_bytes: &[u8]) -> Option<Arc<[u8]>> {
        let cf_len = isize::try_from(raw_bytes.len()).ok()?;
        // SAFETY: CoreFoundation/ImageIO/CoreGraphics C APIs are invoked with valid pointers
        // and all owned objects are unconditionally released via `CfOwned` RAII guards.
        unsafe {
            let cf_data = CfOwned::new(CFDataCreate(null(), raw_bytes.as_ptr(), cf_len))?;
            let source = CfOwned::new(CGImageSourceCreateWithData(cf_data.as_ptr(), null()))?;
            if CGImageSourceGetCount(source.as_ptr()) == 0 {
                return None;
            }

            // Fail closed on decompression bombs BEFORE decoding any pixel buffer.
            let props = CfOwned::new(CGImageSourceCopyPropertiesAtIndex(
                source.as_ptr(),
                0,
                null(),
            ))?;
            let width = read_cf_dimension(props.as_ptr(), kCGImagePropertyPixelWidth)?;
            let height = read_cf_dimension(props.as_ptr(), kCGImagePropertyPixelHeight)?;
            if !validate_image_dimensions(width, height) {
                return None;
            }

            let target_max = width.max(height).min(MAX_PREVIEW_THUMBNAIL_PX) as i32;
            let cf_max_px = CfOwned::new(CFNumberCreate(
                null(),
                CF_NUMBER_SINT32_TYPE,
                (&target_max as *const i32).cast::<c_void>(),
            ))?;

            let keys: [CFTypeRef; 4] = [
                kCGImageSourceCreateThumbnailFromImageAlways,
                kCGImageSourceCreateThumbnailWithTransform,
                kCGImageSourceShouldCacheImmediately,
                kCGImageSourceThumbnailMaxPixelSize,
            ];
            let values: [CFTypeRef; 4] = [
                kCFBooleanTrue,
                kCFBooleanTrue,
                kCFBooleanTrue,
                cf_max_px.as_ptr(),
            ];
            let options = CfOwned::new(CFDictionaryCreate(
                null(),
                keys.as_ptr(),
                values.as_ptr(),
                keys.len() as isize,
                (&raw const kCFTypeDictionaryKeyCallBacks).cast::<c_void>(),
                (&raw const kCFTypeDictionaryValueCallBacks).cast::<c_void>(),
            ))?;

            let thumbnail = CfOwned::new(CGImageSourceCreateThumbnailAtIndex(
                source.as_ptr(),
                0,
                options.as_ptr(),
            ))?;
            let thumb_w = CGImageGetWidth(thumbnail.as_ptr());
            let thumb_h = CGImageGetHeight(thumbnail.as_ptr());
            if thumb_w == 0
                || thumb_h == 0
                || thumb_w > MAX_PREVIEW_THUMBNAIL_PX as usize
                || thumb_h > MAX_PREVIEW_THUMBNAIL_PX as usize
            {
                return None;
            }

            encode_cgimage_to_png_inner(thumbnail.as_ptr(), MAX_CACHED_PREVIEW_BYTES)
        }
    }

    /// Rasterizes an arbitrary `CGImageRef` (even a multi-rep 1024×1024 `.icns`
    /// source) into a single exact `target_px × target_px` RGBA8 bitmap context
    /// and encodes it to compact PNG bytes bounded by `max_bytes`.
    ///
    /// All CoreGraphics / CoreFoundation / ImageIO allocations are owned by
    /// [`CfOwned`] RAII guards so zero objects leak.
    pub(crate) fn rasterize_cgimage_to_png(
        source_image: CGImageRef,
        target_px: usize,
        max_bytes: usize,
    ) -> Option<Arc<[u8]>> {
        if source_image.is_null() || target_px == 0 || max_bytes == 0 {
            return None;
        }
        let bytes_per_row = target_px.checked_mul(4)?;
        let buf_len = bytes_per_row.checked_mul(target_px)?;
        let mut rgba = vec![0u8; buf_len];

        // SAFETY: `rgba` lives for the entire lifetime of `ctx`; every created
        // CF/CG object is released deterministically via `CfOwned`.
        unsafe {
            let color_space = CfOwned::new(CGColorSpaceCreateDeviceRGB())?;
            let ctx = CfOwned::new(CGBitmapContextCreate(
                rgba.as_mut_ptr().cast::<c_void>(),
                target_px,
                target_px,
                8,
                bytes_per_row,
                color_space.as_ptr(),
                CG_BITMAP_INFO_RGBA,
            ))?;
            CGContextSetInterpolationQuality(ctx.as_ptr(), CG_INTERPOLATION_HIGH);
            let rect = CGRect {
                origin: CGPoint { x: 0.0, y: 0.0 },
                size: CGSize {
                    width: target_px as f64,
                    height: target_px as f64,
                },
            };
            CGContextDrawImage(ctx.as_ptr(), rect, source_image);
            let rasterized = CfOwned::new(CGBitmapContextCreateImage(ctx.as_ptr()))?;
            encode_cgimage_to_png_inner(rasterized.as_ptr(), max_bytes)
        }
    }

    unsafe fn encode_cgimage_to_png_inner(
        image: CGImageRef,
        max_bytes: usize,
    ) -> Option<Arc<[u8]>> {
        // SAFETY: Caller guarantees `image` is a valid non-null `CGImageRef`.
        unsafe {
            let out_data = CfOwned::new(CFDataCreateMutable(null(), 0).cast_const())?;
            let png_uti = b"public.png";
            let cf_png_uti = CfOwned::new(CFStringCreateWithBytes(
                null(),
                png_uti.as_ptr(),
                png_uti.len() as isize,
                CF_STRING_ENCODING_UTF8,
                0,
            ))?;
            let dest = CfOwned::new(
                CGImageDestinationCreateWithData(
                    out_data.as_mut_ptr(),
                    cf_png_uti.as_ptr(),
                    1,
                    null(),
                )
                .cast_const(),
            )?;
            CGImageDestinationAddImage(dest.as_mut_ptr(), image, null());
            if !CGImageDestinationFinalize(dest.as_mut_ptr()) {
                return None;
            }

            let out_len = usize::try_from(CFDataGetLength(out_data.as_ptr())).ok()?;
            if out_len == 0 || out_len > max_bytes {
                return None;
            }
            let out_ptr = CFDataGetBytePtr(out_data.as_ptr());
            if out_ptr.is_null() {
                return None;
            }
            let encoded = std::slice::from_raw_parts(out_ptr, out_len).to_vec();
            Some(Arc::from(encoded))
        }
    }
}

#[cfg(target_os = "macos")]
pub(crate) use macos_imageio::rasterize_cgimage_to_png;

#[cfg(test)]
pub(crate) mod test_png {
    /// Generates a standards-compliant 8-bit grayscale PNG of `(width, height)`
    /// with deterministic pixel pattern and zero external crate dependencies.
    pub(crate) fn encode_grayscale_png(width: u32, height: u32) -> Vec<u8> {
        let mut raw_scanlines = Vec::with_capacity((width as usize + 1) * height as usize);
        for y in 0..height {
            raw_scanlines.push(0u8); // Filter type 0 (None)
            for x in 0..width {
                raw_scanlines.push(((x.wrapping_add(y)) & 0xFF) as u8);
            }
        }
        let zlib = wrap_uncompressed_zlib(&raw_scanlines);
        assemble_png(width, height, &zlib)
    }

    /// Generates a tiny PNG carrying arbitrary `IHDR` dimensions (e.g. 9000×100
    /// or 8192×8192) for testing decompression-bomb header rejection without
    /// allocating gigabytes of memory.
    pub(crate) fn encode_bomb_header_png(width: u32, height: u32) -> Vec<u8> {
        let zlib = wrap_uncompressed_zlib(&[0u8, 0u8]);
        assemble_png(width, height, &zlib)
    }

    fn assemble_png(width: u32, height: u32, idat_payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + idat_payload.len());
        out.extend_from_slice(&super::PNG_SIGNATURE);

        let mut ihdr = Vec::with_capacity(13);
        ihdr.extend_from_slice(&width.to_be_bytes());
        ihdr.extend_from_slice(&height.to_be_bytes());
        ihdr.push(8); // bit depth
        ihdr.push(0); // color type 0 = grayscale
        ihdr.push(0); // compression
        ihdr.push(0); // filter
        ihdr.push(0); // interlace
        write_chunk(&mut out, b"IHDR", &ihdr);
        write_chunk(&mut out, b"IDAT", idat_payload);
        write_chunk(&mut out, b"IEND", &[]);
        out
    }

    fn write_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(chunk_type);
        out.extend_from_slice(data);
        let mut crc_input = Vec::with_capacity(4 + data.len());
        crc_input.extend_from_slice(chunk_type);
        crc_input.extend_from_slice(data);
        out.extend_from_slice(&crc32(&crc_input).to_be_bytes());
    }

    fn wrap_uncompressed_zlib(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len() + 32);
        // Zlib header: CMF=0x78 (DEFLATE, 32K window), FLG=0x01 (check bits).
        out.push(0x78);
        out.push(0x01);

        let mut offset = 0usize;
        while offset < data.len() {
            let chunk_len = (data.len() - offset).min(65_535);
            let is_final = offset + chunk_len >= data.len();
            out.push(if is_final { 0x01 } else { 0x00 });
            let len_u16 = chunk_len as u16;
            out.extend_from_slice(&len_u16.to_le_bytes());
            out.extend_from_slice(&(!len_u16).to_le_bytes());
            out.extend_from_slice(&data[offset..offset + chunk_len]);
            offset += chunk_len;
        }
        if data.is_empty() {
            out.push(0x01);
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&(!0u16).to_le_bytes());
        }

        out.extend_from_slice(&adler32(data).to_be_bytes());
        out
    }

    fn adler32(data: &[u8]) -> u32 {
        const MOD: u32 = 65_521;
        let mut a: u32 = 1;
        let mut b: u32 = 0;
        for &byte in data {
            a = (a + u32::from(byte)) % MOD;
            b = (b + a) % MOD;
        }
        (b << 16) | a
    }

    fn crc32(data: &[u8]) -> u32 {
        let mut crc: u32 = 0xFFFF_FFFF;
        for &byte in data {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                if crc & 1 != 0 {
                    crc = (crc >> 1) ^ 0xEDB8_8320;
                } else {
                    crc >>= 1;
                }
            }
        }
        !crc
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dimension_validator_rejects_zero_oversized_axis_and_pixel_bombs() {
        assert!(!validate_image_dimensions(0, 100));
        assert!(!validate_image_dimensions(100, 0));
        assert!(validate_image_dimensions(640, 480));
        assert!(validate_image_dimensions(8_192, 4_096)); // exactly 33,554,432 px
        assert!(!validate_image_dimensions(8_192, 4_097)); // exceeds 33,554,432 px
        assert!(!validate_image_dimensions(8_192, 8_192)); // 67M px bomb
        assert!(!validate_image_dimensions(8_193, 100)); // exceeds 8192 axis cap
        assert!(!validate_image_dimensions(100, 9_000));
    }

    #[test]
    fn byte_bounded_preview_cache_enforces_strict_byte_cap_and_lru_eviction() {
        let mut cache = ByteBoundedPreviewCache::new(32, 100);
        cache.insert("a".into(), LoadedAsset::Bytes(Arc::from(vec![1u8; 40])));
        cache.insert("b".into(), LoadedAsset::Bytes(Arc::from(vec![2u8; 40])));
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.total_bytes(), 80);

        // Touch "a" so "b" is LRU.
        assert!(cache.get("a").is_some());

        // Inserting 50 bytes must evict "b" (40 bytes) so total_bytes == 90 <= 100.
        cache.insert("c".into(), LoadedAsset::Bytes(Arc::from(vec![3u8; 50])));
        assert!(cache.total_bytes() <= 100);
        assert_eq!(cache.total_bytes(), 90);
        assert!(cache.get("a").is_some());
        assert!(cache.get("b").is_none());
        assert!(cache.get("c").is_some());

        // Single entry exceeding entire max_bytes budget is stored as Unavailable
        // (returning `false`) so callers never enter an infinite redraw loop,
        // without violating total_bytes <= max_bytes.
        let stored = cache.insert("huge".into(), LoadedAsset::Bytes(Arc::from(vec![9u8; 101])));
        assert!(!stored);
        assert_eq!(cache.get("huge"), Some(&LoadedAsset::Unavailable));
        assert!(cache.total_bytes() <= 100);
    }

    #[test]
    fn decode_and_downscale_rejects_decompression_bombs_and_downscales_large_png() {
        let bomb_axis = test_png::encode_bomb_header_png(9_000, 100);
        assert!(
            decode_and_downscale_preview(&bomb_axis).is_none(),
            "9000x100 PNG must be rejected before rasterization"
        );
        let bomb_pixels = test_png::encode_bomb_header_png(8_192, 8_192);
        assert!(
            decode_and_downscale_preview(&bomb_pixels).is_none(),
            "8192x8192 PNG (67M px > 33.5M cap) must be rejected before rasterization"
        );

        let large_png = test_png::encode_grayscale_png(960, 720);
        assert_eq!(parse_png_dimensions(&large_png), Some((960, 720)));
        let decoded = decode_and_downscale_preview(&large_png)
            .expect("valid 960x720 PNG must decode into thumbnail");
        assert!(!decoded.is_empty());
        assert!(decoded.len() <= MAX_CACHED_PREVIEW_BYTES);

        #[cfg(target_os = "macos")]
        {
            let (tw, th) = parse_png_dimensions(&decoded)
                .expect("macOS ImageIO output must be valid PNG thumbnail");
            assert!(
                tw <= MAX_PREVIEW_THUMBNAIL_PX && th <= MAX_PREVIEW_THUMBNAIL_PX,
                "thumbnail dimensions {tw}x{th} must be <= {MAX_PREVIEW_THUMBNAIL_PX}"
            );
            assert_eq!((tw, th), (640, 480));
            assert!(
                decoded.len() < large_png.len(),
                "downscaled thumbnail ({} B) must be smaller than original ({} B)",
                decoded.len(),
                large_png.len()
            );
            assert_ne!(
                decoded.as_ref(),
                large_png.as_slice(),
                "full-size original bytes must never be stored"
            );
        }
    }
}
