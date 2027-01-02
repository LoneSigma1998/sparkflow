//! Asynchronous, bounded off-UI-thread media decode cache (`WinMediaCache`) and
//! pure-Rust software compositor for deterministic pixel verification.
//!
//! Invariant: the Win32 UI thread NEVER calls `Path::is_file()`,
//! `fs::metadata()`, or reads disk. It queries [`WinMediaCache::lookup_or_enqueue`]
//! which returns an in-memory `Arc<DecodedBitmap>`, `Loading`, or `Failed` in
//! O(1) while a dedicated `"sf-win-media"` worker thread decodes images off-thread
//! and notifies the UI via `RefreshCallback`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;

use crate::contrast::Color;
use crate::layout::PixelRect;
use crate::media_decode::{DecodedBitmap, decode_media_file};
use crate::preview::fit_media_rect;
use crate::render_plan::{D2dDrawCommand, RenderPlan};
use crate::types::RefreshCallback;

/// Dedicated OS thread name for off-UI-thread Windows media decoding.
pub const MEDIA_WORKER_THREAD_NAME: &str = "sf-win-media";
/// Maximum queued decode requests between the UI thread and `sf-win-media`.
pub const MEDIA_CACHE_QUEUE_CAPACITY: usize = 64;
/// Maximum number of decoded bitmaps retained in the bounded LRU cache.
pub const MAX_CACHED_BITMAPS: usize = 32;
/// Maximum total decoded BGRA pixel bytes retained in memory (32 MiB).
pub const MAX_CACHED_BYTES: usize = 32 * 1024 * 1024;
/// Maximum failed paths remembered in the bounded negative cache.
const MAX_FAILED_PATHS: usize = 64;

/// Non-blocking UI-thread media lookup result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MediaLookup {
    /// Decoded BGRA32 bitmap is ready in memory.
    Ready(Arc<DecodedBitmap>),
    /// Decode is queued or running off-thread on `sf-win-media`.
    Loading,
    /// File was missing, unsafe, oversized, or failed to decode.
    Failed,
}

struct MediaRequest {
    path: String,
}

struct CacheState {
    entries: HashMap<String, Arc<DecodedBitmap>>,
    lru: VecDeque<String>,
    total_bytes: usize,
    in_flight: HashSet<String>,
    callbacks: HashMap<String, Vec<RefreshCallback>>,
    failed: HashSet<String>,
    failed_order: VecDeque<String>,
    max_bitmaps: usize,
    max_bytes: usize,
}

impl CacheState {
    fn new(max_bitmaps: usize, max_bytes: usize) -> Self {
        Self {
            entries: HashMap::new(),
            lru: VecDeque::new(),
            total_bytes: 0,
            in_flight: HashSet::new(),
            callbacks: HashMap::new(),
            failed: HashSet::new(),
            failed_order: VecDeque::new(),
            max_bitmaps: max_bitmaps.max(1),
            max_bytes: max_bytes.max(4),
        }
    }

    fn touch_lru(&mut self, key: &str) {
        if let Some(pos) = self.lru.iter().position(|k| k == key) {
            self.lru.remove(pos);
        }
        self.lru.push_back(key.to_owned());
    }

    fn insert_bitmap(&mut self, path: String, bitmap: Arc<DecodedBitmap>) {
        let bytes = bitmap.byte_len();
        if bytes > self.max_bytes {
            self.record_failure(path);
            return;
        }
        if let Some(prev) = self.entries.remove(&path) {
            self.total_bytes = self.total_bytes.saturating_sub(prev.byte_len());
            if let Some(pos) = self.lru.iter().position(|k| k == &path) {
                self.lru.remove(pos);
            }
        }
        while (self.entries.len() >= self.max_bitmaps
            || self.total_bytes.saturating_add(bytes) > self.max_bytes)
            && let Some(evicted_key) = self.lru.pop_front()
        {
            if let Some(evicted) = self.entries.remove(&evicted_key) {
                self.total_bytes = self.total_bytes.saturating_sub(evicted.byte_len());
            }
        }
        self.failed.remove(&path);
        self.total_bytes = self.total_bytes.saturating_add(bytes);
        self.lru.push_back(path.clone());
        self.entries.insert(path, bitmap);
    }

    fn record_failure(&mut self, path: String) {
        if self.failed.insert(path.clone()) {
            self.failed_order.push_back(path);
            while self.failed_order.len() > MAX_FAILED_PATHS {
                if let Some(oldest) = self.failed_order.pop_front() {
                    self.failed.remove(&oldest);
                }
            }
        }
    }

    fn push_callback(&mut self, path: &str, cb: RefreshCallback) {
        let list = self.callbacks.entry(path.to_owned()).or_default();
        if list.len() < 4 {
            list.push(cb);
        }
    }
}

struct MediaCacheShared {
    state: Mutex<CacheState>,
    changed: Condvar,
    stop: AtomicBool,
}

/// Asynchronous off-UI-thread media decoder and bounded LRU bitmap cache.
pub struct WinMediaCache {
    shared: Arc<MediaCacheShared>,
    sender: Mutex<Option<SyncSender<MediaRequest>>>,
}

impl std::fmt::Debug for WinMediaCache {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (cached, bytes, in_flight) = match self.shared.state.try_lock() {
            Ok(state) => (
                state.entries.len(),
                state.total_bytes,
                state.in_flight.len(),
            ),
            Err(_) => (0, 0, 0),
        };
        formatter
            .debug_struct("WinMediaCache")
            .field("cached", &cached)
            .field("total_bytes", &bytes)
            .field("in_flight", &in_flight)
            .finish()
    }
}

impl WinMediaCache {
    /// Creates a new [`WinMediaCache`] backed by the dedicated `"sf-win-media"`
    /// background decode thread using default quotas (`32` bitmaps / `32 MiB`).
    pub fn new() -> Result<Self, String> {
        Self::with_limits(MAX_CACHED_BITMAPS, MAX_CACHED_BYTES, |path| {
            decode_media_file(Path::new(path)).ok()
        })
    }

    /// Creates a [`WinMediaCache`] with custom LRU bounds and decode hook
    /// (used by unit tests to inject deterministic latencies and verify zero
    /// UI-thread blocking).
    pub(crate) fn with_limits<F>(
        max_bitmaps: usize,
        max_bytes: usize,
        mut decoder: F,
    ) -> Result<Self, String>
    where
        F: FnMut(&str) -> Option<DecodedBitmap> + Send + 'static,
    {
        let shared = Arc::new(MediaCacheShared {
            state: Mutex::new(CacheState::new(max_bitmaps, max_bytes)),
            changed: Condvar::new(),
            stop: AtomicBool::new(false),
        });
        let (tx, rx) = mpsc::sync_channel::<MediaRequest>(MEDIA_CACHE_QUEUE_CAPACITY);
        let worker_shared = Arc::clone(&shared);

        thread::Builder::new()
            .name(MEDIA_WORKER_THREAD_NAME.to_owned())
            .spawn(move || {
                while let Ok(req) = rx.recv() {
                    if worker_shared.stop.load(Ordering::Acquire) {
                        break;
                    }
                    // Decode strictly off-lock so UI lookups never contend on disk I/O.
                    let decoded = decoder(&req.path).map(Arc::new);
                    if worker_shared.stop.load(Ordering::Acquire) {
                        break;
                    }
                    let callbacks = {
                        let mut state = worker_shared
                            .state
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        state.in_flight.remove(&req.path);
                        match decoded {
                            Some(bitmap) => state.insert_bitmap(req.path.clone(), bitmap),
                            None => state.record_failure(req.path.clone()),
                        }
                        let cbs = state.callbacks.remove(&req.path).unwrap_or_default();
                        worker_shared.changed.notify_all();
                        cbs
                    };
                    for cb in callbacks {
                        cb();
                    }
                }
            })
            .map_err(|err| format!("failed to spawn {MEDIA_WORKER_THREAD_NAME} thread: {err}"))?;

        Ok(Self {
            shared,
            sender: Mutex::new(Some(tx)),
        })
    }

    /// Queries the in-memory LRU cache without ever performing disk I/O.
    /// If the image is not yet cached, enqueues a non-blocking decode request
    /// on `"sf-win-media"` and returns [`MediaLookup::Loading`].
    #[must_use]
    pub fn lookup_or_enqueue(&self, path: &str, on_ready: Option<RefreshCallback>) -> MediaLookup {
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if let Some(bitmap) = state.entries.get(path).cloned() {
            state.touch_lru(path);
            return MediaLookup::Ready(bitmap);
        }
        if state.failed.contains(path) {
            return MediaLookup::Failed;
        }
        if state.in_flight.contains(path) {
            if let Some(cb) = on_ready {
                state.push_callback(path, cb);
            }
            return MediaLookup::Loading;
        }

        let send_result = {
            let guard = self
                .sender
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match guard.as_ref() {
                Some(tx) => tx.try_send(MediaRequest {
                    path: path.to_owned(),
                }),
                None => Err(TrySendError::Disconnected(MediaRequest {
                    path: path.to_owned(),
                })),
            }
        };

        match send_result {
            Ok(()) => {
                state.in_flight.insert(path.to_owned());
                if let Some(cb) = on_ready {
                    state.push_callback(path, cb);
                }
                MediaLookup::Loading
            }
            Err(TrySendError::Full(_)) => MediaLookup::Loading,
            Err(TrySendError::Disconnected(_)) => MediaLookup::Failed,
        }
    }

    /// Pure in-memory cache peek that never enqueues work or touches disk.
    #[must_use]
    pub fn peek(&self, path: &str) -> MediaLookup {
        let state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(bitmap) = state.entries.get(path) {
            MediaLookup::Ready(Arc::clone(bitmap))
        } else if state.failed.contains(path) {
            MediaLookup::Failed
        } else {
            MediaLookup::Loading
        }
    }

    /// Returns `(cached_count, total_cached_bytes)` for diagnostics and tests.
    #[must_use]
    pub fn stats(&self) -> (usize, usize) {
        let state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        (state.entries.len(), state.total_bytes)
    }

    /// Waits until no decode requests are in flight (test/synchronization helper;
    /// never called on the UI thread).
    #[cfg(test)]
    pub(crate) fn wait_until_settled(
        &self,
        path: &str,
        timeout: std::time::Duration,
    ) -> MediaLookup {
        let deadline = std::time::Instant::now() + timeout;
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        loop {
            if let Some(bmp) = state.entries.get(path) {
                return MediaLookup::Ready(Arc::clone(bmp));
            }
            if state.failed.contains(path) {
                return MediaLookup::Failed;
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return MediaLookup::Loading;
            }
            let (next, _) = self
                .shared
                .changed
                .wait_timeout(state, remaining)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state = next;
        }
    }
}

impl Drop for WinMediaCache {
    fn drop(&mut self) {
        // Strictly non-blocking teardown: signal stop and drop channel sender
        // without joining the background worker on the UI thread.
        self.shared.stop.store(true, Ordering::Release);
        let mut guard = self
            .sender
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.take();
    }
}

/// Pure-Rust software compositor that rasterizes [`RenderPlan`] rectangles,
/// icons, and [`D2dDrawCommand::DrawBitmap`] commands into a top-down BGRA32
/// buffer for deterministic cross-platform pixel verification.
#[must_use]
pub fn composite_render_plan_bgra(plan: &RenderPlan, width: u32, height: u32) -> Vec<u8> {
    let w = width as usize;
    let h = height as usize;
    let mut buf = vec![0u8; w.saturating_mul(h).saturating_mul(4)];
    let full = PixelRect::new(0, 0, width as i32, height as i32);
    fill_rect_bgra(
        &mut buf,
        width,
        height,
        full,
        plan.surface_tokens.surface,
        full,
    );

    let mut clip = full;
    for cmd in &plan.commands {
        match cmd {
            D2dDrawCommand::FillRect { rect, color, .. } if color.alpha > 0 => {
                fill_rect_bgra(&mut buf, width, height, *rect, *color, clip);
            }
            D2dDrawCommand::StrokeRect { rect, color, .. } if color.alpha > 0 => {
                stroke_rect_bgra(&mut buf, width, height, *rect, *color, clip);
            }
            D2dDrawCommand::DrawIcon { rect, stroke, .. } if !rect.is_empty() => {
                stroke_rect_bgra(&mut buf, width, height, *rect, *stroke, clip);
            }
            D2dDrawCommand::DrawBitmap { rect, bitmap, .. } if !rect.is_empty() => {
                let dest = fit_media_rect(*rect, bitmap.width, bitmap.height);
                blit_bitmap_bgra(&mut buf, width, height, dest, bitmap, clip);
            }
            D2dDrawCommand::Clip { rect } => {
                clip = rect.intersect(full);
            }
            _ => {}
        }
    }
    buf
}

fn fill_rect_bgra(
    buf: &mut [u8],
    buf_w: u32,
    buf_h: u32,
    rect: PixelRect,
    color: Color,
    clip: PixelRect,
) {
    let r = rect
        .intersect(clip)
        .intersect(PixelRect::new(0, 0, buf_w as i32, buf_h as i32));
    if r.is_empty() {
        return;
    }
    let px = [color.blue, color.green, color.red, color.alpha];
    for y in r.y..r.bottom() {
        let row = (y as usize) * (buf_w as usize);
        for x in r.x..r.right() {
            let o = (row + (x as usize)) * 4;
            buf[o..o + 4].copy_from_slice(&px);
        }
    }
}

fn stroke_rect_bgra(
    buf: &mut [u8],
    buf_w: u32,
    buf_h: u32,
    rect: PixelRect,
    color: Color,
    clip: PixelRect,
) {
    if rect.is_empty() {
        return;
    }
    fill_rect_bgra(
        buf,
        buf_w,
        buf_h,
        PixelRect::new(rect.x, rect.y, rect.width, 1),
        color,
        clip,
    );
    fill_rect_bgra(
        buf,
        buf_w,
        buf_h,
        PixelRect::new(rect.x, rect.bottom() - 1, rect.width, 1),
        color,
        clip,
    );
    fill_rect_bgra(
        buf,
        buf_w,
        buf_h,
        PixelRect::new(rect.x, rect.y, 1, rect.height),
        color,
        clip,
    );
    fill_rect_bgra(
        buf,
        buf_w,
        buf_h,
        PixelRect::new(rect.right() - 1, rect.y, 1, rect.height),
        color,
        clip,
    );
}

fn blit_bitmap_bgra(
    buf: &mut [u8],
    buf_w: u32,
    buf_h: u32,
    dest: PixelRect,
    bmp: &DecodedBitmap,
    clip: PixelRect,
) {
    if dest.is_empty() || bmp.width == 0 || bmp.height == 0 {
        return;
    }
    let visible = dest
        .intersect(clip)
        .intersect(PixelRect::new(0, 0, buf_w as i32, buf_h as i32));
    if visible.is_empty() {
        return;
    }
    let dw = dest.width as u64;
    let dh = dest.height as u64;
    for y in visible.y..visible.bottom() {
        let sy = ((((y - dest.y) as u64) * u64::from(bmp.height)) / dh)
            .min(u64::from(bmp.height - 1)) as u32;
        let dst_row = (y as usize) * (buf_w as usize);
        for x in visible.x..visible.right() {
            let sx = ((((x - dest.x) as u64) * u64::from(bmp.width)) / dw)
                .min(u64::from(bmp.width - 1)) as u32;
            if let Some([sb, sg, sr, sa]) = bmp.pixel_at(sx, sy) {
                let o = (dst_row + (x as usize)) * 4;
                match sa {
                    0 => {}
                    255 => buf[o..o + 4].copy_from_slice(&[sb, sg, sr, 0xFF]),
                    a => {
                        let a16 = u16::from(a);
                        let inv_a = 255u16 - a16;
                        buf[o] =
                            ((u16::from(sb) * a16 + u16::from(buf[o]) * inv_a + 127) / 255) as u8;
                        buf[o + 1] = ((u16::from(sg) * a16 + u16::from(buf[o + 1]) * inv_a + 127)
                            / 255) as u8;
                        buf[o + 2] = ((u16::from(sr) * a16 + u16::from(buf[o + 2]) * inv_a + 127)
                            / 255) as u8;
                        buf[o + 3] = 0xFF;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::AtomicUsize;
    use std::time::{Duration, Instant};

    use sparkflow_ui_protocol::{
        Component, KeyboardMode, KeyboardState, MediaPreview, PrimitiveCommon, SearchField,
        SemanticNode, UiCapabilities, UiStateSnapshot,
    };

    use super::*;
    use crate::contrast::ThemeMode;
    use crate::layout::{LayoutInput, PlainSurfaceLayout};
    use crate::preview::MediaPreviewStatus;
    use crate::render_plan::{RenderPlanOptions, compile_render_plan_with_media};
    use crate::types::encode_rgba_png;

    fn media_snapshot(seq: u64, path: &str, alt: &str) -> UiStateSnapshot {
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
        .with_children(vec![SemanticNode::new(
            "media-1",
            alt,
            Component::MediaPreview(MediaPreview {
                common: PrimitiveCommon::new("media-1", alt),
                source: path.to_owned(),
                alt_text: alt.to_owned(),
                width: 64,
                height: 64,
                mime_type: "image/png".into(),
            }),
        )]);
        UiStateSnapshot {
            protocol_version: 1,
            sequence: seq,
            keyboard: KeyboardState::new(KeyboardMode::List, 1, 0),
            capabilities: UiCapabilities::default(),
            root,
            execution: None,
        }
    }

    fn solid_rgba(w: u32, h: u32, rgba: [u8; 4]) -> Vec<u8> {
        let mut out = Vec::with_capacity((w as usize) * (h as usize) * 4);
        for _ in 0..(w as usize) * (h as usize) {
            out.extend_from_slice(&rgba);
        }
        out
    }

    #[test]
    fn ui_lookup_never_blocks_on_slow_disk_decode() {
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let release_w = Arc::clone(&release);
        let cache = WinMediaCache::with_limits(4, 1024 * 1024, move |_path| {
            let guard = release_w.0.lock().expect("lock");
            let _ = release_w
                .1
                .wait_timeout_while(guard, Duration::from_secs(2), |go| !*go)
                .expect("wait");
            DecodedBitmap::from_bgra(2, 2, vec![0xAA; 16]).ok()
        })
        .expect("spawn media cache");

        let ready_hits = Arc::new(AtomicUsize::new(0));
        let ready_hits_cb = Arc::clone(&ready_hits);
        let started = Instant::now();
        let lookup = cache.lookup_or_enqueue(
            "/virtual/slow-image.png",
            Some(Arc::new(move || {
                ready_hits_cb.fetch_add(1, Ordering::AcqRel);
            })),
        );
        assert_eq!(lookup, MediaLookup::Loading);
        assert!(
            started.elapsed() < Duration::from_millis(5),
            "UI media lookup blocked for {:?}",
            started.elapsed()
        );

        // Unblock background decoder and verify callback fires and bitmap becomes Ready.
        *release.0.lock().expect("lock") = true;
        release.1.notify_all();
        let settled = cache.wait_until_settled("/virtual/slow-image.png", Duration::from_secs(2));
        assert!(
            matches!(settled, MediaLookup::Ready(ref bmp) if bmp.width == 2 && bmp.height == 2)
        );
        let cb_deadline = Instant::now() + Duration::from_secs(1);
        while ready_hits.load(Ordering::Acquire) == 0 && Instant::now() < cb_deadline {
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(ready_hits.load(Ordering::Acquire) >= 1);
    }

    #[test]
    fn distinct_png_and_bmp_produce_distinct_composited_buffers_and_rapid_switch_settles_on_b() {
        let dir = std::env::temp_dir().join(format!("sf-win-media-comp-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path_a = dir.join("image-a.png");
        let path_b = dir.join("image-b.bmp");

        // Image A: vivid crimson PNG (RGBA = [220, 20, 40, 255] -> BGRA = [40, 20, 220, 255]).
        let png_a = encode_rgba_png(16, 16, &solid_rgba(16, 16, [220, 20, 40, 255]))
            .expect("encode image A");
        fs::write(&path_a, &png_a).expect("write image A");

        // Image B: vivid emerald 32-bit top-down BMP (BGRA = [60, 210, 30, 255]).
        let mut bmp_b = vec![0u8; 54 + 16 * 16 * 4];
        bmp_b[0] = b'B';
        bmp_b[1] = b'M';
        let file_len = bmp_b.len() as u32;
        bmp_b[2..6].copy_from_slice(&file_len.to_le_bytes());
        bmp_b[10..14].copy_from_slice(&54u32.to_le_bytes());
        bmp_b[14..18].copy_from_slice(&40u32.to_le_bytes());
        bmp_b[18..22].copy_from_slice(&16i32.to_le_bytes());
        bmp_b[22..26].copy_from_slice(&(-16i32).to_le_bytes());
        bmp_b[26..28].copy_from_slice(&1u16.to_le_bytes());
        bmp_b[28..30].copy_from_slice(&32u16.to_le_bytes());
        for px in bmp_b[54..].as_chunks_mut::<4>().0 {
            px.copy_from_slice(&[60, 210, 30, 255]);
        }
        fs::write(&path_b, &bmp_b).expect("write image B");

        let cache = WinMediaCache::new().expect("spawn WinMediaCache");
        let layout = PlainSurfaceLayout::compute(LayoutInput::default()).expect("layout");
        let opts = RenderPlanOptions {
            previous_viewport_offset: 0,
            theme_mode: ThemeMode::Dark,
            system_dark: true,
        };
        let path_a_str = path_a.to_string_lossy().into_owned();
        let path_b_str = path_b.to_string_lossy().into_owned();

        // Rapid selection switch: A -> B immediately while both start decoding off-thread.
        let snap_a = media_snapshot(1, &path_a_str, "Image A");
        let snap_b = media_snapshot(2, &path_b_str, "Image B");
        let initial_a = compile_render_plan_with_media(&snap_a, &layout, opts, |p| {
            cache.lookup_or_enqueue(p, None)
        })
        .expect("plan A loading");
        assert_eq!(
            initial_a.media_previews[0].status,
            MediaPreviewStatus::Loading
        );
        let initial_b = compile_render_plan_with_media(&snap_b, &layout, opts, |p| {
            cache.lookup_or_enqueue(p, None)
        })
        .expect("plan B loading");
        assert_eq!(
            initial_b.media_previews[0].status,
            MediaPreviewStatus::Loading
        );

        // Wait for both background decodes to settle.
        assert!(matches!(
            cache.wait_until_settled(&path_a_str, Duration::from_secs(2)),
            MediaLookup::Ready(_)
        ));
        assert!(matches!(
            cache.wait_until_settled(&path_b_str, Duration::from_secs(2)),
            MediaLookup::Ready(_)
        ));

        let plan_a = compile_render_plan_with_media(&snap_a, &layout, opts, |p| {
            cache.lookup_or_enqueue(p, None)
        })
        .expect("plan A ready");
        let plan_b = compile_render_plan_with_media(&snap_b, &layout, opts, |p| {
            cache.lookup_or_enqueue(p, None)
        })
        .expect("plan B ready");

        assert_eq!(plan_a.media_previews[0].status, MediaPreviewStatus::Ready);
        assert_eq!(plan_b.media_previews[0].status, MediaPreviewStatus::Ready);
        assert!(
            plan_a
                .commands
                .iter()
                .any(|c| matches!(c, D2dDrawCommand::DrawBitmap { .. }))
        );
        assert!(
            plan_b
                .commands
                .iter()
                .any(|c| matches!(c, D2dDrawCommand::DrawBitmap { .. }))
        );

        let w = layout.window.width as u32;
        let h = layout.window.height as u32;
        let buf_a = composite_render_plan_bgra(&plan_a, w, h);
        let buf_b = composite_render_plan_bgra(&plan_b, w, h);
        assert_ne!(
            buf_a, buf_b,
            "distinct PNG and BMP files must produce distinct rendered pixel buffers"
        );

        // Verify center pixel of Image B's preview rect matches Image B's exact emerald BGRA!
        let rect_b = plan_b.media_previews[0].image_rect;
        let cx = (rect_b.x + rect_b.width / 2) as usize;
        let cy = (rect_b.y + rect_b.height / 2) as usize;
        let idx = (cy * (w as usize) + cx) * 4;
        assert_eq!(&buf_b[idx..idx + 4], &[60, 210, 30, 255]);

        let rect_a = plan_a.media_previews[0].image_rect;
        let ax = (rect_a.x + rect_a.width / 2) as usize;
        let ay = (rect_a.y + rect_a.height / 2) as usize;
        let a_idx = (ay * (w as usize) + ax) * 4;
        assert_eq!(&buf_a[a_idx..a_idx + 4], &[40, 20, 220, 255]);

        let _ = fs::remove_file(&path_a);
        let _ = fs::remove_file(&path_b);
        let _ = fs::remove_dir(&dir);
    }

    #[test]
    fn lru_cache_evicts_oldest_entries_by_count_and_byte_budget() {
        let cache = WinMediaCache::with_limits(2, 64, |path| {
            let fill = match path {
                "a" => 1,
                "b" => 2,
                _ => 3,
            };
            DecodedBitmap::from_bgra(2, 4, vec![fill; 32]).ok()
        })
        .expect("spawn bounded cache");

        for key in ["a", "b", "c"] {
            let _ = cache.lookup_or_enqueue(key, None);
            assert!(matches!(
                cache.wait_until_settled(key, Duration::from_secs(2)),
                MediaLookup::Ready(_)
            ));
        }

        let (count, bytes) = cache.stats();
        assert!(count <= 2);
        assert!(bytes <= 64);
        assert_eq!(cache.peek("a"), MediaLookup::Loading);
        assert!(matches!(cache.peek("b"), MediaLookup::Ready(_)));
        assert!(matches!(cache.peek("c"), MediaLookup::Ready(_)));
    }

    #[test]
    fn transparent_png_composites_over_light_and_dark_card_backgrounds() {
        // 8x8 PNG: transparent (alpha=0) outer border + opaque crimson center (2..6, 2..6).
        let mut rgba = vec![0u8; 8 * 8 * 4];
        for y in 2..6usize {
            for x in 2..6usize {
                let o = (y * 8 + x) * 4;
                rgba[o..o + 4].copy_from_slice(&[220, 30, 50, 255]);
            }
        }
        let png = encode_rgba_png(8, 8, &rgba).expect("encode transparent png");
        let bmp = Arc::new(crate::media_decode::decode_media_bytes(&png).expect("decode png"));
        let layout = PlainSurfaceLayout::compute(LayoutInput::default()).expect("layout");
        let path = if cfg!(windows) {
            r"C:\Temp\transparent-badge.png"
        } else {
            "/tmp/transparent-badge.png"
        };
        let snap = media_snapshot(10, path, "Transparent Badge");
        let w = layout.window.width as u32;
        let h = layout.window.height as u32;

        for (theme_mode, system_dark) in [(ThemeMode::Light, false), (ThemeMode::Dark, true)] {
            let opts = RenderPlanOptions {
                previous_viewport_offset: 0,
                theme_mode,
                system_dark,
            };
            let bmp_ref = Arc::clone(&bmp);
            let plan = compile_render_plan_with_media(&snap, &layout, opts, move |_| {
                MediaLookup::Ready(Arc::clone(&bmp_ref))
            })
            .expect("plan");
            let buf = composite_render_plan_bgra(&plan, w, h);
            let rect = plan.media_previews[0].image_rect;
            let card = plan.surface_tokens.card_background;
            let expected_card_bgra = [card.blue, card.green, card.red, 0xFF];

            // Top-left transparent border pixel MUST show the card background, NEVER black/white!
            let bx = (rect.x + 1) as usize;
            let by = (rect.y + 1) as usize;
            let border_idx = (by * (w as usize) + bx) * 4;
            assert_eq!(
                &buf[border_idx..border_idx + 4],
                &expected_card_bgra,
                "transparent border must match card background in {theme_mode:?}"
            );

            // Center opaque pixel MUST show crimson BGRA = [50, 30, 220, 255].
            let cx = (rect.x + rect.width / 2) as usize;
            let cy = (rect.y + rect.height / 2) as usize;
            let center_idx = (cy * (w as usize) + cx) * 4;
            assert_eq!(&buf[center_idx..center_idx + 4], &[50, 30, 220, 255]);
        }
    }
}
