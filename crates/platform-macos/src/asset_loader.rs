//! Bounded off-main-thread asset loader for macOS icons and media previews.
//!
//! Enforces the Hot Path invariant (`AGENTS.md` §1): the AppKit UI thread MUST
//! NEVER call `Path::exists()`, `fs::metadata()`, `NSWorkspace::iconForFile`,
//! or `NSImage::initWithContentsOfFile`. Instead, the UI thread calls
//! [`MacAssetLoader::lookup_or_enqueue`], which only checks bounded in-memory
//! LRU caches and performs a non-blocking `try_send` to a dedicated
//! low-priority background thread. When an asset finishes loading, the
//! background thread populates the cache and invokes the redraw callback.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Component as PathComponent, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread;

use crate::preview::{
    MediaPreviewTarget, has_disallowed_symlink, is_blocked_special_path,
    validate_local_image_source_with_limit,
};
use crate::preview_decode::decode_and_downscale_preview;
pub use crate::preview_decode::{
    ByteBoundedPreviewCache, MAX_CACHED_PREVIEW_BYTES, MAX_IMAGE_DIMENSION_PX,
    MAX_IMAGE_TOTAL_PIXELS, MAX_PREVIEW_THUMBNAIL_PX, parse_png_dimensions,
    validate_image_dimensions,
};

/// Bounded request queue depth between the UI thread and the background loader.
pub const MAX_PENDING_ASSETS: usize = 64;
/// Bounded number of redraw callbacks coalesced onto a single in-flight key.
pub const MAX_CALLBACKS_PER_KEY: usize = 4;
/// Bounded LRU cache capacity for decoded native file/app icons.
pub const MAX_CACHED_ICONS: usize = 256;
/// Hard per-icon encoded PNG ceiling (64 KiB) preventing multi-rep `.icns`/TIFF bloat.
pub const MAX_FILE_ICON_BYTES: usize = 64 * 1024;
/// Hard total byte budget across all cached native file/app icons (4 MiB).
pub const MAX_CACHED_ICON_BYTES: usize = 4 * 1024 * 1024;
/// Single-resolution raster target for native file/app icons (80×80 px = 40pt @2x Retina).
pub const FILE_ICON_RASTER_PX: usize = 80;
/// Bounded LRU cache capacity for decoded local media previews.
pub const MAX_CACHED_PREVIEWS: usize = 32;
/// Hard file-size ceiling for background-loaded media preview images (10 MiB).
pub const MAX_ASSET_IMAGE_BYTES: u64 = 10 * 1024 * 1024;

const ASSET_LOADER_THREAD_NAME: &str = "sparkflow-macos-asset-loader";

/// Callback invoked by the background thread when an asset becomes ready in cache.
pub type RedrawCallback = Arc<dyn Fn() + Send + Sync>;

/// Cache key identifying a native asset loaded off the UI thread.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AssetKey {
    /// Local filesystem or `.app` bundle path whose OS icon should be loaded.
    FileIcon(String),
    /// Local image preview source path and MIME type.
    MediaPreview { source: String, mime_type: String },
}

impl AssetKey {
    fn cache_key(&self) -> String {
        match self {
            Self::FileIcon(path) => path.clone(),
            Self::MediaPreview { source, mime_type } => format!("{mime_type}\0{source}"),
        }
    }
}

/// Cached output produced by the background asset loader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadedAsset {
    /// Validated encoded image bytes (PNG/TIFF/etc.) ready for in-memory decoding.
    Bytes(Arc<[u8]>),
    /// Asset is missing, symlinked, oversized, or unsupported.
    Unavailable,
}

/// Immediate, non-blocking result returned to the UI thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssetLookup {
    /// Asset bytes are ready in memory for immediate zero-I/O rendering.
    Ready(Arc<[u8]>),
    /// Asset is queued or in-flight on the background thread; render fallback now.
    Pending,
    /// Asset was already checked off-thread and is unavailable; render fallback.
    Unavailable,
}

struct AssetCacheState {
    icons: ByteBoundedPreviewCache,
    previews: ByteBoundedPreviewCache,
    in_flight: HashMap<AssetKey, Vec<RedrawCallback>>,
}

impl AssetCacheState {
    fn new(
        icon_cap: usize,
        icon_byte_cap: usize,
        preview_cap: usize,
        preview_byte_cap: usize,
    ) -> Self {
        Self {
            icons: ByteBoundedPreviewCache::new(icon_cap, icon_byte_cap),
            previews: ByteBoundedPreviewCache::new(preview_cap, preview_byte_cap),
            in_flight: HashMap::with_capacity(MAX_PENDING_ASSETS.min(64)),
        }
    }

    fn get(&mut self, key: &AssetKey) -> Option<LoadedAsset> {
        let k = key.cache_key();
        match key {
            AssetKey::FileIcon(_) => self.icons.get(&k).cloned(),
            AssetKey::MediaPreview { .. } => self.previews.get(&k).cloned(),
        }
    }

    /// Inserts `value` and returns `true` iff ready `Bytes` were actually stored.
    /// Oversized payloads are persisted as `LoadedAsset::Unavailable` and return
    /// `false` so callers never fire a redraw that immediately re-enqueues them.
    fn insert(&mut self, key: &AssetKey, value: LoadedAsset) -> bool {
        let k = key.cache_key();
        match key {
            AssetKey::FileIcon(_) => {
                if let LoadedAsset::Bytes(bytes) = &value
                    && bytes.len() > MAX_FILE_ICON_BYTES
                {
                    let _ = self.icons.insert(k, LoadedAsset::Unavailable);
                    return false;
                }
                self.icons.insert(k, value)
            }
            AssetKey::MediaPreview { .. } => self.previews.insert(k, value),
        }
    }
}

/// Dedicated background asset loader ensuring zero synchronous filesystem I/O
/// on the macOS AppKit UI thread.
pub struct MacAssetLoader {
    cache: Arc<Mutex<AssetCacheState>>,
    sender: Mutex<Option<SyncSender<AssetKey>>>,
    stop: Arc<AtomicBool>,
}

impl Default for MacAssetLoader {
    fn default() -> Self {
        Self::new()
    }
}

impl MacAssetLoader {
    /// Spawns a bounded low-priority background loader using the native macOS
    /// filesystem/AppKit asset loader.
    #[must_use]
    pub fn new() -> Self {
        Self::with_loader(
            MAX_CACHED_ICONS,
            MAX_CACHED_PREVIEWS,
            MAX_PENDING_ASSETS,
            Arc::new(load_asset_background),
        )
    }

    /// Spawns a loader with custom cache capacities, queue bound, and loader
    /// backend (used by deterministic unit tests).
    #[must_use]
    pub fn with_loader<F>(
        icon_capacity: usize,
        preview_capacity: usize,
        queue_capacity: usize,
        loader: Arc<F>,
    ) -> Self
    where
        F: Fn(&AssetKey) -> LoadedAsset + Send + Sync + 'static,
    {
        Self::with_loader_and_byte_budget(
            icon_capacity,
            preview_capacity,
            MAX_CACHED_PREVIEW_BYTES,
            queue_capacity,
            loader,
        )
    }

    /// Spawns a loader with an explicit total preview byte budget in addition to
    /// entry-count capacities and queue bound.
    #[must_use]
    pub fn with_loader_and_byte_budget<F>(
        icon_capacity: usize,
        preview_capacity: usize,
        preview_byte_budget: usize,
        queue_capacity: usize,
        loader: Arc<F>,
    ) -> Self
    where
        F: Fn(&AssetKey) -> LoadedAsset + Send + Sync + 'static,
    {
        Self::with_loader_and_budgets(
            icon_capacity,
            MAX_CACHED_ICON_BYTES,
            preview_capacity,
            preview_byte_budget,
            queue_capacity,
            loader,
        )
    }

    /// Spawns a loader with explicit icon and preview byte budgets in addition
    /// to entry-count capacities and queue bound.
    #[must_use]
    pub fn with_loader_and_budgets<F>(
        icon_capacity: usize,
        icon_byte_budget: usize,
        preview_capacity: usize,
        preview_byte_budget: usize,
        queue_capacity: usize,
        loader: Arc<F>,
    ) -> Self
    where
        F: Fn(&AssetKey) -> LoadedAsset + Send + Sync + 'static,
    {
        let cache = Arc::new(Mutex::new(AssetCacheState::new(
            icon_capacity.max(1),
            icon_byte_budget.max(1),
            preview_capacity.max(1),
            preview_byte_budget.max(1),
        )));
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::sync_channel::<AssetKey>(queue_capacity.max(1));

        let worker_cache = Arc::clone(&cache);
        let worker_stop = Arc::clone(&stop);
        let spawn_result = thread::Builder::new()
            .name(ASSET_LOADER_THREAD_NAME.to_owned())
            .spawn(move || {
                set_low_priority_qos();
                while let Ok(key) = rx.recv() {
                    if worker_stop.load(Ordering::Acquire) {
                        break;
                    }
                    let loaded = loader(&key);
                    let (stored_ready, callbacks) = {
                        let mut state = worker_cache
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        let callbacks = state.in_flight.remove(&key).unwrap_or_default();
                        let stored_ready = state.insert(&key, loaded);
                        (stored_ready, callbacks)
                    };
                    if stored_ready && !worker_stop.load(Ordering::Acquire) {
                        for on_ready_redraw in callbacks {
                            on_ready_redraw();
                        }
                    }
                }
            });

        let sender = match spawn_result {
            Ok(_handle) => Some(tx),
            Err(error) => {
                eprintln!("sparkflow-platform-macos: failed to spawn asset loader thread: {error}");
                None
            }
        };

        Self {
            cache,
            sender: Mutex::new(sender),
            stop,
        }
    }

    /// Looks up `key` purely in memory and, on cache miss, enqueues a
    /// non-blocking background load request.
    ///
    /// Strictly non-blocking: performs ZERO filesystem I/O, ZERO disk metadata
    /// checks, and ZERO synchronous AppKit file decoding.
    #[must_use]
    pub fn lookup_or_enqueue(
        &self,
        key: &AssetKey,
        on_ready_redraw: RedrawCallback,
    ) -> AssetLookup {
        {
            let mut state = self
                .cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(hit) = state.get(key) {
                return match hit {
                    LoadedAsset::Bytes(bytes) => AssetLookup::Ready(bytes),
                    LoadedAsset::Unavailable => AssetLookup::Unavailable,
                };
            }
            if let Some(callbacks) = state.in_flight.get_mut(key) {
                if !callbacks
                    .iter()
                    .any(|existing| Arc::ptr_eq(existing, &on_ready_redraw))
                    && callbacks.len() < MAX_CALLBACKS_PER_KEY
                {
                    callbacks.push(on_ready_redraw);
                }
                return AssetLookup::Pending;
            }
            if state.in_flight.len() >= MAX_PENDING_ASSETS {
                return AssetLookup::Pending;
            }
            state.in_flight.insert(key.clone(), vec![on_ready_redraw]);
        }

        let send_result = {
            let guard = self
                .sender
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match guard.as_ref() {
                Some(tx) => tx.try_send(key.clone()),
                None => Err(TrySendError::Disconnected(key.clone())),
            }
        };

        if send_result.is_err() {
            let mut state = self
                .cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.in_flight.remove(key);
        }
        AssetLookup::Pending
    }

    /// Returns the number of cached icon entries (for diagnostics and tests).
    #[cfg(test)]
    pub(crate) fn cached_icon_count(&self) -> usize {
        self.cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .icons
            .len()
    }

    /// Returns total bytes currently held in the native file icon cache.
    #[cfg(test)]
    pub(crate) fn cached_icon_bytes(&self) -> usize {
        self.cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .icons
            .total_bytes()
    }

    /// Returns the number of cached media preview entries (for diagnostics and tests).
    #[cfg(test)]
    pub(crate) fn cached_preview_count(&self) -> usize {
        self.cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .previews
            .len()
    }

    /// Returns total bytes currently held in the media preview cache.
    #[cfg(test)]
    pub(crate) fn cached_preview_bytes(&self) -> usize {
        self.cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .previews
            .total_bytes()
    }
}

impl Drop for MacAssetLoader {
    fn drop(&mut self) {
        // Never block or join on the UI thread: signal stop and close the channel
        // so the low-priority background thread exits cleanly on its own.
        self.stop.store(true, Ordering::Release);
        let mut guard = self
            .sender
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.take();
    }
}

fn set_low_priority_qos() {
    #[cfg(target_os = "macos")]
    {
        // QOS_CLASS_UTILITY (0x11): keeps asset I/O off the UI priority band.
        const QOS_CLASS_UTILITY: u32 = 0x11;
        unsafe extern "C" {
            fn pthread_set_qos_class_self_np(qos_class: u32, relative_priority: i32) -> i32;
        }
        // SAFETY: Setting the current background thread's QoS class is safe.
        unsafe {
            let _ = pthread_set_qos_class_self_np(QOS_CLASS_UTILITY, 0);
        }
    }
}

/// Returns `true` when `path` is a top-level `.app` bundle inside one of the
/// root-owned macOS system application directories (`/Applications` or
/// `/System/Applications`). User-writable `~/Applications` is intentionally
/// excluded so untrusted symlinks can never trigger autofs or traverse outside
/// system roots.
fn is_trusted_app_symlink_location(path: &Path) -> bool {
    if path.extension().and_then(|ext| ext.to_str()) != Some("app") {
        return false;
    }
    matches!(
        path.parent(),
        Some(parent)
            if parent == Path::new("/Applications") || parent == Path::new("/System/Applications")
    )
}

/// Lexically resolves a raw symlink target against `parent` without touching
/// the filesystem or triggering autofs mounts.
fn resolve_lexical_link_target(parent: &Path, raw_link: &Path) -> Option<PathBuf> {
    let mut resolved = if raw_link.is_absolute() {
        PathBuf::new()
    } else {
        parent.to_path_buf()
    };
    for component in raw_link.components() {
        match component {
            PathComponent::RootDir => resolved.push(Path::new("/")),
            PathComponent::CurDir => {}
            PathComponent::ParentDir => {
                if !resolved.pop() {
                    return None;
                }
            }
            PathComponent::Normal(part) => resolved.push(part),
            PathComponent::Prefix(_) => return None,
        }
    }
    Some(resolved)
}

/// Checks whether a pre-canonicalization lexical symlink target points strictly
/// into Apple's Cryptexes or `/System/Applications` bundle directories and
/// never into `/net`, `/Network`, or `/dev`.
fn is_allowed_raw_app_symlink_target(lexical_target: &Path) -> bool {
    if is_blocked_special_path(lexical_target) {
        return false;
    }
    if lexical_target.extension().and_then(|ext| ext.to_str()) != Some("app") {
        return false;
    }
    lexical_target.starts_with("/System/Volumes/Preboot/Cryptexes/App/System/Applications/")
        || lexical_target.starts_with("/System/Cryptexes/App/System/Applications/")
        || lexical_target.starts_with("/System/Applications/")
}

/// Checks whether the canonicalized target of a trusted `.app` symlink resides
/// under Apple's preboot Cryptexes or `/System/Applications` root.
fn is_allowed_canonical_app_target(target: &Path) -> bool {
    if is_blocked_special_path(target) {
        return false;
    }
    if target.extension().and_then(|ext| ext.to_str()) != Some("app") {
        return false;
    }
    target.starts_with("/System/Volumes/Preboot/Cryptexes/App/System/Applications/")
        || target.starts_with("/System/Applications/")
}

/// Validates a candidate icon path on the background thread (absolute, no `..`,
/// no null bytes, not under `/net`/`/Network`/`/dev`, regular file/directory on
/// disk, and non-symlink — except top-level `.app` bundle symlinks in
/// `/Applications` or `/System/Applications` such as macOS 13–26 Cryptexes
/// `/Applications/Safari.app`, whose parent directory and raw `read_link`
/// target are verified against blocked roots and the Apple Cryptexes/System
/// Applications allowlist BEFORE calling `fs::canonicalize`).
fn validate_icon_path_off_thread(raw_path: &str) -> Option<PathBuf> {
    if raw_path.is_empty() || raw_path.contains('\0') {
        return None;
    }
    let path = Path::new(raw_path);
    if !path.is_absolute() {
        return None;
    }
    if path
        .components()
        .any(|component| matches!(component, PathComponent::ParentDir))
    {
        return None;
    }
    if is_blocked_special_path(path) {
        return None;
    }
    let meta = fs::symlink_metadata(path).ok()?;
    let file_type = meta.file_type();
    if file_type.is_symlink() {
        if !is_trusted_app_symlink_location(path) {
            return None;
        }
        let parent = path.parent()?;
        if has_disallowed_symlink(parent) {
            return None;
        }
        // Inspect the raw symlink target BEFORE canonicalize so a malicious
        // symlink to `/net/...` or `/Network/...` can never trigger autofs.
        let raw_link = fs::read_link(path).ok()?;
        if is_blocked_special_path(&raw_link) {
            return None;
        }
        let lexical_target = resolve_lexical_link_target(parent, &raw_link)?;
        if !is_allowed_raw_app_symlink_target(&lexical_target) {
            return None;
        }
        let target = fs::canonicalize(path).ok()?;
        if !is_allowed_canonical_app_target(&target) {
            return None;
        }
        let target_meta = fs::metadata(&target).ok()?;
        if !target_meta.is_dir() {
            return None;
        }
        return Some(target);
    }
    if has_disallowed_symlink(path) {
        return None;
    }
    if !(file_type.is_file() || file_type.is_dir()) {
        return None;
    }
    Some(path.to_path_buf())
}

#[cfg(unix)]
const fn unix_nofollow_nonblock_flags() -> i32 {
    #[cfg(target_os = "macos")]
    {
        // Darwin `<sys/fcntl.h>`: O_NONBLOCK = 0x0004, O_NOFOLLOW = 0x0100.
        const O_NONBLOCK: i32 = 0x0004;
        const O_NOFOLLOW: i32 = 0x0100;
        O_NONBLOCK | O_NOFOLLOW
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        const O_NONBLOCK: i32 = 0x0800;
        const O_NOFOLLOW: i32 = 0x20000;
        O_NONBLOCK | O_NOFOLLOW
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        const O_NONBLOCK: i32 = 0x0800;
        const O_NOFOLLOW: i32 = 0x10000;
        O_NONBLOCK | O_NOFOLLOW
    }
    #[cfg(not(any(
        target_os = "macos",
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    )))]
    {
        0
    }
}

fn open_media_preview_file(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = unix_nofollow_nonblock_flags();
        if flags != 0 {
            options.custom_flags(flags);
        }
    }
    options.open(path)
}

fn load_asset_background(key: &AssetKey) -> LoadedAsset {
    match key {
        AssetKey::FileIcon(path) => load_file_icon_background(path),
        AssetKey::MediaPreview { source, mime_type } => {
            load_media_preview_background(source, mime_type)
        }
    }
}

fn load_media_preview_background(source: &str, mime_type: &str) -> LoadedAsset {
    let MediaPreviewTarget::LocalImage(canonical_path) =
        validate_local_image_source_with_limit(source, mime_type, MAX_ASSET_IMAGE_BYTES)
    else {
        return LoadedAsset::Unavailable;
    };
    if is_blocked_special_path(&canonical_path) {
        return LoadedAsset::Unavailable;
    }
    let Ok(file) = open_media_preview_file(&canonical_path) else {
        return LoadedAsset::Unavailable;
    };
    let Ok(meta) = file.metadata() else {
        return LoadedAsset::Unavailable;
    };
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_ASSET_IMAGE_BYTES {
        return LoadedAsset::Unavailable;
    }
    let mut buf = Vec::with_capacity((meta.len() as usize).min(256 * 1024));
    if file
        .take(MAX_ASSET_IMAGE_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .is_err()
    {
        return LoadedAsset::Unavailable;
    }
    if buf.is_empty() || (buf.len() as u64) > MAX_ASSET_IMAGE_BYTES {
        return LoadedAsset::Unavailable;
    }
    #[cfg(target_os = "macos")]
    let decoded = objc2::rc::autoreleasepool(|_| decode_and_downscale_preview(&buf));
    #[cfg(not(target_os = "macos"))]
    let decoded = decode_and_downscale_preview(&buf);
    match decoded {
        Some(thumbnail_bytes) => LoadedAsset::Bytes(thumbnail_bytes),
        None => LoadedAsset::Unavailable,
    }
}

#[cfg(target_os = "macos")]
fn load_file_icon_background(path_str: &str) -> LoadedAsset {
    use std::ffi::c_void;

    use objc2::rc::autoreleasepool;
    use objc2_app_kit::NSWorkspace;
    use objc2_foundation::{NSPoint, NSRect, NSSize, NSString};

    let Some(valid_path) = validate_icon_path_off_thread(path_str) else {
        return LoadedAsset::Unavailable;
    };
    let Some(path_utf8) = valid_path.to_str() else {
        return LoadedAsset::Unavailable;
    };

    autoreleasepool(|_| {
        let workspace = NSWorkspace::sharedWorkspace();
        let image = workspace.iconForFile(&NSString::from_str(path_utf8));
        // NEVER call `image.TIFFRepresentation()` — on macOS `.icns` icons it
        // dumps every multi-resolution bitmap (1024×1024, 512×512, 256×256...)
        // as uncompressed multi-page TIFF (10–30 MiB per app icon!).
        // Instead, resolve a single CGImage for 80×80px, rasterize into an
        // exact 80×80 RGBA CGBitmapContext, and encode as compact PNG <= 64 KiB.
        let mut proposed = NSRect::new(
            NSPoint::new(0.0, 0.0),
            NSSize::new(FILE_ICON_RASTER_PX as f64, FILE_ICON_RASTER_PX as f64),
        );
        // SAFETY: `proposed` is a valid mutable stack NSRect for the duration of the call.
        let Some(cg_image) =
            (unsafe { image.CGImageForProposedRect_context_hints(&mut proposed, None, None) })
        else {
            return LoadedAsset::Unavailable;
        };
        let cg_ptr = std::ptr::from_ref(&*cg_image).cast::<c_void>();
        let Some(png_bytes) = crate::preview_decode::rasterize_cgimage_to_png(
            cg_ptr,
            FILE_ICON_RASTER_PX,
            MAX_FILE_ICON_BYTES,
        ) else {
            return LoadedAsset::Unavailable;
        };
        if png_bytes.is_empty() || png_bytes.len() > MAX_FILE_ICON_BYTES {
            return LoadedAsset::Unavailable;
        }
        LoadedAsset::Bytes(png_bytes)
    })
}

#[cfg(not(target_os = "macos"))]
fn load_file_icon_background(path_str: &str) -> LoadedAsset {
    if validate_icon_path_off_thread(path_str).is_none() {
        return LoadedAsset::Unavailable;
    }
    LoadedAsset::Unavailable
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;
    use std::sync::{Condvar, Mutex};
    use std::time::{Duration, Instant};

    use super::*;

    #[test]
    fn ui_lookup_returns_immediately_without_blocking_and_populates_async() {
        let loader_thread_id = Arc::new(Mutex::new(None));
        let loader_tid_clone = Arc::clone(&loader_thread_id);
        let ui_tid = thread::current().id();

        let loader = MacAssetLoader::with_loader(
            MAX_CACHED_ICONS,
            MAX_CACHED_PREVIEWS,
            MAX_PENDING_ASSETS,
            Arc::new(move |key: &AssetKey| {
                *loader_tid_clone.lock().expect("lock") = Some(thread::current().id());
                // Simulate slow disk I/O on the background thread.
                thread::sleep(Duration::from_millis(60));
                match key {
                    AssetKey::FileIcon(path) => {
                        LoadedAsset::Bytes(Arc::from(format!("icon:{path}").into_bytes()))
                    }
                    AssetKey::MediaPreview { source, .. } => {
                        LoadedAsset::Bytes(Arc::from(format!("img:{source}").into_bytes()))
                    }
                }
            }),
        );

        let ready = Arc::new((Mutex::new(false), Condvar::new()));
        let ready_cb_state = Arc::clone(&ready);
        let redraw_count = Arc::new(AtomicUsize::new(0));
        let redraw_count_cb = Arc::clone(&redraw_count);
        let on_ready: RedrawCallback = Arc::new(move || {
            redraw_count_cb.fetch_add(1, Ordering::AcqRel);
            let (lock, cvar) = &*ready_cb_state;
            *lock.lock().expect("lock") = true;
            cvar.notify_all();
        });

        let key = AssetKey::FileIcon("/Applications/Safari.app".to_owned());
        let started = Instant::now();
        let first = loader.lookup_or_enqueue(&key, Arc::clone(&on_ready));
        let ui_elapsed = started.elapsed();

        assert_eq!(first, AssetLookup::Pending);
        assert!(
            ui_elapsed < Duration::from_millis(10),
            "UI lookup must return immediately (< 10ms), took {ui_elapsed:?}"
        );

        // Duplicate UI lookup while in-flight also returns immediately without re-enqueueing.
        let dup_started = Instant::now();
        assert_eq!(
            loader.lookup_or_enqueue(&key, Arc::clone(&on_ready)),
            AssetLookup::Pending
        );
        assert!(dup_started.elapsed() < Duration::from_millis(5));

        // Wait for background completion.
        let (lock, cvar) = &*ready;
        let guard = lock.lock().expect("lock");
        let (guard, timeout) = cvar
            .wait_timeout_while(guard, Duration::from_secs(2), |done| !*done)
            .expect("wait");
        assert!(
            !timeout.timed_out() && *guard,
            "asset loader never finished"
        );
        assert_eq!(redraw_count.load(Ordering::Acquire), 1);

        // Verify loading ran off the UI thread.
        let bg_tid = loader_thread_id
            .lock()
            .expect("lock")
            .expect("worker thread id recorded");
        assert_ne!(bg_tid, ui_tid);

        // Subsequent UI lookup hits the in-memory cache immediately.
        let hit_started = Instant::now();
        let second = loader.lookup_or_enqueue(&key, on_ready);
        assert!(hit_started.elapsed() < Duration::from_millis(1));
        assert_eq!(
            second,
            AssetLookup::Ready(Arc::from(b"icon:/Applications/Safari.app".as_slice()))
        );
    }

    #[test]
    fn background_preview_loader_enforces_10mib_and_non_symlink_rules() {
        let dir = std::env::temp_dir().join(format!(
            "sparkflow-asset-loader-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");

        let valid_png = dir.join("ok.png");
        let png_bytes = crate::preview_decode::test_png::encode_grayscale_png(16, 16);
        fs::write(&valid_png, &png_bytes).expect("write png");

        let oversized = dir.join("big.png");
        let f = File::create(&oversized).expect("create oversized");
        f.set_len(MAX_ASSET_IMAGE_BYTES + 1).expect("set len");
        drop(f);

        let loaded = load_media_preview_background(valid_png.to_str().unwrap(), "image/png");
        match loaded {
            LoadedAsset::Bytes(bytes) => {
                assert_eq!(parse_png_dimensions(&bytes), Some((16, 16)));
            }
            LoadedAsset::Unavailable => panic!("valid 16x16 PNG must load"),
        }
        assert_eq!(
            load_media_preview_background(oversized.to_str().unwrap(), "image/png"),
            LoadedAsset::Unavailable
        );

        #[cfg(unix)]
        {
            let link = dir.join("link.png");
            std::os::unix::fs::symlink(&valid_png, &link).expect("symlink");
            assert_eq!(
                load_media_preview_background(link.to_str().unwrap(), "image/png"),
                LoadedAsset::Unavailable
            );
            assert!(validate_icon_path_off_thread(link.to_str().unwrap()).is_none());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bounded_lru_caches_never_exceed_icon_or_preview_caps() {
        let done_count = Arc::new(AtomicUsize::new(0));
        let done_signal = Arc::new((Mutex::new(0usize), Condvar::new()));
        let done_cb_count = Arc::clone(&done_count);
        let done_cb_sig = Arc::clone(&done_signal);
        let on_ready: RedrawCallback = Arc::new(move || {
            let n = done_cb_count.fetch_add(1, Ordering::AcqRel) + 1;
            let (lock, cvar) = &*done_cb_sig;
            *lock.lock().expect("lock") = n;
            cvar.notify_all();
        });

        let loader = MacAssetLoader::with_loader(
            4,
            2,
            MAX_PENDING_ASSETS,
            Arc::new(|key: &AssetKey| match key {
                AssetKey::FileIcon(_) => LoadedAsset::Bytes(Arc::from(&[1u8, 2, 3][..])),
                AssetKey::MediaPreview { .. } => LoadedAsset::Bytes(Arc::from(&[4u8, 5, 6][..])),
            }),
        );

        for i in 0..8 {
            let _ = loader.lookup_or_enqueue(
                &AssetKey::FileIcon(format!("/Applications/App{i}.app")),
                Arc::clone(&on_ready),
            );
        }
        for i in 0..5 {
            let _ = loader.lookup_or_enqueue(
                &AssetKey::MediaPreview {
                    source: format!("/tmp/img{i}.png"),
                    mime_type: "image/png".to_owned(),
                },
                Arc::clone(&on_ready),
            );
        }

        let (lock, cvar) = &*done_signal;
        let guard = lock.lock().expect("lock");
        let (guard, timeout) = cvar
            .wait_timeout_while(guard, Duration::from_secs(2), |n| *n < 13)
            .expect("wait");
        assert!(!timeout.timed_out() && *guard >= 13);
        assert!(loader.cached_icon_count() <= 4);
        assert!(loader.cached_preview_count() <= 2);
    }

    #[test]
    fn attaching_real_callback_while_in_flight_invokes_it_on_completion() {
        let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
        let gate_worker = Arc::clone(&gate);

        let loader = MacAssetLoader::with_loader(
            MAX_CACHED_ICONS,
            MAX_CACHED_PREVIEWS,
            MAX_PENDING_ASSETS,
            Arc::new(move |_key: &AssetKey| {
                let (lock, cvar) = &*gate_worker;
                let mut state = lock.lock().expect("lock");
                state.0 = true; // worker has started loading
                cvar.notify_all();
                let (mut _state, timeout) = cvar
                    .wait_timeout_while(state, Duration::from_secs(2), |s| !s.1)
                    .expect("wait");
                assert!(!timeout.timed_out(), "test gate timed out");
                LoadedAsset::Bytes(Arc::from(&b"ready-icon"[..]))
            }),
        );

        let key = AssetKey::FileIcon("/Applications/Calculator.app".to_owned());
        // Initial enqueue with a no-op callback (simulating pre-wiring initial render).
        let noop_cb: RedrawCallback = Arc::new(|| {});
        assert_eq!(
            loader.lookup_or_enqueue(&key, noop_cb),
            AssetLookup::Pending
        );

        // Wait until the worker thread is actively processing `key`.
        {
            let (lock, cvar) = &*gate;
            let state = lock.lock().expect("lock");
            let (state, timeout) = cvar
                .wait_timeout_while(state, Duration::from_secs(2), |s| !s.0)
                .expect("wait");
            assert!(!timeout.timed_out() && state.0);
        }

        // Attach extra callbacks + a real redraw callback while the key is
        // already in-flight, plus overflow callbacks beyond MAX_CALLBACKS_PER_KEY.
        let extra_hits = Arc::new(AtomicUsize::new(0));
        for _ in 0..(MAX_CALLBACKS_PER_KEY - 2) {
            let counter = Arc::clone(&extra_hits);
            let cb: RedrawCallback = Arc::new(move || {
                counter.fetch_add(1, Ordering::AcqRel);
            });
            assert_eq!(loader.lookup_or_enqueue(&key, cb), AssetLookup::Pending);
        }

        let real_fired = Arc::new((Mutex::new(false), Condvar::new()));
        let real_fired_cb = Arc::clone(&real_fired);
        let real_hits = Arc::new(AtomicUsize::new(0));
        let real_hits_cb = Arc::clone(&real_hits);
        let real_cb: RedrawCallback = Arc::new(move || {
            real_hits_cb.fetch_add(1, Ordering::AcqRel);
            let (lock, cvar) = &*real_fired_cb;
            *lock.lock().expect("lock") = true;
            cvar.notify_all();
        });
        assert_eq!(
            loader.lookup_or_enqueue(&key, Arc::clone(&real_cb)),
            AssetLookup::Pending
        );

        // Overflow callbacks beyond MAX_CALLBACKS_PER_KEY (4) must be ignored.
        let overflow_hits = Arc::new(AtomicUsize::new(0));
        for _ in 0..3 {
            let counter = Arc::clone(&overflow_hits);
            let cb: RedrawCallback = Arc::new(move || {
                counter.fetch_add(1, Ordering::AcqRel);
            });
            assert_eq!(loader.lookup_or_enqueue(&key, cb), AssetLookup::Pending);
        }

        // Release the worker thread.
        {
            let (lock, cvar) = &*gate;
            lock.lock().expect("lock").1 = true;
            cvar.notify_all();
        }

        // Verify the real callback fired upon completion (after prior queued callbacks).
        let (lock, cvar) = &*real_fired;
        let guard = lock.lock().expect("lock");
        let (guard, timeout) = cvar
            .wait_timeout_while(guard, Duration::from_secs(2), |done| !*done)
            .expect("wait");
        assert!(
            !timeout.timed_out() && *guard,
            "real redraw callback attached while in-flight must fire on completion"
        );
        assert_eq!(real_hits.load(Ordering::Acquire), 1);
        assert_eq!(
            extra_hits.load(Ordering::Acquire),
            MAX_CALLBACKS_PER_KEY - 2
        );
        assert_eq!(overflow_hits.load(Ordering::Acquire), 0);
    }

    #[test]
    fn rejects_autofs_device_and_fifo_paths_without_blocking() {
        for blocked in [
            "/net",
            "/net/host/img.png",
            "/Network",
            "/Network/Servers/a.png",
            "/dev",
            "/dev/zero",
        ] {
            assert_eq!(
                load_media_preview_background(blocked, "image/png"),
                LoadedAsset::Unavailable,
                "preview loader must reject '{blocked}'"
            );
            assert!(
                validate_icon_path_off_thread(blocked).is_none(),
                "icon validator must reject '{blocked}'"
            );
        }

        #[cfg(unix)]
        {
            let dir = std::env::temp_dir()
                .join(format!("sparkflow-asset-fifo-test-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create temp dir");
            let fifo = dir.join("trap.png");
            let status = std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .expect("run mkfifo");
            assert!(status.success(), "mkfifo failed");

            let started = Instant::now();
            assert_eq!(
                load_media_preview_background(fifo.to_str().unwrap(), "image/png"),
                LoadedAsset::Unavailable
            );
            assert!(validate_icon_path_off_thread(fifo.to_str().unwrap()).is_none());

            // Also verify direct open with O_NONBLOCK | O_NOFOLLOW never blocks on a
            // TOCTOU file-to-FIFO swap and rejects non-regular metadata.
            if let Ok(opened) = open_media_preview_file(&fifo) {
                let meta = opened.metadata().expect("fstat fifo");
                assert!(!meta.is_file(), "FIFO must not pass meta.is_file()");
            }
            assert!(
                started.elapsed() < Duration::from_millis(500),
                "FIFO checks must never hang"
            );

            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn preview_cache_enforces_total_byte_budget_with_lru_eviction() {
        let done_count = Arc::new(AtomicUsize::new(0));
        let done_signal = Arc::new((Mutex::new(0usize), Condvar::new()));
        let done_cb_count = Arc::clone(&done_count);
        let done_cb_sig = Arc::clone(&done_signal);
        let on_ready: RedrawCallback = Arc::new(move || {
            let n = done_cb_count.fetch_add(1, Ordering::AcqRel) + 1;
            let (lock, cvar) = &*done_cb_sig;
            *lock.lock().expect("lock") = n;
            cvar.notify_all();
        });

        // Entry cap is 32, but byte budget is 1024 bytes; each preview returns 400 bytes,
        // so at most 2 previews (800 bytes <= 1024) can coexist in the cache.
        let byte_budget = 1024usize;
        let loader = MacAssetLoader::with_loader_and_byte_budget(
            MAX_CACHED_ICONS,
            MAX_CACHED_PREVIEWS,
            byte_budget,
            MAX_PENDING_ASSETS,
            Arc::new(|_key: &AssetKey| LoadedAsset::Bytes(Arc::from(vec![0xABu8; 400]))),
        );

        for i in 0..6 {
            let _ = loader.lookup_or_enqueue(
                &AssetKey::MediaPreview {
                    source: format!("/tmp/budget-{i}.png"),
                    mime_type: "image/png".to_owned(),
                },
                Arc::clone(&on_ready),
            );
        }

        let (lock, cvar) = &*done_signal;
        let guard = lock.lock().expect("lock");
        let (guard, timeout) = cvar
            .wait_timeout_while(guard, Duration::from_secs(2), |n| *n < 6)
            .expect("wait");
        assert!(!timeout.timed_out() && *guard >= 6);
        assert!(
            loader.cached_preview_bytes() <= byte_budget,
            "cached preview bytes {} exceeded budget {byte_budget}",
            loader.cached_preview_bytes()
        );
        assert!(loader.cached_preview_count() <= 2);
        assert!(loader.cached_preview_bytes() <= MAX_CACHED_PREVIEW_BYTES);
    }

    #[test]
    fn background_loader_downscales_large_png_off_thread_and_never_stores_full_bytes() {
        let dir =
            std::env::temp_dir().join(format!("sparkflow-asset-thumb-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");

        let large_path = dir.join("large_960x720.png");
        let large_bytes = crate::preview_decode::test_png::encode_grayscale_png(960, 720);
        fs::write(&large_path, &large_bytes).expect("write large png");

        let bomb_path = dir.join("bomb_9000x100.png");
        let bomb_bytes = crate::preview_decode::test_png::encode_bomb_header_png(9_000, 100);
        fs::write(&bomb_path, &bomb_bytes).expect("write bomb png");

        assert_eq!(
            load_media_preview_background(bomb_path.to_str().unwrap(), "image/png"),
            LoadedAsset::Unavailable,
            "decompression bomb must be rejected off-thread"
        );

        let loaded = load_media_preview_background(large_path.to_str().unwrap(), "image/png");
        let LoadedAsset::Bytes(thumb_bytes) = loaded else {
            panic!("valid large PNG must produce thumbnail bytes");
        };
        assert!(!thumb_bytes.is_empty());
        assert!(thumb_bytes.len() <= MAX_CACHED_PREVIEW_BYTES);

        #[cfg(target_os = "macos")]
        {
            let (tw, th) =
                parse_png_dimensions(&thumb_bytes).expect("thumbnail must be a valid PNG");
            assert!(
                tw <= MAX_PREVIEW_THUMBNAIL_PX && th <= MAX_PREVIEW_THUMBNAIL_PX,
                "thumbnail {tw}x{th} must be <= {MAX_PREVIEW_THUMBNAIL_PX}px"
            );
            assert!(
                thumb_bytes.len() < large_bytes.len(),
                "stored thumbnail ({} B) must be smaller than original ({} B)",
                thumb_bytes.len(),
                large_bytes.len()
            );
            assert_ne!(
                thumb_bytes.as_ref(),
                large_bytes.as_slice(),
                "original full-size image bytes must NEVER be stored in cache"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn icon_cache_enforces_4mib_total_budget_and_64kib_per_icon_cap() {
        let done_count = Arc::new(AtomicUsize::new(0));
        let done_signal = Arc::new((Mutex::new(0usize), Condvar::new()));
        let done_cb_count = Arc::clone(&done_count);
        let done_cb_sig = Arc::clone(&done_signal);
        let on_ready: RedrawCallback = Arc::new(move || {
            let n = done_cb_count.fetch_add(1, Ordering::AcqRel) + 1;
            let (lock, cvar) = &*done_cb_sig;
            *lock.lock().expect("lock") = n;
            cvar.notify_all();
        });

        let oversized_loaded = Arc::new((Mutex::new(false), Condvar::new()));
        let oversized_worker = Arc::clone(&oversized_loaded);

        let icon_byte_budget = 20 * 1024; // 20 KiB total budget
        let loader = MacAssetLoader::with_loader_and_budgets(
            MAX_CACHED_ICONS,
            icon_byte_budget,
            MAX_CACHED_PREVIEWS,
            MAX_CACHED_PREVIEW_BYTES,
            MAX_PENDING_ASSETS,
            Arc::new(move |key: &AssetKey| match key {
                AssetKey::FileIcon(path) if path.contains("Oversized") => {
                    let (lock, cvar) = &*oversized_worker;
                    *lock.lock().expect("lock") = true;
                    cvar.notify_all();
                    // > 64 KiB single icon payload must be rejected by cache guard
                    // and stored as Unavailable without firing redraw.
                    LoadedAsset::Bytes(Arc::from(vec![0xFFu8; MAX_FILE_ICON_BYTES + 1]))
                }
                _ => LoadedAsset::Bytes(Arc::from(vec![0x42u8; 8 * 1024])),
            }),
        );

        let oversized_redraw_hits = Arc::new(AtomicUsize::new(0));
        let oversized_redraw_cb_counter = Arc::clone(&oversized_redraw_hits);
        let oversized_redraw: RedrawCallback = Arc::new(move || {
            oversized_redraw_cb_counter.fetch_add(1, Ordering::AcqRel);
        });

        for i in 0..5 {
            let _ = loader.lookup_or_enqueue(
                &AssetKey::FileIcon(format!("/Applications/BudgetApp{i}.app")),
                Arc::clone(&on_ready),
            );
        }
        let oversized_key = AssetKey::FileIcon("/Applications/Oversized.app".to_owned());
        let _ = loader.lookup_or_enqueue(&oversized_key, Arc::clone(&oversized_redraw));

        let (lock, cvar) = &*done_signal;
        let guard = lock.lock().expect("lock");
        let (guard, timeout) = cvar
            .wait_timeout_while(guard, Duration::from_secs(2), |n| *n < 5)
            .expect("wait");
        assert!(!timeout.timed_out() && *guard == 5);

        let (ov_lock, ov_cvar) = &*oversized_loaded;
        let ov_guard = ov_lock.lock().expect("lock");
        let (ov_guard, ov_timeout) = ov_cvar
            .wait_timeout_while(ov_guard, Duration::from_secs(2), |done| !*done)
            .expect("wait");
        assert!(!ov_timeout.timed_out() && *ov_guard);

        // Give the worker a brief moment to insert Unavailable after returning the payload.
        let deadline = Instant::now() + Duration::from_millis(500);
        while loader.lookup_or_enqueue(&oversized_key, Arc::clone(&oversized_redraw))
            == AssetLookup::Pending
            && Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            loader.lookup_or_enqueue(&oversized_key, Arc::clone(&oversized_redraw)),
            AssetLookup::Unavailable,
            "oversized icon must be cached as Unavailable to prevent infinite redraw loops"
        );
        assert_eq!(
            oversized_redraw_hits.load(Ordering::Acquire),
            0,
            "oversized icon must NEVER invoke on_ready_redraw"
        );
        assert!(
            loader.cached_icon_bytes() <= icon_byte_budget,
            "icon cache bytes {} exceeded budget {icon_byte_budget}",
            loader.cached_icon_bytes()
        );
        const {
            assert!(MAX_CACHED_ICON_BYTES == 4 * 1024 * 1024);
            assert!(MAX_FILE_ICON_BYTES == 64 * 1024);
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn real_macos_app_icon_rasterizes_to_compact_64x64_png_under_64kib() {
        let candidates = [
            "/System/Applications/Calculator.app",
            "/System/Applications/TextEdit.app",
            "/System/Applications/Notes.app",
            "/Applications/Safari.app",
            "/Applications",
        ];
        let target = candidates
            .into_iter()
            .find(|path| Path::new(path).exists())
            .expect("expected at least one standard macOS application path");

        let LoadedAsset::Bytes(bytes) = load_file_icon_background(target) else {
            panic!("expected compact PNG icon bytes for '{target}'");
        };
        assert!(
            bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]),
            "app icon must be encoded as PNG, never uncompressed multi-rep TIFF"
        );
        let (w, h) = parse_png_dimensions(&bytes).expect("valid PNG IHDR dimensions");
        assert!(
            w > 0 && h > 0 && w <= FILE_ICON_RASTER_PX as u32 && h <= FILE_ICON_RASTER_PX as u32,
            "rasterized icon dimensions {w}x{h} must be <= {FILE_ICON_RASTER_PX}x{FILE_ICON_RASTER_PX}"
        );
        assert!(
            bytes.len() <= MAX_FILE_ICON_BYTES,
            "single app icon PNG ({} bytes) exceeded {MAX_FILE_ICON_BYTES}-byte ceiling",
            bytes.len()
        );
    }

    #[test]
    fn trusted_app_symlink_policy_allows_standard_app_dirs_and_rejects_arbitrary_symlinks() {
        assert!(is_trusted_app_symlink_location(Path::new(
            "/Applications/Safari.app"
        )));
        assert!(is_trusted_app_symlink_location(Path::new(
            "/System/Applications/Safari.app"
        )));
        assert!(!is_trusted_app_symlink_location(Path::new(
            "/Applications/not-an-app.txt"
        )));
        assert!(!is_trusted_app_symlink_location(Path::new(
            "/Applications/Nested/Safari.app"
        )));
        assert!(!is_trusted_app_symlink_location(Path::new(
            "/tmp/Safari.app"
        )));
        // User-writable ~/Applications must NOT be trusted for symlink bypass.
        if let Ok(home) = std::env::var("HOME")
            && !home.is_empty()
        {
            assert!(!is_trusted_app_symlink_location(
                &PathBuf::from(home).join("Applications/Evil.app")
            ));
        }

        // Raw link target allowlist accepts Cryptexes and /System/Applications and rejects /net, /Network, /dev, /Users.
        let safari_rel = resolve_lexical_link_target(
            Path::new("/Applications"),
            Path::new("../System/Cryptexes/App/System/Applications/Safari.app"),
        )
        .expect("resolve safari relative link");
        assert!(is_allowed_raw_app_symlink_target(&safari_rel));
        assert!(is_allowed_raw_app_symlink_target(Path::new(
            "/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app"
        )));
        assert!(is_allowed_raw_app_symlink_target(Path::new(
            "/System/Applications/Calculator.app"
        )));
        assert!(!is_allowed_raw_app_symlink_target(Path::new(
            "/net/evil/Fake.app"
        )));
        assert!(!is_allowed_raw_app_symlink_target(Path::new(
            "/Network/Servers/Fake.app"
        )));
        assert!(!is_allowed_raw_app_symlink_target(Path::new(
            "/dev/Fake.app"
        )));
        assert!(!is_allowed_raw_app_symlink_target(Path::new(
            "/Users/attacker/Fake.app"
        )));

        #[cfg(target_os = "macos")]
        {
            let safari = "/Applications/Safari.app";
            if Path::new(safari).exists() {
                let resolved = validate_icon_path_off_thread(safari)
                    .expect("/Applications/Safari.app Cryptexes symlink must be allowed");
                assert_eq!(resolved.extension().and_then(|e| e.to_str()), Some("app"));
                let LoadedAsset::Bytes(bytes) = load_file_icon_background(safari) else {
                    panic!("Safari.app must load compact 64x64 PNG icon");
                };
                assert!(bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]));
                let (w, h) = parse_png_dimensions(&bytes).expect("valid PNG IHDR");
                assert!(
                    w <= FILE_ICON_RASTER_PX as u32 && h <= FILE_ICON_RASTER_PX as u32,
                    "Safari icon {w}x{h} must be <= {FILE_ICON_RASTER_PX}px"
                );
                assert!(bytes.len() <= MAX_FILE_ICON_BYTES);
            }
        }
    }
}
