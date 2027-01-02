//! Native `.app` / file icon resolution with bounded LRU caching and semantic
//! SF Symbol fallbacks.
//!
//! Path extraction, symbol classification, and bounded cache eviction live in
//! pure Rust so non-macOS CI exercises the exact same invariants.

use std::collections::HashMap;
use std::path::Path;

/// Hard upper bound for cached native file/app icons in memory.
pub const ICON_CACHE_CAPACITY: usize = 256;

/// Semantic result of resolving an item's icon source before platform loading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IconDescriptor {
    FilePath(String),
    Symbol(&'static str),
}

#[derive(Debug, Clone)]
struct CacheEntry<V> {
    value: V,
    last_used: u64,
}

/// Strictly bounded LRU cache preventing unbounded memory growth during long
/// resident launcher sessions.
#[derive(Debug, Clone)]
pub struct BoundedIconCache<V> {
    max_entries: usize,
    tick: u64,
    entries: HashMap<String, CacheEntry<V>>,
}

impl<V> Default for BoundedIconCache<V> {
    fn default() -> Self {
        Self::new(ICON_CACHE_CAPACITY)
    }
}

impl<V> BoundedIconCache<V> {
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        let cap = max_entries.max(1);
        Self {
            max_entries: cap,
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
    pub const fn capacity(&self) -> usize {
        self.max_entries
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.tick = 0;
    }

    pub fn get(&mut self, key: &str) -> Option<&V> {
        let entry = self.entries.get_mut(key)?;
        self.tick = self.tick.saturating_add(1);
        entry.last_used = self.tick;
        Some(&entry.value)
    }

    pub fn insert(&mut self, key: String, value: V) {
        self.tick = self.tick.saturating_add(1);
        if let Some(existing) = self.entries.get_mut(&key) {
            existing.value = value;
            existing.last_used = self.tick;
            return;
        }
        if self.entries.len() >= self.max_entries
            && let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(entry_key, _)| entry_key.clone())
        {
            self.entries.remove(&oldest_key);
        }
        self.entries.insert(
            key,
            CacheEntry {
                value,
                last_used: self.tick,
            },
        );
    }
}

/// Syntactically extracts a candidate macOS filesystem or `.app` bundle path
/// from a list item's `subtitle` or `id` without touching disk.
#[must_use]
pub fn extract_candidate_path(id: Option<&str>, subtitle: Option<&str>) -> Option<String> {
    if let Some(subtitle) = subtitle
        && let Some(path) = parse_path_from_field(subtitle)
    {
        return Some(path);
    }
    if let Some(id) = id
        && let Some(path) = parse_path_from_field(id)
    {
        return Some(path);
    }
    None
}

/// Extracts a candidate path from `subtitle` or `id` and confirms that it exists
/// on the local filesystem.
#[must_use]
pub fn extract_existing_path(id: Option<&str>, subtitle: Option<&str>) -> Option<String> {
    for raw in [subtitle, id].into_iter().flatten() {
        if let Some(path) = parse_path_from_field(raw)
            && Path::new(&path).exists()
        {
            return Some(path);
        }
    }
    None
}

fn parse_path_from_field(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    for segment in trimmed.split('·').map(str::trim) {
        let stripped = strip_known_prefix(segment).trim();
        if stripped.is_empty() || stripped.contains('\0') {
            continue;
        }
        if stripped.starts_with('/') {
            return Some(stripped.to_owned());
        }
        if let Some(rest) = stripped.strip_prefix("~/")
            && let Ok(home) = std::env::var("HOME")
            && !home.is_empty()
            && !home.contains('\0')
        {
            let base = home.trim_end_matches('/');
            return Some(format!("{base}/{rest}"));
        }
        if stripped == "~"
            && let Ok(home) = std::env::var("HOME")
            && !home.is_empty()
            && !home.contains('\0')
        {
            return Some(home);
        }
    }
    None
}

fn strip_known_prefix(value: &str) -> &str {
    for prefix in ["app:", "file:", "path:", "file://"] {
        if let Some(rest) = value.strip_prefix(prefix) {
            return rest;
        }
    }
    value
}

/// Selects a restrained monochrome SF Symbol fallback when no local file or
/// `.app` bundle path is available.
#[must_use]
pub fn fallback_symbol(title: &str, id: Option<&str>, subtitle: Option<&str>) -> &'static str {
    let id_lower = id.unwrap_or_default().to_ascii_lowercase();
    let title_lower = title.to_ascii_lowercase();
    let subtitle_lower = subtitle.unwrap_or_default().to_ascii_lowercase();

    if id_lower.starts_with("calc:")
        || title.contains("计算")
        || title_lower.contains("calc")
        || title_lower.contains("math")
    {
        return "number";
    }
    if id_lower.starts_with("clipboard:")
        || id_lower.starts_with("cb:")
        || id_lower.starts_with("snippet:")
        || id_lower.starts_with("sn:")
        || title.contains("剪贴板")
        || title_lower.contains("clipboard")
        || title.contains("片段")
        || title_lower.contains("snippet")
    {
        return "doc.on.clipboard";
    }
    if id_lower.starts_with("web:")
        || subtitle_lower.starts_with("http://")
        || subtitle_lower.starts_with("https://")
        || title.contains("网页")
        || title_lower.contains("web ")
        || title_lower.contains("google")
        || title_lower.contains("github")
        || title_lower.contains("wikipedia")
        || title_lower.contains("mdn")
    {
        return "globe";
    }
    if id_lower.starts_with("system:")
        || id_lower.starts_with("sys:")
        || title.contains("系统")
        || title.contains("锁")
        || title.contains("睡眠")
        || title.contains("重启")
        || title.contains("关机")
        || title.contains("废纸篓")
        || title.contains("高危")
        || title_lower.contains("system")
        || title_lower.contains("command")
        || title_lower.contains("lock")
        || title_lower.contains("sleep")
        || title_lower.contains("trash")
    {
        return "gearshape";
    }
    "terminal"
}

/// Resolves an item to either an existing filesystem path or a semantic SF Symbol.
///
/// NOTE: Calls [`extract_existing_path`] (filesystem `exists()`), so it MUST
/// only be used off the UI thread. The AppKit UI thread uses
/// [`extract_candidate_path`] + [`crate::asset_loader::MacAssetLoader`].
#[must_use]
pub fn resolve_icon_descriptor(
    title: &str,
    id: Option<&str>,
    subtitle: Option<&str>,
) -> IconDescriptor {
    if let Some(path) = extract_existing_path(id, subtitle) {
        IconDescriptor::FilePath(path)
    } else {
        IconDescriptor::Symbol(fallback_symbol(title, id, subtitle))
    }
}

#[cfg(target_os = "macos")]
pub(crate) mod native {
    use std::sync::Arc;

    use objc2::AnyThread;
    use objc2::rc::Retained;
    use objc2_app_kit::NSImage;
    use objc2_foundation::{NSData, NSSize, NSString};

    use super::{BoundedIconCache, ICON_CACHE_CAPACITY, extract_candidate_path, fallback_symbol};
    use crate::asset_loader::{AssetKey, AssetLookup, MacAssetLoader, RedrawCallback};

    pub(crate) struct ResolvedIcon {
        pub image: Retained<NSImage>,
        pub is_native_file: bool,
    }

    /// UI-thread icon cache that NEVER performs blocking filesystem I/O or
    /// synchronous `NSWorkspace::iconForFile` calls.
    pub(crate) struct NativeIconResolver {
        file_cache: BoundedIconCache<Retained<NSImage>>,
        symbol_cache: BoundedIconCache<Retained<NSImage>>,
    }

    impl Default for NativeIconResolver {
        fn default() -> Self {
            Self::new()
        }
    }

    impl NativeIconResolver {
        #[must_use]
        pub(crate) fn new() -> Self {
            Self {
                file_cache: BoundedIconCache::new(ICON_CACHE_CAPACITY),
                symbol_cache: BoundedIconCache::new(32),
            }
        }

        /// Resolves an icon purely from in-memory caches and non-blocking
        /// background asset requests (ZERO disk I/O on the UI thread).
        pub(crate) fn resolve(
            &mut self,
            title: &str,
            id: Option<&str>,
            subtitle: Option<&str>,
            loader: &MacAssetLoader,
            on_ready_redraw: &RedrawCallback,
        ) -> Option<ResolvedIcon> {
            if let Some(path) = extract_candidate_path(id, subtitle) {
                if let Some(cached) = self.file_cache.get(&path) {
                    return Some(ResolvedIcon {
                        image: cached.clone(),
                        is_native_file: true,
                    });
                }
                if let AssetLookup::Ready(bytes) = loader.lookup_or_enqueue(
                    &AssetKey::FileIcon(path.clone()),
                    Arc::clone(on_ready_redraw),
                ) {
                    let data = NSData::with_bytes(&bytes);
                    if let Some(image) = NSImage::initWithData(NSImage::alloc(), &data) {
                        image.setSize(NSSize::new(24.0, 24.0));
                        self.file_cache.insert(path, image.clone());
                        return Some(ResolvedIcon {
                            image,
                            is_native_file: true,
                        });
                    }
                }
            }

            let symbol = fallback_symbol(title, id, subtitle);
            if let Some(cached) = self.symbol_cache.get(symbol) {
                return Some(ResolvedIcon {
                    image: cached.clone(),
                    is_native_file: false,
                });
            }
            let image = NSImage::imageWithSystemSymbolName_accessibilityDescription(
                &NSString::from_str(symbol),
                Some(&NSString::from_str("工作流线性图标")),
            )?;
            self.symbol_cache.insert(symbol.to_owned(), image.clone());
            Some(ResolvedIcon {
                image,
                is_native_file: false,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_candidate_paths_from_subtitle_or_id() {
        assert_eq!(
            extract_candidate_path(Some("app:safari"), Some("/Applications/Safari.app")),
            Some("/Applications/Safari.app".to_owned())
        );
        assert_eq!(
            extract_candidate_path(
                Some("app:/Applications/Calculator.app"),
                Some("Application")
            ),
            Some("/Applications/Calculator.app".to_owned())
        );
        assert_eq!(
            extract_candidate_path(None, Some("应用 · /System/Applications/Notes.app")),
            Some("/System/Applications/Notes.app".to_owned())
        );
        assert_eq!(
            extract_candidate_path(Some("file:/tmp/demo.txt"), None),
            Some("/tmp/demo.txt".to_owned())
        );
        assert_eq!(
            extract_candidate_path(Some("calc:42"), Some("128 * 24 = 3072")),
            None
        );
        // Reject paths containing null bytes.
        assert_eq!(extract_candidate_path(None, Some("/tmp/bad\0path")), None);
    }

    #[test]
    fn resolves_existing_filesystem_path_and_falls_back_to_symbols() {
        #[cfg(unix)]
        {
            let temp_dir = std::env::temp_dir();
            let existing = temp_dir.to_string_lossy().into_owned();
            assert_eq!(
                resolve_icon_descriptor("Temp", None, Some(&existing)),
                IconDescriptor::FilePath(existing)
            );
        }
        assert_eq!(
            resolve_icon_descriptor("计算器 · 2 + 2", Some("calc:4"), Some("= 4")),
            IconDescriptor::Symbol("number")
        );
        assert_eq!(
            resolve_icon_descriptor("锁屏", Some("system:lock"), Some("系统命令")),
            IconDescriptor::Symbol("gearshape")
        );
        assert_eq!(
            resolve_icon_descriptor("整理剪贴板", Some("clipboard:1"), Some("文本")),
            IconDescriptor::Symbol("doc.on.clipboard")
        );
        assert_eq!(
            resolve_icon_descriptor("Search GitHub", Some("web:gh"), Some("https://github.com")),
            IconDescriptor::Symbol("globe")
        );
        assert_eq!(
            resolve_icon_descriptor("每日工作流", Some("wf:daily"), Some("执行工作流")),
            IconDescriptor::Symbol("terminal")
        );
    }

    #[test]
    fn bounded_icon_cache_enforces_256_entry_limit_with_lru_eviction() {
        let mut cache = BoundedIconCache::<usize>::default();
        assert_eq!(cache.capacity(), 256);

        for index in 0..256 {
            cache.insert(format!("/Applications/App{index}.app"), index);
        }
        assert_eq!(cache.len(), 256);

        // Touch App0 so App1 becomes the least recently used entry.
        assert_eq!(cache.get("/Applications/App0.app"), Some(&0));

        // Insert a 257th item -> must evict App1, keeping App0 and staying <= 256.
        cache.insert("/Applications/App256.app".to_owned(), 256);
        assert_eq!(cache.len(), 256);
        assert_eq!(cache.get("/Applications/App0.app"), Some(&0));
        assert_eq!(cache.get("/Applications/App1.app"), None);
        assert_eq!(cache.get("/Applications/App256.app"), Some(&256));

        // Bursting 600 inserts never exceeds capacity 256.
        for index in 257..857 {
            cache.insert(format!("/Applications/App{index}.app"), index);
            assert!(cache.len() <= ICON_CACHE_CAPACITY);
        }
        assert_eq!(cache.len(), ICON_CACHE_CAPACITY);
    }
}
