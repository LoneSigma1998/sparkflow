//! Local read-only Chromium-family browser bookmark index (`bm` / `bm <query>`).
//!
//! Strictly gated behind the `bm` prefix so the unprefixed hot path never touches disk.
//! Enforces a 4 MiB per-file ceiling, refuses symlinks, filters out dangerous URL schemes
//! (`javascript:`, `file:`, `data:`, etc.), and caches parsed entries in memory with a 30s TTL.

use crate::executor_validation::validate_bookmark_url;
use serde_json::Value;
use sparkflow_core_search::{SearchItem, pinyin_initials};
use std::{
    collections::HashSet,
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

pub const MAX_BOOKMARK_FILE_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_TOTAL_BOOKMARK_BYTES: u64 = 16 * 1024 * 1024;
pub const BOOKMARK_CACHE_TTL: Duration = Duration::from_secs(30);
const MAX_BOOKMARK_ENTRIES: usize = 16_384;
const MAX_BOOKMARK_FOLDER_DEPTH: usize = 32;
const MAX_BOOKMARK_RESULTS: usize = 24;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BookmarkEntry {
    pub title: String,
    pub url: String,
    pub folder: String,
    pub browser: String,
}

#[derive(Debug, Default)]
struct BookmarkCache {
    loaded_at: Option<Instant>,
    entries: Arc<[BookmarkEntry]>,
    reload_count: u64,
}

#[derive(Debug)]
struct BookmarkIndexInner {
    sources: Vec<PathBuf>,
    ttl: Duration,
    cache: Mutex<BookmarkCache>,
    refreshing: AtomicBool,
}

#[derive(Clone, Debug)]
pub struct BookmarkIndex {
    inner: Arc<BookmarkIndexInner>,
}

impl BookmarkIndex {
    pub fn new(sources: Vec<PathBuf>) -> Self {
        Self::with_ttl(sources, BOOKMARK_CACHE_TTL)
    }

    pub fn with_ttl(sources: Vec<PathBuf>, ttl: Duration) -> Self {
        Self {
            inner: Arc::new(BookmarkIndexInner {
                sources,
                ttl,
                cache: Mutex::new(BookmarkCache::default()),
                refreshing: AtomicBool::new(false),
            }),
        }
    }

    pub fn has_sources(&self) -> bool {
        !self.inner.sources.is_empty()
    }

    /// Spawns at most one background thread to load/refresh bookmark sources
    /// off the hot path (single-flight deduplicated).
    pub fn warm_background(&self) -> bool {
        if self.inner.sources.is_empty() {
            return false;
        }
        if self
            .inner
            .refreshing
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        let inner = Arc::clone(&self.inner);
        let spawned = thread::Builder::new()
            .name("sf-bookmarks-warm".into())
            .spawn(move || {
                let merged = load_all_bookmark_sources(&inner.sources);
                if let Ok(mut cache) = inner.cache.lock() {
                    cache.entries = merged.into();
                    cache.loaded_at = Some(Instant::now());
                    cache.reload_count = cache.reload_count.saturating_add(1);
                }
                inner.refreshing.store(false, Ordering::Release);
            });
        if spawned.is_err() {
            self.inner.refreshing.store(false, Ordering::Release);
            return false;
        }
        true
    }

    pub fn search_items(&self, keyword: &str) -> Vec<SearchItem> {
        self.search_items_nonblocking_at(keyword, Instant::now())
    }

    /// Synchronous time-parameterized lookup used by deterministic tests.
    /// Reads files outside the cache mutex so readers never contend on disk IO.
    pub fn search_items_at(&self, keyword: &str, now: Instant) -> Vec<SearchItem> {
        let entries = self.snapshot_entries_sync_at(now);
        rank_bookmarks(&entries, keyword)
    }

    /// Hot-path non-blocking stale-while-revalidate lookup:
    /// - Fresh cache -> immediate in-memory return (zero disk IO)
    /// - Expired cache -> returns stale entries immediately (zero blocking) and
    ///   triggers a single-flight background refresh thread
    /// - Cold cache -> if a background warmup is already in-flight, returns empty
    ///   immediately; otherwise loads outside the cache lock (intended to be called
    ///   outside `mutable.lock()`).
    pub fn search_items_nonblocking_at(&self, keyword: &str, now: Instant) -> Vec<SearchItem> {
        let entries = self.snapshot_entries_nonblocking_at(now);
        rank_bookmarks(&entries, keyword)
    }

    #[cfg(test)]
    pub fn reload_count(&self) -> u64 {
        self.inner
            .cache
            .lock()
            .map(|guard| guard.reload_count)
            .unwrap_or(0)
    }

    fn snapshot_entries_sync_at(&self, now: Instant) -> Arc<[BookmarkEntry]> {
        if let Ok(cache) = self.inner.cache.lock()
            && cache
                .loaded_at
                .is_some_and(|loaded| now.saturating_duration_since(loaded) < self.inner.ttl)
        {
            return Arc::clone(&cache.entries);
        }
        let merged: Arc<[BookmarkEntry]> = load_all_bookmark_sources(&self.inner.sources).into();
        if let Ok(mut cache) = self.inner.cache.lock() {
            cache.entries = Arc::clone(&merged);
            cache.loaded_at = Some(now);
            cache.reload_count = cache.reload_count.saturating_add(1);
        }
        merged
    }

    fn snapshot_entries_nonblocking_at(&self, now: Instant) -> Arc<[BookmarkEntry]> {
        let state = {
            let Ok(cache) = self.inner.cache.lock() else {
                return Arc::from([]);
            };
            match cache.loaded_at {
                Some(loaded) if now.saturating_duration_since(loaded) < self.inner.ttl => {
                    return Arc::clone(&cache.entries);
                }
                Some(_) => Some(Arc::clone(&cache.entries)),
                None => None,
            }
        };
        if let Some(stale) = state {
            // Stale-while-revalidate: never block the hot path when TTL expires.
            let _ = self.warm_background();
            return stale;
        }
        if self.inner.refreshing.load(Ordering::Acquire) {
            return Arc::from([]);
        }
        self.snapshot_entries_sync_at(now)
    }
}

fn load_all_bookmark_sources(sources: &[PathBuf]) -> Vec<BookmarkEntry> {
    let mut merged = Vec::new();
    let mut seen_urls = HashSet::new();
    let mut total_bytes: u64 = 0;
    for path in sources {
        if merged.len() >= MAX_BOOKMARK_ENTRIES || total_bytes >= MAX_TOTAL_BOOKMARK_BYTES {
            break;
        }
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                continue;
            }
            if meta.len() > MAX_BOOKMARK_FILE_BYTES
                || total_bytes.saturating_add(meta.len()) > MAX_TOTAL_BOOKMARK_BYTES
            {
                continue;
            }
            total_bytes = total_bytes.saturating_add(meta.len());
        } else {
            continue;
        }
        if let Some(parsed) = read_bookmark_file(path) {
            for entry in parsed {
                if merged.len() >= MAX_BOOKMARK_ENTRIES {
                    break;
                }
                if seen_urls.insert(entry.url.clone()) {
                    merged.push(entry);
                }
            }
        }
    }
    merged
}

/// Returns default Chromium-family `Bookmarks` file locations for interactive runs.
pub fn default_bookmark_sources() -> Vec<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA") {
            return default_windows_bookmark_sources(&PathBuf::from(local_app_data));
        }
        Vec::new()
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Some(home) = std::env::var_os("HOME") {
            return default_bookmark_sources_for_home(&PathBuf::from(home));
        }
        Vec::new()
    }
}

pub fn default_bookmark_sources_for_home(home: &Path) -> Vec<PathBuf> {
    let app_support = home.join("Library/Application Support");
    vec![
        app_support.join("Google/Chrome/Default/Bookmarks"),
        app_support.join("Google/Chrome/Profile 1/Bookmarks"),
        app_support.join("Microsoft Edge/Default/Bookmarks"),
        app_support.join("Arc/User Data/Default/Bookmarks"),
        app_support.join("BraveSoftware/Brave-Browser/Default/Bookmarks"),
        app_support.join("Chromium/Default/Bookmarks"),
        app_support.join("Vivaldi/Default/Bookmarks"),
    ]
}

#[cfg(target_os = "windows")]
fn default_windows_bookmark_sources(local_app_data: &Path) -> Vec<PathBuf> {
    vec![
        local_app_data.join("Google/Chrome/User Data/Default/Bookmarks"),
        local_app_data.join("Microsoft/Edge/User Data/Default/Bookmarks"),
        local_app_data.join("BraveSoftware/Brave-Browser/User Data/Default/Bookmarks"),
        local_app_data.join("Chromium/User Data/Default/Bookmarks"),
        local_app_data.join("Vivaldi/User Data/Default/Bookmarks"),
    ]
}

pub fn is_safe_bookmark_url(raw: &str) -> bool {
    validate_bookmark_url(raw).is_ok()
}

/// Safely reads and parses a single local Chromium JSON `Bookmarks` file.
///
/// Rejects symlinks, non-regular files, and files exceeding [`MAX_BOOKMARK_FILE_BYTES`].
pub fn read_bookmark_file(path: &Path) -> Option<Vec<BookmarkEntry>> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    if meta.len() > MAX_BOOKMARK_FILE_BYTES {
        return None;
    }
    let file = File::open(path).ok()?;
    let opened_meta = file.metadata().ok()?;
    if !opened_meta.is_file() || opened_meta.len() > MAX_BOOKMARK_FILE_BYTES {
        return None;
    }
    let mut bytes = Vec::with_capacity(opened_meta.len().min(65_536) as usize);
    file.take(MAX_BOOKMARK_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    if (bytes.len() as u64) > MAX_BOOKMARK_FILE_BYTES {
        return None;
    }
    let raw = String::from_utf8(bytes).ok()?;
    let browser = infer_browser_label(path);
    Some(parse_chromium_bookmarks_json(&raw, browser))
}

pub fn parse_chromium_bookmarks_json(raw: &str, browser: &str) -> Vec<BookmarkEntry> {
    let Ok(doc) = serde_json::from_str::<Value>(raw) else {
        return Vec::new();
    };
    let Some(roots) = doc.get("roots").and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for root_node in roots.values() {
        if out.len() >= MAX_BOOKMARK_ENTRIES {
            break;
        }
        walk_bookmark_node(root_node, browser, "", 0, &mut seen, &mut out);
    }
    out
}

fn walk_bookmark_node(
    node: &Value,
    browser: &str,
    folder_path: &str,
    depth: usize,
    seen: &mut HashSet<String>,
    out: &mut Vec<BookmarkEntry>,
) {
    if depth > MAX_BOOKMARK_FOLDER_DEPTH || out.len() >= MAX_BOOKMARK_ENTRIES {
        return;
    }
    let Some(obj) = node.as_object() else {
        return;
    };
    let node_type = obj.get("type").and_then(Value::as_str).unwrap_or("");
    let name = obj
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");

    if node_type == "url" {
        let Some(raw_url) = obj.get("url").and_then(Value::as_str).map(str::trim) else {
            return;
        };
        let Ok(clean_url) = validate_bookmark_url(raw_url) else {
            return;
        };
        if !seen.insert(clean_url.clone()) {
            return;
        }
        let title = if name.is_empty() {
            clean_url.clone()
        } else {
            name.to_owned()
        };
        out.push(BookmarkEntry {
            title,
            url: clean_url,
            folder: folder_path.to_owned(),
            browser: browser.to_owned(),
        });
        return;
    }

    if let Some(children) = obj.get("children").and_then(Value::as_array) {
        let next_folder = if name.is_empty() {
            folder_path.to_owned()
        } else if folder_path.is_empty() {
            name.to_owned()
        } else {
            format!("{folder_path}/{name}")
        };
        for child in children {
            if out.len() >= MAX_BOOKMARK_ENTRIES {
                break;
            }
            walk_bookmark_node(child, browser, &next_folder, depth + 1, seen, out);
        }
    }
}

fn infer_browser_label(path: &Path) -> &'static str {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    if lower.contains("microsoft edge") || lower.contains("microsoft/edge") {
        "Edge"
    } else if lower.contains("/arc/") || lower.contains("\\arc\\") {
        "Arc"
    } else if lower.contains("brave") {
        "Brave"
    } else if lower.contains("vivaldi") {
        "Vivaldi"
    } else if lower.contains("chromium") {
        "Chromium"
    } else if lower.contains("chrome") {
        "Chrome"
    } else {
        "Browser"
    }
}

fn rank_bookmarks(entries: &[BookmarkEntry], keyword: &str) -> Vec<SearchItem> {
    let query = keyword.trim().to_ascii_lowercase();
    let mut ranked = Vec::new();
    for (idx, entry) in entries.iter().enumerate() {
        let score = if query.is_empty() {
            Some((0_u8, 0_usize))
        } else {
            let title_lower = entry.title.to_lowercase();
            let url_lower = entry.url.to_ascii_lowercase();
            let folder_lower = entry.folder.to_lowercase();
            let pinyin = pinyin_initials(&entry.title);
            if title_lower == query || pinyin == query {
                Some((0_u8, 0_usize))
            } else if title_lower.starts_with(&query) || pinyin.starts_with(&query) {
                Some((1_u8, 0_usize))
            } else if let Some(pos) = title_lower.find(&query).or_else(|| pinyin.find(&query)) {
                Some((2_u8, pos))
            } else if let Some(pos) = url_lower.find(&query) {
                Some((3_u8, pos))
            } else {
                folder_lower.find(&query).map(|pos| (4_u8, pos))
            }
        };
        if let Some((tier, pos)) = score {
            ranked.push((tier, pos, idx, entry));
        }
    }
    ranked.sort_by_key(|(tier, pos, idx, _)| (*tier, *pos, *idx));
    ranked
        .into_iter()
        .take(MAX_BOOKMARK_RESULTS)
        .map(|(_, _, _, entry)| {
            let mut item = SearchItem::new(
                format!("bookmark:{}", entry.url),
                entry.title.clone(),
                entry.url.clone(),
            );
            item.source = format!("bookmark:{}", entry.browser);
            item.last_used_unix_ms = 0;
            item
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_chrome_json() -> &'static str {
        r#"{
            "version": 1,
            "roots": {
                "bookmark_bar": {
                    "type": "folder",
                    "name": "Bookmarks Bar",
                    "children": [
                        { "type": "url", "name": "Rust Lang", "url": "https://www.rust-lang.org/" },
                        { "type": "url", "name": "Legacy Docs", "url": "http://example.com/docs" },
                        { "type": "url", "name": "XSS", "url": "javascript:alert(1)" },
                        { "type": "url", "name": "Local File", "url": "file:///etc/passwd" },
                        { "type": "url", "name": "Data URI", "url": "data:text/html,<b>hi</b>" },
                        { "type": "url", "name": "Chrome Internal", "url": "chrome://settings" },
                        {
                            "type": "folder",
                            "name": "Engineering",
                            "children": [
                                {
                                    "type": "folder",
                                    "name": "Crates",
                                    "children": [
                                        { "type": "url", "name": "Crates.io", "url": "https://crates.io/" }
                                    ]
                                }
                            ]
                        }
                    ]
                },
                "other": {
                    "type": "folder",
                    "name": "Other Bookmarks",
                    "children": [
                        { "type": "url", "name": "GitHub", "url": "https://github.com/" }
                    ]
                }
            }
        }"#
    }

    #[test]
    fn nested_folders_and_dangerous_schemes_are_parsed_safely() {
        let entries = parse_chromium_bookmarks_json(sample_chrome_json(), "Chrome");
        let urls: Vec<&str> = entries.iter().map(|e| e.url.as_str()).collect();
        assert_eq!(
            urls,
            vec![
                "https://www.rust-lang.org/",
                "http://example.com/docs",
                "https://crates.io/",
                "https://github.com/",
            ]
        );
        let crates = entries
            .iter()
            .find(|e| e.title == "Crates.io")
            .expect("nested bookmark present");
        assert_eq!(crates.folder, "Bookmarks Bar/Engineering/Crates");
    }

    #[test]
    fn oversized_4mib_file_is_rejected() {
        let dir = tempdir().expect("tempdir");
        let oversized = dir.path().join("Bookmarks");
        let payload = vec![b' '; (MAX_BOOKMARK_FILE_BYTES as usize) + 1];
        fs::write(&oversized, payload).expect("write oversized");
        assert!(read_bookmark_file(&oversized).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_bookmark_file_is_rejected() {
        use std::os::unix::fs::symlink;

        let dir = tempdir().expect("tempdir");
        let real_file = dir.path().join("RealBookmarks");
        fs::write(&real_file, sample_chrome_json()).expect("write real");
        let linked = dir.path().join("LinkedBookmarks");
        symlink(&real_file, &linked).expect("symlink");
        assert!(read_bookmark_file(&linked).is_none());
        assert!(read_bookmark_file(&real_file).is_some());
    }

    #[test]
    fn ttl_cache_reuses_entries_within_30s_and_reloads_after_expiry() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("Google/Chrome/Default/Bookmarks");
        fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        fs::write(&path, sample_chrome_json()).expect("write v1");

        let index = BookmarkIndex::new(vec![path.clone()]);
        let t0 = Instant::now();
        let first = index.search_items_at("rust", t0);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].id, "bookmark:https://www.rust-lang.org/");
        assert_eq!(first[0].source, "bookmark:Chrome");
        assert_eq!(index.reload_count(), 1);

        // Overwrite file on disk; within TTL (29s) cache must NOT reload.
        let v2 = r#"{
            "version": 1,
            "roots": {
                "bookmark_bar": {
                    "type": "folder",
                    "name": "Bookmarks Bar",
                    "children": [
                        { "type": "url", "name": "Sparkflow Docs", "url": "https://sparkflow.dev/docs" }
                    ]
                }
            }
        }"#;
        fs::write(&path, v2).expect("write v2");
        let cached = index.search_items_at("sparkflow", t0 + Duration::from_secs(29));
        assert!(cached.is_empty());
        assert_eq!(index.reload_count(), 1);

        // At TTL boundary (30s), cache reloads and surfaces updated bookmark.
        let refreshed = index.search_items_at("sparkflow", t0 + BOOKMARK_CACHE_TTL);
        assert_eq!(refreshed.len(), 1);
        assert_eq!(refreshed[0].id, "bookmark:https://sparkflow.dev/docs");
        assert_eq!(index.reload_count(), 2);
    }

    #[test]
    fn default_sources_helper_lists_expected_chromium_browsers() {
        let dir = tempdir().expect("tempdir");
        let sources = default_bookmark_sources_for_home(dir.path());
        assert!(
            sources
                .iter()
                .any(|p| p.ends_with("Google/Chrome/Default/Bookmarks"))
        );
        assert!(
            sources
                .iter()
                .any(|p| p.ends_with("Microsoft Edge/Default/Bookmarks"))
        );
        assert!(
            sources
                .iter()
                .any(|p| p.ends_with("Arc/User Data/Default/Bookmarks"))
        );
        assert!(
            sources
                .iter()
                .any(|p| p.ends_with("BraveSoftware/Brave-Browser/Default/Bookmarks"))
        );
    }
}
