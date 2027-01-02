//! Alfred-style live file search (`'<query>`, `open <query>`, `find <query>`,
//! `in <query>`, `tags <t1> <t2>`) backed by parameterized macOS `/usr/bin/mdfind`
//! with hard 100ms timeout, `alfred:ignore` / `sparkflow:ignore` exclusion,
//! directory relevance ranking, 2s TTL caching, and an injectable offline trait.

use sparkflow_core_search::SearchItem;
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

#[cfg(target_os = "macos")]
use std::{
    io::{BufRead, BufReader, Read},
    process::{Command, Stdio},
    sync::mpsc,
    thread,
};

pub const MAX_SPOTLIGHT_RESULTS: usize = 20;
pub const MAX_SPOTLIGHT_QUERY_BYTES: usize = 256;
pub const MAX_SPOTLIGHT_TAGS: usize = 16;
pub const SPOTLIGHT_TIMEOUT: Duration = Duration::from_millis(100);
pub const SPOTLIGHT_CACHE_TTL: Duration = Duration::from_secs(2);
const MAX_CACHE_ENTRIES: usize = 64;
const MAX_RAW_CANDIDATES: usize = 128;
#[cfg(target_os = "macos")]
const MAX_STDOUT_BYTES: u64 = 128 * 1024;

const SPOTLIGHT_IGNORE_CLAUSE: &str = "kMDItemFinderComment != '*alfred:ignore*'cd && kMDItemFinderComment != '*sparkflow:ignore*'cd && kMDItemUserTags != 'alfred:ignore'cd && kMDItemUserTags != 'sparkflow:ignore'cd";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FileSearchMode {
    /// `'<query>` or `open <query>`: Enter opens the file (`file:<path>`).
    Open,
    /// `find <query>`: Enter reveals the file in Finder (`file:reveal:<path>`).
    Find,
    /// `in <query>`: Full-text content search via `kMDItemTextContent`.
    In,
    /// `tags <t1> <t2>`: Multi-tag AND match via `kMDItemUserTags`.
    Tags,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileSearchQuery<'a> {
    pub mode: FileSearchMode,
    pub term: &'a str,
}

/// Parses Alfred-style file search prefixes: `'<query>`, `open <query>`,
/// `find <query>`, `in <query>`, and `tags <t1> <t2>`.
pub fn parse_spotlight_query(query: &str) -> Option<FileSearchQuery<'_>> {
    let trimmed = query.trim();
    if let Some(rest) = trimmed.strip_prefix('\'') {
        return Some(FileSearchQuery {
            mode: FileSearchMode::Open,
            term: rest.trim(),
        });
    }
    if let Some(rest) = strip_prefix_space_ascii_case(trimmed, "open") {
        return Some(FileSearchQuery {
            mode: FileSearchMode::Open,
            term: rest.trim(),
        });
    }
    if let Some(rest) = strip_prefix_space_ascii_case(trimmed, "find") {
        return Some(FileSearchQuery {
            mode: FileSearchMode::Find,
            term: rest.trim(),
        });
    }
    if let Some(rest) = strip_prefix_space_ascii_case(trimmed, "in") {
        return Some(FileSearchQuery {
            mode: FileSearchMode::In,
            term: rest.trim(),
        });
    }
    if let Some(rest) = strip_prefix_space_ascii_case(trimmed, "tags") {
        return Some(FileSearchQuery {
            mode: FileSearchMode::Tags,
            term: rest.trim(),
        });
    }
    None
}

fn strip_prefix_space_ascii_case<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    if input.len() > prefix.len()
        && input.is_char_boundary(prefix.len())
        && input[..prefix.len()].eq_ignore_ascii_case(prefix)
        && input.as_bytes()[prefix.len()] == b' '
    {
        Some(&input[prefix.len() + 1..])
    } else {
        None
    }
}

/// Validates and sanitizes a Spotlight filename search term.
///
/// Rejects empty strings, oversized queries (> 256 bytes), NUL bytes, and
/// ASCII control characters so no malformed or abusive query ever reaches `mdfind`.
pub fn sanitize_spotlight_query(term: &str) -> Option<String> {
    let trimmed = term.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_SPOTLIGHT_QUERY_BYTES {
        return None;
    }
    if trimmed.chars().any(|ch| ch == '\0' || ch.is_control()) {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Escapes a sanitized term for safe embedding inside a single parameterized
/// Spotlight metadata predicate string (`kMDItemFSName == '*<escaped>*'cd`).
pub fn escape_mdfind_literal(term: &str) -> String {
    let mut out = String::with_capacity(term.len());
    for ch in term.chars() {
        match ch {
            '\\' | '\'' | '"' | '*' | '?' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Parses sanitized Spotlight tags from `tags <t1> <t2>` (whitespace or comma separated).
pub fn parse_spotlight_tags(term: &str) -> Vec<String> {
    let mut tags = Vec::new();
    for raw in term.split(|ch: char| ch.is_whitespace() || ch == ',') {
        let Some(clean) = sanitize_spotlight_query(raw) else {
            continue;
        };
        if !tags
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(&clean))
        {
            tags.push(clean);
            if tags.len() >= MAX_SPOTLIGHT_TAGS {
                break;
            }
        }
    }
    tags
}

/// Returns true if a file's Finder comment or tags contain `alfred:ignore` or `sparkflow:ignore`.
pub fn is_spotlight_ignored(comment: Option<&str>, tags: &[String]) -> bool {
    let has_marker = |value: &str| {
        let lower = value.to_ascii_lowercase();
        lower.contains("alfred:ignore") || lower.contains("sparkflow:ignore")
    };
    comment.is_some_and(has_marker) || tags.iter().any(|tag| has_marker(tag))
}

/// Builds a parameterized, injection-safe macOS Spotlight `mdfind` predicate
/// excluding files tagged or commented with `alfred:ignore` / `sparkflow:ignore`.
pub fn build_mdfind_predicate(mode: FileSearchMode, term: &str) -> Option<String> {
    let clean = sanitize_spotlight_query(term)?;
    let main_clause = match mode {
        FileSearchMode::Open | FileSearchMode::Find => {
            let escaped = escape_mdfind_literal(&clean);
            format!("kMDItemFSName == '*{escaped}*'cd")
        }
        FileSearchMode::In => {
            let escaped = escape_mdfind_literal(&clean);
            format!("kMDItemTextContent == '*{escaped}*'cd")
        }
        FileSearchMode::Tags => {
            let tags = parse_spotlight_tags(&clean);
            if tags.is_empty() {
                return None;
            }
            let clauses = tags
                .iter()
                .map(|tag| format!("kMDItemUserTags == '{}'cd", escape_mdfind_literal(tag)))
                .collect::<Vec<_>>()
                .join(" && ");
            format!("({clauses})")
        }
    };
    Some(format!("{main_clause} && {SPOTLIGHT_IGNORE_CLAUSE}"))
}

/// Pluggable backend for Spotlight / OS file search so unit tests run offline
/// on all platforms without requiring macOS Spotlight indexing.
pub trait SpotlightProvider: Send + Sync {
    fn search(&self, query: &str, limit: usize) -> Vec<PathBuf>;

    fn search_with_mode(&self, mode: FileSearchMode, query: &str, limit: usize) -> Vec<PathBuf> {
        let _ = mode;
        self.search(query, limit)
    }
}

/// Deterministic no-op provider for offline/headless test environments.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopSpotlightProvider;

impl SpotlightProvider for NoopSpotlightProvider {
    fn search(&self, _query: &str, _limit: usize) -> Vec<PathBuf> {
        Vec::new()
    }
}

/// Production macOS provider executing `/usr/bin/mdfind` directly via argv
/// (never via a shell) with a hard 100ms timeout and bounded output capture.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsSpotlightProvider;

impl SpotlightProvider for OsSpotlightProvider {
    fn search(&self, query: &str, limit: usize) -> Vec<PathBuf> {
        self.search_with_mode(FileSearchMode::Open, query, limit)
    }

    fn search_with_mode(&self, mode: FileSearchMode, query: &str, limit: usize) -> Vec<PathBuf> {
        let Some(predicate) = build_mdfind_predicate(mode, query) else {
            return Vec::new();
        };
        let cap = limit.clamp(1, MAX_RAW_CANDIDATES);
        run_mdfind_predicate(&predicate, cap)
    }
}

#[cfg(target_os = "macos")]
fn run_mdfind_predicate(predicate: &str, cap: usize) -> Vec<PathBuf> {
    let mut cmd = Command::new("/usr/bin/mdfind");
    cmd.arg(predicate)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    let Ok(mut child) = cmd.spawn() else {
        return Vec::new();
    };
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Vec::new();
    };

    let (tx, rx) = mpsc::sync_channel::<Vec<PathBuf>>(1);
    let reader_handle = thread::Builder::new()
        .name("sf-mdfind-read".into())
        .spawn(move || {
            let mut results = Vec::new();
            let reader = BufReader::new(stdout.take(MAX_STDOUT_BYTES));
            for line in reader.lines().take(cap) {
                let Ok(path_str) = line else {
                    break;
                };
                let trimmed = path_str.trim();
                if !trimmed.is_empty() && !trimmed.contains('\0') {
                    results.push(PathBuf::from(trimmed));
                }
            }
            let _ = tx.try_send(results);
        });

    let paths = rx.recv_timeout(SPOTLIGHT_TIMEOUT).unwrap_or_default();

    // Always terminate & reap if mdfind is still streaming beyond our cap/timeout.
    match child.try_wait() {
        Ok(Some(_)) => {}
        _ => {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
    if let Ok(handle) = reader_handle {
        let _ = handle.join();
    }
    paths
}

#[cfg(not(target_os = "macos"))]
fn run_mdfind_predicate(_predicate: &str, _cap: usize) -> Vec<PathBuf> {
    Vec::new()
}

/// Rich offline Spotlight fixture entry supporting content (`in`), Finder tags (`tags`),
/// and Finder comments (`alfred:ignore` / `sparkflow:ignore`) for deterministic tests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaticSpotlightEntry {
    pub path: PathBuf,
    pub text_content: Option<String>,
    pub tags: Vec<String>,
    pub comment: Option<String>,
}

impl StaticSpotlightEntry {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            text_content: None,
            tags: Vec::new(),
            comment: None,
        }
    }

    pub fn with_text_content(mut self, text: impl Into<String>) -> Self {
        self.text_content = Some(text.into());
        self
    }

    pub fn with_tags<I, S>(mut self, tags: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.tags = tags.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_comment(mut self, comment: impl Into<String>) -> Self {
        self.comment = Some(comment.into());
        self
    }
}

/// Offline mock provider for deterministic cross-platform tests.
#[derive(Debug, Default)]
pub struct StaticSpotlightProvider {
    entries: Vec<StaticSpotlightEntry>,
    calls: Mutex<usize>,
}

impl StaticSpotlightProvider {
    pub fn new(paths: Vec<PathBuf>) -> Self {
        Self {
            entries: paths.into_iter().map(StaticSpotlightEntry::new).collect(),
            calls: Mutex::new(0),
        }
    }

    pub fn with_entries(entries: Vec<StaticSpotlightEntry>) -> Self {
        Self {
            entries,
            calls: Mutex::new(0),
        }
    }

    pub fn call_count(&self) -> usize {
        self.calls.lock().map(|guard| *guard).unwrap_or(0)
    }
}

impl SpotlightProvider for StaticSpotlightProvider {
    fn search(&self, query: &str, limit: usize) -> Vec<PathBuf> {
        self.search_with_mode(FileSearchMode::Open, query, limit)
    }

    fn search_with_mode(&self, mode: FileSearchMode, query: &str, limit: usize) -> Vec<PathBuf> {
        if let Ok(mut guard) = self.calls.lock() {
            *guard += 1;
        }
        let lower = query.to_ascii_lowercase();
        let wanted_tags = if mode == FileSearchMode::Tags {
            parse_spotlight_tags(query)
        } else {
            Vec::new()
        };
        if mode == FileSearchMode::Tags && wanted_tags.is_empty() {
            return Vec::new();
        }
        self.entries
            .iter()
            .filter(|entry| !is_spotlight_ignored(entry.comment.as_deref(), &entry.tags))
            .filter(|entry| match mode {
                FileSearchMode::Open | FileSearchMode::Find => entry
                    .path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.to_ascii_lowercase().contains(&lower)),
                FileSearchMode::In => entry
                    .text_content
                    .as_deref()
                    .is_some_and(|text| text.to_ascii_lowercase().contains(&lower)),
                FileSearchMode::Tags => wanted_tags.iter().all(|wanted| {
                    entry
                        .tags
                        .iter()
                        .any(|tag| tag.eq_ignore_ascii_case(wanted))
                }),
            })
            .take(limit)
            .map(|entry| entry.path.clone())
            .collect()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum CacheNamespace {
    FileName,
    Content,
    Tags,
}

impl CacheNamespace {
    fn from_mode(mode: FileSearchMode) -> Self {
        match mode {
            FileSearchMode::Open | FileSearchMode::Find => Self::FileName,
            FileSearchMode::In => Self::Content,
            FileSearchMode::Tags => Self::Tags,
        }
    }
}

#[derive(Clone, Debug)]
struct CachedPathEntry {
    path: PathBuf,
    is_dir: bool,
}

#[derive(Clone, Debug)]
struct CacheEntry {
    stored_at: Instant,
    namespace: CacheNamespace,
    term_lower: String,
    /// Complete raw candidate list (with pre-projected `is_dir`) for untruncated prefix reuse.
    candidates: Vec<CachedPathEntry>,
    /// Pre-ranked top-K slice for exact-key fast hits.
    ranked: Vec<CachedPathEntry>,
    /// True when the provider returned `>= MAX_RAW_CANDIDATES`, meaning prefix reuse
    /// cannot safely guarantee completeness.
    truncated: bool,
}

type InFlightSlot = Arc<(Mutex<Option<Vec<CachedPathEntry>>>, Condvar)>;

/// Maximum concurrent OS `mdfind` executions so rapid keystroke bursts never
/// pile up serial 100ms blocking subprocesses.
const MAX_CONCURRENT_SPOTLIGHT_QUERIES: usize = 1;

/// Cached, prefix-reusing, single-flight directory-ranked Spotlight search coordinator.
pub struct SpotlightEngine {
    provider: Arc<dyn SpotlightProvider>,
    home_dir: Option<PathBuf>,
    ttl: Duration,
    cache: Mutex<HashMap<String, CacheEntry>>,
    in_flight: Mutex<HashMap<String, InFlightSlot>>,
    active_queries: AtomicUsize,
}

impl SpotlightEngine {
    pub fn new(provider: Arc<dyn SpotlightProvider>) -> Self {
        Self::with_home_and_ttl(provider, user_home_dir(), SPOTLIGHT_CACHE_TTL)
    }

    pub fn with_home_and_ttl(
        provider: Arc<dyn SpotlightProvider>,
        home_dir: Option<PathBuf>,
        ttl: Duration,
    ) -> Self {
        Self {
            provider,
            home_dir,
            ttl,
            cache: Mutex::new(HashMap::new()),
            in_flight: Mutex::new(HashMap::new()),
            active_queries: AtomicUsize::new(0),
        }
    }

    pub fn search_paths(&self, term: &str) -> Vec<PathBuf> {
        self.search_paths_with_mode(FileSearchMode::Open, term)
    }

    pub fn search_paths_with_mode(&self, mode: FileSearchMode, term: &str) -> Vec<PathBuf> {
        self.search_entries_with_mode(mode, term)
            .into_iter()
            .map(|entry| entry.path)
            .collect()
    }

    fn search_entries_with_mode(&self, mode: FileSearchMode, term: &str) -> Vec<CachedPathEntry> {
        let Some(clean) = sanitize_spotlight_query(term) else {
            return Vec::new();
        };
        let namespace = CacheNamespace::from_mode(mode);
        let term_lower = clean.to_ascii_lowercase();
        let cache_key = format!("{namespace:?}:{term_lower}");
        let now = Instant::now();

        // 1. Exact cache hit or untruncated prefix-hit reuse (zero subprocesses!)
        let mut stale_fallback: Option<Vec<CachedPathEntry>> = None;
        if let Ok(mut guard) = self.cache.lock() {
            if let Some(entry) = guard.get(&cache_key) {
                if now.saturating_duration_since(entry.stored_at) < self.ttl {
                    return entry.ranked.clone();
                }
                stale_fallback = Some(entry.ranked.clone());
                guard.remove(&cache_key);
            }
            if namespace == CacheNamespace::FileName
                && let Some(reused) = find_reusable_prefix_matches(
                    &guard,
                    &term_lower,
                    now,
                    self.ttl,
                    self.home_dir.as_deref(),
                )
            {
                return reused;
            }
            if stale_fallback.is_none() && namespace == CacheNamespace::FileName {
                stale_fallback =
                    find_best_effort_prefix_fallback(&guard, &term_lower, self.home_dir.as_deref());
            }
        }

        // 2. Single-flight deduplication for identical concurrent queries
        let (slot, is_leader) = {
            let Ok(mut inflight) = self.in_flight.lock() else {
                return stale_fallback.unwrap_or_default();
            };
            if let Some(existing) = inflight.get(&cache_key) {
                (Arc::clone(existing), false)
            } else {
                let new_slot = Arc::new((Mutex::new(None), Condvar::new()));
                inflight.insert(cache_key.clone(), Arc::clone(&new_slot));
                (new_slot, true)
            }
        };

        if !is_leader {
            let (lock, cvar) = &*slot;
            if let Ok(mut result_guard) = lock.lock() {
                if result_guard.is_none() {
                    let _ = cvar.wait_timeout(result_guard, SPOTLIGHT_TIMEOUT);
                    result_guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                }
                if let Some(entries) = result_guard.clone() {
                    return entries;
                }
            }
            return stale_fallback.unwrap_or_default();
        }

        // 3. Concurrency cap: prevent rapid bursts from piling up serial 100ms mdfind processes
        let prev_active = self.active_queries.fetch_add(1, Ordering::AcqRel);
        if prev_active >= MAX_CONCURRENT_SPOTLIGHT_QUERIES {
            self.active_queries.fetch_sub(1, Ordering::AcqRel);
            let fallback = stale_fallback.unwrap_or_default();
            self.finish_in_flight(&cache_key, &slot, fallback.clone());
            return fallback;
        }

        let raw = self
            .provider
            .search_with_mode(mode, &clean, MAX_RAW_CANDIDATES);
        self.active_queries.fetch_sub(1, Ordering::AcqRel);

        let truncated = raw.len() >= MAX_RAW_CANDIDATES;
        let candidates: Vec<CachedPathEntry> = raw
            .iter()
            .map(|p| CachedPathEntry {
                is_dir: p.is_dir(),
                path: p.clone(),
            })
            .collect();
        let ranked_paths =
            rank_spotlight_paths(raw, &clean, self.home_dir.as_deref(), MAX_SPOTLIGHT_RESULTS);
        let dir_lookup: HashMap<&Path, bool> = candidates
            .iter()
            .map(|c| (c.path.as_path(), c.is_dir))
            .collect();
        let ranked: Vec<CachedPathEntry> = ranked_paths
            .into_iter()
            .map(|path| {
                let is_dir = dir_lookup.get(path.as_path()).copied().unwrap_or(false);
                CachedPathEntry { path, is_dir }
            })
            .collect();

        let store_time = Instant::now();
        if let Ok(mut guard) = self.cache.lock() {
            guard.retain(|_, entry| {
                store_time.saturating_duration_since(entry.stored_at) < self.ttl
            });
            if guard.len() >= MAX_CACHE_ENTRIES
                && let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, entry)| entry.stored_at)
                    .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
            guard.insert(
                cache_key.clone(),
                CacheEntry {
                    stored_at: store_time,
                    namespace,
                    term_lower,
                    candidates,
                    ranked: ranked.clone(),
                    truncated,
                },
            );
        }

        self.finish_in_flight(&cache_key, &slot, ranked.clone());
        ranked
    }

    fn finish_in_flight(&self, cache_key: &str, slot: &InFlightSlot, result: Vec<CachedPathEntry>) {
        if let Ok(mut inflight) = self.in_flight.lock() {
            inflight.remove(cache_key);
        }
        let (lock, cvar) = &**slot;
        if let Ok(mut guard) = lock.lock() {
            *guard = Some(result);
            cvar.notify_all();
        }
    }

    pub fn search_items(&self, mode: FileSearchMode, term: &str) -> Vec<SearchItem> {
        let entries = self.search_entries_with_mode(mode, term);
        entries
            .into_iter()
            .map(|entry| {
                let path = entry.path;
                let name = path
                    .file_name()
                    .and_then(|v| v.to_str())
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| path.to_string_lossy().into_owned());
                let path_str = path.to_string_lossy().into_owned();
                let (id, source) = match mode {
                    FileSearchMode::Open => (
                        format!("file:{path_str}"),
                        if entry.is_dir {
                            "directory".to_owned()
                        } else {
                            "spotlight".to_owned()
                        },
                    ),
                    FileSearchMode::Find => (
                        format!("file:reveal:{path_str}"),
                        "spotlight:find".to_owned(),
                    ),
                    FileSearchMode::In => (format!("file:{path_str}"), "spotlight:in".to_owned()),
                    FileSearchMode::Tags => {
                        (format!("file:{path_str}"), "spotlight:tags".to_owned())
                    }
                };
                let mut item = SearchItem::new(id, name, path_str);
                item.source = source;
                item
            })
            .collect()
    }
}

/// Reuses a fresh, untruncated cached filename entry whose query term is a strict
/// substring/prefix of `term_lower` (monotonic filename containment), filtering and
/// re-ranking purely in memory with zero `mdfind` subprocesses.
fn find_reusable_prefix_matches(
    cache: &HashMap<String, CacheEntry>,
    term_lower: &str,
    now: Instant,
    ttl: Duration,
    home_dir: Option<&Path>,
) -> Option<Vec<CachedPathEntry>> {
    let best_parent = cache
        .values()
        .filter(|entry| {
            entry.namespace == CacheNamespace::FileName
                && !entry.truncated
                && now.saturating_duration_since(entry.stored_at) < ttl
                && !entry.term_lower.is_empty()
                && entry.term_lower.len() < term_lower.len()
                && term_lower.contains(&entry.term_lower)
        })
        .max_by_key(|entry| entry.term_lower.len())?;

    Some(filter_and_rank_cached_entries(
        &best_parent.candidates,
        term_lower,
        home_dir,
    ))
}

fn find_best_effort_prefix_fallback(
    cache: &HashMap<String, CacheEntry>,
    term_lower: &str,
    home_dir: Option<&Path>,
) -> Option<Vec<CachedPathEntry>> {
    let best = cache
        .values()
        .filter(|entry| {
            entry.namespace == CacheNamespace::FileName
                && !entry.term_lower.is_empty()
                && entry.term_lower.len() <= term_lower.len()
                && term_lower.contains(&entry.term_lower)
        })
        .max_by_key(|entry| entry.term_lower.len())?;
    Some(filter_and_rank_cached_entries(
        &best.candidates,
        term_lower,
        home_dir,
    ))
}

fn filter_and_rank_cached_entries(
    candidates: &[CachedPathEntry],
    term_lower: &str,
    home_dir: Option<&Path>,
) -> Vec<CachedPathEntry> {
    let mut matching_paths = Vec::new();
    let mut dir_map: HashMap<&Path, bool> = HashMap::new();
    for entry in candidates {
        if entry
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.to_ascii_lowercase().contains(term_lower))
        {
            dir_map.insert(entry.path.as_path(), entry.is_dir);
            matching_paths.push(entry.path.clone());
        }
    }
    let ranked = rank_spotlight_paths(matching_paths, term_lower, home_dir, MAX_SPOTLIGHT_RESULTS);
    ranked
        .into_iter()
        .map(|path| {
            let is_dir = dir_map.get(path.as_path()).copied().unwrap_or(false);
            CachedPathEntry { path, is_dir }
        })
        .collect()
}

/// Ranks Spotlight paths by filename match quality and directory relevance
/// (preferring user Desktop/Documents/Downloads/home paths and penalizing caches/build dirs).
pub fn rank_spotlight_paths(
    mut paths: Vec<PathBuf>,
    query: &str,
    home_dir: Option<&Path>,
    limit: usize,
) -> Vec<PathBuf> {
    let query_lower = query.to_ascii_lowercase();
    paths.sort();
    paths.dedup();
    paths.sort_by(|left, right| {
        let lscore = relevance_score(left, &query_lower, home_dir);
        let rscore = relevance_score(right, &query_lower, home_dir);
        rscore
            .cmp(&lscore)
            .then_with(|| left.components().count().cmp(&right.components().count()))
            .then_with(|| left.cmp(right))
    });
    paths.truncate(limit.min(MAX_SPOTLIGHT_RESULTS));
    paths
}

fn relevance_score(path: &Path, query_lower: &str, home_dir: Option<&Path>) -> i32 {
    let mut score = 0_i32;
    let file_name = path
        .file_name()
        .and_then(|v| v.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let stem = path
        .file_stem()
        .and_then(|v| v.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();

    if file_name == query_lower || stem == query_lower {
        score += 100;
    } else if file_name.starts_with(query_lower) {
        score += 65;
    } else if file_name.contains(query_lower) {
        score += 35;
    }

    let path_str = path.to_string_lossy();
    let path_lower = path_str.to_ascii_lowercase();

    if let Some(home) = home_dir
        && let Ok(rel) = path.strip_prefix(home)
    {
        score += 30;
        if let Some(first) = rel.components().next().and_then(|c| c.as_os_str().to_str()) {
            match first {
                "Desktop" | "Documents" | "Downloads" => score += 35,
                "Projects" | "Code" | "Personal" | "Developer" | "Work" => score += 25,
                "Library" => score -= 40,
                _ => {}
            }
        }
        let rel_depth = rel.components().count() as i32;
        score -= rel_depth.min(12) * 2;
    }

    for noisy in [
        "/library/caches/",
        "/node_modules/",
        "/.git/",
        "/target/",
        "/deriveddata/",
        "/.trash/",
        "/system/library/",
    ] {
        if path_lower.contains(noisy) {
            score -= 60;
        }
    }

    if path
        .components()
        .any(|c| c.as_os_str().to_str().is_some_and(|s| s.starts_with('.')))
    {
        score -= 25;
    }

    score
}

fn user_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}
