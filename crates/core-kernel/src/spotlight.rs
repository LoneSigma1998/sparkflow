//! Alfred-style live file search (`'<query>`, `open <query>`, `find <query>`,
//! `in <query>`, `tags <t1> <t2>`) backed by parameterized macOS `/usr/bin/mdfind`
//! with hard 100ms timeout, `alfred:ignore` / `sparkflow:ignore` exclusion,
//! directory relevance ranking, 2s TTL caching, and an injectable offline trait.

use sparkflow_core_search::SearchItem;
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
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

#[derive(Clone, Debug)]
struct CacheEntry {
    stored_at: Instant,
    paths: Vec<PathBuf>,
}

/// Cached, directory-ranked Spotlight search coordinator.
pub struct SpotlightEngine {
    provider: Arc<dyn SpotlightProvider>,
    home_dir: Option<PathBuf>,
    ttl: Duration,
    cache: Mutex<HashMap<String, CacheEntry>>,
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
        }
    }

    pub fn search_paths(&self, term: &str) -> Vec<PathBuf> {
        self.search_paths_with_mode(FileSearchMode::Open, term)
    }

    pub fn search_paths_with_mode(&self, mode: FileSearchMode, term: &str) -> Vec<PathBuf> {
        let Some(clean) = sanitize_spotlight_query(term) else {
            return Vec::new();
        };
        let cache_key = format!("{mode:?}:{}", clean.to_ascii_lowercase());
        let now = Instant::now();

        if let Ok(mut guard) = self.cache.lock()
            && let Some(entry) = guard.get(&cache_key)
        {
            if now.saturating_duration_since(entry.stored_at) < self.ttl {
                return entry.paths.clone();
            }
            guard.remove(&cache_key);
        }

        let raw = self
            .provider
            .search_with_mode(mode, &clean, MAX_RAW_CANDIDATES);
        let ranked =
            rank_spotlight_paths(raw, &clean, self.home_dir.as_deref(), MAX_SPOTLIGHT_RESULTS);

        if let Ok(mut guard) = self.cache.lock() {
            guard.retain(|_, entry| now.saturating_duration_since(entry.stored_at) < self.ttl);
            if guard.len() >= MAX_CACHE_ENTRIES
                && let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, entry)| entry.stored_at)
                    .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
            guard.insert(
                cache_key,
                CacheEntry {
                    stored_at: now,
                    paths: ranked.clone(),
                },
            );
        }

        ranked
    }

    pub fn search_items(&self, mode: FileSearchMode, term: &str) -> Vec<SearchItem> {
        let paths = self.search_paths_with_mode(mode, term);
        paths
            .into_iter()
            .map(|path| {
                let name = path
                    .file_name()
                    .and_then(|v| v.to_str())
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| path.to_string_lossy().into_owned());
                let path_str = path.to_string_lossy().into_owned();
                let (id, source) = match mode {
                    FileSearchMode::Open => (
                        format!("file:{path_str}"),
                        if path.is_dir() {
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
