//! Hybrid file search and immutable session-scoped TTL File Buffers.

use sparkflow_core_index::{DatabaseKind, DatabaseSet, FileIndexRow, WriteParameter};
use sparkflow_core_search::SearchItem;
use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use thiserror::Error;

const MAX_FILE_BYTES: u64 = 1_048_576;
const MAX_BUFFER_BYTES: u64 = 8 * 1_048_576;

#[derive(Debug, Error)]
pub enum FileError {
    #[error("file I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("file buffer is expired")]
    Expired,
    #[error("file buffer not found")]
    NotFound,
    #[error("invalid file path")]
    InvalidPath,
    #[error("database: {0}")]
    Database(#[from] sparkflow_core_index::DatabaseError),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileEntry {
    pub path: PathBuf,
    pub name: String,
    pub size: u64,
    pub modified_at: u64,
}

#[derive(Clone, Debug)]
pub struct FileBuffer {
    pub id: String,
    pub paths: Arc<[PathBuf]>,
    pub contents: Arc<[Arc<str>]>,
    pub created_at: u64,
    pub expires_at: u64,
}
impl FileBuffer {
    pub fn is_expired_at(&self, now: u64) -> bool {
        now >= self.expires_at
    }
    pub fn is_expired(&self) -> bool {
        self.is_expired_at(now_seconds())
    }
    pub fn read(&self) -> Result<Vec<String>, FileError> {
        if self.is_expired() {
            return Err(FileError::Expired);
        }
        Ok(self.contents.iter().map(|v| v.to_string()).collect())
    }
    pub fn chip_labels(&self) -> Vec<String> {
        self.paths
            .iter()
            .map(|path| path.to_string_lossy().into_owned())
            .collect()
    }
}

pub struct FileManager {
    db: Arc<DatabaseSet>,
    buffers: Mutex<HashMap<String, FileBuffer>>,
    max_buffers: usize,
    max_entries: usize,
    next_id: AtomicU64,
}
impl FileManager {
    pub fn new(db: Arc<DatabaseSet>, max_buffers: usize, max_entries: usize) -> Self {
        Self {
            db,
            buffers: Mutex::new(HashMap::new()),
            max_buffers: max_buffers.max(1),
            max_entries: max_entries.max(1),
            next_id: AtomicU64::new(now_seconds()),
        }
    }
    pub fn scan(&self, roots: &[PathBuf], max_depth: usize) -> Result<Vec<FileEntry>, FileError> {
        let mut entries = Vec::new();
        for root in roots {
            scan_dir(root, 0, max_depth, self.max_entries, &mut entries);
            if entries.len() >= self.max_entries {
                break;
            }
        }
        for entry in &entries {
            self.db.execute_write(DatabaseKind::Files, "INSERT INTO files(path,name,extension,size,modified_at) VALUES(?1,?2,?3,?4,?5) ON CONFLICT(path) DO UPDATE SET name=excluded.name, extension=excluded.extension, size=excluded.size, modified_at=excluded.modified_at", [WriteParameter::Text(entry.path.to_string_lossy().into_owned()), WriteParameter::Text(entry.name.clone()), WriteParameter::Text(entry.path.extension().and_then(|v| v.to_str()).unwrap_or_default().to_owned()), WriteParameter::Integer(i64::try_from(entry.size).unwrap_or(i64::MAX)), WriteParameter::Integer(i64::try_from(entry.modified_at).unwrap_or(i64::MAX))])?;
        }
        Ok(entries)
    }
    pub fn search(&self, query: &str, limit: usize) -> Result<Vec<FileEntry>, FileError> {
        let query = query.trim();
        if query.is_empty() {
            return Ok(Vec::new());
        }
        let path = expand_user_path(query);
        if path.is_dir() {
            return Ok(list_directory(&path, self.max_entries.min(limit.max(1))));
        }
        Ok(self
            .db
            .search_files(query, limit.max(1).min(self.max_entries))?
            .into_iter()
            .map(file_entry_from_index)
            .collect())
    }
    pub fn open_buffer(&self, paths: &[PathBuf], ttl: Duration) -> Result<FileBuffer, FileError> {
        if paths.is_empty() || paths.len() > self.max_entries {
            return Err(FileError::InvalidPath);
        }
        let mut contents = Vec::with_capacity(paths.len());
        let mut total_bytes = 0_u64;
        for path in paths {
            if !path.is_file() || path.to_string_lossy().contains('\0') {
                return Err(FileError::InvalidPath);
            }
            let metadata = fs::metadata(path)?;
            if metadata.len() > MAX_FILE_BYTES
                || total_bytes.saturating_add(metadata.len()) > MAX_BUFFER_BYTES
            {
                return Err(FileError::InvalidPath);
            }
            total_bytes = total_bytes.saturating_add(metadata.len());
            contents.push(Arc::<str>::from(fs::read_to_string(path)?));
        }
        let id = format!("buffer-{}", self.next_id.fetch_add(1, Ordering::Relaxed));
        let buffer = FileBuffer {
            id: id.clone(),
            paths: paths.to_vec().into(),
            contents: contents.into(),
            created_at: now_seconds(),
            expires_at: now_seconds().saturating_add(ttl.as_secs().max(1)),
        };
        let mut guard = self.buffers.lock().map_err(|_| FileError::InvalidPath)?;
        if guard.len() >= self.max_buffers
            && let Some(oldest) = guard
                .iter()
                .min_by_key(|(_, value)| value.created_at)
                .map(|(key, _)| key.clone())
        {
            guard.remove(&oldest);
        }
        guard.insert(id, buffer.clone());
        Ok(buffer)
    }
    pub fn get_buffer(&self, id: &str) -> Result<FileBuffer, FileError> {
        let mut guard = self.buffers.lock().map_err(|_| FileError::InvalidPath)?;
        let Some(buffer) = guard.get(id).cloned() else {
            return Err(FileError::NotFound);
        };
        if buffer.is_expired() {
            guard.remove(id);
            return Err(FileError::Expired);
        }
        Ok(buffer)
    }
    pub fn expire_buffers(&self) {
        if let Ok(mut guard) = self.buffers.lock() {
            guard.retain(|_, value| !value.is_expired());
        }
    }
}
fn scan_dir(
    path: &Path,
    depth: usize,
    max_depth: usize,
    max_entries: usize,
    output: &mut Vec<FileEntry>,
) {
    if depth > max_depth || output.len() >= max_entries {
        return;
    }
    let Ok(entries) = fs::read_dir(path) else {
        return;
    };
    for entry in entries.flatten() {
        if output.len() >= max_entries {
            break;
        }
        let candidate = entry.path();
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        if metadata.is_file() {
            output.push(FileEntry {
                path: candidate.clone(),
                name: entry.file_name().to_string_lossy().into_owned(),
                size: metadata.len(),
                modified_at: metadata
                    .modified()
                    .ok()
                    .and_then(|v| v.duration_since(UNIX_EPOCH).ok())
                    .map(|v| v.as_secs())
                    .unwrap_or(0),
            });
        } else if metadata.is_dir() {
            scan_dir(
                &candidate,
                depth.saturating_add(1),
                max_depth,
                max_entries,
                output,
            );
        }
    }
}
fn list_directory(path: &Path, limit: usize) -> Vec<FileEntry> {
    let mut output = Vec::new();
    let Ok(entries) = fs::read_dir(path) else {
        return output;
    };
    for entry in entries.flatten().take(limit) {
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        output.push(FileEntry {
            path: entry.path(),
            name: entry.file_name().to_string_lossy().into_owned(),
            size: metadata.len(),
            modified_at: metadata
                .modified()
                .ok()
                .and_then(|v| v.duration_since(UNIX_EPOCH).ok())
                .map(|v| v.as_secs())
                .unwrap_or(0),
        });
    }
    output
}
fn user_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

fn expand_user_path(value: &str) -> PathBuf {
    if value == "~" {
        return user_home_dir().unwrap_or_else(|| PathBuf::from(value));
    }
    if let Some(rest) = value
        .strip_prefix("~/")
        .or_else(|| value.strip_prefix("~\\"))
    {
        return user_home_dir()
            .map(|home| home.join(rest))
            .unwrap_or_else(|| PathBuf::from(value));
    }
    PathBuf::from(value)
}
fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn file_entry_from_index(row: FileIndexRow) -> FileEntry {
    FileEntry {
        path: PathBuf::from(row.path),
        name: row.name,
        size: row.size.try_into().unwrap_or(0),
        modified_at: row.modified_at.try_into().unwrap_or(0),
    }
}
pub const MAX_DIR_BROWSE_ITEMS: usize = 64;
const MAX_DIR_SCAN_ENTRIES: usize = 2_048;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryEntry {
    pub path: PathBuf,
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryBrowseResult {
    pub directory: PathBuf,
    pub prefix: String,
    pub entries: Vec<DirectoryEntry>,
}

fn is_windows_drive_path(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
}

/// Normalizes leading Chinese IME fullwidth tilde (`～`) to `~` and fullwidth
/// slash (`／`) to `/` when a query starts with a path navigation prefix.
pub fn normalize_path_navigation_query(query: &str) -> String {
    let trimmed = query.trim();
    if trimmed.starts_with('～') || trimmed.starts_with('／') {
        let mut out = String::with_capacity(trimmed.len());
        let mut chars = trimmed.chars();
        if let Some(first) = chars.next() {
            match first {
                '～' => out.push('~'),
                '／' => out.push('/'),
                other => out.push(other),
            }
        }
        for ch in chars {
            if ch == '／' {
                out.push('/');
            } else {
                out.push(ch);
            }
        }
        out
    } else if (trimmed.starts_with('~')
        || trimmed.starts_with('/')
        || is_windows_drive_path(trimmed))
        && trimmed.contains('／')
    {
        trimmed.replace('／', "/")
    } else {
        trimmed.to_owned()
    }
}

/// Returns true when the query triggers Alfred-style live filesystem navigation
/// (`/`, `~`, fullwidth Chinese IME `／` / `～`, or Windows drive paths such as `C:\` / `C:/`).
pub fn is_path_navigation_query(query: &str) -> bool {
    let normalized = normalize_path_navigation_query(query);
    let trimmed = normalized.trim_start();
    trimmed.starts_with('/')
        || trimmed == "~"
        || trimmed.starts_with("~/")
        || trimmed.starts_with("~\\")
        || is_windows_drive_path(trimmed)
}

/// Reads bounded directory entries for live `/`, `~`, fullwidth `／`/`～`, or
/// Windows drive navigation with directory-first ordering, case-insensitive
/// prefix filtering, and fail-safe degradation on traversal or missing paths.
pub fn browse_directory_query(query: &str, limit: usize) -> Option<DirectoryBrowseResult> {
    let normalized = normalize_path_navigation_query(query);
    let trimmed = normalized.as_str();
    if !is_path_navigation_query(trimmed) {
        return None;
    }
    if trimmed.contains('\0')
        || Path::new(trimmed)
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return Some(DirectoryBrowseResult {
            directory: PathBuf::new(),
            prefix: String::new(),
            entries: Vec::new(),
        });
    }
    let expanded = expand_user_path(trimmed);
    let (directory, prefix) = if trimmed == "/"
        || trimmed == "~"
        || trimmed == "~/"
        || trimmed == "~\\"
        || trimmed.ends_with('/')
        || trimmed.ends_with('\\')
        || expanded.is_dir()
    {
        (expanded, String::new())
    } else {
        let parent = expanded
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("/"));
        let prefix = expanded
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        (parent, prefix)
    };
    let directory: PathBuf = directory.components().collect();
    let cap = limit.clamp(1, MAX_DIR_BROWSE_ITEMS);
    let entries = read_filtered_directory(&directory, &prefix, cap);
    Some(DirectoryBrowseResult {
        directory,
        prefix,
        entries,
    })
}

/// When a directory navigation query ends with a trailing path separator (`/` or `\`),
/// returns the parent directory query (jumping up a full path segment on Backspace).
///
/// Examples:
/// - `/Users/alice/docs/` -> `Some("/Users/alice/")`
/// - `/Users/` -> `Some("/")`
/// - `/` -> `None`
/// - `~/docs/` -> `Some("~/")`
/// - `~/` -> `None`
/// - `/Users/alice/doc` (no trailing slash) -> `None`
pub fn parent_directory_query(query: &str) -> Option<String> {
    let normalized = normalize_path_navigation_query(query);
    let trimmed = normalized.as_str();
    if !is_path_navigation_query(trimmed) {
        return None;
    }
    let sep = if trimmed.ends_with('/') {
        '/'
    } else if trimmed.ends_with('\\') {
        '\\'
    } else {
        return None;
    };
    if trimmed == "/" || trimmed == "~/" || trimmed == "~\\" {
        return None;
    }
    if is_windows_drive_path(trimmed) && trimmed.len() == 3 {
        return None;
    }
    let without_trailing = trimmed.trim_end_matches(['/', '\\']);
    if without_trailing.is_empty() || without_trailing == "~" {
        return None;
    }
    let last_sep = without_trailing.rfind(['/', '\\'])?;
    if last_sep == 0 && without_trailing.starts_with('/') {
        return Some("/".into());
    }
    let parent = &without_trailing[..last_sep];
    if parent == "~" {
        return Some(format!("~{sep}"));
    }
    if parent.len() == 2 && parent.as_bytes()[1] == b':' {
        return Some(format!("{parent}{sep}"));
    }
    Some(format!("{parent}{sep}"))
}

fn read_filtered_directory(directory: &Path, prefix: &str, limit: usize) -> Vec<DirectoryEntry> {
    let Ok(read_dir) = fs::read_dir(directory) else {
        return Vec::new();
    };
    let needle_lower = prefix.to_lowercase();
    let show_hidden = prefix.starts_with('.');
    let mut scored: Vec<(u8, DirectoryEntry)> = Vec::new();
    for entry in read_dir.flatten().take(MAX_DIR_SCAN_ENTRIES) {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !show_hidden && name.starts_with('.') {
            continue;
        }
        let Some(tier) = directory_name_match_tier(&name, &needle_lower) else {
            continue;
        };
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        scored.push((
            tier,
            DirectoryEntry {
                path: entry.path(),
                name,
                is_dir: metadata.is_dir(),
                size: metadata.len(),
                modified_at: metadata
                    .modified()
                    .ok()
                    .and_then(|v| v.duration_since(UNIX_EPOCH).ok())
                    .map(|v| v.as_secs())
                    .unwrap_or(0),
            },
        ));
    }
    let has_filter = !needle_lower.is_empty();
    scored.sort_by(|(l_tier, left), (r_tier, right)| {
        if has_filter {
            l_tier
                .cmp(r_tier)
                .then_with(|| right.is_dir.cmp(&left.is_dir))
                .then_with(|| {
                    left.name
                        .to_ascii_lowercase()
                        .cmp(&right.name.to_ascii_lowercase())
                })
                .then_with(|| left.path.cmp(&right.path))
        } else {
            right
                .is_dir
                .cmp(&left.is_dir)
                .then_with(|| {
                    left.name
                        .to_ascii_lowercase()
                        .cmp(&right.name.to_ascii_lowercase())
                })
                .then_with(|| left.path.cmp(&right.path))
        }
    });
    scored
        .into_iter()
        .take(limit)
        .map(|(_, entry)| entry)
        .collect()
}

/// Multi-tier matcher for in-directory filtering:
/// 0 = exact, 1 = prefix, 2 = acronym/CamelCase/pinyin initials,
/// 3 = contiguous substring, 4 = fuzzy ordered subsequence.
fn directory_name_match_tier(name: &str, needle_lower: &str) -> Option<u8> {
    if needle_lower.is_empty() {
        return Some(0);
    }
    let name_lower = name.to_lowercase();
    if name_lower == needle_lower {
        return Some(0);
    }
    if name_lower.starts_with(needle_lower) {
        return Some(1);
    }
    let word_initials = extract_name_initials(name);
    if !word_initials.is_empty() && word_initials.starts_with(needle_lower) {
        return Some(2);
    }
    let pinyin = sparkflow_core_search::pinyin_initials(name);
    if !pinyin.is_empty() && pinyin.starts_with(needle_lower) {
        return Some(2);
    }
    if name_lower.contains(needle_lower) {
        return Some(3);
    }
    if is_char_subsequence(needle_lower, &name_lower) {
        return Some(4);
    }
    None
}

fn extract_name_initials(name: &str) -> String {
    let mut initials = String::new();
    let mut prev_is_sep = true;
    let mut prev_is_lower = false;
    for ch in name.chars() {
        if !ch.is_alphanumeric() {
            prev_is_sep = true;
            prev_is_lower = false;
            continue;
        }
        let is_upper = ch.is_uppercase();
        if prev_is_sep || (is_upper && prev_is_lower) {
            for lower in ch.to_lowercase() {
                initials.push(lower);
            }
        }
        prev_is_sep = false;
        prev_is_lower = ch.is_lowercase();
    }
    initials
}

fn is_char_subsequence(needle: &str, haystack: &str) -> bool {
    let mut needle_chars = needle.chars();
    let Some(mut target) = needle_chars.next() else {
        return true;
    };
    for ch in haystack.chars() {
        if ch == target {
            match needle_chars.next() {
                Some(next) => target = next,
                None => return true,
            }
        }
    }
    false
}

pub fn directory_search_items(entries: &[DirectoryEntry]) -> Vec<SearchItem> {
    entries
        .iter()
        .map(|entry| {
            let mut item = SearchItem::new(
                format!("file:{}", entry.path.display()),
                entry.name.clone(),
                entry.path.to_string_lossy(),
            );
            item.source = if entry.is_dir {
                "directory".into()
            } else {
                format!("files:{}", entry.size)
            };
            item.last_used_unix_ms = entry.modified_at.saturating_mul(1000);
            item
        })
        .collect()
}

pub fn file_search_items(entries: &[FileEntry]) -> Vec<SearchItem> {
    entries
        .iter()
        .map(|entry| {
            let mut item = SearchItem::new(
                format!("file:{}", entry.path.display()),
                entry.name.clone(),
                entry.path.to_string_lossy(),
            );
            item.source = format!("files:{}", entry.size);
            item.last_used_unix_ms = entry.modified_at.saturating_mul(1000);
            item
        })
        .collect()
}
