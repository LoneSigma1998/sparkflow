//! Hybrid file search and immutable session-scoped TTL File Buffers.

use sparkflow_core_index::{DatabaseKind, DatabaseSet};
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
        let mut connection = rusqlite::Connection::open(self.db.database_path(DatabaseKind::Files))
            .map_err(|error| {
                FileError::Database(sparkflow_core_index::DatabaseError::Sql(error))
            })?;
        let transaction = connection.transaction().map_err(|error| {
            FileError::Database(sparkflow_core_index::DatabaseError::Sql(error))
        })?;
        for entry in &entries {
            transaction.execute("INSERT INTO files(path,name,extension,size,modified_at) VALUES(?1,?2,?3,?4,?5) ON CONFLICT(path) DO UPDATE SET name=excluded.name, extension=excluded.extension, size=excluded.size, modified_at=excluded.modified_at", rusqlite::params![entry.path.to_string_lossy().into_owned(), entry.name, entry.path.extension().and_then(|v| v.to_str()).unwrap_or_default(), i64::try_from(entry.size).unwrap_or(i64::MAX), i64::try_from(entry.modified_at).unwrap_or(i64::MAX)]).map_err(|error| FileError::Database(sparkflow_core_index::DatabaseError::Sql(error)))?;
        }
        transaction.commit().map_err(|error| {
            FileError::Database(sparkflow_core_index::DatabaseError::Sql(error))
        })?;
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
        let connection = rusqlite::Connection::open(self.db.database_path(DatabaseKind::Files))
            .map_err(|error| {
                FileError::Database(sparkflow_core_index::DatabaseError::Sql(error))
            })?;
        let mut statement = connection.prepare("SELECT path,name,size,modified_at FROM files WHERE path LIKE ?1 OR name LIKE ?1 ORDER BY modified_at DESC LIMIT ?2").map_err(|error| FileError::Database(sparkflow_core_index::DatabaseError::Sql(error)))?;
        let pattern = format!("%{query}%");
        let max = i64::try_from(limit.max(1).min(self.max_entries)).unwrap_or(i64::MAX);
        let rows = statement
            .query_map(rusqlite::params![pattern, max], |row| {
                Ok(FileEntry {
                    path: PathBuf::from(row.get::<_, String>(0)?),
                    name: row.get(1)?,
                    size: row.get::<_, i64>(2)?.try_into().unwrap_or(0),
                    modified_at: row.get::<_, i64>(3)?.try_into().unwrap_or(0),
                })
            })
            .map_err(|error| FileError::Database(sparkflow_core_index::DatabaseError::Sql(error)))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| {
                FileError::Database(sparkflow_core_index::DatabaseError::Sql(error))
            })?;
        Ok(rows)
    }
    pub fn open_buffer(&self, paths: &[PathBuf], ttl: Duration) -> Result<FileBuffer, FileError> {
        if paths.is_empty() || paths.len() > self.max_entries {
            return Err(FileError::InvalidPath);
        }
        let mut contents = Vec::with_capacity(paths.len());
        for path in paths {
            if !path.is_file() || path.to_string_lossy().contains('\0') {
                return Err(FileError::InvalidPath);
            }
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
fn expand_user_path(value: &str) -> PathBuf {
    if value == "~" {
        return std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(value));
    }
    if let Some(rest) = value.strip_prefix("~/") {
        return std::env::var_os("HOME")
            .map(|home| PathBuf::from(home).join(rest))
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
pub fn file_search_items(entries: &[FileEntry]) -> Vec<SearchItem> {
    entries
        .iter()
        .map(|entry| {
            let mut item = SearchItem::new(
                format!("file:{}", entry.path.display()),
                entry.name.clone(),
                entry.path.to_string_lossy(),
            );
            item.source = "files".into();
            item.last_used_unix_ms = entry.modified_at.saturating_mul(1000);
            item
        })
        .collect()
}
