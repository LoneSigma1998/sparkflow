//! Append-only clipboard history with early sensitive-data filtering.

use rusqlite::OptionalExtension;
use sparkflow_core_audit::AuditLog;
use sparkflow_core_index::{
    BlobKind, BlobStore, ClipboardDecision, ClipboardEntry, ClipboardFilter, ClipboardSourceFlags,
    DatabaseKind, DatabaseSet,
};
use std::{
    collections::HashSet,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ClipboardError {
    #[error("clipboard database: {0}")]
    Database(#[from] sparkflow_core_index::DatabaseError),
    #[error("blob store: {0}")]
    Blob(#[from] sparkflow_core_index::BlobError),
    #[error("audit: {0}")]
    Audit(#[from] sparkflow_core_audit::AuditError),
    #[error("clipboard lock poisoned")]
    Poisoned,
    #[error("clipboard entry not found")]
    NotFound,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClipboardRecord {
    pub id: String,
    pub source_app: String,
    pub content_type: String,
    pub byte_len: usize,
    pub created_at: u64,
    pub expires_at: u64,
    pub pinned: bool,
    pub sensitive: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClipboardOutcome {
    Stored(ClipboardRecord),
    Dropped { reason: String },
}

pub struct ClipboardVault {
    db: Arc<DatabaseSet>,
    blobs: Arc<BlobStore>,
    audit: Arc<AuditLog>,
    filter: ClipboardFilter,
    pinned: Mutex<HashSet<String>>,
    max_entries: usize,
    next_id: AtomicU64,
}
impl ClipboardVault {
    pub fn new(
        db: Arc<DatabaseSet>,
        blobs: Arc<BlobStore>,
        audit: Arc<AuditLog>,
        ttl: Duration,
        max_entries: usize,
    ) -> Result<Self, ClipboardError> {
        let filter = ClipboardFilter::with_defaults(ttl).map_err(|_| ClipboardError::NotFound)?;
        Ok(Self {
            db,
            blobs,
            audit,
            filter,
            pinned: Mutex::new(HashSet::new()),
            max_entries: max_entries.max(1),
            next_id: AtomicU64::new(now_seconds()),
        })
    }
    pub fn capture_text(
        &self,
        source_app: &str,
        text: &str,
        flags: ClipboardSourceFlags,
    ) -> Result<ClipboardOutcome, ClipboardError> {
        self.capture(source_app, "text/plain", text.as_bytes(), Some(text), flags)
    }

    pub fn capture_media(
        &self,
        source_app: &str,
        content_type: &str,
        bytes: &[u8],
        thumbnail: Option<&[u8]>,
        text: Option<&str>,
        flags: ClipboardSourceFlags,
    ) -> Result<ClipboardOutcome, ClipboardError> {
        let outcome = self.capture(source_app, content_type, bytes, text, flags)?;
        if let ClipboardOutcome::Stored(record) = &outcome
            && let Some(thumbnail) = thumbnail
        {
            let thumbnail_id = format!("{}-thumb", record.id);
            self.blobs.put(
                BlobKind::Thumbnail,
                &thumbnail_id,
                thumbnail,
                Some(Duration::from_secs(
                    record.expires_at.saturating_sub(record.created_at),
                )),
            )?;
            self.audit.append_clipboard(&serde_json::json!({
                "blob_ref": record.id,
                "thumbnail_ref": thumbnail_id,
                "content_type": content_type,
            }))?;
        }
        Ok(outcome)
    }
    pub fn capture(
        &self,
        source_app: &str,
        content_type: &str,
        bytes: &[u8],
        text: Option<&str>,
        flags: ClipboardSourceFlags,
    ) -> Result<ClipboardOutcome, ClipboardError> {
        let decision = self.filter.assess(
            source_app,
            content_type,
            text,
            bytes.len(),
            flags,
            None,
            SystemTime::now(),
        );
        let ClipboardDecision::Store(entry) = decision else {
            let reason = match decision {
                ClipboardDecision::DropImmediately { reason } => reason,
                ClipboardDecision::Store(_) => String::new(),
            };
            self.audit.append_clipboard(&serde_json::json!({"source_app": source_app, "content_type": content_type, "dropped": true, "reason": reason}))?;
            return Ok(ClipboardOutcome::Dropped { reason });
        };
        let digest = digest_id(bytes, self.next_id.fetch_add(1, Ordering::Relaxed));
        let blob = self.blobs.put(
            BlobKind::Original,
            &digest,
            bytes,
            Some(Duration::from_secs(
                entry.privacy.expires_at.saturating_sub(entry.created_at),
            )),
        )?;
        let connection = rusqlite::Connection::open(self.db.database_path(DatabaseKind::Clipboard))
            .map_err(|error| {
                ClipboardError::Database(sparkflow_core_index::DatabaseError::Sql(error))
            })?;
        connection.execute("INSERT INTO clipboard_entries(source_app,content_type,blob_ref,byte_len,created_at,expires_at,sensitive,sync_allowed) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)", rusqlite::params![entry.source_app, entry.content_type, blob.id, i64::try_from(entry.byte_len).unwrap_or(i64::MAX), i64::try_from(entry.created_at).unwrap_or(i64::MAX), i64::try_from(entry.privacy.expires_at).unwrap_or(i64::MAX), 0_i64, 0_i64]).map_err(|error| ClipboardError::Database(sparkflow_core_index::DatabaseError::Sql(error)))?;
        self.audit.append_clipboard(&serde_json::json!({"source_app": entry.source_app, "content_type": entry.content_type, "byte_len": entry.byte_len, "blob_ref": blob.id}))?;
        self.prune()?;
        Ok(ClipboardOutcome::Stored(ClipboardRecord {
            id: blob.id,
            source_app: entry.source_app,
            content_type: entry.content_type,
            byte_len: entry.byte_len,
            created_at: entry.created_at,
            expires_at: entry.privacy.expires_at,
            pinned: false,
            sensitive: false,
        }))
    }
    pub fn search(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ClipboardRecord>, ClipboardError> {
        let connection = rusqlite::Connection::open(self.db.database_path(DatabaseKind::Clipboard))
            .map_err(|error| {
                ClipboardError::Database(sparkflow_core_index::DatabaseError::Sql(error))
            })?;
        let mut statement = if query.trim().is_empty() {
            connection.prepare("SELECT id,source_app,content_type,blob_ref,byte_len,created_at,expires_at,sensitive FROM clipboard_entries WHERE expires_at > ?1 ORDER BY created_at DESC LIMIT ?2")
        } else {
            connection.prepare("SELECT id,source_app,content_type,blob_ref,byte_len,created_at,expires_at,sensitive FROM clipboard_entries WHERE expires_at > ?1 AND (source_app LIKE ?2 OR content_type LIKE ?2) ORDER BY created_at DESC LIMIT ?3")
        }.map_err(|error| ClipboardError::Database(sparkflow_core_index::DatabaseError::Sql(error)))?;
        let now = i64::try_from(now_seconds()).unwrap_or(i64::MAX);
        let max = i64::try_from(limit.max(1).min(self.max_entries)).unwrap_or(i64::MAX);
        let pattern = format!("%{}%", query.trim());
        let rows = if query.trim().is_empty() {
            statement.query_map(rusqlite::params![now, max], clipboard_row)
        } else {
            statement.query_map(rusqlite::params![now, pattern, max], clipboard_row)
        }
        .map_err(|error| ClipboardError::Database(sparkflow_core_index::DatabaseError::Sql(error)))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| {
            ClipboardError::Database(sparkflow_core_index::DatabaseError::Sql(error))
        })?;
        let pinned = self.pinned.lock().map_err(|_| ClipboardError::Poisoned)?;
        Ok(rows
            .into_iter()
            .map(|mut record: ClipboardRecord| {
                record.pinned = pinned.contains(&record.id);
                record
            })
            .collect())
    }
    pub fn pin(&self, id: &str) -> Result<(), ClipboardError> {
        let mut pinned = self.pinned.lock().map_err(|_| ClipboardError::Poisoned)?;
        pinned.insert(id.to_owned());
        Ok(())
    }
    pub fn paste_plain_text(&self, id: &str) -> Result<String, ClipboardError> {
        let reference = self.reference(id)?;
        let bytes = self.blobs.get(&reference)?;
        String::from_utf8(bytes).map_err(|_| ClipboardError::NotFound)
    }
    pub fn destroy(&self, id: &str) -> Result<(), ClipboardError> {
        let reference = self.reference(id)?;
        self.blobs.destroy(&reference)?;
        let connection = rusqlite::Connection::open(self.db.database_path(DatabaseKind::Clipboard))
            .map_err(|error| {
                ClipboardError::Database(sparkflow_core_index::DatabaseError::Sql(error))
            })?;
        connection
            .execute(
                "DELETE FROM clipboard_entries WHERE blob_ref = ?1",
                rusqlite::params![id],
            )
            .map_err(|error| {
                ClipboardError::Database(sparkflow_core_index::DatabaseError::Sql(error))
            })?;
        self.audit
            .append_clipboard(&serde_json::json!({"blob_ref": id, "destroyed": true}))?;
        if let Ok(mut pinned) = self.pinned.lock() {
            pinned.remove(id);
        }
        Ok(())
    }
    fn reference(&self, id: &str) -> Result<sparkflow_core_index::BlobRef, ClipboardError> {
        let connection = rusqlite::Connection::open(self.db.database_path(DatabaseKind::Clipboard))
            .map_err(|error| {
                ClipboardError::Database(sparkflow_core_index::DatabaseError::Sql(error))
            })?;
        let expires_at: Option<u64> = connection
            .query_row(
                "SELECT expires_at FROM clipboard_entries WHERE blob_ref = ?1 LIMIT 1",
                rusqlite::params![id],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .map_err(|error| {
                ClipboardError::Database(sparkflow_core_index::DatabaseError::Sql(error))
            })?
            .and_then(|value| u64::try_from(value).ok());
        if expires_at.is_none() {
            return Err(ClipboardError::NotFound);
        }
        Ok(sparkflow_core_index::BlobRef {
            id: id.to_owned(),
            kind: BlobKind::Original,
            expires_at,
        })
    }
    fn prune(&self) -> Result<(), ClipboardError> {
        let connection = rusqlite::Connection::open(self.db.database_path(DatabaseKind::Clipboard))
            .map_err(|error| {
                ClipboardError::Database(sparkflow_core_index::DatabaseError::Sql(error))
            })?;
        connection
            .execute(
                "DELETE FROM clipboard_entries WHERE expires_at <= ?1",
                rusqlite::params![i64::try_from(now_seconds()).unwrap_or(i64::MAX)],
            )
            .map_err(|error| {
                ClipboardError::Database(sparkflow_core_index::DatabaseError::Sql(error))
            })?;
        Ok(())
    }
}
fn digest_id(bytes: &[u8], sequence: u64) -> String {
    let mut id = sparkflow_core_index::BlobStore::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    id.push_str(&format!("-{sequence:016x}"));
    id
}

fn clipboard_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ClipboardRecord> {
    Ok(ClipboardRecord {
        id: row.get(3)?,
        source_app: row.get(1)?,
        content_type: row.get(2)?,
        byte_len: row.get::<_, i64>(4)?.try_into().unwrap_or(0),
        created_at: row.get::<_, i64>(5)?.try_into().unwrap_or(0),
        expires_at: row.get::<_, i64>(6)?.try_into().unwrap_or(0),
        pinned: false,
        sensitive: row.get::<_, i64>(7)? != 0,
    })
}
fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn clipboard_entry_from_core(entry: &ClipboardEntry, id: impl Into<String>) -> ClipboardRecord {
    ClipboardRecord {
        id: id.into(),
        source_app: entry.source_app.clone(),
        content_type: entry.content_type.clone(),
        byte_len: entry.byte_len,
        created_at: entry.created_at,
        expires_at: entry.privacy.expires_at,
        pinned: false,
        sensitive: entry.privacy.sensitive,
    }
}
