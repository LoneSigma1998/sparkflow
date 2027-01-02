//! Append-only clipboard history with early sensitive-data filtering.

use sparkflow_core_audit::AuditLog;
use sparkflow_core_index::{
    BlobKind, BlobStore, ClipboardDecision, ClipboardEntry, ClipboardFilter, ClipboardSourceFlags,
    DatabaseKind, DatabaseSet, WriteParameter, escape_like_pattern,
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
    generation: AtomicU64,
    storage_reads: AtomicU64,
    blob_reads: AtomicU64,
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
            generation: AtomicU64::new(1),
            storage_reads: AtomicU64::new(0),
            blob_reads: AtomicU64::new(0),
        })
    }

    /// Monotonic mutation generation incremented on capture, pin, destroy, or prune.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Number of SQLite/BlobStore read operations performed by this vault instance.
    pub fn storage_read_count(&self) -> u64 {
        self.storage_reads.load(Ordering::Acquire)
    }

    /// Number of encrypted blob/record payload reads performed by this vault instance (R6-P1-11).
    pub fn blob_read_count(&self) -> u64 {
        self.blob_reads.load(Ordering::Acquire)
    }
    pub fn capture_text(
        &self,
        source_app: &str,
        text: &str,
        flags: ClipboardSourceFlags,
    ) -> Result<ClipboardOutcome, ClipboardError> {
        self.capture(source_app, "text/plain", text.as_bytes(), Some(text), flags)
    }

    pub fn capture_text_at(
        &self,
        source_app: &str,
        text: &str,
        flags: ClipboardSourceFlags,
        now: SystemTime,
    ) -> Result<ClipboardOutcome, ClipboardError> {
        self.capture_at(
            source_app,
            "text/plain",
            text.as_bytes(),
            Some(text),
            flags,
            now,
        )
    }

    pub fn record_dropped_audit(
        &self,
        source_app: &str,
        content_type: &str,
        reason: &str,
    ) -> Result<(), ClipboardError> {
        self.audit.append_clipboard(&serde_json::json!({
            "source_app": source_app,
            "content_type": content_type,
            "dropped": true,
            "reason": reason
        }))?;
        Ok(())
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
        self.capture_at(
            source_app,
            content_type,
            bytes,
            text,
            flags,
            SystemTime::now(),
        )
    }

    pub fn capture_at(
        &self,
        source_app: &str,
        content_type: &str,
        bytes: &[u8],
        text: Option<&str>,
        flags: ClipboardSourceFlags,
        now: SystemTime,
    ) -> Result<ClipboardOutcome, ClipboardError> {
        let decision = self.filter.assess(
            source_app,
            content_type,
            text,
            bytes.len(),
            flags,
            None,
            now,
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
        self.db.execute_write(DatabaseKind::Clipboard, "INSERT INTO clipboard_entries(source_app,content_type,blob_ref,byte_len,created_at,expires_at,sensitive,sync_allowed,pinned) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)", [WriteParameter::Text(entry.source_app.clone()), WriteParameter::Text(entry.content_type.clone()), WriteParameter::Text(blob.id.clone()), WriteParameter::Integer(i64::try_from(entry.byte_len).unwrap_or(i64::MAX)), WriteParameter::Integer(i64::try_from(entry.created_at).unwrap_or(i64::MAX)), WriteParameter::Integer(i64::try_from(entry.privacy.expires_at).unwrap_or(i64::MAX)), WriteParameter::Integer(0), WriteParameter::Integer(0), WriteParameter::Integer(0)])?;
        self.audit.append_clipboard(&serde_json::json!({"source_app": entry.source_app, "content_type": entry.content_type, "byte_len": entry.byte_len, "blob_ref": blob.id}))?;
        self.prune()?;
        self.generation.fetch_add(1, Ordering::AcqRel);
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
        self.storage_reads.fetch_add(1, Ordering::AcqRel);
        let now = i64::try_from(now_seconds()).unwrap_or(i64::MAX);
        let max = i64::try_from(limit.max(1).min(self.max_entries)).unwrap_or(i64::MAX);
        let rows = if query.trim().is_empty() {
            self.db.query_params(DatabaseKind::Clipboard, "SELECT id,source_app,content_type,blob_ref,byte_len,created_at,expires_at,sensitive,pinned FROM clipboard_entries WHERE (expires_at > ?1 OR pinned != 0) ORDER BY pinned DESC,created_at DESC LIMIT ?2", [WriteParameter::Integer(now), WriteParameter::Integer(max)])?
        } else {
            let pattern = format!("%{}%", escape_like_pattern(query.trim()));
            self.db.query_params(DatabaseKind::Clipboard, "SELECT id,source_app,content_type,blob_ref,byte_len,created_at,expires_at,sensitive,pinned FROM clipboard_entries WHERE (expires_at > ?1 OR pinned != 0) AND (source_app LIKE ?2 ESCAPE '\\' OR content_type LIKE ?2 ESCAPE '\\') ORDER BY pinned DESC,created_at DESC LIMIT ?3", [WriteParameter::Integer(now), WriteParameter::Text(pattern), WriteParameter::Integer(max)])?
        };
        let pinned = self.pinned.lock().map_err(|_| ClipboardError::Poisoned)?;
        Ok(rows
            .into_iter()
            .filter_map(|row| clipboard_record_from_row(&row))
            .map(|mut record| {
                record.pinned = record.pinned || pinned.contains(&record.id);
                record
            })
            .collect())
    }
    pub fn search_with_preview(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<(ClipboardRecord, Option<String>)>, ClipboardError> {
        let needle = query.trim().to_ascii_lowercase();
        let scan_limit = self.max_entries.min(256).max(limit.max(1));
        let records = self.search("", scan_limit)?;
        let mut results = Vec::new();
        for record in records {
            let text = self.paste_plain_text(&record.id).ok();
            let matches = needle.is_empty()
                || record.source_app.to_ascii_lowercase().contains(&needle)
                || record.content_type.to_ascii_lowercase().contains(&needle)
                || text
                    .as_deref()
                    .is_some_and(|value| value.to_ascii_lowercase().contains(&needle));
            if matches {
                results.push((record, text));
                if results.len() >= limit.max(1) {
                    break;
                }
            }
        }
        Ok(results)
    }

    pub fn list_recent_with_preview(
        &self,
        limit: usize,
    ) -> Result<Vec<(ClipboardRecord, Option<String>)>, ClipboardError> {
        let records = self.search("", limit.max(1).min(self.max_entries))?;
        let mut results = Vec::with_capacity(records.len());
        for record in records {
            let text = self.paste_plain_text(&record.id).ok();
            results.push((record, text));
        }
        Ok(results)
    }

    pub fn latest_plain_text(&self) -> Option<String> {
        let records = self.search("", 8).ok()?;
        for record in records {
            if let Ok(text) = self.paste_plain_text(&record.id) {
                return Some(text);
            }
        }
        None
    }

    /// Returns up to `limit` recent readable plain-text clipboard entries (newest first)
    /// for `{clipboard:N}` placeholder expansion.
    pub fn recent_plain_texts(&self, limit: usize) -> Vec<String> {
        let cap = limit.clamp(1, 32);
        let Ok(records) = self.search("", cap.saturating_mul(2)) else {
            return Vec::new();
        };
        let mut texts = Vec::with_capacity(cap);
        for record in records {
            if let Ok(text) = self.paste_plain_text(&record.id) {
                texts.push(text);
                if texts.len() >= cap {
                    break;
                }
            }
        }
        texts
    }

    /// Clears unpinned clipboard entries captured within `window` (e.g. last 5m / 15m),
    /// preserving pinned items (`pinned = 1`) and destroying unpinned encrypted blobs
    /// and thumbnails in lockstep.
    pub fn clear_recent(&self, window: Duration) -> Result<usize, ClipboardError> {
        self.clear_recent_at(window, now_seconds())
    }

    /// Timestamp-parameterized variant of [`Self::clear_recent`] for deterministic tests.
    pub fn clear_recent_at(
        &self,
        window: Duration,
        now_secs: u64,
    ) -> Result<usize, ClipboardError> {
        let cutoff = now_secs.saturating_sub(window.as_secs());
        let rows = self.db.query_params(
            DatabaseKind::Clipboard,
            "SELECT blob_ref, expires_at FROM clipboard_entries WHERE created_at >= ?1 AND pinned = 0",
            [WriteParameter::Integer(
                i64::try_from(cutoff).unwrap_or(i64::MAX),
            )],
        )?;
        let count = self.destroy_rows_filtered(&rows, true)?;
        self.audit.append_clipboard(&serde_json::json!({
            "action": "clear_recent",
            "window_secs": window.as_secs(),
            "cleared_count": count,
        }))?;
        Ok(count)
    }

    /// Permanently clears all clipboard history entries (including pinned items)
    /// and destroys every corresponding encrypted blob and thumbnail.
    pub fn clear_all(&self) -> Result<usize, ClipboardError> {
        let rows = self.db.query_params(
            DatabaseKind::Clipboard,
            "SELECT blob_ref, expires_at FROM clipboard_entries",
            std::iter::empty::<WriteParameter>(),
        )?;
        let count = self.destroy_rows_filtered(&rows, false)?;
        if let Ok(mut pinned) = self.pinned.lock() {
            pinned.clear();
        }
        self.audit.append_clipboard(&serde_json::json!({
            "action": "clear_all",
            "cleared_count": count,
        }))?;
        Ok(count)
    }

    fn destroy_rows_filtered(
        &self,
        rows: &[Vec<String>],
        preserve_pinned: bool,
    ) -> Result<usize, ClipboardError> {
        let mut destroyed = 0_usize;
        for row in rows {
            let Some(id) = row.first().filter(|v| !v.is_empty()) else {
                continue;
            };
            if preserve_pinned
                && self
                    .pinned
                    .lock()
                    .map_err(|_| ClipboardError::Poisoned)?
                    .contains(id)
            {
                continue;
            }
            let expires_at = row.get(1).and_then(|v| v.parse::<u64>().ok());
            let _ = self.blobs.destroy(&sparkflow_core_index::BlobRef {
                id: id.clone(),
                kind: BlobKind::Original,
                expires_at,
            });
            let _ = self.blobs.destroy(&sparkflow_core_index::BlobRef {
                id: format!("{id}-thumb"),
                kind: BlobKind::Thumbnail,
                expires_at,
            });
            let delete_sql = if preserve_pinned {
                "DELETE FROM clipboard_entries WHERE blob_ref = ?1 AND pinned = 0"
            } else {
                "DELETE FROM clipboard_entries WHERE blob_ref = ?1"
            };
            self.db.execute_write(
                DatabaseKind::Clipboard,
                delete_sql,
                [WriteParameter::Text(id.clone())],
            )?;
            if !preserve_pinned && let Ok(mut pinned) = self.pinned.lock() {
                pinned.remove(id);
            }
            destroyed = destroyed.saturating_add(1);
        }
        if destroyed > 0 {
            self.generation.fetch_add(1, Ordering::AcqRel);
        }
        Ok(destroyed)
    }

    pub fn pin(&self, id: &str) -> Result<(), ClipboardError> {
        let mut pinned = self.pinned.lock().map_err(|_| ClipboardError::Poisoned)?;
        pinned.insert(id.to_owned());
        self.db.execute_write(
            DatabaseKind::Clipboard,
            "UPDATE clipboard_entries SET pinned = 1 WHERE blob_ref = ?1",
            [WriteParameter::Text(id.to_owned())],
        )?;
        self.generation.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }
    pub fn paste_plain_text(&self, id: &str) -> Result<String, ClipboardError> {
        self.storage_reads.fetch_add(1, Ordering::AcqRel);
        self.blob_reads.fetch_add(1, Ordering::AcqRel);
        let reference = self.reference(id)?;
        if reference
            .expires_at
            .is_some_and(|expiry| expiry <= now_seconds())
        {
            let _ = self.blobs.destroy(&reference);
            let _ = self.blobs.destroy(&sparkflow_core_index::BlobRef {
                id: format!("{id}-thumb"),
                kind: BlobKind::Thumbnail,
                expires_at: reference.expires_at,
            });
            let _ = self.db.execute_write(
                DatabaseKind::Clipboard,
                "DELETE FROM clipboard_entries WHERE blob_ref = ?1 AND pinned = 0",
                [WriteParameter::Text(id.to_owned())],
            );
            self.generation.fetch_add(1, Ordering::AcqRel);
            return Err(ClipboardError::Blob(
                sparkflow_core_index::BlobError::Expired,
            ));
        }
        let bytes = match self.blobs.get(&reference) {
            Ok(bytes) => bytes,
            Err(
                err @ (sparkflow_core_index::BlobError::Expired
                | sparkflow_core_index::BlobError::NotFound
                | sparkflow_core_index::BlobError::Encryption),
            ) => {
                let _ = self.db.execute_write(
                    DatabaseKind::Clipboard,
                    "DELETE FROM clipboard_entries WHERE blob_ref = ?1",
                    [WriteParameter::Text(id.to_owned())],
                );
                if let Ok(mut pinned) = self.pinned.lock() {
                    pinned.remove(id);
                }
                self.generation.fetch_add(1, Ordering::AcqRel);
                return Err(ClipboardError::Blob(err));
            }
            Err(err) => return Err(ClipboardError::Blob(err)),
        };
        String::from_utf8(bytes).map_err(|_| ClipboardError::NotFound)
    }
    pub fn destroy(&self, id: &str) -> Result<(), ClipboardError> {
        let reference = self.reference(id)?;
        self.blobs.destroy(&reference)?;
        let _ = self.blobs.destroy(&sparkflow_core_index::BlobRef {
            id: format!("{id}-thumb"),
            kind: BlobKind::Thumbnail,
            expires_at: reference.expires_at,
        });
        self.db.execute_write(
            DatabaseKind::Clipboard,
            "DELETE FROM clipboard_entries WHERE blob_ref = ?1",
            [WriteParameter::Text(id.to_owned())],
        )?;
        self.audit
            .append_clipboard(&serde_json::json!({"blob_ref": id, "destroyed": true}))?;
        if let Ok(mut pinned) = self.pinned.lock() {
            pinned.remove(id);
        }
        self.generation.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }
    fn reference(&self, id: &str) -> Result<sparkflow_core_index::BlobRef, ClipboardError> {
        let rows = self.db.query_params(
            DatabaseKind::Clipboard,
            "SELECT expires_at,pinned FROM clipboard_entries WHERE blob_ref = ?1 LIMIT 1",
            [WriteParameter::Text(id.to_owned())],
        )?;
        let expires_at = rows
            .first()
            .and_then(|row| row.first())
            .and_then(|value| value.parse().ok());
        if expires_at.is_none() {
            return Err(ClipboardError::NotFound);
        }
        let db_pinned = rows
            .first()
            .and_then(|row| row.get(1))
            .is_some_and(|value| value != "0");
        let mem_pinned = self
            .pinned
            .lock()
            .map_err(|_| ClipboardError::Poisoned)?
            .contains(id);
        let pinned = db_pinned || mem_pinned;
        Ok(sparkflow_core_index::BlobRef {
            id: id.to_owned(),
            kind: BlobKind::Original,
            expires_at: if pinned { None } else { expires_at },
        })
    }
    fn prune(&self) -> Result<(), ClipboardError> {
        let rows = self.db.query_params(DatabaseKind::Clipboard, "SELECT blob_ref,expires_at,pinned FROM clipboard_entries ORDER BY pinned DESC,created_at DESC,id DESC", std::iter::empty::<WriteParameter>())?;
        let pinned_count = rows
            .iter()
            .filter(|row| row.get(2).is_some_and(|value| value != "0"))
            .count();
        let available = self.max_entries.saturating_sub(pinned_count);
        let now = now_seconds();
        let mut kept = 0_usize;
        for row in rows {
            let Some(id) = row.first().cloned() else {
                continue;
            };
            let pinned = row.get(2).is_some_and(|value| value != "0");
            let expires_at = row
                .get(1)
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0);
            if pinned {
                continue;
            }
            if expires_at > now && kept < available {
                kept = kept.saturating_add(1);
                continue;
            }
            let _ = self.blobs.destroy(&sparkflow_core_index::BlobRef {
                id: id.clone(),
                kind: BlobKind::Original,
                expires_at: Some(expires_at),
            });
            let _ = self.blobs.destroy(&sparkflow_core_index::BlobRef {
                id: format!("{id}-thumb"),
                kind: BlobKind::Thumbnail,
                expires_at: Some(expires_at),
            });
            self.db.execute_write(
                DatabaseKind::Clipboard,
                "DELETE FROM clipboard_entries WHERE blob_ref = ?1",
                [WriteParameter::Text(id)],
            )?;
        }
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

fn clipboard_record_from_row(row: &[String]) -> Option<ClipboardRecord> {
    if row.len() < 9 {
        return None;
    }
    Some(ClipboardRecord {
        id: row[3].clone(),
        source_app: row[1].clone(),
        content_type: row[2].clone(),
        byte_len: row[4].parse().unwrap_or(0),
        created_at: row[5].parse().unwrap_or(0),
        expires_at: row[6].parse().unwrap_or(0),
        pinned: row[8] != "0",
        sensitive: row[7] != "0",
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
