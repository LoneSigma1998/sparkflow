//! Append-only, tamper-evident audit storage.
//!
//! The log stores a redacted canonical JSON payload and a SHA-256 hash chain in
//! the dedicated `audit.sqlite` database. Secrets are filtered before the SQL
//! transaction starts, so a failed append never leaves an unredacted value.

use regex::Regex;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};
use thiserror::Error;

const SCHEMA_VERSION: i64 = 1;
const ZERO_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const REDACTED: &str = "[REDACTED]";

#[derive(Debug, Error)]
pub enum AuditError {
    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("audit chain integrity failure at row {row}: {reason}")]
    Integrity { row: i64, reason: String },
    #[error("audit log mutex poisoned")]
    LockPoisoned,
    #[error("invalid segment size {0}")]
    InvalidSegmentSize(usize),
}

/// A row returned by the audit log. Hashes are lower-case hexadecimal SHA-256.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub id: i64,
    pub segment: i64,
    pub timestamp_ms: i64,
    pub event_type: String,
    pub payload: Value,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuditQuery {
    pub event_type: Option<String>,
    pub segment: Option<i64>,
    pub since_ms: Option<i64>,
    pub until_ms: Option<i64>,
    pub limit: Option<usize>,
}

impl AuditQuery {
    pub fn with_event_type(event_type: impl Into<String>) -> Self {
        Self {
            event_type: Some(event_type.into()),
            ..Self::default()
        }
    }
}

/// A deterministic, recursively applied redactor used before persistence.
#[derive(Debug, Clone)]
pub struct Redactor {
    sensitive_key: Regex,
    sensitive_value: Regex,
}

impl Default for Redactor {
    fn default() -> Self {
        Self {
            sensitive_key: Regex::new(
                r"(?i)(password|passwd|passphrase|secret|token|api[_-]?key|authorization|cookie|private[_-]?key|clipboard(?:[_-]?(?:text|content|raw))?)",
            ).expect("static sensitive key regex"),
            sensitive_value: Regex::new(
                r"(?x)(?i)(?:sk-[a-z0-9]{16,}|gh[pousr]_[a-z0-9]{20,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._~+/=-]{12,}|-----BEGIN(?: [A-Z]+)? PRIVATE KEY-----)",
            ).expect("static sensitive value regex"),
        }
    }
}

impl Redactor {
    pub fn redact(&self, value: &Value) -> Value {
        self.redact_value(value, None)
    }

    pub fn redact_serializable<T: Serialize>(&self, value: &T) -> Result<Value, serde_json::Error> {
        Ok(self.redact(&serde_json::to_value(value)?))
    }

    fn redact_value(&self, value: &Value, key: Option<&str>) -> Value {
        if key.is_some_and(|name| self.sensitive_key.is_match(name)) {
            return Value::String(REDACTED.to_owned());
        }
        match value {
            Value::Object(object) => {
                let mut result = Map::with_capacity(object.len());
                for (name, child) in object {
                    result.insert(name.clone(), self.redact_value(child, Some(name)));
                }
                Value::Object(result)
            }
            Value::Array(items) => Value::Array(
                items
                    .iter()
                    .map(|item| self.redact_value(item, None))
                    .collect(),
            ),
            Value::String(text) if self.sensitive_value.is_match(text) => {
                Value::String(REDACTED.to_owned())
            }
            _ => value.clone(),
        }
    }
}

/// Thread-safe audit log backed by one SQLite connection.
///
/// Writes are serialized by the mutex and each append uses a short SQLite
/// transaction. Readers use the same connection but never hold the lock while
/// returning data to the caller.
pub struct AuditLog {
    connection: Mutex<Connection>,
    redactor: Redactor,
}

impl std::fmt::Debug for AuditLog {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("AuditLog").finish_non_exhaustive()
    }
}

impl AuditLog {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AuditError> {
        let connection = Connection::open(path)?;
        initialize(&connection)?;
        Ok(Self {
            connection: Mutex::new(connection),
            redactor: Redactor::default(),
        })
    }

    pub fn open_in_memory() -> Result<Self, AuditError> {
        let connection = Connection::open_in_memory()?;
        initialize(&connection)?;
        Ok(Self {
            connection: Mutex::new(connection),
            redactor: Redactor::default(),
        })
    }

    pub fn with_redactor(path: impl AsRef<Path>, redactor: Redactor) -> Result<Self, AuditError> {
        let connection = Connection::open(path)?;
        initialize(&connection)?;
        Ok(Self {
            connection: Mutex::new(connection),
            redactor,
        })
    }

    pub fn schema_version(&self) -> Result<i64, AuditError> {
        let connection = self.lock()?;
        let value: String = connection.query_row(
            "SELECT value FROM audit_meta WHERE key = 'schema_version'",
            [],
            |row| row.get(0),
        )?;
        Ok(value.parse().unwrap_or_default())
    }

    pub fn append<T: Serialize>(
        &self,
        event_type: impl AsRef<str>,
        payload: &T,
    ) -> Result<AuditRecord, AuditError> {
        let payload = self.redactor.redact_serializable(payload)?;
        self.append_value_at(event_type.as_ref(), payload, now_ms())
    }

    pub fn append_value(
        &self,
        event_type: impl AsRef<str>,
        payload: Value,
    ) -> Result<AuditRecord, AuditError> {
        self.append_value_at(
            event_type.as_ref(),
            self.redactor.redact(&payload),
            now_ms(),
        )
    }

    /// Append clipboard metadata without ever persisting clipboard text or bytes.
    /// Fields carrying the raw value are replaced before the row reaches SQLite.
    pub fn append_clipboard(&self, metadata: &Value) -> Result<AuditRecord, AuditError> {
        self.append_value_at(
            "clipboard.metadata",
            redact_clipboard_metadata(metadata),
            now_ms(),
        )
    }

    /// Rotate before appending when the current segment has reached its limit.
    pub fn append_with_rotation<T: Serialize>(
        &self,
        max_entries: usize,
        event_type: impl AsRef<str>,
        payload: &T,
    ) -> Result<AuditRecord, AuditError> {
        self.rotate_if_needed(max_entries)?;
        self.append(event_type, payload)
    }

    pub fn append_at<T: Serialize>(
        &self,
        event_type: impl AsRef<str>,
        payload: &T,
        timestamp_ms: i64,
    ) -> Result<AuditRecord, AuditError> {
        let payload = self.redactor.redact_serializable(payload)?;
        self.append_value_at(event_type.as_ref(), payload, timestamp_ms)
    }

    fn append_value_at(
        &self,
        event_type: &str,
        payload: Value,
        timestamp_ms: i64,
    ) -> Result<AuditRecord, AuditError> {
        let connection = self.lock()?;
        let transaction = connection.unchecked_transaction()?;
        let segment: i64 = transaction.query_row(
            "SELECT CAST(value AS INTEGER) FROM audit_meta WHERE key = 'current_segment'",
            [],
            |row| row.get(0),
        )?;
        let prev_hash: String = transaction
            .query_row(
                "SELECT entry_hash FROM audit_entries ORDER BY id DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or_else(|| ZERO_HASH.to_owned());
        let event_type = sanitize_event_type(event_type);
        let payload_json = canonical_json(&payload)?;
        let entry_hash = hash_entry(
            &prev_hash,
            segment,
            timestamp_ms,
            &event_type,
            &payload_json,
        );
        transaction.execute(
            "INSERT INTO audit_entries(segment, timestamp_ms, event_type, payload, prev_hash, entry_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![segment, timestamp_ms, event_type, payload_json, prev_hash, entry_hash],
        )?;
        let id = transaction.last_insert_rowid();
        transaction.commit()?;
        Ok(AuditRecord {
            id,
            segment,
            timestamp_ms,
            event_type,
            payload,
            prev_hash,
            entry_hash,
        })
    }

    /// Rotate to a new segment. Existing entries remain immutable.
    pub fn rotate_segment(&self) -> Result<i64, AuditError> {
        let connection = self.lock()?;
        let transaction = connection.unchecked_transaction()?;
        let current: i64 = transaction.query_row(
            "SELECT CAST(value AS INTEGER) FROM audit_meta WHERE key = 'current_segment'",
            [],
            |row| row.get(0),
        )?;
        let next = current
            .checked_add(1)
            .ok_or(AuditError::InvalidSegmentSize(0))?;
        transaction.execute(
            "UPDATE audit_meta SET value = ?1 WHERE key = 'current_segment'",
            params![next.to_string()],
        )?;
        transaction.commit()?;
        Ok(next)
    }

    /// Rotate before appending when the current segment has reached `max_entries`.
    pub fn rotate_if_needed(&self, max_entries: usize) -> Result<bool, AuditError> {
        if max_entries == 0 {
            return Err(AuditError::InvalidSegmentSize(max_entries));
        }
        let connection = self.lock()?;
        let current: i64 = connection.query_row(
            "SELECT CAST(value AS INTEGER) FROM audit_meta WHERE key = 'current_segment'",
            [],
            |row| row.get(0),
        )?;
        let count: usize = connection
            .query_row(
                "SELECT COUNT(*) FROM audit_entries WHERE segment = ?1",
                params![current],
                |row| row.get::<_, i64>(0),
            )
            .map(|n| n as usize)?;
        drop(connection);
        if count >= max_entries {
            self.rotate_segment()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub fn current_segment(&self) -> Result<i64, AuditError> {
        let connection = self.lock()?;
        Ok(connection.query_row(
            "SELECT CAST(value AS INTEGER) FROM audit_meta WHERE key = 'current_segment'",
            [],
            |row| row.get(0),
        )?)
    }

    pub fn query(&self, query: &AuditQuery) -> Result<Vec<AuditRecord>, AuditError> {
        let connection = self.lock()?;
        let mut sql = String::from("SELECT id, segment, timestamp_ms, event_type, payload, prev_hash, entry_hash FROM audit_entries WHERE 1=1");
        let mut values: Vec<String> = Vec::new();
        if let Some(event_type) = &query.event_type {
            sql.push_str(" AND event_type = ?");
            values.push(event_type.clone());
        }
        if let Some(segment) = query.segment {
            sql.push_str(" AND segment = ?");
            values.push(segment.to_string());
        }
        if let Some(since) = query.since_ms {
            sql.push_str(" AND timestamp_ms >= ?");
            values.push(since.to_string());
        }
        if let Some(until) = query.until_ms {
            sql.push_str(" AND timestamp_ms <= ?");
            values.push(until.to_string());
        }
        sql.push_str(" ORDER BY id ASC");
        if let Some(limit) = query.limit {
            sql.push_str(" LIMIT ?");
            values.push(limit.to_string());
        }
        let mut statement = connection.prepare(&sql)?;
        let params = rusqlite::params_from_iter(values.iter());
        let rows = statement.query_map(params, |row| {
            let payload: String = row.get(4)?;
            Ok(AuditRecord {
                id: row.get(0)?,
                segment: row.get(1)?,
                timestamp_ms: row.get(2)?,
                event_type: row.get(3)?,
                payload: serde_json::from_str(&payload).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        payload.len(),
                        rusqlite::types::Type::Text,
                        Box::new(error),
                    )
                })?,
                prev_hash: row.get(5)?,
                entry_hash: row.get(6)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn verify_chain(&self) -> Result<(), AuditError> {
        let records = self.query(&AuditQuery::default())?;
        let mut previous = ZERO_HASH.to_owned();
        for record in records {
            if record.prev_hash != previous {
                return Err(AuditError::Integrity {
                    row: record.id,
                    reason: format!("prev_hash {} does not match {}", record.prev_hash, previous),
                });
            }
            let canonical = canonical_json(&record.payload)?;
            let expected = hash_entry(
                &record.prev_hash,
                record.segment,
                record.timestamp_ms,
                &record.event_type,
                &canonical,
            );
            if expected != record.entry_hash {
                return Err(AuditError::Integrity {
                    row: record.id,
                    reason: "entry_hash does not match row contents".to_owned(),
                });
            }
            previous = record.entry_hash;
        }
        Ok(())
    }

    pub fn export_json(&self, query: &AuditQuery) -> Result<String, AuditError> {
        Ok(serde_json::to_string_pretty(&self.query(query)?)?)
    }

    pub fn export_json_lines(&self, query: &AuditQuery) -> Result<String, AuditError> {
        let records = self.query(query)?;
        records
            .iter()
            .map(serde_json::to_string)
            .collect::<Result<Vec<_>, _>>()
            .map(|lines| lines.join("\n"))
            .map_err(AuditError::Serialization)
    }

    pub fn redact<T: Serialize>(&self, value: &T) -> Result<Value, AuditError> {
        Ok(self.redactor.redact_serializable(value)?)
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, AuditError> {
        self.connection.lock().map_err(|_| AuditError::LockPoisoned)
    }
}

fn initialize(connection: &Connection) -> Result<(), AuditError> {
    connection.pragma_update(None, "journal_mode", "WAL")?;
    connection.pragma_update(None, "synchronous", "NORMAL")?;
    connection.pragma_update(None, "cache_size", -8_192_i64)?;
    connection.execute_batch(
        "BEGIN;
         CREATE TABLE IF NOT EXISTS audit_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS audit_entries (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             segment INTEGER NOT NULL,
             timestamp_ms INTEGER NOT NULL,
             event_type TEXT NOT NULL,
             payload TEXT NOT NULL,
             prev_hash TEXT NOT NULL,
             entry_hash TEXT NOT NULL UNIQUE
         );
         CREATE INDEX IF NOT EXISTS idx_audit_entries_type ON audit_entries(event_type);
         CREATE INDEX IF NOT EXISTS idx_audit_entries_segment ON audit_entries(segment, id);
         INSERT OR IGNORE INTO audit_meta(key, value) VALUES ('schema_version', '1');
         INSERT OR IGNORE INTO audit_meta(key, value) VALUES ('current_segment', '0');
         COMMIT;",
    )?;
    let version: i64 = connection.query_row(
        "SELECT CAST(value AS INTEGER) FROM audit_meta WHERE key = 'schema_version'",
        [],
        |row| row.get(0),
    )?;
    if version > SCHEMA_VERSION {
        return Err(AuditError::Integrity {
            row: 0,
            reason: format!("future schema version {version}"),
        });
    }
    Ok(())
}

fn sanitize_event_type(event_type: &str) -> String {
    if Redactor::default().sensitive_value.is_match(event_type) {
        REDACTED.to_owned()
    } else {
        event_type
            .chars()
            .filter(|character| !character.is_control())
            .collect()
    }
}

fn redact_clipboard_metadata(value: &Value) -> Value {
    fn visit(value: &Value, key: Option<&str>) -> Value {
        if key.is_some_and(|name| {
            let name = name.to_ascii_lowercase();
            name.contains("clipboard")
                || matches!(
                    name.as_str(),
                    "text" | "content" | "raw" | "value" | "data" | "bytes"
                )
        }) {
            return Value::String(REDACTED.to_owned());
        }
        match value {
            Value::Object(object) => {
                let mut result = Map::with_capacity(object.len());
                for (name, child) in object {
                    result.insert(name.clone(), visit(child, Some(name)));
                }
                Value::Object(result)
            }
            Value::Array(items) => {
                Value::Array(items.iter().map(|item| visit(item, None)).collect())
            }
            _ => value.clone(),
        }
    }
    visit(value, None)
}

fn canonical_json(value: &Value) -> Result<String, serde_json::Error> {
    // serde_json preserves insertion order, so recursively sort object keys for
    // deterministic hashes independent of caller map construction order.
    fn sort(value: &Value) -> Value {
        match value {
            Value::Object(map) => {
                let mut entries: Vec<_> = map.iter().collect();
                entries.sort_by(|left, right| left.0.cmp(right.0));
                let mut sorted = Map::new();
                for (key, child) in entries {
                    sorted.insert(key.clone(), sort(child));
                }
                Value::Object(sorted)
            }
            Value::Array(items) => Value::Array(items.iter().map(sort).collect()),
            _ => value.clone(),
        }
    }
    serde_json::to_string(&sort(value))
}

fn hash_entry(
    prev_hash: &str,
    segment: i64,
    timestamp_ms: i64,
    event_type: &str,
    payload: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"sparkflow.audit.v1\0");
    hasher.update(prev_hash.as_bytes());
    hasher.update(b"\0");
    hasher.update(segment.to_be_bytes());
    hasher.update(timestamp_ms.to_be_bytes());
    hasher.update(event_type.as_bytes());
    hasher.update(b"\0");
    hasher.update(payload.as_bytes());
    format!("{:x}", hasher.finalize())
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64
}

/// Deserialize an exported JSON array back into records.
pub fn import_export<T: DeserializeOwned>(json: &str) -> Result<T, AuditError> {
    Ok(serde_json::from_str(json)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;
    use tempfile::tempdir;

    #[test]
    fn appends_and_verifies_hash_chain() {
        let log = AuditLog::open_in_memory().unwrap();
        let first = log
            .append_at("workflow.started", &serde_json::json!({"name": "demo"}), 10)
            .unwrap();
        let second = log
            .append_at("workflow.finished", &serde_json::json!({"ok": true}), 20)
            .unwrap();
        assert_eq!(second.prev_hash, first.entry_hash);
        assert!(log.verify_chain().is_ok());
    }

    #[test]
    fn tampering_is_detected() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("audit.sqlite");
        let log = AuditLog::open(&path).unwrap();
        log.append_at("test", &serde_json::json!({"value": 1}), 1)
            .unwrap();
        drop(log);
        let connection = Connection::open(&path).unwrap();
        connection
            .execute(
                "UPDATE audit_entries SET payload = '{\"value\":2}' WHERE id = 1",
                [],
            )
            .unwrap();
        drop(connection);
        let log = AuditLog::open(&path).unwrap();
        assert!(matches!(
            log.verify_chain(),
            Err(AuditError::Integrity { .. })
        ));
    }

    #[test]
    fn redacts_secret_keys_and_api_key_values() {
        let log = AuditLog::open_in_memory().unwrap();
        let record = log
            .append_value(
                "clipboard.copy",
                serde_json::json!({
                    "password": "hunter2",
                    "nested": {"api_key": "sk-12345678901234567890"},
                    "message": "safe",
                }),
            )
            .unwrap();
        assert_eq!(record.payload["password"], REDACTED);
        assert_eq!(record.payload["nested"]["api_key"], REDACTED);
        assert_eq!(record.payload["message"], "safe");
        assert!(!log
            .export_json(&AuditQuery::default())
            .unwrap()
            .contains("hunter2"));
    }

    #[test]
    fn clipboard_append_never_persists_raw_content() {
        let log = AuditLog::open_in_memory().unwrap();
        let record = log
            .append_clipboard(&serde_json::json!({
                "source_app": "Notes",
                "mime_type": "text/plain",
                "text": "private clipboard text",
                "byte_length": 22,
            }))
            .unwrap();
        assert_eq!(record.payload["text"], REDACTED);
        assert_eq!(record.payload["source_app"], "Notes");
        assert!(!log
            .export_json(&AuditQuery::default())
            .unwrap()
            .contains("private clipboard text"));
    }

    #[test]
    fn rotation_and_structured_query_work() {
        let log = AuditLog::open_in_memory().unwrap();
        log.append_at("a", &serde_json::json!({}), 1).unwrap();
        assert_eq!(log.rotate_segment().unwrap(), 1);
        log.append_at("b", &serde_json::json!({}), 2).unwrap();
        let rows = log
            .query(&AuditQuery {
                segment: Some(1),
                ..AuditQuery::default()
            })
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].event_type, "b");
        assert!(log.verify_chain().is_ok());
    }

    #[test]
    fn idempotent_open_keeps_schema() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("audit.sqlite");
        let log = AuditLog::open(&path).unwrap();
        assert_eq!(log.schema_version().unwrap(), SCHEMA_VERSION);
        drop(log);
        let log = AuditLog::open(&path).unwrap();
        assert_eq!(log.schema_version().unwrap(), SCHEMA_VERSION);
    }
}
