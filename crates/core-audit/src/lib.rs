//! Append-only, tamper-evident audit storage.
//!
//! Every row is part of a SHA-256 chain. The row id is included in the hash,
//! ids must remain contiguous, and a protected `(last_id, head_hash)` anchor is
//! updated in the same SQLite transaction as each append. Deployments can plug
//! a Keychain/DPAPI-backed [`SealHook`] into the anchor for external sealing.

use hmac::{Hmac, Mac};
use regex::Regex;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

const SCHEMA_VERSION: i64 = 2;
const ZERO_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const REDACTED: &str = "[REDACTED]";
const META_SCHEMA_VERSION: &str = "schema_version";
const META_CURRENT_SEGMENT: &str = "current_segment";
const META_ANCHOR_LAST_ID: &str = "anchor_last_id";
const META_ANCHOR_HEAD_HASH: &str = "anchor_head_hash";
const META_ANCHOR_SEAL: &str = "anchor_seal";

#[derive(Debug, Error)]
pub enum AuditError {
    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("audit chain integrity failure at row {row}: {reason}")]
    Integrity { row: i64, reason: String },
    #[error("audit anchor is invalid: {0}")]
    AnchorMismatch(String),
    #[error("audit anchor seal rejected: {0}")]
    SealRejected(String),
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

/// A sealing extension point for platform-backed metadata protection.
///
/// Production adapters can use a Keychain or DPAPI HMAC key. The seal is kept
/// in SQLite for portability, while [`SealHook::verify`] makes changing both
/// the anchor and the rows fail closed without the external key.
pub trait SealHook: Send + Sync {
    fn seal(&self, last_id: i64, head_hash: &str) -> Result<Vec<u8>, String>;
    fn verify(&self, last_id: i64, head_hash: &str, seal: &[u8]) -> Result<(), String>;
}

#[derive(Debug, Default)]
pub struct NoopSealHook;

impl SealHook for NoopSealHook {
    fn seal(&self, _last_id: i64, _head_hash: &str) -> Result<Vec<u8>, String> {
        Ok(Vec::new())
    }

    fn verify(&self, _last_id: i64, _head_hash: &str, seal: &[u8]) -> Result<(), String> {
        if seal.is_empty() {
            Ok(())
        } else {
            Err("non-empty seal requires a configured SealHook".to_owned())
        }
    }
}

/// HMAC-SHA256 implementation suitable for a key supplied by Keychain/DPAPI.
#[derive(Clone)]
pub struct HmacSealHook {
    key: Vec<u8>,
}

impl HmacSealHook {
    pub fn new(key: impl AsRef<[u8]>) -> Result<Self, String> {
        if key.as_ref().is_empty() {
            return Err("seal key must not be empty".to_owned());
        }
        Ok(Self {
            key: key.as_ref().to_vec(),
        })
    }

    fn message(last_id: i64, head_hash: &str) -> Vec<u8> {
        let mut message = b"sparkflow.audit.anchor.v1\0".to_vec();
        message.extend_from_slice(&last_id.to_be_bytes());
        message.extend_from_slice(head_hash.as_bytes());
        message
    }
}

impl std::fmt::Debug for HmacSealHook {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HmacSealHook")
            .field("key", &"[REDACTED]")
            .finish()
    }
}

impl SealHook for HmacSealHook {
    fn seal(&self, last_id: i64, head_hash: &str) -> Result<Vec<u8>, String> {
        let mut mac = HmacSha256::new_from_slice(&self.key).map_err(|error| error.to_string())?;
        mac.update(&Self::message(last_id, head_hash));
        Ok(mac.finalize().into_bytes().to_vec())
    }

    fn verify(&self, last_id: i64, head_hash: &str, seal: &[u8]) -> Result<(), String> {
        let mut mac = HmacSha256::new_from_slice(&self.key).map_err(|error| error.to_string())?;
        mac.update(&Self::message(last_id, head_hash));
        mac.verify_slice(seal)
            .map_err(|_| "anchor HMAC mismatch".to_owned())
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
            // Deliberately use whole-key matching. In particular `token_count`
            // is telemetry, not a credential and must remain numeric.
            sensitive_key: Regex::new(r"(?i)^(?:(?:[a-z0-9]+[_-])*(?:password|passwd|passphrase|secret|api[_-]?key|authorization|cookie|private[_-]?key|recovery[_-]?key|credential|mnemonic)(?:[_-][a-z0-9]+)*|clipboard(?:[_-]?(?:text|content|raw))?|token|(?:access|auth|bearer|refresh|session)[_-]?token)$").expect("static sensitive key regex"),
            // These patterns match only the secret substring, preserving safe
            // surrounding text in log messages and command lines.
            sensitive_value: Regex::new(r"(?ix)(?:sk-(?:proj|ant)?-[a-z0-9_-]{8,}|sk_live_[a-z0-9_-]{8,}|github_pat_[a-z0-9_-]{20,}|gh[pousr]_[a-z0-9_-]{20,}|xox[baprs]-[a-z0-9-]{10,}|AIza[0-9a-z_-]{20,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|eyJ[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}|(?:Bearer|Basic)\s+[a-z0-9._~+/=-]{12,}|https?://[^\s/@:]+:[^\s/@]+@|--api-key(?:=|\s+)[^\s]+|-----BEGIN(?: [A-Z]+)? PRIVATE KEY-----)").expect("static sensitive value regex"),
        }
    }
}

impl Redactor {
    pub fn redact(&self, value: &Value) -> Value {
        self.redact_value(value, None, false)
    }

    pub fn redact_serializable<T: Serialize>(&self, value: &T) -> Result<Value, serde_json::Error> {
        Ok(self.redact(&serde_json::to_value(value)?))
    }

    /// Overlay clipboard policy on normal secret redaction. Raw clipboard
    /// fields are always replaced, even when a caller used a non-sensitive key.
    pub fn redact_clipboard(&self, value: &Value) -> Value {
        self.redact_value(value, None, true)
    }

    pub fn redact_clipboard_serializable<T: Serialize>(
        &self,
        value: &T,
    ) -> Result<Value, serde_json::Error> {
        Ok(self.redact_clipboard(&serde_json::to_value(value)?))
    }

    fn redact_value(&self, value: &Value, key: Option<&str>, clipboard_overlay: bool) -> Value {
        if key.is_some_and(|name| self.sensitive_key.is_match(name))
            || (clipboard_overlay && key.is_some_and(is_clipboard_raw_key))
        {
            return Value::String(REDACTED.to_owned());
        }
        match value {
            Value::Object(object) => {
                let mut result = Map::with_capacity(object.len());
                for (name, child) in object {
                    result.insert(
                        name.clone(),
                        self.redact_value(child, Some(name), clipboard_overlay),
                    );
                }
                Value::Object(result)
            }
            Value::Array(items) => Value::Array(
                items
                    .iter()
                    .map(|item| self.redact_value(item, None, clipboard_overlay))
                    .collect(),
            ),
            Value::String(text) => Value::String(self.redact_text(text)),
            _ => value.clone(),
        }
    }

    fn redact_text(&self, text: &str) -> String {
        self.sensitive_value
            .replace_all(text, REDACTED)
            .into_owned()
    }
}

fn is_clipboard_raw_key(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.contains("clipboard")
        || matches!(
            name.as_str(),
            "text" | "content" | "raw" | "value" | "data" | "bytes"
        )
}

#[derive(Debug, Clone)]
struct Anchor {
    last_id: i64,
    head_hash: String,
    seal: Vec<u8>,
}

/// Thread-safe audit log backed by one SQLite connection.
pub struct AuditLog {
    connection: Mutex<Connection>,
    redactor: Redactor,
    seal_hook: Arc<dyn SealHook>,
}

impl std::fmt::Debug for AuditLog {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("AuditLog").finish_non_exhaustive()
    }
}

impl AuditLog {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AuditError> {
        Self::open_with(path, Arc::new(NoopSealHook))
    }

    pub fn open_in_memory() -> Result<Self, AuditError> {
        Self::open_with(":memory:", Arc::new(NoopSealHook))
    }

    pub fn with_redactor(path: impl AsRef<Path>, redactor: Redactor) -> Result<Self, AuditError> {
        Self::open_with_redactor(path, redactor, Arc::new(NoopSealHook))
    }

    pub fn with_seal_hook(
        path: impl AsRef<Path>,
        seal_hook: Arc<dyn SealHook>,
    ) -> Result<Self, AuditError> {
        Self::open_with_redactor(path, Redactor::default(), seal_hook)
    }

    pub fn with_hmac_seal(
        path: impl AsRef<Path>,
        key: impl AsRef<[u8]>,
    ) -> Result<Self, AuditError> {
        let hook = HmacSealHook::new(key).map_err(AuditError::SealRejected)?;
        Self::with_seal_hook(path, Arc::new(hook))
    }

    fn open_with(path: impl AsRef<Path>, seal_hook: Arc<dyn SealHook>) -> Result<Self, AuditError> {
        Self::open_with_redactor(path, Redactor::default(), seal_hook)
    }

    fn open_with_redactor(
        path: impl AsRef<Path>,
        redactor: Redactor,
        seal_hook: Arc<dyn SealHook>,
    ) -> Result<Self, AuditError> {
        let connection = if path.as_ref() == Path::new(":memory:") {
            Connection::open_in_memory()?
        } else {
            Connection::open(path)?
        };
        initialize(&connection, seal_hook.as_ref())?;
        Ok(Self {
            connection: Mutex::new(connection),
            redactor,
            seal_hook,
        })
    }

    pub fn schema_version(&self) -> Result<i64, AuditError> {
        let connection = self.lock()?;
        let value: String = connection.query_row(
            "SELECT value FROM audit_meta WHERE key = ?1",
            params![META_SCHEMA_VERSION],
            |row| row.get(0),
        )?;
        Ok(value.parse().unwrap_or_default())
    }

    pub fn append<T: Serialize>(
        &self,
        event_type: impl AsRef<str>,
        payload: &T,
    ) -> Result<AuditRecord, AuditError> {
        self.append_value_at(
            event_type.as_ref(),
            self.redactor.redact_serializable(payload)?,
            now_ms(),
            None,
        )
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
            None,
        )
    }

    pub fn append_clipboard(&self, metadata: &Value) -> Result<AuditRecord, AuditError> {
        self.append_value_at(
            "clipboard.metadata",
            self.redactor.redact_clipboard(metadata),
            now_ms(),
            None,
        )
    }

    pub fn append_with_rotation<T: Serialize>(
        &self,
        max_entries: usize,
        event_type: impl AsRef<str>,
        payload: &T,
    ) -> Result<AuditRecord, AuditError> {
        if max_entries == 0 {
            return Err(AuditError::InvalidSegmentSize(max_entries));
        }
        self.append_value_at(
            event_type.as_ref(),
            self.redactor.redact_serializable(payload)?,
            now_ms(),
            Some(max_entries),
        )
    }

    pub fn append_at<T: Serialize>(
        &self,
        event_type: impl AsRef<str>,
        payload: &T,
        timestamp_ms: i64,
    ) -> Result<AuditRecord, AuditError> {
        self.append_value_at(
            event_type.as_ref(),
            self.redactor.redact_serializable(payload)?,
            timestamp_ms,
            None,
        )
    }

    fn append_value_at(
        &self,
        event_type: &str,
        payload: Value,
        timestamp_ms: i64,
        max_entries: Option<usize>,
    ) -> Result<AuditRecord, AuditError> {
        let connection = self.lock()?;
        let transaction = connection.unchecked_transaction()?;
        let mut anchor = read_anchor(&transaction)?;
        verify_anchor(&transaction, &anchor, self.seal_hook.as_ref())?;
        let mut segment = read_current_segment(&transaction)?;
        if let Some(max_entries) = max_entries {
            let count = count_segment(&transaction, segment)?;
            if count >= max_entries {
                segment = segment
                    .checked_add(1)
                    .ok_or(AuditError::InvalidSegmentSize(max_entries))?;
                transaction.execute(
                    "UPDATE audit_meta SET value = ?1 WHERE key = ?2",
                    params![segment.to_string(), META_CURRENT_SEGMENT],
                )?;
            }
        }
        let id: i64 = transaction.query_row(
            "SELECT COALESCE(MAX(id), 0) + 1 FROM audit_entries",
            [],
            |row| row.get(0),
        )?;
        let prev_hash = if anchor.last_id == 0 {
            ZERO_HASH.to_owned()
        } else {
            anchor.head_hash.clone()
        };
        let event_type = sanitize_event_type(event_type);
        let payload = if event_type.to_ascii_lowercase().contains("clipboard") {
            self.redactor.redact_clipboard(&payload)
        } else {
            self.redactor.redact(&payload)
        };
        let payload_json = canonical_json(&payload)?;
        let entry_hash = hash_entry(
            id,
            &prev_hash,
            segment,
            timestamp_ms,
            &event_type,
            &payload_json,
        );
        transaction.execute("INSERT INTO audit_entries(id, segment, timestamp_ms, event_type, payload, prev_hash, entry_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)", params![id, segment, timestamp_ms, event_type, payload_json, prev_hash, entry_hash])?;
        anchor.last_id = id;
        anchor.head_hash = entry_hash.clone();
        anchor.seal = self
            .seal_hook
            .seal(id, &entry_hash)
            .map_err(AuditError::SealRejected)?;
        write_anchor(&transaction, &anchor)?;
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

    pub fn rotate_segment(&self) -> Result<i64, AuditError> {
        let connection = self.lock()?;
        let transaction = connection.unchecked_transaction()?;
        let anchor = read_anchor(&transaction)?;
        verify_anchor(&transaction, &anchor, self.seal_hook.as_ref())?;
        let current = read_current_segment(&transaction)?;
        let next = current
            .checked_add(1)
            .ok_or(AuditError::InvalidSegmentSize(0))?;
        transaction.execute(
            "UPDATE audit_meta SET value = ?1 WHERE key = ?2",
            params![next.to_string(), META_CURRENT_SEGMENT],
        )?;
        transaction.commit()?;
        Ok(next)
    }

    pub fn rotate_if_needed(&self, max_entries: usize) -> Result<bool, AuditError> {
        if max_entries == 0 {
            return Err(AuditError::InvalidSegmentSize(max_entries));
        }
        let connection = self.lock()?;
        let transaction = connection.unchecked_transaction()?;
        let anchor = read_anchor(&transaction)?;
        verify_anchor(&transaction, &anchor, self.seal_hook.as_ref())?;
        let current = read_current_segment(&transaction)?;
        let count = count_segment(&transaction, current)?;
        if count < max_entries {
            transaction.commit()?;
            return Ok(false);
        }
        let next = current
            .checked_add(1)
            .ok_or(AuditError::InvalidSegmentSize(max_entries))?;
        transaction.execute(
            "UPDATE audit_meta SET value = ?1 WHERE key = ?2",
            params![next.to_string(), META_CURRENT_SEGMENT],
        )?;
        transaction.commit()?;
        Ok(true)
    }

    pub fn current_segment(&self) -> Result<i64, AuditError> {
        let connection = self.lock()?;
        Ok(connection.query_row(
            "SELECT CAST(value AS INTEGER) FROM audit_meta WHERE key = ?1",
            params![META_CURRENT_SEGMENT],
            |row| row.get(0),
        )?)
    }

    pub fn query(&self, query: &AuditQuery) -> Result<Vec<AuditRecord>, AuditError> {
        let connection = self.lock()?;
        let mut sql = String::from(
            "SELECT id, segment, timestamp_ms, event_type, payload, prev_hash, entry_hash FROM audit_entries WHERE 1=1",
        );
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
        let rows = statement.query_map(rusqlite::params_from_iter(values.iter()), |row| {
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
        let connection = self.lock()?;
        let transaction = connection.unchecked_transaction()?;
        let anchor = read_anchor(&transaction)?;
        verify_anchor(&transaction, &anchor, self.seal_hook.as_ref())?;
        let mut statement = transaction.prepare("SELECT id, segment, timestamp_ms, event_type, payload, prev_hash, entry_hash FROM audit_entries ORDER BY id ASC")?;
        let mut rows = statement.query([])?;
        let mut expected_id = 1_i64;
        let mut previous = ZERO_HASH.to_owned();
        let mut last_id = 0_i64;
        let mut last_hash = ZERO_HASH.to_owned();
        while let Some(row) = rows.next()? {
            let id: i64 = row.get(0)?;
            if id != expected_id {
                return Err(AuditError::Integrity {
                    row: id,
                    reason: format!("non-contiguous id, expected {expected_id}"),
                });
            }
            let segment: i64 = row.get(1)?;
            let timestamp_ms: i64 = row.get(2)?;
            let event_type: String = row.get(3)?;
            let payload_json: String = row.get(4)?;
            let payload: Value = serde_json::from_str(&payload_json)?;
            let prev_hash: String = row.get(5)?;
            let entry_hash: String = row.get(6)?;
            if prev_hash != previous {
                return Err(AuditError::Integrity {
                    row: id,
                    reason: "prev_hash does not match previous entry".to_owned(),
                });
            }
            let expected = hash_entry(
                id,
                &prev_hash,
                segment,
                timestamp_ms,
                &event_type,
                &canonical_json(&payload)?,
            );
            if expected != entry_hash {
                return Err(AuditError::Integrity {
                    row: id,
                    reason: "entry_hash does not match row contents".to_owned(),
                });
            }
            previous = entry_hash.clone();
            last_id = id;
            last_hash = entry_hash;
            expected_id += 1;
        }
        if anchor.last_id != last_id || anchor.head_hash != last_hash {
            return Err(AuditError::AnchorMismatch(
                "anchor does not match verified chain head".to_owned(),
            ));
        }
        drop(rows);
        drop(statement);
        transaction.commit()?;
        Ok(())
    }

    pub fn export_json(&self, query: &AuditQuery) -> Result<String, AuditError> {
        Ok(serde_json::to_string_pretty(&self.query(query)?)?)
    }

    pub fn export_json_lines(&self, query: &AuditQuery) -> Result<String, AuditError> {
        Ok(self
            .query(query)?
            .iter()
            .map(serde_json::to_string)
            .collect::<Result<Vec<_>, _>>()?
            .join("\n"))
    }

    pub fn redact<T: Serialize>(&self, value: &T) -> Result<Value, AuditError> {
        Ok(self.redactor.redact_serializable(value)?)
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, AuditError> {
        self.connection.lock().map_err(|_| AuditError::LockPoisoned)
    }
}

fn initialize(connection: &Connection, seal_hook: &dyn SealHook) -> Result<(), AuditError> {
    let user_version: i64 =
        connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if user_version > SCHEMA_VERSION {
        return Err(AuditError::Integrity {
            row: 0,
            reason: format!("future SQLite user_version {user_version}"),
        });
    }
    connection.pragma_update(None, "journal_mode", "WAL")?;
    connection.pragma_update(None, "synchronous", "NORMAL")?;
    connection.pragma_update(None, "cache_size", -512_i64)?;
    connection.execute_batch("BEGIN;
        CREATE TABLE IF NOT EXISTS audit_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS audit_entries (id INTEGER PRIMARY KEY AUTOINCREMENT, segment INTEGER NOT NULL, timestamp_ms INTEGER NOT NULL, event_type TEXT NOT NULL, payload TEXT NOT NULL, prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL UNIQUE);
        CREATE INDEX IF NOT EXISTS idx_audit_entries_type ON audit_entries(event_type);
        CREATE INDEX IF NOT EXISTS idx_audit_entries_segment ON audit_entries(segment, id);
        INSERT OR IGNORE INTO audit_meta(key, value) VALUES ('schema_version', '1');
        INSERT OR IGNORE INTO audit_meta(key, value) VALUES ('current_segment', '0');
        COMMIT;")?;
    let version: i64 = connection.query_row(
        "SELECT CAST(value AS INTEGER) FROM audit_meta WHERE key = ?1",
        params![META_SCHEMA_VERSION],
        |row| row.get(0),
    )?;
    if version > SCHEMA_VERSION {
        return Err(AuditError::Integrity {
            row: 0,
            reason: format!("future schema version {version}"),
        });
    }
    if version < SCHEMA_VERSION {
        migrate_to_v2(connection, seal_hook)?;
    } else {
        // A v2 database must retain its anchor. Never silently recreate it.
        let anchor_exists: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM audit_meta WHERE key = ?1)",
            params![META_ANCHOR_LAST_ID],
            |row| row.get(0),
        )?;
        if !anchor_exists {
            return Err(AuditError::AnchorMismatch(
                "missing anchor metadata".to_owned(),
            ));
        }
        let transaction = connection.unchecked_transaction()?;
        // Keep open side-effect free. `append` and `verify_chain` perform the
        // fail-closed anchor and SealHook check immediately before use.
        let _ = read_anchor(&transaction)?;
        transaction.commit()?;
    }
    // Keep SQLite's native schema marker in lockstep with audit_meta. The
    // audit crate owns both markers so DatabaseSet and AuditLog agree on the
    // same format before either starts writing rows.
    connection.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    Ok(())
}

fn migrate_to_v2(connection: &Connection, seal_hook: &dyn SealHook) -> Result<(), AuditError> {
    let transaction = connection.unchecked_transaction()?;
    let mut statement = transaction.prepare(
        "SELECT id, segment, timestamp_ms, event_type, payload FROM audit_entries ORDER BY id ASC",
    )?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(statement);
    let mut previous = ZERO_HASH.to_owned();
    let redactor = Redactor::default();
    for (id, segment, timestamp_ms, event_type, payload_json) in rows {
        let payload: Value = redactor.redact(&serde_json::from_str(&payload_json)?);
        let canonical = canonical_json(&payload)?;
        let hash = hash_entry(
            id,
            &previous,
            segment,
            timestamp_ms,
            &event_type,
            &canonical,
        );
        transaction.execute(
            "UPDATE audit_entries SET payload = ?1, prev_hash = ?2, entry_hash = ?3 WHERE id = ?4",
            params![canonical, previous, hash, id],
        )?;
        previous = hash;
    }
    let last_id: i64 = transaction.query_row(
        "SELECT COALESCE(MAX(id), 0) FROM audit_entries",
        [],
        |row| row.get(0),
    )?;
    let seal = seal_hook
        .seal(last_id, &previous)
        .map_err(AuditError::SealRejected)?;
    transaction.execute(
        "INSERT OR REPLACE INTO audit_meta(key, value) VALUES (?1, ?2)",
        params![META_ANCHOR_LAST_ID, last_id.to_string()],
    )?;
    transaction.execute(
        "INSERT OR REPLACE INTO audit_meta(key, value) VALUES (?1, ?2)",
        params![META_ANCHOR_HEAD_HASH, previous],
    )?;
    transaction.execute(
        "INSERT OR REPLACE INTO audit_meta(key, value) VALUES (?1, ?2)",
        params![META_ANCHOR_SEAL, to_hex(&seal)],
    )?;
    transaction.execute(
        "UPDATE audit_meta SET value = ?1 WHERE key = ?2",
        params![SCHEMA_VERSION.to_string(), META_SCHEMA_VERSION],
    )?;
    transaction.commit()?;
    Ok(())
}

fn read_anchor(transaction: &Transaction<'_>) -> Result<Anchor, AuditError> {
    let last_id: i64 = transaction
        .query_row(
            "SELECT CAST(value AS INTEGER) FROM audit_meta WHERE key = ?1",
            params![META_ANCHOR_LAST_ID],
            |row| row.get(0),
        )
        .map_err(|_| AuditError::AnchorMismatch("missing anchor_last_id".to_owned()))?;
    let head_hash: String = transaction
        .query_row(
            "SELECT value FROM audit_meta WHERE key = ?1",
            params![META_ANCHOR_HEAD_HASH],
            |row| row.get(0),
        )
        .map_err(|_| AuditError::AnchorMismatch("missing anchor_head_hash".to_owned()))?;
    let seal_hex: String = transaction
        .query_row(
            "SELECT value FROM audit_meta WHERE key = ?1",
            params![META_ANCHOR_SEAL],
            |row| row.get(0),
        )
        .map_err(|_| AuditError::AnchorMismatch("missing anchor_seal".to_owned()))?;
    let seal = from_hex(&seal_hex)
        .ok_or_else(|| AuditError::AnchorMismatch("invalid anchor seal encoding".to_owned()))?;
    Ok(Anchor {
        last_id,
        head_hash,
        seal,
    })
}

fn write_anchor(transaction: &Transaction<'_>, anchor: &Anchor) -> Result<(), AuditError> {
    transaction.execute(
        "UPDATE audit_meta SET value = ?1 WHERE key = ?2",
        params![anchor.last_id.to_string(), META_ANCHOR_LAST_ID],
    )?;
    transaction.execute(
        "UPDATE audit_meta SET value = ?1 WHERE key = ?2",
        params![anchor.head_hash, META_ANCHOR_HEAD_HASH],
    )?;
    transaction.execute(
        "UPDATE audit_meta SET value = ?1 WHERE key = ?2",
        params![to_hex(&anchor.seal), META_ANCHOR_SEAL],
    )?;
    Ok(())
}

fn verify_anchor(
    transaction: &Transaction<'_>,
    anchor: &Anchor,
    seal_hook: &dyn SealHook,
) -> Result<(), AuditError> {
    seal_hook
        .verify(anchor.last_id, &anchor.head_hash, &anchor.seal)
        .map_err(AuditError::SealRejected)?;
    let (row_count, max_id): (i64, i64) = transaction.query_row(
        "SELECT COUNT(*), COALESCE(MAX(id), 0) FROM audit_entries",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if row_count != anchor.last_id || max_id != anchor.last_id {
        return Err(AuditError::AnchorMismatch(
            "anchor does not match contiguous row ids".to_owned(),
        ));
    }
    let tail: Option<(i64, String)> = transaction
        .query_row(
            "SELECT id, entry_hash FROM audit_entries ORDER BY id DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    match (anchor.last_id, &anchor.head_hash, tail) {
        (0, hash, None) if hash == ZERO_HASH => Ok(()),
        (last_id, hash, Some((tail_id, tail_hash))) if last_id == tail_id && hash == &tail_hash => {
            Ok(())
        }
        _ => Err(AuditError::AnchorMismatch(
            "anchor does not match table tail".to_owned(),
        )),
    }
}

fn read_current_segment(transaction: &Transaction<'_>) -> Result<i64, AuditError> {
    Ok(transaction.query_row(
        "SELECT CAST(value AS INTEGER) FROM audit_meta WHERE key = ?1",
        params![META_CURRENT_SEGMENT],
        |row| row.get(0),
    )?)
}

fn count_segment(transaction: &Transaction<'_>, segment: i64) -> Result<usize, AuditError> {
    Ok(transaction.query_row(
        "SELECT COUNT(*) FROM audit_entries WHERE segment = ?1",
        params![segment],
        |row| row.get::<_, i64>(0),
    )? as usize)
}

fn sanitize_event_type(event_type: &str) -> String {
    let redactor = Redactor::default();
    let value = redactor.redact_text(event_type);
    value
        .chars()
        .filter(|character| !character.is_control())
        .collect()
}

fn canonical_json(value: &Value) -> Result<String, serde_json::Error> {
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
    id: i64,
    prev_hash: &str,
    segment: i64,
    timestamp_ms: i64,
    event_type: &str,
    payload: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"sparkflow.audit.v2\0");
    hasher.update(id.to_be_bytes());
    hasher.update(prev_hash.as_bytes());
    hasher.update(b"\0");
    hasher.update(segment.to_be_bytes());
    hasher.update(timestamp_ms.to_be_bytes());
    hasher.update(event_type.as_bytes());
    hasher.update(b"\0");
    hasher.update(payload.as_bytes());
    format!("{:x}", hasher.finalize())
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn from_hex(value: &str) -> Option<Vec<u8>> {
    if !value.len().is_multiple_of(2) {
        return None;
    }
    (0..value.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&value[index..index + 2], 16).ok())
        .collect()
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64
}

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
        assert_eq!(second.id, first.id + 1);
        assert_eq!(second.prev_hash, first.entry_hash);
        assert!(log.verify_chain().is_ok());
    }

    #[test]
    fn tampering_tail_deletion_is_detected_and_append_is_blocked() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("audit.sqlite");
        let log = AuditLog::open(&path).unwrap();
        log.append_at("test", &serde_json::json!({"value": 1}), 1)
            .unwrap();
        drop(log);
        let connection = Connection::open(&path).unwrap();
        connection
            .execute("DELETE FROM audit_entries WHERE id = 1", [])
            .unwrap();
        drop(connection);
        let log = AuditLog::open(&path).unwrap();
        assert!(matches!(
            log.verify_chain(),
            Err(AuditError::AnchorMismatch(_))
        ));
        assert!(matches!(
            log.append_at("blocked", &serde_json::json!({}), 2),
            Err(AuditError::AnchorMismatch(_))
        ));
    }

    #[test]
    fn non_contiguous_ids_are_detected() {
        let log = AuditLog::open_in_memory().unwrap();
        log.append_at("a", &serde_json::json!({}), 1).unwrap();
        log.append_at("b", &serde_json::json!({}), 2).unwrap();
        let connection = log.connection.lock().unwrap();
        connection
            .execute("UPDATE audit_entries SET id = 9 WHERE id = 2", [])
            .unwrap();
        drop(connection);
        assert!(matches!(
            log.verify_chain(),
            Err(AuditError::Integrity { .. }) | Err(AuditError::AnchorMismatch(_))
        ));
    }

    #[test]
    fn middle_deletion_blocks_append_even_when_tail_is_present() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("audit.sqlite");
        let log = AuditLog::open(&path).unwrap();
        log.append_at("a", &serde_json::json!({}), 1).unwrap();
        log.append_at("b", &serde_json::json!({}), 2).unwrap();
        drop(log);
        let connection = Connection::open(&path).unwrap();
        connection
            .execute("DELETE FROM audit_entries WHERE id = 1", [])
            .unwrap();
        drop(connection);
        let log = AuditLog::open(&path).unwrap();
        assert!(matches!(
            log.append_at("blocked", &serde_json::json!({}), 3),
            Err(AuditError::AnchorMismatch(_))
        ));
    }

    #[test]
    fn redacts_modern_tokens_by_substring_without_token_count() {
        let log = AuditLog::open_in_memory().unwrap();
        let record = log
            .append_value(
                "event",
                serde_json::json!({
                    "message": "prefix sk-proj-abcdEFGH_1234 suffix --api-key=sk_live_abcdefghi Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ== ASIA1234567890ABCDEF https://user:pass@example.test",
                    "token_count": 42,
                    "token": "xoxb-1234567890-secret",
                    "client_secret": "do-not-store",
                    "accessToken": "another-secret",
                    "recovery_key": "do-not-store",
                    "credential": "do-not-store",
                    "mnemonic": "do-not-store",
                }),
            )
            .unwrap();
        assert_eq!(record.payload["token_count"], 42);
        assert_eq!(record.payload["token"], REDACTED);
        assert_eq!(record.payload["client_secret"], REDACTED);
        assert_eq!(record.payload["accessToken"], REDACTED);
        assert_eq!(record.payload["recovery_key"], REDACTED);
        assert_eq!(record.payload["credential"], REDACTED);
        assert_eq!(record.payload["mnemonic"], REDACTED);
        assert!(
            !record.payload["message"]
                .as_str()
                .unwrap()
                .contains("sk-proj")
        );
        assert!(
            record.payload["message"]
                .as_str()
                .unwrap()
                .contains("prefix")
        );
        let message = record.payload["message"].as_str().unwrap();
        assert!(!message.contains("Basic "));
        assert!(!message.contains("ASIA1234"));
        assert!(!message.contains("user:pass@"));
    }

    #[test]
    fn clipboard_overlay_never_persists_raw_content() {
        let log = AuditLog::open_in_memory().unwrap();
        let record = log
            .append_value(
                "clipboard.copy",
                serde_json::json!({"source_app": "Notes", "text": "private", "byte_length": 7}),
            )
            .unwrap();
        assert_eq!(record.payload["text"], REDACTED);
        assert_eq!(record.payload["source_app"], "Notes");
    }

    #[test]
    fn hmac_seal_rejects_default_open_and_accepts_matching_key() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("audit.sqlite");
        let log = AuditLog::with_hmac_seal(&path, b"test-key").unwrap();
        log.append_at("test", &serde_json::json!({}), 1).unwrap();
        drop(log);
        let wrong_hook = AuditLog::open(&path).unwrap();
        assert!(matches!(
            wrong_hook.verify_chain(),
            Err(AuditError::SealRejected(_))
        ));
        let log = AuditLog::with_hmac_seal(&path, b"test-key").unwrap();
        assert!(log.verify_chain().is_ok());
    }

    #[test]
    fn rotation_count_and_insert_share_one_serialized_path() {
        let log = AuditLog::open_in_memory().unwrap();
        log.append_with_rotation(1, "a", &serde_json::json!({}))
            .unwrap();
        let second = log
            .append_with_rotation(1, "b", &serde_json::json!({}))
            .unwrap();
        assert_eq!(second.segment, 1);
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
