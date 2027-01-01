use rusqlite::{
    Connection, Error as SqlError, ToSql,
    types::{ToSqlOutput, Value as SqlValue, ValueRef},
};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Condvar, Mutex, mpsc},
    thread::{self, JoinHandle},
};
use thiserror::Error;

/// DatabaseSet owns persistence format versioning. v1 -> v2 is retained for
/// databases created by the first parallel M0 implementation.
pub const SCHEMA_VERSION: i64 = 2;
// One writer plus two bounded readers per database stays below 8 MiB total.
const CACHE_SIZE_KIB: i64 = 512;
const DEFAULT_WRITE_QUEUE_CAPACITY: usize = 64;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum DatabaseKind {
    Catalog,
    Files,
    Clipboard,
    Audit,
}
impl DatabaseKind {
    pub const ALL: [Self; 4] = [Self::Catalog, Self::Files, Self::Clipboard, Self::Audit];
    pub fn filename(self) -> &'static str {
        match self {
            Self::Catalog => "catalog.sqlite",
            Self::Files => "files.sqlite",
            Self::Clipboard => "clipboard.sqlite",
            Self::Audit => "audit.sqlite",
        }
    }
}
#[derive(Debug, Error)]
pub enum DatabaseError {
    #[error("database I/O: {0}")]
    Sql(#[from] SqlError),
    #[error("database path does not exist: {0}")]
    Missing(PathBuf),
    #[error("future schema version {found} in {kind:?}, supported {supported}")]
    FutureVersion {
        kind: DatabaseKind,
        found: i64,
        supported: i64,
    },
    #[error("write queue capacity must be greater than zero")]
    InvalidQueueCapacity,
    #[error("writer thread is unavailable")]
    WriterUnavailable,
    #[error("writer response channel closed")]
    ResponseClosed,
}

fn configure(conn: &Connection) -> Result<(), SqlError> {
    conn.execute_batch(&format!(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON; PRAGMA cache_size=-{CACHE_SIZE_KIB};"
    ))?;
    Ok(())
}
fn open_read_connection(path: &Path) -> Result<Connection, DatabaseError> {
    let conn = Connection::open(path)?;
    configure(&conn)?;
    // A reader handle is structurally incapable of changing the index.
    conn.execute_batch("PRAGMA query_only=ON;")?;
    Ok(conn)
}
fn schema_sql(kind: DatabaseKind) -> &'static str {
    match kind {
        DatabaseKind::Catalog => {
            "CREATE TABLE IF NOT EXISTS catalog_items (id INTEGER PRIMARY KEY, kind TEXT NOT NULL, label TEXT NOT NULL, payload_ref TEXT, created_at INTEGER NOT NULL); CREATE INDEX IF NOT EXISTS catalog_kind_idx ON catalog_items(kind);"
        }
        DatabaseKind::Files => {
            "CREATE TABLE IF NOT EXISTS files (id INTEGER PRIMARY KEY, path TEXT NOT NULL UNIQUE, name TEXT NOT NULL, extension TEXT, size INTEGER NOT NULL DEFAULT 0, modified_at INTEGER NOT NULL); CREATE VIRTUAL TABLE IF NOT EXISTS file_fts USING fts5(name, path, content='files', content_rowid='id'); CREATE TRIGGER IF NOT EXISTS files_ai AFTER INSERT ON files BEGIN INSERT INTO file_fts(rowid,name,path) VALUES (new.id,new.name,new.path); END; CREATE TRIGGER IF NOT EXISTS files_ad AFTER DELETE ON files BEGIN INSERT INTO file_fts(file_fts,rowid,name,path) VALUES('delete',old.id,old.name,old.path); END; CREATE TRIGGER IF NOT EXISTS files_au AFTER UPDATE ON files BEGIN INSERT INTO file_fts(file_fts,rowid,name,path) VALUES('delete',old.id,old.name,old.path); INSERT INTO file_fts(rowid,name,path) VALUES(new.id,new.name,new.path); END;"
        }
        DatabaseKind::Clipboard => {
            "CREATE TABLE IF NOT EXISTS clipboard_entries (id INTEGER PRIMARY KEY, source_app TEXT NOT NULL, content_type TEXT NOT NULL, blob_ref TEXT, byte_len INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, sensitive INTEGER NOT NULL DEFAULT 0, sync_allowed INTEGER NOT NULL DEFAULT 0, pinned INTEGER NOT NULL DEFAULT 0); CREATE INDEX IF NOT EXISTS clipboard_expiry_idx ON clipboard_entries(expires_at); CREATE TRIGGER IF NOT EXISTS clipboard_sensitive_sync_guard_insert BEFORE INSERT ON clipboard_entries WHEN NEW.sensitive != 0 AND NEW.sync_allowed != 0 BEGIN SELECT RAISE(ABORT, 'sensitive clipboard cannot sync'); END; CREATE TRIGGER IF NOT EXISTS clipboard_sensitive_sync_guard_update BEFORE UPDATE OF sensitive,sync_allowed ON clipboard_entries WHEN NEW.sensitive != 0 AND NEW.sync_allowed != 0 BEGIN SELECT RAISE(ABORT, 'sensitive clipboard cannot sync'); END;"
        }
        // This is the schema owned by core-audit. core-index only makes the
        // audit database available and never adds a second audit table shape.
        DatabaseKind::Audit => {
            "CREATE TABLE IF NOT EXISTS audit_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL); CREATE TABLE IF NOT EXISTS audit_entries (id INTEGER PRIMARY KEY AUTOINCREMENT, segment INTEGER NOT NULL, timestamp_ms INTEGER NOT NULL, event_type TEXT NOT NULL, payload TEXT NOT NULL, prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL UNIQUE); CREATE INDEX IF NOT EXISTS idx_audit_entries_type ON audit_entries(event_type); CREATE INDEX IF NOT EXISTS idx_audit_entries_segment ON audit_entries(segment, id); INSERT OR IGNORE INTO audit_meta(key,value) VALUES ('schema_version','1'); INSERT OR IGNORE INTO audit_meta(key,value) VALUES ('current_segment','0');"
        }
    }
}
fn validate_schema(conn: &Connection, kind: DatabaseKind) -> Result<(), SqlError> {
    let sql = match kind {
        DatabaseKind::Catalog => "SELECT id, kind, label, created_at FROM catalog_items LIMIT 0",
        DatabaseKind::Files => "SELECT id, path, name, modified_at FROM files LIMIT 0",
        DatabaseKind::Clipboard => {
            "SELECT id, source_app, expires_at, sync_allowed FROM clipboard_entries LIMIT 0"
        }
        DatabaseKind::Audit => {
            "SELECT id, segment, timestamp_ms, event_type, payload, prev_hash, entry_hash FROM audit_entries LIMIT 0"
        }
    };
    conn.prepare(sql)?.execute([])?;
    Ok(())
}
fn has_column(conn: &Connection, table: &str, column: &str) -> Result<bool, SqlError> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let names = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(names.iter().any(|name| name == column))
}
fn clipboard_has_legacy_check(conn: &Connection) -> Result<bool, SqlError> {
    let sql: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='clipboard_entries'",
            [],
            |row| row.get(0),
        )
        .ok();
    Ok(sql.is_some_and(|definition| {
        definition
            .to_ascii_lowercase()
            .contains("check(sync_allowed=0)")
    }))
}
fn migrate_v1_to_v2(
    tx: &rusqlite::Transaction<'_>,
    kind: DatabaseKind,
) -> Result<(), DatabaseError> {
    match kind {
        DatabaseKind::Clipboard => {
            // SQLite cannot drop a CHECK constraint. Rebuild only old databases
            // that carried the restrictive parallel-dev constraint.
            if clipboard_has_legacy_check(tx)? {
                tx.execute_batch("ALTER TABLE clipboard_entries RENAME TO clipboard_entries_legacy; CREATE TABLE clipboard_entries (id INTEGER PRIMARY KEY, source_app TEXT NOT NULL, content_type TEXT NOT NULL, blob_ref TEXT, byte_len INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, sensitive INTEGER NOT NULL DEFAULT 0, sync_allowed INTEGER NOT NULL DEFAULT 0); INSERT INTO clipboard_entries SELECT id,source_app,content_type,blob_ref,byte_len,created_at,expires_at,sensitive,sync_allowed FROM clipboard_entries_legacy; DROP TABLE clipboard_entries_legacy; CREATE INDEX IF NOT EXISTS clipboard_expiry_idx ON clipboard_entries(expires_at); CREATE TRIGGER IF NOT EXISTS clipboard_sensitive_sync_guard_insert BEFORE INSERT ON clipboard_entries WHEN NEW.sensitive != 0 AND NEW.sync_allowed != 0 BEGIN SELECT RAISE(ABORT, 'sensitive clipboard cannot sync'); END; CREATE TRIGGER IF NOT EXISTS clipboard_sensitive_sync_guard_update BEFORE UPDATE OF sensitive,sync_allowed ON clipboard_entries WHEN NEW.sensitive != 0 AND NEW.sync_allowed != 0 BEGIN SELECT RAISE(ABORT, 'sensitive clipboard cannot sync'); END;")?;
            }
        }
        DatabaseKind::Audit => {
            // Convert the old core-index table shape to core-audit's owner
            // schema. BLOB hashes are normalized to lowercase hex strings.
            if has_column(tx, "audit_entries", "payload_json")? {
                tx.execute_batch("ALTER TABLE audit_entries RENAME TO audit_entries_legacy; CREATE TABLE audit_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL); CREATE TABLE audit_entries (id INTEGER PRIMARY KEY AUTOINCREMENT, segment INTEGER NOT NULL, timestamp_ms INTEGER NOT NULL, event_type TEXT NOT NULL, payload TEXT NOT NULL, prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL UNIQUE); INSERT INTO audit_entries(id,segment,timestamp_ms,event_type,payload,prev_hash,entry_hash) SELECT id,0,created_at,event_type,payload_json,CASE WHEN typeof(prev_hash)='blob' THEN lower(hex(prev_hash)) ELSE prev_hash END,CASE WHEN typeof(entry_hash)='blob' THEN lower(hex(entry_hash)) ELSE entry_hash END FROM audit_entries_legacy ORDER BY id; INSERT OR IGNORE INTO audit_meta(key,value) VALUES ('schema_version','1'); INSERT OR IGNORE INTO audit_meta(key,value) VALUES ('current_segment','0'); DROP TABLE audit_entries_legacy; CREATE INDEX IF NOT EXISTS idx_audit_entries_type ON audit_entries(event_type); CREATE INDEX IF NOT EXISTS idx_audit_entries_segment ON audit_entries(segment,id);")?;
            } else {
                tx.execute_batch("CREATE TABLE IF NOT EXISTS audit_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL); INSERT OR IGNORE INTO audit_meta(key,value) VALUES ('schema_version','1'); INSERT OR IGNORE INTO audit_meta(key,value) VALUES ('current_segment','0');")?;
            }
        }
        _ => {}
    }
    Ok(())
}
fn migrate(conn: &mut Connection, kind: DatabaseKind) -> Result<(), DatabaseError> {
    let mut current: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if current > SCHEMA_VERSION {
        return Err(DatabaseError::FutureVersion {
            kind,
            found: current,
            supported: SCHEMA_VERSION,
        });
    }
    while current < SCHEMA_VERSION {
        let from = current;
        let tx = conn.transaction()?;
        match from {
            0 => {
                tx.execute_batch(schema_sql(kind))?;
                validate_schema(&tx, kind)?;
            }
            1 => migrate_v1_to_v2(&tx, kind)?,
            _ => unreachable!("future schema is rejected above"),
        }
        let next = from + 1;
        tx.pragma_update(None, "user_version", next)?;
        tx.commit()?;
        current = next;
    }
    Ok(())
}
fn reject_future_version(conn: &Connection, kind: DatabaseKind) -> Result<(), DatabaseError> {
    let found: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if found > SCHEMA_VERSION {
        return Err(DatabaseError::FutureVersion {
            kind,
            found,
            supported: SCHEMA_VERSION,
        });
    }
    Ok(())
}
fn open_database(path: &Path, kind: DatabaseKind) -> Result<Connection, DatabaseError> {
    let mut conn = Connection::open(path)?;
    // Check before WAL setup so a future format is rejected without mutating it.
    reject_future_version(&conn, kind)?;
    configure(&conn)?;
    migrate(&mut conn, kind)?;
    if matches!(kind, DatabaseKind::Clipboard) && !has_column(&conn, "clipboard_entries", "pinned")?
    {
        conn.execute_batch(
            "ALTER TABLE clipboard_entries ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0;",
        )?;
    }
    Ok(conn)
}

enum WriteMessage {
    Execute {
        kind: DatabaseKind,
        sql: String,
        params: Vec<WriteParameter>,
        reply: mpsc::SyncSender<Result<usize, DatabaseError>>,
    },
    Shutdown,
}

#[derive(Clone, Debug)]
pub enum WriteParameter {
    Null,
    Integer(i64),
    Text(String),
    Blob(Vec<u8>),
}
impl ToSql for WriteParameter {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(match self {
            Self::Null => ToSqlOutput::Owned(SqlValue::Null),
            Self::Integer(value) => ToSqlOutput::Owned(SqlValue::Integer(*value)),
            Self::Text(value) => ToSqlOutput::Owned(SqlValue::Text(value.clone())),
            Self::Blob(value) => ToSqlOutput::Owned(SqlValue::Blob(value.clone())),
        })
    }
}
struct ReadPool {
    connections: Mutex<HashMap<DatabaseKind, Vec<Connection>>>,
    available: Condvar,
}
impl ReadPool {
    fn checkout(&self, kind: DatabaseKind) -> Result<Connection, DatabaseError> {
        let mut guard = self
            .connections
            .lock()
            .map_err(|_| DatabaseError::WriterUnavailable)?;
        loop {
            if let Some(connection) = guard.get_mut(&kind).and_then(Vec::pop) {
                return Ok(connection);
            }
            guard = self
                .available
                .wait(guard)
                .map_err(|_| DatabaseError::WriterUnavailable)?;
        }
    }
    fn return_connection(
        &self,
        kind: DatabaseKind,
        connection: Connection,
    ) -> Result<(), DatabaseError> {
        let mut guard = self
            .connections
            .lock()
            .map_err(|_| DatabaseError::WriterUnavailable)?;
        guard.entry(kind).or_default().push(connection);
        self.available.notify_one();
        Ok(())
    }
}
/// Four physically separate SQLite databases with one bounded writer queue and pooled readers.
pub struct DatabaseSet {
    root: PathBuf,
    tx: mpsc::SyncSender<WriteMessage>,
    join: Option<JoinHandle<()>>,
    reads: Arc<ReadPool>,
}
impl DatabaseSet {
    pub fn open(root: impl AsRef<Path>) -> Result<Self, DatabaseError> {
        Self::open_with_capacity(root, DEFAULT_WRITE_QUEUE_CAPACITY)
    }
    pub fn open_with_capacity(
        root: impl AsRef<Path>,
        queue_capacity: usize,
    ) -> Result<Self, DatabaseError> {
        if queue_capacity == 0 {
            return Err(DatabaseError::InvalidQueueCapacity);
        }
        let root = root.as_ref().to_path_buf();
        std::fs::create_dir_all(&root)
            .map_err(|e| DatabaseError::Sql(SqlError::ToSqlConversionFailure(Box::new(e))))?;
        let mut writer_dbs = HashMap::new();
        let mut read_dbs: HashMap<DatabaseKind, Vec<Connection>> = HashMap::new();
        for kind in DatabaseKind::ALL {
            let path = root.join(kind.filename());
            writer_dbs.insert(kind, open_database(&path, kind)?);
            read_dbs.insert(
                kind,
                vec![open_read_connection(&path)?, open_read_connection(&path)?],
            );
        }
        let (tx, rx) = mpsc::sync_channel(queue_capacity);
        let join = thread::Builder::new()
            .name("sparkflow-index-writer".into())
            .spawn(move || {
                let mut dbs = writer_dbs;
                while let Ok(message) = rx.recv() {
                    match message {
                        WriteMessage::Execute {
                            kind,
                            sql,
                            params,
                            reply,
                        } => {
                            let result = dbs
                                .get_mut(&kind)
                                .ok_or(DatabaseError::WriterUnavailable)
                                .and_then(|db| {
                                    let transaction = db.transaction()?;
                                    transaction
                                        .execute(&sql, rusqlite::params_from_iter(params.iter()))?;
                                    transaction.commit()?;
                                    Ok(0usize)
                                });
                            let _ = reply.send(result);
                        }
                        WriteMessage::Shutdown => break,
                    }
                }
            })
            .map_err(|e| DatabaseError::Sql(SqlError::ToSqlConversionFailure(Box::new(e))))?;
        Ok(Self {
            root: root.clone(),
            tx,
            join: Some(join),
            reads: Arc::new(ReadPool {
                connections: Mutex::new(read_dbs),
                available: Condvar::new(),
            }),
        })
    }
    pub fn root(&self) -> &Path {
        &self.root
    }
    pub fn execute_write_params(
        &self,
        kind: DatabaseKind,
        sql: impl Into<String>,
        params: Vec<WriteParameter>,
    ) -> Result<usize, DatabaseError> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(WriteMessage::Execute {
                kind,
                sql: sql.into(),
                params,
                reply: reply_tx,
            })
            .map_err(|_| DatabaseError::WriterUnavailable)?;
        reply_rx.recv().map_err(|_| DatabaseError::ResponseClosed)?
    }

    /// Executes one parameterized statement on the bounded per-process writer.
    /// Callers never receive a mutable SQLite connection, so all writes retain
    /// the single-writer WAL invariant.
    pub fn execute_write(
        &self,
        kind: DatabaseKind,
        sql: impl Into<String>,
        params: impl IntoIterator<Item = WriteParameter>,
    ) -> Result<usize, DatabaseError> {
        self.execute_write_params(kind, sql, params.into_iter().collect())
    }

    /// Runs a read-only closure against a pooled `query_only` connection.
    /// The connection is returned to the bounded pool before this method
    /// returns, including when the closure reports a SQLite error.
    pub fn with_read<T, F>(&self, kind: DatabaseKind, reader: F) -> Result<T, DatabaseError>
    where
        F: FnOnce(&Connection) -> Result<T, SqlError>,
    {
        let connection = self.reads.checkout(kind)?;
        let result = reader(&connection).map_err(DatabaseError::Sql);
        self.reads.return_connection(kind, connection)?;
        result
    }

    /// Parameterized read helper for small metadata queries.
    pub fn query_params(
        &self,
        kind: DatabaseKind,
        sql: &str,
        params: impl IntoIterator<Item = WriteParameter>,
    ) -> Result<Vec<Vec<String>>, DatabaseError> {
        let params = params.into_iter().collect::<Vec<_>>();
        self.with_read(kind, |connection| {
            let mut statement = connection.prepare(sql)?;
            let columns = statement.column_count();
            statement
                .query_map(rusqlite::params_from_iter(params.iter()), |row| {
                    let mut values = Vec::with_capacity(columns);
                    for index in 0..columns {
                        let value = match row.get_ref(index)? {
                            ValueRef::Null => String::new(),
                            ValueRef::Integer(value) => value.to_string(),
                            ValueRef::Real(value) => value.to_string(),
                            ValueRef::Text(value) => String::from_utf8_lossy(value).into_owned(),
                            ValueRef::Blob(value) => String::from_utf8_lossy(value).into_owned(),
                        };
                        values.push(value);
                    }
                    Ok(values)
                })?
                .collect::<Result<Vec<_>, _>>()
        })
    }
    pub fn query_strings(
        &self,
        kind: DatabaseKind,
        sql: &str,
    ) -> Result<Vec<Vec<String>>, DatabaseError> {
        self.query_params(kind, sql, std::iter::empty())
    }
    pub fn database_path(&self, kind: DatabaseKind) -> PathBuf {
        self.root.join(kind.filename())
    }
}

/// Escapes `%`, `_`, and the escape character for a SQLite LIKE expression.
pub fn escape_like_pattern(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        if matches!(character, '%' | '_' | '\\') {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    escaped
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileIndexRow {
    pub path: String,
    pub name: String,
    pub size: i64,
    pub modified_at: i64,
}

impl DatabaseSet {
    /// Searches the FTS5 file index with a parameterized query. If a query
    /// contains FTS syntax unsupported by SQLite, the escaped LIKE fallback is
    /// used through the same query-only reader pool.
    pub fn search_files(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<FileIndexRow>, DatabaseError> {
        let limit = i64::try_from(limit.max(1)).unwrap_or(i64::MAX);
        let normalized = query.trim();
        if normalized.is_empty() {
            return Ok(Vec::new());
        }
        let fts = self.with_read(DatabaseKind::Files, |connection| {
            let mut statement = connection.prepare("SELECT files.path, files.name, files.size, files.modified_at FROM file_fts JOIN files ON files.id = file_fts.rowid WHERE file_fts MATCH ?1 ORDER BY files.modified_at DESC LIMIT ?2")?;
            statement.query_map(rusqlite::params![normalized, limit], |row| {
                Ok(FileIndexRow { path: row.get(0)?, name: row.get(1)?, size: row.get(2)?, modified_at: row.get(3)? })
            })?.collect::<Result<Vec<_>, _>>()
        });
        match fts {
            Ok(rows) if !rows.is_empty() => Ok(rows),
            Ok(_) | Err(DatabaseError::Sql(_)) => {
                let pattern = format!("%{}%", escape_like_pattern(normalized));
                self.with_read(DatabaseKind::Files, |connection| {
                    let mut statement = connection.prepare("SELECT path, name, size, modified_at FROM files WHERE path LIKE ?1 ESCAPE '\\' OR name LIKE ?1 ESCAPE '\\' ORDER BY modified_at DESC LIMIT ?2")?;
                    statement.query_map(rusqlite::params![pattern, limit], |row| {
                        Ok(FileIndexRow { path: row.get(0)?, name: row.get(1)?, size: row.get(2)?, modified_at: row.get(3)? })
                    })?.collect::<Result<Vec<_>, _>>()
                })
            }
            Err(error) => Err(error),
        }
    }
}
impl Drop for DatabaseSet {
    fn drop(&mut self) {
        let _ = self.tx.send(WriteMessage::Shutdown);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

pub fn migrate_database(path: impl AsRef<Path>, kind: DatabaseKind) -> Result<(), DatabaseError> {
    let mut conn = Connection::open(path.as_ref())
        .map_err(|_| DatabaseError::Missing(path.as_ref().to_path_buf()))?;
    reject_future_version(&conn, kind)?;
    configure(&conn)?;
    migrate(&mut conn, kind)?;
    if matches!(kind, DatabaseKind::Clipboard) && !has_column(&conn, "clipboard_entries", "pinned")?
    {
        conn.execute_batch(
            "ALTER TABLE clipboard_entries ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0;",
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    #[test]
    fn creates_four_wal_databases_and_is_idempotent() {
        let dir = tempdir().unwrap();
        let store = DatabaseSet::open(dir.path()).unwrap();
        for kind in DatabaseKind::ALL {
            assert!(store.database_path(kind).exists());
        }
        drop(store);
        let again = DatabaseSet::open(dir.path()).unwrap();
        let rows = again
            .query_strings(
                DatabaseKind::Catalog,
                "SELECT CAST(user_version AS TEXT) FROM pragma_user_version",
            )
            .unwrap();
        assert_eq!(rows[0][0], SCHEMA_VERSION.to_string());
    }
    #[test]
    fn future_schema_is_fail_closed() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("catalog.sqlite");
        let conn = Connection::open(&path).unwrap();
        conn.pragma_update(None, "user_version", SCHEMA_VERSION + 1)
            .unwrap();
        assert!(matches!(
            migrate_database(&path, DatabaseKind::Catalog),
            Err(DatabaseError::FutureVersion { .. })
        ));
    }
    #[test]
    fn failed_migration_keeps_existing_data_and_version() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("files.sqlite");
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch("CREATE TABLE files (id INTEGER PRIMARY KEY, path TEXT NOT NULL); INSERT INTO files(path) VALUES ('keep-me');").unwrap();
        drop(conn);
        assert!(migrate_database(&path, DatabaseKind::Files).is_err());
        let conn = Connection::open(&path).unwrap();
        assert_eq!(
            conn.query_row::<i64, _, _>("SELECT count(*) FROM files", [], |row| row.get(0))
                .unwrap(),
            1
        );
        assert_eq!(
            conn.pragma_query_value::<i64, _>(None, "user_version", |row| row.get(0))
                .unwrap(),
            0
        );
    }
    #[test]
    fn audit_schema_matches_core_audit_owner() {
        let dir = tempdir().unwrap();
        let store = DatabaseSet::open(dir.path()).unwrap();
        let columns = store
            .query_strings(
                DatabaseKind::Audit,
                "SELECT name FROM pragma_table_info('audit_entries') ORDER BY cid",
            )
            .unwrap()
            .into_iter()
            .map(|row| row[0].clone())
            .collect::<Vec<_>>();
        assert_eq!(
            columns,
            [
                "id",
                "segment",
                "timestamp_ms",
                "event_type",
                "payload",
                "prev_hash",
                "entry_hash"
            ]
        );
    }

    #[test]
    fn parameterized_writer_and_reader_keep_queries_bounded() {
        let dir = tempdir().unwrap();
        let store = DatabaseSet::open(dir.path()).unwrap();
        store
            .execute_write(
                DatabaseKind::Files,
                "INSERT INTO files(path,name,extension,size,modified_at) VALUES(?1,?2,?3,?4,?5)",
                [
                    WriteParameter::Text("/tmp/100%_report.txt".into()),
                    WriteParameter::Text("100%_report.txt".into()),
                    WriteParameter::Text("txt".into()),
                    WriteParameter::Integer(12),
                    WriteParameter::Integer(3),
                ],
            )
            .unwrap();
        let rows = store.search_files("100%_report", 4).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, "100%_report.txt");
        assert_eq!(escape_like_pattern("a%b_c\\d"), "a\\%b\\_c\\\\d");
        let query_only = store
            .with_read(DatabaseKind::Files, |connection| {
                connection.query_row("PRAGMA query_only", [], |row| row.get::<_, i64>(0))
            })
            .unwrap();
        assert_eq!(query_only, 1);
    }
    #[test]
    fn audit_log_and_database_set_share_one_audit_schema() {
        let dir = tempdir().unwrap();
        let store = DatabaseSet::open(dir.path()).unwrap();
        let audit =
            sparkflow_core_audit::AuditLog::open(store.database_path(DatabaseKind::Audit)).unwrap();
        audit
            .append_value("index.integration", serde_json::json!({"ok": true}))
            .unwrap();
        audit.verify_chain().unwrap();
        let rows = store
            .query_strings(
                DatabaseKind::Audit,
                "SELECT event_type FROM audit_entries ORDER BY id",
            )
            .unwrap();
        assert_eq!(rows, vec![vec!["index.integration".to_owned()]]);
        assert_eq!(audit.schema_version().unwrap(), 2);
    }
    #[test]
    fn query_pool_is_read_only_and_queue_capacity_is_validated() {
        let dir = tempdir().unwrap();
        assert!(matches!(
            DatabaseSet::open_with_capacity(dir.path(), 0),
            Err(DatabaseError::InvalidQueueCapacity)
        ));
        let store = DatabaseSet::open_with_capacity(dir.path(), 1).unwrap();
        assert!(
            store
                .query_strings(
                    DatabaseKind::Catalog,
                    "INSERT INTO catalog_items(kind,label,created_at) VALUES ('x','y',1)"
                )
                .is_err()
        );
        assert!(store.execute_write_params(DatabaseKind::Clipboard, "INSERT INTO clipboard_entries(source_app,content_type,created_at,expires_at,sensitive,sync_allowed) VALUES (?1,?2,?3,?4,?5,?6)", vec![WriteParameter::Text("x".into()), WriteParameter::Text("text".into()), WriteParameter::Integer(1), WriteParameter::Integer(2), WriteParameter::Integer(1), WriteParameter::Integer(1)]).is_err());
        assert!(store.execute_write_params(DatabaseKind::Clipboard, "INSERT INTO clipboard_entries(source_app,content_type,created_at,expires_at,sensitive,sync_allowed) VALUES (?1,?2,?3,?4,?5,?6)", vec![WriteParameter::Text("x".into()), WriteParameter::Text("text".into()), WriteParameter::Integer(1), WriteParameter::Integer(2), WriteParameter::Integer(0), WriteParameter::Integer(1)]).is_ok());
    }
    #[test]
    fn parameterized_write_binds_values_inside_writer_transaction() {
        let dir = tempdir().unwrap();
        let store = DatabaseSet::open(dir.path()).unwrap();
        store
            .execute_write_params(
                DatabaseKind::Catalog,
                "INSERT INTO catalog_items(kind,label,created_at) VALUES (?1,?2,?3)",
                vec![
                    WriteParameter::Text("kind".into()),
                    WriteParameter::Text("label".into()),
                    WriteParameter::Integer(7),
                ],
            )
            .unwrap();
        let rows = store
            .query_strings(
                DatabaseKind::Catalog,
                "SELECT kind,label FROM catalog_items",
            )
            .unwrap();
        assert_eq!(
            rows,
            vec![vec![String::from("kind"), String::from("label")]]
        );
    }
    #[test]
    fn queued_writes_are_transactional() {
        let dir = tempdir().unwrap();
        let store = DatabaseSet::open(dir.path()).unwrap();
        assert!(
            store
                .execute_write_params(
                    DatabaseKind::Catalog,
                    "INSERT INTO missing_table VALUES (?1)",
                    vec![WriteParameter::Integer(1)]
                )
                .is_err()
        );
        assert!(
            store
                .query_strings(DatabaseKind::Catalog, "SELECT label FROM catalog_items")
                .unwrap()
                .is_empty()
        );
    }
}
