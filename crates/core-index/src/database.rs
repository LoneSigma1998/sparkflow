use rusqlite::{Connection, Error as SqlError};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{mpsc, Arc, Mutex},
    thread::{self, JoinHandle},
};
use thiserror::Error;

pub const SCHEMA_VERSION: i64 = 1;
const CACHE_SIZE_KIB: i64 = 32 * 1024;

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
    #[error("writer thread is unavailable")]
    WriterUnavailable,
    #[error("writer response channel closed")]
    ResponseClosed,
}

fn configure(conn: &Connection) -> Result<(), SqlError> {
    conn.execute_batch(&format!("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON; PRAGMA cache_size=-{CACHE_SIZE_KIB};"))?;
    Ok(())
}
fn schema_sql(kind: DatabaseKind) -> &'static str {
    match kind {
        DatabaseKind::Catalog => "CREATE TABLE IF NOT EXISTS catalog_items (id INTEGER PRIMARY KEY, kind TEXT NOT NULL, label TEXT NOT NULL, payload_ref TEXT, created_at INTEGER NOT NULL); CREATE INDEX IF NOT EXISTS catalog_kind_idx ON catalog_items(kind);",
        DatabaseKind::Files => "CREATE TABLE IF NOT EXISTS files (id INTEGER PRIMARY KEY, path TEXT NOT NULL UNIQUE, name TEXT NOT NULL, extension TEXT, size INTEGER NOT NULL DEFAULT 0, modified_at INTEGER NOT NULL); CREATE VIRTUAL TABLE IF NOT EXISTS file_fts USING fts5(name, path, content='files', content_rowid='id'); CREATE TRIGGER IF NOT EXISTS files_ai AFTER INSERT ON files BEGIN INSERT INTO file_fts(rowid,name,path) VALUES (new.id,new.name,new.path); END; CREATE TRIGGER IF NOT EXISTS files_ad AFTER DELETE ON files BEGIN INSERT INTO file_fts(file_fts,rowid,name,path) VALUES('delete',old.id,old.name,old.path); END; CREATE TRIGGER IF NOT EXISTS files_au AFTER UPDATE ON files BEGIN INSERT INTO file_fts(file_fts,rowid,name,path) VALUES('delete',old.id,old.name,old.path); INSERT INTO file_fts(rowid,name,path) VALUES(new.id,new.name,new.path); END;",
        DatabaseKind::Clipboard => "CREATE TABLE IF NOT EXISTS clipboard_entries (id INTEGER PRIMARY KEY, source_app TEXT NOT NULL, content_type TEXT NOT NULL, blob_ref TEXT, byte_len INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, sensitive INTEGER NOT NULL DEFAULT 0, sync_allowed INTEGER NOT NULL DEFAULT 0 CHECK(sync_allowed=0)); CREATE INDEX IF NOT EXISTS clipboard_expiry_idx ON clipboard_entries(expires_at);",
        DatabaseKind::Audit => "CREATE TABLE IF NOT EXISTS audit_entries (id INTEGER PRIMARY KEY, event_type TEXT NOT NULL, payload_json TEXT NOT NULL, prev_hash BLOB NOT NULL, entry_hash BLOB NOT NULL, created_at INTEGER NOT NULL); CREATE INDEX IF NOT EXISTS audit_created_idx ON audit_entries(created_at);",
    }
}
fn validate_schema(conn: &Connection, kind: DatabaseKind) -> Result<(), SqlError> {
    let sql = match kind {
        DatabaseKind::Catalog => {
            "SELECT id, kind, label, created_at FROM catalog_items LIMIT 0".to_string()
        }
        DatabaseKind::Files => "SELECT id, path, name, modified_at FROM files LIMIT 0".to_string(),
        DatabaseKind::Clipboard => {
            "SELECT id, source_app, expires_at, sync_allowed FROM clipboard_entries LIMIT 0"
                .to_string()
        }
        DatabaseKind::Audit => {
            "SELECT id, event_type, prev_hash, entry_hash FROM audit_entries LIMIT 0".to_string()
        }
    };
    conn.prepare(&sql)?.execute([])?;
    Ok(())
}
fn migrate(conn: &mut Connection, kind: DatabaseKind) -> Result<(), DatabaseError> {
    let current: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if current > SCHEMA_VERSION {
        return Err(DatabaseError::FutureVersion {
            kind,
            found: current,
            supported: SCHEMA_VERSION,
        });
    }
    if current == SCHEMA_VERSION {
        return Ok(());
    }
    // Each version is one transaction. A failed migration rolls back both schema and user_version.
    let tx = conn.transaction()?;
    if current == 0 {
        tx.execute_batch(schema_sql(kind))?;
        validate_schema(&tx, kind)?;
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    }
    tx.commit()?;
    Ok(())
}
fn open_database(path: &Path, kind: DatabaseKind) -> Result<Connection, DatabaseError> {
    let mut conn = Connection::open(path)?;
    configure(&conn)?;
    migrate(&mut conn, kind)?;
    Ok(conn)
}

enum WriteMessage {
    Execute {
        kind: DatabaseKind,
        sql: String,
        reply: mpsc::Sender<Result<usize, DatabaseError>>,
    },
    Shutdown,
}
struct ReadPool {
    // A small bounded pool keeps read handles independent from the serialized
    // writer. The mutex only protects checkout, never the writer queue.
    connections: Mutex<HashMap<DatabaseKind, Vec<Connection>>>,
}
/// Four physically separate SQLite databases with one serialized writer and pooled readers.
pub struct DatabaseSet {
    root: PathBuf,
    tx: mpsc::Sender<WriteMessage>,
    join: Option<JoinHandle<()>>,
    reads: Arc<ReadPool>,
}
impl DatabaseSet {
    pub fn open(root: impl AsRef<Path>) -> Result<Self, DatabaseError> {
        let root = root.as_ref().to_path_buf();
        std::fs::create_dir_all(&root)
            .map_err(|e| DatabaseError::Sql(SqlError::ToSqlConversionFailure(Box::new(e))))?;
        let mut writer_dbs = HashMap::new();
        let mut read_dbs: HashMap<DatabaseKind, Vec<Connection>> = HashMap::new();
        for kind in DatabaseKind::ALL {
            let path = root.join(kind.filename());
            let writer_conn = open_database(&path, kind)?;
            let reader_conn = open_database(&path, kind)?;
            let second_reader_conn = open_database(&path, kind)?;
            writer_dbs.insert(kind, writer_conn);
            read_dbs.insert(kind, vec![reader_conn, second_reader_conn]);
        }
        let (tx, rx) = mpsc::channel();
        let join = thread::Builder::new()
            .name("sparkflow-index-writer".into())
            .spawn(move || {
                let mut dbs = writer_dbs;
                while let Ok(message) = rx.recv() {
                    match message {
                        WriteMessage::Execute { kind, sql, reply } => {
                            let result = dbs
                                .get_mut(&kind)
                                .ok_or(DatabaseError::WriterUnavailable)
                                .and_then(|db| {
                                    db.execute_batch(&sql)
                                        .map(|_| 0usize)
                                        .map_err(DatabaseError::from)
                                });
                            let _ = reply.send(result);
                        }
                        WriteMessage::Shutdown => break,
                    }
                }
            })
            .map_err(|e| DatabaseError::Sql(SqlError::ToSqlConversionFailure(Box::new(e))))?;
        Ok(Self {
            root,
            tx,
            join: Some(join),
            reads: Arc::new(ReadPool {
                connections: Mutex::new(read_dbs),
            }),
        })
    }
    pub fn root(&self) -> &Path {
        &self.root
    }
    /// Queue a write. The SQL is executed on the single writer thread, never on a read connection.
    pub fn execute_write(
        &self,
        kind: DatabaseKind,
        sql: impl Into<String>,
    ) -> Result<usize, DatabaseError> {
        let (reply_tx, reply_rx) = mpsc::channel();
        self.tx
            .send(WriteMessage::Execute {
                kind,
                sql: sql.into(),
                reply: reply_tx,
            })
            .map_err(|_| DatabaseError::WriterUnavailable)?;
        reply_rx.recv().map_err(|_| DatabaseError::ResponseClosed)?
    }
    /// Execute a read-only statement through the per-database reader pool.
    pub fn query_strings(
        &self,
        kind: DatabaseKind,
        sql: &str,
    ) -> Result<Vec<Vec<String>>, DatabaseError> {
        let mut guard = self
            .reads
            .connections
            .lock()
            .map_err(|_| DatabaseError::WriterUnavailable)?;
        let readers = guard
            .get_mut(&kind)
            .ok_or(DatabaseError::Missing(self.root.join(kind.filename())))?;
        let conn = readers
            .first_mut()
            .ok_or(DatabaseError::Missing(self.root.join(kind.filename())))?;
        let mut statement = conn.prepare(sql)?;
        let columns = statement.column_count();
        let rows = statement
            .query_map([], |row| {
                let mut values = Vec::with_capacity(columns);
                for index in 0..columns {
                    values.push(row.get::<_, String>(index).unwrap_or_default());
                }
                Ok(values)
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }
    pub fn database_path(&self, kind: DatabaseKind) -> PathBuf {
        self.root.join(kind.filename())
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

/// Initialize one database and apply adjacent migrations. Useful for recovery tools and tests.
pub fn migrate_database(path: impl AsRef<Path>, kind: DatabaseKind) -> Result<(), DatabaseError> {
    let mut conn = Connection::open(path.as_ref())
        .map_err(|_| DatabaseError::Missing(path.as_ref().to_path_buf()))?;
    configure(&conn)?;
    migrate(&mut conn, kind)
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
        let error = migrate_database(&path, DatabaseKind::Catalog).unwrap_err();
        assert!(matches!(error, DatabaseError::FutureVersion { .. }));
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
        let count: i64 = conn
            .query_row("SELECT count(*) FROM files", [], |row| row.get(0))
            .unwrap();
        let version: i64 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(count, 1);
        assert_eq!(version, 0);
    }
    #[test]
    fn queued_writes_are_visible_to_read_pool() {
        let dir = tempdir().unwrap();
        let store = DatabaseSet::open(dir.path()).unwrap();
        store
            .execute_write(
                DatabaseKind::Catalog,
                "INSERT INTO catalog_items(kind,label,created_at) VALUES ('test','hello',1)",
            )
            .unwrap();
        let rows = store
            .query_strings(DatabaseKind::Catalog, "SELECT label FROM catalog_items")
            .unwrap();
        assert_eq!(rows[0][0], "hello");
    }
}
