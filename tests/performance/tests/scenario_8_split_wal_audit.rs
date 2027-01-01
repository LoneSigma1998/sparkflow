use sparkflow_core_audit::AuditLog;
use sparkflow_core_index::{DatabaseKind, DatabaseSet, WriteParameter};
use std::sync::Arc;
use std::thread;
use tempfile::tempdir;

#[test]
fn split_wal_databases_and_audit_chain_survive_concurrent_writes() {
    let directory = tempdir().expect("temporary database root");
    let databases =
        Arc::new(DatabaseSet::open_with_capacity(directory.path(), 32).expect("database set"));
    let audit_path = databases.database_path(DatabaseKind::Audit);
    let audit = Arc::new(AuditLog::open(audit_path).expect("audit log"));
    let mut workers = Vec::new();
    for (worker, kind) in DatabaseKind::ALL.into_iter().enumerate() {
        let databases = Arc::clone(&databases);
        let audit = Arc::clone(&audit);
        workers.push(thread::spawn(move || {
            for row in 0..24 {
                let result = match kind {
                    DatabaseKind::Catalog => databases.execute_write(
                        kind,
                        "INSERT INTO catalog_items(id,kind,label,payload_ref,created_at) VALUES(?1,?2,?3,NULL,?4)",
                        [
                            WriteParameter::Integer((worker * 1000 + row) as i64),
                            WriteParameter::Text("workflow".into()),
                            WriteParameter::Text(format!("item-{worker}-{row}")),
                            WriteParameter::Integer(row as i64),
                        ],
                    ),
                    DatabaseKind::Files => databases.execute_write(
                        kind,
                        "INSERT INTO files(id,path,name,extension,size,modified_at) VALUES(?1,?2,?3,?4,0,?5)",
                        [
                            WriteParameter::Integer((worker * 1000 + row) as i64),
                            WriteParameter::Text(format!("/tmp/{worker}/{row}.txt")),
                            WriteParameter::Text(format!("row-{worker}-{row}.txt")),
                            WriteParameter::Text("txt".into()),
                            WriteParameter::Integer(row as i64),
                        ],
                    ),
                    DatabaseKind::Clipboard => databases.execute_write(
                        kind,
                        "INSERT INTO clipboard_entries(id,source_app,content_type,blob_ref,byte_len,created_at,expires_at,sensitive,sync_allowed,pinned) VALUES(?1,'test','text',NULL,0,?2,?3,0,0,0)",
                        [
                            WriteParameter::Integer((worker * 1000 + row) as i64),
                            WriteParameter::Integer(row as i64),
                            WriteParameter::Integer(100_000 + row as i64),
                        ],
                    ),
                    DatabaseKind::Audit => Ok(0),
                };
                result.expect("bounded WAL writer");
                audit
                    .append_at("perf.write", &serde_json::json!({"worker": worker, "row": row}), row as i64)
                    .expect("audit append");
            }
        }));
    }
    for worker in workers {
        worker.join().expect("writer thread");
    }
    for (kind, table) in [
        (DatabaseKind::Catalog, "catalog_items"),
        (DatabaseKind::Files, "files"),
        (DatabaseKind::Clipboard, "clipboard_entries"),
    ] {
        let count = databases
            .with_read(kind, |connection| {
                connection.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                    row.get::<_, i64>(0)
                })
            })
            .expect("read count");
        assert_eq!(count, 24);
    }
    assert!(audit.verify_chain().is_ok());
}
