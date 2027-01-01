//! Object-level E2EE synchronization with fail-closed transport handling.

#[cfg(test)]
mod adapters_tests;
mod crypto;
mod engine;
mod git_transport;
mod merge;
mod model;
mod policy;
mod s3_transport;
mod transport;
mod webdav;

pub use crypto::{RecoveryKey, SyncEngine, derive_recovery_key, generate_recovery_key};
pub use engine::{
    ConflictDiff, ConflictField, ConflictRecord, OfflineQueue, QueuedUpload, ResolutionChoice,
};
pub use git_transport::GitSyncTransport;
pub use merge::{Conflict, MergeOutcome, merge_objects};
pub use model::{
    DeviceKeyEnvelope, EncryptedBlob, Manifest, ObjectFormat, SCHEMA_VERSION, SyncError,
    SyncObject, SyncObjectKind, VersionVector,
};
pub use policy::{
    DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_TIMEOUT, MAX_RESPONSE_BYTES, MAX_TIMEOUT,
    RemoteEndpointPolicy,
};
pub use s3_transport::{S3AddressingStyle, S3SyncTransport, sigv4_signature};
pub use transport::{
    HttpClient, HttpResponse, HttpTransport, InMemoryTransport, LocalFsTransport, SyncTransport,
};
pub use webdav::WebDavSyncTransport;

use crate::engine::{conflict_id, load_json, save_json};
use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

impl SyncEngine {
    pub fn put<T: SyncTransport>(
        &self,
        transport: &T,
        object: &SyncObject,
    ) -> Result<(), SyncError> {
        let blob = self.encrypt_object(object)?;
        match transport.put_object(blob.clone()) {
            Ok(()) => {
                let mut state = self
                    .state
                    .lock()
                    .map_err(|_| SyncError::Transport("sync state lock poisoned".into()))?;
                state
                    .last_verified_local
                    .insert(object.id.clone(), object.clone());
                state.offline_queue.remove_object(&object.id);
                Ok(())
            }
            Err(error) => {
                let queue_error = self.enqueue_blob(blob);
                if matches!(&error, SyncError::Conflict(_))
                    && let Ok(Some(remote_blob)) = transport.get_object(&object.id)
                    && let Ok(remote) = self.decrypt_object(&remote_blob)
                {
                    self.record_conflict(object, &remote)?;
                }
                if queue_error.is_err() {
                    queue_error
                } else {
                    Err(error)
                }
            }
        }
    }
    pub fn get<T: SyncTransport>(
        &self,
        transport: &T,
        id: &str,
        current: Option<&SyncObject>,
    ) -> Result<Option<SyncObject>, SyncError> {
        let Some(blob) = transport.get_object(id)? else {
            return Ok(None);
        };
        let remote = self.decrypt_object(&blob)?;
        let Some(local) = current else {
            self.remember_verified(&remote)?;
            return Ok(Some(remote));
        };
        if local.version_vector == remote.version_vector
            || local.version_vector.dominates(&remote.version_vector)
        {
            self.remember_verified(local)?;
            return Ok(Some(local.clone()));
        }
        if remote.version_vector.dominates(&local.version_vector) {
            self.remember_verified(&remote)?;
            return Ok(Some(remote));
        }
        if let Some(base) = self.last_verified_local(id)?
            && base.payload != local.payload
            && base.payload != remote.payload
            && local.payload != remote.payload
            && let MergeOutcome::Merged(mut merged) = merge_objects(&base, local, &remote)?
        {
            merged.device_id = self.device_id.clone();
            merged.version_vector.increment(&self.device_id);
            let blob = self.encrypt_object(&merged)?;
            self.enqueue_blob(blob)?;
            self.remember_verified(&merged)?;
            return Ok(Some(merged));
        }
        self.record_conflict(local, &remote)?;
        Err(SyncError::Conflict(
            "concurrent version vectors require three-way merge".into(),
        ))
    }

    pub fn offline_queue(&self) -> Result<OfflineQueue, SyncError> {
        Ok(self
            .state
            .lock()
            .map_err(|_| SyncError::Transport("sync state lock poisoned".into()))?
            .offline_queue
            .clone())
    }
    pub fn last_verified_local(&self, object_id: &str) -> Result<Option<SyncObject>, SyncError> {
        Ok(self
            .state
            .lock()
            .map_err(|_| SyncError::Transport("sync state lock poisoned".into()))?
            .last_verified_local
            .get(object_id)
            .cloned())
    }
    pub fn conflicts(&self) -> Result<Vec<ConflictRecord>, SyncError> {
        Ok(self
            .state
            .lock()
            .map_err(|_| SyncError::Transport("sync state lock poisoned".into()))?
            .conflicts
            .values()
            .cloned()
            .collect())
    }
    pub fn conflict_diff(&self, id: &str) -> Result<ConflictDiff, SyncError> {
        let state = self
            .state
            .lock()
            .map_err(|_| SyncError::Transport("sync state lock poisoned".into()))?;
        state
            .conflicts
            .get(id)
            .map(ConflictRecord::diff)
            .ok_or_else(|| SyncError::ConflictNotFound(id.into()))
    }
    pub fn enqueue_blob(&self, blob: EncryptedBlob) -> Result<(), SyncError> {
        self.state
            .lock()
            .map_err(|_| SyncError::Transport("sync state lock poisoned".into()))?
            .offline_queue
            .enqueue(blob, now_ms())
    }
    pub fn flush_offline<T: SyncTransport>(&self, transport: &T) -> Result<usize, SyncError> {
        let entries = self.offline_queue()?.entries().cloned().collect::<Vec<_>>();
        let mut pushed = 0;
        for entry in entries {
            match transport.put_object(entry.blob.clone()) {
                Ok(()) => {
                    let object = self.decrypt_object(&entry.blob)?;
                    let mut state = self
                        .state
                        .lock()
                        .map_err(|_| SyncError::Transport("sync state lock poisoned".into()))?;
                    state.offline_queue.remove_object(&entry.blob.object_id);
                    state.last_verified_local.insert(object.id.clone(), object);
                    pushed += 1;
                }
                Err(error) => {
                    self.state
                        .lock()
                        .map_err(|_| SyncError::Transport("sync state lock poisoned".into()))?
                        .offline_queue
                        .mark_attempt(&entry.blob.object_id);
                    return Err(error);
                }
            }
        }
        Ok(pushed)
    }
    pub fn retry_offline<T: SyncTransport>(&self, transport: &T) -> Result<usize, SyncError> {
        self.flush_offline(transport)
    }
    pub fn resolve_conflict(
        &self,
        id: &str,
        choice: ResolutionChoice,
    ) -> Result<SyncObject, SyncError> {
        let record = self
            .state
            .lock()
            .map_err(|_| SyncError::Transport("sync state lock poisoned".into()))?
            .conflicts
            .get(id)
            .cloned()
            .ok_or_else(|| SyncError::ConflictNotFound(id.into()))?;
        let payload = match choice {
            ResolutionChoice::KeepLocal => record.local_json.clone(),
            ResolutionChoice::KeepRemote => record.remote_json.clone(),
            ResolutionChoice::ManualMerge(value) => value,
        };
        let mut vector = record.local_vector.clone();
        vector.merge(&record.remote_vector);
        vector.increment(&self.device_id);
        let object = SyncObject::new(
            record.object_id.clone(),
            record.kind.clone(),
            payload,
            vector.max_version(),
            self.device_id.clone(),
        )
        .with_version_vector(vector);
        let blob = self.encrypt_object(&object)?;
        self.enqueue_blob(blob)?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| SyncError::Transport("sync state lock poisoned".into()))?;
        state.conflicts.remove(id);
        state
            .last_verified_local
            .insert(object.id.clone(), object.clone());
        Ok(object)
    }
    pub fn save_offline_queue(&self, path: impl AsRef<Path>) -> Result<(), SyncError> {
        self.offline_queue()?.save(path)
    }
    pub fn load_offline_queue(
        &self,
        path: impl AsRef<Path>,
        capacity: usize,
    ) -> Result<(), SyncError> {
        let queue = OfflineQueue::load(path, capacity)?;
        self.state
            .lock()
            .map_err(|_| SyncError::Transport("sync state lock poisoned".into()))?
            .offline_queue = queue;
        Ok(())
    }
    pub fn save_conflicts(&self, path: impl AsRef<Path>) -> Result<(), SyncError> {
        let conflicts = self
            .state
            .lock()
            .map_err(|_| SyncError::Transport("sync state lock poisoned".into()))?
            .conflicts
            .clone();
        save_json(path.as_ref(), &conflicts)
    }
    pub fn load_conflicts(&self, path: impl AsRef<Path>) -> Result<(), SyncError> {
        let conflicts: std::collections::BTreeMap<String, ConflictRecord> =
            load_json(path.as_ref())?;
        if conflicts.len() > engine::MAX_CONFLICT_RECORDS {
            return Err(SyncError::QueueFull);
        }
        self.state
            .lock()
            .map_err(|_| SyncError::Transport("sync state lock poisoned".into()))?
            .conflicts = conflicts;
        Ok(())
    }

    fn remember_verified(&self, object: &SyncObject) -> Result<(), SyncError> {
        self.state
            .lock()
            .map_err(|_| SyncError::Transport("sync state lock poisoned".into()))?
            .last_verified_local
            .insert(object.id.clone(), object.clone());
        Ok(())
    }
    fn record_conflict(&self, local: &SyncObject, remote: &SyncObject) -> Result<(), SyncError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| SyncError::Transport("sync state lock poisoned".into()))?;
        let base = state
            .last_verified_local
            .get(&local.id)
            .map(|object| object.payload.clone())
            .unwrap_or(serde_json::Value::Null);
        let existing_id = state
            .conflicts
            .iter()
            .find(|(_, record)| record.object_id == local.id)
            .map(|(id, _)| id.clone());
        if existing_id.is_none() && state.conflicts.len() >= engine::MAX_CONFLICT_RECORDS {
            return Err(SyncError::QueueFull);
        }
        let id = existing_id.unwrap_or_else(|| conflict_id(&mut state));
        state.conflicts.insert(
            id.clone(),
            ConflictRecord {
                id,
                object_id: local.id.clone(),
                kind: local.kind.clone(),
                base_json: base,
                local_json: local.payload.clone(),
                remote_json: remote.payload.clone(),
                local_vector: local.version_vector.clone(),
                remote_vector: remote.version_vector.clone(),
                created_at_ms: now_ms(),
            },
        );
        Ok(())
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn engine() -> SyncEngine {
        SyncEngine::new("device-a", [7u8; 32])
    }

    #[test]
    fn xchacha_round_trip_and_clipboard_is_closed_and_opt_in() {
        let e = engine();
        let object = SyncObject::new(
            "workflow.daily",
            SyncObjectKind::Workflow,
            json!({"name":"测试"}),
            1,
            "device-a",
        );
        let blob = e.encrypt_object(&object).unwrap();
        assert_eq!(blob.algorithm, "xchacha20poly1305");
        assert_eq!(e.decrypt_object(&blob).unwrap(), object);
        let clipboard = SyncObject::new(
            "clip-1",
            SyncObjectKind::ClipboardEntry,
            json!({"hash":"x"}),
            1,
            "device-a",
        );
        assert!(matches!(
            e.encrypt_object(&clipboard),
            Err(SyncError::ClipboardDisabled)
        ));
    }

    #[test]
    fn shared_key_id_supports_cross_device_decryption_and_conflict_detection() {
        let device_a = SyncEngine::new("device-a", [7u8; 32]);
        let device_b = SyncEngine::new("device-b", [7u8; 32]);
        assert_eq!(device_a.key_id, device_b.key_id);
        let transport = InMemoryTransport::default();
        let base = SyncObject::new(
            "workflow.shared",
            SyncObjectKind::Workflow,
            json!({"name":"shared"}),
            1,
            "device-a",
        );
        device_a.put(&transport, &base).unwrap();
        assert_eq!(
            device_b.get(&transport, "workflow.shared", None).unwrap(),
            Some(base.clone())
        );

        let mut left_vector = base.version_vector.clone();
        left_vector.0.insert("device-a".into(), 2);
        let left = base.clone().with_version_vector(left_vector);
        device_a.put(&transport, &left).unwrap();
        let mut right_vector = base.version_vector.clone();
        right_vector.0.insert("device-b".into(), 1);
        let right = SyncObject::new(
            "workflow.shared",
            SyncObjectKind::Workflow,
            json!({"name":"right"}),
            1,
            "device-b",
        )
        .with_version_vector(right_vector);
        assert!(matches!(
            device_b.get(&transport, "workflow.shared", Some(&right)),
            Err(SyncError::Conflict(_))
        ));
    }

    #[test]
    fn recovery_key_is_salted_and_argon2id_is_reproducible_with_same_salt() {
        let salt = [3u8; 16];
        let a = derive_recovery_key(b"correct horse battery staple", &salt).unwrap();
        let b = derive_recovery_key(b"correct horse battery staple", &salt).unwrap();
        assert_eq!(a, b);
        let generated = generate_recovery_key(b"correct horse battery staple").unwrap();
        assert_ne!(generated.salt, salt);
    }

    #[test]
    fn independent_clipboard_subkey_and_secret_blacklist() {
        let mut e = engine();
        e.enable_clipboard_sync(true);
        let clipboard = SyncObject::new(
            "clip-1",
            SyncObjectKind::ClipboardEntry,
            json!({"hash":"x"}),
            1,
            "device-a",
        );
        let blob = e.encrypt_object(&clipboard).unwrap();
        assert!(e.decrypt_object(&blob).is_ok());
        let regular = SyncObject::new(
            "workflow-1",
            SyncObjectKind::Workflow,
            json!({"name":"Clear DNS cache wallet"}),
            1,
            "device-a",
        );
        assert!(e.encrypt_object(&regular).is_ok());
        let secret = SyncObject::new(
            "workflow-2",
            SyncObjectKind::Workflow,
            json!({"token":"sk-proj-abc_def"}),
            1,
            "device-a",
        );
        assert!(matches!(
            e.encrypt_object(&secret),
            Err(SyncError::Blacklisted(_))
        ));
    }

    #[test]
    fn concurrent_vectors_are_not_silently_overwritten() {
        let e = engine();
        let transport = InMemoryTransport::default();
        let base = SyncObject::new(
            "workflow-1",
            SyncObjectKind::Workflow,
            json!({"a":1}),
            1,
            "device-a",
        );
        e.put(&transport, &base).unwrap();
        let mut vv_left = base.version_vector.clone();
        vv_left.0.insert("device-a".into(), 2);
        let left = base.clone().with_version_vector(vv_left);
        e.put(&transport, &left).unwrap();
        let mut vv_right = base.version_vector.clone();
        vv_right.0.insert("device-b".into(), 1);
        let right = base.clone().with_version_vector(vv_right);
        assert!(left.version_vector.concurrent(&right.version_vector));
        assert!(matches!(
            e.get(&transport, "workflow-1", Some(&right)),
            Err(SyncError::Conflict(_))
        ));

        let equal_transport = InMemoryTransport::default();
        e.put(&equal_transport, &base).unwrap();
        let same_version = SyncObject::new(
            "workflow-1",
            SyncObjectKind::Workflow,
            json!({"tampered":true}),
            1,
            "device-a",
        );
        e.put(&equal_transport, &same_version).unwrap();
        assert_eq!(
            e.get(&equal_transport, "workflow-1", None)
                .unwrap()
                .unwrap()
                .payload,
            base.payload
        );
    }

    #[test]
    fn merge_distinguishes_delete_from_explicit_null_and_serializes_toml() {
        let base = SyncObject::new("x", SyncObjectKind::Settings, json!({"a":1,"b":1}), 1, "a");
        let left = SyncObject::new("x", SyncObjectKind::Settings, json!({"b":1}), 2, "a");
        let right = SyncObject::new("x", SyncObjectKind::Settings, json!({"a":1,"b":2}), 2, "b");
        let MergeOutcome::Merged(merged) = merge_objects(&base, &left, &right).unwrap() else {
            panic!()
        };
        assert!(!merged.payload.as_object().unwrap().contains_key("a"));
        let toml_base = SyncObject::new(
            "t",
            SyncObjectKind::Settings,
            Value::String("name = \"base\"\n".into()),
            1,
            "a",
        )
        .with_format(ObjectFormat::Toml);
        let toml_left = SyncObject::new(
            "t",
            SyncObjectKind::Settings,
            Value::String("name = \"left\"\n".into()),
            2,
            "a",
        )
        .with_format(ObjectFormat::Toml);
        let toml_right = SyncObject::new(
            "t",
            SyncObjectKind::Settings,
            Value::String("name = \"right\"\n".into()),
            2,
            "b",
        )
        .with_format(ObjectFormat::Toml);
        assert!(matches!(
            merge_objects(&toml_base, &toml_left, &toml_right).unwrap(),
            MergeOutcome::Conflict(_)
        ));
    }

    #[test]
    fn local_fs_uses_url_safe_unicode_object_keys() {
        let dir = tempfile::tempdir().unwrap();
        let transport = LocalFsTransport::new(dir.path()).unwrap();
        let e = engine();
        let object = SyncObject::new(
            "wo测试",
            SyncObjectKind::Workflow,
            json!({"x":1}),
            1,
            "device-a",
        );
        e.put(&transport, &object).unwrap();
        assert_eq!(e.get(&transport, "wo测试", None).unwrap().unwrap(), object);
        assert_eq!(transport.list().unwrap(), vec!["wo测试"]);
    }

    #[test]
    fn corrupt_remote_does_not_replace_last_valid_local() {
        let e = engine();
        let transport = InMemoryTransport::default();
        let object = SyncObject::new(
            "x",
            SyncObjectKind::Workflow,
            json!({"ok":true}),
            1,
            "device-a",
        );
        e.put(&transport, &object).unwrap();
        transport.corrupt("x");
        let local = object.clone();
        assert!(e.get(&transport, "x", Some(&local)).is_err());
        assert_eq!(local.payload, json!({"ok":true}));
    }

    #[test]
    fn sync_schema_conformance_files_are_fail_closed() {
        let root =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../protocols/sync-schema");
        for relative in [
            "conformance/valid.json",
            "golden/manifest-v1.json",
            "golden/sync-object-v1.json",
        ] {
            let json = std::fs::read_to_string(root.join(relative)).unwrap();
            let blob: EncryptedBlob = serde_json::from_str(&json).unwrap();
            assert_eq!(blob.schema_version, SCHEMA_VERSION);
        }
        for relative in [
            "conformance/invalid.json",
            "conformance/unknown-field.json",
            "conformance/oversized.json",
        ] {
            let json = std::fs::read_to_string(root.join(relative)).unwrap();
            assert!(
                serde_json::from_str::<EncryptedBlob>(&json).is_err(),
                "{relative}"
            );
        }
        let manifest: Manifest = serde_json::from_str(
            r#"{"schema_version":1,"manifest_id":"settings.manifest","objects":["x"],"root_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#,
        )
        .unwrap();
        assert_eq!(manifest.objects, vec!["x"]);
        assert!(serde_json::from_str::<Manifest>(
            r#"{"schema_version":1,"manifest_id":"x","objects":[],"root_hash":"","unknown":true}"#,
        )
        .is_err());
    }

    #[test]
    fn unknown_kind_and_jwt_secret_detection_fail_closed() {
        assert!(SyncObjectKind::try_from("keyjump").is_err());
        assert!(SyncObjectKind::try_from("surveyjson").is_err());
        assert!(!crate::model::contains_secret("keyjump"));
        assert!(!crate::model::contains_secret("surveyjson"));
        assert!(crate::model::contains_secret(
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature"
        ));
        assert!(crate::model::contains_secret(
            "prefix eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature suffix"
        ));
    }

    #[test]
    fn conflict_center_diff_and_resolution_keep_local_remote_manual_merge() {
        let transport = InMemoryTransport::default();
        let local_engine = SyncEngine::new("local", [7; 32]);
        let remote_engine = SyncEngine::new("remote", [7; 32]);
        let base = SyncObject::new(
            "conflict",
            SyncObjectKind::Settings,
            json!({"x": 1}),
            1,
            "local",
        );
        local_engine.put(&transport, &base).unwrap();
        let mut remote_vector = base.version_vector.clone();
        remote_vector.0.insert("remote".into(), 1);
        let remote = SyncObject::new(
            "conflict",
            SyncObjectKind::Settings,
            json!({"x": 3}),
            1,
            "remote",
        )
        .with_version_vector(remote_vector);
        remote_engine.put(&transport, &remote).unwrap();
        let mut local_vector = base.version_vector.clone();
        local_vector.0.insert("local".into(), 2);
        let local = base.clone().with_version_vector(local_vector);
        assert!(matches!(
            local_engine.get(&transport, "conflict", Some(&local)),
            Err(SyncError::Conflict(_))
        ));
        let conflicts = local_engine.conflicts().unwrap();
        assert_eq!(conflicts.len(), 1);
        assert_eq!(
            local_engine
                .conflict_diff(&conflicts[0].id)
                .unwrap()
                .fields
                .len(),
            1
        );
        let resolved = local_engine
            .resolve_conflict(
                &conflicts[0].id,
                ResolutionChoice::ManualMerge(json!({"x": 2})),
            )
            .unwrap();
        assert_eq!(resolved.payload, json!({"x": 2}));
        assert_eq!(local_engine.offline_queue().unwrap().len(), 1);
        local_engine.flush_offline(&transport).unwrap();
        assert!(local_engine.conflicts().unwrap().is_empty());
    }

    #[test]
    fn offline_queue_is_bounded_and_persistent() {
        let engine = SyncEngine::new_with_queue_capacity("a", [7; 32], 1);
        let first = SyncObject::new("one", SyncObjectKind::Workflow, json!({"x": 1}), 1, "a");
        let second = SyncObject::new("two", SyncObjectKind::Workflow, json!({"x": 2}), 1, "a");
        engine
            .enqueue_blob(engine.encrypt_object(&first).unwrap())
            .unwrap();
        assert!(matches!(
            engine.enqueue_blob(engine.encrypt_object(&second).unwrap()),
            Err(SyncError::QueueFull)
        ));
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("queue.json");
        engine.save_offline_queue(&path).unwrap();
        let restored = SyncEngine::new("a", [7; 32]);
        restored.load_offline_queue(&path, 2).unwrap();
        assert_eq!(restored.offline_queue().unwrap().len(), 1);
    }

    #[test]
    fn database_files_and_wal_magic_are_never_transferable() {
        for id in [
            "catalog.db",
            "files.db-wal",
            "clipboard.db-shm",
            "audit.db-journal",
            "secrets.pem",
            "device.key",
            ".env",
        ] {
            assert!(crate::model::transfer_key_is_allowed(id).is_err(), "{id}");
        }
        for magic in [[0x37, 0x7f, 0x06, 0x82], [0x37, 0x7f, 0x06, 0x83]] {
            assert!(crate::transport::validate_blob_id("attachment", &magic).is_err());
        }
        let object = SyncObject::new(
            "safe",
            SyncObjectKind::Settings,
            Value::String("SQLite format 3\0".into()),
            1,
            "device-a",
        );
        assert!(engine().encrypt_object(&object).is_err());
        let payload_path = SyncObject::new(
            "safe-payload",
            SyncObjectKind::Settings,
            json!({"path": "catalog.db"}),
            1,
            "device-a",
        );
        assert!(engine().encrypt_object(&payload_path).is_err());
    }

    #[test]
    fn repeated_conflict_polling_updates_one_record() {
        let transport = InMemoryTransport::default();
        let engine_a = SyncEngine::new("a", [7; 32]);
        let engine_b = SyncEngine::new("b", [7; 32]);
        let base = SyncObject::new("dedup", SyncObjectKind::Settings, json!({"x": 1}), 1, "a");
        engine_a.put(&transport, &base).unwrap();
        let mut left_vector = base.version_vector.clone();
        left_vector.0.insert("a".into(), 2);
        let left = base.clone().with_version_vector(left_vector);
        engine_a.put(&transport, &left).unwrap();
        let mut right_vector = base.version_vector.clone();
        right_vector.0.insert("b".into(), 1);
        let right = SyncObject::new("dedup", SyncObjectKind::Settings, json!({"x": 2}), 1, "b")
            .with_version_vector(right_vector);
        assert!(engine_b.get(&transport, "dedup", Some(&right)).is_err());
        assert!(engine_b.get(&transport, "dedup", Some(&right)).is_err());
        assert_eq!(engine_b.conflicts().unwrap().len(), 1);
    }
}
