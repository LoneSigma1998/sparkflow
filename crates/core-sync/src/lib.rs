//! Object-level E2EE synchronization with fail-closed transport handling.

mod crypto;
mod merge;
mod model;
mod transport;

pub use crypto::{RecoveryKey, SyncEngine, derive_recovery_key, generate_recovery_key};
pub use merge::{Conflict, MergeOutcome, merge_objects};
pub use model::{
    DeviceKeyEnvelope, EncryptedBlob, Manifest, ObjectFormat, SCHEMA_VERSION, SyncError,
    SyncObject, SyncObjectKind, VersionVector,
};
pub use transport::{InMemoryTransport, LocalFsTransport, SyncTransport};

impl SyncEngine {
    pub fn put<T: SyncTransport>(
        &self,
        transport: &T,
        object: &SyncObject,
    ) -> Result<(), SyncError> {
        transport.put(self.encrypt_object(object)?)
    }
    pub fn get<T: SyncTransport>(
        &self,
        transport: &T,
        id: &str,
        current: Option<&SyncObject>,
    ) -> Result<Option<SyncObject>, SyncError> {
        let Some(blob) = transport.get(id)? else {
            return Ok(None);
        };
        let remote = self.decrypt_object(&blob)?;
        let Some(local) = current else {
            return Ok(Some(remote));
        };
        if local.version_vector == remote.version_vector
            || local.version_vector.dominates(&remote.version_vector)
        {
            return Ok(Some(local.clone()));
        }
        if remote.version_vector.dominates(&local.version_vector) {
            return Ok(Some(remote));
        }
        Err(SyncError::Conflict(
            "concurrent version vectors require three-way merge".into(),
        ))
    }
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
}
