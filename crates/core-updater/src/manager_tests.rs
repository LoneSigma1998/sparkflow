    use super::*;
    use crate::manifest::{ManifestError, ReleaseManifest};
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};
    use sparkflow_core_audit::{AuditLog, AuditQuery, AuditRecord};
    use std::{collections::HashMap, fs, path::Path, sync::Arc};
    use tempfile::TempDir;

    fn version(value: &str) -> SemVer {
        value.parse().expect("valid test version")
    }

    fn signed_manifest(
        key: &SigningKey,
        version_text: &str,
        bytes: &[u8],
    ) -> SignedReleaseManifest {
        let artifact = ReleaseArtifact {
            platform: TargetPlatform::current().expect("supported test platform"),
            url: "https://updates.example.com/releases/sparkflow.bin".to_owned(),
            sha256: hex::encode(Sha256::digest(bytes)),
            size_bytes: bytes.len() as u64,
        };
        SignedReleaseManifest::sign(
            ReleaseManifest {
                schema_version: 1,
                version: version(version_text),
                channel: ReleaseChannel::Stable,
                published_at_unix_ms: 1,
                min_supported_version: version("0.0.0"),
                release_notes: "test".to_owned(),
                artifacts: vec![artifact],
            },
            "release-key",
            key,
        )
    }

    fn manager(temp: &TempDir, key: &SigningKey) -> UpdateManager {
        let mut keys = HashMap::new();
        keys.insert("release-key".to_owned(), key.verifying_key());
        UpdateManager::with_policy(
            temp.path(),
            version("1.0.0"),
            ReleaseChannel::Stable,
            TrustStore::new(keys),
        )
        .expect("manager")
    }

    fn make_current(manager: &UpdateManager, bytes: &[u8]) {
        fs::create_dir_all(manager.current_path()).expect("current directory");
        fs::write(manager.current_path().join(ARTIFACT_FILE), bytes).expect("old artifact");
    }

    fn event_types(records: Vec<AuditRecord>) -> Vec<String> {
        records
            .into_iter()
            .map(|record| record.event_type)
            .collect()
    }

    #[test]
    fn signed_manifest_rejects_tampering_revocation_and_policy_errors() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let temp = TempDir::new().expect("temp");
        let manager = manager(&temp, &key);
        let bytes = b"new version";
        let mut manifest = signed_manifest(&key, "1.1.0", bytes);
        assert!(matches!(
            manager.check_update(&manifest),
            Ok(UpdateCheckResult::Available(_))
        ));

        manifest.manifest.release_notes.push('!');
        assert!(matches!(
            manager.check_update(&manifest),
            Err(UpdateError::Manifest(
                ManifestError::SignatureVerificationFailed
            ))
        ));

        let revoked = TrustStore::new(HashMap::from([(
            "release-key".to_owned(),
            key.verifying_key(),
        )]))
        .with_revoked_key_id("release-key");
        let revoked_manager = UpdateManager::with_policy(
            temp.path().join("revoked"),
            version("1.0.0"),
            ReleaseChannel::Stable,
            revoked,
        )
        .expect("revoked manager");
        let manifest = signed_manifest(&key, "1.1.0", bytes);
        assert!(matches!(
            revoked_manager.check_update(&manifest),
            Err(UpdateError::Manifest(ManifestError::RevokedKey(_)))
        ));

        let downgrade = signed_manifest(&key, "1.0.0", bytes);
        assert!(matches!(
            manager.check_update(&downgrade),
            Err(UpdateError::Manifest(ManifestError::Downgrade { .. }))
        ));
        let prerelease = signed_manifest(&key, "1.0.0-beta.1", bytes);
        assert!(matches!(
            manager.check_update(&prerelease),
            Err(UpdateError::Manifest(ManifestError::Downgrade { .. }))
        ));
        let stable_prerelease = signed_manifest(&key, "1.1.0-beta.1", bytes);
        assert!(matches!(
            manager.check_update(&stable_prerelease),
            Err(UpdateError::Manifest(ManifestError::StablePrerelease))
        ));

        let mut beta = signed_manifest(&key, "1.1.0", bytes);
        beta.manifest.channel = ReleaseChannel::Beta;
        beta.signature_hex = hex::encode(
            key.sign(&beta.manifest.canonical_json().expect("json"))
                .to_bytes(),
        );
        assert!(matches!(
            manager.check_update(&beta),
            Err(UpdateError::Manifest(ManifestError::ChannelMismatch { .. }))
        ));

        let revoked_public = TrustStore::new(HashMap::from([(
            "release-key".to_owned(),
            key.verifying_key(),
        )]))
        .with_revoked_public_key(key.verifying_key());
        let revoked_public_manager = UpdateManager::with_policy(
            temp.path().join("revoked-public"),
            version("1.0.0"),
            ReleaseChannel::Stable,
            revoked_public,
        )
        .expect("revoked public manager");
        let manifest = signed_manifest(&key, "1.1.0", bytes);
        assert!(matches!(
            revoked_public_manager.check_update(&manifest),
            Err(UpdateError::Manifest(ManifestError::RevokedKey(_)))
        ));
    }

    #[test]
    fn stage_rejects_length_and_digest_mismatches() {
        let key = SigningKey::from_bytes(&[8; 32]);
        let temp = TempDir::new().expect("temp");
        let mut manager = manager(&temp, &key);
        let manifest = signed_manifest(&key, "1.1.0", b"expected");
        assert!(matches!(
            manager.stage_update(&manifest, b"wrong"),
            Err(UpdateError::ArtifactLengthMismatch { .. })
        ));
        let mut wrong_digest = signed_manifest(&key, "1.1.0", b"expected");
        wrong_digest.manifest.artifacts[0].sha256 = hex::encode([0_u8; 32]);
        wrong_digest.signature_hex = hex::encode(
            key.sign(&wrong_digest.manifest.canonical_json().expect("json"))
                .to_bytes(),
        );
        assert!(matches!(
            manager.stage_update(&wrong_digest, b"expected"),
            Err(UpdateError::ArtifactDigestMismatch { .. })
        ));
    }

    #[test]
    fn health_success_switches_real_files_and_manual_rollback_restores_them() {
        let key = SigningKey::from_bytes(&[9; 32]);
        let temp = TempDir::new().expect("temp");
        let mut manager = manager(&temp, &key);
        make_current(&manager, b"old version");
        let manifest = signed_manifest(&key, "1.1.0", b"new version");
        manager
            .stage_update(&manifest, b"new version")
            .expect("stage");
        manager
            .apply_with_health_probe(|path: &Path| {
                assert_eq!(
                    fs::read(path.join(ARTIFACT_FILE)).expect("new file"),
                    b"new version"
                );
                Ok(())
            })
            .expect("apply");
        assert_eq!(
            fs::read(manager.current_path().join(ARTIFACT_FILE)).expect("current"),
            b"new version"
        );
        assert_eq!(
            fs::read(manager.previous_path().join(ARTIFACT_FILE)).expect("previous"),
            b"old version"
        );
        manager.rollback().expect("manual rollback");
        assert_eq!(
            fs::read(manager.current_path().join(ARTIFACT_FILE)).expect("restored"),
            b"old version"
        );
        manager.audit_log().verify_chain().expect("audit chain");
        let records = manager
            .audit_log()
            .query(&AuditQuery::default())
            .expect("audit records");
        assert_eq!(
            event_types(records),
            vec![
                "updater.applied".to_owned(),
                "updater.manual_rollback".to_owned()
            ]
        );
    }

    #[test]
    fn health_failure_atomically_restores_old_files_and_records_diagnostic() {
        let key = SigningKey::from_bytes(&[10; 32]);
        let temp = TempDir::new().expect("temp");
        let mut manager = manager(&temp, &key);
        make_current(&manager, b"old version");
        let manifest = signed_manifest(&key, "1.1.0", b"broken version");
        manager
            .stage_update(&manifest, b"broken version")
            .expect("stage");
        let result = manager.apply_with_health_probe(|_: &Path| Err("startup failed".to_owned()));
        assert!(matches!(
            result,
            Err(UpdateError::HealthProbeFailedRolledBack { ref reason }) if reason == "startup failed"
        ));
        assert_eq!(
            fs::read(manager.current_path().join(ARTIFACT_FILE)).expect("restored"),
            b"old version"
        );
        assert!(
            manager
                .root_path()
                .join("health_probe_failure.json")
                .is_file()
        );
        manager.audit_log().verify_chain().expect("audit chain");
        let records = manager
            .audit_log()
            .query(&AuditQuery::with_event_type("updater.auto_rollback"))
            .expect("rollback audit");
        assert_eq!(records.len(), 1);
        assert!(matches!(
            manager.rollback(),
            Err(UpdateError::RollbackUnavailable)
        ));
        assert_eq!(
            fs::read(manager.current_path().join(ARTIFACT_FILE)).expect("still restored"),
            b"old version"
        );
    }

    #[test]
    fn rollback_without_previous_never_touches_current() {
        let key = SigningKey::from_bytes(&[12; 32]);
        let temp = TempDir::new().expect("temp");
        let mut manager = manager(&temp, &key);
        assert!(!manager.previous_path().exists());
        assert!(matches!(
            manager.rollback(),
            Err(UpdateError::RollbackUnavailable)
        ));
        assert!(manager.current_path().is_dir());
        assert!(!manager.current_path().join(ARTIFACT_FILE).exists());

        fs::write(manager.current_path().join(ARTIFACT_FILE), b"current version")
            .expect("current artifact");
        fs::create_dir_all(manager.previous_path()).expect("invalid previous");
        assert!(matches!(
            manager.rollback(),
            Err(UpdateError::RollbackUnavailable)
        ));
        assert_eq!(
            fs::read(manager.current_path().join(ARTIFACT_FILE)).expect("untouched current"),
            b"current version"
        );
    }

    #[test]
    fn first_install_has_no_rollback_and_keeps_current_intact() {
        let key = SigningKey::from_bytes(&[13; 32]);
        let temp = TempDir::new().expect("temp");
        let mut manager = manager(&temp, &key);
        let manifest = signed_manifest(&key, "1.1.0", b"first version");
        manager
            .stage_update(&manifest, b"first version")
            .expect("stage");
        manager
            .apply_with_health_probe(|_: &Path| Ok(()))
            .expect("apply");
        assert!(!manager.previous_path().exists());
        assert!(matches!(
            manager.rollback(),
            Err(UpdateError::RollbackUnavailable)
        ));
        assert_eq!(
            fs::read(manager.current_path().join(ARTIFACT_FILE)).expect("current"),
            b"first version"
        );
    }

    #[test]
    fn tampered_staging_is_rejected_before_current_switch() {
        let key = SigningKey::from_bytes(&[14; 32]);
        let temp = TempDir::new().expect("temp");
        let mut manager = manager(&temp, &key);
        make_current(&manager, b"old version");
        let manifest = signed_manifest(&key, "1.1.0", b"new version");
        manager
            .stage_update(&manifest, b"new version")
            .expect("stage");
        fs::write(
            manager.staging_path().join(ARTIFACT_FILE),
            b"tampered version",
        )
        .expect("tamper staging");
        assert!(manager.apply_with_health_probe(|_: &Path| Ok(())).is_err());
        assert_eq!(
            fs::read(manager.current_path().join(ARTIFACT_FILE)).expect("old current"),
            b"old version"
        );
        assert!(!manager.previous_path().exists());
    }

    #[test]
    fn shared_audit_log_receives_update_events() {
        let key = SigningKey::from_bytes(&[15; 32]);
        let temp = TempDir::new().expect("temp");
        let audit =
            Arc::new(AuditLog::open(temp.path().join("shared-audit.sqlite")).expect("audit"));
        let root = temp.path().join("manager");
        let mut keys = HashMap::new();
        keys.insert("release-key".to_owned(), key.verifying_key());
        let mut manager = UpdateManager::with_audit_log(
            &root,
            version("1.0.0"),
            ReleaseChannel::Stable,
            TrustStore::new(keys),
            Arc::clone(&audit),
        )
        .expect("manager");
        let manifest = signed_manifest(&key, "1.1.0", b"shared audit");
        manager
            .stage_update(&manifest, b"shared audit")
            .expect("stage");
        manager
            .apply_with_health_probe(|_: &Path| Ok(()))
            .expect("apply");
        audit.verify_chain().expect("shared chain");
        assert_eq!(
            audit
                .query(&AuditQuery::with_event_type("updater.applied"))
                .expect("event")
                .len(),
            1
        );
    }
