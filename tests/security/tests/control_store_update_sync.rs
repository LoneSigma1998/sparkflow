use ed25519_dalek::SigningKey;
use prost::Message;
use serde_json::json;
use sha2::{Digest, Sha256};
use sparkflow_alfred_importer::{AlfredImporter, ImportLimits};
use sparkflow_core_audit::AuditLog;
use sparkflow_core_capability::EffectClass;
use sparkflow_core_control_plane::{
    ControlPlaneConfig, ControlPlaneService, GenericControlPlaneServer, read_frame, write_frame,
};
use sparkflow_core_protocol::{
    ControlPlaneRpcEnvelope, Hello, HelloAck, PROTOCOL_MAJOR, PROTOCOL_MINOR, ProtocolVersion,
    SessionToken, TokenError,
};
use sparkflow_core_store::{
    CapabilityClaim, ExtensionStore, PackageManifest, SignedPackageEnvelope, StoreError,
    TrustedKeyring,
};
use sparkflow_core_sync::{
    InMemoryTransport, LocalFsTransport, RemoteEndpointPolicy, SyncEngine, SyncObject,
    SyncObjectKind, SyncTransport,
};
use sparkflow_core_updater::{
    ReleaseArtifact, ReleaseChannel, ReleaseManifest, SemVer, SignedReleaseManifest,
    TargetPlatform, TrustStore, UpdateError, UpdateManager,
};
use sparkflow_package_signer::{sign_package, verify_package};
use std::collections::HashMap;
use std::fs;
use std::io::Cursor;
use std::sync::Arc;

fn envelope(method: &str, payload: serde_json::Value) -> ControlPlaneRpcEnvelope {
    ControlPlaneRpcEnvelope {
        request_id: method.into(),
        version: Some(ProtocolVersion {
            major: PROTOCOL_MAJOR,
            minor: PROTOCOL_MINOR,
            revision: String::new(),
        }),
        session_id: vec![1; 32],
        session_token: vec![1; 32],
        method: method.into(),
        payload: serde_json::to_vec(&payload).expect("payload"),
        limit: None,
    }
}

#[test]
fn launch_tokens_are_one_time_and_expiry_is_enforced() {
    let bytes = [7_u8; 32];
    let token = SessionToken::from_plaintext_with_expiry(&bytes, 100).expect("token");
    assert_eq!(token.consume_at(&bytes, 100), Err(TokenError::Expired));
    let token = SessionToken::from_plaintext_with_expiry(&bytes, u64::MAX).expect("token");
    token.consume_at(&bytes, 1).expect("first consume");
    assert_eq!(
        token.consume_at(&bytes, 1),
        Err(TokenError::AlreadyConsumed)
    );
}

#[test]
fn control_plane_rotates_sessions_and_rejects_the_previous_session_id() {
    struct MemoryStream {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }
    impl std::io::Read for MemoryStream {
        fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
            self.input.read(bytes)
        }
    }
    impl std::io::Write for MemoryStream {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.output.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    fn hello(token: &[u8]) -> Vec<u8> {
        let hello = Hello {
            version: Some(ProtocolVersion {
                major: PROTOCOL_MAJOR,
                minor: PROTOCOL_MINOR,
                revision: String::new(),
            }),
            peer_id: "security-test".into(),
            capabilities: Some(ControlPlaneConfig::default().capabilities),
            one_time_session_token: token.to_vec(),
        };
        let mut encoded = Vec::new();
        hello.encode(&mut encoded).expect("encode hello");
        let mut framed = Vec::new();
        write_frame(&mut framed, &encoded, 4 * 1024 * 1024).expect("frame hello");
        framed
    }
    fn run_handshake(server: &GenericControlPlaneServer, token: &[u8]) -> HelloAck {
        let mut stream = MemoryStream {
            input: Cursor::new(hello(token)),
            output: Vec::new(),
        };
        let _ = server.serve_stream(&mut stream);
        let frame =
            read_frame(&mut Cursor::new(stream.output), 4 * 1024 * 1024).expect("ack frame");
        HelloAck::decode(frame.as_slice()).expect("decode ack")
    }

    let launch = [5_u8; 32];
    let validator = SessionToken::from_plaintext_with_expiry(&launch, u64::MAX).expect("token");
    let server = GenericControlPlaneServer::new(
        validator,
        Arc::new(ControlPlaneService::default()),
        ControlPlaneConfig::default(),
    )
    .expect("server");
    let first = run_handshake(&server, &launch);
    assert!(first.accepted);
    let second = run_handshake(&server, &first.session_id);
    assert!(second.accepted);
    assert_ne!(first.session_id, second.session_id);
    let replay = run_handshake(&server, &first.session_id);
    assert!(!replay.accepted, "rotated session id must be invalidated");
}

#[test]
fn control_plane_unknown_methods_fields_and_audit_tampering_fail_closed() {
    let service = ControlPlaneService::default();
    assert_eq!(
        service
            .call(&envelope("rpc.unknown", json!({})))
            .expect("reply")
            .status_code,
        404
    );
    assert_eq!(
        service
            .call(&envelope("workflow.list", json!({"unknown": true})))
            .expect("reply")
            .status_code,
        400
    );
    let file = tempfile::NamedTempFile::new().expect("db");
    let path = file.path().to_path_buf();
    let audit = AuditLog::open(&path).expect("audit");
    audit
        .append_value("security.test", json!({"ok": true}))
        .expect("append");
    audit.verify_chain().expect("chain before tampering");
    drop(audit);
    let mut bytes = fs::read(&path).expect("read sqlite");
    if let Some(offset) = bytes.windows(4).position(|chunk| chunk == b"true") {
        bytes[offset..offset + 4].copy_from_slice(b"xxxx");
    } else {
        panic!("audit payload fixture not present");
    }
    fs::write(&path, bytes).expect("tamper");
    let reopened = AuditLog::open(&path).expect("reopen");
    let verification = reopened.verify_chain();
    assert!(
        verification.is_err(),
        "tampered audit chain unexpectedly verified: {verification:?}"
    );
}

fn package(
    key: &SigningKey,
    id: &str,
    version: &str,
    payload: &[u8],
    effect: EffectClass,
) -> SignedPackageEnvelope {
    let manifest = PackageManifest {
        id: id.into(),
        name: id.into(),
        version: version.into(),
        publisher_id: "publisher".into(),
        canonical_workflow_hash: format!("workflow-{version}"),
        dependency_lock_hash: format!("deps-{version}"),
        artifact_sha256: hex::encode(Sha256::digest(payload)),
        capabilities: vec![CapabilityClaim {
            name: "files.read".into(),
            resources: vec!["/tmp/file".into()],
            effect,
        }],
        entitlement_product: None,
        min_core_version: "1.0.0".into(),
    };
    SignedPackageEnvelope::sign(manifest, payload.to_vec(), "key-1", key).expect("signed package")
}

#[test]
fn package_signature_store_chain_rejects_tampering_revocation_and_install_bypass() {
    let key = SigningKey::from_bytes(&[3; 32]);
    let mut keyring = TrustedKeyring::new();
    keyring.insert("key-1", key.verifying_key());
    let base = package(&key, "pkg", "1.0.0", b"payload-v1", EffectClass::Pure);
    base.verify(&keyring)
        .expect("real signer -> store verification");
    let mut empty = base.clone();
    empty.payload_bytes.clear();
    assert!(matches!(
        empty.verify(&keyring),
        Err(StoreError::ArtifactHashMismatch { .. })
    ));
    keyring.revoke("key-1");
    assert!(matches!(
        base.verify(&keyring),
        Err(StoreError::RevokedKey(_))
    ));
    let root = tempfile::tempdir().expect("store root");
    let audit = Arc::new(AuditLog::open_in_memory().expect("audit"));
    let mut store = ExtensionStore::with_audit_log(root.path(), Arc::clone(&audit)).expect("store");
    let mut trusted = TrustedKeyring::new();
    trusted.insert("key-1", key.verifying_key());
    store.install(&base, &trusted).expect("install once");
    assert!(matches!(
        store.install(&base, &trusted),
        Err(StoreError::AlreadyInstalled(_))
    ));
    let escalated = package(
        &key,
        "pkg",
        "2.0.0",
        b"payload-v2",
        EffectClass::Irreversible,
    );
    assert!(matches!(
        store.upgrade(&escalated, &trusted, None),
        Err(StoreError::PrivilegeEscalationRequiresReapproval(_))
    ));
    assert!(matches!(
        store.upgrade(&base, &trusted, None),
        Err(StoreError::HistoricalVersionImmutable(_))
    ));
}

#[test]
fn package_signer_and_core_store_form_a_real_end_to_end_signature_loop() {
    let package_dir = tempfile::tempdir().expect("package directory");
    fs::write(
        package_dir.path().join("manifest.json"),
        r#"{"id":"signed.pkg","name":"Signed package","version":"1.0.0","publisher_id":"publisher","canonical_workflow_hash":"","dependency_lock_hash":"","artifact_sha256":"","capabilities":[],"entitlement_product":null,"min_core_version":"1.0.0"}"#,
    )
    .expect("manifest");
    fs::write(
        package_dir.path().join("workflow.toml"),
        "schema_version = 1\nid = \"signed.pkg\"\nname = \"Signed\"\n\n[[nodes]]\nid = \"start\"\nkind = \"start\"\n",
    )
    .expect("workflow");
    fs::write(package_dir.path().join("dependency-lock.json"), "{}\n").expect("lock");
    let key = [17_u8; 32];
    let private = package_dir.path().join("private.key");
    let public = package_dir.path().join("public.key");
    fs::write(&private, hex::encode(key)).expect("private key");
    fs::write(
        &public,
        hex::encode(SigningKey::from_bytes(&key).verifying_key().to_bytes()),
    )
    .expect("public key");
    let envelope_dir = tempfile::tempdir().expect("envelope directory");
    let envelope_path = envelope_dir.path().join("signed-envelope.json");
    let envelope = sign_package(
        package_dir.path(),
        &private,
        "publisher-key",
        &envelope_path,
    )
    .expect("package signer signs real package");
    assert_eq!(envelope.manifest.id, "signed.pkg");
    let verified = verify_package(&envelope_path, package_dir.path(), &public)
        .expect("core-store verifies signer output");
    assert_eq!(verified.payload_bytes, envelope.payload_bytes);
}

#[test]
fn alfred_importer_rejects_zip_slip_paths_and_malformed_archive_payloads() {
    // The importer exposes the same path scanner through real archive admission.
    let importer = AlfredImporter::new(ImportLimits {
        max_archive_bytes: 1024,
        max_files: 2,
        max_uncompressed_bytes: 16,
    });
    let output = tempfile::tempdir().expect("output");
    assert!(
        importer
            .import_bytes(b"PK\x03\x04malformed", None, output.path())
            .is_err()
    );

    let strict = AlfredImporter::new(ImportLimits {
        max_archive_bytes: 4096,
        max_files: 8,
        max_uncompressed_bytes: 512,
    });
    assert!(
        strict
            .import_bytes(
                include_bytes!("../fixtures/zip_slip.alfredworkflow"),
                None,
                output.path(),
            )
            .is_err()
    );
    assert!(
        strict
            .import_bytes(
                include_bytes!("../fixtures/symlink.alfredworkflow"),
                None,
                output.path(),
            )
            .is_err()
    );
    assert!(
        strict
            .import_bytes(
                include_bytes!("../fixtures/zip_bomb.alfredworkflow"),
                None,
                output.path(),
            )
            .is_err()
    );

    let result = strict
        .import_bytes(
            include_bytes!("../fixtures/toml_injection.alfredworkflow"),
            None,
            output.path(),
        )
        .expect("TOML strings are serialized as data");
    let workflow = sparkflow_core_ir::parse_workflow(
        &fs::read_to_string(result.workflow_path).expect("workflow output"),
    )
    .expect("sanitized workflow parses");
    assert_eq!(workflow.nodes.len(), 1);
    assert!(
        workflow
            .nodes
            .iter()
            .all(|node| !matches!(node.kind, sparkflow_core_ir::NodeKind::Publish))
    );
}

fn release(
    key: &SigningKey,
    version: SemVer,
    channel: ReleaseChannel,
    platform: TargetPlatform,
    bytes: &[u8],
) -> SignedReleaseManifest {
    SignedReleaseManifest::sign(
        ReleaseManifest {
            schema_version: 1,
            version,
            channel,
            published_at_unix_ms: 1,
            min_supported_version: SemVer::new(1, 0, 0),
            release_notes: "fixture".into(),
            artifacts: vec![ReleaseArtifact {
                platform,
                url: "https://updates.example.test/artifact.bin".into(),
                sha256: hex::encode(Sha256::digest(bytes)),
                size_bytes: bytes.len() as u64,
            }],
        },
        "update-key",
        key,
    )
}

#[test]
fn updater_rejects_signature_tamper_downgrade_prerelease_and_bad_staging() {
    let key = SigningKey::from_bytes(&[9; 32]);
    let platform = TargetPlatform::current().expect("supported test platform");
    let mut trusted = HashMap::new();
    trusted.insert("update-key".into(), key.verifying_key());
    let root = tempfile::tempdir().expect("updater root");
    let mut manager = UpdateManager::with_policy(
        root.path(),
        SemVer::new(1, 0, 0),
        ReleaseChannel::Stable,
        TrustStore::new(trusted),
    )
    .expect("manager");
    fs::write(manager.current_path().join("artifact.bin"), b"current").expect("current");
    let mut signed = release(
        &key,
        SemVer::new(1, 1, 0),
        ReleaseChannel::Stable,
        platform,
        b"next",
    );
    signed.signature_hex.replace_range(0..2, "00");
    assert!(manager.check_update(&signed).is_err());
    assert!(
        manager
            .check_update(&release(
                &key,
                SemVer::new(0, 9, 0),
                ReleaseChannel::Stable,
                platform,
                b"old"
            ))
            .is_err()
    );
    assert!(
        manager
            .check_update(&release(
                &key,
                SemVer::parse("1.2.0-beta.1").expect("semver"),
                ReleaseChannel::Stable,
                platform,
                b"beta"
            ))
            .is_err()
    );
    let valid = release(
        &key,
        SemVer::new(1, 1, 0),
        ReleaseChannel::Stable,
        platform,
        b"next",
    );
    manager.stage_update(&valid, b"next").expect("stage");
    fs::write(manager.staging_path().join("artifact.bin"), b"tampered").expect("tamper staging");
    assert!(
        manager
            .apply_with_health_probe(|_: &std::path::Path| Ok(()))
            .is_err()
    );
    assert_eq!(
        fs::read(manager.current_path().join("artifact.bin")).expect("current"),
        b"current"
    );
}

#[test]
fn updater_empty_previous_rollback_and_health_probe_are_non_destructive() {
    let key = SigningKey::from_bytes(&[10; 32]);
    let platform = TargetPlatform::current().expect("supported test platform");
    let mut trusted = HashMap::new();
    trusted.insert("update-key".into(), key.verifying_key());
    let root = tempfile::tempdir().expect("root");
    let mut manager = UpdateManager::with_policy(
        root.path(),
        SemVer::new(1, 0, 0),
        ReleaseChannel::Stable,
        TrustStore::new(trusted),
    )
    .expect("manager");
    fs::write(manager.current_path().join("artifact.bin"), b"current").expect("current");
    assert!(matches!(
        manager.rollback(),
        Err(UpdateError::RollbackUnavailable)
    ));
    let valid = release(
        &key,
        SemVer::new(1, 1, 0),
        ReleaseChannel::Stable,
        platform,
        b"next",
    );
    manager.stage_update(&valid, b"next").expect("stage");
    assert!(matches!(
        manager.apply_with_health_probe(|_: &std::path::Path| Err("probe failed".into())),
        Err(UpdateError::HealthProbeFailedRolledBack { .. })
    ));
    assert_eq!(
        fs::read(manager.current_path().join("artifact.bin")).expect("restored"),
        b"current"
    );
}

#[test]
fn sync_rejects_raw_databases_bad_ciphertext_and_private_git_schemes() {
    let directory = tempfile::tempdir().expect("transport");
    let transport = LocalFsTransport::new(directory.path()).expect("transport");
    for (id, bytes) in [
        ("state.db", b"safe".as_slice()),
        ("state.sqlite-wal", b"safe".as_slice()),
        ("raw", b"SQLite format 3\0".as_slice()),
    ] {
        assert!(transport.put_blob(id, bytes).is_err(), "raw transfer {id}");
    }
    for url in [
        "ssh://git.example.test/repo",
        "git+ssh://git.example.test/repo",
        "ext::sh -c evil",
        "\\\\server\\share",
    ] {
        assert!(
            sparkflow_core_sync::GitSyncTransport::new(directory.path(), url).is_err(),
            "git url {url}"
        );
    }
    for url in [
        "https://169.254.169.254",
        "https://localhost.",
        "https://[::ffff:127.0.0.1]",
        "https://sync.example.test",
    ] {
        assert_eq!(
            RemoteEndpointPolicy::validate(url).is_ok(),
            url == "https://sync.example.test"
        );
    }
    let engine = SyncEngine::new("device-a", [4; 32]);
    let object = SyncObject::new(
        "workflow",
        SyncObjectKind::Workflow,
        json!({"name":"safe"}),
        1,
        "device-a",
    );
    let remote = InMemoryTransport::default();
    engine.put(&remote, &object).expect("put");
    remote.corrupt("workflow");
    assert!(engine.get(&remote, "workflow", Some(&object)).is_err());
    assert_eq!(
        engine
            .last_verified_local("workflow")
            .expect("verified")
            .expect("local"),
        object
    );
}
