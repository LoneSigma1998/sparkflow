use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use sparkflow_core_capability::EffectClass;
use sparkflow_core_store::{
    CapabilityClaim, EntitlementError, EntitlementVerifier, ExtensionStore, PackageManifest,
    PermissionEscalationDiff, Reapproval, RegistrySource, SignedPackageEnvelope, StoreError,
    TrustedKeyring,
};
use tempfile::tempdir;

fn package(
    version: &str,
    capabilities: Vec<CapabilityClaim>,
    entitlement: Option<&str>,
) -> (PackageManifest, Vec<u8>) {
    let payload = format!("payload-{version}").into_bytes();
    let artifact_sha256 = hex::encode(Sha256::digest(&payload));
    (
        PackageManifest {
            id: "demo.extension".into(),
            name: "Demo Extension".into(),
            version: version.into(),
            publisher_id: "publisher".into(),
            canonical_workflow_hash: format!("workflow-{version}"),
            dependency_lock_hash: format!("lock-{version}"),
            artifact_sha256,
            capabilities,
            entitlement_product: entitlement.map(str::to_owned),
            min_core_version: "0.1.0".into(),
        },
        payload,
    )
}

fn signed(manifest: PackageManifest, payload: Vec<u8>, key: &SigningKey) -> SignedPackageEnvelope {
    SignedPackageEnvelope::sign(manifest, payload, "publisher-key", key).expect("sign")
}

#[test]
fn install_upgrade_reapproval_rollback_and_audit_chain_work() {
    let key = SigningKey::from_bytes(&[9; 32]);
    let mut keyring = TrustedKeyring::new();
    keyring.insert("publisher-key", key.verifying_key());
    let (first_manifest, first_payload) = package(
        "1.0.0",
        vec![CapabilityClaim {
            name: "files.read".into(),
            resources: vec!["/tmp/input".into()],
            effect: EffectClass::Pure,
        }],
        None,
    );
    let first = signed(first_manifest, first_payload, &key);
    let dir = tempdir().expect("tempdir");
    let mut store = ExtensionStore::new(dir.path()).expect("store");
    store.install(&first, &keyring).expect("install");

    let (second_manifest, second_payload) = package(
        "2.0.0",
        vec![CapabilityClaim {
            name: "files.read".into(),
            resources: vec!["/tmp/input".into(), "/tmp/private".into()],
            effect: EffectClass::Irreversible,
        }],
        None,
    );
    let second = signed(second_manifest, second_payload, &key);
    let diff = store.preview_upgrade(&second).expect("preview");
    assert!(diff.escalated);
    assert!(matches!(
        store.upgrade(&second, &keyring, None),
        Err(StoreError::PrivilegeEscalationRequiresReapproval(_))
    ));
    let approval = Reapproval::for_manifest(&second.manifest);
    store
        .upgrade(&second, &keyring, Some(&approval))
        .expect("upgrade");
    assert_eq!(
        store.rollback("demo.extension").expect("rollback").version,
        "1.0.0"
    );
    assert!(store.audit_log().verify_chain().is_ok());
}

#[test]
fn revoked_key_and_tampered_payload_fail_closed() {
    let key = SigningKey::from_bytes(&[3; 32]);
    let (manifest, payload) = package("1.0.0", Vec::new(), None);
    let envelope = signed(manifest, payload, &key);
    let mut keyring = TrustedKeyring::new();
    keyring.insert("publisher-key", key.verifying_key());
    keyring.revoke("publisher-key");
    assert!(matches!(
        envelope.verify(&keyring),
        Err(StoreError::RevokedKey(_))
    ));

    let mut trusted = TrustedKeyring::new();
    trusted.insert("publisher-key", key.verifying_key());
    let mut tampered = envelope.clone();
    tampered.payload_bytes.push(0);
    assert!(matches!(
        tampered.verify(&trusted),
        Err(StoreError::ArtifactHashMismatch { .. })
    ));
}

#[test]
fn registry_rejects_ssrf_targets_and_local_fixture_is_explicit() {
    for url in [
        "http://example.test/index.json",
        "https://127.0.0.1/index.json",
        "https://10.0.0.4/index.json",
        "https://169.254.169.254/latest",
        "https://service.internal/index.json",
        "https://localhost/index.json",
    ] {
        assert!(
            RegistrySource::StaticHttps { url: url.into() }
                .validate()
                .is_err(),
            "{url}"
        );
    }
    assert!(
        RegistrySource::LocalFixture {
            path: "/tmp/fixture".into()
        }
        .validate()
        .is_ok()
    );
}

struct License;
impl EntitlementVerifier for License {
    fn verify(&self, product: &str) -> Result<(), EntitlementError> {
        if product == "pro" {
            Ok(())
        } else {
            Err(EntitlementError::Expired(product.into()))
        }
    }
}

#[test]
fn entitlement_is_checked_independently_from_signature() {
    let key = SigningKey::from_bytes(&[5; 32]);
    let (manifest, payload) = package("1.0.0", Vec::new(), Some("pro"));
    let envelope = signed(manifest, payload, &key);
    let mut keyring = TrustedKeyring::new();
    keyring.insert("publisher-key", key.verifying_key());
    let dir = tempdir().expect("tempdir");
    let mut store = ExtensionStore::new(dir.path()).expect("store");
    assert!(store.install(&envelope, &keyring).is_err());
    store
        .install_with_entitlement(&envelope, &keyring, Some(&License))
        .expect("licensed install");
    assert!(
        PermissionEscalationDiff::between(&envelope.manifest, &envelope.manifest)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn empty_payload_cannot_verify_or_install() {
    let key = SigningKey::from_bytes(&[11; 32]);
    let (manifest, payload) = package("1.0.0", Vec::new(), None);
    let mut envelope = signed(manifest, payload, &key);
    envelope.payload_bytes.clear();
    let mut keyring = TrustedKeyring::new();
    keyring.insert("publisher-key", key.verifying_key());
    assert!(matches!(
        envelope.verify(&keyring),
        Err(StoreError::ArtifactHashMismatch { .. })
    ));
    let dir = tempdir().expect("tempdir");
    let mut store = ExtensionStore::new(dir.path()).expect("store");
    assert!(store.install(&envelope, &keyring).is_err());
    assert!(store.list_installed().expect("list").is_empty());
    assert!(!dir.path().join("packages/demo.extension").exists());
}

#[test]
fn duplicate_install_and_non_increasing_or_historical_versions_fail() {
    let key = SigningKey::from_bytes(&[12; 32]);
    let mut keyring = TrustedKeyring::new();
    keyring.insert("publisher-key", key.verifying_key());
    let dir = tempdir().expect("tempdir");
    let mut store = ExtensionStore::new(dir.path()).expect("store");
    let (manifest, payload) = package("1.0.0", Vec::new(), None);
    let first = signed(manifest, payload, &key);
    store.install(&first, &keyring).expect("first install");
    assert!(matches!(
        store.install(&first, &keyring),
        Err(StoreError::AlreadyInstalled(_))
    ));

    let (same_manifest, same_payload) = package("1.0.0", Vec::new(), None);
    let same = signed(same_manifest, same_payload, &key);
    assert!(store.upgrade(&same, &keyring, None).is_err());
    let (pre_manifest, pre_payload) = package("1.0.0-alpha.1", Vec::new(), None);
    let pre = signed(pre_manifest, pre_payload, &key);
    assert!(store.upgrade(&pre, &keyring, None).is_err());

    let (new_manifest, new_payload) = package("2.0.0", Vec::new(), None);
    let newer = signed(new_manifest, new_payload, &key);
    store.upgrade(&newer, &keyring, None).expect("upgrade");
    assert!(matches!(
        store.upgrade(&first, &keyring, None),
        Err(StoreError::HistoricalVersionImmutable(_))
    ));
}

#[test]
fn fresh_preview_and_duplicate_capability_validation_fail_closed() {
    let key = SigningKey::from_bytes(&[13; 32]);
    let (manifest, payload) = package(
        "1.0.0",
        vec![CapabilityClaim {
            name: "files.read".into(),
            resources: vec!["/tmp/input".into()],
            effect: EffectClass::Pure,
        }],
        None,
    );
    let envelope = signed(manifest, payload, &key);
    let dir = tempdir().expect("tempdir");
    let store = ExtensionStore::new(dir.path()).expect("store");
    let diff = store.preview_candidate(&envelope).expect("fresh preview");
    assert!(diff.escalated);
    assert_eq!(diff.added_capabilities, vec!["files.read"]);

    let (valid, payload) = package("1.0.0", Vec::new(), None);
    let mut duplicate = signed(valid, payload, &key);
    duplicate.manifest.capabilities = vec![
        CapabilityClaim {
            name: "files.read".into(),
            resources: vec!["/tmp/a".into()],
            effect: EffectClass::Pure,
        },
        CapabilityClaim {
            name: "files.read".into(),
            resources: vec!["/tmp/b".into()],
            effect: EffectClass::Pure,
        },
    ];
    assert!(matches!(
        duplicate.verify(&TrustedKeyring::new()),
        Err(StoreError::InvalidManifest(_))
    ));
}

#[test]
fn ssrf_validation_handles_trailing_dots_mapped_ipv6_numeric_hosts_and_labels() {
    for url in [
        "https://localhost./index.json",
        "https://service.internal./index.json",
        "https://[::ffff:127.0.0.1]/index.json",
        "https://[::ffff:169.254.169.254]/index.json",
        "https://0.0.0.1/index.json",
        "https://224.0.0.1/index.json",
        "https://2130706433/index.json",
        "https://0x7f000001/index.json",
        "https://0177.0.0.1/index.json",
        "https://127.1/index.json",
        "https://127.0.0x0.1/index.json",
        "https://bad_host.example/index.json",
        "https://example.123/index.json",
    ] {
        assert!(
            RegistrySource::StaticHttps { url: url.into() }
                .validate()
                .is_err(),
            "{url}"
        );
    }
    assert!(
        RegistrySource::StaticHttps {
            url: "https://example.com./index.json".into()
        }
        .validate()
        .is_ok()
    );
}
