//! Staging, atomic version switching, health probes, and rollback.

use crate::manifest::{
    ManifestError, ReleaseArtifact, ReleaseChannel, SemVer, SignedReleaseManifest, TargetPlatform,
    TrustStore,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sparkflow_core_audit::AuditLog;
use std::{
    collections::HashMap,
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
};
use thiserror::Error;

const STATE_SCHEMA_VERSION: u32 = 1;
const ARTIFACT_FILE: &str = "artifact.bin";
const STAGED_MANIFEST_FILE: &str = "manifest.json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateCheckResult {
    UpToDate,
    Available(ReleaseArtifact),
}

pub trait HealthProbe {
    fn check(&self, current_path: &Path) -> Result<(), String>;
}

impl<F> HealthProbe for F
where
    F: Fn(&Path) -> Result<(), String>,
{
    fn check(&self, current_path: &Path) -> Result<(), String> {
        self(current_path)
    }
}

#[derive(Debug, Error)]
pub enum UpdateError {
    #[error("filesystem error: {0}")]
    Io(#[from] io::Error),
    #[error("state serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("manifest validation failed: {0}")]
    Manifest(#[from] ManifestError),
    #[error("audit log error: {0}")]
    Audit(#[from] sparkflow_core_audit::AuditError),
    #[error("unsupported target platform")]
    UnsupportedPlatform,
    #[error("no update has been staged")]
    NoStagedUpdate,
    #[error("staged artifact length mismatch: expected {expected}, got {actual}")]
    ArtifactLengthMismatch { expected: u64, actual: u64 },
    #[error("staged artifact SHA-256 does not match the signed manifest")]
    ArtifactDigestMismatch { expected: String, actual: String },
    #[error("unsafe update path")]
    UnsafePath,
    #[error("atomic update switch failed: {0}")]
    AtomicSwitch(String),
    #[error("no previous version is available for rollback")]
    RollbackUnavailable,
    #[error("health probe failed and update was rolled back: {reason}")]
    HealthProbeFailedRolledBack { reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateState {
    schema_version: u32,
    current_version: SemVer,
    previous_version: Option<SemVer>,
    channel: ReleaseChannel,
}

#[derive(Debug, Serialize)]
struct AppliedAudit<'a> {
    version: &'a SemVer,
    channel: ReleaseChannel,
    platform: TargetPlatform,
}

#[derive(Debug, Serialize)]
struct RollbackAudit<'a> {
    failed_version: &'a SemVer,
    restored_version: Option<&'a SemVer>,
    reason: &'a str,
}

#[derive(Debug, Serialize)]
struct ManualRollbackAudit<'a> {
    from_version: &'a SemVer,
    to_version: Option<&'a SemVer>,
}

pub struct UpdateManager {
    root: PathBuf,
    audit: AuditLog,
    current_version: SemVer,
    previous_version: Option<SemVer>,
    channel: ReleaseChannel,
    platform: TargetPlatform,
    trust: TrustStore,
    staged_manifest: Option<SignedReleaseManifest>,
}

impl std::fmt::Debug for UpdateManager {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("UpdateManager")
            .field("root", &self.root)
            .field("current_version", &self.current_version)
            .field("previous_version", &self.previous_version)
            .field("channel", &self.channel)
            .field("platform", &self.platform)
            .finish_non_exhaustive()
    }
}

impl UpdateManager {
    pub fn new(root: impl AsRef<Path>) -> Result<Self, UpdateError> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(&root)?;
        let audit = AuditLog::open(root.join("audit.sqlite"))?;
        let state_path = root.join("state.json");
        let state = if state_path.exists() {
            read_state(&state_path)?
        } else {
            let state = UpdateState {
                schema_version: STATE_SCHEMA_VERSION,
                current_version: SemVer::default(),
                previous_version: None,
                channel: ReleaseChannel::Stable,
            };
            write_json_atomic(&state_path, &state)?;
            state
        };
        if state.schema_version != STATE_SCHEMA_VERSION {
            return Err(UpdateError::UnsafePath);
        }
        fs::create_dir_all(root.join("current"))?;
        fs::create_dir_all(root.join("previous"))?;
        fs::create_dir_all(root.join("staging"))?;
        let current_manifest_path = root.join("current").join(STAGED_MANIFEST_FILE);
        let current_version = if current_manifest_path.is_file() {
            match read_manifest_from_dir(&root.join("current")) {
                Ok(manifest) if manifest.manifest.version > state.current_version => {
                    manifest.manifest.version
                }
                _ => state.current_version.clone(),
            }
        } else {
            state.current_version.clone()
        };
        let platform = TargetPlatform::current().ok_or(UpdateError::UnsupportedPlatform)?;
        Ok(Self {
            root,
            audit,
            current_version,
            previous_version: state.previous_version,
            channel: state.channel,
            platform,
            trust: TrustStore::default(),
            staged_manifest: None,
        })
    }

    pub fn with_policy(
        root: impl AsRef<Path>,
        current_version: SemVer,
        channel: ReleaseChannel,
        trust: TrustStore,
    ) -> Result<Self, UpdateError> {
        let mut manager = Self::new(root)?;
        if current_version < manager.current_version {
            return Err(UpdateError::Manifest(ManifestError::Downgrade {
                current: Box::new(manager.current_version),
                candidate: Box::new(current_version),
            }));
        }
        manager.current_version = current_version;
        manager.channel = channel;
        manager.trust = trust;
        manager.persist_state()?;
        Ok(manager)
    }

    pub fn new_with_policy(
        root: impl AsRef<Path>,
        current_version: SemVer,
        channel: ReleaseChannel,
        trust: TrustStore,
    ) -> Result<Self, UpdateError> {
        Self::with_policy(root, current_version, channel, trust)
    }

    pub fn from_parts(
        root: impl AsRef<Path>,
        current_version: SemVer,
        channel: ReleaseChannel,
        trusted_keys: HashMap<String, ed25519_dalek::VerifyingKey>,
        revoked_key_ids: std::collections::HashSet<String>,
    ) -> Result<Self, UpdateError> {
        Self::with_policy(
            root,
            current_version,
            channel,
            TrustStore {
                trusted_keys,
                revoked_key_ids,
                revoked_public_keys: Vec::new(),
            },
        )
    }

    pub fn current_version(&self) -> &SemVer {
        &self.current_version
    }

    pub fn channel(&self) -> ReleaseChannel {
        self.channel
    }

    pub fn set_trust_store(&mut self, trust: TrustStore) {
        self.trust = trust;
    }

    pub fn set_policy(
        &mut self,
        current_version: SemVer,
        channel: ReleaseChannel,
        trust: TrustStore,
    ) -> Result<(), UpdateError> {
        if current_version < self.current_version {
            return Err(UpdateError::Manifest(ManifestError::Downgrade {
                current: Box::new(self.current_version.clone()),
                candidate: Box::new(current_version),
            }));
        }
        self.current_version = current_version;
        self.channel = channel;
        self.trust = trust;
        self.persist_state()
    }

    pub fn root_path(&self) -> &Path {
        &self.root
    }

    pub fn current_path(&self) -> PathBuf {
        self.root.join("current")
    }

    pub fn previous_path(&self) -> PathBuf {
        self.root.join("previous")
    }

    pub fn staging_path(&self) -> PathBuf {
        self.root.join("staging")
    }

    pub fn state_path(&self) -> PathBuf {
        self.root.join("state.json")
    }

    pub fn check_update(
        &self,
        manifest: &SignedReleaseManifest,
    ) -> Result<UpdateCheckResult, UpdateError> {
        let artifact = manifest.validate_for(
            &self.current_version,
            self.channel,
            self.platform,
            &self.trust,
        )?;
        if manifest.manifest.version <= self.current_version {
            Ok(UpdateCheckResult::UpToDate)
        } else {
            Ok(UpdateCheckResult::Available(artifact))
        }
    }

    pub fn stage_update(
        &mut self,
        manifest: &SignedReleaseManifest,
        artifact_bytes: &[u8],
    ) -> Result<(), UpdateError> {
        let artifact = match self.check_update(manifest)? {
            UpdateCheckResult::Available(artifact) => artifact,
            UpdateCheckResult::UpToDate => return Err(UpdateError::NoStagedUpdate),
        };
        let actual_size = u64::try_from(artifact_bytes.len()).unwrap_or(u64::MAX);
        if actual_size != artifact.size_bytes {
            return Err(UpdateError::ArtifactLengthMismatch {
                expected: artifact.size_bytes,
                actual: actual_size,
            });
        }
        let actual_digest = hex::encode(Sha256::digest(artifact_bytes));
        if !artifact.sha256.eq_ignore_ascii_case(&actual_digest) {
            return Err(UpdateError::ArtifactDigestMismatch {
                expected: artifact.sha256,
                actual: actual_digest,
            });
        }
        let staging = self.staging_path();
        validate_fixed_path(&self.root, &staging)?;
        if staging.exists() {
            fs::remove_dir_all(&staging)?;
        }
        fs::create_dir(&staging)?;
        let artifact_path = staging.join(ARTIFACT_FILE);
        let manifest_path = staging.join(STAGED_MANIFEST_FILE);
        validate_fixed_path(&self.root, &artifact_path)?;
        validate_fixed_path(&self.root, &manifest_path)?;
        write_bytes_atomic(&artifact_path, artifact_bytes)?;
        write_json_atomic(&manifest_path, manifest)?;
        self.staged_manifest = Some(manifest.clone());
        Ok(())
    }

    pub fn apply_with_health_probe<P: HealthProbe>(&mut self, probe: P) -> Result<(), UpdateError> {
        let manifest = self
            .load_staged_manifest()?
            .ok_or(UpdateError::NoStagedUpdate)?;
        let _artifact = manifest.validate_for(
            &self.current_version,
            self.channel,
            self.platform,
            &self.trust,
        )?;
        let staging = self.staging_path();
        let current = self.current_path();
        let previous = self.previous_path();
        if !staging.is_dir() || !staging.join(ARTIFACT_FILE).is_file() {
            return Err(UpdateError::NoStagedUpdate);
        }
        validate_fixed_path(&self.root, &staging)?;
        validate_fixed_path(&self.root, &current)?;
        validate_fixed_path(&self.root, &previous)?;
        if previous.exists() {
            fs::remove_dir_all(&previous)?;
        }
        let had_current = current.exists();
        if had_current {
            fs::rename(&current, &previous)?;
        }
        if let Err(error) = fs::rename(&staging, &current) {
            if had_current {
                let _ = fs::rename(&previous, &current);
            }
            return Err(UpdateError::Io(error));
        }
        if let Err(reason) = probe.check(&current) {
            let failed_version = manifest.manifest.version.clone();
            let restored_version = self.current_version.clone();
            let diagnostic = serde_json::json!({
                "failed_version": failed_version,
                "reason": reason,
            });
            let diagnostic_result =
                write_json_atomic(&self.root.join("health_probe_failure.json"), &diagnostic);
            let restore_result = restore_previous(&current, &previous, had_current);
            self.staged_manifest = None;
            if let Err(restore_error) = restore_result {
                return Err(UpdateError::AtomicSwitch(format!(
                    "health probe failed ({reason}) and rollback failed: {restore_error}"
                )));
            }
            diagnostic_result?;
            self.audit.append(
                "updater.auto_rollback",
                &RollbackAudit {
                    failed_version: &manifest.manifest.version,
                    restored_version: had_current.then_some(&restored_version),
                    reason: &reason,
                },
            )?;
            return Err(UpdateError::HealthProbeFailedRolledBack { reason });
        }
        self.previous_version = if had_current {
            Some(self.current_version.clone())
        } else {
            None
        };
        self.current_version = manifest.manifest.version.clone();
        self.persist_state()?;
        self.audit.append(
            "updater.applied",
            &AppliedAudit {
                version: &self.current_version,
                channel: self.channel,
                platform: self.platform,
            },
        )?;
        self.staged_manifest = None;
        Ok(())
    }

    pub fn rollback(&mut self) -> Result<(), UpdateError> {
        let current = self.current_path();
        let previous = self.previous_path();
        let staging = self.staging_path();
        if !previous.is_dir() {
            return Err(UpdateError::RollbackUnavailable);
        }
        validate_fixed_path(&self.root, &current)?;
        validate_fixed_path(&self.root, &previous)?;
        validate_fixed_path(&self.root, &staging)?;
        if staging.exists() {
            fs::remove_dir_all(&staging)?;
        }
        let from_version = self.current_version.clone();
        let to_version = self.previous_version.clone().or_else(|| {
            read_manifest_from_dir(&previous)
                .ok()
                .map(|manifest| manifest.manifest.version)
        });
        if current.exists() {
            fs::rename(&current, &staging)?;
        }
        if let Err(error) = fs::rename(&previous, &current) {
            if staging.exists() {
                let _ = fs::rename(&staging, &previous);
            }
            return Err(UpdateError::Io(error));
        }
        if staging.exists() {
            fs::rename(&staging, &previous)?;
        }
        self.current_version = to_version.clone().ok_or(UpdateError::UnsafePath)?;
        self.previous_version = Some(from_version.clone());
        self.persist_state()?;
        self.audit.append(
            "updater.manual_rollback",
            &ManualRollbackAudit {
                from_version: &from_version,
                to_version: to_version.as_ref(),
            },
        )?;
        Ok(())
    }

    pub fn audit_log(&self) -> &AuditLog {
        &self.audit
    }

    fn load_staged_manifest(&self) -> Result<Option<SignedReleaseManifest>, UpdateError> {
        if let Some(manifest) = &self.staged_manifest {
            return Ok(Some(manifest.clone()));
        }
        let path = self.staging_path().join(STAGED_MANIFEST_FILE);
        if !path.is_file() {
            return Ok(None);
        }
        let bytes = fs::read(path)?;
        Ok(Some(serde_json::from_slice(&bytes)?))
    }

    fn persist_state(&self) -> Result<(), UpdateError> {
        write_json_atomic(
            &self.state_path(),
            &UpdateState {
                schema_version: STATE_SCHEMA_VERSION,
                current_version: self.current_version.clone(),
                previous_version: self.previous_version.clone(),
                channel: self.channel,
            },
        )
    }
}

fn read_state(path: &Path) -> Result<UpdateState, UpdateError> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

fn read_manifest_from_dir(path: &Path) -> Result<SignedReleaseManifest, UpdateError> {
    Ok(serde_json::from_slice(&fs::read(
        path.join(STAGED_MANIFEST_FILE),
    )?)?)
}

fn restore_previous(current: &Path, previous: &Path, had_current: bool) -> Result<(), io::Error> {
    if current.exists() {
        fs::remove_dir_all(current)?;
    }
    if had_current {
        fs::rename(previous, current)?;
    }
    Ok(())
}

fn validate_fixed_path(root: &Path, path: &Path) -> Result<(), UpdateError> {
    let relative = path
        .strip_prefix(root)
        .map_err(|_| UpdateError::UnsafePath)?;
    if relative.components().any(|component| {
        matches!(
            component,
            std::path::Component::ParentDir
                | std::path::Component::RootDir
                | std::path::Component::Prefix(_)
        )
    }) {
        return Err(UpdateError::UnsafePath);
    }
    Ok(())
}

fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<(), io::Error> {
    let temporary = temporary_path(path);
    let mut file = File::create(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    replace_file(&temporary, path)
}

fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), UpdateError> {
    let bytes = serde_json::to_vec(value)?;
    write_bytes_atomic(path, &bytes)?;
    Ok(())
}

fn temporary_path(path: &Path) -> PathBuf {
    let mut temporary = path.as_os_str().to_os_string();
    temporary.push(format!(".tmp-{}", std::process::id()));
    PathBuf::from(temporary)
}

fn replace_file(from: &Path, to: &Path) -> Result<(), io::Error> {
    match fs::rename(from, to) {
        Ok(()) => Ok(()),
        Err(first_error) if to.exists() => {
            fs::remove_file(to)?;
            fs::rename(from, to).map_err(|_| first_error)
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{ManifestError, ReleaseManifest};
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};
    use sparkflow_core_audit::{AuditQuery, AuditRecord};
    use std::{collections::HashMap, fs, path::Path};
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
    }
}
