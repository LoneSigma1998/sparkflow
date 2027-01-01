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
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering as AtomicOrdering},
    },
};
use thiserror::Error;

const STATE_SCHEMA_VERSION: u32 = 1;
const ARTIFACT_FILE: &str = "artifact.bin";
const STAGED_MANIFEST_FILE: &str = "manifest.json";
static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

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
    audit: Arc<AuditLog>,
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
        let audit = Arc::new(AuditLog::open(root.join("audit.sqlite"))?);
        Self::initialize(root, audit)
    }

    pub fn with_audit_log(
        root: impl AsRef<Path>,
        current_version: SemVer,
        channel: ReleaseChannel,
        trust: TrustStore,
        audit: Arc<AuditLog>,
    ) -> Result<Self, UpdateError> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(&root)?;
        let mut manager = Self::initialize(root, audit)?;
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

    fn initialize(root: PathBuf, audit: Arc<AuditLog>) -> Result<Self, UpdateError> {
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
        verify_artifact_bytes(&artifact, artifact_bytes)?;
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
        let artifact = manifest.validate_for(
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
        let staged_bytes = fs::read(staging.join(ARTIFACT_FILE))?;
        verify_artifact_bytes(&artifact, &staged_bytes)?;
        validate_fixed_path(&self.root, &staging)?;
        validate_fixed_path(&self.root, &current)?;
        validate_fixed_path(&self.root, &previous)?;
        if previous.exists() {
            remove_path(&previous)?;
        }
        let had_current = current.join(ARTIFACT_FILE).is_file();
        if had_current {
            fs::rename(&current, &previous)?;
        } else if current.exists() {
            remove_path(&current)?;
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
        if !previous.is_dir() || !previous.join(ARTIFACT_FILE).is_file() {
            return Err(UpdateError::RollbackUnavailable);
        }
        let to_version = read_manifest_from_dir(&previous)
            .ok()
            .map(|manifest| manifest.manifest.version)
            .or_else(|| self.previous_version.clone())
            .ok_or(UpdateError::RollbackUnavailable)?;
        validate_fixed_path(&self.root, &current)?;
        validate_fixed_path(&self.root, &previous)?;
        validate_fixed_path(&self.root, &staging)?;
        if staging.exists() {
            remove_path(&staging)?;
        }
        let from_version = self.current_version.clone();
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
        self.current_version = to_version.clone();
        self.previous_version = Some(from_version.clone());
        self.persist_state()?;
        self.audit.append(
            "updater.manual_rollback",
            &ManualRollbackAudit {
                from_version: &from_version,
                to_version: Some(&to_version),
            },
        )?;
        Ok(())
    }

    pub fn audit_log(&self) -> &AuditLog {
        &self.audit
    }

    pub fn audit(&self) -> Arc<AuditLog> {
        Arc::clone(&self.audit)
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
        remove_path(current)?;
    }
    if had_current {
        fs::rename(previous, current)?;
    }
    Ok(())
}

fn remove_path(path: &Path) -> Result<(), io::Error> {
    if path.is_dir() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    }
}

fn verify_artifact_bytes(artifact: &ReleaseArtifact, bytes: &[u8]) -> Result<(), UpdateError> {
    let actual_size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if actual_size != artifact.size_bytes {
        return Err(UpdateError::ArtifactLengthMismatch {
            expected: artifact.size_bytes,
            actual: actual_size,
        });
    }
    let actual_digest = hex::encode(Sha256::digest(bytes));
    if !artifact.sha256.eq_ignore_ascii_case(&actual_digest) {
        return Err(UpdateError::ArtifactDigestMismatch {
            expected: artifact.sha256.clone(),
            actual: actual_digest,
        });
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
    let counter = TEMP_FILE_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
    temporary.push(format!(".tmp-{}-{counter}", std::process::id()));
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
    include!("manager_tests.rs");
}
