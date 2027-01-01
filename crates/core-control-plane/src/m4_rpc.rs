use super::{ServiceError, now_ms};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sparkflow_core_capability::EffectClass;
use sparkflow_core_store::{
    CapabilityClaim, ExtensionStore, PackageManifest, PermissionEscalationDiff, Reapproval,
    RegistrySource, SignedPackageEnvelope, StoreError, TrustedKeyring,
};
use sparkflow_core_sync::{
    ConflictRecord, InMemoryTransport, ResolutionChoice, SyncEngine, SyncObject, SyncObjectKind,
};
use sparkflow_core_updater::{
    ReleaseArtifact, ReleaseChannel, ReleaseManifest, SemVer, SignedReleaseManifest,
    TargetPlatform, TrustStore, UpdateManager,
};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};

static NEXT_RUNTIME_ROOT: AtomicU64 = AtomicU64::new(1);

struct OwnedTempDir {
    path: PathBuf,
}
impl OwnedTempDir {
    fn new() -> Result<Self, ServiceError> {
        for _ in 0..128 {
            let id = NEXT_RUNTIME_ROOT.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "sparkflow-control-plane-{}-{id}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => {
                    #[cfg(unix)]
                    if let Err(error) =
                        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                    {
                        let _ = fs::remove_dir_all(&path);
                        return Err(ServiceError::Runtime(error.to_string()));
                    }
                    return Ok(Self { path });
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(ServiceError::Runtime(error.to_string())),
            }
        }
        Err(ServiceError::Runtime(
            "unable to allocate control-plane temp directory".into(),
        ))
    }
    fn path(&self) -> &Path {
        &self.path
    }
}
impl Drop for OwnedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

struct CatalogPackage {
    source_id: &'static str,
    envelope: SignedPackageEnvelope,
}
pub(crate) struct M4State {
    _temp_root: OwnedTempDir,
    pub(crate) store: Mutex<ExtensionStore>,
    store_keyring: TrustedKeyring,
    catalog: Vec<CatalogPackage>,
    sources: Vec<Value>,
    sync: SyncEngine,
    sync_transport: InMemoryTransport,
    last_sync_ms: AtomicU64,
    updater: Mutex<UpdateManager>,
    updater_candidates: BTreeMap<String, SignedReleaseManifest>,
    updater_artifacts: BTreeMap<String, Vec<u8>>,
    updater_trust: TrustStore,
    updater_platform: TargetPlatform,
    updater_previous_version: Mutex<Option<String>>,
}
impl M4State {
    pub(crate) fn new(audit: Arc<sparkflow_core_audit::AuditLog>) -> Result<Self, ServiceError> {
        let temp_root = OwnedTempDir::new()?;
        let root = temp_root.path().to_path_buf();
        let package_key = SigningKey::from_bytes(&[11_u8; 32]);
        let mut keyring = TrustedKeyring::new();
        keyring.insert("ed25519:sparkflow-fixture", package_key.verifying_key());
        let base_payload = b"sparkflow clipboard notes v1".to_vec();
        let base = signed_package(
            &package_key,
            PackageManifest {
                id: "clipboard-notes".into(),
                name: "Clipboard Notes".into(),
                version: "1.0.0".into(),
                publisher_id: "sparkflow-labs".into(),
                canonical_workflow_hash: "sha256:workflow-v1".into(),
                dependency_lock_hash: "sha256:deps-v1".into(),
                artifact_sha256: hex::encode(Sha256::digest(&base_payload)),
                capabilities: vec![CapabilityClaim {
                    name: "clipboard.read".into(),
                    resources: vec!["active-selection".into()],
                    effect: EffectClass::Pure,
                }],
                entitlement_product: None,
                min_core_version: "1.0.0".into(),
            },
            base_payload,
        )?;
        let candidate_payload = b"sparkflow clipboard notes v2".to_vec();
        let candidate = signed_package(
            &package_key,
            PackageManifest {
                id: "clipboard-notes".into(),
                name: "Clipboard Notes".into(),
                version: "2.0.0".into(),
                publisher_id: "sparkflow-labs".into(),
                canonical_workflow_hash: "sha256:workflow-v2".into(),
                dependency_lock_hash: "sha256:deps-v2".into(),
                artifact_sha256: hex::encode(Sha256::digest(&candidate_payload)),
                capabilities: vec![
                    CapabilityClaim {
                        name: "clipboard.read".into(),
                        resources: vec!["active-selection".into()],
                        effect: EffectClass::Pure,
                    },
                    CapabilityClaim {
                        name: "network.write".into(),
                        resources: vec!["https://api.sparkflow.dev/notes".into()],
                        effect: EffectClass::Irreversible,
                    },
                ],
                entitlement_product: None,
                min_core_version: "1.0.0".into(),
            },
            candidate_payload,
        )?;
        let mut candidate_12_manifest = candidate.manifest.clone();
        candidate_12_manifest.version = "1.2.0".into();
        candidate_12_manifest.canonical_workflow_hash = "sha256:workflow-v1-2".into();
        candidate_12_manifest.dependency_lock_hash = "sha256:deps-v1-2".into();
        let candidate_12_payload = b"sparkflow clipboard notes v1.2".to_vec();
        candidate_12_manifest.artifact_sha256 = hex::encode(Sha256::digest(&candidate_12_payload));
        let candidate_12 =
            signed_package(&package_key, candidate_12_manifest, candidate_12_payload)?;
        let window_payload = b"sparkflow window tools v1".to_vec();
        let window_tools = signed_package(
            &package_key,
            PackageManifest {
                id: "window-tools".into(),
                name: "Window Tools".into(),
                version: "1.0.0".into(),
                publisher_id: "community-tools".into(),
                canonical_workflow_hash: "sha256:window-tools-v1".into(),
                dependency_lock_hash: "sha256:window-tools-deps-v1".into(),
                artifact_sha256: hex::encode(Sha256::digest(&window_payload)),
                capabilities: vec![CapabilityClaim {
                    name: "window.manage".into(),
                    resources: vec!["active-desktop".into()],
                    effect: EffectClass::Reversible,
                }],
                entitlement_product: None,
                min_core_version: "1.0.0".into(),
            },
            window_payload,
        )?;
        let mut store = ExtensionStore::with_audit_log(root.join("store"), Arc::clone(&audit))
            .map_err(store_error)?;
        store.install(&base, &keyring).map_err(store_error)?;

        let sync_transport = InMemoryTransport::default();
        let sync = seeded_sync(sync_transport.clone())?;
        let update_key = SigningKey::from_bytes(&[19_u8; 32]);
        let update_bytes = b"sparkflow-core-update-1.1.0".to_vec();
        let platform = TargetPlatform::current()
            .ok_or_else(|| ServiceError::Runtime("unsupported update platform".into()))?;
        let release = ReleaseManifest {
            schema_version: 1,
            version: SemVer::new(1, 1, 0),
            channel: ReleaseChannel::Stable,
            published_at_unix_ms: now_ms() as i64,
            min_supported_version: SemVer::new(1, 0, 0),
            release_notes: "M4 signed control-plane fixture".into(),
            artifacts: vec![ReleaseArtifact {
                platform,
                url: "https://downloads.sparkflow.dev/sparkflow-1.1.0.bin".into(),
                sha256: hex::encode(Sha256::digest(&update_bytes)),
                size_bytes: update_bytes.len() as u64,
            }],
        };
        let signed_release =
            SignedReleaseManifest::sign(release, "ed25519:updater-fixture", &update_key);
        let beta_bytes = b"sparkflow-core-update-1.2.0-beta.1".to_vec();
        let beta_version = SemVer::parse("1.2.0-beta.1")
            .map_err(|error| ServiceError::InvalidPayload(error.to_string()))?;
        let beta_release = ReleaseManifest {
            schema_version: 1,
            version: beta_version,
            channel: ReleaseChannel::Beta,
            published_at_unix_ms: now_ms() as i64,
            min_supported_version: SemVer::new(1, 0, 0),
            release_notes: "M4 beta control-plane fixture".into(),
            artifacts: vec![ReleaseArtifact {
                platform,
                url: "https://downloads.sparkflow.dev/sparkflow-1.2.0-beta.1.bin".into(),
                sha256: hex::encode(Sha256::digest(&beta_bytes)),
                size_bytes: beta_bytes.len() as u64,
            }],
        };
        let signed_beta =
            SignedReleaseManifest::sign(beta_release, "ed25519:updater-fixture", &update_key);
        let baseline_bytes = b"sparkflow-core-update-1.0.0".to_vec();
        let baseline = ReleaseManifest {
            schema_version: 1,
            version: SemVer::new(1, 0, 0),
            channel: ReleaseChannel::Stable,
            published_at_unix_ms: now_ms() as i64,
            min_supported_version: SemVer::new(1, 0, 0),
            release_notes: "M4 baseline".into(),
            artifacts: vec![ReleaseArtifact {
                platform,
                url: "https://downloads.sparkflow.dev/sparkflow-1.0.0.bin".into(),
                sha256: hex::encode(Sha256::digest(&baseline_bytes)),
                size_bytes: baseline_bytes.len() as u64,
            }],
        };
        let signed_baseline =
            SignedReleaseManifest::sign(baseline, "ed25519:updater-fixture", &update_key);
        let mut trusted_updates = HashMap::new();
        trusted_updates.insert("ed25519:updater-fixture".into(), update_key.verifying_key());
        let updater_trust = TrustStore::new(trusted_updates);
        let updater = UpdateManager::with_audit_log(
            root.join("updater"),
            SemVer::new(1, 0, 0),
            ReleaseChannel::Stable,
            updater_trust.clone(),
            Arc::clone(&audit),
        )
        .map_err(updater_error)?;
        fs::write(updater.current_path().join("artifact.bin"), &baseline_bytes)
            .map_err(|error| ServiceError::Runtime(error.to_string()))?;
        fs::write(
            updater.current_path().join("manifest.json"),
            serde_json::to_vec_pretty(&signed_baseline)
                .map_err(|error| ServiceError::Runtime(error.to_string()))?,
        )
        .map_err(|error| ServiceError::Runtime(error.to_string()))?;
        Ok(Self {
            _temp_root: temp_root,
            store: Mutex::new(store),
            store_keyring: keyring,
            catalog: vec![
                CatalogPackage {
                    source_id: "official",
                    envelope: candidate_12,
                },
                CatalogPackage {
                    source_id: "official",
                    envelope: candidate,
                },
                CatalogPackage {
                    source_id: "official",
                    envelope: window_tools,
                },
            ],
            sources: vec![
                source_json("official", "Sparkflow Official", RegistrySource::Official),
                source_json(
                    "team-git",
                    "Team Git mirror",
                    RegistrySource::GitRepo {
                        url: "https://git.sparkflow.dev/team/index".into(),
                    },
                ),
                source_json(
                    "static-catalog",
                    "Static catalog",
                    RegistrySource::StaticHttps {
                        url: "https://catalog.sparkflow.dev/index.json".into(),
                    },
                ),
            ],
            sync,
            sync_transport,
            last_sync_ms: AtomicU64::new(now_ms().saturating_sub(120_000)),
            updater: Mutex::new(updater),
            updater_candidates: BTreeMap::from([
                ("1.1.0".into(), signed_release),
                ("1.2.0-beta.1".into(), signed_beta),
            ]),
            updater_artifacts: BTreeMap::from([
                ("1.1.0".into(), update_bytes),
                ("1.2.0-beta.1".into(), beta_bytes),
            ]),
            updater_trust,
            updater_platform: platform,
            updater_previous_version: Mutex::new(None),
        })
    }
}
fn signed_package(
    key: &SigningKey,
    manifest: PackageManifest,
    payload: Vec<u8>,
) -> Result<SignedPackageEnvelope, ServiceError> {
    SignedPackageEnvelope::sign(manifest, payload, "ed25519:sparkflow-fixture", key)
        .map_err(store_error)
}
fn source_json(id: &'static str, name: &'static str, source: RegistrySource) -> Value {
    let (kind, url) = match source {
        RegistrySource::Official => ("official", "https://store.sparkflow.dev/index.json".into()),
        RegistrySource::StaticHttps { url } => ("static", url),
        RegistrySource::GitRepo { url } => ("git", url),
        RegistrySource::LocalFixture { path } => ("static", path.display().to_string()),
    };
    json!({"id":id,"name":name,"kind":kind,"url":url,"enabled":true})
}
fn seeded_sync(transport: InMemoryTransport) -> Result<SyncEngine, ServiceError> {
    let local = SyncEngine::new("studio-local", [7_u8; 32]);
    let remote = SyncEngine::new("remote-device", [7_u8; 32]);
    let base = SyncObject::new(
        "workflow-clipboard-to-notes",
        SyncObjectKind::Workflow,
        json!({"name":"Clipboard to Notes","enabled":true}),
        1,
        "studio-local",
    );
    local.put(&transport, &base).map_err(sync_error)?;
    let mut remote_vector = base.version_vector.clone();
    remote_vector.0.insert("remote-device".into(), 1);
    let remote_object = SyncObject::new(
        "workflow-clipboard-to-notes",
        SyncObjectKind::Workflow,
        json!({"name":"Clipboard to Notes Remote","enabled":true}),
        1,
        "remote-device",
    )
    .with_version_vector(remote_vector);
    remote.put(&transport, &remote_object).map_err(sync_error)?;
    let mut local_vector = base.version_vector.clone();
    local_vector.0.insert("studio-local".into(), 2);
    let local_object = SyncObject::new(
        "workflow-clipboard-to-notes",
        SyncObjectKind::Workflow,
        json!({"name":"Clipboard to Notes Local","enabled":true}),
        1,
        "studio-local",
    )
    .with_version_vector(local_vector);
    let _ = local.get(&transport, &local_object.id, Some(&local_object));
    Ok(local)
}

impl super::ControlPlaneService {
    pub(super) fn m4_store_list_sources(&self) -> Result<(u32, Value), ServiceError> {
        Ok((200, json!({"sources":self.m4.sources})))
    }
    pub(super) fn m4_store_search(&self, input: &Value) -> Result<(u32, Value), ServiceError> {
        let query = input
            .get("query")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_ascii_lowercase();
        let source_id = input.get("source_id").and_then(Value::as_str);
        let store = self
            .m4
            .store
            .lock()
            .map_err(|_| ServiceError::Runtime("store lock poisoned".into()))?;
        let installed = store.list_installed().map_err(store_error)?;
        let packages = self
            .m4
            .catalog
            .iter()
            .filter(|item| source_id.is_none_or(|source| source == item.source_id))
            .filter(|item| {
                query.is_empty()
                    || item
                        .envelope
                        .manifest
                        .id
                        .to_ascii_lowercase()
                        .contains(&query)
                    || item
                        .envelope
                        .manifest
                        .name
                        .to_ascii_lowercase()
                        .contains(&query)
            })
            .map(|item| {
                let m = &item.envelope.manifest;
                let active = installed
                    .iter()
                    .find(|entry| entry.id == m.id && entry.active);
                let history = installed
                    .iter()
                    .filter(|entry| entry.id == m.id)
                    .collect::<Vec<_>>();
                let active_index = history.iter().position(|entry| entry.active);
                let rollback = active_index
                    .and_then(|index| index.checked_sub(1))
                    .and_then(|index| history.get(index))
                    .map(|entry| entry.version.clone());
                package_json(
                    &item.envelope,
                    active.map(|entry| entry.version.clone()),
                    rollback,
                    item.envelope.verify(&self.m4.store_keyring).is_ok(),
                )
            })
            .collect::<Vec<_>>();
        Ok((200, json!({"packages":packages})))
    }
    pub(super) fn m4_store_preview_upgrade(
        &self,
        input: &Value,
    ) -> Result<(u32, Value), ServiceError> {
        let id = required_m4_string(input, "package_id")?;
        let version = required_m4_string(input, "target_version")?;
        let candidate = self.m4_candidate(&id, &version)?;
        let store = self
            .m4
            .store
            .lock()
            .map_err(|_| ServiceError::Runtime("store lock poisoned".into()))?;
        let diff = store.preview_candidate(&candidate).map_err(store_error)?;
        let from = store
            .list_installed()
            .map_err(store_error)?
            .into_iter()
            .find(|item| item.id == id && item.active)
            .map(|item| item.version);
        Ok((
            200,
            preview_json(&id, from, &candidate.manifest.version, &diff),
        ))
    }
    pub(super) fn m4_store_install(&self, input: &Value) -> Result<(u32, Value), ServiceError> {
        let id = required_m4_string(input, "package_id")?;
        let version = required_m4_string(input, "version")?;
        let candidate = self.m4_candidate(&id, &version)?;
        let reapproved = input
            .get("reapproved_by_user")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if let Some(expected) = input.get("expected_workflow_hash")
            && expected.as_str() != Some(candidate.manifest.canonical_workflow_hash.as_str())
        {
            return Err(ServiceError::Conflict("reapproval_hash_mismatch".into()));
        }
        if let Some(expected) = input.get("expected_dependency_lock_hash")
            && expected.as_str() != Some(candidate.manifest.dependency_lock_hash.as_str())
        {
            return Err(ServiceError::Conflict("reapproval_hash_mismatch".into()));
        }
        let mut store = self
            .m4
            .store
            .lock()
            .map_err(|_| ServiceError::Runtime("store lock poisoned".into()))?;
        let installed = store.list_installed().map_err(store_error)?;
        let diff = store.preview_candidate(&candidate).map_err(store_error)?;
        if diff.escalated && !reapproved {
            return Err(ServiceError::PrivilegeEscalationRequiresReapproval(
                Box::new(diff),
            ));
        }
        let result = if installed.iter().any(|item| item.id == id && item.active) {
            let approval = reapproved.then(|| Reapproval::for_manifest(&candidate.manifest));
            store.upgrade(&candidate, &self.m4.store_keyring, approval.as_ref())
        } else {
            store.install(&candidate, &self.m4.store_keyring)
        };
        let package = match result {
            Ok(package) => package,
            Err(StoreError::PrivilegeEscalationRequiresReapproval(diff)) => {
                return Err(ServiceError::PrivilegeEscalationRequiresReapproval(diff));
            }
            Err(error) => return Err(store_error(error)),
        };
        let audit_hash =
            self.audit_mutation("store.install", json!({"package_id":id,"version":version}))?;
        Ok((
            200,
            json!({"package_id":package.id,"version":package.version,"installed":true,"audit_hash":audit_hash}),
        ))
    }
    pub(super) fn m4_store_rollback(&self, input: &Value) -> Result<(u32, Value), ServiceError> {
        let id = required_m4_string(input, "package_id")?;
        let mut store = self
            .m4
            .store
            .lock()
            .map_err(|_| ServiceError::Runtime("store lock poisoned".into()))?;
        let from = store
            .list_installed()
            .map_err(store_error)?
            .into_iter()
            .find(|item| item.id == id && item.active)
            .map(|item| item.version)
            .ok_or_else(|| ServiceError::NotFound(id.clone()))?;
        let package = store.rollback(&id).map_err(store_error)?;
        let audit_hash = self.audit_mutation(
            "store.rollback",
            json!({"package_id":id,"from":from,"to":package.version}),
        )?;
        Ok((
            200,
            json!({"package_id":package.id,"active_version":package.version,"rolled_back_from":from,"audit_hash":audit_hash}),
        ))
    }
    pub(super) fn m4_sync_status(&self) -> Result<(u32, Value), ServiceError> {
        let last = self.m4.last_sync_ms.load(Ordering::Acquire);
        Ok((
            200,
            json!({"enabled":true,"backend":"git","endpoint":"memory://sparkflow-sync","clipboard_sync_enabled":self.m4.sync.clipboard_enabled(),"last_sync_ms":(last != 0).then_some(last),"pending_queue_count":self.m4.sync.offline_queue().map_err(sync_error)?.len(),"conflict_count":self.m4.sync.conflicts().map_err(sync_error)?.len(),"recovery_key_configured":true}),
        ))
    }
    pub(super) fn m4_sync_list_conflicts(&self) -> Result<(u32, Value), ServiceError> {
        Ok((
            200,
            json!({"conflicts":self.m4.sync.conflicts().map_err(sync_error)?.iter().map(conflict_json).collect::<Vec<_>>()}),
        ))
    }
    pub(super) fn m4_sync_resolve_conflict(
        &self,
        input: &Value,
    ) -> Result<(u32, Value), ServiceError> {
        let id = required_m4_string(input, "conflict_id")?;
        let choice = required_m4_string(input, "choice")?;
        let merged = match input.get("merged_json") {
            None => None,
            Some(Value::String(raw)) => {
                Some(serde_json::from_str::<Value>(raw).map_err(|error| {
                    ServiceError::InvalidPayload(format!("merged_json is invalid JSON: {error}"))
                })?)
            }
            Some(_) => {
                return Err(ServiceError::InvalidPayload(
                    "merged_json must be a JSON string".into(),
                ));
            }
        };
        let resolution = match choice.as_str() {
            "keep_local" => ResolutionChoice::KeepLocal,
            "keep_remote" => ResolutionChoice::KeepRemote,
            "manual_merge" => ResolutionChoice::ManualMerge(merged.ok_or_else(|| {
                ServiceError::InvalidPayload("merged_json is required for manual_merge".into())
            })?),
            _ => {
                return Err(ServiceError::InvalidPayload(
                    "choice must be keep_local, keep_remote, or manual_merge".into(),
                ));
            }
        };
        self.m4
            .sync
            .resolve_conflict(&id, resolution)
            .map_err(sync_error)?;
        let remaining = self.m4.sync.conflicts().map_err(sync_error)?.len();
        self.audit_mutation(
            "sync.resolve_conflict",
            json!({"conflict_id":id,"choice":choice,"remaining_conflicts":remaining}),
        )?;
        Ok((
            200,
            json!({"conflict_id":id,"resolved":true,"remaining_conflicts":remaining}),
        ))
    }
    pub(super) fn m4_sync_trigger(&self) -> Result<(u32, Value), ServiceError> {
        let pushed = self
            .m4
            .sync
            .flush_offline(&self.m4.sync_transport)
            .map_err(sync_error)?;
        let conflicts = self.m4.sync.conflicts().map_err(sync_error)?.len();
        self.m4.last_sync_ms.store(now_ms(), Ordering::Release);
        self.audit_mutation(
            "sync.trigger_sync",
            json!({"pushed":pushed,"pulled":0,"conflict_count":conflicts}),
        )?;
        Ok((
            200,
            json!({"synced":true,"pushed":pushed,"pulled":0,"conflict_count":conflicts}),
        ))
    }
    pub(super) fn m4_updater_check(&self, input: &Value) -> Result<(u32, Value), ServiceError> {
        let requested_channel = match input
            .get("channel")
            .and_then(Value::as_str)
            .unwrap_or("stable")
        {
            "stable" => ReleaseChannel::Stable,
            "beta" => ReleaseChannel::Beta,
            _ => {
                return Err(ServiceError::InvalidPayload(
                    "channel must be stable or beta".into(),
                ));
            }
        };
        let updater = self
            .m4
            .updater
            .lock()
            .map_err(|_| ServiceError::Runtime("updater lock poisoned".into()))?;
        let candidate = self.m4.updater_candidates.values().find(|item| {
            item.manifest.channel == requested_channel
                && item.manifest.version > *updater.current_version()
        });
        let update_available = candidate.is_some_and(|item| {
            item.validate_for(
                updater.current_version(),
                requested_channel,
                self.m4.updater_platform,
                &self.m4.updater_trust,
            )
            .is_ok()
        });
        let mut result = json!({
            "current_version": updater.current_version().to_string(),
            "channel": release_channel_name(requested_channel),
            "update_available": update_available,
        });
        if update_available {
            if let Some(candidate) = candidate {
                result["candidate"] = update_candidate_json(candidate);
            }
        } else {
            result["candidate"] = Value::Null;
        }
        if let Some(previous) = self
            .m4
            .updater_previous_version
            .lock()
            .map_err(|_| ServiceError::Runtime("updater previous lock poisoned".into()))?
            .clone()
        {
            result["previous_version"] = json!(previous);
        } else {
            result["previous_version"] = Value::Null;
        }
        Ok((200, result))
    }
    pub(super) fn m4_updater_stage_and_apply(
        &self,
        input: &Value,
    ) -> Result<(u32, Value), ServiceError> {
        let version = required_m4_string(input, "version")?;
        let candidate = self
            .m4
            .updater_candidates
            .get(&version)
            .ok_or_else(|| ServiceError::NotFound(version.clone()))?;
        let artifact = self
            .m4
            .updater_artifacts
            .get(&version)
            .ok_or_else(|| ServiceError::NotFound(version.clone()))?;
        let mut updater = self
            .m4
            .updater
            .lock()
            .map_err(|_| ServiceError::Runtime("updater lock poisoned".into()))?;
        let previous = updater.current_version().to_string();
        if updater.channel() != candidate.manifest.channel {
            let current_version = updater.current_version().clone();
            updater
                .set_policy(
                    current_version,
                    candidate.manifest.channel,
                    self.m4.updater_trust.clone(),
                )
                .map_err(updater_error)?;
        }
        updater
            .stage_update(candidate, artifact)
            .map_err(updater_error)?;
        match updater.apply_with_health_probe(|path: &std::path::Path| {
            path.join("artifact.bin")
                .is_file()
                .then_some(())
                .ok_or_else(|| "artifact health probe failed".into())
        }) {
            Ok(()) => {
                *self.m4.updater_previous_version.lock().map_err(|_| {
                    ServiceError::Runtime("updater previous lock poisoned".into())
                })? = Some(previous);
                Ok((
                    200,
                    json!({"applied":true,"active_version":updater.current_version().to_string(),"auto_rolled_back":false,"message":"update applied"}),
                ))
            }
            Err(sparkflow_core_updater::UpdateError::HealthProbeFailedRolledBack { reason }) => {
                Ok((
                    200,
                    json!({"applied":false,"active_version":updater.current_version().to_string(),"auto_rolled_back":true,"message":reason}),
                ))
            }
            Err(error) => Err(updater_error(error)),
        }
    }
    pub(super) fn m4_updater_rollback(&self) -> Result<(u32, Value), ServiceError> {
        let mut updater = self
            .m4
            .updater
            .lock()
            .map_err(|_| ServiceError::Runtime("updater lock poisoned".into()))?;
        let from = updater.current_version().to_string();
        updater.rollback().map_err(updater_error)?;
        let active = updater.current_version().to_string();
        *self
            .m4
            .updater_previous_version
            .lock()
            .map_err(|_| ServiceError::Runtime("updater previous lock poisoned".into()))? =
            Some(from.clone());
        Ok((
            200,
            json!({"active_version":active,"rolled_back_from":from}),
        ))
    }
    fn m4_candidate(&self, id: &str, version: &str) -> Result<SignedPackageEnvelope, ServiceError> {
        self.m4
            .catalog
            .iter()
            .find(|item| {
                item.envelope.manifest.id == id && item.envelope.manifest.version == version
            })
            .map(|item| item.envelope.clone())
            .ok_or_else(|| ServiceError::NotFound(format!("{id}@{version}")))
    }
}
fn package_json(
    envelope: &SignedPackageEnvelope,
    installed: Option<String>,
    rollback: Option<String>,
    verified: bool,
) -> Value {
    let m = &envelope.manifest;
    json!({"id":m.id,"name":m.name,"version":m.version,"installed_version":installed,"publisher_id":m.publisher_id,"signer_key_id":envelope.signer_key_id,"verified":verified,"description":format!("{} extension",m.name),"capabilities":m.capabilities,"entitlement_product":m.entitlement_product,"entitlement_active":m.entitlement_product.is_none(),"rollback_version":rollback})
}
fn preview_json(
    id: &str,
    from: Option<String>,
    to: &str,
    diff: &PermissionEscalationDiff,
) -> Value {
    json!({"package_id":id,"from_version":from,"to_version":to,"to_workflow_hash":diff.to_workflow_hash,"to_dependency_lock_hash":diff.to_dependency_lock_hash,"escalated":diff.escalated,"added_capabilities":diff.added_capabilities,"added_resources":diff.added_resources,"elevated_effects":diff.elevated_effects,"requires_reapproval":diff.escalated})
}
fn conflict_json(record: &ConflictRecord) -> Value {
    let local = record
        .local_vector
        .0
        .keys()
        .next()
        .cloned()
        .unwrap_or_default();
    let remote = record
        .remote_vector
        .0
        .keys()
        .find(|id| **id != local)
        .cloned()
        .unwrap_or_default();
    json!({"id":record.id,"object_id":record.object_id,"kind":serde_json::to_value(&record.kind).unwrap_or_else(|_| json!("unknown")),"base_json":record.base_json.to_string(),"local_json":record.local_json.to_string(),"remote_json":record.remote_json.to_string(),"local_device":local,"remote_device":remote,"created_at_ms":record.created_at_ms})
}
fn update_candidate_json(manifest: &SignedReleaseManifest) -> Value {
    let artifact = manifest.manifest.artifacts.first();
    json!({"version":manifest.manifest.version,"published_at_ms":manifest.manifest.published_at_unix_ms,"signer_key_id":manifest.key_id,"sha256":artifact.map(|item| item.sha256.clone()).unwrap_or_default(),"release_notes":manifest.manifest.release_notes})
}
fn release_channel_name(channel: ReleaseChannel) -> &'static str {
    match channel {
        ReleaseChannel::Stable => "stable",
        ReleaseChannel::Beta => "beta",
    }
}
fn required_m4_string(input: &Value, key: &str) -> Result<String, ServiceError> {
    input
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .map(str::to_owned)
        .ok_or_else(|| ServiceError::InvalidPayload(format!("{key} is required")))
}
fn store_error(error: StoreError) -> ServiceError {
    match error {
        StoreError::PrivilegeEscalationRequiresReapproval(diff) => {
            ServiceError::PrivilegeEscalationRequiresReapproval(diff)
        }
        StoreError::NotInstalled(id) | StoreError::NoRollback(id) => ServiceError::NotFound(id),
        other => ServiceError::InvalidPayload(other.to_string()),
    }
}
fn sync_error(error: sparkflow_core_sync::SyncError) -> ServiceError {
    ServiceError::InvalidPayload(error.to_string())
}
fn updater_error(error: sparkflow_core_updater::UpdateError) -> ServiceError {
    ServiceError::InvalidPayload(error.to_string())
}
