//! Auditable extension store with strict Ed25519 verification and rollback.
use ed25519_dalek::{Signature, VerifyingKey};
use getrandom as _;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use sparkflow_core_ir as _;

use sparkflow_core_audit::AuditLog;
use sparkflow_core_capability::{EffectClass, ResourceScope};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};
use thiserror::Error;

pub const CRATE_NAME: &str = "sparkflow-core-store";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityClaim {
    pub name: String,
    pub resources: Vec<String>,
    pub effect: EffectClass,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackageManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub publisher_id: String,
    pub canonical_workflow_hash: String,
    pub dependency_lock_hash: String,
    pub artifact_sha256: String,
    pub capabilities: Vec<CapabilityClaim>,
    pub entitlement_product: Option<String>,
    pub min_core_version: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PackageManifestInput {
    id: String,
    name: String,
    version: String,
    publisher_id: String,
    canonical_workflow_hash: String,
    dependency_lock_hash: String,
    artifact_sha256: String,
    capabilities: Vec<CapabilityClaim>,
    entitlement_product: Option<String>,
    min_core_version: String,
}
impl<'de> Deserialize<'de> for PackageManifest {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let i = PackageManifestInput::deserialize(d)?;
        let m = Self {
            id: i.id,
            name: i.name,
            version: i.version,
            publisher_id: i.publisher_id,
            canonical_workflow_hash: i.canonical_workflow_hash,
            dependency_lock_hash: i.dependency_lock_hash,
            artifact_sha256: i.artifact_sha256,
            capabilities: i.capabilities,
            entitlement_product: i.entitlement_product,
            min_core_version: i.min_core_version,
        };
        m.validate().map_err(serde::de::Error::custom)?;
        Ok(m)
    }
}
impl PackageManifest {
    pub fn validate(&self) -> Result<(), StoreError> {
        if self.id.trim().is_empty()
            || self.name.trim().is_empty()
            || self.publisher_id.trim().is_empty()
            || self.canonical_workflow_hash.trim().is_empty()
            || self.dependency_lock_hash.trim().is_empty()
        {
            return Err(StoreError::InvalidManifest(
                "required field is empty".into(),
            ));
        }
        validate_component(&self.id, "package id")?;
        parse_semver(&self.version)?;
        parse_semver(&self.min_core_version)?;
        validate_sha256(&self.artifact_sha256, "artifact_sha256")?;
        claims_by_name(self)?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPackageEnvelope {
    pub manifest: PackageManifest,
    #[serde(default)]
    pub payload_bytes: Vec<u8>,
    pub signer_key_id: String,
    pub signature_hex: String,
}
impl SignedPackageEnvelope {
    pub fn canonical_manifest_bytes(&self) -> Result<Vec<u8>, StoreError> {
        canonical_json_bytes(&serde_json::to_value(&self.manifest)?)
    }
    pub fn verify(&self, keyring: &TrustedKeyring) -> Result<(), StoreError> {
        self.manifest.validate()?;
        if self.signer_key_id.trim().is_empty() {
            return Err(StoreError::SignatureInvalid("empty signer key id".into()));
        }
        let actual = sha256_hex(&self.payload_bytes);
        if actual != self.manifest.artifact_sha256.to_ascii_lowercase() {
            return Err(StoreError::ArtifactHashMismatch {
                expected: self.manifest.artifact_sha256.clone(),
                actual,
            });
        }
        keyring.verify(
            &self.signer_key_id,
            &self.signature_hex,
            &self.canonical_manifest_bytes()?,
        )
    }
    pub fn sign(
        manifest: PackageManifest,
        payload_bytes: Vec<u8>,
        signer_key_id: impl Into<String>,
        key: &ed25519_dalek::SigningKey,
    ) -> Result<Self, StoreError> {
        manifest.validate()?;
        let actual = sha256_hex(&payload_bytes);
        if actual != manifest.artifact_sha256.to_ascii_lowercase() {
            return Err(StoreError::ArtifactHashMismatch {
                expected: manifest.artifact_sha256,
                actual,
            });
        }
        let bytes = canonical_json_bytes(&serde_json::to_value(&manifest)?)?;
        let sig = ed25519_dalek::Signer::sign(key, &bytes);
        Ok(Self {
            manifest,
            payload_bytes,
            signer_key_id: signer_key_id.into(),
            signature_hex: hex::encode(sig.to_bytes()),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticIndex {
    pub packages: Vec<SignedPackageEnvelope>,
    pub signer_key_id: String,
    pub signature_hex: String,
}
impl StaticIndex {
    pub fn sign(
        packages: Vec<SignedPackageEnvelope>,
        signer_key_id: impl Into<String>,
        key: &ed25519_dalek::SigningKey,
    ) -> Result<Self, StoreError> {
        let signer_key_id = signer_key_id.into();
        let unsigned = serde_json::json!({"packages":packages,"signer_key_id":signer_key_id});
        let signature = ed25519_dalek::Signer::sign(key, &canonical_json_bytes(&unsigned)?);
        Ok(Self {
            packages: serde_json::from_value(unsigned["packages"].clone())?,
            signer_key_id,
            signature_hex: hex::encode(signature.to_bytes()),
        })
    }
    pub fn verify(&self, keyring: &TrustedKeyring) -> Result<(), StoreError> {
        for package in &self.packages {
            package.verify(keyring)?;
        }
        let unsigned =
            serde_json::json!({"packages":self.packages,"signer_key_id":self.signer_key_id});
        keyring.verify(
            &self.signer_key_id,
            &self.signature_hex,
            &canonical_json_bytes(&unsigned)?,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RegistrySource {
    Official,
    StaticHttps { url: String },
    GitRepo { url: String },
    LocalFixture { path: PathBuf },
}
impl RegistrySource {
    pub fn validate(&self) -> Result<(), StoreError> {
        match self {
            Self::Official => Ok(()),
            Self::StaticHttps { url } | Self::GitRepo { url } => validate_outbound_url(url),
            Self::LocalFixture { path } => {
                if path.as_os_str().is_empty() {
                    Err(StoreError::InvalidSource("empty local fixture path".into()))
                } else {
                    Ok(())
                }
            }
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct TrustedKeyring {
    keys: BTreeMap<String, VerifyingKey>,
    revoked_keys: BTreeSet<String>,
}
impl TrustedKeyring {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn insert(&mut self, id: impl Into<String>, key: VerifyingKey) {
        self.keys.insert(id.into(), key);
    }
    pub fn add_key(&mut self, id: impl Into<String>, key: VerifyingKey) {
        self.insert(id, key);
    }
    pub fn revoke(&mut self, id: impl Into<String>) {
        self.revoked_keys.insert(id.into());
    }
    pub fn revoke_key(&mut self, id: impl Into<String>) {
        self.revoke(id);
    }
    pub fn is_revoked(&self, id: &str) -> bool {
        self.revoked_keys.contains(id)
    }
    pub fn verify(&self, id: &str, signature_hex: &str, message: &[u8]) -> Result<(), StoreError> {
        if self.revoked_keys.contains(id) {
            return Err(StoreError::RevokedKey(id.into()));
        }
        let key = self
            .keys
            .get(id)
            .ok_or_else(|| StoreError::UnknownKey(id.into()))?;
        let bytes = hex::decode(signature_hex)
            .map_err(|_| StoreError::SignatureInvalid("signature is not hex".into()))?;
        let sig = Signature::from_slice(&bytes)
            .map_err(|_| StoreError::SignatureInvalid("signature must be 64 bytes".into()))?;
        key.verify_strict(message, &sig)
            .map_err(|_| StoreError::SignatureInvalid("Ed25519 verify_strict failed".into()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectElevation {
    pub capability: String,
    pub from: EffectClass,
    pub to: EffectClass,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionEscalationDiff {
    pub escalated: bool,
    pub added_capabilities: Vec<String>,
    pub added_resources: Vec<String>,
    pub elevated_effects: Vec<EffectElevation>,
    pub from_workflow_hash: String,
    pub to_workflow_hash: String,
    pub from_dependency_lock_hash: String,
    pub to_dependency_lock_hash: String,
}
impl PermissionEscalationDiff {
    pub fn for_fresh_install(target: &PackageManifest) -> Result<Self, StoreError> {
        target.validate()?;
        let claims = claims_by_name(target)?;
        let mut added_capabilities = Vec::new();
        let mut added_resources = Vec::new();
        for (name, claim) in claims {
            added_capabilities.push(name);
            added_resources.extend(claim.resources);
        }
        added_capabilities.sort();
        added_resources.sort();
        Ok(Self {
            escalated: !added_capabilities.is_empty() || !added_resources.is_empty(),
            added_capabilities,
            added_resources,
            elevated_effects: Vec::new(),
            from_workflow_hash: String::new(),
            to_workflow_hash: target.canonical_workflow_hash.clone(),
            from_dependency_lock_hash: String::new(),
            to_dependency_lock_hash: target.dependency_lock_hash.clone(),
        })
    }

    pub fn between(from: &PackageManifest, to: &PackageManifest) -> Result<Self, StoreError> {
        from.validate()?;
        to.validate()?;
        let old = claims_by_name(from)?;
        let new = claims_by_name(to)?;
        let mut caps = Vec::new();
        let mut resources = Vec::new();
        let mut effects = Vec::new();
        for (name, candidate) in &new {
            let Some(previous) = old.get(name) else {
                caps.push(name.clone());
                resources.extend(candidate.resources.iter().cloned());
                continue;
            };
            let old_resources: BTreeSet<_> = previous.resources.iter().collect();
            for r in &candidate.resources {
                if !old_resources.contains(r) {
                    resources.push(r.clone());
                }
            }
            if effect_rank(candidate.effect) > effect_rank(previous.effect) {
                effects.push(EffectElevation {
                    capability: name.clone(),
                    from: previous.effect,
                    to: candidate.effect,
                });
            }
        }
        caps.sort();
        resources.sort();
        effects.sort_by(|a, b| a.capability.cmp(&b.capability));
        Ok(Self {
            escalated: !caps.is_empty() || !resources.is_empty() || !effects.is_empty(),
            added_capabilities: caps,
            added_resources: resources,
            elevated_effects: effects,
            from_workflow_hash: from.canonical_workflow_hash.clone(),
            to_workflow_hash: to.canonical_workflow_hash.clone(),
            from_dependency_lock_hash: from.dependency_lock_hash.clone(),
            to_dependency_lock_hash: to.dependency_lock_hash.clone(),
        })
    }
    pub fn is_empty(&self) -> bool {
        !self.escalated
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reapproval {
    pub canonical_workflow_hash: String,
    pub dependency_lock_hash: String,
    pub approved: bool,
}
impl Reapproval {
    pub fn for_manifest(m: &PackageManifest) -> Self {
        Self {
            canonical_workflow_hash: m.canonical_workflow_hash.clone(),
            dependency_lock_hash: m.dependency_lock_hash.clone(),
            approved: true,
        }
    }
    fn binds(&self, m: &PackageManifest) -> bool {
        self.approved
            && self.canonical_workflow_hash == m.canonical_workflow_hash
            && self.dependency_lock_hash == m.dependency_lock_hash
    }
}

#[derive(Debug, Error)]
pub enum EntitlementError {
    #[error("license is missing for product {0}")]
    Missing(String),
    #[error("license is expired for product {0}")]
    Expired(String),
    #[error("entitlement verifier rejected product {0}: {1}")]
    Rejected(String, String),
}
pub trait EntitlementVerifier: Send + Sync {
    fn verify(&self, product: &str) -> Result<(), EntitlementError>;
}

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("invalid package manifest: {0}")]
    InvalidManifest(String),
    #[error("invalid semver {0}")]
    InvalidSemver(String),
    #[error("invalid sha256 in {field}")]
    InvalidSha256 { field: String },
    #[error("invalid resource scope: {0}")]
    InvalidResourceScope(String),
    #[error("artifact hash mismatch, expected {expected}, got {actual}")]
    ArtifactHashMismatch { expected: String, actual: String },
    #[error("unknown signing key {0}")]
    UnknownKey(String),
    #[error("signing key has been revoked: {0}")]
    RevokedKey(String),
    #[error("signature invalid: {0}")]
    SignatureInvalid(String),
    #[error("invalid registry source: {0}")]
    InvalidSource(String),
    #[error("entitlement rejected: {0}")]
    Entitlement(#[from] EntitlementError),
    #[error("privilege escalation requires reapproval: {0:?}")]
    PrivilegeEscalationRequiresReapproval(Box<PermissionEscalationDiff>),
    #[error("package {0} is not installed")]
    NotInstalled(String),
    #[error("package {0} is already installed, use upgrade")]
    AlreadyInstalled(String),
    #[error("candidate version {candidate} is not newer than current version {current}")]
    VersionNotIncreasing { current: String, candidate: String },
    #[error("historical version {0} is immutable")]
    HistoricalVersionImmutable(String),
    #[error("no previous version to roll back for {0}")]
    NoRollback(String),
    #[error("state file is invalid: {0}")]
    InvalidState(String),
    #[error("filesystem error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("audit error: {0}")]
    Audit(#[from] sparkflow_core_audit::AuditError),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstalledPackage {
    pub id: String,
    pub version: String,
    pub path: PathBuf,
    pub active: bool,
    pub manifest: PackageManifest,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StateFile {
    packages: BTreeMap<String, PackageState>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PackageState {
    active_version: String,
    versions: Vec<String>,
}

pub struct ExtensionStore {
    root: PathBuf,
    state: StateFile,
    audit: Arc<AuditLog>,
}
impl std::fmt::Debug for ExtensionStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExtensionStore")
            .field("root", &self.root)
            .finish_non_exhaustive()
    }
}
impl ExtensionStore {
    pub fn new(root: impl AsRef<Path>) -> Result<Self, StoreError> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(root.join("packages"))?;
        let audit = Arc::new(AuditLog::open(root.join("audit.sqlite"))?);
        Self::load(root, audit)
    }
    pub fn with_audit_log(
        root: impl AsRef<Path>,
        audit: Arc<AuditLog>,
    ) -> Result<Self, StoreError> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(root.join("packages"))?;
        Self::load(root, audit)
    }
    fn load(root: PathBuf, audit: Arc<AuditLog>) -> Result<Self, StoreError> {
        let path = root.join("state.json");
        let state = if path.exists() {
            serde_json::from_slice(&fs::read(path)?)
                .map_err(|e| StoreError::InvalidState(e.to_string()))?
        } else {
            StateFile {
                packages: BTreeMap::new(),
            }
        };
        Ok(Self { root, state, audit })
    }
    pub fn install(
        &mut self,
        e: &SignedPackageEnvelope,
        k: &TrustedKeyring,
    ) -> Result<InstalledPackage, StoreError> {
        self.install_with_entitlement(e, k, None)
    }
    pub fn install_with_entitlement(
        &mut self,
        e: &SignedPackageEnvelope,
        k: &TrustedKeyring,
        v: Option<&dyn EntitlementVerifier>,
    ) -> Result<InstalledPackage, StoreError> {
        if self.state.packages.contains_key(&e.manifest.id) {
            let error = StoreError::AlreadyInstalled(e.manifest.id.clone());
            self.audit_event(
                "store.install.failed",
                serde_json::json!({"id":e.manifest.id,"version":e.manifest.version,"error":error.to_string()}),
            )?;
            return Err(error);
        }
        let result = self.install_inner(e, k, v);
        if let Err(err) = &result {
            self.audit_event("store.install.failed",serde_json::json!({"id":e.manifest.id,"version":e.manifest.version,"error":err.to_string()}))?;
        }
        result
    }
    fn install_inner(
        &mut self,
        e: &SignedPackageEnvelope,
        k: &TrustedKeyring,
        v: Option<&dyn EntitlementVerifier>,
    ) -> Result<InstalledPackage, StoreError> {
        e.verify(k)?;
        verify_entitlement(&e.manifest, v)?;
        let id = &e.manifest.id;
        let version = &e.manifest.version;
        if self
            .state
            .packages
            .get(id)
            .is_some_and(|state| state.versions.contains(version))
        {
            return Err(StoreError::HistoricalVersionImmutable(version.clone()));
        }
        let dir = self.root.join("packages").join(id).join(version);
        fs::create_dir_all(&dir)?;
        atomic_write(&dir.join("envelope.json"), &serde_json::to_vec_pretty(e)?)?;
        atomic_write(
            &dir.join("manifest.json"),
            &serde_json::to_vec_pretty(&e.manifest)?,
        )?;
        atomic_write(&dir.join("payload.bin"), &e.payload_bytes)?;
        let p = self
            .state
            .packages
            .entry(id.clone())
            .or_insert_with(|| PackageState {
                active_version: version.clone(),
                versions: Vec::new(),
            });
        if p.versions.contains(version) {
            return Err(StoreError::HistoricalVersionImmutable(version.clone()));
        }
        p.versions.push(version.clone());
        p.active_version = version.clone();
        self.persist_state()?;
        let out = InstalledPackage {
            id: id.clone(),
            version: version.clone(),
            path: dir,
            active: true,
            manifest: e.manifest.clone(),
        };
        self.audit_event(
            "store.install",
            serde_json::json!({"id":id,"version":version,"signer_key_id":e.signer_key_id}),
        )?;
        Ok(out)
    }
    pub fn preview_upgrade(
        &self,
        e: &SignedPackageEnvelope,
    ) -> Result<PermissionEscalationDiff, StoreError> {
        let current = self.active_manifest(&e.manifest.id)?;
        PermissionEscalationDiff::between(&current, &e.manifest)
    }
    pub fn preview_candidate(
        &self,
        e: &SignedPackageEnvelope,
    ) -> Result<PermissionEscalationDiff, StoreError> {
        if self.state.packages.contains_key(&e.manifest.id) {
            self.preview_upgrade(e)
        } else {
            PermissionEscalationDiff::for_fresh_install(&e.manifest)
        }
    }
    pub fn upgrade(
        &mut self,
        e: &SignedPackageEnvelope,
        k: &TrustedKeyring,
        r: Option<&Reapproval>,
    ) -> Result<InstalledPackage, StoreError> {
        self.upgrade_with_entitlement(e, k, r, None)
    }
    pub fn upgrade_with_entitlement(
        &mut self,
        e: &SignedPackageEnvelope,
        k: &TrustedKeyring,
        r: Option<&Reapproval>,
        v: Option<&dyn EntitlementVerifier>,
    ) -> Result<InstalledPackage, StoreError> {
        if let Err(error) = e.verify(k) {
            self.audit_event(
                "store.upgrade.failed",
                serde_json::json!({"id":e.manifest.id,"version":e.manifest.version,"error":error.to_string()}),
            )?;
            return Err(error);
        }
        let current = self.active_manifest(&e.manifest.id)?;
        let current_version: SemVer = parse_semver(&current.version)?;
        let candidate_version = parse_semver(&e.manifest.version)?;
        let state = self
            .state
            .packages
            .get(&e.manifest.id)
            .ok_or_else(|| StoreError::NotInstalled(e.manifest.id.clone()))?;
        if state.versions.contains(&e.manifest.version) {
            let error = StoreError::HistoricalVersionImmutable(e.manifest.version.clone());
            self.audit_event(
                "store.upgrade.failed",
                serde_json::json!({"id":e.manifest.id,"version":e.manifest.version,"error":error.to_string()}),
            )?;
            return Err(error);
        }
        if candidate_version <= current_version {
            let error = StoreError::VersionNotIncreasing {
                current: current.version.clone(),
                candidate: e.manifest.version.clone(),
            };
            self.audit_event(
                "store.upgrade.failed",
                serde_json::json!({"id":e.manifest.id,"version":e.manifest.version,"error":error.to_string()}),
            )?;
            return Err(error);
        }
        let diff = PermissionEscalationDiff::between(&current, &e.manifest)?;
        if diff.escalated && !r.is_some_and(|x| x.binds(&e.manifest)) {
            self.audit_event("store.upgrade.escalation_blocked",serde_json::json!({"id":e.manifest.id,"from":current.version,"to":e.manifest.version,"diff":diff}))?;
            return Err(StoreError::PrivilegeEscalationRequiresReapproval(Box::new(
                diff,
            )));
        }
        let result = self.install_inner(e, k, v);
        if let Err(error) = &result {
            self.audit_event(
                "store.upgrade.failed",
                serde_json::json!({"id":e.manifest.id,"version":e.manifest.version,"error":error.to_string()}),
            )?;
        } else {
            self.audit_event("store.upgrade",serde_json::json!({"id":e.manifest.id,"version":e.manifest.version,"escalated":diff.escalated}))?;
        }
        result
    }
    pub fn rollback(&mut self, id: &str) -> Result<InstalledPackage, StoreError> {
        let p = self
            .state
            .packages
            .get_mut(id)
            .ok_or_else(|| StoreError::NotInstalled(id.into()))?;
        let i = p
            .versions
            .iter()
            .position(|v| v == &p.active_version)
            .ok_or_else(|| StoreError::InvalidState(format!("active version missing for {id}")))?;
        if i == 0 {
            return Err(StoreError::NoRollback(id.into()));
        }
        let previous = p.versions[i - 1].clone();
        p.active_version = previous.clone();
        self.persist_state()?;
        let manifest = self.read_manifest(id, &previous)?;
        let out = InstalledPackage {
            id: id.into(),
            version: previous.clone(),
            path: self.root.join("packages").join(id).join(&previous),
            active: true,
            manifest,
        };
        self.audit_event(
            "store.rollback",
            serde_json::json!({"id":id,"version":previous}),
        )?;
        Ok(out)
    }
    pub fn uninstall(&mut self, id: &str) -> Result<(), StoreError> {
        self.state
            .packages
            .remove(id)
            .ok_or_else(|| StoreError::NotInstalled(id.into()))?;
        let path = self.root.join("packages").join(id);
        if path.exists() {
            fs::remove_dir_all(path)?;
        }
        self.persist_state()?;
        self.audit_event("store.uninstall", serde_json::json!({"id":id}))?;
        Ok(())
    }
    pub fn list_installed(&self) -> Result<Vec<InstalledPackage>, StoreError> {
        let mut out = Vec::new();
        for (id, state) in &self.state.packages {
            for version in &state.versions {
                let manifest = self.read_manifest(id, version)?;
                out.push(InstalledPackage {
                    id: id.clone(),
                    version: version.clone(),
                    path: self.root.join("packages").join(id).join(version),
                    active: version == &state.active_version,
                    manifest,
                });
            }
        }
        Ok(out)
    }
    pub fn audit_log(&self) -> &AuditLog {
        &self.audit
    }
    fn active_manifest(&self, id: &str) -> Result<PackageManifest, StoreError> {
        let p = self
            .state
            .packages
            .get(id)
            .ok_or_else(|| StoreError::NotInstalled(id.into()))?;
        self.read_manifest(id, &p.active_version)
    }
    fn read_manifest(&self, id: &str, v: &str) -> Result<PackageManifest, StoreError> {
        Ok(serde_json::from_slice(&fs::read(
            self.root
                .join("packages")
                .join(id)
                .join(v)
                .join("manifest.json"),
        )?)?)
    }
    fn persist_state(&self) -> Result<(), StoreError> {
        atomic_write(
            &self.root.join("state.json"),
            &serde_json::to_vec_pretty(&self.state)?,
        )
    }
    fn audit_event(&self, event: &str, payload: Value) -> Result<String, StoreError> {
        Ok(self.audit.append_value(event, payload)?.entry_hash)
    }
}

fn verify_entitlement(
    m: &PackageManifest,
    v: Option<&dyn EntitlementVerifier>,
) -> Result<(), StoreError> {
    if let Some(product) = &m.entitlement_product {
        v.ok_or_else(|| EntitlementError::Missing(product.clone()))?
            .verify(product)?;
    }
    Ok(())
}
fn claims_by_name(m: &PackageManifest) -> Result<BTreeMap<String, CapabilityClaim>, StoreError> {
    let mut out = BTreeMap::new();
    for c in &m.capabilities {
        if c.name.trim().is_empty() {
            return Err(StoreError::InvalidManifest(
                "capability name is empty".into(),
            ));
        }
        ResourceScope::exact(c.resources.clone())
            .map_err(|e| StoreError::InvalidResourceScope(format!("{e:?}")))?;
        if out.insert(c.name.clone(), c.clone()).is_some() {
            return Err(StoreError::InvalidManifest(format!(
                "duplicate capability {}",
                c.name
            )));
        }
    }
    Ok(out)
}
fn effect_rank(e: EffectClass) -> u8 {
    match e {
        EffectClass::Pure => 0,
        EffectClass::Reversible => 1,
        EffectClass::Compensable => 2,
        EffectClass::Irreversible => 3,
    }
}

mod helpers;
use helpers::{
    SemVer, atomic_write, canonical_json_bytes, parse_semver, sha256_hex, validate_component,
    validate_outbound_url, validate_sha256,
};
