use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    pub signer: String,
    pub algorithm: String,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capability {
    pub name: String,
    pub parameters: serde_json::Value,
}

impl Capability {
    pub fn normalized(&self) -> Self {
        Self {
            name: self.name.clone(),
            parameters: canonicalize(self.parameters.clone()),
        }
    }

    pub fn matches(&self, other: &Self) -> bool {
        self.name == other.name
            && canonicalize(self.parameters.clone()) == canonicalize(other.parameters.clone())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entitlement {
    pub product: String,
    pub license_id: String,
    pub expires_at: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub version: String,
    pub allow_pure: bool,
    pub allow_reversible: bool,
    pub sensitive_capabilities: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EffectClass {
    Pure,
    Reversible,
    Compensable,
    Irreversible,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantApprovalSource {
    StaticAllowed,
    UserApproved,
}

fn capability_matches_scope(normalized: &str, root: &str) -> bool {
    normalized == root
        || normalized
            .strip_prefix(root)
            .is_some_and(|rest| rest.starts_with('.'))
}

/// Classifies capability names that are inherently privileged/sensitive
/// regardless of a workflow or plugin manifest's self-reported `sensitive` flag.
pub fn is_inherently_sensitive_capability(name: &str) -> bool {
    let normalized = name.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return false;
    }
    const SENSITIVE_ROOTS: &[&str] = &[
        "fs.write",
        "fs.delete",
        "net.http",
        "net.socket",
        "process.exec",
        "shell.exec",
        "clipboard.write",
        "keychain",
        "system",
    ];
    SENSITIVE_ROOTS
        .iter()
        .any(|root| capability_matches_scope(&normalized, root))
}

/// Returns the non-overridable minimum [`EffectClass`] floor for a capability name.
///
/// - `fs.delete`, `net.http`, `net.socket` (exact or `.` sub-scope) -> `Irreversible`
/// - `fs.write`, `process.exec`, `shell.exec`, `clipboard.write`, `keychain`, `system`
///   (exact or `.` sub-scope) -> `Reversible`
/// - empty or `pure.compute` -> `Pure`
/// - any other non-empty capability -> `Reversible` (fail-closed floor)
pub fn capability_floor_effect(name: &str) -> EffectClass {
    let normalized = name.trim().to_ascii_lowercase();
    if normalized.is_empty() || normalized == "pure.compute" {
        return EffectClass::Pure;
    }
    const IRREVERSIBLE_ROOTS: &[&str] = &["fs.delete", "net.http", "net.socket"];
    if IRREVERSIBLE_ROOTS
        .iter()
        .any(|root| capability_matches_scope(&normalized, root))
    {
        return EffectClass::Irreversible;
    }
    EffectClass::Reversible
}

impl EffectClass {
    pub const fn requires_confirmation(
        self,
        sensitive: bool,
        batch: bool,
        cross_boundary_write: bool,
    ) -> bool {
        sensitive
            || batch
            || cross_boundary_write
            || matches!(self, Self::Compensable | Self::Irreversible)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceScope {
    /// Exact, already-normalized resource identifiers. Globs and path traversal are rejected.
    pub resources: Vec<String>,
}

impl ResourceScope {
    pub fn exact(
        resources: impl IntoIterator<Item = impl Into<String>>,
    ) -> Result<Self, ScopeError> {
        let resources = resources.into_iter().map(Into::into).collect::<Vec<_>>();
        validate_resources(&resources)?;
        Ok(Self { resources })
    }

    pub fn contains(&self, resource: &str) -> bool {
        self.resources.iter().any(|item| item == resource)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantBinding {
    pub workflow_hash: String,
    pub dependency_lock_hash: String,
    pub capability: Capability,
    pub scope: ResourceScope,
    pub signer: String,
    pub policy_version: String,
}

impl GrantBinding {
    pub fn validate(&self) -> Result<(), ScopeError> {
        if self.workflow_hash.trim().is_empty()
            || self.dependency_lock_hash.trim().is_empty()
            || self.signer.trim().is_empty()
            || self.policy_version.trim().is_empty()
        {
            return Err(ScopeError::Empty);
        }
        if self.capability.name.trim().is_empty() {
            return Err(ScopeError::Empty);
        }
        ResourceScope::exact(self.scope.resources.clone()).map(|_| ())
    }

    pub fn normalized(&self) -> Self {
        Self {
            workflow_hash: self.workflow_hash.clone(),
            dependency_lock_hash: self.dependency_lock_hash.clone(),
            capability: self.capability.normalized(),
            scope: self.scope.clone(),
            signer: self.signer.clone(),
            policy_version: self.policy_version.clone(),
        }
    }

    pub fn matches(&self, request: &AuthorizationRequest) -> bool {
        self.validate().is_ok()
            && request.grant_binding().is_ok()
            && self.workflow_hash == request.workflow_hash
            && self.dependency_lock_hash == request.dependency_lock_hash
            && self.capability.matches(&request.capability)
            && self.scope.contains(&request.resource)
            && self.signer == request.signer
            && self.policy_version == request.policy_version
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustBinding {
    pub workflow_hash: String,
    pub dependency_lock_hash: String,
    pub signer: String,
    pub capability: Capability,
    pub scope: ResourceScope,
    pub policy_version: String,
}

impl TrustBinding {
    pub fn digest(&self) -> String {
        let value = serde_json::to_value(self).expect("trust binding is serializable");
        let canonical = canonicalize(value);
        let bytes = serde_json::to_vec(&canonical).expect("canonical binding is serializable");
        hex::encode(Sha256::digest(bytes))
    }

    pub fn grant_binding(&self) -> Result<GrantBinding, ScopeError> {
        let binding = GrantBinding {
            workflow_hash: self.workflow_hash.clone(),
            dependency_lock_hash: self.dependency_lock_hash.clone(),
            capability: self.capability.normalized(),
            scope: self.scope.clone(),
            signer: self.signer.clone(),
            policy_version: self.policy_version.clone(),
        };
        binding.validate()?;
        Ok(binding)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum GrantKind {
    AllowOnce,
    SessionTtl {
        expires_at: u64,
    },
    ScopedTrust {
        binding: TrustBinding,
        binding_digest: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub id: String,
    pub kind: GrantKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationRequest {
    pub capability: Capability,
    pub resource: String,
    pub effect: EffectClass,
    pub sensitive: bool,
    pub batch: bool,
    pub cross_boundary_write: bool,
    pub workflow_hash: String,
    pub dependency_lock_hash: String,
    pub signer: String,
    pub policy_version: String,
}

impl AuthorizationRequest {
    pub fn grant_binding(&self) -> Result<GrantBinding, ScopeError> {
        let scope = ResourceScope::exact([self.resource.clone()])?;
        let binding = GrantBinding {
            workflow_hash: self.workflow_hash.clone(),
            dependency_lock_hash: self.dependency_lock_hash.clone(),
            capability: self.capability.normalized(),
            scope,
            signer: self.signer.clone(),
            policy_version: self.policy_version.clone(),
        };
        binding.validate()?;
        Ok(binding)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthorizationDecision {
    Allowed,
    RequiresConfirmation { reason: ConfirmationReason },
    Denied(DenialReason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfirmationReason {
    SensitiveData,
    BatchOperation,
    CrossBoundaryWrite,
    CompensableEffect,
    IrreversibleEffect,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DenialReason {
    KillSwitch,
    MissingGrant,
    ExpiredGrant,
    BindingMismatch,
    ResourceNotGranted,
    PolicyDenied,
    CapabilityNotRegistered,
    MissingEntitlement,
    InvalidScope,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScopeError {
    Empty,
    Wildcard,
    Glob,
    PathTraversal,
    EmptySegment,
    NullByte,
    DrivePrefix,
}

fn validate_resources(resources: &[String]) -> Result<(), ScopeError> {
    if resources.is_empty() {
        return Err(ScopeError::Empty);
    }
    for resource in resources {
        if resource.trim().is_empty() {
            return Err(ScopeError::Empty);
        }
        if resource.contains('\0') {
            return Err(ScopeError::NullByte);
        }
        if resource == "*" {
            return Err(ScopeError::Wildcard);
        }
        if resource.contains('*') || resource.contains('?') || resource.contains('[') {
            return Err(ScopeError::Glob);
        }
        let bytes = resource.as_bytes();
        if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
            return Err(ScopeError::DrivePrefix);
        }
        if let Some((scheme, remainder)) = resource.split_once("://")
            && scheme.len() >= 2
            && scheme
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
            && scheme
                .bytes()
                .next()
                .is_some_and(|byte| byte.is_ascii_alphabetic())
        {
            let (authority, path) = remainder
                .split_once('/')
                .map_or((remainder, None), |(authority, path)| {
                    (authority, Some(path))
                });
            if authority.is_empty() || authority.contains("..") || authority.contains('\\') {
                return Err(ScopeError::PathTraversal);
            }
            if let Some(path) = path {
                validate_path_segments(path, false)?;
            }
        } else {
            validate_path_segments(resource, true)?;
        }
    }
    Ok(())
}

fn validate_path_segments(path: &str, allow_leading_separator: bool) -> Result<(), ScopeError> {
    let segments = path.split(['/', '\\']).collect::<Vec<_>>();
    let start =
        usize::from(allow_leading_separator && (path.starts_with('/') || path.starts_with('\\')));
    for (index, segment) in segments.iter().enumerate() {
        if *segment == "." || *segment == ".." {
            return Err(ScopeError::PathTraversal);
        }
        if segment.is_empty() && index >= start {
            return Err(ScopeError::EmptySegment);
        }
    }
    Ok(())
}

fn canonicalize(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(object) => {
            let mut entries = object.into_iter().collect::<Vec<_>>();
            entries.sort_by(|left, right| left.0.cmp(&right.0));
            let mut sorted = serde_json::Map::new();
            for (key, value) in entries {
                sorted.insert(key, canonicalize(value));
            }
            serde_json::Value::Object(sorted)
        }
        serde_json::Value::Array(values) => {
            serde_json::Value::Array(values.into_iter().map(canonicalize).collect())
        }
        primitive => primitive,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_sensitivity_and_effect_floor_are_case_insensitive_and_scoped() {
        for sensitive in [
            "fs.write",
            "FS.WRITE",
            "fs.write.append",
            "fs.delete",
            "fs.delete.recursive",
            "net.http",
            "NET.HTTP.POST",
            "net.socket",
            "net.socket.tcp",
            "process.exec",
            "process.exec.spawn",
            "shell.exec",
            "shell.exec.bash",
            "clipboard.write",
            "clipboard.write.html",
            "keychain",
            "keychain.read",
            "system",
            "system.shutdown",
        ] {
            assert!(
                is_inherently_sensitive_capability(sensitive),
                "expected inherently sensitive: {sensitive}"
            );
        }

        for non_sensitive in [
            "",
            "   ",
            "pure.compute",
            "fs.read",
            "clipboard.read",
            "fs.writer",
            "systemic",
            "keychain_backup",
        ] {
            assert!(
                !is_inherently_sensitive_capability(non_sensitive),
                "must NOT match non-sensitive or non-dot prefix: {non_sensitive}"
            );
        }

        for irrev in [
            "fs.delete",
            "FS.DELETE.TREE",
            "net.http",
            "net.http.post",
            "net.socket",
            "net.socket.udp",
        ] {
            assert_eq!(capability_floor_effect(irrev), EffectClass::Irreversible);
        }

        for rev in [
            "fs.write",
            "process.exec",
            "shell.exec",
            "clipboard.write",
            "keychain.get",
            "system.lock",
            "unknown.custom",
            "fs.read",
        ] {
            assert_eq!(capability_floor_effect(rev), EffectClass::Reversible);
        }

        assert_eq!(capability_floor_effect(""), EffectClass::Pure);
        assert_eq!(capability_floor_effect("  "), EffectClass::Pure);
        assert_eq!(capability_floor_effect("pure.compute"), EffectClass::Pure);
        assert_eq!(capability_floor_effect("PURE.COMPUTE"), EffectClass::Pure);

        assert!(EffectClass::Pure < EffectClass::Reversible);
        assert!(EffectClass::Reversible < EffectClass::Compensable);
        assert!(EffectClass::Compensable < EffectClass::Irreversible);

        let encoded = serde_json::to_string(&GrantApprovalSource::UserApproved).expect("serialize");
        let decoded: GrantApprovalSource = serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(decoded, GrantApprovalSource::UserApproved);
    }
}
