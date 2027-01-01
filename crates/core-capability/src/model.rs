use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    pub signer: String,
    pub algorithm: String,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capability {
    pub name: String,
    pub parameters: serde_json::Value,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entitlement {
    pub product: String,
    pub license_id: String,
    pub expires_at: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub version: String,
    pub allow_pure: bool,
    pub allow_reversible: bool,
    pub sensitive_capabilities: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EffectClass {
    Pure,
    Reversible,
    Compensable,
    Irreversible,
}

impl EffectClass {
    pub fn requires_confirmation(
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
pub struct ResourceScope {
    /// Exact resource identifiers only. `*`, empty identifiers and path globs are rejected.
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
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
pub struct Grant {
    pub id: String,
    pub kind: GrantKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
}

fn validate_resources(resources: &[String]) -> Result<(), ScopeError> {
    if resources.is_empty() {
        return Err(ScopeError::Empty);
    }
    if resources.iter().any(|resource| resource.is_empty()) {
        return Err(ScopeError::Empty);
    }
    if resources.iter().any(|resource| resource == "*") {
        return Err(ScopeError::Wildcard);
    }
    if resources
        .iter()
        .any(|resource| resource.contains('*') || resource.contains('?') || resource.contains('['))
    {
        return Err(ScopeError::Glob);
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
