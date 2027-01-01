//! Sparkflow's standalone MIT plugin SDK.
//!
//! The data types in this crate mirror `protocols/plugin-wit/current/plugin.wit`.
//! This crate intentionally contains no runtime, operating-system, or Sparkflow
//! core dependencies so third-party plugins can use it as a small contract crate.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// The maximum linear memory a plugin may request.
pub const MAX_MEMORY_BYTES: u64 = 64 * 1024 * 1024;
/// The maximum amount of Wasm fuel granted to one request.
pub const MAX_FUEL: u64 = 50_000_000;
/// The maximum output accepted from one request.
pub const MAX_OUTPUT_BYTES: u64 = 256 * 1024;
/// The maximum request wall-clock budget.
pub const MAX_DURATION_MS: u32 = 120;
/// The maximum number of requests a manifest may run concurrently.
pub const MAX_CONCURRENT_REQUESTS: u32 = 32;
/// The maximum number of capabilities in a manifest.
pub const MAX_CAPABILITIES: usize = 128;
/// The maximum number of parameters on a capability or request.
pub const MAX_PARAMETERS: usize = 64;

/// WIT `effect-class`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EffectClass {
    Pure,
    Reversible,
    Compensable,
    Irreversible,
}

/// WIT `resource-quota`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceQuota {
    #[serde(alias = "max-memory-bytes")]
    pub max_memory_bytes: u64,
    #[serde(alias = "max-fuel")]
    pub max_fuel: u64,
    #[serde(alias = "max-output-bytes")]
    pub max_output_bytes: u64,
    #[serde(alias = "max-duration-ms")]
    pub max_duration_ms: u32,
    #[serde(alias = "max-concurrent-requests")]
    pub max_concurrent_requests: u32,
}

impl ResourceQuota {
    /// A conservative quota suitable for an ordinary plugin.
    pub const fn standard() -> Self {
        Self {
            max_memory_bytes: MAX_MEMORY_BYTES,
            max_fuel: MAX_FUEL,
            max_output_bytes: MAX_OUTPUT_BYTES,
            max_duration_ms: MAX_DURATION_MS,
            max_concurrent_requests: MAX_CONCURRENT_REQUESTS,
        }
    }

    /// Returns true when every field is positive and within the SDK's admission limits.
    pub const fn within_limits(&self) -> bool {
        self.max_memory_bytes > 0
            && self.max_memory_bytes <= MAX_MEMORY_BYTES
            && self.max_fuel > 0
            && self.max_fuel <= MAX_FUEL
            && self.max_output_bytes > 0
            && self.max_output_bytes <= MAX_OUTPUT_BYTES
            && self.max_duration_ms > 0
            && self.max_duration_ms <= MAX_DURATION_MS
            && self.max_concurrent_requests > 0
            && self.max_concurrent_requests <= MAX_CONCURRENT_REQUESTS
    }
}

/// WIT `capability`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityClaim {
    pub name: String,
    pub parameters: Vec<(String, String)>,
    pub sensitive: bool,
}

/// WIT `plugin-manifest`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginManifest {
    pub id: String,
    pub version: String,
    pub signer: String,
    pub capabilities: Vec<CapabilityClaim>,
    pub quota: ResourceQuota,
}

/// WIT `query`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueryRequest {
    pub sequence: u64,
    pub text: String,
    pub limit: u32,
}

/// WIT `search-result`, exposed as `QueryItem` in the SDK.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueryItem {
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub score: f32,
    pub effect: EffectClass,
}

/// WIT `execution-request`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionRequest {
    pub request_id: String,
    pub capability: String,
    pub parameters: Vec<(String, String)>,
    pub cancel_token: Option<String>,
}

/// WIT `execution-event`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "kebab-case")]
pub enum ExecutionEvent {
    Started(String),
    Progress(u32, u32, String),
    Output(String),
    Completed(bool),
    Failed(String),
    Cancelled,
}

/// Errors returned by [`validate_manifest`].
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum ManifestValidationError {
    #[error("manifest field `{field}` must not be empty")]
    EmptyField { field: &'static str },
    #[error("manifest id `{0}` is not a valid identifier")]
    InvalidId(String),
    #[error("manifest signer is too long")]
    SignerTooLong,
    #[error("manifest version `{0}` is not valid semantic version")]
    InvalidVersion(String),
    #[error("manifest declares too many capabilities ({actual}, maximum {maximum})")]
    TooManyCapabilities { actual: usize, maximum: usize },
    #[error("capability `{0}` is not a valid capability name")]
    InvalidCapabilityName(String),
    #[error("capability `{0}` is declared more than once")]
    DuplicateCapability(String),
    #[error("capability `{capability}` has too many parameters ({actual}, maximum {maximum})")]
    TooManyParameters {
        capability: String,
        actual: usize,
        maximum: usize,
    },
    #[error("capability `{capability}` parameter `{parameter}` is invalid")]
    InvalidParameterName {
        capability: String,
        parameter: String,
    },
    #[error("capability `{capability}` parameter `{parameter}` is declared more than once")]
    DuplicateParameter {
        capability: String,
        parameter: String,
    },
    #[error("resource quota field `{field}` must be greater than zero")]
    QuotaZero { field: &'static str },
    #[error("resource quota field `{field}` exceeds its maximum ({actual}, maximum {maximum})")]
    QuotaExceeded {
        field: &'static str,
        actual: u64,
        maximum: u64,
    },
}

/// Validate one plugin manifest before it enters a host or test harness.
///
/// The checks are deliberately deterministic and dependency-light. A host must
/// call this function before loading the package and should reject the package
/// when it returns an error.
/// Parse a JSON manifest using the same fail-closed `deny_unknown_fields` contract.
pub fn parse_manifest_json(json: &str) -> Result<PluginManifest, serde_json::Error> {
    serde_json::from_str(json)
}

/// Serialize a manifest for package metadata or a host handshake.
pub fn manifest_to_json(manifest: &PluginManifest) -> Result<String, serde_json::Error> {
    serde_json::to_string(manifest)
}

pub fn validate_manifest(manifest: &PluginManifest) -> Result<(), ManifestValidationError> {
    if manifest.id.is_empty() {
        return Err(ManifestValidationError::EmptyField { field: "id" });
    }
    if !is_identifier(&manifest.id, 128) {
        return Err(ManifestValidationError::InvalidId(manifest.id.clone()));
    }
    if manifest.version.is_empty() {
        return Err(ManifestValidationError::EmptyField { field: "version" });
    }
    if !is_semver(&manifest.version) {
        return Err(ManifestValidationError::InvalidVersion(
            manifest.version.clone(),
        ));
    }
    if manifest.signer.is_empty() {
        return Err(ManifestValidationError::EmptyField { field: "signer" });
    }
    if manifest.signer.len() > 256 {
        return Err(ManifestValidationError::SignerTooLong);
    }
    if manifest.capabilities.len() > MAX_CAPABILITIES {
        return Err(ManifestValidationError::TooManyCapabilities {
            actual: manifest.capabilities.len(),
            maximum: MAX_CAPABILITIES,
        });
    }
    let mut seen_capabilities = Vec::with_capacity(manifest.capabilities.len());
    for claim in &manifest.capabilities {
        if !is_identifier(&claim.name, 64) {
            return Err(ManifestValidationError::InvalidCapabilityName(
                claim.name.clone(),
            ));
        }
        if seen_capabilities.contains(&&claim.name) {
            return Err(ManifestValidationError::DuplicateCapability(
                claim.name.clone(),
            ));
        }
        seen_capabilities.push(&claim.name);
        if claim.parameters.len() > MAX_PARAMETERS {
            return Err(ManifestValidationError::TooManyParameters {
                capability: claim.name.clone(),
                actual: claim.parameters.len(),
                maximum: MAX_PARAMETERS,
            });
        }
        let mut seen_parameters = Vec::with_capacity(claim.parameters.len());
        for (parameter, _) in &claim.parameters {
            if !is_identifier(parameter, 64) {
                return Err(ManifestValidationError::InvalidParameterName {
                    capability: claim.name.clone(),
                    parameter: parameter.clone(),
                });
            }
            if seen_parameters.contains(&parameter) {
                return Err(ManifestValidationError::DuplicateParameter {
                    capability: claim.name.clone(),
                    parameter: parameter.clone(),
                });
            }
            seen_parameters.push(parameter);
        }
    }
    validate_quota(&manifest.quota)
}

fn validate_quota(quota: &ResourceQuota) -> Result<(), ManifestValidationError> {
    let checks = [
        ("max_memory_bytes", quota.max_memory_bytes, MAX_MEMORY_BYTES),
        ("max_fuel", quota.max_fuel, MAX_FUEL),
        ("max_output_bytes", quota.max_output_bytes, MAX_OUTPUT_BYTES),
        (
            "max_duration_ms",
            u64::from(quota.max_duration_ms),
            u64::from(MAX_DURATION_MS),
        ),
        (
            "max_concurrent_requests",
            u64::from(quota.max_concurrent_requests),
            u64::from(MAX_CONCURRENT_REQUESTS),
        ),
    ];
    for (field, actual, maximum) in checks {
        if actual == 0 {
            return Err(ManifestValidationError::QuotaZero { field });
        }
        if actual > maximum {
            return Err(ManifestValidationError::QuotaExceeded {
                field,
                actual,
                maximum,
            });
        }
    }
    Ok(())
}

fn is_identifier(value: &str, max_len: usize) -> bool {
    if value.is_empty() || value.len() > max_len {
        return false;
    }
    let bytes = value.as_bytes();
    if !bytes[0].is_ascii_alphabetic() || bytes.last() == Some(&b'.') {
        return false;
    }
    let mut previous_dot = false;
    for (index, byte) in bytes.iter().copied().enumerate() {
        if byte == b'.' {
            if index == 0 || previous_dot {
                return false;
            }
            previous_dot = true;
        } else if byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-' {
            previous_dot = false;
        } else {
            return false;
        }
    }
    true
}

fn is_semver(value: &str) -> bool {
    let (core_and_pre, build) = match value.split_once('+') {
        Some((left, right)) if !right.is_empty() => (left, Some(right)),
        Some(_) => return false,
        None => (value, None),
    };
    if let Some(build) = build
        && !build.split('.').all(valid_build_identifier)
    {
        return false;
    }
    let (core, pre) = match core_and_pre.split_once('-') {
        Some((left, right)) if !right.is_empty() => (left, Some(right)),
        Some(_) => return false,
        None => (core_and_pre, None),
    };
    let mut numbers = core.split('.');
    let valid_core = (0..3).all(|_| numbers.next().is_some_and(valid_numeric_identifier))
        && numbers.next().is_none();
    if !valid_core {
        return false;
    }
    pre.is_none_or(|identifiers| identifiers.split('.').all(valid_semver_identifier))
}

fn valid_numeric_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && (value == "0" || !value.starts_with('0'))
}

fn valid_semver_identifier(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        && (value.len() == 1
            || !value.starts_with('0')
            || !value.bytes().all(|byte| byte.is_ascii_digit()))
}

fn valid_build_identifier(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// A deterministic, in-process host useful for plugin unit tests.
///
/// It reuses [`validate_manifest`], never reads the clock or filesystem, and
/// records emitted events so tests can assert the complete interaction.
#[derive(Clone, Debug)]
pub struct FakePluginHost {
    manifest: PluginManifest,
    now_ms: u64,
    consumed_output_bytes: u64,
    consumed_fuel: u64,
    events: Vec<ExecutionEvent>,
}

impl FakePluginHost {
    /// Construct a host after validating the plugin's admission contract.
    pub fn new(manifest: PluginManifest) -> Result<Self, ManifestValidationError> {
        validate_manifest(&manifest)?;
        Ok(Self {
            manifest,
            now_ms: 0,
            consumed_output_bytes: 0,
            consumed_fuel: 0,
            events: Vec::new(),
        })
    }

    pub fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    pub fn now_ms(&self) -> u64 {
        self.now_ms
    }

    /// Advance the deterministic test clock without sleeping.
    pub fn advance_clock(&mut self, milliseconds: u64) {
        self.now_ms = self.now_ms.saturating_add(milliseconds);
    }

    /// Return whether the request names a claimed capability and has no unknown
    /// parameter keys.
    pub fn check_capability(&self, request: &ExecutionRequest) -> bool {
        let Some(claim) = self
            .manifest
            .capabilities
            .iter()
            .find(|claim| claim.name == request.capability)
        else {
            return false;
        };
        request
            .parameters
            .iter()
            .all(|(name, _)| claim.parameters.iter().any(|(allowed, _)| allowed == name))
    }

    /// Record an event and account for output bytes emitted by the plugin.
    pub fn emit(&mut self, event: ExecutionEvent) -> bool {
        let output_bytes = match &event {
            ExecutionEvent::Output(output) => output.len() as u64,
            _ => 0,
        };
        let next = self.consumed_output_bytes.saturating_add(output_bytes);
        if next > self.manifest.quota.max_output_bytes {
            return false;
        }
        self.consumed_output_bytes = next;
        self.events.push(event);
        true
    }

    pub fn events(&self) -> &[ExecutionEvent] {
        &self.events
    }

    pub fn clear_events(&mut self) {
        self.events.clear();
        self.consumed_output_bytes = 0;
    }

    /// Account for fuel consumed by a fake invocation.
    pub fn consume_fuel(&mut self, fuel: u64) -> bool {
        let next = self.consumed_fuel.saturating_add(fuel);
        if next > self.manifest.quota.max_fuel {
            return false;
        }
        self.consumed_fuel = next;
        true
    }

    pub fn remaining_quota(&self) -> ResourceQuota {
        ResourceQuota {
            max_memory_bytes: self.manifest.quota.max_memory_bytes,
            max_fuel: self
                .manifest
                .quota
                .max_fuel
                .saturating_sub(self.consumed_fuel),
            max_output_bytes: self
                .manifest
                .quota
                .max_output_bytes
                .saturating_sub(self.consumed_output_bytes),
            max_duration_ms: self
                .manifest
                .quota
                .max_duration_ms
                .saturating_sub(self.now_ms.min(u64::from(u32::MAX)) as u32),
            max_concurrent_requests: self.manifest.quota.max_concurrent_requests,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest() -> PluginManifest {
        PluginManifest {
            id: "example.plugin".to_owned(),
            version: "1.2.3-alpha.1".to_owned(),
            signer: "test-signer".to_owned(),
            capabilities: vec![CapabilityClaim {
                name: "files.read".to_owned(),
                parameters: vec![("path".to_owned(), "private".to_owned())],
                sensitive: false,
            }],
            quota: ResourceQuota::standard(),
        }
    }

    #[test]
    fn validates_manifest_and_rejects_unknown_json_fields() {
        let value = serde_json::to_value(manifest()).expect("serialize manifest");
        assert!(serde_json::from_value::<PluginManifest>(value).is_ok());
        let invalid = serde_json::json!({
            "id": "example.plugin",
            "version": "1.2.3",
            "signer": "test",
            "capabilities": [],
            "quota": ResourceQuota::standard(),
            "unexpected": true
        });
        assert!(serde_json::from_value::<PluginManifest>(invalid).is_err());
        assert!(validate_manifest(&manifest()).is_ok());
    }

    #[test]
    fn rejects_invalid_semver_duplicate_capability_and_quota() {
        let mut invalid = manifest();
        invalid.version = "01.2.3".to_owned();
        assert!(matches!(
            validate_manifest(&invalid),
            Err(ManifestValidationError::InvalidVersion(_))
        ));
        invalid.version = "1.2.3".to_owned();
        invalid.capabilities.push(invalid.capabilities[0].clone());
        assert!(matches!(
            validate_manifest(&invalid),
            Err(ManifestValidationError::DuplicateCapability(_))
        ));
        invalid.capabilities.pop();
        invalid.quota.max_output_bytes = MAX_OUTPUT_BYTES + 1;
        assert!(matches!(
            validate_manifest(&invalid),
            Err(ManifestValidationError::QuotaExceeded { .. })
        ));
    }

    #[test]
    fn fake_host_is_deterministic_and_checks_capabilities() {
        let mut host = FakePluginHost::new(manifest()).expect("valid manifest");
        let request = ExecutionRequest {
            request_id: "r1".to_owned(),
            capability: "files.read".to_owned(),
            parameters: vec![("path".to_owned(), "/tmp/a".to_owned())],
            cancel_token: None,
        };
        assert!(host.check_capability(&request));
        assert!(host.emit(ExecutionEvent::Started("r1".to_owned())));
        assert!(host.emit(ExecutionEvent::Output("ok".to_owned())));
        host.advance_clock(10);
        assert_eq!(host.now_ms(), 10);
        assert_eq!(host.events().len(), 2);
        assert_eq!(host.remaining_quota().max_duration_ms, MAX_DURATION_MS - 10);
    }
}
