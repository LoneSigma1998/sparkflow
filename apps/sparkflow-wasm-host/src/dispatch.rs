use super::{
    CapabilityBroker, DEFAULT_POLICY_VERSION, HostReply, HostRequest, HostState, MAX_AUDIT_ENTRIES,
    MAX_PLUGINS, MAX_QUERY_DURATION_MS, QUERY_TIMEOUT, RegisteredPlugin,
};
use crate::grant_token::{
    APPROVAL_SOURCE_STATIC_ALLOWED, APPROVAL_SOURCE_USER_APPROVED, ApprovedGrantError,
    ExpectedGrantContext, MAX_APPROVED_GRANTS_PER_INVOKE, compute_canonical_params_digest,
    effect_class_name, verify_approved_grant_token,
};
use crate::helpers::{encode_hex, unix_now_ms};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sparkflow_core_capability::{
    AuthorizationDecision, AuthorizationRequest, Capability, EffectClass as CoreEffectClass,
    Policy, ResourceScope, Signature, TrustBinding, capability_floor_effect,
};
use sparkflow_plugin_sdk::{
    EffectClass as PluginEffectClass, ExecutionEvent, ExecutionRequest, MAX_FUEL, MAX_MEMORY_BYTES,
    MAX_OUTPUT_BYTES, PluginManifest, QueryItem, validate_manifest,
};
use sparkflow_wasm_runtime::{EngineConfig, ExecutionInput, TrustTier};
use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const WORKFLOW_HASH_DOMAIN: &[u8] = b"sparkflow:wasm-workflow:v1\0";
const DEPENDENCY_LOCK_HASH_DOMAIN: &[u8] = b"sparkflow:wasm-dependency-lock:v1\0";
const SHA256_PREFIX: &str = "sha256:";
const MAX_POLICY_VERSION_LEN: usize = 128;
const MAX_PARAMETER_SPEC_LEN: usize = 256;

#[derive(Serialize)]
struct CanonicalCapability<'a> {
    name: &'a str,
    parameters: BTreeMap<&'a str, &'a str>,
    sensitive: bool,
}

#[derive(Serialize)]
struct CanonicalQuota {
    max_memory_bytes: u64,
    max_fuel: u64,
    max_output_bytes: u64,
    max_duration_ms: u32,
    max_concurrent_requests: u32,
}

#[derive(Serialize)]
struct CanonicalManifestMetadata<'a> {
    id: &'a str,
    version: &'a str,
    signer: &'a str,
    capabilities: Vec<CanonicalCapability<'a>>,
    quota: CanonicalQuota,
}

#[derive(Serialize)]
struct CanonicalLockMetadata<'a> {
    id: &'a str,
    version: &'a str,
    signer: &'a str,
    capabilities: Vec<CanonicalCapability<'a>>,
}

/// Computes the canonical SHA-256 hash (`sha256:<64-hex>`) of raw WASM bytes.
pub fn canonical_module_hash(wasm: &[u8]) -> String {
    format!("{SHA256_PREFIX}{}", encode_hex(&Sha256::digest(wasm)))
}

const fn effect_rank(effect: CoreEffectClass) -> u8 {
    match effect {
        CoreEffectClass::Pure => 0,
        CoreEffectClass::Reversible => 1,
        CoreEffectClass::Compensable => 2,
        CoreEffectClass::Irreversible => 3,
    }
}

const fn max_effect(left: CoreEffectClass, right: CoreEffectClass) -> CoreEffectClass {
    if effect_rank(left) >= effect_rank(right) {
        left
    } else {
        right
    }
}

fn manifest_capability_floor_effect(manifest: &PluginManifest) -> CoreEffectClass {
    let mut floor = if manifest.capabilities.is_empty() {
        CoreEffectClass::Pure
    } else {
        CoreEffectClass::Reversible
    };
    for claim in &manifest.capabilities {
        floor = max_effect(floor, capability_floor_effect(&claim.name));
    }
    floor
}

/// Computes the canonical SHA-256 workflow hash over the plugin's canonical
/// manifest metadata and WASM module bytes.
pub fn canonical_workflow_hash(manifest: &PluginManifest, wasm: &[u8]) -> String {
    let metadata = CanonicalManifestMetadata {
        id: &manifest.id,
        version: &manifest.version,
        signer: &manifest.signer,
        capabilities: canonical_capabilities(manifest),
        quota: CanonicalQuota {
            max_memory_bytes: manifest.quota.max_memory_bytes,
            max_fuel: manifest.quota.max_fuel,
            max_output_bytes: manifest.quota.max_output_bytes,
            max_duration_ms: manifest.quota.max_duration_ms.min(MAX_QUERY_DURATION_MS),
            max_concurrent_requests: manifest.quota.max_concurrent_requests,
        },
    };
    let manifest_bytes =
        serde_json::to_vec(&metadata).expect("canonical manifest metadata is serializable");
    let module_digest = Sha256::digest(wasm);

    let mut hasher = Sha256::new();
    hasher.update(WORKFLOW_HASH_DOMAIN);
    hasher.update((manifest_bytes.len() as u64).to_le_bytes());
    hasher.update(&manifest_bytes);
    hasher.update((wasm.len() as u64).to_le_bytes());
    hasher.update(module_digest);
    format!("{SHA256_PREFIX}{}", encode_hex(&hasher.finalize()))
}

/// Computes a deterministic canonical SHA-256 dependency lock hash from the
/// plugin's canonical manifest metadata and WASM module digest.
pub fn canonical_dependency_lock_hash(manifest: &PluginManifest, wasm: &[u8]) -> String {
    let metadata = CanonicalLockMetadata {
        id: &manifest.id,
        version: &manifest.version,
        signer: &manifest.signer,
        capabilities: canonical_capabilities(manifest),
    };
    let manifest_bytes =
        serde_json::to_vec(&metadata).expect("canonical lock metadata is serializable");
    let module_digest = Sha256::digest(wasm);

    let mut hasher = Sha256::new();
    hasher.update(DEPENDENCY_LOCK_HASH_DOMAIN);
    hasher.update((manifest_bytes.len() as u64).to_le_bytes());
    hasher.update(&manifest_bytes);
    hasher.update((wasm.len() as u64).to_le_bytes());
    hasher.update(module_digest);
    format!("{SHA256_PREFIX}{}", encode_hex(&hasher.finalize()))
}

/// Classifies capability names that are inherently privileged/sensitive
/// regardless of a plugin manifest's self-reported `sensitive` flag,
/// delegating directly to the canonical `sparkflow-core-capability` table.
pub(crate) fn is_inherently_sensitive_capability(name: &str) -> bool {
    sparkflow_core_capability::is_inherently_sensitive_capability(name)
}

/// Clamps any query execution deadline to the hard warm-path ceiling (120ms).
pub fn clamp_query_timeout(timeout: Duration) -> Duration {
    timeout.min(QUERY_TIMEOUT)
}

fn canonical_capabilities(manifest: &PluginManifest) -> Vec<CanonicalCapability<'_>> {
    let mut claims = manifest
        .capabilities
        .iter()
        .map(|claim| {
            let parameters = claim
                .parameters
                .iter()
                .map(|(name, spec)| (name.as_str(), spec.as_str()))
                .collect::<BTreeMap<_, _>>();
            CanonicalCapability {
                name: claim.name.as_str(),
                parameters,
                sensitive: claim.sensitive,
            }
        })
        .collect::<Vec<_>>();
    claims.sort_by(|left, right| left.name.cmp(right.name));
    claims
}

pub(super) fn canonical_capability_parameters(
    parameters: &[(String, String)],
) -> serde_json::Value {
    let sorted = parameters
        .iter()
        .map(|(name, spec)| (name.as_str(), spec.as_str()))
        .collect::<BTreeMap<_, _>>();
    let mut map = serde_json::Map::with_capacity(sorted.len());
    for (name, spec) in sorted {
        map.insert(name.to_owned(), serde_json::Value::String(spec.to_owned()));
    }
    serde_json::Value::Object(map)
}

/// Validates and normalizes an expected canonical workflow hash.
///
/// Accepts either `"sha256:<64-hex>"` or raw `"<64-hex>"` (ASCII hex, any case)
/// and returns canonical lowercase `"sha256:<64-hex>"` matching
/// [`canonical_workflow_hash`]. Rejects empty, whitespace-padded, malformed,
/// and sentinel inputs.
pub fn validate_workflow_hash(raw: &str) -> Result<String, String> {
    if raw.is_empty()
        || raw != raw.trim()
        || raw.eq_ignore_ascii_case("local")
        || raw.eq_ignore_ascii_case("none")
        || raw.eq_ignore_ascii_case("unknown")
    {
        return Err("expected_workflow_hash must be a valid sha256 digest".to_owned());
    }
    let hex_part = raw.strip_prefix(SHA256_PREFIX).unwrap_or(raw);
    if hex_part.len() != 64 || !hex_part.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("expected_workflow_hash must use sha256:<64-hex> or <64-hex>".to_owned());
    }
    Ok(format!("{SHA256_PREFIX}{}", hex_part.to_ascii_lowercase()))
}

pub(super) fn validate_dependency_lock_hash(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw != raw.trim() || raw.eq_ignore_ascii_case("local") {
        return Err("dependency_lock_hash must be a valid sha256 digest".to_owned());
    }
    let Some(hex_part) = raw.strip_prefix(SHA256_PREFIX) else {
        return Err("dependency_lock_hash must use the sha256:<64-hex> format".to_owned());
    };
    if hex_part.len() != 64 || !hex_part.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("dependency_lock_hash must contain 64 hex characters".to_owned());
    }
    Ok(format!("{SHA256_PREFIX}{}", hex_part.to_ascii_lowercase()))
}

pub(super) fn validate_policy_version(raw: &str) -> Result<String, String> {
    if raw.is_empty()
        || raw != raw.trim()
        || raw.len() > MAX_POLICY_VERSION_LEN
        || raw.eq_ignore_ascii_case("local")
    {
        return Err("policy_version must be an explicit non-local identifier".to_owned());
    }
    if !raw
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b':'))
    {
        return Err("policy_version contains invalid characters".to_owned());
    }
    Ok(raw.to_owned())
}

pub(super) fn validate_manifest_metadata(manifest: &PluginManifest) -> Result<(), String> {
    validate_manifest(manifest).map_err(|error| error.to_string())?;
    if manifest.signer.trim().is_empty()
        || manifest.signer != manifest.signer.trim()
        || manifest.signer.chars().any(char::is_control)
    {
        return Err("manifest signer must be a non-empty trimmed identifier".to_owned());
    }
    for claim in &manifest.capabilities {
        for (name, spec) in &claim.parameters {
            if spec.trim().is_empty()
                || spec != spec.trim()
                || spec.len() > MAX_PARAMETER_SPEC_LEN
                || spec.chars().any(char::is_control)
            {
                return Err(format!(
                    "capability `{}` parameter `{name}` has malformed metadata",
                    claim.name
                ));
            }
        }
    }
    Ok(())
}

pub(super) fn resolve_resource_scope(
    plugin_id: &str,
    capability_name: &str,
    requested: Option<&str>,
) -> Result<String, String> {
    let resource = match requested {
        Some(raw) => {
            if raw.trim().is_empty() || raw != raw.trim() {
                return Err("resource scope must be non-empty and trimmed".to_owned());
            }
            raw.to_owned()
        }
        None => format!("plugin://{plugin_id}/{capability_name}"),
    };
    ResourceScope::exact([resource.as_str()])
        .map_err(|error| format!("invalid resource scope: {error:?}"))?;
    Ok(resource)
}

pub(super) fn build_trust_binding(
    plugin: &RegisteredPlugin,
    capability_name: &str,
    resource: Option<&str>,
) -> Result<TrustBinding, String> {
    let Some(claim) = plugin
        .manifest
        .capabilities
        .iter()
        .find(|claim| claim.name == capability_name)
    else {
        return Err(format!("capability is not declared: {capability_name}"));
    };
    let resolved_resource = resolve_resource_scope(&plugin.manifest.id, &claim.name, resource)?;
    let scope = ResourceScope::exact([resolved_resource])
        .map_err(|error| format!("invalid resource scope: {error:?}"))?;
    Ok(TrustBinding {
        workflow_hash: plugin.workflow_hash.clone(),
        dependency_lock_hash: plugin.dependency_lock_hash.clone(),
        signer: plugin.manifest.signer.clone(),
        capability: Capability {
            name: claim.name.clone(),
            parameters: canonical_capability_parameters(&claim.parameters),
        },
        scope,
        policy_version: plugin.policy_version.clone(),
    })
}

pub(super) fn dispatch_request(request: HostRequest, state: &Arc<Mutex<HostState>>) -> HostReply {
    let mut state = match state.lock() {
        Ok(state) => state,
        Err(_) => {
            return HostReply::Error {
                message: "state unavailable".to_owned(),
            };
        }
    };
    match request {
        HostRequest::Ping => HostReply::Pong,
        HostRequest::Register {
            plugin_id,
            wasm,
            manifest,
            expected_workflow_hash,
            dependency_lock_hash,
            policy_version,
            declared_effect,
        } => {
            if plugin_id.trim().is_empty() || plugin_id != plugin_id.trim() || wasm.is_empty() {
                return HostReply::Error {
                    message: "plugin_id and wasm are required".to_owned(),
                };
            }
            if manifest.id != plugin_id {
                return HostReply::Error {
                    message: "manifest id does not match plugin_id".to_owned(),
                };
            }
            if let Err(message) = validate_manifest_metadata(&manifest) {
                return HostReply::Error { message };
            }
            let capability_floor = manifest_capability_floor_effect(&manifest);
            if !manifest.capabilities.is_empty()
                && matches!(declared_effect, Some(CoreEffectClass::Pure))
            {
                return HostReply::Error {
                    message: "capability-bearing plugins cannot register pure declared_effect"
                        .to_owned(),
                };
            }
            if let Some(declared) = declared_effect
                && effect_rank(declared) < effect_rank(capability_floor)
            {
                return HostReply::Error {
                    message: format!(
                        "declared_effect `{}` is below capability floor `{}`",
                        effect_class_name(declared),
                        effect_class_name(capability_floor),
                    ),
                };
            }
            let effective_declared_effect = match declared_effect {
                Some(declared) => max_effect(declared, capability_floor),
                None => capability_floor,
            };
            let is_pure_query_allowed = manifest.capabilities.is_empty()
                && matches!(effective_declared_effect, CoreEffectClass::Pure);
            let module_hash = canonical_module_hash(&wasm);
            let workflow_hash = canonical_workflow_hash(&manifest, &wasm);
            if let Some(raw) = expected_workflow_hash {
                let expected = match validate_workflow_hash(&raw) {
                    Ok(validated) => validated,
                    Err(message) => {
                        append_audit(
                            &mut state,
                            "wasm.register.denied",
                            serde_json::json!({
                                "plugin_id": plugin_id,
                                "actual_workflow_hash": workflow_hash,
                                "reason": message,
                            }),
                        );
                        return HostReply::Error { message };
                    }
                };
                if expected != workflow_hash {
                    let message = "workflow_hash mismatch".to_owned();
                    append_audit(
                        &mut state,
                        "wasm.register.denied",
                        serde_json::json!({
                            "plugin_id": plugin_id,
                            "expected_workflow_hash": expected,
                            "actual_workflow_hash": workflow_hash,
                            "reason": message,
                        }),
                    );
                    return HostReply::Error { message };
                }
            }
            let dependency_lock_hash = match dependency_lock_hash {
                Some(raw) => match validate_dependency_lock_hash(&raw) {
                    Ok(validated) => validated,
                    Err(message) => return HostReply::Error { message },
                },
                None => canonical_dependency_lock_hash(&manifest, &wasm),
            };
            let policy_version = match policy_version {
                Some(raw) => match validate_policy_version(&raw) {
                    Ok(validated) => validated,
                    Err(message) => return HostReply::Error { message },
                },
                None => DEFAULT_POLICY_VERSION.to_owned(),
            };
            if state.plugins.len() >= MAX_PLUGINS || state.plugins.contains_key(&plugin_id) {
                return HostReply::Error {
                    message: "plugin registry is full or plugin already exists".to_owned(),
                };
            }
            let signer = manifest.signer.clone();
            let claims = manifest.capabilities.clone();
            let broker_policy_version = policy_version.clone();
            let signature_value = workflow_hash.clone();
            state.plugins.insert(
                plugin_id.clone(),
                RegisteredPlugin {
                    wasm,
                    manifest,
                    module_hash,
                    workflow_hash,
                    dependency_lock_hash,
                    policy_version,
                    declared_effect: effective_declared_effect,
                    is_pure_query_allowed,
                },
            );
            let mut broker = CapabilityBroker::new(
                Signature {
                    signer,
                    algorithm: "sha256-manifest".to_owned(),
                    value: signature_value,
                },
                Policy {
                    version: broker_policy_version,
                    allow_pure: true,
                    allow_reversible: false,
                    sensitive_capabilities: claims
                        .iter()
                        .filter(|claim| {
                            claim.sensitive || is_inherently_sensitive_capability(&claim.name)
                        })
                        .map(|claim| claim.name.clone())
                        .collect(),
                },
            );
            if claims.is_empty() {
                broker.register_capability(Capability {
                    name: "pure.compute".to_owned(),
                    parameters: serde_json::json!({}),
                });
            } else {
                for claim in &claims {
                    broker.register_capability(Capability {
                        name: claim.name.clone(),
                        parameters: canonical_capability_parameters(&claim.parameters),
                    });
                }
            }
            state.brokers.insert(plugin_id, broker);
            HostReply::Registered
        }
        HostRequest::Query {
            plugin_id,
            request,
            timeout_ms,
        } => {
            let Some(plugin) = state.plugins.get(&plugin_id) else {
                return HostReply::Error {
                    message: format!("plugin is not registered: {plugin_id}"),
                };
            };
            if !plugin.manifest.capabilities.is_empty() || !plugin.is_pure_query_allowed {
                let workflow_hash = plugin.workflow_hash.clone();
                let message = format!(
                    "non-pure plugin `{plugin_id}` is denied on Query (only zero-capability pure plugins may run Query)"
                );
                append_audit(
                    &mut state,
                    "wasm.query.denied",
                    serde_json::json!({
                        "plugin_id": plugin_id,
                        "workflow_hash": workflow_hash,
                        "reason": message,
                    }),
                );
                return HostReply::Error { message };
            }
            let wasm = plugin.wasm.clone();
            let manifest = plugin.manifest.clone();
            let pool = state.pool.clone();
            let engine_config = state.engine_config.clone();
            if state
                .latest_query
                .get(&plugin_id)
                .is_some_and(|previous| request.sequence <= *previous)
            {
                return HostReply::Query {
                    sequence: request.sequence,
                    items: Vec::new(),
                    stale: true,
                };
            }
            state
                .latest_query
                .insert(plugin_id.clone(), request.sequence);
            let input = ExecutionInput::query_with_sequence(
                &wasm,
                request.sequence,
                &request.text,
                request.limit,
            );
            let config = match quota_engine_config(&engine_config, &manifest) {
                Ok(config) => config,
                Err(message) => return HostReply::Error { message },
            };
            let effective_timeout = match effective_query_timeout(&config, timeout_ms) {
                Ok(timeout) => timeout,
                Err(message) => return HostReply::Error { message },
            };
            drop(state);
            match pool.execute_request_with_config(
                trust_tier(&manifest),
                config,
                input,
                effective_timeout,
            ) {
                Ok(output) => {
                    let items = if output.query_items.is_empty() {
                        let score = output
                            .values
                            .first()
                            .copied()
                            .map_or(0.0, |value| value as f32);
                        vec![QueryItem {
                            id: format!("{plugin_id}:query"),
                            title: request.text,
                            subtitle: "WASM plugin result".to_owned(),
                            score,
                            effect: PluginEffectClass::Pure,
                        }]
                    } else {
                        output.query_items
                    };
                    HostReply::Query {
                        sequence: request.sequence,
                        items,
                        stale: false,
                    }
                }
                Err(error) => HostReply::Error {
                    message: error.to_string(),
                },
            }
        }
        HostRequest::Invoke {
            plugin_id,
            request,
            grant_id,
            effect,
            sensitive,
            batch,
            cross_boundary_write,
            resource,
            expected_workflow_hash,
            dependency_lock_hash,
            policy_version,
            approved_grants,
        } => {
            let Some(plugin) = state.plugins.get(&plugin_id) else {
                return HostReply::Error {
                    message: format!("plugin is not registered: {plugin_id}"),
                };
            };
            let wasm = plugin.wasm.clone();
            let manifest = plugin.manifest.clone();
            let module_hash = plugin.module_hash.clone();
            let workflow_hash = plugin.workflow_hash.clone();
            let registered_lock_hash = plugin.dependency_lock_hash.clone();
            let registered_policy_version = plugin.policy_version.clone();
            let registered_declared_effect = plugin.declared_effect;
            if let Some(raw) = expected_workflow_hash {
                let expected = match validate_workflow_hash(&raw) {
                    Ok(validated) => validated,
                    Err(message) => {
                        append_audit(
                            &mut state,
                            "wasm.invoke.denied",
                            serde_json::json!({
                                "plugin_id": plugin_id,
                                "capability": request.capability,
                                "actual_workflow_hash": workflow_hash,
                                "workflow_hash": workflow_hash,
                                "reason": message,
                            }),
                        );
                        return HostReply::Error { message };
                    }
                };
                if expected != workflow_hash {
                    let message = "workflow_hash mismatch".to_owned();
                    append_audit(
                        &mut state,
                        "wasm.invoke.denied",
                        serde_json::json!({
                            "plugin_id": plugin_id,
                            "capability": request.capability,
                            "expected_workflow_hash": expected,
                            "actual_workflow_hash": workflow_hash,
                            "workflow_hash": workflow_hash,
                            "reason": message,
                        }),
                    );
                    return HostReply::Error { message };
                }
            }
            let ResolvedCapability {
                capability,
                sensitive: claim_sensitive,
                declared_params,
            } = if matches!(effect, CoreEffectClass::Pure) && !manifest.capabilities.is_empty() {
                return HostReply::Error {
                    message:
                        "pure effect is only accepted for zero-capability pure.compute invocations"
                            .to_owned(),
                };
            } else if manifest.capabilities.is_empty() {
                if request.capability != "pure.compute" {
                    return HostReply::Error {
                        message: format!("capability is not declared: {}", request.capability),
                    };
                }
                ResolvedCapability {
                    capability: Capability {
                        name: "pure.compute".to_owned(),
                        parameters: serde_json::json!({}),
                    },
                    sensitive: false,
                    declared_params: Vec::new(),
                }
            } else {
                match capability_from_request(&manifest, &request) {
                    Ok(value) => value,
                    Err(message) => return HostReply::Error { message },
                }
            };
            let resolved_resource =
                match resolve_resource_scope(&plugin_id, &capability.name, resource.as_deref()) {
                    Ok(value) => value,
                    Err(message) => return HostReply::Error { message },
                };
            let effective_lock_hash = match dependency_lock_hash {
                Some(raw) => match validate_dependency_lock_hash(&raw) {
                    Ok(validated) => {
                        if validated != registered_lock_hash {
                            let message = "dependency_lock_hash mismatch".to_owned();
                            append_audit(
                                &mut state,
                                "wasm.invoke.denied",
                                serde_json::json!({
                                    "plugin_id": plugin_id,
                                    "capability": request.capability,
                                    "workflow_hash": workflow_hash,
                                    "reason": message,
                                }),
                            );
                            return HostReply::Error { message };
                        }
                        validated
                    }
                    Err(message) => return HostReply::Error { message },
                },
                None => registered_lock_hash,
            };
            let effective_policy_version = match policy_version {
                Some(raw) => match validate_policy_version(&raw) {
                    Ok(validated) => {
                        if validated != registered_policy_version {
                            let message = "policy_version mismatch".to_owned();
                            append_invoke_denied(
                                &mut state,
                                &plugin_id,
                                &request.capability,
                                &workflow_hash,
                                &message,
                            );
                            return HostReply::Error { message };
                        }
                        validated
                    }
                    Err(message) => return HostReply::Error { message },
                },
                None => registered_policy_version,
            };
            let capability_floor = capability_floor_effect(&capability.name);
            let manifest_floor = manifest_capability_floor_effect(&manifest);
            let required_floor = max_effect(
                max_effect(capability_floor, manifest_floor),
                registered_declared_effect,
            );
            if effect_rank(effect) < effect_rank(required_floor) {
                let message = if effect_rank(effect) < effect_rank(capability_floor) {
                    format!(
                        "effect `{}` is below capability floor `{}` for `{}`",
                        effect_class_name(effect),
                        effect_class_name(capability_floor),
                        capability.name,
                    )
                } else {
                    format!(
                        "effect `{}` cannot be downgraded below required floor `{}` (registered declared_effect `{}`)",
                        effect_class_name(effect),
                        effect_class_name(required_floor),
                        effect_class_name(registered_declared_effect),
                    )
                };
                append_invoke_denied(
                    &mut state,
                    &plugin_id,
                    &request.capability,
                    &workflow_hash,
                    &message,
                );
                return HostReply::Error { message };
            }
            let effective_sensitive = sensitive
                || claim_sensitive
                || is_inherently_sensitive_capability(&capability.name);
            let authorization = AuthorizationRequest {
                capability,
                resource: resolved_resource,
                effect,
                sensitive: effective_sensitive,
                batch,
                cross_boundary_write,
                workflow_hash: workflow_hash.clone(),
                dependency_lock_hash: effective_lock_hash,
                signer: manifest.signer.clone(),
                policy_version: effective_policy_version,
            };
            let requires_user_approved =
                is_inherently_sensitive_capability(&authorization.capability.name)
                    || !matches!(authorization.effect, CoreEffectClass::Pure)
                    || authorization.sensitive
                    || authorization.batch
                    || authorization.cross_boundary_write;
            let now_ms = unix_now_ms();
            let mut ephemeral_grant_id: Option<String> = None;
            if !approved_grants.is_empty() {
                if approved_grants.len() > MAX_APPROVED_GRANTS_PER_INVOKE {
                    let message = format!(
                        "approved_grants exceeds maximum of {MAX_APPROVED_GRANTS_PER_INVOKE}"
                    );
                    append_invoke_denied(
                        &mut state,
                        &plugin_id,
                        &request.capability,
                        &workflow_hash,
                        &message,
                    );
                    return HostReply::Error { message };
                }
                let Some(session_secret) = state
                    .session_token
                    .as_ref()
                    .map(|secret| secret.as_str().to_owned())
                else {
                    let message = ApprovedGrantError::EmptySessionToken.to_string();
                    append_invoke_denied(
                        &mut state,
                        &plugin_id,
                        &request.capability,
                        &workflow_hash,
                        &message,
                    );
                    return HostReply::Error { message };
                };
                let expected_params_digest = compute_canonical_params_digest(
                    &authorization.capability.name,
                    &authorization.resource,
                    &declared_params,
                    &request.parameters,
                );
                for token in &approved_grants {
                    let required_approval_source = if requires_user_approved
                        || token.approval_source == APPROVAL_SOURCE_USER_APPROVED
                    {
                        APPROVAL_SOURCE_USER_APPROVED
                    } else {
                        APPROVAL_SOURCE_STATIC_ALLOWED
                    };
                    let verification_context = ExpectedGrantContext {
                        workflow_id: &manifest.id,
                        module_hash: &module_hash,
                        workflow_hash: &workflow_hash,
                        dependency_lock_hash: &authorization.dependency_lock_hash,
                        policy_version: &authorization.policy_version,
                        signer: &authorization.signer,
                        capability: &authorization.capability.name,
                        expected_params_digest: &expected_params_digest,
                        resource_scope: &authorization.resource,
                        effect: effect_class_name(authorization.effect),
                        sensitive: authorization.sensitive,
                        batch: authorization.batch,
                        cross_boundary_write: authorization.cross_boundary_write,
                        approval_source: required_approval_source,
                        now_unix_ms: now_ms,
                    };
                    if let Err(error) =
                        verify_approved_grant_token(&session_secret, token, &verification_context)
                    {
                        let message = error.to_string();
                        append_invoke_denied(
                            &mut state,
                            &plugin_id,
                            &request.capability,
                            &workflow_hash,
                            &message,
                        );
                        return HostReply::Error { message };
                    }
                }
                let selected_token = match grant_id.as_deref() {
                    Some(requested_id) => match approved_grants
                        .iter()
                        .find(|token| token.grant_id == requested_id)
                    {
                        Some(token) => token,
                        None => {
                            let message = ApprovedGrantError::GrantIdMismatch.to_string();
                            append_invoke_denied(
                                &mut state,
                                &plugin_id,
                                &request.capability,
                                &workflow_hash,
                                &message,
                            );
                            return HostReply::Error { message };
                        }
                    },
                    None => &approved_grants[0],
                };
                let nonces = approved_grants
                    .iter()
                    .map(|token| (token.nonce.clone(), token.expires_at_ms))
                    .collect::<Vec<_>>();
                if let Err(error) = state
                    .grant_replay_cache
                    .check_and_record_batch(&nonces, now_ms)
                {
                    let message = error.to_string();
                    append_invoke_denied(
                        &mut state,
                        &plugin_id,
                        &request.capability,
                        &workflow_hash,
                        &message,
                    );
                    return HostReply::Error { message };
                }
                let temp_id = format!(
                    "approved:{}:{}",
                    selected_token.grant_id,
                    selected_token.nonce.to_ascii_lowercase()
                );
                let Some(broker) = state.brokers.get_mut(&plugin_id) else {
                    return HostReply::Error {
                        message: "plugin capability broker is unavailable".to_owned(),
                    };
                };
                if let Err(error) = broker.grant_allow_once_for(temp_id.clone(), &authorization) {
                    let message = format!("failed to install approved grant: {error}");
                    append_invoke_denied(
                        &mut state,
                        &plugin_id,
                        &request.capability,
                        &workflow_hash,
                        &message,
                    );
                    return HostReply::Error { message };
                }
                ephemeral_grant_id = Some(temp_id);
            }
            let effective_grant_id = ephemeral_grant_id
                .as_deref()
                .or(grant_id.as_deref())
                .unwrap_or("");
            let Some(broker) = state.brokers.get_mut(&plugin_id) else {
                return HostReply::Error {
                    message: "plugin capability broker is unavailable".to_owned(),
                };
            };
            let decision = broker.authorize(effective_grant_id, &authorization, now_ms);
            if let Some(ref temp_id) = ephemeral_grant_id {
                let _ = broker.revoke_grant(temp_id);
            }
            if !matches!(decision, AuthorizationDecision::Allowed) {
                let message = format!("{decision:?}");
                append_invoke_denied(
                    &mut state,
                    &plugin_id,
                    &request.capability,
                    &workflow_hash,
                    &message,
                );
                return HostReply::Error { message };
            }
            append_audit(
                &mut state,
                "wasm.invoke",
                serde_json::json!({
                    "plugin_id": plugin_id,
                    "capability": request.capability,
                    "workflow_hash": workflow_hash,
                }),
            );
            let pool = state.pool.clone();
            let engine_config = state.engine_config.clone();
            let config = match quota_engine_config(&engine_config, &manifest) {
                Ok(config) => config,
                Err(message) => return HostReply::Error { message },
            };
            let effective_timeout = clamp_query_timeout(config.max_duration);
            let input = ExecutionInput::invoke(&wasm, &request);
            drop(state);
            match pool.execute_request_with_config(
                trust_tier(&manifest),
                config,
                input,
                effective_timeout,
            ) {
                Ok(output) => {
                    let events = if output.events.is_empty() {
                        let rendered = if output.output.is_empty() {
                            output
                                .values
                                .first()
                                .map_or_else(String::new, |value| value.to_string())
                        } else {
                            String::from_utf8_lossy(&output.output).into_owned()
                        };
                        vec![
                            ExecutionEvent::Started(request.request_id.clone()),
                            ExecutionEvent::Output(rendered),
                            ExecutionEvent::Completed(true),
                        ]
                    } else {
                        output.events
                    };
                    HostReply::Invoke { events }
                }
                Err(error) => HostReply::Error {
                    message: error.to_string(),
                },
            }
        }
    }
}

pub(super) fn quota_engine_config(
    base: &EngineConfig,
    manifest: &PluginManifest,
) -> Result<EngineConfig, String> {
    let quota = &manifest.quota;
    if quota.max_memory_bytes == 0
        || quota.max_fuel == 0
        || quota.max_output_bytes == 0
        || quota.max_duration_ms == 0
        || base.max_duration.is_zero()
    {
        return Err("manifest quota values must be non-zero".to_owned());
    }
    let mut config = base.clone();
    config.max_memory_bytes = usize::try_from(quota.max_memory_bytes.min(MAX_MEMORY_BYTES))
        .map_err(|_| "memory quota cannot be represented".to_owned())?;
    config.max_fuel = quota.max_fuel.min(MAX_FUEL);
    config.max_output_bytes = usize::try_from(quota.max_output_bytes.min(MAX_OUTPUT_BYTES))
        .map_err(|_| "output quota cannot be represented".to_owned())?;
    let clamped_manifest_duration =
        Duration::from_millis(u64::from(quota.max_duration_ms.min(MAX_QUERY_DURATION_MS)));
    config.max_duration = clamp_query_timeout(clamped_manifest_duration.min(base.max_duration));
    Ok(config)
}

pub(super) fn effective_query_timeout(
    config: &EngineConfig,
    requested_timeout_ms: Option<u32>,
) -> Result<Duration, String> {
    let ceiling = clamp_query_timeout(config.max_duration);
    if ceiling.is_zero() {
        return Err("query timeout must be non-zero".to_owned());
    }
    match requested_timeout_ms {
        None => Ok(ceiling),
        Some(0) => Err("query timeout must be non-zero".to_owned()),
        Some(ms) => Ok(clamp_query_timeout(Duration::from_millis(u64::from(
            ms.min(MAX_QUERY_DURATION_MS),
        )))
        .min(ceiling)),
    }
}

fn trust_tier(manifest: &PluginManifest) -> TrustTier {
    if manifest
        .capabilities
        .iter()
        .any(|claim| claim.sensitive || is_inherently_sensitive_capability(&claim.name))
    {
        TrustTier::Elevated
    } else {
        TrustTier::Standard
    }
}

struct ResolvedCapability {
    capability: Capability,
    sensitive: bool,
    declared_params: Vec<(String, String)>,
}

fn capability_from_request(
    manifest: &PluginManifest,
    request: &ExecutionRequest,
) -> Result<ResolvedCapability, String> {
    let Some(claim) = manifest
        .capabilities
        .iter()
        .find(|claim| claim.name == request.capability)
    else {
        return Err(format!(
            "capability is not declared: {}",
            request.capability
        ));
    };
    let mut seen = HashSet::new();
    if request.parameters.len() != claim.parameters.len() {
        return Err(format!(
            "invalid parameters for capability {}",
            request.capability
        ));
    }
    for (name, _) in &request.parameters {
        if !seen.insert(name) || !claim.parameters.iter().any(|(allowed, _)| allowed == name) {
            return Err(format!(
                "invalid parameters for capability {}",
                request.capability
            ));
        }
    }
    Ok(ResolvedCapability {
        capability: Capability {
            name: claim.name.clone(),
            parameters: canonical_capability_parameters(&claim.parameters),
        },
        sensitive: claim.sensitive || is_inherently_sensitive_capability(&claim.name),
        declared_params: claim.parameters.clone(),
    })
}

fn append_invoke_denied(
    state: &mut HostState,
    plugin_id: &str,
    capability: &str,
    workflow_hash: &str,
    reason: &str,
) {
    append_audit(
        state,
        "wasm.invoke.denied",
        serde_json::json!({
            "plugin_id": plugin_id,
            "capability": capability,
            "workflow_hash": workflow_hash,
            "reason": reason,
        }),
    );
}

fn append_audit(state: &mut HostState, event: &str, payload: serde_json::Value) {
    if state.audit_entries < MAX_AUDIT_ENTRIES {
        let _ = state.audit.append_value(event, payload);
        state.audit_entries = state.audit_entries.saturating_add(1);
    }
}
