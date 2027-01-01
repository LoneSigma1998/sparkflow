use super::{
    CapabilityBroker, HostReply, HostRequest, HostState, MAX_AUDIT_ENTRIES, MAX_PLUGINS,
    QUERY_TIMEOUT, RegisteredPlugin,
};
use crate::helpers::unix_now_ms;
use sparkflow_core_capability::{
    AuthorizationDecision, AuthorizationRequest, Capability, EffectClass as CoreEffectClass,
    Policy, Signature,
};
use sparkflow_plugin_sdk::{
    EffectClass as PluginEffectClass, ExecutionEvent, ExecutionRequest, MAX_DURATION_MS, MAX_FUEL,
    MAX_MEMORY_BYTES, MAX_OUTPUT_BYTES, PluginManifest, QueryItem, validate_manifest,
};
use sparkflow_wasm_runtime::{EngineConfig, ExecutionInput, TrustTier};
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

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
        } => {
            if plugin_id.trim().is_empty() || wasm.is_empty() {
                return HostReply::Error {
                    message: "plugin_id and wasm are required".to_owned(),
                };
            }
            if manifest.id != plugin_id {
                return HostReply::Error {
                    message: "manifest id does not match plugin_id".to_owned(),
                };
            }
            if let Err(error) = validate_manifest(&manifest) {
                return HostReply::Error {
                    message: error.to_string(),
                };
            }
            if state.plugins.len() >= MAX_PLUGINS || state.plugins.contains_key(&plugin_id) {
                return HostReply::Error {
                    message: "plugin registry is full or plugin already exists".to_owned(),
                };
            }
            let signer = manifest.signer.clone();
            let claims = manifest.capabilities.clone();
            state
                .plugins
                .insert(plugin_id.clone(), RegisteredPlugin { wasm, manifest });
            let mut broker = CapabilityBroker::new(
                Signature {
                    signer,
                    algorithm: "manifest".to_owned(),
                    value: String::new(),
                },
                Policy {
                    version: "1".to_owned(),
                    allow_pure: true,
                    allow_reversible: true,
                    sensitive_capabilities: Vec::new(),
                },
            );
            for claim in &claims {
                broker.register_capability(Capability {
                    name: claim.name.clone(),
                    parameters: serde_json::json!(
                        claim
                            .parameters
                            .iter()
                            .map(|(name, _)| name)
                            .collect::<Vec<_>>()
                    ),
                });
            }
            state.brokers.insert(plugin_id, broker);
            HostReply::Registered
        }
        HostRequest::Query { plugin_id, request } => {
            let Some(plugin) = state.plugins.get(&plugin_id) else {
                return HostReply::Error {
                    message: format!("plugin is not registered: {plugin_id}"),
                };
            };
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
            drop(state);
            match pool.execute_request_with_config(
                trust_tier(&manifest),
                config,
                input,
                QUERY_TIMEOUT,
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
        } => {
            let Some(plugin) = state.plugins.get(&plugin_id) else {
                return HostReply::Error {
                    message: format!("plugin is not registered: {plugin_id}"),
                };
            };
            let wasm = plugin.wasm.clone();
            let manifest = plugin.manifest.clone();
            if matches!(effect, CoreEffectClass::Pure) {
                return HostReply::Error {
                    message: "pure effect is not accepted over the host wire".to_owned(),
                };
            }
            let (capability, claim_sensitive) = match capability_from_request(&manifest, &request) {
                Ok(value) => value,
                Err(message) => return HostReply::Error { message },
            };
            let authorization = AuthorizationRequest {
                capability,
                resource: format!("plugin:{plugin_id}"),
                effect,
                sensitive: sensitive || claim_sensitive,
                batch,
                cross_boundary_write,
                workflow_hash: plugin_id.clone(),
                dependency_lock_hash: "local".to_owned(),
                signer: manifest.signer.clone(),
                policy_version: "1".to_owned(),
            };
            let Some(broker) = state.brokers.get_mut(&plugin_id) else {
                return HostReply::Error {
                    message: "plugin capability broker is unavailable".to_owned(),
                };
            };
            let decision = broker.authorize(
                grant_id.as_deref().unwrap_or(""),
                &authorization,
                unix_now_ms(),
            );
            if !matches!(decision, AuthorizationDecision::Allowed) {
                let message = format!("{decision:?}");
                append_audit(
                    &mut state,
                    "wasm.invoke.denied",
                    serde_json::json!({"plugin_id": plugin_id, "capability": request.capability, "reason": message}),
                );
                return HostReply::Error { message };
            }
            append_audit(
                &mut state,
                "wasm.invoke",
                serde_json::json!({"plugin_id": plugin_id, "capability": request.capability}),
            );
            let pool = state.pool.clone();
            let engine_config = state.engine_config.clone();
            let config = match quota_engine_config(&engine_config, &manifest) {
                Ok(config) => config,
                Err(message) => return HostReply::Error { message },
            };
            let input = ExecutionInput::invoke(&wasm, &request);
            drop(state);
            match pool.execute_request_with_config(
                trust_tier(&manifest),
                config,
                input,
                QUERY_TIMEOUT,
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

fn quota_engine_config(
    base: &EngineConfig,
    manifest: &PluginManifest,
) -> Result<EngineConfig, String> {
    let quota = &manifest.quota;
    if quota.max_memory_bytes == 0
        || quota.max_fuel == 0
        || quota.max_output_bytes == 0
        || quota.max_duration_ms == 0
    {
        return Err("manifest quota values must be non-zero".to_owned());
    }
    let mut config = base.clone();
    config.max_memory_bytes = usize::try_from(quota.max_memory_bytes.min(MAX_MEMORY_BYTES))
        .map_err(|_| "memory quota cannot be represented".to_owned())?;
    config.max_fuel = quota.max_fuel.min(MAX_FUEL);
    config.max_output_bytes = usize::try_from(quota.max_output_bytes.min(MAX_OUTPUT_BYTES))
        .map_err(|_| "output quota cannot be represented".to_owned())?;
    config.max_duration =
        Duration::from_millis(u64::from(quota.max_duration_ms.min(MAX_DURATION_MS)));
    Ok(config)
}

fn trust_tier(manifest: &PluginManifest) -> TrustTier {
    if manifest.capabilities.iter().any(|claim| claim.sensitive) {
        TrustTier::Elevated
    } else {
        TrustTier::Standard
    }
}

fn capability_from_request(
    manifest: &PluginManifest,
    request: &ExecutionRequest,
) -> Result<(Capability, bool), String> {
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
    let names = claim
        .parameters
        .iter()
        .map(|(name, _)| name.clone())
        .collect::<Vec<_>>();
    Ok((
        Capability {
            name: claim.name.clone(),
            parameters: serde_json::json!(names),
        },
        claim.sensitive,
    ))
}

fn append_audit(state: &mut HostState, event: &str, payload: serde_json::Value) {
    if state.audit_entries < MAX_AUDIT_ENTRIES {
        let _ = state.audit.append_value(event, payload);
        state.audit_entries = state.audit_entries.saturating_add(1);
    }
}
