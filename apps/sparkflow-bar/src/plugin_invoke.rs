//! Workflow IR preservation, cryptographic package trust metadata (`dependency.lock`
//! verification), and real warm-path plugin invocation engine (`#![forbid(unsafe_code)]`).

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{Value, json};
use sparkflow_core_kernel::{
    ExecutionEffect, WorkflowTrustMetadata, capability_floor_effect,
    is_inherently_sensitive_capability,
};
use sparkflow_core_protocol::decode_bounded_json;

use crate::plugins::plugin_exec::{
    WfCap, WfRes, WorkflowToml, invoke_script_plugin, invoke_wasm_plugin,
};
use crate::plugins::plugin_integrity::plugin_interpreter::{
    InterpreterFileIdentity, ResolvedInterpreter, extract_script_manifest_interpreter,
    extract_workflow_interpreter, resolve_controlled_interpreter, sanitize_script_filename,
};
use crate::plugins::plugin_integrity::{
    FrozenFileDigest, FrozenWasmPackage, MAX_SCRIPT_FILE_BYTES, MAX_WASM_MODULE_BYTES,
    PackageIntegrity, PreVerifiedExecution, build_wasm_wire_manifest_and_hash, push_lock_integrity,
    relative_package_path, resolve_dependency_lock, sha256_hex, tracked_manifest,
    verify_plugin_for_execution,
};
use crate::plugins::{
    InstalledPlugin, MAX_ALFRED_ARG_ARRAY_LEN, MAX_ALFRED_VARIABLE_VALUE_BYTES,
    MAX_ALFRED_VARIABLES, MAX_MANIFEST_BYTES, MAX_SCRIPT_TIMEOUT_MS, PluginArg, PluginError,
    PluginKind, WarmPluginBridge, non_empty, parse_alfred_batch, read_bounded,
};

pub(crate) const MAX_INVOKE_TIMEOUT_MS: u64 = MAX_SCRIPT_TIMEOUT_MS;
const BUILTIN_SIGNER: &str = "sparkflow.builtin";
const DEFAULT_PLUGIN_POLICY: &str = "sparkflow.plugin.policy.v1";
const DEFAULT_WASM_POLICY: &str = "sparkflow.wasm-host.policy.v1";
const INSTALL_RECEIPT_FILE: &str = "sparkflow-receipt.json";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkflowCapabilityIr {
    pub name: String,
    pub parameters: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkflowResourceIr {
    pub kind: String,
    pub resource: String,
    pub operation: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkflowNodeIr {
    pub id: String,
    pub node_type: String,
    pub label: Option<String>,
    pub effect: Option<String>,
    pub capabilities: Vec<WorkflowCapabilityIr>,
    pub resources: Vec<WorkflowResourceIr>,
    pub parameters: BTreeMap<String, Value>,
    pub has_exec_config: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkflowEdgeIr {
    pub from: String,
    pub to: String,
    pub label: Option<String>,
    pub condition: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkflowIrMeta {
    pub schema_version: u32,
    pub entrypoints: Vec<String>,
    pub nodes: Vec<WorkflowNodeIr>,
    pub edges: Vec<WorkflowEdgeIr>,
    pub capabilities: Vec<WorkflowCapabilityIr>,
    pub resources: Vec<WorkflowResourceIr>,
    pub signer: Option<String>,
    pub policy_version: Option<String>,
    pub dependencies_lock_hash: Option<String>,
    pub raw_workflow_toml: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageTrustInfo {
    pub signer: String,
    pub verified_signature: bool,
    pub policy_version: String,
    pub workflow_spec_bytes: Vec<u8>,
    pub dependency_lock_metadata: Value,
    pub dependency_lock_sha256: String,
    pub wasm_workflow_hash: Option<String>,
    pub resolved_interpreter_path: Option<PathBuf>,
    pub resolved_interpreter_sha256: Option<String>,
    pub resolved_interpreter_identity: Option<InterpreterFileIdentity>,
    pub integrity: PackageIntegrity,
    pub capabilities: Vec<String>,
    pub resources: Vec<String>,
    pub effect: ExecutionEffect,
    pub sensitive: bool,
    pub batch: bool,
    pub cross_boundary_write: bool,
}

#[derive(Debug, Clone, Default)]
pub struct PluginInvokeRequest {
    pub query: String,
    pub arg: String,
    pub args: Vec<String>,
    pub variables: BTreeMap<String, String>,
    pub modifier: Option<String>,
    pub copy_text: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PluginInvokeResult {
    pub executed: bool,
    pub used_wasm_host: bool,
    pub output_text: String,
    pub copy_text: Option<String>,
    pub events: Vec<String>,
    pub message: String,
}

impl InstalledPlugin {
    /// Builds canonical `WorkflowTrustMetadata` for `SparkflowKernel::authorize_external_workflow`.
    pub fn trust_metadata(&self) -> Result<WorkflowTrustMetadata, PluginError> {
        let signer = self.trust.signer.trim();
        if signer.is_empty() || signer == BUILTIN_SIGNER {
            return Err(PluginError::InvalidManifest(
                "invalid external plugin signer".into(),
            ));
        }
        let policy = self.trust.policy_version.trim();
        if policy.is_empty() || policy.eq_ignore_ascii_case("local") {
            return Err(PluginError::InvalidManifest(
                "invalid external plugin policy_version".into(),
            ));
        }
        if self.trust.workflow_spec_bytes.is_empty() {
            return Err(PluginError::InvalidManifest(
                "missing workflow_spec_bytes in plugin trust metadata".into(),
            ));
        }
        if !matches!(&self.trust.dependency_lock_metadata, Value::Object(m) if !m.is_empty()) {
            return Err(PluginError::InvalidManifest(
                "dependency_lock_metadata must be a non-empty JSON object".into(),
            ));
        }
        let is_script = matches!(
            self.kind,
            PluginKind::ScriptFilter { .. }
                | PluginKind::Workflow {
                    script: Some(_),
                    ..
                }
        );
        if is_script
            && (self.trust.resolved_interpreter_path.is_none()
                || self.trust.resolved_interpreter_sha256.is_none()
                || self.trust.resolved_interpreter_identity.is_none()
                || self.trust.integrity.frozen_script_bytes.is_none())
        {
            return Err(PluginError::InvalidManifest(
                "script plugin missing controlled interpreter or frozen script trust binding"
                    .into(),
            ));
        }
        Ok(WorkflowTrustMetadata::external(
            signer.to_owned(),
            policy.to_owned(),
            self.trust.workflow_spec_bytes.clone(),
            self.trust.dependency_lock_metadata.clone(),
        )
        .with_sensitive(self.trust.sensitive)
        .with_batch(self.trust.batch)
        .with_cross_boundary_write(self.trust.cross_boundary_write)
        .with_capabilities(self.trust.capabilities.clone())
        .with_verified_signature(self.trust.verified_signature))
    }

    /// Returns the plugin's highest declared effect class, canonical resource scope,
    /// and canonical authorization parameters.
    #[must_use]
    pub fn primary_effect_and_resource(&self) -> (ExecutionEffect, String, Value) {
        let resource = self
            .trust
            .resources
            .iter()
            .find(|r| is_valid_resource_scope(r))
            .cloned()
            .unwrap_or_else(|| match &self.kind {
                PluginKind::Wasm { .. } => {
                    let cap = self
                        .trust
                        .capabilities
                        .first()
                        .map(String::as_str)
                        .unwrap_or("pure.compute");
                    format!("plugin://{}/{cap}", self.id)
                }
                PluginKind::Workflow { .. } | PluginKind::ScriptFilter { .. } => {
                    format!("plugin://{}/execute", self.id)
                }
            });
        let kind_label = match &self.kind {
            PluginKind::Workflow { .. } => "workflow",
            PluginKind::ScriptFilter { .. } => "script_filter",
            PluginKind::Wasm { .. } => "wasm",
        };
        let mut params = json!({
            "plugin_id": self.id,
            "kind": kind_label,
            "capabilities": self.trust.capabilities,
            "dependency_lock_sha256": self.trust.dependency_lock_sha256,
        });
        if let Some(ref wasm_hash) = self.trust.wasm_workflow_hash
            && let Some(obj) = params.as_object_mut()
        {
            obj.insert("wasm_workflow_hash".into(), json!(wasm_hash));
        }
        if let Some(obj) = params.as_object_mut() {
            if let Some(ref interp_path) = self.trust.resolved_interpreter_path {
                obj.insert(
                    "resolved_interpreter_path".into(),
                    json!(interp_path.to_string_lossy()),
                );
            }
            if let Some(ref interp_sha) = self.trust.resolved_interpreter_sha256 {
                obj.insert("resolved_interpreter_sha256".into(), json!(interp_sha));
            }
        }
        (self.trust.effect, resource, params)
    }
}

impl WarmPluginBridge {
    #[cfg(test)]
    pub(crate) fn reset_test_verify_call_count() {
        crate::plugins::plugin_integrity::reset_test_verify_call_count();
    }

    #[cfg(test)]
    pub(crate) fn test_verify_call_count() -> usize {
        crate::plugins::plugin_integrity::test_verify_call_count()
    }

    /// Verifies plugin package files and controlled interpreter ONCE within `deadline`,
    /// returning a [`PreVerifiedExecution`] token for immediate execution without rescanning.
    pub(crate) fn verify_plugin_for_execution(
        &self,
        plugin: &InstalledPlugin,
        deadline: Instant,
    ) -> Result<PreVerifiedExecution, PluginError> {
        if self.core.is_shutting_down() {
            return Err(PluginError::Execution(
                "plugin bridge is shutting down".into(),
            ));
        }
        verify_plugin_for_execution(plugin, deadline)
    }

    /// Executes a plugin using an already-verified [`PreVerifiedExecution`] token and its
    /// remaining entry `deadline` (ZERO duplicate disk or SHA-256 scans).
    pub(crate) fn invoke_plugin_with_verified(
        &self,
        plugin: &InstalledPlugin,
        req: &PluginInvokeRequest,
        grant_id: Option<&str>,
        verified: PreVerifiedExecution,
    ) -> Result<PluginInvokeResult, PluginError> {
        if self.core.is_shutting_down() {
            return Err(PluginError::Execution(
                "plugin bridge is shutting down".into(),
            ));
        }
        if !verified.matches_plugin(&plugin.id) {
            return Err(PluginError::Execution(
                "pre-verified execution token plugin_id mismatch".into(),
            ));
        }
        if req.args.len() > MAX_ALFRED_ARG_ARRAY_LEN
            || req.args.iter().any(|a| a.contains('\0'))
            || req.query.contains('\0')
            || req.arg.contains('\0')
            || req.modifier.as_deref().is_some_and(|m| m.contains('\0'))
            || grant_id.is_some_and(|g| g.contains('\0'))
        {
            return Err(PluginError::Execution(
                "invalid invoke arguments or control bytes".into(),
            ));
        }
        let (deadline, budget_ms) = (verified.deadline(), verified.budget_ms());
        if Instant::now() >= deadline {
            return Err(PluginError::TimedOut {
                timeout_ms: budget_ms,
            });
        }
        match &plugin.kind {
            PluginKind::Wasm { .. } => {
                invoke_wasm_plugin(&self.core, plugin, req, grant_id, verified)
            }
            PluginKind::ScriptFilter { .. }
            | PluginKind::Workflow {
                script: Some(_), ..
            } => {
                let Some(drainer) = self.stdout_tx.as_ref() else {
                    return Err(PluginError::Execution("stdout drainer unavailable".into()));
                };
                let bytes =
                    invoke_script_plugin(&self.core, plugin, req, grant_id, verified, drainer)?;
                if Instant::now() >= deadline {
                    return Err(PluginError::TimedOut {
                        timeout_ms: budget_ms,
                    });
                }
                let parsed = parse_script_invoke_output(plugin, req, &bytes);
                if Instant::now() >= deadline {
                    return Err(PluginError::TimedOut {
                        timeout_ms: budget_ms,
                    });
                }
                Ok(parsed)
            }
            PluginKind::Workflow { script: None, .. } => Err(PluginError::Execution(format!(
                "workflow `{}` has no runnable script entrypoint",
                plugin.id
            ))),
        }
    }

    /// Invokes a discovered plugin (isolated WASM host or isolated script/workflow child)
    /// within a strictly bounded deadline.
    pub fn invoke_plugin(
        &self,
        plugin: &InstalledPlugin,
        req: &PluginInvokeRequest,
        grant_id: Option<&str>,
        timeout: Duration,
    ) -> Result<PluginInvokeResult, PluginError> {
        let clamped = timeout.clamp(
            Duration::from_millis(1),
            Duration::from_millis(MAX_INVOKE_TIMEOUT_MS),
        );
        let deadline = Instant::now() + clamped;
        if self.core.is_shutting_down() {
            return Err(PluginError::Execution(
                "plugin bridge is shutting down".into(),
            ));
        }
        if req.args.len() > MAX_ALFRED_ARG_ARRAY_LEN
            || req.args.iter().any(|a| a.contains('\0'))
            || req.query.contains('\0')
            || req.arg.contains('\0')
            || req.modifier.as_deref().is_some_and(|m| m.contains('\0'))
            || grant_id.is_some_and(|g| g.contains('\0'))
        {
            return Err(PluginError::Execution(
                "invalid invoke arguments or control bytes".into(),
            ));
        }
        let verified = self.verify_plugin_for_execution(plugin, deadline)?;
        self.invoke_plugin_with_verified(plugin, req, grant_id, verified)
    }
}

pub(crate) fn sanitize_invoke_variables(
    raw: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, PluginError> {
    if raw.len() > MAX_ALFRED_VARIABLES {
        return Err(PluginError::Execution(format!(
            "too many invoke variables (max {MAX_ALFRED_VARIABLES})"
        )));
    }
    let mut out = BTreeMap::new();
    for (k, v) in raw {
        let key = k.trim();
        if key.is_empty()
            || key.len() > 64
            || key.contains('\0')
            || v.len() > MAX_ALFRED_VARIABLE_VALUE_BYTES
            || v.contains('\0')
        {
            return Err(PluginError::Execution(format!(
                "invalid invoke variable `{key}`"
            )));
        }
        out.insert(key.to_owned(), v.clone());
    }
    Ok(out)
}

pub(crate) fn var_env_name(key: &str) -> Option<String> {
    let mut suffix = String::with_capacity(key.len().min(64));
    for ch in key.chars().take(64) {
        if ch.is_ascii_alphanumeric() {
            suffix.push(ch.to_ascii_uppercase());
        } else {
            suffix.push('_');
        }
    }
    let trimmed = suffix.trim_matches('_');
    (!trimmed.is_empty()).then(|| format!("SPARKFLOW_VAR_{trimmed}"))
}

fn parse_script_invoke_output(
    plugin: &InstalledPlugin,
    req: &PluginInvokeRequest,
    bytes: &[u8],
) -> PluginInvokeResult {
    if let Ok(batch) = parse_alfred_batch(&plugin.id, bytes)
        && !batch.items.is_empty()
    {
        let selected = if !req.arg.trim().is_empty() {
            batch
                .items
                .iter()
                .find(|it| {
                    it.meta.arg.as_ref().is_some_and(|a| a.joined() == req.arg)
                        || it.search_item.title == req.arg
                })
                .unwrap_or(&batch.items[0])
        } else {
            &batch.items[0]
        };
        let item_arg = selected
            .meta
            .arg
            .as_ref()
            .map(PluginArg::joined)
            .filter(|s| !s.trim().is_empty());
        let item_copy = selected
            .meta
            .text
            .as_ref()
            .and_then(|t| t.copy.clone())
            .filter(|s| !s.trim().is_empty());
        let title = selected.search_item.title.clone();
        let output_text = item_arg
            .clone()
            .or_else(|| item_copy.clone())
            .unwrap_or_else(|| title.clone());
        let copy_text = non_empty(req.copy_text.as_deref())
            .map(str::to_owned)
            .or(item_copy)
            .or(item_arg)
            .or_else(|| non_empty(Some(&req.arg)).map(str::to_owned))
            .or_else(|| non_empty(Some(&output_text)).map(str::to_owned));
        let events = batch
            .items
            .iter()
            .map(|it| it.search_item.title.clone())
            .collect();
        let message = if output_text.is_empty() {
            format!("已执行 {}", plugin.name)
        } else {
            output_text.clone()
        };
        return PluginInvokeResult {
            executed: true,
            used_wasm_host: false,
            output_text,
            copy_text,
            events,
            message,
        };
    }

    let output_text = String::from_utf8_lossy(bytes).trim().to_owned();
    let copy_text = non_empty(req.copy_text.as_deref())
        .map(str::to_owned)
        .or_else(|| non_empty(Some(&output_text)).map(str::to_owned))
        .or_else(|| non_empty(Some(&req.arg)).map(str::to_owned));
    let events = if output_text.is_empty() {
        Vec::new()
    } else {
        vec![output_text.clone()]
    };
    let message = if output_text.is_empty() {
        format!("已执行 {}", plugin.name)
    } else {
        output_text.clone()
    };
    PluginInvokeResult {
        executed: true,
        used_wasm_host: false,
        output_text,
        copy_text,
        events,
        message,
    }
}

pub(crate) fn build_workflow_ir(
    wf: &WorkflowToml,
    raw_workflow_toml: Vec<u8>,
) -> Result<WorkflowIrMeta, PluginError> {
    let mut capabilities = Vec::new();
    for cap in &wf.capabilities {
        capabilities.push(convert_cap(cap));
    }
    let mut resources = wf.resources.iter().map(convert_res).collect::<Vec<_>>();
    let mut nodes = Vec::with_capacity(wf.nodes.len());
    for node in &wf.nodes {
        if let Some(raw_effect) = non_empty(node.effect.as_deref()) {
            let _ = parse_effect_str(raw_effect)?;
        }
        let node_caps = node
            .capabilities
            .iter()
            .map(convert_cap)
            .collect::<Vec<_>>();
        let node_res = node.resources.iter().map(convert_res).collect::<Vec<_>>();
        resources.extend(node_res.iter().cloned());
        let mut params = BTreeMap::new();
        for (k, v) in &node.parameters {
            let jv = serde_json::to_value(v)
                .map_err(|e| PluginError::InvalidManifest(format!("node param `{k}`: {e}")))?;
            params.insert(k.clone(), jv);
        }
        let has_exec_config = node.config.as_ref().is_some_and(|cfg| {
            non_empty(cfg.script.as_deref()).is_some()
                || non_empty(cfg.command.as_deref()).is_some()
        });
        nodes.push(WorkflowNodeIr {
            id: node.id.clone(),
            node_type: node.node_type.clone(),
            label: node.label.clone(),
            effect: node.effect.clone(),
            capabilities: node_caps,
            resources: node_res,
            parameters: params,
            has_exec_config,
        });
    }
    let edges = wf
        .edges
        .iter()
        .map(|e| WorkflowEdgeIr {
            from: e.from.clone(),
            to: e.to.clone(),
            label: e.label.clone(),
            condition: e.condition.clone(),
        })
        .collect();
    Ok(WorkflowIrMeta {
        schema_version: wf.schema_version.unwrap_or(1),
        entrypoints: wf.entrypoints.clone(),
        nodes,
        edges,
        capabilities,
        resources,
        signer: non_empty(wf.signer.as_deref()).map(str::to_owned),
        policy_version: non_empty(wf.policy_version.as_deref()).map(str::to_owned),
        dependencies_lock_hash: non_empty(wf.dependency_lock_hash.as_deref()).map(str::to_owned),
        raw_workflow_toml,
    })
}

#[allow(clippy::too_many_arguments)]
fn finish_trust(
    signer: String,
    verified_signature: bool,
    policy_version: String,
    workflow_spec_bytes: Vec<u8>,
    lock_hex: String,
    lock_format: String,
    wasm_workflow_hash: Option<String>,
    resolved_interp: Option<ResolvedInterpreter>,
    integrity: PackageIntegrity,
    plugin_id: &str,
    capabilities: Vec<String>,
    resources: Vec<String>,
    mut effect: ExecutionEffect,
    sensitive_claim: bool,
) -> PackageTrustInfo {
    for cap in &capabilities {
        effect = max_effect(effect, capability_floor_execution_effect(cap));
    }
    let (sensitive, batch, cross_boundary_write) =
        classify_risk_flags(&capabilities, &resources, sensitive_claim);
    let (resolved_interpreter_path, resolved_interpreter_sha256, resolved_interpreter_identity) =
        match resolved_interp {
            Some(r) => (Some(r.canonical_path), Some(r.sha256), Some(r.identity)),
            None => (None, None, None),
        };
    PackageTrustInfo {
        signer,
        verified_signature,
        policy_version,
        workflow_spec_bytes,
        dependency_lock_metadata: json!({
            "dependency_lock_sha256": lock_hex,
            "format": lock_format,
            "package": plugin_id,
        }),
        dependency_lock_sha256: format!("sha256:{lock_hex}"),
        wasm_workflow_hash,
        resolved_interpreter_path,
        resolved_interpreter_sha256,
        resolved_interpreter_identity,
        integrity,
        capabilities,
        resources,
        effect,
        sensitive,
        batch,
        cross_boundary_write,
    }
}

pub(crate) fn build_workflow_trust(
    dir: &Path,
    plugin_id: &str,
    ir: &WorkflowIrMeta,
    script_path: Option<&Path>,
    has_exec: bool,
) -> Result<PackageTrustInfo, PluginError> {
    validate_declared_signer(ir.signer.as_deref())?;
    let policy_version =
        validate_policy_version(ir.policy_version.as_deref(), DEFAULT_PLUGIN_POLICY)?;
    let mut tracked = vec![tracked_manifest("workflow.toml", &ir.raw_workflow_toml)];
    let mut absent = Vec::new();
    let (signer, verified_signature) =
        resolve_package_signer(dir, plugin_id, &mut tracked, &mut absent)?;
    let mut frozen_script_bytes = None;
    let mut script_filename = None;
    let mut resolved_interp = None;
    let workflow_spec_bytes = if let Some(sp) = script_path {
        let rel_script = relative_package_path(dir, sp)?;
        let script_bytes = read_bounded(dir, &rel_script, MAX_SCRIPT_FILE_BYTES)?;
        let script_sha256 = sha256_hex(&script_bytes);
        let fname = sanitize_script_filename(sp)?;
        resolved_interp = extract_workflow_interpreter(&ir.raw_workflow_toml)
            .and_then(|ip| resolve_controlled_interpreter(&ip).ok());
        tracked.push(FrozenFileDigest {
            rel_path: rel_script,
            sha256_hex: script_sha256.clone(),
            max_bytes: MAX_SCRIPT_FILE_BYTES,
            normalize_lf: false,
        });
        frozen_script_bytes = Some(Arc::from(script_bytes));
        script_filename = Some(fname);
        serde_json::to_vec(&json!({
            "kind": "workflow",
            "id": plugin_id,
            "workflow_toml_sha256": sha256_hex(&ir.raw_workflow_toml),
            "script_sha256": script_sha256,
            "resolved_interpreter_path": resolved_interp
                .as_ref()
                .map(|r| r.canonical_path.to_string_lossy().into_owned()),
            "resolved_interpreter_sha256": resolved_interp.as_ref().map(|r| r.sha256.as_str()),
        }))
        .map_err(|e| PluginError::InvalidManifest(e.to_string()))?
    } else {
        ir.raw_workflow_toml.clone()
    };
    let (lock_hex, lock_format, lock_on_disk) = resolve_dependency_lock(
        dir,
        plugin_id,
        ir.dependencies_lock_hash.as_deref(),
        &workflow_spec_bytes,
    )?;
    push_lock_integrity(&mut tracked, &mut absent, lock_on_disk.as_deref());
    let integrity = PackageIntegrity {
        tracked_files: tracked,
        absent_optional_files: absent,
        wasm_package: None,
        frozen_script_bytes,
        script_filename,
    };
    let capabilities = collect_workflow_capabilities(ir);
    let effect = workflow_max_effect(ir, has_exec)?;
    Ok(finish_trust(
        signer,
        verified_signature,
        policy_version,
        workflow_spec_bytes,
        lock_hex,
        lock_format,
        None,
        resolved_interp,
        integrity,
        plugin_id,
        capabilities,
        collect_workflow_resources(ir),
        effect,
        false,
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_wasm_trust(
    dir: &Path,
    plugin_id: &str,
    manifest_signer: Option<&str>,
    manifest_caps: &[(String, bool)],
    manifest_bytes: &[u8],
    wasm_path: &Path,
    wf_ir: Option<&WorkflowIrMeta>,
    has_top_level_exec: bool,
) -> Result<PackageTrustInfo, PluginError> {
    let signer_raw = non_empty(manifest_signer).or_else(|| wf_ir.and_then(|w| w.signer.as_deref()));
    validate_declared_signer(signer_raw)?;
    let policy_version = validate_policy_version(
        wf_ir.and_then(|w| w.policy_version.as_deref()),
        DEFAULT_WASM_POLICY,
    )?;
    let rel_wasm = relative_package_path(dir, wasm_path)?;
    let wasm_bytes = read_bounded(dir, &rel_wasm, MAX_WASM_MODULE_BYTES)?;
    let mut tracked = vec![tracked_manifest("manifest.json", manifest_bytes)];
    let mut absent = Vec::new();
    let (signer, verified_signature) =
        resolve_package_signer(dir, plugin_id, &mut tracked, &mut absent)?;
    let (_, wasm_workflow_hash, _) =
        build_wasm_wire_manifest_and_hash(plugin_id, &signer, manifest_bytes, &wasm_bytes)?;
    let wasm_sha256 = sha256_hex(&wasm_bytes);
    let spec_bytes = serde_json::to_vec(&json!({
        "kind": "wasm",
        "id": plugin_id,
        "manifest_sha256": sha256_hex(manifest_bytes),
        "wasm_sha256": &wasm_sha256,
        "wasm_workflow_hash": &wasm_workflow_hash,
        "workflow_sha256": wf_ir.map(|w| sha256_hex(&w.raw_workflow_toml)),
    }))
    .map_err(|e| PluginError::InvalidManifest(e.to_string()))?;
    let (lock_hex, lock_format, lock_on_disk) = resolve_dependency_lock(
        dir,
        plugin_id,
        wf_ir.and_then(|w| w.dependencies_lock_hash.as_deref()),
        &spec_bytes,
    )?;
    tracked.push(FrozenFileDigest {
        rel_path: rel_wasm,
        sha256_hex: wasm_sha256,
        max_bytes: MAX_WASM_MODULE_BYTES,
        normalize_lf: false,
    });
    if let Some(ir) = wf_ir {
        tracked.push(tracked_manifest("workflow.toml", &ir.raw_workflow_toml));
    } else {
        absent.push("workflow.toml".into());
    }
    push_lock_integrity(&mut tracked, &mut absent, lock_on_disk.as_deref());
    let integrity = PackageIntegrity {
        tracked_files: tracked,
        absent_optional_files: absent,
        wasm_package: Some(FrozenWasmPackage {
            wasm_bytes: Arc::from(wasm_bytes),
            manifest_bytes: Arc::from(manifest_bytes.to_vec()),
            workflow_hash: wasm_workflow_hash.clone(),
        }),
        frozen_script_bytes: None,
        script_filename: None,
    };
    let (mut capabilities, mut seen, mut any_sensitive) = (Vec::new(), HashSet::new(), false);
    for (name, sens) in manifest_caps {
        any_sensitive |= *sens;
        if seen.insert(name.clone()) {
            capabilities.push(name.clone());
        }
    }
    if let Some(ir) = wf_ir {
        for cap in collect_workflow_capabilities(ir) {
            if seen.insert(cap.clone()) {
                capabilities.push(cap);
            }
        }
    }
    let wf_effect = match wf_ir {
        Some(ir) => workflow_max_effect(ir, has_top_level_exec)?,
        None if has_top_level_exec => ExecutionEffect::Reversible,
        None => ExecutionEffect::Pure,
    };
    let effect = if capabilities.is_empty() && !has_top_level_exec {
        wf_effect
    } else {
        max_effect(wf_effect, ExecutionEffect::Reversible)
    };
    Ok(finish_trust(
        signer,
        verified_signature,
        policy_version,
        spec_bytes,
        lock_hex,
        lock_format,
        Some(wasm_workflow_hash),
        None,
        integrity,
        plugin_id,
        capabilities,
        wf_ir.map(collect_workflow_resources).unwrap_or_default(),
        effect,
        any_sensitive,
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_script_trust(
    dir: &Path,
    manifest_file_name: &str,
    plugin_id: &str,
    manifest_signer: Option<&str>,
    declared_lock_hash: Option<&str>,
    manifest_caps: &[String],
    declared_effect: Option<&str>,
    manifest_bytes: &[u8],
    script_path: &Path,
) -> Result<PackageTrustInfo, PluginError> {
    validate_declared_signer(manifest_signer)?;
    let rel_script = relative_package_path(dir, script_path)?;
    let script_bytes = read_bounded(dir, &rel_script, MAX_SCRIPT_FILE_BYTES)?;
    let script_sha256 = sha256_hex(&script_bytes);
    let fname = sanitize_script_filename(script_path)?;
    let resolved_interp = extract_script_manifest_interpreter(manifest_bytes)
        .and_then(|ip| resolve_controlled_interpreter(&ip).ok());
    let spec_bytes = serde_json::to_vec(&json!({
        "kind": "script_filter",
        "id": plugin_id,
        "manifest_sha256": sha256_hex(manifest_bytes),
        "script_sha256": &script_sha256,
        "resolved_interpreter_path": resolved_interp
            .as_ref()
            .map(|r| r.canonical_path.to_string_lossy().into_owned()),
        "resolved_interpreter_sha256": resolved_interp.as_ref().map(|r| r.sha256.as_str()),
    }))
    .map_err(|e| PluginError::InvalidManifest(e.to_string()))?;
    let (lock_hex, lock_format, lock_on_disk) =
        resolve_dependency_lock(dir, plugin_id, declared_lock_hash, &spec_bytes)?;
    let mut tracked = vec![
        tracked_manifest(manifest_file_name, manifest_bytes),
        FrozenFileDigest {
            rel_path: rel_script,
            sha256_hex: script_sha256,
            max_bytes: MAX_SCRIPT_FILE_BYTES,
            normalize_lf: false,
        },
    ];
    let mut absent = Vec::new();
    let (signer, verified_signature) =
        resolve_package_signer(dir, plugin_id, &mut tracked, &mut absent)?;
    push_lock_integrity(&mut tracked, &mut absent, lock_on_disk.as_deref());
    let integrity = PackageIntegrity {
        tracked_files: tracked,
        absent_optional_files: absent,
        wasm_package: None,
        frozen_script_bytes: Some(Arc::from(script_bytes)),
        script_filename: Some(fname),
    };
    let (mut capabilities, mut seen) = (Vec::new(), HashSet::new());
    for cap in manifest_caps {
        let trimmed = cap.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_owned()) {
            capabilities.push(trimmed.to_owned());
        }
    }
    let parsed_effect = match non_empty(declared_effect) {
        Some(raw) => Some(parse_effect_str(raw)?),
        None => None,
    };
    let effect = match parsed_effect {
        Some(eff) if !capabilities.is_empty() => max_effect(eff, ExecutionEffect::Reversible),
        Some(eff) => eff,
        None if capabilities.is_empty() => ExecutionEffect::Pure,
        None => ExecutionEffect::Reversible,
    };
    Ok(finish_trust(
        signer,
        verified_signature,
        DEFAULT_PLUGIN_POLICY.to_owned(),
        spec_bytes,
        lock_hex,
        lock_format,
        None,
        resolved_interp,
        integrity,
        plugin_id,
        capabilities,
        Vec::new(),
        effect,
        false,
    ))
}

/// Returns `true` iff `plugin` is a read-only pure `ScriptFilter` eligible to
/// spawn during search queries (`P0-1`).
pub(crate) fn is_pure_query_eligible(plugin: &InstalledPlugin) -> bool {
    matches!(plugin.kind, PluginKind::ScriptFilter { .. })
        && plugin.trust.effect == ExecutionEffect::Pure
        && !plugin.trust.sensitive
        && !plugin.trust.batch
        && !plugin.trust.cross_boundary_write
}

/// Returns `true` iff invoking `plugin` requires an explicit Core-issued grant (`P0-1`).
pub(crate) fn requires_core_grant(plugin: &InstalledPlugin) -> bool {
    plugin.trust.effect != ExecutionEffect::Pure
        || plugin.trust.sensitive
        || plugin.trust.batch
        || plugin.trust.cross_boundary_write
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallReceiptRaw {
    schema_version: u32,
    plugin_id: String,
    signer: String,
    package_sha256: String,
    algorithm: String,
    key_id: String,
    signature_hex: String,
}

fn validate_declared_signer(raw: Option<&str>) -> Result<(), PluginError> {
    if let Some(signer) = non_empty(raw)
        && (signer == BUILTIN_SIGNER
            || signer.strip_prefix("unverified:") == Some(BUILTIN_SIGNER)
            || signer.chars().any(char::is_control)
            || signer.len() > 256)
    {
        return Err(PluginError::InvalidManifest(format!(
            "disallowed external signer `{signer}`"
        )));
    }
    Ok(())
}

/// Resolves verified vs unverified-local package identity (`P1-19`).
/// Never trusts raw unverified `manifest.signer` claims as publisher identity:
/// without a cryptographically verified `sparkflow-receipt.json` signed by a
/// trusted key, plugins receive `verified_signature = false` and explicit
/// `unverified-local:<plugin_id>` identity.
fn resolve_package_signer(
    dir: &Path,
    plugin_id: &str,
    tracked: &mut Vec<FrozenFileDigest>,
    absent: &mut Vec<String>,
) -> Result<(String, bool), PluginError> {
    let unverified = format!("unverified-local:{plugin_id}");
    let receipt_path = dir.join(INSTALL_RECEIPT_FILE);
    match fs::symlink_metadata(&receipt_path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            absent.push(INSTALL_RECEIPT_FILE.into());
            Ok((unverified, false))
        }
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            Err(PluginError::UnsafePath(INSTALL_RECEIPT_FILE.into()))
        }
        Ok(_) => {
            let bytes = read_bounded(dir, INSTALL_RECEIPT_FILE, MAX_MANIFEST_BYTES)?;
            let receipt: InstallReceiptRaw = decode_bounded_json(&bytes, MAX_MANIFEST_BYTES)
                .map_err(|e| {
                    PluginError::InvalidManifest(format!("invalid install receipt: {e}"))
                })?;
            if receipt.schema_version != 1
                || receipt.plugin_id != plugin_id
                || receipt.signer.trim().is_empty()
                || receipt.signer.trim() == BUILTIN_SIGNER
                || receipt.package_sha256.trim().is_empty()
                || receipt.algorithm != "ed25519"
                || receipt.key_id.trim().is_empty()
                || receipt.signature_hex.len() != 128
                || !receipt.signature_hex.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(PluginError::InvalidManifest(
                    "malformed or mismatched sparkflow-receipt.json".into(),
                ));
            }
            tracked.push(tracked_manifest(INSTALL_RECEIPT_FILE, &bytes));
            // Fail closed: no trusted external store public keys are embedded in-binary,
            // so an unverified receipt can never assert a verified publisher identity.
            Ok((unverified, false))
        }
        Err(err) => Err(PluginError::Io(err)),
    }
}

fn capability_floor_execution_effect_fallback(floor: impl serde::Serialize) -> ExecutionEffect {
    match serde_json::to_value(floor)
        .ok()
        .as_ref()
        .and_then(serde_json::Value::as_str)
    {
        Some("pure") => ExecutionEffect::Pure,
        Some("reversible") => ExecutionEffect::Reversible,
        Some("compensable") => ExecutionEffect::Compensable,
        _ => ExecutionEffect::Irreversible,
    }
}

pub(crate) fn capability_floor_execution_effect(cap: &str) -> ExecutionEffect {
    let floor = capability_floor_effect(cap);
    if floor == capability_floor_effect("") {
        ExecutionEffect::Pure
    } else if floor == capability_floor_effect("fs.delete") {
        ExecutionEffect::Irreversible
    } else if floor == capability_floor_effect("fs.write") {
        ExecutionEffect::Reversible
    } else {
        capability_floor_execution_effect_fallback(floor)
    }
}

fn validate_policy_version(raw: Option<&str>, default_policy: &str) -> Result<String, PluginError> {
    let policy = non_empty(raw).unwrap_or(default_policy);
    if policy.eq_ignore_ascii_case("local")
        || policy.len() > 128
        || !policy
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
    {
        return Err(PluginError::InvalidManifest(format!(
            "invalid policy_version `{policy}`"
        )));
    }
    Ok(policy.to_owned())
}

fn convert_cap(cap: &WfCap) -> WorkflowCapabilityIr {
    match cap {
        WfCap::Name(name) => WorkflowCapabilityIr {
            name: name.trim().to_owned(),
            parameters: BTreeMap::new(),
        },
        WfCap::Obj(obj) => WorkflowCapabilityIr {
            name: obj.name.trim().to_owned(),
            parameters: obj.parameters.clone(),
        },
    }
}

fn convert_res(res: &WfRes) -> WorkflowResourceIr {
    WorkflowResourceIr {
        kind: res.kind.trim().to_owned(),
        resource: res.resource.trim().to_owned(),
        operation: non_empty(res.operation.as_deref()).map(str::to_owned),
    }
}

fn collect_workflow_capabilities(ir: &WorkflowIrMeta) -> Vec<String> {
    let (mut out, mut seen) = (Vec::new(), HashSet::new());
    let caps = ir
        .capabilities
        .iter()
        .chain(ir.nodes.iter().flat_map(|n| &n.capabilities));
    for cap in caps {
        if !cap.name.is_empty() && seen.insert(cap.name.clone()) {
            out.push(cap.name.clone());
        }
    }
    out
}

fn collect_workflow_resources(ir: &WorkflowIrMeta) -> Vec<String> {
    let (mut out, mut seen) = (Vec::new(), HashSet::new());
    for res in &ir.resources {
        if !res.resource.is_empty() && seen.insert(res.resource.clone()) {
            out.push(res.resource.clone());
        }
    }
    out
}

fn parse_effect_str(raw: &str) -> Result<ExecutionEffect, PluginError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "pure" => Ok(ExecutionEffect::Pure),
        "reversible" => Ok(ExecutionEffect::Reversible),
        "compensable" => Ok(ExecutionEffect::Compensable),
        "irreversible" => Ok(ExecutionEffect::Irreversible),
        other => Err(PluginError::InvalidManifest(format!(
            "unknown workflow effect `{other}`"
        ))),
    }
}
fn effect_rank(e: ExecutionEffect) -> u8 {
    match e {
        ExecutionEffect::Pure => 0,
        ExecutionEffect::Reversible => 1,
        ExecutionEffect::Compensable => 2,
        ExecutionEffect::Irreversible => 3,
    }
}
fn max_effect(a: ExecutionEffect, b: ExecutionEffect) -> ExecutionEffect {
    if effect_rank(b) > effect_rank(a) {
        b
    } else {
        a
    }
}

fn workflow_node_effective_effect(node: &WorkflowNodeIr) -> Result<ExecutionEffect, PluginError> {
    let declared = match non_empty(node.effect.as_deref()) {
        Some(raw) => Some(parse_effect_str(raw)?),
        None => None,
    };
    let has_exec_or_caps = node.has_exec_config || !node.capabilities.is_empty();
    let kind_floor = match node.node_type.trim().to_ascii_lowercase().as_str() {
        "delete" | "file_delete" | "http" | "publish" | "payment" | "external_network"
        | "network" | "exfiltrate" => ExecutionEffect::Irreversible,
        "compensation" => ExecutionEffect::Compensable,
        "action" | "command" | "script" | "shell" | "approval" | "write_file" => {
            ExecutionEffect::Reversible
        }
        "wasm" => {
            if declared == Some(ExecutionEffect::Pure) && !has_exec_or_caps {
                ExecutionEffect::Pure
            } else {
                ExecutionEffect::Reversible
            }
        }
        "input" | "start" | "end" | "transform" | "output" | "condition" | "merge" => {
            if has_exec_or_caps {
                ExecutionEffect::Reversible
            } else {
                ExecutionEffect::Pure
            }
        }
        _ => ExecutionEffect::Reversible,
    };
    Ok(declared.map_or(kind_floor, |eff| max_effect(eff, kind_floor)))
}

fn workflow_max_effect(
    ir: &WorkflowIrMeta,
    has_top_level_exec: bool,
) -> Result<ExecutionEffect, PluginError> {
    let mut effect = if has_top_level_exec || !collect_workflow_capabilities(ir).is_empty() {
        ExecutionEffect::Reversible
    } else {
        ExecutionEffect::Pure
    };
    for node in &ir.nodes {
        effect = max_effect(effect, workflow_node_effective_effect(node)?);
    }
    Ok(effect)
}

fn classify_risk_flags(
    capabilities: &[String],
    resources: &[String],
    sensitive_claim: bool,
) -> (bool, bool, bool) {
    let mut sensitive = sensitive_claim
        || capabilities
            .iter()
            .any(|c| is_inherently_sensitive_capability(c));
    let (mut batch, mut cross_boundary) = (false, false);
    const SENS_KW: &[&str] = &["secret", "credential", "password"];
    const CROSS_KW: &[&str] = &[
        "network.write",
        "net.http",
        "net.socket",
        "http.post",
        "http.put",
        "http.delete",
        "fs.write",
        "fs.delete",
        "exfiltrat",
        "publish",
    ];
    for item in capabilities.iter().chain(resources.iter()) {
        let lower = item.to_ascii_lowercase();
        sensitive |= SENS_KW.iter().any(|k| lower.contains(k));
        batch |= lower.contains("batch");
        cross_boundary |= CROSS_KW.iter().any(|k| lower.contains(k));
    }
    (sensitive, batch, cross_boundary)
}

fn is_valid_resource_scope(raw: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty()
        && trimmed == raw
        && !trimmed.contains('\0')
        && !trimmed.contains("..")
        && !trimmed.contains(['*', '?', '['])
}

pub(crate) fn effect_to_wire_str(effect: ExecutionEffect) -> &'static str {
    match effect {
        ExecutionEffect::Pure => "pure",
        ExecutionEffect::Reversible => "reversible",
        ExecutionEffect::Compensable => "compensable",
        ExecutionEffect::Irreversible => "irreversible",
    }
}

#[cfg(test)]
#[path = "plugin_invoke_tests.rs"]
mod tests;
