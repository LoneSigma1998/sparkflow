//! Workflow IR preservation, cryptographic package trust metadata (`dependency.lock`
//! verification), and real warm-path plugin invocation engine (`#![forbid(unsafe_code)]`).

use std::collections::{BTreeMap, HashSet};
#[cfg(test)]
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sparkflow_core_kernel::{ExecutionEffect, WorkflowTrustMetadata};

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
    MAX_ALFRED_VARIABLES, MAX_SCRIPT_TIMEOUT_MS, PluginArg, PluginError, PluginKind,
    WarmPluginBridge, non_empty, parse_alfred_batch, read_bounded,
};

pub(crate) const MAX_INVOKE_TIMEOUT_MS: u64 = MAX_SCRIPT_TIMEOUT_MS;
const BUILTIN_SIGNER: &str = "sparkflow.builtin";
const DEFAULT_WORKFLOW_SIGNER: &str = "sparkflow.local.workflow";
const DEFAULT_WASM_SIGNER: &str = "sparkflow.local.wasm";
const DEFAULT_SCRIPT_SIGNER: &str = "sparkflow.local.script";
const DEFAULT_PLUGIN_POLICY: &str = "sparkflow.plugin.policy.v1";
const DEFAULT_WASM_POLICY: &str = "sparkflow.wasm-host.policy.v1";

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
        .with_cross_boundary_write(self.trust.cross_boundary_write))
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
        if Instant::now() >= verified.deadline() {
            return Err(PluginError::TimedOut {
                timeout_ms: verified.budget_ms(),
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
                Ok(parse_script_invoke_output(plugin, req, &bytes))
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
        nodes.push(WorkflowNodeIr {
            id: node.id.clone(),
            node_type: node.node_type.clone(),
            label: node.label.clone(),
            effect: node.effect.clone(),
            capabilities: node_caps,
            resources: node_res,
            parameters: params,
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
    effect: ExecutionEffect,
    sensitive_claim: bool,
) -> PackageTrustInfo {
    let (sensitive, batch, cross_boundary_write) =
        classify_risk_flags(&capabilities, &resources, sensitive_claim);
    let (resolved_interpreter_path, resolved_interpreter_sha256, resolved_interpreter_identity) =
        match resolved_interp {
            Some(r) => (Some(r.canonical_path), Some(r.sha256), Some(r.identity)),
            None => (None, None, None),
        };
    PackageTrustInfo {
        signer,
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
    let signer = validate_external_signer(ir.signer.as_deref(), DEFAULT_WORKFLOW_SIGNER)?;
    let policy_version =
        validate_policy_version(ir.policy_version.as_deref(), DEFAULT_PLUGIN_POLICY)?;
    let mut tracked = vec![tracked_manifest("workflow.toml", &ir.raw_workflow_toml)];
    let mut absent = Vec::new();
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
    let effect = workflow_max_effect(ir, has_exec)?;
    Ok(finish_trust(
        signer,
        policy_version,
        workflow_spec_bytes,
        lock_hex,
        lock_format,
        None,
        resolved_interp,
        integrity,
        plugin_id,
        collect_workflow_capabilities(ir),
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
) -> Result<PackageTrustInfo, PluginError> {
    let signer_raw = non_empty(manifest_signer).or_else(|| wf_ir.and_then(|w| w.signer.as_deref()));
    let signer = validate_external_signer(signer_raw, DEFAULT_WASM_SIGNER)?;
    let policy_version = validate_policy_version(
        wf_ir.and_then(|w| w.policy_version.as_deref()),
        DEFAULT_WASM_POLICY,
    )?;
    let rel_wasm = relative_package_path(dir, wasm_path)?;
    let wasm_bytes = read_bounded(dir, &rel_wasm, MAX_WASM_MODULE_BYTES)?;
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
    let mut tracked = vec![
        tracked_manifest("manifest.json", manifest_bytes),
        FrozenFileDigest {
            rel_path: rel_wasm,
            sha256_hex: wasm_sha256,
            max_bytes: MAX_WASM_MODULE_BYTES,
            normalize_lf: false,
        },
    ];
    let mut absent = Vec::new();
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
        Some(ir) => workflow_max_effect(ir, false)?,
        None => ExecutionEffect::Pure,
    };
    let effect = if manifest_caps.is_empty() {
        wf_effect
    } else {
        max_effect(wf_effect, ExecutionEffect::Reversible)
    };
    Ok(finish_trust(
        signer,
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
    manifest_bytes: &[u8],
    script_path: &Path,
) -> Result<PackageTrustInfo, PluginError> {
    let signer = validate_external_signer(manifest_signer, DEFAULT_SCRIPT_SIGNER)?;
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
    Ok(finish_trust(
        signer,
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
        ExecutionEffect::Reversible,
        false,
    ))
}

fn validate_external_signer(
    raw: Option<&str>,
    default_signer: &str,
) -> Result<String, PluginError> {
    let signer = non_empty(raw).unwrap_or(default_signer);
    if signer == BUILTIN_SIGNER || signer.chars().any(char::is_control) || signer.len() > 256 {
        return Err(PluginError::InvalidManifest(format!(
            "disallowed external signer `{signer}`"
        )));
    }
    Ok(signer.to_owned())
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
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for cap in &ir.capabilities {
        if !cap.name.is_empty() && seen.insert(cap.name.clone()) {
            out.push(cap.name.clone());
        }
    }
    for node in &ir.nodes {
        for cap in &node.capabilities {
            if !cap.name.is_empty() && seen.insert(cap.name.clone()) {
                out.push(cap.name.clone());
            }
        }
    }
    out
}

fn collect_workflow_resources(ir: &WorkflowIrMeta) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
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

fn effect_rank(effect: ExecutionEffect) -> u8 {
    match effect {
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

fn workflow_max_effect(
    ir: &WorkflowIrMeta,
    default_reversible: bool,
) -> Result<ExecutionEffect, PluginError> {
    let mut found = None;
    for node in &ir.nodes {
        if let Some(raw) = non_empty(node.effect.as_deref()) {
            let eff = parse_effect_str(raw)?;
            found = Some(found.map_or(eff, |prev| max_effect(prev, eff)));
        }
    }
    Ok(found.unwrap_or(if default_reversible {
        ExecutionEffect::Reversible
    } else {
        ExecutionEffect::Pure
    }))
}

fn classify_risk_flags(
    capabilities: &[String],
    resources: &[String],
    sensitive_claim: bool,
) -> (bool, bool, bool) {
    let mut sensitive = sensitive_claim;
    let mut batch = false;
    let mut cross_boundary = false;
    for item in capabilities.iter().chain(resources.iter()) {
        let lower = item.to_ascii_lowercase();
        if lower.contains("secret")
            || lower.contains("keychain")
            || lower.contains("credential")
            || lower.contains("password")
        {
            sensitive = true;
        }
        if lower.contains("batch") {
            batch = true;
        }
        if lower.contains("network.write")
            || lower.contains("http.post")
            || lower.contains("http.put")
            || lower.contains("http.delete")
            || lower.contains("fs.write")
            || lower.contains("exfiltrat")
            || lower.contains("publish")
        {
            cross_boundary = true;
        }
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
mod tests {
    use super::*;
    use crate::plugins::PluginRegistry;
    use sparkflow_core_kernel::{ExternalAuthorization, KernelConfig, SparkflowKernel};

    #[test]
    fn starter_plugins_preserve_full_workflow_ir_and_verify_dependency_locks() {
        let ex = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/plugins");
        let reg = PluginRegistry::scan_with_wasm_host(&ex, None);
        assert_eq!(reg.len(), 5, "warnings: {:?}", reg.warnings());

        let uuid = reg
            .plugins()
            .iter()
            .find(|p| p.id == "starter.uuid-generator")
            .expect("uuid");
        let ir = uuid.workflow_ir.as_ref().expect("workflow ir preserved");
        assert_eq!(ir.schema_version, 1);
        assert_eq!(ir.entrypoints, vec!["input"]);
        assert_eq!(ir.nodes.len(), 3);
        assert_eq!(ir.edges.len(), 2);
        assert_eq!(ir.signer.as_deref(), Some("sparkflow.starter"));
        assert_eq!(ir.policy_version.as_deref(), Some("v1"));
        assert!(!ir.raw_workflow_toml.is_empty());
        assert_eq!(
            uuid.trust.dependency_lock_sha256,
            "sha256:4f57a00037437780f43248057bd1f588be25e1da05d325e6f34c2eb88e4f0ab2"
        );
        assert_eq!(uuid.trust.effect, ExecutionEffect::Reversible);
        assert!(
            uuid.trust
                .capabilities
                .contains(&"clipboard.write".to_owned())
        );
        assert!(
            uuid.trust
                .resources
                .contains(&"clipboard://default".to_owned())
        );

        let wasm = reg
            .plugins()
            .iter()
            .find(|p| p.id == "starter.wasm-unit-converter")
            .expect("wasm");
        assert_eq!(
            wasm.trust.dependency_lock_sha256,
            "sha256:e07ba5f257339dbf5b14532eee9540b139184b87cdead7b9a674110bea90d01e"
        );
        assert_eq!(wasm.trust.effect, ExecutionEffect::Pure);
        assert_eq!(wasm.trust.signer, "sparkflow.starter");
        assert_eq!(wasm.trust.policy_version, "v1");
        assert!(
            wasm.trust
                .wasm_workflow_hash
                .as_deref()
                .is_some_and(|h| h.starts_with("sha256:") && h.len() == 71)
        );

        let data_dir = tempfile::tempdir().expect("kernel dir");
        let kernel = SparkflowKernel::open(KernelConfig::new(data_dir.path())).expect("kernel");
        for (seq, plugin) in [uuid, wasm].into_iter().enumerate() {
            let trust = plugin.trust_metadata().expect("trust metadata");
            let (effect, resource, params) = plugin.primary_effect_and_resource();
            let auth = kernel
                .authorize_external_workflow(
                    (seq + 1) as u64,
                    &format!("plugin:{}", plugin.id),
                    &trust,
                    effect,
                    &resource,
                    params,
                )
                .expect("kernel authorizes external starter plugin");
            assert!(matches!(auth, ExternalAuthorization::Authorized { .. }));
        }
    }

    #[test]
    fn tampered_dependency_lock_is_rejected_fail_closed_at_scan_time() {
        let tmp = tempfile::tempdir().expect("tmp");
        let wf_dir = tmp.path().join("tampered-wf");
        fs::create_dir_all(&wf_dir).expect("mkdir");
        fs::write(wf_dir.join("run.sh"), "#!/bin/sh\necho ok\n").expect("script");
        fs::write(
            wf_dir.join("dependency.lock"),
            "format = \"sparkflow-dependency-lock-v1\"\npackage = \"tampered\"\ndependencies = [\"evil\"]\n",
        )
        .expect("lock");
        fs::write(
            wf_dir.join("workflow.toml"),
            "schema_version = 1\nid = \"tampered.wf\"\nname = \"Tampered\"\nkeyword = \"tw\"\nsigner = \"tester\"\ndependencies_lock_hash = \"4f57a00037437780f43248057bd1f588be25e1da05d325e6f34c2eb88e4f0ab2\"\nscript = \"run.sh\"\ninterpreter = \"/bin/sh\"\n",
        )
        .expect("wf");

        let wasm_dir = tmp.path().join("tampered-wasm");
        fs::create_dir_all(&wasm_dir).expect("mkdir");
        fs::write(wasm_dir.join("plugin.wasm"), b"\0asm\x01\0\0\0").expect("wasm");
        fs::write(
            wasm_dir.join("manifest.json"),
            r#"{"id":"tampered.wasm","name":"TW","keyword":"twm","wasm":"plugin.wasm","signer":"tester"}"#,
        )
        .expect("manifest");
        fs::write(
            wasm_dir.join("workflow.toml"),
            "schema_version = 1\nid = \"tampered.wasm\"\nname = \"TW\"\nkeyword = \"twm\"\nsigner = \"tester\"\ndependencies_lock_hash = \"e07ba5f257339dbf5b14532eee9540b139184b87cdead7b9a674110bea90d01e\"\n",
        )
        .expect("wf");
        fs::write(wasm_dir.join("dependency.lock"), "tampered bytes\n").expect("lock");

        let builtin_spoof = tmp.path().join("spoof-builtin");
        fs::create_dir_all(&builtin_spoof).expect("mkdir");
        fs::write(builtin_spoof.join("run.sh"), "#!/bin/sh\necho ok\n").expect("script");
        fs::write(
            builtin_spoof.join("plugin.json"),
            r#"{"id":"spoof.builtin","name":"Spoof","keyword":"sb","script":"run.sh","interpreter":"/bin/sh","signer":"sparkflow.builtin"}"#,
        )
        .expect("manifest");

        let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
        assert!(
            reg.is_empty(),
            "all tampered/spoofed plugins must be rejected: {:?}",
            reg.plugins()
        );
        assert_eq!(reg.warnings().len(), 3, "warnings: {:?}", reg.warnings());
        assert!(
            reg.warnings()
                .iter()
                .any(|w| w.contains("SHA-256 mismatch"))
        );
        assert!(
            reg.warnings()
                .iter()
                .any(|w| w.contains("disallowed external signer"))
        );
    }

    #[test]
    fn declared_dependencies_lock_hash_without_lock_file_fails_closed() {
        let tmp = tempfile::tempdir().expect("tmp");
        let wf_dir = tmp.path().join("missing-lock-wf");
        fs::create_dir_all(&wf_dir).expect("mkdir");
        fs::write(wf_dir.join("run.sh"), "#!/bin/sh\necho ok\n").expect("script");
        fs::write(
            wf_dir.join("workflow.toml"),
            "schema_version = 1\nid = \"missing.lock.wf\"\nname = \"Missing Lock\"\nkeyword = \"mlw\"\nsigner = \"tester\"\ndependencies_lock_hash = \"4f57a00037437780f43248057bd1f588be25e1da05d325e6f34c2eb88e4f0ab2\"\nscript = \"run.sh\"\ninterpreter = \"/bin/sh\"\n",
        )
        .expect("wf");

        let sf_dir = tmp.path().join("missing-lock-sf");
        fs::create_dir_all(&sf_dir).expect("mkdir");
        fs::write(sf_dir.join("run.sh"), "#!/bin/sh\necho ok\n").expect("script");
        fs::write(
            sf_dir.join("plugin.json"),
            r#"{"id":"missing.lock.sf","name":"Missing SF","keyword":"mlf","script":"run.sh","interpreter":"/bin/sh","dependency_lock_hash":"4f57a00037437780f43248057bd1f588be25e1da05d325e6f34c2eb88e4f0ab2"}"#,
        )
        .expect("sf");

        let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
        assert!(
            reg.is_empty(),
            "plugins without dependency.lock must fail closed"
        );
        assert_eq!(reg.warnings().len(), 2, "warnings: {:?}", reg.warnings());
        assert!(
            reg.warnings()
                .iter()
                .all(|w| w.contains("dependency.lock is missing")),
            "expected missing dependency.lock error, got: {:?}",
            reg.warnings()
        );
    }
}
