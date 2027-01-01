//! Workflow IR preservation, cryptographic package trust metadata (`dependency.lock`
//! verification), and real warm-path plugin invocation engine (`#![forbid(unsafe_code)]`).

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sparkflow_core_kernel::{ExecutionEffect, WorkflowTrustMetadata};

use crate::plugins::plugin_exec::{
    WfCap, WfRes, WorkflowToml, invoke_script_plugin, invoke_wasm_plugin, sha256_hex,
};
use crate::plugins::{
    InstalledPlugin, MAX_ALFRED_ARG_ARRAY_LEN, MAX_ALFRED_VARIABLE_VALUE_BYTES,
    MAX_ALFRED_VARIABLES, PluginArg, PluginError, PluginKind, WarmPluginBridge, non_empty,
    parse_alfred_batch, read_bounded,
};

pub(crate) const MAX_DEPENDENCY_LOCK_BYTES: usize = 64 * 1024;
pub(crate) const MAX_INVOKE_TIMEOUT_MS: u64 = 5_000;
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
        let params = json!({
            "plugin_id": self.id,
            "kind": kind_label,
            "capabilities": self.trust.capabilities,
            "dependency_lock_sha256": self.trust.dependency_lock_sha256,
        });
        (self.trust.effect, resource, params)
    }
}

impl WarmPluginBridge {
    /// Invokes a discovered plugin (isolated WASM host or isolated script/workflow child)
    /// within a strictly bounded deadline.
    pub fn invoke_plugin(
        &self,
        plugin: &InstalledPlugin,
        req: &PluginInvokeRequest,
        grant_id: Option<&str>,
        timeout: Duration,
    ) -> Result<PluginInvokeResult, PluginError> {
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
        let bounded = timeout.clamp(
            Duration::from_millis(1),
            Duration::from_millis(MAX_INVOKE_TIMEOUT_MS),
        );
        let deadline = Instant::now() + bounded;
        match &plugin.kind {
            PluginKind::Wasm { .. } => {
                invoke_wasm_plugin(&self.core, plugin, req, grant_id, deadline)
            }
            PluginKind::ScriptFilter { .. }
            | PluginKind::Workflow {
                script: Some(_), ..
            } => {
                let Some(drainer) = self.stdout_tx.as_ref() else {
                    return Err(PluginError::Execution("stdout drainer unavailable".into()));
                };
                let bytes =
                    invoke_script_plugin(&self.core, plugin, req, grant_id, deadline, drainer)?;
                Ok(parse_script_invoke_output(plugin, req, &bytes))
            }
            PluginKind::Workflow { script: None, .. } => Err(PluginError::Execution(format!(
                "workflow `{}` has no runnable script entrypoint",
                plugin.id
            ))),
        }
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
    plugin_id: &str,
    capabilities: Vec<String>,
    resources: Vec<String>,
    effect: ExecutionEffect,
    sensitive_claim: bool,
) -> PackageTrustInfo {
    let (sensitive, batch, cross_boundary_write) =
        classify_risk_flags(&capabilities, &resources, sensitive_claim);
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
    has_exec: bool,
) -> Result<PackageTrustInfo, PluginError> {
    let signer = validate_external_signer(ir.signer.as_deref(), DEFAULT_WORKFLOW_SIGNER)?;
    let policy_version =
        validate_policy_version(ir.policy_version.as_deref(), DEFAULT_PLUGIN_POLICY)?;
    let (lock_hex, lock_format) = resolve_dependency_lock(
        dir,
        plugin_id,
        ir.dependencies_lock_hash.as_deref(),
        &ir.raw_workflow_toml,
    )?;
    let effect = workflow_max_effect(ir, has_exec)?;
    Ok(finish_trust(
        signer,
        policy_version,
        ir.raw_workflow_toml.clone(),
        lock_hex,
        lock_format,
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
    let rel_wasm = wasm_path
        .strip_prefix(dir)
        .unwrap_or(wasm_path)
        .to_string_lossy();
    let wasm_bytes = read_bounded(dir, &rel_wasm, 2 * 1024 * 1024)?;
    let spec_bytes = serde_json::to_vec(&json!({
        "kind": "wasm",
        "id": plugin_id,
        "manifest_sha256": sha256_hex(manifest_bytes),
        "wasm_sha256": sha256_hex(&wasm_bytes),
        "workflow_sha256": wf_ir.map(|w| sha256_hex(&w.raw_workflow_toml)),
    }))
    .map_err(|e| PluginError::InvalidManifest(e.to_string()))?;
    let (lock_hex, lock_format) = resolve_dependency_lock(
        dir,
        plugin_id,
        wf_ir.and_then(|w| w.dependencies_lock_hash.as_deref()),
        &spec_bytes,
    )?;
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
        plugin_id,
        capabilities,
        wf_ir.map(collect_workflow_resources).unwrap_or_default(),
        effect,
        any_sensitive,
    ))
}

pub(crate) fn build_script_trust(
    dir: &Path,
    plugin_id: &str,
    manifest_signer: Option<&str>,
    declared_lock_hash: Option<&str>,
    manifest_caps: &[String],
    manifest_bytes: &[u8],
    script_path: &Path,
) -> Result<PackageTrustInfo, PluginError> {
    let signer = validate_external_signer(manifest_signer, DEFAULT_SCRIPT_SIGNER)?;
    let rel_script = script_path
        .strip_prefix(dir)
        .unwrap_or(script_path)
        .to_string_lossy();
    let script_bytes = read_bounded(dir, &rel_script, 2 * 1024 * 1024)?;
    let spec_bytes = serde_json::to_vec(&json!({
        "kind": "script_filter",
        "id": plugin_id,
        "manifest_sha256": sha256_hex(manifest_bytes),
        "script_sha256": sha256_hex(&script_bytes),
    }))
    .map_err(|e| PluginError::InvalidManifest(e.to_string()))?;
    let (lock_hex, lock_format) =
        resolve_dependency_lock(dir, plugin_id, declared_lock_hash, &spec_bytes)?;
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

fn normalize_hex_hash(raw: &str) -> Result<String, PluginError> {
    let trimmed = raw.trim();
    let hex_part = trimmed.strip_prefix("sha256:").unwrap_or(trimmed);
    if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PluginError::InvalidManifest(
            "dependencies_lock_hash must be 64 hex chars".into(),
        ));
    }
    Ok(hex_part.to_ascii_lowercase())
}

fn resolve_dependency_lock(
    dir: &Path,
    plugin_id: &str,
    declared_hash: Option<&str>,
    fallback_spec: &[u8],
) -> Result<(String, String), PluginError> {
    let declared = match non_empty(declared_hash) {
        Some(raw) => Some(normalize_hex_hash(raw)?),
        None => None,
    };
    let lock_path = dir.join("dependency.lock");
    let on_disk = match fs::symlink_metadata(&lock_path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(PluginError::UnsafePath("dependency.lock".into()));
        }
        Ok(_) => {
            let raw = read_bounded(dir, "dependency.lock", MAX_DEPENDENCY_LOCK_BYTES)?;
            let normalized = normalize_lf(&raw);
            let digest = sha256_hex(&normalized);
            let format = extract_lock_format(&normalized)
                .unwrap_or_else(|| "sparkflow-dependency-lock-v1".to_owned());
            Some((digest, format))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(PluginError::Io(e)),
    };

    match (declared, on_disk) {
        (Some(expected), Some((actual, format))) => {
            if expected != actual {
                return Err(PluginError::InvalidManifest(format!(
                    "dependency.lock SHA-256 mismatch for `{plugin_id}`: expected {expected}, got {actual}"
                )));
            }
            Ok((actual, format))
        }
        (Some(expected), None) => Ok((expected, "sparkflow-declared-lock-v1".to_owned())),
        (None, Some((actual, format))) => Ok((actual, format)),
        (None, None) => {
            let mut payload = Vec::with_capacity(32 + plugin_id.len() + fallback_spec.len());
            payload.extend_from_slice(b"sparkflow:implicit-lock:v1\0");
            payload.extend_from_slice(plugin_id.as_bytes());
            payload.push(0);
            payload.extend_from_slice(fallback_spec);
            Ok((
                sha256_hex(&payload),
                "sparkflow-implicit-lock-v1".to_owned(),
            ))
        }
    }
}

fn normalize_lf(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
            out.push(b'\n');
            i += 2;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

fn extract_lock_format(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let value: toml::Value = toml::from_str(text).ok()?;
    value
        .get("format")
        .and_then(toml::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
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
    use std::path::PathBuf;
    use std::process::Command;

    fn locate_wasm_host_binary() -> Option<PathBuf> {
        let ext = if cfg!(windows) { ".exe" } else { "" };
        let name = format!("sparkflow-wasm-host{ext}");
        let is_real_file = |p: &PathBuf| {
            fs::symlink_metadata(p).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
        };
        if let Ok(exe) = std::env::current_exe()
            && let Some(found) = exe
                .ancestors()
                .skip(1)
                .take(6)
                .map(|d| d.join(&name))
                .find(is_real_file)
        {
            return Some(found);
        }
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        ["debug", "release"]
            .into_iter()
            .map(|profile| manifest_dir.join(format!("../../target/{profile}/{name}")))
            .find(is_real_file)
    }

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

        // Verify trust_metadata + primary_effect_and_resource work end-to-end with SparkflowKernel.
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
    fn invoke_plugin_executes_uuid_generator_and_forwards_alfred_v2_args_and_variables() {
        let ex = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/plugins");
        let reg = PluginRegistry::scan_with_wasm_host(&ex, None);
        let uuid_plugin = reg
            .plugins()
            .iter()
            .find(|p| p.id == "starter.uuid-generator")
            .expect("uuid")
            .clone();
        let py_ok = Command::new(if cfg!(windows) { "python" } else { "python3" })
            .arg(ex.join("uuid-generator/run.py"))
            .arg("check")
            .output()
            .is_ok_and(|o| o.status.success());
        if !cfg!(windows) || py_ok {
            let bridge = WarmPluginBridge::with_options(reg, 2, None);
            let res = bridge
                .invoke_plugin(
                    &uuid_plugin,
                    &PluginInvokeRequest {
                        query: "sparkflow".into(),
                        ..Default::default()
                    },
                    None,
                    Duration::from_secs(2),
                )
                .expect("invoke uuid-generator");
            assert!(res.executed && !res.used_wasm_host);
            assert_eq!(res.output_text.len(), 36);
            assert_eq!(res.output_text.as_bytes()[14], b'4');
            assert_eq!(res.copy_text.as_deref(), Some(res.output_text.as_str()));
            assert_eq!(res.events.len(), 3);
        }

        // Test Alfred v2 array args + variables + modifier forwarding to a real script.
        let tmp = tempfile::tempdir().expect("tmp");
        let dir = tmp.path().join("v2-invoke");
        fs::create_dir_all(&dir).expect("mkdir");
        let (interp, file, code) = if cfg!(windows) {
            (
                "cmd",
                "run.cmd",
                "@echo off\r\necho args=%~1,%~2^|var=%SPARKFLOW_VAR_ENV_NAME%^|mod=%SPARKFLOW_MODIFIER%\r\n",
            )
        } else {
            (
                "/bin/sh",
                "run.sh",
                "#!/bin/sh\nprintf 'args=%s,%s|var=%s|mod=%s|json=%s' \"$1\" \"$2\" \"$SPARKFLOW_VAR_ENV_NAME\" \"$SPARKFLOW_MODIFIER\" \"$SPARKFLOW_VARIABLES_JSON\"\n",
            )
        };
        fs::write(dir.join(file), code).expect("script");
        fs::write(
            dir.join("plugin.json"),
            format!(
                r#"{{"id":"v2.invoke","name":"V2","keyword":"v2","script":"{file}","interpreter":"{interp}"}}"#
            ),
        )
        .expect("manifest");
        let v2_reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
        let v2_plugin = v2_reg.plugins()[0].clone();
        let bridge = WarmPluginBridge::with_options(v2_reg, 2, None);
        let mut variables = BTreeMap::new();
        variables.insert("env-name".into(), "staging".into());
        let res = bridge
            .invoke_plugin(
                &v2_plugin,
                &PluginInvokeRequest {
                    query: "v2".into(),
                    args: vec!["alpha".into(), "beta".into()],
                    variables,
                    modifier: Some("cmd".into()),
                    ..Default::default()
                },
                Some("grant-123"),
                Duration::from_secs(2),
            )
            .expect("invoke v2 script");
        assert!(res.executed && !res.used_wasm_host);
        assert!(
            res.output_text.contains("args=alpha,beta"),
            "{}",
            res.output_text
        );
        assert!(
            res.output_text.contains("var=staging"),
            "{}",
            res.output_text
        );
        assert!(res.output_text.contains("mod=cmd"), "{}", res.output_text);
        #[cfg(unix)]
        assert!(
            res.output_text.contains(r#""env-name":"staging""#),
            "{}",
            res.output_text
        );
    }

    #[test]
    fn invoke_plugin_executes_real_wasm_unit_converter_via_real_sparkflow_wasm_host() {
        let Some(wasm_host_bin) = locate_wasm_host_binary() else {
            return;
        };
        let ex = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/plugins");
        let reg = PluginRegistry::scan_with_wasm_host(&ex, Some(&wasm_host_bin));
        let wasm_plugin = reg
            .plugins()
            .iter()
            .find(|p| p.id == "starter.wasm-unit-converter")
            .expect("wasm-unit-converter")
            .clone();
        let bridge = WarmPluginBridge::with_options(reg, 2, None);
        let res = bridge
            .invoke_plugin(
                &wasm_plugin,
                &PluginInvokeRequest {
                    query: "100 km".into(),
                    arg: "100 km = 62.1371 mi".into(),
                    ..Default::default()
                },
                None,
                Duration::from_secs(3),
            )
            .expect("real sparkflow-wasm-host Invoke must succeed");
        assert!(res.executed);
        assert!(res.used_wasm_host);
        assert!(
            res.events
                .iter()
                .any(|e| e.contains("Pure WASM unit converter executed inside sandbox")),
            "expected sandbox invoke event, got {:?}",
            res.events
        );
        assert_eq!(res.copy_text.as_deref(), Some("100 km = 62.1371 mi"));
    }
}
