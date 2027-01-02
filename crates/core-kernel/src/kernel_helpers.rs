use crate::{
    apps_and_system::{EffectLevel, SystemCommand},
    clipboard::ClipboardVault,
    executor::{ActionKind, ActionRequest, ExecutionEffect},
    kernel::{KernelError, PermissionChoice},
    snippets::SnippetStore,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sparkflow_core_capability::{
    AuthorizationRequest, Capability, EffectClass, ResourceScope, TrustBinding,
    capability_floor_effect, is_inherently_sensitive_capability,
};
use sparkflow_core_search::SearchItem;
use sparkflow_ui_protocol::{Key, KeyboardState, ThemeTokens, UiStateSnapshot};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) const BUILTIN_SIGNER: &str = "sparkflow.builtin";
pub(crate) const BUILTIN_POLICY_VERSION: &str = "v1";
pub(crate) const EXTERNAL_WORKFLOW_CAPABILITY: &str = "external.workflow";

const ALLOWED_BUILTIN_CAPABILITIES: &[&str] = &[
    "system.command",
    "clipboard.destroy",
    "clipboard.clear",
    "app.forcequit",
    "file.trash",
    "terminal.run",
    "workflow.execute",
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowTrustMetadata {
    pub signer: String,
    pub policy_version: String,
    pub workflow_spec_bytes: Vec<u8>,
    pub dependency_lock_metadata: serde_json::Value,
    #[serde(default)]
    pub sensitive: bool,
    #[serde(default)]
    pub batch: bool,
    #[serde(default)]
    pub cross_boundary_write: bool,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub verified_signature: bool,
}

impl WorkflowTrustMetadata {
    pub fn builtin() -> Self {
        Self {
            signer: BUILTIN_SIGNER.into(),
            policy_version: BUILTIN_POLICY_VERSION.into(),
            workflow_spec_bytes: format!(
                "{}:{}@{}",
                env!("CARGO_PKG_NAME"),
                BUILTIN_POLICY_VERSION,
                env!("CARGO_PKG_VERSION")
            )
            .into_bytes(),
            dependency_lock_metadata: serde_json::json!({
                "crate": env!("CARGO_PKG_NAME"),
                "version": env!("CARGO_PKG_VERSION"),
                "lock_kind": "builtin_kernel",
                "signer": BUILTIN_SIGNER,
                "policy_version": BUILTIN_POLICY_VERSION,
            }),
            sensitive: false,
            batch: false,
            cross_boundary_write: false,
            capabilities: Vec::new(),
            verified_signature: true,
        }
    }

    pub fn external(
        signer: impl Into<String>,
        policy_version: impl Into<String>,
        workflow_spec_bytes: impl Into<Vec<u8>>,
        dependency_lock_metadata: serde_json::Value,
    ) -> Self {
        Self {
            signer: signer.into(),
            policy_version: policy_version.into(),
            workflow_spec_bytes: workflow_spec_bytes.into(),
            dependency_lock_metadata,
            sensitive: false,
            batch: false,
            cross_boundary_write: false,
            capabilities: Vec::new(),
            verified_signature: false,
        }
    }

    pub fn with_sensitive(mut self, sensitive: bool) -> Self {
        self.sensitive = sensitive;
        self
    }

    pub fn with_batch(mut self, batch: bool) -> Self {
        self.batch = batch;
        self
    }

    pub fn with_cross_boundary_write(mut self, cross_boundary_write: bool) -> Self {
        self.cross_boundary_write = cross_boundary_write;
        self
    }

    pub fn with_capabilities(
        mut self,
        capabilities: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.capabilities = capabilities.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_verified_signature(mut self, verified_signature: bool) -> Self {
        self.verified_signature = verified_signature;
        self
    }

    pub fn workflow_spec_sha256(&self) -> Result<String, KernelError> {
        if self.workflow_spec_bytes.is_empty() {
            return Err(KernelError::Snapshot(
                "missing workflow_spec_bytes in trust metadata".into(),
            ));
        }
        Ok(sha256_bytes(&self.workflow_spec_bytes))
    }

    pub fn dependency_lock_sha256(&self) -> Result<String, KernelError> {
        if !matches!(&self.dependency_lock_metadata, serde_json::Value::Object(map) if !map.is_empty())
        {
            return Err(KernelError::Snapshot(
                "dependency_lock_metadata must be a non-empty JSON object".into(),
            ));
        }
        canonical_sha256(self.dependency_lock_metadata.clone())
    }
}

pub(crate) fn is_allowed_builtin_capability(name: &str) -> bool {
    ALLOWED_BUILTIN_CAPABILITIES.contains(&name)
}

pub(crate) fn is_valid_sha256_digest(value: &str) -> bool {
    let Some(hex) = value.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn canonicalize_json(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(object) => {
            let mut entries = object.into_iter().collect::<Vec<_>>();
            entries.sort_by(|left, right| left.0.cmp(&right.0));
            let mut sorted = serde_json::Map::new();
            for (key, value) in entries {
                sorted.insert(key, canonicalize_json(value));
            }
            serde_json::Value::Object(sorted)
        }
        serde_json::Value::Array(values) => {
            serde_json::Value::Array(values.into_iter().map(canonicalize_json).collect())
        }
        primitive => primitive,
    }
}

pub(crate) fn sha256_bytes(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(7 + 64);
    hex.push_str("sha256:");
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

pub(crate) fn canonical_sha256(value: serde_json::Value) -> Result<String, KernelError> {
    let canonical = canonicalize_json(value);
    let bytes = serde_json::to_vec(&canonical)
        .map_err(|error| KernelError::Snapshot(format!("canonical json failed: {error}")))?;
    Ok(sha256_bytes(&bytes))
}

pub(crate) fn effective_external_signer(signer: &str, verified_signature: bool) -> String {
    let trimmed = signer.trim();
    if verified_signature || trimmed.starts_with("unverified:") {
        trimmed.to_owned()
    } else {
        format!("unverified:{trimmed}")
    }
}

pub(crate) const fn execution_effect_from_class(effect: EffectClass) -> ExecutionEffect {
    match effect {
        EffectClass::Pure => ExecutionEffect::Pure,
        EffectClass::Reversible => ExecutionEffect::Reversible,
        EffectClass::Compensable => ExecutionEffect::Compensable,
        EffectClass::Irreversible => ExecutionEffect::Irreversible,
    }
}

fn collect_external_capabilities(
    trust: &WorkflowTrustMetadata,
    raw_parameters: &serde_json::Value,
) -> Vec<String> {
    let mut caps = Vec::new();
    let mut push_unique = |raw: &str| {
        let trimmed = raw.trim();
        if !trimmed.is_empty()
            && !caps
                .iter()
                .any(|c: &String| c.eq_ignore_ascii_case(trimmed))
        {
            caps.push(trimmed.to_owned());
        }
    };
    for cap in &trust.capabilities {
        push_unique(cap);
    }
    if let Some(obj) = raw_parameters.as_object() {
        if let Some(list) = obj.get("capabilities").and_then(|v| v.as_array()) {
            for item in list {
                if let Some(name) = item
                    .as_str()
                    .or_else(|| item.get("name").and_then(|v| v.as_str()))
                {
                    push_unique(name);
                }
            }
        }
        if let Some(single) = obj.get("capability").and_then(|v| {
            v.as_str()
                .or_else(|| v.get("name").and_then(|n| n.as_str()))
        }) {
            push_unique(single);
        }
    }
    caps
}

pub(crate) fn validate_external_trust_metadata(
    workflow_id: &str,
    trust: &WorkflowTrustMetadata,
) -> Result<(String, String), KernelError> {
    let trimmed_id = workflow_id.trim();
    if trimmed_id.is_empty() {
        return Err(KernelError::Snapshot(
            "workflow_id must not be empty".into(),
        ));
    }
    let signer = trust.signer.trim();
    if signer.is_empty() {
        return Err(KernelError::Snapshot(
            "missing signer in external trust metadata".into(),
        ));
    }
    if signer == BUILTIN_SIGNER || signer.strip_prefix("unverified:") == Some(BUILTIN_SIGNER) {
        return Err(KernelError::Snapshot(
            "external workflow must not use builtin signer".into(),
        ));
    }
    if let Some(rest) = signer.strip_prefix("unverified:") {
        if rest.trim().is_empty() {
            return Err(KernelError::Snapshot(
                "missing signer identity after unverified: prefix".into(),
            ));
        }
        if trust.verified_signature {
            return Err(KernelError::Snapshot(
                "verified external workflow must not use unverified: signer prefix".into(),
            ));
        }
    }
    if trust.policy_version.trim().is_empty() {
        return Err(KernelError::Snapshot(
            "missing policy_version in external trust metadata".into(),
        ));
    }
    let spec_sha256 = trust.workflow_spec_sha256()?;
    let lock_sha256 = trust.dependency_lock_sha256()?;
    Ok((spec_sha256, lock_sha256))
}

pub(crate) fn external_authorization_request(
    workflow_id: &str,
    trust: &WorkflowTrustMetadata,
    effect: ExecutionEffect,
    resource: &str,
    raw_parameters: serde_json::Value,
) -> Result<AuthorizationRequest, KernelError> {
    let (workflow_spec_sha256, dependency_lock_hash) =
        validate_external_trust_metadata(workflow_id, trust)?;
    let trimmed_id = workflow_id.trim();
    let trimmed_resource = resource.trim();
    if trimmed_resource.is_empty() {
        return Err(KernelError::Snapshot(
            "missing resource in external workflow authorization".into(),
        ));
    }
    ResourceScope::exact([trimmed_resource])
        .map_err(|error| KernelError::Snapshot(format!("invalid resource_scope: {error:?}")))?;

    let declared_capabilities = collect_external_capabilities(trust, &raw_parameters);
    let mut effect_class = match effect {
        ExecutionEffect::Pure => EffectClass::Pure,
        ExecutionEffect::Reversible => EffectClass::Reversible,
        ExecutionEffect::Compensable => EffectClass::Compensable,
        ExecutionEffect::Irreversible => EffectClass::Irreversible,
    };
    let mut effective_sensitive = trust.sensitive;
    let mut has_non_pure_capability = false;
    for cap in &declared_capabilities {
        let floor = capability_floor_effect(cap);
        effect_class = effect_class.max(floor);
        if floor != EffectClass::Pure {
            has_non_pure_capability = true;
        }
        if is_inherently_sensitive_capability(cap) {
            effective_sensitive = true;
        }
    }
    // P1-19: Unverified local packages must never silently auto-approve non-pure or
    // capability-bearing executions via a self-declared manifest signer string.
    if !trust.verified_signature && (effect_class != EffectClass::Pure || has_non_pure_capability) {
        effective_sensitive = true;
    }

    let effective_signer = effective_external_signer(&trust.signer, trust.verified_signature);

    let normalized_params = canonicalize_json(serde_json::json!({
        "origin": "external",
        "params": raw_parameters,
        "workflow_id": trimmed_id,
    }));
    let workflow_hash = canonical_sha256(serde_json::json!({
        "capability": EXTERNAL_WORKFLOW_CAPABILITY,
        "parameters": &normalized_params,
        "resource_scope": trimmed_resource,
        "workflow_id": trimmed_id,
        "workflow_spec_sha256": &workflow_spec_sha256,
    }))?;

    let request = AuthorizationRequest {
        capability: Capability {
            name: EXTERNAL_WORKFLOW_CAPABILITY.into(),
            parameters: normalized_params,
        },
        resource: trimmed_resource.to_owned(),
        effect: effect_class,
        sensitive: effective_sensitive,
        batch: trust.batch,
        cross_boundary_write: trust.cross_boundary_write,
        workflow_hash,
        dependency_lock_hash,
        signer: effective_signer,
        policy_version: trust.policy_version.trim().to_owned(),
    };
    validate_authorization_request(&request)?;
    Ok(request)
}

pub(crate) fn validate_authorization_request(
    request: &AuthorizationRequest,
) -> Result<(), KernelError> {
    if !is_valid_sha256_digest(&request.workflow_hash) {
        return Err(KernelError::Snapshot(
            "invalid or empty workflow_hash in trust binding".into(),
        ));
    }
    if !is_valid_sha256_digest(&request.dependency_lock_hash) {
        return Err(KernelError::Snapshot(
            "invalid or empty dependency_lock_hash in trust binding".into(),
        ));
    }
    if request.signer.trim().is_empty() {
        return Err(KernelError::Snapshot(
            "missing signer in trust binding".into(),
        ));
    }
    if request.policy_version.trim().is_empty() {
        return Err(KernelError::Snapshot(
            "missing policy_version in trust binding".into(),
        ));
    }
    if request.capability.name.trim().is_empty() {
        return Err(KernelError::Snapshot(
            "missing capability name in trust binding".into(),
        ));
    }
    if !matches!(&request.capability.parameters, serde_json::Value::Object(map) if !map.is_empty())
    {
        return Err(KernelError::Snapshot(
            "capability parameters must be a non-empty JSON object".into(),
        ));
    }
    if request.resource.trim().is_empty() {
        return Err(KernelError::Snapshot(
            "missing resource_scope in trust binding".into(),
        ));
    }
    ResourceScope::exact([request.resource.clone()])
        .map_err(|error| KernelError::Snapshot(format!("invalid resource_scope: {error:?}")))?;
    Ok(())
}

pub(crate) fn build_trust_binding(
    request: &AuthorizationRequest,
) -> Result<TrustBinding, KernelError> {
    validate_authorization_request(request)?;
    let scope = ResourceScope::exact([request.resource.clone()])
        .map_err(|error| KernelError::Snapshot(format!("invalid scope: {error:?}")))?;
    Ok(TrustBinding {
        workflow_hash: request.workflow_hash.clone(),
        dependency_lock_hash: request.dependency_lock_hash.clone(),
        signer: request.signer.clone(),
        capability: request.capability.clone(),
        scope,
        policy_version: request.policy_version.clone(),
    })
}

pub(super) fn parse_key(value: &str) -> Key {
    match value.to_ascii_lowercase().as_str() {
        "up" | "arrowup" | "ctrl+p" => Key::Up,
        "down" | "arrowdown" | "ctrl+n" => Key::Down,
        "enter" | "return" => Key::Enter,
        "right" | "arrowright" => Key::Right,
        "escape" | "esc" => Key::Escape,
        "tab" => Key::Tab,
        "shiftenter" | "shift+enter" => Key::ShiftEnter,
        other => Key::Other(other.to_owned()),
    }
}

/// Parses `cmd+1`..`cmd+9`, `alt+1`..`alt+9`, or `⌘1`..`⌘9` into a 0-based row index (`0..=8`).
///
/// Intentionally excludes `ctrl+` so `Ctrl+1..5` remains unambiguous for Smart Clipboard
/// category switching (especially on Windows) and never executes an un-scrolled List row.
pub(super) fn parse_quick_select_index(value: &str) -> Option<usize> {
    let trimmed = value.trim();
    if let Some(digit) = trimmed.strip_prefix('⌘') {
        return parse_shortcut_digit(digit);
    }
    let lower = trimmed.to_ascii_lowercase();
    for prefix in [
        "cmd+", "command+", "super+", "meta+", "alt+", "option+", "opt+",
    ] {
        if let Some(digit) = lower.strip_prefix(prefix) {
            return parse_shortcut_digit(digit);
        }
    }
    None
}

fn parse_shortcut_digit(value: &str) -> Option<usize> {
    if value.len() == 1 {
        let byte = value.as_bytes()[0];
        if (b'1'..=b'9').contains(&byte) {
            return Some(usize::from(byte - b'1'));
        }
    }
    None
}

pub(super) fn permission_choice(index: usize) -> PermissionChoice {
    match index {
        0 => PermissionChoice::AllowOnce,
        1 => PermissionChoice::SessionTtl,
        2 => PermissionChoice::ScopedTrust,
        _ => PermissionChoice::Reject,
    }
}

pub(super) fn find_system_command(workflow_id: &str) -> Option<SystemCommand> {
    let normalized = workflow_id
        .strip_prefix("system.")
        .or_else(|| workflow_id.strip_prefix("system:"))?;
    SystemCommand::all().into_iter().find(|command| {
        command
            .id()
            .strip_prefix("system.")
            .is_some_and(|suffix| suffix == normalized)
    })
}

pub(super) fn authorization_request(
    workflow_id: &str,
) -> Result<AuthorizationRequest, KernelError> {
    authorization_request_with_metadata(workflow_id, &WorkflowTrustMetadata::builtin())
}

pub(crate) fn authorization_request_with_metadata(
    workflow_id: &str,
    metadata: &WorkflowTrustMetadata,
) -> Result<AuthorizationRequest, KernelError> {
    let trimmed_id = workflow_id.trim();
    if trimmed_id.is_empty() {
        return Err(KernelError::Snapshot(
            "workflow_id must not be empty".into(),
        ));
    }
    if metadata.signer.trim().is_empty() {
        return Err(KernelError::Snapshot(
            "missing signer in trust metadata".into(),
        ));
    }
    if metadata.policy_version.trim().is_empty() {
        return Err(KernelError::Snapshot(
            "missing policy_version in trust metadata".into(),
        ));
    }
    if strip_ascii_prefix_ignore_case(trimmed_id, "plugin:").is_some()
        && metadata.signer.trim() == BUILTIN_SIGNER
    {
        return Err(KernelError::Snapshot(
            "external plugin:* workflow must not use builtin signer".into(),
        ));
    }
    let workflow_spec_sha256 = metadata.workflow_spec_sha256()?;
    let dependency_lock_hash = metadata.dependency_lock_sha256()?;

    let origin = if metadata.signer == BUILTIN_SIGNER {
        "builtin"
    } else {
        "package"
    };

    let (canonical_workflow_id, capability_name, effect, resource, raw_parameters) =
        if let Some(record_id) = trimmed_id.strip_prefix("clipboard:destroy:") {
            if record_id.trim().is_empty()
                || record_id.contains('/')
                || record_id.contains('\\')
                || record_id.contains('\0')
                || record_id.contains("..")
            {
                return Err(KernelError::Snapshot(
                    "invalid clipboard record_id for destroy".into(),
                ));
            }
            let scope = format!("clipboard://record/{record_id}");
            (
                trimmed_id.to_owned(),
                "clipboard.destroy",
                EffectClass::Irreversible,
                scope,
                serde_json::json!({
                    "action": "destroy",
                    "origin": origin,
                    "record_id": record_id,
                }),
            )
        } else if let Some(scope) = trimmed_id.strip_prefix("clipboard:clear:") {
            let clean_scope = match scope {
                "5m" | "15m" | "all" => scope,
                _ => {
                    return Err(KernelError::Snapshot(format!(
                        "invalid clipboard clear scope: {scope}"
                    )));
                }
            };
            let resource = format!("clipboard://clear/{clean_scope}");
            (
                trimmed_id.to_owned(),
                "clipboard.clear",
                EffectClass::Irreversible,
                resource,
                serde_json::json!({
                    "action": "clear_clipboard",
                    "origin": origin,
                    "scope": clean_scope,
                }),
            )
        } else if let Some(app_name) = trimmed_id.strip_prefix("app:forcequit:") {
            let clean_name = crate::dynamic_commands::validate_app_process_name(app_name)
                .map_err(|err| KernelError::Snapshot(err.into()))?;
            let resource = normalize_scope_resource(&format!("app:forcequit:{clean_name}"));
            (
                format!("app:forcequit:{clean_name}"),
                "app.forcequit",
                EffectClass::Irreversible,
                resource.clone(),
                serde_json::json!({
                    "action": "forcequit_app",
                    "app": clean_name,
                    "origin": origin,
                    "target": resource,
                }),
            )
        } else if let Some(vol_path) = trimmed_id.strip_prefix("volume:eject:") {
            let clean_path = crate::dynamic_commands::validate_eject_volume_path(vol_path)
                .map_err(|err| KernelError::Snapshot(err.into()))?;
            let resource = normalize_scope_resource(&format!("volume:eject:{clean_path}"));
            (
                format!("volume:eject:{clean_path}"),
                "workflow.execute",
                EffectClass::Reversible,
                resource.clone(),
                serde_json::json!({
                    "action": "eject_volume",
                    "origin": origin,
                    "path": clean_path,
                    "target": resource,
                }),
            )
        } else if let Some(cmd) = find_system_command(trimmed_id) {
            let effect = match cmd.effect() {
                EffectLevel::Pure => EffectClass::Pure,
                EffectLevel::Reversible => EffectClass::Reversible,
                EffectLevel::Compensable => EffectClass::Compensable,
                EffectLevel::Irreversible => EffectClass::Irreversible,
            };
            (
                cmd.id().to_owned(),
                "system.command",
                effect,
                cmd.id().to_owned(),
                serde_json::json!({
                    "action": cmd.id(),
                    "effect": effect_label(effect),
                    "origin": origin,
                }),
            )
        } else if let Some(path) = trimmed_id.strip_prefix("file:trash:") {
            let resource = normalize_scope_resource(trimmed_id);
            (
                trimmed_id.to_owned(),
                "file.trash",
                EffectClass::Irreversible,
                resource.clone(),
                serde_json::json!({
                    "action": "trash",
                    "origin": origin,
                    "path": path,
                    "target": resource,
                }),
            )
        } else if let Some(raw_cmd) = trimmed_id.strip_prefix("terminal:run:") {
            let clean_cmd = crate::executor_validation::validate_terminal_command(raw_cmd)?;
            let digest = sha256_bytes(clean_cmd.as_bytes());
            let short = digest
                .strip_prefix("sha256:")
                .unwrap_or(&digest)
                .chars()
                .take(16)
                .collect::<String>();
            let resource = format!("terminal/run/{short}");
            (
                format!("terminal:run:{short}"),
                "terminal.run",
                EffectClass::Irreversible,
                resource.clone(),
                serde_json::json!({
                    "action": "run_terminal_command",
                    "command_sha256": digest,
                    "origin": origin,
                    "target": resource,
                }),
            )
        } else {
            let effect = if trimmed_id.starts_with("app:")
                || trimmed_id.starts_with("file:")
                || trimmed_id.starts_with("settings:")
                || strip_ascii_prefix_ignore_case(trimmed_id, "bookmark:").is_some()
                || strip_ascii_prefix_ignore_case(trimmed_id, "web:").is_some()
                || strip_ascii_prefix_ignore_case(trimmed_id, "https://").is_some()
                || strip_ascii_prefix_ignore_case(trimmed_id, "http://").is_some()
                || trimmed_id.starts_with("system:")
            {
                EffectClass::Reversible
            } else {
                EffectClass::Pure
            };
            let resource = normalize_scope_resource(trimmed_id);
            (
                trimmed_id.to_owned(),
                "workflow.execute",
                effect,
                resource.clone(),
                serde_json::json!({
                    "action": workflow_action_tag(trimmed_id),
                    "origin": origin,
                    "target": resource,
                    "workflow_id": trimmed_id,
                }),
            )
        };

    let normalized_params = canonicalize_json(raw_parameters);
    let workflow_hash = canonical_sha256(serde_json::json!({
        "capability": capability_name,
        "parameters": &normalized_params,
        "resource_scope": &resource,
        "workflow_id": &canonical_workflow_id,
        "workflow_spec_sha256": &workflow_spec_sha256,
    }))?;

    let request = AuthorizationRequest {
        capability: Capability {
            name: capability_name.into(),
            parameters: normalized_params,
        },
        resource,
        effect,
        sensitive: metadata.sensitive || capability_name == "terminal.run",
        batch: metadata.batch || capability_name == "clipboard.clear",
        cross_boundary_write: metadata.cross_boundary_write,
        workflow_hash,
        dependency_lock_hash,
        signer: metadata.signer.clone(),
        policy_version: metadata.policy_version.clone(),
    };
    validate_authorization_request(&request)?;
    Ok(request)
}

fn effect_label(effect: EffectClass) -> &'static str {
    match effect {
        EffectClass::Pure => "pure",
        EffectClass::Reversible => "reversible",
        EffectClass::Compensable => "compensable",
        EffectClass::Irreversible => "irreversible",
    }
}

fn workflow_action_tag(workflow_id: &str) -> &'static str {
    if workflow_id == "studio:open" {
        "open_studio"
    } else if workflow_id.starts_with("app:") {
        "open_app"
    } else if workflow_id.starts_with("file:reveal:") {
        "reveal_file"
    } else if workflow_id.starts_with("file:copy_path:") {
        "copy_path"
    } else if workflow_id.starts_with("file:open_terminal:") {
        "open_terminal"
    } else if workflow_id.starts_with("file:") {
        "open_file"
    } else if strip_ascii_prefix_ignore_case(workflow_id, "calc:").is_some() {
        "copy_calc"
    } else if strip_ascii_prefix_ignore_case(workflow_id, "dict:copy:").is_some() {
        "copy_dict"
    } else if strip_ascii_prefix_ignore_case(workflow_id, "text:copy:").is_some() {
        "copy_text"
    } else if workflow_id.starts_with("settings:") {
        "open_system_settings"
    } else if strip_ascii_prefix_ignore_case(workflow_id, "bookmark:").is_some() {
        "open_bookmark"
    } else if workflow_id.starts_with("terminal:run:") {
        "run_terminal_command"
    } else if strip_ascii_prefix_ignore_case(workflow_id, "web:").is_some()
        || strip_ascii_prefix_ignore_case(workflow_id, "https://").is_some()
        || strip_ascii_prefix_ignore_case(workflow_id, "http://").is_some()
    {
        "open_url"
    } else if workflow_id.starts_with("clipboard:") {
        "paste_clipboard"
    } else if workflow_id.starts_with("snippet:") {
        "expand_snippet"
    } else if workflow_id.starts_with("system:") {
        "system_command"
    } else {
        "workflow"
    }
}

fn strip_ascii_prefix_ignore_case<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    if input.len() >= prefix.len()
        && input.is_char_boundary(prefix.len())
        && input[..prefix.len()].eq_ignore_ascii_case(prefix)
    {
        Some(&input[prefix.len()..])
    } else {
        None
    }
}

fn sanitize_url_body(url: &str) -> String {
    let trimmed = url.trim();
    let origin_and_path = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
    let without_userinfo = if let Some((scheme, rest)) = origin_and_path.split_once("://") {
        let scheme_lower = scheme.to_ascii_lowercase();
        let (authority, path_rest) = rest
            .split_once('/')
            .map_or((rest, None), |(auth, path)| (auth, Some(path)));
        let clean_authority = authority
            .rsplit_once('@')
            .map_or(authority, |(_, host)| host);
        match path_rest {
            Some(path) => format!("{scheme_lower}://{clean_authority}/{path}"),
            None => format!("{scheme_lower}://{clean_authority}"),
        }
    } else {
        let (head, tail) = origin_and_path
            .split_once('/')
            .map_or((origin_and_path, None), |(h, t)| (h, Some(t)));
        let clean_head = head.rsplit_once('@').map_or(head, |(_, host)| host);
        match tail {
            Some(path) => format!("{clean_head}/{path}"),
            None => clean_head.to_owned(),
        }
    };
    without_userinfo
        .replace("://", "/")
        .trim_end_matches('/')
        .replace(['*', '?', '[', '\\'], "_")
        .trim_start_matches('/')
        .to_owned()
}

fn short_sha256_prefix(input: &str) -> String {
    let digest = sha256_bytes(input.as_bytes());
    digest
        .strip_prefix("sha256:")
        .unwrap_or(&digest)
        .chars()
        .take(16)
        .collect()
}

fn redact_dict_or_spell(prefix: &str, rest: &str) -> String {
    let r = rest.trim();
    if strip_ascii_prefix_ignore_case(r, "copy:").is_some() {
        format!("{prefix}/copy")
    } else if r.eq_ignore_ascii_case("empty") {
        format!("{prefix}/empty")
    } else if r.eq_ignore_ascii_case("invalid") {
        format!("{prefix}/invalid")
    } else {
        format!("{prefix}/redacted")
    }
}

fn sanitize_plugin_uid(uid: &str) -> String {
    let trimmed = uid.trim();
    if let Some(url) = strip_ascii_prefix_ignore_case(trimmed, "web:") {
        let body = sanitize_url_body(url);
        return if body.is_empty() {
            "web/redacted".into()
        } else {
            format!("web/{body}")
        };
    }
    if let Some(url) = strip_ascii_prefix_ignore_case(trimmed, "bookmark:") {
        let body = sanitize_url_body(url);
        return if body.is_empty() {
            "bookmark/redacted".into()
        } else {
            format!("bookmark/{body}")
        };
    }
    if let Some(cmd) = strip_ascii_prefix_ignore_case(trimmed, "terminal:run:") {
        return format!("terminal/run/{}", short_sha256_prefix(cmd.trim()));
    }
    if let Some(path) = strip_ascii_prefix_ignore_case(trimmed, "quicklook:") {
        return format!("quicklook/{}", short_sha256_prefix(path.trim()));
    }
    if strip_ascii_prefix_ignore_case(trimmed, "calc:").is_some() {
        return "calc/result".into();
    }
    if let Some(rest) = strip_ascii_prefix_ignore_case(trimmed, "dict:") {
        return redact_dict_or_spell("dict", rest);
    }
    if let Some(rest) = strip_ascii_prefix_ignore_case(trimmed, "spell:") {
        return redact_dict_or_spell("spell", rest);
    }
    if strip_ascii_prefix_ignore_case(trimmed, "text:copy:").is_some() {
        return "clipboard/copy".into();
    }
    if trimmed.contains("://") {
        let body = sanitize_url_body(trimmed);
        return if body.is_empty() {
            "redacted".into()
        } else {
            body
        };
    }
    if trimmed.contains(['?', '#', '@']) {
        let before_query = trimmed.split(['?', '#']).next().unwrap_or("");
        let without_userinfo = before_query
            .rsplit_once('@')
            .map_or(before_query, |(_, host)| host);
        let replaced = without_userinfo.trim().replace(['*', '?', '[', '\\'], "_");
        let cleaned = replaced.trim_matches('/');
        return if cleaned.is_empty() {
            "redacted".into()
        } else {
            cleaned.to_owned()
        };
    }
    trimmed.to_owned()
}

fn sanitize_plugin_workflow_rest(rest: &str) -> String {
    if let Some((plugin_id, uid)) = rest.split_once(':') {
        let clean_plugin = if plugin_id.contains(['?', '#', '@']) {
            sanitize_plugin_uid(plugin_id)
        } else {
            plugin_id.trim().to_owned()
        };
        let clean_uid = sanitize_plugin_uid(uid);
        format!("plugin:{clean_plugin}:{clean_uid}")
    } else {
        format!("plugin:{}", sanitize_plugin_uid(rest))
    }
}

/// Sanitizes any workflow ID before persisting it into `audit.sqlite` so
/// `web:`, `bookmark:`, `terminal:run:`, `dict:`, `spell:`, `quicklook:`,
/// bare `http(s)://`, `text:copy:`, `calc:`, and `plugin:<id>:<uid>` payloads
/// never leak plaintext secrets, commands, words, or paths (`P1-10`).
pub fn sanitize_audit_workflow_id(workflow_id: &str) -> String {
    let trimmed = workflow_id.trim();
    if trimmed.is_empty() {
        return "workflow:empty".into();
    }
    if strip_ascii_prefix_ignore_case(trimmed, "web:").is_some()
        || strip_ascii_prefix_ignore_case(trimmed, "bookmark:").is_some()
        || strip_ascii_prefix_ignore_case(trimmed, "terminal:run:").is_some()
        || strip_ascii_prefix_ignore_case(trimmed, "quicklook:").is_some()
        || strip_ascii_prefix_ignore_case(trimmed, "dict:").is_some()
        || strip_ascii_prefix_ignore_case(trimmed, "spell:").is_some()
        || strip_ascii_prefix_ignore_case(trimmed, "https://").is_some()
        || strip_ascii_prefix_ignore_case(trimmed, "http://").is_some()
        || strip_ascii_prefix_ignore_case(trimmed, "calc:").is_some()
        || strip_ascii_prefix_ignore_case(trimmed, "text:copy:").is_some()
    {
        return normalize_scope_resource(trimmed);
    }
    if let Some(rest) = strip_ascii_prefix_ignore_case(trimmed, "plugin:") {
        return sanitize_plugin_workflow_rest(rest);
    }
    if trimmed.contains("://") || trimmed.contains(['?', '#', '@']) {
        return sanitize_plugin_uid(trimmed);
    }
    trimmed.to_owned()
}

/// Converts a workflow ID into a ResourceScope-safe exact identifier while preserving
/// exact target identity and still failing closed on null bytes and `..` traversal.
/// Case-insensitively strips sensitive query/fragment/userinfo components from `web:*`
/// and bare `http(s)://` URLs, redacts inline payloads from `calc:*` and `text:copy:*`,
/// and sanitizes URL/query/fragment/userinfo components in `plugin:<id>:<uid>` (`P1-3`).
pub(crate) fn normalize_scope_resource(workflow_id: &str) -> String {
    if workflow_id.contains('\0') {
        return workflow_id.to_owned();
    }
    let trimmed = workflow_id.trim();
    if trimmed.is_empty() {
        return "workflow:empty".into();
    }
    if let Some(url) = strip_ascii_prefix_ignore_case(trimmed, "web:") {
        let body = sanitize_url_body(url);
        if body.is_empty() {
            return "web/redacted".into();
        }
        return format!("web/{body}");
    }
    if let Some(url) = strip_ascii_prefix_ignore_case(trimmed, "bookmark:") {
        let body = sanitize_url_body(url);
        if body.is_empty() {
            return "bookmark/redacted".into();
        }
        return format!("bookmark/{body}");
    }
    if let Some(raw_cmd) = strip_ascii_prefix_ignore_case(trimmed, "terminal:run:") {
        return format!("terminal/run/{}", short_sha256_prefix(raw_cmd.trim()));
    }
    if let Some(path) = strip_ascii_prefix_ignore_case(trimmed, "quicklook:") {
        return format!("quicklook/{}", short_sha256_prefix(path.trim()));
    }
    if strip_ascii_prefix_ignore_case(trimmed, "https://").is_some()
        || strip_ascii_prefix_ignore_case(trimmed, "http://").is_some()
    {
        let body = sanitize_url_body(trimmed);
        if body.is_empty() {
            return "web/redacted".into();
        }
        return format!("web/{body}");
    }
    if strip_ascii_prefix_ignore_case(trimmed, "calc:").is_some() {
        return "calc/result".into();
    }
    if let Some(rest) = strip_ascii_prefix_ignore_case(trimmed, "dict:") {
        return redact_dict_or_spell("dict", rest);
    }
    if let Some(rest) = strip_ascii_prefix_ignore_case(trimmed, "spell:") {
        return redact_dict_or_spell("spell", rest);
    }
    if strip_ascii_prefix_ignore_case(trimmed, "text:copy:").is_some() {
        return "clipboard/copy".into();
    }
    if let Some(rest) = strip_ascii_prefix_ignore_case(trimmed, "plugin:") {
        let sanitized = sanitize_plugin_workflow_rest(rest);
        let mut parts = Vec::new();
        for segment in sanitized.trim_end_matches(['/', '\\']).split(['/', '\\']) {
            if segment.is_empty() || segment == "." {
                continue;
            }
            if segment == ".." {
                parts.push("..".to_owned());
                continue;
            }
            parts.push(segment.replace(['*', '?', '['], "_"));
        }
        if parts.is_empty() {
            return "plugin:redacted".into();
        }
        return parts.join("/");
    }
    let trimmed = trimmed.trim_end_matches(['/', '\\']);
    let mut parts = Vec::new();
    for segment in trimmed.split(['/', '\\']) {
        if segment.is_empty() {
            continue;
        }
        if segment == ".." {
            // Preserve traversal marker so CapabilityBroker rejects it fail-closed.
            parts.push("..".to_owned());
            continue;
        }
        if segment == "." {
            continue;
        }
        let cleaned = segment.replace(['*', '?', '['], "_");
        parts.push(cleaned);
    }
    if parts.is_empty() {
        return "workflow/root".into();
    }
    let joined = parts.join("/");
    let bytes = joined.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        format!("drive_{}", joined.replacen(':', "", 1))
    } else {
        joined
    }
}

pub(super) fn build_action_request(
    workflow_id: &str,
    current_items: &[SearchItem],
    clipboard: &ClipboardVault,
    snippets: &SnippetStore,
) -> Result<ActionRequest, KernelError> {
    if workflow_id == "studio:open" {
        return Ok(ActionRequest {
            workflow_id: workflow_id.to_owned(),
            kind: ActionKind::OpenStudio,
            effect: ExecutionEffect::Pure,
        });
    }
    if let Some(name) = workflow_id.strip_prefix("app:forcequit:") {
        let clean = crate::dynamic_commands::validate_app_process_name(name)
            .map_err(|err| KernelError::Snapshot(err.into()))?;
        return Ok(ActionRequest {
            workflow_id: workflow_id.to_owned(),
            kind: ActionKind::QuitApp {
                name: clean,
                force: true,
            },
            effect: ExecutionEffect::Irreversible,
        });
    }
    if let Some(name) = workflow_id.strip_prefix("app:quit:") {
        let clean = crate::dynamic_commands::validate_app_process_name(name)
            .map_err(|err| KernelError::Snapshot(err.into()))?;
        return Ok(ActionRequest {
            workflow_id: workflow_id.to_owned(),
            kind: ActionKind::QuitApp {
                name: clean,
                force: false,
            },
            effect: ExecutionEffect::Reversible,
        });
    }
    if let Some(name) = workflow_id.strip_prefix("app:hide:") {
        let clean = crate::dynamic_commands::validate_app_process_name(name)
            .map_err(|err| KernelError::Snapshot(err.into()))?;
        return Ok(ActionRequest {
            workflow_id: workflow_id.to_owned(),
            kind: ActionKind::HideApp { name: clean },
            effect: ExecutionEffect::Reversible,
        });
    }
    if let Some(vol_path) = workflow_id.strip_prefix("volume:eject:") {
        let clean = crate::dynamic_commands::validate_eject_volume_path(vol_path)
            .map_err(|err| KernelError::Snapshot(err.into()))?;
        return Ok(ActionRequest {
            workflow_id: workflow_id.to_owned(),
            kind: ActionKind::EjectVolume { path: clean },
            effect: ExecutionEffect::Reversible,
        });
    }
    if let Some(scope) = workflow_id.strip_prefix("clipboard:clear:") {
        return Ok(ActionRequest {
            workflow_id: workflow_id.to_owned(),
            kind: ActionKind::ClearClipboard {
                scope: scope.to_owned(),
            },
            effect: ExecutionEffect::Irreversible,
        });
    }
    if let Some(word) = strip_ascii_prefix_ignore_case(workflow_id.trim(), "spell:copy:") {
        return Ok(ActionRequest {
            workflow_id: "spell:copy:<redacted>".into(),
            kind: ActionKind::CopyText {
                text: word.to_owned(),
                label: "拼写建议".into(),
            },
            effect: ExecutionEffect::Pure,
        });
    }
    if let Some(path) = workflow_id.strip_prefix("app:") {
        return Ok(ActionRequest {
            workflow_id: workflow_id.to_owned(),
            kind: ActionKind::OpenApp {
                path: path.to_owned(),
            },
            effect: ExecutionEffect::Reversible,
        });
    }
    if let Some(path) = workflow_id.strip_prefix("file:reveal:") {
        return Ok(ActionRequest {
            workflow_id: workflow_id.to_owned(),
            kind: ActionKind::RevealFile {
                path: path.to_owned(),
            },
            effect: ExecutionEffect::Reversible,
        });
    }
    if let Some(path) = workflow_id.strip_prefix("file:copy_path:") {
        return Ok(ActionRequest {
            workflow_id: workflow_id.to_owned(),
            kind: ActionKind::CopyText {
                text: path.to_owned(),
                label: "文件路径".into(),
            },
            effect: ExecutionEffect::Pure,
        });
    }
    if let Some(dir) = workflow_id.strip_prefix("file:open_terminal:") {
        return Ok(ActionRequest {
            workflow_id: workflow_id.to_owned(),
            kind: ActionKind::OpenTerminal {
                dir: dir.to_owned(),
            },
            effect: ExecutionEffect::Reversible,
        });
    }
    if let Some(path) = workflow_id.strip_prefix("file:trash:") {
        return Ok(ActionRequest {
            workflow_id: workflow_id.to_owned(),
            kind: ActionKind::TrashFile {
                path: path.to_owned(),
            },
            effect: ExecutionEffect::Irreversible,
        });
    }
    if let Some(path) = workflow_id
        .strip_prefix("file:open:")
        .or_else(|| workflow_id.strip_prefix("file:"))
    {
        return Ok(ActionRequest {
            workflow_id: workflow_id.to_owned(),
            kind: ActionKind::OpenFile {
                path: path.to_owned(),
            },
            effect: ExecutionEffect::Reversible,
        });
    }
    if let Some(value) = strip_ascii_prefix_ignore_case(workflow_id.trim(), "calc:") {
        let stripped = crate::calculator::strip_thousands_separators(value);
        return Ok(ActionRequest {
            workflow_id: "calc:<redacted>".into(),
            kind: ActionKind::CopyText {
                text: stripped,
                label: "计算结果".into(),
            },
            effect: ExecutionEffect::Pure,
        });
    }
    if let Some(word) = strip_ascii_prefix_ignore_case(workflow_id.trim(), "dict:copy:") {
        let definition = current_items
            .iter()
            .find(|item| item.id == workflow_id)
            .map(|item| item.content.clone())
            .filter(|text| !text.trim().is_empty())
            .ok_or_else(|| {
                KernelError::Snapshot(format!("dictionary definition not found for {word}"))
            })?;
        return Ok(ActionRequest {
            workflow_id: "dict:copy:<redacted>".into(),
            kind: ActionKind::CopyText {
                text: definition,
                label: format!("词典释义 ({word})"),
            },
            effect: ExecutionEffect::Pure,
        });
    }
    if let Some(text) = strip_ascii_prefix_ignore_case(workflow_id.trim(), "text:copy:") {
        return Ok(ActionRequest {
            workflow_id: "text:copy:<redacted>".into(),
            kind: ActionKind::CopyText {
                text: text.to_owned(),
                label: "文本".into(),
            },
            effect: ExecutionEffect::Pure,
        });
    }
    if workflow_id.starts_with("settings:") {
        let url = crate::system_settings::resolve_system_settings_url(workflow_id)?;
        return Ok(ActionRequest {
            workflow_id: workflow_id.to_owned(),
            kind: ActionKind::OpenSystemSettings { url },
            effect: ExecutionEffect::Reversible,
        });
    }
    if let Some(raw_url) = strip_ascii_prefix_ignore_case(workflow_id.trim(), "bookmark:") {
        let url = crate::executor_validation::validate_bookmark_url(raw_url)?;
        let kind = if url.starts_with("https://") {
            ActionKind::OpenUrl { url }
        } else {
            ActionKind::OpenBookmarkUrl { url }
        };
        return Ok(ActionRequest {
            workflow_id: normalize_scope_resource(workflow_id),
            kind,
            effect: ExecutionEffect::Reversible,
        });
    }
    if let Some(raw_cmd) = workflow_id.trim().strip_prefix("terminal:run:") {
        let command = crate::executor_validation::validate_terminal_command(raw_cmd)?;
        return Ok(ActionRequest {
            workflow_id: normalize_scope_resource(workflow_id),
            kind: ActionKind::RunTerminalCommand { command },
            effect: ExecutionEffect::Irreversible,
        });
    }
    if let Some(rest) = strip_ascii_prefix_ignore_case(workflow_id.trim(), "web:") {
        let url = if rest.contains("://") || rest.contains(':') {
            rest.to_owned()
        } else {
            current_items
                .iter()
                .find(|item| item.id == workflow_id)
                .map(|item| item.content.clone())
                .unwrap_or_else(|| rest.to_owned())
        };
        return Ok(ActionRequest {
            workflow_id: normalize_scope_resource(workflow_id),
            kind: ActionKind::OpenUrl { url },
            effect: ExecutionEffect::Reversible,
        });
    }
    if let Some(record_id) = workflow_id.strip_prefix("clipboard:destroy:") {
        return Ok(ActionRequest {
            workflow_id: workflow_id.to_owned(),
            kind: ActionKind::DeleteClipboardRecord {
                record_id: record_id.to_owned(),
            },
            effect: ExecutionEffect::Irreversible,
        });
    }
    if let Some(clip_id) = workflow_id.strip_prefix("clipboard:") {
        let text = clipboard.paste_plain_text(clip_id)?;
        return Ok(ActionRequest {
            workflow_id: workflow_id.to_owned(),
            kind: ActionKind::CopyText {
                text,
                label: "剪贴板条目".into(),
            },
            effect: ExecutionEffect::Pure,
        });
    }
    if let Some(snippet_id) = workflow_id.strip_prefix("snippet:") {
        let clip_history = clipboard.recent_plain_texts(16);
        let expanded = snippets
            .expand_with_history(snippet_id, &clip_history, None)
            .ok_or_else(|| KernelError::Snapshot(format!("snippet not found: {snippet_id}")))?;
        return Ok(ActionRequest {
            workflow_id: workflow_id.to_owned(),
            kind: ActionKind::CopyText {
                text: expanded.text,
                label: "Snippet".into(),
            },
            effect: ExecutionEffect::Pure,
        });
    }
    if let Some(command) = find_system_command(workflow_id) {
        let effect = match command.effect() {
            EffectLevel::Pure => ExecutionEffect::Pure,
            EffectLevel::Reversible => ExecutionEffect::Reversible,
            EffectLevel::Compensable => ExecutionEffect::Compensable,
            EffectLevel::Irreversible => ExecutionEffect::Irreversible,
        };
        return Ok(ActionRequest {
            workflow_id: command.id().to_owned(),
            kind: ActionKind::SystemCommand {
                command: command.id().to_owned(),
            },
            effect,
        });
    }
    if let Some(raw_cmd) = workflow_id.strip_prefix("system:") {
        return Ok(ActionRequest {
            workflow_id: workflow_id.to_owned(),
            kind: ActionKind::SystemCommand {
                command: raw_cmd.to_owned(),
            },
            effect: ExecutionEffect::Reversible,
        });
    }
    Ok(ActionRequest {
        workflow_id: workflow_id.to_owned(),
        kind: ActionKind::Workflow {
            workflow_id: workflow_id.to_owned(),
        },
        effect: ExecutionEffect::Pure,
    })
}

pub(crate) fn file_buffer_authorization_request(
    workflow_id: &str,
    paths: &[std::path::PathBuf],
) -> Result<AuthorizationRequest, KernelError> {
    if paths.is_empty() {
        return Err(KernelError::Snapshot(
            "file buffer is empty for batch action".into(),
        ));
    }
    let (capability_name, action_tag, effect, scope_kind) = match workflow_id {
        "file_buffer:open" => (
            "workflow.execute",
            "batch_open",
            EffectClass::Reversible,
            "open",
        ),
        "file_buffer:reveal" => (
            "workflow.execute",
            "batch_reveal",
            EffectClass::Reversible,
            "reveal",
        ),
        "file_buffer:copy_paths" => (
            "workflow.execute",
            "batch_copy_paths",
            EffectClass::Pure,
            "copy_paths",
        ),
        "file_buffer:trash" => (
            "file.trash",
            "batch_trash",
            EffectClass::Irreversible,
            "trash",
        ),
        _ => {
            return Err(KernelError::Snapshot(format!(
                "unknown file_buffer action: {workflow_id}"
            )));
        }
    };
    let is_batch = paths.len() > 1 || workflow_id == "file_buffer:trash";
    let metadata = WorkflowTrustMetadata::builtin().with_batch(is_batch);
    let workflow_spec_sha256 = metadata.workflow_spec_sha256()?;
    let dependency_lock_hash = metadata.dependency_lock_sha256()?;
    let mut normalized_paths = Vec::with_capacity(paths.len());
    for path in paths {
        let s = path.to_string_lossy().into_owned();
        if s.trim().is_empty()
            || s.contains('\0')
            || path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(KernelError::Snapshot(
                "invalid path in file buffer action".into(),
            ));
        }
        normalized_paths.push(s);
    }
    normalized_paths.sort();
    let digest = canonical_sha256(serde_json::json!({ "paths": &normalized_paths }))?;
    let short = digest
        .strip_prefix("sha256:")
        .unwrap_or(&digest)
        .chars()
        .take(16)
        .collect::<String>();
    let resource = format!("file_buffer/{scope_kind}/{short}");
    let normalized_params = canonicalize_json(serde_json::json!({
        "action": action_tag,
        "count": normalized_paths.len(),
        "origin": "builtin",
        "paths": normalized_paths,
        "target": &resource,
    }));
    let workflow_hash = canonical_sha256(serde_json::json!({
        "capability": capability_name,
        "parameters": &normalized_params,
        "resource_scope": &resource,
        "workflow_id": workflow_id,
        "workflow_spec_sha256": &workflow_spec_sha256,
    }))?;
    let request = AuthorizationRequest {
        capability: Capability {
            name: capability_name.into(),
            parameters: normalized_params,
        },
        resource,
        effect,
        sensitive: false,
        batch: is_batch,
        cross_boundary_write: false,
        workflow_hash,
        dependency_lock_hash,
        signer: metadata.signer,
        policy_version: metadata.policy_version,
    };
    validate_authorization_request(&request)?;
    Ok(request)
}

pub(super) fn snapshot_for(
    sequence: u64,
    keyboard: KeyboardState,
    theme: &ThemeTokens,
    query: &str,
    items: &[SearchItem],
    file_buffer_chip: Option<&str>,
    file_buffer_paths: &[std::path::PathBuf],
) -> UiStateSnapshot {
    crate::ui::list_snapshot(
        sequence,
        keyboard,
        theme,
        query,
        items,
        file_buffer_chip,
        file_buffer_paths,
    )
}

pub(super) fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(crate) fn should_record_frecency(workflow_id: &str) -> bool {
    let trimmed = workflow_id.trim();
    if trimmed.is_empty()
        || strip_ascii_prefix_ignore_case(trimmed, "calc:").is_some()
        || strip_ascii_prefix_ignore_case(trimmed, "dict:").is_some()
        || strip_ascii_prefix_ignore_case(trimmed, "spell:").is_some()
        || strip_ascii_prefix_ignore_case(trimmed, "text:copy:").is_some()
        || strip_ascii_prefix_ignore_case(trimmed, "terminal:").is_some()
        || strip_ascii_prefix_ignore_case(trimmed, "clipboard:clear:").is_some()
        || strip_ascii_prefix_ignore_case(trimmed, "dir:previous:").is_some()
    {
        return false;
    }
    let is_web_or_url = strip_ascii_prefix_ignore_case(trimmed, "web:").is_some()
        || strip_ascii_prefix_ignore_case(trimmed, "bookmark:").is_some()
        || strip_ascii_prefix_ignore_case(trimmed, "https://").is_some()
        || strip_ascii_prefix_ignore_case(trimmed, "http://").is_some();
    if is_web_or_url && trimmed.contains(['?', '#', '@']) {
        return false;
    }
    if strip_ascii_prefix_ignore_case(trimmed, "plugin:").is_some()
        && trimmed.contains(['?', '#', '@'])
    {
        return false;
    }
    true
}

pub(super) fn format_directory_query(path: &str) -> String {
    if path.ends_with('/') {
        path.to_owned()
    } else {
        format!("{path}/")
    }
}
