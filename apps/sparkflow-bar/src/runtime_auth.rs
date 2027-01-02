//! Canonical external plugin authorization binding, `GrantApprovalSource` enforcement
//! (`P0-2`), and zero-plaintext SHA-256 audit metadata (`P1-8`, `P1-18`).
//!
//! Binds domain-separated, length-prefixed SHA-256 digests of ALL sorted runtime
//! variable `(key, value)` pairs, invocation inputs (`query`, `arg`, `args`, `modifier`,
//! `copy_text`), and the final resolved `resource` scope into
//! `SparkflowKernel::authorize_external_workflow`. Raw user inputs, plugin outputs,
//! copy payloads, events, and variable values are NEVER persisted to audit logs.

use std::collections::BTreeMap;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sparkflow_core_kernel::{
    ExecutionEffect, GrantApprovalSource, WorkflowTrustMetadata, capability_floor_effect,
    is_inherently_sensitive_capability,
};

use crate::plugins::{InstalledPlugin, PluginInvokeRequest, PluginKind};

const QUERY_DOMAIN: &[u8] = b"sparkflow:plugin-query:v1\0";
const ARG_DOMAIN: &[u8] = b"sparkflow:plugin-arg:v1\0";
const ARGS_DOMAIN: &[u8] = b"sparkflow:plugin-args:v1\0";
const COPY_TEXT_DOMAIN: &[u8] = b"sparkflow:plugin-copy-text:v1\0";
const OUTPUT_TEXT_DOMAIN: &[u8] = b"sparkflow:plugin-output-text:v1\0";
const EVENTS_DOMAIN: &[u8] = b"sparkflow:plugin-events:v1\0";
const VARIABLE_VALUES_DOMAIN: &[u8] = b"sparkflow:plugin-var-values:v1\0";
const INVOCATION_INPUTS_DOMAIN: &[u8] = b"sparkflow:plugin-invoke-inputs:v1\0";
const MAX_AUDIT_ERROR_BYTES: usize = 256;

fn update_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

fn update_opt_str(hasher: &mut Sha256, value: Option<&str>) {
    match value {
        Some(text) => {
            hasher.update([1_u8]);
            update_len_prefixed(hasher, text.as_bytes());
        }
        None => hasher.update([0_u8]),
    }
}

fn compute_text_sha256(domain: &[u8], text: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    update_len_prefixed(&mut hasher, text.as_bytes());
    hex::encode(hasher.finalize())
}

fn compute_strings_sha256(domain: &[u8], items: &[String]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update((items.len() as u64).to_be_bytes());
    for item in items {
        update_len_prefixed(&mut hasher, item.as_bytes());
    }
    hex::encode(hasher.finalize())
}

fn bound_audit_error(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() <= MAX_AUDIT_ERROR_BYTES {
        return trimmed.to_owned();
    }
    let mut end = MAX_AUDIT_ERROR_BYTES;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &trimmed[..end])
}

pub(super) fn plugin_kind_label(kind: &PluginKind) -> &'static str {
    match kind {
        PluginKind::Wasm { .. } => "wasm",
        PluginKind::Workflow { .. } => "workflow",
        PluginKind::ScriptFilter { .. } => "script_filter",
    }
}

/// Returns `true` iff invoking `plugin` requires an explicit user-approved grant
/// (`GrantApprovalSource::UserApproved` + `user-grant-*` ID) rather than a static pure allow.
#[must_use]
pub(super) fn requires_user_approval(
    plugin: &InstalledPlugin,
    trust: &WorkflowTrustMetadata,
) -> bool {
    let pure_floor = capability_floor_effect("pure.compute");
    let has_non_pure_or_sensitive_cap = plugin
        .trust
        .capabilities
        .iter()
        .chain(trust.capabilities.iter())
        .any(|cap| {
            let trimmed = cap.trim();
            !trimmed.is_empty()
                && (capability_floor_effect(trimmed) != pure_floor
                    || is_inherently_sensitive_capability(trimmed))
        });
    plugin.trust.effect != ExecutionEffect::Pure
        || plugin.trust.sensitive
        || plugin.trust.batch
        || plugin.trust.cross_boundary_write
        || trust.sensitive
        || trust.batch
        || trust.cross_boundary_write
        || has_non_pure_or_sensitive_cap
}

/// Enforces `P0-2` fail-closed grant provenance before any plugin execution or side effect.
pub(super) fn enforce_grant_approval(
    plugin: &InstalledPlugin,
    trust: &WorkflowTrustMetadata,
    grant_id: &str,
    approval_source: GrantApprovalSource,
) -> Result<(), &'static str> {
    let trimmed = grant_id.trim();
    if trimmed.is_empty() {
        return Err("missing_grant_id");
    }
    if requires_user_approval(plugin, trust) {
        if approval_source != GrantApprovalSource::UserApproved {
            return Err("user_approval_source_required");
        }
        if !trimmed.starts_with("user-grant-") {
            return Err("user_grant_id_prefix_required");
        }
        return Ok(());
    }
    match approval_source {
        GrantApprovalSource::UserApproved if trimmed.starts_with("user-grant-") => Ok(()),
        GrantApprovalSource::StaticAllowed if trimmed.starts_with("external-static:") => Ok(()),
        GrantApprovalSource::UserApproved => Err("user_grant_id_prefix_required"),
        GrantApprovalSource::StaticAllowed => Err("static_grant_id_prefix_required"),
    }
}

/// Computes a domain-separated, length-prefixed SHA-256 hex digest over sorted
/// `(key, value)` pairs of all runtime variables.
#[must_use]
pub(super) fn compute_variable_values_sha256(variables: &BTreeMap<String, String>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(VARIABLE_VALUES_DOMAIN);
    hasher.update((variables.len() as u64).to_be_bytes());
    for (key, value) in variables {
        update_len_prefixed(&mut hasher, key.as_bytes());
        update_len_prefixed(&mut hasher, value.as_bytes());
    }
    hex::encode(hasher.finalize())
}

/// Computes a domain-separated, length-prefixed SHA-256 hex digest over all effective
/// invocation inputs (`query`, `arg`, `args`, `modifier`, `copy_text`) plus the canonical
/// `variable_values_sha256` digest.
#[must_use]
pub(super) fn compute_invocation_inputs_sha256(
    req: &PluginInvokeRequest,
    variable_values_sha256: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(INVOCATION_INPUTS_DOMAIN);
    update_len_prefixed(&mut hasher, req.query.as_bytes());
    update_len_prefixed(&mut hasher, req.arg.as_bytes());
    hasher.update((req.args.len() as u64).to_be_bytes());
    for item in &req.args {
        update_len_prefixed(&mut hasher, item.as_bytes());
    }
    update_opt_str(&mut hasher, req.modifier.as_deref());
    update_opt_str(&mut hasher, req.copy_text.as_deref());
    update_len_prefixed(&mut hasher, variable_values_sha256.as_bytes());
    hex::encode(hasher.finalize())
}

/// Builds canonical external authorization parameters binding the final resolved
/// `resource` scope, exact invocation digests, variable keys/count, and domain-separated
/// SHA-256 digests of all variable values and invocation inputs — never leaking raw
/// user text or variable values into capability descriptors or audit logs.
#[must_use]
pub(super) fn build_auth_parameters(
    plugin: &InstalledPlugin,
    req: &PluginInvokeRequest,
) -> (ExecutionEffect, String, Value) {
    let (effect, resource, mut params) = plugin.primary_effect_and_resource();
    let var_keys: Vec<&str> = req.variables.keys().map(String::as_str).collect();
    let variable_values_sha256 = compute_variable_values_sha256(&req.variables);
    let invocation_inputs_sha256 = compute_invocation_inputs_sha256(req, &variable_values_sha256);
    let args_bytes: usize = req.args.iter().map(String::len).sum();

    if let Some(obj) = params.as_object_mut() {
        obj.insert("resource".into(), json!(&resource));
        obj.insert("query_bytes".into(), json!(req.query.len()));
        obj.insert(
            "query_sha256".into(),
            json!(compute_text_sha256(QUERY_DOMAIN, &req.query)),
        );
        obj.insert("arg_bytes".into(), json!(req.arg.len()));
        obj.insert(
            "arg_sha256".into(),
            json!(compute_text_sha256(ARG_DOMAIN, &req.arg)),
        );
        obj.insert("args_count".into(), json!(req.args.len()));
        obj.insert("args_bytes".into(), json!(args_bytes));
        obj.insert(
            "args_sha256".into(),
            json!(compute_strings_sha256(ARGS_DOMAIN, &req.args)),
        );
        obj.insert("modifier".into(), json!(req.modifier));
        obj.insert("variable_keys".into(), json!(var_keys));
        obj.insert("variable_count".into(), json!(req.variables.len()));
        obj.insert(
            "variable_values_sha256".into(),
            json!(variable_values_sha256),
        );
        obj.insert(
            "invocation_inputs_sha256".into(),
            json!(invocation_inputs_sha256),
        );
    }
    (effect, resource, params)
}

/// Strictly zero-plaintext audit details for `external_workflow.executed` (`P0-2`, `P1-18`).
pub(super) struct ExecutionAuditInput<'a> {
    pub(super) plugin: &'a InstalledPlugin,
    pub(super) req: &'a PluginInvokeRequest,
    pub(super) grant_id: &'a str,
    pub(super) approval_source: GrantApprovalSource,
    pub(super) used_wasm_host: bool,
    pub(super) executed: bool,
    pub(super) output_text: &'a str,
    pub(super) copy_text: Option<&'a str>,
    pub(super) events: &'a [String],
    pub(super) error: Option<&'a str>,
    pub(super) copy_error: Option<&'a str>,
}

/// Constructs a zero-plaintext, bounded audit payload containing structural metadata,
/// byte lengths, counts, and domain-separated SHA-256 digests (`P1-18`).
#[must_use]
pub(super) fn build_execution_audit_details(input: &ExecutionAuditInput<'_>) -> Value {
    let (_, resource, _) = input.plugin.primary_effect_and_resource();
    let variable_keys: Vec<&str> = input.req.variables.keys().map(String::as_str).collect();
    let variable_values_sha256 = compute_variable_values_sha256(&input.req.variables);
    let invocation_inputs_sha256 =
        compute_invocation_inputs_sha256(input.req, &variable_values_sha256);
    let args_bytes: usize = input.req.args.iter().map(String::len).sum();
    let copy_bytes = input.copy_text.map_or(0, str::len);
    let copy_sha256 = input
        .copy_text
        .map(|text| compute_text_sha256(COPY_TEXT_DOMAIN, text));

    let mut details = json!({
        "plugin_id": input.plugin.id,
        "kind": plugin_kind_label(&input.plugin.kind),
        "grant_id": input.grant_id,
        "approval_source": input.approval_source,
        "resource": resource,
        "used_wasm_host": input.used_wasm_host,
        "wasm_workflow_hash": input.plugin.trust.wasm_workflow_hash,
        "resolved_interpreter_path": input
            .plugin
            .trust
            .resolved_interpreter_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        "resolved_interpreter_sha256": input.plugin.trust.resolved_interpreter_sha256,
        "executed": input.executed,
        "modifier": input.req.modifier,
        "arg_bytes": input.req.arg.len(),
        "arg_sha256": compute_text_sha256(ARG_DOMAIN, &input.req.arg),
        "args_count": input.req.args.len(),
        "args_bytes": args_bytes,
        "args_sha256": compute_strings_sha256(ARGS_DOMAIN, &input.req.args),
        "copy_bytes": copy_bytes,
        "copy_sha256": copy_sha256,
        "output_bytes": input.output_text.len(),
        "output_sha256": compute_text_sha256(OUTPUT_TEXT_DOMAIN, input.output_text),
        "events_count": input.events.len(),
        "events_sha256": compute_strings_sha256(EVENTS_DOMAIN, input.events),
        "variable_keys": variable_keys,
        "variable_count": input.req.variables.len(),
        "variable_values_sha256": variable_values_sha256,
        "invocation_inputs_sha256": invocation_inputs_sha256,
    });
    if let Some(obj) = details.as_object_mut() {
        if let Some(err) = input.error {
            obj.insert("error".into(), json!(bound_audit_error(err)));
        }
        if let Some(copy_err) = input.copy_error {
            obj.insert("copy_error".into(), json!(bound_audit_error(copy_err)));
        }
    }
    details
}

#[cfg(test)]
mod tests {
    use super::super::{
        ExternalDispatchResult, PLUGIN_INVOKE_TIMEOUT, PendingPluginInvocation,
        authorize_and_execute_plugin, execute_authorized_plugin,
    };
    use super::*;
    use crate::plugins::{PluginRegistry, WarmPluginBridge};
    use sparkflow_core_kernel::{
        KernelConfig, PermissionChoice, RecordingExecutor, SparkflowKernel,
    };
    use std::fs;
    use std::time::Instant;

    #[test]
    fn variable_values_digest_is_domain_separated_and_collision_resistant() {
        let mut a = BTreeMap::new();
        a.insert("target".into(), "staging".into());
        let mut b = BTreeMap::new();
        b.insert("target".into(), "production".into());
        let digest_a = compute_variable_values_sha256(&a);
        let digest_b = compute_variable_values_sha256(&b);
        assert_eq!(digest_a.len(), 64);
        assert_eq!(digest_b.len(), 64);
        assert_ne!(
            digest_a, digest_b,
            "same variable keys with different values must produce different digests"
        );

        // Length-prefixing prevents concatenation boundary collisions ("a"+"bc" != "ab"+"c").
        let mut c = BTreeMap::new();
        c.insert("a".into(), "bc".into());
        let mut d = BTreeMap::new();
        d.insert("ab".into(), "c".into());
        assert_ne!(
            compute_variable_values_sha256(&c),
            compute_variable_values_sha256(&d)
        );
    }

    fn make_irreversible_plugin(root: &std::path::Path, dir_name: &str, id: &str, keyword: &str) {
        #[cfg(unix)]
        let (interp, file, body) = ("/bin/sh", "run.sh", "#!/bin/sh\nprintf 'DEPLOY_OK'\n");
        #[cfg(windows)]
        let (interp, file, body) = ("python3", "run.py", "print('DEPLOY_OK')\n");

        let dir = root.join(dir_name);
        fs::create_dir_all(&dir).expect("create plugin dir");
        fs::write(dir.join(file), body).expect("write script");
        fs::write(
            dir.join("workflow.toml"),
            format!(
                "schema_version = 1\nid = \"{id}\"\nname = \"Deploy\"\nkeyword = \"{keyword}\"\ndescription = \"Irreversible deploy\"\nscript = \"{file}\"\ninterpreter = \"{interp}\"\n[[nodes]]\nid = \"step\"\ntype = \"script\"\neffect = \"irreversible\"\n"
            ),
        )
        .expect("write manifest");
    }

    fn build_invocation(
        plugin: &InstalledPlugin,
        target_value: &str,
        secret_value: &str,
    ) -> Box<PendingPluginInvocation> {
        let mut variables = BTreeMap::new();
        variables.insert("target".into(), target_value.into());
        variables.insert("api_token".into(), secret_value.into());
        Box::new(PendingPluginInvocation {
            plugin: plugin.clone(),
            request: PluginInvokeRequest {
                query: "deploy".into(),
                arg: "run".into(),
                args: vec!["run".into()],
                variables,
                modifier: None,
                copy_text: None,
            },
            workflow_id: format!("plugin:{}", plugin.id),
            trust: plugin.trust_metadata().expect("trust metadata"),
            has_explicit_item_meta: true,
        })
    }

    #[test]
    fn session_and_scoped_grants_reject_changed_variable_values_and_redact_audit_logs() {
        let (data_dir, plugins_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        make_irreversible_plugin(plugins_dir.path(), "deploy-sess", "irr.deploy.sess", "ds");
        make_irreversible_plugin(
            plugins_dir.path(),
            "deploy-scoped",
            "irr.deploy.scoped",
            "dc",
        );

        let reg = PluginRegistry::scan_with_wasm_host(plugins_dir.path(), None);
        assert_eq!(reg.len(), 2, "warnings: {:?}", reg.warnings());
        let sess_plugin = reg
            .plugins()
            .iter()
            .find(|p| p.id == "irr.deploy.sess")
            .unwrap()
            .clone();
        let scoped_plugin = reg
            .plugins()
            .iter()
            .find(|p| p.id == "irr.deploy.scoped")
            .unwrap()
            .clone();
        let bridge = WarmPluginBridge::with_options(reg, 2, None);
        let kernel = SparkflowKernel::open(KernelConfig::new(data_dir.path())).unwrap();
        let executor = RecordingExecutor::new();

        let secret = "TOP_SECRET_API_TOKEN_DO_NOT_LOG_987654";
        let mut seq = 1_u64;

        for (plugin, choice) in [
            (&sess_plugin, PermissionChoice::SessionTtl),
            (&scoped_plugin, PermissionChoice::ScopedTrust),
        ] {
            // 1. First invocation for target="staging" must require confirmation.
            let inv_staging = build_invocation(plugin, "staging", secret);
            let ExternalDispatchResult::ConfirmationRequired { pending, .. } =
                authorize_and_execute_plugin(
                    &kernel,
                    &executor,
                    &bridge,
                    seq,
                    inv_staging,
                    Instant::now() + PLUGIN_INVOKE_TIMEOUT,
                )
            else {
                panic!("irreversible plugin must require ConfirmationRequired");
            };
            seq += 1;

            // 2. Grant SessionTtl or ScopedTrust for target="staging" and execute.
            #[cfg(windows)]
            if let Some(py) = plugin.trust.resolved_interpreter_path.as_deref() {
                let _ = std::process::Command::new(py)
                    .args(["-I", "-B", "-S", "-c", "pass"])
                    .output();
            }
            kernel.confirm_pending(seq, choice).expect("confirm grant");
            seq += 1;
            let approved = kernel
                .take_approved_external_workflow()
                .expect("approved workflow");
            let outcome = {
                let first = execute_authorized_plugin(
                    &kernel,
                    &executor,
                    &bridge,
                    &pending,
                    &approved.grant_id,
                    approved.approval_source,
                    Instant::now() + PLUGIN_INVOKE_TIMEOUT,
                );
                #[cfg(windows)]
                let first = if !first.should_hide_panel {
                    std::thread::sleep(std::time::Duration::from_millis(25));
                    execute_authorized_plugin(
                        &kernel,
                        &executor,
                        &bridge,
                        &pending,
                        &approved.grant_id,
                        approved.approval_source,
                        Instant::now() + PLUGIN_INVOKE_TIMEOUT,
                    )
                } else {
                    first
                };
                first
            };
            assert!(outcome.should_hide_panel, "staging execution must succeed");

            // 3. Exact same variables { target: "staging", api_token: secret } reuses grant.
            let mut reused = None;
            for _ in 0..4 {
                let inv_staging_again = build_invocation(plugin, "staging", secret);
                let attempt = authorize_and_execute_plugin(
                    &kernel,
                    &executor,
                    &bridge,
                    seq,
                    inv_staging_again,
                    Instant::now() + PLUGIN_INVOKE_TIMEOUT,
                );
                seq += 1;
                let transient_timeout = matches!(
                    attempt,
                    ExternalDispatchResult::Executed { ref outcome, .. }
                        if !outcome.should_hide_panel && outcome.message.contains("timed out")
                );
                reused = Some(attempt);
                if !transient_timeout {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            let reused = reused.expect("reused attempt");
            assert!(
                matches!(reused, ExternalDispatchResult::Executed { ref outcome, .. } if outcome.should_hide_panel),
                "identical variables should reuse {choice:?} grant"
            );

            // 4. SAME variable keys, DIFFERENT value { target: "production" } MUST NOT reuse grant!
            let inv_prod = build_invocation(plugin, "production", secret);
            let prod_res = authorize_and_execute_plugin(
                &kernel,
                &executor,
                &bridge,
                seq,
                inv_prod,
                Instant::now() + PLUGIN_INVOKE_TIMEOUT,
            );
            seq += 1;
            assert!(
                matches!(
                    prod_res,
                    ExternalDispatchResult::Denied(_)
                        | ExternalDispatchResult::ConfirmationRequired { .. }
                ),
                "grant for target=staging MUST NOT be reused for target=production ({choice:?})"
            );
        }

        // 5. Auth parameters must bind variable_values_sha256 + resource with ZERO raw values.
        let (_, bound_res, bound_params) = build_auth_parameters(
            &sess_plugin,
            &build_invocation(&sess_plugin, "staging", secret).request,
        );
        let serialized_auth = serde_json::to_string(&bound_params).expect("serialize auth params");
        assert!(bound_res.starts_with("plugin://"));
        assert_eq!(bound_params["resource"].as_str(), Some(bound_res.as_str()));
        assert!(
            !serialized_auth.contains(secret) && !serialized_auth.contains("staging"),
            "authorization params must never include raw variable values: {serialized_auth}"
        );

        // 6. Audit log MUST contain redacted variable_values_sha256 + variable_keys and NEVER raw secrets!
        let records = kernel
            .audit_log()
            .query(&Default::default())
            .expect("read audit log");
        let executed_records: Vec<_> = records
            .iter()
            .filter(|r| r.event_type == "external_workflow.executed")
            .collect();
        assert!(
            !executed_records.is_empty(),
            "expected external_workflow.executed audit records"
        );
        for rec in &records {
            let serialized = serde_json::to_string(rec).expect("serialize audit record");
            assert!(
                !serialized.contains(secret) && !serialized.contains("DEPLOY_OK"),
                "raw secret or plugin output plaintext MUST NEVER appear in audit log: {serialized}"
            );
        }
        let mut succeeded_audit_count = 0_usize;
        for rec in &executed_records {
            let details = &rec.payload["details"];
            let digest = details["variable_values_sha256"]
                .as_str()
                .expect("variable_values_sha256 present");
            assert_eq!(digest.len(), 64);
            assert_eq!(details["variable_count"].as_u64(), Some(2));
            assert_eq!(details["variable_keys"], json!(["api_token", "target"]));
            assert_eq!(details["approval_source"].as_str(), Some("user_approved"));
            let was_executed = details["executed"].as_bool() == Some(true);
            let was_transient_timeout = details["executed"].as_bool() == Some(false)
                && details["error"]
                    .as_str()
                    .is_some_and(|e| e.contains("timed out"));
            assert!(
                was_executed || was_transient_timeout,
                "unexpected audit execution outcome: {details}"
            );
            if was_executed {
                succeeded_audit_count += 1;
            }
            assert!(
                details["resource"]
                    .as_str()
                    .is_some_and(|r| r.starts_with("plugin://"))
            );
            for forbidden in [
                "variables",
                "arg",
                "args",
                "copy_text",
                "output_text",
                "events",
            ] {
                assert!(
                    details.get(forbidden).is_none(),
                    "raw field `{forbidden}` must never be persisted in audit details: {details}"
                );
            }
            assert_eq!(details["arg_sha256"].as_str().map(str::len), Some(64));
            assert_eq!(details["output_sha256"].as_str().map(str::len), Some(64));
            assert_eq!(details["events_sha256"].as_str().map(str::len), Some(64));
        }
        assert!(
            succeeded_audit_count >= 4,
            "expected >= 4 successful audited executions (SessionTtl + ScopedTrust initial & reuse), got {succeeded_audit_count}"
        );
    }
}
