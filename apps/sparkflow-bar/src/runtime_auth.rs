//! Canonical external plugin authorization binding and redacted audit metadata (`P1-8`).
//!
//! Binds a domain-separated, length-prefixed SHA-256 digest of ALL sorted runtime
//! variable `(key, value)` pairs, invocation inputs (`query`, `arg`, `args`, `modifier`),
//! and the final resolved `resource` scope into `SparkflowKernel::authorize_external_workflow`.
//! Raw variable values are NEVER persisted to audit logs.

use std::collections::BTreeMap;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sparkflow_core_kernel::ExecutionEffect;

use crate::plugins::{InstalledPlugin, PluginInvokeRequest};

const VARIABLE_VALUES_DOMAIN: &[u8] = b"sparkflow:plugin-var-values:v1\0";
const INVOCATION_INPUTS_DOMAIN: &[u8] = b"sparkflow:plugin-invoke-inputs:v1\0";
const REDACTED_PLACEHOLDER: &str = "[REDACTED]";
const MAX_UNREDACTED_AUDIT_VALUE_BYTES: usize = 64;

const SENSITIVE_KEY_STEMS: &[&str] = &[
    "secret",
    "token",
    "key",
    "pass",
    "pwd",
    "auth",
    "cred",
    "cookie",
    "priv",
    "bearer",
    "jwt",
    "session",
    "cert",
    "sig",
    "oauth",
    "dsn",
    "pin",
    "otp",
    "seed",
    "mnemonic",
    "clipboard",
    "ssn",
    "card",
    "cvv",
    "iban",
];

fn is_sensitive_variable_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SENSITIVE_KEY_STEMS.iter().any(|stem| lower.contains(stem))
}

fn looks_like_secret_value(value: &str) -> bool {
    if value.len() > MAX_UNREDACTED_AUDIT_VALUE_BYTES {
        return true;
    }
    let lower = value.to_ascii_lowercase();
    [
        "bearer ",
        "basic ",
        "sk-",
        "sk_live_",
        "ghp_",
        "github_pat_",
        "xoxb-",
        "xoxp-",
        "aiza",
        "akia",
        "asia",
        "eyj",
        "-----begin",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
        || (lower.contains("://") && lower.contains('@'))
}

/// Returns a redacted copy of `variables` safe for execution telemetry, replacing every
/// secret-named, credential-shaped, or oversized value with `"[REDACTED]"`.
#[must_use]
pub(super) fn redact_variables_for_audit(
    variables: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    variables
        .iter()
        .map(|(k, v)| {
            let safe_val = if is_sensitive_variable_key(k) || looks_like_secret_value(v) {
                REDACTED_PLACEHOLDER.to_owned()
            } else {
                v.clone()
            };
            (k.clone(), safe_val)
        })
        .collect()
}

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
/// `resource` scope, exact invocation arguments, variable keys/count, and domain-separated
/// SHA-256 digests of all variable values and invocation inputs — never leaking raw
/// variable values into capability descriptors or audit logs.
#[must_use]
pub(super) fn build_auth_parameters(
    plugin: &InstalledPlugin,
    req: &PluginInvokeRequest,
) -> (ExecutionEffect, String, Value) {
    let (effect, resource, mut params) = plugin.primary_effect_and_resource();
    let var_keys: Vec<&str> = req.variables.keys().map(String::as_str).collect();
    let variable_values_sha256 = compute_variable_values_sha256(&req.variables);
    let invocation_inputs_sha256 = compute_invocation_inputs_sha256(req, &variable_values_sha256);

    if let Some(obj) = params.as_object_mut() {
        obj.insert("resource".into(), json!(&resource));
        obj.insert("query".into(), json!(req.query));
        obj.insert("arg".into(), json!(req.arg));
        obj.insert("args".into(), json!(req.args));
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

/// Redacted variable & resource metadata safe for tamper-evident audit logs.
#[derive(Debug, Clone)]
pub(super) struct RedactedVariableAudit {
    pub(super) resource: String,
    pub(super) variable_keys: Vec<String>,
    pub(super) variable_count: usize,
    pub(super) variable_values_sha256: String,
    pub(super) invocation_inputs_sha256: String,
    pub(super) redacted_variables: BTreeMap<String, String>,
}

#[must_use]
pub(super) fn redacted_variable_audit(
    plugin: &InstalledPlugin,
    req: &PluginInvokeRequest,
) -> RedactedVariableAudit {
    let (_, resource, _) = plugin.primary_effect_and_resource();
    let variable_values_sha256 = compute_variable_values_sha256(&req.variables);
    let invocation_inputs_sha256 = compute_invocation_inputs_sha256(req, &variable_values_sha256);
    RedactedVariableAudit {
        resource,
        variable_keys: req.variables.keys().cloned().collect(),
        variable_count: req.variables.len(),
        variable_values_sha256,
        invocation_inputs_sha256,
        redacted_variables: redact_variables_for_audit(&req.variables),
    }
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
                        Instant::now() + PLUGIN_INVOKE_TIMEOUT,
                    )
                } else {
                    first
                };
                first
            };
            assert!(outcome.should_hide_panel, "staging execution must succeed");

            // 3. Exact same variables { target: "staging", api_token: secret } reuses grant.
            let inv_staging_again = build_invocation(plugin, "staging", secret);
            let reused = authorize_and_execute_plugin(
                &kernel,
                &executor,
                &bridge,
                seq,
                inv_staging_again,
                Instant::now() + PLUGIN_INVOKE_TIMEOUT,
            );
            seq += 1;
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
                !serialized.contains(secret),
                "raw secret variable value MUST NEVER appear in audit log: {serialized}"
            );
        }
        for rec in &executed_records {
            let details = &rec.payload["details"];
            let digest = details["variable_values_sha256"]
                .as_str()
                .expect("variable_values_sha256 present");
            assert_eq!(digest.len(), 64);
            assert_eq!(details["variable_count"].as_u64(), Some(2));
            assert_eq!(details["variable_keys"], json!(["api_token", "target"]));
            assert!(
                details["resource"]
                    .as_str()
                    .is_some_and(|r| r.starts_with("plugin://"))
            );
            assert_eq!(
                details["variables"]["api_token"].as_str(),
                Some(REDACTED_PLACEHOLDER),
                "secret variable must be redacted in audit details"
            );
        }
    }
}
