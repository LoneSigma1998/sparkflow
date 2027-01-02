//! Real external-trust plugin execution, strict QuickLook containment, Large Type
//! presentation overlay, and cancellable rerun helpers for `KernelWorker`
//! (`#![forbid(unsafe_code)]`).

#[path = "runtime_auth.rs"]
mod runtime_auth;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use runtime_auth::{
    ExecutionAuditInput, build_auth_parameters, build_execution_audit_details,
    enforce_grant_approval,
};

use serde_json::json;
use sha2::{Digest, Sha256};
use sparkflow_core_kernel::{
    ActionExecutor, ActionKind, ActionRequest, ExecutionEffect, ExecutionOutcome,
    ExternalAuthorization, GrantApprovalSource, SparkflowKernel, WorkflowTrustMetadata,
};
use sparkflow_ui_protocol::{
    ActionCard, CodeBlock, Component, Notice, NoticeTone, PrimitiveCommon, RiskLevel, SemanticNode,
    UiLimits, UiStateSnapshot, validate_snapshot,
};

use crate::plugin_merge::{
    PluginExecutionPlan, PluginMetaAction, QuickLookResolved, normalize_modifier_key,
    resolve_plugin_execution, resolve_plugin_meta_execution, resolve_quicklook_under_plugin_root,
};
use crate::plugins::{
    InstalledPlugin, MAX_RERUN_SECS, MAX_SCRIPT_TIMEOUT_MS, MIN_RERUN_SECS, PluginError,
    PluginInvokeRequest, PluginInvokeResult, PluginItemMeta, PluginKind, PluginRegistry,
    WarmPluginBridge,
};
use crate::runtime::RuntimeCompletion;
use sparkflow_core_search::SearchItem;

pub(super) const PLUGIN_INVOKE_TIMEOUT: Duration = Duration::from_millis(MAX_SCRIPT_TIMEOUT_MS);
pub(super) const MAX_SCRIPT_FILTER_INVOKE_ARG_BYTES: usize = 8 * 1024;
const OVERSIZED_SCRIPT_FILTER_ARGS_MSG: &str = "插件参数超过 8 KiB 安全上限，已拒绝执行";
const MAX_LARGETYPE_BYTES: usize = 4_096;
pub(super) const MAX_REJECTED_QUICKLOOKS: usize = 64;

#[derive(Clone, Debug)]
pub(super) struct PendingPluginInvocation {
    pub(super) plugin: InstalledPlugin,
    pub(super) request: PluginInvokeRequest,
    pub(super) workflow_id: String,
    pub(super) trust: WorkflowTrustMetadata,
    pub(super) has_explicit_item_meta: bool,
}

pub(super) struct ScheduledRerun {
    pub(super) due_at: Instant,
    pub(super) generation: u64,
    pub(super) sequence: u64,
    pub(super) query: String,
    pub(super) completion: RuntimeCompletion,
}

/// Resolves the owning [`InstalledPlugin`] for a `plugin:*` row, preferring explicit
/// `meta.plugin_id` and otherwise matching the longest registered plugin ID prefix.
pub(super) fn find_owning_plugin(
    registry: &PluginRegistry,
    workflow_id: &str,
    meta: Option<&PluginItemMeta>,
) -> Option<InstalledPlugin> {
    if let Some(m) = meta
        && let Some(found) = registry.plugins().iter().find(|p| p.id == m.plugin_id)
    {
        return Some(found.clone());
    }
    let rest = workflow_id.strip_prefix("plugin:")?;
    registry
        .plugins()
        .iter()
        .filter(|p| {
            rest == p.id
                || rest
                    .strip_prefix(p.id.as_str())
                    .is_some_and(|tail| tail.starts_with(':'))
        })
        .max_by_key(|p| p.id.len())
        .cloned()
}

/// Extracts the argument portion of `query` after stripping the plugin's leading keyword.
pub(super) fn strip_keyword_prefix(query: &str, keyword: &str) -> String {
    let trimmed = query.trim();
    if trimmed.is_empty() || keyword.is_empty() {
        return trimmed.to_owned();
    }
    let (head, tail) = trimmed
        .find(char::is_whitespace)
        .map_or((trimmed, ""), |i| (&trimmed[..i], trimmed[i..].trim()));
    if head.eq_ignore_ascii_case(keyword) {
        tail.to_owned()
    } else {
        trimmed.to_owned()
    }
}

enum BridgeDispatchPlan {
    InvokeBridge,
    CopyOnlyFallback,
    OversizedArgs { total_arg_bytes: usize },
}

fn script_filter_requires_invoke(inv: &PendingPluginInvocation) -> bool {
    !inv.has_explicit_item_meta
        || inv.request.args.len() > 1
        || !inv.request.variables.is_empty()
        || inv.request.arg.trim().is_empty()
        || inv.request.modifier.is_some()
}

fn plan_bridge_dispatch(inv: &PendingPluginInvocation) -> BridgeDispatchPlan {
    match &inv.plugin.kind {
        PluginKind::Wasm { .. } | PluginKind::Workflow { .. } => BridgeDispatchPlan::InvokeBridge,
        PluginKind::ScriptFilter { .. } => {
            if !script_filter_requires_invoke(inv) {
                return BridgeDispatchPlan::CopyOnlyFallback;
            }
            let total_arg_bytes: usize = inv
                .request
                .args
                .iter()
                .map(String::len)
                .sum::<usize>()
                .saturating_add(inv.request.arg.len());
            if total_arg_bytes > MAX_SCRIPT_FILTER_INVOKE_ARG_BYTES {
                BridgeDispatchPlan::OversizedArgs { total_arg_bytes }
            } else {
                BridgeDispatchPlan::InvokeBridge
            }
        }
    }
}

fn non_empty_owned(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn resolve_copy_payload(
    inv: &PendingPluginInvocation,
    invoke_copy: Option<&str>,
    invoke_output: &str,
) -> Option<String> {
    let req = &inv.request;
    match &inv.plugin.kind {
        PluginKind::Wasm { .. } => {
            if req.modifier.is_some() && !req.arg.trim().is_empty() {
                return Some(req.arg.clone());
            }
            non_empty_owned(invoke_copy)
                .or_else(|| non_empty_owned(req.copy_text.as_deref()))
                .or_else(|| non_empty_owned(Some(&req.arg)))
                .or_else(|| non_empty_owned(Some(invoke_output)))
        }
        PluginKind::Workflow { .. } => {
            if req.modifier.is_some() && !req.arg.trim().is_empty() {
                return Some(req.arg.clone());
            }
            if inv.has_explicit_item_meta && !req.arg.trim().is_empty() {
                return Some(req.arg.clone());
            }
            non_empty_owned(invoke_copy)
                .or_else(|| non_empty_owned(req.copy_text.as_deref()))
                .or_else(|| non_empty_owned(Some(invoke_output)))
                .or_else(|| non_empty_owned(Some(&req.arg)))
        }
        PluginKind::ScriptFilter { .. } => {
            if inv.has_explicit_item_meta && !req.arg.trim().is_empty() {
                return Some(req.arg.clone());
            }
            non_empty_owned(invoke_copy)
                .or_else(|| non_empty_owned(Some(&req.arg)))
                .or_else(|| non_empty_owned(req.copy_text.as_deref()))
                .or_else(|| non_empty_owned(Some(invoke_output)))
        }
    }
}

fn audit_execution_and_finalize(
    kernel: &SparkflowKernel,
    inv: &PendingPluginInvocation,
    ui_outcome: ExecutionOutcome,
    audit_message: String,
    audit_input: &ExecutionAuditInput<'_>,
) -> ExecutionOutcome {
    let mut audit_outcome = ui_outcome.clone();
    audit_outcome.message = audit_message;
    let details = build_execution_audit_details(audit_input);
    match kernel.record_external_execution(&inv.workflow_id, &inv.trust, audit_outcome, details) {
        Ok(()) => ui_outcome,
        Err(audit_err) => {
            let msg = if ui_outcome.executed {
                format!("插件已执行但审计记录写入失败，请核实状态: {audit_err}")
            } else {
                format!("{}; 且审计记录写入失败: {audit_err}", ui_outcome.message)
            };
            ExecutionOutcome::keep_open(false, msg)
        }
    }
}

fn deny_invalid_approval_source(
    kernel: &SparkflowKernel,
    inv: &PendingPluginInvocation,
    grant_id: &str,
    approval_source: GrantApprovalSource,
    reason: &'static str,
) -> ExecutionOutcome {
    let _ = kernel.audit_log().append_value(
        "external_workflow.denied",
        json!({
            "workflow_id": sanitize_audit_workflow_id(&inv.workflow_id),
            "plugin_id": inv.plugin.id,
            "grant_id": grant_id,
            "approval_source": approval_source,
            "reason": reason,
        }),
    );
    ExecutionOutcome::keep_open(
        false,
        format!("插件授权来源校验失败，已拒绝执行 ({reason})"),
    )
}

fn dispatch_verified_plugin(
    kernel: &SparkflowKernel,
    executor: &dyn ActionExecutor,
    inv: &PendingPluginInvocation,
    grant_id: &str,
    approval_source: GrantApprovalSource,
    invoke_bridge: impl FnOnce() -> Result<PluginInvokeResult, PluginError>,
    exec_deadline: Instant,
) -> ExecutionOutcome {
    if let Err(reason) = enforce_grant_approval(&inv.plugin, &inv.trust, grant_id, approval_source)
    {
        return deny_invalid_approval_source(kernel, inv, grant_id, approval_source, reason);
    }
    let invoke_result = match plan_bridge_dispatch(inv) {
        BridgeDispatchPlan::OversizedArgs { total_arg_bytes } => {
            let err_msg = format!(
                "script filter invocation arguments ({total_arg_bytes} bytes) exceeded {MAX_SCRIPT_FILTER_INVOKE_ARG_BYTES}-byte limit"
            );
            let outcome = ExecutionOutcome::keep_open(false, OVERSIZED_SCRIPT_FILTER_ARGS_MSG);
            return audit_execution_and_finalize(
                kernel,
                inv,
                outcome,
                OVERSIZED_SCRIPT_FILTER_ARGS_MSG.into(),
                &ExecutionAuditInput {
                    plugin: &inv.plugin,
                    req: &inv.request,
                    grant_id,
                    approval_source,
                    used_wasm_host: false,
                    executed: false,
                    output_text: "",
                    copy_text: None,
                    events: &[],
                    error: Some(&err_msg),
                    copy_error: None,
                },
            );
        }
        BridgeDispatchPlan::InvokeBridge => Some(invoke_bridge()),
        BridgeDispatchPlan::CopyOnlyFallback => {
            if Instant::now() >= exec_deadline {
                Some(Err(PluginError::TimedOut {
                    timeout_ms: MAX_SCRIPT_TIMEOUT_MS,
                }))
            } else {
                None
            }
        }
    };
    finish_authorized_plugin(
        kernel,
        executor,
        inv,
        grant_id,
        approval_source,
        invoke_result,
        exec_deadline,
    )
}

pub(super) fn finish_authorized_plugin(
    kernel: &SparkflowKernel,
    executor: &dyn ActionExecutor,
    inv: &PendingPluginInvocation,
    grant_id: &str,
    approval_source: GrantApprovalSource,
    invoke_result: Option<Result<PluginInvokeResult, PluginError>>,
    exec_deadline: Instant,
) -> ExecutionOutcome {
    if let Err(reason) = enforce_grant_approval(&inv.plugin, &inv.trust, grant_id, approval_source)
    {
        return deny_invalid_approval_source(kernel, inv, grant_id, approval_source, reason);
    }
    let (executed, used_wasm_host, output_text, invoke_copy, events, base_message) =
        match invoke_result {
            Some(Ok(res)) => (
                res.executed,
                res.used_wasm_host,
                res.output_text,
                res.copy_text,
                res.events,
                res.message,
            ),
            Some(Err(err)) => {
                let err_str = err.to_string();
                let outcome = ExecutionOutcome::keep_open(false, format!("插件执行失败: {err}"));
                return audit_execution_and_finalize(
                    kernel,
                    inv,
                    outcome,
                    format!("插件执行失败 ({})", inv.plugin.id),
                    &ExecutionAuditInput {
                        plugin: &inv.plugin,
                        req: &inv.request,
                        grant_id,
                        approval_source,
                        used_wasm_host: matches!(inv.plugin.kind, PluginKind::Wasm { .. }),
                        executed: false,
                        output_text: "",
                        copy_text: None,
                        events: &[],
                        error: Some(&err_str),
                        copy_error: None,
                    },
                );
            }
            None => {
                let fallback_text = non_empty_owned(Some(&inv.request.arg))
                    .or_else(|| non_empty_owned(inv.request.copy_text.as_deref()))
                    .unwrap_or_default();
                let msg = format!("已执行 {}", inv.plugin.name);
                (
                    true,
                    false,
                    fallback_text.clone(),
                    (!fallback_text.is_empty()).then_some(fallback_text),
                    Vec::new(),
                    msg,
                )
            }
        };

    if executed && Instant::now() >= exec_deadline {
        let error_msg = "plugin invocation timed out before side-effect commit";
        let outcome = ExecutionOutcome::keep_open(false, format!("插件执行超时: {error_msg}"));
        return audit_execution_and_finalize(
            kernel,
            inv,
            outcome,
            format!("插件执行超时 ({})", inv.plugin.id),
            &ExecutionAuditInput {
                plugin: &inv.plugin,
                req: &inv.request,
                grant_id,
                approval_source,
                used_wasm_host,
                executed: false,
                output_text: "",
                copy_text: None,
                events: &[],
                error: Some(error_msg),
                copy_error: None,
            },
        );
    }
    let copy_text = resolve_copy_payload(inv, invoke_copy.as_deref(), &output_text);
    let mut copy_error: Option<String> = None;
    if executed && let Some(ref text) = copy_text {
        let req = ActionRequest {
            workflow_id: inv.workflow_id.clone(),
            kind: ActionKind::CopyText {
                text: text.clone(),
                label: inv.plugin.name.clone(),
            },
            effect: inv.plugin.trust.effect,
        };
        if let Err(err) = executor.execute(&req) {
            copy_error = Some(err.to_string());
        }
    }

    let final_ok = executed && copy_error.is_none();
    let outcome = if final_ok {
        ExecutionOutcome::hidden(base_message)
    } else {
        let msg = copy_error
            .as_ref()
            .map(|e| format!("复制插件输出失败: {e}"))
            .unwrap_or(base_message);
        ExecutionOutcome::keep_open(false, msg)
    };
    let audit_message = if final_ok {
        format!("已执行 {}", inv.plugin.name)
    } else if copy_error.is_some() {
        format!("复制插件输出失败 ({})", inv.plugin.id)
    } else {
        format!("插件未完成执行 ({})", inv.plugin.id)
    };
    audit_execution_and_finalize(
        kernel,
        inv,
        outcome,
        audit_message,
        &ExecutionAuditInput {
            plugin: &inv.plugin,
            req: &inv.request,
            grant_id,
            approval_source,
            used_wasm_host,
            executed: final_ok,
            output_text: &output_text,
            copy_text: copy_text.as_deref(),
            events: &events,
            error: None,
            copy_error: copy_error.as_deref(),
        },
    )
}

/// Resumes and executes a deferred `PermissionConfirm`-approved plugin invocation under a
/// fresh `exec_deadline`, enforcing `GrantApprovalSource` fail-closed and re-verifying
/// package integrity and interpreter ONCE at resume time.
pub(super) fn execute_authorized_plugin(
    kernel: &SparkflowKernel,
    executor: &dyn ActionExecutor,
    bridge: &WarmPluginBridge,
    inv: &PendingPluginInvocation,
    grant_id: &str,
    approval_source: GrantApprovalSource,
    exec_deadline: Instant,
) -> ExecutionOutcome {
    if let Err(reason) = enforce_grant_approval(&inv.plugin, &inv.trust, grant_id, approval_source)
    {
        return deny_invalid_approval_source(kernel, inv, grant_id, approval_source, reason);
    }
    let verified = match bridge.verify_plugin_for_execution(&inv.plugin, exec_deadline) {
        Ok(v) => v,
        Err(err) => {
            let err_str = err.to_string();
            let msg = match &err {
                PluginError::TimedOut { .. } => format!("插件执行失败: {err}"),
                _ => format!("插件完整性校验失败: {err}"),
            };
            let outcome = ExecutionOutcome::keep_open(false, msg);
            return audit_execution_and_finalize(
                kernel,
                inv,
                outcome,
                format!("插件完整性校验失败 ({})", inv.plugin.id),
                &ExecutionAuditInput {
                    plugin: &inv.plugin,
                    req: &inv.request,
                    grant_id,
                    approval_source,
                    used_wasm_host: matches!(inv.plugin.kind, PluginKind::Wasm { .. }),
                    executed: false,
                    output_text: "",
                    copy_text: None,
                    events: &[],
                    error: Some(&err_str),
                    copy_error: None,
                },
            );
        }
    };
    dispatch_verified_plugin(
        kernel,
        executor,
        inv,
        grant_id,
        approval_source,
        || bridge.invoke_plugin_with_verified(&inv.plugin, &inv.request, Some(grant_id), verified),
        exec_deadline,
    )
}

/// Returns lowercase hex SHA-256 of `raw` for zero-plaintext audit digests (`P1-10`).
pub(super) fn sha256_str_hex(raw: &str) -> String {
    hex::encode(Sha256::digest(raw.as_bytes()))
}

/// Strips `?query`, `#fragment`, and `userinfo@` from a URL before audit persistence (`P1-10`).
pub(super) fn sanitize_audit_url(raw: &str) -> String {
    let no_qf = raw.trim().split(['?', '#']).next().unwrap_or("");
    if let Some((scheme, rest)) = no_qf.split_once("://") {
        let (authority, path_rest) = rest
            .split_once('/')
            .map_or((rest, None), |(auth, path)| (auth, Some(path)));
        let clean_authority = authority
            .rsplit_once('@')
            .map_or(authority, |(_, host)| host);
        let scheme = scheme.to_ascii_lowercase();
        match path_rest {
            Some(path) => format!("{scheme}://{clean_authority}/{path}"),
            None => format!("{scheme}://{clean_authority}"),
        }
    } else {
        no_qf.to_owned()
    }
}

fn strip_ascii_prefix<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    s.get(..prefix.len())
        .filter(|head| head.eq_ignore_ascii_case(prefix))
        .map(|_| &s[prefix.len()..])
}

/// Redacts inline user payloads from `web:*`, `bookmark:*`, `terminal:run:*`, `dict:*`,
/// `spell:*`, `quicklook:*`, `text:copy:*`, `calc:*`, `plugin:<id>:<uid>`, and raw URL
/// workflow IDs so secrets never enter `audit.sqlite` (`P1-10`, `P1-3`, `CARBON-P1-10`).
pub(super) fn sanitize_audit_workflow_id(workflow_id: &str) -> String {
    let t = workflow_id.trim();
    if let Some(rest) = strip_ascii_prefix(t, "web:") {
        let clean = sanitize_audit_url(rest);
        return if clean.is_empty() {
            "web:<redacted>".into()
        } else {
            format!("web:{clean}")
        };
    }
    if let Some(rest) = strip_ascii_prefix(t, "bookmark:") {
        let clean = sanitize_audit_url(rest);
        return if clean.is_empty() {
            "bookmark:<redacted>".into()
        } else {
            format!("bookmark:{clean}")
        };
    }
    if strip_ascii_prefix(t, "terminal:run:").is_some() {
        return "terminal:run:<redacted>".into();
    }
    if strip_ascii_prefix(t, "dict:").is_some() {
        return "dict:<redacted>".into();
    }
    if strip_ascii_prefix(t, "spell:").is_some() {
        return "spell:<redacted>".into();
    }
    if strip_ascii_prefix(t, "quicklook:").is_some() {
        return "quicklook:<redacted>".into();
    }
    if strip_ascii_prefix(t, "text:copy:").is_some() {
        return "text:copy:<redacted>".into();
    }
    if strip_ascii_prefix(t, "calc:").is_some() {
        return "calc:<redacted>".into();
    }
    if strip_ascii_prefix(t, "https://").is_some() || strip_ascii_prefix(t, "http://").is_some() {
        return sanitize_audit_url(t);
    }
    if let Some(rest) = strip_ascii_prefix(t, "plugin:")
        && let Some((pid, uid)) = rest.split_once(':')
    {
        if uid.contains("://") {
            return format!("plugin:{pid}:{}", sanitize_audit_url(uid));
        }
        if uid.contains(['?', '#', '@']) {
            let head = uid.split(['?', '#']).next().unwrap_or("");
            let clean = if head.is_empty() || head.contains('@') {
                "<redacted>"
            } else {
                head
            };
            return format!("plugin:{pid}:{clean}");
        }
    }
    t.to_owned()
}

fn deny_quicklook(
    kernel: &SparkflowKernel,
    wf: &str,
    plugin_id: &str,
    sha: &str,
    len: usize,
    reason: &str,
    msg: &str,
) -> Option<ExecutionOutcome> {
    let _ = kernel.audit_log().append_value(
        "plugin.quicklook.denied",
        json!({ "workflow_id": wf, "plugin_id": plugin_id, "target_sha256": sha, "target_len": len, "reason": reason }),
    );
    Some(ExecutionOutcome::keep_open(false, msg))
}

/// Strictly validates QuickLook against the owning plugin's canonical root directory.
/// Rejects absolute paths, traversal, symlinks escaping `plugin.root_dir`, and non-HTTPS schemes.
pub(super) fn execute_plugin_quicklook(
    kernel: &SparkflowKernel,
    executor: &dyn ActionExecutor,
    bridge: &WarmPluginBridge,
    workflow_id: &str,
    meta: &PluginItemMeta,
    rejected: Option<&(String, usize)>,
) -> Option<ExecutionOutcome> {
    let safe_wf_id = sanitize_audit_workflow_id(workflow_id);
    let Some(raw) = meta.quicklook_url.as_deref() else {
        let (sha, len) = rejected?;
        return deny_quicklook(
            kernel,
            &safe_wf_id,
            &meta.plugin_id,
            sha,
            *len,
            "rejected_quicklookurl",
            "已拒绝越权 QuickLook 预览路径",
        );
    };
    let Some(plugin) = find_owning_plugin(bridge.registry(), workflow_id, Some(meta)) else {
        return deny_quicklook(
            kernel,
            &safe_wf_id,
            &meta.plugin_id,
            &sha256_str_hex(raw),
            raw.len(),
            "missing_plugin_root",
            "已拒绝 QuickLook：无法验证插件根目录",
        );
    };
    let Some(resolved) = resolve_quicklook_under_plugin_root(raw, &plugin.root_dir) else {
        return deny_quicklook(
            kernel,
            &safe_wf_id,
            &plugin.id,
            &sha256_str_hex(raw),
            raw.len(),
            "outside_plugin_root_or_symlink",
            "已拒绝越权 QuickLook 预览路径",
        );
    };

    let (kind, audited_target) = match resolved {
        QuickLookResolved::HttpsUrl(url) => {
            let sanitized = sanitize_audit_url(&url);
            (ActionKind::OpenUrl { url }, sanitized)
        }
        QuickLookResolved::LocalFile(canonical) => {
            let path = canonical.to_string_lossy().into_owned();
            (ActionKind::QuickLook { path: path.clone() }, path)
        }
    };
    let request = ActionRequest {
        workflow_id: format!("plugin:quicklook:{safe_wf_id}"),
        kind,
        effect: ExecutionEffect::Pure,
    };
    let outcome = match executor.execute(&request) {
        Ok(_) => {
            let _ = kernel.audit_log().append_value(
                "plugin.quicklook",
                json!({
                    "workflow_id": format!("plugin:quicklook:{safe_wf_id}"),
                    "plugin_id": plugin.id,
                    "target": audited_target,
                }),
            );
            ExecutionOutcome::keep_open(true, "已打开 QuickLook 预览")
        }
        Err(err) => ExecutionOutcome::keep_open(false, format!("QuickLook 预览失败: {err}")),
    };
    Some(outcome)
}

/// Extracts redacted `(item_id, (sha256_hex, raw_len))` metadata for rejected QuickLook URLs.
pub(super) fn extract_rejected_quicklooks(warnings: &[String]) -> Vec<(String, (String, usize))> {
    warnings
        .iter()
        .filter_map(|w| {
            let (item_id, rest) = w.split_once(": rejected quicklookurl:")?;
            let body = rest
                .trim()
                .strip_prefix("unsafe plugin path:")
                .map_or(rest.trim(), str::trim);
            let meta = body
                .strip_prefix("sha256=")
                .and_then(|s| s.split_once(" len="))
                .and_then(|(h, l)| {
                    (h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
                        .then(|| l.parse::<usize>().ok().map(|n| (h.to_owned(), n)))?
                })
                .unwrap_or_else(|| (sha256_str_hex(body), body.len()));
            Some((item_id.trim().to_owned(), meta))
        })
        .collect()
}

/// Clamps an Alfred v2 `rerun` interval into `[MIN_RERUN_SECS, MAX_RERUN_SECS]`.
pub(super) fn clamp_rerun_duration(secs: f64) -> Duration {
    let clamped = if secs.is_finite() {
        secs.clamp(MIN_RERUN_SECS, MAX_RERUN_SECS)
    } else {
        MAX_RERUN_SECS
    };
    Duration::from_secs_f64(clamped)
}

/// Builds a protocol-valid Large Type (`Cmd+L` / `Ctrl+L`) overlay snapshot using only
/// canonical semantic primitives (`Notice`, `ActionCard`, `CodeBlock`).
pub(super) fn build_largetype_snapshot(
    current: &UiStateSnapshot,
    seq: u64,
    text: &str,
) -> Option<Arc<UiStateSnapshot>> {
    let bounded = truncate_utf8(text.trim(), MAX_LARGETYPE_BYTES);
    if bounded.is_empty() {
        return None;
    }
    let mut next = current.clone();
    next.sequence = seq.max(current.sequence);
    next.root.children.retain(|n| {
        !matches!(
            n.id.as_str(),
            "largetype-overlay"
                | "detail-card"
                | "detail-risk"
                | "detail-resources"
                | "detail-code"
        )
    });
    next.root.children.push(SemanticNode::new(
        "largetype-overlay",
        "大字预览 (Large Type)",
        Component::Notice(Notice {
            common: PrimitiveCommon::new("largetype-overlay", "大字预览 (Large Type)"),
            tone: NoticeTone::Info,
            title: "Large Type · 按 Esc 退出".into(),
            body: bounded.clone(),
        }),
    ));
    next.root.children.push(SemanticNode::new(
        "detail-card",
        "大字预览卡片",
        Component::ActionCard(ActionCard {
            common: PrimitiveCommon::new("detail-card", "大字预览卡片"),
            title: "Large Type".into(),
            summary: "大字模式展示中 · 按 Esc 返回结果列表".into(),
            risk: RiskLevel::None,
        }),
    ));
    next.root.children.push(SemanticNode::new(
        "detail-code",
        "大字预览内容",
        Component::CodeBlock(CodeBlock {
            common: PrimitiveCommon::new("detail-code", "大字预览内容"),
            language: "largetype".into(),
            code: bounded,
            line_numbers: false,
        }),
    ));
    validate_snapshot(&next, &UiLimits::default()).ok()?;
    Some(Arc::new(next))
}

/// Builds a protocol-valid snapshot attaching a warning `Notice` node under `notice_id`.
pub(super) fn build_warning_notice_snapshot(
    current: &UiStateSnapshot,
    seq: u64,
    notice_id: &str,
    a11y_label: &str,
    title: &str,
    body: &str,
) -> Option<Arc<UiStateSnapshot>> {
    let mut next = current.clone();
    next.sequence = seq.max(current.sequence);
    next.root.children.retain(|n| n.id != notice_id);
    next.root.children.push(SemanticNode::new(
        notice_id,
        a11y_label,
        Component::Notice(Notice {
            common: PrimitiveCommon::new(notice_id, a11y_label),
            tone: NoticeTone::Warning,
            title: truncate_utf8(title.trim(), 256),
            body: truncate_utf8(body.trim(), 512),
        }),
    ));
    validate_snapshot(&next, &UiLimits::default()).ok()?;
    Some(Arc::new(next))
}

/// Returns `true` when `workflow_id` is a recognized built-in / direct action identifier
/// that may be dispatched even when it is not currently rendered as a list row.
pub(super) fn is_direct_builtin_workflow_id(workflow_id: &str) -> bool {
    let trimmed = workflow_id.trim();
    trimmed.eq_ignore_ascii_case("studio:open")
        || trimmed.eq_ignore_ascii_case("daily_workflow")
        || crate::runtime::is_open_smart_clipboard_key(&trimmed.to_ascii_lowercase())
        || [
            "sc:",
            "system.",
            "system:",
            "text:copy:",
            "calc:",
            "app:",
            "file:",
            "web:",
            "clipboard:",
            "snippet:",
            "settings:",
            "bookmark:",
            "terminal:run:",
            "volume:eject:",
            "file_buffer:",
            "dir:previous:",
            "dict:",
            "spell:",
        ]
        .iter()
        .any(|prefix| strip_ascii_prefix(trimmed, prefix).is_some())
}

/// Resolves fallback Large Type text for a non-plugin list row from the snapshot tree.
pub(super) fn selected_row_largetype_text(snapshot: &UiStateSnapshot) -> Option<(String, String)> {
    let results = snapshot.root.children.iter().find(|n| n.id == "results")?;
    let mut items = Vec::new();
    collect_list_items(results, &mut items);
    let (id, title, subtitle) = items.get(snapshot.keyboard.selected_index)?;
    let text = if !title.trim().is_empty() {
        title.clone()
    } else {
        subtitle.clone().unwrap_or_default()
    };
    (!text.trim().is_empty()).then_some((id.clone(), text))
}

fn collect_list_items(node: &SemanticNode, out: &mut Vec<(String, String, Option<String>)>) {
    if let Component::ListItem(item) = &node.component {
        out.push((node.id.clone(), item.title.clone(), item.subtitle.clone()));
    }
    for child in &node.children {
        collect_list_items(child, out);
    }
}

/// Resolves copy text for `Shift+Cmd+C` / `Fn+C` keep-open copy actions, honoring
/// modifier overrides (such as `mods.fn.arg`) when present.
pub(super) fn resolve_copy_for_modifier(
    meta: &PluginItemMeta,
    modifier: Option<&str>,
) -> Option<String> {
    if let Some(m) = modifier
        && let Some(mod_entry) = meta.mods.get(m)
        && let Some(arg) = mod_entry.arg.as_ref()
    {
        let joined = arg.joined();
        if !joined.trim().is_empty() {
            return Some(joined);
        }
    }
    crate::plugin_merge::resolve_plugin_copy(meta)
}

pub(super) enum PreparedPluginAction {
    Autocomplete(String),
    Disabled(String),
    Invoke(Box<PendingPluginInvocation>),
    Denied(String),
}

/// Resolves the owning plugin, Alfred v2 / fallback execution payload, and cryptographic
/// package trust metadata for a `plugin:*` execution. Never routes to `ActionKind::Workflow`.
pub(super) fn prepare_plugin_invocation(
    kernel: &SparkflowKernel,
    bridge: &WarmPluginBridge,
    workflow_id: &str,
    meta: Option<&PluginItemMeta>,
    item: Option<&SearchItem>,
    current_query: &str,
    modifier: Option<&str>,
) -> PreparedPluginAction {
    let Some(plugin) = find_owning_plugin(bridge.registry(), workflow_id, meta) else {
        let _ = kernel.audit_log().append_value(
            "external_workflow.denied",
            json!({ "workflow_id": sanitize_audit_workflow_id(workflow_id), "reason": "PluginNotFound" }),
        );
        return PreparedPluginAction::Denied(format!("未找到插件: {workflow_id}"));
    };

    let query_arg = strip_keyword_prefix(current_query, &plugin.keyword);
    let (request, has_explicit_item_meta) = if let Some(meta) = meta {
        match resolve_plugin_meta_execution(meta, modifier) {
            PluginMetaAction::Autocomplete { query, .. } => {
                return PreparedPluginAction::Autocomplete(query);
            }
            PluginMetaAction::Disabled { subtitle, .. } => {
                return PreparedPluginAction::Disabled(
                    subtitle.unwrap_or_else(|| "该插件项不可执行".into()),
                );
            }
            PluginMetaAction::Execute {
                arg,
                args,
                modifier: norm_mod,
                variables,
                copy_text,
                ..
            } => (
                PluginInvokeRequest {
                    query: query_arg,
                    arg,
                    args,
                    variables,
                    modifier: norm_mod,
                    copy_text,
                },
                true,
            ),
        }
    } else {
        let fallback_arg = match resolve_plugin_execution(workflow_id, item, bridge.registry()) {
            PluginExecutionPlan::Autocomplete(query) => {
                return PreparedPluginAction::Autocomplete(query);
            }
            PluginExecutionPlan::CopyText(text) => text,
            PluginExecutionPlan::Workflow(wf_target) => {
                if !query_arg.is_empty() {
                    query_arg.clone()
                } else {
                    wf_target
                        .strip_prefix("plugin:")
                        .map_or("", |_| "")
                        .to_owned()
                }
            }
        };
        let args = if fallback_arg.is_empty() {
            Vec::new()
        } else {
            vec![fallback_arg.clone()]
        };
        (
            PluginInvokeRequest {
                query: query_arg,
                arg: fallback_arg,
                args,
                variables: BTreeMap::new(),
                modifier: modifier.and_then(normalize_modifier_key),
                copy_text: None,
            },
            false,
        )
    };

    match plugin.trust_metadata() {
        Ok(trust) => PreparedPluginAction::Invoke(Box::new(PendingPluginInvocation {
            plugin,
            request,
            workflow_id: workflow_id.to_owned(),
            trust,
            has_explicit_item_meta,
        })),
        Err(err) => {
            let _ = kernel.audit_log().append_value(
                "external_workflow.denied",
                json!({
                    "workflow_id": sanitize_audit_workflow_id(workflow_id),
                    "plugin_id": plugin.id,
                    "reason": format!("InvalidTrustMetadata: {err}"),
                }),
            );
            PreparedPluginAction::Denied(format!("插件信任元数据校验失败: {err}"))
        }
    }
}

pub(super) enum ExternalDispatchResult {
    ConfirmationRequired {
        pending: Box<PendingPluginInvocation>,
        snapshot: Box<UiStateSnapshot>,
    },
    Executed {
        outcome: ExecutionOutcome,
        auth_seq: u64,
    },
    Denied(ExecutionOutcome),
}

/// Verifies package integrity and interpreter ONCE inside `exec_deadline`, runs external
/// authorization via `SparkflowKernel::authorize_external_workflow`, and when immediately
/// authorized executes with the pre-verified token (ZERO duplicate disk/SHA-256 scans).
pub(super) fn authorize_and_execute_plugin(
    kernel: &SparkflowKernel,
    executor: &dyn ActionExecutor,
    bridge: &WarmPluginBridge,
    seq: u64,
    inv: Box<PendingPluginInvocation>,
    exec_deadline: Instant,
) -> ExternalDispatchResult {
    let verified = match bridge.verify_plugin_for_execution(&inv.plugin, exec_deadline) {
        Ok(v) => v,
        Err(PluginError::TimedOut { timeout_ms }) => {
            let _ = kernel.audit_log().append_value(
                "external_workflow.denied",
                json!({
                    "workflow_id": sanitize_audit_workflow_id(&inv.workflow_id),
                    "plugin_id": inv.plugin.id,
                    "reason": format!("DeadlineExceeded: {timeout_ms}ms"),
                }),
            );
            return ExternalDispatchResult::Denied(ExecutionOutcome::keep_open(
                false,
                format!("插件执行超时 ({timeout_ms}ms)"),
            ));
        }
        Err(err) => {
            let _ = kernel.audit_log().append_value(
                "external_workflow.denied",
                json!({
                    "workflow_id": sanitize_audit_workflow_id(&inv.workflow_id),
                    "plugin_id": inv.plugin.id,
                    "reason": format!("PackageIntegrityMismatch: {err}"),
                }),
            );
            return ExternalDispatchResult::Denied(ExecutionOutcome::keep_open(
                false,
                format!("插件完整性校验失败: {err}"),
            ));
        }
    };
    let (effect, resource, params) = build_auth_parameters(&inv.plugin, &inv.request);
    let auth_seq = seq.max(kernel.snapshot().sequence.saturating_add(1));
    match kernel.authorize_external_workflow(
        auth_seq,
        &inv.workflow_id,
        &inv.trust,
        effect,
        &resource,
        params,
    ) {
        Ok(ExternalAuthorization::ConfirmationRequired { snapshot }) => {
            ExternalDispatchResult::ConfirmationRequired {
                pending: inv,
                snapshot: Box::new(snapshot),
            }
        }
        Ok(ExternalAuthorization::Authorized {
            grant_id,
            approval_source,
            ..
        }) => {
            let outcome = dispatch_verified_plugin(
                kernel,
                executor,
                &inv,
                &grant_id,
                approval_source,
                || {
                    bridge.invoke_plugin_with_verified(
                        &inv.plugin,
                        &inv.request,
                        Some(&grant_id),
                        verified,
                    )
                },
                exec_deadline,
            );
            ExternalDispatchResult::Executed { outcome, auth_seq }
        }
        Err(err) => ExternalDispatchResult::Denied(ExecutionOutcome::keep_open(
            false,
            format!("插件授权被拒绝: {err}"),
        )),
    }
}

/// Builds a Large Type overlay snapshot and appends the `plugin.largetype.shown` audit entry.
pub(super) fn prepare_largetype_overlay(
    kernel: &SparkflowKernel,
    snap: &UiStateSnapshot,
    seq: u64,
    selected_plugin: Option<(String, PluginItemMeta)>,
    modifier: Option<String>,
) -> Option<Arc<UiStateSnapshot>> {
    let (workflow_id, text, is_plugin) = if let Some((wf, meta)) = selected_plugin {
        let text = crate::plugin_merge::resolve_plugin_largetype(&meta, modifier.as_deref())?;
        (wf, text, true)
    } else {
        let (id, text) = selected_row_largetype_text(snap)?;
        (id, text, false)
    };
    let overlay = build_largetype_snapshot(snap, seq, &text)?;
    let _ = kernel.audit_log().append_value(
        "plugin.largetype.shown",
        json!({
            "workflow_id": sanitize_audit_workflow_id(&workflow_id),
            "is_plugin": is_plugin,
            "modifier": modifier,
            "text_bytes": text.len(),
        }),
    );
    Some(overlay)
}

/// Inserts a redacted rejected QuickLook entry into a bounded map so memory stays O(1)-capped.
pub(super) fn record_rejected_quicklooks(
    target: &mut BTreeMap<String, (String, usize)>,
    warnings: &[String],
) {
    for (id, meta) in extract_rejected_quicklooks(warnings) {
        if target.len() >= MAX_REJECTED_QUICKLOOKS
            && !target.contains_key(&id)
            && let Some(first) = target.keys().next().cloned()
        {
            target.remove(&first);
        }
        target.insert(id, meta);
    }
}

fn truncate_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

/// Extracts the best copyable payload from a non-plugin snapshot (Calculator, File, App,
/// Bookmark, Web, Snippet, Demo, or general ListItem) for keep-open copy shortcuts
/// (`⌘C`/`⇧⌘C`/`Ctrl+C`). Matches compound prefixes (`file:reveal:`, `app:quit:`, etc.)
/// before generic prefixes and strips thousands separators from calculator results.
pub(crate) fn resolve_non_plugin_copy_payload(
    snapshot: &UiStateSnapshot,
) -> Option<(String, String, &'static str)> {
    let selected = selected_list_item(snapshot);
    if let Some((ref id, _, _)) = selected {
        if let Some(val) = strip_ascii_prefix(id, "calc:")
            .map(sparkflow_core_kernel::strip_thousands_separators)
            .filter(|s| !s.is_empty())
        {
            return Some((id.clone(), val, "计算结果"));
        }
        if let Some(path) = strip_ascii_prefix(id, "file:reveal:")
            .or_else(|| strip_ascii_prefix(id, "file:open:"))
            .or_else(|| strip_ascii_prefix(id, "file:copy_path:"))
            .or_else(|| strip_ascii_prefix(id, "file:"))
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some((id.clone(), path.to_owned(), "文件路径"));
        }
        if let Some(target) = strip_ascii_prefix(id, "app:quit:")
            .or_else(|| strip_ascii_prefix(id, "app:forcequit:"))
            .or_else(|| strip_ascii_prefix(id, "app:hide:"))
            .or_else(|| strip_ascii_prefix(id, "app:"))
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some((id.clone(), target.to_owned(), "应用路径"));
        }
        if let Some(url) = strip_ascii_prefix(id, "bookmark:")
            .or_else(|| strip_ascii_prefix(id, "web:"))
            .map(str::trim)
            && (strip_ascii_prefix(url, "https://").is_some()
                || strip_ascii_prefix(url, "http://").is_some())
        {
            return Some((id.clone(), url.to_owned(), "链接"));
        }
    }
    let fallback_id = selected
        .as_ref()
        .map(|(id, _, _)| id.clone())
        .unwrap_or_else(|| "list:copy".into());
    if let Some(code) = find_code_block_text(&snapshot.root, Some("detail-code")) {
        return Some((fallback_id, code, "条目内容"));
    }
    if let Some(metric) = find_metric_text(&snapshot.root) {
        let cleaned = sparkflow_core_kernel::strip_thousands_separators(&metric);
        return Some((fallback_id, cleaned, "计算结果"));
    }
    if let Some(code) = find_code_block_text(&snapshot.root, None) {
        return Some((fallback_id, code, "条目内容"));
    }
    let (id, title, subtitle) = selected?;
    let text = subtitle
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let t = title.trim();
            (!t.is_empty()).then_some(t)
        })?;
    Some((id, text.to_owned(), "搜索结果"))
}

fn selected_list_item(snapshot: &UiStateSnapshot) -> Option<(String, String, Option<String>)> {
    let mut items = Vec::new();
    if let Some(results) = snapshot.root.children.iter().find(|n| n.id == "results") {
        collect_list_items(results, &mut items);
    }
    if items.is_empty() {
        collect_list_items(&snapshot.root, &mut items);
    }
    items
        .get(snapshot.keyboard.selected_index)
        .or_else(|| items.first())
        .cloned()
}

fn find_code_block_text(node: &SemanticNode, target_id: Option<&str>) -> Option<String> {
    if let Component::CodeBlock(cb) = &node.component
        && target_id.is_none_or(|id| node.id == id)
        && !cb.code.trim().is_empty()
    {
        return Some(cb.code.trim().to_owned());
    }
    node.children
        .iter()
        .find_map(|child| find_code_block_text(child, target_id))
}

fn find_metric_text(node: &SemanticNode) -> Option<String> {
    if let Component::Metric(metric) = &node.component
        && !metric.value.trim().is_empty()
    {
        return Some(metric.value.trim().to_owned());
    }
    node.children.iter().find_map(find_metric_text)
}
