//! Real external-trust plugin execution, strict QuickLook containment, Large Type
//! presentation overlay, and cancellable rerun helpers for `KernelWorker`
//! (`#![forbid(unsafe_code)]`).

#[path = "runtime_auth.rs"]
mod runtime_auth;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use runtime_auth::{build_auth_parameters, redacted_variable_audit};

use serde_json::json;
use sparkflow_core_kernel::{
    ActionExecutor, ActionKind, ActionRequest, ExecutionEffect, ExecutionOutcome,
    ExternalAuthorization, SparkflowKernel, WorkflowTrustMetadata,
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
const MAX_SCRIPT_FILTER_INVOKE_ARG_BYTES: usize = 8 * 1024;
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

fn should_invoke_script_filter(inv: &PendingPluginInvocation) -> bool {
    let total_arg_bytes: usize = inv
        .request
        .args
        .iter()
        .map(String::len)
        .sum::<usize>()
        .saturating_add(inv.request.arg.len());
    if total_arg_bytes > MAX_SCRIPT_FILTER_INVOKE_ARG_BYTES {
        return false;
    }
    !inv.has_explicit_item_meta
        || inv.request.args.len() > 1
        || !inv.request.variables.is_empty()
        || inv.request.arg.trim().is_empty()
        || inv.request.modifier.is_some()
}

fn kind_label(kind: &PluginKind) -> &'static str {
    match kind {
        PluginKind::Wasm { .. } => "wasm",
        PluginKind::Workflow { .. } => "workflow",
        PluginKind::ScriptFilter { .. } => "script_filter",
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

fn should_run_bridge(inv: &PendingPluginInvocation) -> bool {
    match &inv.plugin.kind {
        PluginKind::Wasm { .. } | PluginKind::Workflow { .. } => true,
        PluginKind::ScriptFilter { .. } => should_invoke_script_filter(inv),
    }
}

fn finish_authorized_plugin(
    kernel: &SparkflowKernel,
    executor: &dyn ActionExecutor,
    inv: &PendingPluginInvocation,
    grant_id: &str,
    invoke_result: Option<Result<PluginInvokeResult, PluginError>>,
    exec_deadline: Instant,
) -> ExecutionOutcome {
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
                let redacted = redacted_variable_audit(&inv.plugin, &inv.request);
                let outcome = ExecutionOutcome::keep_open(false, format!("插件执行失败: {err}"));
                let _ = kernel.record_external_execution(
                    &inv.workflow_id,
                    &inv.trust,
                    outcome.clone(),
                    json!({
                        "plugin_id": inv.plugin.id,
                        "kind": kind_label(&inv.plugin.kind),
                        "grant_id": grant_id,
                        "resource": redacted.resource,
                        "used_wasm_host": matches!(inv.plugin.kind, PluginKind::Wasm { .. }),
                        "error": err.to_string(),
                        "arg": inv.request.arg,
                        "args": inv.request.args,
                        "modifier": inv.request.modifier,
                        "variable_keys": redacted.variable_keys,
                        "variable_count": redacted.variable_count,
                        "variable_values_sha256": redacted.variable_values_sha256,
                        "invocation_inputs_sha256": redacted.invocation_inputs_sha256,
                        "variables": redacted.redacted_variables,
                    }),
                );
                return outcome;
            }
            None => {
                let fallback_text = non_empty_owned(Some(&inv.request.arg))
                    .or_else(|| non_empty_owned(inv.request.copy_text.as_deref()))
                    .unwrap_or_default();
                let msg = if fallback_text.is_empty() {
                    format!("已执行 {}", inv.plugin.name)
                } else {
                    fallback_text.clone()
                };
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
        let redacted = redacted_variable_audit(&inv.plugin, &inv.request);
        let outcome = ExecutionOutcome::keep_open(false, format!("插件执行超时: {error_msg}"));
        let _ = kernel.record_external_execution(
            &inv.workflow_id,
            &inv.trust,
            outcome.clone(),
            json!({
                "plugin_id": inv.plugin.id,
                "kind": kind_label(&inv.plugin.kind),
                "grant_id": grant_id,
                "resource": redacted.resource,
                "used_wasm_host": used_wasm_host,
                "executed": false,
                "error": error_msg,
                "arg": inv.request.arg,
                "args": inv.request.args,
                "modifier": inv.request.modifier,
                "variable_keys": redacted.variable_keys,
                "variable_count": redacted.variable_count,
                "variable_values_sha256": redacted.variable_values_sha256,
                "invocation_inputs_sha256": redacted.invocation_inputs_sha256,
                "variables": redacted.redacted_variables,
            }),
        );
        return outcome;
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

    let redacted = redacted_variable_audit(&inv.plugin, &inv.request);
    let details = json!({
        "plugin_id": inv.plugin.id,
        "kind": kind_label(&inv.plugin.kind),
        "grant_id": grant_id,
        "resource": redacted.resource,
        "wasm_workflow_hash": inv.plugin.trust.wasm_workflow_hash,
        "resolved_interpreter_path": inv
            .plugin
            .trust
            .resolved_interpreter_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        "resolved_interpreter_sha256": inv.plugin.trust.resolved_interpreter_sha256,
        "used_wasm_host": used_wasm_host,
        "output_text": output_text,
        "copy_text": copy_text,
        "events": events,
        "arg": inv.request.arg,
        "args": inv.request.args,
        "modifier": inv.request.modifier,
        "variable_keys": redacted.variable_keys,
        "variable_count": redacted.variable_count,
        "variable_values_sha256": redacted.variable_values_sha256,
        "invocation_inputs_sha256": redacted.invocation_inputs_sha256,
        "variables": redacted.redacted_variables,
        "copy_error": copy_error,
    });
    let _ =
        kernel.record_external_execution(&inv.workflow_id, &inv.trust, outcome.clone(), details);
    outcome
}

/// Resumes and executes a deferred `PermissionConfirm`-approved plugin invocation under a
/// fresh `exec_deadline`, re-verifying package integrity and interpreter ONCE at resume time.
pub(super) fn execute_authorized_plugin(
    kernel: &SparkflowKernel,
    executor: &dyn ActionExecutor,
    bridge: &WarmPluginBridge,
    inv: &PendingPluginInvocation,
    grant_id: &str,
    exec_deadline: Instant,
) -> ExecutionOutcome {
    let verified = match bridge.verify_plugin_for_execution(&inv.plugin, exec_deadline) {
        Ok(v) => v,
        Err(err) => {
            let msg = match &err {
                PluginError::TimedOut { .. } => format!("插件执行失败: {err}"),
                _ => format!("插件完整性校验失败: {err}"),
            };
            let outcome = ExecutionOutcome::keep_open(false, msg);
            let _ = kernel.record_external_execution(
                &inv.workflow_id,
                &inv.trust,
                outcome.clone(),
                json!({
                    "plugin_id": inv.plugin.id,
                    "kind": kind_label(&inv.plugin.kind),
                    "grant_id": grant_id,
                    "wasm_workflow_hash": inv.plugin.trust.wasm_workflow_hash,
                    "used_wasm_host": matches!(inv.plugin.kind, PluginKind::Wasm { .. }),
                    "error": err.to_string(),
                }),
            );
            return outcome;
        }
    };
    let invoke_result = if should_run_bridge(inv) {
        Some(bridge.invoke_plugin_with_verified(
            &inv.plugin,
            &inv.request,
            Some(grant_id),
            verified,
        ))
    } else if Instant::now() >= exec_deadline {
        Some(Err(PluginError::TimedOut {
            timeout_ms: MAX_SCRIPT_TIMEOUT_MS,
        }))
    } else {
        None
    };
    finish_authorized_plugin(
        kernel,
        executor,
        inv,
        grant_id,
        invoke_result,
        exec_deadline,
    )
}

/// Strictly validates QuickLook against the owning plugin's canonical root directory.
/// Rejects absolute paths, traversal, symlinks escaping `plugin.root_dir`, and non-HTTPS schemes.
pub(super) fn execute_plugin_quicklook(
    kernel: &SparkflowKernel,
    executor: &dyn ActionExecutor,
    bridge: &WarmPluginBridge,
    workflow_id: &str,
    meta: &PluginItemMeta,
    rejected_reason: Option<&str>,
) -> Option<ExecutionOutcome> {
    let raw = match meta.quicklook_url.as_deref() {
        Some(raw) => raw,
        None => {
            let reason = rejected_reason?;
            let _ = kernel.audit_log().append_value(
                "plugin.quicklook.denied",
                json!({
                    "workflow_id": workflow_id,
                    "plugin_id": meta.plugin_id,
                    "reason": reason,
                }),
            );
            return Some(ExecutionOutcome::keep_open(
                false,
                "已拒绝越权 QuickLook 预览路径",
            ));
        }
    };

    let Some(plugin) = find_owning_plugin(bridge.registry(), workflow_id, Some(meta)) else {
        let _ = kernel.audit_log().append_value(
            "plugin.quicklook.denied",
            json!({
                "workflow_id": workflow_id,
                "plugin_id": meta.plugin_id,
                "raw_target": raw,
                "reason": "missing_plugin_root",
            }),
        );
        return Some(ExecutionOutcome::keep_open(
            false,
            "已拒绝 QuickLook：无法验证插件根目录",
        ));
    };

    let Some(resolved) = resolve_quicklook_under_plugin_root(raw, &plugin.root_dir) else {
        let _ = kernel.audit_log().append_value(
            "plugin.quicklook.denied",
            json!({
                "workflow_id": workflow_id,
                "plugin_id": plugin.id,
                "raw_target": raw,
                "reason": "outside_plugin_root_or_symlink",
            }),
        );
        return Some(ExecutionOutcome::keep_open(
            false,
            "已拒绝越权 QuickLook 预览路径",
        ));
    };

    let (kind, audited_target) = match resolved {
        QuickLookResolved::HttpsUrl(url) => (ActionKind::OpenUrl { url: url.clone() }, url),
        QuickLookResolved::LocalFile(canonical) => {
            let path = canonical.to_string_lossy().into_owned();
            (ActionKind::QuickLook { path: path.clone() }, path)
        }
    };
    let request = ActionRequest {
        workflow_id: format!("plugin:quicklook:{workflow_id}"),
        kind,
        effect: ExecutionEffect::Pure,
    };
    let outcome = match executor.execute(&request) {
        Ok(_) => {
            let _ = kernel.audit_log().append_value(
                "plugin.quicklook",
                json!({
                    "workflow_id": request.workflow_id,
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

/// Extracts `(item_id, reason)` pairs for any QuickLook URLs rejected during Alfred JSON parsing.
pub(super) fn extract_rejected_quicklooks(warnings: &[String]) -> Vec<(String, String)> {
    warnings
        .iter()
        .filter_map(|w| {
            let (item_id, reason) = w.split_once(": rejected quicklookurl:")?;
            Some((item_id.trim().to_owned(), reason.trim().to_owned()))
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

/// Builds a protocol-valid snapshot surfacing an honest copy-only paste delivery status
/// (`P1-12`) without claiming auto-paste succeeded when Accessibility or foreground focus failed.
pub(super) fn build_paste_delivery_notice_snapshot(
    current: &UiStateSnapshot,
    seq: u64,
    title: &str,
    body: &str,
) -> Option<Arc<UiStateSnapshot>> {
    let mut next = current.clone();
    next.sequence = seq.max(current.sequence);
    next.root
        .children
        .retain(|n| n.id != "paste-delivery-notice");
    next.root.children.push(SemanticNode::new(
        "paste-delivery-notice",
        "剪贴板粘贴状态",
        Component::Notice(Notice {
            common: PrimitiveCommon::new("paste-delivery-notice", "剪贴板粘贴状态"),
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
    matches!(workflow_id, "studio:open" | "daily_workflow")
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
        ]
        .iter()
        .any(|prefix| workflow_id.starts_with(prefix))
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
            json!({ "workflow_id": workflow_id, "reason": "PluginNotFound" }),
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
        match resolve_plugin_execution(workflow_id, item, bridge.registry()) {
            PluginExecutionPlan::Autocomplete(query) => {
                return PreparedPluginAction::Autocomplete(query);
            }
            PluginExecutionPlan::CopyText(text) => {
                let args = if text.is_empty() {
                    Vec::new()
                } else {
                    vec![text.clone()]
                };
                (
                    PluginInvokeRequest {
                        query: query_arg,
                        arg: text,
                        args,
                        variables: BTreeMap::new(),
                        modifier: modifier.and_then(normalize_modifier_key),
                        copy_text: None,
                    },
                    false,
                )
            }
            PluginExecutionPlan::Workflow(wf_target) => {
                let fallback_arg = if !query_arg.is_empty() {
                    query_arg.clone()
                } else {
                    wf_target
                        .strip_prefix("plugin:")
                        .map(|_| "")
                        .unwrap_or("")
                        .to_owned()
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
            }
        }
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
                    "workflow_id": workflow_id,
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
                    "workflow_id": inv.workflow_id,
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
                    "workflow_id": inv.workflow_id,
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
        Ok(ExternalAuthorization::Authorized { grant_id, .. }) => {
            let invoke_result = if should_run_bridge(&inv) {
                Some(bridge.invoke_plugin_with_verified(
                    &inv.plugin,
                    &inv.request,
                    Some(&grant_id),
                    verified,
                ))
            } else if Instant::now() >= exec_deadline {
                Some(Err(PluginError::TimedOut {
                    timeout_ms: MAX_SCRIPT_TIMEOUT_MS,
                }))
            } else {
                None
            };
            let outcome = finish_authorized_plugin(
                kernel,
                executor,
                &inv,
                &grant_id,
                invoke_result,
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
            "workflow_id": workflow_id,
            "is_plugin": is_plugin,
            "modifier": modifier,
            "text_bytes": text.len(),
        }),
    );
    Some(overlay)
}

/// Inserts a rejected QuickLook entry into a bounded map so memory stays O(1)-capped.
pub(super) fn record_rejected_quicklooks(
    target: &mut BTreeMap<String, String>,
    warnings: &[String],
) {
    for (id, reason) in extract_rejected_quicklooks(warnings) {
        if target.len() >= MAX_REJECTED_QUICKLOOKS
            && !target.contains_key(&id)
            && let Some(first) = target.keys().next().cloned()
        {
            target.remove(&first);
        }
        target.insert(id, reason);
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

#[cfg(test)]
mod tests {
    use super::*;
    use sparkflow_core_kernel::{KernelConfig, PermissionChoice, RecordingExecutor};
    use std::fs;

    #[test]
    fn immediate_dispatch_scans_integrity_once_and_deferred_confirm_rescans_on_resume() {
        let (data_dir, plugins_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        #[cfg(unix)]
        let (interp, file, body) = ("/bin/sh", "run.sh", "#!/bin/sh\nprintf 'SINGLE_SCAN_OK'\n");
        #[cfg(windows)]
        let (interp, file, body) = ("python3", "run.py", "print('SINGLE_SCAN_OK')\n");

        let rev_dir = plugins_dir.path().join("rev-once");
        fs::create_dir_all(&rev_dir).unwrap();
        fs::write(rev_dir.join(file), body).unwrap();
        fs::write(
            rev_dir.join("workflow.toml"),
            format!(
                "schema_version = 1\nid = \"rev.once\"\nname = \"RevOnce\"\nkeyword = \"ro\"\ndescription = \"Reversible\"\nscript = \"{file}\"\ninterpreter = \"{interp}\"\n"
            ),
        )
        .unwrap();

        let irr_dir = plugins_dir.path().join("irr-confirm");
        fs::create_dir_all(&irr_dir).unwrap();
        fs::write(irr_dir.join(file), body).unwrap();
        fs::write(
            irr_dir.join("workflow.toml"),
            format!(
                "schema_version = 1\nid = \"irr.confirm\"\nname = \"IrrConfirm\"\nkeyword = \"ic\"\ndescription = \"Irreversible\"\nscript = \"{file}\"\ninterpreter = \"{interp}\"\n[[nodes]]\nid = \"step\"\ntype = \"script\"\neffect = \"irreversible\"\n"
            ),
        )
        .unwrap();

        let reg = PluginRegistry::scan_with_wasm_host(plugins_dir.path(), None);
        assert_eq!(reg.len(), 2, "warnings: {:?}", reg.warnings());
        let rev_plugin = reg
            .plugins()
            .iter()
            .find(|p| p.id == "rev.once")
            .unwrap()
            .clone();
        let bridge = WarmPluginBridge::with_options(reg, 2, None);
        let kernel = SparkflowKernel::open(KernelConfig::new(data_dir.path())).unwrap();
        let executor = RecordingExecutor::new();

        // (1) Immediate execution: prepare + authorize_and_execute scans integrity EXACTLY ONCE!
        WarmPluginBridge::reset_test_verify_call_count();
        let PreparedPluginAction::Invoke(inv) = prepare_plugin_invocation(
            &kernel,
            &bridge,
            "plugin:rev.once",
            None,
            None,
            "ro go",
            None,
        ) else {
            panic!("expected Invoke");
        };
        assert_eq!(
            WarmPluginBridge::test_verify_call_count(),
            0,
            "prepare_plugin_invocation must not perform an unbudgeted scan"
        );
        let res = authorize_and_execute_plugin(
            &kernel,
            &executor,
            &bridge,
            1,
            inv,
            Instant::now() + PLUGIN_INVOKE_TIMEOUT,
        );
        assert!(
            matches!(res, ExternalDispatchResult::Executed { ref outcome, .. } if outcome.should_hide_panel)
        );
        assert_eq!(
            WarmPluginBridge::test_verify_call_count(),
            1,
            "immediate plugin execution must scan integrity+interpreter strictly ONCE"
        );

        // (2) Public WarmPluginBridge::invoke_plugin rejects ungranted non-pure scripts
        //     fail-closed (P0-1) and scans strictly ONCE when an explicit Core grant is supplied!
        let ungranted = bridge.invoke_plugin(
            &rev_plugin,
            &PluginInvokeRequest {
                query: "go".into(),
                ..Default::default()
            },
            None,
            PLUGIN_INVOKE_TIMEOUT,
        );
        assert!(
            ungranted.is_err(),
            "ungranted non-pure script must fail closed"
        );

        WarmPluginBridge::reset_test_verify_call_count();
        let direct = bridge
            .invoke_plugin(
                &rev_plugin,
                &PluginInvokeRequest {
                    query: "go".into(),
                    ..Default::default()
                },
                Some("grant-direct-once"),
                PLUGIN_INVOKE_TIMEOUT,
            )
            .expect("direct invoke with explicit grant");
        assert!(direct.executed && direct.output_text.contains("SINGLE_SCAN_OK"));
        assert_eq!(WarmPluginBridge::test_verify_call_count(), 1);

        // (3) Expired entry deadline fails closed immediately with 0 scans!
        WarmPluginBridge::reset_test_verify_call_count();
        let PreparedPluginAction::Invoke(inv_exp) = prepare_plugin_invocation(
            &kernel,
            &bridge,
            "plugin:rev.once",
            None,
            None,
            "ro expired",
            None,
        ) else {
            panic!("expected Invoke");
        };
        let denied = authorize_and_execute_plugin(
            &kernel,
            &executor,
            &bridge,
            2,
            inv_exp,
            Instant::now() - Duration::from_millis(1),
        );
        assert!(matches!(denied, ExternalDispatchResult::Denied(_)));
        assert_eq!(WarmPluginBridge::test_verify_call_count(), 0);

        // (4) Deferred PermissionConfirm: 1 scan before modal, 1 fresh scan on resume!
        WarmPluginBridge::reset_test_verify_call_count();
        let PreparedPluginAction::Invoke(inv_irr) = prepare_plugin_invocation(
            &kernel,
            &bridge,
            "plugin:irr.confirm",
            None,
            None,
            "ic go",
            None,
        ) else {
            panic!("expected Invoke");
        };
        let ExternalDispatchResult::ConfirmationRequired { pending, .. } =
            authorize_and_execute_plugin(
                &kernel,
                &executor,
                &bridge,
                3,
                inv_irr,
                Instant::now() + PLUGIN_INVOKE_TIMEOUT,
            )
        else {
            panic!("irreversible plugin must require ConfirmationRequired");
        };
        assert_eq!(WarmPluginBridge::test_verify_call_count(), 1);

        WarmPluginBridge::reset_test_verify_call_count();
        kernel
            .confirm_pending(4, PermissionChoice::AllowOnce)
            .expect("confirm pending");
        let approved = kernel
            .take_approved_external_workflow()
            .expect("approved workflow");
        let resumed = execute_authorized_plugin(
            &kernel,
            &executor,
            &bridge,
            &pending,
            &approved.grant_id,
            Instant::now() + PLUGIN_INVOKE_TIMEOUT,
        );
        assert!(resumed.should_hide_panel, "resumed outcome: {resumed:?}");
        assert_eq!(
            WarmPluginBridge::test_verify_call_count(),
            1,
            "resuming deferred confirmation must perform strictly ONE fresh scan"
        );
    }

    #[test]
    fn expired_exec_deadline_in_finish_authorized_plugin_aborts_before_copy_text() {
        let (data_dir, plugins_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        #[cfg(unix)]
        let (interp, file, body) = ("/bin/sh", "run.sh", "#!/bin/sh\nprintf 'SHOULD_NOT_COPY'\n");
        #[cfg(windows)]
        let (interp, file, body) = ("python3", "run.py", "print('SHOULD_NOT_COPY')\n");

        let dir = plugins_dir.path().join("deadline-copy");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(file), body).unwrap();
        let toml = format!(
            "schema_version = 1\nid = \"deadline.copy\"\nname = \"DeadlineCopy\"\nkeyword = \"dc\"\nscript = \"{file}\"\ninterpreter = \"{interp}\"\n"
        );
        fs::write(dir.join("workflow.toml"), toml).unwrap();

        let reg = PluginRegistry::scan_with_wasm_host(plugins_dir.path(), None);
        assert_eq!(reg.len(), 1, "warnings: {:?}", reg.warnings());
        let bridge = WarmPluginBridge::with_options(reg, 1, None);
        let kernel = SparkflowKernel::open(KernelConfig::new(data_dir.path())).unwrap();
        let executor = RecordingExecutor::new();
        let PreparedPluginAction::Invoke(inv) = prepare_plugin_invocation(
            &kernel,
            &bridge,
            "plugin:deadline.copy",
            None,
            None,
            "dc payload",
            None,
        ) else {
            panic!("expected Invoke");
        };

        let mut empty_inv = inv.clone();
        empty_inv.request.arg.clear();
        empty_inv.request.copy_text = None;
        let past = Instant::now() - Duration::from_millis(1);
        for (case_inv, grant, out, copy) in [
            (&inv, "grant-expired-copy", "NO_COPY", Some("NO_COPY")),
            (&empty_inv, "grant-expired-empty", "", None),
        ] {
            let res = PluginInvokeResult {
                executed: true,
                used_wasm_host: false,
                output_text: out.into(),
                copy_text: copy.map(str::to_owned),
                events: Vec::new(),
                message: "ok".into(),
            };
            let out =
                finish_authorized_plugin(&kernel, &executor, case_inv, grant, Some(Ok(res)), past);
            assert!(!out.executed && !out.should_hide_panel);
        }
        assert!(executor.recorded().is_empty());
        let audit = kernel.audit_log().query(&Default::default()).unwrap();
        let timeout_hits = audit
            .iter()
            .filter(|r| {
                r.event_type == "external_workflow.executed"
                    && r.payload["executed"] == false
                    && r.payload["details"]["error"]
                        == "plugin invocation timed out before side-effect commit"
            })
            .count();
        assert_eq!(timeout_hits, 2, "audit: {audit:?}");
    }
}
