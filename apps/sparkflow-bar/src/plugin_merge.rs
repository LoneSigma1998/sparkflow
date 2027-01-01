//! Pure snapshot merging and controlled execution planning for warm-path plugin results.

use std::collections::HashSet;
use std::sync::Arc;

use sparkflow_core_search::SearchItem;
use sparkflow_ui_protocol::{
    ActionCard, CodeBlock, Component, ListItem, PrimitiveCommon, Resource, ResourceList, RiskBadge,
    RiskLevel, SemanticNode, UiLimits, UiStateSnapshot, validate_snapshot,
};

use crate::plugins::{PluginKind, PluginRegistry};

const MAX_MERGED_PLUGIN_ITEMS: usize = 64;
const MAX_PLUGIN_COPY_BYTES: usize = 256 * 1024;
const MAX_CODE_PREVIEW_BYTES: usize = 4_096;

pub(crate) enum PluginExecutionPlan {
    CopyText(String),
    Workflow(String),
    Autocomplete(String),
}

pub(crate) fn collect_result_items(snapshot: &UiStateSnapshot) -> Vec<(String, String)> {
    let mut rows = Vec::new();
    if let Some(results) = snapshot
        .root
        .children
        .iter()
        .find(|node| node.id == "results")
    {
        collect_list_items(results, &mut rows);
        if !rows.is_empty() {
            return rows;
        }
    }
    collect_list_items(&snapshot.root, &mut rows);
    rows
}

pub(crate) fn count_result_items(snapshot: &UiStateSnapshot) -> usize {
    collect_result_items(snapshot).len()
}

fn collect_list_items(node: &SemanticNode, rows: &mut Vec<(String, String)>) {
    if let Component::ListItem(item) = &node.component {
        rows.push((item.title.clone(), node.id.clone()));
    }
    for child in &node.children {
        collect_list_items(child, rows);
    }
}

pub(crate) fn deduplicate_plugin_items(
    base: &UiStateSnapshot,
    plugin_items: Vec<SearchItem>,
) -> Vec<SearchItem> {
    let mut seen: HashSet<String> = collect_result_items(base)
        .into_iter()
        .map(|(_, id)| id)
        .collect();
    let mut out = Vec::new();
    for item in plugin_items {
        if out.len() >= MAX_MERGED_PLUGIN_ITEMS {
            break;
        }
        if seen.insert(item.id.clone()) {
            out.push(item);
        }
    }
    out
}

pub(crate) fn merge_plugin_items(
    base: &UiStateSnapshot,
    plugin_items: &[SearchItem],
    selected_index: usize,
    sequence: u64,
) -> Option<Arc<UiStateSnapshot>> {
    if plugin_items.is_empty() {
        return None;
    }
    let mut merged = base.clone();
    merged.sequence = sequence;
    let results_node = merged
        .root
        .children
        .iter_mut()
        .find(|node| node.id == "results")?;
    let local_count = results_node.children.len();
    let mut existing_ids: HashSet<String> = results_node
        .children
        .iter()
        .map(|child| child.id.clone())
        .collect();
    let mut appended = Vec::new();
    for item in plugin_items.iter().take(MAX_MERGED_PLUGIN_ITEMS) {
        if existing_ids.insert(item.id.clone()) {
            appended.push(item);
        }
    }
    if appended.is_empty() {
        return None;
    }
    if let Component::List(ref mut list) = results_node.component {
        for item in &appended {
            list.items.push(item.title.clone());
            results_node.children.push(SemanticNode::new(
                item.id.clone(),
                non_empty_label(&item.title, "插件结果"),
                Component::ListItem(ListItem {
                    common: PrimitiveCommon::new(
                        item.id.clone(),
                        non_empty_label(&item.title, "插件结果"),
                    ),
                    title: item.title.clone(),
                    subtitle: Some(truncate_utf8(&item.content, 240)),
                    status: Some(item.source.clone()),
                }),
            ));
        }
        let total = list.items.len();
        let clamped = selected_index.min(total.saturating_sub(1));
        list.selected_index = clamped;
        merged.keyboard.item_count = total.max(1);
        merged.keyboard.selected_index = clamped;
        if clamped >= local_count
            && let Some(selected_plugin) = appended.get(clamped - local_count)
        {
            apply_plugin_detail_nodes(&mut merged.root.children, selected_plugin);
        }
    } else {
        return None;
    }
    validate_snapshot(&merged, &UiLimits::default())
        .ok()
        .map(|()| Arc::new(merged))
}

fn apply_plugin_detail_nodes(children: &mut Vec<SemanticNode>, item: &SearchItem) {
    children.retain(|node| {
        !matches!(
            node.id.as_str(),
            "detail-card" | "detail-risk" | "detail-resources" | "detail-code"
        )
    });
    let payload = extract_alfred_arg(item).unwrap_or_else(|| item.content.clone());
    let summary = if item.content.is_empty() {
        "插件扩展结果 · 按 Enter 执行".to_owned()
    } else {
        truncate_utf8(&item.content, 200)
    };
    children.extend([
        SemanticNode::new(
            "detail-card",
            "插件结果详情",
            Component::ActionCard(ActionCard {
                common: PrimitiveCommon::new("detail-card", "插件结果详情"),
                title: item.title.clone(),
                summary,
                risk: RiskLevel::None,
            }),
        ),
        SemanticNode::new(
            "detail-risk",
            "风险等级",
            Component::RiskBadge(RiskBadge {
                common: PrimitiveCommon::new("detail-risk", "风险等级"),
                level: RiskLevel::None,
                text: "温路径插件".into(),
            }),
        ),
        SemanticNode::new(
            "detail-resources",
            "插件来源",
            Component::ResourceList(ResourceList {
                common: PrimitiveCommon::new("detail-resources", "插件来源"),
                resources: vec![Resource {
                    name: non_empty_label(&item.title, "插件项"),
                    kind: item.source.clone(),
                    scope: truncate_utf8(&item.id, 512),
                    sensitive: false,
                }],
            }),
        ),
        SemanticNode::new(
            "detail-code",
            "参数预览",
            Component::CodeBlock(CodeBlock {
                common: PrimitiveCommon::new("detail-code", "参数预览"),
                language: "text".into(),
                code: truncate_utf8(&payload, MAX_CODE_PREVIEW_BYTES),
                line_numbers: false,
            }),
        ),
    ]);
}

pub(crate) fn resolve_plugin_execution(
    workflow_id: &str,
    item: Option<&SearchItem>,
    registry: &PluginRegistry,
) -> PluginExecutionPlan {
    let plugin = registry.plugins().iter().find(|plugin| {
        let exact = format!("plugin:{}", plugin.id);
        let prefix = format!("plugin:{}:", plugin.id);
        workflow_id == exact
            || workflow_id.starts_with(&prefix)
            || item.is_some_and(|entry| entry.source == exact)
    });
    if let Some(plugin) = plugin
        && matches!(plugin.kind, PluginKind::ScriptFilter { .. })
        && let Some(item) = item
    {
        if let Some(auto) = extract_invalid_autocomplete(item) {
            return PluginExecutionPlan::Autocomplete(format!("{} {auto}", plugin.keyword));
        }
        let arg = extract_alfred_arg(item).unwrap_or_else(|| item.title.clone());
        let clean = sanitize_copy_payload(&arg);
        if !clean.is_empty() {
            return PluginExecutionPlan::CopyText(clean);
        }
    }
    PluginExecutionPlan::Workflow(workflow_id.to_owned())
}

fn extract_invalid_autocomplete(item: &SearchItem) -> Option<String> {
    item.content
        .split(" — ")
        .find_map(|part| part.strip_prefix("autocomplete:"))
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn extract_alfred_arg(item: &SearchItem) -> Option<String> {
    let parts: Vec<&str> = item
        .content
        .split(" — ")
        .map(str::trim)
        .filter(|part| !part.is_empty() && !part.starts_with("autocomplete:"))
        .collect();
    parts.last().map(|value| (*value).to_owned())
}

fn sanitize_copy_payload(raw: &str) -> String {
    let filtered: String = raw.chars().filter(|ch| *ch != '\0').collect();
    if filtered.len() <= MAX_PLUGIN_COPY_BYTES {
        return filtered;
    }
    let mut end = MAX_PLUGIN_COPY_BYTES;
    while end > 0 && !filtered.is_char_boundary(end) {
        end -= 1;
    }
    filtered[..end].to_owned()
}

fn non_empty_label(value: &str, fallback: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        fallback.to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn truncate_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}
