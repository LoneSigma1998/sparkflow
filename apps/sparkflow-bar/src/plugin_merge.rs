//! Pure snapshot merging, Alfred v2 security validators, rich detail-pane preview rendering,
//! and controlled execution/copy/quicklook/autocomplete resolution for warm-path plugin results.

use std::collections::{BTreeMap, HashSet};
use std::path::{Component as PathComponent, Path};
use std::sync::Arc;

use sparkflow_core_protocol::decode_bounded_json;
use sparkflow_core_search::SearchItem;
use sparkflow_ui_protocol::{
    ActionCard, CodeBlock, Component, ListItem, PrimitiveCommon, Resource, ResourceList, RiskBadge,
    RiskLevel, SemanticNode, UiLimits, UiStateSnapshot, validate_snapshot,
};

use crate::plugins::{
    MAX_ALFRED_ARG_ARRAY_LEN, MAX_ALFRED_ITEMS, MAX_ALFRED_MODS, MAX_ALFRED_VARIABLE_VALUE_BYTES,
    MAX_ALFRED_VARIABLES, MAX_RERUN_SECS, MAX_STDOUT_BYTES, MIN_RERUN_SECS, PluginArg, PluginError,
    PluginIcon, PluginIconKind, PluginItemMeta, PluginKind, PluginMod, PluginQueryBatch,
    PluginRegistry, PluginRichItem, PluginText, non_empty,
};

const MAX_MERGED_PLUGIN_ITEMS: usize = 64;
const MAX_PLUGIN_COPY_BYTES: usize = 256 * 1024;
const MAX_CODE_PREVIEW_BYTES: usize = 4_096;
const MAX_DETAIL_RESOURCES: usize = 16;
const MAX_MODIFIER_RESOURCES: usize = 6;
const MAX_VARIABLE_KEY_BYTES: usize = 128;
const MAX_ICON_PATH_BYTES: usize = 1_024;
const MAX_QUICKLOOK_URL_BYTES: usize = 2_048;

pub(crate) enum PluginExecutionPlan {
    CopyText(String),
    Workflow(String),
    Autocomplete(String),
}

/// Structured result of resolving an Alfred v2 / warm-path plugin item under an optional
/// keyboard modifier (`enter`, `cmd+enter`, `alt+enter`, `ctrl+enter`, `shift+enter`, `cmd+shift`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PluginMetaAction {
    Execute {
        arg: String,
        args: Vec<String>,
        subtitle: Option<String>,
        modifier: Option<String>,
        variables: BTreeMap<String, String>,
    },
    Autocomplete {
        query: String,
        modifier: Option<String>,
    },
    Disabled {
        subtitle: Option<String>,
        modifier: Option<String>,
    },
}

/// Normalizes an Alfred v2 modifier key or chord (e.g. `"shift+cmd+enter"` -> `"cmd+shift"`).
///
/// Returns `None` for plain `"enter"` / empty input or unrecognized tokens.
#[must_use]
pub fn normalize_modifier_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut flags = [false; 4]; // cmd, alt, ctrl, shift
    for token in trimmed.split('+') {
        let lower = token.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return None;
        }
        match lower.as_str() {
            "cmd" | "command" | "meta" | "super" | "⌘" => flags[0] = true,
            "alt" | "option" | "opt" | "⌥" => flags[1] = true,
            "ctrl" | "control" | "⌃" => flags[2] = true,
            "shift" | "⇧" => flags[3] = true,
            "enter" | "return" | "↩" => {}
            _ => return None,
        }
    }
    let names = ["cmd", "alt", "ctrl", "shift"];
    let active: Vec<&str> = flags
        .iter()
        .enumerate()
        .filter_map(|(i, on)| on.then_some(names[i]))
        .collect();
    (!active.is_empty()).then(|| active.join("+"))
}

fn has_uri_scheme(value: &str) -> bool {
    let Some(colon) = value.find(':') else {
        return false;
    };
    if colon == 0 {
        return true;
    }
    let bytes = value.as_bytes();
    if colon == 1 && bytes[0].is_ascii_alphabetic() && matches!(bytes.get(2), Some(b'\\' | b'/')) {
        return false;
    }
    let prefix = &value[..colon];
    !prefix.contains(['/', '\\'])
        && prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn contains_parent_traversal(path: &str) -> bool {
    path.split(['/', '\\']).any(|seg| seg == "..")
        || Path::new(path)
            .components()
            .any(|c| matches!(c, PathComponent::ParentDir))
}

/// Validates an Alfred v2 `icon` object (`{ path, type }`), rejecting `..`, NUL, and URI schemes.
pub fn validate_plugin_icon(path: &str, kind: Option<&str>) -> Result<PluginIcon, PluginError> {
    let trimmed = path.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_ICON_PATH_BYTES
        || trimmed.contains(['\0', '*', '?'])
        || trimmed.chars().any(char::is_control)
        || trimmed.starts_with("\\\\")
    {
        return Err(PluginError::UnsafePath(path.to_owned()));
    }
    let icon_kind = match non_empty(kind) {
        None => PluginIconKind::Image,
        Some(k) if k.eq_ignore_ascii_case("fileicon") => PluginIconKind::FileIcon,
        Some(k) if k.eq_ignore_ascii_case("filetype") => PluginIconKind::FileType,
        Some(other) => {
            return Err(PluginError::UnsafePath(format!(
                "unsupported icon type: {other}"
            )));
        }
    };
    if icon_kind == PluginIconKind::FileType {
        let valid_uti = !trimmed.contains("..")
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
        return valid_uti
            .then(|| PluginIcon {
                path: trimmed.to_owned(),
                kind: icon_kind,
            })
            .ok_or_else(|| PluginError::UnsafePath(path.to_owned()));
    }
    if has_uri_scheme(trimmed) || contains_parent_traversal(trimmed) {
        return Err(PluginError::UnsafePath(path.to_owned()));
    }
    Ok(PluginIcon {
        path: trimmed.to_owned(),
        kind: icon_kind,
    })
}

/// Strictly validates an Alfred v2 `quicklookurl`: allows only `https://` URLs or safe
/// local/plugin paths without `..`, NUL, control chars, or dangerous schemes (`javascript:`, `file://`, `http://`, `data:`).
pub fn validate_quicklook_url(raw: &str) -> Result<String, PluginError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_QUICKLOOK_URL_BYTES
        || trimmed.contains(['\0', '*', '?'])
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        || trimmed.starts_with("\\\\")
    {
        return Err(PluginError::UnsafePath(raw.to_owned()));
    }
    if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://") {
        let host = trimmed[8..].split(['/', '?', '#']).next().unwrap_or("");
        if host.is_empty()
            || host.starts_with(['.', ':', '@'])
            || host.contains("..")
            || host.contains('@')
        {
            return Err(PluginError::UnsafePath(raw.to_owned()));
        }
        return Ok(trimmed.to_owned());
    }
    if has_uri_scheme(trimmed) || contains_parent_traversal(trimmed) {
        return Err(PluginError::UnsafePath(raw.to_owned()));
    }
    Ok(trimmed.to_owned())
}

/// Validates Alfred v2 `variables` against entry count (`<= 32`), value size (`<= 4 KiB`), and NUL safety.
pub fn validate_variables(vars: &BTreeMap<String, String>) -> Result<(), PluginError> {
    if vars.len() > MAX_ALFRED_VARIABLES {
        return Err(PluginError::InvalidAlfredJson(format!(
            "variables count {} exceeds limit {MAX_ALFRED_VARIABLES}",
            vars.len()
        )));
    }
    for (key, value) in vars {
        if key.trim().is_empty() || key.len() > MAX_VARIABLE_KEY_BYTES || key.contains('\0') {
            return Err(PluginError::InvalidAlfredJson(format!(
                "invalid variable key `{key}`"
            )));
        }
        if value.len() > MAX_ALFRED_VARIABLE_VALUE_BYTES || value.contains('\0') {
            return Err(PluginError::InvalidAlfredJson(format!(
                "variable `{key}` value exceeds {MAX_ALFRED_VARIABLE_VALUE_BYTES} bytes or contains NUL"
            )));
        }
    }
    Ok(())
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
    merge_plugin_items_with_meta(
        base,
        plugin_items,
        &BTreeMap::new(),
        selected_index,
        sequence,
    )
}

/// Merges warm-path plugin results into the immutable snapshot and renders the rich right-pane
/// preview using [`PluginItemMeta`] when the selected row belongs to a plugin.
#[must_use]
pub fn merge_plugin_items_with_meta(
    base: &UiStateSnapshot,
    plugin_items: &[SearchItem],
    metas: &BTreeMap<String, PluginItemMeta>,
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
    let Component::List(ref mut list) = results_node.component else {
        return None;
    };
    for item in &appended {
        list.items.push(item.title.clone());
        let subtitle_text = metas
            .get(&item.id)
            .and_then(|m| m.subtitle.as_deref())
            .unwrap_or(&item.content);
        results_node.children.push(SemanticNode::new(
            item.id.clone(),
            non_empty_label(&item.title, "插件结果"),
            Component::ListItem(ListItem {
                common: PrimitiveCommon::new(
                    item.id.clone(),
                    non_empty_label(&item.title, "插件结果"),
                ),
                title: item.title.clone(),
                subtitle: Some(truncate_utf8(subtitle_text, 240)),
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
        if let Some(meta) = metas.get(&selected_plugin.id) {
            apply_plugin_meta_detail_nodes(&mut merged.root.children, meta);
        } else {
            let fallback = fallback_meta_from_search_item(selected_plugin);
            apply_plugin_meta_detail_nodes(&mut merged.root.children, &fallback);
        }
    }
    validate_snapshot(&merged, &UiLimits::default())
        .ok()
        .map(|()| Arc::new(merged))
}

/// Formats Plain Surface modifier hints for a plugin item, e.g.
/// `↩ 执行 · ⌘↩ 复制完整链接 · ⌥↩ 打开文档 · ⌘P 预览`.
#[must_use]
pub fn format_modifier_hints(meta: &PluginItemMeta) -> String {
    let mut hints = Vec::new();
    if meta.valid {
        hints.push("↩ 执行".to_owned());
    } else if meta.autocomplete.is_some() {
        hints.push("↩ 补全".to_owned());
    }
    for (key, mod_entry) in ordered_mods(&meta.mods).into_iter().take(4) {
        let desc = mod_entry
            .subtitle
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| truncate_utf8(s, 32))
            .unwrap_or_else(|| {
                if mod_entry.valid == Some(false) {
                    "禁用".to_owned()
                } else {
                    "变体执行".to_owned()
                }
            });
        hints.push(format!("{}↩ {desc}", modifier_symbol(key)));
    }
    if resolve_plugin_quicklook(meta).is_some() {
        hints.push("⌘P 预览".to_owned());
    }
    if meta.autocomplete.is_some() && meta.valid {
        hints.push("⇥ 补全".to_owned());
    }
    if hints.is_empty() {
        "只读插件项".to_owned()
    } else {
        hints.join(" · ")
    }
}

/// Builds bounded semantic detail-pane nodes (`ActionCard`, `RiskBadge`, `ResourceList`,
/// `CodeBlock`) from rich Alfred v2 / warm-path [`PluginItemMeta`].
#[must_use]
pub fn build_plugin_detail_nodes(meta: &PluginItemMeta) -> Vec<SemanticNode> {
    let hints = format_modifier_hints(meta);
    let summary = match meta.subtitle.as_deref().map(str::trim) {
        Some(sub) if !sub.is_empty() => truncate_utf8(&format!("{sub} · {hints}"), 280),
        _ => truncate_utf8(&hints, 280),
    };
    let wasm_status = meta.variables.get("wasm_status").map(String::as_str);
    let badge_text = match wasm_status {
        Some("error") => "温路径插件（错误）",
        Some("degraded") => "温路径插件（降级）",
        _ => "温路径插件",
    };

    let mut resources = Vec::with_capacity(MAX_DETAIL_RESOURCES);
    resources.push(Resource {
        name: non_empty_label(&meta.title, "插件项"),
        kind: format!("plugin:{}", meta.plugin_id),
        scope: truncate_utf8(&meta.item_id, 512),
        sensitive: false,
    });
    if let Some(icon) = &meta.icon
        && resources.len() < MAX_DETAIL_RESOURCES
    {
        resources.push(Resource {
            name: "图标".into(),
            kind: format!("icon:{}", icon.kind.as_str()),
            scope: truncate_utf8(&icon.path, 512),
            sensitive: false,
        });
    }
    if let Some(url) = resolve_plugin_quicklook(meta)
        && resources.len() < MAX_DETAIL_RESOURCES
    {
        resources.push(Resource {
            name: "快速预览".into(),
            kind: "quicklook".into(),
            scope: truncate_utf8(&url, 512),
            sensitive: false,
        });
    }
    if let Some(auto) = resolve_plugin_autocomplete(meta)
        && resources.len() < MAX_DETAIL_RESOURCES
    {
        resources.push(Resource {
            name: "自动补全".into(),
            kind: "autocomplete".into(),
            scope: truncate_utf8(&auto, 256),
            sensitive: false,
        });
    }
    for (key, mod_entry) in ordered_mods(&meta.mods)
        .into_iter()
        .take(MAX_MODIFIER_RESOURCES)
    {
        if resources.len() >= MAX_DETAIL_RESOURCES {
            break;
        }
        let scope = mod_entry
            .subtitle
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
            .or_else(|| mod_entry.arg.as_ref().map(PluginArg::joined))
            .unwrap_or_else(|| key.to_owned());
        resources.push(Resource {
            name: format!("{}↩", modifier_symbol(key)),
            kind: format!("mod:{key}"),
            scope: truncate_utf8(&scope, 256),
            sensitive: false,
        });
    }

    vec![
        SemanticNode::new(
            "detail-card",
            "插件结果详情",
            Component::ActionCard(ActionCard {
                common: PrimitiveCommon::new("detail-card", "插件结果详情"),
                title: meta.title.clone(),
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
                text: badge_text.into(),
            }),
        ),
        SemanticNode::new(
            "detail-resources",
            "插件来源与元数据",
            Component::ResourceList(ResourceList {
                common: PrimitiveCommon::new("detail-resources", "插件来源与元数据"),
                resources,
            }),
        ),
        SemanticNode::new(
            "detail-code",
            "参数与复制预览",
            Component::CodeBlock(CodeBlock {
                common: PrimitiveCommon::new("detail-code", "参数与复制预览"),
                language: "text".into(),
                code: truncate_utf8(&build_code_preview(meta), MAX_CODE_PREVIEW_BYTES),
                line_numbers: false,
            }),
        ),
    ]
}

fn apply_plugin_meta_detail_nodes(children: &mut Vec<SemanticNode>, meta: &PluginItemMeta) {
    children.retain(|node| {
        !matches!(
            node.id.as_str(),
            "detail-card" | "detail-risk" | "detail-resources" | "detail-code"
        )
    });
    children.extend(build_plugin_detail_nodes(meta));
}

fn build_code_preview(meta: &PluginItemMeta) -> String {
    let mut sections = Vec::new();
    if let Some(copy) = meta
        .text
        .as_ref()
        .and_then(|t| t.copy.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        sections.push(format!("copy: {copy}"));
    }
    if let Some(arg) = meta.arg.as_ref().filter(|a| !a.is_empty()) {
        let joined = arg.joined();
        if !sections.iter().any(|s| s.ends_with(&joined)) {
            sections.push(format!("arg: {joined}"));
        }
    }
    if let Some(large) = meta
        .text
        .as_ref()
        .and_then(|t| t.largetype.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        sections.push(format!("largetype: {large}"));
    }
    if sections.is_empty() {
        meta.subtitle.clone().unwrap_or_else(|| meta.title.clone())
    } else {
        sections.join("\n")
    }
}

fn fallback_meta_from_search_item(item: &SearchItem) -> PluginItemMeta {
    let plugin_id = item
        .source
        .strip_prefix("plugin:")
        .unwrap_or(&item.source)
        .to_owned();
    let autocomplete = extract_invalid_autocomplete(item);
    PluginItemMeta {
        plugin_id,
        item_id: item.id.clone(),
        keyword: None,
        title: item.title.clone(),
        subtitle: (!item.content.is_empty()).then(|| item.content.clone()),
        arg: extract_alfred_arg(item).map(PluginArg::Single),
        valid: autocomplete.is_none(),
        autocomplete,
        icon: None,
        mods: BTreeMap::new(),
        text: None,
        quicklook_url: None,
        variables: BTreeMap::new(),
    }
}

/// Resolves execution of a rich [`PluginItemMeta`] under an optional keyboard modifier
/// (`None`, `"enter"`, `"cmd+enter"`, `"alt+enter"`, `"ctrl+enter"`, `"shift+cmd+enter"`, etc.).
#[must_use]
pub fn resolve_plugin_meta_execution(
    meta: &PluginItemMeta,
    modifier: Option<&str>,
) -> PluginMetaAction {
    let normalized = modifier.and_then(normalize_modifier_key);
    let mod_override = normalized.as_deref().and_then(|k| meta.mods.get(k));
    let effective_valid = mod_override.and_then(|m| m.valid).unwrap_or(meta.valid);
    let effective_subtitle = mod_override
        .and_then(|m| m.subtitle.clone())
        .or_else(|| meta.subtitle.clone());
    if !effective_valid {
        return match resolve_plugin_autocomplete(meta) {
            Some(query) => PluginMetaAction::Autocomplete {
                query,
                modifier: normalized,
            },
            None => PluginMetaAction::Disabled {
                subtitle: effective_subtitle,
                modifier: normalized,
            },
        };
    }
    let effective_arg = mod_override
        .and_then(|m| m.arg.clone())
        .or_else(|| meta.arg.clone());
    let (arg, args) = match effective_arg {
        Some(PluginArg::Single(s)) => {
            let clean = sanitize_copy_payload(&s);
            let list = if clean.is_empty() {
                Vec::new()
            } else {
                vec![clean.clone()]
            };
            (clean, list)
        }
        Some(PluginArg::Array(list)) => {
            let clean_list: Vec<String> = list
                .into_iter()
                .map(|s| sanitize_copy_payload(&s))
                .collect();
            (sanitize_copy_payload(&clean_list.join(" ")), clean_list)
        }
        None => {
            let fb = sanitize_copy_payload(&meta.title);
            (fb.clone(), vec![fb])
        }
    };
    let mut variables = meta.variables.clone();
    if let Some(m) = mod_override {
        for (k, v) in &m.variables {
            if variables.len() >= MAX_ALFRED_VARIABLES && !variables.contains_key(k) {
                break;
            }
            variables.insert(k.clone(), v.clone());
        }
    }
    PluginMetaAction::Execute {
        arg,
        args,
        subtitle: effective_subtitle,
        modifier: normalized,
        variables,
    }
}

/// Resolves the clipboard copy payload for a plugin item, preferring `text.copy` and falling
/// back to `arg`.
#[must_use]
pub fn resolve_plugin_copy(meta: &PluginItemMeta) -> Option<String> {
    if let Some(copy) = meta.text.as_ref().and_then(|t| t.copy.as_deref()) {
        let clean = sanitize_copy_payload(copy);
        if !clean.trim().is_empty() {
            return Some(clean);
        }
    }
    let arg = meta.arg.as_ref()?.joined();
    let clean = sanitize_copy_payload(&arg);
    (!clean.trim().is_empty()).then_some(clean)
}

/// Resolves a strictly validated QuickLook target (`https://` or safe plugin/local path).
#[must_use]
pub fn resolve_plugin_quicklook(meta: &PluginItemMeta) -> Option<String> {
    validate_quicklook_url(meta.quicklook_url.as_deref()?).ok()
}

/// Resolves the `Tab` autocomplete query for a plugin item, preserving the plugin keyword prefix.
#[must_use]
pub fn resolve_plugin_autocomplete(meta: &PluginItemMeta) -> Option<String> {
    let clean = sanitize_copy_payload(meta.autocomplete.as_deref()?);
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(kw) = meta
        .keyword
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let prefix = format!("{kw} ");
        if trimmed == kw || trimmed.starts_with(&prefix) {
            return Some(trimmed.to_owned());
        }
        return Some(format!("{kw} {trimmed}"));
    }
    Some(trimmed.to_owned())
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
        && matches!(
            plugin.kind,
            PluginKind::ScriptFilter { .. }
                | PluginKind::Workflow {
                    script: Some(_),
                    ..
                }
        )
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

fn ordered_mods(mods: &BTreeMap<String, PluginMod>) -> Vec<(&str, &PluginMod)> {
    const PREFERRED: [&str; 4] = ["cmd", "alt", "ctrl", "shift"];
    let mut out = Vec::with_capacity(mods.len());
    for key in PREFERRED {
        if let Some(val) = mods.get(key) {
            out.push((key, val));
        }
    }
    for (k, v) in mods {
        if !PREFERRED.contains(&k.as_str()) {
            out.push((k.as_str(), v));
        }
    }
    out
}

fn modifier_symbol(key: &str) -> String {
    let mut out = String::new();
    for part in key.split('+') {
        match part {
            "cmd" => out.push('⌘'),
            "alt" => out.push('⌥'),
            "ctrl" => out.push('⌃'),
            "shift" => out.push('⇧'),
            other => out.push_str(other),
        }
    }
    out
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

#[derive(Debug, serde::Deserialize)]
#[serde(untagged)]
enum AlfredArgRaw {
    Single(String),
    Array(Vec<String>),
}
impl AlfredArgRaw {
    fn into_arg(self) -> PluginArg {
        match self {
            Self::Single(s) => PluginArg::Single(strip_nul(&s)),
            Self::Array(v) => PluginArg::Array(
                v.into_iter()
                    .take(MAX_ALFRED_ARG_ARRAY_LEN)
                    .map(|s| strip_nul(&s))
                    .collect(),
            ),
        }
    }
}

#[derive(Debug, Default, serde::Deserialize)]
#[serde(default)]
struct AlfredIconRaw {
    path: String,
    #[serde(rename = "type")]
    icon_type: Option<String>,
}

#[derive(Debug, Default, serde::Deserialize)]
#[serde(default)]
struct AlfredTextRaw {
    copy: Option<String>,
    largetype: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(untagged)]
enum AlfredScalar {
    S(String),
    B(bool),
    I(i64),
    U(u64),
    F(f64),
}
impl AlfredScalar {
    fn into_str(self) -> String {
        match self {
            Self::S(s) => s,
            Self::B(b) => b.to_string(),
            Self::I(n) => n.to_string(),
            Self::U(n) => n.to_string(),
            Self::F(f) => f.to_string(),
        }
    }
}

#[derive(Debug, Default, serde::Deserialize)]
#[serde(default)]
struct AlfredModRaw {
    subtitle: Option<String>,
    arg: Option<AlfredArgRaw>,
    valid: Option<bool>,
    variables: BTreeMap<String, AlfredScalar>,
    icon: Option<AlfredIconRaw>,
}

#[derive(Debug, Default, serde::Deserialize)]
#[serde(default)]
struct AlfredItemRaw {
    uid: Option<String>,
    title: String,
    subtitle: Option<String>,
    arg: Option<AlfredArgRaw>,
    valid: Option<bool>,
    autocomplete: Option<String>,
    icon: Option<AlfredIconRaw>,
    mods: BTreeMap<String, AlfredModRaw>,
    text: Option<AlfredTextRaw>,
    quicklookurl: Option<String>,
    variables: BTreeMap<String, AlfredScalar>,
}

#[derive(Debug, serde::Deserialize)]
struct AlfredRespRaw {
    items: Vec<AlfredItemRaw>,
    #[serde(default)]
    rerun: Option<f64>,
    #[serde(default)]
    variables: BTreeMap<String, AlfredScalar>,
}

fn strip_nul(s: &str) -> String {
    s.chars().filter(|c| *c != '\0').collect()
}

fn str_vars(raw: BTreeMap<String, AlfredScalar>) -> BTreeMap<String, String> {
    raw.into_iter().map(|(k, v)| (k, v.into_str())).collect()
}

fn opt_icon(
    raw: Option<AlfredIconRaw>,
    id: &str,
    lbl: &str,
    w: &mut Vec<String>,
) -> Option<PluginIcon> {
    let ic = raw.filter(|i| !i.path.trim().is_empty())?;
    validate_plugin_icon(&ic.path, ic.icon_type.as_deref())
        .map_err(|e| w.push(format!("{id}: rejected {lbl}: {e}")))
        .ok()
}

/// Parses bounded Alfred Script Filter JSON v1/v2 into a full [`PluginQueryBatch`].
pub fn parse_alfred_batch(plugin_id: &str, bytes: &[u8]) -> Result<PluginQueryBatch, PluginError> {
    if bytes.len() > MAX_STDOUT_BYTES {
        return Err(PluginError::OutputTooLarge {
            limit: MAX_STDOUT_BYTES,
        });
    }
    let resp: AlfredRespRaw = decode_bounded_json(bytes, MAX_STDOUT_BYTES)
        .map_err(|e| PluginError::InvalidAlfredJson(e.to_string()))?;
    let resp_vars = str_vars(resp.variables);
    validate_variables(&resp_vars)?;
    let rerun_secs = match resp.rerun {
        Some(v) if v.is_finite() => Some(v.clamp(MIN_RERUN_SECS, MAX_RERUN_SECS)),
        Some(_) => {
            return Err(PluginError::InvalidAlfredJson(
                "rerun must be finite".into(),
            ));
        }
        None => None,
    };
    let source = format!("plugin:{plugin_id}");
    let (mut warnings, mut items) = (Vec::new(), Vec::new());
    for (idx, raw) in resp.items.into_iter().take(MAX_ALFRED_ITEMS).enumerate() {
        let Some(t_raw) = non_empty(Some(&raw.title)) else {
            continue;
        };
        let title = strip_nul(t_raw);
        let uid = strip_nul(non_empty(raw.uid.as_deref()).unwrap_or(&idx.to_string()));
        let item_id = format!("plugin:{plugin_id}:{uid}");
        let subtitle = non_empty(raw.subtitle.as_deref()).map(strip_nul);
        let arg = raw.arg.map(AlfredArgRaw::into_arg);
        let valid = raw.valid.unwrap_or(true);
        let autocomplete = non_empty(raw.autocomplete.as_deref()).map(strip_nul);

        let raw_vars = str_vars(raw.variables);
        validate_variables(&raw_vars)?;
        let mut merged_vars = resp_vars.clone();
        merged_vars.extend(raw_vars);
        validate_variables(&merged_vars)?;

        let icon = opt_icon(raw.icon, &item_id, "icon", &mut warnings);
        let quicklook_url = non_empty(raw.quicklookurl.as_deref()).and_then(|u| {
            validate_quicklook_url(u)
                .map_err(|e| warnings.push(format!("{item_id}: rejected quicklookurl: {e}")))
                .ok()
        });
        let mut mods = BTreeMap::new();
        for (rk, rm) in raw.mods.into_iter().take(MAX_ALFRED_MODS) {
            let mv = str_vars(rm.variables);
            validate_variables(&mv)?;
            let Some(nk) = normalize_modifier_key(&rk) else {
                warnings.push(format!("{item_id}: ignored unknown mod `{rk}`"));
                continue;
            };
            mods.insert(
                nk,
                PluginMod {
                    subtitle: non_empty(rm.subtitle.as_deref()).map(strip_nul),
                    arg: rm.arg.map(AlfredArgRaw::into_arg),
                    valid: rm.valid,
                    variables: mv,
                    icon: opt_icon(rm.icon, &item_id, "mod icon", &mut warnings),
                },
            );
        }
        let text = raw.text.and_then(|t| {
            let copy = non_empty(t.copy.as_deref()).map(strip_nul);
            let largetype = non_empty(t.largetype.as_deref()).map(strip_nul);
            (copy.is_some() || largetype.is_some()).then_some(PluginText { copy, largetype })
        });
        let arg_j = arg.as_ref().map(PluginArg::joined);
        let mut parts: Vec<String> = subtitle.iter().cloned().collect();
        if let Some(a) = non_empty(arg_j.as_deref()).filter(|a| subtitle.as_deref() != Some(*a)) {
            parts.push(a.to_owned());
        }
        if let Some(auto) = autocomplete.as_deref() {
            if !valid {
                parts.push(format!("autocomplete:{auto}"));
            } else if parts.is_empty() {
                parts.push(auto.to_owned());
            }
        }
        let mut search_item = SearchItem::new(item_id.clone(), title.clone(), parts.join(" — "));
        search_item.source = source.clone();
        search_item.last_used_unix_ms = 0;
        let meta = PluginItemMeta {
            plugin_id: plugin_id.to_owned(),
            item_id,
            keyword: None,
            title,
            subtitle,
            arg,
            valid,
            autocomplete,
            icon,
            mods,
            text,
            quicklook_url,
            variables: merged_vars,
        };
        items.push(PluginRichItem { search_item, meta });
    }
    Ok(PluginQueryBatch {
        items,
        rerun_secs,
        variables: resp_vars,
        warnings,
    })
}

/// Parses bounded Alfred Script Filter JSON v1/v2 into `SearchItem`s (`source = "plugin:<id>"`).
pub fn parse_alfred_json(plugin_id: &str, bytes: &[u8]) -> Result<Vec<SearchItem>, PluginError> {
    parse_alfred_batch(plugin_id, bytes).map(PluginQueryBatch::into_search_items)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugins::{MAX_RERUN_SECS, MIN_RERUN_SECS, parse_alfred_batch};
    use sparkflow_ui_protocol::{
        KeyboardMode, KeyboardState, List, SearchField, UI_PROTOCOL_VERSION, UiCapabilities,
    };

    fn list_snapshot() -> UiStateSnapshot {
        let mut results = SemanticNode::new(
            "results",
            "搜索结果",
            Component::List(List {
                common: PrimitiveCommon::new("results", "搜索结果"),
                items: vec!["本地项".into()],
                selected_index: 0,
                empty_label: "无结果".into(),
            }),
        );
        results.children.push(SemanticNode::new(
            "local:1",
            "本地项",
            Component::ListItem(ListItem {
                common: PrimitiveCommon::new("local:1", "本地项"),
                title: "本地项".into(),
                subtitle: Some("core".into()),
                status: None,
            }),
        ));
        let mut root = SemanticNode::new(
            "root",
            "Sparkflow",
            Component::SearchField(SearchField {
                common: PrimitiveCommon::new("root", "Sparkflow"),
                placeholder: "Search".into(),
                query: "doc arch".into(),
                shortcut: None,
            }),
        );
        root.children.push(results);
        UiStateSnapshot {
            protocol_version: UI_PROTOCOL_VERSION,
            sequence: 1,
            capabilities: UiCapabilities::default(),
            keyboard: KeyboardState::new(KeyboardMode::List, 1, 0),
            root,
            execution: None,
        }
    }

    #[test]
    fn parses_full_alfred_v2_fields_renders_preview_and_resolves_modifiers() {
        let raw = r#"{"rerun":12.5,"variables":{"workspace":"sparkflow","env":"prod"},"items":[{"uid":"doc-1","title":"Architecture Spec","subtitle":"Core v1.0 design document","arg":["open","docs/ARCHITECTURE.md"],"valid":true,"autocomplete":"arch","icon":{"path":"assets/doc.png"},"quicklookurl":"https://docs.sparkflow.dev/architecture","text":{"copy":"https://docs.sparkflow.dev/architecture#copy","largetype":"Sparkflow Architecture v1.0"},"mods":{"cmd":{"subtitle":"复制原文路径","arg":"docs/ARCHITECTURE.md","valid":true,"variables":{"action":"copy_path"}},"alt":{"subtitle":"在线查看","arg":"https://docs.sparkflow.dev/architecture","valid":true},"ctrl":{"subtitle":"仅补全","valid":false},"shift+cmd":{"subtitle":"浅克隆","arg":["--depth","1"],"valid":true,"variables":{"shallow":"true"}}}}]}"#.as_bytes();
        let mut batch = parse_alfred_batch("docs.plugin", raw).expect("parse v2");
        assert_eq!(batch.rerun_secs, Some(MAX_RERUN_SECS));
        assert!(batch.warnings.is_empty(), "{:?}", batch.warnings);
        batch.items[0].meta.keyword = Some("doc".into());
        let meta = batch.items[0].meta.clone();
        assert_eq!(
            meta.icon,
            Some(PluginIcon {
                path: "assets/doc.png".into(),
                kind: PluginIconKind::Image
            })
        );
        let (metas, items) = (batch.meta_map(), batch.into_search_items());

        let base = list_snapshot();
        let merged =
            merge_plugin_items_with_meta(&base, &items, &metas, count_result_items(&base), 9)
                .expect("merged snapshot");
        validate_snapshot(&merged, &UiLimits::default()).expect("snapshot validates");

        let card = merged
            .root
            .children
            .iter()
            .find_map(|n| match &n.component {
                Component::ActionCard(c) if n.id == "detail-card" => Some(c),
                _ => None,
            })
            .expect("detail card");
        assert_eq!(card.title, "Architecture Spec");
        assert!(
            card.summary.contains("↩ 执行")
                && card.summary.contains("⌘↩ 复制原文路径")
                && card.summary.contains("⌥↩ 在线查看")
                && card.summary.contains("⌘P 预览")
        );

        let res = merged
            .root
            .children
            .iter()
            .find_map(|n| match &n.component {
                Component::ResourceList(r) if n.id == "detail-resources" => Some(r),
                _ => None,
            })
            .expect("detail resources");
        assert!(res.resources.len() <= MAX_DETAIL_RESOURCES);
        assert!(res.resources.iter().any(|r| r.scope == "assets/doc.png"));
        assert!(
            res.resources
                .iter()
                .any(|r| r.kind == "quicklook" && r.scope.contains("docs.sparkflow.dev"))
        );

        let code = merged
            .root
            .children
            .iter()
            .find_map(|n| match &n.component {
                Component::CodeBlock(c) if n.id == "detail-code" => Some(c),
                _ => None,
            })
            .expect("detail code");
        assert!(
            code.code
                .contains("https://docs.sparkflow.dev/architecture#copy")
                && code.code.contains("open docs/ARCHITECTURE.md")
                && code.code.contains("Sparkflow Architecture v1.0")
        );

        assert_eq!(
            resolve_plugin_copy(&meta).as_deref(),
            Some("https://docs.sparkflow.dev/architecture#copy")
        );
        assert_eq!(
            resolve_plugin_quicklook(&meta).as_deref(),
            Some("https://docs.sparkflow.dev/architecture")
        );
        assert_eq!(
            resolve_plugin_autocomplete(&meta).as_deref(),
            Some("doc arch")
        );
        assert!(
            matches!(resolve_plugin_meta_execution(&meta, None), PluginMetaAction::Execute { ref args, modifier: None, .. } if args == &["open", "docs/ARCHITECTURE.md"])
        );
        assert!(
            matches!(resolve_plugin_meta_execution(&meta, Some("cmd+enter")), PluginMetaAction::Execute { ref arg, ref modifier, ref variables, .. } if arg == "docs/ARCHITECTURE.md" && modifier.as_deref() == Some("cmd") && variables.get("action").map(String::as_str) == Some("copy_path") && variables.get("workspace").map(String::as_str) == Some("sparkflow"))
        );
        assert!(
            matches!(resolve_plugin_meta_execution(&meta, Some("alt+enter")), PluginMetaAction::Execute { ref arg, ref modifier, .. } if arg == "https://docs.sparkflow.dev/architecture" && modifier.as_deref() == Some("alt"))
        );
        assert!(
            matches!(resolve_plugin_meta_execution(&meta, Some("ctrl+enter")), PluginMetaAction::Autocomplete { ref query, ref modifier } if query == "doc arch" && modifier.as_deref() == Some("ctrl"))
        );
        assert!(
            matches!(resolve_plugin_meta_execution(&meta, Some("shift+cmd+enter")), PluginMetaAction::Execute { ref args, ref modifier, ref variables, .. } if args == &["--depth", "1"] && modifier.as_deref() == Some("cmd+shift") && variables.get("shallow").map(String::as_str) == Some("true"))
        );
        assert_eq!(
            parse_alfred_batch("p", br#"{"rerun":0.01,"items":[]}"#)
                .expect("low")
                .rerun_secs,
            Some(MIN_RERUN_SECS)
        );
    }

    #[test]
    fn rejects_malicious_quicklookurl_icon_traversal_and_oversized_variables() {
        for bad in [
            "javascript:alert(1)",
            "JAVASCRIPT:alert(1)",
            "file:///etc/passwd",
            "http://insecure.example/a",
            "../../etc/passwd",
        ] {
            assert!(validate_quicklook_url(bad).is_err());
        }
        assert!(validate_quicklook_url("https://safe.example/doc").is_ok());
        assert!(validate_quicklook_url("docs/preview.md").is_ok());
        assert!(validate_plugin_icon("../../etc/passwd", None).is_err());
        assert!(validate_plugin_icon("icons/a\0b.png", None).is_err());
        assert!(validate_plugin_icon("file:///etc/passwd", Some("fileicon")).is_err());
        assert!(validate_plugin_icon("../evil", Some("filetype")).is_err());
        assert_eq!(
            validate_plugin_icon("public.jpeg", Some("filetype"))
                .unwrap()
                .kind,
            PluginIconKind::FileType
        );
        assert_eq!(
            validate_plugin_icon("/Applications/Safari.app", Some("fileicon"))
                .unwrap()
                .kind,
            PluginIconKind::FileIcon
        );

        let unsafe_item = br#"{"items":[{"uid":"x","title":"Evil","quicklookurl":"javascript:alert(1)","icon":{"path":"../../etc/passwd"}}]}"#;
        let batch = parse_alfred_batch("evil.plugin", unsafe_item).expect("sanitized");
        let meta = &batch.items[0].meta;
        assert!(
            meta.quicklook_url.is_none()
                && resolve_plugin_quicklook(meta).is_none()
                && meta.icon.is_none()
                && batch.warnings.len() == 2
        );

        let too_many: BTreeMap<String, String> = (0..=MAX_ALFRED_VARIABLES)
            .map(|i| (format!("k{i}"), "v".into()))
            .collect();
        let body =
            serde_json::to_vec(&serde_json::json!({ "variables": too_many, "items": [] })).unwrap();
        assert!(matches!(
            parse_alfred_batch("p", &body),
            Err(PluginError::InvalidAlfredJson(_))
        ));
        let huge = serde_json::to_vec(&serde_json::json!({ "variables": { "big": "x".repeat(MAX_ALFRED_VARIABLE_VALUE_BYTES + 1) }, "items": [] })).unwrap();
        assert!(matches!(
            parse_alfred_batch("p", &huge),
            Err(PluginError::InvalidAlfredJson(_))
        ));

        let mut fb = PluginItemMeta {
            plugin_id: "p".into(),
            item_id: "plugin:p:1".into(),
            keyword: Some("p".into()),
            title: "Item".into(),
            arg: Some(PluginArg::Array(vec!["hello".into(), "world".into()])),
            valid: true,
            quicklook_url: Some("javascript:alert(1)".into()),
            ..Default::default()
        };
        assert_eq!(resolve_plugin_copy(&fb).as_deref(), Some("hello world"));
        assert!(resolve_plugin_quicklook(&fb).is_none());
        fb.quicklook_url = Some("docs/safe.pdf".into());
        assert_eq!(
            resolve_plugin_quicklook(&fb).as_deref(),
            Some("docs/safe.pdf")
        );
    }
}
