//! Pure snapshot merging, Alfred v2 security validators, rich detail-pane preview rendering,
//! and controlled execution/copy/quicklook/largetype/autocomplete resolution for warm-path plugins.

use std::collections::{BTreeMap, HashSet};
use std::ffi::OsStr;
use std::path::{Component as PathComponent, Path, PathBuf};
use std::sync::Arc;

use serde_json::Value;
use sha2::{Digest, Sha256};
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

/// Strictly validated Alfred v2 QuickLook target: canonical `https://` URL or clean relative path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuickLookTarget {
    HttpsUrl(String),
    RelativePath(PathBuf),
}

/// Safe QuickLook target after symlink and canonical containment verification under a plugin root.
#[allow(dead_code)] // Wave 2 runtime_worker entry point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuickLookResolved {
    HttpsUrl(String),
    LocalFile(PathBuf),
}

/// Structured result of resolving an Alfred v2 / warm-path plugin item under an optional modifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PluginMetaAction {
    Execute {
        arg: String,
        args: Vec<String>,
        subtitle: Option<String>,
        modifier: Option<String>,
        variables: BTreeMap<String, String>,
        copy_text: Option<String>,
        largetype: Option<String>,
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

/// Normalizes an Alfred v2 modifier key or chord into canonical alphabetical order
/// (`alt`, `cmd`, `ctrl`, `fn`, `shift`), e.g. `"shift+cmd+enter"` -> `"cmd+shift"`,
/// `"command+option"` -> `"alt+cmd"`, `"shift+fn"` -> `"fn+shift"`.
#[must_use]
pub fn normalize_modifier_key(raw: &str) -> Option<String> {
    let mut flags = [false; 5]; // alt, cmd, ctrl, fn, shift (alphabetical)
    for token in raw.trim().split('+') {
        match token.trim().to_ascii_lowercase().as_str() {
            "alt" | "option" | "opt" | "⌥" => flags[0] = true,
            "cmd" | "command" | "meta" | "super" | "⌘" => flags[1] = true,
            "ctrl" | "control" | "⌃" => flags[2] = true,
            "fn" | "function" | "🌐" => flags[3] = true,
            "shift" | "⇧" => flags[4] = true,
            "enter" | "return" | "↩" => {}
            _ => return None,
        }
    }
    const NAMES: [&str; 5] = ["alt", "cmd", "ctrl", "fn", "shift"];
    let active: Vec<&str> = flags
        .into_iter()
        .zip(NAMES)
        .filter_map(|(on, n)| on.then_some(n))
        .collect();
    (!active.is_empty()).then(|| active.join("+"))
}

fn bad_json(msg: impl Into<String>) -> PluginError {
    PluginError::InvalidAlfredJson(msg.into())
}

fn has_uri_scheme(v: &str) -> bool {
    let Some(c) = v.find(':') else { return false };
    let b = v.as_bytes();
    if c == 0 {
        return true;
    }
    if c == 1 && b[0].is_ascii_alphabetic() && matches!(b.get(2), Some(b'\\' | b'/')) {
        return false;
    }
    let p = &v[..c];
    !p.contains(['/', '\\'])
        && p.bytes()
            .all(|x| x.is_ascii_alphanumeric() || b"+-.".contains(&x))
}

/// Validates an Alfred v2 `icon` object (`{ path, type }`), rejecting `..`, NUL, and URI schemes.
pub fn validate_plugin_icon(path: &str, kind: Option<&str>) -> Result<PluginIcon, PluginError> {
    let t = path.trim();
    let err = || PluginError::UnsafePath(path.to_owned());
    let bad = t.is_empty() || t.len() > MAX_ICON_PATH_BYTES || t.contains(['\0', '*', '?']);
    if bad || t.chars().any(char::is_control) || t.starts_with("\\\\") {
        return Err(err());
    }
    let icon_kind = match non_empty(kind) {
        None => PluginIconKind::Image,
        Some(k) if k.eq_ignore_ascii_case("fileicon") => PluginIconKind::FileIcon,
        Some(k) if k.eq_ignore_ascii_case("filetype") => PluginIconKind::FileType,
        Some(o) => {
            let msg = format!("unsupported icon type: {o}");
            return Err(PluginError::UnsafePath(msg));
        }
    };
    let ok = if icon_kind == PluginIconKind::FileType {
        let uti = |b: u8| b.is_ascii_alphanumeric() || b".-_".contains(&b);
        !t.contains("..") && t.bytes().all(uti)
    } else {
        let up = t.split(['/', '\\']).any(|s| s == "..")
            || Path::new(t)
                .components()
                .any(|c| matches!(c, PathComponent::ParentDir));
        !has_uri_scheme(t) && !up
    };
    let (p, kind) = (t.to_owned(), icon_kind);
    ok.then_some(PluginIcon { path: p, kind }).ok_or_else(err)
}

fn parse_https_quicklook(rest: &str) -> Option<String> {
    let bad = |c: char| c.is_whitespace() || "\\`$;|<>\"'*".contains(c);
    let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
    if rest.chars().any(bad) || auth.is_empty() || auth.contains('@') || auth.contains("..") {
        return None;
    }
    let ok_p =
        |p: &str| p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|n| n > 0);
    let ok = if let Some(after) = auth.strip_prefix('[') {
        let (a, tail) = after.split_once(']')?;
        let ip = |b: u8| b.is_ascii_hexdigit() || b":.".contains(&b);
        !a.is_empty()
            && a.bytes().all(ip)
            && (tail.is_empty() || tail.strip_prefix(':').is_some_and(ok_p))
    } else {
        let (h, p) = auth
            .split_once(':')
            .map_or((auth, None), |(h, p)| (h, Some(p)));
        let hc = |b: u8| b.is_ascii_alphanumeric() || b".-".contains(&b);
        !h.is_empty()
            && !h.starts_with(['.', '-'])
            && !h.ends_with(['.', '-'])
            && h.bytes().all(hc)
            && p.is_none_or(ok_p)
    };
    ok.then(|| format!("https://{rest}"))
}

/// Strictly parses an Alfred v2 `quicklookurl` into either a canonical `https://` URL
/// or a clean relative path (`Component::Normal` only). Rejects absolute paths, UNC/drive
/// prefixes, tilde paths, backslashes, traversal, control characters, and other URI schemes.
#[must_use]
pub fn parse_quicklook_target(raw: &str) -> Option<QuickLookTarget> {
    let t = raw.trim();
    let bad_c = |b: u8| b <= 0x1f || b == 0x7f;
    if t.is_empty()
        || t.len() > MAX_QUICKLOOK_URL_BYTES
        || t.bytes().any(bad_c)
        || t.chars().any(char::is_control)
    {
        return None;
    }
    if t.len() >= 8 && t[..8].eq_ignore_ascii_case("https://") {
        return parse_https_quicklook(&t[8..]).map(QuickLookTarget::HttpsUrl);
    }
    let b = t.as_bytes();
    let drive = b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':';
    let bad_seg = |s: &str| s.is_empty() || s == "." || s == "..";
    if has_uri_scheme(t)
        || drive
        || Path::new(t).is_absolute()
        || t.starts_with(['/', '\\', '~'])
        || t.contains(['\\', ':', '*', '?'])
        || t.split('/').any(bad_seg)
    {
        return None;
    }
    let mut clean = PathBuf::new();
    for comp in Path::new(t).components() {
        let PathComponent::Normal(seg) = comp else {
            return None;
        };
        clean.push(seg);
    }
    (!clean.as_os_str().is_empty()).then_some(QuickLookTarget::RelativePath(clean))
}

/// Validates an Alfred v2 `quicklookurl` strictly via [`parse_quicklook_target`], returning
/// the canonical HTTPS URL or clean `/`-joined relative path string.
#[must_use]
pub fn validate_quicklook_target(raw: &str) -> Option<String> {
    match parse_quicklook_target(raw)? {
        QuickLookTarget::HttpsUrl(url) => Some(url),
        QuickLookTarget::RelativePath(path) => {
            let parts: Vec<&str> = path.iter().filter_map(OsStr::to_str).collect();
            (!parts.is_empty()).then(|| parts.join("/"))
        }
    }
}

/// Strictly validates an Alfred v2 `quicklookurl`, delegating to [`validate_quicklook_target`].
pub fn validate_quicklook_url(raw: &str) -> Result<String, PluginError> {
    let h = || hex::encode(Sha256::digest(raw.as_bytes()));
    validate_quicklook_target(raw)
        .ok_or_else(|| PluginError::UnsafePath(format!("sha256={} len={}", h(), raw.len())))
}

/// Resolves a QuickLook target safely against `plugin_root`, rejecting any symlink on every
/// intermediate segment or final file and verifying canonical containment to a regular file.
#[allow(dead_code)] // Wave 2 runtime_worker entry point.
#[must_use]
pub fn resolve_quicklook_under_plugin_root(raw: &str, root_in: &Path) -> Option<QuickLookResolved> {
    match parse_quicklook_target(raw)? {
        QuickLookTarget::HttpsUrl(url) => Some(QuickLookResolved::HttpsUrl(url)),
        QuickLookTarget::RelativePath(rel) => {
            let root = std::fs::canonicalize(root_in).ok().filter(|p| p.is_dir())?;
            let mut cur = root.clone();
            for comp in rel.components() {
                let PathComponent::Normal(seg) = comp else {
                    return None;
                };
                cur.push(seg);
                if std::fs::symlink_metadata(&cur)
                    .ok()?
                    .file_type()
                    .is_symlink()
                {
                    return None;
                }
            }
            let target = std::fs::canonicalize(&cur).ok()?;
            let ok = target.starts_with(&root) && target.is_file();
            ok.then_some(QuickLookResolved::LocalFile(target))
        }
    }
}

/// Validates Alfred v2 `variables` against entry count (`<= 32`), value size (`<= 4 KiB`), and NUL safety.
pub fn validate_variables(vars: &BTreeMap<String, String>) -> Result<(), PluginError> {
    if vars.len() > MAX_ALFRED_VARIABLES {
        let (n, max) = (vars.len(), MAX_ALFRED_VARIABLES);
        return Err(bad_json(format!("variables count {n} exceeds limit {max}")));
    }
    for (k, v) in vars {
        if k.trim().is_empty() || k.len() > MAX_VARIABLE_KEY_BYTES || k.contains('\0') {
            return Err(bad_json(format!("invalid variable key `{k}`")));
        }
        if v.len() > MAX_ALFRED_VARIABLE_VALUE_BYTES || v.contains('\0') {
            return Err(bad_json(format!(
                "variable `{k}` exceeds {MAX_ALFRED_VARIABLE_VALUE_BYTES}B or NUL"
            )));
        }
    }
    Ok(())
}

pub(crate) fn collect_result_items(snapshot: &UiStateSnapshot) -> Vec<(String, String)> {
    fn walk(n: &SemanticNode, rows: &mut Vec<(String, String)>) {
        if let Component::ListItem(it) = &n.component {
            rows.push((it.title.clone(), n.id.clone()));
        }
        n.children.iter().for_each(|c| walk(c, rows));
    }
    let mut rows = Vec::new();
    if let Some(res) = snapshot.root.children.iter().find(|n| n.id == "results") {
        walk(res, &mut rows);
    }
    if rows.is_empty() {
        walk(&snapshot.root, &mut rows);
    }
    rows
}

pub(crate) fn count_result_items(snapshot: &UiStateSnapshot) -> usize {
    collect_result_items(snapshot).len()
}

pub(crate) fn deduplicate_plugin_items(
    base: &UiStateSnapshot,
    items: Vec<SearchItem>,
) -> Vec<SearchItem> {
    let mut seen: HashSet<_> = collect_result_items(base)
        .into_iter()
        .map(|(_, id)| id)
        .collect();
    items
        .into_iter()
        .filter(|it| seen.insert(it.id.clone()))
        .take(MAX_MERGED_PLUGIN_ITEMS)
        .collect()
}

pub(crate) fn merge_plugin_items(
    base: &UiStateSnapshot,
    items: &[SearchItem],
    selected: usize,
    seq: u64,
) -> Option<Arc<UiStateSnapshot>> {
    merge_plugin_items_with_meta(base, items, &BTreeMap::new(), selected, seq)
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
    let res = merged
        .root
        .children
        .iter_mut()
        .find(|n| n.id == "results")?;
    let local_count = res.children.len();
    let mut seen: HashSet<String> = res.children.iter().map(|c| c.id.clone()).collect();
    let added: Vec<&SearchItem> = plugin_items
        .iter()
        .take(MAX_MERGED_PLUGIN_ITEMS)
        .filter(|it| seen.insert(it.id.clone()))
        .collect();
    let Component::List(ref mut list) = res.component else {
        return None;
    };
    if added.is_empty() {
        return None;
    }
    for it in &added {
        list.items.push(it.title.clone());
        let sub = metas
            .get(&it.id)
            .and_then(|m| m.subtitle.as_deref())
            .unwrap_or(&it.content);
        let lbl = non_empty(Some(&it.title)).unwrap_or("插件结果").to_owned();
        let li = Component::ListItem(ListItem {
            common: PrimitiveCommon::new(it.id.clone(), lbl.clone()),
            title: it.title.clone(),
            subtitle: Some(truncate_utf8(sub, 240)),
            status: Some(it.source.clone()),
        });
        res.children.push(SemanticNode::new(it.id.clone(), lbl, li));
    }
    let total = list.items.len();
    let clamped = selected_index.min(total.saturating_sub(1));
    (
        list.selected_index,
        merged.keyboard.item_count,
        merged.keyboard.selected_index,
    ) = (clamped, total.max(1), clamped);
    if clamped >= local_count
        && let Some(sel) = added.get(clamped - local_count)
    {
        let fb = (!metas.contains_key(&sel.id)).then(|| fallback_meta_from_search_item(sel));
        let meta = metas.get(&sel.id).or(fb.as_ref()).expect("meta");
        let kids = &mut merged.root.children;
        kids.retain(|n| {
            !matches!(
                n.id.as_str(),
                "detail-card" | "detail-risk" | "detail-resources" | "detail-code"
            )
        });
        kids.extend(build_plugin_detail_nodes(meta));
    }
    validate_snapshot(&merged, &UiLimits::default()).ok()?;
    Some(Arc::new(merged))
}

/// Formats Plain Surface modifier hints for a plugin item.
#[must_use]
pub fn format_modifier_hints(meta: &PluginItemMeta) -> String {
    let mut h = Vec::new();
    if meta.valid {
        h.push("↩ 执行".into());
    } else if meta.autocomplete.is_some() {
        h.push("↩ 补全".into());
    }
    for (k, m) in ordered_mods(&meta.mods).into_iter().take(4) {
        let fb = if m.valid == Some(false) {
            "禁用"
        } else {
            "变体执行"
        };
        let desc =
            non_empty(m.subtitle.as_deref()).map_or_else(|| fb.into(), |s| truncate_utf8(s, 32));
        h.push(format!("{}↩ {desc}", modifier_symbol(k)));
    }
    if resolve_plugin_quicklook(meta).is_some() {
        h.push("⌘P 预览".into());
    }
    if meta.autocomplete.is_some() && meta.valid {
        h.push("⇥ 补全".into());
    }
    if h.is_empty() {
        return "只读插件项".into();
    }
    h.join(" · ")
}

fn mk_node(id: &str, lbl: &str, f: impl FnOnce(PrimitiveCommon) -> Component) -> SemanticNode {
    SemanticNode::new(id, lbl, f(PrimitiveCommon::new(id, lbl)))
}

/// Builds bounded semantic detail-pane nodes (`ActionCard`, `RiskBadge`, `ResourceList`,
/// `CodeBlock`) from rich Alfred v2 / warm-path [`PluginItemMeta`].
#[must_use]
pub fn build_plugin_detail_nodes(meta: &PluginItemMeta) -> Vec<SemanticNode> {
    let hints = format_modifier_hints(meta);
    let summary = match non_empty(meta.subtitle.as_deref()) {
        Some(s) => truncate_utf8(&format!("{s} · {hints}"), 280),
        None => truncate_utf8(&hints, 280),
    };
    let badge = match meta.variables.get("wasm_status").map(String::as_str) {
        Some("error") => "温路径插件（错误）",
        Some("degraded") => "温路径插件（降级）",
        _ => "温路径插件",
    };
    let mut res = Vec::with_capacity(MAX_DETAIL_RESOURCES);
    let mut push = |n: &str, k: String, s: &str, m: usize| {
        if res.len() < MAX_DETAIL_RESOURCES {
            let (name, kind, scope) = (n.to_owned(), k, truncate_utf8(s, m));
            res.push(Resource {
                name,
                kind,
                scope,
                sensitive: false,
            });
        }
    };
    let lbl = non_empty(Some(&meta.title)).unwrap_or("插件项");
    push(
        lbl,
        format!("plugin:{}", meta.plugin_id),
        &meta.item_id,
        512,
    );
    if let Some(ic) = &meta.icon {
        push("图标", format!("icon:{}", ic.kind.as_str()), &ic.path, 512);
    }
    if let Some(url) = resolve_plugin_quicklook(meta) {
        push("快速预览", "quicklook".into(), &url, 512);
    }
    if let Some(auto) = resolve_plugin_autocomplete(meta) {
        push("自动补全", "autocomplete".into(), &auto, 256);
    }
    for (k, m) in ordered_mods(&meta.mods)
        .into_iter()
        .take(MAX_MODIFIER_RESOURCES)
    {
        let sub = non_empty(m.subtitle.as_deref()).map(str::to_owned);
        let sc = sub.or_else(|| m.arg.as_ref().map(PluginArg::joined));
        let lbl = format!("{}↩", modifier_symbol(k));
        push(&lbl, format!("mod:{k}"), sc.as_deref().unwrap_or(k), 256);
    }
    let code = truncate_utf8(&build_code_preview(meta), MAX_CODE_PREVIEW_BYTES);
    let title = meta.title.clone();
    vec![
        mk_node("detail-card", "插件结果详情", |common| {
            Component::ActionCard(ActionCard {
                common,
                title,
                summary,
                risk: RiskLevel::None,
            })
        }),
        mk_node("detail-risk", "风险等级", |common| {
            Component::RiskBadge(RiskBadge {
                common,
                level: RiskLevel::None,
                text: badge.into(),
            })
        }),
        mk_node("detail-resources", "插件来源与元数据", |common| {
            Component::ResourceList(ResourceList {
                common,
                resources: res,
            })
        }),
        mk_node("detail-code", "参数与复制预览", |common| {
            Component::CodeBlock(CodeBlock {
                common,
                language: "text".into(),
                code,
                line_numbers: false,
            })
        }),
    ]
}

fn build_code_preview(meta: &PluginItemMeta) -> String {
    let mut s = Vec::new();
    if let Some(c) = text_field(meta, |t| t.copy.as_deref()) {
        s.push(format!("copy: {c}"));
    }
    if let Some(a) = meta
        .arg
        .as_ref()
        .filter(|a| !a.is_empty())
        .map(PluginArg::joined)
        && !s.iter().any(|x| x.ends_with(&a))
    {
        s.push(format!("arg: {a}"));
    }
    if let Some(lt) = text_field(meta, |t| t.largetype.as_deref()) {
        s.push(format!("largetype: {lt}"));
    }
    if s.is_empty() {
        return meta.subtitle.clone().unwrap_or_else(|| meta.title.clone());
    }
    s.join("\n")
}

fn fallback_meta_from_search_item(item: &SearchItem) -> PluginItemMeta {
    let auto = extract_invalid_autocomplete(item);
    let pid = item.source.strip_prefix("plugin:").unwrap_or(&item.source);
    PluginItemMeta {
        plugin_id: pid.to_owned(),
        item_id: item.id.clone(),
        title: item.title.clone(),
        subtitle: (!item.content.is_empty()).then(|| item.content.clone()),
        arg: extract_alfred_arg(item).map(PluginArg::Single),
        valid: auto.is_none(),
        autocomplete: auto,
        ..Default::default()
    }
}

/// Resolves execution of a rich [`PluginItemMeta`] under an optional keyboard modifier.
#[must_use]
pub fn resolve_plugin_meta_execution(
    meta: &PluginItemMeta,
    modifier: Option<&str>,
) -> PluginMetaAction {
    let norm = modifier.and_then(normalize_modifier_key);
    let m = norm.as_deref().and_then(|k| meta.mods.get(k));
    let valid = m.and_then(|x| x.valid).unwrap_or(meta.valid);
    let subtitle = m
        .and_then(|x| x.subtitle.clone())
        .or_else(|| meta.subtitle.clone());
    if !valid {
        return match resolve_plugin_autocomplete(meta) {
            Some(query) => PluginMetaAction::Autocomplete {
                query,
                modifier: norm,
            },
            None => PluginMetaAction::Disabled {
                subtitle,
                modifier: norm,
            },
        };
    }
    let (arg, args) = match m.and_then(|x| x.arg.clone()).or_else(|| meta.arg.clone()) {
        Some(PluginArg::Array(v)) => {
            let list: Vec<String> = v.into_iter().map(|s| sanitize_copy_payload(&s)).collect();
            (sanitize_copy_payload(&list.join(" ")), list)
        }
        other => {
            let raw = match other {
                Some(PluginArg::Single(s)) => s,
                _ => meta.title.clone(),
            };
            let c = sanitize_copy_payload(&raw);
            let list = if c.is_empty() {
                vec![]
            } else {
                vec![c.clone()]
            };
            (c, list)
        }
    };
    let mut variables = meta.variables.clone();
    if let Some(m) = m {
        for (k, v) in &m.variables {
            if variables.len() < MAX_ALFRED_VARIABLES || variables.contains_key(k) {
                variables.insert(k.clone(), v.clone());
            }
        }
    }
    PluginMetaAction::Execute {
        arg,
        args,
        subtitle,
        modifier: norm,
        variables,
        copy_text: text_field(meta, |t| t.copy.as_deref()),
        largetype: text_field(meta, |t| t.largetype.as_deref()),
    }
}

/// Resolves the clipboard copy payload for a plugin item, preferring `text.copy` over `arg`.
#[must_use]
pub fn resolve_plugin_copy(meta: &PluginItemMeta) -> Option<String> {
    let from_arg = || sanitize_opt(meta.arg.as_ref().map(PluginArg::joined).as_deref());
    text_field(meta, |t| t.copy.as_deref()).or_else(from_arg)
}

/// Resolves Large Type (`Cmd+L` / `Ctrl+L`) text for a plugin item, preferring explicit
/// `text.largetype` and falling back cleanly to modifier/item `arg` and then `title`.
#[allow(dead_code)] // Wave 2 runtime_worker entry point.
#[must_use]
pub fn resolve_plugin_largetype(meta: &PluginItemMeta, modifier: Option<&str>) -> Option<String> {
    if let Some(lt) = text_field(meta, |t| t.largetype.as_deref()) {
        return Some(lt);
    }
    let k = modifier.and_then(normalize_modifier_key);
    let m_arg = k
        .as_deref()
        .and_then(|k| meta.mods.get(k))
        .and_then(|m| m.arg.as_ref());
    let arg = m_arg
        .or(meta.arg.as_ref())
        .and_then(|a| sanitize_opt(Some(&a.joined())));
    arg.or_else(|| sanitize_opt(Some(&meta.title)))
}

/// Resolves a strictly validated QuickLook target (`https://` or clean relative plugin path).
#[must_use]
pub fn resolve_plugin_quicklook(meta: &PluginItemMeta) -> Option<String> {
    validate_quicklook_target(meta.quicklook_url.as_deref()?)
}

/// Resolves the `Tab` autocomplete query for a plugin item, preserving the plugin keyword prefix.
#[must_use]
pub fn resolve_plugin_autocomplete(meta: &PluginItemMeta) -> Option<String> {
    let clean = sanitize_opt(meta.autocomplete.as_deref())?;
    let t = clean.trim();
    match non_empty(meta.keyword.as_deref()) {
        Some(kw) if t != kw && !t.starts_with(&format!("{kw} ")) => Some(format!("{kw} {t}")),
        _ => Some(t.to_owned()),
    }
}

pub(crate) fn resolve_plugin_execution(
    wf_id: &str,
    item: Option<&SearchItem>,
    registry: &PluginRegistry,
) -> PluginExecutionPlan {
    let plugin = registry.plugins().iter().find(|p| {
        let exact = format!("plugin:{}", p.id);
        let pref = format!("plugin:{}:", p.id);
        wf_id == exact || wf_id.starts_with(&pref) || item.is_some_and(|e| e.source == exact)
    });
    if let Some(p) = plugin
        && let Some(item) = item
        && matches!(
            p.kind,
            PluginKind::ScriptFilter { .. }
                | PluginKind::Workflow {
                    script: Some(_),
                    ..
                }
        )
    {
        if let Some(auto) = extract_invalid_autocomplete(item) {
            return PluginExecutionPlan::Autocomplete(format!("{} {auto}", p.keyword));
        }
        let arg = extract_alfred_arg(item).unwrap_or_else(|| item.title.clone());
        let clean = sanitize_copy_payload(&arg);
        if !clean.is_empty() {
            return PluginExecutionPlan::CopyText(clean);
        }
    }
    PluginExecutionPlan::Workflow(wf_id.to_owned())
}

fn text_field(meta: &PluginItemMeta, f: fn(&PluginText) -> Option<&str>) -> Option<String> {
    sanitize_opt(f(meta.text.as_ref()?))
}

fn ordered_mods(mods: &BTreeMap<String, PluginMod>) -> Vec<(&str, &PluginMod)> {
    const PREF: [&str; 5] = ["cmd", "alt", "ctrl", "shift", "fn"];
    let mut out: Vec<_> = PREF
        .iter()
        .filter_map(|&k| mods.get(k).map(|v| (k, v)))
        .collect();
    out.extend(
        mods.iter()
            .filter(|(k, _)| !PREF.contains(&k.as_str()))
            .map(|(k, v)| (k.as_str(), v)),
    );
    out
}

fn modifier_symbol(key: &str) -> String {
    let sym = |p| match p {
        "cmd" => "⌘",
        "alt" => "⌥",
        "ctrl" => "⌃",
        "shift" => "⇧",
        o => o,
    };
    key.split('+').map(sym).collect()
}

fn extract_invalid_autocomplete(item: &SearchItem) -> Option<String> {
    let f = item
        .content
        .split(" — ")
        .find_map(|p| p.strip_prefix("autocomplete:"));
    non_empty(f).map(str::to_owned)
}

fn extract_alfred_arg(item: &SearchItem) -> Option<String> {
    let keep = |p: &&str| !p.is_empty() && !p.starts_with("autocomplete:");
    item.content
        .rsplit(" — ")
        .map(str::trim)
        .find(keep)
        .map(str::to_owned)
}

fn floor_utf8(s: &str, max: usize) -> &str {
    let mut end = max.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn strip_nul(s: &str) -> String {
    s.chars().filter(|c| *c != '\0').collect()
}

fn sanitize_copy_payload(raw: &str) -> String {
    let s = strip_nul(raw);
    if s.len() <= MAX_PLUGIN_COPY_BYTES {
        return s;
    }
    floor_utf8(&s, MAX_PLUGIN_COPY_BYTES).to_owned()
}

fn sanitize_opt(raw: Option<&str>) -> Option<String> {
    let c = sanitize_copy_payload(raw?);
    (!c.trim().is_empty()).then_some(c)
}

fn truncate_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    format!("{}…", floor_utf8(text, max_bytes))
}

fn as_obj<'a>(v: &'a Value, m: &str) -> Result<&'a serde_json::Map<String, Value>, PluginError> {
    v.as_object().ok_or_else(|| bad_json(m))
}

fn parse_vars(val: Option<&Value>) -> Result<BTreeMap<String, String>, PluginError> {
    let Some(v) = val.filter(|v| !v.is_null()) else {
        return Ok(BTreeMap::new());
    };
    let mut out = BTreeMap::new();
    for (k, val) in as_obj(v, "variables must be object")? {
        let s = match val {
            Value::String(s) => s.clone(),
            Value::Bool(b) => b.to_string(),
            Value::Number(n) => n.to_string(),
            _ => return Err(bad_json(format!("non-scalar variable `{k}`"))),
        };
        out.insert(k.clone(), s);
    }
    validate_variables(&out)?;
    Ok(out)
}

fn parse_arg(val: Option<&Value>) -> Result<Option<PluginArg>, PluginError> {
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(PluginArg::Single(strip_nul(s)))),
        Some(Value::Array(arr)) => {
            let mut list = Vec::with_capacity(arr.len().min(MAX_ALFRED_ARG_ARRAY_LEN));
            for el in arr.iter().take(MAX_ALFRED_ARG_ARRAY_LEN) {
                let s = el
                    .as_str()
                    .ok_or_else(|| bad_json("arg array strings only"))?;
                list.push(strip_nul(s));
            }
            Ok(Some(PluginArg::Array(list)))
        }
        Some(_) => Err(bad_json("arg must be string or string array")),
    }
}

fn opt_str(val: Option<&Value>) -> Option<String> {
    non_empty(val.and_then(Value::as_str)).map(strip_nul)
}

fn opt_icon(val: Option<&Value>, id: &str, lbl: &str, w: &mut Vec<String>) -> Option<PluginIcon> {
    let obj = val?.as_object()?;
    let path = non_empty(obj.get("path").and_then(Value::as_str))?;
    let r = validate_plugin_icon(path, obj.get("type").and_then(Value::as_str));
    r.map_err(|e| w.push(format!("{id}: rejected {lbl}: {e}")))
        .ok()
}

/// Parses bounded Alfred Script Filter JSON v1/v2 into a full [`PluginQueryBatch`].
pub fn parse_alfred_batch(plugin_id: &str, bytes: &[u8]) -> Result<PluginQueryBatch, PluginError> {
    if bytes.len() > MAX_STDOUT_BYTES {
        return Err(PluginError::OutputTooLarge {
            limit: MAX_STDOUT_BYTES,
        });
    }
    let root: Value =
        decode_bounded_json(bytes, MAX_STDOUT_BYTES).map_err(|e| bad_json(e.to_string()))?;
    let obj = as_obj(&root, "root must be object")?;
    let resp_vars = parse_vars(obj.get("variables"))?;
    let rerun_secs = obj
        .get("rerun")
        .filter(|v| !v.is_null())
        .map(|v| {
            v.as_f64()
                .filter(|n| n.is_finite())
                .map(|n| n.clamp(MIN_RERUN_SECS, MAX_RERUN_SECS))
                .ok_or_else(|| bad_json("rerun must be finite"))
        })
        .transpose()?;
    let Some(raw_items) = obj.get("items").and_then(Value::as_array) else {
        return Err(bad_json("missing items"));
    };
    let source = format!("plugin:{plugin_id}");
    let (mut warnings, mut items) = (Vec::new(), Vec::new());
    for (idx, raw) in raw_items.iter().take(MAX_ALFRED_ITEMS).enumerate() {
        let it = as_obj(raw, "item must be object")?;
        let Some(title) = opt_str(it.get("title")) else {
            continue;
        };
        let uid = opt_str(it.get("uid")).unwrap_or_else(|| idx.to_string());
        let item_id = format!("plugin:{plugin_id}:{uid}");
        let subtitle = opt_str(it.get("subtitle"));
        let arg = parse_arg(it.get("arg"))?;
        let autocomplete = opt_str(it.get("autocomplete"));
        let valid = it
            .get("valid")
            .filter(|v| !v.is_null())
            .map_or(Ok(true), |v| {
                v.as_bool().ok_or_else(|| bad_json("valid must be bool"))
            })?;
        let mut merged_vars = resp_vars.clone();
        merged_vars.extend(parse_vars(it.get("variables"))?);
        validate_variables(&merged_vars)?;
        let icon = opt_icon(it.get("icon"), &item_id, "icon", &mut warnings);
        let quicklook_url = opt_str(it.get("quicklookurl")).and_then(|u| {
            validate_quicklook_url(&u)
                .map_err(|e| warnings.push(format!("{item_id}: rejected quicklookurl: {e}")))
                .ok()
        });
        let mut mods = BTreeMap::new();
        if let Some(mobj) = it.get("mods").and_then(Value::as_object) {
            for (rk, rm) in mobj.iter().take(MAX_ALFRED_MODS) {
                let mo = as_obj(rm, "mod must be object")?;
                let mv = parse_vars(mo.get("variables"))?;
                let Some(nk) = normalize_modifier_key(rk) else {
                    warnings.push(format!("{item_id}: ignored unknown mod `{rk}`"));
                    continue;
                };
                mods.insert(
                    nk,
                    PluginMod {
                        subtitle: opt_str(mo.get("subtitle")),
                        arg: parse_arg(mo.get("arg"))?,
                        valid: mo.get("valid").and_then(Value::as_bool),
                        variables: mv,
                        icon: opt_icon(mo.get("icon"), &item_id, "mod icon", &mut warnings),
                    },
                );
            }
        }
        let text = it.get("text").and_then(Value::as_object).and_then(|t| {
            let (copy, largetype) = (opt_str(t.get("copy")), opt_str(t.get("largetype")));
            (copy.is_some() || largetype.is_some()).then_some(PluginText { copy, largetype })
        });
        let mut parts: Vec<String> = subtitle.iter().cloned().collect();
        if let Some(a) = arg.as_ref().map(PluginArg::joined)
            && !a.trim().is_empty()
            && subtitle.as_deref() != Some(a.as_str())
        {
            parts.push(a);
        }
        match autocomplete.as_deref() {
            Some(a) if !valid => parts.push(format!("autocomplete:{a}")),
            Some(a) if parts.is_empty() => parts.push(a.to_owned()),
            _ => {}
        }
        let mut search_item = SearchItem::new(item_id.clone(), title.clone(), parts.join(" — "));
        search_item.source = source.clone();
        search_item.last_used_unix_ms = 0;
        let meta = PluginItemMeta {
            plugin_id: plugin_id.to_owned(),
            item_id,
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
            ..Default::default()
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
        let mut res = mk_node("results", "搜索结果", |common| {
            Component::List(List {
                common,
                items: vec!["本地项".into()],
                selected_index: 0,
                empty_label: "无结果".into(),
            })
        });
        res.children.push(mk_node("local:1", "本地项", |common| {
            Component::ListItem(ListItem {
                common,
                title: "本地项".into(),
                subtitle: Some("core".into()),
                status: None,
            })
        }));
        let mut root = mk_node("root", "Sparkflow", |common| {
            Component::SearchField(SearchField {
                common,
                placeholder: "Search".into(),
                query: "doc arch".into(),
                shortcut: None,
            })
        });
        root.children.push(res);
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
        fn v<'a>(m: &'a BTreeMap<String, String>, k: &str) -> Option<&'a str> {
            m.get(k).map(String::as_str)
        }
        let raw = br#"{"rerun":12.5,"variables":{"workspace":"sparkflow","env":"prod","tier":"root"},"items":[{"uid":"doc-1","title":"Architecture Spec","subtitle":"Core v1.0","arg":["open","docs/ARCHITECTURE.md"],"valid":true,"autocomplete":"arch","variables":{"env":"staging","item_only":"yes"},"icon":{"path":"assets/doc.png"},"quicklookurl":"https://docs.sparkflow.dev/architecture","text":{"copy":"https://docs.sparkflow.dev/architecture#copy","largetype":"Sparkflow Architecture v1.0"},"mods":{"cmd":{"subtitle":"copy path","arg":"docs/ARCHITECTURE.md","valid":true,"variables":{"action":"copy_path","env":"cmd-override"}},"alt":{"subtitle":"view online","arg":"https://docs.sparkflow.dev/architecture","valid":true},"ctrl":{"subtitle":"autocomplete only","valid":false},"fn":{"subtitle":"fn variant","arg":["fn-run","--fast"],"valid":true,"variables":{"env":"fn-override","fn_flag":"1"}},"shift+cmd":{"subtitle":"shallow","arg":["--depth","1"],"valid":true,"variables":{"shallow":"true"}}}}]}"#;
        let mut batch = parse_alfred_batch("docs.plugin", raw).expect("parse v2");
        assert!(batch.rerun_secs == Some(MAX_RERUN_SECS) && batch.warnings.is_empty());
        batch.items[0].meta.keyword = Some("doc".into());
        let meta = batch.items[0].meta.clone();
        assert!(
            matches!(&meta.icon, Some(i) if i.path == "assets/doc.png" && i.kind == PluginIconKind::Image)
        );

        let (metas, items, base) = (batch.meta_map(), batch.into_search_items(), list_snapshot());
        let n = count_result_items(&base);
        let merged = merge_plugin_items_with_meta(&base, &items, &metas, n, 9).unwrap();
        validate_snapshot(&merged, &UiLimits::default()).unwrap();
        let kids = &merged.root.children;
        let ok_card = kids.iter().any(|c| matches!(&c.component, Component::ActionCard(x) if c.id == "detail-card" && x.title == "Architecture Spec" && x.summary.contains("⌘P 预览")));
        let ok_res = kids.iter().any(|c| matches!(&c.component, Component::ResourceList(x) if c.id == "detail-resources" && x.resources.len() <= MAX_DETAIL_RESOURCES && x.resources.iter().any(|r| r.kind == "quicklook")));
        let ok_code = kids.iter().any(|c| matches!(&c.component, Component::CodeBlock(x) if c.id == "detail-code" && x.code.contains("Sparkflow Architecture v1.0")));
        assert!(ok_card && ok_res && ok_code);

        let url = "https://docs.sparkflow.dev/architecture";
        let copy = "https://docs.sparkflow.dev/architecture#copy";
        let ok_a = resolve_plugin_autocomplete(&meta);
        assert_eq!(resolve_plugin_copy(&meta).as_deref(), Some(copy));
        assert!(
            resolve_plugin_quicklook(&meta).as_deref() == Some(url)
                && ok_a.as_deref() == Some("doc arch")
        );

        let ex = resolve_plugin_meta_execution;
        assert!(
            matches!(ex(&meta, None), PluginMetaAction::Execute { ref arg, ref args, modifier: None, ref variables, ref copy_text, ref largetype, .. } if arg == "open docs/ARCHITECTURE.md" && args == &["open", "docs/ARCHITECTURE.md"] && v(variables, "workspace") == Some("sparkflow") && v(variables, "env") == Some("staging") && v(variables, "item_only") == Some("yes") && copy_text.as_deref() == Some(copy) && largetype.as_deref() == Some("Sparkflow Architecture v1.0"))
        );
        assert!(
            matches!(ex(&meta, Some("fn")), PluginMetaAction::Execute { ref arg, ref args, ref subtitle, ref modifier, ref variables, .. } if arg == "fn-run --fast" && args == &["fn-run", "--fast"] && subtitle.as_deref() == Some("fn variant") && modifier.as_deref() == Some("fn") && v(variables, "env") == Some("fn-override") && v(variables, "fn_flag") == Some("1") && v(variables, "tier") == Some("root"))
        );
        assert!(
            matches!(ex(&meta, Some("cmd+enter")), PluginMetaAction::Execute { ref arg, ref modifier, ref variables, .. } if arg == "docs/ARCHITECTURE.md" && modifier.as_deref() == Some("cmd") && v(variables, "env") == Some("cmd-override"))
        );
        assert!(
            matches!(ex(&meta, Some("shift+cmd+enter")), PluginMetaAction::Execute { ref args, ref modifier, ref variables, .. } if args == &["--depth", "1"] && modifier.as_deref() == Some("cmd+shift") && v(variables, "shallow") == Some("true"))
        );
        assert!(
            matches!(ex(&meta, Some("ctrl+enter")), PluginMetaAction::Autocomplete { ref query, ref modifier } if query == "doc arch" && modifier.as_deref() == Some("ctrl"))
        );
        let low = parse_alfred_batch("p", br#"{"rerun":0.01,"items":[]}"#).unwrap();
        assert_eq!(low.rerun_secs, Some(MIN_RERUN_SECS));
    }

    #[test]
    fn normalizes_fn_and_sorted_modifier_chords_and_resolves_largetype() {
        let pairs = "fn=fn function=fn fn+enter=fn shift+fn=fn+shift fn+shift=fn+shift cmd+alt=alt+cmd option+command=alt+cmd shift+control+fn=ctrl+fn+shift shift+cmd+enter=cmd+shift";
        for (raw, exp) in pairs.split_whitespace().map(|p| p.split_once('=').unwrap()) {
            assert_eq!(normalize_modifier_key(raw).as_deref(), Some(exp), "{raw}");
        }
        for bad in ["enter", "", "bogus"] {
            assert!(normalize_modifier_key(bad).is_none());
        }
        let mut meta = PluginItemMeta {
            title: "Fallback Title".into(),
            valid: true,
            ..Default::default()
        };
        meta.arg = Some(PluginArg::Array(vec!["first".into(), "second".into()]));
        let largetype = Some("Explicit Large Banner".into());
        meta.text = Some(PluginText {
            copy: None,
            largetype,
        });
        let mut fm = PluginMod {
            valid: Some(false),
            ..Default::default()
        };
        (fm.subtitle, fm.arg) = (
            Some("Fn disabled".into()),
            Some(PluginArg::Single("fn-arg".into())),
        );
        meta.mods.insert("fn".into(), fm);
        assert!(
            matches!(resolve_plugin_meta_execution(&meta, Some("fn")), PluginMetaAction::Disabled { ref subtitle, ref modifier } if subtitle.as_deref() == Some("Fn disabled") && modifier.as_deref() == Some("fn"))
        );
        let lt = resolve_plugin_largetype;
        assert_eq!(lt(&meta, None).as_deref(), Some("Explicit Large Banner"));
        meta.text = None;
        assert_eq!(lt(&meta, Some("fn")).as_deref(), Some("fn-arg"));
        assert_eq!(lt(&meta, None).as_deref(), Some("first second"));
        meta.arg = None;
        assert_eq!(lt(&meta, None).as_deref(), Some("Fallback Title"));
    }

    #[test]
    fn quicklook_rejects_absolute_paths_schemes_traversal_and_symlinks() {
        let bads = concat!(
            "\n   \n/etc/passwd\n/System/Library/CoreServices/SystemVersion.plist\n",
            "C:\\Windows\\win.ini\nC:/Windows/win.ini\nc:relative.txt\n\\\\server\\share\\a\n",
            "\\Windows\\win.ini\nfile:///etc/passwd\nhttp://example.com\njavascript:alert(1)\n",
            "JAVASCRIPT:alert(1)\ndata:text/html,hi\nftp://example.com/a\n~/secret\n",
            "~root/.ssh/id_rsa\n../outside\n../../etc/passwd\ndocs/../outside.md\n",
            "docs\\help.md\n./docs/help.md\ndocs/./help.md\ndocs//help.md\ndocs/help.md/\n",
            "https://\nhttps://user:pass@example.com/doc\nhttps://example.com/a b\nhttps://example.com/a;rm"
        );
        let big = format!(
            "https://example.com/{}",
            "a".repeat(MAX_QUICKLOOK_URL_BYTES)
        );
        let extra = ["docs/a\0b.md", "docs/a\nb.md", "docs/a\x7fb.md", &big];
        for bad in bads.split('\n').chain(extra) {
            assert!(
                parse_quicklook_target(bad).is_none()
                    && validate_quicklook_target(bad).is_none()
                    && validate_quicklook_url(bad).is_err(),
                "{bad:?}"
            );
        }
        let u = "https://example.com/doc?v=1#top";
        let got = parse_quicklook_target("HTTPS://example.com/doc?v=1#top");
        assert_eq!(got, Some(QuickLookTarget::HttpsUrl(u.into())));
        let rel = QuickLookTarget::RelativePath(PathBuf::from("docs/help.md"));
        assert_eq!(parse_quicklook_target("docs/help.md"), Some(rel));
        let ok_rel = validate_quicklook_target("docs/help.md");
        assert_eq!(ok_rel.as_deref(), Some("docs/help.md"));

        let root = tempfile::tempdir().unwrap();
        let r = root.path();
        let help = r.join("docs/help.md");
        std::fs::create_dir_all(help.parent().unwrap()).unwrap();
        std::fs::write(&help, "# Help").unwrap();

        let ql = resolve_quicklook_under_plugin_root;
        let ok_u = "https://example.com/doc";
        assert_eq!(ql(ok_u, r), Some(QuickLookResolved::HttpsUrl(ok_u.into())));
        let canon = QuickLookResolved::LocalFile(std::fs::canonicalize(&help).unwrap());
        assert_eq!(ql("docs/help.md", r), Some(canon));
        let blocked = ["docs", "docs/missing.md", "/etc/passwd", "../secret.txt"];
        assert!(blocked.into_iter().all(|b| ql(b, r).is_none()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = tempfile::tempdir().unwrap();
            let secret = outside.path().join("secret.txt");
            std::fs::write(&secret, "top-secret").unwrap();
            symlink(&secret, r.join("escape_link.txt")).unwrap();
            symlink(outside.path(), r.join("escape_dir")).unwrap();
            symlink(&help, r.join("internal_link.md")).unwrap();
            assert!(ql("escape_link.txt", r).is_none());
            assert!(
                ql("escape_dir/secret.txt", r).is_none() && ql("internal_link.md", r).is_none()
            );
        }
    }

    #[test]
    fn rejects_malicious_icons_and_oversized_variables() {
        let ic = validate_plugin_icon;
        assert!(ic("../../etc/passwd", None).is_err() && ic("icons/a\0b.png", None).is_err());
        assert!(ic("file:///etc/passwd", Some("fileicon")).is_err());
        assert!(ic("../evil", Some("filetype")).is_err());
        let (ft, fi) = (PluginIconKind::FileType, PluginIconKind::FileIcon);
        assert!(matches!(ic("public.jpeg", Some("filetype")), Ok(i) if i.kind == ft));
        assert!(matches!(ic("/Applications/Safari.app", Some("fileicon")), Ok(i) if i.kind == fi));

        let raw = br#"{"items":[{"uid":"x","title":"Evil","quicklookurl":"/etc/passwd","icon":{"path":"../../etc/passwd"}}]}"#;
        let batch = parse_alfred_batch("evil.plugin", raw).unwrap();
        let m = &batch.items[0].meta;
        assert!(m.quicklook_url.is_none() && resolve_plugin_quicklook(m).is_none());
        assert!(m.icon.is_none() && batch.warnings.len() == 2);
        let many: BTreeMap<_, _> = (0..=MAX_ALFRED_VARIABLES)
            .map(|i| (format!("k{i}"), "v"))
            .collect();
        let big = "x".repeat(MAX_ALFRED_VARIABLE_VALUE_BYTES + 1);
        for v in [
            serde_json::json!({ "variables": many, "items": [] }),
            serde_json::json!({ "variables": { "big": big }, "items": [] }),
        ] {
            let err = parse_alfred_batch("p", &serde_json::to_vec(&v).unwrap());
            assert!(matches!(err, Err(PluginError::InvalidAlfredJson(_))));
        }

        let mut fb = PluginItemMeta {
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
