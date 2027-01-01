//! Isolated warm-path plugin discovery, keyword matching, Alfred Script Filter v2
//! parsing, and bounded async execution bridge.
//!
//! Strictly obeys `bar-hot-path-pure`: no `wasmtime`, `tokio`, `rusqlite`, or in-process
//! script/WASM runtimes. External plugins execute across OS process boundaries with scrubbed
//! environments, hard deadlines, bounded stdout, and monotonic sequence drop semantics.

#[path = "plugin_exec.rs"]
mod plugin_exec;

use std::collections::{BTreeMap, HashSet};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread::JoinHandle;
use std::time::Duration;
use std::{env, fs};

use serde::Deserialize;
use sparkflow_core_protocol::decode_bounded_json;
use sparkflow_core_search::SearchItem;
use thiserror::Error;

pub use crate::plugin_merge::{
    PluginMetaAction, build_plugin_detail_nodes, format_modifier_hints,
    merge_plugin_items_with_meta, normalize_modifier_key, resolve_plugin_autocomplete,
    resolve_plugin_copy, resolve_plugin_meta_execution as resolve_plugin_execution,
    resolve_plugin_quicklook, validate_plugin_icon, validate_quicklook_url, validate_variables,
};

use plugin_exec::{
    AsyncRequest, AsyncSink, BridgeChannels, BridgeCore, ExecTask, StdoutJob,
    build_bridge_channels, default_async_timeout,
};

pub const MAX_PLUGINS: usize = 256;
const MAX_SCAN_ENTRIES: usize = 1_024;
pub(crate) const MAX_MANIFEST_BYTES: usize = 256 * 1024;
pub const DEFAULT_SCRIPT_TIMEOUT_MS: u64 = 120;
pub const MAX_SCRIPT_TIMEOUT_MS: u64 = 500;
pub const MAX_STDOUT_BYTES: usize = 256 * 1024;
pub const MAX_ALFRED_ITEMS: usize = 128;
pub const MAX_ALFRED_VARIABLES: usize = 32;
pub const MAX_ALFRED_VARIABLE_VALUE_BYTES: usize = 4 * 1024;
pub const MAX_ALFRED_MODS: usize = 16;
pub const MAX_ALFRED_ARG_ARRAY_LEN: usize = 64;
pub const MIN_RERUN_SECS: f64 = 0.1;
pub const MAX_RERUN_SECS: f64 = 5.0;
pub const WORKER_THREADS: usize = 4;
pub const WORKER_QUEUE_CAPACITY: usize = 64;
pub const ALLOWED_INTERPRETERS: &[&str] = &["/bin/sh", "python3", "node", "bash", "pwsh", "cmd"];

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid plugin manifest: {0}")]
    InvalidManifest(String),
    #[error("unsafe plugin path: {0}")]
    UnsafePath(String),
    #[error("disallowed script interpreter: {0}")]
    DisallowedInterpreter(String),
    #[error("invalid Alfred Script Filter JSON: {0}")]
    InvalidAlfredJson(String),
    #[error("plugin stdout exceeded {limit} bytes")]
    OutputTooLarge { limit: usize },
    #[error("plugin timed out after {timeout_ms}ms")]
    TimedOut { timeout_ms: u64 },
    #[error("plugin process failed: {0}")]
    Execution(String),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PluginKind {
    Workflow {
        command: Option<String>,
        node_count: usize,
    },
    ScriptFilter {
        script_path: PathBuf,
        interpreter: String,
        timeout: Duration,
        args: Vec<String>,
    },
    Wasm {
        wasm_path: PathBuf,
        manifest_path: PathBuf,
        host_binary: Option<PathBuf>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledPlugin {
    pub id: String,
    pub name: String,
    pub keyword: String,
    pub description: String,
    pub root_dir: PathBuf,
    pub kind: PluginKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PluginArg {
    Single(String),
    Array(Vec<String>),
}

impl PluginArg {
    #[must_use]
    pub fn joined(&self) -> String {
        match self {
            Self::Single(s) => s.clone(),
            Self::Array(items) => items.join(" "),
        }
    }

    #[must_use]
    pub fn as_vec(&self) -> Vec<String> {
        match self {
            Self::Single(s) => vec![s.clone()],
            Self::Array(items) => items.clone(),
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        match self {
            Self::Single(s) => s.trim().is_empty(),
            Self::Array(items) => items.iter().all(|s| s.trim().is_empty()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PluginIconKind {
    Image,
    FileIcon,
    FileType,
}

impl PluginIconKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Image => "image",
            Self::FileIcon => "fileicon",
            Self::FileType => "filetype",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluginIcon {
    pub path: String,
    pub kind: PluginIconKind,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PluginText {
    pub copy: Option<String>,
    pub largetype: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PluginMod {
    pub subtitle: Option<String>,
    pub arg: Option<PluginArg>,
    pub valid: Option<bool>,
    pub variables: BTreeMap<String, String>,
    pub icon: Option<PluginIcon>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PluginItemMeta {
    pub plugin_id: String,
    pub item_id: String,
    pub keyword: Option<String>,
    pub title: String,
    pub subtitle: Option<String>,
    pub arg: Option<PluginArg>,
    pub valid: bool,
    pub autocomplete: Option<String>,
    pub icon: Option<PluginIcon>,
    pub mods: BTreeMap<String, PluginMod>,
    pub text: Option<PluginText>,
    pub quicklook_url: Option<String>,
    pub variables: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PluginRichItem {
    pub search_item: SearchItem,
    pub meta: PluginItemMeta,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct PluginQueryBatch {
    pub items: Vec<PluginRichItem>,
    pub rerun_secs: Option<f64>,
    pub variables: BTreeMap<String, String>,
    pub warnings: Vec<String>,
}

impl PluginQueryBatch {
    #[must_use]
    pub fn into_search_items(self) -> Vec<SearchItem> {
        self.items.into_iter().map(|it| it.search_item).collect()
    }

    #[must_use]
    pub fn meta_map(&self) -> BTreeMap<String, PluginItemMeta> {
        self.items
            .iter()
            .map(|it| (it.meta.item_id.clone(), it.meta.clone()))
            .collect()
    }

    pub(crate) fn merge_from(&mut self, mut other: Self) {
        let cap = MAX_ALFRED_ITEMS.saturating_sub(self.items.len());
        self.items.extend(other.items.into_iter().take(cap));
        if let Some(secs) = other.rerun_secs {
            self.rerun_secs = Some(self.rerun_secs.map_or(secs, |prev| prev.min(secs)));
        }
        for (k, v) in other.variables {
            if self.variables.len() >= MAX_ALFRED_VARIABLES && !self.variables.contains_key(&k) {
                break;
            }
            self.variables.insert(k, v);
        }
        self.warnings.append(&mut other.warnings);
    }
}

#[derive(Clone, Debug, Default)]
pub struct PluginRegistry {
    plugins: Vec<InstalledPlugin>,
    warnings: Vec<String>,
}

impl PluginRegistry {
    #[must_use]
    pub fn default_plugins_dir() -> PathBuf {
        if let Some(d) = env::var_os("SPARKFLOW_DATA_DIR") {
            return PathBuf::from(d).join("plugins");
        }
        let h = env::var_os("HOME").or_else(|| env::var_os("USERPROFILE"));
        h.map_or_else(
            || PathBuf::from(".sparkflow"),
            |p| PathBuf::from(p).join(".sparkflow"),
        )
        .join("plugins")
    }

    #[must_use]
    pub fn scan(plugins_dir: &Path) -> Self {
        let wasm_host = find_sibling_binary("sparkflow-wasm-host");
        Self::scan_with_wasm_host(plugins_dir, wasm_host.as_deref())
    }

    #[must_use]
    pub fn scan_with_wasm_host(plugins_dir: &Path, wasm_host: Option<&Path>) -> Self {
        let mut reg = Self::default();
        let w = &mut reg.warnings;
        match fs::symlink_metadata(plugins_dir) {
            Ok(m) if !m.file_type().is_symlink() && m.is_dir() => {}
            Ok(_) => {
                w.push("plugins root is symlink or non-dir".into());
                return reg;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => return reg,
            Err(e) => {
                w.push(format!("inspect plugins dir: {e}"));
                return reg;
            }
        }
        let (Ok(root), Ok(entries)) = (fs::canonicalize(plugins_dir), fs::read_dir(plugins_dir))
        else {
            w.push("unable to read plugins dir".into());
            return reg;
        };
        let mut paths: Vec<PathBuf> = entries
            .take(MAX_SCAN_ENTRIES)
            .filter_map(|e| e.ok().map(|e| e.path()))
            .collect();
        paths.sort();
        let mut seen = HashSet::new();
        for path in paths {
            if reg.plugins.len() >= MAX_PLUGINS {
                w.push(format!("plugin cap {MAX_PLUGINS} hit"));
                break;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                w.push(format!("inspect {}", path.display()));
                continue;
            };
            if meta.file_type().is_symlink() {
                w.push(format!("symlink dir: {}", path.display()));
            } else if meta.is_dir() {
                match fs::canonicalize(&path)
                    .ok()
                    .filter(|d| d.starts_with(&root))
                {
                    None => w.push(format!("escapes root: {}", path.display())),
                    Some(dir) => match load_dir(&dir, wasm_host) {
                        Ok(Some(p)) if seen.insert(p.id.clone()) => reg.plugins.push(p),
                        Ok(Some(dup)) => w.push(format!("duplicate `{}`", dup.id)),
                        Ok(None) => w.push(format!("no manifest: {}", dir.display())),
                        Err(e) => w.push(format!("invalid {}: {e}", dir.display())),
                    },
                }
            }
        }
        reg
    }

    #[must_use]
    pub fn plugins(&self) -> &[InstalledPlugin] {
        &self.plugins
    }
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
    #[must_use]
    pub fn len(&self) -> usize {
        self.plugins.len()
    }
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.plugins.is_empty()
    }

    #[must_use]
    pub fn match_query<'a>(&'a self, query: &str) -> Vec<(&'a InstalledPlugin, String)> {
        let trimmed = query.trim_start();
        if trimmed.is_empty() {
            return Vec::new();
        }
        let (head, rest) = trimmed
            .find(char::is_whitespace)
            .map_or((trimmed, ""), |i| (&trimmed[..i], trimmed[i..].trim()));
        let q = trimmed.to_ascii_lowercase();
        self.plugins
            .iter()
            .filter_map(|p| {
                if head.eq_ignore_ascii_case(&p.keyword) {
                    Some((p, rest.to_owned()))
                } else if matches!(p.kind, PluginKind::Workflow { .. })
                    && (p.keyword.to_ascii_lowercase().starts_with(&q)
                        || p.name.to_ascii_lowercase().contains(&q)
                        || p.id.to_ascii_lowercase().contains(&q))
                {
                    Some((p, trimmed.to_owned()))
                } else {
                    None
                }
            })
            .collect()
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct WorkflowToml {
    id: String,
    name: String,
    keyword: Option<String>,
    description: String,
    command: Option<String>,
    nodes: Vec<toml::Value>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ScriptFilterManifest {
    id: String,
    name: String,
    keyword: String,
    description: String,
    script: String,
    interpreter: String,
    timeout_ms: Option<u64>,
    args: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct WasmPluginManifest {
    id: String,
    name: Option<String>,
    keyword: Option<String>,
    description: String,
    wasm: Option<String>,
    entry: Option<String>,
}

fn read_json<T: for<'de> Deserialize<'de>>(dir: &Path, name: &str) -> Result<T, PluginError> {
    let bytes = read_bounded(dir, name, MAX_MANIFEST_BYTES)?;
    decode_bounded_json(&bytes, MAX_MANIFEST_BYTES)
        .map_err(|e| PluginError::InvalidManifest(e.to_string()))
}

fn load_dir(dir: &Path, wasm_host: Option<&Path>) -> Result<Option<InstalledPlugin>, PluginError> {
    let inv = |s: &str| PluginError::InvalidManifest(s.into());
    for name in ["alfred-script.json", "plugin.json"] {
        if dir.join(name).exists() {
            let p: ScriptFilterManifest = read_json(dir, name)?;
            if !ALLOWED_INTERPRETERS.contains(&p.interpreter.as_str()) {
                return Err(PluginError::DisallowedInterpreter(p.interpreter));
            }
            let script_path = resolve_safe_path(dir, &p.script)?;
            let ms = match p.timeout_ms {
                None => DEFAULT_SCRIPT_TIMEOUT_MS,
                Some(0) => return Err(inv("timeout_ms must be > 0")),
                Some(v) => v.min(MAX_SCRIPT_TIMEOUT_MS),
            };
            if p.args.len() > 32 || p.args.iter().any(|a| a.contains('\0')) {
                return Err(inv("invalid args"));
            }
            let kind = PluginKind::ScriptFilter {
                script_path,
                interpreter: p.interpreter,
                timeout: Duration::from_millis(ms),
                args: p.args,
            };
            return make_plugin(p.id, &p.name, &p.keyword, &p.description, dir, kind).map(Some);
        }
    }
    if dir.join("workflow.toml").exists() {
        let bytes = read_bounded(dir, "workflow.toml", MAX_MANIFEST_BYTES)?;
        let text = std::str::from_utf8(&bytes).map_err(|e| inv(&e.to_string()))?;
        let p: WorkflowToml = toml::from_str(text).map_err(|e| inv(&e.to_string()))?;
        let kw = trim_or(p.keyword.as_deref(), &p.id);
        let command = non_empty(p.command.as_deref()).map(str::to_owned);
        if command.is_none() && p.nodes.is_empty() {
            return Err(inv("missing command/nodes"));
        }
        let kind = PluginKind::Workflow {
            command,
            node_count: p.nodes.len(),
        };
        return make_plugin(p.id, &p.name, &kw, &p.description, dir, kind).map(Some);
    }
    if dir.join("manifest.json").exists() {
        let p: WasmPluginManifest = read_json(dir, "manifest.json")?;
        let name = trim_or(p.name.as_deref(), &p.id);
        let kw = trim_or(p.keyword.as_deref(), &p.id);
        let rel = p.wasm.or(p.entry).unwrap_or_else(|| "plugin.wasm".into());
        let wasm_path = resolve_safe_path(dir, &rel)?;
        if wasm_path.extension().and_then(|e| e.to_str()) != Some("wasm") {
            return Err(inv("must end with .wasm"));
        }
        let kind = PluginKind::Wasm {
            wasm_path,
            manifest_path: dir.join("manifest.json"),
            host_binary: wasm_host.map(Path::to_path_buf),
        };
        return make_plugin(p.id, &name, &kw, &p.description, dir, kind).map(Some);
    }
    Ok(None)
}

fn make_plugin(
    id: String,
    name: &str,
    keyword: &str,
    desc: &str,
    dir: &Path,
    kind: PluginKind,
) -> Result<InstalledPlugin, PluginError> {
    let ok_id = !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'));
    let (name, kw) = (name.trim(), keyword.trim());
    let bad_kw =
        kw.is_empty() || kw.len() > 64 || kw.chars().any(char::is_whitespace) || kw.contains('\0');
    if !ok_id || name.is_empty() || bad_kw {
        return Err(PluginError::InvalidManifest(format!("invalid `{id}`")));
    }
    Ok(InstalledPlugin {
        id,
        name: name.to_owned(),
        keyword: kw.to_owned(),
        description: desc.trim().to_owned(),
        root_dir: dir.to_path_buf(),
        kind,
    })
}

pub(crate) fn non_empty(raw: Option<&str>) -> Option<&str> {
    raw.map(str::trim).filter(|s| !s.is_empty())
}

fn trim_or(raw: Option<&str>, fallback: &str) -> String {
    non_empty(raw).unwrap_or(fallback).to_owned()
}

fn resolve_safe_path(plugin_dir: &Path, raw: &str) -> Result<PathBuf, PluginError> {
    let err = || PluginError::UnsafePath(raw.to_owned());
    if raw.is_empty()
        || raw.contains(['\0', '*', '?'])
        || raw.starts_with(['/', '\\'])
        || raw.as_bytes().get(1) == Some(&b':')
    {
        return Err(err());
    }
    let (mut cur, mut depth) = (plugin_dir.to_path_buf(), 0usize);
    for comp in Path::new(raw).components() {
        let Component::Normal(part) = comp else {
            return Err(err());
        };
        depth += 1;
        cur.push(part);
        if fs::symlink_metadata(&cur)
            .map_err(|_| err())?
            .file_type()
            .is_symlink()
        {
            return Err(err());
        }
    }
    let meta = fs::symlink_metadata(&cur).map_err(|_| err())?;
    if depth == 0 || meta.file_type().is_symlink() || !meta.is_file() {
        return Err(err());
    }
    let (root, target) = (fs::canonicalize(plugin_dir)?, fs::canonicalize(&cur)?);
    target.starts_with(&root).then_some(target).ok_or_else(err)
}

pub(crate) fn read_bounded(root: &Path, name: &str, max: usize) -> Result<Vec<u8>, PluginError> {
    let path = resolve_safe_path(root, name)?;
    let too_big = || PluginError::InvalidManifest(format!("exceeds {max}"));
    let len = fs::metadata(&path)?.len();
    if len > max as u64 {
        return Err(too_big());
    }
    let mut buf = Vec::with_capacity(len as usize);
    fs::File::open(&path)?
        .take(max as u64 + 1)
        .read_to_end(&mut buf)?;
    (buf.len() <= max).then_some(buf).ok_or_else(too_big)
}

fn find_sibling_binary(name: &str) -> Option<PathBuf> {
    let dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
    let ext = if cfg!(windows) { ".exe" } else { "" };
    let cand = dir.join(format!("{name}{ext}"));
    let m = fs::symlink_metadata(&cand).ok()?;
    (!m.file_type().is_symlink() && m.is_file()).then_some(cand)
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum AlfredArgRaw {
    Single(String),
    Array(Vec<String>),
}

impl AlfredArgRaw {
    fn into_plugin_arg(self) -> PluginArg {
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

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct AlfredIconRaw {
    path: String,
    #[serde(rename = "type")]
    icon_type: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct AlfredTextRaw {
    copy: Option<String>,
    largetype: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum AlfredScalar {
    String(String),
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
}

impl AlfredScalar {
    fn into_string(self) -> String {
        match self {
            Self::String(s) => s,
            Self::Bool(b) => b.to_string(),
            Self::Int(n) => n.to_string(),
            Self::Uint(n) => n.to_string(),
            Self::Float(f) => f.to_string(),
        }
    }
}

fn stringify_variables(raw: BTreeMap<String, AlfredScalar>) -> BTreeMap<String, String> {
    raw.into_iter().map(|(k, v)| (k, v.into_string())).collect()
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct AlfredModRaw {
    subtitle: Option<String>,
    arg: Option<AlfredArgRaw>,
    valid: Option<bool>,
    variables: BTreeMap<String, AlfredScalar>,
    icon: Option<AlfredIconRaw>,
}

#[derive(Debug, Default, Deserialize)]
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

#[derive(Debug, Deserialize)]
struct AlfredResponseRaw {
    items: Vec<AlfredItemRaw>,
    #[serde(default)]
    rerun: Option<f64>,
    #[serde(default)]
    variables: BTreeMap<String, AlfredScalar>,
}

fn strip_nul(s: &str) -> String {
    s.chars().filter(|c| *c != '\0').collect()
}

fn parse_optional_icon(
    raw: Option<AlfredIconRaw>,
    item_id: &str,
    label: &str,
    warnings: &mut Vec<String>,
) -> Option<PluginIcon> {
    let ic = raw?;
    if ic.path.trim().is_empty() {
        return None;
    }
    match validate_plugin_icon(&ic.path, ic.icon_type.as_deref()) {
        Ok(valid_icon) => Some(valid_icon),
        Err(err) => {
            warnings.push(format!("{item_id}: rejected {label}: {err}"));
            None
        }
    }
}

/// Parses bounded Alfred Script Filter JSON v1/v2 into a full [`PluginQueryBatch`] preserving
/// `arg` (`String | Vec<String>`), `icon`, `mods`, `text`, `quicklookurl`, `rerun`, and `variables`.
pub fn parse_alfred_batch(plugin_id: &str, bytes: &[u8]) -> Result<PluginQueryBatch, PluginError> {
    if bytes.len() > MAX_STDOUT_BYTES {
        return Err(PluginError::OutputTooLarge {
            limit: MAX_STDOUT_BYTES,
        });
    }
    let resp: AlfredResponseRaw = decode_bounded_json(bytes, MAX_STDOUT_BYTES)
        .map_err(|e| PluginError::InvalidAlfredJson(e.to_string()))?;
    let resp_variables = stringify_variables(resp.variables);
    validate_variables(&resp_variables)?;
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
        let Some(title_raw) = non_empty(Some(&raw.title)) else {
            continue;
        };
        let title = strip_nul(title_raw);
        let uid = strip_nul(&trim_or(raw.uid.as_deref(), &idx.to_string()));
        let item_id = format!("plugin:{plugin_id}:{uid}");
        let subtitle = non_empty(raw.subtitle.as_deref()).map(strip_nul);
        let arg = raw.arg.map(AlfredArgRaw::into_plugin_arg);
        let valid = raw.valid.unwrap_or(true);
        let autocomplete = non_empty(raw.autocomplete.as_deref()).map(strip_nul);

        let raw_variables = stringify_variables(raw.variables);
        validate_variables(&raw_variables)?;
        let mut merged_vars = resp_variables.clone();
        merged_vars.extend(raw_variables);
        validate_variables(&merged_vars)?;

        let icon = parse_optional_icon(raw.icon, &item_id, "icon", &mut warnings);
        let quicklook_url = raw
            .quicklookurl
            .as_deref()
            .map(str::trim)
            .filter(|u| !u.is_empty())
            .and_then(|u| match validate_quicklook_url(u) {
                Ok(safe) => Some(safe),
                Err(err) => {
                    warnings.push(format!("{item_id}: rejected quicklookurl: {err}"));
                    None
                }
            });

        let mut mods = BTreeMap::new();
        for (raw_key, raw_mod) in raw.mods.into_iter().take(MAX_ALFRED_MODS) {
            let mod_variables = stringify_variables(raw_mod.variables);
            validate_variables(&mod_variables)?;
            let Some(norm_key) = normalize_modifier_key(&raw_key) else {
                warnings.push(format!("{item_id}: ignored unknown mod `{raw_key}`"));
                continue;
            };
            let mod_icon = parse_optional_icon(raw_mod.icon, &item_id, "mod icon", &mut warnings);
            mods.insert(
                norm_key,
                PluginMod {
                    subtitle: non_empty(raw_mod.subtitle.as_deref()).map(strip_nul),
                    arg: raw_mod.arg.map(AlfredArgRaw::into_plugin_arg),
                    valid: raw_mod.valid,
                    variables: mod_variables,
                    icon: mod_icon,
                },
            );
        }

        let text = raw.text.and_then(|t| {
            let copy = non_empty(t.copy.as_deref()).map(strip_nul);
            let largetype = non_empty(t.largetype.as_deref()).map(strip_nul);
            (copy.is_some() || largetype.is_some()).then_some(PluginText { copy, largetype })
        });

        let arg_joined = arg.as_ref().map(PluginArg::joined);
        let mut parts: Vec<String> = subtitle.iter().cloned().collect();
        if let Some(a) =
            non_empty(arg_joined.as_deref()).filter(|a| subtitle.as_deref() != Some(*a))
        {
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
        variables: resp_variables,
        warnings,
    })
}

/// Parses bounded Alfred Script Filter JSON v1/v2 into `SearchItem`s (`source = "plugin:<id>"`).
pub fn parse_alfred_json(plugin_id: &str, bytes: &[u8]) -> Result<Vec<SearchItem>, PluginError> {
    parse_alfred_batch(plugin_id, bytes).map(PluginQueryBatch::into_search_items)
}

pub type PluginResultCallback = Arc<dyn Fn(u64, Vec<SearchItem>) + Send + Sync>;
pub type PluginBatchCallback = Arc<dyn Fn(u64, PluginQueryBatch) + Send + Sync>;

/// Non-blocking warm-path plugin bridge backed by a fixed 4-thread bounded worker pool.
pub struct WarmPluginBridge {
    core: BridgeCore,
    async_tx: Option<std::sync::mpsc::SyncSender<AsyncRequest>>,
    exec_tx: Option<std::sync::mpsc::SyncSender<ExecTask>>,
    stdout_tx: Option<std::sync::mpsc::SyncSender<StdoutJob>>,
    stages: [Vec<JoinHandle<()>>; 3],
}

impl std::fmt::Debug for WarmPluginBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WarmPluginBridge")
            .field("plugins", &self.core.registry.len())
            .field("latest_sequence", &self.latest_sequence())
            .finish_non_exhaustive()
    }
}

impl WarmPluginBridge {
    #[must_use]
    pub fn new(registry: PluginRegistry) -> Self {
        let host = find_sibling_binary("sparkflow-script-host");
        Self::with_options(registry, WORKER_THREADS, host)
    }
    #[must_use]
    pub fn from_dir(plugins_dir: &Path) -> Self {
        Self::new(PluginRegistry::scan(plugins_dir))
    }

    #[must_use]
    pub fn with_options(
        registry: PluginRegistry,
        worker_count: usize,
        script_host_binary: Option<PathBuf>,
    ) -> Self {
        let BridgeChannels {
            core,
            async_tx,
            exec_tx,
            stdout_tx,
            stages,
        } = build_bridge_channels(registry, worker_count, script_host_binary);
        Self {
            core,
            async_tx,
            exec_tx,
            stdout_tx,
            stages,
        }
    }

    #[must_use]
    pub fn registry(&self) -> &PluginRegistry {
        &self.core.registry
    }
    #[must_use]
    pub fn latest_sequence(&self) -> u64 {
        self.core.latest_sequence.load(Ordering::Acquire)
    }
    #[must_use]
    pub fn item_meta(&self, item_id: &str) -> Option<PluginItemMeta> {
        self.core.item_meta(item_id)
    }

    #[must_use]
    pub fn query_batch_sync_bounded(
        &self,
        query: &str,
        sequence: u64,
        timeout: Duration,
    ) -> PluginQueryBatch {
        if !self.core.advance_sequence(sequence) {
            return PluginQueryBatch::default();
        }
        self.exec_tx
            .as_ref()
            .map(|tx| self.core.run_bounded_batch(query, sequence, timeout, tx))
            .unwrap_or_default()
    }

    #[must_use]
    pub fn query_sync_bounded(
        &self,
        query: &str,
        sequence: u64,
        timeout: Duration,
    ) -> Vec<SearchItem> {
        self.query_batch_sync_bounded(query, sequence, timeout)
            .into_search_items()
    }

    pub fn query_async(
        &self,
        query: &str,
        sequence: u64,
        on_results: Arc<dyn Fn(u64, Vec<SearchItem>) + Send + Sync>,
    ) {
        if !self.core.advance_sequence(sequence) {
            return;
        }
        if let Some(tx) = self.async_tx.as_ref() {
            let _ = tx.try_send(AsyncRequest(
                query.to_owned(),
                sequence,
                default_async_timeout(),
                AsyncSink::Items(on_results),
            ));
        }
    }

    pub fn query_batch_async(&self, query: &str, sequence: u64, on_results: PluginBatchCallback) {
        if !self.core.advance_sequence(sequence) {
            return;
        }
        if let Some(tx) = self.async_tx.as_ref() {
            let _ = tx.try_send(AsyncRequest(
                query.to_owned(),
                sequence,
                default_async_timeout(),
                AsyncSink::Batch(on_results),
            ));
        }
    }
}

impl Drop for WarmPluginBridge {
    fn drop(&mut self) {
        self.core.shutdown_hosts();
        let join = |v: &mut Vec<JoinHandle<()>>| v.drain(..).for_each(|h| _ = h.join());
        drop(self.async_tx.take());
        join(&mut self.stages[0]);
        drop(self.exec_tx.take());
        join(&mut self.stages[1]);
        drop(self.stdout_tx.take());
        join(&mut self.stages[2]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;
    use std::thread;
    use std::time::Instant;

    fn put(dir: &Path, name: &str, body: impl AsRef<[u8]>) {
        fs::create_dir_all(dir).expect("mkdir");
        fs::write(dir.join(name), body).expect("write");
    }

    fn add_script(root: &Path, id: &str, kw: &str, sh: &str, cmd: &str, timeout: Option<u64>) {
        let dir = root.join(id);
        let (interp, file, code) = if cfg!(windows) {
            ("cmd", "r.cmd", cmd)
        } else {
            ("/bin/sh", "r.sh", sh)
        };
        put(&dir, file, code);
        let extra = timeout.map_or(String::new(), |ms| format!(r#","timeout_ms":{ms}"#));
        let manifest = format!(
            r#"{{"id":"{id}","name":"{id}","keyword":"{kw}","script":"{file}","interpreter":"{interp}"{extra}}}"#
        );
        put(&dir, "plugin.json", manifest);
    }

    fn bridge_for(dir: &Path) -> WarmPluginBridge {
        WarmPluginBridge::with_options(PluginRegistry::scan_with_wasm_host(dir, None), 4, None)
    }

    #[test]
    fn discovers_workflow_script_filter_and_wasm_plugins_and_runs_normal_script() {
        let tmp = tempfile::tempdir().expect("tmp");
        let root = tmp.path();
        let wf = "id = \"deploy.staging\"\nname = \"Deploy\"\nkeyword = \"dep\"\n\
                  description = \"Trigger staging\"\ncommand = \"sparkflow run staging\"\n";
        put(&root.join("deploy"), "workflow.toml", wf);
        let sh = "#!/bin/sh\nprintf '{\"items\":[{\"uid\":\"u1\",\"title\":\"Alpha %s\",\
                  \"subtitle\":\"Matched\",\"arg\":\"https://example.test/%s\",\
                  \"valid\":true,\"autocomplete\":\"alpha\"}]}' \"$1\" \"$1\"\n";
        let cmd = "@echo off\r\necho {\"items\":[{\"uid\":\"u1\",\"title\":\"Alpha %~1\",\
                   \"subtitle\":\"Matched\",\"arg\":\"https://example.test/%~1\",\
                   \"valid\":true,\"autocomplete\":\"alpha\"}]}\r\n";
        add_script(root, "alpha.search", "af", sh, cmd, Some(250));
        let wd = root.join("wasm-calc");
        put(&wd, "plugin.wasm", b"\0asm\x01\0\0\0");
        let wm = r#"{"id":"wasm.calc","name":"Wasm","keyword":"wc","wasm":"plugin.wasm"}"#;
        put(&wd, "manifest.json", wm);

        let b = bridge_for(root);
        let reg = b.registry();
        assert_eq!(reg.len(), 3, "{:?}", reg.warnings());
        assert!(reg.warnings().is_empty());
        assert!(
            reg.plugins()
                .iter()
                .any(|p| matches!(p.kind, PluginKind::Wasm { .. }))
        );
        let wf_res = b.query_sync_bounded("dep", 1, Duration::from_millis(120));
        assert!(wf_res.len() == 1 && wf_res[0].source == "plugin:deploy.staging");
        let items = b.query_sync_bounded("af hello", 2, Duration::from_millis(300));
        assert_eq!(items.len(), 1);
        let it = &items[0];
        assert_eq!(it.id, "plugin:alpha.search:u1");
        assert_eq!(it.title, "Alpha hello");
        assert_eq!(it.source, "plugin:alpha.search");
        assert!(it.content.contains("Matched") && it.content.contains("example.test/hello"));
    }

    #[test]
    fn timeout_script_is_killed_within_budget_without_blocking_fast_plugin() {
        let tmp = tempfile::tempdir().expect("tmp");
        let ok_sh = "#!/bin/sh\nprintf '{\"items\":[{\"uid\":\"ok\",\"title\":\"Fast\"}]}'\n";
        let ok_cmd = "@echo off\r\necho {\"items\":[{\"uid\":\"ok\",\"title\":\"Fast\"}]}\r\n";
        add_script(tmp.path(), "01-fast", "mix", ok_sh, ok_cmd, Some(120));
        let h_sh = "#!/bin/sh\nwhile true; do :; done\n";
        let h_cmd = "@echo off\r\n:l\r\ngoto l\r\n";
        add_script(tmp.path(), "02-hung", "mix", h_sh, h_cmd, Some(120));
        let t0 = Instant::now();
        let b = bridge_for(tmp.path());
        let items = b.query_sync_bounded("mix test", 1, Duration::from_millis(120));
        assert!(t0.elapsed() < Duration::from_millis(500) && items.len() == 1);
        assert_eq!(items[0].source, "plugin:01-fast");
    }

    #[test]
    fn stale_sequence_results_are_dropped_in_sync_and_async_queries() {
        let tmp = tempfile::tempdir().expect("tmp");
        let sh = "#!/bin/sh\nif [ \"$1\" = \"slow\" ]; then i=0; while [ $i -lt 5000 ]; do \
                  i=$((i + 1)); done; fi\nprintf '{\"items\":[{\"uid\":\"s\",\"title\":\"Query %s\"}]}' \"$1\"\n";
        let cmd = "@echo off\r\necho {\"items\":[{\"uid\":\"s\",\"title\":\"Query %~1\"}]}\r\n";
        add_script(tmp.path(), "seq.plugin", "sq", sh, cmd, Some(250));
        let b = bridge_for(tmp.path());
        let d = Duration::from_millis(250);
        assert_eq!(b.query_sync_bounded("sq newest", 5, d).len(), 1);
        assert!(b.query_sync_bounded("sq older", 4, d).is_empty());

        let out = Arc::new(Mutex::new(Vec::<(u64, Vec<SearchItem>)>::new()));
        let cnt = Arc::new(AtomicUsize::new(0));
        for (seq, q) in [(10_u64, "sq slow"), (11_u64, "sq fresh")] {
            let (o, c) = (Arc::clone(&out), Arc::clone(&cnt));
            let cb = Arc::new(move |s, items| {
                o.lock().expect("lock").push((s, items));
                c.fetch_add(1, Ordering::AcqRel);
            });
            b.query_async(q, seq, cb);
        }
        let end = Instant::now() + Duration::from_secs(2);
        while Instant::now() < end && !out.lock().expect("lock").iter().any(|(s, _)| *s == 11) {
            thread::sleep(Duration::from_millis(5));
        }
        let g = out.lock().expect("lock");
        assert!(
            g.iter()
                .any(|(s, it)| *s == 11 && it[0].title == "Query fresh")
        );
        assert!(g.iter().all(|(s, _)| *s != 10) && cnt.load(Ordering::Acquire) == 1);
    }

    #[test]
    fn sensitive_host_env_vars_never_leak_to_plugin_scripts() {
        let out = Command::new(env::current_exe().expect("exe"))
            .env("OPENAI_API_KEY", "sk-secret-must-never-leak")
            .env("SPARKFLOW_ENV_LEAK_PROBE", "1")
            .args(["--exact", "plugins::tests::env_leak_probe_inner"])
            .output()
            .expect("probe");
        assert!(out.status.success(), "{:?}", out.stderr);
    }

    #[test]
    fn env_leak_probe_inner() {
        if std::env::var_os("SPARKFLOW_ENV_LEAK_PROBE").is_none() {
            return;
        }
        let secret = "sk-secret-must-never-leak";
        assert_eq!(std::env::var("OPENAI_API_KEY").unwrap(), secret);
        let tmp = tempfile::tempdir().expect("tmp");
        let sh = "#!/bin/sh\nprintf '{\"items\":[{\"uid\":\"e\",\"title\":\"Env\",\
                  \"subtitle\":\"key=%s|id=%s|q=%s\"}]}' \"${OPENAI_API_KEY:-NONE}\" \
                  \"${SPARKFLOW_PLUGIN_ID:-NONE}\" \"${SPARKFLOW_QUERY:-NONE}\"\n";
        let cmd = "@echo off\r\nset K=%OPENAI_API_KEY%\r\nif \"%K%\"==\"\" set K=NONE\r\n\
                   echo {\"items\":[{\"uid\":\"e\",\"title\":\"Env\",\
                   \"subtitle\":\"key=%K%|id=%SPARKFLOW_PLUGIN_ID%|q=%SPARKFLOW_QUERY%\"}]}\r\n";
        add_script(tmp.path(), "env.check", "ec", sh, cmd, Some(250));
        let b = bridge_for(tmp.path());
        let items = b.query_sync_bounded("ec check", 1, Duration::from_millis(250));
        assert_eq!(items.len(), 1);
        assert!(!items[0].content.contains(secret));
        assert!(items[0].content.contains("key=NONE") && items[0].content.contains("id=env.check"));
    }

    #[test]
    fn rejects_path_traversal_symlinks_disallowed_interpreter_and_corrupted_json() {
        let tmp = tempfile::tempdir().expect("tmp");
        let root = tmp.path();
        put(root, "evil.sh", "#!/bin/sh\necho pwned\n");
        let m = |id, kw, sc, interp, extra| {
            format!(
                r#"{{"id":"{id}","name":"N","keyword":"{kw}","script":"{sc}","interpreter":"{interp}"{extra}}}"#
            )
        };
        let add = |dir: &str, file: &str, body: String| {
            let d = root.join(dir);
            put(&d, "run.rb", "");
            put(&d, "ok.sh", "#!/bin/sh\n");
            put(&d, file, body);
        };
        add(
            "tr",
            "plugin.json",
            m("bad.tr", "ev", "../evil.sh", "/bin/sh", ""),
        );
        add("rb", "plugin.json", m("bad.rb", "rb", "run.rb", "ruby", ""));
        add("bad", "plugin.json", "{bad".into());
        add(
            "zt",
            "alfred-script.json",
            m("zero.t", "zt", "ok.sh", "/bin/sh", r#","timeout_ms":0"#),
        );
        add(
            "ct",
            "alfred-script.json",
            m("clamp.t", "ct", "ok.sh", "/bin/sh", r#","timeout_ms":9999"#),
        );
        #[cfg(unix)]
        let _outside = {
            let out = tempfile::tempdir().expect("out");
            put(out.path(), "esc.sh", "#!/bin/sh\necho '{}'");
            std::os::unix::fs::symlink(out.path(), root.join("linked")).expect("sym");
            let snk = root.join("sneaky");
            fs::create_dir_all(&snk).expect("mkdir");
            std::os::unix::fs::symlink(out.path().join("esc.sh"), snk.join("f.sh")).expect("sym");
            put(&snk, "plugin.json", m("snk", "snk", "f.sh", "/bin/sh", ""));
            out
        };
        let (bsh, bcmd) = ("#!/bin/sh\nprintf '{bad'\n", "@echo off\r\necho {bad\r\n");
        add_script(root, "bad.output", "bo", bsh, bcmd, None);

        let reg = PluginRegistry::scan_with_wasm_host(root, None);
        assert_eq!(reg.len(), 2, "warnings: {:?}", reg.warnings());
        assert!(reg.warnings().len() >= if cfg!(unix) { 6 } else { 4 });
        let t_of = |id: &str| {
            reg.plugins().iter().find_map(|p| match p.kind {
                PluginKind::ScriptFilter { timeout, .. } if p.id == id => Some(timeout),
                _ => None,
            })
        };
        assert_eq!(
            t_of("clamp.t"),
            Some(Duration::from_millis(MAX_SCRIPT_TIMEOUT_MS))
        );
        assert_eq!(
            t_of("bad.output"),
            Some(Duration::from_millis(DEFAULT_SCRIPT_TIMEOUT_MS))
        );

        let b = WarmPluginBridge::with_options(reg, 4, None);
        let bo = b.query_sync_bounded("bo test", 1, Duration::from_millis(200));
        assert!(bo.is_empty() && parse_alfred_json("bad", b"{broken").is_err());
        let big = vec![b' '; MAX_STDOUT_BYTES + 1];
        assert!(matches!(
            parse_alfred_json("bad", &big),
            Err(PluginError::OutputTooLarge { .. })
        ));
        let v2_raw =
            br#"{"items":[{"title":"V2","arg":["a","b"],"valid":false,"autocomplete":"v2-auto"}]}"#;
        let v2 = parse_alfred_json("demo", v2_raw).expect("v2");
        assert!(v2[0].content.contains("a b") && v2[0].content.contains("autocomplete:v2-auto"));
    }
}
