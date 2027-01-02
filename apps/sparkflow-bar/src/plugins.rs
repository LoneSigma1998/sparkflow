//! Isolated warm-path plugin discovery, keyword matching, Alfred Script Filter v2
//! parsing, and bounded async execution bridge (`bar-hot-path-pure`).

#[path = "plugin_exec.rs"]
mod plugin_exec;
#[path = "plugin_fs.rs"]
mod plugin_fs;
#[path = "plugin_integrity.rs"]
mod plugin_integrity;
#[path = "plugin_invoke.rs"]
mod plugin_invoke;
#[path = "plugin_ipc_io.rs"]
pub(crate) mod plugin_ipc_io;
#[path = "plugin_reaper.rs"]
pub(crate) mod plugin_reaper;

use std::collections::{BTreeMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use std::{env, fs};

use serde::Deserialize;
use sparkflow_core_protocol::decode_bounded_json;
use sparkflow_core_search::SearchItem;
use thiserror::Error;

pub use crate::plugin_merge::{
    PluginMetaAction, build_plugin_detail_nodes, format_modifier_hints,
    merge_plugin_items_with_meta, normalize_modifier_key, parse_alfred_batch, parse_alfred_json,
    resolve_plugin_autocomplete, resolve_plugin_copy,
    resolve_plugin_meta_execution as resolve_plugin_execution, resolve_plugin_quicklook,
    validate_plugin_icon, validate_quicklook_url, validate_variables,
};
pub use plugin_integrity::{
    FrozenFileDigest, FrozenWasmPackage, PackageIntegrity, verify_plugin_package_integrity,
};
pub use plugin_invoke::{
    PackageTrustInfo, PluginInvokeRequest, PluginInvokeResult, WorkflowCapabilityIr,
    WorkflowEdgeIr, WorkflowIrMeta, WorkflowNodeIr, WorkflowResourceIr,
};

pub(crate) use plugin_fs::read_bounded;
#[cfg(test)]
use plugin_fs::read_bounded_file;
use plugin_fs::resolve_safe_path;

use plugin_exec::{
    AsyncRequest, AsyncSink, BridgeChannels, BridgeCore, ExecTask, StdoutJob, WasmManifestRaw,
    build_bridge_channels, default_async_timeout, extract_workflow_script, join_until,
    manifest_indicates_wasm, parse_wasm_manifest, parse_workflow_toml_with_bytes, workflow_keyword,
};
use plugin_integrity::plugin_interpreter::{
    is_forbidden_batch_script, is_forbidden_cmd_interpreter,
};
use plugin_invoke::{
    build_script_trust, build_wasm_trust, build_workflow_ir, build_workflow_trust,
};

pub const MAX_PLUGINS: usize = 256;
const MAX_SCAN_ENTRIES: usize = 1_024;
pub(crate) const MAX_MANIFEST_BYTES: usize = 256 * 1024;
pub const DEFAULT_SCRIPT_TIMEOUT_MS: u64 = 120;
pub const MAX_SCRIPT_TIMEOUT_MS: u64 = 120;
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
pub const ALLOWED_INTERPRETERS: &[&str] = &[
    "/bin/sh",
    "sh",
    "/bin/bash",
    "bash",
    "python3",
    "node",
    "pwsh",
];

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
pub struct WorkflowScript {
    pub script_path: PathBuf,
    pub interpreter: String,
    pub timeout: Duration,
    pub args: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PluginKind {
    Workflow {
        command: Option<String>,
        node_count: usize,
        script: Option<WorkflowScript>,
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
    pub trust: PackageTrustInfo,
    pub workflow_ir: Option<WorkflowIrMeta>,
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

impl PluginItemMeta {
    pub(crate) fn is_static_placeholder(&self) -> bool {
        self.item_id == format!("plugin:{}", self.plugin_id)
            && self.arg.is_none()
            && self.autocomplete.is_none()
            && self.icon.is_none()
            && self.mods.is_empty()
            && self.text.is_none()
            && self.quicklook_url.is_none()
            && self.variables.is_empty()
    }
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
            .filter(|it| !it.meta.is_static_placeholder())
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
    script_host_binary: Option<PathBuf>,
}

impl PluginRegistry {
    #[must_use]
    pub fn default_plugins_dir() -> PathBuf {
        if let Some(d) = env::var_os("SPARKFLOW_DATA_DIR") {
            return PathBuf::from(d).join("plugins");
        }
        env::var_os("HOME")
            .or_else(|| env::var_os("USERPROFILE"))
            .map_or_else(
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
        let mut reg = Self {
            script_host_binary: find_sibling_binary("sparkflow-script-host"),
            ..Self::default()
        };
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
                let canon = fs::canonicalize(&path)
                    .ok()
                    .filter(|d| d.starts_with(&root));
                match canon {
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
    pub fn script_host_binary(&self) -> Option<&Path> {
        self.script_host_binary.as_deref()
    }
    #[must_use]
    pub fn with_script_host_binary(mut self, path: Option<PathBuf>) -> Self {
        self.script_host_binary = path;
        self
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
#[serde(default, deny_unknown_fields)]
struct ScriptFilterManifest {
    schema_version: Option<u32>,
    id: String,
    name: String,
    version: Option<String>,
    keyword: String,
    description: String,
    script: String,
    interpreter: String,
    timeout_ms: Option<u64>,
    args: Vec<String>,
    signer: Option<String>,
    dependency_lock_hash: Option<String>,
    capabilities: Vec<String>,
    effect: Option<String>,
}

fn validate_script_spec(
    dir: &Path,
    interp: &str,
    script: &str,
    args: Vec<String>,
    timeout_ms: Option<u64>,
) -> Result<WorkflowScript, PluginError> {
    if is_forbidden_cmd_interpreter(interp) || !ALLOWED_INTERPRETERS.contains(&interp) {
        return Err(PluginError::DisallowedInterpreter(interp.to_owned()));
    }
    let script_path = resolve_safe_path(dir, script)?;
    if is_forbidden_batch_script(&script_path) {
        return Err(PluginError::DisallowedInterpreter(format!(
            "batch script `{script}` is forbidden"
        )));
    }
    let ms = match timeout_ms {
        None => DEFAULT_SCRIPT_TIMEOUT_MS,
        Some(0) => {
            return Err(PluginError::InvalidManifest(
                "timeout_ms must be > 0".into(),
            ));
        }
        Some(v) => v.min(MAX_SCRIPT_TIMEOUT_MS),
    };
    if args.len() > 32 || args.iter().any(|a| a.contains('\0')) {
        return Err(PluginError::InvalidManifest("invalid args".into()));
    }
    Ok(WorkflowScript {
        script_path,
        interpreter: interp.to_owned(),
        timeout: Duration::from_millis(ms),
        args,
    })
}

fn load_wasm_dir(
    dir: &Path,
    bytes: &[u8],
    has_wf: bool,
    wasm_host: Option<&Path>,
) -> Result<InstalledPlugin, PluginError> {
    let p: WasmManifestRaw = parse_wasm_manifest(bytes)?;
    let (wf, wf_ir) = if has_wf {
        let (parsed, raw_bytes) = parse_workflow_toml_with_bytes(dir)?;
        let ir = build_workflow_ir(&parsed, raw_bytes)?;
        (Some(parsed), Some(ir))
    } else {
        (None, None)
    };
    let name = non_empty(p.name.as_deref())
        .or_else(|| wf.as_ref().and_then(|w| non_empty(Some(&w.name))))
        .unwrap_or(&p.id)
        .to_owned();
    let kw = non_empty(p.keyword.as_deref())
        .map(str::to_owned)
        .or_else(|| wf.as_ref().map(workflow_keyword))
        .unwrap_or_else(|| p.id.clone());
    let desc = non_empty(Some(&p.description))
        .or_else(|| wf.as_ref().and_then(|w| non_empty(Some(&w.description))))
        .unwrap_or("")
        .to_owned();
    let wf_mod = wf.as_ref().and_then(|w| {
        w.nodes.iter().find_map(|n| {
            n.node_type
                .eq_ignore_ascii_case("wasm")
                .then_some(n.config.as_ref())
                .flatten()
                .and_then(|c| non_empty(c.module.as_deref()))
                .map(str::to_owned)
        })
    });
    let wasm_path = resolve_safe_path(
        dir,
        &p.wasm
            .or(p.entry)
            .or(wf_mod)
            .unwrap_or_else(|| "plugin.wasm".into()),
    )?;
    if wasm_path.extension().and_then(|e| e.to_str()) != Some("wasm") {
        return Err(PluginError::InvalidManifest("must end with .wasm".into()));
    }
    let manifest_caps: Vec<(String, bool)> = p
        .capabilities
        .iter()
        .map(|c| (c.name.clone(), c.sensitive))
        .collect();
    let has_top_level_exec = wf
        .as_ref()
        .is_some_and(|w| w.script.is_some() || w.command.is_some());
    let trust = build_wasm_trust(
        dir,
        &p.id,
        p.signer.as_deref(),
        &manifest_caps,
        bytes,
        &wasm_path,
        wf_ir.as_ref(),
        has_top_level_exec,
    )?;
    make_plugin(
        p.id,
        &name,
        &kw,
        &desc,
        dir,
        PluginKind::Wasm {
            wasm_path,
            manifest_path: dir.join("manifest.json"),
            host_binary: wasm_host.map(Path::to_path_buf),
        },
        trust,
        wf_ir,
    )
}

fn load_dir(dir: &Path, wasm_host: Option<&Path>) -> Result<Option<InstalledPlugin>, PluginError> {
    let entry_present = |name: &str| fs::symlink_metadata(dir.join(name)).is_ok();
    for name in ["alfred-script.json", "plugin.json"] {
        if entry_present(name) {
            let bytes = read_bounded(dir, name, MAX_MANIFEST_BYTES)?;
            let p: ScriptFilterManifest = decode_bounded_json(&bytes, MAX_MANIFEST_BYTES)
                .map_err(|e| PluginError::InvalidManifest(e.to_string()))?;
            let spec = validate_script_spec(dir, &p.interpreter, &p.script, p.args, p.timeout_ms)?;
            let trust = build_script_trust(
                dir,
                name,
                &p.id,
                p.signer.as_deref(),
                p.dependency_lock_hash.as_deref(),
                &p.capabilities,
                p.effect.as_deref(),
                &bytes,
                &spec.script_path,
            )?;
            let kind = PluginKind::ScriptFilter {
                script_path: spec.script_path,
                interpreter: spec.interpreter,
                timeout: spec.timeout,
                args: spec.args,
            };
            return make_plugin(
                p.id,
                &p.name,
                &p.keyword,
                &p.description,
                dir,
                kind,
                trust,
                None,
            )
            .map(Some);
        }
    }
    let (has_manifest, has_wf) = (
        entry_present("manifest.json"),
        entry_present("workflow.toml"),
    );
    if has_manifest {
        let bytes = read_bounded(dir, "manifest.json", MAX_MANIFEST_BYTES)?;
        if !has_wf || entry_present("plugin.wasm") || manifest_indicates_wasm(&bytes) {
            return load_wasm_dir(dir, &bytes, has_wf, wasm_host).map(Some);
        }
    }
    if has_wf {
        let (p, raw_bytes) = parse_workflow_toml_with_bytes(dir)?;
        let kw = workflow_keyword(&p);
        let command = non_empty(p.command.as_deref()).map(str::to_owned);
        let script = extract_workflow_script(dir, &p)?;
        if command.is_none() && script.is_none() && p.nodes.is_empty() {
            return Err(PluginError::InvalidManifest(
                "missing command/script/nodes".into(),
            ));
        }
        let ir = build_workflow_ir(&p, raw_bytes)?;
        let trust = build_workflow_trust(
            dir,
            &p.id,
            &ir,
            script.as_ref().map(|s| s.script_path.as_path()),
            command.is_some() || script.is_some(),
        )?;
        return make_plugin(
            p.id,
            &p.name,
            &kw,
            &p.description,
            dir,
            PluginKind::Workflow {
                command,
                node_count: p.nodes.len(),
                script,
            },
            trust,
            Some(ir),
        )
        .map(Some);
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
fn make_plugin(
    id: String,
    name: &str,
    keyword: &str,
    desc: &str,
    dir: &Path,
    kind: PluginKind,
    trust: PackageTrustInfo,
    workflow_ir: Option<WorkflowIrMeta>,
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
        trust,
        workflow_ir,
    })
}

pub(crate) fn non_empty(raw: Option<&str>) -> Option<&str> {
    raw.map(str::trim).filter(|s| !s.is_empty())
}

fn find_sibling_binary(name: &str) -> Option<PathBuf> {
    let bin_name = format!("{name}{}", if cfg!(windows) { ".exe" } else { "" });
    let is_regular = |p: &Path| {
        fs::symlink_metadata(p).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
    };
    let exe_dir = env::current_exe().ok()?.parent()?.to_path_buf();
    let direct = exe_dir.join(&bin_name);
    if is_regular(&direct) {
        return Some(direct);
    }
    // Cargo test executables live in `target/<profile>/deps/` or
    // `target/<profile>/build/<pkg>/<hash>/out/`; locate the sibling profile dir.
    let dir_name = exe_dir.file_name().and_then(|n| n.to_str());
    if dir_name == Some("deps")
        && let Some(profile_dir) = exe_dir.parent()
    {
        let cand = profile_dir.join(&bin_name);
        if is_regular(&cand) {
            return Some(cand);
        }
    }
    if dir_name == Some("out")
        && exe_dir
            .ancestors()
            .nth(3)
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            == Some("build")
        && let Some(profile_dir) = exe_dir.ancestors().nth(4)
    {
        let cand = profile_dir.join(&bin_name);
        if is_regular(&cand) {
            return Some(cand);
        }
    }
    None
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
    teardown_slots: Option<plugin_reaper::CleanupSlotReservation>,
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
        let host = registry
            .script_host_binary()
            .map(Path::to_path_buf)
            .or_else(|| find_sibling_binary("sparkflow-script-host"));
        Self::with_explicit_options(registry, WORKER_THREADS, host)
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
        let resolved_host =
            script_host_binary.or_else(|| registry.script_host_binary().map(Path::to_path_buf));
        Self::with_explicit_options(registry, worker_count, resolved_host)
    }

    /// Constructs a bridge with an explicit `script_host_binary` (does NOT inherit
    /// from `registry.script_host_binary()`), with direct-exec fallback disabled
    /// (fail-closed) by default (`P0-3`).
    #[must_use]
    pub fn with_explicit_options(
        registry: PluginRegistry,
        worker_count: usize,
        script_host_binary: Option<PathBuf>,
    ) -> Self {
        Self::build_internal(registry, worker_count, script_host_binary, false)
    }

    /// Test-only helper explicitly enabling direct OS-process execution ONLY for
    /// unit tests exercising direct-exec internals (`FrozenScriptFile` / `sanitized_env`).
    #[cfg(all(test, unix))]
    #[must_use]
    pub(crate) fn with_direct_exec_fallback_for_test(
        registry: PluginRegistry,
        worker_count: usize,
    ) -> Self {
        Self::build_internal(registry, worker_count, None, true)
    }

    fn build_internal(
        registry: PluginRegistry,
        worker_count: usize,
        script_host_binary: Option<PathBuf>,
        allow_direct_exec_fallback: bool,
    ) -> Self {
        let BridgeChannels {
            core,
            async_tx,
            exec_tx,
            stdout_tx,
            stages,
            teardown_slots,
        } = build_bridge_channels(
            registry,
            worker_count,
            script_host_binary,
            allow_direct_exec_fallback,
        );
        Self {
            core,
            async_tx,
            exec_tx,
            stdout_tx,
            stages,
            teardown_slots,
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
        let bounded = timeout.min(Duration::from_millis(MAX_SCRIPT_TIMEOUT_MS));
        self.exec_tx
            .as_ref()
            .map(|tx| self.core.run_bounded_batch(query, sequence, bounded, tx))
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

    fn enqueue_async(&self, query: &str, sequence: u64, sink: AsyncSink) {
        if self.core.advance_sequence(sequence)
            && let Some(tx) = self.async_tx.as_ref()
        {
            let _ = tx.try_send(AsyncRequest(
                query.to_owned(),
                sequence,
                default_async_timeout(),
                sink,
            ));
        }
    }

    pub fn query_async(
        &self,
        query: &str,
        sequence: u64,
        on_results: Arc<dyn Fn(u64, Vec<SearchItem>) + Send + Sync>,
    ) {
        self.enqueue_async(query, sequence, AsyncSink::Items(on_results));
    }

    pub fn query_batch_async(&self, query: &str, sequence: u64, on_results: PluginBatchCallback) {
        self.enqueue_async(query, sequence, AsyncSink::Batch(on_results));
    }
}

impl Drop for WarmPluginBridge {
    fn drop(&mut self) {
        let total_deadline = Instant::now() + Duration::from_millis(350);
        let mut slots = self.teardown_slots.take();
        self.core.begin_shutdown();
        self.core.kill_active_children_async();
        drop(self.async_tx.take());
        drop(self.exec_tx.take());
        drop(self.stdout_tx.take());
        self.core
            .shutdown_hosts_until(total_deadline.min(Instant::now() + Duration::from_millis(80)));
        join_until(
            &mut self.stages[0],
            total_deadline.min(Instant::now() + Duration::from_millis(90)),
            slots.as_mut(),
        );
        if !self.core.active_children.active_pids().is_empty() {
            self.core.kill_active_children_async();
        }
        join_until(
            &mut self.stages[1],
            total_deadline.min(Instant::now() + Duration::from_millis(90)),
            slots.as_mut(),
        );
        if !self.core.active_children.active_pids().is_empty() {
            self.core.kill_active_children_async();
        }
        self.core.shutdown_hosts_until(total_deadline);
        join_until(&mut self.stages[2], total_deadline, slots.as_mut());
    }
}

#[cfg(test)]
#[path = "plugins_tests.rs"]
mod tests;
