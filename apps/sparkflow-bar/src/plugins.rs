//! Isolated warm-path plugin discovery, keyword matching, Alfred Script Filter v2
//! parsing, and bounded async execution bridge (`bar-hot-path-pure`).

#[path = "plugin_exec.rs"]
mod plugin_exec;
#[path = "plugin_integrity.rs"]
mod plugin_integrity;
#[path = "plugin_invoke.rs"]
mod plugin_invoke;
#[path = "plugin_reaper.rs"]
pub(crate) mod plugin_reaper;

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

use plugin_exec::{
    AsyncRequest, AsyncSink, BridgeChannels, BridgeCore, ExecTask, StdoutJob, WasmManifestRaw,
    build_bridge_channels, default_async_timeout, extract_workflow_script, join_bounded,
    manifest_indicates_wasm, parse_wasm_manifest, parse_workflow_toml_with_bytes, workflow_keyword,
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
}

fn validate_script_spec(
    dir: &Path,
    interp: &str,
    script: &str,
    args: Vec<String>,
    timeout_ms: Option<u64>,
) -> Result<WorkflowScript, PluginError> {
    if !ALLOWED_INTERPRETERS.contains(&interp) {
        return Err(PluginError::DisallowedInterpreter(interp.to_owned()));
    }
    let script_path = resolve_safe_path(dir, script)?;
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
    let trust = build_wasm_trust(
        dir,
        &p.id,
        p.signer.as_deref(),
        &manifest_caps,
        bytes,
        &wasm_path,
        wf_ir.as_ref(),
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
    for name in ["alfred-script.json", "plugin.json"] {
        if dir.join(name).exists() {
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
        dir.join("manifest.json").exists(),
        dir.join("workflow.toml").exists(),
    );
    if has_manifest {
        let bytes = read_bounded(dir, "manifest.json", MAX_MANIFEST_BYTES)?;
        if !has_wf || dir.join("plugin.wasm").exists() || manifest_indicates_wasm(&bytes) {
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

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
const O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(target_os = "linux", any(target_arch = "arm", target_arch = "aarch64")))]
const O_NOFOLLOW: i32 = 0x8000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "arm", target_arch = "aarch64"))
))]
const O_NOFOLLOW: i32 = 0x20000;

#[cfg(unix)]
fn open_regular_nofollow(path: &Path, raw: &str) -> Result<fs::File, PluginError> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
        .map_err(|e| match e.raw_os_error() {
            Some(40) if cfg!(target_os = "linux") => PluginError::UnsafePath(raw.to_owned()),
            Some(62) if cfg!(not(target_os = "linux")) => PluginError::UnsafePath(raw.to_owned()),
            Some(31) if cfg!(target_os = "freebsd") => PluginError::UnsafePath(raw.to_owned()),
            _ => PluginError::Io(e),
        })
}

#[cfg(windows)]
fn open_regular_nofollow(path: &Path, raw: &str) -> Result<fs::File, PluginError> {
    let sm = fs::symlink_metadata(path).map_err(|_| PluginError::UnsafePath(raw.to_owned()))?;
    if sm.file_type().is_symlink() || !sm.is_file() {
        return Err(PluginError::UnsafePath(raw.to_owned()));
    }
    Ok(fs::File::open(path)?)
}

fn read_bounded_file(path: &Path, raw: &str, max: usize) -> Result<Vec<u8>, PluginError> {
    let too_big = || PluginError::InvalidManifest(format!("exceeds {max}"));
    let file = open_regular_nofollow(path, raw)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(PluginError::UnsafePath(raw.to_owned()));
    }
    let len = meta.len();
    if len > max as u64 {
        return Err(too_big());
    }
    let mut buf = Vec::with_capacity(len as usize);
    file.take(max as u64 + 1).read_to_end(&mut buf)?;
    (buf.len() <= max).then_some(buf).ok_or_else(too_big)
}

pub(crate) fn read_bounded(root: &Path, name: &str, max: usize) -> Result<Vec<u8>, PluginError> {
    let path = resolve_safe_path(root, name)?;
    read_bounded_file(&path, name, max)
}

fn find_sibling_binary(name: &str) -> Option<PathBuf> {
    let dir = env::current_exe().ok()?.parent()?.to_path_buf();
    let cand = dir.join(format!("{name}{}", if cfg!(windows) { ".exe" } else { "" }));
    let m = fs::symlink_metadata(&cand).ok()?;
    (!m.file_type().is_symlink() && m.is_file()).then_some(cand)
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
        Self::with_options(
            registry,
            WORKER_THREADS,
            find_sibling_binary("sparkflow-script-host"),
        )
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
        self.core.begin_shutdown();
        self.core.kill_active_children();
        drop(self.async_tx.take());
        drop(self.exec_tx.take());
        drop(self.stdout_tx.take());
        self.core.shutdown_hosts_bounded(Duration::from_millis(120));
        join_bounded(&mut self.stages[0], Duration::from_millis(300));
        if !self.core.active_children.active_pids().is_empty() {
            self.core.kill_active_children();
        }
        join_bounded(&mut self.stages[1], Duration::from_millis(300));
        if !self.core.active_children.active_pids().is_empty() {
            self.core.kill_active_children();
        }
        self.core.shutdown_hosts_bounded(Duration::from_millis(50));
        join_bounded(&mut self.stages[2], Duration::from_millis(400));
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
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join(name), body).unwrap();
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
        put(
            &dir,
            "plugin.json",
            format!(
                r#"{{"id":"{id}","name":"{id}","keyword":"{kw}","script":"{file}","interpreter":"{interp}"{extra}}}"#
            ),
        );
    }
    fn bridge_for(dir: &Path) -> WarmPluginBridge {
        WarmPluginBridge::with_options(PluginRegistry::scan_with_wasm_host(dir, None), 4, None)
    }

    #[test]
    fn discovers_workflow_script_filter_and_wasm_plugins_and_runs_normal_script() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        put(
            &root.join("deploy"),
            "workflow.toml",
            "id = \"deploy.staging\"\nname = \"Deploy\"\nkeyword = \"dep\"\ndescription = \"Trigger staging\"\ncommand = \"sparkflow run staging\"\n",
        );
        let sh = "#!/bin/sh\nprintf '{\"items\":[{\"uid\":\"u1\",\"title\":\"Alpha %s\",\"subtitle\":\"Matched\",\"arg\":\"https://example.test/%s\",\"valid\":true,\"autocomplete\":\"alpha\"}]}' \"$1\" \"$1\"\n";
        let cmd = "@echo off\r\necho {\"items\":[{\"uid\":\"u1\",\"title\":\"Alpha %~1\",\"subtitle\":\"Matched\",\"arg\":\"https://example.test/%~1\",\"valid\":true,\"autocomplete\":\"alpha\"}]}\r\n";
        add_script(root, "alpha.search", "af", sh, cmd, Some(250));
        put(&root.join("wasm-calc"), "plugin.wasm", b"\0asm\x01\0\0\0");
        put(
            &root.join("wasm-calc"),
            "manifest.json",
            r#"{"id":"wasm.calc","name":"Wasm","keyword":"wc","wasm":"plugin.wasm"}"#,
        );

        let b = bridge_for(root);
        let reg = b.registry();
        assert!(
            reg.len() == 3 && reg.warnings().is_empty(),
            "{:?}",
            reg.warnings()
        );
        assert!(
            reg.plugins()
                .iter()
                .any(|p| matches!(p.kind, PluginKind::Wasm { .. }))
        );
        let wf_res = b.query_sync_bounded("dep", 1, Duration::from_millis(120));
        assert!(wf_res.len() == 1 && wf_res[0].source == "plugin:deploy.staging");
        let items = b.query_sync_bounded("af hello", 2, Duration::from_millis(120));
        assert!(
            items.len() == 1
                && items[0].id == "plugin:alpha.search:u1"
                && items[0].title == "Alpha hello"
                && items[0].content.contains("Matched")
                && items[0].content.contains("example.test/hello")
        );
    }

    #[test]
    fn scans_all_five_starter_plugins_cleanly_with_correct_kinds() {
        let ex = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/plugins");
        let reg = PluginRegistry::scan_with_wasm_host(&ex, None);
        assert_eq!(reg.len(), 5, "warnings: {:?}", reg.warnings());
        assert!(reg.warnings().is_empty(), "warnings: {:?}", reg.warnings());
        let wasm = reg
            .plugins()
            .iter()
            .find(|p| p.id == "starter.wasm-unit-converter")
            .expect("wasm");
        assert!(wasm.keyword == "unit" && matches!(wasm.kind, PluginKind::Wasm { .. }));
        let uuid = reg
            .plugins()
            .iter()
            .find(|p| p.id == "starter.uuid-generator")
            .expect("uuid");
        assert!(
            uuid.keyword == "uuid"
                && matches!(
                    uuid.kind,
                    PluginKind::Workflow {
                        script: Some(_),
                        ..
                    }
                )
        );
    }

    #[test]
    fn timeout_script_is_killed_within_budget_without_blocking_fast_plugin() {
        let tmp = tempfile::tempdir().unwrap();
        add_script(
            tmp.path(),
            "01-fast",
            "mix",
            "#!/bin/sh\nprintf '{\"items\":[{\"uid\":\"ok\",\"title\":\"Fast\"}]}'\n",
            "@echo off\r\necho {\"items\":[{\"uid\":\"ok\",\"title\":\"Fast\"}]}\r\n",
            Some(120),
        );
        add_script(
            tmp.path(),
            "02-hung",
            "mix",
            "#!/bin/sh\nwhile true; do :; done\n",
            "@echo off\r\n:l\r\ngoto l\r\n",
            Some(120),
        );
        let bridge = bridge_for(tmp.path());
        if cfg!(windows) {
            let _ = bridge.query_sync_bounded("mix warmup", 1, Duration::from_millis(120));
        }
        let t0 = Instant::now();
        let items = bridge.query_sync_bounded("mix test", 2, Duration::from_millis(120));
        let budget = Duration::from_millis(if cfg!(windows) { 1200 } else { 500 });
        assert!(t0.elapsed() < budget && items.len() == 1 && items[0].source == "plugin:01-fast");
    }

    #[test]
    fn stale_sequence_results_are_dropped_in_sync_and_async_queries() {
        let tmp = tempfile::tempdir().unwrap();
        let sh = "#!/bin/sh\nif [ \"$1\" = \"slow\" ]; then i=0; while [ $i -lt 5000 ]; do i=$((i + 1)); done; fi\nprintf '{\"items\":[{\"uid\":\"s\",\"title\":\"Query %s\"}]}' \"$1\"\n";
        let cmd = "@echo off\r\necho {\"items\":[{\"uid\":\"s\",\"title\":\"Query %~1\"}]}\r\n";
        add_script(tmp.path(), "seq.plugin", "sq", sh, cmd, Some(120));
        let (b, d) = (bridge_for(tmp.path()), Duration::from_millis(120));
        assert_eq!(b.query_sync_bounded("sq newest", 5, d).len(), 1);
        assert!(b.query_sync_bounded("sq older", 4, d).is_empty());
        let out = Arc::new(Mutex::new(Vec::<(u64, Vec<SearchItem>)>::new()));
        let cnt = Arc::new(AtomicUsize::new(0));
        let make_cb = || {
            let (o, c) = (Arc::clone(&out), Arc::clone(&cnt));
            Arc::new(move |s, items| {
                o.lock().unwrap().push((s, items));
                c.fetch_add(1, Ordering::AcqRel);
            })
        };
        let mut matched = false;
        for seq in 11_u64..=14 {
            if seq == 11 {
                b.query_async("sq slow", 10, make_cb());
            }
            b.query_async("sq fresh", seq, make_cb());
            let end = Instant::now() + Duration::from_secs(2);
            while Instant::now() < end && !out.lock().unwrap().iter().any(|(s, _)| *s == seq) {
                thread::sleep(Duration::from_millis(5));
            }
            if out
                .lock()
                .unwrap()
                .iter()
                .any(|(s, it)| *s == seq && it.first().is_some_and(|x| x.title == "Query fresh"))
            {
                matched = true;
                break;
            }
        }
        let g = out.lock().unwrap();
        assert!(matched, "fresh query did not return item: len={}", g.len());
        assert!(g.iter().all(|(s, _)| *s != 10) && cnt.load(Ordering::Acquire) >= 1);
    }

    #[test]
    fn sensitive_host_env_vars_never_leak_to_plugin_scripts() {
        let exe = env::current_exe().unwrap();
        let out = Command::new(exe)
            .env("OPENAI_API_KEY", "sk-secret-must-never-leak")
            .env("SPARKFLOW_ENV_LEAK_PROBE", "1")
            .args(["--exact", "plugins::tests::env_leak_probe_inner"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{:?}", out.stderr);
    }

    #[test]
    fn env_leak_probe_inner() {
        if env::var_os("SPARKFLOW_ENV_LEAK_PROBE").is_none() {
            return;
        }
        let secret = "sk-secret-must-never-leak";
        assert_eq!(env::var("OPENAI_API_KEY").unwrap(), secret);
        let tmp = tempfile::tempdir().unwrap();
        let sh = "#!/bin/sh\nprintf '{\"items\":[{\"uid\":\"e\",\"title\":\"Env\",\"subtitle\":\"key=%s|id=%s|q=%s\"}]}' \"${OPENAI_API_KEY:-NONE}\" \"${SPARKFLOW_PLUGIN_ID:-NONE}\" \"${SPARKFLOW_QUERY:-NONE}\"\n";
        let cmd = "@echo off\r\nset K=%OPENAI_API_KEY%\r\nif \"%K%\"==\"\" set K=NONE\r\necho {\"items\":[{\"uid\":\"e\",\"title\":\"Env\",\"subtitle\":\"key=%K%|id=%SPARKFLOW_PLUGIN_ID%|q=%SPARKFLOW_QUERY%\"}]}\r\n";
        add_script(tmp.path(), "env.check", "ec", sh, cmd, Some(120));
        let items =
            bridge_for(tmp.path()).query_sync_bounded("ec check", 1, Duration::from_millis(120));
        let c = &items[0].content;
        assert!(
            items.len() == 1
                && !c.contains(secret)
                && c.contains("key=NONE")
                && c.contains("id=env.check")
        );
    }

    #[test]
    fn rejects_unknown_manifest_fields_traversal_symlinks_and_corrupted_json() {
        let tmp = tempfile::tempdir().unwrap();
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
            "unk-p",
            "plugin.json",
            m("unk.p", "up", "ok.sh", "/bin/sh", r#","bogus":true"#),
        );
        put(
            &root.join("unk-w"),
            "workflow.toml",
            "id = \"unk.w\"\nname = \"W\"\ncommand = \"echo ok\"\nbogus = 1\n",
        );
        put(&root.join("unk-m"), "plugin.wasm", b"\0asm\x01\0\0\0");
        put(
            &root.join("unk-m"),
            "manifest.json",
            r#"{"id":"unk.m","wasm":"plugin.wasm","bogus":1}"#,
        );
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
            let out = tempfile::tempdir().unwrap();
            put(out.path(), "esc.sh", "#!/bin/sh\necho '{}'");
            std::os::unix::fs::symlink(out.path(), root.join("linked")).unwrap();
            let snk = root.join("sneaky");
            fs::create_dir_all(&snk).unwrap();
            std::os::unix::fs::symlink(out.path().join("esc.sh"), snk.join("f.sh")).unwrap();
            put(&snk, "plugin.json", m("snk", "snk", "f.sh", "/bin/sh", ""));
            out
        };
        add_script(
            root,
            "bad.output",
            "bo",
            "#!/bin/sh\nprintf '{bad'\n",
            "@echo off\r\necho {bad\r\n",
            None,
        );

        let reg = PluginRegistry::scan_with_wasm_host(root, None);
        assert_eq!(reg.len(), 2, "warnings: {:?}", reg.warnings());
        assert!(reg.warnings().len() >= if cfg!(unix) { 9 } else { 7 });
        let t_of = |id: &str| {
            reg.plugins().iter().find_map(|p| match p.kind {
                PluginKind::ScriptFilter { timeout, .. } if p.id == id => Some(timeout),
                _ => None,
            })
        };
        assert_eq!(t_of("clamp.t"), Some(Duration::from_millis(120)));
        assert_eq!(t_of("bad.output"), Some(Duration::from_millis(120)));

        let b = WarmPluginBridge::with_options(reg, 4, None);
        assert!(
            b.query_sync_bounded("bo test", 1, Duration::from_millis(120))
                .is_empty()
                && parse_alfred_json("bad", b"{broken").is_err()
        );
        assert!(matches!(
            parse_alfred_json("bad", &vec![b' '; MAX_STDOUT_BYTES + 1]),
            Err(PluginError::OutputTooLarge { .. })
        ));
        let v2 = parse_alfred_json(
            "demo",
            br#"{"items":[{"title":"V2","arg":["a","b"],"valid":false,"autocomplete":"v2-auto"}]}"#,
        )
        .unwrap();
        assert!(v2[0].content.contains("a b") && v2[0].content.contains("autocomplete:v2-auto"));
    }

    #[test]
    fn read_bounded_rejects_symlinks_atomically() {
        let (tmp, outside) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        put(outside.path(), "secret.txt", b"secret-content");
        put(tmp.path(), "ok.txt", b"hello");
        assert_eq!(read_bounded(tmp.path(), "ok.txt", 16).unwrap(), b"hello");
        assert!(matches!(
            read_bounded(tmp.path(), "ok.txt", 3),
            Err(PluginError::InvalidManifest(_))
        ));
        fs::create_dir_all(tmp.path().join("subdir")).unwrap();
        assert!(matches!(
            read_bounded_file(&tmp.path().join("subdir"), "subdir", 16),
            Err(PluginError::UnsafePath(_))
        ));
        #[cfg(unix)]
        {
            let link = tmp.path().join("sym.txt");
            std::os::unix::fs::symlink(outside.path().join("secret.txt"), &link).unwrap();
            assert!(matches!(
                read_bounded(tmp.path(), "sym.txt", 64),
                Err(PluginError::UnsafePath(_))
            ));
            assert!(matches!(
                read_bounded_file(&link, "sym.txt", 64),
                Err(PluginError::UnsafePath(_))
            ));
        }
    }
}
