//! Isolated warm-path plugin discovery, keyword matching, and bounded async execution bridge.
//!
//! Strictly obeys `bar-hot-path-pure`: no `wasmtime`, `tokio`, `rusqlite`, or in-process
//! script/WASM runtimes. External plugins execute across OS process boundaries with scrubbed
//! environments, hard deadlines, bounded stdout, and monotonic sequence drop semantics.

use std::collections::{BTreeMap, HashSet};
#[cfg(unix)]
use std::io::Write;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use std::{env, fs};

use serde::Deserialize;
#[cfg(unix)]
use serde_json::Value;
use sparkflow_core_protocol::decode_bounded_json;
use sparkflow_core_search::SearchItem;
use thiserror::Error;

pub const MAX_PLUGINS: usize = 256;
const MAX_SCAN_ENTRIES: usize = 1_024;
const MAX_MANIFEST_BYTES: usize = 256 * 1024;
pub const DEFAULT_SCRIPT_TIMEOUT_MS: u64 = 120;
pub const MAX_SCRIPT_TIMEOUT_MS: u64 = 500;
pub const MAX_STDOUT_BYTES: usize = 256 * 1024;
pub const MAX_ALFRED_ITEMS: usize = 128;
pub const WORKER_THREADS: usize = 4;
pub const WORKER_QUEUE_CAPACITY: usize = 64;
#[cfg(unix)]
const MAX_HOST_FRAME_BYTES: usize = 1024 * 1024;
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
        let wasm_host = find_sibling_binary("sparkflow-wasm-host");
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
                    Some(dir) => match load_dir(&dir, wasm_host.as_deref()) {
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

fn non_empty(raw: Option<&str>) -> Option<&str> {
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

fn read_bounded(root: &Path, name: &str, max: usize) -> Result<Vec<u8>, PluginError> {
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
enum AlfredArg {
    Single(String),
    Array(Vec<String>),
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct AlfredItem {
    uid: Option<String>,
    title: String,
    subtitle: Option<String>,
    arg: Option<AlfredArg>,
    valid: Option<bool>,
    autocomplete: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AlfredResponse {
    items: Vec<AlfredItem>,
}

/// Parses bounded Alfred Script Filter JSON v1/v2 into `SearchItem`s (`source = "plugin:<id>"`).
pub fn parse_alfred_json(plugin_id: &str, bytes: &[u8]) -> Result<Vec<SearchItem>, PluginError> {
    if bytes.len() > MAX_STDOUT_BYTES {
        return Err(PluginError::OutputTooLarge {
            limit: MAX_STDOUT_BYTES,
        });
    }
    let resp: AlfredResponse = decode_bounded_json(bytes, MAX_STDOUT_BYTES)
        .map_err(|e| PluginError::InvalidAlfredJson(e.to_string()))?;
    let source = format!("plugin:{plugin_id}");
    Ok(resp
        .items
        .into_iter()
        .take(MAX_ALFRED_ITEMS)
        .enumerate()
        .filter_map(|(i, it)| {
            let title = non_empty(Some(&it.title))?.to_owned();
            let uid = trim_or(it.uid.as_deref(), &i.to_string());
            let sub = non_empty(it.subtitle.as_deref());
            let arg_s = it.arg.map(|a| match a {
                AlfredArg::Single(s) => s,
                AlfredArg::Array(v) => v.join(" "),
            });
            let auto = non_empty(it.autocomplete.as_deref());
            let mut parts: Vec<String> = sub.into_iter().map(str::to_owned).collect();
            if let Some(a) = non_empty(arg_s.as_deref()).filter(|a| sub != Some(*a)) {
                parts.push(a.to_owned());
            }
            if let Some(a) = auto {
                if it.valid == Some(false) {
                    parts.push(format!("autocomplete:{a}"));
                } else if parts.is_empty() {
                    parts.push(a.to_owned());
                }
            }
            let mut item = SearchItem::new(
                format!("plugin:{plugin_id}:{uid}"),
                title,
                parts.join(" — "),
            );
            item.source = source.clone();
            item.last_used_unix_ms = 0;
            Some(item)
        })
        .collect())
}

fn workflow_item(p: &InstalledPlugin) -> SearchItem {
    let content = match &p.kind {
        _ if !p.description.is_empty() => p.description.clone(),
        PluginKind::Workflow {
            command: Some(c), ..
        } => c.clone(),
        PluginKind::Workflow { node_count, .. } => format!("workflow ({node_count} nodes)"),
        _ => p.keyword.clone(),
    };
    let mut item = SearchItem::new(format!("plugin:{}", p.id), &p.name, content);
    item.source = item.id.clone();
    item.last_used_unix_ms = 0;
    item
}

pub type PluginResultCallback = Arc<dyn Fn(u64, Vec<SearchItem>) + Send + Sync>;

type OutTx = mpsc::SyncSender<Result<Vec<u8>, PluginError>>;
struct StdoutJob(std::process::ChildStdout, OutTx);
struct ExecTask(
    InstalledPlugin,
    String,
    u64,
    Instant,
    mpsc::Sender<Vec<SearchItem>>,
);
struct AsyncJob(String, u64, Duration, PluginResultCallback);

#[cfg(unix)]
struct HostSession(Child, std::os::unix::net::UnixStream, u64);
#[cfg(unix)]
impl Drop for HostSession {
    fn drop(&mut self) {
        kill_child(&mut self.0);
    }
}
#[cfg(not(unix))]
struct HostSession;

#[derive(Clone)]
struct BridgeCore {
    registry: Arc<PluginRegistry>,
    latest_sequence: Arc<AtomicU64>,
    script_host_binary: Option<PathBuf>,
    script_host_session: Arc<Mutex<Option<HostSession>>>,
}

/// Non-blocking warm-path plugin bridge backed by a fixed 4-thread bounded worker pool.
pub struct WarmPluginBridge {
    core: BridgeCore,
    async_tx: Option<mpsc::SyncSender<AsyncJob>>,
    exec_tx: Option<mpsc::SyncSender<ExecTask>>,
    stdout_tx: Option<mpsc::SyncSender<StdoutJob>>,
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

fn spawn_pool<T: Send + 'static, F: Fn(T) + Send + Sync + 'static>(
    prefix: &str,
    count: usize,
    rx: mpsc::Receiver<T>,
    handler: F,
) -> Vec<JoinHandle<()>> {
    let (rx, h) = (Arc::new(Mutex::new(rx)), Arc::new(handler));
    (0..count)
        .filter_map(|i| {
            let (rx, h) = (Arc::clone(&rx), Arc::clone(&h));
            thread::Builder::new()
                .name(format!("{prefix}-{i}"))
                .spawn(move || {
                    while let Some(job) = rx.lock().ok().and_then(|g| g.recv().ok()) {
                        h(job);
                    }
                })
                .ok()
        })
        .collect()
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
        let n = worker_count.clamp(1, WORKER_THREADS);
        let (stdout_tx, stdout_rx) = mpsc::sync_channel::<StdoutJob>(WORKER_QUEUE_CAPACITY);
        let (exec_tx, exec_rx) = mpsc::sync_channel::<ExecTask>(WORKER_QUEUE_CAPACITY);
        let (async_tx, async_rx) = mpsc::sync_channel::<AsyncJob>(WORKER_QUEUE_CAPACITY);
        let core = BridgeCore {
            registry: Arc::new(registry),
            latest_sequence: Arc::new(AtomicU64::new(0)),
            script_host_binary,
            script_host_session: Arc::new(Mutex::new(None)),
        };
        let drainers = spawn_pool("sf-out", n, stdout_rx, |StdoutJob(out, tx)| {
            let _ = tx.try_send(read_bounded_stdout(out));
        });
        let (wc, wo) = (core.clone(), stdout_tx.clone());
        let workers = spawn_pool("sf-wrk", n, exec_rx, move |t: ExecTask| {
            let items = if wc.is_stale(t.2) || Instant::now() >= t.3 {
                Vec::new()
            } else {
                wc.execute_task(&t, &wo)
            };
            let _ = t.4.send(if wc.is_stale(t.2) { Vec::new() } else { items });
        });
        let (cc, ce) = (core.clone(), exec_tx.clone());
        let coord = spawn_pool("sf-crd", 1, async_rx, move |AsyncJob(q, seq, to, cb)| {
            if !cc.is_stale(seq) {
                let items = cc.run_bounded(&q, seq, to, &ce);
                if !cc.is_stale(seq) {
                    cb(seq, items);
                }
            }
        });
        Self {
            core,
            async_tx: Some(async_tx),
            exec_tx: Some(exec_tx),
            stdout_tx: Some(stdout_tx),
            stages: [coord, workers, drainers],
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
    pub fn query_sync_bounded(
        &self,
        query: &str,
        sequence: u64,
        timeout: Duration,
    ) -> Vec<SearchItem> {
        if !self.core.advance_sequence(sequence) {
            return Vec::new();
        }
        self.exec_tx
            .as_ref()
            .map(|tx| self.core.run_bounded(query, sequence, timeout, tx))
            .unwrap_or_default()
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
            let to = Duration::from_millis(DEFAULT_SCRIPT_TIMEOUT_MS);
            let _ = tx.try_send(AsyncJob(query.to_owned(), sequence, to, on_results));
        }
    }
}

impl Drop for WarmPluginBridge {
    fn drop(&mut self) {
        self.core.latest_sequence.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut g) = self.core.script_host_session.lock() {
            *g = None;
        }
        let join = |v: &mut Vec<JoinHandle<()>>| v.drain(..).for_each(|h| _ = h.join());
        drop(self.async_tx.take());
        join(&mut self.stages[0]);
        drop(self.exec_tx.take());
        join(&mut self.stages[1]);
        drop(self.stdout_tx.take());
        join(&mut self.stages[2]);
    }
}

impl BridgeCore {
    fn advance_sequence(&self, seq: u64) -> bool {
        seq >= self.latest_sequence.fetch_max(seq, Ordering::AcqRel)
    }
    fn is_stale(&self, seq: u64) -> bool {
        self.latest_sequence.load(Ordering::Acquire) > seq
    }

    fn run_bounded(
        &self,
        query: &str,
        sequence: u64,
        timeout: Duration,
        exec_tx: &mpsc::SyncSender<ExecTask>,
    ) -> Vec<SearchItem> {
        let matched = self.registry.match_query(query);
        if matched.is_empty() || self.is_stale(sequence) {
            return Vec::new();
        }
        let cap = timeout.min(Duration::from_millis(MAX_SCRIPT_TIMEOUT_MS));
        let deadline = Instant::now() + cap;
        let (reply_tx, reply_rx) = mpsc::channel();
        let (mut results, mut pending) = (Vec::new(), 0usize);
        for (plugin, query_arg) in matched {
            if self.is_stale(sequence) {
                return Vec::new();
            }
            if matches!(plugin.kind, PluginKind::Workflow { .. }) {
                results.push(workflow_item(plugin));
                continue;
            }
            let pd = match plugin.kind {
                PluginKind::ScriptFilter { timeout: pt, .. } => (Instant::now() + pt).min(deadline),
                _ => deadline,
            };
            let task = ExecTask(plugin.clone(), query_arg, sequence, pd, reply_tx.clone());
            pending += usize::from(exec_tx.try_send(task).is_ok());
        }
        drop(reply_tx);
        let mut got = 0usize;
        while got < pending && !self.is_stale(sequence) {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            match reply_rx.recv_timeout(rem.min(Duration::from_millis(5))) {
                Ok(mut batch) => {
                    got += 1;
                    results.append(&mut batch);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        if self.is_stale(sequence) {
            Vec::new()
        } else {
            results
        }
    }

    fn execute_task(&self, t: &ExecTask, drainer: &mpsc::SyncSender<StdoutJob>) -> Vec<SearchItem> {
        let rem = t.3.saturating_duration_since(Instant::now());
        if rem.is_zero()
            || self.is_stale(t.2)
            || !matches!(t.0.kind, PluginKind::ScriptFilter { .. })
        {
            return Vec::new();
        }
        self.try_script_host(t, rem)
            .unwrap_or_else(|| self.run_script_direct(t, drainer).unwrap_or_default())
    }

    fn run_script_direct(
        &self,
        t: &ExecTask,
        drainer: &mpsc::SyncSender<StdoutJob>,
    ) -> Result<Vec<SearchItem>, PluginError> {
        let PluginKind::ScriptFilter {
            script_path,
            interpreter,
            args,
            ..
        } = &t.0.kind
        else {
            return Ok(Vec::new());
        };
        if !ALLOWED_INTERPRETERS.contains(&interpreter.as_str()) {
            return Err(PluginError::DisallowedInterpreter(interpreter.clone()));
        }
        let rem_now = || t.3.saturating_duration_since(Instant::now());
        let budget_ms = rem_now()
            .as_millis()
            .clamp(1, MAX_SCRIPT_TIMEOUT_MS as u128) as u64;
        let mut child = Command::new(interpreter)
            .args(interp_args(interpreter, script_path, args))
            .arg(&t.1)
            .current_dir(&t.0.root_dir)
            .env_clear()
            .envs(sanitized_env(&t.0.id, &t.1))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| PluginError::Execution("no stdout".into()))?;
        let (out_tx, out_rx) = mpsc::sync_channel(1);
        if drainer.try_send(StdoutJob(stdout, out_tx)).is_err() {
            kill_child(&mut child);
            return Err(PluginError::Execution("drainer queue full".into()));
        }
        let timed_out = || PluginError::TimedOut {
            timeout_ms: budget_ms,
        };
        let exited_ok = loop {
            if self.is_stale(t.2) {
                kill_child(&mut child);
                return Ok(Vec::new());
            }
            if let Some(status) = child.try_wait()? {
                break status.success();
            }
            let rem = rem_now();
            if rem.is_zero() {
                kill_child(&mut child);
                return Err(timed_out());
            }
            thread::sleep(rem.min(Duration::from_millis(2)));
        };
        let wait = rem_now().max(Duration::from_millis(20));
        let bytes = out_rx.recv_timeout(wait).map_err(|_| timed_out())??;
        if !exited_ok || self.is_stale(t.2) {
            return Ok(Vec::new());
        }
        parse_alfred_json(&t.0.id, &bytes)
    }

    #[cfg(unix)]
    fn try_script_host(&self, t: &ExecTask, timeout: Duration) -> Option<Vec<SearchItem>> {
        let bin = self.script_host_binary.as_deref()?;
        let PluginKind::ScriptFilter {
            script_path,
            interpreter,
            args,
            ..
        } = &t.0.kind
        else {
            return None;
        };
        let mut guard = self.script_host_session.lock().ok()?;
        if guard.is_none() {
            *guard = connect_script_host(bin);
        }
        let s = guard.as_mut()?;
        s.2 = s.2.saturating_add(1);
        let ms = timeout.as_millis().clamp(1, MAX_SCRIPT_TIMEOUT_MS as u128) as u64;
        let req = serde_json::json!({ "QueryAlfredFilter": {
            "request_id": format!("bar-{}", s.2),
            "spec": {
                "program": interpreter, "args": interp_args(interpreter, script_path, args),
                "env": sanitized_env(&t.0.id, &t.1), "query": t.1, "timeout_ms": ms,
                "quarantined": false, "enabled": true, "explicitly_allowed": false
            }
        }});
        let io_t = Some(timeout.saturating_add(Duration::from_millis(50)));
        if s.1.set_read_timeout(io_t).is_err() || s.1.set_write_timeout(io_t).is_err() {
            *guard = None;
            return None;
        }
        let Ok(resp) = host_rpc(&mut s.1, &req) else {
            *guard = None;
            return Some(Vec::new());
        };
        let res = resp.get("Result")?;
        if res.pointer("/output/timed_out") == Some(&Value::Bool(true)) {
            return Some(Vec::new());
        }
        let bytes = serde_json::to_vec(res.get("alfred")?).ok()?;
        Some(parse_alfred_json(&t.0.id, &bytes).unwrap_or_default())
    }

    #[cfg(not(unix))]
    fn try_script_host(&self, _task: &ExecTask, _timeout: Duration) -> Option<Vec<SearchItem>> {
        let _ = (&self.script_host_binary, &self.script_host_session);
        None
    }
}

fn interp_args(interp: &str, script: &Path, extra: &[String]) -> Vec<String> {
    let mut args: Vec<String> = match interp {
        "pwsh" => vec!["-NoProfile".into(), "-File".into()],
        "cmd" => vec!["/C".into()],
        _ => Vec::new(),
    };
    args.push(script.to_string_lossy().into_owned());
    args.extend(extra.iter().cloned());
    args
}

fn kill_child(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn sanitized_env(plugin_id: &str, query_arg: &str) -> BTreeMap<String, String> {
    #[cfg(windows)]
    let path = std::env::var("SystemRoot")
        .map(|r| format!("{r}\\System32;{r}"))
        .unwrap_or_else(|_| "C:\\Windows\\System32".to_owned());
    #[cfg(not(windows))]
    let path = "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin".to_owned();
    BTreeMap::from([
        ("PATH".into(), path),
        ("SPARKFLOW_PLUGIN_ID".into(), plugin_id.to_owned()),
        ("SPARKFLOW_QUERY".into(), query_arg.to_owned()),
        ("LANG".into(), "C.UTF-8".into()),
        ("LC_ALL".into(), "C.UTF-8".into()),
    ])
}

fn read_bounded_stdout(stdout: std::process::ChildStdout) -> Result<Vec<u8>, PluginError> {
    let mut buf = Vec::new();
    stdout
        .take(MAX_STDOUT_BYTES as u64 + 1)
        .read_to_end(&mut buf)?;
    (buf.len() <= MAX_STDOUT_BYTES)
        .then_some(buf)
        .ok_or(PluginError::OutputTooLarge {
            limit: MAX_STDOUT_BYTES,
        })
}

#[cfg(unix)]
fn connect_script_host(bin: &Path) -> Option<HostSession> {
    use std::io::BufRead;
    use std::os::unix::net::UnixStream;
    let mut child = Command::new(bin)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut line = String::new();
    let stream = child.stdout.take().and_then(|out| {
        io::BufReader::new(out).read_line(&mut line).ok()?;
        let ep: Value = decode_bounded_json(line.as_bytes(), 8 * 1024).ok()?;
        let mut s = UnixStream::connect(ep.get("socket")?.as_str()?).ok()?;
        let hs = Some(Duration::from_secs(2));
        s.set_read_timeout(hs).ok()?;
        s.set_write_timeout(hs).ok()?;
        let req = serde_json::json!({ "Handshake": { "token": ep.get("token")?.as_str()? } });
        let ack = host_rpc(&mut s, &req).ok()?;
        (ack.pointer("/Handshake/accepted") == Some(&Value::Bool(true))).then_some(s)
    });
    if let Some(stream) = stream {
        return Some(HostSession(child, stream, 0));
    }
    kill_child(&mut child);
    None
}

#[cfg(unix)]
fn host_rpc(
    stream: &mut std::os::unix::net::UnixStream,
    req: &Value,
) -> Result<Value, PluginError> {
    let over = || PluginError::OutputTooLarge {
        limit: MAX_HOST_FRAME_BYTES,
    };
    let data = serde_json::to_vec(req).map_err(|e| PluginError::Execution(e.to_string()))?;
    if data.len() > MAX_HOST_FRAME_BYTES || data.len() > u32::MAX as usize {
        return Err(over());
    }
    stream.write_all(&(data.len() as u32).to_be_bytes())?;
    stream.write_all(&data)?;
    stream.flush()?;
    let mut len = [0_u8; 4];
    stream.read_exact(&mut len)?;
    let size = u32::from_be_bytes(len) as usize;
    if size > MAX_HOST_FRAME_BYTES {
        return Err(over());
    }
    let mut resp = vec![0_u8; size];
    stream.read_exact(&mut resp)?;
    decode_bounded_json(&resp, MAX_HOST_FRAME_BYTES)
        .map_err(|e| PluginError::Execution(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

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
        WarmPluginBridge::with_options(PluginRegistry::scan(dir), 4, None)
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
        let has_w = reg
            .plugins()
            .iter()
            .any(|p| matches!(p.kind, PluginKind::Wasm { .. }));
        assert!(has_w);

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

        let reg = PluginRegistry::scan(root);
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
        let over = parse_alfred_json("bad", &big);
        assert!(matches!(over, Err(PluginError::OutputTooLarge { .. })));
        let v2_raw =
            br#"{"items":[{"title":"V2","arg":["a","b"],"valid":false,"autocomplete":"v2-auto"}]}"#;
        let v2 = parse_alfred_json("demo", v2_raw).expect("v2");
        assert!(v2[0].content.contains("a b") && v2[0].content.contains("autocomplete:v2-auto"));
    }
}
