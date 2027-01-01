//! Warm-path execution engine for Script Filter, script-host, and isolated
//! `sparkflow-wasm-host` plugins (`#![forbid(unsafe_code)]`, `bar-hot-path-pure`).

use std::collections::BTreeMap;
#[cfg(unix)]
use std::collections::HashSet;
use std::io::Read;
#[cfg(unix)]
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[cfg(unix)]
use serde::Deserialize;
#[cfg(unix)]
use serde_json::Value;
#[cfg(unix)]
use sparkflow_core_protocol::{SessionToken, decode_bounded_json};
use sparkflow_core_search::SearchItem;

use super::{
    ALLOWED_INTERPRETERS, DEFAULT_SCRIPT_TIMEOUT_MS, InstalledPlugin, MAX_SCRIPT_TIMEOUT_MS,
    MAX_STDOUT_BYTES, PluginArg, PluginBatchCallback, PluginError, PluginItemMeta, PluginKind,
    PluginQueryBatch, PluginRegistry, PluginResultCallback, PluginRichItem, WORKER_QUEUE_CAPACITY,
    WORKER_THREADS, non_empty, parse_alfred_batch,
};
#[cfg(unix)]
use super::{MAX_MANIFEST_BYTES, read_bounded};

#[cfg(unix)]
const MAX_HOST_FRAME_BYTES: usize = 4 * 1024 * 1024;
#[cfg(unix)]
const MAX_WASM_MODULE_BYTES: usize = 2 * 1024 * 1024;
#[cfg(unix)]
const MAX_WASM_SESSIONS: usize = 4;
const MAX_CACHED_META: usize = 256;
#[cfg(unix)]
const MAX_WASM_QUERY_ITEMS: usize = 64;
#[cfg(unix)]
const WASM_HOST_SOCKET_ENV: &str = "SPARKFLOW_WASM_HOST_SOCKET";
#[cfg(unix)]
const WASM_HOST_TOKEN_ENV: &str = "SPARKFLOW_WASM_HOST_SESSION_TOKEN";
#[cfg(unix)]
static SOCKET_NONCE: AtomicU64 = AtomicU64::new(1);

pub(super) type OutTx = mpsc::SyncSender<Result<Vec<u8>, PluginError>>;
pub(super) struct StdoutJob(pub(super) std::process::ChildStdout, pub(super) OutTx);

pub(super) struct ExecTask(
    pub(super) InstalledPlugin,
    pub(super) String,
    pub(super) u64,
    pub(super) Instant,
    pub(super) mpsc::Sender<PluginQueryBatch>,
);

pub(super) enum AsyncSink {
    Items(PluginResultCallback),
    Batch(PluginBatchCallback),
}

pub(super) struct AsyncRequest(
    pub(super) String,
    pub(super) u64,
    pub(super) Duration,
    pub(super) AsyncSink,
);

#[cfg(unix)]
struct ScriptHostSession(Child, std::os::unix::net::UnixStream, u64);
#[cfg(unix)]
impl Drop for ScriptHostSession {
    fn drop(&mut self) {
        kill_child(&mut self.0);
    }
}
#[cfg(not(unix))]
struct ScriptHostSession;

#[cfg(unix)]
struct WasmHostSession {
    child: Child,
    stream: std::os::unix::net::UnixStream,
    socket_dir: PathBuf,
    registered: HashSet<String>,
    query_seq: u64,
}
#[cfg(unix)]
impl Drop for WasmHostSession {
    fn drop(&mut self) {
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
        kill_child(&mut self.child);
        let _ = std::fs::remove_dir_all(&self.socket_dir);
    }
}
#[cfg(not(unix))]
struct WasmHostSession;

#[derive(Clone)]
pub(super) struct BridgeCore {
    pub(super) registry: Arc<PluginRegistry>,
    pub(super) latest_sequence: Arc<AtomicU64>,
    pub(super) script_host_binary: Option<PathBuf>,
    script_host_session: Arc<Mutex<Option<ScriptHostSession>>>,
    wasm_host_sessions: Arc<Mutex<BTreeMap<PathBuf, WasmHostSession>>>,
    meta_cache: Arc<Mutex<BTreeMap<String, PluginItemMeta>>>,
}

pub(super) struct BridgeChannels {
    pub(super) core: BridgeCore,
    pub(super) async_tx: Option<mpsc::SyncSender<AsyncRequest>>,
    pub(super) exec_tx: Option<mpsc::SyncSender<ExecTask>>,
    pub(super) stdout_tx: Option<mpsc::SyncSender<StdoutJob>>,
    pub(super) stages: [Vec<JoinHandle<()>>; 3],
}

pub(super) fn build_bridge_channels(
    registry: PluginRegistry,
    worker_count: usize,
    script_host_binary: Option<PathBuf>,
) -> BridgeChannels {
    let n = worker_count.clamp(1, WORKER_THREADS);
    let (stdout_tx, stdout_rx) = mpsc::sync_channel::<StdoutJob>(WORKER_QUEUE_CAPACITY);
    let (exec_tx, exec_rx) = mpsc::sync_channel::<ExecTask>(WORKER_QUEUE_CAPACITY);
    let (async_tx, async_rx) = mpsc::sync_channel::<AsyncRequest>(WORKER_QUEUE_CAPACITY);
    let core = BridgeCore {
        registry: Arc::new(registry),
        latest_sequence: Arc::new(AtomicU64::new(0)),
        script_host_binary,
        script_host_session: Arc::new(Mutex::new(None)),
        wasm_host_sessions: Arc::new(Mutex::new(BTreeMap::new())),
        meta_cache: Arc::new(Mutex::new(BTreeMap::new())),
    };
    let drainers = spawn_pool("sf-out", n, stdout_rx, |StdoutJob(out, tx)| {
        let _ = tx.try_send(read_bounded_stdout(out));
    });
    let (wc, wo) = (core.clone(), stdout_tx.clone());
    let workers = spawn_pool("sf-wrk", n, exec_rx, move |task: ExecTask| {
        let batch = if wc.is_stale(task.2) || Instant::now() >= task.3 {
            PluginQueryBatch::default()
        } else {
            wc.execute_task(&task, &wo)
        };
        let _ = task.4.send(if wc.is_stale(task.2) {
            PluginQueryBatch::default()
        } else {
            batch
        });
    });
    let (cc, ce) = (core.clone(), exec_tx.clone());
    let coord = spawn_pool("sf-crd", 1, async_rx, move |r: AsyncRequest| {
        if !cc.is_stale(r.1) {
            let b = cc.run_bounded_batch(&r.0, r.1, r.2, &ce);
            if !cc.is_stale(r.1) {
                match r.3 {
                    AsyncSink::Items(cb) => cb(r.1, b.into_search_items()),
                    AsyncSink::Batch(cb) => cb(r.1, b),
                }
            }
        }
    });
    BridgeChannels {
        core,
        async_tx: Some(async_tx),
        exec_tx: Some(exec_tx),
        stdout_tx: Some(stdout_tx),
        stages: [coord, workers, drainers],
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

impl BridgeCore {
    pub(super) fn advance_sequence(&self, seq: u64) -> bool {
        seq >= self.latest_sequence.fetch_max(seq, Ordering::AcqRel)
    }
    pub(super) fn is_stale(&self, seq: u64) -> bool {
        self.latest_sequence.load(Ordering::Acquire) > seq
    }

    pub(super) fn shutdown_hosts(&self) {
        self.latest_sequence.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut g) = self.script_host_session.lock() {
            *g = None;
        }
        if let Ok(mut g) = self.wasm_host_sessions.lock() {
            g.clear();
        }
    }

    pub(super) fn item_meta(&self, item_id: &str) -> Option<PluginItemMeta> {
        self.meta_cache
            .lock()
            .ok()
            .and_then(|c| c.get(item_id).cloned())
    }

    fn cache_batch_metas(&self, batch: &PluginQueryBatch) {
        if let Ok(mut cache) = self.meta_cache.lock() {
            cache.clear();
            for item in batch.items.iter().take(MAX_CACHED_META) {
                cache.insert(item.meta.item_id.clone(), item.meta.clone());
            }
        }
    }

    pub(super) fn run_bounded_batch(
        &self,
        query: &str,
        sequence: u64,
        timeout: Duration,
        exec_tx: &mpsc::SyncSender<ExecTask>,
    ) -> PluginQueryBatch {
        let matched = self.registry.match_query(query);
        if matched.is_empty() || self.is_stale(sequence) {
            return PluginQueryBatch::default();
        }
        let deadline = Instant::now() + timeout.min(Duration::from_millis(MAX_SCRIPT_TIMEOUT_MS));
        let (reply_tx, reply_rx) = mpsc::channel();
        let (mut aggregate, mut pending) = (PluginQueryBatch::default(), 0usize);
        for (plugin, query_arg) in matched {
            if self.is_stale(sequence) {
                return PluginQueryBatch::default();
            }
            if matches!(plugin.kind, PluginKind::Workflow { .. }) {
                aggregate.items.push(workflow_rich_item(plugin));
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
                Ok(batch) => {
                    got += 1;
                    aggregate.merge_from(batch);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        if self.is_stale(sequence) {
            PluginQueryBatch::default()
        } else {
            self.cache_batch_metas(&aggregate);
            aggregate
        }
    }

    fn execute_task(
        &self,
        task: &ExecTask,
        drainer: &mpsc::SyncSender<StdoutJob>,
    ) -> PluginQueryBatch {
        let rem = task.3.saturating_duration_since(Instant::now());
        if rem.is_zero() || self.is_stale(task.2) {
            return PluginQueryBatch::default();
        }
        let mut batch = match &task.0.kind {
            PluginKind::ScriptFilter { .. } => self
                .try_script_host(task, rem)
                .unwrap_or_else(|| self.run_script_direct(task, drainer).unwrap_or_default()),
            PluginKind::Wasm { .. } => self.run_wasm_plugin(task),
            PluginKind::Workflow { .. } => PluginQueryBatch::default(),
        };
        for item in &mut batch.items {
            if item.meta.keyword.is_none() {
                item.meta.keyword = Some(task.0.keyword.clone());
            }
        }
        batch
    }

    fn run_script_direct(
        &self,
        task: &ExecTask,
        drainer: &mpsc::SyncSender<StdoutJob>,
    ) -> Result<PluginQueryBatch, PluginError> {
        let PluginKind::ScriptFilter {
            script_path,
            interpreter,
            args,
            ..
        } = &task.0.kind
        else {
            return Ok(PluginQueryBatch::default());
        };
        if !ALLOWED_INTERPRETERS.contains(&interpreter.as_str()) {
            return Err(PluginError::DisallowedInterpreter(interpreter.clone()));
        }
        let rem_now = || task.3.saturating_duration_since(Instant::now());
        let budget_ms = rem_now()
            .as_millis()
            .clamp(1, MAX_SCRIPT_TIMEOUT_MS as u128) as u64;
        let mut child = Command::new(interpreter)
            .args(interp_args(interpreter, script_path, args))
            .arg(&task.1)
            .current_dir(&task.0.root_dir)
            .env_clear()
            .envs(sanitized_env(&task.0.id, &task.1))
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
            if self.is_stale(task.2) {
                kill_child(&mut child);
                return Ok(PluginQueryBatch::default());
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
        let bytes = out_rx
            .recv_timeout(rem_now().max(Duration::from_millis(20)))
            .map_err(|_| timed_out())??;
        if !exited_ok || self.is_stale(task.2) {
            return Ok(PluginQueryBatch::default());
        }
        parse_alfred_batch(&task.0.id, &bytes)
    }

    #[cfg(unix)]
    fn try_script_host(&self, task: &ExecTask, timeout: Duration) -> Option<PluginQueryBatch> {
        let bin = self.script_host_binary.as_deref()?;
        let PluginKind::ScriptFilter {
            script_path,
            interpreter,
            args,
            ..
        } = &task.0.kind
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
                "env": sanitized_env(&task.0.id, &task.1), "query": task.1,
                "timeout_ms": ms, "quarantined": false, "enabled": true, "explicitly_allowed": false
            }
        }});
        let io_t = Some(timeout.saturating_add(Duration::from_millis(50)));
        if s.1.set_read_timeout(io_t).is_err() || s.1.set_write_timeout(io_t).is_err() {
            *guard = None;
            return None;
        }
        let Ok(resp) = host_rpc_bounded(&mut s.1, &req, 1024 * 1024) else {
            *guard = None;
            return Some(PluginQueryBatch::default());
        };
        let res = resp.get("Result")?;
        if res.pointer("/output/timed_out") == Some(&Value::Bool(true)) {
            return Some(PluginQueryBatch::default());
        }
        let bytes = serde_json::to_vec(res.get("alfred")?).ok()?;
        Some(parse_alfred_batch(&task.0.id, &bytes).unwrap_or_default())
    }

    #[cfg(not(unix))]
    fn try_script_host(&self, _task: &ExecTask, _timeout: Duration) -> Option<PluginQueryBatch> {
        let _ = (&self.script_host_binary, &self.script_host_session);
        None
    }

    #[cfg(unix)]
    fn run_wasm_plugin(&self, task: &ExecTask) -> PluginQueryBatch {
        let PluginKind::Wasm {
            wasm_path,
            manifest_path,
            host_binary,
        } = &task.0.kind
        else {
            return PluginQueryBatch::default();
        };
        let Some(bin) = host_binary.as_deref() else {
            return degraded_wasm_batch(
                &task.0,
                "missing_host_binary",
                "未找到隔离进程 sparkflow-wasm-host，已安全降级（不在主进程加载 WASM）",
            );
        };
        if !is_safe_regular_file(bin) {
            return degraded_wasm_batch(
                &task.0,
                "invalid_host_binary",
                "sparkflow-wasm-host 路径不可用或为符号链接，已安全降级",
            );
        }
        let Ok(mut sessions) = self.wasm_host_sessions.lock() else {
            return degraded_wasm_batch(&task.0, "session_lock", "WASM 宿主会话锁不可用");
        };
        let key = bin.to_path_buf();
        if !sessions.contains_key(&key) {
            if sessions.len() >= MAX_WASM_SESSIONS {
                sessions.clear();
            }
            match connect_wasm_host(bin, task.3) {
                Ok(s) => {
                    sessions.insert(key.clone(), s);
                }
                Err(e) => return handle_wasm_err(&mut sessions, &key, &task.0, "connect", e),
            }
        }
        let Some(session) = sessions.get_mut(&key) else {
            return PluginQueryBatch::default();
        };
        if self.is_stale(task.2) {
            return PluginQueryBatch::default();
        }
        if !session.registered.contains(&task.0.id) {
            if let Err(e) = register_wasm_plugin(session, &task.0, wasm_path, manifest_path, task.3)
            {
                return handle_wasm_err(&mut sessions, &key, &task.0, "register", e);
            }
            session.registered.insert(task.0.id.clone());
        }
        if self.is_stale(task.2) {
            return PluginQueryBatch::default();
        }
        match query_wasm_session(session, &task.0, &task.1, task.3) {
            Ok(batch) => batch,
            Err(e) => handle_wasm_err(&mut sessions, &key, &task.0, "query", e),
        }
    }

    #[cfg(not(unix))]
    fn run_wasm_plugin(&self, task: &ExecTask) -> PluginQueryBatch {
        let _ = &self.wasm_host_sessions;
        let (code, msg) = match &task.0.kind {
            PluginKind::Wasm {
                host_binary: None, ..
            } => (
                "missing_host_binary",
                "未找到隔离进程 sparkflow-wasm-host，已安全降级（不在主进程加载 WASM）",
            ),
            _ => (
                "wasm_host_unavailable",
                "当前平台暂未启用 UDS WASM 宿主通信，已安全降级",
            ),
        };
        degraded_wasm_batch(&task.0, code, msg)
    }
}

fn simple_rich_item(
    plugin: &InstalledPlugin,
    item_id: String,
    title: String,
    subtitle: Option<String>,
    arg: Option<PluginArg>,
    valid: bool,
    variables: BTreeMap<String, String>,
) -> PluginRichItem {
    let mut search_item = SearchItem::new(
        item_id.clone(),
        title.clone(),
        subtitle.clone().unwrap_or_default(),
    );
    search_item.source = format!("plugin:{}", plugin.id);
    search_item.last_used_unix_ms = 0;
    let meta = PluginItemMeta {
        plugin_id: plugin.id.clone(),
        item_id,
        keyword: Some(plugin.keyword.clone()),
        title,
        subtitle,
        arg,
        valid,
        variables,
        ..PluginItemMeta::default()
    };
    PluginRichItem { search_item, meta }
}

pub(super) fn workflow_rich_item(plugin: &InstalledPlugin) -> PluginRichItem {
    let content = match &plugin.kind {
        _ if !plugin.description.is_empty() => plugin.description.clone(),
        PluginKind::Workflow {
            command: Some(c), ..
        } => c.clone(),
        PluginKind::Workflow { node_count, .. } => format!("workflow ({node_count} nodes)"),
        _ => plugin.keyword.clone(),
    };
    simple_rich_item(
        plugin,
        format!("plugin:{}", plugin.id),
        plugin.name.clone(),
        non_empty(Some(&content)).map(str::to_owned),
        Some(PluginArg::Single(content)),
        true,
        BTreeMap::new(),
    )
}

fn degraded_wasm_batch(plugin: &InstalledPlugin, code: &str, detail: &str) -> PluginQueryBatch {
    let vars = BTreeMap::from([
        ("wasm_status".into(), "degraded".into()),
        ("wasm_reason".into(), code.into()),
    ]);
    let item = simple_rich_item(
        plugin,
        format!("plugin:{}:degraded", plugin.id),
        format!("{} (WASM 宿主降级)", plugin.name),
        Some(detail.to_owned()),
        None,
        false,
        vars,
    );
    PluginQueryBatch {
        items: vec![item],
        warnings: vec![format!("wasm degraded ({code}): {detail}")],
        ..PluginQueryBatch::default()
    }
}

fn interp_args(interp: &str, script: &Path, extra: &[String]) -> Vec<String> {
    let mut args: Vec<String> = match interp {
        "pwsh" => vec!["-NoProfile".into(), "-File".into()],
        "cmd" => vec!["/C".into()],
        _ => Vec::new(),
    };
    let raw = script.to_string_lossy();
    let script_arg = if cfg!(windows) {
        raw.strip_prefix(r"\\?\")
            .filter(|rest| !rest.starts_with(r"UNC\"))
            .unwrap_or(&raw)
            .to_owned()
    } else {
        raw.into_owned()
    };
    args.push(script_arg);
    args.extend(extra.iter().cloned());
    args
}

fn kill_child(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn sanitized_env(plugin_id: &str, query_arg: &str) -> BTreeMap<String, String> {
    #[cfg(windows)]
    {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
        BTreeMap::from([
            ("PATH".into(), format!(r"{root}\System32;{root}")),
            ("SystemRoot".into(), root.clone()),
            ("COMSPEC".into(), format!(r"{root}\System32\cmd.exe")),
            ("PATHEXT".into(), ".COM;.EXE;.BAT;.CMD".into()),
            ("SPARKFLOW_PLUGIN_ID".into(), plugin_id.to_owned()),
            ("SPARKFLOW_QUERY".into(), query_arg.to_owned()),
        ])
    }
    #[cfg(not(windows))]
    {
        let path = if cfg!(target_os = "macos") {
            "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
        } else {
            "/usr/bin:/bin:/usr/local/bin"
        };
        BTreeMap::from([
            ("PATH".into(), path.to_owned()),
            ("SPARKFLOW_PLUGIN_ID".into(), plugin_id.to_owned()),
            ("SPARKFLOW_QUERY".into(), query_arg.to_owned()),
            ("LANG".into(), "C.UTF-8".into()),
            ("LC_ALL".into(), "C.UTF-8".into()),
        ])
    }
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
enum WasmErr {
    TimedOut,
    Transport(String),
    Rejected(String),
}

#[cfg(unix)]
fn handle_wasm_err(
    sessions: &mut BTreeMap<PathBuf, WasmHostSession>,
    key: &Path,
    plugin: &InstalledPlugin,
    phase: &str,
    err: WasmErr,
) -> PluginQueryBatch {
    match err {
        WasmErr::TimedOut => {
            sessions.remove(key);
            PluginQueryBatch::default()
        }
        WasmErr::Transport(r) => {
            sessions.remove(key);
            degraded_wasm_batch(plugin, &format!("{phase}_transport_failed"), &r)
        }
        WasmErr::Rejected(r) => degraded_wasm_batch(plugin, &format!("{phase}_rejected"), &r),
    }
}

#[cfg(unix)]
fn is_safe_regular_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .ok()
        .is_some_and(|m| !m.file_type().is_symlink() && m.is_file())
}

#[cfg(unix)]
fn wasm_rpc_with_deadline(
    stream: &mut std::os::unix::net::UnixStream,
    req: &Value,
    deadline: Instant,
) -> Result<Value, WasmErr> {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(WasmErr::TimedOut);
    }
    let io_t = Some(rem);
    stream
        .set_read_timeout(io_t)
        .map_err(|e| WasmErr::Transport(e.to_string()))?;
    stream
        .set_write_timeout(io_t)
        .map_err(|e| WasmErr::Transport(e.to_string()))?;
    host_rpc_bounded(stream, req, MAX_HOST_FRAME_BYTES).map_err(|e| {
        if matches!(&e, PluginError::Io(io_e) if matches!(io_e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock))
        {
            WasmErr::TimedOut
        } else {
            WasmErr::Transport(e.to_string())
        }
    })
}

#[cfg(unix)]
fn connect_wasm_host(bin: &Path, deadline: Instant) -> Result<WasmHostSession, WasmErr> {
    use std::os::unix::net::UnixStream;

    let (token_hex, _) = SessionToken::generate().map_err(|e| WasmErr::Transport(e.to_string()))?;
    let token_bytes =
        decode_hex_32(&token_hex).ok_or_else(|| WasmErr::Transport("bad token hex".into()))?;
    let (socket_dir, socket_path) =
        create_private_socket_path().map_err(|e| WasmErr::Transport(e.to_string()))?;
    let mut child = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env(WASM_HOST_SOCKET_ENV, &socket_path)
        .env(WASM_HOST_TOKEN_ENV, &token_hex)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| {
            let _ = std::fs::remove_dir_all(&socket_dir);
            WasmErr::Transport(e.to_string())
        })?;
    let cleanup = |c: &mut Child| {
        kill_child(c);
        let _ = std::fs::remove_dir_all(&socket_dir);
    };
    let mut stream = loop {
        if let Ok(s) = UnixStream::connect(&socket_path) {
            break s;
        }
        if let Ok(Some(st)) = child.try_wait() {
            cleanup(&mut child);
            return Err(WasmErr::Transport(format!("exited early ({st})")));
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            cleanup(&mut child);
            return Err(WasmErr::TimedOut);
        }
        thread::sleep(rem.min(Duration::from_millis(3)));
    };
    let hello =
        serde_json::json!({ "Hello": { "token": token_bytes, "session_id": Vec::<u8>::new() } });
    match wasm_rpc_with_deadline(&mut stream, &hello, deadline) {
        Ok(r) if r.get("Accepted").is_some() => Ok(WasmHostSession {
            child,
            stream,
            socket_dir,
            registered: HashSet::new(),
            query_seq: 0,
        }),
        Ok(r) => {
            cleanup(&mut child);
            let msg = r.pointer("/Rejected/reason").and_then(Value::as_str);
            Err(WasmErr::Rejected(msg.unwrap_or("rejected").to_owned()))
        }
        Err(err) => {
            cleanup(&mut child);
            Err(err)
        }
    }
}

#[cfg(unix)]
fn register_wasm_plugin(
    session: &mut WasmHostSession,
    plugin: &InstalledPlugin,
    wasm_path: &Path,
    manifest_path: &Path,
    deadline: Instant,
) -> Result<(), WasmErr> {
    let wasm = read_bounded_abs(wasm_path, MAX_WASM_MODULE_BYTES)
        .map_err(|e| WasmErr::Rejected(e.to_string()))?;
    let manifest = build_wasm_register_manifest(plugin, manifest_path)
        .map_err(|e| WasmErr::Rejected(e.to_string()))?;
    let req = serde_json::json!({ "Register": { "plugin_id": plugin.id, "wasm": wasm, "manifest": manifest } });
    let reply = wasm_rpc_with_deadline(&mut session.stream, &req, deadline)?;
    if reply.as_str() == Some("Registered") {
        return Ok(());
    }
    let msg = reply.pointer("/Error/message").and_then(Value::as_str);
    Err(WasmErr::Rejected(
        msg.unwrap_or("register failed").to_owned(),
    ))
}

#[cfg(unix)]
fn query_wasm_session(
    session: &mut WasmHostSession,
    plugin: &InstalledPlugin,
    query_arg: &str,
    deadline: Instant,
) -> Result<PluginQueryBatch, WasmErr> {
    session.query_seq = session.query_seq.saturating_add(1);
    let req = serde_json::json!({ "Query": {
        "plugin_id": plugin.id,
        "request": { "sequence": session.query_seq, "text": query_arg, "limit": 16 }
    }});
    let reply = wasm_rpc_with_deadline(&mut session.stream, &req, deadline)?;
    if let Some(msg) = reply.pointer("/Error/message").and_then(Value::as_str) {
        return Err(WasmErr::Rejected(msg.to_owned()));
    }
    let Some(q) = reply.get("Query") else {
        return Err(WasmErr::Rejected("unexpected query reply".into()));
    };
    if q.get("stale").and_then(Value::as_bool) == Some(true) {
        return Ok(PluginQueryBatch::default());
    }
    let raw: Vec<WasmQueryItemWire> = q
        .get("items")
        .cloned()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    let items = raw
        .into_iter()
        .take(MAX_WASM_QUERY_ITEMS)
        .enumerate()
        .map(|(i, w)| {
            let rid = non_empty(Some(&w.id)).unwrap_or("");
            let id = if rid.starts_with("plugin:") {
                rid.to_owned()
            } else if rid.is_empty() {
                format!("plugin:{}:{i}", plugin.id)
            } else {
                format!("plugin:{}:{rid}", plugin.id)
            };
            let title = non_empty(Some(&w.title)).unwrap_or(&plugin.name).to_owned();
            let sub = non_empty(Some(&w.subtitle))
                .map(str::to_owned)
                .or_else(|| Some(format!("score={:.1}", w.score)));
            let vars = BTreeMap::from([("wasm_score".into(), format!("{:.2}", w.score))]);
            simple_rich_item(
                plugin,
                id,
                title.clone(),
                sub,
                Some(PluginArg::Single(title)),
                true,
                vars,
            )
        })
        .collect();
    Ok(PluginQueryBatch {
        items,
        ..PluginQueryBatch::default()
    })
}

#[cfg(unix)]
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct WasmQueryItemWire {
    id: String,
    title: String,
    subtitle: String,
    score: f32,
}

#[cfg(unix)]
fn build_wasm_register_manifest(
    plugin: &InstalledPlugin,
    manifest_path: &Path,
) -> Result<Value, PluginError> {
    let name = manifest_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("manifest.json");
    let bytes = read_bounded(&plugin.root_dir, name, MAX_MANIFEST_BYTES)?;
    let v: Value = decode_bounded_json(&bytes, MAX_MANIFEST_BYTES)
        .map_err(|e| PluginError::InvalidManifest(e.to_string()))?;
    let q = v.get("quota");
    let cu64 = |k: &str, m: u64| {
        q.and_then(|o| o.get(k))
            .and_then(Value::as_u64)
            .filter(|x| *x > 0)
            .unwrap_or(m)
            .min(m)
    };
    let cu32 = |k: &str, m: u32| cu64(k, u64::from(m)) as u32;
    let caps: Vec<Value> = v
        .get("capabilities")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .take(128)
                .filter_map(|c| {
                    Some(serde_json::json!({
                        "name": c.get("name")?.as_str()?,
                        "parameters": c.get("parameters").cloned().unwrap_or_else(|| serde_json::json!([])),
                        "sensitive": c.get("sensitive").and_then(Value::as_bool).unwrap_or(false),
                    }))
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(serde_json::json!({
        "id": plugin.id,
        "version": non_empty(v.get("version").and_then(Value::as_str)).unwrap_or("0.1.0"),
        "signer": non_empty(v.get("signer").and_then(Value::as_str)).unwrap_or("local-plugin"),
        "capabilities": caps,
        "quota": {
            "max_memory_bytes": cu64("max_memory_bytes", 64 * 1024 * 1024),
            "max_fuel": cu64("max_fuel", 50_000_000),
            "max_output_bytes": cu64("max_output_bytes", 256 * 1024),
            "max_duration_ms": cu32("max_duration_ms", 120),
            "max_concurrent_requests": cu32("max_concurrent_requests", 32),
        }
    }))
}

#[cfg(unix)]
fn read_bounded_abs(path: &Path, max: usize) -> Result<Vec<u8>, PluginError> {
    let m = std::fs::symlink_metadata(path)?;
    if m.file_type().is_symlink() || !m.is_file() {
        return Err(PluginError::UnsafePath(path.display().to_string()));
    }
    if m.len() > max as u64 {
        return Err(PluginError::OutputTooLarge { limit: max });
    }
    let mut buf = Vec::with_capacity(m.len() as usize);
    std::fs::File::open(path)?
        .take(max as u64 + 1)
        .read_to_end(&mut buf)?;
    (buf.len() <= max)
        .then_some(buf)
        .ok_or(PluginError::OutputTooLarge { limit: max })
}

#[cfg(unix)]
fn create_private_socket_path() -> io::Result<(PathBuf, PathBuf)> {
    use std::os::unix::fs::PermissionsExt;
    let base =
        std::fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| PathBuf::from("/tmp"));
    let tag = format!(
        "sfwh-{}-{}",
        std::process::id(),
        SOCKET_NONCE.fetch_add(1, Ordering::Relaxed)
    );
    let cand = base.join(&tag);
    let dir = if cand.join("h.sock").as_os_str().len() < 96 {
        cand
    } else {
        std::fs::canonicalize("/tmp")
            .unwrap_or_else(|_| PathBuf::from("/tmp"))
            .join(&tag)
    };
    std::fs::create_dir_all(&dir)?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    Ok((dir.clone(), dir.join("h.sock")))
}

#[cfg(unix)]
fn decode_hex_32(hex: &str) -> Option<Vec<u8>> {
    let b = (hex.len() == 64).then_some(hex.as_bytes())?;
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    (0..32)
        .map(|i| Some((nib(b[i * 2])? << 4) | nib(b[i * 2 + 1])?))
        .collect()
}

#[cfg(unix)]
fn connect_script_host(bin: &Path) -> Option<ScriptHostSession> {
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
        let mut s = std::os::unix::net::UnixStream::connect(ep.get("socket")?.as_str()?).ok()?;
        let hs = Some(Duration::from_secs(2));
        s.set_read_timeout(hs).ok()?;
        s.set_write_timeout(hs).ok()?;
        let req = serde_json::json!({ "Handshake": { "token": ep.get("token")?.as_str()? } });
        let ack = host_rpc_bounded(&mut s, &req, 1024 * 1024).ok()?;
        (ack.pointer("/Handshake/accepted") == Some(&Value::Bool(true))).then_some(s)
    });
    if let Some(stream) = stream {
        return Some(ScriptHostSession(child, stream, 0));
    }
    kill_child(&mut child);
    None
}

#[cfg(unix)]
pub(super) fn host_rpc_bounded(
    stream: &mut std::os::unix::net::UnixStream,
    req: &Value,
    max: usize,
) -> Result<Value, PluginError> {
    let over = || PluginError::OutputTooLarge { limit: max };
    let data = serde_json::to_vec(req).map_err(|e| PluginError::Execution(e.to_string()))?;
    if data.len() > max || data.len() > u32::MAX as usize {
        return Err(over());
    }
    stream.write_all(&(data.len() as u32).to_be_bytes())?;
    stream.write_all(&data)?;
    stream.flush()?;
    let mut len = [0_u8; 4];
    stream.read_exact(&mut len)?;
    let size = u32::from_be_bytes(len) as usize;
    if size > max {
        return Err(over());
    }
    let mut resp = vec![0_u8; size];
    stream.read_exact(&mut resp)?;
    decode_bounded_json(&resp, max).map_err(|e| PluginError::Execution(e.to_string()))
}

pub(super) fn default_async_timeout() -> Duration {
    Duration::from_millis(DEFAULT_SCRIPT_TIMEOUT_MS)
}

#[cfg(test)]
mod tests {
    use super::super::{PluginRegistry, WarmPluginBridge};
    use super::*;
    use std::fs;

    // Minimal valid WASM module: `(module (memory (export "memory") 1) (func (export "query") (result i32) i32.const 42))`.
    const TINY_QUERY_WASM: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f,
        0x03, 0x02, 0x01, 0x00, 0x05, 0x03, 0x01, 0x00, 0x01, 0x07, 0x12, 0x02, 0x06, b'm', b'e',
        b'm', b'o', b'r', b'y', 0x02, 0x00, 0x05, b'q', b'u', b'e', b'r', b'y', 0x00, 0x00, 0x0a,
        0x06, 0x01, 0x04, 0x00, 0x41, 0x2a, 0x0b,
    ];

    fn put(dir: &Path, name: &str, body: impl AsRef<[u8]>) {
        fs::create_dir_all(dir).expect("mkdir");
        fs::write(dir.join(name), body).expect("write");
    }

    #[test]
    fn wasm_plugin_returns_structured_degraded_item_when_host_binary_missing() {
        let tmp = tempfile::tempdir().expect("tmp");
        let wd = tmp.path().join("wasm-calc");
        put(&wd, "plugin.wasm", TINY_QUERY_WASM);
        put(
            &wd,
            "manifest.json",
            r#"{"id":"wasm.calc","name":"Wasm Calc","keyword":"wc","wasm":"plugin.wasm"}"#,
        );
        let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
        let bridge = WarmPluginBridge::with_options(reg, 2, None);
        let batch = bridge.query_batch_sync_bounded("wc 6*7", 1, Duration::from_millis(120));
        let item = &batch.items[0];
        assert!(batch.items.len() == 1 && item.search_item.id == "plugin:wasm.calc:degraded");
        assert!(
            !item.meta.valid
                && item.meta.variables.get("wasm_status").map(String::as_str) == Some("degraded")
        );
        assert_eq!(
            item.meta.variables.get("wasm_reason").map(String::as_str),
            Some("missing_host_binary")
        );
    }

    #[cfg(unix)]
    #[test]
    fn wasm_plugin_executes_over_authenticated_uds_host_and_enforces_hard_timeout() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().expect("tmp");
        let wd = tmp.path().join("wasm-demo");
        put(&wd, "plugin.wasm", TINY_QUERY_WASM);
        put(
            &wd,
            "manifest.json",
            r#"{"id":"wasm.demo","name":"Wasm Demo","keyword":"wd","wasm":"plugin.wasm","version":"1.0.0","signer":"local-test"}"#,
        );
        let host_bin = tmp.path().join("sparkflow-wasm-host");
        let exe = std::env::current_exe().expect("test exe");
        let wrapper = format!(
            "#!/bin/sh\nSPARKFLOW_WASM_HOST_PROBE=1 exec \"{}\" --exact plugins::plugin_exec::tests::wasm_host_protocol_child_probe --nocapture\n",
            exe.display()
        );
        fs::write(&host_bin, wrapper).expect("write host wrapper");
        fs::set_permissions(&host_bin, fs::Permissions::from_mode(0o755)).expect("chmod");

        let bridge = WarmPluginBridge::with_options(
            PluginRegistry::scan_with_wasm_host(tmp.path(), Some(&host_bin)),
            2,
            None,
        );
        let mut batch = bridge.query_batch_sync_bounded("wd answer", 1, Duration::from_millis(500));
        if batch.items.is_empty() {
            batch = bridge.query_batch_sync_bounded("wd answer", 2, Duration::from_millis(500));
        }
        assert_eq!(batch.items.len(), 1, "warnings: {:?}", batch.warnings);
        assert_eq!(batch.items[0].search_item.id, "plugin:wasm.demo:demo:query");
        assert_eq!(batch.items[0].search_item.title, "WASM answer");
        assert!(
            batch.items[0].meta.valid && bridge.item_meta("plugin:wasm.demo:demo:query").is_some()
        );

        let t0 = Instant::now();
        let batch2 = bridge.query_batch_sync_bounded("wd fast", 3, Duration::from_millis(120));
        assert!(t0.elapsed() < Duration::from_millis(120) && batch2.items.len() == 1);
        assert_eq!(batch2.items[0].search_item.title, "WASM fast");

        let t_hang = Instant::now();
        let hung = bridge.query_batch_sync_bounded("wd hang", 4, Duration::from_millis(120));
        assert!(t_hang.elapsed() < Duration::from_millis(350) && hung.items.is_empty());

        // Also exercise the real Seatbelt-sandboxed `sparkflow-wasm-host` binary if built.
        if let Some(real_bin) = std::env::current_exe().ok().and_then(|p| {
            p.ancestors().skip(1).find_map(|d| {
                let c = d.join("sparkflow-wasm-host");
                is_safe_regular_file(&c).then_some(c)
            })
        }) {
            let real_dir = tempfile::tempdir().expect("tmp");
            let rw = real_dir.path().join("real-wasm");
            put(&rw, "plugin.wasm", TINY_QUERY_WASM);
            put(
                &rw,
                "manifest.json",
                r#"{"id":"wasm.real","name":"Real Wasm","keyword":"rw","wasm":"plugin.wasm","version":"1.0.0","signer":"local-test"}"#,
            );
            let rb = WarmPluginBridge::with_options(
                PluginRegistry::scan_with_wasm_host(real_dir.path(), Some(&real_bin)),
                2,
                None,
            );
            let mut res = rb.query_batch_sync_bounded("rw ping", 1, Duration::from_millis(500));
            if res.items.is_empty() {
                res = rb.query_batch_sync_bounded("rw ping", 2, Duration::from_millis(500));
            }
            assert_eq!(res.items.len(), 1, "warnings: {:?}", res.warnings);
            assert_eq!(res.items[0].search_item.title, "ping");
            assert_eq!(
                res.items[0]
                    .meta
                    .variables
                    .get("wasm_score")
                    .map(String::as_str),
                Some("42.00")
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn wasm_host_protocol_child_probe() {
        use std::os::unix::net::UnixListener;

        if std::env::var_os("SPARKFLOW_WASM_HOST_PROBE").is_none() {
            return;
        }
        let socket = std::env::var(WASM_HOST_SOCKET_ENV).expect("socket");
        let tok_hex = std::env::var(WASM_HOST_TOKEN_ENV).expect("token");
        assert!(tok_hex.len() == 64 && std::env::args().all(|a| !a.contains(&tok_hex)));
        let validator = SessionToken::from_hex(&tok_hex).expect("hex");
        let read_msg = |s: &mut std::os::unix::net::UnixStream| -> io::Result<Value> {
            let mut l = [0_u8; 4];
            s.read_exact(&mut l)?;
            let mut b = vec![0_u8; u32::from_be_bytes(l) as usize];
            s.read_exact(&mut b)?;
            serde_json::from_slice(&b).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
        };
        let send = |s: &mut std::os::unix::net::UnixStream, v: &Value| {
            let d = serde_json::to_vec(v).expect("json");
            s.write_all(&(d.len() as u32).to_be_bytes()).expect("len");
            s.write_all(&d).expect("body");
            s.flush().expect("flush");
        };
        let (mut s, _) = UnixListener::bind(&socket)
            .expect("bind")
            .accept()
            .expect("acc");
        let hello = read_msg(&mut s).expect("hello");
        let cand: Vec<u8> =
            serde_json::from_value(hello.pointer("/Hello/token").cloned().expect("t")).expect("v");
        validator.consume(&cand).expect("consume");
        send(
            &mut s,
            &serde_json::json!({ "Accepted": { "session_id": vec![7_u8; 32] } }),
        );
        let mut regd = HashSet::new();
        while let Ok(req) = read_msg(&mut s) {
            if let Some(reg) = req.get("Register") {
                let id = reg.get("plugin_id").and_then(Value::as_str).expect("id");
                let w: Vec<u8> =
                    serde_json::from_value(reg.get("wasm").cloned().expect("w")).expect("b");
                assert!(
                    w.starts_with(b"\0asm")
                        && reg.pointer("/manifest/id").and_then(Value::as_str) == Some(id)
                );
                regd.insert(id.to_owned());
                send(&mut s, &Value::String("Registered".into()));
            } else if let Some(q) = req.get("Query") {
                assert!(regd.contains(q.get("plugin_id").and_then(Value::as_str).expect("id")));
                let text = q
                    .pointer("/request/text")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if text == "hang" {
                    thread::sleep(Duration::from_secs(2));
                    break;
                }
                let seq = q
                    .pointer("/request/sequence")
                    .and_then(Value::as_u64)
                    .unwrap_or(1);
                send(
                    &mut s,
                    &serde_json::json!({ "Query": { "sequence": seq, "stale": false,
                    "items": [{ "id": "demo:query", "title": format!("WASM {text}"),
                        "subtitle": "Isolated WASM host result", "score": 42.0, "effect": "pure" }]}}),
                );
            }
        }
    }
}
