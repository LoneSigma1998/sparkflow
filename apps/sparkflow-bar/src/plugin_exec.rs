//! Warm-path plugin execution coordinator, bounded worker pool, per-plugin host session
//! pools, active-child tracking for non-blocking shutdown, framed RPC helper, and
//! strict fail-closed `workflow.toml` schema (`#![forbid(unsafe_code)]`).

#[path = "plugin_script_exec.rs"]
mod plugin_script_exec;
#[path = "plugin_wasm_exec.rs"]
mod plugin_wasm_exec;

use std::collections::BTreeMap;
#[cfg(unix)]
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
#[cfg(any(unix, test))]
use serde_json::Value;
#[cfg(test)]
use serde_json::json;
use sparkflow_core_protocol::decode_bounded_json;
use sparkflow_core_search::SearchItem;

pub(crate) use plugin_script_exec::invoke_script_plugin;
#[cfg(unix)]
use plugin_script_exec::read_bounded_line;
use plugin_script_exec::{
    ScriptHostSession, kill_pid_tree, kill_process_tree, read_bounded_stdout, run_script_direct,
    try_script_host,
};
pub(crate) use plugin_wasm_exec::invoke_wasm_plugin;
use plugin_wasm_exec::{WasmHostSession, run_wasm_plugin};

use super::plugin_integrity::ResolvedWasmQuota;
#[cfg(test)]
use super::plugin_integrity::build_wasm_wire_manifest_and_hash;
use super::{
    DEFAULT_SCRIPT_TIMEOUT_MS, InstalledPlugin, MAX_MANIFEST_BYTES, MAX_SCRIPT_TIMEOUT_MS,
    PluginArg, PluginBatchCallback, PluginError, PluginItemMeta, PluginKind, PluginQueryBatch,
    PluginRegistry, PluginResultCallback, PluginRichItem, WORKER_QUEUE_CAPACITY, WORKER_THREADS,
    WorkflowScript, non_empty, read_bounded, validate_script_spec,
};

const MAX_CACHED_META: usize = 256;
const MAX_SESSION_SLOTS: usize = 64;
pub(super) const MAX_ACTIVE_CHILDREN: usize = 128;

type ScriptSessionSlot = Arc<Mutex<Option<ScriptHostSession>>>;
type WasmSessionSlot = Arc<Mutex<Option<WasmHostSession>>>;

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct WorkflowToml {
    pub schema_version: Option<u32>,
    pub id: String,
    pub name: String,
    pub keyword: Option<String>,
    pub description: String,
    pub command: Option<String>,
    pub script: Option<String>,
    pub interpreter: Option<String>,
    pub args: Vec<String>,
    pub timeout_ms: Option<u64>,
    pub signer: Option<String>,
    #[serde(alias = "dependencies_lock_hash")]
    pub dependency_lock_hash: Option<String>,
    pub entrypoints: Vec<String>,
    pub policy_version: Option<String>,
    pub metadata: Option<WfMeta>,
    pub triggers: Vec<WfTrigger>,
    pub capabilities: Vec<WfCap>,
    pub resources: Vec<WfRes>,
    pub nodes: Vec<WfNode>,
    pub edges: Vec<WfEdge>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct WfMeta {
    pub author: Option<String>,
    pub tags: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct WfTrigger {
    pub kind: String,
    pub value: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum WfCap {
    Name(String),
    Obj(WfCapObj),
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct WfCapObj {
    pub name: String,
    pub parameters: BTreeMap<String, String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct WfRes {
    pub kind: String,
    pub resource: String,
    pub operation: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct WfNodeCfg {
    pub interpreter: Option<String>,
    pub script: Option<String>,
    pub args: Vec<String>,
    pub timeout_ms: Option<u64>,
    pub command: Option<String>,
    pub module: Option<String>,
    pub manifest: Option<String>,
    pub export: Option<String>,
    pub max_duration_ms: Option<u64>,
    pub path: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct WfNode {
    pub id: String,
    #[serde(rename = "type")]
    pub node_type: String,
    pub label: Option<String>,
    pub effect: Option<String>,
    pub config: Option<WfNodeCfg>,
    pub capabilities: Vec<WfCap>,
    pub resources: Vec<WfRes>,
    pub parameters: BTreeMap<String, toml::Value>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct WfEdge {
    pub from: String,
    pub to: String,
    pub label: Option<String>,
    pub condition: Option<String>,
}

pub(super) fn parse_workflow_toml_with_bytes(
    dir: &Path,
) -> Result<(WorkflowToml, Vec<u8>), PluginError> {
    let inv = |s: &str| PluginError::InvalidManifest(s.into());
    let bytes = read_bounded(dir, "workflow.toml", MAX_MANIFEST_BYTES)?;
    let text = std::str::from_utf8(&bytes).map_err(|e| inv(&e.to_string()))?;
    let wf: WorkflowToml = toml::from_str(text).map_err(|e| inv(&e.to_string()))?;
    if wf.schema_version.is_some_and(|v| v != 1) {
        return Err(inv("unsupported workflow schema_version"));
    }
    let ok = |c: &WfCap| match c {
        WfCap::Name(n) => !n.trim().is_empty() && !n.contains('\0'),
        WfCap::Obj(o) => {
            !o.name.trim().is_empty() && !o.name.contains('\0') && o.parameters.len() <= 64
        }
    };
    let nodes_ok = wf.nodes.iter().all(|n| n.capabilities.iter().all(ok));
    if !wf.capabilities.iter().all(ok) || !nodes_ok {
        return Err(inv("invalid workflow capability"));
    }
    Ok((wf, bytes))
}

pub(super) fn workflow_keyword(wf: &WorkflowToml) -> String {
    if let Some(kw) = non_empty(wf.keyword.as_deref()) {
        return kw.to_owned();
    }
    wf.triggers
        .iter()
        .find(|t| t.kind.eq_ignore_ascii_case("keyword"))
        .and_then(|t| non_empty(t.value.as_deref()))
        .unwrap_or(&wf.id)
        .to_owned()
}

pub(super) fn extract_workflow_script(
    dir: &Path,
    wf: &WorkflowToml,
) -> Result<Option<WorkflowScript>, PluginError> {
    if let (Some(sc), Some(ip)) = (
        non_empty(wf.script.as_deref()),
        non_empty(wf.interpreter.as_deref()),
    ) {
        return validate_script_spec(dir, ip, sc, wf.args.clone(), wf.timeout_ms).map(Some);
    }
    for node in &wf.nodes {
        if let Some(c) = &node.config
            && (node.node_type.eq_ignore_ascii_case("script")
                || (c.script.is_some() && c.interpreter.is_some()))
            && let (Some(sc), Some(ip)) = (
                non_empty(c.script.as_deref()),
                non_empty(c.interpreter.as_deref()),
            )
        {
            return validate_script_spec(
                dir,
                ip,
                sc,
                c.args.clone(),
                c.timeout_ms.or(c.max_duration_ms).or(wf.timeout_ms),
            )
            .map(Some);
        }
    }
    Ok(None)
}

pub(super) fn manifest_indicates_wasm(bytes: &[u8]) -> bool {
    decode_bounded_json::<serde_json::Value>(bytes, MAX_MANIFEST_BYTES)
        .map(|v| {
            v.as_object().is_some_and(|o| {
                o.contains_key("wasm") || o.contains_key("entry") || o.contains_key("quota")
            })
        })
        .unwrap_or(true)
}

#[derive(Clone, Default)]
pub(super) struct ActiveChildRegistry {
    next_token: Arc<AtomicU64>,
    pids: Arc<Mutex<BTreeMap<u64, Option<u32>>>>,
}

impl ActiveChildRegistry {
    /// Reserves a slot BEFORE spawning an OS child process, failing closed at
    /// `MAX_ACTIVE_CHILDREN` without ever silently evicting a live PID.
    pub(super) fn try_reserve(&self) -> Result<ChildSlotReservation, PluginError> {
        let token = self.next_token.fetch_add(1, Ordering::Relaxed);
        let mut map = self
            .pids
            .lock()
            .map_err(|_| PluginError::Execution("active child registry lock poisoned".into()))?;
        if map.len() >= MAX_ACTIVE_CHILDREN {
            return Err(PluginError::Execution(
                "active child process registry capacity reached".into(),
            ));
        }
        map.insert(token, None);
        Ok(ChildSlotReservation {
            token,
            bound: false,
            registry: self.clone(),
        })
    }

    /// Registers a live child PID, failing closed at `MAX_ACTIVE_CHILDREN` without
    /// evicting any existing tracked PID.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn register(&self, pid: u32) -> Result<ChildPidGuard, PluginError> {
        if pid == 0 {
            return Err(PluginError::Execution("invalid child process id".into()));
        }
        let reservation = self.try_reserve()?;
        reservation.bind(pid)
    }

    pub(super) fn active_pids(&self) -> Vec<u32> {
        self.pids
            .lock()
            .map(|m| m.values().filter_map(|p| *p).collect())
            .unwrap_or_default()
    }

    pub(super) fn kill_all(&self) {
        for pid in self.active_pids() {
            kill_pid_tree(pid);
        }
    }
}

pub(super) struct ChildSlotReservation {
    token: u64,
    bound: bool,
    registry: ActiveChildRegistry,
}

impl ChildSlotReservation {
    pub(super) fn bind(mut self, pid: u32) -> Result<ChildPidGuard, PluginError> {
        if pid == 0 {
            return Err(PluginError::Execution("invalid child process id".into()));
        }
        let mut map =
            self.registry.pids.lock().map_err(|_| {
                PluginError::Execution("active child registry lock poisoned".into())
            })?;
        map.insert(self.token, Some(pid));
        self.bound = true;
        Ok(ChildPidGuard {
            token: self.token,
            registry: self.registry.clone(),
        })
    }
}

impl Drop for ChildSlotReservation {
    fn drop(&mut self) {
        if !self.bound
            && let Ok(mut map) = self.registry.pids.lock()
        {
            map.remove(&self.token);
        }
    }
}

pub(super) struct ChildPidGuard {
    token: u64,
    registry: ActiveChildRegistry,
}

impl Drop for ChildPidGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.registry.pids.lock() {
            map.remove(&self.token);
        }
    }
}

pub(super) type OutTx = mpsc::SyncSender<Result<Vec<u8>, PluginError>>;
pub(super) enum StdoutJob {
    All(std::process::ChildStdout, OutTx),
    #[cfg(unix)]
    Line(
        std::process::ChildStdout,
        mpsc::SyncSender<io::Result<String>>,
    ),
}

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

#[derive(Clone)]
pub(super) struct BridgeCore {
    pub(super) registry: Arc<PluginRegistry>,
    pub(super) latest_sequence: Arc<AtomicU64>,
    pub(super) shutting_down: Arc<AtomicBool>,
    pub(super) script_host_binary: Option<PathBuf>,
    script_host_sessions: Arc<Mutex<BTreeMap<String, ScriptSessionSlot>>>,
    wasm_host_sessions: Arc<Mutex<BTreeMap<(PathBuf, String), WasmSessionSlot>>>,
    pub(super) active_children: ActiveChildRegistry,
    pub(super) live_drainers: Arc<AtomicUsize>,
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
        shutting_down: Arc::new(AtomicBool::new(false)),
        script_host_binary,
        script_host_sessions: Arc::new(Mutex::new(BTreeMap::new())),
        wasm_host_sessions: Arc::new(Mutex::new(BTreeMap::new())),
        active_children: ActiveChildRegistry::default(),
        live_drainers: Arc::new(AtomicUsize::new(0)),
        meta_cache: Arc::new(Mutex::new(BTreeMap::new())),
    };
    let dc = core.clone();
    let drainers = spawn_pool(
        "sf-out",
        n,
        stdout_rx,
        Some(Arc::clone(&core.live_drainers)),
        move |job| {
            if dc.is_shutting_down() {
                return;
            }
            match job {
                StdoutJob::All(out, tx) => {
                    let _ = tx.try_send(read_bounded_stdout(out));
                }
                #[cfg(unix)]
                StdoutJob::Line(out, tx) => {
                    let _ = tx.try_send(read_bounded_line(out));
                }
            }
        },
    );
    let (wc, wo) = (core.clone(), stdout_tx.clone());
    let workers = spawn_pool("sf-wrk", n, exec_rx, None, move |t: ExecTask| {
        let stale = wc.is_shutting_down() || wc.is_stale(t.2) || Instant::now() >= t.3;
        let b = if stale {
            Default::default()
        } else {
            wc.execute_task(&t, &wo)
        };
        let _ = t.4.send(if wc.is_stale(t.2) || wc.is_shutting_down() {
            Default::default()
        } else {
            b
        });
    });
    let (cc, ce) = (core.clone(), exec_tx.clone());
    let coord = spawn_pool("sf-crd", 1, async_rx, None, move |r: AsyncRequest| {
        if cc.is_stale(r.1) || cc.is_shutting_down() {
            return;
        }
        let b = cc.run_bounded_batch(&r.0, r.1, r.2, &ce);
        if !cc.is_stale(r.1) && !cc.is_shutting_down() {
            match r.3 {
                AsyncSink::Items(cb) => cb(r.1, b.into_search_items()),
                AsyncSink::Batch(cb) => cb(r.1, b),
            }
        }
    });
    let (a, e, o) = (Some(async_tx), Some(exec_tx), Some(stdout_tx));
    BridgeChannels {
        core,
        async_tx: a,
        exec_tx: e,
        stdout_tx: o,
        stages: [coord, workers, drainers],
    }
}

struct LiveThreadGuard(Arc<AtomicUsize>);

impl Drop for LiveThreadGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn spawn_pool<T: Send + 'static, F: Fn(T) + Send + Sync + 'static>(
    prefix: &str,
    count: usize,
    rx: mpsc::Receiver<T>,
    live_count: Option<Arc<AtomicUsize>>,
    handler: F,
) -> Vec<JoinHandle<()>> {
    let (rx, h) = (Arc::new(Mutex::new(rx)), Arc::new(handler));
    (0..count)
        .filter_map(|i| {
            let (rx, h) = (Arc::clone(&rx), Arc::clone(&h));
            let guard_counter = live_count.clone();
            if let Some(counter) = &guard_counter {
                counter.fetch_add(1, Ordering::AcqRel);
            }
            match thread::Builder::new()
                .name(format!("{prefix}-{i}"))
                .spawn(move || {
                    let _guard = guard_counter.map(LiveThreadGuard);
                    while let Some(job) = rx.lock().ok().and_then(|g| g.recv().ok()) {
                        h(job);
                    }
                }) {
                Ok(handle) => Some(handle),
                Err(_) => {
                    if let Some(counter) = &live_count {
                        counter.fetch_sub(1, Ordering::AcqRel);
                    }
                    None
                }
            }
        })
        .collect()
}

pub(super) fn join_bounded(handles: &mut Vec<JoinHandle<()>>, budget: Duration) {
    let deadline = Instant::now() + budget;
    for handle in handles.drain(..) {
        while !handle.is_finished() {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            thread::sleep(rem.min(Duration::from_millis(2)));
        }
        if handle.is_finished() {
            let _ = handle.join();
        }
    }
}

pub(super) fn try_lock_until<'a, T>(
    mutex: &'a Mutex<T>,
    deadline: Instant,
    is_cancelled: impl Fn() -> bool,
) -> Option<MutexGuard<'a, T>> {
    loop {
        if is_cancelled() {
            return None;
        }
        match mutex.try_lock() {
            Ok(guard) => return Some(guard),
            Err(TryLockError::Poisoned(_)) => return None,
            Err(TryLockError::WouldBlock) => {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return None;
                }
                thread::sleep(rem.min(Duration::from_millis(2)));
            }
        }
    }
}

fn get_or_insert_slot<K, S>(
    map_lock: &Mutex<BTreeMap<K, Arc<Mutex<Option<S>>>>>,
    key: K,
) -> Option<Arc<Mutex<Option<S>>>>
where
    K: Ord + Clone,
{
    let mut map = map_lock.lock().ok()?;
    if let Some(slot) = map.get(&key) {
        return Some(Arc::clone(slot));
    }
    let evicted = if map.len() >= MAX_SESSION_SLOTS {
        // Evict strictly one idle (uncontested) slot; if all slots are busy, fail closed.
        let evict_key = map
            .iter()
            .find_map(|(k, v)| v.try_lock().ok().map(|_| k.clone()))?;
        map.remove(&evict_key)
    } else {
        None
    };
    let slot = Arc::new(Mutex::new(None));
    map.insert(key, Arc::clone(&slot));
    drop(map);
    drop(evicted);
    Some(slot)
}

fn take_session_slots<K, S>(
    map_lock: &Mutex<BTreeMap<K, Arc<Mutex<Option<S>>>>>,
    deadline: Instant,
) -> Vec<Arc<Mutex<Option<S>>>> {
    let Some(mut map) = try_lock_until(map_lock, deadline, || false) else {
        return Vec::new();
    };
    let slots = map.values().cloned().collect();
    map.clear();
    slots
}

fn clear_idle_slots<S>(slots: Vec<Arc<Mutex<Option<S>>>>) -> Vec<Arc<Mutex<Option<S>>>> {
    let mut busy = Vec::new();
    for slot in slots {
        let is_busy = match slot.try_lock() {
            Ok(mut guard) => {
                *guard = None;
                false
            }
            Err(TryLockError::WouldBlock) => true,
            Err(TryLockError::Poisoned(_)) => false,
        };
        if is_busy {
            busy.push(slot);
        }
    }
    busy
}

fn clear_busy_slots_until<S>(slots: Vec<Arc<Mutex<Option<S>>>>, deadline: Instant) {
    for slot in slots {
        if let Some(mut guard) = try_lock_until(&slot, deadline, || false) {
            *guard = None;
        }
    }
}

impl BridgeCore {
    pub(super) fn advance_sequence(&self, seq: u64) -> bool {
        !self.is_shutting_down() && seq >= self.latest_sequence.fetch_max(seq, Ordering::AcqRel)
    }

    pub(super) fn is_stale(&self, seq: u64) -> bool {
        self.latest_sequence.load(Ordering::Acquire) > seq
    }

    pub(super) fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::Acquire)
    }

    pub(super) fn reserve_child_slot(&self) -> Result<ChildSlotReservation, PluginError> {
        if self.is_shutting_down() {
            return Err(PluginError::Execution("plugin bridge shutting down".into()));
        }
        self.active_children.try_reserve()
    }

    pub(super) fn bind_child_slot(
        &self,
        reservation: ChildSlotReservation,
        child: &mut Child,
    ) -> Result<ChildPidGuard, PluginError> {
        let pid = child.id();
        let guard = match reservation.bind(pid) {
            Ok(g) => g,
            Err(err) => {
                kill_process_tree(child);
                return Err(err);
            }
        };
        if self.is_shutting_down() {
            kill_process_tree(child);
            return Err(PluginError::Execution("plugin bridge shutting down".into()));
        }
        Ok(guard)
    }

    pub(super) fn kill_active_children(&self) {
        self.active_children.kill_all();
    }

    #[cfg(unix)]
    fn script_session_slot(&self, plugin_id: &str) -> Option<ScriptSessionSlot> {
        if self.is_shutting_down() {
            return None;
        }
        get_or_insert_slot(&self.script_host_sessions, plugin_id.to_owned())
    }

    fn wasm_session_slot(&self, bin: &Path, plugin_id: &str) -> Option<WasmSessionSlot> {
        if self.is_shutting_down() {
            return None;
        }
        get_or_insert_slot(
            &self.wasm_host_sessions,
            (bin.to_path_buf(), plugin_id.to_owned()),
        )
    }

    /// Non-blocking shutdown trigger: marks shutdown and bumps sequence so in-flight
    /// and queued queries bail out immediately without prematurely dropping busy slots.
    pub(super) fn begin_shutdown(&self) {
        self.shutting_down.store(true, Ordering::Release);
        self.latest_sequence.fetch_add(1, Ordering::AcqRel);
    }

    /// Bounded host cleanup: marks shutdown, kills active child process trees, snapshots
    /// session slots via `try_lock_until`, and drops sessions within `budget` without
    /// ever blocking unboundedly on a locked slot mutex.
    pub(super) fn shutdown_hosts_bounded(&self, budget: Duration) {
        self.shutting_down.store(true, Ordering::Release);
        self.latest_sequence.fetch_add(1, Ordering::AcqRel);
        self.kill_active_children();
        let deadline = Instant::now() + budget;
        let busy_script =
            clear_idle_slots(take_session_slots(&self.script_host_sessions, deadline));
        let busy_wasm = clear_idle_slots(take_session_slots(&self.wasm_host_sessions, deadline));
        clear_busy_slots_until(busy_script, deadline);
        clear_busy_slots_until(busy_wasm, deadline);
    }

    pub(super) fn item_meta(&self, id: &str) -> Option<PluginItemMeta> {
        self.meta_cache.lock().ok().and_then(|c| c.get(id).cloned())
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
        seq: u64,
        timeout: Duration,
        exec_tx: &mpsc::SyncSender<ExecTask>,
    ) -> PluginQueryBatch {
        let matched = self.registry.match_query(query);
        if matched.is_empty() || self.is_stale(seq) || self.is_shutting_down() {
            return PluginQueryBatch::default();
        }
        let cap = Duration::from_millis(MAX_SCRIPT_TIMEOUT_MS);
        let deadline = Instant::now() + timeout.min(cap);
        let (tx, rx) = mpsc::channel();
        let (mut agg, mut pending) = (PluginQueryBatch::default(), 0usize);
        for (p, arg) in matched {
            if self.is_stale(seq) || self.is_shutting_down() {
                return PluginQueryBatch::default();
            }
            if matches!(p.kind, PluginKind::Workflow { script: None, .. }) {
                agg.items.push(workflow_rich_item(p));
                continue;
            }
            let pt = match &p.kind {
                PluginKind::ScriptFilter { timeout, .. } => (*timeout).min(cap),
                PluginKind::Workflow {
                    script: Some(s), ..
                } => s.timeout.min(cap),
                _ => cap,
            };
            let pd = (Instant::now() + pt).min(deadline);
            pending += usize::from(
                exec_tx
                    .try_send(ExecTask(p.clone(), arg, seq, pd, tx.clone()))
                    .is_ok(),
            );
        }
        drop(tx);
        let mut got = 0usize;
        while got < pending && !self.is_stale(seq) && !self.is_shutting_down() {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            match rx.recv_timeout(rem.min(Duration::from_millis(5))) {
                Ok(b) => {
                    got += 1;
                    agg.merge_from(b);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        if self.is_stale(seq) || self.is_shutting_down() {
            return PluginQueryBatch::default();
        }
        self.cache_batch_metas(&agg);
        agg
    }

    fn execute_task(
        &self,
        task: &ExecTask,
        drainer: &mpsc::SyncSender<StdoutJob>,
    ) -> PluginQueryBatch {
        let rem = task.3.saturating_duration_since(Instant::now());
        if rem.is_zero() || self.is_stale(task.2) || self.is_shutting_down() {
            return PluginQueryBatch::default();
        }
        let mut b = match &task.0.kind {
            PluginKind::ScriptFilter { .. }
            | PluginKind::Workflow {
                script: Some(_), ..
            } => try_script_host(self, task, rem, drainer)
                .unwrap_or_else(|| run_script_direct(self, task, drainer).unwrap_or_default()),
            PluginKind::Wasm { .. } => run_wasm_plugin(self, task),
            PluginKind::Workflow { script: None, .. } => PluginQueryBatch::default(),
        };
        for item in &mut b.items {
            item.meta
                .keyword
                .get_or_insert_with(|| task.0.keyword.clone());
        }
        b
    }
}

pub(super) fn simple_rich_item(
    p: &InstalledPlugin,
    item_id: String,
    title: String,
    subtitle: Option<String>,
    arg: Option<PluginArg>,
    valid: bool,
    variables: BTreeMap<String, String>,
) -> PluginRichItem {
    let sub = subtitle.clone().unwrap_or_default();
    let mut search_item = SearchItem::new(item_id.clone(), title.clone(), sub);
    search_item.source = format!("plugin:{}", p.id);
    search_item.last_used_unix_ms = 0;
    let kw = Some(p.keyword.clone());
    let meta = PluginItemMeta {
        plugin_id: p.id.clone(),
        item_id,
        keyword: kw,
        title,
        subtitle,
        arg,
        valid,
        variables,
        ..Default::default()
    };
    PluginRichItem { search_item, meta }
}

pub(super) fn workflow_rich_item(p: &InstalledPlugin) -> PluginRichItem {
    let text = match &p.kind {
        _ if !p.description.is_empty() => p.description.clone(),
        PluginKind::Workflow {
            command: Some(c), ..
        } => c.clone(),
        PluginKind::Workflow { node_count, .. } => format!("workflow ({node_count} nodes)"),
        _ => p.keyword.clone(),
    };
    let (id, sub, arg) = (
        format!("plugin:{}", p.id),
        non_empty(Some(&text)).map(str::to_owned),
        Some(PluginArg::Single(text)),
    );
    simple_rich_item(p, id, p.name.clone(), sub, arg, true, BTreeMap::new())
}

#[cfg(unix)]
pub(super) fn host_rpc_bounded<S: Read + Write>(
    stream: &mut S,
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct WasmCapabilityRaw {
    pub name: String,
    pub parameters: Vec<(String, String)>,
    pub sensitive: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct WasmQuotaRaw {
    #[serde(alias = "max-memory-bytes")]
    pub max_memory_bytes: Option<u64>,
    #[serde(alias = "max-fuel")]
    pub max_fuel: Option<u64>,
    #[serde(alias = "max-output-bytes")]
    pub max_output_bytes: Option<u64>,
    #[serde(alias = "max-duration-ms")]
    pub max_duration_ms: Option<u32>,
    #[serde(alias = "max-concurrent-requests")]
    pub max_concurrent_requests: Option<u32>,
}

impl WasmQuotaRaw {
    pub(crate) fn to_resolved(self) -> Result<ResolvedWasmQuota, PluginError> {
        let q = |raw: Option<u64>, max: u64| match raw {
            Some(0) => Err(PluginError::InvalidManifest("quota must be > 0".into())),
            Some(v) => Ok(v.min(max)),
            None => Ok(max),
        };
        let dur = q(self.max_duration_ms.map(u64::from), MAX_SCRIPT_TIMEOUT_MS)? as u32;
        let conc = q(self.max_concurrent_requests.map(u64::from), 32)? as u32;
        let (mem, fuel, out) = (
            q(self.max_memory_bytes, 64 * 1024 * 1024)?,
            q(self.max_fuel, 50_000_000)?,
            q(self.max_output_bytes, 256 * 1024)?,
        );
        Ok(ResolvedWasmQuota {
            max_memory_bytes: mem,
            max_fuel: fuel,
            max_output_bytes: out,
            max_duration_ms: dur,
            max_concurrent_requests: conc,
        })
    }

    #[cfg(test)]
    pub(crate) fn to_wire(self) -> Result<Value, PluginError> {
        let resolved = self.to_resolved()?;
        Ok(json!({
            "max_memory_bytes": resolved.max_memory_bytes,
            "max_fuel": resolved.max_fuel,
            "max_output_bytes": resolved.max_output_bytes,
            "max_duration_ms": resolved.max_duration_ms,
            "max_concurrent_requests": resolved.max_concurrent_requests,
        }))
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct WasmManifestRaw {
    pub id: String,
    pub name: Option<String>,
    pub keyword: Option<String>,
    pub description: String,
    pub version: Option<String>,
    pub signer: Option<String>,
    pub wasm: Option<String>,
    pub entry: Option<String>,
    pub capabilities: Vec<WasmCapabilityRaw>,
    pub quota: Option<WasmQuotaRaw>,
}

/// Strictly parses a WASM `manifest.json` (fail-closed on unknown fields or zero quotas).
pub(crate) fn parse_wasm_manifest(bytes: &[u8]) -> Result<WasmManifestRaw, PluginError> {
    let m: WasmManifestRaw = decode_bounded_json(bytes, MAX_MANIFEST_BYTES)
        .map_err(|e| PluginError::InvalidManifest(e.to_string()))?;
    if m.id.trim().is_empty() {
        return Err(PluginError::InvalidManifest("missing manifest id".into()));
    }
    if let Some(q) = m.quota {
        q.to_resolved()?;
    }
    Ok(m)
}

pub(super) fn load_wasm_manifest_raw(
    p: &InstalledPlugin,
    mp: &Path,
) -> Result<WasmManifestRaw, PluginError> {
    if let Some(ref frozen) = p.trust.integrity.wasm_package {
        return parse_wasm_manifest(&frozen.manifest_bytes);
    }
    let name = mp
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("manifest.json");
    parse_wasm_manifest(&read_bounded(&p.root_dir, name, MAX_MANIFEST_BYTES)?)
}

#[cfg(test)]
pub(crate) fn build_wasm_register_manifest(
    p: &InstalledPlugin,
    mp: &Path,
) -> Result<Value, PluginError> {
    if let Some(ref frozen) = p.trust.integrity.wasm_package {
        let (wire, _, _) = build_wasm_wire_manifest_and_hash(
            &p.id,
            &p.trust.signer,
            &frozen.manifest_bytes,
            &frozen.wasm_bytes,
        )?;
        return Ok(wire);
    }
    let m = load_wasm_manifest_raw(p, mp)?;
    let quota = m.quota.unwrap_or_default().to_wire()?;
    let caps: Vec<WasmCapabilityRaw> = m.capabilities.into_iter().take(128).collect();
    let ver = non_empty(m.version.as_deref()).unwrap_or("0.1.0");
    let sig = non_empty(Some(&p.trust.signer)).unwrap_or("sparkflow.local.wasm");
    Ok(json!({ "id": p.id, "version": ver, "signer": sig, "capabilities": caps, "quota": quota }))
}

pub(super) fn default_async_timeout() -> Duration {
    Duration::from_millis(DEFAULT_SCRIPT_TIMEOUT_MS.min(MAX_SCRIPT_TIMEOUT_MS))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_child_registry_fails_closed_at_capacity_without_evicting_existing_pids() {
        let reg = ActiveChildRegistry::default();
        let mut guards = Vec::with_capacity(MAX_ACTIVE_CHILDREN);
        for i in 1..=(MAX_ACTIVE_CHILDREN as u32) {
            let guard = reg
                .register(10_000 + i)
                .expect("registration within capacity must succeed");
            guards.push(guard);
        }
        assert_eq!(reg.active_pids().len(), MAX_ACTIVE_CHILDREN);

        // 129th registration MUST fail closed and MUST NOT evict any existing PID!
        let err = match reg.register(99_999) {
            Ok(_) => panic!("129th registration must fail closed"),
            Err(err) => err,
        };
        assert!(
            err.to_string().contains("capacity reached"),
            "unexpected error: {err}"
        );
        let tracked = reg.active_pids();
        assert_eq!(tracked.len(), MAX_ACTIVE_CHILDREN);
        assert!(tracked.contains(&10_001), "oldest PID must not be evicted");
        assert!(
            tracked.contains(&(10_000 + MAX_ACTIVE_CHILDREN as u32)),
            "newest valid PID must remain tracked"
        );
        assert!(!tracked.contains(&99_999));

        // Dropping one guard releases exactly one slot, permitting a new registration.
        drop(guards.remove(0));
        assert_eq!(reg.active_pids().len(), MAX_ACTIVE_CHILDREN - 1);
        let extra = reg
            .register(88_888)
            .expect("slot released after guard drop");
        assert_eq!(reg.active_pids().len(), MAX_ACTIVE_CHILDREN);
        assert!(reg.active_pids().contains(&88_888));

        // Dropping all guards clears 100% of active PIDs.
        drop(extra);
        drop(guards);
        assert!(reg.active_pids().is_empty());
    }

    #[test]
    fn session_slot_pool_fails_closed_when_all_slots_are_busy_without_evicting_locked_slot() {
        let map_lock: Mutex<BTreeMap<String, Arc<Mutex<Option<u32>>>>> =
            Mutex::new(BTreeMap::new());
        let slots: Vec<_> = (0..MAX_SESSION_SLOTS)
            .map(|i| get_or_insert_slot(&map_lock, format!("slot-{i:02}")).expect("insert"))
            .collect();
        let mut guards: Vec<_> = slots.iter().map(|s| s.lock().unwrap()).collect();
        for (i, g) in guards.iter_mut().enumerate() {
            **g = Some(i as u32);
        }
        assert!(get_or_insert_slot(&map_lock, "overflow".to_owned()).is_none());
        {
            let map = map_lock.lock().unwrap();
            assert_eq!(map.len(), MAX_SESSION_SLOTS);
            assert!(!map.contains_key("overflow"));
            for (i, orig) in slots.iter().enumerate() {
                assert!(Arc::ptr_eq(orig, map.get(&format!("slot-{i:02}")).unwrap()));
            }
        }
        drop(guards.remove(0));
        let new_slot = get_or_insert_slot(&map_lock, "overflow".to_owned()).expect("evict idle");
        assert!(new_slot.try_lock().is_ok());
        let map = map_lock.lock().unwrap();
        assert_eq!(map.len(), MAX_SESSION_SLOTS);
        assert!(!map.contains_key("slot-00") && map.contains_key("overflow"));
        for (i, orig) in slots.iter().enumerate().skip(1) {
            assert!(Arc::ptr_eq(orig, map.get(&format!("slot-{i:02}")).unwrap()));
        }
        drop(map);
        drop(guards);
    }

    #[test]
    fn shutdown_hosts_bounded_never_blocks_on_locked_slot() {
        let core = BridgeCore {
            registry: Arc::new(PluginRegistry::default()),
            latest_sequence: Arc::new(AtomicU64::new(0)),
            shutting_down: Arc::new(AtomicBool::new(false)),
            script_host_binary: None,
            script_host_sessions: Arc::new(Mutex::new(BTreeMap::new())),
            wasm_host_sessions: Arc::new(Mutex::new(BTreeMap::new())),
            active_children: ActiveChildRegistry::default(),
            live_drainers: Arc::new(AtomicUsize::new(0)),
            meta_cache: Arc::new(Mutex::new(BTreeMap::new())),
        };
        let locked = get_or_insert_slot(&core.script_host_sessions, "busy.script".into()).unwrap();
        let _idle = get_or_insert_slot(
            &core.wasm_host_sessions,
            (PathBuf::from("wasm-host"), "idle.wasm".into()),
        )
        .unwrap();
        let ((acq_tx, acq_rx), (rel_tx, rel_rx)) = (mpsc::channel(), mpsc::channel());
        let holder_slot = Arc::clone(&locked);
        let holder = thread::spawn(move || {
            let _g = holder_slot.lock().unwrap();
            acq_tx.send(()).unwrap();
            let _ = rel_rx.recv();
        });
        acq_rx.recv().unwrap();

        let start = Instant::now();
        core.shutdown_hosts_bounded(Duration::from_millis(40));
        let elapsed = start.elapsed();

        let _ = rel_tx.send(());
        holder.join().unwrap();
        assert!(elapsed < Duration::from_millis(120), "blocked: {elapsed:?}");
        assert!(core.is_shutting_down());
        assert!(core.script_host_sessions.lock().unwrap().is_empty());
        assert!(core.wasm_host_sessions.lock().unwrap().is_empty());
    }

    #[test]
    fn drop_kills_children_and_joins_all_drainers_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("hang.plugin");
        std::fs::create_dir_all(&dir).unwrap();
        let (interp, file, code) = if cfg!(windows) {
            ("cmd", "hang.cmd", "@echo off\r\n:l\r\ngoto l\r\n")
        } else {
            (
                "/bin/sh",
                "hang.sh",
                "#!/bin/sh\nsleep 30 &\nwhile true; do sleep 1; done\n",
            )
        };
        std::fs::write(dir.join(file), code).unwrap();
        std::fs::write(
            dir.join("plugin.json"),
            format!(
                r#"{{"id":"hang.plugin","name":"Hang","keyword":"hg","script":"{file}","interpreter":"{interp}","timeout_ms":120}}"#
            ),
        )
        .unwrap();

        let bridge = super::super::WarmPluginBridge::with_options(
            PluginRegistry::scan_with_wasm_host(tmp.path(), None),
            4,
            None,
        );
        let live_drainers = Arc::clone(&bridge.core.live_drainers);
        let active_children = bridge.core.active_children.clone();
        assert_eq!(live_drainers.load(Ordering::Acquire), 4);

        bridge.query_async("hg go", 1, Arc::new(|_, _| {}));
        let wait_start = Instant::now();
        while active_children.active_pids().is_empty()
            && wait_start.elapsed() < Duration::from_millis(500)
        {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(!active_children.active_pids().is_empty(), "child must run");

        let t0 = Instant::now();
        drop(bridge);
        let budget = Duration::from_millis(if cfg!(windows) { 2000 } else { 800 });
        assert!(t0.elapsed() < budget, "Drop blocked: {:?}", t0.elapsed());
        assert_eq!(live_drainers.load(Ordering::Acquire), 0, "stuck drainers");
        assert!(active_children.active_pids().is_empty(), "leaked children");
    }
}
