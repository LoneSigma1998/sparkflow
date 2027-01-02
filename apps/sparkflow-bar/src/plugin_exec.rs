//! Warm-path plugin execution coordinator, bounded worker pool, per-plugin host session
//! pools, active-child tracking for non-blocking shutdown, framed RPC helper, and
//! strict fail-closed `workflow.toml` schema (`#![forbid(unsafe_code)]`).

#[path = "plugin_script_exec.rs"]
mod plugin_script_exec;
#[path = "plugin_wasm_exec.rs"]
mod plugin_wasm_exec;

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sparkflow_core_protocol::decode_bounded_json;
use sparkflow_core_search::SearchItem;

pub(crate) use plugin_script_exec::invoke_script_plugin;
use plugin_script_exec::{
    SCRIPT_HOST_UNAVAILABLE_MSG, ScriptHostOutcome, ScriptHostSession, kill_pid_tree,
    kill_process_tree, kill_reaped_child_group, read_bounded_line, read_bounded_stdout,
    run_script_direct, try_script_host,
};
pub(crate) use plugin_wasm_exec::invoke_wasm_plugin;
use plugin_wasm_exec::{WasmHostSession, run_wasm_plugin};

use super::plugin_integrity::ResolvedWasmQuota;
#[cfg(test)]
use super::plugin_integrity::build_wasm_wire_manifest_and_hash;
use super::plugin_invoke::{is_pure_query_eligible, requires_core_grant};
use super::plugin_ipc_io::{DeadlineStream, FrameRpcError, rpc_json_with_deadline};
use super::plugin_reaper::{self, CleanupSlotReservation};
use super::{
    DEFAULT_SCRIPT_TIMEOUT_MS, InstalledPlugin, MAX_MANIFEST_BYTES, MAX_SCRIPT_TIMEOUT_MS,
    PluginArg, PluginBatchCallback, PluginError, PluginItemMeta, PluginKind, PluginQueryBatch,
    PluginRegistry, PluginResultCallback, PluginRichItem, WORKER_QUEUE_CAPACITY, WORKER_THREADS,
    WorkflowScript, non_empty, read_bounded, validate_script_spec,
};

const MAX_CACHED_META: usize = 256;
const MAX_SESSION_SLOTS: usize = 64;
pub(super) const MAX_ACTIVE_CHILDREN: usize = 128;

type SessionSlot<S> = Arc<Mutex<Option<S>>>;
type SessionMap<K, S> = Mutex<BTreeMap<K, SessionSlot<S>>>;
type ScriptSessionSlot = SessionSlot<ScriptHostSession>;
type WasmSessionSlot = SessionSlot<WasmHostSession>;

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
    let wf: WorkflowToml = std::str::from_utf8(&bytes)
        .map_err(|e| inv(&e.to_string()))
        .and_then(|s| toml::from_str(s).map_err(|e| inv(&e.to_string())))?;
    if wf.schema_version.is_some_and(|v| v != 1) {
        return Err(inv("unsupported workflow schema_version"));
    }
    let ok = |c: &WfCap| match c {
        WfCap::Name(n) => !n.trim().is_empty() && !n.contains('\0'),
        WfCap::Obj(o) => {
            !o.name.trim().is_empty() && !o.name.contains('\0') && o.parameters.len() <= 64
        }
    };
    if !wf.capabilities.iter().all(ok) || !wf.nodes.iter().all(|n| n.capabilities.iter().all(ok)) {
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
        let Some(c) = &node.config else { continue };
        let is_sc = node.node_type.eq_ignore_ascii_case("script")
            || (c.script.is_some() && c.interpreter.is_some());
        if let (true, Some(sc), Some(ip)) = (
            is_sc,
            non_empty(c.script.as_deref()),
            non_empty(c.interpreter.as_deref()),
        ) {
            let ms = c.timeout_ms.or(c.max_duration_ms).or(wf.timeout_ms);
            return validate_script_spec(dir, ip, sc, c.args.clone(), ms).map(Some);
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

pub(super) struct PidKillState {
    pid: u32,
    reaped: AtomicBool,
    /// Serializes `kill_all_async` against `Child` handle drop so Windows cannot
    /// recycle a PID while `taskkill` is mid-flight (`CARBON-R7-P1-8`).
    retired: Mutex<bool>,
}

struct ActiveChildEntry {
    state: Option<Arc<PidKillState>>,
}

#[derive(Clone, Default)]
pub(super) struct ActiveChildRegistry {
    next_token: Arc<AtomicU64>,
    pids: Arc<Mutex<BTreeMap<u64, ActiveChildEntry>>>,
}

impl ActiveChildRegistry {
    fn lock_pids(&self) -> Result<MutexGuard<'_, BTreeMap<u64, ActiveChildEntry>>, PluginError> {
        self.pids
            .lock()
            .map_err(|_| PluginError::Execution("active child registry lock poisoned".into()))
    }
    pub(super) fn try_reserve(
        &self,
        cleanup_slot: Option<CleanupSlotReservation>,
    ) -> Result<ChildSlotReservation, PluginError> {
        let token = self.next_token.fetch_add(1, Ordering::Relaxed);
        let mut map = self.lock_pids()?;
        if map.len() >= MAX_ACTIVE_CHILDREN {
            return Err(PluginError::Execution(
                "active child process registry capacity reached".into(),
            ));
        }
        map.insert(token, ActiveChildEntry { state: None });
        Ok(ChildSlotReservation {
            token,
            bound: false,
            cleanup_slot,
            registry: self.clone(),
        })
    }
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn register(&self, pid: u32) -> Result<ChildPidGuard, PluginError> {
        self.try_reserve(None)?.bind(pid)
    }
    pub(super) fn active_pids(&self) -> Vec<u32> {
        self.pids
            .lock()
            .map(|m| {
                m.values()
                    .filter_map(|e| e.state.as_ref().map(|s| s.pid))
                    .collect()
            })
            .unwrap_or_default()
    }
    pub(super) fn kill_all_async(&self) {
        let entries: Vec<Arc<PidKillState>> = self
            .pids
            .lock()
            .map(|m| m.values().filter_map(|e| e.state.clone()).collect())
            .unwrap_or_default();
        if entries.is_empty() {
            return;
        }
        plugin_reaper::submit_cleanup(move || {
            for st in entries {
                let Ok(retired) = st.retired.lock() else {
                    continue;
                };
                if *retired {
                    continue;
                }
                if st.reaped.load(Ordering::Acquire) {
                    kill_reaped_child_group(st.pid);
                } else {
                    kill_pid_tree(st.pid);
                }
                drop(retired);
            }
        });
    }
}

pub(super) struct ChildSlotReservation {
    token: u64,
    bound: bool,
    cleanup_slot: Option<CleanupSlotReservation>,
    registry: ActiveChildRegistry,
}
impl ChildSlotReservation {
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(super) fn take_cleanup_slot(&mut self) -> Option<CleanupSlotReservation> {
        self.cleanup_slot.take()
    }
    pub(super) fn bind(mut self, pid: u32) -> Result<ChildPidGuard, PluginError> {
        if pid == 0 {
            return Err(PluginError::Execution("invalid child process id".into()));
        }
        let state = Arc::new(PidKillState {
            pid,
            reaped: AtomicBool::new(false),
            retired: Mutex::new(false),
        });
        self.registry.lock_pids()?.insert(
            self.token,
            ActiveChildEntry {
                state: Some(Arc::clone(&state)),
            },
        );
        self.bound = true;
        let cleanup_slot = self.cleanup_slot.take();
        Ok(ChildPidGuard {
            token: self.token,
            state,
            retired_done: false,
            cleanup_slot,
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
    state: Arc<PidKillState>,
    retired_done: bool,
    cleanup_slot: Option<CleanupSlotReservation>,
    registry: ActiveChildRegistry,
}
impl ChildPidGuard {
    pub(super) fn mark_reaped(&self) {
        self.state.reaped.store(true, Ordering::Release);
    }
    pub(super) fn take_cleanup_slot(&mut self) -> Option<CleanupSlotReservation> {
        self.cleanup_slot.take()
    }
    /// Non-blocking retirement that keeps `resource` (e.g. `Child` holding a Win32
    /// `HANDLE`) alive until any concurrent `kill_all_async` finishes for this PID.
    pub(super) fn retire_with<R: Send + 'static>(mut self, resource: R) {
        self.retired_done = true;
        if let Ok(mut map) = self.registry.pids.lock() {
            map.remove(&self.token);
        }
        match self.state.retired.try_lock() {
            Ok(mut retired) => {
                *retired = true;
                drop(retired);
                drop(resource);
            }
            Err(TryLockError::WouldBlock) => {
                let state = Arc::clone(&self.state);
                let slot = self.cleanup_slot.take();
                plugin_reaper::submit_cleanup_reserved(slot, move || {
                    if let Ok(mut retired) = state.retired.lock() {
                        *retired = true;
                    }
                    drop(resource);
                });
            }
            Err(TryLockError::Poisoned(_)) => {
                drop(resource);
            }
        }
    }
    #[cfg(test)]
    pub(super) fn kill_state(&self) -> Arc<PidKillState> {
        Arc::clone(&self.state)
    }
}
impl Drop for ChildPidGuard {
    fn drop(&mut self) {
        if self.retired_done {
            return;
        }
        if let Ok(mut map) = self.registry.pids.lock() {
            map.remove(&self.token);
        }
        if let Ok(mut retired) = self.state.retired.lock() {
            *retired = true;
        }
    }
}
pub(super) type OutTx = mpsc::SyncSender<Result<Vec<u8>, PluginError>>;
pub(super) enum StdoutJob {
    All(std::process::ChildStdout, OutTx),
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

#[derive(Clone, Default)]
pub(super) struct BridgeCore {
    pub(super) registry: Arc<PluginRegistry>,
    pub(super) latest_sequence: Arc<AtomicU64>,
    pub(super) shutting_down: Arc<AtomicBool>,
    pub(super) script_host_binary: Option<PathBuf>,
    pub(super) allow_direct_exec_fallback: bool,
    script_host_sessions: Arc<SessionMap<String, ScriptHostSession>>,
    wasm_host_sessions: Arc<SessionMap<(PathBuf, String), WasmHostSession>>,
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
    pub(super) teardown_slots: Option<CleanupSlotReservation>,
}

pub(super) fn build_bridge_channels(
    registry: PluginRegistry,
    worker_count: usize,
    script_host_binary: Option<PathBuf>,
    allow_direct_exec_fallback: bool,
) -> BridgeChannels {
    let n = worker_count.clamp(1, WORKER_THREADS);
    let teardown_slots = plugin_reaper::reserve_cleanup_slots(n * 2 + 1).ok();
    let (stdout_tx, stdout_rx) = mpsc::sync_channel::<StdoutJob>(WORKER_QUEUE_CAPACITY);
    let (exec_tx, exec_rx) = mpsc::sync_channel::<ExecTask>(WORKER_QUEUE_CAPACITY);
    let (async_tx, async_rx) = mpsc::sync_channel::<AsyncRequest>(WORKER_QUEUE_CAPACITY);
    let core = BridgeCore {
        registry: Arc::new(registry),
        script_host_binary,
        allow_direct_exec_fallback,
        ..BridgeCore::default()
    };
    let (dc, wc, wo, cc, ce) = (
        core.clone(),
        core.clone(),
        stdout_tx.clone(),
        core.clone(),
        exec_tx.clone(),
    );
    let drainers = spawn_pool(
        "sf-out",
        n,
        stdout_rx,
        Some(Arc::clone(&core.live_drainers)),
        move |job| {
            if !dc.is_shutting_down() {
                match job {
                    StdoutJob::All(out, tx) => drop(tx.try_send(read_bounded_stdout(out))),
                    StdoutJob::Line(out, tx) => drop(tx.try_send(read_bounded_line(out))),
                }
            }
        },
    );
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
    BridgeChannels {
        core,
        async_tx: Some(async_tx),
        exec_tx: Some(exec_tx),
        stdout_tx: Some(stdout_tx),
        stages: [coord, workers, drainers],
        teardown_slots,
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
            let (rx, h, lc) = (Arc::clone(&rx), Arc::clone(&h), live_count.clone());
            if let Some(c) = &lc {
                c.fetch_add(1, Ordering::AcqRel);
            }
            thread::Builder::new()
                .name(format!("{prefix}-{i}"))
                .spawn(move || {
                    let _guard = lc.map(LiveThreadGuard);
                    while let Some(job) = rx.lock().ok().and_then(|g| g.recv().ok()) {
                        h(job);
                    }
                })
                .map_err(|_| {
                    if let Some(c) = &live_count {
                        c.fetch_sub(1, Ordering::AcqRel);
                    }
                })
                .ok()
        })
        .collect()
}

#[cfg(test)]
pub(super) fn join_bounded(handles: &mut Vec<JoinHandle<()>>, budget: Duration) {
    let mut slots = plugin_reaper::reserve_cleanup_slots(handles.len().max(1)).ok();
    join_until(handles, Instant::now() + budget, slots.as_mut());
}

pub(super) fn join_until(
    handles: &mut Vec<JoinHandle<()>>,
    deadline: Instant,
    mut slots: Option<&mut CleanupSlotReservation>,
) {
    let mut pending = std::mem::take(handles);
    while !pending.is_empty() {
        let (done, rest): (Vec<_>, Vec<_>) = pending.into_iter().partition(JoinHandle::is_finished);
        done.into_iter().for_each(|h| drop(h.join()));
        if rest.is_empty() {
            return;
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            rest.into_iter().for_each(|h| {
                if h.is_finished() {
                    drop(h.join())
                } else {
                    let res = slots.as_deref_mut().and_then(|s| s.split(1));
                    plugin_reaper::submit_join_handle_reserved(res, h);
                }
            });
            return;
        }
        pending = rest;
        thread::sleep(rem.min(Duration::from_millis(2)));
    }
}

pub(super) fn try_lock_until<'a, T>(
    mutex: &'a Mutex<T>,
    deadline: Instant,
    is_cancelled: impl Fn() -> bool,
) -> Option<MutexGuard<'a, T>> {
    while !is_cancelled() {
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
    None
}

fn submit_evicted_session<S: Send + 'static>(
    reservation: Option<CleanupSlotReservation>,
    session: Option<S>,
    slot: SessionSlot<S>,
) {
    if let Some(session) = session {
        plugin_reaper::submit_cleanup_reserved(reservation, move || drop((session, slot)));
    } else if Arc::strong_count(&slot) > 1 {
        plugin_reaper::submit_cleanup_reserved(reservation, move || drop(slot));
    }
}

fn get_or_insert_slot<K: Ord + Clone, S: Send + 'static>(
    map_lock: &SessionMap<K, S>,
    key: K,
) -> Option<SessionSlot<S>> {
    let mut map = map_lock.lock().ok()?;
    if let Some(slot) = map.get(&key) {
        return Some(Arc::clone(slot));
    }
    let evicted = if map.len() >= MAX_SESSION_SLOTS {
        // P1-6: Reserve cleanup slot UPFRONT before evicting; fail closed if reaper saturated.
        let cleanup_slot = plugin_reaper::reserve_cleanup_slots(1).ok()?;
        let (k, s) = map
            .iter()
            .find_map(|(k, v)| Some((k.clone(), v.try_lock().ok()?.take())))?;
        map.remove(&k).map(|arc| (cleanup_slot, s, arc))
    } else {
        None
    };
    let slot = Arc::new(Mutex::new(None));
    map.insert(key, Arc::clone(&slot));
    drop(map);
    if let Some((cleanup_slot, session, removed)) = evicted {
        submit_evicted_session(Some(cleanup_slot), session, removed);
    }
    Some(slot)
}

fn try_take_slot<S>(slot: &SessionSlot<S>) -> Option<Option<S>> {
    match slot.try_lock() {
        Ok(mut g) => Some(g.take()),
        Err(TryLockError::WouldBlock) => None,
        Err(TryLockError::Poisoned(p)) => Some(p.into_inner().take()),
    }
}

fn take_and_clear_idle_slots<K, S: Send + 'static>(
    map_lock: &SessionMap<K, S>,
    deadline: Instant,
) -> Vec<SessionSlot<S>> {
    let Some(mut map) = try_lock_until(map_lock, deadline, || false) else {
        return Vec::new();
    };
    let slots: Vec<_> = map.values().cloned().collect();
    map.clear();
    drop(map);
    let mut cleanup_res = plugin_reaper::reserve_cleanup_slots(slots.len()).ok();
    slots
        .into_iter()
        .filter(|slot| match try_take_slot(slot) {
            Some(session) => {
                let res = cleanup_res.as_mut().and_then(|r| r.split(1));
                submit_evicted_session(res, session, Arc::clone(slot));
                false
            }
            None => true,
        })
        .collect()
}

fn clear_busy_slots_until<S: Send + 'static>(slots: Vec<SessionSlot<S>>, deadline: Instant) {
    let mut poll_res = plugin_reaper::reserve_cleanup_slots(slots.len().saturating_mul(2)).ok();
    for slot in slots {
        match try_lock_until(&slot, deadline, || false).map(|mut g| g.take()) {
            Some(session) => {
                let res = poll_res.as_mut().and_then(|r| r.split(1));
                submit_evicted_session(res, session, slot);
            }
            None => {
                let p_res = poll_res.as_mut().and_then(|r| r.split(1));
                let mut drop_res = poll_res.as_mut().and_then(|r| r.split(1));
                plugin_reaper::submit_poll_cleanup_reserved(p_res, move || {
                    match try_take_slot(&slot) {
                        Some(Some(s)) => {
                            plugin_reaper::submit_cleanup_reserved(drop_res.take(), move || {
                                drop(s)
                            });
                            true
                        }
                        Some(None) => true,
                        None => false,
                    }
                });
            }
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
        let cleanup_slot = plugin_reaper::reserve_cleanup_slots(1)?;
        self.active_children.try_reserve(Some(cleanup_slot))
    }
    pub(super) fn bind_child_slot(
        &self,
        reservation: ChildSlotReservation,
        child: Child,
        on_reaped: Option<Box<dyn FnOnce() + Send + 'static>>,
    ) -> Result<(Child, ChildPidGuard), PluginError> {
        self.bind_child_slot_with(reservation, child, on_reaped, |cb| {
            if let Some(f) = cb {
                f();
            }
        })
        .map(|(c, g, _)| (c, g))
    }
    pub(super) fn bind_child_slot_with<R: Send + 'static>(
        &self,
        mut reservation: ChildSlotReservation,
        mut child: Child,
        resource: R,
        on_reaped: impl FnOnce(R) + Send + 'static,
    ) -> Result<(Child, ChildPidGuard, R), PluginError> {
        let fallback_slot = reservation.cleanup_slot.take();
        let (mut guard, err) = match reservation.bind(child.id()) {
            Ok(mut guard) if !self.is_shutting_down() => {
                guard.cleanup_slot = fallback_slot;
                return Ok((child, guard, resource));
            }
            Ok(guard) => (
                Some(guard),
                PluginError::Execution("plugin bridge shutting down".into()),
            ),
            Err(err) => (None, err),
        };
        let slot = guard
            .as_mut()
            .and_then(ChildPidGuard::take_cleanup_slot)
            .or(fallback_slot);
        plugin_reaper::submit_cleanup_reserved(slot, move || {
            kill_process_tree(&mut child);
            if let Some(ref g) = guard {
                g.mark_reaped();
            }
            drop(guard);
            drop(child);
            on_reaped(resource);
        });
        Err(err)
    }
    pub(super) fn kill_active_children_async(&self) {
        self.active_children.kill_all_async();
    }
    fn session_slot<K: Ord + Clone, S: Send + 'static>(
        &self,
        map_lock: &SessionMap<K, S>,
        key: K,
    ) -> Option<SessionSlot<S>> {
        if self.is_shutting_down() {
            return None;
        }
        let slot = get_or_insert_slot(map_lock, key.clone())?;
        if self.is_shutting_down() {
            if let Ok(mut map) = map_lock.lock()
                && let Some(removed) = map.remove(&key)
            {
                drop(map);
                let res = plugin_reaper::reserve_cleanup_slots(1).ok();
                plugin_reaper::submit_cleanup_reserved(res, move || drop(removed));
            }
            return None;
        }
        Some(slot)
    }
    fn script_session_slot(&self, plugin_id: &str) -> Option<ScriptSessionSlot> {
        self.session_slot(&self.script_host_sessions, plugin_id.to_owned())
    }
    fn wasm_session_slot(&self, bin: &Path, plugin_id: &str) -> Option<WasmSessionSlot> {
        self.session_slot(
            &self.wasm_host_sessions,
            (bin.to_path_buf(), plugin_id.to_owned()),
        )
    }
    pub(super) fn begin_shutdown(&self) {
        self.shutting_down.store(true, Ordering::Release);
        self.latest_sequence.fetch_add(1, Ordering::AcqRel);
    }
    pub(super) fn shutdown_hosts_until(&self, dl: Instant) {
        self.begin_shutdown();
        self.kill_active_children_async();
        let busy_script = take_and_clear_idle_slots(&self.script_host_sessions, dl);
        let busy_wasm = take_and_clear_idle_slots(&self.wasm_host_sessions, dl);
        clear_busy_slots_until(busy_script, dl);
        clear_busy_slots_until(busy_wasm, dl);
    }
    #[cfg(test)]
    pub(super) fn shutdown_hosts_bounded(&self, budget: Duration) {
        self.shutdown_hosts_until(Instant::now() + budget);
    }
    pub(super) fn item_meta(&self, id: &str) -> Option<PluginItemMeta> {
        self.meta_cache.lock().ok().and_then(|c| c.get(id).cloned())
    }
    fn cache_batch_metas(&self, batch: &PluginQueryBatch) {
        if let Ok(mut cache) = self.meta_cache.lock() {
            cache.clear();
            for item in batch
                .items
                .iter()
                .filter(|it| !it.meta.is_static_placeholder())
                .take(MAX_CACHED_META)
            {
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
        let (mut got, mut agg, mut pending) = (0usize, PluginQueryBatch::default(), 0usize);
        for (p, arg) in matched {
            if self.is_stale(seq) || self.is_shutting_down() {
                return PluginQueryBatch::default();
            }
            match &p.kind {
                PluginKind::Workflow { .. } => {
                    agg.items.push(workflow_rich_item(p));
                    continue;
                }
                PluginKind::ScriptFilter { timeout, .. } => {
                    if !is_pure_query_eligible(p) {
                        agg.items.push(workflow_rich_item(p));
                        continue;
                    }
                    let pd = (Instant::now() + (*timeout).min(cap)).min(deadline);
                    pending += usize::from(
                        exec_tx
                            .try_send(ExecTask(p.clone(), arg, seq, pd, tx.clone()))
                            .is_ok(),
                    );
                }
                PluginKind::Wasm { .. } => {
                    if requires_core_grant(p) {
                        agg.items.push(workflow_rich_item(p));
                        continue;
                    }
                    let pd = (Instant::now() + cap).min(deadline);
                    pending += usize::from(
                        exec_tx
                            .try_send(ExecTask(p.clone(), arg, seq, pd, tx.clone()))
                            .is_ok(),
                    );
                }
            }
        }
        drop(tx);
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
            PluginKind::ScriptFilter { .. } => {
                if !is_pure_query_eligible(&task.0) {
                    PluginQueryBatch {
                        items: vec![workflow_rich_item(&task.0)],
                        ..Default::default()
                    }
                } else {
                    match try_script_host(self, task, rem, drainer) {
                        ScriptHostOutcome::Completed(batch) => batch,
                        ScriptHostOutcome::HostBinaryUnavailable => {
                            if self.allow_direct_exec_fallback {
                                run_script_direct(self, task, drainer).unwrap_or_default()
                            } else {
                                PluginQueryBatch {
                                    warnings: vec![SCRIPT_HOST_UNAVAILABLE_MSG.into()],
                                    ..Default::default()
                                }
                            }
                        }
                        ScriptHostOutcome::Rejected(_)
                        | ScriptHostOutcome::TimedOut
                        | ScriptHostOutcome::ProtocolError(_) => PluginQueryBatch::default(),
                    }
                }
            }
            PluginKind::Wasm { .. } => {
                if requires_core_grant(&task.0) {
                    PluginQueryBatch {
                        items: vec![workflow_rich_item(&task.0)],
                        ..Default::default()
                    }
                } else {
                    run_wasm_plugin(self, task)
                }
            }
            PluginKind::Workflow { .. } => PluginQueryBatch {
                items: vec![workflow_rich_item(&task.0)],
                ..Default::default()
            },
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
    let sub_str = subtitle.clone().unwrap_or_default();
    let mut search_item = SearchItem::new(item_id.clone(), title.clone(), sub_str);
    search_item.source = format!("plugin:{}", p.id);
    search_item.last_used_unix_ms = 0;
    let meta = PluginItemMeta {
        plugin_id: p.id.clone(),
        item_id,
        keyword: Some(p.keyword.clone()),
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
    let sub = non_empty(Some(&text)).map(str::to_owned);
    let arg = match &p.kind {
        // Static discoverable rows for script-backed workflows, non-pure script filters,
        // and non-pure WASM plugins must not populate `arg` with description text, so
        // pressing Enter invokes the plugin and surfaces its actual output.
        PluginKind::Workflow {
            script: Some(_), ..
        }
        | PluginKind::ScriptFilter { .. }
        | PluginKind::Wasm { .. } => None,
        PluginKind::Workflow { script: None, .. } => Some(PluginArg::Single(text)),
    };
    simple_rich_item(
        p,
        format!("plugin:{}", p.id),
        p.name.clone(),
        sub,
        arg,
        true,
        BTreeMap::new(),
    )
}

pub(super) fn host_rpc_bounded_with_deadline<S: DeadlineStream>(
    stream: &mut S,
    req: &Value,
    max: usize,
    deadline: Instant,
) -> Result<Value, PluginError> {
    match rpc_json_with_deadline(stream, req, max, deadline) {
        Ok(val) => Ok(val),
        Err(FrameRpcError::TimedOut) => Err(PluginError::Io(io::Error::new(
            io::ErrorKind::TimedOut,
            "script-host RPC deadline exceeded",
        ))),
        Err(FrameRpcError::FrameTooLarge { limit }) => Err(PluginError::OutputTooLarge { limit }),
        Err(FrameRpcError::Io(err)) => Err(PluginError::Io(err)),
        Err(FrameRpcError::Protocol(msg)) => Err(PluginError::Execution(msg)),
    }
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
        Ok(ResolvedWasmQuota {
            max_memory_bytes: q(self.max_memory_bytes, 64 * 1024 * 1024)?,
            max_fuel: q(self.max_fuel, 50_000_000)?,
            max_output_bytes: q(self.max_output_bytes, 256 * 1024)?,
            max_duration_ms: q(self.max_duration_ms.map(u64::from), MAX_SCRIPT_TIMEOUT_MS)? as u32,
            max_concurrent_requests: q(self.max_concurrent_requests.map(u64::from), 32)? as u32,
        })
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
    _mp: &Path,
) -> Result<Value, PluginError> {
    let f = p
        .trust
        .integrity
        .wasm_package
        .as_ref()
        .ok_or_else(|| PluginError::InvalidManifest("missing frozen wasm package".into()))?;
    let (id, sig) = (&p.id, &p.trust.signer);
    Ok(build_wasm_wire_manifest_and_hash(id, sig, &f.manifest_bytes, &f.wasm_bytes)?.0)
}
pub(super) fn default_async_timeout() -> Duration {
    Duration::from_millis(DEFAULT_SCRIPT_TIMEOUT_MS.min(MAX_SCRIPT_TIMEOUT_MS))
}

#[cfg(test)]
#[path = "plugin_exec_unit_tests.rs"]
mod tests;
