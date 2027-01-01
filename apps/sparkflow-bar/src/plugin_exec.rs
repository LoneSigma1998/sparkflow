//! Warm-path plugin execution coordinator, bounded worker pool, framed RPC helper,
//! and strict fail-closed `workflow.toml` schema (`#![forbid(unsafe_code)]`).

#[path = "plugin_script_exec.rs"]
mod plugin_script_exec;
#[path = "plugin_wasm_exec.rs"]
mod plugin_wasm_exec;

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::Value;
use sparkflow_core_protocol::decode_bounded_json;
use sparkflow_core_search::SearchItem;

use plugin_script_exec::{
    ScriptHostSession, read_bounded_stdout, run_script_direct, try_script_host,
};
use plugin_wasm_exec::{WasmHostSession, run_wasm_plugin};
pub(super) use plugin_wasm_exec::{WasmManifestRaw, parse_wasm_manifest};

use super::{
    DEFAULT_SCRIPT_TIMEOUT_MS, InstalledPlugin, MAX_MANIFEST_BYTES, MAX_SCRIPT_TIMEOUT_MS,
    PluginArg, PluginBatchCallback, PluginError, PluginItemMeta, PluginKind, PluginQueryBatch,
    PluginRegistry, PluginResultCallback, PluginRichItem, WORKER_QUEUE_CAPACITY, WORKER_THREADS,
    non_empty, read_bounded,
};

const MAX_CACHED_META: usize = 256;

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct WorkflowToml {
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
    pub nodes: Vec<WfNode>,
    pub edges: Vec<WfEdge>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct WfMeta {
    pub author: Option<String>,
    pub tags: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct WfTrigger {
    pub kind: String,
    pub value: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(super) enum WfCap {
    Name(String),
    Obj(WfCapObj),
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct WfCapObj {
    pub name: String,
    pub parameters: BTreeMap<String, String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct WfRes {
    pub kind: String,
    pub resource: String,
    pub operation: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct WfNodeCfg {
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
pub(super) struct WfNode {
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
pub(super) struct WfEdge {
    pub from: String,
    pub to: String,
    pub label: Option<String>,
    pub condition: Option<String>,
}

pub(super) fn parse_workflow_toml(dir: &Path) -> Result<WorkflowToml, PluginError> {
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
    Ok(wf)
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
    let workers = spawn_pool("sf-wrk", n, exec_rx, move |t: ExecTask| {
        let stale = wc.is_stale(t.2) || Instant::now() >= t.3;
        let b = if stale {
            Default::default()
        } else {
            wc.execute_task(&t, &wo)
        };
        let _ = t.4.send(if wc.is_stale(t.2) {
            Default::default()
        } else {
            b
        });
    });
    let (cc, ce) = (core.clone(), exec_tx.clone());
    let coord = spawn_pool("sf-crd", 1, async_rx, move |r: AsyncRequest| {
        if cc.is_stale(r.1) {
            return;
        }
        let b = cc.run_bounded_batch(&r.0, r.1, r.2, &ce);
        if !cc.is_stale(r.1) {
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
        if matched.is_empty() || self.is_stale(seq) {
            return PluginQueryBatch::default();
        }
        let cap = Duration::from_millis(MAX_SCRIPT_TIMEOUT_MS);
        let deadline = Instant::now() + timeout.min(cap);
        let (tx, rx) = mpsc::channel();
        let (mut agg, mut pending) = (PluginQueryBatch::default(), 0usize);
        for (p, arg) in matched {
            if self.is_stale(seq) {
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
        while got < pending && !self.is_stale(seq) {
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
        if self.is_stale(seq) {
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
        if rem.is_zero() || self.is_stale(task.2) {
            return PluginQueryBatch::default();
        }
        let mut b = match &task.0.kind {
            PluginKind::ScriptFilter { .. }
            | PluginKind::Workflow {
                script: Some(_), ..
            } => {
                let host = self.script_host_binary.as_deref();
                try_script_host(host, &self.script_host_session, task, rem)
                    .unwrap_or_else(|| run_script_direct(self, task, drainer).unwrap_or_default())
            }
            PluginKind::Wasm { .. } => run_wasm_plugin(self, &self.wasm_host_sessions, task),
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

pub(super) fn default_async_timeout() -> Duration {
    Duration::from_millis(DEFAULT_SCRIPT_TIMEOUT_MS.min(MAX_SCRIPT_TIMEOUT_MS))
}
