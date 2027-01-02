//! Isolated `sparkflow-wasm-host` client (Unix UDS & Windows overlapped Named Pipe),
//! per-plugin session slots, Invoke RPC engine, and strictly typed fail-closed WASM
//! manifest/quota loader (`#![forbid(unsafe_code)]`).

use std::collections::{BTreeMap, HashSet};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::net::Shutdown;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
#[cfg(windows)]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(unix)]
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{Value, json};
use sparkflow_core_kernel::ExecutionEffect;
use sparkflow_core_protocol::{SessionToken, decode_bounded_json};

#[cfg(test)]
use super::build_wasm_register_manifest;
#[cfg(test)]
use super::parse_wasm_manifest;
use super::plugin_script_exec::kill_process_tree;
use super::{
    BridgeCore, ChildPidGuard, ExecTask, load_wasm_manifest_raw, simple_rich_item, try_lock_until,
};
#[cfg(unix)]
use crate::plugins::plugin_integrity::create_private_wasm_socket;
#[cfg(unix)]
use crate::plugins::plugin_integrity::plugin_interpreter::connect_unix_stream_with_deadline;
use crate::plugins::plugin_integrity::{
    build_wasm_wire_manifest_and_hash, decode_hex_32, verify_plugin_package_integrity,
};
use crate::plugins::plugin_invoke::effect_to_wire_str;
use crate::plugins::plugin_reaper::submit_cleanup;
use crate::plugins::{
    InstalledPlugin, MAX_SCRIPT_TIMEOUT_MS, PluginArg, PluginError, PluginInvokeRequest,
    PluginInvokeResult, PluginKind, PluginQueryBatch, non_empty,
};

const MAX_FRAME: usize = 4 * 1024 * 1024;
const MAX_INVOKE_PARAMS: usize = 64;
const SOCK_ENV: &str = "SPARKFLOW_WASM_HOST_SOCKET";
const TOK_ENV: &str = "SPARKFLOW_WASM_HOST_SESSION_TOKEN";
#[cfg(windows)]
static NONCE: AtomicU64 = AtomicU64::new(1);

/// Evicts a timed-out/broken `WasmHostSession`: closes/cancels the stream immediately
/// in O(1) and transfers ownership to `plugin_reaper::submit_cleanup` so the 120ms caller
/// never executes blocking kill/wait/rm and never drops an unkilled `Child`.
fn evict_wasm_session_async(slot: &mut Option<WasmHostSession>) {
    if let Some(mut session) = slot.take() {
        close_stream(&mut session.stream);
        submit_cleanup(move || drop(session));
    }
}

fn reap_connect_child_async(
    mut child: Child,
    pid_guard: ChildPidGuard,
    #[cfg(unix)] socket_dir: PathBuf,
) {
    submit_cleanup(move || {
        kill_process_tree(&mut child);
        #[cfg(unix)]
        let _ = std::fs::remove_dir_all(&socket_dir);
        drop(pid_guard);
    });
}

fn is_valid_host_binary(bin: &Path) -> bool {
    std::fs::symlink_metadata(bin).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
}

fn try_evict_plugin_slot(core: &BridgeCore, bin: &Path, plugin_id: &str) {
    if let Some(slot) = core.wasm_session_slot(bin, plugin_id)
        && let Ok(mut guard) = slot.try_lock()
    {
        evict_wasm_session_async(&mut guard);
    }
}

#[cfg(unix)]
type WasmStream = std::os::unix::net::UnixStream;
#[cfg(windows)]
type WasmStream = sparkflow_core_control_plane::windows_pipe::NamedPipeStream;

pub(super) struct WasmHostSession {
    child: Child,
    stream: WasmStream,
    #[cfg(unix)]
    socket_dir: PathBuf,
    registered: HashSet<String>,
    query_seq: u64,
    invoke_seq: u64,
    _pid_guard: ChildPidGuard,
}

impl Drop for WasmHostSession {
    fn drop(&mut self) {
        close_stream(&mut self.stream);
        kill_process_tree(&mut self.child);
        #[cfg(unix)]
        let _ = std::fs::remove_dir_all(&self.socket_dir);
    }
}

fn close_stream(stream: &mut WasmStream) {
    #[cfg(unix)]
    let _ = stream.shutdown(Shutdown::Both);
    #[cfg(windows)]
    stream.cancel_and_close();
}

fn apply_stream_timeouts(stream: &mut WasmStream, rem: Duration) -> Result<(), WasmErr> {
    let clamped = rem.max(Duration::from_millis(1));
    #[cfg(unix)]
    {
        let e_tr = |e: io::Error| WasmErr::Transport(e.to_string());
        stream.set_read_timeout(Some(clamped)).map_err(e_tr)?;
        stream.set_write_timeout(Some(clamped)).map_err(e_tr)?;
    }
    #[cfg(windows)]
    {
        stream.set_read_timeout(Some(clamped));
        stream.set_write_timeout(Some(clamped));
    }
    Ok(())
}

pub(super) fn wasm_error_batch(p: &InstalledPlugin, code: &str, detail: &str) -> PluginQueryBatch {
    let vars = BTreeMap::from([
        ("wasm_status".into(), "error".into()),
        ("wasm_reason".into(), code.into()),
    ]);
    let (id, title) = (
        format!("plugin:{}:error", p.id),
        format!("{} (WASM 宿主错误)", p.name),
    );
    let item = simple_rich_item(p, id, title, Some(detail.into()), None, false, vars);
    PluginQueryBatch {
        items: vec![item],
        warnings: vec![format!("wasm error ({code}): {detail}")],
        ..Default::default()
    }
}

enum WasmErr {
    TimedOut,
    Transport(String),
    Rejected(String),
}

pub(super) fn run_wasm_plugin(core: &BridgeCore, task: &ExecTask) -> PluginQueryBatch {
    let PluginKind::Wasm { host_binary, .. } = &task.0.kind else {
        return PluginQueryBatch::default();
    };
    let Some(bin) = host_binary.as_deref() else {
        return wasm_error_batch(&task.0, "missing_host_binary", "未找到 sparkflow-wasm-host");
    };
    if !is_valid_host_binary(bin) {
        return wasm_error_batch(
            &task.0,
            "invalid_host_binary",
            "sparkflow-wasm-host 路径无效",
        );
    }
    if Instant::now() >= task.3 || core.is_stale(task.2) || core.is_shutting_down() {
        return PluginQueryBatch::default();
    }
    if let Err(err) = verify_plugin_package_integrity(&task.0) {
        try_evict_plugin_slot(core, bin, &task.0.id);
        return wasm_error_batch(&task.0, "integrity_mismatch", &err.to_string());
    }
    if Instant::now() >= task.3 || core.is_stale(task.2) || core.is_shutting_down() {
        return PluginQueryBatch::default();
    }
    // Outer map lock is held strictly for O(1) lookup and released before slot lock or I/O.
    let Some(slot) = core.wasm_session_slot(bin, &task.0.id) else {
        return wasm_error_batch(&task.0, "session_lock", "WASM 宿主会话锁不可用");
    };
    let Some(mut guard) = try_lock_until(&slot, task.3, || {
        core.is_stale(task.2) || core.is_shutting_down()
    }) else {
        return PluginQueryBatch {
            warnings: vec!["wasm session_lock timed out (120ms)".into()],
            ..Default::default()
        };
    };
    match exec_query_slot(&mut guard, bin, core, task) {
        Ok(b) => b,
        Err((ph, WasmErr::TimedOut)) => {
            evict_wasm_session_async(&mut guard);
            PluginQueryBatch {
                warnings: vec![format!("wasm {ph} timed out (120ms)")],
                ..Default::default()
            }
        }
        Err((ph, WasmErr::Transport(r))) => {
            evict_wasm_session_async(&mut guard);
            wasm_error_batch(&task.0, &format!("{ph}_transport_failed"), &r)
        }
        Err((ph, WasmErr::Rejected(r))) => wasm_error_batch(&task.0, &format!("{ph}_rejected"), &r),
    }
}

pub(crate) fn invoke_wasm_plugin(
    core: &BridgeCore,
    plugin: &InstalledPlugin,
    req: &PluginInvokeRequest,
    grant_id: Option<&str>,
    deadline: Instant,
) -> Result<PluginInvokeResult, PluginError> {
    let PluginKind::Wasm {
        manifest_path,
        host_binary,
        ..
    } = &plugin.kind
    else {
        return Err(PluginError::Execution("not a WASM plugin".into()));
    };
    let bin = host_binary
        .as_deref()
        .ok_or_else(|| PluginError::Execution("sparkflow-wasm-host binary not available".into()))?;
    if !is_valid_host_binary(bin) {
        return Err(PluginError::Execution(
            "invalid sparkflow-wasm-host binary path".into(),
        ));
    }
    let rem_ms = deadline
        .saturating_duration_since(Instant::now())
        .as_millis()
        .clamp(1, MAX_SCRIPT_TIMEOUT_MS as u128) as u64;
    if Instant::now() >= deadline || core.is_shutting_down() {
        return Err(PluginError::TimedOut { timeout_ms: rem_ms });
    }
    if let Err(err) = verify_plugin_package_integrity(plugin) {
        try_evict_plugin_slot(core, bin, &plugin.id);
        return Err(err);
    }
    if Instant::now() >= deadline || core.is_shutting_down() {
        return Err(PluginError::TimedOut { timeout_ms: rem_ms });
    }
    let slot = core
        .wasm_session_slot(bin, &plugin.id)
        .ok_or_else(|| PluginError::Execution("WASM session slot unavailable".into()))?;
    let mut guard = try_lock_until(&slot, deadline, || core.is_shutting_down())
        .ok_or(PluginError::TimedOut { timeout_ms: rem_ms })?;
    let outcome = exec_invoke_slot(
        &mut guard,
        bin,
        core,
        plugin,
        manifest_path,
        req,
        grant_id,
        deadline,
    );
    match outcome {
        Ok(res) => Ok(res),
        Err((_, WasmErr::TimedOut)) => {
            evict_wasm_session_async(&mut guard);
            Err(PluginError::TimedOut { timeout_ms: rem_ms })
        }
        Err((ph, WasmErr::Transport(msg))) => {
            evict_wasm_session_async(&mut guard);
            Err(PluginError::Execution(format!(
                "wasm {ph} transport error: {msg}"
            )))
        }
        Err((ph, WasmErr::Rejected(msg))) => {
            Err(PluginError::Execution(format!("wasm {ph} rejected: {msg}")))
        }
    }
}

fn ensure_registered_slot<'a>(
    slot: &'a mut Option<WasmHostSession>,
    bin: &Path,
    core: &BridgeCore,
    plugin: &InstalledPlugin,
    deadline: Instant,
) -> Result<&'a mut WasmHostSession, (&'static str, WasmErr)> {
    if slot.is_none() {
        let session = WasmHostSession::connect(core, bin, deadline).map_err(|e| ("connect", e))?;
        *slot = Some(session);
    }
    let s = slot.as_mut().expect("session inserted");
    if !s.registered.contains(&plugin.id) {
        s.register(plugin, deadline).map_err(|e| ("register", e))?;
        s.registered.insert(plugin.id.clone());
    }
    Ok(s)
}

fn exec_query_slot(
    slot: &mut Option<WasmHostSession>,
    bin: &Path,
    core: &BridgeCore,
    task: &ExecTask,
) -> Result<PluginQueryBatch, (&'static str, WasmErr)> {
    let s = ensure_registered_slot(slot, bin, core, &task.0, task.3)?;
    if core.is_stale(task.2) || core.is_shutting_down() {
        return Ok(PluginQueryBatch::default());
    }
    s.query(&task.0, &task.1, task.3).map_err(|e| ("query", e))
}

#[allow(clippy::too_many_arguments)]
fn exec_invoke_slot(
    slot: &mut Option<WasmHostSession>,
    bin: &Path,
    core: &BridgeCore,
    plugin: &InstalledPlugin,
    mp: &Path,
    req: &PluginInvokeRequest,
    grant_id: Option<&str>,
    deadline: Instant,
) -> Result<PluginInvokeResult, (&'static str, WasmErr)> {
    let s = ensure_registered_slot(slot, bin, core, plugin, deadline)?;
    if core.is_shutting_down() {
        return Err(("invoke", WasmErr::TimedOut));
    }
    s.invoke(plugin, mp, req, grant_id, deadline)
        .map_err(|e| ("invoke", e))
}

fn map_io_err(stream: &mut WasmStream, err: io::Error) -> WasmErr {
    close_stream(stream);
    if matches!(
        err.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ) {
        WasmErr::TimedOut
    } else {
        WasmErr::Transport(err.to_string())
    }
}

fn set_deadline_or_close(stream: &mut WasmStream, deadline: Instant) -> Result<(), WasmErr> {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        close_stream(stream);
        return Err(WasmErr::TimedOut);
    }
    if let Err(err) = apply_stream_timeouts(stream, rem) {
        close_stream(stream);
        return Err(err);
    }
    Ok(())
}

/// Performs one length-prefixed JSON RPC strictly bounded by `deadline`.
/// Sets read/write timeouts BEFORE every framed write and read on both Unix and Windows,
/// and immediately cancels/closes the stream on ANY timeout or error.
fn rpc(stream: &mut WasmStream, req: &Value, deadline: Instant) -> Result<Value, WasmErr> {
    let data = serde_json::to_vec(req).map_err(|e| WasmErr::Transport(e.to_string()))?;
    if data.len() > MAX_FRAME || data.len() > u32::MAX as usize {
        close_stream(stream);
        return Err(WasmErr::Transport(format!(
            "request exceeds {MAX_FRAME} bytes"
        )));
    }
    set_deadline_or_close(stream, deadline)?;
    if let Err(err) = stream
        .write_all(&(data.len() as u32).to_be_bytes())
        .and_then(|()| stream.write_all(&data))
        .and_then(|()| stream.flush())
    {
        return Err(map_io_err(stream, err));
    }
    set_deadline_or_close(stream, deadline)?;
    let mut len = [0_u8; 4];
    if let Err(err) = stream.read_exact(&mut len) {
        return Err(map_io_err(stream, err));
    }
    let size = u32::from_be_bytes(len) as usize;
    if size > MAX_FRAME {
        close_stream(stream);
        return Err(WasmErr::Transport(format!(
            "reply exceeds {MAX_FRAME} bytes"
        )));
    }
    set_deadline_or_close(stream, deadline)?;
    let mut resp = vec![0_u8; size];
    if let Err(err) = stream.read_exact(&mut resp) {
        return Err(map_io_err(stream, err));
    }
    decode_bounded_json(&resp, MAX_FRAME).map_err(|e| {
        close_stream(stream);
        WasmErr::Transport(e.to_string())
    })
}

impl WasmHostSession {
    fn connect(core: &BridgeCore, bin: &Path, deadline: Instant) -> Result<Self, WasmErr> {
        let tr = |e: String| WasmErr::Transport(e);
        if Instant::now() >= deadline || core.is_shutting_down() {
            return Err(WasmErr::TimedOut);
        }
        let (tok_hex, _) = SessionToken::generate().map_err(|e| tr(e.to_string()))?;
        let tok = decode_hex_32(&tok_hex).ok_or_else(|| tr("bad token".into()))?;
        #[cfg(unix)]
        let (socket_dir, ep) = create_private_wasm_socket().map_err(|e| tr(e.to_string()))?;
        #[cfg(windows)]
        let ep = PathBuf::from(format!(
            r"\\.\pipe\sparkflow-wasm-{}-{}",
            std::process::id(),
            NONCE.fetch_add(1, Ordering::Relaxed)
        ));
        let mut cmd = Command::new(bin);
        cmd.env_clear().env(SOCK_ENV, &ep).env(TOK_ENV, &tok_hex);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.env("PATH", "/usr/bin:/bin").process_group(0);
        }
        #[cfg(windows)]
        {
            let r = sparkflow_platform_windows::trusted_roots::system_windows_dir()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| r"C:\Windows".into());
            cmd.env("SystemRoot", &r)
                .env("PATH", format!(r"{r}\System32;{r}"));
        }
        let reservation = core.reserve_child_slot().map_err(|e| {
            #[cfg(unix)]
            let _ = std::fs::remove_dir_all(&socket_dir);
            tr(e.to_string())
        })?;
        let mut child = cmd.spawn().map_err(|e| {
            #[cfg(unix)]
            let _ = std::fs::remove_dir_all(&socket_dir);
            tr(e.to_string())
        })?;
        let pid_guard = core.bind_child_slot(reservation, &mut child).map_err(|e| {
            #[cfg(unix)]
            let _ = std::fs::remove_dir_all(&socket_dir);
            tr(e.to_string())
        })?;
        let mut stream = loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            if core.is_shutting_down() || rem.is_zero() {
                reap_connect_child_async(
                    child,
                    pid_guard,
                    #[cfg(unix)]
                    socket_dir,
                );
                return Err(WasmErr::TimedOut);
            }
            #[cfg(unix)]
            match connect_unix_stream_with_deadline(&ep, deadline) {
                Ok(s) => break s,
                Err(err) if err.kind() == io::ErrorKind::TimedOut => {
                    reap_connect_child_async(child, pid_guard, socket_dir);
                    return Err(WasmErr::TimedOut);
                }
                Err(_) => {
                    if let Ok(Some(st)) = child.try_wait() {
                        reap_connect_child_async(child, pid_guard, socket_dir);
                        return Err(tr(format!("exited ({st})")));
                    }
                    let rem2 = deadline.saturating_duration_since(Instant::now());
                    if rem2.is_zero() {
                        reap_connect_child_async(child, pid_guard, socket_dir);
                        return Err(WasmErr::TimedOut);
                    }
                    thread::sleep(rem2.min(Duration::from_millis(3)));
                }
            }
            #[cfg(windows)]
            match sparkflow_core_control_plane::windows_pipe::NamedPipeStream::connect_or_wait(
                &ep,
                rem.min(Duration::from_millis(20)),
            ) {
                Ok(s) => break s,
                Err(_) => {
                    if let Ok(Some(st)) = child.try_wait() {
                        reap_connect_child_async(child, pid_guard);
                        return Err(tr(format!("exited ({st})")));
                    }
                    if Instant::now() >= deadline {
                        reap_connect_child_async(child, pid_guard);
                        return Err(WasmErr::TimedOut);
                    }
                }
            }
        };
        let hello = json!({ "Hello": { "token": tok, "session_id": Vec::<u8>::new() } });
        match rpc(&mut stream, &hello, deadline) {
            Ok(r) if r.get("Accepted").is_some() => Ok(Self {
                child,
                stream,
                #[cfg(unix)]
                socket_dir,
                registered: HashSet::new(),
                query_seq: 0,
                invoke_seq: 0,
                _pid_guard: pid_guard,
            }),
            outcome => {
                close_stream(&mut stream);
                reap_connect_child_async(
                    child,
                    pid_guard,
                    #[cfg(unix)]
                    socket_dir,
                );
                match outcome {
                    Ok(r) => Err(WasmErr::Rejected(
                        r.pointer("/Rejected/reason")
                            .and_then(Value::as_str)
                            .unwrap_or("rejected")
                            .into(),
                    )),
                    Err(e) => Err(e),
                }
            }
        }
    }

    fn register(&mut self, p: &InstalledPlugin, dl: Instant) -> Result<(), WasmErr> {
        if Instant::now() >= dl {
            return Err(WasmErr::TimedOut);
        }
        let frozen = p
            .trust
            .integrity
            .wasm_package
            .as_ref()
            .ok_or_else(|| WasmErr::Rejected("missing frozen WASM package bytes".into()))?;
        let (manifest, expected_hash, _) = build_wasm_wire_manifest_and_hash(
            &p.id,
            &p.trust.signer,
            &frozen.manifest_bytes,
            &frozen.wasm_bytes,
        )
        .map_err(|e| WasmErr::Rejected(e.to_string()))?;
        if expected_hash != frozen.workflow_hash {
            return Err(WasmErr::Rejected(
                "plugin package integrity mismatch (modified after scan)".into(),
            ));
        }
        let req = json!({
            "Register": {
                "plugin_id": p.id,
                "wasm": frozen.wasm_bytes.as_ref(),
                "manifest": manifest,
                "expected_workflow_hash": expected_hash,
                "dependency_lock_hash": p.trust.dependency_lock_sha256,
                "policy_version": p.trust.policy_version,
            }
        });
        let reply = rpc(&mut self.stream, &req, dl)?;
        if reply.as_str() == Some("Registered") {
            return Ok(());
        }
        Err(WasmErr::Rejected(
            reply
                .pointer("/Error/message")
                .and_then(Value::as_str)
                .unwrap_or("register failed")
                .into(),
        ))
    }

    fn query(
        &mut self,
        p: &InstalledPlugin,
        text: &str,
        dl: Instant,
    ) -> Result<PluginQueryBatch, WasmErr> {
        #[derive(Default, Deserialize)]
        #[serde(default)]
        struct Wire {
            id: String,
            title: String,
            subtitle: String,
            score: f32,
        }
        self.query_seq = self.query_seq.saturating_add(1);
        let qreq = json!({ "sequence": self.query_seq, "text": text, "limit": 16 });
        let rem_ms = dl
            .saturating_duration_since(Instant::now())
            .as_millis()
            .clamp(1, MAX_SCRIPT_TIMEOUT_MS as u128) as u32;
        let reply = rpc(
            &mut self.stream,
            &json!({ "Query": { "plugin_id": p.id, "request": qreq, "timeout_ms": rem_ms } }),
            dl,
        )?;
        if let Some(m) = reply.pointer("/Error/message").and_then(Value::as_str) {
            return Err(WasmErr::Rejected(m.into()));
        }
        let Some(q) = reply.get("Query") else {
            return Err(WasmErr::Rejected("bad reply".into()));
        };
        if q.get("stale").and_then(Value::as_bool) == Some(true) {
            return Ok(PluginQueryBatch::default());
        }
        let raw: Vec<Wire> = q
            .get("items")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        let items = raw
            .into_iter()
            .take(64)
            .enumerate()
            .map(|(i, w)| {
                let id = match non_empty(Some(&w.id)) {
                    Some(r) if r.starts_with("plugin:") => r.to_owned(),
                    Some(r) => format!("plugin:{}:{r}", p.id),
                    None => format!("plugin:{}:{i}", p.id),
                };
                let title = non_empty(Some(&w.title)).unwrap_or(&p.name).to_owned();
                let sub = non_empty(Some(&w.subtitle))
                    .map(str::to_owned)
                    .or_else(|| Some(format!("score={:.1}", w.score)));
                let vars = BTreeMap::from([("wasm_score".into(), format!("{:.2}", w.score))]);
                simple_rich_item(
                    p,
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
            ..Default::default()
        })
    }

    fn invoke(
        &mut self,
        p: &InstalledPlugin,
        mp: &Path,
        req: &PluginInvokeRequest,
        grant_id: Option<&str>,
        dl: Instant,
    ) -> Result<PluginInvokeResult, WasmErr> {
        #[derive(Deserialize)]
        #[serde(rename_all = "kebab-case")]
        enum WireExecutionEvent {
            Started(String),
            Progress(u32, u32, String),
            Output(String),
            Completed(bool),
            Failed(String),
            Cancelled,
        }

        if Instant::now() >= dl {
            return Err(WasmErr::TimedOut);
        }
        let frozen = p
            .trust
            .integrity
            .wasm_package
            .as_ref()
            .ok_or_else(|| WasmErr::Rejected("missing frozen WASM package bytes".into()))?;
        let manifest =
            load_wasm_manifest_raw(p, mp).map_err(|e| WasmErr::Rejected(e.to_string()))?;
        self.invoke_seq = self.invoke_seq.saturating_add(1);
        let request_id = format!("bar-invoke-{}-{}", p.id, self.invoke_seq);
        let (primary_effect, resource_scope, _) = p.primary_effect_and_resource();

        let (cap_name, params_pairs, effect_str, sensitive, batch, cross_boundary) = if manifest
            .capabilities
            .is_empty()
        {
            let mut pairs = Vec::new();
            if !req.query.is_empty() {
                pairs.push(("query".into(), req.query.clone()));
            }
            if !req.arg.is_empty() {
                pairs.push(("arg".into(), req.arg.clone()));
            }
            for (k, v) in &req.variables {
                if pairs.len() >= MAX_INVOKE_PARAMS {
                    break;
                }
                if k != "query" && k != "arg" {
                    pairs.push((k.clone(), v.clone()));
                }
            }
            ("pure.compute".into(), pairs, "pure", false, false, false)
        } else {
            let claim = &manifest.capabilities[0];
            let pairs = claim
                .parameters
                .iter()
                .take(MAX_INVOKE_PARAMS)
                .map(|(k, d)| {
                    let v = req
                        .variables
                        .get(k)
                        .or_else(|| (k == "arg" && !req.arg.is_empty()).then_some(&req.arg))
                        .or_else(|| (k == "query" && !req.query.is_empty()).then_some(&req.query))
                        .unwrap_or(d);
                    (k.clone(), v.clone())
                })
                .collect();
            let eff = match primary_effect {
                ExecutionEffect::Pure => ExecutionEffect::Reversible,
                other => other,
            };
            (
                claim.name.clone(),
                pairs,
                effect_to_wire_str(eff),
                p.trust.sensitive || claim.sensitive,
                p.trust.batch,
                p.trust.cross_boundary_write,
            )
        };

        let wire_req = json!({
            "Invoke": {
                "plugin_id": p.id,
                "request": {
                    "request_id": request_id,
                    "capability": cap_name,
                    "parameters": params_pairs,
                    "cancel_token": Value::Null,
                },
                "grant_id": grant_id,
                "effect": effect_str,
                "sensitive": sensitive,
                "batch": batch,
                "cross_boundary_write": cross_boundary,
                "resource": resource_scope,
                "expected_workflow_hash": frozen.workflow_hash,
                "dependency_lock_hash": p.trust.dependency_lock_sha256,
                "policy_version": p.trust.policy_version,
            }
        });
        let reply = rpc(&mut self.stream, &wire_req, dl)?;
        if let Some(msg) = reply.pointer("/Error/message").and_then(Value::as_str) {
            return Err(WasmErr::Rejected(msg.to_owned()));
        }
        let Some(raw_events) = reply.pointer("/Invoke/events").cloned() else {
            return Err(WasmErr::Rejected("unexpected invoke reply".into()));
        };
        let parsed: Vec<WireExecutionEvent> = serde_json::from_value(raw_events)
            .map_err(|e| WasmErr::Rejected(format!("malformed invoke events: {e}")))?;

        let mut events = Vec::with_capacity(parsed.len());
        let (mut outputs, mut completed_ok) = (Vec::new(), None);
        for ev in parsed {
            match ev {
                WireExecutionEvent::Started(id) => events.push(format!("started:{id}")),
                WireExecutionEvent::Progress(c, t, m) => {
                    events.push(format!("progress:{c}/{t}:{m}"))
                }
                WireExecutionEvent::Output(text) => {
                    events.push(text.clone());
                    outputs.push(text);
                }
                WireExecutionEvent::Completed(ok) => {
                    completed_ok = Some(ok);
                    events.push(format!("completed:{ok}"));
                }
                WireExecutionEvent::Failed(r) => {
                    return Err(WasmErr::Rejected(format!("wasm execution failed: {r}")));
                }
                WireExecutionEvent::Cancelled => {
                    return Err(WasmErr::Rejected("wasm execution cancelled".into()));
                }
            }
        }
        let output_text = outputs.join("\n");
        let copy_text = non_empty(req.copy_text.as_deref())
            .or_else(|| non_empty(Some(&req.arg)))
            .or_else(|| non_empty(Some(&output_text)))
            .map(str::to_owned);
        let message = if output_text.is_empty() {
            format!("已执行 WASM 插件 {}", p.name)
        } else {
            output_text.clone()
        };
        Ok(PluginInvokeResult {
            executed: completed_ok.unwrap_or(true),
            used_wasm_host: true,
            output_text,
            copy_text,
            events,
            message,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugins::{PluginRegistry, WarmPluginBridge};
    use std::fs;

    const TINY: &[u8] = &[
        0, 97, 115, 109, 1, 0, 0, 0, 1, 5, 1, 96, 0, 1, 127, 3, 2, 1, 0, 5, 3, 1, 0, 1, 7, 18, 2,
        6, b'm', b'e', b'm', b'o', b'r', b'y', 2, 0, 5, b'q', b'u', b'e', b'r', b'y', 0, 0, 10, 6,
        1, 4, 0, 65, 42, 11,
    ];
    const STARTER_Q: [u64; 5] = [1_048_576, 2_000_000, 65_536, 120, 4];
    const CUSTOM_Q: [u64; 5] = [16_777_216, 2_000_000, 65_536, 120, 4];
    fn mk(d: &Path, m: &str) {
        fs::create_dir_all(d).unwrap();
        fs::write(d.join("plugin.wasm"), TINY).unwrap();
        fs::write(d.join("manifest.json"), m).unwrap();
    }
    fn qv(q: &Value) -> [u64; 5] {
        [
            q["max_memory_bytes"].as_u64().unwrap(),
            q["max_fuel"].as_u64().unwrap(),
            q["max_output_bytes"].as_u64().unwrap(),
            q["max_duration_ms"].as_u64().unwrap(),
            q["max_concurrent_requests"].as_u64().unwrap(),
        ]
    }

    #[test]
    fn wasm_plugin_returns_structured_degraded_item_when_host_binary_missing() {
        let tmp = tempfile::tempdir().unwrap();
        mk(
            &tmp.path().join("wc"),
            r#"{"id":"wasm.calc","name":"Wasm","keyword":"wc","wasm":"plugin.wasm"}"#,
        );
        let b = WarmPluginBridge::with_options(
            PluginRegistry::scan_with_wasm_host(tmp.path(), None),
            2,
            None,
        );
        let batch = b.query_batch_sync_bounded("wc 6*7", 1, Duration::from_millis(120));
        let it = &batch.items[0];
        assert!(
            batch.items.len() == 1
                && it.search_item.id == "plugin:wasm.calc:error"
                && !it.meta.valid
                && it.meta.arg.is_none()
        );
        assert_eq!(it.meta.variables["wasm_status"], "error");
        assert_eq!(it.meta.variables["wasm_reason"], "missing_host_binary");
        assert!(
            batch
                .warnings
                .iter()
                .any(|w| w.contains("missing_host_binary"))
        );
    }

    #[test]
    fn wasm_manifest_forwards_exact_kebab_and_snake_quotas_and_rejects_invalid() {
        let ex = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/plugins");
        let reg = PluginRegistry::scan_with_wasm_host(&ex, None);
        let st = reg
            .plugins()
            .iter()
            .find(|p| p.id == "starter.wasm-unit-converter")
            .unwrap();
        let PluginKind::Wasm {
            manifest_path: smp, ..
        } = &st.kind
        else {
            panic!("Wasm");
        };
        assert_eq!(st.keyword, "unit");
        assert_eq!(
            qv(&build_wasm_register_manifest(st, smp).unwrap()["quota"]),
            STARTER_Q
        );
        let tmp = tempfile::tempdir().unwrap();
        mk(
            &tmp.path().join("k"),
            r#"{"id":"wasm.k","version":"1.0.0","signer":"s","capabilities":[],"quota":{"max-memory-bytes":16777216,"max-fuel":2000000,"max-output-bytes":65536,"max-duration-ms":500,"max-concurrent-requests":4}}"#,
        );
        let p1 = PluginRegistry::scan_with_wasm_host(tmp.path(), None).plugins()[0].clone();
        let PluginKind::Wasm {
            manifest_path: mp, ..
        } = &p1.kind
        else {
            panic!("Wasm");
        };
        assert_eq!(
            qv(&build_wasm_register_manifest(&p1, mp).unwrap()["quota"]),
            CUSTOM_Q
        );
        let q2 = parse_wasm_manifest(br#"{"id":"w.s","quota":{"max_memory_bytes":16777216,"max_fuel":2000000,"max_output_bytes":65536,"max_duration_ms":90,"max_concurrent_requests":4}}"#).unwrap().quota.unwrap();
        assert_eq!(
            (q2.max_memory_bytes, q2.max_duration_ms),
            (Some(16_777_216), Some(90))
        );
        for bad in [
            br#"{"id":"b","quota":{"max-memory-bytes":0}}"#.as_slice(),
            br#"{"id":"b","quota":{"max_fuel":0}}"#,
            br#"{"id":"b","quota":{"max-duration-ms":0}}"#,
            br#"{"id":"b","quota":{"extra":1}}"#,
            br#"{"id":"b","unknown":1}"#,
        ] {
            assert!(parse_wasm_manifest(bad).is_err());
        }
    }

    #[cfg(unix)]
    fn demo_manifest(id: &str, name: &str, kw: &str) -> String {
        format!(
            r#"{{"id":"{id}","name":"{name}","keyword":"{kw}","wasm":"plugin.wasm","version":"1.0.0","signer":"t","quota":{{"max-memory-bytes":16777216,"max-fuel":2000000,"max-output-bytes":65536,"max-duration-ms":120,"max-concurrent-requests":4}}}}"#
        )
    }

    #[cfg(unix)]
    fn write_probe_host(dir: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let (bin, exe) = (
            dir.join("sparkflow-wasm-host"),
            std::env::current_exe().unwrap(),
        );
        let probe = "plugins::plugin_exec::plugin_wasm_exec::tests::wasm_host_protocol_child_probe";
        let _ = Command::new(&exe).args(["--exact", probe]).output();
        fs::write(
            &bin,
            format!(
                "#!/bin/sh\nSPARKFLOW_WASM_HOST_PROBE=1 exec \"{}\" --exact {probe} --nocapture\n",
                exe.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        bin
    }

    #[cfg(unix)]
    #[test]
    fn wasm_plugin_executes_query_and_invoke_over_authenticated_uds_with_trust_forwarding() {
        let tmp = tempfile::tempdir().unwrap();
        mk(
            &tmp.path().join("wd"),
            &demo_manifest("wasm.demo", "Demo", "wd"),
        );
        let bin = write_probe_host(tmp.path());
        let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), Some(&bin));
        let demo = reg.plugins()[0].clone();
        let b = WarmPluginBridge::with_options(reg, 2, None);
        let mut batch = PluginQueryBatch::default();
        for seq in 1..=6_u64 {
            batch = b.query_batch_sync_bounded("wd answer", seq, Duration::from_millis(120));
            if !batch.items.is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(30));
        }
        assert!(
            batch.items.len() == 1
                && batch.items[0].search_item.title == "WASM answer"
                && batch.items[0].meta.valid
        );
        let inv = b
            .invoke_plugin(
                &demo,
                &PluginInvokeRequest {
                    query: "answer".into(),
                    arg: "copied-val".into(),
                    ..Default::default()
                },
                Some("grant-ok"),
                Duration::from_secs(2),
            )
            .expect("invoke");
        assert!(
            inv.executed && inv.used_wasm_host && inv.events.iter().any(|e| e == "probe invoke ok")
        );
        assert_eq!(inv.copy_text.as_deref(), Some("copied-val"));
        let deny = PluginInvokeRequest {
            query: "deny".into(),
            ..Default::default()
        };
        assert!(
            b.invoke_plugin(&demo, &deny, None, Duration::from_secs(2))
                .is_err()
        );
        // Hanging WASM Invoke must strictly enforce <= 120ms deadline (even when caller requests 5s),
        // kill/evict the session, and allow subsequent invokes to recover cleanly.
        let t_hang = Instant::now();
        let hang_err = b
            .invoke_plugin(
                &demo,
                &PluginInvokeRequest {
                    query: "hang-invoke".into(),
                    ..Default::default()
                },
                Some("grant-ok"),
                Duration::from_secs(5),
            )
            .expect_err("hanging WASM invoke must time out within 120ms");
        assert!(
            matches!(hang_err, PluginError::TimedOut { timeout_ms } if timeout_ms <= 120),
            "expected <= 120ms timeout, got {hang_err:?}"
        );
        assert!(
            t_hang.elapsed() < Duration::from_millis(400),
            "hanging WASM invoke took {:?}",
            t_hang.elapsed()
        );
        let t0 = Instant::now();
        let mut recovered = PluginQueryBatch::default();
        for seq in 10..=15_u64 {
            recovered = b.query_batch_sync_bounded("wd fast", seq, Duration::from_millis(120));
            if !recovered.items.is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(recovered.items.len(), 1);
        assert!(t0.elapsed() < Duration::from_millis(600));
        let t1 = Instant::now();
        assert!(
            b.query_batch_sync_bounded("wd hang", 20, Duration::from_millis(500))
                .items
                .is_empty()
                && t1.elapsed() < Duration::from_millis(300)
        );
    }

    #[cfg(unix)]
    #[test]
    fn hung_wasm_host_does_not_block_concurrent_fast_plugin_or_bridge_drop() {
        let tmp = tempfile::tempdir().unwrap();
        mk(
            &tmp.path().join("01-hang"),
            &demo_manifest("wasm.hang", "Hang", "par"),
        );
        mk(
            &tmp.path().join("02-fast"),
            &demo_manifest("wasm.fast", "Fast", "par"),
        );
        let bin = write_probe_host(tmp.path());
        let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), Some(&bin));
        assert_eq!(reg.len(), 2);
        let b = WarmPluginBridge::with_options(reg, 4, None);
        for seq in 1..=6_u64 {
            if b.query_batch_sync_bounded("par warm", seq, Duration::from_millis(120))
                .items
                .len()
                == 2
            {
                break;
            }
            thread::sleep(Duration::from_millis(30));
        }
        let t0 = Instant::now();
        let batch =
            b.query_batch_sync_bounded("par hang-only-first", 20, Duration::from_millis(120));
        assert!(
            batch
                .items
                .iter()
                .any(|it| it.meta.plugin_id == "wasm.fast"),
            "{batch:?}"
        );
        assert!(t0.elapsed() < Duration::from_millis(350));
        b.query_async("par hang", 21, std::sync::Arc::new(|_, _| {}));
        thread::sleep(Duration::from_millis(20));
        let drop_start = Instant::now();
        drop(b);
        assert!(
            drop_start.elapsed() < Duration::from_millis(500),
            "drop hung {:?}",
            drop_start.elapsed()
        );
    }

    #[cfg(unix)]
    #[test]
    fn wasm_host_protocol_child_probe() {
        use std::os::unix::net::UnixListener;
        if std::env::var_os("SPARKFLOW_WASM_HOST_PROBE").is_none() {
            return;
        }
        let tok = std::env::var(TOK_ENV).unwrap();
        assert!(tok.len() == 64 && std::env::args().all(|a| !a.contains(&tok)));
        let (mut s, _) = UnixListener::bind(std::env::var(SOCK_ENV).unwrap())
            .unwrap()
            .accept()
            .unwrap();
        let rd = |s: &mut WasmStream| -> Option<Value> {
            let mut l = [0_u8; 4];
            s.read_exact(&mut l).ok()?;
            let mut b = vec![0_u8; u32::from_be_bytes(l) as usize];
            s.read_exact(&mut b).ok()?;
            serde_json::from_slice(&b).ok()
        };
        let wr = |s: &mut WasmStream, v: Value| {
            let d = serde_json::to_vec(&v).unwrap();
            let _ = s
                .write_all(&(d.len() as u32).to_be_bytes())
                .and_then(|()| s.write_all(&d))
                .and_then(|()| s.flush());
        };
        let cand: Vec<u8> =
            serde_json::from_value(rd(&mut s).unwrap()["Hello"]["token"].clone()).unwrap();
        SessionToken::from_hex(&tok)
            .unwrap()
            .consume(&cand)
            .unwrap();
        wr(
            &mut s,
            json!({ "Accepted": { "session_id": vec![7_u8; 32] } }),
        );
        let mut regd = BTreeMap::<String, String>::new();
        while let Some(req) = rd(&mut s) {
            if let Some(reg) = req.get("Register") {
                let id = reg["plugin_id"].as_str().unwrap();
                let w: Vec<u8> = serde_json::from_value(reg["wasm"].clone()).unwrap();
                let (wf_hash, lock, pv) = (
                    reg["expected_workflow_hash"].as_str().unwrap_or(""),
                    reg["dependency_lock_hash"].as_str().unwrap_or(""),
                    reg["policy_version"].as_str().unwrap_or(""),
                );
                assert!(
                    w.starts_with(b"\0asm")
                        && reg["manifest"]["id"].as_str() == Some(id)
                        && qv(&reg["manifest"]["quota"]) == CUSTOM_Q
                        && wf_hash.starts_with("sha256:")
                        && wf_hash.len() == 71
                        && lock.starts_with("sha256:")
                        && lock.len() == 71
                        && !pv.is_empty()
                );
                regd.insert(id.to_owned(), wf_hash.to_owned());
                wr(&mut s, Value::String("Registered".into()));
            } else if let Some(q) = req.get("Query") {
                let pid = q["plugin_id"].as_str().unwrap();
                assert!(regd.contains_key(pid));
                let text = q["request"]["text"].as_str().unwrap_or("");
                if text == "hang" || (text == "hang-only-first" && pid == "wasm.hang") {
                    thread::sleep(Duration::from_secs(5));
                    break;
                }
                let seq = q["request"]["sequence"].as_u64().unwrap_or(1);
                wr(
                    &mut s,
                    json!({ "Query": { "sequence": seq, "stale": false, "items": [{ "id": "demo:query", "title": format!("WASM {text}"), "subtitle": "Isolated WASM host result", "score": 42.0, "effect": "pure" }]}}),
                );
            } else if let Some(inv) = req.get("Invoke") {
                let pid = inv["plugin_id"].as_str().unwrap();
                let (wf_hash, lock, pv) = (
                    inv["expected_workflow_hash"].as_str().unwrap_or(""),
                    inv["dependency_lock_hash"].as_str().unwrap_or(""),
                    inv["policy_version"].as_str().unwrap_or(""),
                );
                assert!(
                    regd.get(pid).map(String::as_str) == Some(wf_hash)
                        && wf_hash.starts_with("sha256:")
                        && wf_hash.len() == 71
                        && lock.starts_with("sha256:")
                        && lock.len() == 71
                        && !pv.is_empty()
                );
                let is_hang = inv["request"]["parameters"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|p| p[0] == "query" && p[1] == "hang-invoke"));
                if is_hang {
                    thread::sleep(Duration::from_secs(5));
                    break;
                }
                let is_deny = inv["request"]["parameters"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|p| p[0] == "query" && p[1] == "deny"));
                if is_deny {
                    wr(
                        &mut s,
                        json!({ "Error": { "message": "capability denied" } }),
                    );
                } else {
                    wr(
                        &mut s,
                        json!({ "Invoke": { "events": [{ "started": pid }, { "output": "probe invoke ok" }, { "completed": true }] } }),
                    );
                }
            }
        }
    }
}
