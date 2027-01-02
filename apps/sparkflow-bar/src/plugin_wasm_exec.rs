//! Isolated `sparkflow-wasm-host` client (Unix UDS & Windows overlapped Named Pipe),
//! per-plugin session slots, v2 `ApprovedGrantToken` Invoke RPC engine (`P0-2`,
//! `P1-1`), per-syscall remaining-deadline I/O (`P1-2`), upfront reaper reservations
//! (`P1-6`), and Unix/Windows peer identity verification (`P1-9`, `#![forbid(unsafe_code)]`).

#[path = "plugin_wasm_auth.rs"]
mod plugin_wasm_auth;

use std::collections::{BTreeMap, HashSet};
#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::net::Shutdown;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
#[cfg(unix)]
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{Value, json};
use sparkflow_core_kernel::{ExecutionEffect, is_inherently_sensitive_capability};
use sparkflow_core_protocol::SessionToken;

#[cfg(windows)]
use plugin_wasm_auth::random_hex_16;
use plugin_wasm_auth::{
    ApprovedGrantV2Context, canonical_module_hash, mint_approved_grant_token_v2,
};
#[cfg(unix)]
use plugin_wasm_auth::{
    OwnedSocketDir, create_atomic_private_wasm_socket_in, remove_owned_socket_dir,
    verify_unix_wasm_peer,
};

#[cfg(test)]
use super::build_wasm_register_manifest;
#[cfg(test)]
use super::parse_wasm_manifest;
use super::plugin_script_exec::kill_process_tree;
use super::{
    BridgeCore, ChildPidGuard, ExecTask, load_wasm_manifest_raw, simple_rich_item, try_lock_until,
    workflow_rich_item,
};
#[cfg(unix)]
use crate::plugins::plugin_integrity::plugin_interpreter::connect_unix_stream_with_deadline;
use crate::plugins::plugin_integrity::{
    PreVerifiedExecution, build_wasm_wire_manifest_and_hash, decode_hex_32,
    verify_plugin_package_integrity_with_deadline,
};
use crate::plugins::plugin_invoke::{
    capability_floor_execution_effect, effect_to_wire_str, requires_core_grant,
};
use crate::plugins::plugin_ipc_io::{FrameRpcError, rpc_json_with_deadline};
use crate::plugins::plugin_reaper::submit_cleanup_reserved;
use crate::plugins::{
    InstalledPlugin, MAX_SCRIPT_TIMEOUT_MS, PluginArg, PluginError, PluginInvokeRequest,
    PluginInvokeResult, PluginKind, PluginQueryBatch, non_empty,
};

const MAX_FRAME: usize = 4 * 1024 * 1024;
const MAX_INVOKE_PARAMS: usize = 64;
const SOCK_ENV: &str = "SPARKFLOW_WASM_HOST_SOCKET";
const TOK_ENV: &str = "SPARKFLOW_WASM_HOST_SESSION_TOKEN";

// Keep legacy helper referenced (never invoked) while `plugin_integrity.rs` is outside scope.
#[cfg(unix)]
const _: fn() -> io::Result<(PathBuf, PathBuf)> =
    crate::plugins::plugin_integrity::create_private_wasm_socket;

#[cfg(windows)]
fn random_windows_pipe_path() -> Result<PathBuf, WasmErr> {
    let suffix = random_hex_16().map_err(|e| WasmErr::Transport(e.to_string()))?;
    Ok(PathBuf::from(format!(r"\\.\pipe\sparkflow-wasm-{suffix}")))
}

/// Evicts a timed-out/broken `WasmHostSession` asynchronously via its pre-reserved
/// cleanup slot (`P1-6`).
fn evict_wasm_session_async(slot: &mut Option<WasmHostSession>) {
    if let Some(mut session) = slot.take() {
        close_stream(&mut session.stream);
        let cleanup_slot = session.pid_guard.take_cleanup_slot();
        submit_cleanup_reserved(cleanup_slot, move || drop(session));
    }
}

fn reap_connect_child_async(
    mut child: Child,
    mut pid_guard: ChildPidGuard,
    #[cfg(unix)] dir: OwnedSocketDir,
) {
    let cleanup_slot = pid_guard.take_cleanup_slot();
    submit_cleanup_reserved(cleanup_slot, move || {
        kill_process_tree(&mut child);
        pid_guard.mark_reaped();
        drop(pid_guard);
        drop(child);
        #[cfg(unix)]
        remove_owned_socket_dir(&dir);
    });
}

fn is_valid_host_binary(bin: &Path) -> bool {
    std::fs::symlink_metadata(bin).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
}

#[cfg(unix)]
type WasmStream = std::os::unix::net::UnixStream;
#[cfg(windows)]
type WasmStream = sparkflow_core_control_plane::windows_pipe::NamedPipeStream;

pub(super) struct WasmHostSession {
    // Declared BEFORE `child` so `ChildPidGuard::drop` retires the PID before
    // `child` closes its Win32 process handle (`CARBON-R7-P1-8`).
    pid_guard: ChildPidGuard,
    child: Child,
    stream: WasmStream,
    session_token: String,
    #[cfg(unix)]
    socket_dir: OwnedSocketDir,
    registered: HashSet<String>,
    query_seq: u64,
    invoke_seq: u64,
}

impl Drop for WasmHostSession {
    fn drop(&mut self) {
        std::mem::take(&mut self.session_token).into_bytes().fill(0);
        close_stream(&mut self.stream);
        kill_process_tree(&mut self.child);
        self.pid_guard.mark_reaped();
        #[cfg(unix)]
        remove_owned_socket_dir(&self.socket_dir);
    }
}

fn close_stream(stream: &mut WasmStream) {
    #[cfg(unix)]
    let _ = stream.shutdown(Shutdown::Both);
    #[cfg(windows)]
    stream.cancel_and_close();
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

#[derive(Debug)]
enum WasmErr {
    TimedOut,
    Transport(String),
    Rejected(String),
}

fn timeout_batch(warning: String) -> PluginQueryBatch {
    PluginQueryBatch {
        warnings: vec![warning],
        ..Default::default()
    }
}

pub(super) fn run_wasm_plugin(core: &BridgeCore, task: &ExecTask) -> PluginQueryBatch {
    let PluginKind::Wasm { host_binary, .. } = &task.0.kind else {
        return PluginQueryBatch::default();
    };
    if requires_core_grant(&task.0) {
        return PluginQueryBatch {
            items: vec![workflow_rich_item(&task.0)],
            ..Default::default()
        };
    }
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
    let cancelled = || Instant::now() >= task.3 || core.is_stale(task.2) || core.is_shutting_down();
    if cancelled() {
        return PluginQueryBatch::default();
    }
    match verify_plugin_package_integrity_with_deadline(&task.0, task.3) {
        Ok(()) => {}
        Err(PluginError::TimedOut { .. }) => {
            return timeout_batch("wasm integrity verification timed out (120ms)".into());
        }
        Err(err) => {
            if let Some(s) = core.wasm_session_slot(bin, &task.0.id)
                && let Ok(mut g) = s.try_lock()
            {
                evict_wasm_session_async(&mut g);
            }
            return wasm_error_batch(&task.0, "integrity_mismatch", &err.to_string());
        }
    }
    if cancelled() {
        return PluginQueryBatch::default();
    }
    let Some(slot) = core.wasm_session_slot(bin, &task.0.id) else {
        return wasm_error_batch(&task.0, "session_lock", "WASM 宿主会话锁不可用");
    };
    let Some(mut guard) = try_lock_until(&slot, task.3, || {
        core.is_stale(task.2) || core.is_shutting_down()
    }) else {
        return timeout_batch("wasm session_lock timed out (120ms)".into());
    };
    let outcome = ensure_registered_slot(&mut guard, bin, core, &task.0, task.3).and_then(|s| {
        if core.is_stale(task.2) || core.is_shutting_down() {
            Ok(PluginQueryBatch::default())
        } else {
            s.query(&task.0, &task.1, task.3).map_err(|e| ("query", e))
        }
    });
    match outcome {
        Ok(b) => b,
        Err((ph, WasmErr::TimedOut)) => {
            evict_wasm_session_async(&mut guard);
            timeout_batch(format!("wasm {ph} timed out (120ms)"))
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
    verified: PreVerifiedExecution,
) -> Result<PluginInvokeResult, PluginError> {
    let exec_err = |m: &str| PluginError::Execution(m.into());
    if !verified.matches_plugin(&plugin.id) {
        return Err(exec_err("pre-verified execution token plugin_id mismatch"));
    }
    if requires_core_grant(plugin) && non_empty(grant_id).is_none() {
        return Err(PluginError::Execution(format!(
            "explicit Core grant required for non-pure WASM plugin `{}`",
            plugin.id
        )));
    }
    let (deadline, rem_ms) = (verified.deadline(), verified.budget_ms());
    let PluginKind::Wasm {
        manifest_path,
        host_binary,
        ..
    } = &plugin.kind
    else {
        return Err(exec_err("not a WASM plugin"));
    };
    let bin = host_binary
        .as_deref()
        .ok_or_else(|| exec_err("sparkflow-wasm-host binary not available"))?;
    if !is_valid_host_binary(bin) {
        return Err(exec_err("invalid sparkflow-wasm-host binary path"));
    }
    if Instant::now() >= deadline || core.is_shutting_down() {
        return Err(PluginError::TimedOut { timeout_ms: rem_ms });
    }
    let slot = core
        .wasm_session_slot(bin, &plugin.id)
        .ok_or_else(|| exec_err("WASM session slot unavailable"))?;
    let mut guard = try_lock_until(&slot, deadline, || core.is_shutting_down())
        .ok_or(PluginError::TimedOut { timeout_ms: rem_ms })?;
    let outcome = ensure_registered_slot(&mut guard, bin, core, plugin, deadline).and_then(|s| {
        if core.is_shutting_down() {
            Err(("invoke", WasmErr::TimedOut))
        } else {
            s.invoke(plugin, manifest_path, req, grant_id, deadline)
                .map_err(|e| ("invoke", e))
        }
    });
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
        *slot = Some(WasmHostSession::connect(core, bin, deadline).map_err(|e| ("connect", e))?);
    }
    let s = slot.as_mut().expect("session inserted");
    if !s.registered.contains(&plugin.id) {
        s.register(plugin, deadline).map_err(|e| ("register", e))?;
        s.registered.insert(plugin.id.clone());
    }
    Ok(s)
}

/// Performs one per-syscall deadline-bounded JSON RPC (`P1-2`), closing the stream on error.
fn rpc(stream: &mut WasmStream, req: &Value, deadline: Instant) -> Result<Value, WasmErr> {
    match rpc_json_with_deadline(stream, req, MAX_FRAME, deadline) {
        Ok(val) => Ok(val),
        Err(FrameRpcError::TimedOut) => {
            close_stream(stream);
            Err(WasmErr::TimedOut)
        }
        Err(FrameRpcError::FrameTooLarge { limit }) => {
            close_stream(stream);
            Err(WasmErr::Transport(format!("frame > {limit} bytes")))
        }
        Err(FrameRpcError::Io(err)) => {
            close_stream(stream);
            Err(WasmErr::Transport(err.to_string()))
        }
        Err(FrameRpcError::Protocol(msg)) => {
            close_stream(stream);
            Err(WasmErr::Transport(msg))
        }
    }
}

/// Verifies the peer identity BEFORE transmitting the one-time `Hello { token }`
/// frame (`P1-9`). On verification failure, closes the stream immediately without
/// writing a single byte of the session token.
fn handshake_authenticated_stream<F>(
    mut stream: WasmStream,
    verify_peer: F,
    token_bytes: Vec<u8>,
    deadline: Instant,
) -> Result<WasmStream, WasmErr>
where
    F: FnOnce(&WasmStream) -> Result<(), String>,
{
    if let Err(reason) = verify_peer(&stream) {
        close_stream(&mut stream);
        return Err(WasmErr::Rejected(reason));
    }
    let hello = json!({ "Hello": { "token": token_bytes, "session_id": Vec::<u8>::new() } });
    match rpc(&mut stream, &hello, deadline) {
        Ok(r) if r.get("Accepted").is_some() => Ok(stream),
        Ok(r) => {
            close_stream(&mut stream);
            let msg = r.pointer("/Rejected/reason").and_then(Value::as_str);
            Err(WasmErr::Rejected(msg.unwrap_or("rejected").into()))
        }
        Err(e) => {
            close_stream(&mut stream);
            Err(e)
        }
    }
}

fn wait_for_stream(
    ep: &Path,
    #[cfg(unix)] owned: &OwnedSocketDir,
    child: &mut Child,
    core: &BridgeCore,
    deadline: Instant,
) -> Result<WasmStream, WasmErr> {
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if core.is_shutting_down() || rem.is_zero() {
            return Err(WasmErr::TimedOut);
        }
        #[cfg(unix)]
        match connect_unix_stream_with_deadline(ep, deadline) {
            Ok(mut s) => match verify_unix_wasm_peer(&s, owned, child) {
                Ok(()) => return Ok(s),
                Err(reason) if reason.contains("permissions too permissive") => {
                    // Brief microsecond race between `UnixListener::bind` and `chmod(0o600)`.
                    close_stream(&mut s);
                }
                Err(reason) => {
                    close_stream(&mut s);
                    return Err(WasmErr::Rejected(reason));
                }
            },
            Err(err) if err.kind() == io::ErrorKind::TimedOut => return Err(WasmErr::TimedOut),
            Err(_) => {}
        }
        #[cfg(windows)]
        if let Ok(mut s) =
            sparkflow_core_control_plane::windows_pipe::NamedPipeStream::connect_or_wait(
                ep,
                rem.min(Duration::from_millis(20)),
            )
        {
            let expected_pid = child.id();
            let peer_pid = s.pipe_server_pid().map_err(|e| {
                close_stream(&mut s);
                WasmErr::Transport(format!("failed to verify wasm-host pipe server PID: {e}"))
            })?;
            if peer_pid != expected_pid {
                close_stream(&mut s);
                return Err(WasmErr::Rejected(format!(
                    "wasm-host pipe server PID mismatch: expected {expected_pid}, got {peer_pid}"
                )));
            }
            return Ok(s);
        }
        if let Ok(Some(st)) = child.try_wait() {
            return Err(WasmErr::Transport(format!("exited ({st})")));
        }
        let rem2 = deadline.saturating_duration_since(Instant::now());
        if rem2.is_zero() {
            return Err(WasmErr::TimedOut);
        }
        #[cfg(unix)]
        thread::sleep(rem2.min(Duration::from_millis(3)));
    }
}

impl WasmHostSession {
    fn connect(core: &BridgeCore, bin: &Path, deadline: Instant) -> Result<Self, WasmErr> {
        let tr = |e: String| WasmErr::Transport(e);
        if Instant::now() >= deadline || core.is_shutting_down() {
            return Err(WasmErr::TimedOut);
        }
        // P1-6: Reserve child + reaper slots UPFRONT BEFORE creating OS resources!
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut reservation = core.reserve_child_slot().map_err(|e| tr(e.to_string()))?;
        let (tok_hex, _) = SessionToken::generate().map_err(|e| tr(e.to_string()))?;
        let tok = decode_hex_32(&tok_hex).ok_or_else(|| tr("bad token".into()))?;
        #[cfg(unix)]
        let (socket_dir, ep) = {
            let base =
                fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| PathBuf::from("/tmp"));
            create_atomic_private_wasm_socket_in(&base).map_err(|e| tr(e.to_string()))?
        };
        #[cfg(windows)]
        let ep = random_windows_pipe_path()?;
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
            let root = sparkflow_platform_windows::trusted_roots::system_windows_dir()
                .or_else(|| sparkflow_core_kernel::verified_windows_system_root().ok())
                .ok_or_else(|| tr("verified Windows system root unavailable".into()))?;
            let r = root.to_string_lossy().into_owned();
            cmd.env("SystemRoot", &r)
                .env("PATH", format!(r"{r}\System32;{r}"));
        }
        let child = match cmd.spawn() {
            Ok(child) => child,
            Err(e) => {
                #[cfg(unix)]
                {
                    let slot = reservation.take_cleanup_slot();
                    let dir = socket_dir.clone();
                    submit_cleanup_reserved(slot, move || remove_owned_socket_dir(&dir));
                }
                return Err(tr(e.to_string()));
            }
        };
        #[cfg(unix)]
        let on_reaped: Option<Box<dyn FnOnce() + Send + 'static>> = {
            let dir = socket_dir.clone();
            Some(Box::new(move || remove_owned_socket_dir(&dir)))
        };
        #[cfg(not(unix))]
        let on_reaped = None;
        let (mut child, pid_guard) = core
            .bind_child_slot(reservation, child, on_reaped)
            .map_err(|e| tr(e.to_string()))?;
        let handshaked = wait_for_stream(
            &ep,
            #[cfg(unix)]
            &socket_dir,
            &mut child,
            core,
            deadline,
        )
        .and_then(|stream| {
            handshake_authenticated_stream(
                stream,
                |s| {
                    #[cfg(unix)]
                    {
                        verify_unix_wasm_peer(s, &socket_dir, &mut child)
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = s;
                        Ok(())
                    }
                },
                tok,
                deadline,
            )
        });
        match handshaked {
            Ok(stream) => Ok(Self {
                pid_guard,
                child,
                stream,
                session_token: tok_hex,
                #[cfg(unix)]
                socket_dir,
                registered: HashSet::new(),
                query_seq: 0,
                invoke_seq: 0,
            }),
            Err(err) => {
                #[cfg(unix)]
                reap_connect_child_async(child, pid_guard, socket_dir);
                #[cfg(not(unix))]
                reap_connect_child_async(child, pid_guard);
                Err(err)
            }
        }
    }

    fn register(&mut self, p: &InstalledPlugin, dl: Instant) -> Result<(), WasmErr> {
        if Instant::now() >= dl {
            return Err(WasmErr::TimedOut);
        }
        let f = p
            .trust
            .integrity
            .wasm_package
            .as_ref()
            .ok_or_else(|| WasmErr::Rejected("missing frozen WASM package bytes".into()))?;
        let (manifest, hash, _) = build_wasm_wire_manifest_and_hash(
            &p.id,
            &p.trust.signer,
            &f.manifest_bytes,
            &f.wasm_bytes,
        )
        .map_err(|e| WasmErr::Rejected(e.to_string()))?;
        if hash != f.workflow_hash {
            return Err(WasmErr::Rejected(
                "plugin package integrity mismatch (modified after scan)".into(),
            ));
        }
        let req = json!({
            "Register": {
                "plugin_id": p.id, "wasm": f.wasm_bytes.as_ref(), "manifest": manifest,
                "expected_workflow_hash": hash,
                "dependency_lock_hash": p.trust.dependency_lock_sha256,
                "policy_version": p.trust.policy_version,
                "declared_effect": effect_to_wire_str(p.trust.effect),
            }
        });
        let reply = rpc(&mut self.stream, &req, dl)?;
        if reply.as_str() == Some("Registered") {
            return Ok(());
        }
        let err = reply
            .pointer("/Error/message")
            .and_then(Value::as_str)
            .unwrap_or("register failed");
        Err(WasmErr::Rejected(err.into()))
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
        let rem = dl.saturating_duration_since(Instant::now()).as_millis();
        let rem_ms = rem.clamp(1, MAX_SCRIPT_TIMEOUT_MS as u128) as u32;
        let qwire =
            json!({ "Query": { "plugin_id": p.id, "request": qreq, "timeout_ms": rem_ms } });
        let reply = rpc(&mut self.stream, &qwire, dl)?;
        if let Some(m) = reply.pointer("/Error/message").and_then(Value::as_str) {
            return Err(WasmErr::Rejected(m.into()));
        }
        let q = reply
            .get("Query")
            .ok_or_else(|| WasmErr::Rejected("bad reply".into()))?;
        if q.get("stale").and_then(Value::as_bool) == Some(true) {
            return Ok(PluginQueryBatch::default());
        }
        let raw: Vec<Wire> = q
            .get("items")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        if Instant::now() >= dl {
            return Err(WasmErr::TimedOut);
        }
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
                let arg = Some(PluginArg::Single(title.clone()));
                simple_rich_item(p, id, title, sub, arg, true, vars)
            })
            .collect();
        if Instant::now() >= dl {
            return Err(WasmErr::TimedOut);
        }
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

        let (cap_name, declared_params, params_pairs, effect_str, sensitive, batch, cross_boundary) =
            if manifest.capabilities.is_empty() {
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
                (
                    "pure.compute".into(),
                    &[][..],
                    pairs,
                    effect_to_wire_str(primary_effect),
                    p.trust.sensitive,
                    p.trust.batch,
                    p.trust.cross_boundary_write,
                )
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
                            .or_else(|| {
                                (k == "query" && !req.query.is_empty()).then_some(&req.query)
                            })
                            .unwrap_or(d);
                        (k.clone(), v.clone())
                    })
                    .collect();
                let cap_floor = capability_floor_execution_effect(&claim.name);
                let eff = max_exec_effect(
                    primary_effect,
                    max_exec_effect(ExecutionEffect::Reversible, cap_floor),
                );
                let eff_sensitive = p.trust.sensitive
                    || claim.sensitive
                    || is_inherently_sensitive_capability(&claim.name);
                (
                    claim.name.clone(),
                    claim.parameters.as_slice(),
                    pairs,
                    effect_to_wire_str(eff),
                    eff_sensitive,
                    p.trust.batch,
                    p.trust.cross_boundary_write,
                )
            };

        let module_hash = canonical_module_hash(&frozen.wasm_bytes);
        let grant_id = non_empty(grant_id);
        let approved_grants = match grant_id {
            Some(gid) => {
                let ctx = ApprovedGrantV2Context {
                    grant_id: gid,
                    workflow_id: &p.id,
                    module_hash: &module_hash,
                    workflow_hash: &frozen.workflow_hash,
                    dependency_lock_hash: &p.trust.dependency_lock_sha256,
                    policy_version: &p.trust.policy_version,
                    signer: &p.trust.signer,
                    capability: &cap_name,
                    resource_scope: &resource_scope,
                    effect: effect_str,
                    sensitive,
                    batch,
                    cross_boundary_write: cross_boundary,
                };
                vec![
                    mint_approved_grant_token_v2(
                        &self.session_token,
                        &ctx,
                        declared_params,
                        &params_pairs,
                    )
                    .map_err(|e| WasmErr::Transport(e.to_string()))?,
                ]
            }
            None => Vec::new(),
        };

        let wire_req = json!({
            "Invoke": {
                "plugin_id": p.id,
                "request": { "request_id": request_id, "capability": cap_name, "parameters": params_pairs, "cancel_token": Value::Null },
                "grant_id": grant_id, "effect": effect_str, "sensitive": sensitive, "batch": batch,
                "cross_boundary_write": cross_boundary, "resource": resource_scope,
                "expected_workflow_hash": frozen.workflow_hash,
                "dependency_lock_hash": p.trust.dependency_lock_sha256,
                "policy_version": p.trust.policy_version, "approved_grants": approved_grants,
            }
        });
        let reply = rpc(&mut self.stream, &wire_req, dl)?;
        if Instant::now() >= dl {
            return Err(WasmErr::TimedOut);
        }
        if let Some(msg) = reply.pointer("/Error/message").and_then(Value::as_str) {
            return Err(WasmErr::Rejected(msg.to_owned()));
        }
        let raw_events = reply
            .pointer("/Invoke/events")
            .cloned()
            .ok_or_else(|| WasmErr::Rejected("unexpected invoke reply".into()))?;
        let parsed: Vec<WireExecutionEvent> = serde_json::from_value(raw_events)
            .map_err(|e| WasmErr::Rejected(format!("malformed invoke events: {e}")))?;
        if Instant::now() >= dl {
            return Err(WasmErr::TimedOut);
        }
        let (mut events, mut outputs, mut completed_ok) =
            (Vec::with_capacity(parsed.len()), Vec::new(), None);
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
        if Instant::now() >= dl {
            return Err(WasmErr::TimedOut);
        }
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

fn max_exec_effect(a: ExecutionEffect, b: ExecutionEffect) -> ExecutionEffect {
    let rank = |e: ExecutionEffect| match e {
        ExecutionEffect::Pure => 0_u8,
        ExecutionEffect::Reversible => 1,
        ExecutionEffect::Compensable => 2,
        ExecutionEffect::Irreversible => 3,
    };
    if rank(b) > rank(a) { b } else { a }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugins::PluginRegistry;
    #[cfg(unix)]
    use std::io::{Read, Write};

    fn quota_vals(p: &InstalledPlugin) -> [u64; 5] {
        let PluginKind::Wasm {
            manifest_path: mp, ..
        } = &p.kind
        else {
            panic!()
        };
        let q = &build_wasm_register_manifest(p, mp).unwrap()["quota"];
        [
            q["max_memory_bytes"].as_u64().unwrap(),
            q["max_fuel"].as_u64().unwrap(),
            q["max_output_bytes"].as_u64().unwrap(),
            q["max_duration_ms"].as_u64().unwrap(),
            q["max_concurrent_requests"].as_u64().unwrap(),
        ]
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
        assert_eq!(
            (st.keyword.as_str(), quota_vals(st)),
            ("unit", [1_048_576, 2_000_000, 65_536, 120, 4])
        );
        let tmp = tempfile::tempdir().unwrap();
        let kd = tmp.path().join("k");
        std::fs::create_dir_all(&kd).unwrap();
        std::fs::write(kd.join("plugin.wasm"), b"\0asm\x01\0\0\0").unwrap();
        let m = r#"{"id":"wasm.k","version":"1.0.0","signer":"s","capabilities":[],"quota":{"max-memory-bytes":16777216,"max-fuel":2000000,"max-output-bytes":65536,"max-duration-ms":500,"max-concurrent-requests":4}}"#;
        std::fs::write(kd.join("manifest.json"), m).unwrap();
        let r1 = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
        assert_eq!(
            quota_vals(&r1.plugins()[0]),
            [16_777_216, 2_000_000, 65_536, 120, 4]
        );
        let s = br#"{"id":"w.s","quota":{"max_memory_bytes":16777216,"max_fuel":2000000,"max_output_bytes":65536,"max_duration_ms":90,"max_concurrent_requests":4}}"#;
        let q2 = parse_wasm_manifest(s).unwrap().quota.unwrap();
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
    #[test]
    fn unverified_unix_peer_never_receives_session_token_bytes() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::{UnixListener, UnixStream};

        // 1. Direct handshake guard: failing peer verifier closes stream with ZERO bytes sent.
        let (client, mut rogue_server) = UnixStream::pair().unwrap();
        rogue_server
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let secret_token = vec![0xA5_u8; 32];
        let err = handshake_authenticated_stream(
            client,
            |_| Err("wasm-host peer PID mismatch: expected 111, got 222".into()),
            secret_token,
            Instant::now() + Duration::from_secs(1),
        )
        .expect_err("unverified peer must be rejected before Hello");
        assert!(matches!(err, WasmErr::Rejected(ref m) if m.contains("PID mismatch")));
        let mut sniffed = Vec::new();
        let _ = rogue_server.read_to_end(&mut sniffed);
        assert!(
            sniffed.is_empty(),
            "session token MUST NEVER be sent to unverified peer (leaked {} bytes)",
            sniffed.len()
        );

        // 2. Live Unix socket with wrong peer (exited child OR overly permissive socket OR wrong SO_PEERCRED PID).
        let tmp = tempfile::tempdir().unwrap();
        let (owned, sock_path) = create_atomic_private_wasm_socket_in(tmp.path()).unwrap();
        let listener = UnixListener::bind(&sock_path).unwrap();
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o644)).unwrap();
        let mut dead_child = Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let _ = dead_child.wait();

        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
            let mut buf = Vec::new();
            let _ = s.read_to_end(&mut buf);
            buf
        });
        let stream = UnixStream::connect(&sock_path).unwrap();
        let err = handshake_authenticated_stream(
            stream,
            |s| verify_unix_wasm_peer(s, &owned, &mut dead_child),
            vec![0x5A_u8; 32],
            Instant::now() + Duration::from_secs(1),
        )
        .expect_err("wrong/dead peer must fail verification before token write");
        assert!(matches!(err, WasmErr::Rejected(_)));
        let received = srv.join().unwrap();
        assert!(
            received.is_empty(),
            "rogue listener received {} bytes instead of 0",
            received.len()
        );
        remove_owned_socket_dir(&owned);
    }

    #[cfg(unix)]
    #[test]
    fn rpc_rejects_late_and_fragmented_frames_finishing_past_deadline() {
        use std::os::unix::net::UnixStream;
        let (mut c1, mut srv) = UnixStream::pair().unwrap();
        let peer = thread::spawn(move || {
            let mut h = [0_u8; 4];
            srv.read_exact(&mut h).unwrap();
            let mut b = vec![0_u8; u32::from_be_bytes(h) as usize];
            srv.read_exact(&mut b).unwrap();
            let r = br#""Pong-slow-drip-payload""#;
            let mut framed = Vec::with_capacity(4 + r.len());
            framed.extend_from_slice(&(r.len() as u32).to_be_bytes());
            framed.extend_from_slice(r);
            for byte in framed {
                thread::sleep(Duration::from_millis(20));
                if srv.write_all(&[byte]).is_err() {
                    break;
                }
            }
        });
        let t0 = Instant::now();
        let dl = t0 + Duration::from_millis(70);
        assert!(matches!(
            rpc(&mut c1, &json!("Ping"), dl),
            Err(WasmErr::TimedOut)
        ));
        assert!(t0.elapsed() < Duration::from_millis(160));
        peer.join().unwrap();
    }
}
