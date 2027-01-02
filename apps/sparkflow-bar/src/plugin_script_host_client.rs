//! Cross-platform `sparkflow-script-host` IPC session lifecycle (Unix UDS &
//! Windows Named Pipe), graceful `Cancel` + disconnect teardown (`P1-4`),
//! per-syscall remaining-deadline RPC (`P1-2`), OS-level `read_only_sandbox`
//! on pure queries (`P0-3`), and HMAC-SHA256 `CoreGrantToken` invoke RPC
//! (`P0-3`, `P1-8`, `#![forbid(unsafe_code)]`).

use std::collections::BTreeMap;
use std::io;
#[cfg(unix)]
use std::net::Shutdown;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;
use sparkflow_core_protocol::decode_bounded_json;

use super::ScriptHostOutcome;
use super::plugin_script_grant;
use super::{
    interp_args, kill_reaped_child_group, kill_unreaped_process_tree, sanitized_env,
    script_host_env, script_spec_for, validate_interp_and_script,
};
use crate::plugins::PluginQueryBatch;
use crate::plugins::plugin_exec::{
    BridgeCore, ChildPidGuard, ExecTask, StdoutJob, host_rpc_bounded_with_deadline, try_lock_until,
};
#[cfg(unix)]
use crate::plugins::plugin_integrity::plugin_interpreter::connect_unix_stream_with_deadline;
use crate::plugins::plugin_integrity::plugin_interpreter::{FrozenScriptFile, ResolvedInterpreter};
use crate::plugins::plugin_integrity::verify_script_package_and_interpreter_with_deadline;
use crate::plugins::plugin_invoke::{
    effect_to_wire_str, is_pure_query_eligible, requires_core_grant,
};
use crate::plugins::plugin_ipc_io::write_all_with_deadline;
use crate::plugins::plugin_reaper::submit_cleanup_reserved;
use crate::plugins::{
    InstalledPlugin, MAX_SCRIPT_TIMEOUT_MS, PluginError, non_empty, parse_alfred_batch,
};

const SCRIPT_HOST_REAP_GRACE: Duration = Duration::from_millis(150);

#[cfg(unix)]
type ScriptHostStream = std::os::unix::net::UnixStream;
#[cfg(windows)]
type ScriptHostStream = sparkflow_core_control_plane::windows_pipe::NamedPipeStream;

fn close_host_stream(stream: &mut ScriptHostStream) {
    #[cfg(unix)]
    let _ = stream.shutdown(Shutdown::Both);
    #[cfg(windows)]
    stream.cancel_and_close();
}

pub(crate) struct ScriptHostSession {
    pid_guard: ChildPidGuard,
    child: Child,
    stdin: Option<std::process::ChildStdin>,
    stream: Option<ScriptHostStream>,
    grant_mac_key: [u8; 32],
    seq: u64,
    reaped: bool,
}

impl ScriptHostSession {
    fn send_cancel_and_disconnect(&mut self, cancel_request_id: Option<&str>) {
        if let Some(mut stream) = self.stream.take() {
            if let Some(req_id) = cancel_request_id {
                let cancel = serde_json::json!({ "Cancel": { "request_id": req_id } });
                if let Ok(data) = serde_json::to_vec(&cancel)
                    && let Ok(len) = u32::try_from(data.len())
                {
                    let mut framed = Vec::with_capacity(4 + data.len());
                    framed.extend_from_slice(&len.to_be_bytes());
                    framed.extend_from_slice(&data);
                    let dl = Instant::now() + Duration::from_millis(5);
                    let _ = write_all_with_deadline(&mut stream, &framed, dl);
                }
            }
            close_host_stream(&mut stream);
        }
        // Closing stdin wakes `sparkflow-script-host`'s `spawn_stdin_eof_monitor`,
        // triggering `server.shutdown()` -> `CancelAllGuard` -> process-group/job kill.
        drop(self.stdin.take());
    }

    fn wait_grace_then_kill(&mut self) {
        if self.reaped {
            return;
        }
        let grace_deadline = Instant::now() + SCRIPT_HOST_REAP_GRACE;
        while Instant::now() < grace_deadline {
            match self.child.try_wait() {
                Ok(Some(_)) => {
                    self.reaped = true;
                    self.pid_guard.mark_reaped();
                    return;
                }
                Ok(None) => thread::sleep(Duration::from_millis(5)),
                Err(_) => break,
            }
        }
        kill_unreaped_process_tree(&mut self.child);
        self.reaped = true;
        self.pid_guard.mark_reaped();
    }

    fn teardown_graceful(mut self) {
        self.send_cancel_and_disconnect(None);
        self.wait_grace_then_kill();
    }
}

impl Drop for ScriptHostSession {
    fn drop(&mut self) {
        self.send_cancel_and_disconnect(None);
        self.wait_grace_then_kill();
    }
}

fn is_valid_script_host_bin(bin: &Path) -> bool {
    std::fs::symlink_metadata(bin).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
}

fn evict_script_session_async(
    slot: &mut Option<ScriptHostSession>,
    cancel_request_id: Option<String>,
) {
    if let Some(mut session) = slot.take() {
        session.send_cancel_and_disconnect(cancel_request_id.as_deref());
        let cleanup_slot = session.pid_guard.take_cleanup_slot();
        submit_cleanup_reserved(cleanup_slot, move || session.teardown_graceful());
    }
}

fn reap_script_child_async(
    mut child: Child,
    mut pid_guard: ChildPidGuard,
    direct_child_reaped: bool,
) {
    let cleanup_slot = pid_guard.take_cleanup_slot();
    submit_cleanup_reserved(cleanup_slot, move || {
        if direct_child_reaped {
            kill_reaped_child_group(child.id());
        } else {
            kill_unreaped_process_tree(&mut child);
        }
        pid_guard.mark_reaped();
        drop(pid_guard);
        drop(child);
    });
}

fn verify_echoed_request_id(resp: &Value, expected_req_id: &str) -> Result<(), &'static str> {
    if let Some(res) = resp.get("Result") {
        return if res.get("request_id").and_then(Value::as_str) == Some(expected_req_id) {
            Ok(())
        } else {
            Err("script-host Result reply request_id mismatch")
        };
    }
    if let Some(err) = resp.get("Error") {
        return if err.get("request_id").and_then(Value::as_str) == Some(expected_req_id) {
            Ok(())
        } else {
            Err("script-host Error reply request_id mismatch")
        };
    }
    Err("unexpected script-host reply")
}

fn classify_host_error_response<T>(resp: &Value) -> Option<ScriptHostOutcome<T>> {
    let err = resp.get("Error")?;
    let code = err.get("code").and_then(Value::as_str);
    let msg = err
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("script-host error")
        .to_owned();
    if code == Some("timeout") {
        Some(ScriptHostOutcome::TimedOut)
    } else {
        Some(ScriptHostOutcome::Rejected(msg))
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn invoke_via_script_host(
    core: &BridgeCore,
    plugin: &InstalledPlugin,
    resolved_interp: &ResolvedInterpreter,
    frozen_script: &FrozenScriptFile,
    argv: &[String],
    env: &BTreeMap<String, String>,
    grant_id: Option<&str>,
    deadline: Instant,
    drainer: &mpsc::SyncSender<StdoutJob>,
) -> ScriptHostOutcome<Vec<u8>> {
    let Some(bin) = core.script_host_binary.as_deref() else {
        return ScriptHostOutcome::HostBinaryUnavailable;
    };
    if !is_valid_script_host_bin(bin) {
        return ScriptHostOutcome::ProtocolError(format!(
            "configured sparkflow-script-host binary `{}` failed validation",
            bin.display()
        ));
    }
    if Instant::now() >= deadline || core.is_shutting_down() {
        return ScriptHostOutcome::TimedOut;
    }
    let Some(slot) = core.script_session_slot(&plugin.id) else {
        return ScriptHostOutcome::ProtocolError("script-host session slot unavailable".into());
    };
    let Some(mut guard) = try_lock_until(&slot, deadline, || core.is_shutting_down()) else {
        return ScriptHostOutcome::TimedOut;
    };
    if guard.is_none() {
        match connect_script_host(bin, &plugin.root_dir, deadline, core, drainer) {
            Ok(session) => *guard = Some(session),
            Err(outcome) => return outcome,
        }
    }
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() || core.is_shutting_down() {
        return ScriptHostOutcome::TimedOut;
    }
    let Some(s) = guard.as_mut() else {
        return ScriptHostOutcome::ProtocolError("missing script-host session".into());
    };
    let Ok(lock_hex) = plugin_script_grant::normalized_lock_hex(plugin) else {
        return ScriptHostOutcome::ProtocolError("invalid dependency lock hash".into());
    };
    let grant_token = if let Some(gid) = non_empty(grant_id) {
        match plugin_script_grant::mint_core_grant_token(
            &s.grant_mac_key,
            gid,
            plugin,
            resolved_interp,
            frozen_script,
            argv,
            None,
            env,
        ) {
            Ok(tok) => Some(tok),
            Err(err) => return ScriptHostOutcome::Rejected(err.to_string()),
        }
    } else {
        None
    };
    s.seq = s.seq.saturating_add(1);
    let req_id = format!("bar-invoke-{}", s.seq);
    // Reserve a small framing margin below `deadline` so normal slow-script
    // timeouts return a well-framed host `timeout` error without evicting the
    // warm `sparkflow-script-host` session (client still enforces hard `deadline`).
    let ms = rem
        .saturating_sub(Duration::from_millis(8))
        .as_millis()
        .clamp(1, MAX_SCRIPT_TIMEOUT_MS as u128) as u64;
    let is_pure_query_mode = !requires_core_grant(plugin) && grant_token.is_none();
    let request_mode = if is_pure_query_mode {
        "query"
    } else {
        "execute"
    };
    let req = serde_json::json!({
        "RunOneshot": {
            "request_id": req_id,
            "spec": {
                "program": resolved_interp.canonical_path.to_string_lossy(),
                "args": argv,
                "env": env,
                "query": Value::Null,
                "timeout_ms": ms,
                "quarantined": false,
                "enabled": true,
                "explicitly_allowed": false,
                "dependency_lock_hash": lock_hex,
                "signer": plugin.trust.signer,
                "policy_version": plugin_script_grant::SCRIPT_HOST_POLICY_VERSION,
                "grant_id": non_empty(grant_id),
                "effect": effect_to_wire_str(plugin.trust.effect),
                "request_mode": request_mode,
                "sensitive": plugin.trust.sensitive,
                "batch": plugin.trust.batch,
                "cross_boundary_write": plugin.trust.cross_boundary_write,
                "grant_token": grant_token,
                "read_only_sandbox": is_pure_query_mode,
            }
        }
    });
    let Some(stream) = s.stream.as_mut() else {
        evict_script_session_async(&mut guard, None);
        return ScriptHostOutcome::ProtocolError("script-host stream closed".into());
    };
    let rpc_res = host_rpc_bounded_with_deadline(stream, &req, 1024 * 1024, deadline);
    let resp = match rpc_res {
        Ok(resp) => resp,
        Err(PluginError::Io(ref e))
            if matches!(
                e.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ) =>
        {
            evict_script_session_async(&mut guard, Some(req_id));
            return ScriptHostOutcome::TimedOut;
        }
        Err(err) => {
            evict_script_session_async(&mut guard, Some(req_id));
            return if Instant::now() >= deadline {
                ScriptHostOutcome::TimedOut
            } else {
                ScriptHostOutcome::ProtocolError(err.to_string())
            };
        }
    };
    if Instant::now() >= deadline {
        evict_script_session_async(&mut guard, Some(req_id));
        return ScriptHostOutcome::TimedOut;
    }
    if let Err(reason) = verify_echoed_request_id(&resp, &req_id) {
        evict_script_session_async(&mut guard, Some(req_id));
        return ScriptHostOutcome::ProtocolError(reason.into());
    }
    if let Some(err_outcome) = classify_host_error_response(&resp) {
        return err_outcome;
    }
    let Some(res) = resp.get("Result") else {
        evict_script_session_async(&mut guard, None);
        return ScriptHostOutcome::ProtocolError("unexpected script-host invoke reply".into());
    };
    if res.pointer("/output/timed_out") == Some(&Value::Bool(true)) {
        return ScriptHostOutcome::TimedOut;
    }
    let status = res.pointer("/output/status").and_then(Value::as_i64);
    if status != Some(0) {
        return ScriptHostOutcome::ProtocolError(format!("script exited with status {:?}", status));
    }
    let Some(stdout_val) = res.pointer("/output/stdout").cloned() else {
        return ScriptHostOutcome::ProtocolError("missing stdout in script-host reply".into());
    };
    match serde_json::from_value::<Vec<u8>>(stdout_val) {
        Ok(bytes) => {
            if Instant::now() >= deadline || core.is_shutting_down() {
                ScriptHostOutcome::TimedOut
            } else {
                ScriptHostOutcome::Completed(bytes)
            }
        }
        Err(err) => ScriptHostOutcome::ProtocolError(err.to_string()),
    }
}

pub(crate) fn try_script_host(
    core: &BridgeCore,
    task: &ExecTask,
    timeout: Duration,
    drainer: &mpsc::SyncSender<StdoutJob>,
) -> ScriptHostOutcome<PluginQueryBatch> {
    if !is_pure_query_eligible(&task.0) {
        return ScriptHostOutcome::Rejected("non-pure plugin forbidden in query path".into());
    }
    let Some(bin) = core.script_host_binary.as_deref() else {
        return ScriptHostOutcome::HostBinaryUnavailable;
    };
    if !is_valid_script_host_bin(bin) {
        return ScriptHostOutcome::ProtocolError(format!(
            "configured sparkflow-script-host binary `{}` failed validation",
            bin.display()
        ));
    }
    let Some(spec) = script_spec_for(&task.0.kind) else {
        return ScriptHostOutcome::Completed(PluginQueryBatch::default());
    };
    let deadline = task
        .3
        .min(Instant::now() + timeout.min(Duration::from_millis(MAX_SCRIPT_TIMEOUT_MS)));
    if Instant::now() >= deadline || core.is_stale(task.2) || core.is_shutting_down() {
        return ScriptHostOutcome::TimedOut;
    }
    let resolved_interp = match verify_script_package_and_interpreter_with_deadline(
        &task.0,
        spec.interpreter,
        deadline,
    ) {
        Ok(r) => r,
        Err(PluginError::TimedOut { .. }) => return ScriptHostOutcome::TimedOut,
        Err(err) => return ScriptHostOutcome::Rejected(err.to_string()),
    };
    if Instant::now() >= deadline || core.is_stale(task.2) || core.is_shutting_down() {
        return ScriptHostOutcome::TimedOut;
    }
    let Some(slot) = core.script_session_slot(&task.0.id) else {
        return ScriptHostOutcome::ProtocolError("script-host session slot unavailable".into());
    };
    let Some(mut guard) = try_lock_until(&slot, deadline, || {
        core.is_stale(task.2) || core.is_shutting_down()
    }) else {
        return ScriptHostOutcome::TimedOut;
    };
    if guard.is_none() {
        match connect_script_host(bin, &task.0.root_dir, deadline, core, drainer) {
            Ok(session) => *guard = Some(session),
            Err(outcome) => return outcome,
        }
    }
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() || core.is_stale(task.2) || core.is_shutting_down() {
        return ScriptHostOutcome::TimedOut;
    }
    let frozen_script = match FrozenScriptFile::materialize(&task.0) {
        Ok(f) => f,
        Err(err) => return ScriptHostOutcome::Rejected(err.to_string()),
    };
    if let Err(err) = validate_interp_and_script(spec.interpreter, frozen_script.path()) {
        return ScriptHostOutcome::Rejected(err.to_string());
    }
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() || core.is_stale(task.2) || core.is_shutting_down() {
        return ScriptHostOutcome::TimedOut;
    }
    let Ok(lock_hex) = plugin_script_grant::normalized_lock_hex(&task.0) else {
        return ScriptHostOutcome::ProtocolError("invalid dependency lock hash".into());
    };
    let Some(s) = guard.as_mut() else {
        return ScriptHostOutcome::ProtocolError("missing script-host session".into());
    };
    s.seq = s.seq.saturating_add(1);
    let req_id = format!("bar-{}", s.seq);
    let ms = rem
        .saturating_sub(Duration::from_millis(8))
        .as_millis()
        .clamp(1, MAX_SCRIPT_TIMEOUT_MS as u128) as u64;
    let env = match sanitized_env(&task.0.id, &task.1) {
        Ok(env) => env,
        Err(err) => return ScriptHostOutcome::Rejected(err.to_string()),
    };
    let req = serde_json::json!({ "RunOneshot": {
        "request_id": req_id,
        "spec": {
            "program": resolved_interp.canonical_path.to_string_lossy(),
            "args": interp_args(spec.interpreter, frozen_script.path(), spec.args),
            "env": env,
            "query": task.1,
            "timeout_ms": ms,
            "quarantined": false,
            "enabled": true,
            "explicitly_allowed": false,
            "dependency_lock_hash": lock_hex,
            "signer": task.0.trust.signer,
            "policy_version": plugin_script_grant::SCRIPT_HOST_POLICY_VERSION,
            "effect": "pure",
            "request_mode": "query",
            "sensitive": false,
            "batch": false,
            "cross_boundary_write": false,
            "read_only_sandbox": true,
        }
    }});
    let Some(stream) = s.stream.as_mut() else {
        evict_script_session_async(&mut guard, None);
        return ScriptHostOutcome::ProtocolError("script-host stream closed".into());
    };
    let rpc_res = host_rpc_bounded_with_deadline(stream, &req, 1024 * 1024, deadline);
    drop(frozen_script);
    let resp = match rpc_res {
        Ok(resp) => resp,
        Err(PluginError::Io(ref e))
            if matches!(
                e.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ) =>
        {
            evict_script_session_async(&mut guard, Some(req_id));
            return ScriptHostOutcome::TimedOut;
        }
        Err(err) => {
            evict_script_session_async(&mut guard, Some(req_id));
            return if Instant::now() >= deadline {
                ScriptHostOutcome::TimedOut
            } else {
                ScriptHostOutcome::ProtocolError(err.to_string())
            };
        }
    };
    if Instant::now() >= deadline || core.is_stale(task.2) || core.is_shutting_down() {
        return ScriptHostOutcome::TimedOut;
    }
    if let Err(reason) = verify_echoed_request_id(&resp, &req_id) {
        evict_script_session_async(&mut guard, Some(req_id));
        return ScriptHostOutcome::ProtocolError(reason.into());
    }
    if let Some(err_outcome) = classify_host_error_response(&resp) {
        return err_outcome;
    }
    let Some(res) = resp.get("Result") else {
        evict_script_session_async(&mut guard, None);
        return ScriptHostOutcome::ProtocolError("unexpected script-host query reply".into());
    };
    if res.pointer("/output/timed_out") == Some(&Value::Bool(true)) {
        return ScriptHostOutcome::TimedOut;
    }
    let status = res.pointer("/output/status").and_then(Value::as_i64);
    if status != Some(0) {
        return ScriptHostOutcome::ProtocolError(format!("script exited with status {:?}", status));
    }
    let Some(stdout_val) = res.pointer("/output/stdout").cloned() else {
        return ScriptHostOutcome::ProtocolError(
            "missing stdout in script-host query reply".into(),
        );
    };
    let Ok(bytes) = serde_json::from_value::<Vec<u8>>(stdout_val) else {
        return ScriptHostOutcome::ProtocolError("failed to decode stdout payload".into());
    };
    if Instant::now() >= deadline || core.is_stale(task.2) || core.is_shutting_down() {
        return ScriptHostOutcome::TimedOut;
    }
    let batch = parse_alfred_batch(&task.0.id, &bytes).unwrap_or_default();
    if Instant::now() >= deadline || core.is_stale(task.2) || core.is_shutting_down() {
        return ScriptHostOutcome::TimedOut;
    }
    ScriptHostOutcome::Completed(batch)
}

fn connect_host_stream<T>(
    endpoint: &Path,
    child_pid: u32,
    deadline: Instant,
) -> Result<ScriptHostStream, ScriptHostOutcome<T>> {
    #[cfg(unix)]
    {
        let _ = child_pid;
        connect_unix_stream_with_deadline(endpoint, deadline).map_err(|e| {
            if e.kind() == io::ErrorKind::TimedOut {
                ScriptHostOutcome::TimedOut
            } else {
                ScriptHostOutcome::ProtocolError(e.to_string())
            }
        })
    }
    #[cfg(windows)]
    {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(ScriptHostOutcome::TimedOut);
        }
        let mut s = sparkflow_core_control_plane::windows_pipe::NamedPipeStream::connect_or_wait(
            endpoint, rem,
        )
        .map_err(|e| {
            if Instant::now() >= deadline {
                ScriptHostOutcome::TimedOut
            } else {
                ScriptHostOutcome::ProtocolError(e.to_string())
            }
        })?;
        let peer_pid = s.pipe_server_pid().map_err(|e| {
            close_host_stream(&mut s);
            ScriptHostOutcome::ProtocolError(format!(
                "failed to verify script-host pipe server PID: {e}"
            ))
        })?;
        if peer_pid != child_pid {
            close_host_stream(&mut s);
            return Err(ScriptHostOutcome::Rejected(format!(
                "script-host pipe server PID mismatch: expected {child_pid}, got {peer_pid}"
            )));
        }
        Ok(s)
    }
}

fn connect_script_host<T>(
    bin: &Path,
    plugin_root: &Path,
    deadline: Instant,
    core: &BridgeCore,
    drainer: &mpsc::SyncSender<StdoutJob>,
) -> Result<ScriptHostSession, ScriptHostOutcome<T>> {
    if Instant::now() >= deadline || core.is_shutting_down() {
        return Err(ScriptHostOutcome::TimedOut);
    }
    let reservation = core
        .reserve_child_slot()
        .map_err(|e| ScriptHostOutcome::ProtocolError(e.to_string()))?;
    let mut cmd = Command::new(bin);
    cmd.current_dir(plugin_root)
        .env_clear()
        .envs(script_host_env())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let child = cmd
        .spawn()
        .map_err(|e| ScriptHostOutcome::ProtocolError(e.to_string()))?;
    let (mut child, pid_guard) = core
        .bind_child_slot(reservation, child, None)
        .map_err(|e| ScriptHostOutcome::ProtocolError(e.to_string()))?;
    let stdin = child.stdin.take();
    let Some(out) = child.stdout.take() else {
        drop(stdin);
        reap_script_child_async(child, pid_guard, false);
        return Err(ScriptHostOutcome::ProtocolError(
            "script-host missing stdout".into(),
        ));
    };
    let (line_tx, line_rx) = mpsc::sync_channel(1);
    if drainer.try_send(StdoutJob::Line(out, line_tx)).is_err() {
        drop(stdin);
        reap_script_child_async(child, pid_guard, false);
        return Err(ScriptHostOutcome::ProtocolError(
            "drainer queue full".into(),
        ));
    }
    let line = loop {
        if core.is_shutting_down() {
            drop(stdin);
            reap_script_child_async(child, pid_guard, false);
            return Err(ScriptHostOutcome::TimedOut);
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            drop(stdin);
            reap_script_child_async(child, pid_guard, false);
            return Err(ScriptHostOutcome::TimedOut);
        }
        match line_rx.recv_timeout(rem.min(Duration::from_millis(5))) {
            Ok(Ok(l)) if !l.trim().is_empty() => break l,
            Ok(_) => {
                drop(stdin);
                reap_script_child_async(child, pid_guard, false);
                return Err(ScriptHostOutcome::ProtocolError(
                    "script-host closed stdout before endpoint handshake".into(),
                ));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if let Ok(Some(_)) = child.try_wait() {
                    pid_guard.mark_reaped();
                    drop(stdin);
                    reap_script_child_async(child, pid_guard, true);
                    return Err(ScriptHostOutcome::ProtocolError(
                        "script-host exited before endpoint handshake".into(),
                    ));
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                drop(stdin);
                reap_script_child_async(child, pid_guard, false);
                return Err(ScriptHostOutcome::ProtocolError(
                    "script-host drainer disconnected".into(),
                ));
            }
        }
    };
    if Instant::now() >= deadline || core.is_shutting_down() {
        drop(stdin);
        reap_script_child_async(child, pid_guard, false);
        return Err(ScriptHostOutcome::TimedOut);
    }
    let child_pid = child.id();
    let connected =
        (|| -> Result<(ScriptHostStream, [u8; 32]), ScriptHostOutcome<T>> {
            let ep: Value = decode_bounded_json(line.as_bytes(), 8 * 1024)
                .map_err(|e| ScriptHostOutcome::ProtocolError(e.to_string()))?;
            let sock_str = ep.get("socket").and_then(Value::as_str).ok_or_else(|| {
                ScriptHostOutcome::ProtocolError("missing socket in endpoint".into())
            })?;
            let token_str = ep.get("token").and_then(Value::as_str).ok_or_else(|| {
                ScriptHostOutcome::ProtocolError("missing token in endpoint".into())
            })?;
            let grant_mac_key = plugin_script_grant::derive_grant_mac_key(token_str)
                .map_err(|e| ScriptHostOutcome::ProtocolError(e.to_string()))?;
            let mut s = connect_host_stream(Path::new(sock_str), child_pid, deadline)?;
            let req = serde_json::json!({ "Handshake": { "token": token_str } });
            let ack = host_rpc_bounded_with_deadline(&mut s, &req, 1024 * 1024, deadline).map_err(
                |e| match e {
                    PluginError::Io(ref io_e)
                        if matches!(
                            io_e.kind(),
                            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                        ) =>
                    {
                        ScriptHostOutcome::TimedOut
                    }
                    other => ScriptHostOutcome::ProtocolError(other.to_string()),
                },
            )?;
            if ack.pointer("/Handshake/accepted") == Some(&Value::Bool(true)) {
                Ok((s, grant_mac_key))
            } else {
                close_host_stream(&mut s);
                Err(ScriptHostOutcome::Rejected(
                    "script-host rejected handshake".into(),
                ))
            }
        })();
    match connected {
        Ok((stream, grant_mac_key)) => Ok(ScriptHostSession {
            child,
            stdin,
            stream: Some(stream),
            grant_mac_key,
            seq: 0,
            pid_guard,
            reaped: false,
        }),
        Err(err) => {
            drop(stdin);
            reap_script_child_async(child, pid_guard, false);
            Err(err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::verify_echoed_request_id;
    use serde_json::json;

    #[test]
    fn echoed_request_id_check_accepts_exact_match_and_rejects_mismatch() {
        let ok_res = json!({ "Result": { "request_id": "bar-invoke-7", "output": {} } });
        assert!(verify_echoed_request_id(&ok_res, "bar-invoke-7").is_ok());

        let stale_res = json!({ "Result": { "request_id": "bar-invoke-6", "output": {} } });
        assert!(verify_echoed_request_id(&stale_res, "bar-invoke-7").is_err());

        let missing_res = json!({ "Result": { "output": {} } });
        assert!(verify_echoed_request_id(&missing_res, "bar-invoke-7").is_err());

        let ok_err = json!({ "Error": { "request_id": "bar-3", "message": "denied" } });
        assert!(verify_echoed_request_id(&ok_err, "bar-3").is_ok());

        let stale_err = json!({ "Error": { "request_id": "bar-2", "message": "denied" } });
        assert!(verify_echoed_request_id(&stale_err, "bar-3").is_err());

        let missing_err = json!({ "Error": { "request_id": null, "message": "denied" } });
        assert!(verify_echoed_request_id(&missing_err, "bar-3").is_err());
    }
}
