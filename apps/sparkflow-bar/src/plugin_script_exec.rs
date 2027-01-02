//! Warm-path script execution: per-plugin `sparkflow-script-host` UDS transport,
//! direct OS-process fallback, and real script/workflow invocation with process-group/tree
//! termination and scrubbed environment (`#![forbid(unsafe_code)]`, `bar-hot-path-pure`).

use std::collections::BTreeMap;
use std::io::Read;
#[cfg(unix)]
use std::io::{self, BufRead};
#[cfg(unix)]
use std::net::Shutdown;
use std::path::Path;
#[cfg(windows)]
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

#[cfg(unix)]
use serde_json::Value;
#[cfg(unix)]
use sparkflow_core_protocol::decode_bounded_json;

use super::{BridgeCore, ChildPidGuard, ExecTask, StdoutJob};
#[cfg(unix)]
use super::{host_rpc_bounded, try_lock_until};
#[cfg(unix)]
use crate::plugins::plugin_integrity::plugin_interpreter::connect_unix_stream_with_deadline;
use crate::plugins::plugin_integrity::plugin_interpreter::{FrozenScriptFile, ResolvedInterpreter};
use crate::plugins::plugin_integrity::{
    PreVerifiedExecution, verify_script_package_and_interpreter,
};
use crate::plugins::plugin_invoke::{sanitize_invoke_variables, var_env_name};
use crate::plugins::plugin_reaper::submit_cleanup;
use crate::plugins::{
    ALLOWED_INTERPRETERS, InstalledPlugin, MAX_SCRIPT_TIMEOUT_MS, MAX_STDOUT_BYTES, PluginError,
    PluginInvokeRequest, PluginKind, PluginQueryBatch, non_empty, parse_alfred_batch,
};

#[cfg(unix)]
const MAX_HOST_LINE_BYTES: u64 = 8 * 1024;

#[cfg(unix)]
pub(super) struct ScriptHostSession {
    child: Child,
    stream: std::os::unix::net::UnixStream,
    seq: u64,
    _pid_guard: ChildPidGuard,
}

#[cfg(unix)]
impl Drop for ScriptHostSession {
    fn drop(&mut self) {
        let _ = self.stream.shutdown(Shutdown::Both);
        kill_process_tree(&mut self.child);
    }
}

#[cfg(not(unix))]
pub(super) struct ScriptHostSession;

#[derive(Clone, Copy)]
pub(super) struct ScriptExecSpec<'a> {
    pub(super) interpreter: &'a str,
    pub(super) args: &'a [String],
}

pub(super) fn script_spec_for(kind: &PluginKind) -> Option<ScriptExecSpec<'_>> {
    match kind {
        PluginKind::ScriptFilter {
            interpreter, args, ..
        } => Some(ScriptExecSpec {
            interpreter: interpreter.as_str(),
            args: args.as_slice(),
        }),
        PluginKind::Workflow {
            script: Some(s), ..
        } => Some(ScriptExecSpec {
            interpreter: s.interpreter.as_str(),
            args: s.args.as_slice(),
        }),
        PluginKind::Workflow { script: None, .. } | PluginKind::Wasm { .. } => None,
    }
}

#[cfg(unix)]
fn evict_script_session_async(slot: &mut Option<ScriptHostSession>) {
    if let Some(session) = slot.take() {
        let _ = session.stream.shutdown(Shutdown::Both);
        submit_cleanup(move || drop(session));
    }
}

#[cfg(unix)]
fn reap_script_child_async(mut child: Child, pid_guard: ChildPidGuard) {
    submit_cleanup(move || {
        kill_process_tree(&mut child);
        drop(pid_guard);
    });
}

fn reap_direct_child_async(
    mut child: Child,
    pid_guard: ChildPidGuard,
    frozen_script: FrozenScriptFile,
) {
    submit_cleanup(move || {
        kill_process_tree(&mut child);
        drop(pid_guard);
        drop(frozen_script);
    });
}

fn reap_pid_async(child_pid: u32, pid_guard: ChildPidGuard, frozen_script: FrozenScriptFile) {
    submit_cleanup(move || {
        kill_pid_tree(child_pid);
        drop(pid_guard);
        drop(frozen_script);
    });
}

fn drain_stdout_bounded(
    out_rx: &mpsc::Receiver<Result<Vec<u8>, PluginError>>,
    drain_wait: Duration,
    is_cancelled: impl Fn() -> bool,
    timed_out: impl Fn() -> PluginError,
) -> Result<Vec<u8>, PluginError> {
    let drain_deadline = Instant::now() + drain_wait;
    loop {
        if is_cancelled() {
            return Err(timed_out());
        }
        let rem = drain_deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(timed_out());
        }
        match out_rx.recv_timeout(rem.min(Duration::from_millis(5))) {
            Ok(Ok(bytes)) => return Ok(bytes),
            Ok(Err(err)) => return Err(err),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return Err(timed_out()),
        }
    }
}

pub(super) fn run_script_direct(
    core: &BridgeCore,
    task: &ExecTask,
    drainer: &mpsc::SyncSender<StdoutJob>,
) -> Result<PluginQueryBatch, PluginError> {
    run_script_direct_inner(core, task, drainer, None)
}

fn run_script_direct_inner(
    core: &BridgeCore,
    task: &ExecTask,
    drainer: &mpsc::SyncSender<StdoutJob>,
    preverified_interp: Option<ResolvedInterpreter>,
) -> Result<PluginQueryBatch, PluginError> {
    let Some(spec) = script_spec_for(&task.0.kind) else {
        return Ok(PluginQueryBatch::default());
    };
    if !ALLOWED_INTERPRETERS.contains(&spec.interpreter) {
        return Err(PluginError::DisallowedInterpreter(
            spec.interpreter.to_owned(),
        ));
    }
    let rem_now = || task.3.saturating_duration_since(Instant::now());
    let budget_ms = rem_now()
        .as_millis()
        .clamp(1, MAX_SCRIPT_TIMEOUT_MS as u128) as u64;
    let timed_out = || PluginError::TimedOut {
        timeout_ms: budget_ms,
    };
    if rem_now().is_zero() || core.is_stale(task.2) || core.is_shutting_down() {
        return Err(timed_out());
    }
    let resolved_interp = match preverified_interp {
        Some(r) => r,
        None => verify_script_package_and_interpreter(&task.0, spec.interpreter)?,
    };
    if rem_now().is_zero() || core.is_stale(task.2) || core.is_shutting_down() {
        return Err(timed_out());
    }
    let frozen_script = FrozenScriptFile::materialize(&task.0)?;
    if rem_now().is_zero() || core.is_stale(task.2) || core.is_shutting_down() {
        return Err(timed_out());
    }
    let reservation = core.reserve_child_slot()?;
    let mut cmd = Command::new(&resolved_interp.canonical_path);
    cmd.args(interp_args(
        spec.interpreter,
        frozen_script.path(),
        spec.args,
    ))
    .arg(&task.1)
    .current_dir(&task.0.root_dir)
    .env_clear()
    .envs(sanitized_env(&task.0.id, &task.1))
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd.spawn()?;
    let child_pid = child.id();
    let pid_guard = core.bind_child_slot(reservation, &mut child)?;
    let Some(stdout) = child.stdout.take() else {
        reap_direct_child_async(child, pid_guard, frozen_script);
        return Err(PluginError::Execution("no stdout".into()));
    };
    let (out_tx, out_rx) = mpsc::sync_channel(1);
    if drainer.try_send(StdoutJob::All(stdout, out_tx)).is_err() {
        reap_direct_child_async(child, pid_guard, frozen_script);
        return Err(PluginError::Execution("drainer queue full".into()));
    }
    let exited_ok = loop {
        if core.is_stale(task.2) || core.is_shutting_down() {
            reap_direct_child_async(child, pid_guard, frozen_script);
            return Ok(PluginQueryBatch::default());
        }
        match child.try_wait() {
            Ok(Some(status)) => break status.success(),
            Ok(None) => {}
            Err(err) => {
                reap_direct_child_async(child, pid_guard, frozen_script);
                return Err(err.into());
            }
        }
        let rem = rem_now();
        if rem.is_zero() {
            reap_direct_child_async(child, pid_guard, frozen_script);
            return Err(timed_out());
        }
        thread::sleep(rem.min(Duration::from_millis(2)));
    };
    let bytes = match out_rx.try_recv() {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(err)) => {
            reap_pid_async(child_pid, pid_guard, frozen_script);
            return Err(err);
        }
        Err(mpsc::TryRecvError::Disconnected) => {
            reap_pid_async(child_pid, pid_guard, frozen_script);
            return Err(timed_out());
        }
        Err(mpsc::TryRecvError::Empty) => {
            let drain_wait = rem_now().min(Duration::from_millis(10));
            if drain_wait.is_zero() {
                reap_pid_async(child_pid, pid_guard, frozen_script);
                return Err(timed_out());
            }
            match drain_stdout_bounded(
                &out_rx,
                drain_wait,
                || core.is_stale(task.2) || core.is_shutting_down(),
                timed_out,
            ) {
                Ok(bytes) => bytes,
                Err(err) => {
                    reap_pid_async(child_pid, pid_guard, frozen_script);
                    return Err(err);
                }
            }
        }
    };
    drop(pid_guard);
    drop(frozen_script);
    if !exited_ok || core.is_stale(task.2) || core.is_shutting_down() {
        return Ok(PluginQueryBatch::default());
    }
    parse_alfred_batch(&task.0.id, &bytes)
}

pub(crate) fn invoke_script_plugin(
    core: &BridgeCore,
    plugin: &InstalledPlugin,
    req: &PluginInvokeRequest,
    grant_id: Option<&str>,
    verified: PreVerifiedExecution,
    drainer: &mpsc::SyncSender<StdoutJob>,
) -> Result<Vec<u8>, PluginError> {
    let Some(spec) = script_spec_for(&plugin.kind) else {
        return Err(PluginError::Execution(format!(
            "plugin `{}` has no script entrypoint",
            plugin.id
        )));
    };
    if !ALLOWED_INTERPRETERS.contains(&spec.interpreter) {
        return Err(PluginError::DisallowedInterpreter(
            spec.interpreter.to_owned(),
        ));
    }
    let (deadline, budget_ms, resolved_interp) =
        verified.take_interpreter(plugin, spec.interpreter)?;
    let rem_now = || deadline.saturating_duration_since(Instant::now());
    let timed_out = || PluginError::TimedOut {
        timeout_ms: budget_ms,
    };
    if rem_now().is_zero() {
        return Err(timed_out());
    }
    let vars = sanitize_invoke_variables(&req.variables)?;
    let query_env = if !req.query.is_empty() {
        req.query.as_str()
    } else {
        req.arg.as_str()
    };
    let mut env = sanitized_env(&plugin.id, query_env);
    for (k, v) in &vars {
        if let Some(env_key) = var_env_name(k) {
            env.insert(env_key, v.clone());
        }
    }
    let vars_json =
        serde_json::to_string(&vars).map_err(|e| PluginError::Execution(e.to_string()))?;
    env.insert("SPARKFLOW_VARIABLES_JSON".into(), vars_json);
    if let Some(modifier) = non_empty(req.modifier.as_deref()) {
        env.insert("SPARKFLOW_MODIFIER".into(), modifier.to_owned());
    }
    if let Some(gid) = non_empty(grant_id) {
        env.insert("SPARKFLOW_GRANT_ID".into(), gid.to_owned());
    }
    if rem_now().is_zero() {
        return Err(timed_out());
    }
    let frozen_script = FrozenScriptFile::materialize(plugin)?;
    if rem_now().is_zero() {
        return Err(timed_out());
    }
    let reservation = core.reserve_child_slot()?;
    let mut cmd = Command::new(&resolved_interp.canonical_path);
    cmd.args(interp_args(
        spec.interpreter,
        frozen_script.path(),
        spec.args,
    ));
    if !req.args.is_empty() {
        cmd.args(&req.args);
    } else if !req.arg.is_empty() {
        cmd.arg(&req.arg);
    } else if !req.query.is_empty() {
        cmd.arg(&req.query);
    }
    cmd.current_dir(&plugin.root_dir)
        .env_clear()
        .envs(env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd.spawn()?;
    let child_pid = child.id();
    let pid_guard = core.bind_child_slot(reservation, &mut child)?;
    let Some(stdout) = child.stdout.take() else {
        reap_direct_child_async(child, pid_guard, frozen_script);
        return Err(PluginError::Execution("no stdout".into()));
    };
    let (out_tx, out_rx) = mpsc::sync_channel(1);
    if drainer.try_send(StdoutJob::All(stdout, out_tx)).is_err() {
        reap_direct_child_async(child, pid_guard, frozen_script);
        return Err(PluginError::Execution("drainer queue full".into()));
    }
    let status = loop {
        if core.is_shutting_down() {
            reap_direct_child_async(child, pid_guard, frozen_script);
            return Err(PluginError::Execution("plugin bridge shutting down".into()));
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(err) => {
                reap_direct_child_async(child, pid_guard, frozen_script);
                return Err(err.into());
            }
        }
        let rem = rem_now();
        if rem.is_zero() {
            reap_direct_child_async(child, pid_guard, frozen_script);
            return Err(timed_out());
        }
        thread::sleep(rem.min(Duration::from_millis(2)));
    };
    let bytes = match out_rx.try_recv() {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(err)) => {
            reap_pid_async(child_pid, pid_guard, frozen_script);
            return Err(err);
        }
        Err(mpsc::TryRecvError::Disconnected) => {
            reap_pid_async(child_pid, pid_guard, frozen_script);
            return Err(timed_out());
        }
        Err(mpsc::TryRecvError::Empty) => {
            let drain_wait = rem_now().min(Duration::from_millis(10));
            if drain_wait.is_zero() {
                reap_pid_async(child_pid, pid_guard, frozen_script);
                return Err(timed_out());
            }
            match drain_stdout_bounded(&out_rx, drain_wait, || core.is_shutting_down(), timed_out) {
                Ok(bytes) => bytes,
                Err(err) => {
                    reap_pid_async(child_pid, pid_guard, frozen_script);
                    return Err(err);
                }
            }
        }
    };
    drop(pid_guard);
    drop(frozen_script);
    if !status.success() {
        return Err(PluginError::Execution(format!(
            "script plugin `{}` exited with {status}",
            plugin.id
        )));
    }
    Ok(bytes)
}

#[cfg(unix)]
pub(super) fn try_script_host(
    core: &BridgeCore,
    task: &ExecTask,
    timeout: Duration,
    drainer: &mpsc::SyncSender<StdoutJob>,
) -> Option<PluginQueryBatch> {
    let bin = core.script_host_binary.as_deref()?;
    let spec = script_spec_for(&task.0.kind)?;
    let deadline = task
        .3
        .min(Instant::now() + timeout.min(Duration::from_millis(MAX_SCRIPT_TIMEOUT_MS)));
    if Instant::now() >= deadline || core.is_stale(task.2) || core.is_shutting_down() {
        return Some(PluginQueryBatch::default());
    }
    let Ok(resolved_interp) = verify_script_package_and_interpreter(&task.0, spec.interpreter)
    else {
        return Some(PluginQueryBatch::default());
    };
    if Instant::now() >= deadline || core.is_stale(task.2) || core.is_shutting_down() {
        return Some(PluginQueryBatch::default());
    }
    let host_res: Option<PluginQueryBatch> = (|| {
        // Outer map lock is held strictly for O(1) lookup and released before session lock/I/O.
        let slot = core.script_session_slot(&task.0.id)?;
        let Some(mut guard) = try_lock_until(&slot, deadline, || {
            core.is_stale(task.2) || core.is_shutting_down()
        }) else {
            return Some(PluginQueryBatch::default());
        };
        if guard.is_none() {
            match connect_script_host(bin, deadline, core, drainer) {
                Some(session) => *guard = Some(session),
                None => {
                    return (Instant::now() >= deadline || core.is_shutting_down())
                        .then(PluginQueryBatch::default);
                }
            }
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() || core.is_stale(task.2) || core.is_shutting_down() {
            return Some(PluginQueryBatch::default());
        }
        let Ok(frozen_script) = FrozenScriptFile::materialize(&task.0) else {
            return Some(PluginQueryBatch::default());
        };
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() || core.is_stale(task.2) || core.is_shutting_down() {
            return Some(PluginQueryBatch::default());
        }
        let s = guard.as_mut()?;
        s.seq = s.seq.saturating_add(1);
        let ms = rem.as_millis().clamp(1, MAX_SCRIPT_TIMEOUT_MS as u128) as u64;
        let req = serde_json::json!({ "QueryAlfredFilter": {
            "request_id": format!("bar-{}", s.seq),
            "spec": {
                "program": resolved_interp.canonical_path.to_string_lossy(),
                "args": interp_args(spec.interpreter, frozen_script.path(), spec.args),
                "env": sanitized_env(&task.0.id, &task.1),
                "query": task.1, "timeout_ms": ms,
                "quarantined": false, "enabled": true, "explicitly_allowed": false
            }
        }});
        if s.stream.set_read_timeout(Some(rem)).is_err()
            || s.stream.set_write_timeout(Some(rem)).is_err()
        {
            evict_script_session_async(&mut guard);
            return None;
        }
        let rpc_res = host_rpc_bounded(&mut s.stream, &req, 1024 * 1024);
        drop(frozen_script);
        let Ok(resp) = rpc_res else {
            evict_script_session_async(&mut guard);
            return Some(PluginQueryBatch::default());
        };
        let res = resp.get("Result")?;
        if res.pointer("/output/timed_out") == Some(&Value::Bool(true)) {
            return Some(PluginQueryBatch::default());
        }
        let bytes = serde_json::to_vec(res.get("alfred")?).ok()?;
        Some(parse_alfred_batch(&task.0.id, &bytes).unwrap_or_default())
    })();
    if let Some(batch) = host_res {
        return Some(batch);
    }
    if Instant::now() >= task.3 || core.is_stale(task.2) || core.is_shutting_down() {
        return Some(PluginQueryBatch::default());
    }
    Some(run_script_direct_inner(core, task, drainer, Some(resolved_interp)).unwrap_or_default())
}

#[cfg(not(unix))]
pub(super) fn try_script_host(
    core: &BridgeCore,
    _task: &ExecTask,
    _timeout: Duration,
    _drainer: &mpsc::SyncSender<StdoutJob>,
) -> Option<PluginQueryBatch> {
    let _ = core.script_host_binary.as_deref()?;
    None
}

#[cfg(unix)]
fn connect_script_host(
    bin: &Path,
    deadline: Instant,
    core: &BridgeCore,
    drainer: &mpsc::SyncSender<StdoutJob>,
) -> Option<ScriptHostSession> {
    use std::os::unix::process::CommandExt;
    if Instant::now() >= deadline || core.is_shutting_down() {
        return None;
    }
    let reservation = core.reserve_child_slot().ok()?;
    let mut cmd = Command::new(bin);
    cmd.env_clear()
        .envs(script_host_env())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0);
    let mut child = cmd.spawn().ok()?;
    let pid_guard = core.bind_child_slot(reservation, &mut child).ok()?;
    let Some(out) = child.stdout.take() else {
        reap_script_child_async(child, pid_guard);
        return None;
    };
    let (line_tx, line_rx) = mpsc::sync_channel(1);
    if drainer.try_send(StdoutJob::Line(out, line_tx)).is_err() {
        reap_script_child_async(child, pid_guard);
        return None;
    }
    let line = loop {
        if core.is_shutting_down() {
            reap_script_child_async(child, pid_guard);
            return None;
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            reap_script_child_async(child, pid_guard);
            return None;
        }
        match line_rx.recv_timeout(rem.min(Duration::from_millis(5))) {
            Ok(Ok(l)) if !l.trim().is_empty() => break l,
            Ok(_) => {
                reap_script_child_async(child, pid_guard);
                return None;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if let Ok(Some(_)) = child.try_wait() {
                    reap_script_child_async(child, pid_guard);
                    return None;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                reap_script_child_async(child, pid_guard);
                return None;
            }
        }
    };
    if Instant::now() >= deadline || core.is_shutting_down() {
        reap_script_child_async(child, pid_guard);
        return None;
    }
    let stream = (|| -> Option<std::os::unix::net::UnixStream> {
        let ep: Value = decode_bounded_json(line.as_bytes(), 8 * 1024).ok()?;
        let sock_path = Path::new(ep.get("socket")?.as_str()?);
        let mut s = connect_unix_stream_with_deadline(sock_path, deadline).ok()?;
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return None;
        }
        let hs = Some(rem.max(Duration::from_millis(1)));
        s.set_read_timeout(hs).ok()?;
        s.set_write_timeout(hs).ok()?;
        let req = serde_json::json!({ "Handshake": { "token": ep.get("token")?.as_str()? } });
        let ack = host_rpc_bounded(&mut s, &req, 1024 * 1024).ok()?;
        (ack.pointer("/Handshake/accepted") == Some(&Value::Bool(true))).then_some(s)
    })();
    if let Some(stream) = stream {
        return Some(ScriptHostSession {
            child,
            stream,
            seq: 0,
            _pid_guard: pid_guard,
        });
    }
    reap_script_child_async(child, pid_guard);
    None
}

pub(super) fn interp_args(interp: &str, script: &Path, extra: &[String]) -> Vec<String> {
    let mut args: Vec<String> = match interp {
        "pwsh" => vec!["-NoProfile".into(), "-File".into()],
        "cmd" => vec!["/C".into()],
        "python3" => vec!["-I".into(), "-B".into(), "-S".into()],
        _ => Vec::new(),
    };
    let raw = script.to_string_lossy();
    let script_arg = if cfg!(windows) {
        raw.strip_prefix(r"\\?\")
            .filter(|r| !r.starts_with(r"UNC\"))
            .unwrap_or(&raw)
            .to_owned()
    } else {
        raw.into_owned()
    };
    args.push(script_arg);
    args.extend(extra.iter().cloned());
    args
}

/// Returns the strict scrubbed environment allowlist for `sparkflow-script-host`:
/// controlled `PATH`, `LANG`, `LC_ALL`, and safe `TMPDIR` — zero inherited ambient secrets.
#[cfg_attr(not(any(unix, test)), allow(dead_code))]
pub(crate) fn script_host_env() -> BTreeMap<String, String> {
    let path = if cfg!(target_os = "macos") {
        "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
    } else {
        "/usr/bin:/bin:/usr/local/bin"
    };
    let tmpdir = std::fs::canonicalize(std::env::temp_dir())
        .ok()
        .filter(|p| p.is_dir())
        .and_then(|p| p.to_str().map(str::to_owned))
        .filter(|s| !s.is_empty() && !s.contains('\0') && !s.chars().any(char::is_control))
        .unwrap_or_else(|| "/tmp".to_owned());
    BTreeMap::from([
        ("PATH".into(), path.to_owned()),
        ("LANG".into(), "C.UTF-8".into()),
        ("LC_ALL".into(), "C.UTF-8".into()),
        ("TMPDIR".into(), tmpdir),
    ])
}

/// Resolves the `%SystemRoot%`-anchored absolute `System32\taskkill.exe` path
/// so Windows process-tree termination never relies on bare `PATH` lookup.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn resolved_windows_taskkill_path() -> String {
    sparkflow_core_kernel::trusted_windows_system_exe(r"System32\taskkill.exe")
}

/// Terminates an OS process group (Unix) or process tree (Windows) by PID without
/// blocking on mutexes, allowing `WarmPluginBridge::drop` to unblock wedged I/O.
pub(super) fn kill_pid_tree(pid: u32) {
    #[cfg(unix)]
    if pid > 1 {
        let kill_bin = if Path::new("/bin/kill").exists() {
            "/bin/kill"
        } else {
            "kill"
        };
        let _ = Command::new(kill_bin)
            .args(["-s", "KILL", "--", &format!("-{pid}")])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = Command::new(kill_bin)
            .args(["-s", "KILL", "--", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(windows)]
    if pid > 0 {
        let taskkill = resolved_windows_taskkill_path();
        let taskkill_path = Path::new(&taskkill);
        if sparkflow_core_kernel::validate_windows_system_executable(taskkill_path).is_ok() {
            let _ = Command::new(taskkill_path)
                .args(["/T", "/F", "/PID", &pid.to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

/// Terminates the child's entire process group (Unix) or process tree (Windows)
/// using safe OS primitives so grandchildren can never survive as orphans.
pub(super) fn kill_process_tree(child: &mut Child) {
    kill_pid_tree(child.id());
    let _ = child.kill();
    let _ = child.wait();
}

pub(super) fn sanitized_env(plugin_id: &str, query_arg: &str) -> BTreeMap<String, String> {
    #[cfg(windows)]
    {
        let root = sparkflow_platform_windows::trusted_roots::system_windows_dir()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| r"C:\Windows".to_owned());
        let mut path_parts = vec![format!(r"{root}\System32"), root.clone()];
        let mut git_roots: Vec<PathBuf> =
            sparkflow_platform_windows::trusted_roots::program_files_dirs()
                .into_iter()
                .map(|p| p.join("Git"))
                .collect();
        let fallback_git = PathBuf::from(r"C:\Program Files\Git");
        if git_roots.is_empty() {
            git_roots.push(fallback_git);
        }
        for git_root in git_roots {
            for sub in ["cmd", "bin", r"usr\bin"] {
                let dir = git_root.join(sub);
                if std::fs::symlink_metadata(&dir)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
                {
                    let s = dir.to_string_lossy().into_owned();
                    if !path_parts.contains(&s) {
                        path_parts.push(s);
                    }
                }
            }
        }
        let temp_dir = std::env::temp_dir().to_string_lossy().into_owned();
        BTreeMap::from([
            ("PATH".into(), path_parts.join(";")),
            ("SystemRoot".into(), root.clone()),
            ("COMSPEC".into(), format!(r"{root}\System32\cmd.exe")),
            ("PATHEXT".into(), ".COM;.EXE;.BAT;.CMD".into()),
            ("TEMP".into(), temp_dir.clone()),
            ("TMP".into(), temp_dir),
            ("PYTHONUTF8".into(), "1".into()),
            ("PYTHONIOENCODING".into(), "utf-8".into()),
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

pub(super) fn read_bounded_stdout(
    stdout: std::process::ChildStdout,
) -> Result<Vec<u8>, PluginError> {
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
pub(super) fn read_bounded_line(stdout: std::process::ChildStdout) -> io::Result<String> {
    let mut reader = io::BufReader::new(stdout.take(MAX_HOST_LINE_BYTES));
    let mut line = String::new();
    reader.read_line(&mut line)?;
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugins::{PluginRegistry, WarmPluginBridge};
    #[cfg(unix)]
    use std::fs;

    #[cfg(unix)]
    #[test]
    fn timeout_clamps_to_120ms_and_kills_grandchild_process_group() {
        let tmp = tempfile::tempdir().expect("tmp");
        let dir = tmp.path().join("orphan-check");
        fs::create_dir_all(&dir).expect("mkdir");
        let pid_file = tmp.path().join("grandchild.pid");
        fs::write(dir.join("hang.sh"), format!("#!/bin/sh\n/bin/sleep 30 </dev/null >/dev/null 2>&1 &\nprintf '%s' \"$!\" > \"{}\"\nwait\n", pid_file.display())).expect("script");
        fs::write(dir.join("plugin.json"), r#"{"id":"hang.pg","name":"Hang","keyword":"hg","script":"hang.sh","interpreter":"/bin/sh","timeout_ms":500}"#).expect("manifest");
        let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
        assert!(
            matches!(reg.plugins()[0].kind, PluginKind::ScriptFilter { timeout, .. } if timeout == Duration::from_millis(120))
        );
        let bridge = WarmPluginBridge::with_options(reg, 2, None);
        let t0 = Instant::now();
        assert!(
            bridge
                .query_sync_bounded("hg test", 1, Duration::from_millis(500))
                .is_empty()
        );
        assert!(t0.elapsed() < Duration::from_millis(350));
        if let Ok(raw_pid) = fs::read_to_string(&pid_file)
            && !raw_pid.trim().is_empty()
        {
            let pid_str = raw_pid.trim();
            let mut alive = true;
            for _ in 0..25 {
                alive = Command::new("/bin/kill")
                    .args(["-0", pid_str])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success());
                if !alive {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            assert!(
                !alive,
                "grandchild pid {pid_str} survived process-group kill!"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn hung_script_host_does_not_block_drop_or_parallel_plugins() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().expect("tmp");
        let fake_host = tmp.path().join("fake-script-host");
        fs::write(&fake_host, "#!/bin/sh\n/bin/sleep 30\n").expect("fake host");
        fs::set_permissions(&fake_host, fs::Permissions::from_mode(0o755)).expect("chmod");

        let d1 = tmp.path().join("p1");
        fs::create_dir_all(&d1).expect("mkdir");
        fs::write(
            d1.join("run.sh"),
            "#!/bin/sh\nprintf '{\"items\":[{\"uid\":\"a\",\"title\":\"A\"}]}'\n",
        )
        .expect("s1");
        fs::write(d1.join("plugin.json"), r#"{"id":"p1.slow","name":"P1","keyword":"shg","script":"run.sh","interpreter":"/bin/sh","timeout_ms":120}"#).expect("m1");

        let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
        let bridge = WarmPluginBridge::with_options(reg, 2, Some(fake_host));
        let t0 = Instant::now();
        let res = bridge.query_sync_bounded("shg hi", 1, Duration::from_millis(120));
        assert!(res.is_empty());
        assert!(t0.elapsed() < Duration::from_millis(450));

        // Fire an async query against the hung script host, then drop immediately.
        bridge.query_async("shg drop", 2, std::sync::Arc::new(|_, _| {}));
        thread::sleep(Duration::from_millis(20));
        let drop_start = Instant::now();
        drop(bridge);
        assert!(
            drop_start.elapsed() < Duration::from_millis(500),
            "WarmPluginBridge::drop hung for {:?} on wedged script host!",
            drop_start.elapsed()
        );
    }

    #[test]
    fn starter_uuid_generator_workflow_executes_and_produces_fresh_uuid_v4() {
        let ex = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/plugins");
        let reg = PluginRegistry::scan_with_wasm_host(&ex, None);
        let p = reg
            .plugins()
            .iter()
            .find(|p| p.id == "starter.uuid-generator")
            .expect("uuid");
        assert!(
            p.keyword == "uuid"
                && matches!(
                    p.kind,
                    PluginKind::Workflow {
                        script: Some(_),
                        ..
                    }
                )
        );
        let py_bin =
            crate::plugins::plugin_integrity::plugin_interpreter::resolve_controlled_interpreter(
                "python3",
            )
            .expect("controlled python3")
            .canonical_path;
        let mut warmup = Command::new(&py_bin);
        warmup
            .args(["-I", "-B", "-S"])
            .arg(ex.join("uuid-generator/run.py"))
            .arg("warmup");
        if !cfg!(windows) {
            warmup
                .env_clear()
                .envs(sanitized_env("starter.uuid-generator", "warmup"));
        }
        let warm_t0 = Instant::now();
        let ok = warmup.output().is_ok_and(|o| o.status.success());
        let warm_elapsed = warm_t0.elapsed();
        assert!(ok, "python3 must execute uuid-generator warmup");
        if warm_elapsed > Duration::from_millis(120) {
            let _ = warmup.output();
        }
        let b = WarmPluginBridge::with_options(reg, 2, None);
        let mut r1 = PluginQueryBatch::default();
        for seq in 1..=8 {
            r1 = b.query_batch_sync_bounded("uuid sparkflow", seq, Duration::from_millis(120));
            if r1.items.len() == 3 {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        let mut r2 = PluginQueryBatch::default();
        for seq in 9..=16 {
            r2 = b.query_batch_sync_bounded("uuid", seq, Duration::from_millis(120));
            if r2.items.len() == 3 {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            r1.items.len() == 3 && r2.items.len() == 3,
            "uuid-generator expected 3 items each; r1={} r2={} py={} warm={:?}",
            r1.items.len(),
            r2.items.len(),
            py_bin.display(),
            warm_elapsed
        );
        let (u1, u2) = (&r1.items[0], &r2.items[0]);
        assert!(
            u1.meta.valid
                && u2.meta.valid
                && u1.search_item.title.len() == 36
                && u1.search_item.title.as_bytes()[14] == b'4'
                && u1.search_item.title != u2.search_item.title
        );
        assert_eq!(
            u1.meta.text.as_ref().and_then(|t| t.copy.as_deref()),
            Some(u1.search_item.title.as_str())
        );
        assert!(
            r1.items[1].search_item.title.len() == 12 && r1.items[2].search_item.title.len() == 64
        );
    }

    #[test]
    fn resolved_windows_taskkill_path_is_systemroot_anchored_and_validator_rejects_symlinks() {
        let path = resolved_windows_taskkill_path();
        assert_ne!(path.to_ascii_lowercase(), "taskkill");
        assert_ne!(path.to_ascii_lowercase(), "taskkill.exe");
        assert!(
            path.to_ascii_lowercase()
                .ends_with(r"\system32\taskkill.exe"),
            "expected SystemRoot-anchored System32\\taskkill.exe, got {path}"
        );
        let bytes = path.as_bytes();
        assert!(
            bytes.len() > 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && bytes[2] == b'\\',
            "expected absolute Windows drive path, got {path}"
        );

        let tmp = tempfile::tempdir().expect("tmp");
        let regular = tmp.path().join("taskkill.exe");
        std::fs::write(&regular, b"stub").expect("write regular");
        sparkflow_core_kernel::validate_windows_system_executable(&regular)
            .expect("regular non-symlink file passes");
        assert!(sparkflow_core_kernel::validate_windows_system_executable(tmp.path()).is_err());
        #[cfg(unix)]
        {
            let link = tmp.path().join("symlink_taskkill.exe");
            std::os::unix::fs::symlink(&regular, &link).expect("symlink");
            assert!(
                sparkflow_core_kernel::validate_windows_system_executable(&link).is_err(),
                "symlinked taskkill.exe must be rejected"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn parent_exit_zero_with_grandchild_holding_stdout_kills_grandchild_and_never_hangs_drop() {
        let tmp = tempfile::tempdir().expect("tmp");
        let dir = tmp.path().join("stdout-leak");
        fs::create_dir_all(&dir).expect("mkdir");
        let pid_file = tmp.path().join("leaked_grandchild.pid");
        // Parent prints partial output and exits 0 immediately while background grandchild
        // inherits stdout and keeps the pipe write-end open for 30s!
        fs::write(
            dir.join("leak.sh"),
            format!(
                "#!/bin/sh\nprintf 'partial'\n(/bin/sleep 30) &\nprintf '%s' \"$!\" > \"{}\"\nexit 0\n",
                pid_file.display()
            ),
        )
        .expect("script");
        fs::write(
            dir.join("plugin.json"),
            r#"{"id":"stdout.leak","name":"Leak","keyword":"lk","script":"leak.sh","interpreter":"/bin/sh","timeout_ms":120}"#,
        )
        .expect("manifest");
        let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
        let plugin = reg.plugins()[0].clone();
        let bridge = WarmPluginBridge::with_options(reg, 2, None);

        let _ = Command::new("/bin/sh").args(["-c", "true"]).status();
        let mut raw_pid = String::new();
        for _ in 0..4 {
            let t0 = Instant::now();
            let err = bridge
                .invoke_plugin(
                    &plugin,
                    &PluginInvokeRequest {
                        query: "go".into(),
                        ..Default::default()
                    },
                    None,
                    Duration::from_millis(120),
                )
                .expect_err("grandchild holding stdout must time out cleanly");
            assert!(
                matches!(err, PluginError::TimedOut { .. }),
                "expected TimedOut, got {err:?}"
            );
            assert!(
                t0.elapsed() < Duration::from_millis(450),
                "invoke took too long: {:?}",
                t0.elapsed()
            );
            if let Ok(content) = fs::read_to_string(&pid_file)
                && !content.trim().is_empty()
            {
                raw_pid = content;
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        let pid_str = raw_pid.trim();
        assert!(!pid_str.is_empty(), "grandchild pid must be recorded");
        let mut alive = true;
        for _ in 0..30 {
            alive = Command::new("/bin/kill")
                .args(["-0", pid_str])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            if !alive {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            !alive,
            "grandchild pid {pid_str} holding stdout survived timeout kill!"
        );

        let drop_start = Instant::now();
        drop(bridge);
        assert!(
            drop_start.elapsed() < Duration::from_millis(500),
            "WarmPluginBridge::drop hung for {:?} after stdout-holding grandchild!",
            drop_start.elapsed()
        );
    }

    #[test]
    fn script_host_env_contains_only_strict_allowlist_and_zero_ambient_secrets() {
        let env = script_host_env();
        let keys: Vec<&str> = env.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["LANG", "LC_ALL", "PATH", "TMPDIR"]);
        assert_eq!(env["LANG"], "C.UTF-8");
        assert_eq!(env["LC_ALL"], "C.UTF-8");
        assert!(!env["TMPDIR"].is_empty());
        if cfg!(target_os = "macos") {
            assert_eq!(
                env["PATH"],
                "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
            );
        } else {
            assert_eq!(env["PATH"], "/usr/bin:/bin:/usr/local/bin");
        }
    }

    #[cfg(unix)]
    #[test]
    fn connect_script_host_scrubs_ambient_secrets_from_child_environment() {
        let exe = std::env::current_exe().expect("current_exe");
        let out = Command::new(exe)
            .env("OPENAI_API_KEY", "sk-openai-secret")
            .env("ANTHROPIC_API_KEY", "sk-ant-secret")
            .env("AWS_SECRET_ACCESS_KEY", "aws-secret")
            .env("SPARKFLOW_INTERNAL_TOKEN", "sf-secret")
            .env("SPARKFLOW_SCRIPT_HOST_ENV_PROBE", "1")
            .args([
                "--exact",
                "plugins::plugin_exec::plugin_script_exec::tests::script_host_env_probe_inner",
            ])
            .output()
            .expect("spawn env probe");
        assert!(
            out.status.success(),
            "probe failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[cfg(unix)]
    #[test]
    fn script_host_env_probe_inner() {
        use std::os::unix::fs::PermissionsExt;
        if std::env::var_os("SPARKFLOW_SCRIPT_HOST_ENV_PROBE").is_none() {
            return;
        }
        let tmp = tempfile::tempdir().expect("tmp");
        let dump = tmp.path().join("host_env.txt");
        let fake_host = tmp.path().join("fake-script-host");
        fs::write(
            &fake_host,
            format!("#!/bin/sh\n/usr/bin/env > \"{}\"\nexit 1\n", dump.display()),
        )
        .expect("fake host");
        fs::set_permissions(&fake_host, fs::Permissions::from_mode(0o755)).expect("chmod");
        // Warm up first-run OS executable verification (e.g. macOS XProtect) before the 120ms query.
        let _ = Command::new(&fake_host).output();
        let _ = fs::remove_file(&dump);
        let dir = tmp.path().join("p1");
        fs::create_dir_all(&dir).expect("mkdir");
        fs::write(
            dir.join("run.sh"),
            "#!/bin/sh\nprintf '{\"items\":[{\"uid\":\"a\",\"title\":\"A\"}]}'\n",
        )
        .expect("script");
        fs::write(
            dir.join("plugin.json"),
            r#"{"id":"env.host","name":"EnvHost","keyword":"eh","script":"run.sh","interpreter":"/bin/sh"}"#,
        )
        .expect("manifest");
        let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
        let bridge = WarmPluginBridge::with_options(reg, 2, Some(fake_host));
        let mut captured = None;
        for seq in 1..=5_u64 {
            let _ = bridge.query_sync_bounded("eh hi", seq, Duration::from_millis(120));
            if let Ok(text) = fs::read_to_string(&dump)
                && !text.is_empty()
            {
                captured = Some(text);
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        let captured = captured.expect("env dump written by fake script host");
        for secret in [
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "AWS_SECRET_ACCESS_KEY",
            "SPARKFLOW_INTERNAL_TOKEN",
            "sk-openai-secret",
            "sk-ant-secret",
        ] {
            assert!(
                !captured.contains(secret),
                "ambient secret `{secret}` leaked to script host: {captured}"
            );
        }
        assert!(captured.contains("LANG=C.UTF-8"), "{captured}");
        assert!(captured.contains("LC_ALL=C.UTF-8"), "{captured}");
        assert!(captured.contains("TMPDIR="), "{captured}");
    }
}
