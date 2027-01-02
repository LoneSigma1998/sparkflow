//! Warm-path script execution: cross-platform (Unix UDS & Windows Named Pipe)
//! `sparkflow-script-host` delegation (`P0-3`, `P1-4`, `P1-8`), fail-closed
//! production admission with zero uncontrolled direct-exec fallback, reaped-PID-safe
//! process-group teardown, strict `120ms` deadline gates, and pinned interpreter
//! handles (`#![forbid(unsafe_code)]`).

#[path = "plugin_script_grant.rs"]
mod plugin_script_grant;
#[path = "plugin_script_host_client.rs"]
mod plugin_script_host_client;

use std::collections::BTreeMap;
use std::io::{self, BufRead, Read};
use std::path::Path;
#[cfg(windows)]
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use plugin_script_host_client::invoke_via_script_host;
pub(super) use plugin_script_host_client::{ScriptHostSession, try_script_host};

use super::{BridgeCore, ChildPidGuard, ExecTask, StdoutJob};
use crate::plugins::plugin_integrity::plugin_interpreter::{
    FrozenScriptFile, is_forbidden_batch_script, is_forbidden_cmd_interpreter,
};
use crate::plugins::plugin_integrity::{
    PreVerifiedExecution, verify_script_package_and_interpreter_with_deadline,
};
use crate::plugins::plugin_invoke::{
    is_pure_query_eligible, requires_core_grant, sanitize_invoke_variables, var_env_name,
};
use crate::plugins::plugin_reaper::submit_cleanup_reserved;
use crate::plugins::{
    ALLOWED_INTERPRETERS, InstalledPlugin, MAX_SCRIPT_TIMEOUT_MS, MAX_STDOUT_BYTES, PluginError,
    PluginInvokeRequest, PluginKind, PluginQueryBatch, non_empty, parse_alfred_batch,
};

const MAX_HOST_LINE_BYTES: u64 = 8 * 1024;
pub(super) const SCRIPT_HOST_UNAVAILABLE_MSG: &str =
    "sparkflow-script-host unavailable; direct script execution disabled";

/// Outcome of routing a script request through `sparkflow-script-host`.
/// In production (`allow_direct_exec_fallback == false`), even
/// `HostBinaryUnavailable` fails closed (`P0-3`).
pub(super) enum ScriptHostOutcome<T> {
    Completed(T),
    HostBinaryUnavailable,
    Rejected(String),
    TimedOut,
    ProtocolError(String),
}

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

fn reap_direct_child_async(
    mut child: Child,
    mut pid_guard: ChildPidGuard,
    frozen_script: FrozenScriptFile,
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
        drop(frozen_script);
    });
}

fn drain_stdout_bounded(
    out_rx: &mpsc::Receiver<Result<Vec<u8>, PluginError>>,
    deadline: Instant,
    is_cancelled: impl Fn() -> bool,
    timed_out: impl Fn() -> PluginError,
) -> Result<Vec<u8>, PluginError> {
    loop {
        if is_cancelled() {
            return Err(timed_out());
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(timed_out());
        }
        match out_rx.recv_timeout(rem.min(Duration::from_millis(5))) {
            Ok(Ok(bytes)) => {
                if Instant::now() >= deadline {
                    return Err(timed_out());
                }
                return Ok(bytes);
            }
            Ok(Err(err)) => return Err(err),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return Err(timed_out()),
        }
    }
}

pub(super) fn validate_interp_and_script(
    interp: &str,
    script_path: &Path,
) -> Result<(), PluginError> {
    if is_forbidden_cmd_interpreter(interp) || !ALLOWED_INTERPRETERS.contains(&interp) {
        return Err(PluginError::DisallowedInterpreter(interp.to_owned()));
    }
    if is_forbidden_batch_script(script_path) {
        return Err(PluginError::DisallowedInterpreter(format!(
            "batch script `{}` is forbidden",
            script_path.display()
        )));
    }
    Ok(())
}

pub(super) fn run_script_direct(
    core: &BridgeCore,
    task: &ExecTask,
    drainer: &mpsc::SyncSender<StdoutJob>,
) -> Result<PluginQueryBatch, PluginError> {
    // Defense-in-depth (`P0-1`): direct query execution is strictly pure ScriptFilter only.
    if !is_pure_query_eligible(&task.0) {
        return Err(PluginError::Execution(
            "non-pure plugin forbidden in direct query execution".into(),
        ));
    }
    let Some(spec) = script_spec_for(&task.0.kind) else {
        return Ok(PluginQueryBatch::default());
    };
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
    let resolved_interp =
        verify_script_package_and_interpreter_with_deadline(&task.0, spec.interpreter, task.3)?;
    if rem_now().is_zero() || core.is_stale(task.2) || core.is_shutting_down() {
        return Err(timed_out());
    }
    let frozen_script = FrozenScriptFile::materialize(&task.0)?;
    validate_interp_and_script(spec.interpreter, frozen_script.path())?;
    resolved_interp.verify_before_spawn(Some(task.3))?;
    if rem_now().is_zero() || core.is_stale(task.2) || core.is_shutting_down() {
        return Err(timed_out());
    }
    let env = sanitized_env(&task.0.id, &task.1)?;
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
    .envs(env)
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    // Keep `resolved_interp.held_handle` alive across `cmd.spawn()` (`P1-6`).
    let child = cmd.spawn()?;
    drop(resolved_interp);
    let (mut child, pid_guard, frozen_script) =
        core.bind_child_slot_with(reservation, child, frozen_script, drop)?;
    let Some(stdout) = child.stdout.take() else {
        reap_direct_child_async(child, pid_guard, frozen_script, false);
        return Err(PluginError::Execution("no stdout".into()));
    };
    let (out_tx, out_rx) = mpsc::sync_channel(1);
    if drainer.try_send(StdoutJob::All(stdout, out_tx)).is_err() {
        reap_direct_child_async(child, pid_guard, frozen_script, false);
        return Err(PluginError::Execution("drainer queue full".into()));
    }
    let mut direct_child_reaped = false;
    let exited_ok = loop {
        if core.is_stale(task.2) || core.is_shutting_down() {
            reap_direct_child_async(child, pid_guard, frozen_script, direct_child_reaped);
            return Ok(PluginQueryBatch::default());
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                direct_child_reaped = true;
                pid_guard.mark_reaped();
                break status.success();
            }
            Ok(None) => {}
            Err(err) => {
                reap_direct_child_async(child, pid_guard, frozen_script, direct_child_reaped);
                return Err(err.into());
            }
        }
        let rem = rem_now();
        if rem.is_zero() {
            reap_direct_child_async(child, pid_guard, frozen_script, direct_child_reaped);
            return Err(timed_out());
        }
        thread::sleep(rem.min(Duration::from_millis(2)));
    };
    // Post-`try_wait` deadline gate (`P1-5`): never return buffered stdout after deadline.
    if rem_now().is_zero() {
        reap_direct_child_async(child, pid_guard, frozen_script, direct_child_reaped);
        return Err(timed_out());
    }
    let bytes = match out_rx.try_recv() {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(err)) => {
            reap_direct_child_async(child, pid_guard, frozen_script, direct_child_reaped);
            return Err(err);
        }
        Err(mpsc::TryRecvError::Disconnected) => {
            reap_direct_child_async(child, pid_guard, frozen_script, direct_child_reaped);
            return Err(timed_out());
        }
        Err(mpsc::TryRecvError::Empty) => {
            let drain_deadline = task.3.min(Instant::now() + Duration::from_millis(10));
            if drain_deadline
                .saturating_duration_since(Instant::now())
                .is_zero()
            {
                reap_direct_child_async(child, pid_guard, frozen_script, direct_child_reaped);
                return Err(timed_out());
            }
            match drain_stdout_bounded(
                &out_rx,
                drain_deadline,
                || core.is_stale(task.2) || core.is_shutting_down(),
                timed_out,
            ) {
                Ok(bytes) => bytes,
                Err(err) => {
                    reap_direct_child_async(child, pid_guard, frozen_script, direct_child_reaped);
                    return Err(err);
                }
            }
        }
    };
    pid_guard.retire_with(child);
    drop(frozen_script);
    if rem_now().is_zero() {
        return Err(timed_out());
    }
    if !exited_ok || core.is_stale(task.2) || core.is_shutting_down() {
        return Ok(PluginQueryBatch::default());
    }
    let batch = parse_alfred_batch(&task.0.id, &bytes)?;
    if rem_now().is_zero() || core.is_stale(task.2) || core.is_shutting_down() {
        return Err(timed_out());
    }
    Ok(batch)
}

fn build_invoke_env(
    plugin: &InstalledPlugin,
    req: &PluginInvokeRequest,
    grant_id: Option<&str>,
) -> Result<BTreeMap<String, String>, PluginError> {
    let vars = sanitize_invoke_variables(&req.variables)?;
    let query_env = if !req.query.is_empty() {
        req.query.as_str()
    } else {
        req.arg.as_str()
    };
    let mut env = sanitized_env(&plugin.id, query_env)?;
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
    Ok(env)
}

fn build_invoke_args(
    spec: ScriptExecSpec<'_>,
    script_path: &Path,
    req: &PluginInvokeRequest,
) -> Vec<String> {
    let mut args = interp_args(spec.interpreter, script_path, spec.args);
    if !req.args.is_empty() {
        args.extend(req.args.iter().cloned());
    } else if !req.arg.is_empty() {
        args.push(req.arg.clone());
    } else if !req.query.is_empty() {
        args.push(req.query.clone());
    }
    args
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
    let (deadline, budget_ms, resolved_interp) =
        verified.take_interpreter(plugin, spec.interpreter)?;
    let rem_now = || deadline.saturating_duration_since(Instant::now());
    let timed_out = || PluginError::TimedOut {
        timeout_ms: budget_ms,
    };
    if rem_now().is_zero() {
        return Err(timed_out());
    }
    // Fail closed if non-pure or confirmation-flagged execution lacks a Core grant (`P0-1`).
    if requires_core_grant(plugin) && non_empty(grant_id).is_none() {
        return Err(PluginError::Execution(format!(
            "explicit Core grant required for non-pure script plugin `{}`",
            plugin.id
        )));
    }
    let env = build_invoke_env(plugin, req, grant_id)?;
    if rem_now().is_zero() {
        return Err(timed_out());
    }
    let frozen_script = FrozenScriptFile::materialize(plugin)?;
    validate_interp_and_script(spec.interpreter, frozen_script.path())?;
    let argv = build_invoke_args(spec, frozen_script.path(), req);
    if rem_now().is_zero() {
        return Err(timed_out());
    }

    // Route through isolated `sparkflow-script-host` on BOTH Unix and Windows (`P0-3`, `P1-4`, `P1-8`).
    // Fail closed when host is missing unless explicit test-only direct fallback is enabled!
    match invoke_via_script_host(
        core,
        plugin,
        &resolved_interp,
        &frozen_script,
        &argv,
        &env,
        grant_id,
        deadline,
        drainer,
    ) {
        ScriptHostOutcome::Completed(bytes) => {
            if rem_now().is_zero() {
                return Err(timed_out());
            }
            return Ok(bytes);
        }
        ScriptHostOutcome::HostBinaryUnavailable => {
            if !core.allow_direct_exec_fallback {
                return Err(PluginError::Execution(SCRIPT_HOST_UNAVAILABLE_MSG.into()));
            }
        }
        ScriptHostOutcome::Rejected(msg) => {
            return Err(PluginError::Execution(format!(
                "script-host denied execution: {msg}"
            )));
        }
        ScriptHostOutcome::TimedOut => return Err(timed_out()),
        ScriptHostOutcome::ProtocolError(msg) => {
            return Err(PluginError::Execution(format!(
                "script-host protocol error: {msg}"
            )));
        }
    }

    resolved_interp.verify_before_spawn(Some(deadline))?;
    if rem_now().is_zero() {
        return Err(timed_out());
    }
    let reservation = core.reserve_child_slot()?;
    let mut cmd = Command::new(&resolved_interp.canonical_path);
    cmd.args(&argv)
        .current_dir(&plugin.root_dir)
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
    // Keep `resolved_interp.held_handle` alive across `cmd.spawn()` (`P1-6`).
    let child = cmd.spawn()?;
    drop(resolved_interp);
    let (mut child, pid_guard, frozen_script) =
        core.bind_child_slot_with(reservation, child, frozen_script, drop)?;
    let Some(stdout) = child.stdout.take() else {
        reap_direct_child_async(child, pid_guard, frozen_script, false);
        return Err(PluginError::Execution("no stdout".into()));
    };
    let (out_tx, out_rx) = mpsc::sync_channel(1);
    if drainer.try_send(StdoutJob::All(stdout, out_tx)).is_err() {
        reap_direct_child_async(child, pid_guard, frozen_script, false);
        return Err(PluginError::Execution("drainer queue full".into()));
    }
    let mut direct_child_reaped = false;
    let status = loop {
        if core.is_shutting_down() {
            reap_direct_child_async(child, pid_guard, frozen_script, direct_child_reaped);
            return Err(PluginError::Execution("plugin bridge shutting down".into()));
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                direct_child_reaped = true;
                pid_guard.mark_reaped();
                break status;
            }
            Ok(None) => {}
            Err(err) => {
                reap_direct_child_async(child, pid_guard, frozen_script, direct_child_reaped);
                return Err(err.into());
            }
        }
        let rem = rem_now();
        if rem.is_zero() {
            reap_direct_child_async(child, pid_guard, frozen_script, direct_child_reaped);
            return Err(timed_out());
        }
        thread::sleep(rem.min(Duration::from_millis(2)));
    };
    // Post-`try_wait` deadline gate (`P1-5`): never return late output or trigger CopyText.
    if rem_now().is_zero() {
        reap_direct_child_async(child, pid_guard, frozen_script, direct_child_reaped);
        return Err(timed_out());
    }
    let bytes = match out_rx.try_recv() {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(err)) => {
            reap_direct_child_async(child, pid_guard, frozen_script, direct_child_reaped);
            return Err(err);
        }
        Err(mpsc::TryRecvError::Disconnected) => {
            reap_direct_child_async(child, pid_guard, frozen_script, direct_child_reaped);
            return Err(timed_out());
        }
        Err(mpsc::TryRecvError::Empty) => {
            let drain_deadline = deadline.min(Instant::now() + Duration::from_millis(10));
            if drain_deadline
                .saturating_duration_since(Instant::now())
                .is_zero()
            {
                reap_direct_child_async(child, pid_guard, frozen_script, direct_child_reaped);
                return Err(timed_out());
            }
            match drain_stdout_bounded(
                &out_rx,
                drain_deadline,
                || core.is_shutting_down(),
                timed_out,
            ) {
                Ok(bytes) => bytes,
                Err(err) => {
                    reap_direct_child_async(child, pid_guard, frozen_script, direct_child_reaped);
                    return Err(err);
                }
            }
        }
    };
    pid_guard.retire_with(child);
    drop(frozen_script);
    if rem_now().is_zero() {
        return Err(timed_out());
    }
    if !status.success() {
        return Err(PluginError::Execution(format!(
            "script plugin `{}` exited with {status}",
            plugin.id
        )));
    }
    Ok(bytes)
}

pub(super) fn interp_args(interp: &str, script: &Path, extra: &[String]) -> Vec<String> {
    let mut args: Vec<String> = match interp {
        "pwsh" => vec!["-NoProfile".into(), "-File".into()],
        "python3" => vec!["-I".into(), "-B".into(), "-S".into()],
        _ => Vec::new(),
    };
    let raw = script.to_string_lossy();
    let script_arg = if cfg!(windows) {
        let stripped = raw
            .strip_prefix(r"\\?\")
            .filter(|r| !r.starts_with(r"UNC\"))
            .unwrap_or(&raw);
        if matches!(interp, "/bin/sh" | "sh" | "/bin/bash" | "bash") {
            stripped.replace('\\', "/")
        } else {
            stripped.to_owned()
        }
    } else {
        raw.into_owned()
    };
    args.push(script_arg);
    args.extend(extra.iter().cloned());
    args
}

/// Returns the strict scrubbed environment allowlist for `sparkflow-script-host`:
/// controlled `PATH`, locale/temp dirs (and `SystemRoot` on Windows) — zero ambient secrets.
pub(crate) fn script_host_env() -> BTreeMap<String, String> {
    #[cfg(windows)]
    {
        let root_path = sparkflow_platform_windows::trusted_roots::system_windows_dir()
            .or_else(|| sparkflow_core_kernel::verified_windows_system_root().ok())
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let root = root_path.to_string_lossy().into_owned();
        let temp_dir = std::env::temp_dir().to_string_lossy().into_owned();
        BTreeMap::from([
            ("PATH".into(), format!(r"{root}\System32;{root}")),
            ("SystemRoot".into(), root),
            ("PATHEXT".into(), ".COM;.EXE".into()),
            ("TEMP".into(), temp_dir.clone()),
            ("TMP".into(), temp_dir),
            ("PYTHONUTF8".into(), "1".into()),
            ("PYTHONIOENCODING".into(), "utf-8".into()),
        ])
    }
    #[cfg(not(windows))]
    {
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
}

/// Resolves the `%SystemRoot%`-anchored absolute `System32\taskkill.exe` path
/// so Windows process-tree termination never relies on bare `PATH` lookup.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn resolved_windows_taskkill_path() -> String {
    sparkflow_core_kernel::trusted_windows_system_exe(r"System32\taskkill.exe")
}

/// Terminates ONLY the dedicated process group (`-pgid`) of an already-reaped
/// Unix child (`P1-4`). NEVER sends a signal to positive `pid` (which could
/// have been recycled by the OS after `try_wait()` reaped the direct child).
pub(super) fn kill_reaped_child_group(pgid: u32) {
    #[cfg(unix)]
    if pgid > 1 {
        let kill_bin = if Path::new("/bin/kill").exists() {
            "/bin/kill"
        } else {
            "kill"
        };
        let _ = Command::new(kill_bin)
            .args(["-s", "KILL", "--", &format!("-{pgid}")])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(not(unix))]
    let _ = pgid;
}

/// Terminates an OS process group (Unix, strictly `-pgid` since all spawned
/// children use `process_group(0)`) or process tree (Windows) by PID.
pub(super) fn kill_pid_tree(pid: u32) {
    #[cfg(unix)]
    kill_reaped_child_group(pid);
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

/// Terminates an unreaped child's process group/tree and reaps the direct child.
/// Checks `try_wait()` first so an already-exited Unix child NEVER receives a
/// positive-PID signal (`P1-4`).
pub(super) fn kill_unreaped_process_tree(child: &mut Child) {
    let pgid = child.id();
    if let Ok(Some(_)) = child.try_wait() {
        kill_reaped_child_group(pgid);
        return;
    }
    kill_pid_tree(pgid);
    let _ = child.kill();
    let _ = child.wait();
}

/// Terminates the child's entire process group (Unix) or process tree (Windows)
/// safely without signaling already-reaped Unix PIDs (`P1-4`).
pub(super) fn kill_process_tree(child: &mut Child) {
    kill_unreaped_process_tree(child);
}

pub(super) fn sanitized_env(
    plugin_id: &str,
    query_arg: &str,
) -> Result<BTreeMap<String, String>, PluginError> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        let is_verified_dir = |dir: &Path| {
            std::fs::symlink_metadata(dir).is_ok_and(|m| {
                !m.file_type().is_symlink()
                    && m.is_dir()
                    && (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0
            }) && sparkflow_platform_windows::trusted_roots::is_privileged_directory(dir)
        };
        let root_path = sparkflow_platform_windows::trusted_roots::system_windows_dir()
            .or_else(|| sparkflow_core_kernel::verified_windows_system_root().ok())
            .ok_or_else(|| {
                PluginError::Execution("verified Windows system root unavailable".into())
            })?;
        let root = root_path.to_string_lossy().into_owned();
        let mut path_parts = vec![format!(r"{root}\System32"), root.clone()];
        let mut pf_roots: Vec<PathBuf> =
            sparkflow_platform_windows::trusted_roots::program_files_dirs()
                .into_iter()
                .filter(|p| is_verified_dir(p))
                .collect();
        if pf_roots.is_empty() {
            let fallback_pf = PathBuf::from(r"C:\Program Files");
            if is_verified_dir(&fallback_pf) {
                pf_roots.push(fallback_pf);
            }
        }
        for pf_root in pf_roots {
            let git_root = pf_root.join("Git");
            if !is_verified_dir(&git_root) {
                continue;
            }
            for sub in ["cmd", "bin", r"usr\bin"] {
                let dir = git_root.join(sub);
                let parent_ok = sub != r"usr\bin" || is_verified_dir(&git_root.join("usr"));
                if parent_ok && is_verified_dir(&dir) {
                    let s = dir.to_string_lossy().into_owned();
                    if !path_parts.contains(&s) {
                        path_parts.push(s);
                    }
                }
            }
        }
        let temp_dir = std::env::temp_dir().to_string_lossy().into_owned();
        Ok(BTreeMap::from([
            ("PATH".into(), path_parts.join(";")),
            ("SystemRoot".into(), root),
            ("PATHEXT".into(), ".COM;.EXE".into()),
            ("TEMP".into(), temp_dir.clone()),
            ("TMP".into(), temp_dir),
            ("PYTHONUTF8".into(), "1".into()),
            ("PYTHONIOENCODING".into(), "utf-8".into()),
            ("SPARKFLOW_PLUGIN_ID".into(), plugin_id.to_owned()),
            ("SPARKFLOW_QUERY".into(), query_arg.to_owned()),
        ]))
    }
    #[cfg(not(windows))]
    {
        let path = if cfg!(target_os = "macos") {
            "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
        } else {
            "/usr/bin:/bin:/usr/local/bin"
        };
        Ok(BTreeMap::from([
            ("PATH".into(), path.to_owned()),
            ("SPARKFLOW_PLUGIN_ID".into(), plugin_id.to_owned()),
            ("SPARKFLOW_QUERY".into(), query_arg.to_owned()),
            ("LANG".into(), "C.UTF-8".into()),
            ("LC_ALL".into(), "C.UTF-8".into()),
        ]))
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

pub(super) fn read_bounded_line(stdout: std::process::ChildStdout) -> io::Result<String> {
    let mut reader = io::BufReader::new(stdout.take(MAX_HOST_LINE_BYTES));
    let mut line = String::new();
    reader.read_line(&mut line)?;
    Ok(line)
}

#[cfg(test)]
#[path = "plugin_exec_tests.rs"]
mod tests;
