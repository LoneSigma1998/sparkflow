//! Warm-path script execution: per-plugin `sparkflow-script-host` UDS transport,
//! direct OS-process fallback, and real script/workflow invocation with process-group/tree
//! termination and scrubbed environment (`#![forbid(unsafe_code)]`, `bar-hot-path-pure`).

use std::collections::BTreeMap;
use std::io::Read;
#[cfg(unix)]
use std::io::{self, BufRead};
#[cfg(unix)]
use std::net::Shutdown;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

#[cfg(unix)]
use serde_json::Value;
#[cfg(unix)]
use sparkflow_core_protocol::decode_bounded_json;

use super::{BridgeCore, ExecTask, StdoutJob};
#[cfg(unix)]
use super::{ChildPidGuard, host_rpc_bounded, try_lock_until};
use crate::plugins::plugin_invoke::{
    MAX_INVOKE_TIMEOUT_MS, sanitize_invoke_variables, var_env_name,
};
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
    pub(super) script_path: &'a Path,
    pub(super) interpreter: &'a str,
    pub(super) args: &'a [String],
}

pub(super) fn script_spec_for(kind: &PluginKind) -> Option<ScriptExecSpec<'_>> {
    match kind {
        PluginKind::ScriptFilter {
            script_path,
            interpreter,
            args,
            ..
        } => Some(ScriptExecSpec {
            script_path: script_path.as_path(),
            interpreter: interpreter.as_str(),
            args: args.as_slice(),
        }),
        PluginKind::Workflow {
            script: Some(s), ..
        } => Some(ScriptExecSpec {
            script_path: s.script_path.as_path(),
            interpreter: s.interpreter.as_str(),
            args: s.args.as_slice(),
        }),
        PluginKind::Workflow { script: None, .. } | PluginKind::Wasm { .. } => None,
    }
}

pub(super) fn run_script_direct(
    core: &BridgeCore,
    task: &ExecTask,
    drainer: &mpsc::SyncSender<StdoutJob>,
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
    let mut cmd = Command::new(resolve_interpreter_program(spec.interpreter));
    cmd.args(interp_args(spec.interpreter, spec.script_path, spec.args))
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
    let _pid_guard = core.track_child(child.id());
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| PluginError::Execution("no stdout".into()))?;
    let (out_tx, out_rx) = mpsc::sync_channel(1);
    if drainer.try_send(StdoutJob::All(stdout, out_tx)).is_err() {
        kill_process_tree(&mut child);
        return Err(PluginError::Execution("drainer queue full".into()));
    }
    let timed_out = || PluginError::TimedOut {
        timeout_ms: budget_ms,
    };
    let exited_ok = loop {
        if core.is_stale(task.2) || core.is_shutting_down() {
            kill_process_tree(&mut child);
            return Ok(PluginQueryBatch::default());
        }
        if let Some(status) = child.try_wait()? {
            break status.success();
        }
        let rem = rem_now();
        if rem.is_zero() {
            kill_process_tree(&mut child);
            return Err(timed_out());
        }
        thread::sleep(rem.min(Duration::from_millis(2)));
    };
    let drain_wait = rem_now()
        .max(Duration::from_millis(10))
        .min(Duration::from_millis(MAX_SCRIPT_TIMEOUT_MS));
    let bytes = out_rx.recv_timeout(drain_wait).map_err(|_| timed_out())??;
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
    deadline: Instant,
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

    let rem_now = || deadline.saturating_duration_since(Instant::now());
    let budget_ms = rem_now()
        .as_millis()
        .clamp(1, MAX_INVOKE_TIMEOUT_MS as u128) as u64;
    let mut cmd = Command::new(resolve_interpreter_program(spec.interpreter));
    cmd.args(interp_args(spec.interpreter, spec.script_path, spec.args));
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
    let _pid_guard = core.track_child(child.id());
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| PluginError::Execution("no stdout".into()))?;
    let (out_tx, out_rx) = mpsc::sync_channel(1);
    if drainer.try_send(StdoutJob::All(stdout, out_tx)).is_err() {
        kill_process_tree(&mut child);
        return Err(PluginError::Execution("drainer queue full".into()));
    }
    let timed_out = || PluginError::TimedOut {
        timeout_ms: budget_ms,
    };
    let status = loop {
        if core.is_shutting_down() {
            kill_process_tree(&mut child);
            return Err(PluginError::Execution("plugin bridge shutting down".into()));
        }
        if let Some(status) = child.try_wait()? {
            break status;
        }
        let rem = rem_now();
        if rem.is_zero() {
            kill_process_tree(&mut child);
            return Err(timed_out());
        }
        thread::sleep(rem.min(Duration::from_millis(2)));
    };
    let drain_wait = rem_now()
        .max(Duration::from_millis(10))
        .min(Duration::from_millis(MAX_INVOKE_TIMEOUT_MS));
    let bytes = out_rx.recv_timeout(drain_wait).map_err(|_| timed_out())??;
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
                if Instant::now() >= deadline || core.is_shutting_down() {
                    return Some(PluginQueryBatch::default());
                }
                return None;
            }
        }
    }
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
            "program": spec.interpreter,
            "args": interp_args(spec.interpreter, spec.script_path, spec.args),
            "env": sanitized_env(&task.0.id, &task.1),
            "query": task.1, "timeout_ms": ms,
            "quarantined": false, "enabled": true, "explicitly_allowed": false
        }
    }});
    if s.stream.set_read_timeout(Some(rem)).is_err()
        || s.stream.set_write_timeout(Some(rem)).is_err()
    {
        *guard = None;
        return None;
    }
    let Ok(resp) = host_rpc_bounded(&mut s.stream, &req, 1024 * 1024) else {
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
    let mut cmd = Command::new(bin);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0);
    let mut child = cmd.spawn().ok()?;
    let pid_guard = core.track_child(child.id());
    let out = child.stdout.take()?;
    let (line_tx, line_rx) = mpsc::sync_channel(1);
    if drainer.try_send(StdoutJob::Line(out, line_tx)).is_err() {
        kill_process_tree(&mut child);
        return None;
    }
    let line = loop {
        if core.is_shutting_down() {
            kill_process_tree(&mut child);
            return None;
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            kill_process_tree(&mut child);
            return None;
        }
        match line_rx.recv_timeout(rem.min(Duration::from_millis(5))) {
            Ok(Ok(l)) if !l.trim().is_empty() => break l,
            Ok(_) => {
                kill_process_tree(&mut child);
                return None;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if let Ok(Some(_)) = child.try_wait() {
                    kill_process_tree(&mut child);
                    return None;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                kill_process_tree(&mut child);
                return None;
            }
        }
    };
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() || core.is_shutting_down() {
        kill_process_tree(&mut child);
        return None;
    }
    let stream = (|| -> Option<std::os::unix::net::UnixStream> {
        let ep: Value = decode_bounded_json(line.as_bytes(), 8 * 1024).ok()?;
        let mut s = std::os::unix::net::UnixStream::connect(ep.get("socket")?.as_str()?).ok()?;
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
    kill_process_tree(&mut child);
    None
}

pub(super) fn interp_args(interp: &str, script: &Path, extra: &[String]) -> Vec<String> {
    let mut args: Vec<String> = match interp {
        "pwsh" => vec!["-NoProfile".into(), "-File".into()],
        "cmd" => vec!["/C".into()],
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

fn resolve_interpreter_program(interpreter: &str) -> PathBuf {
    #[cfg(windows)]
    {
        let candidates: &[&str] = match interpreter {
            "python3" => &["python3.exe", "python.exe"],
            "node" => &["node.exe"],
            "pwsh" => &["pwsh.exe"],
            "cmd" => &["cmd.exe"],
            "bash" => &["bash.exe"],
            _ => &[],
        };
        if let Some(path_var) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path_var) {
                for name in candidates {
                    let cand = dir.join(name);
                    if let Ok(m) = std::fs::symlink_metadata(&cand)
                        && !m.file_type().is_symlink()
                        && m.is_file()
                    {
                        return cand;
                    }
                }
            }
        }
    }
    PathBuf::from(interpreter)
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
        let _ = Command::new("taskkill")
            .args(["/T", "/F", "/PID", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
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
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
        BTreeMap::from([
            ("PATH".into(), format!(r"{root}\System32;{root}")),
            ("SystemRoot".into(), root.clone()),
            ("COMSPEC".into(), format!(r"{root}\System32\cmd.exe")),
            ("PATHEXT".into(), ".COM;.EXE;.BAT;.CMD".into()),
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
        let mut warmup = Command::new(resolve_interpreter_program("python3"));
        warmup.arg(ex.join("uuid-generator/run.py")).arg("warmup");
        if !cfg!(windows) {
            warmup
                .env_clear()
                .envs(sanitized_env("starter.uuid-generator", "warmup"));
        }
        let ok = warmup.output().is_ok_and(|o| o.status.success());
        if cfg!(windows) && !ok {
            return;
        }
        assert!(ok);
        let b = WarmPluginBridge::with_options(reg, 2, None);
        let mut r1 = PluginQueryBatch::default();
        for seq in 1..=4 {
            r1 = b.query_batch_sync_bounded("uuid sparkflow", seq, Duration::from_millis(120));
            if r1.items.len() == 3 {
                break;
            }
        }
        let mut r2 = PluginQueryBatch::default();
        for seq in 5..=8 {
            r2 = b.query_batch_sync_bounded("uuid", seq, Duration::from_millis(120));
            if r2.items.len() == 3 {
                break;
            }
        }
        assert!(r1.items.len() == 3 && r2.items.len() == 3);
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
}
