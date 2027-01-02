//! Isolated `sparkflow-wasm-host` client (Unix UDS & Windows overlapped Named Pipe),
//! per-plugin session slots, Invoke RPC engine, and strictly typed fail-closed WASM
//! manifest/quota loader (`#![forbid(unsafe_code)]`).

use std::collections::{BTreeMap, HashSet};
#[cfg(unix)]
use std::fs;
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::net::Shutdown;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
#[cfg(unix)]
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sparkflow_core_kernel::ExecutionEffect;
use sparkflow_core_protocol::{SessionToken, decode_bounded_json};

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
use crate::plugins::plugin_invoke::{effect_to_wire_str, requires_core_grant};
use crate::plugins::plugin_reaper::submit_cleanup;
use crate::plugins::{
    InstalledPlugin, MAX_SCRIPT_TIMEOUT_MS, PluginArg, PluginError, PluginInvokeRequest,
    PluginInvokeResult, PluginKind, PluginQueryBatch, non_empty,
};

const MAX_FRAME: usize = 4 * 1024 * 1024;
const MAX_INVOKE_PARAMS: usize = 64;
const SOCK_ENV: &str = "SPARKFLOW_WASM_HOST_SOCKET";
const TOK_ENV: &str = "SPARKFLOW_WASM_HOST_SESSION_TOKEN";
const APPROVED_GRANT_MAC_DOMAIN: &[u8] = b"sparkflow:approved-grant-token:v1\0";
const CANONICAL_PARAMS_DIGEST_DOMAIN: &[u8] = b"sparkflow:approved-grant-params:v1\0";
const APPROVED_GRANT_TTL_MS: u64 = 30_000;
const HMAC_BLOCK_SIZE: usize = 64;
#[cfg(unix)]
const MAX_DIR_CREATE_ATTEMPTS: usize = 4;

// Keep legacy helper referenced (never invoked) while `plugin_integrity.rs` is outside scope.
#[cfg(unix)]
const _: fn() -> io::Result<(PathBuf, PathBuf)> =
    crate::plugins::plugin_integrity::create_private_wasm_socket;

fn random_hex_16() -> io::Result<String> {
    let mut b = [0_u8; 16];
    getrandom::fill(&mut b).map_err(|e| io::Error::other(format!("CSPRNG error: {e}")))?;
    Ok(hex::encode(b))
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis().try_into().unwrap_or(u64::MAX))
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut kb = [0_u8; HMAC_BLOCK_SIZE];
    if key.len() > HMAC_BLOCK_SIZE {
        kb[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        kb[..key.len()].copy_from_slice(key);
    }
    let (mut ip, mut op) = ([0x36_u8; HMAC_BLOCK_SIZE], [0x5c_u8; HMAC_BLOCK_SIZE]);
    for i in 0..HMAC_BLOCK_SIZE {
        ip[i] ^= kb[i];
        op[i] ^= kb[i];
    }
    let inner = Sha256::new().chain_update(ip).chain_update(msg).finalize();
    Sha256::new()
        .chain_update(op)
        .chain_update(inner)
        .finalize()
        .into()
}

fn hash_lp(h: &mut Sha256, v: &str) {
    h.update((v.len() as u64).to_le_bytes());
    h.update(v.as_bytes());
}

fn compute_canonical_params_digest(
    cap: &str,
    scope: &str,
    declared_params: &[(String, String)],
    invocation_params: &[(String, String)],
) -> String {
    let mut decl: BTreeMap<&str, &str> = BTreeMap::new();
    for (k, v) in declared_params {
        decl.insert(k, v);
    }
    let mut rt: Vec<(&str, &str)> = invocation_params
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    rt.sort_unstable();
    let mut h = Sha256::new().chain_update(CANONICAL_PARAMS_DIGEST_DOMAIN);
    for s in [cap, scope] {
        hash_lp(&mut h, s);
    }
    h.update((decl.len() as u64).to_le_bytes());
    decl.into_iter().for_each(|(k, v)| {
        hash_lp(&mut h, k);
        hash_lp(&mut h, v);
    });
    h.update((rt.len() as u64).to_le_bytes());
    rt.into_iter().for_each(|(k, v)| {
        hash_lp(&mut h, k);
        hash_lp(&mut h, v);
    });
    hex::encode(h.finalize())
}

fn mint_approved_grant_token(
    tok: &str,
    meta: (&str, &str, &str, &str, &str),
    declared: &[(String, String)],
    params: &[(String, String)],
) -> Result<Value, WasmErr> {
    let (gid, wf_id, wf_hash, cap, scope) = meta;
    let nonce = random_hex_16().map_err(|e| WasmErr::Transport(e.to_string()))?;
    let digest = compute_canonical_params_digest(cap, scope, declared, params);
    let now = unix_now_ms();
    let expires = now.saturating_add(APPROVED_GRANT_TTL_MS);
    let mut msg = Vec::with_capacity(256);
    msg.extend_from_slice(APPROVED_GRANT_MAC_DOMAIN);
    for f in [gid, &nonce, wf_id, wf_hash, cap, &digest] {
        msg.extend_from_slice(&(f.len() as u64).to_le_bytes());
        msg.extend_from_slice(f.as_bytes());
    }
    msg.extend_from_slice(&now.to_le_bytes());
    msg.extend_from_slice(&expires.to_le_bytes());
    let key = decode_hex_32(tok).unwrap_or_else(|| tok.as_bytes().to_vec());
    let mac = hex::encode(hmac_sha256(&key, &msg));
    Ok(json!({
        "grant_id": gid, "nonce": nonce, "workflow_id": wf_id, "workflow_hash": wf_hash,
        "capability": cap, "canonical_params_digest": digest,
        "issued_at_unix_ms": now, "expires_at_unix_ms": expires, "mac_hex": mac,
    }))
}

#[cfg(unix)]
#[derive(Clone, Debug, PartialEq, Eq)]
struct OwnedSocketDir {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

#[cfg(unix)]
fn create_atomic_private_wasm_dir_at(dir: PathBuf) -> io::Result<OwnedSocketDir> {
    use rustix::fs::{CWD, Mode, OFlags, fchmod, fstat, openat};
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = openat(CWD, &dir, flags, Mode::empty()).map_err(io::Error::from)?;
    let mut st = fstat(&fd).map_err(io::Error::from)?;
    if (st.st_mode & 0o777) != 0o700 {
        fchmod(&fd, Mode::from_raw_mode(0o700)).map_err(io::Error::from)?;
        st = fstat(&fd).map_err(io::Error::from)?;
        if (st.st_mode & 0o777) != 0o700 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "dir mode changed",
            ));
        }
    }
    #[allow(clippy::unnecessary_cast)]
    Ok(OwnedSocketDir {
        path: dir,
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
    })
}

#[cfg(unix)]
fn create_atomic_private_wasm_socket_in(base: &Path) -> io::Result<(OwnedSocketDir, PathBuf)> {
    let mut last_err = None;
    for _ in 0..MAX_DIR_CREATE_ATTEMPTS {
        let tag = format!("sfwh-{}", random_hex_16()?);
        let cand = base.join(&tag);
        let dir = if cand.join("h.sock").as_os_str().len() < 96 {
            cand
        } else {
            PathBuf::from("/tmp").join(&tag)
        };
        match create_atomic_private_wasm_dir_at(dir) {
            Ok(owned) => {
                let sock = owned.path.join("h.sock");
                return Ok((owned, sock));
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => last_err = Some(err),
            Err(err) => return Err(err),
        }
    }
    Err(last_err
        .unwrap_or_else(|| io::Error::new(io::ErrorKind::AlreadyExists, "socket dir collision")))
}

#[cfg(unix)]
fn remove_owned_socket_dir(owned: &OwnedSocketDir) {
    use rustix::fs::{AtFlags, CWD, Mode, OFlags, fstat, openat, unlinkat};
    use std::os::unix::fs::MetadataExt;
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let Ok(dirfd) = openat(CWD, &owned.path, flags, Mode::empty()) else {
        return;
    };
    let Ok(st) = fstat(&dirfd) else { return };
    #[allow(clippy::unnecessary_cast)]
    if (st.st_dev as u64, st.st_ino as u64) != (owned.dev, owned.ino) {
        return;
    }
    let _ = unlinkat(&dirfd, "h.sock", AtFlags::empty());
    drop(dirfd);
    if fs::symlink_metadata(&owned.path).is_ok_and(|m| {
        !m.file_type().is_symlink() && m.is_dir() && (m.dev(), m.ino()) == (owned.dev, owned.ino)
    }) {
        let _ = fs::remove_dir(&owned.path);
    }
}

#[cfg(windows)]
fn random_windows_pipe_path() -> Result<PathBuf, WasmErr> {
    let suffix = random_hex_16().map_err(|e| WasmErr::Transport(e.to_string()))?;
    Ok(PathBuf::from(format!(r"\\.\pipe\sparkflow-wasm-{suffix}")))
}

/// Evicts a timed-out/broken `WasmHostSession` asynchronously via `submit_cleanup`.
fn evict_wasm_session_async(slot: &mut Option<WasmHostSession>) {
    if let Some(mut session) = slot.take() {
        close_stream(&mut session.stream);
        submit_cleanup(move || drop(session));
    }
}

fn reap_connect_child_async(
    mut child: Child,
    pid_guard: ChildPidGuard,
    #[cfg(unix)] dir: OwnedSocketDir,
) {
    submit_cleanup(move || {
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
    _pid_guard: ChildPidGuard,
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

fn decode_reply_within_deadline(
    stream: &mut WasmStream,
    resp: &[u8],
    deadline: Instant,
) -> Result<Value, WasmErr> {
    if Instant::now() >= deadline {
        close_stream(stream);
        return Err(WasmErr::TimedOut);
    }
    let decoded = decode_bounded_json(resp, MAX_FRAME).map_err(|e| {
        close_stream(stream);
        WasmErr::Transport(e.to_string())
    })?;
    if Instant::now() >= deadline {
        close_stream(stream);
        return Err(WasmErr::TimedOut);
    }
    Ok(decoded)
}

/// Performs one deadline-bounded length-prefixed JSON RPC, closing the stream on error.
fn rpc(stream: &mut WasmStream, req: &Value, deadline: Instant) -> Result<Value, WasmErr> {
    let data = serde_json::to_vec(req).map_err(|e| WasmErr::Transport(e.to_string()))?;
    if data.len() > MAX_FRAME || data.len() > u32::MAX as usize {
        close_stream(stream);
        return Err(WasmErr::Transport(format!("request > {MAX_FRAME} bytes")));
    }
    set_deadline_or_close(stream, deadline)?;
    let wr = stream
        .write_all(&(data.len() as u32).to_be_bytes())
        .and_then(|()| stream.write_all(&data))
        .and_then(|()| stream.flush());
    wr.map_err(|e| map_io_err(stream, e))?;
    set_deadline_or_close(stream, deadline)?;
    let mut len = [0_u8; 4];
    stream
        .read_exact(&mut len)
        .map_err(|e| map_io_err(stream, e))?;
    if Instant::now() >= deadline {
        close_stream(stream);
        return Err(WasmErr::TimedOut);
    }
    let size = u32::from_be_bytes(len) as usize;
    if size > MAX_FRAME {
        close_stream(stream);
        return Err(WasmErr::Transport(format!("reply > {MAX_FRAME} bytes")));
    }
    set_deadline_or_close(stream, deadline)?;
    let mut resp = vec![0_u8; size];
    stream
        .read_exact(&mut resp)
        .map_err(|e| map_io_err(stream, e))?;
    decode_reply_within_deadline(stream, &resp, deadline)
}

fn wait_for_stream(
    ep: &Path,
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
            Ok(s) => return Ok(s),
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
        #[cfg(unix)]
        let drop_dir = |d: &OwnedSocketDir| {
            let d = d.clone();
            submit_cleanup(move || remove_owned_socket_dir(&d));
        };
        let reservation = core.reserve_child_slot().map_err(|e| {
            #[cfg(unix)]
            drop_dir(&socket_dir);
            tr(e.to_string())
        })?;
        let child = cmd.spawn().map_err(|e| {
            #[cfg(unix)]
            drop_dir(&socket_dir);
            tr(e.to_string())
        })?;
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
        let hello = json!({ "Hello": { "token": tok, "session_id": Vec::<u8>::new() } });
        let handshaked = wait_for_stream(&ep, &mut child, core, deadline).and_then(|mut stream| {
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
        });
        match handshaked {
            Ok(stream) => Ok(Self {
                _pid_guard: pid_guard,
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
                let eff = match primary_effect {
                    ExecutionEffect::Pure => ExecutionEffect::Reversible,
                    other => other,
                };
                (
                    claim.name.clone(),
                    claim.parameters.as_slice(),
                    pairs,
                    effect_to_wire_str(eff),
                    p.trust.sensitive || claim.sensitive,
                    p.trust.batch,
                    p.trust.cross_boundary_write,
                )
            };

        let grant_id = non_empty(grant_id);
        let approved_grants = match grant_id {
            Some(gid) => vec![mint_approved_grant_token(
                &self.session_token,
                (
                    gid,
                    &p.id,
                    &frozen.workflow_hash,
                    &cap_name,
                    &resource_scope,
                ),
                declared_params,
                &params_pairs,
            )?],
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugins::PluginRegistry;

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

    #[test]
    fn approved_grant_token_minting_matches_rfc_4231_and_host_canonical_digest() {
        let m1 = hex::encode(hmac_sha256(&[0x0b_u8; 20], b"Hi There"));
        let msg6 = b"Test Using Larger Than Block-Size Key - Hash Key First";
        let m6 = hex::encode(hmac_sha256(&[0xaa_u8; 131], msg6));
        assert_eq!(
            m1,
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            m6,
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
        let decl = [("a".into(), "path".into()), ("z".into(), "str".into())];
        let run = [("a".into(), "/tmp/a.txt".into()), ("z".into(), "hi".into())];
        let d1 = compute_canonical_params_digest("fs.write", "/tmp/a.txt", &decl, &run);
        let d2 = compute_canonical_params_digest(
            "fs.write",
            "/tmp/a.txt",
            &[decl[1].clone(), decl[0].clone()],
            &[run[1].clone(), run[0].clone()],
        );
        assert_eq!(d1, d2);
        let wf = format!("sha256:{}", "11".repeat(32));
        let meta = ("g1", "wf", wf.as_str(), "fs.write", "/tmp/a.txt");
        let t = mint_approved_grant_token(&"ab".repeat(32), meta, &decl, &run).unwrap();
        let ttl =
            t["expires_at_unix_ms"].as_u64().unwrap() - t["issued_at_unix_ms"].as_u64().unwrap();
        assert_eq!(t["grant_id"].as_str(), Some("g1"));
        assert_eq!(t["canonical_params_digest"].as_str(), Some(d1.as_str()));
        assert_eq!(t["nonce"].as_str().unwrap().len(), 32);
        assert_eq!(t["mac_hex"].as_str().unwrap().len(), 64);
        assert_eq!(ttl, APPROVED_GRANT_TTL_MS);
    }

    #[cfg(unix)]
    #[test]
    fn atomic_private_wasm_dir_rejects_existing_and_verifies_dev_ino_before_cleanup() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let tmp = tempfile::tempdir().unwrap();
        let (pre, sym) = (tmp.path().join("pre"), tmp.path().join("sym"));
        fs::create_dir(&pre).unwrap();
        symlink(tmp.path(), &sym).unwrap();
        for p in [pre, sym] {
            assert_eq!(
                create_atomic_private_wasm_dir_at(p).unwrap_err().kind(),
                io::ErrorKind::AlreadyExists
            );
        }
        let (owned, sock) = create_atomic_private_wasm_socket_in(tmp.path()).unwrap();
        let mode = fs::symlink_metadata(&owned.path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let suf = owned
            .path
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .strip_prefix("sfwh-")
            .unwrap();
        assert!(mode == 0o700 && suf.len() == 32 && suf.bytes().all(|b| b.is_ascii_hexdigit()));
        fs::write(&sock, b"x").unwrap();
        remove_owned_socket_dir(&owned);
        assert!(!owned.path.exists());
        let (owned2, sock2) = create_atomic_private_wasm_socket_in(tmp.path()).unwrap();
        // Rename (instead of remove+recreate) so Linux ext4/tmpfs cannot reuse the freed inode.
        let parked2 = tmp.path().join("parked-owned2");
        fs::rename(&owned2.path, &parked2).unwrap();
        fs::create_dir(&owned2.path).unwrap();
        let victim = owned2.path.join("keep.txt");
        fs::write(&victim, b"precious").unwrap();
        fs::write(&sock2, b"decoy").unwrap();
        remove_owned_socket_dir(&owned2);
        assert!(victim.exists() && sock2.exists());
        let _ = fs::remove_dir(&parked2);
    }

    #[cfg(unix)]
    #[test]
    fn rpc_and_post_read_check_reject_late_frames_finishing_past_deadline() {
        use std::os::unix::net::UnixStream;
        let (mut c1, _s1) = UnixStream::pair().unwrap();
        let past = Instant::now() - Duration::from_millis(1);
        assert!(matches!(
            decode_reply_within_deadline(&mut c1, br#""Pong""#, past),
            Err(WasmErr::TimedOut)
        ));
        let (mut c2, mut srv) = UnixStream::pair().unwrap();
        let peer = thread::spawn(move || {
            let mut h = [0_u8; 4];
            srv.read_exact(&mut h).unwrap();
            let mut b = vec![0_u8; u32::from_be_bytes(h) as usize];
            srv.read_exact(&mut b).unwrap();
            thread::sleep(Duration::from_millis(30));
            let r = br#""Pong""#;
            let _ = srv.write_all(&(r.len() as u32).to_be_bytes());
            let _ = srv.write_all(r);
        });
        let dl = Instant::now() + Duration::from_millis(10);
        assert!(matches!(
            rpc(&mut c2, &json!("Ping"), dl),
            Err(WasmErr::TimedOut)
        ));
        peer.join().unwrap();
    }
}
