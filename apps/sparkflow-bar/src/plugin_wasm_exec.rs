//! Isolated `sparkflow-wasm-host` client (Unix UDS & Windows Named Pipe) and
//! strictly typed fail-closed WASM manifest/quota loader (`#![forbid(unsafe_code)]`).

use std::collections::{BTreeMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sparkflow_core_protocol::{SessionToken, decode_bounded_json};

use super::plugin_script_exec::kill_process_tree;
use super::{BridgeCore, ExecTask, host_rpc_bounded, simple_rich_item};
use crate::plugins::{
    InstalledPlugin, MAX_MANIFEST_BYTES, MAX_SCRIPT_TIMEOUT_MS, PluginArg, PluginError, PluginKind,
    PluginQueryBatch, non_empty, read_bounded,
};

const MAX_FRAME: usize = 4 * 1024 * 1024;
const MAX_WASM: usize = 2 * 1024 * 1024;
const SOCK_ENV: &str = "SPARKFLOW_WASM_HOST_SOCKET";
const TOK_ENV: &str = "SPARKFLOW_WASM_HOST_SESSION_TOKEN";
static NONCE: AtomicU64 = AtomicU64::new(1);

#[cfg(unix)]
type WasmStream = std::os::unix::net::UnixStream;
#[cfg(windows)]
type WasmStream = std::fs::File;

pub(super) struct WasmHostSession {
    child: Child,
    stream: WasmStream,
    #[cfg(unix)]
    socket_dir: PathBuf,
    registered: HashSet<String>,
    query_seq: u64,
}
impl Drop for WasmHostSession {
    fn drop(&mut self) {
        #[cfg(unix)]
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
        kill_process_tree(&mut self.child);
        #[cfg(unix)]
        let _ = std::fs::remove_dir_all(&self.socket_dir);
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
    pub(crate) fn to_wire(self) -> Result<Value, PluginError> {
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
        Ok(
            json!({ "max_memory_bytes": mem, "max_fuel": fuel, "max_output_bytes": out, "max_duration_ms": dur, "max_concurrent_requests": conc }),
        )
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
        q.to_wire()?;
    }
    Ok(m)
}

pub(crate) fn build_wasm_register_manifest(
    p: &InstalledPlugin,
    mp: &Path,
) -> Result<Value, PluginError> {
    let name = mp
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("manifest.json");
    let m = parse_wasm_manifest(&read_bounded(&p.root_dir, name, MAX_MANIFEST_BYTES)?)?;
    let quota = m.quota.unwrap_or_default().to_wire()?;
    let caps: Vec<WasmCapabilityRaw> = m.capabilities.into_iter().take(128).collect();
    let ver = non_empty(m.version.as_deref()).unwrap_or("0.1.0");
    let sig = non_empty(m.signer.as_deref()).unwrap_or("local-plugin");
    Ok(json!({ "id": p.id, "version": ver, "signer": sig, "capabilities": caps, "quota": quota }))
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

pub(super) fn run_wasm_plugin(
    core: &BridgeCore,
    lock: &Mutex<BTreeMap<PathBuf, WasmHostSession>>,
    task: &ExecTask,
) -> PluginQueryBatch {
    let PluginKind::Wasm {
        wasm_path,
        manifest_path,
        host_binary,
    } = &task.0.kind
    else {
        return PluginQueryBatch::default();
    };
    let Some(bin) = host_binary.as_deref() else {
        return wasm_error_batch(&task.0, "missing_host_binary", "未找到 sparkflow-wasm-host");
    };
    let ok =
        std::fs::symlink_metadata(bin).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file());
    if !ok {
        return wasm_error_batch(
            &task.0,
            "invalid_host_binary",
            "sparkflow-wasm-host 路径无效",
        );
    }
    let Ok(mut sessions) = lock.lock() else {
        return wasm_error_batch(&task.0, "session_lock", "WASM 宿主会话锁不可用");
    };
    let key = bin.to_path_buf();
    match exec_session(&mut sessions, &key, core, task, wasm_path, manifest_path) {
        Ok(b) => b,
        Err((ph, WasmErr::TimedOut)) => {
            sessions.remove(&key);
            PluginQueryBatch {
                warnings: vec![format!("wasm {ph} timed out (120ms)")],
                ..Default::default()
            }
        }
        Err((ph, WasmErr::Transport(r))) => {
            sessions.remove(&key);
            wasm_error_batch(&task.0, &format!("{ph}_transport_failed"), &r)
        }
        Err((ph, WasmErr::Rejected(r))) => wasm_error_batch(&task.0, &format!("{ph}_rejected"), &r),
    }
}

fn exec_session(
    sessions: &mut BTreeMap<PathBuf, WasmHostSession>,
    key: &Path,
    core: &BridgeCore,
    task: &ExecTask,
    wp: &Path,
    mp: &Path,
) -> Result<PluginQueryBatch, (&'static str, WasmErr)> {
    if !sessions.contains_key(key) {
        if sessions.len() >= 4 {
            sessions.clear();
        }
        sessions.insert(
            key.to_path_buf(),
            WasmHostSession::connect(key, task.3).map_err(|e| ("connect", e))?,
        );
    }
    let s = sessions.get_mut(key).expect("session");
    if core.is_stale(task.2) {
        return Ok(PluginQueryBatch::default());
    }
    if !s.registered.contains(&task.0.id) {
        s.register(&task.0, wp, mp, task.3)
            .map_err(|e| ("register", e))?;
        s.registered.insert(task.0.id.clone());
    }
    if core.is_stale(task.2) {
        return Ok(PluginQueryBatch::default());
    }
    s.query(&task.0, &task.1, task.3).map_err(|e| ("query", e))
}

fn rpc(stream: &mut WasmStream, req: &Value, deadline: Instant) -> Result<Value, WasmErr> {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(WasmErr::TimedOut);
    }
    #[cfg(unix)]
    {
        let e_tr = |e: io::Error| WasmErr::Transport(e.to_string());
        stream.set_read_timeout(Some(rem)).map_err(e_tr)?;
        stream.set_write_timeout(Some(rem)).map_err(e_tr)?;
    }
    let reply = host_rpc_bounded(stream, req, MAX_FRAME).map_err(|e| match &e {
        PluginError::Io(ie)
            if matches!(
                ie.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ) =>
        {
            WasmErr::TimedOut
        }
        _ => WasmErr::Transport(e.to_string()),
    })?;
    #[cfg(windows)]
    if Instant::now() > deadline {
        return Err(WasmErr::TimedOut);
    }
    Ok(reply)
}

impl WasmHostSession {
    fn connect(bin: &Path, deadline: Instant) -> Result<Self, WasmErr> {
        let tr = |e: String| WasmErr::Transport(e);
        let (tok_hex, _) = SessionToken::generate().map_err(|e| tr(e.to_string()))?;
        let tok = decode_hex_32(&tok_hex).ok_or_else(|| tr("bad token".into()))?;
        #[cfg(unix)]
        let (socket_dir, ep) = create_private_socket().map_err(|e| tr(e.to_string()))?;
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
            let r = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
            cmd.env("SystemRoot", &r)
                .env("PATH", format!(r"{r}\System32;{r}"));
        }
        let mut child = cmd.spawn().map_err(|e| {
            #[cfg(unix)]
            let _ = std::fs::remove_dir_all(&socket_dir);
            tr(e.to_string())
        })?;
        let clean = |c: &mut Child| {
            kill_process_tree(c);
            #[cfg(unix)]
            let _ = std::fs::remove_dir_all(&socket_dir);
        };
        let mut stream = loop {
            #[cfg(unix)]
            let conn = std::os::unix::net::UnixStream::connect(&ep);
            #[cfg(windows)]
            let conn = std::fs::OpenOptions::new().read(true).write(true).open(&ep);
            if let Ok(s) = conn {
                break s;
            }
            if let Ok(Some(st)) = child.try_wait() {
                clean(&mut child);
                return Err(tr(format!("exited ({st})")));
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                clean(&mut child);
                return Err(WasmErr::TimedOut);
            }
            thread::sleep(rem.min(Duration::from_millis(3)));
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
            }),
            Ok(r) => {
                clean(&mut child);
                Err(WasmErr::Rejected(
                    r.pointer("/Rejected/reason")
                        .and_then(Value::as_str)
                        .unwrap_or("rejected")
                        .into(),
                ))
            }
            Err(e) => {
                clean(&mut child);
                Err(e)
            }
        }
    }

    fn register(
        &mut self,
        p: &InstalledPlugin,
        wp: &Path,
        mp: &Path,
        dl: Instant,
    ) -> Result<(), WasmErr> {
        let rel = wp.strip_prefix(&p.root_dir).unwrap_or(wp).to_string_lossy();
        let wasm = read_bounded(&p.root_dir, &rel, MAX_WASM)
            .map_err(|e| WasmErr::Rejected(e.to_string()))?;
        let manifest =
            build_wasm_register_manifest(p, mp).map_err(|e| WasmErr::Rejected(e.to_string()))?;
        let req = json!({ "Register": { "plugin_id": p.id, "wasm": wasm, "manifest": manifest } });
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
        let reply = rpc(
            &mut self.stream,
            &json!({ "Query": { "plugin_id": p.id, "request": qreq } }),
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
}

#[cfg(unix)]
fn create_private_socket() -> io::Result<(PathBuf, PathBuf)> {
    use std::os::unix::fs::PermissionsExt;
    let tag = format!(
        "sfwh-{}-{}",
        std::process::id(),
        NONCE.fetch_add(1, Ordering::Relaxed)
    );
    let base =
        std::fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| PathBuf::from("/tmp"));
    let cand = base.join(&tag);
    let dir = if cand.join("h.sock").as_os_str().len() < 96 {
        cand
    } else {
        PathBuf::from("/tmp").join(&tag)
    };
    std::fs::create_dir_all(&dir)?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    Ok((dir.clone(), dir.join("h.sock")))
}

fn decode_hex_32(hex: &str) -> Option<Vec<u8>> {
    (hex.len() == 64 && hex.is_ascii()).then(|| {
        (0..32)
            .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok())
            .collect()
    })?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugins::{PluginRegistry, WarmPluginBridge};
    use std::fs;
    #[cfg(unix)]
    use std::io::{Read, Write};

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
    #[test]
    fn wasm_plugin_executes_over_authenticated_uds_host_and_enforces_hard_timeout() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        mk(
            &tmp.path().join("wd"),
            r#"{"id":"wasm.demo","name":"Demo","keyword":"wd","wasm":"plugin.wasm","version":"1.0.0","signer":"t","quota":{"max-memory-bytes":16777216,"max-fuel":2000000,"max-output-bytes":65536,"max-duration-ms":120,"max-concurrent-requests":4}}"#,
        );
        let (bin, exe) = (
            tmp.path().join("sparkflow-wasm-host"),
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
        let b = WarmPluginBridge::with_options(
            PluginRegistry::scan_with_wasm_host(tmp.path(), Some(&bin)),
            2,
            None,
        );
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
        let t0 = Instant::now();
        assert_eq!(
            b.query_batch_sync_bounded("wd fast", 10, Duration::from_millis(120))
                .items
                .len(),
            1
        );
        assert!(t0.elapsed() < Duration::from_millis(120));
        let t1 = Instant::now();
        assert!(
            b.query_batch_sync_bounded("wd hang", 11, Duration::from_millis(500))
                .items
                .is_empty()
                && t1.elapsed() < Duration::from_millis(300)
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
        let mut regd = HashSet::new();
        while let Some(req) = rd(&mut s) {
            if let Some(reg) = req.get("Register") {
                let id = reg["plugin_id"].as_str().unwrap();
                let w: Vec<u8> = serde_json::from_value(reg["wasm"].clone()).unwrap();
                assert!(
                    w.starts_with(b"\0asm")
                        && reg["manifest"]["id"].as_str() == Some(id)
                        && qv(&reg["manifest"]["quota"]) == CUSTOM_Q
                );
                regd.insert(id.to_owned());
                wr(&mut s, Value::String("Registered".into()));
            } else if let Some(q) = req.get("Query") {
                assert!(regd.contains(q["plugin_id"].as_str().unwrap()));
                let text = q["request"]["text"].as_str().unwrap_or("");
                if text == "hang" {
                    thread::sleep(Duration::from_secs(2));
                    break;
                }
                let seq = q["request"]["sequence"].as_u64().unwrap_or(1);
                wr(
                    &mut s,
                    json!({ "Query": { "sequence": seq, "stale": false, "items": [{ "id": "demo:query", "title": format!("WASM {text}"), "subtitle": "Isolated WASM host result", "score": 42.0, "effect": "pure" }]}}),
                );
            }
        }
    }
}
