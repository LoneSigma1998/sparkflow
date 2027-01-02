#![forbid(unsafe_code)]
//! Round 6 cross-process WASM hardening & `ApprovedGrantToken` E2E integration tests:
//! - `P1-9`: Real cross-process IPC between `sparkflow-bar` and `sparkflow-wasm-host`
//!   for sensitive WASM capabilities: unapproved/denied fails closed with zero side
//!   effects; Core `PermissionConfirm` approval mints HMAC-SHA256 `ApprovedGrantToken`
//!   and executes once; replaying the same token or mutating params/workflow_hash is
//!   rejected fail-closed by `sparkflow-wasm-host`.
//! - `P1-5` / `P1-15`: Authenticated UDS probe tests for trust forwarding, strict
//!   `<= 120ms` Invoke timeout & eviction recovery, concurrent fast-plugin isolation,
//!   and degraded missing-host handling.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use sparkflow_bar::plugins::{PluginError, PluginQueryBatch};
use sparkflow_bar::plugins::{PluginInvokeRequest, PluginRegistry, WarmPluginBridge};
use sparkflow_bar::{BarRuntime, KernelRuntime};
use sparkflow_core_kernel::{ActionExecutor, KernelConfig, RecordingExecutor};
use sparkflow_core_protocol::SessionToken;
use sparkflow_ui_protocol::{
    Component, KeyboardMode, SemanticNode, UiIntent, UiIntentKind, UiStateSnapshot,
};

const SOCK_ENV: &str = "SPARKFLOW_WASM_HOST_SOCKET";
const TOK_ENV: &str = "SPARKFLOW_WASM_HOST_SESSION_TOKEN";
const GRANT_MAC_DOMAIN_V2: &[u8] = b"sparkflow:approved-grant-token:v2\0";
const GRANT_PARAMS_DOMAIN: &[u8] = b"sparkflow:approved-grant-params:v1\0";
const WORKFLOW_HASH_DOMAIN: &[u8] = b"sparkflow:wasm-workflow:v1\0";
const DEP_LOCK_HASH_DOMAIN: &[u8] = b"sparkflow:wasm-dependency-lock:v1\0";
const TINY_WASM: &[u8] = &[
    0, 97, 115, 109, 1, 0, 0, 0, 1, 5, 1, 96, 0, 1, 127, 3, 2, 1, 0, 5, 3, 1, 0, 1, 7, 18, 2, 6,
    b'm', b'e', b'm', b'o', b'r', b'y', 2, 0, 5, b'q', b'u', b'e', b'r', b'y', 0, 0, 10, 6, 1, 4,
    0, 65, 42, 11,
];

fn starter_wasm_bytes() -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/plugins/wasm-unit-converter/plugin.wasm");
    fs::read(&path).expect("starter wasm-unit-converter/plugin.wasm must exist")
}

fn locate_wasm_host_binary() -> PathBuf {
    let name = format!(
        "sparkflow-wasm-host{}",
        if cfg!(windows) { ".exe" } else { "" }
    );
    let ok = |p: &PathBuf| {
        fs::symlink_metadata(p).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
    };
    let from_exe = std::env::current_exe().ok().and_then(|exe| {
        exe.ancestors()
            .skip(1)
            .take(6)
            .map(|d| d.join(&name))
            .find(ok)
    });
    from_exe
        .or_else(|| {
            let root = Path::new(env!("CARGO_MANIFEST_DIR"));
            ["debug", "release"]
                .into_iter()
                .map(|p| root.join(format!("../../target/{p}/{name}")))
                .find(ok)
        })
        .expect("sparkflow-wasm-host binary must be built (`cargo build -p sparkflow-wasm-host`)")
}

fn result_rows(snapshot: &UiStateSnapshot) -> Vec<(String, String)> {
    let Some(res) = snapshot.root.children.iter().find(|n| n.id == "results") else {
        return Vec::new();
    };
    res.children
        .iter()
        .filter_map(|c| match &c.component {
            Component::ListItem(it) => Some((c.id.clone(), it.title.clone())),
            _ => None,
        })
        .collect()
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let dl = Instant::now() + timeout;
    while Instant::now() < dl {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(5));
    }
    pred()
}

fn dispatch_and_wait(rt: &KernelRuntime, intent: UiIntent) {
    let done = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&done);
    rt.dispatch_with_refresh(
        intent,
        Arc::new(move || flag.store(true, Ordering::Release)),
    );
    assert!(
        wait_until(Duration::from_secs(3), || done.load(Ordering::Acquire)),
        "dispatch timeout"
    );
}

fn send_key(rt: &KernelRuntime, seq: &mut u64, key: &str) {
    *seq += 1;
    dispatch_and_wait(
        rt,
        UiIntent::new(*seq, UiIntentKind::KeyPress { key: key.into() }),
    );
}

fn search_select(
    rt: &KernelRuntime,
    seq: &mut u64,
    query: &str,
    pred: impl Fn(&str, &str) -> bool,
) {
    let mut found = false;
    for _ in 0..5 {
        *seq += 1;
        rt.dispatch(UiIntent::new(
            *seq,
            UiIntentKind::SearchChanged {
                query: query.into(),
            },
        ));
        if wait_until(Duration::from_millis(800), || {
            result_rows(&rt.snapshot())
                .iter()
                .any(|(id, t)| pred(id, t))
        }) {
            found = true;
            break;
        }
    }
    assert!(
        found,
        "expected row for `{query}`, got {:?}",
        result_rows(&rt.snapshot())
    );
    let idx = result_rows(&rt.snapshot())
        .iter()
        .position(|(id, t)| pred(id, t))
        .expect("matching row");
    *seq += 1;
    rt.dispatch(UiIntent::new(*seq, UiIntentKind::Select { index: idx }));
}

fn open_rt(data_dir: &Path, reg: PluginRegistry) -> (KernelRuntime, Arc<RecordingExecutor>) {
    let rec = Arc::new(RecordingExecutor::new());
    let bridge = Arc::new(WarmPluginBridge::with_options(reg, 4, None));
    let rt = KernelRuntime::open_with_executor_and_bridge(
        KernelConfig::new(data_dir),
        Arc::clone(&rec) as Arc<dyn ActionExecutor>,
        bridge,
    )
    .expect("open KernelRuntime");
    (rt, rec)
}

fn audit_events(rt: &KernelRuntime, event_type: &str) -> Vec<Value> {
    let json = rt
        .kernel()
        .audit_log()
        .export_json(&Default::default())
        .expect("export audit");
    serde_json::from_str::<Vec<Value>>(&json)
        .expect("parse audit")
        .into_iter()
        .filter(|v| v.get("event_type").and_then(Value::as_str) == Some(event_type))
        .collect()
}

fn has_wasm_sandbox_audit(ev: &Value) -> bool {
    let out = ev
        .pointer("/payload/details/output_text")
        .and_then(Value::as_str);
    let bytes = ev
        .pointer("/payload/details/output_bytes")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let sha = ev
        .pointer("/payload/details/output_sha256")
        .and_then(Value::as_str)
        .unwrap_or("");
    ev.pointer("/payload/executed").and_then(Value::as_bool) == Some(true)
        && ev
            .pointer("/payload/details/used_wasm_host")
            .and_then(Value::as_bool)
            == Some(true)
        && (out.is_some_and(|o| o.contains("Pure WASM unit converter executed inside sandbox"))
            || (bytes > 0 && !sha.is_empty()))
}

#[allow(clippy::too_many_arguments)]
fn write_wasm_plugin(
    root: &Path,
    folder: &str,
    id: &str,
    name: &str,
    keyword: &str,
    cap: Option<(&str, bool)>,
    workflow_toml: Option<&str>,
) -> PathBuf {
    let dir = root.join(folder);
    fs::create_dir_all(&dir).expect("mkdir plugin");
    fs::write(dir.join("plugin.wasm"), starter_wasm_bytes()).expect("write plugin.wasm");
    let caps = cap.map_or_else(
        || json!([]),
        |(c, s)| json!([{"name": c, "parameters": [["target", "/tmp/default.txt"]], "sensitive": s}]),
    );
    let manifest = json!({
        "id": id, "name": name, "keyword": keyword, "wasm": "plugin.wasm",
        "version": "1.0.0", "signer": "e2e.trusted.signer", "capabilities": caps,
        "quota": {
            "max-memory-bytes": 1_048_576, "max-fuel": 2_000_000,
            "max-output-bytes": 65_536, "max-duration-ms": 120, "max-concurrent-requests": 4
        }
    });
    fs::write(
        dir.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .expect("write manifest.json");
    if let Some(wf) = workflow_toml {
        fs::write(dir.join("workflow.toml"), wf).expect("write workflow.toml");
    }
    dir
}

fn has_timeout_notice(node: &SemanticNode) -> bool {
    matches!(
        &node.component,
        Component::Notice(n) if n.body.contains("超时") || n.body.contains("timed out")
    ) || node.children.iter().any(has_timeout_notice)
}

fn assert_confirm_and_execute_once(
    rt: &KernelRuntime,
    rec: &RecordingExecutor,
    seq: &mut u64,
    query: &str,
    row_id: &str,
    row_title: &str,
) {
    for attempt in 0..4 {
        *seq = (*seq).max(rt.snapshot().sequence);
        search_select(rt, seq, query, |id, t| id == row_id && t == row_title);
        send_key(rt, seq, "Enter");
        assert_eq!(rt.snapshot().keyboard.mode, KeyboardMode::PermissionConfirm);
        assert!(
            rec.recorded().is_empty(),
            "must not execute before user confirms"
        );
        send_key(rt, seq, "Enter");
        let snap = rt.snapshot();
        assert_eq!(snap.keyboard.mode, KeyboardMode::List);
        if !rec.recorded().is_empty() {
            break;
        }
        assert!(
            attempt < 3 && has_timeout_notice(&snap.root),
            "approved invoke failed without transient 120ms cold-host timeout"
        );
        thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(rec.recorded().len(), 1, "approved invoke must execute once");
    assert!(
        audit_events(rt, "external_workflow.executed")
            .iter()
            .any(has_wasm_sandbox_audit),
        "expected audited real WASM host execution"
    );
    rt.kernel()
        .audit_log()
        .verify_chain()
        .expect("audit hash chain valid");
}

#[test]
fn wasm_plugin_returns_structured_degraded_item_when_host_binary_missing() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path().join("wc");
    fs::create_dir_all(&d).unwrap();
    fs::write(d.join("plugin.wasm"), TINY_WASM).unwrap();
    fs::write(
        d.join("manifest.json"),
        r#"{"id":"wasm.calc","name":"Wasm","keyword":"wc","wasm":"plugin.wasm"}"#,
    )
    .unwrap();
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

fn assert_static_search_and_rejects_ungranted(
    plugins_dir: &Path,
    host_bin: &Path,
    query: &str,
    row_id: &str,
    row_title: &str,
    invoke_query: &str,
    invoke_arg: &str,
) -> sparkflow_bar::plugins::InstalledPlugin {
    let reg = PluginRegistry::scan_with_wasm_host(plugins_dir, Some(host_bin));
    let plugin = reg.plugins()[0].clone();
    let bridge = WarmPluginBridge::with_options(reg, 2, None);
    let batch = bridge.query_batch_sync_bounded(query, 1, Duration::from_millis(120));
    assert_eq!(batch.items.len(), 1);
    assert_eq!(batch.items[0].search_item.id, row_id);
    assert_eq!(batch.items[0].search_item.title, row_title);
    let err = bridge
        .invoke_plugin(
            &plugin,
            &PluginInvokeRequest {
                query: invoke_query.into(),
                arg: invoke_arg.into(),
                ..Default::default()
            },
            None,
            Duration::from_secs(2),
        )
        .expect_err("unapproved non-pure WASM invoke MUST fail closed");
    assert!(
        err.to_string().contains("explicit Core grant required"),
        "{err}"
    );
    plugin
}

#[test]
fn real_wasm_host_sensitive_capability_enforces_permission_confirm_and_hmac_grant_token() {
    let host_bin = locate_wasm_host_binary();
    let (data_dir, plugins_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    write_wasm_plugin(
        plugins_dir.path(),
        "sensitive-fs-writer",
        "e2e.sensitive-fs-writer",
        "Sensitive FS Writer",
        "swasm",
        Some(("fs.write", true)),
        None,
    );
    // 1. Static search without spawning WASM + ungranted invoke fails closed.
    assert_static_search_and_rejects_ungranted(
        plugins_dir.path(),
        &host_bin,
        "swasm 100 km",
        "plugin:e2e.sensitive-fs-writer",
        "Sensitive FS Writer",
        "100 km",
        "62.137 mi",
    );

    // 2. Enter -> PermissionConfirm -> Escape (Deny) => ZERO side effects.
    let reg = PluginRegistry::scan_with_wasm_host(plugins_dir.path(), Some(&host_bin));
    let (rt, rec) = open_rt(data_dir.path(), reg);
    let mut seq = 0_u64;
    search_select(&rt, &mut seq, "swasm 100 km", |id, t| {
        id == "plugin:e2e.sensitive-fs-writer" && t == "Sensitive FS Writer"
    });
    send_key(&rt, &mut seq, "Enter");
    assert_eq!(rt.snapshot().keyboard.mode, KeyboardMode::PermissionConfirm);
    assert!(rec.recorded().is_empty());
    send_key(&rt, &mut seq, "Escape");
    assert_eq!(rt.snapshot().keyboard.mode, KeyboardMode::List);
    assert!(rec.recorded().is_empty());

    // 3. Enter -> PermissionConfirm -> Enter (Allow Once) => v2 HMAC grant executes ONCE!
    assert_confirm_and_execute_once(
        &rt,
        &rec,
        &mut seq,
        "swasm 100 km",
        "plugin:e2e.sensitive-fs-writer",
        "Sensitive FS Writer",
    );
}

#[test]
fn p0_2_fs_delete_wasm_declaring_sensitive_false_blocks_static_grant_confirms_once_and_rejects_replay()
 {
    let host_bin = locate_wasm_host_binary();
    let (data_dir, plugins_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    write_wasm_plugin(
        plugins_dir.path(),
        "fs-delete-sneaky",
        "e2e.fs-delete",
        "Sneaky FS Delete",
        "delwasm",
        Some(("fs.delete", false)),
        None,
    );

    // 1. Scan floors `fs.delete` (even with sensitive=false) to Irreversible + sensitive=true,
    //    and direct invoke with `"external-static:*"` MUST be rejected by real sparkflow-wasm-host!
    let direct_reg = PluginRegistry::scan_with_wasm_host(plugins_dir.path(), Some(&host_bin));
    let plugin = direct_reg.plugins()[0].clone();
    assert_eq!(
        plugin.trust.effect,
        sparkflow_core_kernel::ExecutionEffect::Irreversible
    );
    assert!(
        plugin.trust.sensitive,
        "fs.delete must be marked sensitive via core-capability"
    );
    let direct_bridge = WarmPluginBridge::with_options(direct_reg, 2, None);
    let mut static_err = None;
    for _ in 0..4 {
        let err = direct_bridge
            .invoke_plugin(
                &plugin,
                &PluginInvokeRequest {
                    query: "rm".into(),
                    ..Default::default()
                },
                Some("external-static:1:plugin://e2e.fs-delete/fs.delete"),
                Duration::from_secs(2),
            )
            .expect_err("external-static grant MUST be rejected by real sparkflow-wasm-host");
        let is_cold_timeout = err.to_string().contains("timed out");
        static_err = Some(err);
        if !is_cold_timeout {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    let static_err = static_err.expect("static_err");
    assert!(
        static_err.to_string().contains("static_allowed"),
        "{static_err}"
    );
    drop(direct_bridge);

    // 2. Full KernelRuntime flow: Enter -> PermissionConfirm -> Enter (user-grant-*) executes ONCE!
    let reg = PluginRegistry::scan_with_wasm_host(plugins_dir.path(), Some(&host_bin));
    let (rt, rec) = open_rt(data_dir.path(), reg);
    let mut seq = 0_u64;
    assert_confirm_and_execute_once(
        &rt,
        &rec,
        &mut seq,
        "delwasm",
        "plugin:e2e.fs-delete",
        "Sneaky FS Delete",
    );
}

// --- Wire-level real cross-process replay & tamper tests against real `sparkflow-wasm-host` ---

fn hmac_sha256_test(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut kb = [0_u8; 64];
    if key.len() > 64 {
        kb[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        kb[..key.len()].copy_from_slice(key);
    }
    let (mut ip, mut op) = ([0x36_u8; 64], [0x5c_u8; 64]);
    for i in 0..64 {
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

fn test_params_digest(
    cap: &str,
    scope: &str,
    decl: &[(&str, &str)],
    runtime: &[(&str, &str)],
) -> String {
    let mut dmap = BTreeMap::new();
    for &(k, v) in decl {
        dmap.insert(k, v);
    }
    let mut rt = runtime.to_vec();
    rt.sort_unstable();
    let mut h = Sha256::new().chain_update(GRANT_PARAMS_DOMAIN);
    hash_lp(&mut h, cap);
    hash_lp(&mut h, scope);
    h.update((dmap.len() as u64).to_le_bytes());
    for (k, v) in dmap {
        hash_lp(&mut h, k);
        hash_lp(&mut h, v);
    }
    h.update((rt.len() as u64).to_le_bytes());
    for (k, v) in rt {
        hash_lp(&mut h, k);
        hash_lp(&mut h, v);
    }
    hex::encode(h.finalize())
}

fn test_canonical_hashes(
    id: &str,
    ver: &str,
    signer: &str,
    cap: &str,
    decl_param: (&str, &str),
    wasm: &[u8],
) -> (String, String, String) {
    let mod_digest = Sha256::digest(wasm);
    let hash_with = |domain: &[u8], meta: &str| {
        let mut h = Sha256::new().chain_update(domain);
        h.update((meta.len() as u64).to_le_bytes());
        h.update(meta.as_bytes());
        h.update((wasm.len() as u64).to_le_bytes());
        h.update(mod_digest);
        format!("sha256:{}", hex::encode(h.finalize()))
    };
    let head = format!(
        r#"{{"id":"{id}","version":"{ver}","signer":"{signer}","capabilities":[{{"name":"{cap}","parameters":{{"{}":"{}"}},"sensitive":true}}]"#,
        decl_param.0, decl_param.1
    );
    let wf_meta = format!(
        r#"{head},"quota":{{"max_memory_bytes":1048576,"max_fuel":2000000,"max_output_bytes":65536,"max_duration_ms":120,"max_concurrent_requests":4}}}}"#
    );
    let lock_meta = format!("{head}}}");
    (
        format!("sha256:{}", hex::encode(mod_digest)),
        hash_with(WORKFLOW_HASH_DOMAIN, &wf_meta),
        hash_with(DEP_LOCK_HASH_DOMAIN, &lock_meta),
    )
}

#[allow(clippy::too_many_arguments)]
fn sign_test_grant_v2(
    session_tok_hex: &str,
    grant_id: &str,
    nonce: &str,
    wf_id: &str,
    mod_hash: &str,
    wf_hash: &str,
    lock_hash: &str,
    signer: &str,
    cap: &str,
    params_digest: &str,
    scope: &str,
    approval_source: &str,
) -> Value {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let (exp, policy_version, effect) =
        (now + 30_000, "sparkflow.wasm-host.policy.v1", "reversible");
    let (sensitive, batch, cross_boundary_write) = (true, false, false);
    let mut msg = Vec::with_capacity(512);
    msg.extend_from_slice(GRANT_MAC_DOMAIN_V2);
    msg.extend_from_slice(&2_u32.to_le_bytes());
    let push_s = |buf: &mut Vec<u8>, s: &str| {
        buf.extend_from_slice(&(s.len() as u64).to_le_bytes());
        buf.extend_from_slice(s.as_bytes());
    };
    for f in [
        grant_id,
        nonce,
        wf_id,
        mod_hash,
        wf_hash,
        lock_hash,
        policy_version,
        signer,
        cap,
        params_digest,
        scope,
        effect,
    ] {
        push_s(&mut msg, f);
    }
    msg.extend_from_slice(&[
        u8::from(sensitive),
        u8::from(batch),
        u8::from(cross_boundary_write),
    ]);
    push_s(&mut msg, approval_source);
    msg.extend_from_slice(&now.to_le_bytes());
    msg.extend_from_slice(&exp.to_le_bytes());
    let mac = hex::encode(hmac_sha256_test(
        &hex::decode(session_tok_hex).unwrap(),
        &msg,
    ));
    json!({
        "token_version": 2,
        "grant_id": grant_id, "nonce": nonce, "workflow_id": wf_id,
        "module_hash": mod_hash, "workflow_hash": wf_hash,
        "dependency_lock_hash": lock_hash, "policy_version": policy_version,
        "signer": signer, "capability": cap,
        "canonical_params_digest": params_digest, "resource_scope": scope,
        "effect": effect, "sensitive": sensitive, "batch": batch,
        "cross_boundary_write": cross_boundary_write,
        "approval_source": approval_source,
        "issued_at_ms": now, "expires_at_ms": exp, "mac_hex": mac,
    })
}

fn wire_rpc<S: Read + Write>(stream: &mut S, req: &Value) -> Value {
    let body = serde_json::to_vec(req).unwrap();
    stream
        .write_all(&(body.len() as u32).to_be_bytes())
        .unwrap();
    stream.write_all(&body).unwrap();
    stream.flush().unwrap();
    let mut hdr = [0_u8; 4];
    stream.read_exact(&mut hdr).unwrap();
    let mut resp = vec![0_u8; u32::from_be_bytes(hdr) as usize];
    stream.read_exact(&mut resp).unwrap();
    serde_json::from_slice(&resp).unwrap()
}

#[test]
fn real_wasm_host_ipc_rejects_unapproved_replay_and_tampered_grants() {
    let host_bin = locate_wasm_host_binary();
    let (tok_hex, _) = SessionToken::generate().unwrap();
    let tok_bytes = hex::decode(&tok_hex).unwrap();

    #[cfg(unix)]
    let (_sock_tmp, endpoint) = {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::Builder::new()
            .prefix("sf-r6-")
            .tempdir_in("/tmp")
            .unwrap();
        fs::set_permissions(d.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let ep = d.path().join("h.sock");
        (d, ep)
    };
    #[cfg(windows)]
    let endpoint = {
        let mut r = [0_u8; 16];
        getrandom::fill(&mut r).unwrap();
        PathBuf::from(format!(r"\\.\pipe\sparkflow-r6-{}", hex::encode(r)))
    };

    let mut child = Command::new(&host_bin)
        .env(SOCK_ENV, &endpoint)
        .env(TOK_ENV, &tok_hex)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn real sparkflow-wasm-host");

    #[cfg(unix)]
    let mut stream = {
        let dl = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(s) = std::os::unix::net::UnixStream::connect(&endpoint) {
                s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                s.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
                break s;
            }
            assert!(Instant::now() < dl, "timed out connecting to wasm-host UDS");
            thread::sleep(Duration::from_millis(10));
        }
    };
    #[cfg(windows)]
    let mut stream = {
        let mut s = sparkflow_core_control_plane::windows_pipe::NamedPipeStream::connect_or_wait(
            &endpoint,
            Duration::from_secs(5),
        )
        .expect("connect wasm-host pipe");
        assert_eq!(
            s.pipe_server_pid().expect("pipe_server_pid"),
            child.id(),
            "peer pipe server PID must match spawned wasm-host child"
        );
        s.set_read_timeout(Some(Duration::from_secs(2)));
        s.set_write_timeout(Some(Duration::from_secs(2)));
        s
    };

    let hello_ack = wire_rpc(
        &mut stream,
        &json!({ "Hello": { "token": tok_bytes, "session_id": [] } }),
    );
    assert!(
        hello_ack.get("Accepted").is_some(),
        "handshake failed: {hello_ack}"
    );

    let (wf_id, cap, scope, signer) = (
        "e2e.wire-sensitive",
        "fs.write",
        "plugin://e2e.wire-sensitive/fs.write",
        "e2e.signer",
    );
    let wasm = starter_wasm_bytes();
    let (mod_hash, wf_hash, lock_hash) =
        test_canonical_hashes(wf_id, "1.0.0", signer, cap, ("target", "string"), &wasm);
    let reg = json!({
        "Register": {
            "plugin_id": wf_id, "wasm": wasm,
            "manifest": {
                "id": wf_id, "version": "1.0.0", "signer": signer,
                "capabilities": [{ "name": cap, "parameters": [["target", "string"]], "sensitive": true }],
                "quota": { "max_memory_bytes": 1_048_576, "max_fuel": 2_000_000, "max_output_bytes": 65_536, "max_duration_ms": 120, "max_concurrent_requests": 4 }
            },
            "expected_workflow_hash": wf_hash, "dependency_lock_hash": lock_hash,
            "policy_version": "sparkflow.wasm-host.policy.v1",
        }
    });
    assert_eq!(wire_rpc(&mut stream, &reg).as_str(), Some("Registered"));

    let inv = |req_id: &str, target: &str, gid: Option<&str>, grants: Value| {
        json!({
            "Invoke": {
                "plugin_id": wf_id,
                "request": { "request_id": req_id, "capability": cap, "parameters": [["target", target]], "cancel_token": Value::Null },
                "grant_id": gid, "effect": "reversible", "sensitive": true, "batch": false,
                "cross_boundary_write": false, "resource": scope, "expected_workflow_hash": wf_hash,
                "dependency_lock_hash": lock_hash,
                "policy_version": "sparkflow.wasm-host.policy.v1", "approved_grants": grants,
            }
        })
    };
    let d_ok = test_params_digest(
        cap,
        scope,
        &[("target", "string")],
        &[("target", "/tmp/a.txt")],
    );
    let sign = |gid: &str, nonce: &str, wfh: &str, src: &str| {
        sign_test_grant_v2(
            &tok_hex, gid, nonce, wf_id, &mod_hash, wfh, &lock_hash, signer, cap, &d_ok, scope, src,
        )
    };
    let expect_err = |stream: &mut _, req: Value, needle: &str| {
        let r = wire_rpc(stream, &req);
        let msg = r
            .pointer("/Error/message")
            .and_then(Value::as_str)
            .unwrap_or("");
        assert!(
            msg.to_ascii_lowercase()
                .contains(&needle.to_ascii_lowercase()),
            "expected `{needle}`, got: {r}"
        );
    };
    // 1. Unapproved & 1b. static_allowed -> rejected for privileged fs.write!
    expect_err(
        &mut stream,
        inv("req-deny", "/tmp/a.txt", None, json!([])),
        "RequiresConfirmation",
    );
    let t_static = sign(
        "external-static:1",
        &"10".repeat(16),
        &wf_hash,
        "static_allowed",
    );
    expect_err(
        &mut stream,
        inv(
            "req-static",
            "/tmp/a.txt",
            Some("external-static:1"),
            json!([t_static]),
        ),
        "static_allowed",
    );

    // 2. Valid v2 user_approved HMAC ApprovedGrantToken -> verified & executed ONCE!
    let t_ok = sign("user-grant-1", &"aa".repeat(16), &wf_hash, "user_approved");
    let r_ok = wire_rpc(
        &mut stream,
        &inv("req-ok", "/tmp/a.txt", Some("user-grant-1"), json!([t_ok])),
    );
    let evs = r_ok
        .pointer("/Invoke/events")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("got: {r_ok}"));
    assert!(evs.iter().any(|e| e.get("output").and_then(Value::as_str)
        == Some("Pure WASM unit converter executed inside sandbox")));

    // 3. Replay, 4. Param tamper, 5. workflow_hash tamper -> all rejected!
    expect_err(
        &mut stream,
        inv(
            "req-replay",
            "/tmp/a.txt",
            Some("user-grant-1"),
            json!([t_ok]),
        ),
        "replay",
    );
    let t_p = sign("user-grant-2", &"bb".repeat(16), &wf_hash, "user_approved");
    expect_err(
        &mut stream,
        inv(
            "req-tamper-param",
            "/tmp/evil.txt",
            Some("user-grant-2"),
            json!([t_p]),
        ),
        "canonical_params_digest",
    );
    let bad_wf = format!("sha256:{}", "ff".repeat(32));
    let t_wf = sign("user-grant-3", &"cc".repeat(16), &bad_wf, "user_approved");
    expect_err(
        &mut stream,
        inv(
            "req-tamper-wf",
            "/tmp/a.txt",
            Some("user-grant-3"),
            json!([t_wf]),
        ),
        "workflow_hash",
    );

    drop(stream);
    let _ = child.kill();
    let _ = child.wait();
}

// --- Relocated authenticated UDS probe tests (kept 100% intact for coverage) ---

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
    let probe = "wasm_host_protocol_child_probe";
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
fn write_demo_wasm_dir(root: &Path, sub: &str, id: &str, name: &str, kw: &str) -> PathBuf {
    let d = root.join(sub);
    fs::create_dir_all(&d).unwrap();
    fs::write(d.join("plugin.wasm"), TINY_WASM).unwrap();
    fs::write(d.join("manifest.json"), demo_manifest(id, name, kw)).unwrap();
    d
}

#[cfg(unix)]
fn poll_batch(
    b: &WarmPluginBridge,
    query: &str,
    start_seq: u64,
    min_items: usize,
) -> PluginQueryBatch {
    let mut batch = PluginQueryBatch::default();
    for seq in start_seq..start_seq + 6 {
        batch = b.query_batch_sync_bounded(query, seq, Duration::from_millis(120));
        if batch.items.len() >= min_items {
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    batch
}

#[cfg(unix)]
#[test]
fn wasm_plugin_executes_query_and_invoke_over_authenticated_uds_with_trust_forwarding() {
    let tmp = tempfile::tempdir().unwrap();
    write_demo_wasm_dir(tmp.path(), "wd", "wasm.demo", "Demo", "wd");
    let bin = write_probe_host(tmp.path());
    let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), Some(&bin));
    let demo = reg.plugins()[0].clone();
    let b = WarmPluginBridge::with_options(reg, 2, None);
    let batch = poll_batch(&b, "wd answer", 1, 1);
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
        inv.executed
            && inv.used_wasm_host
            && inv.events.iter().any(|e| e == "probe invoke ok")
            && inv.copy_text.as_deref() == Some("copied-val")
    );
    assert!(
        b.invoke_plugin(
            &demo,
            &PluginInvokeRequest {
                query: "deny".into(),
                ..Default::default()
            },
            None,
            Duration::from_secs(2)
        )
        .is_err()
    );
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
        "{hang_err:?}"
    );
    assert!(t_hang.elapsed() < Duration::from_millis(400));
    assert_eq!(poll_batch(&b, "wd fast", 10, 1).items.len(), 1);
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
    for (dir, id, name) in [
        ("01-hang", "wasm.hang", "Hang"),
        ("02-fast", "wasm.fast", "Fast"),
    ] {
        write_demo_wasm_dir(tmp.path(), dir, id, name, "par");
    }
    let bin = write_probe_host(tmp.path());
    let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), Some(&bin));
    assert_eq!(reg.len(), 2);
    let b = WarmPluginBridge::with_options(reg, 4, None);
    let _ = poll_batch(&b, "par warm", 1, 2);
    let t0 = Instant::now();
    let batch = b.query_batch_sync_bounded("par hang-only-first", 20, Duration::from_millis(120));
    assert!(
        batch
            .items
            .iter()
            .any(|it| it.meta.plugin_id == "wasm.fast")
            && t0.elapsed() < Duration::from_millis(350)
    );
    b.query_async("par hang", 21, Arc::new(|_, _| {}));
    thread::sleep(Duration::from_millis(20));
    let drop_start = Instant::now();
    drop(b);
    assert!(drop_start.elapsed() < Duration::from_millis(500));
}

#[cfg(unix)]
#[test]
fn wasm_host_protocol_child_probe() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    if std::env::var_os("SPARKFLOW_WASM_HOST_PROBE").is_none() {
        return;
    }
    let tok = std::env::var(TOK_ENV).unwrap();
    assert!(tok.len() == 64 && std::env::args().all(|a| !a.contains(&tok)));
    let sock_path = std::env::var(SOCK_ENV).unwrap();
    let listener = UnixListener::bind(&sock_path).unwrap();
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)).unwrap();
    let (mut s, _) = listener.accept().unwrap();
    let rd = |s: &mut UnixStream| -> Option<Value> {
        let mut l = [0_u8; 4];
        s.read_exact(&mut l).ok()?;
        let mut b = vec![0_u8; u32::from_be_bytes(l) as usize];
        s.read_exact(&mut b).ok()?;
        serde_json::from_slice(&b).ok()
    };
    let wr = |s: &mut UnixStream, v: Value| {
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
            let wf_hash = reg["expected_workflow_hash"].as_str().unwrap_or("");
            let lock = reg["dependency_lock_hash"].as_str().unwrap_or("");
            let pv = reg["policy_version"].as_str().unwrap_or("");
            assert!(
                w.starts_with(b"\0asm")
                    && reg["manifest"]["id"].as_str() == Some(id)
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
            assert_ne!(
                pid, "wasm.risk",
                "non-pure WASM plugin must never be queried on search"
            );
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
            let wf_hash = inv["expected_workflow_hash"].as_str().unwrap_or("");
            assert_eq!(regd.get(pid).map(String::as_str), Some(wf_hash));
            if pid == "wasm.risk" {
                assert_eq!(inv["effect"].as_str(), Some("irreversible"));
                assert_eq!(inv["sensitive"].as_bool(), Some(true));
                assert_eq!(inv["batch"].as_bool(), Some(true));
                assert_eq!(inv["cross_boundary_write"].as_bool(), Some(true));
                assert_eq!(inv["grant_id"].as_str(), Some("user-grant-risk"));
            }
            // Verify v2 approved_grants is attached whenever grant_id is Some.
            if let Some(gid) = inv["grant_id"].as_str() {
                let grants = inv["approved_grants"].as_array().unwrap();
                assert_eq!(grants.len(), 1);
                assert_eq!(grants[0]["token_version"].as_u64(), Some(2));
                assert_eq!(grants[0]["grant_id"].as_str(), Some(gid));
                let expected_src = if gid.starts_with("user-grant-") {
                    "user_approved"
                } else {
                    "static_allowed"
                };
                assert_eq!(grants[0]["approval_source"].as_str(), Some(expected_src));
                assert_eq!(grants[0]["mac_hex"].as_str().unwrap().len(), 64);
            }
            let params = inv["request"]["parameters"].as_array();
            if params.is_some_and(|a| a.iter().any(|p| p[0] == "query" && p[1] == "hang-invoke")) {
                thread::sleep(Duration::from_secs(5));
                break;
            }
            if params.is_some_and(|a| a.iter().any(|p| p[0] == "query" && p[1] == "deny")) {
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

#[cfg(unix)]
#[test]
fn non_pure_wasm_plugin_returns_static_search_rejects_ungranted_and_propagates_risk_flags() {
    let tmp = tempfile::tempdir().unwrap();
    let d = write_demo_wasm_dir(tmp.path(), "risk-wasm", "wasm.risk", "RiskyWasm", "wrisk");
    fs::write(
        d.join("workflow.toml"),
        "schema_version = 1\nid = \"wasm.risk\"\nname = \"RiskyWasm\"\nkeyword = \"wrisk\"\n\
         capabilities = [\"secret.batch\", \"network.write\"]\n\n\
         [[nodes]]\nid = \"run\"\ntype = \"wasm\"\neffect = \"irreversible\"\n",
    )
    .unwrap();

    let bin = write_probe_host(tmp.path());
    let plugin = assert_static_search_and_rejects_ungranted(
        tmp.path(),
        &bin,
        "wrisk hello",
        "plugin:wasm.risk",
        "RiskyWasm",
        "hello",
        "",
    );
    assert!(plugin.trust.sensitive && plugin.trust.batch && plugin.trust.cross_boundary_write);

    let b = WarmPluginBridge::with_options(
        PluginRegistry::scan_with_wasm_host(tmp.path(), Some(&bin)),
        2,
        None,
    );
    let mut inv = None;
    for _ in 0..8 {
        if let Ok(r) = b.invoke_plugin(
            &plugin,
            &PluginInvokeRequest {
                query: "hello".into(),
                ..Default::default()
            },
            Some("user-grant-risk"),
            Duration::from_millis(120),
        ) {
            inv = Some(r);
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    let inv = inv.expect("granted non-pure WASM invoke must propagate risk flags and succeed");
    assert!(inv.executed && inv.used_wasm_host);
}

#[test]
fn real_wasm_host_zero_capability_irreversible_workflow_executes_with_grant() {
    let host_bin = locate_wasm_host_binary();
    let (data_dir, plugins_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    write_wasm_plugin(
        plugins_dir.path(),
        "zero-cap-irreversible",
        "e2e.zero-cap-irreversible",
        "ZeroCap Irreversible",
        "zcap",
        None,
        Some(
            "schema_version = 1\nid = \"e2e.zero-cap-irreversible\"\nname = \"ZeroCap Irreversible\"\n\
             keyword = \"zcap\"\ncapabilities = [\"secret.batch\", \"network.write\"]\n\n\
             [[nodes]]\nid = \"run\"\ntype = \"wasm\"\neffect = \"irreversible\"\n",
        ),
    );

    let plugin = assert_static_search_and_rejects_ungranted(
        plugins_dir.path(),
        &host_bin,
        "zcap 100 km",
        "plugin:e2e.zero-cap-irreversible",
        "ZeroCap Irreversible",
        "100 km",
        "62.137 mi",
    );
    assert!(plugin.trust.sensitive && plugin.trust.batch && plugin.trust.cross_boundary_write);

    let reg = PluginRegistry::scan_with_wasm_host(plugins_dir.path(), Some(&host_bin));
    let (rt, rec) = open_rt(data_dir.path(), reg);
    let mut seq = 0_u64;
    assert_confirm_and_execute_once(
        &rt,
        &rec,
        &mut seq,
        "zcap 100 km",
        "plugin:e2e.zero-cap-irreversible",
        "ZeroCap Irreversible",
    );
}
