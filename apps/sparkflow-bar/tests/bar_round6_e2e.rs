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
use sparkflow_ui_protocol::{Component, KeyboardMode, UiIntent, UiIntentKind, UiStateSnapshot};

const SOCK_ENV: &str = "SPARKFLOW_WASM_HOST_SOCKET";
const TOK_ENV: &str = "SPARKFLOW_WASM_HOST_SESSION_TOKEN";
const GRANT_MAC_DOMAIN: &[u8] = b"sparkflow:approved-grant-token:v1\0";
const GRANT_PARAMS_DOMAIN: &[u8] = b"sparkflow:approved-grant-params:v1\0";
const WORKFLOW_HASH_DOMAIN: &[u8] = b"sparkflow:wasm-workflow:v1\0";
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
    if let Ok(exe) = std::env::current_exe()
        && let Some(p) = exe
            .ancestors()
            .skip(1)
            .take(6)
            .map(|d| d.join(&name))
            .find(ok)
    {
        return p;
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    ["debug", "release"]
        .into_iter()
        .map(|p| root.join(format!("../../target/{p}/{name}")))
        .find(ok)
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

fn write_sensitive_wasm_plugin(root: &Path) -> PathBuf {
    let dir = root.join("sensitive-fs-writer");
    fs::create_dir_all(&dir).expect("mkdir plugin");
    fs::write(dir.join("plugin.wasm"), starter_wasm_bytes()).expect("write plugin.wasm");
    let manifest = json!({
        "id": "e2e.sensitive-fs-writer",
        "name": "Sensitive FS Writer",
        "keyword": "swasm",
        "wasm": "plugin.wasm",
        "version": "1.0.0",
        "signer": "e2e.trusted.signer",
        "capabilities": [{
            "name": "fs.write",
            "parameters": [["target", "/tmp/default.txt"]],
            "sensitive": true
        }],
        "quota": {
            "max-memory-bytes": 1_048_576,
            "max-fuel": 2_000_000,
            "max-output-bytes": 65_536,
            "max-duration-ms": 120,
            "max-concurrent-requests": 4
        }
    });
    fs::write(
        dir.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .expect("write manifest.json");
    dir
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

#[test]
fn real_wasm_host_sensitive_capability_enforces_permission_confirm_and_hmac_grant_token() {
    let host_bin = locate_wasm_host_binary();
    let (data_dir, plugins_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    write_sensitive_wasm_plugin(plugins_dir.path());

    // 1. Non-pure/sensitive WASM plugin MUST return static discoverable item on search
    //    WITHOUT spawning/querying WASM, and MUST reject `grant_id = None` fail-closed!
    let direct_reg = PluginRegistry::scan_with_wasm_host(plugins_dir.path(), Some(&host_bin));
    let plugin = direct_reg.plugins()[0].clone();
    let direct_bridge = WarmPluginBridge::with_options(direct_reg, 2, None);
    let search_batch =
        direct_bridge.query_batch_sync_bounded("swasm 100 km", 1, Duration::from_millis(120));
    assert_eq!(search_batch.items.len(), 1);
    assert_eq!(
        search_batch.items[0].search_item.id,
        "plugin:e2e.sensitive-fs-writer"
    );
    assert_eq!(
        search_batch.items[0].search_item.title,
        "Sensitive FS Writer"
    );
    let unapproved_err = direct_bridge
        .invoke_plugin(
            &plugin,
            &PluginInvokeRequest {
                query: "100 km".into(),
                arg: "62.137 mi".into(),
                ..Default::default()
            },
            None,
            Duration::from_secs(2),
        )
        .expect_err("unapproved sensitive WASM invoke MUST fail closed without Core grant");
    assert!(
        unapproved_err
            .to_string()
            .contains("explicit Core grant required"),
        "expected explicit Core grant rejection, got: {unapproved_err}"
    );
    drop(direct_bridge);

    // 2. Full KernelRuntime flow: Enter -> PermissionConfirm -> Escape (Deny) => ZERO side effects.
    let reg = PluginRegistry::scan_with_wasm_host(plugins_dir.path(), Some(&host_bin));
    let (rt, rec) = open_rt(data_dir.path(), reg);
    let mut seq = 0_u64;
    search_select(&rt, &mut seq, "swasm 100 km", |id, title| {
        id == "plugin:e2e.sensitive-fs-writer" && title == "Sensitive FS Writer"
    });
    send_key(&rt, &mut seq, "Enter");
    assert_eq!(rt.snapshot().keyboard.mode, KeyboardMode::PermissionConfirm);
    assert!(
        rec.recorded().is_empty(),
        "must not execute before user confirms"
    );

    // User denies (Escape): zero side effects, returns to List mode.
    send_key(&rt, &mut seq, "Escape");
    assert_eq!(rt.snapshot().keyboard.mode, KeyboardMode::List);
    assert!(
        rec.recorded().is_empty(),
        "denied sensitive WASM invoke must cause zero side effects"
    );

    // 3. Full KernelRuntime flow: Enter -> PermissionConfirm -> Enter (Allow Once):
    //    sparkflow-bar mints HMAC-SHA256 ApprovedGrantToken, real sparkflow-wasm-host verifies
    //    and executes ONCE, returning sandbox output!
    search_select(&rt, &mut seq, "swasm 100 km", |id, title| {
        id == "plugin:e2e.sensitive-fs-writer" && title == "Sensitive FS Writer"
    });
    send_key(&rt, &mut seq, "Enter");
    assert_eq!(rt.snapshot().keyboard.mode, KeyboardMode::PermissionConfirm);
    send_key(&rt, &mut seq, "Enter");
    assert_eq!(rt.snapshot().keyboard.mode, KeyboardMode::List);
    assert_eq!(
        rec.recorded().len(),
        1,
        "approved sensitive WASM invoke must execute once and record copy side effect"
    );
    let executed_events = audit_events(&rt, "external_workflow.executed");
    assert!(
        executed_events.iter().any(|ev| {
            ev.pointer("/payload/executed").and_then(Value::as_bool) == Some(true)
                && ev
                    .pointer("/payload/details/used_wasm_host")
                    .and_then(Value::as_bool)
                    == Some(true)
                && ev
                    .pointer("/payload/details/output_text")
                    .and_then(Value::as_str)
                    .is_some_and(|o| o.contains("Pure WASM unit converter executed inside sandbox"))
        }),
        "expected audited real WASM host execution, got: {executed_events:?}"
    );
    rt.kernel()
        .audit_log()
        .verify_chain()
        .expect("audit hash chain must remain valid");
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

fn test_canonical_workflow_hash(
    id: &str,
    ver: &str,
    signer: &str,
    cap: &str,
    decl_param: (&str, &str),
    wasm: &[u8],
) -> String {
    let meta = format!(
        r#"{{"id":"{id}","version":"{ver}","signer":"{signer}","capabilities":[{{"name":"{cap}","parameters":{{"{pk}":"{pv}"}},"sensitive":true}}],"quota":{{"max_memory_bytes":1048576,"max_fuel":2000000,"max_output_bytes":65536,"max_duration_ms":120,"max_concurrent_requests":4}}}}"#,
        pk = decl_param.0,
        pv = decl_param.1
    );
    let mod_digest = Sha256::digest(wasm);
    let mut h = Sha256::new().chain_update(WORKFLOW_HASH_DOMAIN);
    h.update((meta.len() as u64).to_le_bytes());
    h.update(meta.as_bytes());
    h.update((wasm.len() as u64).to_le_bytes());
    h.update(mod_digest);
    format!("sha256:{}", hex::encode(h.finalize()))
}

fn sign_test_grant(
    session_tok_hex: &str,
    grant_id: &str,
    nonce: &str,
    wf_id: &str,
    wf_hash: &str,
    cap: &str,
    params_digest: &str,
) -> Value {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let exp = now + 30_000;
    let mut msg = Vec::new();
    msg.extend_from_slice(GRANT_MAC_DOMAIN);
    for f in [grant_id, nonce, wf_id, wf_hash, cap, params_digest] {
        msg.extend_from_slice(&(f.len() as u64).to_le_bytes());
        msg.extend_from_slice(f.as_bytes());
    }
    msg.extend_from_slice(&now.to_le_bytes());
    msg.extend_from_slice(&exp.to_le_bytes());
    let key = hex::decode(session_tok_hex).unwrap();
    let mac = hex::encode(hmac_sha256_test(&key, &msg));
    json!({
        "grant_id": grant_id, "nonce": nonce, "workflow_id": wf_id, "workflow_hash": wf_hash,
        "capability": cap, "canonical_params_digest": params_digest,
        "issued_at_unix_ms": now, "expires_at_unix_ms": exp, "mac_hex": mac,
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

    let wasm = starter_wasm_bytes();
    let wf_id = "e2e.wire-sensitive";
    let cap = "fs.write";
    let scope = "plugin://e2e.wire-sensitive/fs.write";
    let wf_hash = test_canonical_workflow_hash(
        wf_id,
        "1.0.0",
        "e2e.signer",
        cap,
        ("target", "string"),
        &wasm,
    );
    let reg_reply = wire_rpc(
        &mut stream,
        &json!({
            "Register": {
                "plugin_id": wf_id,
                "wasm": wasm,
                "manifest": {
                    "id": wf_id, "version": "1.0.0", "signer": "e2e.signer",
                    "capabilities": [{ "name": cap, "parameters": [["target", "string"]], "sensitive": true }],
                    "quota": { "max_memory_bytes": 1_048_576, "max_fuel": 2_000_000, "max_output_bytes": 65_536, "max_duration_ms": 120, "max_concurrent_requests": 4 }
                },
                "expected_workflow_hash": wf_hash,
                "policy_version": "sparkflow.wasm-host.policy.v1",
            }
        }),
    );
    assert_eq!(reg_reply.as_str(), Some("Registered"), "{reg_reply}");

    let invoke_frame = |req_id: &str,
                        target: &str,
                        gid: Option<&str>,
                        wf_h: &str,
                        grants: Value| {
        json!({
            "Invoke": {
                "plugin_id": wf_id,
                "request": { "request_id": req_id, "capability": cap, "parameters": [["target", target]], "cancel_token": Value::Null },
                "grant_id": gid, "effect": "reversible", "sensitive": true, "batch": false,
                "cross_boundary_write": false, "resource": scope, "expected_workflow_hash": wf_h,
                "policy_version": "sparkflow.wasm-host.policy.v1", "approved_grants": grants,
            }
        })
    };

    // 1. Unapproved (no grant) -> rejected, ZERO execution.
    let r_deny = wire_rpc(
        &mut stream,
        &invoke_frame("req-deny", "/tmp/a.txt", None, &wf_hash, json!([])),
    );
    assert!(
        r_deny
            .pointer("/Error/message")
            .and_then(Value::as_str)
            .is_some_and(|m| m.contains("RequiresConfirmation")),
        "expected RequiresConfirmation, got: {r_deny}"
    );

    // 2. Valid HMAC ApprovedGrantToken -> verified & executed ONCE!
    let d_ok = test_params_digest(
        cap,
        scope,
        &[("target", "string")],
        &[("target", "/tmp/a.txt")],
    );
    let tok_ok = sign_test_grant(
        &tok_hex,
        "grant-1",
        &"aa".repeat(16),
        wf_id,
        &wf_hash,
        cap,
        &d_ok,
    );
    let r_ok = wire_rpc(
        &mut stream,
        &invoke_frame(
            "req-ok",
            "/tmp/a.txt",
            Some("grant-1"),
            &wf_hash,
            json!([tok_ok]),
        ),
    );
    let events = r_ok
        .pointer("/Invoke/events")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("expected Invoke events, got: {r_ok}"));
    assert!(
        events
            .iter()
            .any(|e| e.get("output").and_then(Value::as_str)
                == Some("Pure WASM unit converter executed inside sandbox")),
        "{events:?}"
    );

    // 3. Replay exact same token -> rejected (replay detected)!
    let r_replay = wire_rpc(
        &mut stream,
        &invoke_frame(
            "req-replay",
            "/tmp/a.txt",
            Some("grant-1"),
            &wf_hash,
            json!([tok_ok]),
        ),
    );
    assert!(
        r_replay
            .pointer("/Error/message")
            .and_then(Value::as_str)
            .is_some_and(|m| m.to_ascii_lowercase().contains("replay")),
        "expected replay rejection, got: {r_replay}"
    );

    // 4. Mutate invocation params while keeping fresh token signed for `/tmp/a.txt` -> rejected!
    let tok_p = sign_test_grant(
        &tok_hex,
        "grant-2",
        &"bb".repeat(16),
        wf_id,
        &wf_hash,
        cap,
        &d_ok,
    );
    let r_param = wire_rpc(
        &mut stream,
        &invoke_frame(
            "req-tamper-param",
            "/tmp/evil.txt",
            Some("grant-2"),
            &wf_hash,
            json!([tok_p]),
        ),
    );
    assert!(
        r_param
            .pointer("/Error/message")
            .and_then(Value::as_str)
            .is_some_and(|m| m.contains("canonical_params_digest")),
        "expected params digest mismatch, got: {r_param}"
    );

    // 5. Mutate workflow_hash in token -> rejected!
    let bad_wf = format!("sha256:{}", "ff".repeat(32));
    let tok_wf = sign_test_grant(
        &tok_hex,
        "grant-3",
        &"cc".repeat(16),
        wf_id,
        &bad_wf,
        cap,
        &d_ok,
    );
    let r_wf = wire_rpc(
        &mut stream,
        &invoke_frame(
            "req-tamper-wf",
            "/tmp/a.txt",
            Some("grant-3"),
            &wf_hash,
            json!([tok_wf]),
        ),
    );
    assert!(
        r_wf.pointer("/Error/message")
            .and_then(Value::as_str)
            .is_some_and(|m| m.contains("workflow_hash")),
        "expected workflow_hash rejection, got: {r_wf}"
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
#[test]
fn wasm_plugin_executes_query_and_invoke_over_authenticated_uds_with_trust_forwarding() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path().join("wd");
    fs::create_dir_all(&d).unwrap();
    fs::write(d.join("plugin.wasm"), TINY_WASM).unwrap();
    fs::write(
        d.join("manifest.json"),
        demo_manifest("wasm.demo", "Demo", "wd"),
    )
    .unwrap();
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
    assert!(
        b.invoke_plugin(
            &demo,
            &PluginInvokeRequest {
                query: "deny".into(),
                ..Default::default()
            },
            None,
            Duration::from_secs(2),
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
    let mut recovered = PluginQueryBatch::default();
    for seq in 10..=15_u64 {
        recovered = b.query_batch_sync_bounded("wd fast", seq, Duration::from_millis(120));
        if !recovered.items.is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(recovered.items.len(), 1);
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
        let d = tmp.path().join(dir);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("plugin.wasm"), TINY_WASM).unwrap();
        fs::write(d.join("manifest.json"), demo_manifest(id, name, "par")).unwrap();
    }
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
    let batch = b.query_batch_sync_bounded("par hang-only-first", 20, Duration::from_millis(120));
    assert!(
        batch
            .items
            .iter()
            .any(|it| it.meta.plugin_id == "wasm.fast")
    );
    assert!(t0.elapsed() < Duration::from_millis(350));
    b.query_async("par hang", 21, Arc::new(|_, _| {}));
    thread::sleep(Duration::from_millis(20));
    let drop_start = Instant::now();
    drop(b);
    assert!(drop_start.elapsed() < Duration::from_millis(500));
}

#[cfg(unix)]
#[test]
fn wasm_host_protocol_child_probe() {
    use std::os::unix::net::{UnixListener, UnixStream};
    if std::env::var_os("SPARKFLOW_WASM_HOST_PROBE").is_none() {
        return;
    }
    let tok = std::env::var(TOK_ENV).unwrap();
    assert!(tok.len() == 64 && std::env::args().all(|a| !a.contains(&tok)));
    let (mut s, _) = UnixListener::bind(std::env::var(SOCK_ENV).unwrap())
        .unwrap()
        .accept()
        .unwrap();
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
                assert_eq!(inv["grant_id"].as_str(), Some("grant-risk"));
            }
            // Verify approved_grants is attached whenever grant_id is Some.
            if let Some(gid) = inv["grant_id"].as_str() {
                let grants = inv["approved_grants"].as_array().unwrap();
                assert_eq!(grants.len(), 1);
                assert_eq!(grants[0]["grant_id"].as_str(), Some(gid));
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
    let d = tmp.path().join("risk-wasm");
    fs::create_dir_all(&d).unwrap();
    fs::write(d.join("plugin.wasm"), TINY_WASM).unwrap();
    // `manifest.json` declares empty capabilities, while `workflow.toml` declares
    // `irreversible` + sensitive/batch/cross-boundary capabilities.
    fs::write(
        d.join("manifest.json"),
        demo_manifest("wasm.risk", "RiskyWasm", "wrisk"),
    )
    .unwrap();
    fs::write(
        d.join("workflow.toml"),
        "schema_version = 1\nid = \"wasm.risk\"\nname = \"RiskyWasm\"\nkeyword = \"wrisk\"\n\
         capabilities = [\"secret.batch\", \"network.write\"]\n\n\
         [[nodes]]\nid = \"run\"\ntype = \"wasm\"\neffect = \"irreversible\"\n",
    )
    .unwrap();

    let bin = write_probe_host(tmp.path());
    let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), Some(&bin));
    assert_eq!(reg.len(), 1, "warnings: {:?}", reg.warnings());
    let plugin = reg.plugins()[0].clone();
    assert!(
        plugin.trust.sensitive && plugin.trust.batch && plugin.trust.cross_boundary_write,
        "expected all risk flags propagated from workflow.toml: {:?}",
        plugin.trust
    );

    let b = WarmPluginBridge::with_options(reg, 2, None);
    // 1. Search returns static discoverable item WITHOUT spawning/querying WASM!
    let batch = b.query_batch_sync_bounded("wrisk hello", 1, Duration::from_millis(120));
    assert_eq!(batch.items.len(), 1);
    assert_eq!(batch.items[0].search_item.id, "plugin:wasm.risk");
    assert_eq!(batch.items[0].search_item.title, "RiskyWasm");

    // 2. Invoke without grant_id fails closed BEFORE spawning/contacting host!
    let err = b
        .invoke_plugin(
            &plugin,
            &PluginInvokeRequest {
                query: "hello".into(),
                ..Default::default()
            },
            None,
            Duration::from_millis(120),
        )
        .expect_err("non-pure WASM invoke without grant_id must fail closed");
    assert!(
        err.to_string().contains("explicit Core grant required"),
        "got: {err}"
    );

    // 3. Granted invoke propagates `irreversible` + all 3 risk flags + signed ApprovedGrantToken
    //    (asserted inside `wasm_host_protocol_child_probe`).
    let mut inv = None;
    for _ in 0..8 {
        if let Ok(r) = b.invoke_plugin(
            &plugin,
            &PluginInvokeRequest {
                query: "hello".into(),
                ..Default::default()
            },
            Some("grant-risk"),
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
    let dir = plugins_dir.path().join("zero-cap-irreversible");
    fs::create_dir_all(&dir).expect("mkdir plugin");
    fs::write(dir.join("plugin.wasm"), starter_wasm_bytes()).expect("write plugin.wasm");
    let manifest = json!({
        "id": "e2e.zero-cap-irreversible",
        "name": "ZeroCap Irreversible",
        "keyword": "zcap",
        "wasm": "plugin.wasm",
        "version": "1.0.0",
        "signer": "e2e.trusted.signer",
        "capabilities": [],
        "quota": {
            "max-memory-bytes": 1_048_576,
            "max-fuel": 2_000_000,
            "max-output-bytes": 65_536,
            "max-duration-ms": 120,
            "max-concurrent-requests": 4
        }
    });
    fs::write(
        dir.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .expect("write manifest.json");
    fs::write(
        dir.join("workflow.toml"),
        "schema_version = 1\nid = \"e2e.zero-cap-irreversible\"\nname = \"ZeroCap Irreversible\"\n\
         keyword = \"zcap\"\ncapabilities = [\"secret.batch\", \"network.write\"]\n\n\
         [[nodes]]\nid = \"run\"\ntype = \"wasm\"\neffect = \"irreversible\"\n",
    )
    .expect("write workflow.toml");

    // 1. Search returns a static row without executing WASM; ungranted direct invoke fails closed.
    let direct_reg = PluginRegistry::scan_with_wasm_host(plugins_dir.path(), Some(&host_bin));
    let plugin = direct_reg.plugins()[0].clone();
    assert!(plugin.trust.sensitive && plugin.trust.batch && plugin.trust.cross_boundary_write);
    let direct_bridge = WarmPluginBridge::with_options(direct_reg, 2, None);
    let batch =
        direct_bridge.query_batch_sync_bounded("zcap 100 km", 1, Duration::from_millis(120));
    assert_eq!(batch.items.len(), 1);
    assert_eq!(
        batch.items[0].search_item.id,
        "plugin:e2e.zero-cap-irreversible"
    );
    assert_eq!(batch.items[0].search_item.title, "ZeroCap Irreversible");
    let ungranted_err = direct_bridge
        .invoke_plugin(
            &plugin,
            &PluginInvokeRequest {
                query: "100 km".into(),
                arg: "62.137 mi".into(),
                ..Default::default()
            },
            None,
            Duration::from_secs(2),
        )
        .expect_err("ungranted zero-cap irreversible WASM invoke must fail closed");
    assert!(
        ungranted_err
            .to_string()
            .contains("explicit Core grant required"),
        "unexpected error: {ungranted_err}"
    );
    drop(direct_bridge);

    // 2. Full KernelRuntime flow against REAL sparkflow-wasm-host:
    //    Enter -> PermissionConfirm -> Enter mints HMAC ApprovedGrantToken for `pure.compute`,
    //    executes cleanly inside sandbox, and records valid hash-chained audit entry.
    let reg = PluginRegistry::scan_with_wasm_host(plugins_dir.path(), Some(&host_bin));
    let (rt, rec) = open_rt(data_dir.path(), reg);
    let mut seq = 0_u64;
    search_select(&rt, &mut seq, "zcap 100 km", |id, title| {
        id == "plugin:e2e.zero-cap-irreversible" && title == "ZeroCap Irreversible"
    });
    send_key(&rt, &mut seq, "Enter");
    assert_eq!(rt.snapshot().keyboard.mode, KeyboardMode::PermissionConfirm);
    assert!(rec.recorded().is_empty());
    send_key(&rt, &mut seq, "Enter");
    assert_eq!(rt.snapshot().keyboard.mode, KeyboardMode::List);
    assert_eq!(rec.recorded().len(), 1);

    let executed = audit_events(&rt, "external_workflow.executed");
    assert!(
        executed.iter().any(|ev| {
            ev.pointer("/payload/executed").and_then(Value::as_bool) == Some(true)
                && ev
                    .pointer("/payload/details/used_wasm_host")
                    .and_then(Value::as_bool)
                    == Some(true)
                && ev
                    .pointer("/payload/details/output_text")
                    .and_then(Value::as_str)
                    .is_some_and(|o| o.contains("Pure WASM unit converter executed inside sandbox"))
        }),
        "expected audited real WASM host execution for zero-cap irreversible workflow, got: {executed:?}"
    );
    rt.kernel()
        .audit_log()
        .verify_chain()
        .expect("audit hash chain must remain valid");
}
