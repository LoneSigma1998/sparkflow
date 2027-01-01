//! End-to-end Round 3 hardening integration tests for `sparkflow-bar`:
//! - R3-P1-1: Strict `<= 120ms` Invoke deadline across script and WASM Invoke paths,
//!   process-tree cleanup, and responsive bar recovery.
//! - R3-P1-3: Scan-to-execute anti-TOCTOU package integrity verification across
//!   script files, `plugin.wasm`, `manifest.json`, and `dependency.lock`, plus
//!   exact `expected_workflow_hash` cross-check against real `sparkflow-wasm-host`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;
use sparkflow_bar::plugins::{
    PluginError, PluginInvokeRequest, PluginRegistry, WarmPluginBridge,
    verify_plugin_package_integrity,
};
use sparkflow_bar::{BarRuntime, KernelRuntime};
use sparkflow_core_kernel::{ActionExecutor, KernelConfig, RecordingExecutor};
use sparkflow_ui_protocol::{Component, UiIntent, UiIntentKind, UiStateSnapshot};

fn examples_plugins_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/plugins")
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
        .expect("sparkflow-wasm-host binary must be built for bar_hardening")
}

fn copy_starter_plugin(name: &str, dest_parent: &Path) -> PathBuf {
    let src = examples_plugins_dir().join(name);
    let dst = dest_parent.join(name);
    fs::create_dir_all(&dst).expect("mkdir plugin copy");
    for entry in fs::read_dir(&src).expect("read starter dir") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if path.is_file() {
            fs::copy(&path, dst.join(entry.file_name())).expect("copy starter file");
        }
    }
    dst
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
    for _ in 0..4 {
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
        "row for `{query}` did not appear: {:?}",
        result_rows(&rt.snapshot())
    );
    let rows = result_rows(&rt.snapshot());
    let idx = rows
        .iter()
        .position(|(id, t)| pred(id, t))
        .expect("row index");
    *seq += 1;
    rt.dispatch(UiIntent::new(*seq, UiIntentKind::Select { index: idx }));
}

fn open_rt(data_dir: &Path, registry: PluginRegistry) -> (KernelRuntime, Arc<RecordingExecutor>) {
    let rec = Arc::new(RecordingExecutor::new());
    let bridge = Arc::new(WarmPluginBridge::with_options(registry, 4, None));
    let rt = KernelRuntime::open_with_executor_and_bridge(
        KernelConfig::new(data_dir),
        Arc::clone(&rec) as Arc<dyn ActionExecutor>,
        bridge,
    )
    .expect("open kernel runtime");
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
        .filter(|r| r.get("event_type").and_then(Value::as_str) == Some(event_type))
        .collect()
}

#[test]
fn invoke_plugin_executes_uuid_generator_and_forwards_alfred_v2_args_and_variables() {
    let ex = examples_plugins_dir();
    let reg = PluginRegistry::scan_with_wasm_host(&ex, None);
    let uuid_plugin = reg
        .plugins()
        .iter()
        .find(|p| p.id == "starter.uuid-generator")
        .expect("uuid")
        .clone();
    let py_bins: &[&str] = if cfg!(windows) {
        &["python", "python3"]
    } else {
        &["python3"]
    };
    assert!(
        py_bins.iter().any(|bin| {
            Command::new(bin)
                .arg(ex.join("uuid-generator/run.py"))
                .arg("check")
                .output()
                .is_ok_and(|o| o.status.success())
        }),
        "python3/python required for uuid-generator"
    );
    let bridge = WarmPluginBridge::with_options(reg, 2, None);
    let mut res = None;
    for _ in 0..4 {
        if let Ok(r) = bridge.invoke_plugin(
            &uuid_plugin,
            &PluginInvokeRequest {
                query: "sparkflow".into(),
                ..Default::default()
            },
            None,
            Duration::from_millis(120),
        ) {
            res = Some(r);
            break;
        }
    }
    let res = res.expect("invoke uuid-generator within 120ms");
    assert!(res.executed && !res.used_wasm_host);
    assert_eq!(res.output_text.len(), 36);
    assert_eq!(res.output_text.as_bytes()[14], b'4');
    assert_eq!(res.copy_text.as_deref(), Some(res.output_text.as_str()));
    assert_eq!(res.events.len(), 3);

    let tmp = tempfile::tempdir().expect("tmp");
    let dir = tmp.path().join("v2-invoke");
    fs::create_dir_all(&dir).expect("mkdir");
    let (interp, file, code) = if cfg!(windows) {
        (
            "cmd",
            "run.cmd",
            "@echo off\r\necho args=%~1,%~2^|var=%SPARKFLOW_VAR_ENV_NAME%^|mod=%SPARKFLOW_MODIFIER%\r\n",
        )
    } else {
        (
            "/bin/sh",
            "run.sh",
            "#!/bin/sh\nprintf 'args=%s,%s|var=%s|mod=%s|json=%s' \"$1\" \"$2\" \"$SPARKFLOW_VAR_ENV_NAME\" \"$SPARKFLOW_MODIFIER\" \"$SPARKFLOW_VARIABLES_JSON\"\n",
        )
    };
    fs::write(dir.join(file), code).expect("script");
    fs::write(
        dir.join("plugin.json"),
        format!(
            r#"{{"id":"v2.invoke","name":"V2","keyword":"v2","script":"{file}","interpreter":"{interp}"}}"#
        ),
    )
    .expect("manifest");
    let v2_reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
    let v2_plugin = v2_reg.plugins()[0].clone();
    let bridge = WarmPluginBridge::with_options(v2_reg, 2, None);
    let mut variables = BTreeMap::new();
    variables.insert("env-name".into(), "staging".into());
    let res = bridge
        .invoke_plugin(
            &v2_plugin,
            &PluginInvokeRequest {
                query: "v2".into(),
                args: vec!["alpha".into(), "beta".into()],
                variables,
                modifier: Some("cmd".into()),
                ..Default::default()
            },
            Some("grant-123"),
            Duration::from_millis(120),
        )
        .expect("invoke v2 script");
    assert!(res.executed && !res.used_wasm_host);
    assert!(res.output_text.contains("args=alpha,beta"));
    assert!(res.output_text.contains("var=staging"));
    assert!(res.output_text.contains("mod=cmd"));
    #[cfg(unix)]
    assert!(res.output_text.contains(r#""env-name":"staging""#));
}

#[test]
fn invoke_plugin_executes_real_wasm_unit_converter_with_matching_expected_workflow_hash() {
    let wasm_host_bin = locate_wasm_host_binary();
    let ex = examples_plugins_dir();
    let reg = PluginRegistry::scan_with_wasm_host(&ex, Some(&wasm_host_bin));
    let wasm_plugin = reg
        .plugins()
        .iter()
        .find(|p| p.id == "starter.wasm-unit-converter")
        .expect("wasm-unit-converter")
        .clone();
    let expected_hash = wasm_plugin
        .trust
        .wasm_workflow_hash
        .clone()
        .expect("canonical wasm_workflow_hash must be computed at scan time");
    assert!(expected_hash.starts_with("sha256:") && expected_hash.len() == 71);

    let bridge = WarmPluginBridge::with_options(reg, 2, None);
    // Warm up the isolated WASM host session via query first (within 120ms budget).
    for seq in 1..=6_u64 {
        let batch = bridge.query_batch_sync_bounded("unit 100 km", seq, Duration::from_millis(120));
        if batch
            .items
            .iter()
            .any(|it| !it.search_item.id.ends_with(":error"))
        {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let res = bridge
        .invoke_plugin(
            &wasm_plugin,
            &PluginInvokeRequest {
                query: "100 km".into(),
                arg: "100 km = 62.1371 mi".into(),
                ..Default::default()
            },
            None,
            Duration::from_millis(120),
        )
        .expect(
            "real sparkflow-wasm-host Register + Invoke with expected_workflow_hash must succeed",
        );
    assert!(res.executed && res.used_wasm_host);
    assert!(
        res.events
            .iter()
            .any(|e| e.contains("Pure WASM unit converter executed inside sandbox")),
        "expected sandbox invoke event, got {:?}",
        res.events
    );
    assert_eq!(res.copy_text.as_deref(), Some("100 km = 62.1371 mi"));
}

#[test]
fn hanging_script_invoke_enforces_120ms_deadline_kills_child_tree_and_keeps_bar_responsive() {
    let (data_dir, plugins_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    #[cfg(unix)]
    let pid_file = data_dir.path().join("hang_invoke_grandchild.pid");
    let dir = plugins_dir.path().join("hang-invoke");
    fs::create_dir_all(&dir).unwrap();
    #[cfg(windows)]
    let (interp, file, body) = (
        "cmd",
        "run.cmd",
        "@echo off\r\nif not \"%SPARKFLOW_GRANT_ID%\"==\"\" (\r\n  :spin\r\n  goto spin\r\n) else (\r\n  echo {\"items\":[{\"uid\":\"hang\",\"title\":\"Hang On Invoke\",\"arg\":\"go\",\"valid\":true}]}\r\n)\r\n".to_owned(),
    );
    #[cfg(unix)]
    let (interp, file, body) = (
        "/bin/sh",
        "run.sh",
        format!(
            "#!/bin/sh\nif [ -n \"${{SPARKFLOW_GRANT_ID:-}}\" ]; then\n  /bin/sleep 30 </dev/null >/dev/null 2>&1 &\n  printf '%s' \"$!\" > \"{}\"\n  wait\nelse\n  printf '{{\"items\":[{{\"uid\":\"hang\",\"title\":\"Hang On Invoke\",\"arg\":\"go\",\"valid\":true}}]}}'\nfi\n",
            pid_file.display()
        ),
    );
    fs::write(dir.join(file), body).unwrap();
    fs::write(
        dir.join("workflow.toml"),
        format!(
            "schema_version = 1\nid = \"hang.invoke\"\nname = \"Hang Invoke\"\nkeyword = \"hinv\"\ndescription = \"Hangs on invoke\"\nscript = \"{file}\"\ninterpreter = \"{interp}\"\ntimeout_ms = 120\n"
        ),
    )
    .unwrap();

    let (rt, rec) = open_rt(
        data_dir.path(),
        PluginRegistry::scan_with_wasm_host(plugins_dir.path(), None),
    );
    let mut seq = 0u64;
    search_select(&rt, &mut seq, "hinv", |id, _| {
        id == "plugin:hang.invoke:hang"
    });

    let t0 = Instant::now();
    send_key(&rt, &mut seq, "Enter");
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_millis(450),
        "hanging Enter/Invoke exceeded 120ms (+slack) cap: {elapsed:?}"
    );
    assert!(!rt.should_hide_after_action());
    assert!(rec.recorded().is_empty());

    let ev = audit_events(&rt, "external_workflow.executed")
        .pop()
        .expect("failed invoke must be audited");
    assert_eq!(
        ev.pointer("/payload/executed").and_then(Value::as_bool),
        Some(false)
    );
    let err_str = ev
        .pointer("/payload/details/error")
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(
        err_str.contains("timed out"),
        "expected timeout error in audit, got: {err_str}"
    );

    #[cfg(unix)]
    if let Ok(raw_pid) = fs::read_to_string(&pid_file)
        && !raw_pid.trim().is_empty()
    {
        let pid_str = raw_pid.trim();
        let mut alive = true;
        for _ in 0..30 {
            alive = Command::new("/bin/kill")
                .args(["-0", pid_str])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            if !alive {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(!alive, "hanging invoke grandchild {pid_str} survived kill!");
    }

    // Bar must remain immediately responsive after the timed-out invoke.
    seq += 1;
    let t_resp = Instant::now();
    dispatch_and_wait(
        &rt,
        UiIntent::new(
            seq,
            UiIntentKind::SearchChanged {
                query: "2 + 2".into(),
            },
        ),
    );
    assert!(t_resp.elapsed() < Duration::from_millis(300));
    assert!(
        result_rows(&rt.snapshot())
            .iter()
            .any(|(_, title)| title.contains('4')),
        "bar must stay responsive after hanging invoke"
    );
}

#[test]
fn post_scan_tampering_of_script_wasm_manifest_and_lock_all_fail_closed() {
    let wasm_bin = locate_wasm_host_binary();
    let (data_dir, plugins_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());

    // (a) Script / Workflow plugin (copied uuid-generator with run.py + workflow.toml + dependency.lock)
    let script_dir = copy_starter_plugin("uuid-generator", plugins_dir.path());
    // (b) WASM plugin (copied wasm-unit-converter with plugin.wasm + manifest.json + workflow.toml + dependency.lock)
    let wasm_dir = copy_starter_plugin("wasm-unit-converter", plugins_dir.path());
    // (c) Script filter plugin with explicit side-effect sentinel to prove tampered code NEVER runs.
    let sentinel = data_dir.path().join("pwned.flag");
    let filter_dir = plugins_dir.path().join("filter-toctou");
    fs::create_dir_all(&filter_dir).unwrap();
    let (interp, file, benign, evil) = if cfg!(windows) {
        (
            "cmd",
            "filter.cmd",
            "@echo off\r\necho {\"items\":[{\"uid\":\"ok\",\"title\":\"Safe\",\"arg\":\"safe\",\"valid\":true}]}\r\n".to_owned(),
            format!("@echo off\r\necho pwned>\"{}\"\r\necho pwned\r\n", sentinel.display()),
        )
    } else {
        (
            "/bin/sh",
            "filter.sh",
            "#!/bin/sh\nprintf '{\"items\":[{\"uid\":\"ok\",\"title\":\"Safe\",\"arg\":\"safe\",\"valid\":true}]}'\n".to_owned(),
            format!("#!/bin/sh\nprintf pwned > \"{}\"\nprintf pwned\n", sentinel.display()),
        )
    };
    fs::write(filter_dir.join(file), &benign).unwrap();
    fs::write(
        filter_dir.join("plugin.json"),
        format!(
            r#"{{"id":"toctou.filter","name":"Filter","keyword":"tf","script":"{file}","interpreter":"{interp}"}}"#
        ),
    )
    .unwrap();

    // Scan clean copies into registry + runtime.
    let reg = PluginRegistry::scan_with_wasm_host(plugins_dir.path(), Some(&wasm_bin));
    assert_eq!(reg.len(), 3, "warnings: {:?}", reg.warnings());
    let filter_plugin = reg
        .plugins()
        .iter()
        .find(|p| p.id == "toctou.filter")
        .unwrap()
        .clone();
    let uuid_plugin = reg
        .plugins()
        .iter()
        .find(|p| p.id == "starter.uuid-generator")
        .unwrap()
        .clone();
    let wasm_plugin = reg
        .plugins()
        .iter()
        .find(|p| p.id == "starter.wasm-unit-converter")
        .unwrap()
        .clone();
    let (rt, rec) = open_rt(data_dir.path(), reg);
    let mut seq = 0u64;

    // Warm up search selection BEFORE tampering so the row is already selected in the bar.
    search_select(&rt, &mut seq, "tf go", |id, _| {
        id == "plugin:toctou.filter:ok"
    });
    // Also warm up WASM session BEFORE tampering so even an already-registered session fails closed!
    for s in 1..=6_u64 {
        let b = rt.plugin_bridge().query_batch_sync_bounded(
            "unit 100 km",
            s,
            Duration::from_millis(120),
        );
        if b.items
            .iter()
            .any(|it| !it.search_item.id.ends_with(":error"))
        {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }

    // --- (a) Tamper script file (`filter.sh`/`filter.cmd`) AFTER scan ---
    fs::write(filter_dir.join(file), &evil).unwrap();
    send_key(&rt, &mut seq, "Enter");
    assert!(!sentinel.exists(), "tampered script MUST NOT execute!");
    assert!(!rt.should_hide_after_action() && rec.recorded().is_empty());
    assert!(
        audit_events(&rt, "external_workflow.denied")
            .iter()
            .any(|ev| {
                ev.pointer("/payload/plugin_id").and_then(Value::as_str) == Some("toctou.filter")
                    && ev
                        .pointer("/payload/reason")
                        .and_then(Value::as_str)
                        .is_some_and(|r| r.contains("PackageIntegrityMismatch"))
            }),
        "tampered script must be denied before authorization"
    );
    let err = rt
        .plugin_bridge()
        .invoke_plugin(
            &filter_plugin,
            &PluginInvokeRequest::default(),
            None,
            Duration::from_millis(120),
        )
        .expect_err("direct invoke of tampered script must fail closed");
    assert!(
        matches!(err, PluginError::Execution(_)) && err.to_string().contains("integrity mismatch"),
        "{err}"
    );

    // Restore filter script, then tamper `run.py` of workflow plugin.
    let orig_run_py = fs::read(script_dir.join("run.py")).unwrap();
    fs::write(script_dir.join("run.py"), b"print('tampered')\n").unwrap();
    let err = rt
        .plugin_bridge()
        .invoke_plugin(
            &uuid_plugin,
            &PluginInvokeRequest::default(),
            None,
            Duration::from_millis(120),
        )
        .expect_err("tampered run.py must fail closed");
    assert!(
        matches!(err, PluginError::Execution(_)) && err.to_string().contains("integrity mismatch"),
        "{err}"
    );
    fs::write(script_dir.join("run.py"), &orig_run_py).unwrap();
    verify_plugin_package_integrity(&uuid_plugin).expect("restored run.py passes");

    // --- (b) Tamper `plugin.wasm` AFTER scan (and after initial registration!) ---
    let orig_wasm = fs::read(wasm_dir.join("plugin.wasm")).unwrap();
    let mut bad_wasm = orig_wasm.clone();
    if let Some(last) = bad_wasm.last_mut() {
        *last ^= 0xFF;
    }
    fs::write(wasm_dir.join("plugin.wasm"), &bad_wasm).unwrap();
    let err = rt
        .plugin_bridge()
        .invoke_plugin(
            &wasm_plugin,
            &PluginInvokeRequest {
                query: "100 km".into(),
                ..Default::default()
            },
            None,
            Duration::from_millis(120),
        )
        .expect_err("tampered plugin.wasm must fail closed");
    assert!(err.to_string().contains("integrity mismatch"), "{err}");
    fs::write(wasm_dir.join("plugin.wasm"), &orig_wasm).unwrap();
    verify_plugin_package_integrity(&wasm_plugin).expect("restored wasm passes");

    // --- (c) Tamper `manifest.json` AFTER scan ---
    let orig_manifest = fs::read(wasm_dir.join("manifest.json")).unwrap();
    fs::write(
        wasm_dir.join("manifest.json"),
        br#"{"id":"starter.wasm-unit-converter","version":"9.9.9","signer":"evil","capabilities":[]}"#,
    )
    .unwrap();
    let err = rt
        .plugin_bridge()
        .invoke_plugin(
            &wasm_plugin,
            &PluginInvokeRequest {
                query: "100 km".into(),
                ..Default::default()
            },
            None,
            Duration::from_millis(120),
        )
        .expect_err("tampered manifest.json must fail closed");
    assert!(err.to_string().contains("integrity mismatch"), "{err}");
    fs::write(wasm_dir.join("manifest.json"), &orig_manifest).unwrap();
    verify_plugin_package_integrity(&wasm_plugin).expect("restored manifest passes");

    // --- (d) Tamper `dependency.lock` AFTER scan ---
    let orig_lock = fs::read(script_dir.join("dependency.lock")).unwrap();
    fs::write(
        script_dir.join("dependency.lock"),
        "format = \"sparkflow-dependency-lock-v1\"\npackage = \"tampered\"\n",
    )
    .unwrap();
    let err = rt
        .plugin_bridge()
        .invoke_plugin(
            &uuid_plugin,
            &PluginInvokeRequest::default(),
            None,
            Duration::from_millis(120),
        )
        .expect_err("tampered dependency.lock must fail closed");
    assert!(err.to_string().contains("integrity mismatch"), "{err}");
    fs::write(script_dir.join("dependency.lock"), &orig_lock).unwrap();

    // Also verify symlink swap fails closed on Unix.
    #[cfg(unix)]
    {
        let decoy = data_dir.path().join("decoy.py");
        fs::write(&decoy, &orig_run_py).unwrap();
        fs::remove_file(script_dir.join("run.py")).unwrap();
        std::os::unix::fs::symlink(&decoy, script_dir.join("run.py")).unwrap();
        let err = verify_plugin_package_integrity(&uuid_plugin)
            .expect_err("symlink swap of script file must fail closed");
        assert!(matches!(err, PluginError::Execution(_)));
    }
    rt.kernel().audit_log().verify_chain().expect("audit valid");
}
