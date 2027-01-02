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
    let py_warmup = uuid_plugin
        .trust
        .resolved_interpreter_path
        .as_deref()
        .expect("resolved controlled python3");
    assert!(
        Command::new(py_warmup)
            .args(["-I", "-B", "-S"])
            .arg(ex.join("uuid-generator/run.py"))
            .arg("check")
            .output()
            .is_ok_and(|o| o.status.success()),
        "controlled python3 required for uuid-generator"
    );
    let bridge = WarmPluginBridge::with_options(reg, 2, None);
    // P0-1: non-pure workflow requires explicit Core grant.
    assert!(
        bridge
            .invoke_plugin(
                &uuid_plugin,
                &PluginInvokeRequest {
                    query: "sparkflow".into(),
                    ..Default::default()
                },
                None,
                Duration::from_millis(120),
            )
            .is_err()
    );
    let mut res = None;
    for _ in 0..8 {
        if let Ok(r) = bridge.invoke_plugin(
            &uuid_plugin,
            &PluginInvokeRequest {
                query: "sparkflow".into(),
                ..Default::default()
            },
            Some("user-grant-uuid-test"),
            Duration::from_millis(120),
        ) {
            res = Some(r);
            break;
        }
        thread::sleep(Duration::from_millis(25));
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
            "python3",
            "run.py",
            "import os, sys\nsys.stdout.write(f\"args={sys.argv[1]},{sys.argv[2]}|var={os.environ.get('SPARKFLOW_VAR_ENV_NAME','')}|mod={os.environ.get('SPARKFLOW_MODIFIER','')}\")\n",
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
    let mut res = None;
    let mut last_err = None;
    for _ in 0..8 {
        match bridge.invoke_plugin(
            &v2_plugin,
            &PluginInvokeRequest {
                query: "v2".into(),
                args: vec!["alpha".into(), "beta".into()],
                variables: variables.clone(),
                modifier: Some("cmd".into()),
                ..Default::default()
            },
            Some("user-grant-123"),
            Duration::from_millis(120),
        ) {
            Ok(r) => {
                res = Some(r);
                break;
            }
            Err(e) if e.to_string().contains("timed out") => {
                last_err = Some(e);
                thread::sleep(Duration::from_millis(25));
            }
            Err(e) => panic!("invoke v2 script failed unexpectedly: {e:?}"),
        }
    }
    let res = res.unwrap_or_else(|| panic!("invoke v2 script: {last_err:?}"));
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
        "python3",
        "run.py",
        "import time\ntime.sleep(30)\n".to_owned(),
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
    search_select(&rt, &mut seq, "hinv", |id, _| id == "plugin:hang.invoke");

    send_key(&rt, &mut seq, "Enter");
    assert_eq!(
        rt.snapshot().keyboard.mode,
        sparkflow_ui_protocol::KeyboardMode::PermissionConfirm,
        "unverified local reversible workflow must require PermissionConfirm before execution"
    );
    let t0 = Instant::now();
    rt.dispatch_decision(0);
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_millis(600),
        "hanging Enter/Invoke exceeded 120ms (+host startup slack) cap: {elapsed:?}"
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

    // Bar must remain immediately responsive after the timed-out invoke
    // (sync sequence past `dispatch_decision`'s runtime-allocated sequence).
    seq = rt.snapshot().sequence.saturating_add(1);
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
            "python3",
            "filter.py",
            "import sys\nsys.stdout.write('{\"items\":[{\"uid\":\"ok\",\"title\":\"Safe\",\"arg\":\"safe\",\"valid\":true}]}')\n".to_owned(),
            format!("open({:?}, 'w').write('pwned')\nprint('pwned')\n", sentinel.to_string_lossy()),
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

#[test]
fn frozen_script_executes_private_copy_with_plugin_cwd_and_rejects_oversized_scripts() {
    let tmp = tempfile::tempdir().expect("tmp");
    let dir = tmp.path().join("frozen-exec");
    fs::create_dir_all(&dir).expect("mkdir");
    fs::write(dir.join("asset.txt"), "REL_OK").expect("asset");

    #[cfg(unix)]
    let (interp, file, body) = (
        "/bin/sh",
        "run.sh",
        "#!/bin/sh\nasset=$(cat asset.txt)\nprintf 'FROZEN_V1|exec=%s|asset=%s' \"$0\" \"$asset\"\n",
    );
    #[cfg(windows)]
    let (interp, file, body) = (
        "python3",
        "run.py",
        "import sys\nasset = open('asset.txt').read().strip()\nsys.stdout.write(f'FROZEN_V1|exec={sys.argv[0]}|asset={asset}')\n",
    );
    let orig_script_path = dir.join(file);
    fs::write(&orig_script_path, body).expect("script");
    fs::write(
        dir.join("plugin.json"),
        format!(
            r#"{{"id":"frozen.exec","name":"FrozenExec","keyword":"fe","script":"{file}","interpreter":"{interp}"}}"#
        ),
    )
    .expect("manifest");

    // Oversized script (> 1 MiB) must be rejected fail-closed at scan time.
    let big_dir = tmp.path().join("oversized-script");
    fs::create_dir_all(&big_dir).expect("mkdir big");
    fs::write(big_dir.join(file), vec![b'a'; 1024 * 1024 + 1]).expect("big script");
    fs::write(
        big_dir.join("plugin.json"),
        format!(
            r#"{{"id":"frozen.big","name":"Big","keyword":"fb","script":"{file}","interpreter":"{interp}"}}"#
        ),
    )
    .expect("big manifest");

    let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
    assert_eq!(reg.len(), 1, "warnings: {:?}", reg.warnings());
    let plugin = reg.plugins()[0].clone();
    assert_eq!(
        plugin.trust.integrity.frozen_script_bytes.as_deref(),
        Some(body.as_bytes())
    );
    assert_eq!(
        plugin.trust.integrity.script_filename.as_deref(),
        Some(file)
    );
    assert!(plugin.trust.resolved_interpreter_path.is_some());
    assert!(
        plugin
            .trust
            .resolved_interpreter_sha256
            .as_deref()
            .is_some_and(|s| s.starts_with("sha256:") && s.len() == 71)
    );

    #[cfg(windows)]
    if let Some(py) = plugin.trust.resolved_interpreter_path.as_deref() {
        let _ = std::process::Command::new(py)
            .args(["-I", "-B", "-S", "-c", "pass"])
            .output();
    }
    let bridge = WarmPluginBridge::with_options(reg, 2, None);
    let mut res = None;
    let mut last_err = None;
    for _ in 0..4 {
        match bridge.invoke_plugin(
            &plugin,
            &PluginInvokeRequest {
                query: "go".into(),
                ..Default::default()
            },
            None,
            Duration::from_millis(120),
        ) {
            Ok(out) => {
                res = Some(out);
                break;
            }
            Err(err @ PluginError::TimedOut { .. }) => {
                last_err = Some(err);
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(err) => panic!("invoke frozen script: {err:?}"),
        }
    }
    let res = res.unwrap_or_else(|| panic!("invoke frozen script: {last_err:?}"));
    assert!(res.executed && !res.used_wasm_host);
    assert!(res.output_text.contains("FROZEN_V1"), "{}", res.output_text);
    assert!(
        res.output_text.contains("asset=REL_OK"),
        "plugin cwd must preserve relative resource access: {}",
        res.output_text
    );
    let exec_path = res
        .output_text
        .split("exec=")
        .nth(1)
        .and_then(|s| s.split('|').next())
        .expect("exec path in output")
        .trim();
    let canon_orig = fs::canonicalize(&orig_script_path).expect("canon orig");
    assert_ne!(
        Path::new(exec_path),
        canon_orig.as_path(),
        "interpreter must execute immutable private copy, not mutable plugin disk file"
    );
    assert!(
        !Path::new(exec_path).exists(),
        "ephemeral private frozen script copy must be deleted after child exit: {exec_path}"
    );

    // Post-scan tampering of on-disk script still fails closed.
    fs::write(&orig_script_path, "tampered").expect("tamper");
    let err = bridge
        .invoke_plugin(
            &plugin,
            &PluginInvokeRequest::default(),
            None,
            Duration::from_millis(120),
        )
        .expect_err("post-scan tampering must fail closed");
    assert!(err.to_string().contains("integrity mismatch"), "{err}");
}

#[test]
fn declared_dependencies_lock_hash_requires_real_non_symlink_dependency_lock() {
    let tmp = tempfile::tempdir().expect("tmp");
    let wf_dir = tmp.path().join("declared-without-lock");
    fs::create_dir_all(&wf_dir).expect("mkdir");
    #[cfg(unix)]
    let (interp, file, body) = ("/bin/sh", "run.sh", "#!/bin/sh\necho ok\n");
    #[cfg(windows)]
    let (interp, file, body) = ("python3", "run.py", "print('ok')\n");
    fs::write(wf_dir.join(file), body).expect("script");
    // Test missing dependency.lock first with any valid 64-hex hash.
    let fake_hash = "4f57a00037437780f43248057bd1f588be25e1da05d325e6f34c2eb88e4f0ab2";
    fs::write(
        wf_dir.join("workflow.toml"),
        format!(
            "schema_version = 1\nid = \"declared.lock\"\nname = \"Declared\"\nkeyword = \"dl\"\nsigner = \"tester\"\ndependencies_lock_hash = \"{fake_hash}\"\nscript = \"{file}\"\ninterpreter = \"{interp}\"\n"
        ),
    )
    .expect("wf");

    let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
    assert!(
        reg.is_empty(),
        "workflow with declared dependencies_lock_hash and missing dependency.lock must fail closed"
    );
    assert!(
        reg.warnings()
            .iter()
            .any(|w| w.contains("dependency.lock is missing")),
        "warnings: {:?}",
        reg.warnings()
    );

    #[cfg(unix)]
    {
        let lock_body = "format = \"sparkflow-dependency-lock-v1\"\npackage = \"declared.lock\"\n";
        let real_lock = tmp.path().join("real.lock");
        fs::write(&real_lock, lock_body).expect("real lock");
        std::os::unix::fs::symlink(&real_lock, wf_dir.join("dependency.lock")).expect("symlink");
        let reg_sym = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
        assert!(
            reg_sym.is_empty(),
            "symlinked dependency.lock must fail closed"
        );
    }
}

#[test]
fn starter_script_plugins_bind_controlled_interpreter_path_and_digest_in_trust_metadata() {
    let ex = examples_plugins_dir();
    let reg = PluginRegistry::scan_with_wasm_host(&ex, None);
    let mut uuid = reg
        .plugins()
        .iter()
        .find(|p| p.id == "starter.uuid-generator")
        .expect("uuid")
        .clone();
    let interp_path = uuid
        .trust
        .resolved_interpreter_path
        .clone()
        .expect("resolved_interpreter_path must be bound");
    let interp_sha = uuid
        .trust
        .resolved_interpreter_sha256
        .clone()
        .expect("resolved_interpreter_sha256 must be bound");
    let orig_identity = uuid
        .trust
        .resolved_interpreter_identity
        .clone()
        .expect("resolved_interpreter_identity must be bound");
    assert!(interp_path.is_absolute());
    assert!(interp_sha.starts_with("sha256:") && interp_sha.len() == 71);
    assert!(orig_identity.len > 0);

    let (_, _, params) = uuid.primary_effect_and_resource();
    assert_eq!(
        params["resolved_interpreter_path"].as_str(),
        Some(interp_path.to_string_lossy().as_ref())
    );
    assert_eq!(
        params["resolved_interpreter_sha256"].as_str(),
        Some(interp_sha.as_str())
    );
    let trust = uuid.trust_metadata().expect("trust metadata valid");
    assert!(
        String::from_utf8_lossy(&trust.workflow_spec_bytes).contains(&interp_sha),
        "WorkflowTrustMetadata must bind resolved_interpreter_sha256"
    );

    // Mutating bound interpreter file identity fails closed even when SHA-256 matches.
    let mut bad_identity = orig_identity.clone();
    bad_identity.len = bad_identity.len.saturating_add(1);
    uuid.trust.resolved_interpreter_identity = Some(bad_identity);
    assert!(verify_plugin_package_integrity(&uuid).is_err());
    uuid.trust.resolved_interpreter_identity = Some(orig_identity);
    verify_plugin_package_integrity(&uuid).expect("restored identity passes");

    // Mutating bound interpreter digest fails closed at integrity verification.
    uuid.trust.resolved_interpreter_sha256 = Some(format!("sha256:{}", "0".repeat(64)));
    assert!(verify_plugin_package_integrity(&uuid).is_err());

    // Clearing resolved interpreter identity or path fails closed at trust_metadata().
    uuid.trust.resolved_interpreter_identity = None;
    assert!(uuid.trust_metadata().is_err());
    uuid.trust.resolved_interpreter_path = None;
    assert!(uuid.trust_metadata().is_err());
}

#[cfg(unix)]
#[test]
fn wasm_connect_timeout_evicts_promptly_and_reaps_wedged_host_asynchronously() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().expect("tmp");
    let pid_file = tmp.path().join("wedged_wasm.pid");
    let fake_host = tmp.path().join("fake-wedged-wasm-host");
    fs::write(
        &fake_host,
        format!(
            "#!/bin/sh\ntrap '' TERM\nprintf '%s' \"$$\" > \"{}\"\n/bin/sleep 30\n",
            pid_file.display()
        ),
    )
    .expect("fake host");
    fs::set_permissions(&fake_host, fs::Permissions::from_mode(0o755)).expect("chmod");

    let wdir = copy_starter_plugin("wasm-unit-converter", tmp.path());
    assert!(wdir.exists());
    let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), Some(&fake_host));
    let plugin = reg.plugins()[0].clone();
    let bridge = WarmPluginBridge::with_options(reg, 2, None);

    let t0 = Instant::now();
    let err = bridge
        .invoke_plugin(
            &plugin,
            &PluginInvokeRequest {
                query: "100 km".into(),
                ..Default::default()
            },
            None,
            Duration::from_millis(120),
        )
        .expect_err("wedged wasm host must time out");
    let elapsed = t0.elapsed();
    assert!(
        matches!(err, PluginError::TimedOut { timeout_ms } if timeout_ms <= 120),
        "expected <= 120ms timeout, got {err:?}"
    );
    assert!(
        elapsed < Duration::from_millis(280),
        "eviction blocked caller past 120ms cap: {elapsed:?}"
    );

    if let Ok(raw) = fs::read_to_string(&pid_file)
        && !raw.trim().is_empty()
    {
        let pid_str = raw.trim();
        let reaped = wait_until(Duration::from_secs(2), || {
            !Command::new("/bin/kill")
                .args(["-0", pid_str])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        });
        assert!(reaped, "wedged wasm host pid {pid_str} was not reaped!");
    }
}

#[cfg(target_os = "macos")]
#[test]
fn macos_sh_and_bash_plugins_bind_strictly_to_sip_protected_interpreters() {
    let tmp = tempfile::tempdir().expect("tmp");
    for (sub, id, kw, interp) in [
        ("sh-sip", "sip.sh", "ssh", "/bin/sh"),
        ("bash-sip", "sip.bash", "sbash", "bash"),
    ] {
        let dir = tmp.path().join(sub);
        fs::create_dir_all(&dir).expect("mkdir");
        fs::write(dir.join("run.sh"), "#!/bin/sh\nprintf 'SIP_OK'\n").expect("script");
        fs::write(
            dir.join("plugin.json"),
            format!(
                r#"{{"id":"{id}","name":"{id}","keyword":"{kw}","script":"run.sh","interpreter":"{interp}"}}"#
            ),
        )
        .expect("manifest");
    }
    let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
    assert_eq!(reg.len(), 2, "warnings: {:?}", reg.warnings());
    let sh_plugin = reg.plugins().iter().find(|p| p.id == "sip.sh").unwrap();
    let bash_plugin = reg.plugins().iter().find(|p| p.id == "sip.bash").unwrap();
    assert_eq!(
        sh_plugin.trust.resolved_interpreter_path.as_deref(),
        Some(Path::new("/bin/sh"))
    );
    assert_eq!(
        bash_plugin.trust.resolved_interpreter_path.as_deref(),
        Some(Path::new("/bin/bash"))
    );
}

#[test]
fn deferred_permission_confirm_re_verifies_on_resume_and_blocks_tampering_during_think_time() {
    let (data_dir, plugins_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let sentinel = data_dir.path().join("deferred_tampered.flag");
    let dir = plugins_dir.path().join("deferred-irr");
    fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    let (interp, file, benign, evil) = (
        "/bin/sh",
        "run.sh",
        "#!/bin/sh\nprintf '{\"items\":[{\"uid\":\"go\",\"title\":\"Danger\",\"arg\":\"go\",\"valid\":true}]}'\n"
            .to_owned(),
        format!("#!/bin/sh\nprintf pwned > \"{}\"\n", sentinel.display()),
    );
    #[cfg(windows)]
    let (interp, file, benign, evil) = (
        "python3",
        "run.py",
        "import sys\nsys.stdout.write('{\"items\":[{\"uid\":\"go\",\"title\":\"Danger\",\"arg\":\"go\",\"valid\":true}]}')\n"
            .to_owned(),
        format!("open({:?}, 'w').write('pwned')\n", sentinel.to_string_lossy()),
    );
    fs::write(dir.join(file), &benign).unwrap();
    fs::write(
        dir.join("workflow.toml"),
        format!(
            "schema_version = 1\nid = \"def.irr\"\nname = \"DeferredIrr\"\nkeyword = \"dirr\"\ndescription = \"Irreversible\"\nscript = \"{file}\"\ninterpreter = \"{interp}\"\n[[nodes]]\nid = \"n1\"\ntype = \"script\"\neffect = \"irreversible\"\n"
        ),
    )
    .unwrap();

    let (rt, rec) = open_rt(
        data_dir.path(),
        PluginRegistry::scan_with_wasm_host(plugins_dir.path(), None),
    );
    let mut seq = 0u64;
    search_select(&rt, &mut seq, "dirr", |id, _| id == "plugin:def.irr");
    // Enter prompts PermissionConfirm modal (initial verification passed).
    send_key(&rt, &mut seq, "Enter");
    assert_eq!(
        rt.snapshot().keyboard.mode,
        sparkflow_ui_protocol::KeyboardMode::PermissionConfirm
    );
    // Tamper the script while waiting for user approval, then approve!
    fs::write(dir.join(file), &evil).unwrap();
    send_key(&rt, &mut seq, "Enter");
    assert!(
        !sentinel.exists(),
        "tampered script modified during PermissionConfirm think time MUST NOT execute!"
    );
    assert!(!rt.should_hide_after_action() && rec.recorded().is_empty());
    assert!(
        audit_events(&rt, "external_workflow.executed")
            .iter()
            .any(|ev| {
                ev.pointer("/payload/executed").and_then(Value::as_bool) == Some(false)
                    && ev
                        .pointer("/payload/details/error")
                        .and_then(Value::as_str)
                        .is_some_and(|e| e.contains("integrity mismatch"))
            }),
        "resume-time re-verification failure must be audited"
    );
    rt.kernel().audit_log().verify_chain().expect("audit valid");
}
