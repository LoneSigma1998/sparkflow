//! End-to-end integration tests for `sparkflow-bar` CLI flags, hot-path + warm-path
//! `KernelRuntime` plugin merging, real external-trust Enter execution, Alfred v2 runtime
//! semantics (`fn`, array `args`, `variables`, cancellable `rerun_secs`, Large Type), and
//! strict QuickLook plugin-root containment.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use serde_json::Value;
use sparkflow_bar::plugins::{PluginRegistry, WarmPluginBridge};
use sparkflow_bar::{
    BarRuntime, CliOptions, DEFAULT_CLIPBOARD_HOTKEY, KernelRuntime, ThemePreference,
};
use sparkflow_core_kernel::{
    ActionExecutor, ActionKind, ClipboardCapture, ClipboardOutcome, KernelConfig, RecordingExecutor,
};
use sparkflow_ui_protocol::{
    Chip, Component, KeyboardMode, SemanticNode, UiIntent, UiIntentKind, UiLimits, UiStateSnapshot,
    validate_snapshot,
};

static STARTER_E2E_LOCK: Mutex<()> = Mutex::new(());

fn bar_bin() -> &'static str {
    env!("CARGO_BIN_EXE_sparkflow-bar")
}

fn examples_plugins_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/plugins")
}

fn locate_host_binary(base_name: &str) -> Option<PathBuf> {
    let name = format!("{base_name}{}", if cfg!(windows) { ".exe" } else { "" });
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
    from_exe.or_else(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        ["debug", "release"]
            .into_iter()
            .map(|p| root.join(format!("../../target/{p}/{name}")))
            .find(ok)
    })
}

fn locate_script_host_binary() -> PathBuf {
    locate_host_binary("sparkflow-script-host").expect(
        "sparkflow-script-host binary must be built (`cargo build -p sparkflow-script-host`)",
    )
}

fn write_file(dir: &Path, name: &str, contents: impl AsRef<[u8]>) {
    fs::create_dir_all(dir).expect("create fixture dir");
    fs::write(dir.join(name), contents).expect("write fixture");
}

fn install_script_filter(root: &Path, id: &str, kw: &str, sh: &str, py: &str) {
    let dir = root.join(id);
    let (interp, file, body) = if cfg!(windows) {
        ("python3", "filter.py", py)
    } else {
        ("/bin/sh", "filter.sh", sh)
    };
    write_file(&dir, file, body);
    write_file(
        &dir,
        "alfred-script.json",
        format!(
            r#"{{"id":"{id}","name":"Alpha Filter","keyword":"{kw}","description":"Alfred filter test","script":"{file}","interpreter":"{interp}","timeout_ms":300}}"#
        ),
    );
}

fn install_workflow_plugin(root: &Path) {
    let dir = root.join("deploy-staging");
    let (interp, file, body) = if cfg!(windows) {
        (
            "python3",
            "deploy.py",
            "import sys\nsys.stdout.write('{\"items\":[{\"uid\":\"run\",\"title\":\"Deploy Staging\",\"subtitle\":\"Controlled staging workflow\",\"arg\":\"deployed:staging\",\"valid\":true}]}')\n",
        )
    } else {
        (
            "/bin/sh",
            "deploy.sh",
            "#!/bin/sh\nprintf '{\"items\":[{\"uid\":\"run\",\"title\":\"Deploy Staging\",\"subtitle\":\"Controlled staging workflow\",\"arg\":\"deployed:staging\",\"valid\":true}]}'\n",
        )
    };
    write_file(&dir, file, body);
    write_file(
        &dir,
        "workflow.toml",
        format!(
            "id = \"deploy.staging\"\nname = \"Deploy Staging\"\nkeyword = \"dep\"\ndescription = \"Controlled staging workflow\"\nscript = \"{file}\"\ninterpreter = \"{interp}\"\ntimeout_ms = 120\n"
        ),
    );
}

fn result_rows(snapshot: &UiStateSnapshot) -> Vec<(String, String)> {
    snapshot
        .root
        .children
        .iter()
        .find(|n| n.id == "results")
        .map_or_else(Vec::new, |res| {
            res.children
                .iter()
                .filter_map(|c| match &c.component {
                    Component::ListItem(it) => Some((c.id.clone(), it.title.clone())),
                    _ => None,
                })
                .collect()
        })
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
    let m = Arc::clone(&done);
    rt.dispatch_with_refresh(intent, Arc::new(move || m.store(true, Ordering::Release)));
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

fn send_search(rt: &KernelRuntime, seq: &mut u64, query: &str) {
    *seq += 1;
    rt.dispatch(UiIntent::new(
        *seq,
        UiIntentKind::SearchChanged {
            query: query.into(),
        },
    ));
}

fn search_select(
    rt: &KernelRuntime,
    seq: &mut u64,
    query: &str,
    pred: impl Fn(&str, &str) -> bool,
) -> (String, String) {
    let mut found = false;
    for _ in 0..6 {
        send_search(rt, seq, query);
        let target_seq = *seq;
        if wait_until(Duration::from_millis(800), || {
            let snap = rt.snapshot();
            snap.sequence >= target_seq && result_rows(&snap).iter().any(|(id, t)| pred(id, t))
        }) {
            found = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        found,
        "row for `{query}` did not merge: {:?}",
        result_rows(&rt.snapshot())
    );
    let rows = result_rows(&rt.snapshot());
    let idx = rows
        .iter()
        .position(|(id, t)| pred(id, t))
        .expect("row index");
    *seq += 1;
    dispatch_and_wait(rt, UiIntent::new(*seq, UiIntentKind::Select { index: idx }));
    rows[idx].clone()
}

fn open_rt(data_dir: &Path, registry: PluginRegistry) -> (KernelRuntime, Arc<RecordingExecutor>) {
    let rec = Arc::new(RecordingExecutor::new());
    let script_host = locate_script_host_binary();
    let bridge = Arc::new(WarmPluginBridge::with_explicit_options(
        registry,
        4,
        Some(script_host),
    ));
    let rt = KernelRuntime::open_with_executor_and_bridge(
        KernelConfig::new(data_dir),
        Arc::clone(&rec) as Arc<dyn ActionExecutor>,
        bridge,
    )
    .expect("open kernel runtime");
    (rt, rec)
}

fn open_scanned_rt(data_dir: &Path, plugins_dir: &Path) -> (KernelRuntime, Arc<RecordingExecutor>) {
    open_rt(
        data_dir,
        PluginRegistry::scan_with_wasm_host(plugins_dir, None),
    )
}

fn last_copy(rec: &RecordingExecutor) -> String {
    match &rec.recorded().last().expect("recorded action").request.kind {
        ActionKind::CopyText { text, .. } => text.clone(),
        other => panic!("expected CopyText, got {other:?}"),
    }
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

fn find_node<'a>(
    n: &'a SemanticNode,
    pred: &impl Fn(&SemanticNode) -> bool,
) -> Option<&'a SemanticNode> {
    if pred(n) {
        return Some(n);
    }
    n.children.iter().find_map(|c| find_node(c, pred))
}

fn collect_chips(node: &SemanticNode, out: &mut Vec<Chip>) {
    if let Component::Chip(chip) = &node.component {
        out.push(chip.clone());
    }
    node.children.iter().for_each(|c| collect_chips(c, out));
}

fn find_notice<'a>(n: &'a SemanticNode, id: &str) -> Option<&'a str> {
    find_node(n, &|c| c.id == id).and_then(|c| match &c.component {
        Component::Notice(no) => Some(no.body.as_str()),
        _ => None,
    })
}

fn find_detail_code(n: &SemanticNode) -> Option<(&str, &str)> {
    find_node(n, &|c| c.id == "detail-code").and_then(|c| match &c.component {
        Component::CodeBlock(b) => Some((b.language.as_str(), b.code.as_str())),
        _ => None,
    })
}

fn assert_uuid_confirm_executes(rt: &KernelRuntime, rec: &RecordingExecutor, seq: &mut u64) {
    let before = rec.recorded().len();
    for _ in 0..4 {
        *seq = (*seq).max(rt.snapshot().sequence).saturating_add(1);
        search_select(rt, seq, "uuid", |id, _| {
            id == "plugin:starter.uuid-generator"
        });
        send_key(rt, seq, "Enter");
        assert_eq!(rt.snapshot().keyboard.mode, KeyboardMode::PermissionConfirm);
        rt.dispatch_decision(0);
        *seq = (*seq).max(rt.snapshot().sequence).saturating_add(1);
        if rt.should_hide_after_action() && rec.recorded().len() > before {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    let uuid = last_copy(rec);
    assert!(rt.should_hide_after_action() && uuid.len() == 36 && uuid.as_bytes()[14] == b'4');
}

fn warmup_starter_python(dir: &Path) -> bool {
    let path = if cfg!(target_os = "macos") {
        "/opt/homebrew/bin:/Library/Frameworks/Python.framework/Versions/Current/bin:/usr/local/bin:/Library/Developer/CommandLineTools/usr/bin:/Applications/Xcode.app/Contents/Developer/usr/bin:/usr/bin:/bin"
    } else {
        "/usr/bin:/bin:/usr/local/bin"
    };
    let py_bins: &[&str] = if cfg!(windows) {
        &["python", "python3"]
    } else {
        &["python3"]
    };
    let run = |script: &str, arg: &str| {
        py_bins.iter().any(|bin| {
            let mut cmd = Command::new(bin);
            cmd.args(["-I", "-B", "-S"]).arg(dir.join(script)).arg(arg);
            if !cfg!(windows) {
                cmd.env_clear().env("PATH", path);
            }
            cmd.output().is_ok_and(|o| o.status.success())
        })
    };
    let ok = run("smart-dev-tools/run.py", "url warmup");
    if ok {
        let _ = run("timestamp-converter/run.py", "1700000000");
        let _ = run("uuid-generator/run.py", "");
    }
    ok
}

fn assert_bad_cli(args: &[&str]) {
    let out = Command::new(bar_bin()).args(args).output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.code() == Some(2)
            && err.contains("sparkflow-bar:")
            && err.contains("Usage: sparkflow-bar"),
        "args {args:?}"
    );
}

#[test]
fn cli_help_version_and_invalid_arguments_behave_cleanly() {
    for flag in ["--help", "-h"] {
        let t0 = Instant::now();
        let out = Command::new(bar_bin()).arg(flag).output().expect("help");
        assert!(out.status.code() == Some(0) && t0.elapsed() < Duration::from_secs(5));
        let s = String::from_utf8_lossy(&out.stdout);
        for tok in [
            "Usage: sparkflow-bar",
            "--resident",
            "--hotkey",
            "--clipboard-hotkey",
            "--theme",
            "--plugins-dir",
            "--data-dir",
        ] {
            assert!(s.contains(tok), "missing {tok}");
        }
    }
    for flag in ["--version", "-V"] {
        let out = Command::new(bar_bin()).arg(flag).output().expect("version");
        assert!(
            out.status.code() == Some(0)
                && String::from_utf8_lossy(&out.stdout).contains("sparkflow-bar")
        );
    }
    for args in [
        &["--definitely-unknown-option"][..],
        &["--hotkey"],
        &["--plugins-dir"],
        &["--data-dir"],
        &["--screenshot"],
        &["--mode", "invalid"],
    ] {
        assert_bad_cli(args);
    }
}

#[test]
fn kernel_runtime_merges_warm_alfred_plugin_drops_stale_and_executes_with_hide() {
    let (data_dir, plugins_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let sh = "#!/bin/sh\nif [ \"$1\" = \"slow\" ]; then i=0; while [ $i -lt 4000 ]; do i=$((i + 1)); done; fi\nprintf '{\"items\":[{\"uid\":\"u1\",\"title\":\"Alpha %s\",\"subtitle\":\"Alfred match\",\"arg\":\"https://example.test/%s\",\"valid\":true}]}' \"$1\" \"$1\"\n";
    let py = "import sys\nq = sys.argv[1] if len(sys.argv) > 1 else ''\nsys.stdout.write('{\"items\":[{\"uid\":\"u1\",\"title\":\"Alpha ' + q + '\",\"subtitle\":\"Alfred match\",\"arg\":\"https://example.test/' + q + '\",\"valid\":true}]}')\n";
    install_script_filter(plugins_dir.path(), "alpha.filter", "af", sh, py);
    install_workflow_plugin(plugins_dir.path());

    let reg = PluginRegistry::scan(plugins_dir.path());
    assert_eq!(reg.len(), 2, "warnings: {:?}", reg.warnings());
    let (rt, rec) = open_rt(data_dir.path(), reg);

    let refreshes = Arc::new(AtomicUsize::new(0));
    let rc = Arc::clone(&refreshes);
    rt.dispatch_with_refresh(
        UiIntent::new(
            1,
            UiIntentKind::SearchChanged {
                query: "af hello".into(),
            },
        ),
        Arc::new(move || {
            rc.fetch_add(1, Ordering::AcqRel);
        }),
    );
    assert!(wait_until(Duration::from_secs(2), || rt
        .snapshot()
        .sequence
        >= 1
        && refreshes.load(Ordering::Acquire) >= 1));
    assert!(!result_rows(&rt.snapshot()).is_empty());
    assert!(wait_until(Duration::from_secs(2), || result_rows(
        &rt.snapshot()
    )
    .iter()
    .any(|(id, _)| id == "plugin:alpha.filter:u1")));
    let merged = rt.snapshot();
    validate_snapshot(&merged, &UiLimits::default()).expect("merged validates");
    let rows = result_rows(&merged);
    let local_count = rows
        .iter()
        .filter(|(id, _)| !id.starts_with("plugin:"))
        .count();
    assert!(
        local_count >= 1
            && rows[..local_count]
                .iter()
                .all(|(id, _)| !id.starts_with("plugin:"))
    );
    let pidx = rows
        .iter()
        .position(|(id, t)| id == "plugin:alpha.filter:u1" && t == "Alpha hello")
        .expect("plugin row");
    assert!(pidx >= local_count);

    rt.dispatch(UiIntent::new(2, UiIntentKind::Select { index: pidx }));
    let mut seq = 2u64;
    search_select_and_enter_until_hidden(&rt, &mut seq, "af hello", |id, t| {
        id == "plugin:alpha.filter:u1" && t == "Alpha hello"
    });
    assert!(
        rt.should_hide_after_action()
            && rec.recorded().len() == 1
            && last_copy(&rec) == "https://example.test/hello"
    );

    for (s, q) in [(10, "af slow"), (11, "af fresh"), (9, "af stale")] {
        rt.dispatch(UiIntent::new(
            s,
            UiIntentKind::SearchChanged { query: q.into() },
        ));
    }
    let mut final_seq = 11u64;
    for next_seq in 11..=14 {
        if next_seq > 11 {
            final_seq = next_seq;
            rt.dispatch(UiIntent::new(
                next_seq,
                UiIntentKind::SearchChanged {
                    query: "af fresh".into(),
                },
            ));
        }
        if wait_until(Duration::from_millis(900), || {
            result_rows(&rt.snapshot())
                .iter()
                .any(|(_, t)| t == "Alpha fresh")
        }) {
            break;
        }
    }
    thread::sleep(Duration::from_millis(120));
    let after = rt.snapshot();
    let r = result_rows(&after);
    assert!(after.sequence == final_seq && after.keyboard.search_query == "af fresh");
    assert!(
        r.iter().any(|(_, t)| t == "Alpha fresh")
            && r.iter()
                .all(|(_, t)| t != "Alpha slow" && t != "Alpha stale")
    );

    seq = rt.snapshot().sequence;
    search_select(&rt, &mut seq, "dep", |id, _| {
        id.starts_with("plugin:deploy.staging")
    });
    send_key(&rt, &mut seq, "enter");
    // Unverified local reversible workflow enters PermissionConfirm (`P1-19`).
    assert_eq!(rt.snapshot().keyboard.mode, KeyboardMode::PermissionConfirm);
    rt.dispatch_decision(0);
    assert!(
        rt.should_hide_after_action()
            && rec.recorded().len() == 2
            && last_copy(&rec) == "deployed:staging"
    );
    assert!(
        audit_events(&rt, "external_workflow.executed")
            .iter()
            .any(|ev| {
                ev.pointer("/payload/workflow_id")
                    .and_then(Value::as_str)
                    .is_some_and(|w| w.starts_with("plugin:deploy.staging"))
                    && ev.pointer("/payload/executed").and_then(Value::as_bool) == Some(true)
                    && !ev
                        .pointer("/payload/workflow_hash")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .is_empty()
            })
    );
    rt.kernel().audit_log().verify_chain().expect("audit valid");
}

#[test]
fn kernel_runtime_open_with_plugins_dir_scans_custom_directory() {
    let (data_dir, plugins_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    install_workflow_plugin(plugins_dir.path());
    let rt = KernelRuntime::open_with_plugins_dir(
        KernelConfig::new(data_dir.path()),
        plugins_dir.path(),
    )
    .unwrap();
    assert_eq!(rt.plugin_bridge().registry().len(), 1);
    assert_eq!(
        rt.plugin_bridge().registry().plugins()[0].id,
        "deploy.staging"
    );
}

fn tab_expand_and_wait(
    rt: &KernelRuntime,
    seq: &mut u64,
    expected_query: &str,
    row_id: &str,
    row_title: &str,
) {
    *seq = (*seq).max(rt.snapshot().sequence) + 1;
    rt.dispatch(UiIntent::new(
        *seq,
        UiIntentKind::KeyPress { key: "tab".into() },
    ));
    assert!(
        rt.snapshot().keyboard.search_query == expected_query && !rt.should_hide_after_action()
    );
    let mut found = wait_until(Duration::from_millis(700), || {
        result_rows(&rt.snapshot())
            .iter()
            .any(|(id, t)| id == row_id && t == row_title)
    });
    if !found {
        for _ in 0..3 {
            *seq = (*seq).max(rt.snapshot().sequence) + 1;
            rt.dispatch(UiIntent::new(
                *seq,
                UiIntentKind::SearchChanged {
                    query: expected_query.into(),
                },
            ));
            if wait_until(Duration::from_millis(700), || {
                result_rows(&rt.snapshot())
                    .iter()
                    .any(|(id, t)| id == row_id && t == row_title)
            }) {
                found = true;
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
    }
    assert!(found);
}

#[test]
fn real_examples_plugins_smart_dev_tools_and_timestamp_converter_e2e() {
    let _e2e_lock = STARTER_E2E_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = examples_plugins_dir();
    let reg = PluginRegistry::scan_with_wasm_host(&dir, None);
    assert!(
        reg.plugins()
            .iter()
            .any(|p| p.id == "starter.dev-tools" && p.keyword == "dev")
    );
    assert!(
        reg.plugins()
            .iter()
            .any(|p| p.id == "starter.timestamp" && p.keyword == "ts")
    );
    let data_dir = tempfile::tempdir().unwrap();
    let (rt, rec) = open_rt(data_dir.path(), reg);
    assert!(warmup_starter_python(&dir), "python3/python required");

    let mut seq = 7u64;
    for _ in 0..4 {
        seq = seq.max(rt.snapshot().sequence);
        search_select(&rt, &mut seq, "dev", |id, _| {
            id == "plugin:starter.dev-tools:starter.dev-tools.menu.b64"
        });
        seq = seq.max(rt.snapshot().sequence);
        send_key(&rt, &mut seq, "cmd+enter");
        if rt.should_hide_after_action() {
            break;
        }
        let snap = rt.snapshot();
        let timed_out = find_node(&snap.root, &|c| {
            matches!(
                &c.component,
                Component::Notice(no) if no.body.contains("超时") || no.body.contains("timed out")
            )
        })
        .is_some();
        if !timed_out {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(rt.should_hide_after_action() && last_copy(&rec) == "dev b64 hello sparkflow");

    search_select(&rt, &mut seq, "dev url hello world", |id, t| {
        id == "plugin:starter.dev-tools:starter.dev-tools.url.encode" && t == "hello%20world"
    });
    let sel = rt.snapshot();
    validate_snapshot(&sel, &UiLimits::default()).expect("validates");
    let sum = find_node(&sel.root, &|c| c.id == "detail-card")
        .and_then(|c| match &c.component {
            Component::ActionCard(card) => Some(card.summary.as_str()),
            _ => None,
        })
        .expect("detail-card");
    assert!(
        sum.contains("⌘↩")
            && sum.contains("⌘P 预览")
            && find_detail_code(&sel.root)
                .expect("detail-code")
                .1
                .contains("hello%20world")
    );

    send_key(&rt, &mut seq, "shift+cmd+c");
    assert!(!rt.should_hide_after_action() && last_copy(&rec) == "hello%20world");
    send_key(&rt, &mut seq, "cmd+p");
    assert!(!rt.should_hide_after_action());
    assert!(
        matches!(&rec.recorded().last().unwrap().request.kind, ActionKind::OpenUrl { url } if url == "https://datatracker.ietf.org/doc/html/rfc3986")
    );
    send_key(&rt, &mut seq, "cmd+enter");
    assert!(rt.should_hide_after_action() && last_copy(&rec) == "hello+world");

    search_select(&rt, &mut seq, "dev url hello world", |id, _| {
        id == "plugin:starter.dev-tools:starter.dev-tools.url.encode"
    });
    tab_expand_and_wait(
        &rt,
        &mut seq,
        "dev url hello%20world",
        "plugin:starter.dev-tools:starter.dev-tools.url.decode",
        "hello world",
    );
    search_select(&rt, &mut seq, "dev b64 hello", |_, t| t == "aGVsbG8=");
    search_select(&rt, &mut seq, "ts 1700000000", |id, t| {
        id == "plugin:starter.timestamp:starter.timestamp.seconds" && t == "1700000000"
    });
    send_key(&rt, &mut seq, "cmd+enter");
    assert!(rt.should_hide_after_action() && last_copy(&rec) == "2023-11-14T22:13:20Z");
    rt.kernel().audit_log().verify_chain().expect("audit valid");
}

#[test]
fn alfred_v2_modifier_quicklook_copy_and_tab_shortcuts_work_cross_platform() {
    let (data_dir, plugins_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    write_file(
        &plugins_dir.path().join("rich.filter"),
        "preview.txt",
        "quicklook preview body",
    );
    let sh = "#!/bin/sh\nif [ \"$1\" = \"expanded\" ]; then\n  printf '{\"items\":[{\"uid\":\"done\",\"title\":\"Expanded Done\",\"arg\":\"done-arg\",\"valid\":true}]}'\nelse\n  printf '{\"items\":[{\"uid\":\"r1\",\"title\":\"Rich Item\",\"subtitle\":\"Primary\",\"arg\":\"primary-arg\",\"valid\":true,\"autocomplete\":\"expanded\",\"text\":{\"copy\":\"copy-override\"},\"quicklookurl\":\"preview.txt\",\"mods\":{\"cmd\":{\"subtitle\":\"Cmd Variant\",\"arg\":\"cmd-arg\",\"valid\":true},\"alt\":{\"subtitle\":\"Alt Variant\",\"arg\":\"alt-arg\",\"valid\":true},\"ctrl\":{\"subtitle\":\"Ctrl Variant\",\"arg\":\"ctrl-arg\",\"valid\":true}}}]}'\nfi\n";
    let py = "import sys\nif len(sys.argv) > 1 and sys.argv[1] == 'expanded':\n  sys.stdout.write('{\"items\":[{\"uid\":\"done\",\"title\":\"Expanded Done\",\"arg\":\"done-arg\",\"valid\":true}]}')\nelse:\n  sys.stdout.write('{\"items\":[{\"uid\":\"r1\",\"title\":\"Rich Item\",\"subtitle\":\"Primary\",\"arg\":\"primary-arg\",\"valid\":true,\"autocomplete\":\"expanded\",\"text\":{\"copy\":\"copy-override\"},\"quicklookurl\":\"preview.txt\",\"mods\":{\"cmd\":{\"subtitle\":\"Cmd Variant\",\"arg\":\"cmd-arg\",\"valid\":true},\"alt\":{\"subtitle\":\"Alt Variant\",\"arg\":\"alt-arg\",\"valid\":true},\"ctrl\":{\"subtitle\":\"Ctrl Variant\",\"arg\":\"ctrl-arg\",\"valid\":true}}}]}')\n";
    install_script_filter(plugins_dir.path(), "rich.filter", "rf", sh, py);
    let (rt, rec) = open_rt(
        data_dir.path(),
        PluginRegistry::scan_with_wasm_host(plugins_dir.path(), None),
    );

    let mut seq = 0u64;
    search_select(&rt, &mut seq, "rf init", |id, _| {
        id == "plugin:rich.filter:r1"
    });
    send_key(&rt, &mut seq, "ctrl+shift+c");
    assert!(!rt.should_hide_after_action() && last_copy(&rec) == "copy-override");
    send_key(&rt, &mut seq, "cmd+y");
    assert!(!rt.should_hide_after_action());
    assert!(
        matches!(&rec.recorded().last().unwrap().request.kind, ActionKind::QuickLook { path } if path.ends_with("preview.txt"))
    );
    for (chord, expected_arg) in [("alt+enter", "alt-arg"), ("ctrl+enter", "ctrl-arg")] {
        for _ in 0..4 {
            seq = seq.max(rt.snapshot().sequence);
            search_select(&rt, &mut seq, "rf init", |id, _| {
                id == "plugin:rich.filter:r1"
            });
            seq = seq.max(rt.snapshot().sequence);
            send_key(&rt, &mut seq, chord);
            if rt.should_hide_after_action() {
                break;
            }
            let snap = rt.snapshot();
            let timed_out = find_node(&snap.root, &|c| {
                matches!(
                    &c.component,
                    Component::Notice(no) if no.body.contains("超时") || no.body.contains("timed out")
                )
            })
            .is_some();
            if !timed_out {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(rt.should_hide_after_action() && last_copy(&rec) == expected_arg);
    }
    search_select(&rt, &mut seq, "rf init", |id, _| {
        id == "plugin:rich.filter:r1"
    });
    tab_expand_and_wait(
        &rt,
        &mut seq,
        "rf expanded",
        "plugin:rich.filter:done",
        "Expanded Done",
    );
}

#[test]
fn smart_clipboard_e2e_capture_filter_chips_copy_keep_open_and_delete_next() {
    let data_dir = tempfile::tempdir().unwrap();
    let media_path = data_dir.path().join("diagram.png");
    fs::write(&media_path, b"\x89PNG\r\n\x1a\nplaceholder").unwrap();
    let (rt, rec) = open_rt(data_dir.path(), PluginRegistry::default());

    let t = SystemTime::now();
    let cap = |app: &str, bid: &str, text: Option<&str>, media: Option<PathBuf>, dt| {
        let c = ClipboardCapture {
            source_app: app.into(),
            source_bundle_id: Some(bid.into()),
            text: text.map(str::to_owned),
            media_path: media,
            is_concealed: false,
            is_transient: false,
        };
        rt.ingest_clipboard_capture_at(c, dt).unwrap()
    };
    let s1 = cap(
        "Notes",
        "com.apple.Notes",
        Some("Sparkflow M6B checklist"),
        None,
        t - Duration::from_secs(60),
    );
    let s2 = cap("Preview", "com.apple.Preview", None, Some(media_path), t);
    let s3 = cap(
        "1Password",
        "com.1password.1password",
        Some("top-secret-password-never-store"),
        None,
        t + Duration::from_secs(1),
    );
    assert!(matches!(s1, ClipboardOutcome::Stored(_)) && matches!(s2, ClipboardOutcome::Stored(_)));
    assert!(matches!(s3, ClipboardOutcome::Dropped { .. }));

    let key = |s: u64, k: &str| {
        rt.dispatch(UiIntent::new(s, UiIntentKind::KeyPress { key: k.into() }));
    };
    key(1, "cmd+shift+v");
    assert!(rt.kernel().is_smart_clipboard_active() && !rt.should_hide_after_action());
    let snap = rt.snapshot();
    validate_snapshot(&snap, &UiLimits::default()).expect("sc validates");
    let rows = result_rows(&snap);
    assert!(
        rows.len() == 2
            && rows[0].1.contains("diagram.png")
            && rows[1].1.contains("Sparkflow M6B checklist")
    );
    assert!(rows.iter().all(|(_, s)| !s.contains("top-secret-password")));

    key(2, "cmd+f");
    let mut chips = Vec::new();
    collect_chips(&rt.snapshot().root, &mut chips);
    let ids: Vec<&str> = chips.iter().map(|c| c.common.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "sc-filter-all",
            "sc-filter-text",
            "sc-filter-image",
            "sc-filter-video",
            "sc-filter-snippet"
        ]
    );

    key(3, "cmd+3");
    let snap3 = rt.snapshot();
    assert!(
        result_rows(&snap3).len() == 1
            && find_node(&snap3.root, &|c| matches!(
                c.component,
                Component::MediaPreview(_)
            ))
            .is_some()
    );
    key(4, "cmd+1");
    assert_eq!(result_rows(&rt.snapshot()).len(), 2);
    for (s, k) in [
        (5, "cmd+d"),
        (6, "alt+left"),
        (7, "alt+right"),
        (8, "cmd+k"),
        (9, "cmd+backspace"),
    ] {
        key(s, k);
        assert!(!rt.should_hide_after_action());
    }
    let rows = result_rows(&rt.snapshot());
    let (first_id, second_id) = (rows[0].0.clone(), rows[1].0.clone());
    key(10, "shift+cmd+c");
    assert!(!rt.should_hide_after_action() && last_copy(&rec).contains("diagram.png"));
    key(11, "delete");
    assert_eq!(rt.snapshot().keyboard.mode, KeyboardMode::PermissionConfirm);
    let cid = first_id.strip_prefix("clipboard:").unwrap();
    assert!(rt.kernel().clipboard().paste_plain_text(cid).is_ok());
    rt.dispatch_decision(3);
    assert!(
        result_rows(&rt.snapshot()).len() == 2
            && rt.kernel().clipboard().paste_plain_text(cid).is_ok()
    );
    key(rt.snapshot().sequence.saturating_add(1), "delete");
    assert_eq!(rt.snapshot().keyboard.mode, KeyboardMode::PermissionConfirm);
    rt.dispatch_decision(0);
    let rem = result_rows(&rt.snapshot());
    assert!(!rt.should_hide_after_action() && rem.len() == 1 && rem[0].0 == second_id);
    assert!(rt.kernel().clipboard().paste_plain_text(cid).is_err());
    rt.kernel().audit_log().verify_chain().expect("audit valid");
}

#[test]
fn real_starter_uuid_generator_and_wasm_unit_converter_execute_end_to_end() {
    let _e2e_lock = STARTER_E2E_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = examples_plugins_dir();
    let wasm_bin = locate_host_binary("sparkflow-wasm-host").expect("sparkflow-wasm-host binary");
    let reg = PluginRegistry::scan_with_wasm_host(&dir, Some(&wasm_bin));
    assert!(
        reg.plugins()
            .iter()
            .any(|p| p.id == "starter.uuid-generator"
                && p.keyword == "uuid"
                && matches!(p.kind, sparkflow_bar::plugins::PluginKind::Workflow { .. }))
    );
    assert!(
        reg.plugins()
            .iter()
            .any(|p| p.id == "starter.wasm-unit-converter"
                && p.keyword == "unit"
                && matches!(p.kind, sparkflow_bar::plugins::PluginKind::Wasm { .. }))
    );
    let data_dir = tempfile::tempdir().unwrap();
    let (rt, rec) = open_rt(data_dir.path(), reg);
    assert!(warmup_starter_python(&dir), "python3/python required");
    let mut seq = 0u64;
    assert_uuid_confirm_executes(&rt, &rec, &mut seq);
    search_select(&rt, &mut seq, "unit 100 km", |id, t| {
        id.starts_with("plugin:starter.wasm-unit-converter:")
            && !id.ends_with(":error")
            && t.contains("mi")
    });
}

fn check_starter_audit(rt: &KernelRuntime, plugin_id: &str, expect_wasm: bool) {
    let evs = audit_events(rt, "external_workflow.executed");
    let p = evs
        .iter()
        .rev()
        .find(|e| {
            e.pointer("/payload/details/plugin_id")
                .and_then(Value::as_str)
                == Some(plugin_id)
        })
        .unwrap_or_else(|| panic!("missing audit for {plugin_id}: {evs:?}"))
        .get("payload")
        .unwrap();
    assert_eq!(
        p.get("executed").and_then(Value::as_bool),
        Some(true),
        "starter audit for {plugin_id} did not record executed=true: {p:?}"
    );
    for f in ["workflow_hash", "dependency_lock_hash", "signer"] {
        assert!(
            !p.get(f).and_then(Value::as_str).unwrap_or("").is_empty(),
            "missing {f}"
        );
    }
    let det = p.get("details").unwrap();
    assert_eq!(
        det.get("used_wasm_host").and_then(Value::as_bool),
        Some(expect_wasm)
    );
    if expect_wasm {
        let raw_ok = det
            .get("events")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty());
        let cnt_ok = det.get("events_count").and_then(Value::as_u64).unwrap_or(0) >= 1
            && !det
                .get("events_sha256")
                .and_then(Value::as_str)
                .unwrap_or("")
                .is_empty();
        assert!(
            raw_ok || cnt_ok,
            "expected wasm events or events_count/events_sha256: {p:?}"
        );
        let wh = det
            .get("wasm_workflow_hash")
            .and_then(Value::as_str)
            .unwrap_or("");
        assert!(
            wh.starts_with("sha256:") && wh.len() == 71,
            "bad wasm_workflow_hash: {p:?}"
        );
    }
}

fn search_select_and_enter_until_hidden(
    rt: &KernelRuntime,
    seq: &mut u64,
    q: &str,
    pred: fn(&str, &str) -> bool,
) {
    for _ in 0..4 {
        *seq = (*seq).max(rt.snapshot().sequence);
        search_select(rt, seq, q, pred);
        *seq = (*seq).max(rt.snapshot().sequence);
        send_key(rt, seq, "Enter");
        if rt.should_hide_after_action() {
            return;
        }
        let snap = rt.snapshot();
        let timed_out = find_node(&snap.root, &|c| {
            matches!(
                &c.component,
                Component::Notice(no) if no.body.contains("超时") || no.body.contains("timed out")
            )
        })
        .is_some();
        if !timed_out {
            return;
        }
        thread::sleep(Duration::from_millis(25));
    }
}

#[test]
fn all_five_starter_plugins_select_and_enter_execute_with_real_side_effects_and_audit() {
    let _e2e_lock = STARTER_E2E_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = examples_plugins_dir();
    let wasm_bin = locate_host_binary("sparkflow-wasm-host").expect("sparkflow-wasm-host binary");
    let reg = PluginRegistry::scan_with_wasm_host(&dir, Some(&wasm_bin))
        .with_script_host_binary(Some(locate_script_host_binary()));
    assert_eq!(reg.len(), 5, "warnings: {:?}", reg.warnings());
    let data_dir = tempfile::tempdir().unwrap();
    let (rt, rec) = open_rt(data_dir.path(), reg);
    assert!(warmup_starter_python(&dir), "python3/python required");
    let mut seq = 0u64;
    let run_enter =
        |seq: &mut u64, q: &str, pred: fn(&str, &str) -> bool, pid: &str, wasm: bool| {
            search_select_and_enter_until_hidden(&rt, seq, q, pred);
            assert!(rt.should_hide_after_action());
            check_starter_audit(&rt, pid, wasm);
            last_copy(&rec)
        };
    let ts = run_enter(
        &mut seq,
        "ts 1700000000",
        |id, t| {
            id == "plugin:starter.timestamp:starter.timestamp.iso-utc"
                && t == "2023-11-14T22:13:20Z"
        },
        "starter.timestamp",
        false,
    );
    assert_eq!(ts, "2023-11-14T22:13:20Z");
    let dev = run_enter(
        &mut seq,
        "dev url hello world",
        |id, t| {
            id == "plugin:starter.dev-tools:starter.dev-tools.url.encode" && t == "hello%20world"
        },
        "starter.dev-tools",
        false,
    );
    assert_eq!(dev, "hello%20world");
    assert_uuid_confirm_executes(&rt, &rec, &mut seq);
    check_starter_audit(&rt, "starter.uuid-generator", false);
    let unit = run_enter(
        &mut seq,
        "unit 100 km",
        |id, t| {
            id.starts_with("plugin:starter.wasm-unit-converter:")
                && !id.ends_with(":error")
                && t.contains("mi")
        },
        "starter.wasm-unit-converter",
        true,
    );
    assert!(unit.contains("mi"));
    let git_repo = tempfile::tempdir().unwrap();
    fs::write(git_repo.path().join("README.md"), "sparkflow\n").unwrap();
    let git_steps: [&[&str]; 5] = [
        &["init", "-q"],
        &["config", "user.email", "ci@sparkflow.dev"],
        &["config", "user.name", "Sparkflow CI"],
        &["add", "README.md"],
        &["commit", "-q", "-m", "init"],
    ];
    for args in git_steps {
        let st = Command::new("git")
            .args(args)
            .current_dir(git_repo.path())
            .status();
        assert!(st.is_ok_and(|s| s.success()));
    }
    let gs_q = format!(
        "gs {}",
        git_repo.path().to_string_lossy().replace('\\', "/")
    );
    let gs = run_enter(
        &mut seq,
        &gs_q,
        |id, _| id.starts_with("plugin:starter.git-status:") && !id.ends_with(".error"),
        "starter.git-status",
        false,
    );
    assert!(!gs.trim().is_empty());
    rt.kernel().audit_log().verify_chain().expect("audit valid");
}

#[test]
fn alfred_v2_fn_modifier_array_args_variables_rerun_and_largetype_e2e() {
    let (data_dir, plugins_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let side_effect = data_dir.path().join("fn_invoke_observed.txt");

    let sh_fn = format!(
        "#!/bin/sh\nif [ -n \"${{SPARKFLOW_GRANT_ID:-}}\" ]; then\n  printf '%s|%s|%s|%s|%s|%s|%s' \"$1\" \"$2\" \"${{SPARKFLOW_MODIFIER:-}}\" \"${{SPARKFLOW_VAR_TIER:-}}\" \"${{SPARKFLOW_VAR_ENV:-}}\" \"${{SPARKFLOW_VAR_ITEM_KEY:-}}\" \"${{SPARKFLOW_VAR_FN_FLAG:-}}\" > \"{}\"\n  printf 'invoked:%s,%s' \"$1\" \"$2\"\nelse\n  printf '{{\"variables\":{{\"tier\":\"root\",\"env\":\"prod\"}},\"items\":[{{\"uid\":\"v2\",\"title\":\"V2 Item\",\"subtitle\":\"Press Fn+Enter\",\"arg\":[\"base-1\",\"base-2\"],\"valid\":true,\"variables\":{{\"env\":\"item\",\"item_key\":\"ok\"}},\"text\":{{\"copy\":\"copy-v2\",\"largetype\":\"Large Banner V2\"}},\"mods\":{{\"fn\":{{\"subtitle\":\"Fn Variant\",\"arg\":[\"fn-alpha\",\"fn-beta\"],\"valid\":true,\"variables\":{{\"env\":\"fn-override\",\"fn_flag\":\"yes\"}}}}}}}}]}}'\nfi\n",
        side_effect.display()
    );
    let py_fn = format!(
        "import os, sys\nif os.environ.get('SPARKFLOW_GRANT_ID'):\n  a1 = sys.argv[1] if len(sys.argv) > 1 else ''\n  a2 = sys.argv[2] if len(sys.argv) > 2 else ''\n  open({:?}, 'w').write(f\"{{a1}}|{{a2}}|{{os.environ.get('SPARKFLOW_MODIFIER','')}}|{{os.environ.get('SPARKFLOW_VAR_TIER','')}}|{{os.environ.get('SPARKFLOW_VAR_ENV','')}}|{{os.environ.get('SPARKFLOW_VAR_ITEM_KEY','')}}|{{os.environ.get('SPARKFLOW_VAR_FN_FLAG','')}}\")\n  sys.stdout.write(f'invoked:{{a1}},{{a2}}')\nelse:\n  sys.stdout.write('{{\"variables\":{{\"tier\":\"root\",\"env\":\"prod\"}},\"items\":[{{\"uid\":\"v2\",\"title\":\"V2 Item\",\"subtitle\":\"Press Fn+Enter\",\"arg\":[\"base-1\",\"base-2\"],\"valid\":true,\"variables\":{{\"env\":\"item\",\"item_key\":\"ok\"}},\"text\":{{\"copy\":\"copy-v2\",\"largetype\":\"Large Banner V2\"}},\"mods\":{{\"fn\":{{\"subtitle\":\"Fn Variant\",\"arg\":[\"fn-alpha\",\"fn-beta\"],\"valid\":true,\"variables\":{{\"env\":\"fn-override\",\"fn_flag\":\"yes\"}}}}}}}}]}}')\n",
        side_effect.to_string_lossy()
    );
    install_script_filter(plugins_dir.path(), "v2.fn", "v2", &sh_fn, &py_fn);

    // Pure read-only rerun script (zero disk writes, honoring `read_only_sandbox: true`).
    let sh_poll = "#!/bin/sh\nprintf '{\"rerun\":0.1,\"items\":[{\"uid\":\"tick\",\"title\":\"Tick %s\",\"arg\":\"tick\",\"valid\":true}]}' \"$$\"\n";
    let py_poll = "import os, sys\nsys.stdout.write('{\"rerun\":0.1,\"items\":[{\"uid\":\"tick\",\"title\":\"Tick ' + str(os.getpid()) + '\",\"arg\":\"tick\",\"valid\":true}]}')\n";
    install_script_filter(plugins_dir.path(), "v2.poll", "poll", sh_poll, py_poll);

    let (rt, rec) = open_scanned_rt(data_dir.path(), plugins_dir.path());
    let mut seq = 0u64;

    search_select(&rt, &mut seq, "v2 run", |id, _| id == "plugin:v2.fn:v2");
    send_key(&rt, &mut seq, "cmd+l");
    assert!(!rt.should_hide_after_action());
    let lt = rt.snapshot();
    validate_snapshot(&lt, &UiLimits::default()).expect("largetype validates");
    assert_eq!(
        find_notice(&lt.root, "largetype-overlay"),
        Some("Large Banner V2")
    );
    assert_eq!(
        find_detail_code(&lt.root),
        Some(("largetype", "Large Banner V2"))
    );
    assert_eq!(audit_events(&rt, "plugin.largetype.shown").len(), 1);
    send_key(&rt, &mut seq, "Escape");
    let snap = rt.snapshot();
    assert!(
        !rt.should_hide_after_action() && find_notice(&snap.root, "largetype-overlay").is_none()
    );
    assert_eq!(snap.keyboard.search_query, "v2 run");
    send_key(&rt, &mut seq, "fn+enter");
    assert!(rt.should_hide_after_action() && last_copy(&rec) == "fn-alpha fn-beta");
    assert_eq!(
        fs::read_to_string(&side_effect).unwrap().trim(),
        "fn-alpha|fn-beta|fn|root|fn-override|ok|yes"
    );
    let ev = audit_events(&rt, "external_workflow.executed")
        .pop()
        .expect("fn audit");
    let det = ev.pointer("/payload/details").unwrap();
    assert_eq!(det.get("modifier").and_then(Value::as_str), Some("fn"));
    let has_args = det.get("args") == Some(&serde_json::json!(["fn-alpha", "fn-beta"]))
        || det.get("args_count").and_then(Value::as_u64) == Some(2);
    assert!(
        has_args
            && det
                .get("variable_count")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                >= 2,
        "{ev:?}"
    );
    send_search(&rt, &mut seq, "poll go");
    let tick_row = || {
        result_rows(&rt.snapshot())
            .into_iter()
            .find(|(id, _)| id == "plugin:v2.poll:tick")
            .map(|(_, t)| t)
    };
    assert!(wait_until(Duration::from_secs(3), || tick_row()
        .is_some_and(|t| t.starts_with("Tick "))));
    let first_tick = tick_row().expect("first tick");
    assert!(wait_until(Duration::from_secs(2), || tick_row()
        .is_some_and(|t| t != first_tick)));
    send_search(&rt, &mut seq, "sqrt(9)");
    let seq_after_cancel = rt.snapshot().sequence;
    thread::sleep(Duration::from_millis(320));
    assert!(rt.snapshot().sequence == seq_after_cancel && tick_row().is_none());
}

#[test]
fn quicklook_strict_plugin_root_containment_denies_escapes_and_allows_safe_targets() {
    let (data_dir, plugins_dir, outside) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let outside_secret = outside.path().join("outside_secret.txt");
    fs::write(&outside_secret, "top secret").unwrap();
    let plugin_dir = plugins_dir.path().join("ql.test");
    write_file(&plugin_dir, "safe.txt", "safe local preview");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside_secret, plugin_dir.join("escape_link.txt")).unwrap();
    let abs_evil = if cfg!(windows) {
        r"C:\\Windows\\win.ini"
    } else {
        "/etc/passwd"
    };
    let payload = format!(
        r#"{{"items":[{{"uid":"etc","title":"Evil Abs","quicklookurl":"{abs_evil}","valid":true}},{{"uid":"trav","title":"Evil Trav","quicklookurl":"../outside_secret.txt","valid":true}},{{"uid":"sym","title":"Evil Sym","quicklookurl":"escape_link.txt","valid":true}},{{"uid":"safe","title":"Safe Local","quicklookurl":"safe.txt","valid":true}},{{"uid":"https","title":"Safe Https","quicklookurl":"https://example.com/docs","valid":true}}]}}"#
    );
    install_script_filter(
        plugins_dir.path(),
        "ql.test",
        "ql",
        &format!("#!/bin/sh\nprintf '%s' '{payload}'\n"),
        &format!("import sys\nsys.stdout.write({payload:?})\n"),
    );
    let (rt, rec) = open_scanned_rt(data_dir.path(), plugins_dir.path());
    let mut seq = 0u64;
    for uid in ["etc", "trav", "sym"] {
        search_select(&rt, &mut seq, "ql check", |id, _| {
            id == format!("plugin:ql.test:{uid}")
        });
        send_key(&rt, &mut seq, "cmd+p");
        assert!(!rt.should_hide_after_action());
    }
    assert!(
        rec.recorded().is_empty(),
        "malicious QuickLook executed: {:?}",
        rec.recorded()
    );
    assert!(audit_events(&rt, "plugin.quicklook.denied").len() >= 3);
    search_select(&rt, &mut seq, "ql check", |id, _| {
        id == "plugin:ql.test:safe"
    });
    send_key(&rt, &mut seq, "cmd+p");
    let canon = fs::canonicalize(plugin_dir.join("safe.txt")).unwrap();
    assert!(
        matches!(&rec.recorded().last().unwrap().request.kind, ActionKind::QuickLook { path } if Path::new(path) == canon)
    );
    search_select(&rt, &mut seq, "ql check", |id, _| {
        id == "plugin:ql.test:https"
    });
    send_key(&rt, &mut seq, "cmd+p");
    assert!(
        matches!(&rec.recorded().last().unwrap().request.kind, ActionKind::OpenUrl { url } if url == "https://example.com/docs")
    );
}

#[test]
fn irreversible_external_plugin_requires_permission_confirm_reject_blocks_approve_executes() {
    let (data_dir, plugins_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let marker = data_dir.path().join("irreversible_executed.flag");
    let dir = plugins_dir.path().join("purge-prod");
    let (interp, file, body) = if cfg!(windows) {
        (
            "python3",
            "purge.py",
            format!(
                "import sys\nopen({:?}, 'w').write('done')\nsys.stdout.write('purged-cache')\n",
                marker.to_string_lossy()
            ),
        )
    } else {
        (
            "/bin/sh",
            "purge.sh",
            format!(
                "#!/bin/sh\nprintf 'done' > \"{}\"\nprintf 'purged-cache'\n",
                marker.display()
            ),
        )
    };
    write_file(&dir, file, body);
    write_file(
        &dir,
        "workflow.toml",
        format!(
            "schema_version = 1\nid = \"acme.purge\"\nname = \"Purge Prod Cache\"\nkeyword = \"purge\"\ndescription = \"Irreversible cache purge\"\nsigner = \"acme.ops\"\npolicy_version = \"v1\"\n[[nodes]]\nid = \"run\"\ntype = \"script\"\neffect = \"irreversible\"\nconfig = {{ interpreter = \"{interp}\", script = \"{file}\", timeout_ms = 120 }}\n"
        ),
    );
    let (rt, rec) = open_scanned_rt(data_dir.path(), plugins_dir.path());
    let mut seq = 0u64;
    search_select(&rt, &mut seq, "purge", |id, _| id == "plugin:acme.purge");
    assert!(
        !marker.exists(),
        "P0-1: typing query must NEVER spawn irreversible script"
    );
    send_key(&rt, &mut seq, "Enter");
    assert!(
        rt.snapshot().keyboard.mode == KeyboardMode::PermissionConfirm
            && !rt.should_hide_after_action()
            && !marker.exists()
            && rec.recorded().is_empty()
    );
    rt.dispatch_decision(3);
    assert!(
        rt.snapshot().keyboard.mode == KeyboardMode::List
            && !marker.exists()
            && rec.recorded().is_empty()
            && !audit_events(&rt, "capability.rejected").is_empty()
    );
    for _ in 0..4 {
        seq = rt.snapshot().sequence;
        search_select(&rt, &mut seq, "purge", |id, _| id == "plugin:acme.purge");
        seq = seq.max(rt.snapshot().sequence);
        send_key(&rt, &mut seq, "Enter");
        assert_eq!(rt.snapshot().keyboard.mode, KeyboardMode::PermissionConfirm);
        rt.dispatch_decision(0);
        if rt.should_hide_after_action() {
            break;
        }
        let snap = rt.snapshot();
        let timed_out = find_node(&snap.root, &|c| {
            matches!(
                &c.component,
                Component::Notice(no) if no.body.contains("超时") || no.body.contains("timed out")
            )
        })
        .is_some();
        if !timed_out {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        rt.should_hide_after_action()
            && rt.snapshot().keyboard.mode == KeyboardMode::List
            && marker.exists()
            && last_copy(&rec) == "purged-cache"
    );
    let ev = audit_events(&rt, "external_workflow.executed")
        .pop()
        .expect("audited");
    let p = ev.get("payload").unwrap();
    assert!(
        p.get("signer")
            .and_then(Value::as_str)
            .is_some_and(|s| s.contains("unverified-local:acme.purge")),
        "{ev:?}"
    );
    assert_eq!(
        p.get("verified_signature").and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(p.get("policy_version").and_then(Value::as_str), Some("v1"));
    for k in ["workflow_hash", "dependency_lock_hash"] {
        assert!(!p.get(k).and_then(Value::as_str).unwrap_or("").is_empty());
    }
    rt.kernel().audit_log().verify_chain().expect("audit valid");
}

#[test]
fn cli_theme_and_clipboard_hotkey_parse_and_reject_invalid_with_exit_two() {
    let parse = |a: &[&str]| CliOptions::parse(a.iter().copied()).unwrap();
    let d = parse(&["--theme", "dark", "--clipboard-hotkey", "ctrl+shift+v"]);
    let l = parse(&["--theme=light", "--clipboard-hotkey=alt+shift+v"]);
    let def = parse(&[]);
    assert!(d.theme == ThemePreference::Dark && d.clipboard_hotkey == "ctrl+shift+v");
    assert!(l.theme == ThemePreference::Light && l.clipboard_hotkey == "alt+shift+v");
    assert!(def.theme == ThemePreference::Auto && def.clipboard_hotkey == DEFAULT_CLIPBOARD_HOTKEY);
    let bad: [&[&str]; 7] = [
        &["--theme"],
        &["--theme", "invalid"],
        &["--theme=sepia"],
        &["--clipboard-hotkey"],
        &["--clipboard-hotkey", "   "],
        &["--clipboard-hotkey=cmd+"],
        &["--clipboard-hotkey", "v"],
    ];
    bad.into_iter().for_each(assert_bad_cli);
}
