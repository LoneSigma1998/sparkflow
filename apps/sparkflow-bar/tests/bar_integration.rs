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

fn locate_wasm_host_binary() -> Option<PathBuf> {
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
        return Some(p);
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    ["debug", "release"]
        .into_iter()
        .map(|p| root.join(format!("../../target/{p}/{name}")))
        .find(ok)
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
    let bridge = Arc::new(WarmPluginBridge::with_options(registry, 4, None));
    let rt = KernelRuntime::open_with_executor_and_bridge(
        KernelConfig::new(data_dir),
        Arc::clone(&rec) as Arc<dyn ActionExecutor>,
        bridge,
    )
    .expect("open kernel runtime");
    (rt, rec)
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

fn collect_chips(node: &SemanticNode, out: &mut Vec<Chip>) {
    if let Component::Chip(chip) = &node.component {
        out.push(chip.clone());
    }
    node.children.iter().for_each(|c| collect_chips(c, out));
}

fn find_detail_summary(n: &SemanticNode) -> Option<&str> {
    if n.id == "detail-card"
        && let Component::ActionCard(c) = &n.component
    {
        return Some(&c.summary);
    }
    n.children.iter().find_map(find_detail_summary)
}

fn find_detail_code(n: &SemanticNode) -> Option<(&str, &str)> {
    if n.id == "detail-code"
        && let Component::CodeBlock(b) = &n.component
    {
        return Some((&b.language, &b.code));
    }
    n.children.iter().find_map(find_detail_code)
}

fn find_notice<'a>(n: &'a SemanticNode, id: &str) -> Option<&'a str> {
    if n.id == id
        && let Component::Notice(no) = &n.component
    {
        return Some(&no.body);
    }
    n.children.iter().find_map(|c| find_notice(c, id))
}

fn has_media_preview(n: &SemanticNode) -> bool {
    matches!(&n.component, Component::MediaPreview(_)) || n.children.iter().any(has_media_preview)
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

#[test]
fn cli_help_and_version_exit_zero_without_blocking() {
    for flag in ["--help", "-h"] {
        let t0 = Instant::now();
        let out = Command::new(bar_bin()).arg(flag).output().expect("help");
        assert_eq!(out.status.code(), Some(0));
        assert!(t0.elapsed() < Duration::from_secs(5));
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
        assert_eq!(out.status.code(), Some(0));
        assert!(String::from_utf8_lossy(&out.stdout).contains("sparkflow-bar"));
    }
}

fn assert_bad_cli(args: &[&str]) {
    let out = Command::new(bar_bin()).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(2), "args {args:?}");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("sparkflow-bar:") && err.contains("Usage: sparkflow-bar"));
}

#[test]
fn cli_invalid_arguments_exit_two_with_usage() {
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
    send_key(&rt, &mut seq, "enter");
    assert!(rt.should_hide_after_action());
    assert_eq!(rec.recorded().len(), 1);
    assert_eq!(last_copy(&rec), "https://example.test/hello");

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
    assert_eq!(after.sequence, final_seq);
    assert_eq!(after.keyboard.search_query, "af fresh");
    let r = result_rows(&after);
    assert!(
        r.iter().any(|(_, t)| t == "Alpha fresh")
            && r.iter()
                .all(|(_, t)| t != "Alpha slow" && t != "Alpha stale")
    );

    seq = 11;
    search_select(&rt, &mut seq, "dep", |id, _| {
        id.starts_with("plugin:deploy.staging")
    });
    send_key(&rt, &mut seq, "enter");
    assert!(rt.should_hide_after_action());
    assert_eq!(rec.recorded().len(), 2);
    assert_eq!(last_copy(&rec), "deployed:staging");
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

    let py_ok = warmup_starter_python(&dir);
    assert!(py_ok, "python3/python required for starter Python plugins");

    let mut seq = 7u64;
    search_select(&rt, &mut seq, "dev", |id, _| {
        id == "plugin:starter.dev-tools:starter.dev-tools.menu.b64"
    });
    send_key(&rt, &mut seq, "cmd+enter");
    assert!(rt.should_hide_after_action() && last_copy(&rec) == "dev b64 hello sparkflow");

    search_select(&rt, &mut seq, "dev url hello world", |id, t| {
        id == "plugin:starter.dev-tools:starter.dev-tools.url.encode" && t == "hello%20world"
    });
    let sel = rt.snapshot();
    validate_snapshot(&sel, &UiLimits::default()).expect("validates");
    let sum = find_detail_summary(&sel.root).expect("detail-card");
    assert!(sum.contains("⌘↩") && sum.contains("⌘P 预览"));
    assert!(
        find_detail_code(&sel.root)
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
    seq += 1;
    rt.dispatch(UiIntent::new(
        seq,
        UiIntentKind::KeyPress { key: "tab".into() },
    ));
    assert_eq!(rt.snapshot().keyboard.search_query, "dev url hello%20world");
    assert!(!rt.should_hide_after_action());
    assert!(wait_until(Duration::from_secs(2), || result_rows(
        &rt.snapshot()
    )
    .iter()
    .any(|(id, t)| id
        == "plugin:starter.dev-tools:starter.dev-tools.url.decode"
        && t == "hello world")));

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

    send_key(&rt, &mut seq, "alt+enter");
    assert!(rt.should_hide_after_action() && last_copy(&rec) == "alt-arg");

    search_select(&rt, &mut seq, "rf init", |id, _| {
        id == "plugin:rich.filter:r1"
    });
    send_key(&rt, &mut seq, "ctrl+enter");
    assert!(rt.should_hide_after_action() && last_copy(&rec) == "ctrl-arg");

    search_select(&rt, &mut seq, "rf init", |id, _| {
        id == "plugin:rich.filter:r1"
    });
    seq += 1;
    rt.dispatch(UiIntent::new(
        seq,
        UiIntentKind::KeyPress { key: "tab".into() },
    ));
    assert_eq!(rt.snapshot().keyboard.search_query, "rf expanded");
    assert!(wait_until(Duration::from_secs(2), || result_rows(
        &rt.snapshot()
    )
    .iter()
    .any(
        |(id, t)| id == "plugin:rich.filter:done" && t == "Expanded Done"
    )));
}

#[test]
fn smart_clipboard_e2e_capture_filter_chips_copy_keep_open_and_delete_next() {
    let data_dir = tempfile::tempdir().unwrap();
    let media_path = data_dir.path().join("diagram.png");
    fs::write(&media_path, b"\x89PNG\r\n\x1a\nplaceholder").unwrap();
    let (rt, rec) = open_rt(data_dir.path(), PluginRegistry::default());

    let t = SystemTime::now();
    let cap =
        |app: &str, bundle: &str, text: Option<&str>, media: Option<PathBuf>| ClipboardCapture {
            source_app: app.into(),
            source_bundle_id: Some(bundle.into()),
            text: text.map(str::to_owned),
            media_path: media,
            is_concealed: false,
            is_transient: false,
        };
    assert!(matches!(
        rt.ingest_clipboard_capture_at(
            cap(
                "Notes",
                "com.apple.Notes",
                Some("Sparkflow M6B checklist"),
                None
            ),
            t - Duration::from_secs(60)
        )
        .unwrap(),
        ClipboardOutcome::Stored(_)
    ));
    assert!(matches!(
        rt.ingest_clipboard_capture_at(
            cap("Preview", "com.apple.Preview", None, Some(media_path)),
            t
        )
        .unwrap(),
        ClipboardOutcome::Stored(_)
    ));
    assert!(matches!(
        rt.ingest_clipboard_capture_at(
            cap(
                "1Password",
                "com.1password.1password",
                Some("top-secret-password-never-store"),
                None
            ),
            t + Duration::from_secs(1)
        )
        .unwrap(),
        ClipboardOutcome::Dropped { .. }
    ));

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
        vec![
            "sc-filter-all",
            "sc-filter-text",
            "sc-filter-image",
            "sc-filter-video",
            "sc-filter-snippet"
        ]
    );

    key(3, "cmd+3");
    assert!(result_rows(&rt.snapshot()).len() == 1 && has_media_preview(&rt.snapshot().root));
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

    let (first_id, second_id) = (
        result_rows(&rt.snapshot())[0].0.clone(),
        result_rows(&rt.snapshot())[1].0.clone(),
    );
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

    let next_seq = rt.snapshot().sequence.saturating_add(1);
    rt.dispatch(UiIntent::new(
        next_seq,
        UiIntentKind::KeyPress {
            key: "delete".into(),
        },
    ));
    assert_eq!(rt.snapshot().keyboard.mode, KeyboardMode::PermissionConfirm);
    rt.dispatch_decision(0);
    assert!(!rt.should_hide_after_action());
    let rem = result_rows(&rt.snapshot());
    assert!(
        rem.len() == 1
            && rem[0].0 == second_id
            && rt.kernel().clipboard().paste_plain_text(cid).is_err()
    );
    rt.kernel().audit_log().verify_chain().expect("audit valid");
}

#[test]
fn real_starter_uuid_generator_and_wasm_unit_converter_execute_end_to_end() {
    let _e2e_lock = STARTER_E2E_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = examples_plugins_dir();
    let wasm_bin = locate_wasm_host_binary()
        .expect("sparkflow-wasm-host binary must be built for bar_integration");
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

    let py_ok = warmup_starter_python(&dir);
    assert!(py_ok, "python3/python required for starter.uuid-generator");
    let mut seq = 0u64;
    // P0-1: non-pure workflow returns static discoverable item on query without executing script.
    search_select(&rt, &mut seq, "uuid", |id, _| {
        id == "plugin:starter.uuid-generator"
    });
    send_key(&rt, &mut seq, "Enter");
    let uuid = last_copy(&rec);
    assert!(rt.should_hide_after_action() && uuid.len() == 36 && uuid.as_bytes()[14] == b'4');
    search_select(&rt, &mut seq, "unit 100 km", |id, t| {
        id.starts_with("plugin:starter.wasm-unit-converter:")
            && !id.ends_with(":error")
            && t.contains("mi")
    });
}

#[test]
fn all_five_starter_plugins_select_and_enter_execute_with_real_side_effects_and_audit() {
    let _e2e_lock = STARTER_E2E_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = examples_plugins_dir();
    let wasm_bin = locate_wasm_host_binary()
        .expect("sparkflow-wasm-host binary must be built for bar_integration");
    let reg = PluginRegistry::scan_with_wasm_host(&dir, Some(&wasm_bin));
    assert_eq!(reg.len(), 5, "warnings: {:?}", reg.warnings());
    let data_dir = tempfile::tempdir().unwrap();
    let (rt, rec) = open_rt(data_dir.path(), reg);

    let py_ok = warmup_starter_python(&dir);
    assert!(py_ok, "python3/python required for starter Python plugins");
    let mut seq = 0u64;
    let check_audit = |plugin_id: &str, expect_wasm: bool| {
        let evs = audit_events(&rt, "external_workflow.executed");
        let ev = evs
            .iter()
            .rev()
            .find(|e| {
                e.pointer("/payload/details/plugin_id")
                    .and_then(Value::as_str)
                    == Some(plugin_id)
            })
            .unwrap_or_else(|| panic!("missing audit for {plugin_id}: {evs:?}"));
        let p = ev.get("payload").unwrap();
        assert_eq!(p.get("executed").and_then(Value::as_bool), Some(true));
        assert!(
            !p.get("workflow_hash")
                .and_then(Value::as_str)
                .unwrap_or("")
                .is_empty()
        );
        assert!(
            !p.get("dependency_lock_hash")
                .and_then(Value::as_str)
                .unwrap_or("")
                .is_empty()
        );
        assert!(
            !p.get("signer")
                .and_then(Value::as_str)
                .unwrap_or("")
                .is_empty()
        );
        assert_eq!(
            p.pointer("/details/used_wasm_host")
                .and_then(Value::as_bool),
            Some(expect_wasm)
        );
        if expect_wasm {
            let events = p
                .pointer("/details/events")
                .and_then(Value::as_array)
                .expect("wasm events");
            assert!(
                events.iter().any(|e| e.as_str().is_some_and(
                    |s| s.contains("Pure WASM unit converter executed inside sandbox")
                )),
                "got {events:?}"
            );
            assert!(
                p.pointer("/details/wasm_workflow_hash")
                    .and_then(Value::as_str)
                    .is_some_and(|h| h.starts_with("sha256:") && h.len() == 71),
                "expected canonical wasm_workflow_hash in audit details: {p:?}"
            );
        }
    };

    let git_repo = tempfile::tempdir().unwrap();
    fs::write(git_repo.path().join("README.md"), "sparkflow\n").unwrap();
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "ci@sparkflow.dev"][..],
        &["config", "user.name", "Sparkflow CI"][..],
        &["add", "README.md"][..],
        &["commit", "-q", "-m", "init"][..],
    ] {
        assert!(
            Command::new("git")
                .args(args)
                .current_dir(git_repo.path())
                .status()
                .is_ok_and(|s| s.success()),
            "git {args:?} failed"
        );
    }
    let enter_expect_hidden = |seq: &mut u64| {
        for _ in 0..3 {
            send_key(&rt, seq, "Enter");
            if rt.should_hide_after_action() {
                return;
            }
            // Retry only when a loaded CI runner (e.g. Windows python.exe spawn) hits a transient 120ms timeout.
            let is_timeout = rt.snapshot().root.children.iter().any(|n| {
                matches!(&n.component, Component::Notice(no) if no.body.contains("超时") || no.body.contains("timed out"))
            });
            if !is_timeout {
                return;
            }
            thread::sleep(Duration::from_millis(25));
        }
    };
    let gs_query = format!(
        "gs {}",
        git_repo.path().to_string_lossy().replace('\\', "/")
    );
    search_select(&rt, &mut seq, &gs_query, |id, _| {
        id.starts_with("plugin:starter.git-status:") && !id.ends_with(".error")
    });
    enter_expect_hidden(&mut seq);
    assert!(rt.should_hide_after_action() && !last_copy(&rec).trim().is_empty());
    check_audit("starter.git-status", false);

    search_select(&rt, &mut seq, "ts 1700000000", |id, t| {
        id == "plugin:starter.timestamp:starter.timestamp.iso-utc" && t == "2023-11-14T22:13:20Z"
    });
    enter_expect_hidden(&mut seq);
    assert!(rt.should_hide_after_action() && last_copy(&rec) == "2023-11-14T22:13:20Z");
    check_audit("starter.timestamp", false);

    search_select(&rt, &mut seq, "dev url hello world", |id, t| {
        id == "plugin:starter.dev-tools:starter.dev-tools.url.encode" && t == "hello%20world"
    });
    enter_expect_hidden(&mut seq);
    assert!(rt.should_hide_after_action() && last_copy(&rec) == "hello%20world");
    check_audit("starter.dev-tools", false);

    search_select(&rt, &mut seq, "uuid", |id, _| {
        id == "plugin:starter.uuid-generator"
    });
    enter_expect_hidden(&mut seq);
    let uuid = last_copy(&rec);
    assert!(rt.should_hide_after_action() && uuid.len() == 36 && uuid.as_bytes()[14] == b'4');
    check_audit("starter.uuid-generator", false);

    search_select(&rt, &mut seq, "unit 100 km", |id, t| {
        id.starts_with("plugin:starter.wasm-unit-converter:")
            && !id.ends_with(":error")
            && t.contains("mi")
    });
    enter_expect_hidden(&mut seq);
    assert!(rt.should_hide_after_action() && last_copy(&rec).contains("mi"));
    check_audit("starter.wasm-unit-converter", true);

    rt.kernel().audit_log().verify_chain().expect("audit valid");
}

#[test]
fn alfred_v2_fn_modifier_array_args_variables_rerun_and_largetype_e2e() {
    let (data_dir, plugins_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let side_effect = data_dir.path().join("fn_invoke_observed.txt");
    let counter_file = data_dir.path().join("rerun_counter.txt");

    let sh_fn = format!(
        "#!/bin/sh\nif [ -n \"${{SPARKFLOW_GRANT_ID:-}}\" ]; then\n  printf '%s|%s|%s|%s|%s|%s|%s' \"$1\" \"$2\" \"${{SPARKFLOW_MODIFIER:-}}\" \"${{SPARKFLOW_VAR_TIER:-}}\" \"${{SPARKFLOW_VAR_ENV:-}}\" \"${{SPARKFLOW_VAR_ITEM_KEY:-}}\" \"${{SPARKFLOW_VAR_FN_FLAG:-}}\" > \"{}\"\n  printf 'invoked:%s,%s' \"$1\" \"$2\"\nelse\n  printf '{{\"variables\":{{\"tier\":\"root\",\"env\":\"prod\"}},\"items\":[{{\"uid\":\"v2\",\"title\":\"V2 Item\",\"subtitle\":\"Press Fn+Enter\",\"arg\":[\"base-1\",\"base-2\"],\"valid\":true,\"variables\":{{\"env\":\"item\",\"item_key\":\"ok\"}},\"text\":{{\"copy\":\"copy-v2\",\"largetype\":\"Large Banner V2\"}},\"mods\":{{\"fn\":{{\"subtitle\":\"Fn Variant\",\"arg\":[\"fn-alpha\",\"fn-beta\"],\"valid\":true,\"variables\":{{\"env\":\"fn-override\",\"fn_flag\":\"yes\"}}}}}}}}]}}'\nfi\n",
        side_effect.display()
    );
    let py_fn = format!(
        "import os, sys\nif os.environ.get('SPARKFLOW_GRANT_ID'):\n  a1 = sys.argv[1] if len(sys.argv) > 1 else ''\n  a2 = sys.argv[2] if len(sys.argv) > 2 else ''\n  open({:?}, 'w').write(f\"{{a1}}|{{a2}}|{{os.environ.get('SPARKFLOW_MODIFIER','')}}|{{os.environ.get('SPARKFLOW_VAR_TIER','')}}|{{os.environ.get('SPARKFLOW_VAR_ENV','')}}|{{os.environ.get('SPARKFLOW_VAR_ITEM_KEY','')}}|{{os.environ.get('SPARKFLOW_VAR_FN_FLAG','')}}\")\n  sys.stdout.write(f'invoked:{{a1}},{{a2}}')\nelse:\n  sys.stdout.write('{{\"variables\":{{\"tier\":\"root\",\"env\":\"prod\"}},\"items\":[{{\"uid\":\"v2\",\"title\":\"V2 Item\",\"subtitle\":\"Press Fn+Enter\",\"arg\":[\"base-1\",\"base-2\"],\"valid\":true,\"variables\":{{\"env\":\"item\",\"item_key\":\"ok\"}},\"text\":{{\"copy\":\"copy-v2\",\"largetype\":\"Large Banner V2\"}},\"mods\":{{\"fn\":{{\"subtitle\":\"Fn Variant\",\"arg\":[\"fn-alpha\",\"fn-beta\"],\"valid\":true,\"variables\":{{\"env\":\"fn-override\",\"fn_flag\":\"yes\"}}}}}}}}]}}')\n",
        side_effect.to_string_lossy()
    );
    install_script_filter(plugins_dir.path(), "v2.fn", "v2", &sh_fn, &py_fn);

    let sh_poll = format!(
        "#!/bin/sh\nf=\"{}\"\nn=0; [ -f \"$f\" ] && n=$(cat \"$f\"); n=$((n + 1)); printf '%s' \"$n\" > \"$f\"\nif [ \"$n\" -eq 1 ]; then printf '{{\"rerun\":0.1,\"items\":[]}}'; else printf '{{\"rerun\":0.1,\"items\":[{{\"uid\":\"tick\",\"title\":\"Tick %s\",\"arg\":\"tick-%s\",\"valid\":true}}]}}' \"$n\" \"$n\"; fi\n",
        counter_file.display()
    );
    let py_poll = format!(
        "import os, sys\nf = {:?}\nn = int(open(f).read().strip()) if os.path.exists(f) else 0\nn += 1\nopen(f, 'w').write(str(n))\nif n == 1:\n  sys.stdout.write('{{\"rerun\":0.1,\"items\":[]}}')\nelse:\n  sys.stdout.write('{{\"rerun\":0.1,\"items\":[{{\"uid\":\"tick\",\"title\":\"Tick ' + str(n) + '\",\"arg\":\"tick-' + str(n) + '\",\"valid\":true}}]}}')\n",
        counter_file.to_string_lossy()
    );
    install_script_filter(plugins_dir.path(), "v2.poll", "poll", &sh_poll, &py_poll);

    let (rt, rec) = open_rt(
        data_dir.path(),
        PluginRegistry::scan_with_wasm_host(plugins_dir.path(), None),
    );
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
    assert!(
        !rt.should_hide_after_action()
            && find_notice(&rt.snapshot().root, "largetype-overlay").is_none()
    );
    assert_eq!(rt.snapshot().keyboard.search_query, "v2 run");

    send_key(&rt, &mut seq, "fn+enter");
    assert!(rt.should_hide_after_action() && last_copy(&rec) == "fn-alpha fn-beta");
    assert_eq!(
        fs::read_to_string(&side_effect).unwrap().trim(),
        "fn-alpha|fn-beta|fn|root|fn-override|ok|yes"
    );
    let ev = audit_events(&rt, "external_workflow.executed")
        .pop()
        .expect("fn audit");
    assert_eq!(
        ev.pointer("/payload/details/modifier")
            .and_then(Value::as_str),
        Some("fn")
    );
    assert_eq!(
        ev.pointer("/payload/details/args"),
        Some(&serde_json::json!(["fn-alpha", "fn-beta"]))
    );
    assert_eq!(
        ev.pointer("/payload/details/variables/env")
            .and_then(Value::as_str),
        Some("fn-override")
    );
    assert_eq!(
        ev.pointer("/payload/details/variables/tier")
            .and_then(Value::as_str),
        Some("root")
    );

    send_search(&rt, &mut seq, "poll go");
    assert!(wait_until(Duration::from_secs(3), || result_rows(
        &rt.snapshot()
    )
    .iter()
    .any(
        |(id, t)| id == "plugin:v2.poll:tick" && t.starts_with("Tick ")
    )));
    send_search(&rt, &mut seq, "sqrt(9)");
    thread::sleep(Duration::from_millis(260));
    let c1: u64 = fs::read_to_string(&counter_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    thread::sleep(Duration::from_millis(220));
    let c2: u64 = fs::read_to_string(&counter_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(c1, c2, "rerun timer must stay cancelled");
    assert!(
        result_rows(&rt.snapshot())
            .iter()
            .all(|(id, _)| !id.starts_with("plugin:v2.poll:"))
    );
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

    let (rt, rec) = open_rt(
        data_dir.path(),
        PluginRegistry::scan_with_wasm_host(plugins_dir.path(), None),
    );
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
        "malicious QuickLook must execute ZERO calls: {:?}",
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
    // Non-cooperative script: unconditionally writes marker (ignores SPARKFLOW_GRANT_ID)
    // to prove P0-1 never spawns irreversible workflows on query or on Deny!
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

    let (rt, rec) = open_rt(
        data_dir.path(),
        PluginRegistry::scan_with_wasm_host(plugins_dir.path(), None),
    );
    let mut seq = 0u64;
    search_select(&rt, &mut seq, "purge", |id, _| id == "plugin:acme.purge");
    assert!(
        !marker.exists(),
        "P0-1: typing query must NEVER spawn non-cooperative irreversible script"
    );
    send_key(&rt, &mut seq, "Enter");
    assert_eq!(rt.snapshot().keyboard.mode, KeyboardMode::PermissionConfirm);
    assert!(!rt.should_hide_after_action() && !marker.exists() && rec.recorded().is_empty());

    rt.dispatch_decision(3);
    assert_eq!(rt.snapshot().keyboard.mode, KeyboardMode::List);
    assert!(
        !marker.exists()
            && rec.recorded().is_empty()
            && !audit_events(&rt, "capability.rejected").is_empty()
    );

    seq = rt.snapshot().sequence;
    search_select(&rt, &mut seq, "purge", |id, _| id == "plugin:acme.purge");
    send_key(&rt, &mut seq, "Enter");
    assert_eq!(rt.snapshot().keyboard.mode, KeyboardMode::PermissionConfirm);
    rt.dispatch_decision(0);
    assert!(rt.should_hide_after_action() && rt.snapshot().keyboard.mode == KeyboardMode::List);
    assert!(marker.exists() && last_copy(&rec) == "purged-cache");
    let ev = audit_events(&rt, "external_workflow.executed")
        .pop()
        .expect("audited");
    assert_eq!(
        ev.pointer("/payload/signer").and_then(Value::as_str),
        Some("acme.ops")
    );
    assert_eq!(
        ev.pointer("/payload/policy_version")
            .and_then(Value::as_str),
        Some("v1")
    );
    assert!(
        !ev.pointer("/payload/workflow_hash")
            .and_then(Value::as_str)
            .unwrap_or("")
            .is_empty()
    );
    assert!(
        !ev.pointer("/payload/dependency_lock_hash")
            .and_then(Value::as_str)
            .unwrap_or("")
            .is_empty()
    );
    rt.kernel().audit_log().verify_chain().expect("audit valid");
}

#[test]
fn cli_theme_and_clipboard_hotkey_parse_and_reject_invalid_with_exit_two() {
    let dark =
        CliOptions::parse(["--theme", "dark", "--clipboard-hotkey", "ctrl+shift+v"]).unwrap();
    assert!(dark.theme == ThemePreference::Dark && dark.clipboard_hotkey == "ctrl+shift+v");
    let light = CliOptions::parse(["--theme=light", "--clipboard-hotkey=alt+shift+v"]).unwrap();
    assert!(light.theme == ThemePreference::Light && light.clipboard_hotkey == "alt+shift+v");
    let def = CliOptions::parse(Vec::<String>::new()).unwrap();
    assert!(def.theme == ThemePreference::Auto && def.clipboard_hotkey == DEFAULT_CLIPBOARD_HOTKEY);
    for bad in [
        &["--theme"][..],
        &["--theme", "invalid"],
        &["--theme=sepia"],
        &["--clipboard-hotkey"],
        &["--clipboard-hotkey", "   "],
        &["--clipboard-hotkey=cmd+"],
        &["--clipboard-hotkey", "v"],
    ] {
        assert_bad_cli(bad);
    }
}
