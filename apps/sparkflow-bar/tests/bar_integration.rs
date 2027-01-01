//! End-to-end integration tests for `sparkflow-bar` CLI flags, hot-path + warm-path
//! `KernelRuntime` plugin merging, stale sequence dropping, and controlled execution.

use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use sparkflow_bar::plugins::{PluginRegistry, WarmPluginBridge};
use sparkflow_bar::{
    BarRuntime, CliOptions, DEFAULT_CLIPBOARD_HOTKEY, KernelRuntime, ThemePreference,
};
use sparkflow_core_kernel::{
    ActionExecutor, ActionKind, ClipboardCapture, ClipboardOutcome, KernelConfig, RecordingExecutor,
};
use sparkflow_ui_protocol::{
    Chip, Component, SemanticNode, UiIntent, UiIntentKind, UiLimits, UiStateSnapshot,
    validate_snapshot,
};

fn bar_bin() -> &'static str {
    env!("CARGO_BIN_EXE_sparkflow-bar")
}

fn write_file(dir: &Path, name: &str, contents: impl AsRef<[u8]>) {
    fs::create_dir_all(dir).expect("create plugin fixture dir");
    fs::write(dir.join(name), contents).expect("write plugin fixture");
}

fn install_script_filter_plugin(root: &Path, id: &str, keyword: &str, sh: &str, cmd: &str) {
    let dir = root.join(id);
    let (interpreter, script_file, body) = if cfg!(windows) {
        ("cmd", "filter.cmd", cmd)
    } else {
        ("/bin/sh", "filter.sh", sh)
    };
    write_file(&dir, script_file, body);
    let manifest = format!(
        r#"{{"id":"{id}","name":"Alpha Filter","keyword":"{keyword}","description":"Alfred filter test","script":"{script_file}","interpreter":"{interpreter}","timeout_ms":300}}"#
    );
    write_file(&dir, "alfred-script.json", manifest);
}

fn install_workflow_plugin(root: &Path) {
    let dir = root.join("deploy-staging");
    let toml = "id = \"deploy.staging\"\n\
                name = \"Deploy Staging\"\n\
                keyword = \"dep\"\n\
                description = \"Controlled staging workflow\"\n\
                command = \"sparkflow run staging\"\n";
    write_file(&dir, "workflow.toml", toml);
}

fn result_rows(snapshot: &UiStateSnapshot) -> Vec<(String, String)> {
    let Some(results) = snapshot
        .root
        .children
        .iter()
        .find(|node| node.id == "results")
    else {
        return Vec::new();
    };
    results
        .children
        .iter()
        .filter_map(|child| match &child.component {
            Component::ListItem(item) => Some((child.id.clone(), item.title.clone())),
            _ => None,
        })
        .collect()
}

fn wait_until(timeout: Duration, mut predicate: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if predicate() {
            return true;
        }
        thread::sleep(Duration::from_millis(5));
    }
    predicate()
}

#[test]
fn cli_help_and_version_exit_zero_without_blocking() {
    for flag in ["--help", "-h"] {
        let started = Instant::now();
        let output = Command::new(bar_bin())
            .arg(flag)
            .output()
            .expect("run sparkflow-bar --help");
        assert_eq!(output.status.code(), Some(0), "flag {flag} should exit 0");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "flag {flag} must exit promptly without launching AppKit"
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("Usage: sparkflow-bar"));
        assert!(stdout.contains("--resident"));
        assert!(stdout.contains("--hotkey"));
        assert!(stdout.contains("--clipboard-hotkey"));
        assert!(stdout.contains("--theme"));
        assert!(stdout.contains("--plugins-dir"));
        assert!(stdout.contains("--data-dir"));
    }

    for flag in ["--version", "-V"] {
        let output = Command::new(bar_bin())
            .arg(flag)
            .output()
            .expect("run sparkflow-bar --version");
        assert_eq!(output.status.code(), Some(0), "flag {flag} should exit 0");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("sparkflow-bar"));
    }
}

#[test]
fn cli_invalid_arguments_exit_two_with_usage() {
    for args in [
        vec!["--definitely-unknown-option"],
        vec!["--hotkey"],
        vec!["--plugins-dir"],
        vec!["--data-dir"],
        vec!["--screenshot"],
        vec!["--mode", "invalid"],
    ] {
        let output = Command::new(bar_bin())
            .args(&args)
            .output()
            .expect("run sparkflow-bar with invalid args");
        assert_eq!(
            output.status.code(),
            Some(2),
            "invalid args {args:?} must exit 2"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("sparkflow-bar:"));
        assert!(stderr.contains("Usage: sparkflow-bar"));
    }
}

#[test]
fn kernel_runtime_merges_warm_alfred_plugin_drops_stale_and_executes_with_hide() {
    let data_dir = tempfile::tempdir().expect("data dir");
    let plugins_dir = tempfile::tempdir().expect("plugins dir");

    let sh = "#!/bin/sh\n\
              if [ \"$1\" = \"slow\" ]; then\n\
                i=0; while [ $i -lt 4000 ]; do i=$((i + 1)); done\n\
              fi\n\
              printf '{\"items\":[{\"uid\":\"u1\",\"title\":\"Alpha %s\",\"subtitle\":\"Alfred match\",\"arg\":\"https://example.test/%s\",\"valid\":true}]}' \"$1\" \"$1\"\n";
    let cmd = "@echo off\r\n\
               echo {\"items\":[{\"uid\":\"u1\",\"title\":\"Alpha %~1\",\"subtitle\":\"Alfred match\",\"arg\":\"https://example.test/%~1\",\"valid\":true}]}\r\n";
    install_script_filter_plugin(plugins_dir.path(), "alpha.filter", "af", sh, cmd);
    install_workflow_plugin(plugins_dir.path());

    let recorder = Arc::new(RecordingExecutor::new());
    let registry = PluginRegistry::scan(plugins_dir.path());
    assert_eq!(
        registry.len(),
        2,
        "unexpected plugin scan warnings: {:?}",
        registry.warnings()
    );
    let bridge = Arc::new(WarmPluginBridge::with_options(registry, 4, None));
    let runtime = KernelRuntime::open_with_executor_and_bridge(
        KernelConfig::new(data_dir.path()),
        Arc::clone(&recorder) as Arc<dyn sparkflow_core_kernel::ActionExecutor>,
        bridge,
    )
    .expect("open kernel runtime with plugins");

    // 1. Hot-path dispatch returns immediately and publishes local results asynchronously via RCU.
    let refreshes = Arc::new(AtomicUsize::new(0));
    let refresh_counter = Arc::clone(&refreshes);
    runtime.dispatch_with_refresh(
        UiIntent::new(
            1,
            UiIntentKind::SearchChanged {
                query: "af hello".into(),
            },
        ),
        Arc::new(move || {
            refresh_counter.fetch_add(1, Ordering::AcqRel);
        }),
    );
    assert!(
        wait_until(Duration::from_secs(2), || {
            runtime.snapshot().sequence >= 1 && refreshes.load(Ordering::Acquire) >= 1
        }),
        "async kernel worker should publish sequence 1 and notify refresh"
    );
    let immediate = runtime.snapshot();
    assert_eq!(immediate.sequence, 1);
    assert!(refreshes.load(Ordering::Acquire) >= 1);
    let local_rows = result_rows(&immediate);
    assert!(
        !local_rows.is_empty(),
        "hot-path local results should be visible"
    );

    // 2. Async warm-path plugin results merge after local items and trigger repaint.
    assert!(
        wait_until(Duration::from_secs(2), || {
            result_rows(&runtime.snapshot())
                .iter()
                .any(|(id, _)| id == "plugin:alpha.filter:u1")
        }),
        "warm plugin result did not merge into snapshot"
    );
    let merged = runtime.snapshot();
    validate_snapshot(&merged, &UiLimits::default()).expect("merged snapshot validates");
    let merged_rows = result_rows(&merged);
    let local_count = merged_rows
        .iter()
        .filter(|(id, _)| !id.starts_with("plugin:"))
        .count();
    assert!(
        local_count >= 1,
        "local results must remain present alongside merged plugin items"
    );
    assert!(
        merged_rows[..local_count]
            .iter()
            .all(|(id, _)| !id.starts_with("plugin:")),
        "local results must remain prioritized before appended plugin items"
    );
    let plugin_index = merged_rows
        .iter()
        .position(|(id, title)| id == "plugin:alpha.filter:u1" && title == "Alpha hello")
        .expect("plugin row present");
    assert!(plugin_index >= local_count);
    assert!(refreshes.load(Ordering::Acquire) >= 1);

    // 3. Select the merged plugin row and press Enter -> parameterized CopyText + should_hide_after_action == true.
    runtime.dispatch(UiIntent::new(
        2,
        UiIntentKind::Select {
            index: plugin_index,
        },
    ));
    let selected_snap = runtime.snapshot();
    assert_eq!(selected_snap.keyboard.selected_index, plugin_index);

    let executed = Arc::new(AtomicBool::new(false));
    let exec_marker = Arc::clone(&executed);
    runtime.dispatch_with_refresh(
        UiIntent::new(
            3,
            UiIntentKind::KeyPress {
                key: "enter".into(),
            },
        ),
        Arc::new(move || exec_marker.store(true, Ordering::Release)),
    );
    assert!(
        wait_until(Duration::from_secs(2), || executed.load(Ordering::Acquire)),
        "plugin execution should complete"
    );
    assert!(
        runtime.should_hide_after_action(),
        "executing an Alfred Script Filter item should request hiding the panel"
    );
    let recorded = recorder.recorded();
    assert_eq!(recorded.len(), 1);
    assert!(matches!(
        &recorded[0].request.kind,
        ActionKind::CopyText { text, .. } if text == "https://example.test/hello"
    ));

    // 4. Stale sequence dropping: dispatch slow (seq 10), immediately supersede with fresh (seq 11),
    //    and send an out-of-order stale intent (seq 9).
    runtime.dispatch(UiIntent::new(
        10,
        UiIntentKind::SearchChanged {
            query: "af slow".into(),
        },
    ));
    runtime.dispatch(UiIntent::new(
        11,
        UiIntentKind::SearchChanged {
            query: "af fresh".into(),
        },
    ));
    runtime.dispatch(UiIntent::new(
        9,
        UiIntentKind::SearchChanged {
            query: "af stale".into(),
        },
    ));

    assert!(
        wait_until(Duration::from_secs(2), || {
            result_rows(&runtime.snapshot())
                .iter()
                .any(|(_, title)| title == "Alpha fresh")
        }),
        "fresh warm plugin result should arrive"
    );
    // Allow any slower work to settle and verify stale results never overwrite fresh state.
    thread::sleep(Duration::from_millis(120));
    let after_stale = runtime.snapshot();
    assert_eq!(after_stale.sequence, 11);
    assert_eq!(after_stale.keyboard.search_query, "af fresh");
    let rows_after_stale = result_rows(&after_stale);
    assert!(
        rows_after_stale
            .iter()
            .any(|(_, title)| title == "Alpha fresh")
    );
    assert!(
        rows_after_stale
            .iter()
            .all(|(_, title)| title != "Alpha slow" && title != "Alpha stale"),
        "stale plugin results must be dropped: {rows_after_stale:?}"
    );

    // 5. Declarative workflow.toml plugin executes through controlled Workflow path and hides panel.
    runtime.dispatch(UiIntent::new(
        12,
        UiIntentKind::SearchChanged {
            query: "dep".into(),
        },
    ));
    assert!(
        wait_until(Duration::from_secs(2), || {
            result_rows(&runtime.snapshot())
                .iter()
                .any(|(id, _)| id == "plugin:deploy.staging")
        }),
        "workflow plugin item should merge into snapshot"
    );
    let wf_index = result_rows(&runtime.snapshot())
        .iter()
        .position(|(id, _)| id == "plugin:deploy.staging")
        .expect("workflow plugin index");
    runtime.dispatch(UiIntent::new(13, UiIntentKind::Select { index: wf_index }));
    let wf_done = Arc::new(AtomicBool::new(false));
    let wf_marker = Arc::clone(&wf_done);
    runtime.dispatch_with_refresh(
        UiIntent::new(
            14,
            UiIntentKind::KeyPress {
                key: "enter".into(),
            },
        ),
        Arc::new(move || wf_marker.store(true, Ordering::Release)),
    );
    assert!(wait_until(Duration::from_secs(2), || wf_done.load(Ordering::Acquire)));
    assert!(runtime.should_hide_after_action());
    let recorded = recorder.recorded();
    assert_eq!(recorded.len(), 2);
    assert!(matches!(
        &recorded[1].request.kind,
        ActionKind::Workflow { workflow_id } if workflow_id == "plugin:deploy.staging"
    ));

    // Verify audit chain integrity after real executions.
    runtime
        .kernel()
        .audit_log()
        .verify_chain()
        .expect("audit hash chain remains valid");
}

#[test]
fn kernel_runtime_open_with_plugins_dir_scans_custom_directory() {
    let data_dir = tempfile::tempdir().expect("data dir");
    let plugins_dir = tempfile::tempdir().expect("plugins dir");
    install_workflow_plugin(plugins_dir.path());

    let runtime = KernelRuntime::open_with_plugins_dir(
        KernelConfig::new(data_dir.path()),
        plugins_dir.path(),
    )
    .expect("open kernel with custom plugins dir");
    assert_eq!(runtime.plugin_bridge().registry().len(), 1);
    assert_eq!(
        runtime.plugin_bridge().registry().plugins()[0].id,
        "deploy.staging"
    );
}

fn collect_chips(node: &SemanticNode, out: &mut Vec<Chip>) {
    if let Component::Chip(chip) = &node.component {
        out.push(chip.clone());
    }
    for child in &node.children {
        collect_chips(child, out);
    }
}

fn find_detail_card_summary(node: &SemanticNode) -> Option<&str> {
    if node.id == "detail-card"
        && let Component::ActionCard(card) = &node.component
    {
        return Some(card.summary.as_str());
    }
    node.children.iter().find_map(find_detail_card_summary)
}

fn find_detail_code(node: &SemanticNode) -> Option<&str> {
    if node.id == "detail-code"
        && let Component::CodeBlock(block) = &node.component
    {
        return Some(block.code.as_str());
    }
    node.children.iter().find_map(find_detail_code)
}

fn has_media_preview(node: &SemanticNode) -> bool {
    matches!(&node.component, Component::MediaPreview(_))
        || node.children.iter().any(has_media_preview)
}

fn dispatch_and_wait(runtime: &KernelRuntime, intent: UiIntent) {
    let done = Arc::new(AtomicBool::new(false));
    let marker = Arc::clone(&done);
    runtime.dispatch_with_refresh(
        intent,
        Arc::new(move || marker.store(true, Ordering::Release)),
    );
    assert!(
        wait_until(Duration::from_secs(2), || done.load(Ordering::Acquire)),
        "async runtime dispatch should complete within 2s"
    );
}

#[test]
fn real_examples_plugins_smart_dev_tools_and_timestamp_converter_e2e() {
    let examples_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/plugins");
    let registry = PluginRegistry::scan_with_wasm_host(&examples_dir, None);
    assert!(
        registry
            .plugins()
            .iter()
            .any(|p| p.id == "starter.dev-tools" && p.keyword == "dev"),
        "expected starter.dev-tools in examples/plugins (warnings: {:?})",
        registry.warnings()
    );
    assert!(
        registry
            .plugins()
            .iter()
            .any(|p| p.id == "starter.timestamp" && p.keyword == "ts"),
        "expected starter.timestamp in examples/plugins (warnings: {:?})",
        registry.warnings()
    );

    let data_dir = tempfile::tempdir().expect("isolated data dir");
    let recorder = Arc::new(RecordingExecutor::new());
    let bridge = Arc::new(WarmPluginBridge::with_options(registry, 4, None));
    let runtime = KernelRuntime::open_with_executor_and_bridge(
        KernelConfig::new(data_dir.path()),
        Arc::clone(&recorder) as Arc<dyn ActionExecutor>,
        bridge,
    )
    .expect("open kernel runtime with real examples/plugins");

    // Warm up the exact sanitized-PATH python3 binary (avoiding cold Apple xcrun
    // shim stalls on CI runners) before exercising the 120ms warm-path timeout.
    let warmup_path = if cfg!(target_os = "macos") {
        "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
    } else {
        "/usr/bin:/bin:/usr/local/bin"
    };
    let mut warmup_cmd = Command::new("python3");
    warmup_cmd
        .arg(examples_dir.join("smart-dev-tools/run.py"))
        .arg("url warmup");
    if !cfg!(windows) {
        warmup_cmd.env_clear().env("PATH", warmup_path);
    }
    let python_available = warmup_cmd.output().is_ok_and(|out| out.status.success());
    if cfg!(windows) && !python_available {
        return;
    }
    assert!(python_available, "python3 must be available on Unix CI");
    // Also warm up timestamp-converter stdlib imports (datetime/math) so cold CI disk doesn't trip 120ms cap.
    let mut ts_warmup = Command::new("python3");
    ts_warmup
        .arg(examples_dir.join("timestamp-converter/run.py"))
        .arg("1700000000");
    if !cfg!(windows) {
        ts_warmup.env_clear().env("PATH", warmup_path);
    }
    let _ = ts_warmup.output();

    // On Windows sanitized_env only includes System32, so verify python3 runs via bridge before
    // asserting child output; on Unix this must always succeed.
    if cfg!(windows)
        && runtime
            .plugin_bridge()
            .query_sync_bounded("ts 1700000000", 1, Duration::from_millis(250))
            .is_empty()
    {
        return;
    }

    // 1. smart-dev-tools empty-arg menu (`dev`): verifies valid=false autocomplete + mods.cmd override.
    runtime.dispatch(UiIntent::new(
        8,
        UiIntentKind::SearchChanged {
            query: "dev".into(),
        },
    ));
    assert!(
        wait_until(Duration::from_secs(2), || {
            result_rows(&runtime.snapshot())
                .iter()
                .any(|(id, _)| id == "plugin:starter.dev-tools:starter.dev-tools.menu.b64")
        }),
        "smart-dev-tools menu should merge: {:?}",
        result_rows(&runtime.snapshot())
    );
    let menu_b64_idx = result_rows(&runtime.snapshot())
        .iter()
        .position(|(id, _)| id == "plugin:starter.dev-tools:starter.dev-tools.menu.b64")
        .expect("b64 menu row index");
    runtime.dispatch(UiIntent::new(
        9,
        UiIntentKind::Select {
            index: menu_b64_idx,
        },
    ));
    dispatch_and_wait(
        &runtime,
        UiIntent::new(
            10,
            UiIntentKind::KeyPress {
                key: "cmd+enter".into(),
            },
        ),
    );
    assert!(runtime.should_hide_after_action());
    assert!(matches!(
        &recorder.recorded().last().expect("menu cmd+enter").request.kind,
        ActionKind::CopyText { text, .. } if text == "dev b64 hello sparkflow"
    ));

    // 2. smart-dev-tools: `dev url hello world` -> rich PluginItemMeta detail + shift+cmd+c + cmd+p + cmd+enter + tab autocomplete.
    runtime.dispatch(UiIntent::new(
        11,
        UiIntentKind::SearchChanged {
            query: "dev url hello world".into(),
        },
    ));
    assert!(
        wait_until(Duration::from_secs(2), || {
            result_rows(&runtime.snapshot()).iter().any(|(id, title)| {
                id == "plugin:starter.dev-tools:starter.dev-tools.url.encode"
                    && title == "hello%20world"
            })
        }),
        "smart-dev-tools url encode item should merge: {:?}",
        result_rows(&runtime.snapshot())
    );
    let url_idx = result_rows(&runtime.snapshot())
        .iter()
        .position(|(id, _)| id == "plugin:starter.dev-tools:starter.dev-tools.url.encode")
        .expect("url encode row index");
    runtime.dispatch(UiIntent::new(12, UiIntentKind::Select { index: url_idx }));
    let selected = runtime.snapshot();
    validate_snapshot(&selected, &UiLimits::default()).expect("plugin meta snapshot validates");
    let summary = find_detail_card_summary(&selected.root).expect("detail-card rendered");
    assert!(
        summary.contains("⌘↩") && summary.contains("⌘P 预览"),
        "expected Alfred v2 modifier & QuickLook hints in detail-card summary: {summary}"
    );
    let code = find_detail_code(&selected.root).expect("detail-code rendered");
    assert!(
        code.contains("hello%20world"),
        "expected copy/arg preview in detail-code: {code}"
    );

    // 2a. shift+cmd+c copies text.copy without closing the window.
    dispatch_and_wait(
        &runtime,
        UiIntent::new(
            13,
            UiIntentKind::KeyPress {
                key: "shift+cmd+c".into(),
            },
        ),
    );
    assert!(
        !runtime.should_hide_after_action(),
        "shift+cmd+c on plugin item must keep panel open"
    );
    assert!(matches!(
        &recorder.recorded().last().expect("copy recorded").request.kind,
        ActionKind::CopyText { text, .. } if text == "hello%20world"
    ));

    // 2b. cmd+p opens validated quicklookurl without closing the window.
    dispatch_and_wait(
        &runtime,
        UiIntent::new(
            14,
            UiIntentKind::KeyPress {
                key: "cmd+p".into(),
            },
        ),
    );
    assert!(
        !runtime.should_hide_after_action(),
        "cmd+p QuickLook on plugin item must keep panel open"
    );
    assert!(matches!(
        &recorder.recorded().last().expect("quicklook recorded").request.kind,
        ActionKind::OpenUrl { url } if url == "https://datatracker.ietf.org/doc/html/rfc3986"
    ));

    // 2c. cmd+enter executes mods.cmd (form-encoded `hello+world`) and hides panel.
    dispatch_and_wait(
        &runtime,
        UiIntent::new(
            15,
            UiIntentKind::KeyPress {
                key: "cmd+enter".into(),
            },
        ),
    );
    assert!(
        runtime.should_hide_after_action(),
        "cmd+enter modifier execution should hide panel"
    );
    assert!(matches!(
        &recorder.recorded().last().expect("mod cmd recorded").request.kind,
        ActionKind::CopyText { text, .. } if text == "hello+world"
    ));

    // 2d. tab autocompletes search box to `dev url hello%20world` and re-triggers warm plugin decode.
    runtime.dispatch(UiIntent::new(
        16,
        UiIntentKind::SearchChanged {
            query: "dev url hello world".into(),
        },
    ));
    assert!(wait_until(Duration::from_secs(2), || {
        result_rows(&runtime.snapshot())
            .iter()
            .any(|(id, _)| id == "plugin:starter.dev-tools:starter.dev-tools.url.encode")
    }));
    let url_idx = result_rows(&runtime.snapshot())
        .iter()
        .position(|(id, _)| id == "plugin:starter.dev-tools:starter.dev-tools.url.encode")
        .expect("url row");
    runtime.dispatch(UiIntent::new(17, UiIntentKind::Select { index: url_idx }));
    runtime.dispatch(UiIntent::new(
        18,
        UiIntentKind::KeyPress { key: "tab".into() },
    ));
    assert_eq!(
        runtime.snapshot().keyboard.search_query,
        "dev url hello%20world"
    );
    assert!(!runtime.should_hide_after_action());
    assert!(
        wait_until(Duration::from_secs(2), || {
            result_rows(&runtime.snapshot()).iter().any(|(id, title)| {
                id == "plugin:starter.dev-tools:starter.dev-tools.url.decode"
                    && title == "hello world"
            })
        }),
        "tab autocomplete should re-query smart-dev-tools and decode back to hello world: {:?}",
        result_rows(&runtime.snapshot())
    );

    // 2e. dev b64 hello exercises scalar bool/int Alfred v2 variables end-to-end.
    runtime.dispatch(UiIntent::new(
        19,
        UiIntentKind::SearchChanged {
            query: "dev b64 hello".into(),
        },
    ));
    assert!(
        wait_until(Duration::from_secs(2), || {
            result_rows(&runtime.snapshot())
                .iter()
                .any(|(_, title)| title == "aGVsbG8=")
        }),
        "dev b64 hello with bool/int variables should parse and merge: {:?}",
        result_rows(&runtime.snapshot())
    );

    // 3. timestamp-converter: `ts 1700000000` -> renders conversions + cmd+enter copies ISO-8601 UTC.
    runtime.dispatch(UiIntent::new(
        20,
        UiIntentKind::SearchChanged {
            query: "ts 1700000000".into(),
        },
    ));
    assert!(
        wait_until(Duration::from_secs(2), || {
            let rows = result_rows(&runtime.snapshot());
            rows.iter().any(|(id, t)| {
                id == "plugin:starter.timestamp:starter.timestamp.seconds" && t == "1700000000"
            }) && rows.iter().any(|(_, t)| t == "2023-11-14T22:13:20Z")
        }),
        "timestamp-converter results should merge: {:?}",
        result_rows(&runtime.snapshot())
    );
    let ts_idx = result_rows(&runtime.snapshot())
        .iter()
        .position(|(id, _)| id == "plugin:starter.timestamp:starter.timestamp.seconds")
        .expect("ts seconds row");
    runtime.dispatch(UiIntent::new(21, UiIntentKind::Select { index: ts_idx }));
    dispatch_and_wait(
        &runtime,
        UiIntent::new(
            22,
            UiIntentKind::KeyPress {
                key: "cmd+enter".into(),
            },
        ),
    );
    assert!(runtime.should_hide_after_action());
    assert!(matches!(
        &recorder.recorded().last().expect("ts cmd+enter").request.kind,
        ActionKind::CopyText { text, .. } if text == "2023-11-14T22:13:20Z"
    ));

    runtime
        .kernel()
        .audit_log()
        .verify_chain()
        .expect("audit hash chain valid after real plugin operations");
}

#[test]
fn alfred_v2_modifier_quicklook_copy_and_tab_shortcuts_work_cross_platform() {
    let data_dir = tempfile::tempdir().expect("data dir");
    let plugins_dir = tempfile::tempdir().expect("plugins dir");
    let plugin_dir = plugins_dir.path().join("rich.filter");
    write_file(&plugin_dir, "preview.txt", "quicklook preview body");

    let sh = "#!/bin/sh\n\
              if [ \"$1\" = \"expanded\" ]; then\n\
                printf '{\"items\":[{\"uid\":\"done\",\"title\":\"Expanded Done\",\"arg\":\"done-arg\",\"valid\":true}]}'\n\
              else\n\
                printf '{\"items\":[{\"uid\":\"r1\",\"title\":\"Rich Item\",\"subtitle\":\"Primary\",\"arg\":\"primary-arg\",\"valid\":true,\"autocomplete\":\"expanded\",\"text\":{\"copy\":\"copy-override\"},\"quicklookurl\":\"preview.txt\",\"mods\":{\"cmd\":{\"subtitle\":\"Cmd Variant\",\"arg\":\"cmd-arg\",\"valid\":true},\"alt\":{\"subtitle\":\"Alt Variant\",\"arg\":\"alt-arg\",\"valid\":true},\"ctrl\":{\"subtitle\":\"Ctrl Variant\",\"arg\":\"ctrl-arg\",\"valid\":true}}}]}'\n\
              fi\n";
    let cmd = "@echo off\r\n\
               if \"%~1\"==\"expanded\" (\r\n\
                 echo {\"items\":[{\"uid\":\"done\",\"title\":\"Expanded Done\",\"arg\":\"done-arg\",\"valid\":true}]}\r\n\
               ) else (\r\n\
                 echo {\"items\":[{\"uid\":\"r1\",\"title\":\"Rich Item\",\"subtitle\":\"Primary\",\"arg\":\"primary-arg\",\"valid\":true,\"autocomplete\":\"expanded\",\"text\":{\"copy\":\"copy-override\"},\"quicklookurl\":\"preview.txt\",\"mods\":{\"cmd\":{\"subtitle\":\"Cmd Variant\",\"arg\":\"cmd-arg\",\"valid\":true},\"alt\":{\"subtitle\":\"Alt Variant\",\"arg\":\"alt-arg\",\"valid\":true},\"ctrl\":{\"subtitle\":\"Ctrl Variant\",\"arg\":\"ctrl-arg\",\"valid\":true}}}]}\r\n\
               )\r\n";
    install_script_filter_plugin(plugins_dir.path(), "rich.filter", "rf", sh, cmd);

    let recorder = Arc::new(RecordingExecutor::new());
    let bridge = Arc::new(WarmPluginBridge::with_options(
        PluginRegistry::scan_with_wasm_host(plugins_dir.path(), None),
        4,
        None,
    ));
    let runtime = KernelRuntime::open_with_executor_and_bridge(
        KernelConfig::new(data_dir.path()),
        Arc::clone(&recorder) as Arc<dyn ActionExecutor>,
        bridge,
    )
    .expect("open runtime");

    let select_rich = |seq_search: u64, seq_select: u64| {
        runtime.dispatch(UiIntent::new(
            seq_search,
            UiIntentKind::SearchChanged {
                query: "rf init".into(),
            },
        ));
        assert!(wait_until(Duration::from_secs(2), || {
            result_rows(&runtime.snapshot())
                .iter()
                .any(|(id, _)| id == "plugin:rich.filter:r1")
        }));
        let idx = result_rows(&runtime.snapshot())
            .iter()
            .position(|(id, _)| id == "plugin:rich.filter:r1")
            .expect("rich item row");
        runtime.dispatch(UiIntent::new(
            seq_select,
            UiIntentKind::Select { index: idx },
        ));
    };

    select_rich(1, 2);
    // ctrl+shift+c copies text.copy ("copy-override") and keeps window open.
    dispatch_and_wait(
        &runtime,
        UiIntent::new(
            3,
            UiIntentKind::KeyPress {
                key: "ctrl+shift+c".into(),
            },
        ),
    );
    assert!(!runtime.should_hide_after_action());
    assert!(matches!(
        &recorder.recorded().last().expect("copy").request.kind,
        ActionKind::CopyText { text, .. } if text == "copy-override"
    ));

    // cmd+y invokes parameterized local QuickLook without closing window.
    dispatch_and_wait(
        &runtime,
        UiIntent::new(
            4,
            UiIntentKind::KeyPress {
                key: "cmd+y".into(),
            },
        ),
    );
    assert!(!runtime.should_hide_after_action());
    assert!(matches!(
        &recorder.recorded().last().expect("quicklook").request.kind,
        ActionKind::QuickLook { path } if path.ends_with("preview.txt")
    ));

    // alt+enter and ctrl+enter execute respective Alfred v2 mods.
    dispatch_and_wait(
        &runtime,
        UiIntent::new(
            5,
            UiIntentKind::KeyPress {
                key: "alt+enter".into(),
            },
        ),
    );
    assert!(runtime.should_hide_after_action());
    assert!(matches!(
        &recorder.recorded().last().expect("alt").request.kind,
        ActionKind::CopyText { text, .. } if text == "alt-arg"
    ));

    select_rich(6, 7);
    dispatch_and_wait(
        &runtime,
        UiIntent::new(
            8,
            UiIntentKind::KeyPress {
                key: "ctrl+enter".into(),
            },
        ),
    );
    assert!(runtime.should_hide_after_action());
    assert!(matches!(
        &recorder.recorded().last().expect("ctrl").request.kind,
        ActionKind::CopyText { text, .. } if text == "ctrl-arg"
    ));

    // Tab autocomplete updates query to `rf expanded` and loads `Expanded Done`.
    select_rich(9, 10);
    runtime.dispatch(UiIntent::new(
        11,
        UiIntentKind::KeyPress { key: "tab".into() },
    ));
    assert_eq!(runtime.snapshot().keyboard.search_query, "rf expanded");
    assert!(wait_until(Duration::from_secs(2), || {
        result_rows(&runtime.snapshot())
            .iter()
            .any(|(id, title)| id == "plugin:rich.filter:done" && title == "Expanded Done")
    }));
}

#[test]
fn smart_clipboard_e2e_capture_filter_chips_copy_keep_open_and_delete_next() {
    let data_dir = tempfile::tempdir().expect("isolated smart clipboard dir");
    let media_path = data_dir.path().join("diagram.png");
    fs::write(&media_path, b"\x89PNG\r\n\x1a\nplaceholder").expect("write temp png");

    let recorder = Arc::new(RecordingExecutor::new());
    let bridge = Arc::new(WarmPluginBridge::with_options(
        PluginRegistry::default(),
        1,
        None,
    ));
    let runtime = KernelRuntime::open_with_executor_and_bridge(
        KernelConfig::new(data_dir.path()),
        Arc::clone(&recorder) as Arc<dyn ActionExecutor>,
        bridge,
    )
    .expect("open kernel runtime");

    let base_time = SystemTime::now();
    // 1. Ingest normal text (older) + image (newer) + password manager secret (must drop).
    let text_out = runtime
        .ingest_clipboard_capture_at(
            ClipboardCapture {
                source_app: "Notes".into(),
                source_bundle_id: Some("com.apple.Notes".into()),
                text: Some("Sparkflow M6B checklist".into()),
                media_path: None,
                is_concealed: false,
                is_transient: false,
            },
            base_time - Duration::from_secs(60),
        )
        .expect("ingest text");
    assert!(matches!(text_out, ClipboardOutcome::Stored(_)));

    let img_out = runtime
        .ingest_clipboard_capture_at(
            ClipboardCapture {
                source_app: "Preview".into(),
                source_bundle_id: Some("com.apple.Preview".into()),
                text: None,
                media_path: Some(media_path.clone()),
                is_concealed: false,
                is_transient: false,
            },
            base_time,
        )
        .expect("ingest image");
    assert!(matches!(img_out, ClipboardOutcome::Stored(_)));

    let dropped = runtime
        .ingest_clipboard_capture_at(
            ClipboardCapture {
                source_app: "1Password".into(),
                source_bundle_id: Some("com.1password.1password".into()),
                text: Some("top-secret-password-never-store".into()),
                media_path: None,
                is_concealed: false,
                is_transient: false,
            },
            base_time + Duration::from_secs(1),
        )
        .expect("ingest 1password");
    assert!(
        matches!(dropped, ClipboardOutcome::Dropped { .. }),
        "password manager capture must be dropped fail-closed"
    );

    // 2. Open Smart Clipboard via cmd+shift+v.
    runtime.dispatch(UiIntent::new(
        1,
        UiIntentKind::KeyPress {
            key: "cmd+shift+v".into(),
        },
    ));
    assert!(runtime.kernel().is_smart_clipboard_active());
    assert!(!runtime.should_hide_after_action());
    let snap = runtime.snapshot();
    validate_snapshot(&snap, &UiLimits::default()).expect("smart clipboard snapshot validates");
    let rows = result_rows(&snap);
    assert_eq!(rows.len(), 2, "expected 2 stored items, got {rows:?}");
    assert!(rows[0].1.contains("diagram.png"));
    assert!(rows[1].1.contains("Sparkflow M6B checklist"));
    assert!(
        rows.iter()
            .all(|(_, title)| !title.contains("top-secret-password")),
        "dropped password must never appear in Smart Clipboard"
    );

    // 3. Toggle filter bar with cmd+f -> renders 5 category Chips and cmd+2/cmd+3/cmd+1 filter cleanly.
    runtime.dispatch(UiIntent::new(
        2,
        UiIntentKind::KeyPress {
            key: "cmd+f".into(),
        },
    ));
    assert!(!runtime.should_hide_after_action());
    let mut chips = Vec::new();
    collect_chips(&runtime.snapshot().root, &mut chips);
    assert_eq!(
        chips.len(),
        5,
        "cmd+f must reveal 5 category Chips: {chips:?}"
    );
    let chip_ids: Vec<&str> = chips.iter().map(|c| c.common.id.as_str()).collect();
    assert_eq!(
        chip_ids,
        vec![
            "sc-filter-all",
            "sc-filter-text",
            "sc-filter-image",
            "sc-filter-video",
            "sc-filter-snippet",
        ]
    );

    // Switch to Image category via cmd+3 -> MediaPreview is present; switch back to All via cmd+1.
    runtime.dispatch(UiIntent::new(
        3,
        UiIntentKind::KeyPress {
            key: "cmd+3".into(),
        },
    ));
    assert!(!runtime.should_hide_after_action());
    assert_eq!(result_rows(&runtime.snapshot()).len(), 1);
    assert!(has_media_preview(&runtime.snapshot().root));

    runtime.dispatch(UiIntent::new(
        4,
        UiIntentKind::KeyPress {
            key: "cmd+1".into(),
        },
    ));
    assert_eq!(result_rows(&runtime.snapshot()).len(), 2);

    // Pass-through check for cmd+d, alt+left, alt+right, cmd+k, cmd+backspace (all keep open).
    for (seq, k) in [
        (5, "cmd+d"),
        (6, "alt+left"),
        (7, "alt+right"),
        (8, "cmd+k"),
        (9, "cmd+backspace"),
    ] {
        runtime.dispatch(UiIntent::new(seq, UiIntentKind::KeyPress { key: k.into() }));
        assert!(
            !runtime.should_hide_after_action(),
            "Smart Clipboard shortcut {k} must keep panel open"
        );
    }

    // 4. shift+cmd+c copies selected item without closing the window.
    let first_id = result_rows(&runtime.snapshot())[0].0.clone();
    let second_id = result_rows(&runtime.snapshot())[1].0.clone();
    runtime.dispatch(UiIntent::new(
        10,
        UiIntentKind::KeyPress {
            key: "shift+cmd+c".into(),
        },
    ));
    assert!(
        !runtime.should_hide_after_action(),
        "shift+cmd+c in Smart Clipboard must keep window open"
    );
    assert!(matches!(
        &recorder.recorded().last().expect("copied").request.kind,
        ActionKind::CopyText { text, .. } if text.contains("diagram.png")
    ));

    // 5. delete enters explicit irreversible PermissionConfirm (P1-2); Deny preserves record; AllowOnce destroys & selects next.
    runtime.dispatch(UiIntent::new(
        11,
        UiIntentKind::KeyPress {
            key: "delete".into(),
        },
    ));
    assert!(
        !runtime.should_hide_after_action(),
        "delete in Smart Clipboard must keep window open for confirmation"
    );
    assert_eq!(
        runtime.snapshot().keyboard.mode,
        sparkflow_ui_protocol::KeyboardMode::PermissionConfirm,
        "physical clipboard delete must require explicit irreversible confirmation"
    );
    let deleted_clip_id = first_id.strip_prefix("clipboard:").expect("clip id prefix");
    assert!(
        runtime
            .kernel()
            .clipboard()
            .paste_plain_text(deleted_clip_id)
            .is_ok(),
        "unconfirmed delete must not destroy clipboard record"
    );

    // Reject (decision index 3) preserves record and returns to Smart Clipboard list.
    runtime.dispatch_decision(3);
    assert_eq!(result_rows(&runtime.snapshot()).len(), 2);
    assert!(
        runtime
            .kernel()
            .clipboard()
            .paste_plain_text(deleted_clip_id)
            .is_ok(),
        "rejected delete must preserve clipboard record"
    );

    // Trigger delete again and explicitly authorize AllowOnce (decision index 0).
    let next_seq = runtime.snapshot().sequence.saturating_add(1);
    runtime.dispatch(UiIntent::new(
        next_seq,
        UiIntentKind::KeyPress {
            key: "delete".into(),
        },
    ));
    assert_eq!(
        runtime.snapshot().keyboard.mode,
        sparkflow_ui_protocol::KeyboardMode::PermissionConfirm
    );
    runtime.dispatch_decision(0);
    assert!(
        !runtime.should_hide_after_action(),
        "confirmed delete in Smart Clipboard must keep window open"
    );
    let after_delete = runtime.snapshot();
    let remaining_rows = result_rows(&after_delete);
    assert_eq!(remaining_rows.len(), 1);
    assert_eq!(remaining_rows[0].0, second_id);
    assert_eq!(after_delete.keyboard.selected_index, 0);
    assert!(
        runtime
            .kernel()
            .clipboard()
            .paste_plain_text(deleted_clip_id)
            .is_err(),
        "confirmed deleted clipboard record must be physically destroyed"
    );

    runtime
        .kernel()
        .audit_log()
        .verify_chain()
        .expect("audit hash chain valid after Smart Clipboard operations");
}

#[test]
fn real_starter_uuid_generator_and_wasm_unit_converter_execute_end_to_end() {
    let examples_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/plugins");
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().and_then(|d| d.parent()).map(Path::to_path_buf));
    let ext = if cfg!(windows) { ".exe" } else { "" };
    let wasm_host_bin = exe_dir
        .map(|d| d.join(format!("sparkflow-wasm-host{ext}")))
        .filter(|p| p.is_file());

    let registry = PluginRegistry::scan_with_wasm_host(&examples_dir, wasm_host_bin.as_deref());
    assert!(
        registry
            .plugins()
            .iter()
            .any(|p| p.id == "starter.uuid-generator"
                && p.keyword == "uuid"
                && matches!(p.kind, sparkflow_bar::plugins::PluginKind::Workflow { .. })),
        "uuid-generator must scan as executable Workflow plugin: {:?}",
        registry.warnings()
    );
    assert!(
        registry
            .plugins()
            .iter()
            .any(|p| p.id == "starter.wasm-unit-converter"
                && p.keyword == "unit"
                && matches!(p.kind, sparkflow_bar::plugins::PluginKind::Wasm { .. })),
        "wasm-unit-converter must scan as PluginKind::Wasm (never shadowed by workflow.toml): {:?}",
        registry.warnings()
    );

    let data_dir = tempfile::tempdir().expect("isolated data dir");
    let recorder = Arc::new(RecordingExecutor::new());
    let bridge = Arc::new(WarmPluginBridge::with_options(registry, 4, None));
    let runtime = KernelRuntime::open_with_executor_and_bridge(
        KernelConfig::new(data_dir.path()),
        Arc::clone(&recorder) as Arc<dyn ActionExecutor>,
        bridge,
    )
    .expect("open kernel runtime");

    // 1. Real starter workflow plugin: uuid-generator produces real RFC-4122 UUIDv4 rows.
    let python_ok = Command::new("python3")
        .arg(examples_dir.join("uuid-generator/run.py"))
        .arg("")
        .output()
        .is_ok_and(|o| o.status.success());
    if !cfg!(windows) || python_ok {
        assert!(python_ok, "python3 must run uuid-generator on Unix");
        runtime.dispatch(UiIntent::new(
            1,
            UiIntentKind::SearchChanged {
                query: "uuid".into(),
            },
        ));
        assert!(
            wait_until(Duration::from_secs(2), || {
                result_rows(&runtime.snapshot()).iter().any(|(id, title)| {
                    id.starts_with("plugin:starter.uuid-generator:") && title.len() >= 36
                })
            }),
            "uuid-generator workflow plugin must execute and emit real UUIDv4 rows: {:?}",
            result_rows(&runtime.snapshot())
        );
    }

    // 2. Real starter WASM plugin: if sparkflow-wasm-host binary is built alongside test exe,
    //    verify isolated cross-process execution of `unit 100 km` -> real unit conversion output.
    if wasm_host_bin.is_some() {
        runtime.dispatch(UiIntent::new(
            2,
            UiIntentKind::SearchChanged {
                query: "unit 100 km".into(),
            },
        ));
        assert!(
            wait_until(Duration::from_secs(2), || {
                result_rows(&runtime.snapshot()).iter().any(|(id, title)| {
                    id.starts_with("plugin:starter.wasm-unit-converter:")
                        && !id.ends_with(":degraded")
                        && !id.ends_with(":error")
                        && title.contains("mi")
                })
            }),
            "wasm-unit-converter must execute via real sparkflow-wasm-host: {:?}",
            result_rows(&runtime.snapshot())
        );
    }
}

#[test]
fn cli_theme_and_clipboard_hotkey_parse_and_reject_invalid_with_exit_two() {
    let dark = CliOptions::parse(["--theme", "dark", "--clipboard-hotkey", "ctrl+shift+v"])
        .expect("parse dark + clipboard hotkey");
    assert_eq!(dark.theme, ThemePreference::Dark);
    assert_eq!(dark.clipboard_hotkey, "ctrl+shift+v");

    let light = CliOptions::parse(["--theme=light", "--clipboard-hotkey=alt+shift+v"])
        .expect("parse equals syntax");
    assert_eq!(light.theme, ThemePreference::Light);
    assert_eq!(light.clipboard_hotkey, "alt+shift+v");

    let defaults = CliOptions::parse(Vec::<String>::new()).expect("defaults");
    assert_eq!(defaults.theme, ThemePreference::Auto);
    assert_eq!(defaults.clipboard_hotkey, DEFAULT_CLIPBOARD_HOTKEY);

    for bad in [
        vec!["--theme"],
        vec!["--theme", "invalid"],
        vec!["--theme=sepia"],
        vec!["--clipboard-hotkey"],
        vec!["--clipboard-hotkey", "   "],
        vec!["--clipboard-hotkey=cmd+"],
        vec!["--clipboard-hotkey", "v"],
    ] {
        let output = Command::new(bar_bin())
            .args(&bad)
            .output()
            .expect("run sparkflow-bar with invalid theme/clipboard-hotkey");
        assert_eq!(
            output.status.code(),
            Some(2),
            "invalid args {bad:?} must exit 2"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("sparkflow-bar:"));
        assert!(stderr.contains("Usage: sparkflow-bar"));
    }
}
