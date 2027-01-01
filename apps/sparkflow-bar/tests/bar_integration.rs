//! End-to-end integration tests for `sparkflow-bar` CLI flags, hot-path + warm-path
//! `KernelRuntime` plugin merging, stale sequence dropping, and controlled execution.

use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use sparkflow_bar::plugins::{PluginRegistry, WarmPluginBridge};
use sparkflow_bar::{BarRuntime, KernelRuntime};
use sparkflow_core_kernel::{ActionKind, KernelConfig, RecordingExecutor};
use sparkflow_ui_protocol::{
    Component, UiIntent, UiIntentKind, UiLimits, UiStateSnapshot, validate_snapshot,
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

    // 1. Hot-path local results are immediately visible upon SearchChanged.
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
    let immediate = runtime.snapshot();
    assert_eq!(immediate.sequence, 1);
    assert!(refreshes.load(Ordering::Acquire) >= 1);
    let local_rows = result_rows(&immediate);
    assert!(
        !local_rows.is_empty(),
        "hot-path local results should be immediately visible"
    );
    assert!(
        local_rows.iter().all(|(id, _)| !id.starts_with("plugin:")),
        "initial hot-path snapshot only contains local results"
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
    assert_eq!(
        &merged_rows[..local_rows.len()],
        local_rows.as_slice(),
        "local results must remain prioritized before appended plugin items"
    );
    let plugin_index = merged_rows
        .iter()
        .position(|(id, title)| id == "plugin:alpha.filter:u1" && title == "Alpha hello")
        .expect("plugin row present");
    assert!(plugin_index >= local_rows.len());
    assert!(refreshes.load(Ordering::Acquire) >= 2);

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
