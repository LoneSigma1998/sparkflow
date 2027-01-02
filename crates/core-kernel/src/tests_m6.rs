use super::*;
use sparkflow_core_index::ClipboardSourceFlags;
use sparkflow_ui_protocol::{
    Component, KeyboardMode, SemanticNode, UiIntent, UiIntentKind, UiLimits, UiStateSnapshot,
    validate_snapshot,
};
use std::{fs, sync::Arc, thread, time::Duration};
use tempfile::tempdir;

fn list_row_ids(snapshot: &UiStateSnapshot) -> Vec<String> {
    let list = snapshot
        .root
        .children
        .iter()
        .find(|node| node.id == "results")
        .expect("results node present");
    list.children.iter().map(|child| child.id.clone()).collect()
}

fn list_row_titles(snapshot: &UiStateSnapshot) -> Vec<String> {
    let list = snapshot
        .root
        .children
        .iter()
        .find(|node| node.id == "results")
        .expect("results node present");
    list.children
        .iter()
        .filter_map(|child| match &child.component {
            Component::ListItem(item) => Some(item.title.clone()),
            _ => None,
        })
        .collect()
}

fn find_search_field(snapshot: &UiStateSnapshot) -> &sparkflow_ui_protocol::SearchField {
    snapshot
        .root
        .children
        .iter()
        .find_map(|node| match &node.component {
            Component::SearchField(field) => Some(field),
            _ => None,
        })
        .expect("search field present")
}

fn has_component(root: &SemanticNode, predicate: impl Fn(&Component) -> bool + Copy) -> bool {
    if predicate(&root.component) {
        return true;
    }
    root.children
        .iter()
        .any(|child| has_component(child, predicate))
}

fn wait_for_app_indexed(kernel: &SparkflowKernel, expected_id: &str) {
    for _ in 0..200 {
        let found = kernel
            .search_engine()
            .snapshot()
            .items
            .iter()
            .any(|item| item.id == expected_id);
        if found {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for app {expected_id} to be indexed");
}

#[test]
fn config_guardrail_disables_real_os_actions_by_default_and_enables_in_interactive() {
    let dir = tempdir().expect("tempdir");
    assert!(!KernelConfig::new(dir.path()).execute_os_actions);
    assert!(KernelConfig::interactive(dir.path()).execute_os_actions);
}

#[test]
fn parameterized_command_specs_cover_all_platforms_without_shell_injection() {
    let app_req = ActionRequest {
        workflow_id: "app:/Applications/Safari.app".into(),
        kind: ActionKind::OpenApp {
            path: "/Applications/Safari.app".into(),
        },
        effect: ExecutionEffect::Reversible,
    };
    let mac_app = build_command_spec_for_platform(&app_req, TargetPlatform::MacOs)
        .expect("mac app")
        .expect("spec");
    assert_eq!(mac_app.program, "open");
    assert_eq!(mac_app.args, vec!["-a", "/Applications/Safari.app"]);

    let win_app = build_command_spec_for_platform(&app_req, TargetPlatform::Windows)
        .expect("win app")
        .expect("spec");
    assert_eq!(win_app.program, trusted_windows_system_exe("explorer.exe"));
    assert_eq!(win_app.args, vec!["/Applications/Safari.app"]);
    assert_eq!(win_app.launch_mode, LaunchMode::Detached);

    let win_exe_req = ActionRequest {
        workflow_id: "app:C:\\Tools\\notes.exe".into(),
        kind: ActionKind::OpenApp {
            path: "C:\\Tools\\notes.exe".into(),
        },
        effect: ExecutionEffect::Reversible,
    };
    let win_exe = build_command_spec_for_platform(&win_exe_req, TargetPlatform::Windows)
        .expect("win exe")
        .expect("spec");
    assert_eq!(win_exe.program, "C:\\Tools\\notes.exe");
    assert!(win_exe.args.is_empty());
    assert_eq!(win_exe.launch_mode, LaunchMode::Detached);

    let linux_app = build_command_spec_for_platform(&app_req, TargetPlatform::Linux)
        .expect("linux app")
        .expect("spec");
    assert_eq!(linux_app.program, "xdg-open");
    assert_eq!(linux_app.args, vec!["/Applications/Safari.app"]);

    let reveal_req = ActionRequest {
        workflow_id: "file:reveal:/tmp/report.pdf".into(),
        kind: ActionKind::RevealFile {
            path: "/tmp/report.pdf".into(),
        },
        effect: ExecutionEffect::Reversible,
    };
    let mac_reveal = build_command_spec_for_platform(&reveal_req, TargetPlatform::MacOs)
        .expect("mac reveal")
        .expect("spec");
    assert_eq!(mac_reveal.program, "open");
    assert_eq!(mac_reveal.args, vec!["-R", "/tmp/report.pdf"]);
    let win_reveal = build_command_spec_for_platform(&reveal_req, TargetPlatform::Windows)
        .expect("win reveal")
        .expect("spec");
    assert_eq!(
        win_reveal.program,
        trusted_windows_system_exe("explorer.exe")
    );
    assert_eq!(win_reveal.args, vec!["/select,/tmp/report.pdf"]);
    assert_eq!(win_reveal.launch_mode, LaunchMode::Detached);

    let term_req = ActionRequest {
        workflow_id: "file:open_terminal:/tmp".into(),
        kind: ActionKind::OpenTerminal { dir: "/tmp".into() },
        effect: ExecutionEffect::Reversible,
    };
    let mac_term = build_command_spec_for_platform(&term_req, TargetPlatform::MacOs)
        .expect("mac term")
        .expect("spec");
    assert_eq!(mac_term.program, "open");
    assert_eq!(mac_term.args, vec!["-a", "Terminal", "/tmp"]);

    let copy_req = ActionRequest {
        workflow_id: "calc:42".into(),
        kind: ActionKind::CopyText {
            text: "$(rm -rf /); `whoami`".into(),
            label: "计算结果".into(),
        },
        effect: ExecutionEffect::Pure,
    };
    let mac_copy = build_command_spec_for_platform(&copy_req, TargetPlatform::MacOs)
        .expect("mac copy")
        .expect("spec");
    assert_eq!(mac_copy.program, "pbcopy");
    assert!(mac_copy.args.is_empty());
    assert_eq!(mac_copy.stdin.as_deref(), Some("$(rm -rf /); `whoami`"));
    let win_copy = build_command_spec_for_platform(&copy_req, TargetPlatform::Windows)
        .expect("win copy")
        .expect("spec");
    assert_eq!(
        win_copy.program,
        trusted_windows_system_exe("System32\\clip.exe")
    );
    assert_eq!(win_copy.stdin.as_deref(), Some("$(rm -rf /); `whoami`"));

    let studio_req = ActionRequest {
        workflow_id: "studio:open".into(),
        kind: ActionKind::OpenStudio,
        effect: ExecutionEffect::Pure,
    };
    assert!(
        build_command_spec_for_platform(&studio_req, TargetPlatform::MacOs)
            .expect("studio")
            .is_none()
    );
}

#[test]
fn url_and_path_validation_fail_closed_on_malicious_inputs() {
    assert!(validate_https_url("https://github.com/search?q=rust+lang").is_ok());
    for bad_url in [
        "javascript:alert(1)",
        "file:///etc/passwd",
        "http://example.com",
        "data:text/html,<script>alert(1)</script>",
        "https://localhost/admin",
        "https://127.0.0.1/secret",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.5/internal",
        "https://192.168.1.1/router",
        "https://[::1]/loopback",
        "https://user:pass@example.com",
        "https://intranet/admin",
        "https://example.com/a\nopen",
    ] {
        assert!(
            validate_https_url(bad_url).is_err(),
            "expected URL to be rejected: {bad_url}"
        );
    }

    for bad_path in [
        "",
        "-a",
        "/tmp/../etc/passwd",
        "/tmp/bad\0path",
        "/tmp/bad\npath",
    ] {
        assert!(
            validate_path(bad_path, false).is_err(),
            "expected path to be rejected: {bad_path}"
        );
    }
    assert!(validate_path("C:\\foo & calc.exe", true).is_err());

    let dir = tempdir().expect("tempdir");
    let recorder = Arc::new(RecordingExecutor::new());
    let kernel =
        SparkflowKernel::open_with_executor(KernelConfig::new(dir.path()), recorder.clone())
            .expect("opens");
    assert!(
        kernel
            .dispatch(UiIntent::new(
                1,
                UiIntentKind::Execute {
                    workflow_id: "web:javascript:alert(1)".into(),
                },
            ))
            .is_err()
    );
    assert!(
        kernel
            .dispatch(UiIntent::new(
                2,
                UiIntentKind::Execute {
                    workflow_id: "web:file:///etc/passwd".into(),
                },
            ))
            .is_err()
    );
    assert!(recorder.is_empty());
}

#[test]
fn calculator_pins_row_zero_renders_metric_and_copies_on_enter() {
    let dir = tempdir().expect("tempdir");
    let recorder = Arc::new(RecordingExecutor::new());
    let kernel =
        SparkflowKernel::open_with_executor(KernelConfig::new(dir.path()), recorder.clone())
            .expect("opens");
    let limits = UiLimits::default();

    assert_eq!(
        find_search_field(&kernel.snapshot()).placeholder,
        "搜索应用、文件、命令或工作流"
    );

    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::SearchChanged {
                query: "12 * 8".into(),
            },
        ))
        .expect("calc search");
    let snapshot = kernel.snapshot();
    validate_snapshot(&snapshot, &limits).expect("valid snapshot");
    assert_eq!(
        list_row_ids(&snapshot).first().map(String::as_str),
        Some("calc:96")
    );
    assert_eq!(
        list_row_titles(&snapshot).first().map(String::as_str),
        Some("= 96")
    );
    assert!(has_component(&snapshot.root, |c| matches!(
        c,
        Component::Metric(metric) if metric.value == "96"
    )));
    assert!(has_component(&snapshot.root, |c| matches!(
        c,
        Component::ActionCard(_)
    )));
    assert!(has_component(&snapshot.root, |c| matches!(
        c,
        Component::CodeBlock(block) if block.code == "12 * 8 = 96"
    )));

    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("enter copies calc result");
    let outcome = kernel.last_outcome().expect("outcome recorded");
    assert!(outcome.executed);
    assert!(outcome.should_hide_panel);
    assert!(!outcome.open_studio);
    assert_eq!(recorder.len(), 1);
    assert!(matches!(
        &recorder.requests()[0].kind,
        ActionKind::CopyText { text, .. } if text == "96"
    ));
}

#[test]
fn live_file_navigation_sorts_dirs_first_bounds_entries_completes_tab_and_opens_files() {
    let dir = tempdir().expect("tempdir");
    let browse_root = dir.path().join("browse");
    let sub_dir = browse_root.join("zeta_dir");
    fs::create_dir_all(&sub_dir).expect("sub dir");
    let inner_file = sub_dir.join("inside.txt");
    fs::write(&inner_file, "hello inside").expect("inner file");
    for idx in 0..80 {
        fs::write(browse_root.join(format!("a_file_{idx:03}.txt")), "x").expect("file");
    }

    let recorder = Arc::new(RecordingExecutor::new());
    let kernel =
        SparkflowKernel::open_with_executor(KernelConfig::new(dir.path()), recorder.clone())
            .expect("opens");
    let limits = UiLimits::default();

    // Browse directory: bounded to 64, directories sorted first even though "zeta_dir" > "a_file_000.txt"
    let root_query = format!("{}/", browse_root.display());
    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::SearchChanged { query: root_query },
        ))
        .expect("browse dir");
    let snap = kernel.snapshot();
    validate_snapshot(&snap, &limits).expect("valid browse snapshot");
    let ids = list_row_ids(&snap);
    assert_eq!(ids.len(), MAX_DIR_BROWSE_ITEMS);
    assert_eq!(ids[0], format!("file:{}", sub_dir.display()));

    // Prefix filter + Tab completion into directory
    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::SearchChanged {
                query: format!("{}/ze", browse_root.display()),
            },
        ))
        .expect("prefix filter");
    assert_eq!(list_row_ids(&kernel.snapshot()).len(), 1);
    kernel
        .dispatch(UiIntent::new(
            3,
            UiIntentKind::KeyPress { key: "Tab".into() },
        ))
        .expect("tab completes directory");
    let after_tab = kernel.snapshot();
    assert_eq!(after_tab.keyboard.mode, KeyboardMode::List);
    assert_eq!(
        find_search_field(&after_tab).query,
        format!("{}/", sub_dir.display())
    );
    assert_eq!(
        list_row_ids(&after_tab),
        vec![format!("file:{}", inner_file.display())]
    );

    // Enter on file executes OpenFile and signals should_hide_panel
    kernel
        .dispatch(UiIntent::new(
            4,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("enter opens file");
    let outcome = kernel.last_outcome().expect("file open outcome");
    assert!(outcome.executed);
    assert!(outcome.should_hide_panel);
    assert!(matches!(
        &recorder.requests()[0].kind,
        ActionKind::OpenFile { path } if path == &inner_file.to_string_lossy()
    ));

    // Path traversal query degrades cleanly to empty list without panicking or erroring
    kernel
        .dispatch(UiIntent::new(
            5,
            UiIntentKind::SearchChanged {
                query: format!("{}/../etc", browse_root.display()),
            },
        ))
        .expect("traversal degrades gracefully");
    assert!(list_row_ids(&kernel.snapshot()).is_empty());
}

#[test]
fn clipboard_snippets_web_and_studio_modes_work_end_to_end() {
    let dir = tempdir().expect("tempdir");
    let recorder = Arc::new(RecordingExecutor::new());
    let kernel =
        SparkflowKernel::open_with_executor(KernelConfig::new(dir.path()), recorder.clone())
            .expect("opens");
    let limits = UiLimits::default();

    kernel
        .clipboard()
        .capture_text(
            "Notes",
            "sparkflow alpha clipboard note",
            ClipboardSourceFlags::default(),
        )
        .expect("capture clipboard");
    kernel
        .add_snippet(Snippet {
            id: "sig".into(),
            keyword: ":sig".into(),
            group: "work".into(),
            template: "Best, {clipboard} on {date}".into(),
        })
        .expect("add snippet");

    // 1. Clipboard mode (`cb alpha`)
    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::SearchChanged {
                query: "cb alpha".into(),
            },
        ))
        .expect("cb search");
    let cb_snap = kernel.snapshot();
    validate_snapshot(&cb_snap, &limits).expect("cb snapshot valid");
    assert!(list_row_ids(&cb_snap)[0].starts_with("clipboard:"));
    assert!(has_component(&cb_snap.root, |c| matches!(
        c,
        Component::CodeBlock(block) if block.code.contains("sparkflow alpha clipboard note")
    )));
    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("copy clipboard entry");
    assert!(matches!(
        &recorder.requests().last().expect("recorded").kind,
        ActionKind::CopyText { text, .. } if text == "sparkflow alpha clipboard note"
    ));

    // 2. Snippets mode (`sn sig`) with live expansion preview
    kernel
        .dispatch(UiIntent::new(
            3,
            UiIntentKind::SearchChanged {
                query: "sn sig".into(),
            },
        ))
        .expect("sn search");
    let sn_snap = kernel.snapshot();
    validate_snapshot(&sn_snap, &limits).expect("sn snapshot valid");
    assert_eq!(list_row_ids(&sn_snap), vec!["snippet:sig"]);
    assert!(has_component(&sn_snap.root, |c| matches!(
        c,
        Component::CodeBlock(block) if block.code.starts_with("Best, sparkflow alpha clipboard note on 20")
    )));
    kernel
        .dispatch(UiIntent::new(
            4,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("expand and copy snippet");
    assert!(matches!(
        &recorder.requests().last().expect("recorded").kind,
        ActionKind::CopyText { text, .. } if text.starts_with("Best, sparkflow alpha clipboard note on 20")
    ));

    // 3. Web shortcuts (`gh `, `wiki `, `npm `, `crates `) pinned at top & fallback
    for (seq, query, expected_host) in [
        (5, "gh rust", "github.com"),
        (6, "wiki rust", "wikipedia.org"),
        (7, "npm vite", "npmjs.com"),
        (8, "crates serde", "crates.io"),
        (9, "mdn fetch", "developer.mozilla.org"),
        (10, "g sparkflow", "google.com"),
        (11, "unmatched_xyz_query_999", "duckduckgo.com"),
    ] {
        kernel
            .dispatch(UiIntent::new(
                seq,
                UiIntentKind::SearchChanged {
                    query: query.into(),
                },
            ))
            .expect("web query");
        let first_id = list_row_ids(&kernel.snapshot())
            .into_iter()
            .next()
            .expect("web result");
        assert!(
            first_id.starts_with("web:https://") && first_id.contains(expected_host),
            "query `{query}` expected `{expected_host}`, got `{first_id}`"
        );
    }

    // Execute web shortcut
    kernel
        .dispatch(UiIntent::new(
            12,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("open web url");
    assert!(kernel.last_outcome().expect("outcome").should_hide_panel);
    assert!(matches!(
        &recorder.requests().last().expect("recorded").kind,
        ActionKind::OpenUrl { url } if url.starts_with("https://duckduckgo.com/")
    ));

    // 4. Studio shortcut (`studio` / `设置` / `工作流编辑器`)
    for (seq, query) in [(13, "studio"), (14, "设置"), (15, "工作流编辑器")] {
        kernel
            .dispatch(UiIntent::new(
                seq,
                UiIntentKind::SearchChanged {
                    query: query.into(),
                },
            ))
            .expect("studio query");
        assert!(
            list_row_ids(&kernel.snapshot())
                .iter()
                .any(|id| id == "studio:open"),
            "query `{query}` should surface studio:open"
        );
    }
    kernel
        .dispatch(UiIntent::new(
            16,
            UiIntentKind::Execute {
                workflow_id: "studio:open".into(),
            },
        ))
        .expect("open studio");
    let studio_outcome = kernel.last_outcome().expect("studio outcome");
    assert!(studio_outcome.executed);
    assert!(studio_outcome.should_hide_panel);
    assert!(studio_outcome.open_studio);
}

#[test]
fn frecency_learning_promotes_repeatedly_executed_app_to_rank_one_and_persists() {
    let dir = tempdir().expect("tempdir");
    let app_root = dir.path().join("Applications");
    let app_a = app_root.join("Alpha.app");
    let app_b = app_root.join("Alacritty.app");
    fs::create_dir_all(app_a.join("Contents")).expect("app a");
    fs::create_dir_all(app_b.join("Contents")).expect("app b");

    let app_a_id = format!("app:{}", app_a.display());
    let app_b_id = format!("app:{}", app_b.display());

    let mut config = KernelConfig::new(dir.path());
    config.app_roots = vec![app_root.clone()];
    let recorder = Arc::new(RecordingExecutor::new());
    let kernel =
        SparkflowKernel::open_with_executor(config.clone(), recorder.clone()).expect("opens");
    wait_for_app_indexed(&kernel, &app_a_id);
    wait_for_app_indexed(&kernel, &app_b_id);

    // Execute Alacritty twice
    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::Execute {
                workflow_id: app_b_id.clone(),
            },
        ))
        .expect("first run");
    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::Execute {
                workflow_id: app_b_id.clone(),
            },
        ))
        .expect("second run");

    // Prefix query "al" should rank Alacritty #1 immediately
    kernel
        .dispatch(UiIntent::new(
            3,
            UiIntentKind::SearchChanged { query: "al".into() },
        ))
        .expect("prefix search");
    assert_eq!(
        list_row_ids(&kernel.snapshot()).first(),
        Some(&app_b_id),
        "Alacritty should rank #1 after 2 executions"
    );
    drop(kernel);

    // Reopen kernel from same catalog DB and confirm Frecency persisted
    let kernel2 = SparkflowKernel::open_with_executor(config, recorder).expect("reopens");
    wait_for_app_indexed(&kernel2, &app_b_id);
    kernel2
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::SearchChanged { query: "al".into() },
        ))
        .expect("search after reopen");
    assert_eq!(
        list_row_ids(&kernel2.snapshot()).first(),
        Some(&app_b_id),
        "Frecency should persist across restarts via catalog DB"
    );
}

#[test]
fn universal_actions_popover_handles_reveal_copy_buffer_trash_confirm_and_escape() {
    let dir = tempdir().expect("tempdir");
    let target_file = dir.path().join("notes.md");
    fs::write(&target_file, "# Sparkflow").expect("write fixture");
    let recorder = Arc::new(RecordingExecutor::new());
    let kernel =
        SparkflowKernel::open_with_executor(KernelConfig::new(dir.path()), recorder.clone())
            .expect("opens");
    let limits = UiLimits::default();

    // Navigate to directory containing notes.md
    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::SearchChanged {
                query: format!("{}/notes", dir.path().display()),
            },
        ))
        .expect("find notes.md");

    // Press Right to enter Universal Actions PopoverForm
    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::KeyPress {
                key: "Right".into(),
            },
        ))
        .expect("open universal actions");
    let popover_snap = kernel.snapshot();
    validate_snapshot(&popover_snap, &limits).expect("popover snapshot validates");
    assert_eq!(popover_snap.keyboard.mode, KeyboardMode::PopoverForm);
    let titles = list_row_titles(&popover_snap);
    assert_eq!(
        titles,
        vec![
            "打开",
            "在访达中显示",
            "复制路径",
            "加入只读文件缓冲区",
            "在终端打开",
            "移到废纸篓"
        ]
    );

    // Move Down once -> "在访达中显示", press Enter
    kernel
        .dispatch(UiIntent::new(
            3,
            UiIntentKind::KeyPress { key: "Down".into() },
        ))
        .expect("select reveal");
    kernel
        .dispatch(UiIntent::new(
            4,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("execute reveal");
    assert_eq!(kernel.snapshot().keyboard.mode, KeyboardMode::List);
    assert!(matches!(
        &recorder.requests().last().expect("recorded").kind,
        ActionKind::RevealFile { path } if path == &target_file.to_string_lossy()
    ));

    // Reopen popover via Tab (selected item is a file, not a directory), press Esc -> back to List
    kernel
        .dispatch(UiIntent::new(
            5,
            UiIntentKind::KeyPress { key: "Tab".into() },
        ))
        .expect("tab opens popover for file");
    assert_eq!(kernel.snapshot().keyboard.mode, KeyboardMode::PopoverForm);
    kernel
        .dispatch(UiIntent::new(
            6,
            UiIntentKind::KeyPress {
                key: "Escape".into(),
            },
        ))
        .expect("esc closes popover");
    assert_eq!(kernel.snapshot().keyboard.mode, KeyboardMode::List);

    // Open popover, select "移到废纸篓" (index 5) -> must enter 4-button PermissionConfirm!
    kernel
        .dispatch(UiIntent::new(
            7,
            UiIntentKind::KeyPress {
                key: "Right".into(),
            },
        ))
        .expect("open popover again");
    kernel
        .dispatch(UiIntent::new(8, UiIntentKind::Select { index: 5 }))
        .expect("select trash");
    let before_count = recorder.len();
    kernel
        .dispatch(UiIntent::new(
            9,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("trash requires confirmation");
    assert_eq!(
        kernel.snapshot().keyboard.mode,
        KeyboardMode::PermissionConfirm
    );
    assert_eq!(
        recorder.len(),
        before_count,
        "irreversible trash must not execute before confirmation"
    );

    // Confirm with AllowOnce -> executes TrashFile
    kernel
        .confirm_pending(10, PermissionChoice::AllowOnce)
        .expect("confirm trash");
    assert_eq!(kernel.snapshot().keyboard.mode, KeyboardMode::List);
    assert_eq!(recorder.len(), before_count + 1);
    assert!(matches!(
        &recorder.requests().last().expect("recorded").kind,
        ActionKind::TrashFile { path } if path == &target_file.to_string_lossy()
    ));

    // Also verify CopyPath (index 2), FileBuffer (index 3), OpenTerminal (index 4)
    kernel
        .dispatch(UiIntent::new(
            11,
            UiIntentKind::KeyPress {
                key: "Right".into(),
            },
        ))
        .expect("open popover for copy_path");
    kernel
        .dispatch(UiIntent::new(12, UiIntentKind::Select { index: 2 }))
        .expect("select copy_path");
    kernel
        .dispatch(UiIntent::new(
            13,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("execute copy_path");
    assert!(matches!(
        &recorder.requests().last().expect("recorded").kind,
        ActionKind::CopyText { text, .. } if text == &target_file.to_string_lossy()
    ));

    kernel
        .dispatch(UiIntent::new(
            14,
            UiIntentKind::KeyPress {
                key: "Right".into(),
            },
        ))
        .expect("open popover for file_buffer");
    kernel
        .dispatch(UiIntent::new(15, UiIntentKind::Select { index: 3 }))
        .expect("select file_buffer");
    kernel
        .dispatch(UiIntent::new(
            16,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("execute file_buffer");
    let buffer_outcome = kernel.last_outcome().expect("buffer outcome");
    assert!(buffer_outcome.executed);
    assert!(!buffer_outcome.should_hide_panel);

    kernel
        .dispatch(UiIntent::new(
            17,
            UiIntentKind::KeyPress {
                key: "Right".into(),
            },
        ))
        .expect("open popover for open_terminal");
    kernel
        .dispatch(UiIntent::new(18, UiIntentKind::Select { index: 4 }))
        .expect("select open_terminal");
    kernel
        .dispatch(UiIntent::new(
            19,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("execute open_terminal");
    assert!(matches!(
        &recorder.requests().last().expect("recorded").kind,
        ActionKind::OpenTerminal { dir: d } if d == &target_file.to_string_lossy()
    ));
}

#[test]
fn enter_navigates_subdirectories_colon_system_commands_and_shift_enter_opens_studio() {
    let dir = tempdir().expect("tempdir");
    let parent = dir.path().join("nav");
    let child = parent.join("sub");
    fs::create_dir_all(&child).expect("sub");
    let leaf = child.join("leaf.txt");
    fs::write(&leaf, "leaf").expect("leaf");

    let recorder = Arc::new(RecordingExecutor::new());
    let kernel =
        SparkflowKernel::open_with_executor(KernelConfig::new(dir.path()), recorder.clone())
            .expect("opens");

    // Enter on subdirectory navigates into it without hiding panel
    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::SearchChanged {
                query: format!("{}/", parent.display()),
            },
        ))
        .expect("list parent");
    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("enter subdirectory");
    let nav_outcome = kernel.last_outcome().expect("nav outcome");
    assert!(nav_outcome.executed);
    assert!(!nav_outcome.should_hide_panel);
    assert_eq!(
        find_search_field(&kernel.snapshot()).query,
        format!("{}/", child.display())
    );
    assert_eq!(
        list_row_ids(&kernel.snapshot()),
        vec![format!("file:{}", leaf.display())]
    );

    // Colon syntax system:toggle_mute executes cleanly
    kernel
        .dispatch(UiIntent::new(
            3,
            UiIntentKind::Execute {
                workflow_id: "system:toggle_mute".into(),
            },
        ))
        .expect("system:toggle_mute");
    assert!(matches!(
        &recorder.requests().last().expect("recorded").kind,
        ActionKind::SystemCommand { command } if command == "system.toggle_mute"
    ));

    // Shift+Enter opens Studio without spawning subprocess directly
    kernel
        .dispatch(UiIntent::new(
            4,
            UiIntentKind::KeyPress {
                key: "Shift+Enter".into(),
            },
        ))
        .expect("shift+enter");
    let studio = kernel.last_outcome().expect("studio outcome");
    assert!(studio.open_studio);
    assert!(studio.should_hide_panel);

    // Two-stage Esc: first clears non-empty query (keeps panel open), second closes (should_hide_panel)
    kernel
        .dispatch(UiIntent::new(
            5,
            UiIntentKind::KeyPress {
                key: "Escape".into(),
            },
        ))
        .expect("first esc clears query");
    assert!(find_search_field(&kernel.snapshot()).query.is_empty());
    assert!(
        !kernel
            .last_outcome()
            .expect("clear outcome")
            .should_hide_panel
    );
    kernel
        .dispatch(UiIntent::new(
            6,
            UiIntentKind::KeyPress {
                key: "Escape".into(),
            },
        ))
        .expect("second esc hides panel");
    assert!(
        kernel
            .last_outcome()
            .expect("close outcome")
            .should_hide_panel
    );
}

#[test]
fn cmd_and_alt_digit_shortcuts_execute_direct_rows_and_enforce_confirmation() {
    let dir = tempdir().expect("tempdir");
    let recorder = Arc::new(RecordingExecutor::new());
    let kernel =
        SparkflowKernel::open_with_executor(KernelConfig::new(dir.path()), recorder.clone())
            .expect("opens");

    // Default list contains system commands: [0]=lock_screen, [1]=sleep, [2]=empty_trash, ...
    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::SearchChanged {
                query: String::new(),
            },
        ))
        .expect("default list");
    let ids = list_row_ids(&kernel.snapshot());
    let lock_idx = ids
        .iter()
        .position(|id| id == "system.lock_screen")
        .expect("lock_screen present");
    let trash_idx = ids
        .iter()
        .position(|id| id == "system.empty_trash")
        .expect("empty_trash present");

    // cmd+<lock_idx+1> executes reversible lock_screen directly
    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::KeyPress {
                key: format!("cmd+{}", lock_idx + 1),
            },
        ))
        .expect("cmd+N executes lock_screen");
    assert_eq!(recorder.len(), 1);
    assert!(matches!(
        &recorder.requests()[0].kind,
        ActionKind::SystemCommand { command } if command == "system.lock_screen"
    ));
    assert!(kernel.last_outcome().expect("outcome").should_hide_panel);

    // alt+<trash_idx+1> targets irreversible empty_trash -> enters 4-button PermissionConfirm!
    kernel
        .dispatch(UiIntent::new(
            3,
            UiIntentKind::KeyPress {
                key: format!("alt+{}", trash_idx + 1),
            },
        ))
        .expect("alt+N enters confirmation");
    assert_eq!(
        kernel.snapshot().keyboard.mode,
        KeyboardMode::PermissionConfirm
    );
    assert_eq!(recorder.len(), 1, "empty_trash must wait for confirmation");

    // Reject -> never executes empty_trash
    kernel
        .confirm_pending(4, PermissionChoice::Reject)
        .expect("reject empty_trash");
    assert_eq!(recorder.len(), 1);
    assert!(!kernel.last_outcome().expect("reject outcome").executed);

    // Out-of-bounds cmd+9 does not panic
    kernel
        .dispatch(UiIntent::new(
            5,
            UiIntentKind::SearchChanged {
                query: "gh rust".into(),
            },
        ))
        .expect("single item");
    kernel
        .dispatch(UiIntent::new(
            6,
            UiIntentKind::KeyPress {
                key: "cmd+9".into(),
            },
        ))
        .expect("out of bounds noop");
    assert_eq!(recorder.len(), 1);
}
