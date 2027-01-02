//! Wave M7-macOS-2B Alfred 6 parity integration tests:
//! 1. Session-only in-memory Query History (`↑`/`↓` recall & privacy filter)
//! 2. 24 macOS Ventura–27 System Settings deep-link panes & strict whitelist
//! 3. Local read-only Chromium-family bookmarks (`bm` / `bm <query>`)
//! 4. Alfred terminal quick-run (`> <command>`) with mandatory Irreversible confirmation

use crate::{
    ActionKind, KernelConfig, PermissionChoice, RecordingExecutor, SparkflowKernel, TargetPlatform,
    all_system_settings_panes, build_command_spec_for_platform,
};
use sparkflow_core_audit::AuditQuery;
use sparkflow_ui_protocol::{
    Component, KeyboardMode, UiIntent, UiIntentKind, UiLimits, UiStateSnapshot, validate_snapshot,
};
use std::{fs, sync::Arc, thread, time::Duration};
use tempfile::tempdir;

fn list_row_ids(snapshot: &UiStateSnapshot) -> Vec<String> {
    snapshot
        .root
        .children
        .iter()
        .find(|node| node.id == "results")
        .map(|node| node.children.iter().map(|row| row.id.clone()).collect())
        .unwrap_or_default()
}

fn wait_for_app_indexed(kernel: &SparkflowKernel, needle: &str) {
    for _ in 0..200 {
        if kernel
            .search_engine()
            .snapshot()
            .items
            .iter()
            .any(|item| item.id.contains(needle))
        {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for app {needle} to be indexed");
}

#[test]
fn query_history_recalls_on_empty_up_steps_down_to_empty_and_exits_on_manual_input() {
    let dir = tempdir().expect("tempdir");
    let recorder = Arc::new(RecordingExecutor::new());
    let mut config = KernelConfig::new(dir.path());
    config.app_roots = Vec::new();
    let kernel = SparkflowKernel::open_with_executor(config, recorder).expect("open");
    let limits = UiLimits::default();

    // Execute three queries: "1 + 2", "蓝牙", and "1 + 2" again (dedup & promote to top),
    // plus sensitive/cb/sn/single-char queries that must be filtered out.
    let mut seq = 1_u64;
    let mut dispatch = |kind: UiIntentKind| {
        let s = seq;
        seq += 1;
        kernel.dispatch(UiIntent::new(s, kind)).expect("dispatch")
    };

    // 1. "1 + 2" -> Enter
    dispatch(UiIntentKind::SearchChanged {
        query: "1 + 2".into(),
    });
    dispatch(UiIntentKind::KeyPress {
        key: "Enter".into(),
    });

    // 2. "蓝牙" -> Enter
    dispatch(UiIntentKind::SearchChanged {
        query: "蓝牙".into(),
    });
    dispatch(UiIntentKind::KeyPress {
        key: "Enter".into(),
    });

    // 3. Privacy-filtered queries must NOT enter history
    for filtered in ["cb secret", "sn hello", "password123", "sk-live-secret999"] {
        dispatch(UiIntentKind::SearchChanged {
            query: filtered.into(),
        });
        dispatch(UiIntentKind::KeyPress {
            key: "Enter".into(),
        });
    }

    // 4. Re-execute "1 + 2" -> promoted to newest
    dispatch(UiIntentKind::SearchChanged {
        query: "1 + 2".into(),
    });
    dispatch(UiIntentKind::KeyPress {
        key: "Enter".into(),
    });

    // Clear search box to empty
    dispatch(UiIntentKind::SearchChanged {
        query: String::new(),
    });
    assert_eq!(kernel.snapshot().keyboard.search_query, "");

    // First Up recalls newest ("1 + 2")
    dispatch(UiIntentKind::KeyPress { key: "up".into() });
    let snap = kernel.snapshot();
    validate_snapshot(&snap, &limits).expect("valid snapshot");
    assert_eq!(snap.keyboard.search_query, "1 + 2");
    assert!(list_row_ids(&snap).iter().any(|id| id == "calc:3"));

    // Second Up recalls older ("蓝牙")
    dispatch(UiIntentKind::KeyPress { key: "up".into() });
    let snap = kernel.snapshot();
    validate_snapshot(&snap, &limits).expect("valid snapshot");
    assert_eq!(snap.keyboard.search_query, "蓝牙");
    assert!(
        list_row_ids(&snap)
            .iter()
            .any(|id| id == "settings:com.apple.BluetoothSettings")
    );

    // Third Up clamps at oldest ("蓝牙") — sensitive queries were never stored
    dispatch(UiIntentKind::KeyPress { key: "up".into() });
    assert_eq!(kernel.snapshot().keyboard.search_query, "蓝牙");

    // Down steps forward to "1 + 2"
    dispatch(UiIntentKind::KeyPress { key: "down".into() });
    assert_eq!(kernel.snapshot().keyboard.search_query, "1 + 2");

    // Second Down clears back to empty search box
    dispatch(UiIntentKind::KeyPress { key: "down".into() });
    assert_eq!(kernel.snapshot().keyboard.search_query, "");

    // Re-enter history, then type manually -> immediately exits history cursor
    dispatch(UiIntentKind::KeyPress { key: "up".into() });
    assert_eq!(kernel.snapshot().keyboard.search_query, "1 + 2");
    dispatch(UiIntentKind::SearchChanged {
        query: "system".into(),
    });
    assert_eq!(kernel.snapshot().keyboard.search_query, "system");
    // Pressing Down now moves list selection instead of clearing search box
    dispatch(UiIntentKind::KeyPress { key: "down".into() });
    assert_eq!(kernel.snapshot().keyboard.search_query, "system");
    assert_eq!(kernel.snapshot().keyboard.selected_index, 1);
}

#[test]
fn system_settings_panes_open_via_whitelisted_macos_open_and_never_steal_empty_app_rank() {
    let dir = tempdir().expect("tempdir");
    let apps_dir = dir.path().join("Applications");
    for app in ["Alpha.app", "Beta.app"] {
        fs::create_dir_all(apps_dir.join(app).join("Contents")).expect("create app");
    }
    let recorder = Arc::new(RecordingExecutor::new());
    let mut config = KernelConfig::new(dir.path().join("data"));
    config.app_roots = vec![apps_dir];
    let kernel = SparkflowKernel::open_with_executor(config, recorder.clone()).expect("open");
    wait_for_app_indexed(&kernel, "Beta.app");

    assert_eq!(all_system_settings_panes().len(), 24);

    // Empty query ranks real apps ahead of all 24 settings panes
    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::SearchChanged {
                query: String::new(),
            },
        ))
        .expect("empty search");
    let empty_ids = list_row_ids(&kernel.snapshot());
    assert!(
        empty_ids.len() >= 2 && empty_ids[..2].iter().all(|id| id.starts_with("app:")),
        "real apps must rank ahead of unused settings panes, got {empty_ids:?}"
    );

    // Searching Chinese alias "蓝牙" surfaces Bluetooth Settings and executes parameterized `/usr/bin/open`
    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::SearchChanged {
                query: "蓝牙".into(),
            },
        ))
        .expect("search bluetooth");
    let snap = kernel.snapshot();
    validate_snapshot(&snap, &UiLimits::default()).expect("valid settings snapshot");
    assert_eq!(
        list_row_ids(&snap).first().map(String::as_str),
        Some("settings:com.apple.BluetoothSettings")
    );
    kernel
        .dispatch(UiIntent::new(
            3,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("execute bluetooth settings");

    let recorded = recorder.recorded();
    assert_eq!(recorded.len(), 1);
    assert_eq!(
        recorded[0].request.kind,
        ActionKind::OpenSystemSettings {
            url: "x-apple.systempreferences:com.apple.BluetoothSettings".into(),
        }
    );
    let macos_spec = build_command_spec_for_platform(&recorded[0].request, TargetPlatform::MacOs)
        .expect("macos spec")
        .expect("some spec");
    assert_eq!(macos_spec.program, "/usr/bin/open");
    assert_eq!(
        macos_spec.args,
        vec!["x-apple.systempreferences:com.apple.BluetoothSettings"]
    );

    // Malicious settings workflow ID must fail closed without recording
    assert!(
        kernel
            .dispatch(UiIntent::new(
                4,
                UiIntentKind::Execute {
                    workflow_id: "settings:com.apple.foo;rm -rf /".into(),
                },
            ))
            .is_err()
    );
    assert_eq!(recorder.len(), 1);
}

#[test]
fn bookmarks_mode_is_prefix_gated_opens_urls_and_exposes_universal_actions() {
    let dir = tempdir().expect("tempdir");
    let bookmark_file = dir.path().join("Google/Chrome/Default/Bookmarks");
    fs::create_dir_all(bookmark_file.parent().expect("parent")).expect("mkdir");
    fs::write(
        &bookmark_file,
        r#"{
            "version": 1,
            "roots": {
                "bookmark_bar": {
                    "type": "folder",
                    "name": "Bar",
                    "children": [
                        { "type": "url", "name": "Rust Official", "url": "https://www.rust-lang.org/" },
                        { "type": "url", "name": "Plain HTTP Site", "url": "http://example.com/guide" },
                        { "type": "url", "name": "Evil JS", "url": "javascript:alert(1)" },
                        { "type": "url", "name": "Evil File", "url": "file:///etc/passwd" },
                        { "type": "url", "name": "Evil Data", "url": "data:text/html,<h1>x</h1>" }
                    ]
                }
            }
        }"#,
    )
    .expect("write bookmarks fixture");

    let recorder = Arc::new(RecordingExecutor::new());
    let mut config =
        KernelConfig::new(dir.path().join("data")).with_bookmark_sources(vec![bookmark_file]);
    config.app_roots = Vec::new();
    let kernel = SparkflowKernel::open_with_executor(config, recorder.clone()).expect("open");

    // Unprefixed query must NOT return bookmark items
    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::SearchChanged {
                query: "Rust Official".into(),
            },
        ))
        .expect("unprefixed search");
    assert!(
        list_row_ids(&kernel.snapshot())
            .iter()
            .all(|id| !id.starts_with("bookmark:"))
    );

    // `bm` returns only the 2 safe http/https bookmarks
    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::SearchChanged { query: "bm".into() },
        ))
        .expect("bm search");
    let bm_snap = kernel.snapshot();
    validate_snapshot(&bm_snap, &UiLimits::default()).expect("valid bm snapshot");
    assert_eq!(
        list_row_ids(&bm_snap),
        vec![
            "bookmark:https://www.rust-lang.org/",
            "bookmark:http://example.com/guide",
        ]
    );

    // Enter opens HTTPS bookmark via OpenUrl
    kernel
        .dispatch(UiIntent::new(
            3,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("open https bookmark");
    assert_eq!(
        recorder.requests().last().map(|r| &r.kind),
        Some(&ActionKind::OpenUrl {
            url: "https://www.rust-lang.org/".into(),
        })
    );

    // `bm plain` -> Enter opens HTTP bookmark via OpenBookmarkUrl
    kernel
        .dispatch(UiIntent::new(
            4,
            UiIntentKind::SearchChanged {
                query: "bm plain".into(),
            },
        ))
        .expect("bm plain");
    kernel
        .dispatch(UiIntent::new(
            5,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("open http bookmark");
    assert_eq!(
        recorder.requests().last().map(|r| &r.kind),
        Some(&ActionKind::OpenBookmarkUrl {
            url: "http://example.com/guide".into(),
        })
    );

    // `→` opens Universal Actions with Open + Copy URL, selecting Copy URL copies it
    kernel
        .dispatch(UiIntent::new(
            6,
            UiIntentKind::KeyPress {
                key: "Right".into(),
            },
        ))
        .expect("open universal actions");
    let ua_snap = kernel.snapshot();
    assert_eq!(ua_snap.keyboard.mode, KeyboardMode::PopoverForm);
    assert_eq!(
        list_row_ids(&ua_snap),
        vec!["ua:open-bookmark", "ua:copy-bookmark-url"]
    );
    kernel
        .dispatch(UiIntent::new(
            7,
            UiIntentKind::KeyPress { key: "Down".into() },
        ))
        .expect("select copy url");
    kernel
        .dispatch(UiIntent::new(
            8,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("copy url");
    match &recorder.requests().last().expect("recorded").kind {
        ActionKind::CopyText { text, .. } => assert_eq!(text, "http://example.com/guide"),
        other => panic!("expected CopyText, got {other:?}"),
    }
}

#[test]
fn terminal_quick_run_requires_irreversible_confirmation_and_audits_parameterized_execution() {
    let dir = tempdir().expect("tempdir");
    let recorder = Arc::new(RecordingExecutor::new());
    let mut config = KernelConfig::new(dir.path());
    config.app_roots = Vec::new();
    let kernel = SparkflowKernel::open_with_executor(config, recorder.clone()).expect("open");
    let limits = UiLimits::default();

    // 1. Typing `> echo "hello"` surfaces terminal item with `需确认` badge & command preview
    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::SearchChanged {
                query: "> echo \"hello\"".into(),
            },
        ))
        .expect("terminal query");
    let snap = kernel.snapshot();
    validate_snapshot(&snap, &limits).expect("valid terminal list snapshot");
    assert_eq!(list_row_ids(&snap), vec!["terminal:run:echo \"hello\""]);
    let badge = snap
        .root
        .children
        .iter()
        .find_map(|n| match &n.component {
            Component::RiskBadge(b) => Some(b.text.as_str()),
            _ => None,
        })
        .expect("risk badge");
    assert_eq!(badge, "需确认");
    let code = snap
        .root
        .children
        .iter()
        .find_map(|n| match &n.component {
            Component::CodeBlock(cb) => Some(cb.code.as_str()),
            _ => None,
        })
        .expect("code block");
    assert_eq!(code, "echo \"hello\"");

    // 2. Pressing Enter MUST NOT execute; it enters PermissionConfirm
    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("enter permission confirm");
    let confirm_snap = kernel.snapshot();
    validate_snapshot(&confirm_snap, &limits).expect("valid confirm snapshot");
    assert_eq!(confirm_snap.keyboard.mode, KeyboardMode::PermissionConfirm);
    assert!(
        recorder.is_empty(),
        "terminal command MUST NOT execute before explicit confirmation"
    );

    // 3. Rejecting leaves executor untouched and writes rejection audit
    kernel
        .confirm_pending(3, PermissionChoice::Reject)
        .expect("reject");
    assert!(recorder.is_empty());

    // 4. Re-trigger and confirm with AllowOnce -> executes via parameterized macOS osascript argv
    kernel
        .dispatch(UiIntent::new(
            4,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("enter permission confirm again");
    assert!(recorder.is_empty());
    kernel
        .confirm_pending(5, PermissionChoice::AllowOnce)
        .expect("confirm allow once");

    let recorded = recorder.recorded();
    assert_eq!(recorded.len(), 1);
    assert_eq!(
        recorded[0].request.kind,
        ActionKind::RunTerminalCommand {
            command: "echo \"hello\"".into(),
        }
    );
    let macos_spec = build_command_spec_for_platform(&recorded[0].request, TargetPlatform::MacOs)
        .expect("macos spec")
        .expect("some spec");
    assert_eq!(macos_spec.program, "/usr/bin/osascript");
    assert_eq!(
        macos_spec.args.last().map(String::as_str),
        Some("echo \"hello\"")
    );
    assert!(macos_spec.args.iter().any(|arg| arg == "on run argv"));
    assert!(macos_spec.args.iter().any(|arg| arg == "--"));

    // 5. Audit log contains allowed + execute events and passes hash-chain verification
    let exec_records = kernel
        .audit_log()
        .query(&AuditQuery::with_event_type("kernel.execute"))
        .expect("audit execute query");
    assert_eq!(exec_records.len(), 1);
    let allow_records = kernel
        .audit_log()
        .query(&AuditQuery::with_event_type("capability.allowed"))
        .expect("audit allow query");
    assert_eq!(allow_records.len(), 1);
    kernel
        .audit_log()
        .verify_chain()
        .expect("audit chain verifies");

    // 6. Control chars / oversized (> 512B) commands are rejected and never execute
    kernel
        .dispatch(UiIntent::new(
            6,
            UiIntentKind::SearchChanged {
                query: "> echo hi\0bad".into(),
            },
        ))
        .expect("nul terminal query");
    assert_eq!(list_row_ids(&kernel.snapshot()), vec!["terminal:invalid"]);
    kernel
        .dispatch(UiIntent::new(
            7,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("invalid terminal enter stays noop");
    assert_eq!(recorder.len(), 1);

    let oversized = format!("> {}", "a".repeat(513));
    kernel
        .dispatch(UiIntent::new(
            8,
            UiIntentKind::SearchChanged { query: oversized },
        ))
        .expect("oversized terminal query");
    assert_eq!(list_row_ids(&kernel.snapshot()), vec!["terminal:invalid"]);
    assert_eq!(recorder.len(), 1);
}
