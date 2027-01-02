//! Unit tests for `KernelWorker` (`P1-10`, `P1-11`, `P1-12`, `P1-13`):
//! - Zero eager clipboard blob reads during `ArrowDown` / `ArrowUp` navigation
//! - Exact committed record text on `⌘2` / `Execute` (never stale item #1)
//! - Honest copy-only paste delivery notice publication & audit logging
//! - Viewport-resolved stable `item_id` execution & stale/unknown ID rejection
//! - Full Script Filter v2 chords (`fn+enter`, `alt+cmd+enter`, `alt+ctrl+enter`,
//!   `cmd+shift+enter`, `ctrl+shift+enter`, `cmd+c`/`ctrl+c`, `cmd+y`/`ctrl+y`,
//!   `cmd+l`/`ctrl+l` + `Esc`, and Smart Clipboard `ctrl+1..5` / `cmd+d` / `alt+up/down/left/right`).

use std::fs;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sparkflow_core_kernel::{
    ActionKind, ClipboardCapture, ClipboardOutcome, KernelConfig, RecordingExecutor,
};
use sparkflow_ui_protocol::{Component, UiIntent, UiIntentKind, UiLimits, validate_snapshot};

use crate::plugin_merge::collect_result_items;
use crate::plugins::{PluginRegistry, WarmPluginBridge};
use crate::runtime::{BarRuntime, KernelRuntime};

fn wait_until(mut pred: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline && !pred() {
        thread::sleep(Duration::from_millis(5));
    }
}

fn clipboard_capture(text: &str) -> ClipboardCapture {
    ClipboardCapture {
        source_app: "Notes".into(),
        source_bundle_id: None,
        text: Some(text.into()),
        media_path: None,
        is_concealed: false,
        is_transient: false,
    }
}

fn seed_clipboard_record(runtime: &KernelRuntime, offset_secs: u64, text: &str) -> String {
    let ts = SystemTime::now()
        .checked_sub(Duration::from_secs(offset_secs))
        .unwrap_or(UNIX_EPOCH);
    match runtime
        .ingest_clipboard_capture_at(clipboard_capture(text), ts)
        .expect("ingest clipboard capture")
    {
        ClipboardOutcome::Stored(record) => record.id,
        other => panic!("expected Stored clipboard record, got {other:?}"),
    }
}

#[test]
fn p1_11_smart_clipboard_quick_select_2_and_execute_paste_exact_record_never_stale() {
    let data_dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = KernelConfig::new(data_dir.path());
    cfg.clipboard_ttl = Duration::from_secs(86_400);
    let runtime = KernelRuntime::open(cfg).expect("kernel runtime opens");

    // Seed BETA older (row #2) and ALPHA newer (row #1).
    let id_beta = seed_clipboard_record(&runtime, 20, "BETA");
    let _id_alpha = seed_clipboard_record(&runtime, 10, "ALPHA");

    // Open Smart Clipboard (row 0 = ALPHA is selected!).
    runtime.dispatch(UiIntent::new(
        1,
        UiIntentKind::KeyPress {
            key: "cmd+shift+v".into(),
        },
    ));
    let items = collect_result_items(&runtime.snapshot());
    assert!(
        items.len() >= 2,
        "expected at least 2 clipboard items, got {items:?}"
    );
    assert_eq!(runtime.snapshot().keyboard.selected_index, 0);

    // 1. Pressing `⌘2` while row 0 ("ALPHA") is selected MUST paste "BETA" (NEVER stale "ALPHA")!
    runtime.dispatch(UiIntent::new(
        2,
        UiIntentKind::KeyPress { key: "⌘2".into() },
    ));
    assert!(runtime.should_hide_after_action());
    assert_eq!(
        runtime.consume_paste_to_frontmost_text().as_deref(),
        Some("BETA"),
        "⌘2 must commit exact record #2 ('BETA'), never stale row #1 ('ALPHA')"
    );
    assert_eq!(
        runtime.consume_paste_to_frontmost_text(),
        None,
        "paste text must be strictly one-shot"
    );

    // 2. Direct viewport-resolved `Execute { workflow_id: "clipboard:<id_beta>" }` also puts "BETA"!
    runtime.dispatch(UiIntent::new(
        3,
        UiIntentKind::KeyPress {
            key: "cmd+shift+v".into(),
        },
    ));
    runtime.dispatch(UiIntent::new(
        4,
        UiIntentKind::Execute {
            workflow_id: format!("clipboard:{id_beta}"),
        },
    ));
    assert_eq!(
        runtime.consume_paste_to_frontmost_text().as_deref(),
        Some("BETA")
    );
}

#[test]
fn p1_11_smart_clipboard_arrow_navigation_performs_zero_blob_reads() {
    let data_dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = KernelConfig::new(data_dir.path());
    cfg.clipboard_ttl = Duration::from_secs(86_400);
    let runtime = KernelRuntime::open(cfg).expect("kernel runtime opens");

    let _ = seed_clipboard_record(&runtime, 30, "GAMMA");
    let _ = seed_clipboard_record(&runtime, 20, "BETA");
    let _ = seed_clipboard_record(&runtime, 10, "ALPHA");

    runtime.dispatch(UiIntent::new(
        1,
        UiIntentKind::KeyPress {
            key: "cmd+shift+v".into(),
        },
    ));

    let kernel = runtime.kernel();
    let reads_before = kernel.clipboard_blob_read_count();
    for (seq, key) in (2_u64..).zip([
        "ArrowDown",
        "ArrowDown",
        "ArrowUp",
        "ArrowDown",
        "ArrowUp",
        "ArrowUp",
    ]) {
        runtime.dispatch(UiIntent::new(
            seq,
            UiIntentKind::KeyPress { key: key.into() },
        ));
        assert_eq!(
            runtime.consume_paste_to_frontmost_text(),
            None,
            "navigation must never queue paste text"
        );
    }
    assert_eq!(
        kernel.clipboard_blob_read_count(),
        reads_before,
        "ArrowDown/ArrowUp navigation through KernelRuntime must increment clipboard_blob_read_count by 0"
    );
}

#[test]
fn p1_12_paste_delivery_notice_updates_snapshot_and_audits() {
    let data_dir = tempfile::tempdir().expect("tempdir");
    let runtime = KernelRuntime::open(KernelConfig::new(data_dir.path())).expect("runtime opens");

    runtime.report_paste_delivery_notice(
        "已复制到剪贴板（未自动粘贴）".into(),
        "缺少 macOS 辅助功能权限，请按 ⌘V 手动粘贴".into(),
    );

    wait_until(|| {
        runtime
            .snapshot()
            .root
            .children
            .iter()
            .any(|n| n.id == "paste-delivery-notice")
    });
    let snap = runtime.snapshot();
    validate_snapshot(&snap, &UiLimits::default()).expect("notice snapshot must be protocol-valid");
    let notice = snap
        .root
        .children
        .iter()
        .find_map(|n| match &n.component {
            Component::Notice(notice) if n.id == "paste-delivery-notice" => Some(notice),
            _ => None,
        })
        .expect("paste-delivery-notice node must exist");
    assert!(notice.title.contains("未自动粘贴"));
    assert!(notice.body.contains("辅助功能"));

    let audit = runtime
        .kernel()
        .audit_log()
        .query(&Default::default())
        .expect("read audit log");
    assert!(
        audit
            .iter()
            .any(|r| r.event_type == "smart_clipboard.paste_delivery"),
        "expected smart_clipboard.paste_delivery audit event"
    );
}

#[test]
fn p1_10_scrolled_stable_item_id_execution_and_stale_id_rejection() {
    let (data_dir, plugins_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());

    // Build a Script Filter emitting 14 rows so row #12 (index 11) is strictly past row 9!
    let mut items_json = Vec::new();
    for i in 1..=14_usize {
        items_json.push(format!(
            r#"{{"uid":"row-{i}","title":"Row {i}","subtitle":"Sub {i}","arg":"PAYLOAD_ROW_{i}","valid":true}}"#
        ));
    }
    let payload = format!(r#"{{"items":[{}]}}"#, items_json.join(","));

    #[cfg(unix)]
    let (interp, file, body) = (
        "/bin/sh",
        "filter.sh",
        format!("#!/bin/sh\nprintf '%s' '{payload}'\n"),
    );
    #[cfg(windows)]
    let (interp, file, body) = (
        "python3",
        "filter.py",
        format!("import sys\nsys.stdout.write({payload:?})\n"),
    );

    let dir = plugins_dir.path().join("sf-scroll");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(file), body).unwrap();
    fs::write(
        dir.join("alfred-script.json"),
        format!(
            r#"{{"id":"sf.scroll","name":"ScrollFilter","keyword":"scr","description":"14 rows","script":"{file}","interpreter":"{interp}","timeout_ms":500}}"#
        ),
    )
    .unwrap();

    let reg = PluginRegistry::scan_with_wasm_host(plugins_dir.path(), None);
    assert_eq!(reg.len(), 1, "warnings: {:?}", reg.warnings());
    let bridge = Arc::new(WarmPluginBridge::with_options(reg, 2, None));
    let executor = Arc::new(RecordingExecutor::new());
    let runtime = KernelRuntime::open_with_executor_and_bridge(
        KernelConfig::new(data_dir.path()),
        Arc::clone(&executor) as Arc<dyn sparkflow_core_kernel::ActionExecutor>,
        bridge,
    )
    .expect("runtime opens");

    for seq in 1_u64..=4 {
        runtime.dispatch(UiIntent::new(
            seq,
            UiIntentKind::SearchChanged {
                query: "scr list".into(),
            },
        ));
        let end = Instant::now() + Duration::from_millis(800);
        while Instant::now() < end
            && !collect_result_items(&runtime.snapshot())
                .iter()
                .any(|(_, id)| id.ends_with("row-12"))
        {
            thread::sleep(Duration::from_millis(10));
        }
        if collect_result_items(&runtime.snapshot())
            .iter()
            .any(|(_, id)| id.ends_with("row-12"))
        {
            break;
        }
    }
    let rows = collect_result_items(&runtime.snapshot());
    let row_12_id = rows
        .iter()
        .find(|(_, id)| id.ends_with("row-12"))
        .map(|(_, id)| id.clone())
        .expect("row-12 must be present in merged snapshot");

    // 1. Stale/unknown IDs MUST be rejected cleanly without executing row 0 or hiding!
    for stale_id in ["", "stale:unknown-row-99", "plugin:sf.scroll:stale-row-99"] {
        runtime.dispatch(UiIntent::new(
            10 + stale_id.len() as u64,
            UiIntentKind::Execute {
                workflow_id: stale_id.into(),
            },
        ));
        assert!(
            !runtime.should_hide_after_action(),
            "stale id `{stale_id}` must not hide panel"
        );
    }
    assert!(
        executor.recorded().is_empty(),
        "stale/unknown IDs must NEVER fall back to executing row 0: {:?}",
        executor.recorded()
    );

    // 2. Viewport-resolved stable ID for scrolled row #12 executes row #12's exact payload!
    runtime.dispatch(UiIntent::new(
        100,
        UiIntentKind::Execute {
            workflow_id: row_12_id,
        },
    ));
    assert!(runtime.should_hide_after_action());
    let recorded = executor.recorded();
    assert!(
        recorded.iter().any(
            |req| matches!(&req.request.kind, ActionKind::CopyText { text, .. } if text == "PAYLOAD_ROW_12")
        ),
        "expected PAYLOAD_ROW_12 execution, got: {recorded:?}"
    );
}

#[test]
fn p1_13_full_script_filter_v2_chords_and_smart_clipboard_shortcuts() {
    let (data_dir, plugins_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());

    let sf_json = r#"{"items":[{"uid":"v2-1","title":"V2 Item","subtitle":"Main","arg":"DEFAULT_ARG","valid":true,"quicklookurl":"https://docs.sparkflow.dev/v2","text":{"copy":"PREFERRED_TEXT_COPY","largetype":"LARGE_TYPE_V2_TEXT"},"mods":{"fn":{"subtitle":"Fn action","arg":"FN_MOD_ARG","valid":true},"alt+cmd":{"subtitle":"Alt+Cmd action","arg":"ALT_CMD_ARG","valid":true},"alt+ctrl":{"subtitle":"Alt+Ctrl action","arg":"ALT_CTRL_ARG","valid":true},"cmd+shift":{"subtitle":"Cmd+Shift action","arg":"CMD_SHIFT_ARG","valid":true},"ctrl+shift":{"subtitle":"Ctrl+Shift action","arg":"CTRL_SHIFT_ARG","valid":true}}}]}"#;

    #[cfg(unix)]
    let (interp, file, body) = (
        "/bin/sh",
        "v2.sh",
        format!("#!/bin/sh\nprintf '%s' '{sf_json}'\n"),
    );
    #[cfg(windows)]
    let (interp, file, body) = (
        "python3",
        "v2.py",
        format!("import sys\nsys.stdout.write({sf_json:?})\n"),
    );

    let dir = plugins_dir.path().join("sf-v2");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(file), body).unwrap();
    fs::write(
        dir.join("alfred-script.json"),
        format!(
            r#"{{"id":"sf.v2","name":"V2Filter","keyword":"v2","description":"V2 chords","script":"{file}","interpreter":"{interp}","timeout_ms":500}}"#
        ),
    )
    .unwrap();

    let reg = PluginRegistry::scan_with_wasm_host(plugins_dir.path(), None);
    assert_eq!(reg.len(), 1, "warnings: {:?}", reg.warnings());
    #[cfg(windows)]
    if let Some(py) = reg.plugins()[0].trust.resolved_interpreter_path.as_deref() {
        let _ = std::process::Command::new(py)
            .args(["-I", "-B", "-S", "-c", "pass"])
            .output();
    }
    let bridge = Arc::new(WarmPluginBridge::with_options(reg, 2, None));
    let executor = Arc::new(RecordingExecutor::new());
    let mut cfg = KernelConfig::new(data_dir.path());
    cfg.clipboard_ttl = Duration::from_secs(86_400);
    let runtime = KernelRuntime::open_with_executor_and_bridge(
        cfg,
        Arc::clone(&executor) as Arc<dyn sparkflow_core_kernel::ActionExecutor>,
        bridge,
    )
    .expect("runtime opens");

    let mut seq = 1_u64;
    let load_v2 = |rt: &KernelRuntime, seq: &mut u64| {
        for _ in 0..4 {
            let target_seq = *seq;
            rt.dispatch(UiIntent::new(
                target_seq,
                UiIntentKind::SearchChanged {
                    query: "v2 go".into(),
                },
            ));
            *seq += 1;
            wait_until(|| {
                collect_result_items(&rt.snapshot())
                    .iter()
                    .any(|(_, id)| id.contains("sf.v2"))
            });
            if collect_result_items(&rt.snapshot())
                .iter()
                .any(|(_, id)| id.contains("sf.v2"))
            {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        let rows = collect_result_items(&rt.snapshot());
        let idx = rows
            .iter()
            .position(|(_, id)| id.contains("sf.v2"))
            .expect("sf.v2 row present");
        rt.dispatch(UiIntent::new(*seq, UiIntentKind::Select { index: idx }));
        *seq += 1;
    };

    // 1. `cmd+c` and `ctrl+c` prefer plugin `text.copy` over `arg` (keep-open).
    load_v2(&runtime, &mut seq);
    for copy_key in ["cmd+c", "ctrl+c"] {
        runtime.dispatch(UiIntent::new(
            seq,
            UiIntentKind::KeyPress {
                key: copy_key.into(),
            },
        ));
        seq += 1;
        assert!(!runtime.should_hide_after_action());
    }
    let copy_hits = executor
        .recorded()
        .into_iter()
        .filter(|r| matches!(&r.request.kind, ActionKind::CopyText { text, .. } if text == "PREFERRED_TEXT_COPY"))
        .count();
    assert_eq!(
        copy_hits, 2,
        "both cmd+c and ctrl+c must copy plugin text.copy (PREFERRED_TEXT_COPY)"
    );

    // 2. `cmd+y` and `ctrl+y` trigger QuickLook preview (keep-open).
    for ql_key in ["cmd+y", "ctrl+y"] {
        runtime.dispatch(UiIntent::new(
            seq,
            UiIntentKind::KeyPress { key: ql_key.into() },
        ));
        seq += 1;
        assert!(!runtime.should_hide_after_action());
    }
    let ql_hits = executor
        .recorded()
        .into_iter()
        .filter(|r| matches!(&r.request.kind, ActionKind::OpenUrl { url } if url == "https://docs.sparkflow.dev/v2"))
        .count();
    assert_eq!(
        ql_hits, 2,
        "both cmd+y and ctrl+y must trigger plugin QuickLook"
    );

    // 3. `ctrl+l` opens Large Type overlay and `escape` dismisses cleanly!
    runtime.dispatch(UiIntent::new(
        seq,
        UiIntentKind::KeyPress {
            key: "ctrl+l".into(),
        },
    ));
    seq += 1;
    let lt_snap = runtime.snapshot();
    validate_snapshot(&lt_snap, &UiLimits::default()).expect("Large Type snapshot valid");
    assert!(
        lt_snap.root.children.iter().any(|n| {
            matches!(&n.component, Component::CodeBlock(cb) if cb.code == "LARGE_TYPE_V2_TEXT")
        }),
        "ctrl+l must display plugin text.largetype overlay"
    );
    runtime.dispatch(UiIntent::new(
        seq,
        UiIntentKind::KeyPress {
            key: "escape".into(),
        },
    ));
    seq += 1;
    assert!(
        runtime
            .snapshot()
            .root
            .children
            .iter()
            .all(|n| n.id != "largetype-overlay"),
        "Esc must dismiss Large Type overlay cleanly"
    );

    // 4. All v2 modifier-enter chords (`fn+enter`, `alt+cmd+enter`, `alt+ctrl+enter`,
    //    `cmd+shift+enter`, `ctrl+shift+enter`) execute their respective modifier payloads!
    for (chord, expected_payload) in [
        ("fn+enter", "FN_MOD_ARG"),
        ("alt+cmd+enter", "ALT_CMD_ARG"),
        ("alt+ctrl+enter", "ALT_CTRL_ARG"),
        ("cmd+shift+enter", "CMD_SHIFT_ARG"),
        ("ctrl+shift+enter", "CTRL_SHIFT_ARG"),
    ] {
        for _ in 0..4 {
            load_v2(&runtime, &mut seq);
            seq = seq.max(runtime.snapshot().sequence).saturating_add(1);
            runtime.dispatch(UiIntent::new(
                seq,
                UiIntentKind::KeyPress { key: chord.into() },
            ));
            seq += 1;
            if runtime.should_hide_after_action() {
                break;
            }
            let snap = runtime.snapshot();
            let timed_out = snap.root.children.iter().any(|n| {
                matches!(
                    &n.component,
                    Component::Notice(no) if no.body.contains("超时") || no.body.contains("timed out")
                )
            });
            if !timed_out {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            runtime.should_hide_after_action(),
            "{chord} should execute and hide"
        );
        let recorded = executor.recorded();
        assert!(
            recorded.iter().any(|r| {
                matches!(&r.request.kind, ActionKind::CopyText { text, .. } if text == expected_payload)
            }),
            "{chord} must execute `{expected_payload}`, got: {recorded:?}"
        );
    }

    // 5. Smart Clipboard shortcuts (`ctrl+1`..`ctrl+5`, `cmd+d`/`ctrl+d`, `alt+up/down/left/right`).
    let _ = seed_clipboard_record(&runtime, 10, "SMART_CLIP_ROW");
    runtime.dispatch(UiIntent::new(
        seq,
        UiIntentKind::KeyPress {
            key: "cmd+shift+v".into(),
        },
    ));
    seq += 1;
    // Open category filter bar, then step `ctrl+2` (Text) and `ctrl+1` (All).
    for sc_key in [
        "cmd+f",
        "ctrl+2",
        "ctrl+1",
        "cmd+d",
        "alt+left",
        "alt+right",
        "alt+up",
        "alt+down",
        "ctrl+d",
    ] {
        runtime.dispatch(UiIntent::new(
            seq,
            UiIntentKind::KeyPress { key: sc_key.into() },
        ));
        seq += 1;
        validate_snapshot(&runtime.snapshot(), &UiLimits::default())
            .expect("Smart Clipboard snapshot remains valid");
    }
    assert!(
        runtime.kernel().is_smart_clipboard_active(),
        "Smart Clipboard remains active across category and calendar chords"
    );
    let state = runtime
        .kernel()
        .smart_clipboard_state()
        .expect("smart clipboard state");
    assert!(
        !state.calendar_visible,
        "cmd+d opened calendar and ctrl+d toggled it closed"
    );
}

#[test]
fn r7_p1_17_and_18_non_plugin_keep_open_copy_and_ctrl_quick_select_guard() {
    let data_dir = tempfile::tempdir().expect("tempdir");
    let executor = Arc::new(RecordingExecutor::new());
    let bridge = Arc::new(WarmPluginBridge::with_options(
        PluginRegistry::default(),
        1,
        None,
    ));
    let runtime = KernelRuntime::open_with_executor_and_bridge(
        KernelConfig::new(data_dir.path()),
        Arc::clone(&executor) as Arc<dyn sparkflow_core_kernel::ActionExecutor>,
        bridge,
    )
    .expect("runtime opens");

    runtime.dispatch(UiIntent::new(
        1,
        UiIntentKind::SearchChanged {
            query: "sqrt(9)".into(),
        },
    ));

    // CARBON-R7-P1-18: ctrl+1..5 in regular List mode MUST NOT execute row 0..4!
    runtime.dispatch(UiIntent::new(
        2,
        UiIntentKind::KeyPress {
            key: "ctrl+1".into(),
        },
    ));
    assert!(
        executor.recorded().is_empty(),
        "ctrl+1 in List mode must never execute row 0: {:?}",
        executor.recorded()
    );

    // CARBON-R7-P1-17: cmd+c, shift+cmd+c, ctrl+c, ctrl+shift+c copy "3" while keeping bar open!
    for (seq, key) in (3_u64..).zip(["cmd+c", "shift+cmd+c", "ctrl+c", "ctrl+shift+c"]) {
        runtime.dispatch(UiIntent::new(
            seq,
            UiIntentKind::KeyPress { key: key.into() },
        ));
        assert!(
            !runtime.should_hide_after_action(),
            "{key} must keep panel open (should_hide_after_action() == false)"
        );
    }

    let copy_hits: Vec<String> = executor
        .recorded()
        .into_iter()
        .filter_map(|r| match r.request.kind {
            ActionKind::CopyText { text, .. } => Some(text),
            _ => None,
        })
        .collect();
    assert_eq!(
        copy_hits.len(),
        4,
        "expected 4 CopyText actions, got: {copy_hits:?}"
    );
    assert!(
        copy_hits.iter().all(|text| text.contains('3')),
        "expected calculator result '3' in CopyText actions, got: {copy_hits:?}"
    );

    let audit = runtime
        .kernel()
        .audit_log()
        .query(&Default::default())
        .expect("read audit log");
    assert!(
        audit.iter().any(|r| r.event_type == "list.copy_keep_open"),
        "expected list.copy_keep_open audit event"
    );
}

#[test]
fn r7_p1_19_paste_delivery_notice_increments_sequence_and_invokes_refresh() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let data_dir = tempfile::tempdir().expect("tempdir");
    let runtime = KernelRuntime::open(KernelConfig::new(data_dir.path())).expect("runtime opens");

    runtime.dispatch(UiIntent::new(
        1,
        UiIntentKind::SearchChanged {
            query: "sqrt(9)".into(),
        },
    ));
    let seq_before = runtime.snapshot().sequence;
    let refreshed = Arc::new(AtomicBool::new(false));
    let refreshed_flag = Arc::clone(&refreshed);

    runtime.report_paste_delivery_notice_with_refresh(
        "已复制到剪贴板（未自动粘贴）".into(),
        "前序窗口未恢复前台焦点，未发送 Ctrl+V".into(),
        Some(Arc::new(move || {
            refreshed_flag.store(true, Ordering::Release);
        })),
    );

    wait_until(|| refreshed.load(Ordering::Acquire));
    assert!(
        refreshed.load(Ordering::Acquire),
        "refresh completion must fire after paste delivery notice publish"
    );
    let snap = runtime.snapshot();
    assert!(
        snap.sequence > seq_before,
        "paste delivery notice must strictly increment snapshot.sequence (before={seq_before}, after={})",
        snap.sequence
    );
    assert!(
        !runtime.should_hide_after_action(),
        "paste delivery notice must keep panel open"
    );
    validate_snapshot(&snap, &UiLimits::default()).expect("notice snapshot must remain valid");
    assert!(
        snap.root
            .children
            .iter()
            .any(|n| n.id == "paste-delivery-notice"),
        "paste-delivery-notice node must be preserved"
    );

    // Subsequent intent at shell's next counter (`seq_before + 1`) must still be accepted
    // without dropping or regressing snapshot.sequence!
    let seq_after_notice = snap.sequence;
    runtime.dispatch(UiIntent::new(
        seq_before + 1,
        UiIntentKind::SearchChanged {
            query: "sqrt(16)".into(),
        },
    ));
    let after_next = runtime.snapshot();
    assert!(
        after_next.sequence > seq_after_notice,
        "subsequent intent must not be dropped or regress sequence (after_notice={seq_after_notice}, after_next={})",
        after_next.sequence
    );
    assert_eq!(after_next.keyboard.search_query, "sqrt(16)");
}

#[test]
fn r7_p2_16_queue_saturation_notice_invokes_stored_refresh_callback() {
    use super::runtime_queue::MAX_WORKER_DEQUE_LEN;
    use sparkflow_core_kernel::{ActionError, ActionExecutor, ActionRequest, ExecutionOutcome};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct BlockingGateExecutor {
        started: Arc<AtomicBool>,
        release: Arc<AtomicBool>,
    }
    impl ActionExecutor for BlockingGateExecutor {
        fn execute(&self, _request: &ActionRequest) -> Result<ExecutionOutcome, ActionError> {
            self.started.store(true, Ordering::Release);
            while !self.release.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(2));
            }
            Ok(ExecutionOutcome::keep_open(true, "gate done"))
        }
    }

    let data_dir = tempfile::tempdir().expect("tempdir");
    let started = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    let runtime = Arc::new(
        KernelRuntime::open_with_executor_and_bridge(
            KernelConfig::new(data_dir.path()),
            Arc::new(BlockingGateExecutor {
                started: Arc::clone(&started),
                release: Arc::clone(&release),
            }),
            Arc::new(WarmPluginBridge::with_options(
                PluginRegistry::default(),
                1,
                None,
            )),
        )
        .expect("runtime opens"),
    );

    let repaints = Arc::new(AtomicUsize::new(0));
    let saw_notice_on_repaint = Arc::new(AtomicBool::new(false));
    let rt_ref = Arc::downgrade(&runtime);
    let repaints_cb = Arc::clone(&repaints);
    let saw_cb = Arc::clone(&saw_notice_on_repaint);
    let ui_refresh = Arc::new(move || {
        repaints_cb.fetch_add(1, Ordering::AcqRel);
        if let Some(rt) = rt_ref.upgrade()
            && rt
                .snapshot()
                .root
                .children
                .iter()
                .any(|n| n.id == "queue-saturation-notice")
        {
            saw_cb.store(true, Ordering::Release);
        }
    });

    // Register UI repaint callback and hold worker on a slow action.
    runtime.dispatch_with_refresh(
        UiIntent::new(
            1,
            UiIntentKind::Execute {
                workflow_id: "text:copy:gate".into(),
            },
        ),
        ui_refresh,
    );
    wait_until(|| started.load(Ordering::Acquire));

    // Saturate the queue using callback-free ClipboardCapture commands so the ONLY way
    // `saw_notice_on_repaint` becomes true is `publish_queue_saturation_notice` invoking
    // the stored UI refresh callback AFTER publishing `queue-saturation-notice`!
    for idx in 0..(MAX_WORKER_DEQUE_LEN + 24) {
        let mut cap = clipboard_capture(&format!("sat-{idx}"));
        cap.is_transient = true;
        runtime.enqueue_clipboard_capture(cap);
    }
    assert!(
        runtime.saturated_drop_count() > 0,
        "expected queue saturation drops"
    );

    release.store(true, Ordering::Release);
    wait_until(|| saw_notice_on_repaint.load(Ordering::Acquire));
    assert!(
        saw_notice_on_repaint.load(Ordering::Acquire),
        "publish_queue_saturation_notice must invoke the stored UI refresh callback after publishing queue-saturation-notice (repaints={})",
        repaints.load(Ordering::Acquire)
    );
    assert!(
        repaints.load(Ordering::Acquire) >= 2,
        "expected initial action repaint + saturation notice repaint"
    );
    // Worker must release `last_refresh_callback` when draining to idle, leaving zero retain cycle.
    wait_until(|| Arc::weak_count(&runtime) == 0);
    assert_eq!(Arc::strong_count(&runtime), 1);
    let dropped_probe = Arc::downgrade(&runtime);
    drop(runtime);
    assert!(
        dropped_probe.upgrade().is_none(),
        "KernelRuntime must drop and exit its worker thread cleanly with zero retain cycle"
    );
}

#[test]
fn r7_p2_17_alloc_sequence_and_show_largetype_keep_sequence_watermarks_monotonic() {
    let data_dir = tempfile::tempdir().expect("tempdir");
    let runtime = KernelRuntime::open(KernelConfig::new(data_dir.path())).expect("runtime opens");

    // 1. Advance `snapshot().sequence` ahead of `next_sequence` via background notices.
    runtime.dispatch(UiIntent::new(
        1,
        UiIntentKind::SearchChanged {
            query: "sqrt(9)".into(),
        },
    ));
    let after_search_seq = runtime.snapshot().sequence;
    for i in 0..2 {
        let prev = runtime.snapshot().sequence;
        runtime.report_paste_delivery_notice(format!("Notice {i}"), "copy only".into());
        wait_until(|| runtime.snapshot().sequence > prev);
    }
    let snap_seq_after_notices = runtime.snapshot().sequence;
    assert!(
        snap_seq_after_notices >= after_search_seq + 2,
        "notices must advance snapshot.sequence ahead of next_sequence"
    );

    // `show_largetype` at shell's next sequence (`2`) must still be accepted, advance
    // `published_sequence`, and publish strictly monotonic snapshot sequences across show + dismiss!
    runtime.dispatch(UiIntent::new(
        2,
        UiIntentKind::KeyPress {
            key: "cmd+l".into(),
        },
    ));
    let lt_snap = runtime.snapshot();
    assert!(
        lt_snap
            .root
            .children
            .iter()
            .any(|n| n.id == "largetype-overlay"),
        "cmd+l must open Large Type overlay"
    );
    assert!(
        lt_snap.sequence > snap_seq_after_notices,
        "show_largetype must publish sequence > {snap_seq_after_notices}, got {}",
        lt_snap.sequence
    );

    runtime.dispatch(UiIntent::new(
        3,
        UiIntentKind::KeyPress {
            key: "escape".into(),
        },
    ));
    let dismissed_snap = runtime.snapshot();
    assert!(
        dismissed_snap
            .root
            .children
            .iter()
            .all(|n| n.id != "largetype-overlay")
    );
    assert!(
        dismissed_snap.sequence > lt_snap.sequence,
        "dismiss_largetype must remain strictly monotonic (lt={}, dismissed={})",
        lt_snap.sequence,
        dismissed_snap.sequence
    );

    // 2. `KernelRuntime::alloc_sequence()` must clamp against `snapshot().sequence`
    //    and never return `<= snapshot().sequence`!
    let before_alloc_snap = runtime.snapshot().sequence;
    let alloc_1 = runtime.alloc_sequence();
    let alloc_2 = runtime.alloc_sequence();
    assert!(
        alloc_1 > before_alloc_snap,
        "alloc_sequence() must exceed snapshot().sequence ({before_alloc_snap}), got {alloc_1}"
    );
    assert_eq!(
        alloc_2,
        alloc_1 + 1,
        "consecutive alloc_sequence() calls must be strictly monotonic"
    );
}

#[test]
fn r8_p1_5_snapshot_sequence_strictly_monotonic_after_notices_largetype_and_live_clipboard() {
    // 1. SearchChanged(1) -> background notice -> rapid seq=2 -> rapid seq=3 (NO duplicate `3`!).
    let data_dir = tempfile::tempdir().expect("tempdir");
    let runtime = KernelRuntime::open(KernelConfig::new(data_dir.path())).expect("runtime opens");
    runtime.dispatch(UiIntent::new(
        1,
        UiIntentKind::SearchChanged {
            query: "sqrt(9)".into(),
        },
    ));
    let s1 = runtime.snapshot().sequence;
    runtime.report_paste_delivery_notice("Notice".into(), "copy only".into());
    wait_until(|| runtime.snapshot().sequence > s1);
    let s_notice = runtime.snapshot().sequence;
    assert!(s_notice > s1);

    runtime.dispatch(UiIntent::new(
        2,
        UiIntentKind::SearchChanged {
            query: "sqrt(16)".into(),
        },
    ));
    let s2 = runtime.snapshot().sequence;
    runtime.dispatch(UiIntent::new(
        3,
        UiIntentKind::SearchChanged {
            query: "sqrt(25)".into(),
        },
    ));
    let s3 = runtime.snapshot().sequence;
    assert!(
        s1 < s_notice && s_notice < s2 && s2 < s3,
        "rapid intents after notice must never duplicate sequence: s1={s1}, notice={s_notice}, s2={s2}, s3={s3}"
    );

    // 2. Background notice -> Cmd+L (show_largetype) -> Esc (dismiss_largetype) -> next rapid intent.
    let data_dir2 = tempfile::tempdir().expect("tempdir");
    let rt2 = KernelRuntime::open(KernelConfig::new(data_dir2.path())).expect("runtime opens");
    rt2.dispatch(UiIntent::new(
        1,
        UiIntentKind::SearchChanged {
            query: "sqrt(9)".into(),
        },
    ));
    let b1 = rt2.snapshot().sequence;
    rt2.report_paste_delivery_notice("Notice".into(), "copy only".into());
    wait_until(|| rt2.snapshot().sequence > b1);
    let b_notice = rt2.snapshot().sequence;
    rt2.dispatch(UiIntent::new(
        2,
        UiIntentKind::KeyPress {
            key: "cmd+l".into(),
        },
    ));
    let b_lt = rt2.snapshot().sequence;
    rt2.dispatch(UiIntent::new(
        3,
        UiIntentKind::KeyPress {
            key: "escape".into(),
        },
    ));
    let b_esc = rt2.snapshot().sequence;
    rt2.dispatch(UiIntent::new(
        4,
        UiIntentKind::SearchChanged {
            query: "sqrt(36)".into(),
        },
    ));
    let b_next = rt2.snapshot().sequence;
    assert!(
        b1 < b_notice && b_notice < b_lt && b_lt < b_esc && b_esc < b_next,
        "largetype show/dismiss + next rapid intent must strictly increase: {b1} < {b_notice} < {b_lt} < {b_esc} < {b_next}"
    );

    // 3. Open Smart Clipboard -> live ClipboardCapture / ClipboardCaptureAt strictly advance sequence!
    let data_dir3 = tempfile::tempdir().expect("tempdir");
    let mut cfg = KernelConfig::new(data_dir3.path());
    cfg.clipboard_ttl = Duration::from_secs(86_400);
    let rt3 = KernelRuntime::open(cfg).expect("runtime opens");
    rt3.dispatch(UiIntent::new(
        1,
        UiIntentKind::Execute {
            workflow_id: "open-smart-clipboard".into(),
        },
    ));
    assert!(
        rt3.kernel().is_smart_clipboard_active(),
        "P2-3: Execute(open-smart-clipboard) must activate Smart Clipboard in KernelRuntime"
    );
    let c0 = rt3.snapshot().sequence;
    let ts = std::time::SystemTime::now()
        .checked_sub(Duration::from_secs(2))
        .unwrap_or(std::time::UNIX_EPOCH);
    rt3.ingest_clipboard_capture_at(clipboard_capture("live-clip-at"), ts)
        .expect("ingest capture at");
    let c1 = rt3.snapshot().sequence;
    assert!(
        c1 > c0,
        "live ClipboardCaptureAt must advance snapshot.sequence ({c0} -> {c1})"
    );
    rt3.enqueue_clipboard_capture(clipboard_capture("live-clip-async"));
    wait_until(|| rt3.snapshot().sequence > c1);
    let c2 = rt3.snapshot().sequence;
    assert!(
        c2 > c1,
        "live ClipboardCapture must advance snapshot.sequence ({c1} -> {c2})"
    );
}

#[test]
fn carbon_p1_10_and_p2_6_audit_redaction_copy_payload_and_builtin_prefixes() {
    use super::runtime_plugin_exec::{
        is_direct_builtin_workflow_id, resolve_non_plugin_copy_payload, sanitize_audit_workflow_id,
    };
    use sparkflow_ui_protocol::{List, ListItem, PrimitiveCommon, SemanticNode};

    // 1. Audit redaction delegates to core-kernel canonical sanitizer for terminal:run:,
    // bookmark:, dict:, spell:, quicklook: with zero plaintext leakage.
    let audit_prefix_cases = [
        (
            "terminal:run:curl -H 'Authorization: Bearer SecretTok' https://api.internal",
            "terminal/run/",
            "SecretTok",
        ),
        (
            "TERMINAL:RUN:export OPENAI_API_KEY=sk-live-secret",
            "terminal/run/",
            "sk-live-secret",
        ),
        (
            "bookmark:https://alice:TopSecret@docs.sparkflow.dev/guide?token=Secret999#sec",
            "bookmark/https/docs.sparkflow.dev/guide",
            "TopSecret",
        ),
        (
            "BOOKMARK:HTTP://corp.local/a?k=Secret#frag",
            "bookmark/http/corp.local/a",
            "Secret",
        ),
        ("dict:copy:sensitiveword", "dict/", "sensitiveword"),
        ("DICT:not_found:mysecret", "dict/", "mysecret"),
        ("spell:copy:privateword", "spell/", "privateword"),
        ("SPELL:not_found:hiddenword", "spell/", "hiddenword"),
        (
            "quicklook:/Users/alice/PrivateVault/tax.pdf",
            "quicklook/",
            "PrivateVault",
        ),
        (
            "QUICKLOOK:https://u:p@secret.host/doc?tok=1",
            "quicklook/",
            "secret.host",
        ),
    ];
    for (raw, want_prefix, forbidden) in audit_prefix_cases {
        let got = sanitize_audit_workflow_id(raw);
        assert!(
            got.starts_with(want_prefix),
            "raw={raw}, got={got}, want_prefix={want_prefix}"
        );
        assert!(
            !got.contains(forbidden),
            "raw={raw} leaked {forbidden} in {got}"
        );
    }

    // 2. Non-plugin copy payloads strip compound prefixes & thousands separators cleanly.
    let make_snap = |row_id: &str, title: &str| {
        let mut snap = crate::demo_snapshot(crate::ScreenshotMode::List);
        snap.keyboard.selected_index = 0;
        snap.root.children.retain(|n| n.id != "results");
        let mut results = SemanticNode::new(
            "results",
            "Results",
            Component::List(List {
                common: PrimitiveCommon::new("results", "Results"),
                items: vec![row_id.into()],
                selected_index: 0,
                empty_label: "Empty".into(),
            }),
        );
        results.children.push(SemanticNode::new(
            row_id,
            "Row",
            Component::ListItem(ListItem {
                common: PrimitiveCommon::new(row_id, "Row"),
                title: title.into(),
                subtitle: None,
                status: None,
            }),
        ));
        snap.root.children.push(results);
        snap
    };

    for (row_id, expected_text, expected_label) in [
        (
            "file:reveal:/Users/alice/Documents/report.pdf",
            "/Users/alice/Documents/report.pdf",
            "文件路径",
        ),
        (
            "file:open:/Users/alice/Notes.md",
            "/Users/alice/Notes.md",
            "文件路径",
        ),
        (
            "file:copy_path:/Users/alice/Archive.zip",
            "/Users/alice/Archive.zip",
            "文件路径",
        ),
        (
            "file:/Users/alice/plain.txt",
            "/Users/alice/plain.txt",
            "文件路径",
        ),
        ("app:quit:Safari", "Safari", "应用路径"),
        ("app:forcequit:Finder", "Finder", "应用路径"),
        ("app:hide:Notes", "Notes", "应用路径"),
        (
            "app:/Applications/Safari.app",
            "/Applications/Safari.app",
            "应用路径",
        ),
        (
            "bookmark:https://www.rust-lang.org/",
            "https://www.rust-lang.org/",
            "链接",
        ),
        ("calc:1,234,567.89", "1234567.89", "计算结果"),
    ] {
        let snap = make_snap(row_id, "FallbackTitle");
        let (_, text, label) =
            resolve_non_plugin_copy_payload(&snap).expect("copy payload resolved");
        assert_eq!(text, expected_text, "row_id={row_id}");
        assert_eq!(label, expected_label, "row_id={row_id}");
    }
    // Empty compound prefix must not fall back to copying `"reveal:"` or `"quit:"`.
    let (_, fallback_text, _) =
        resolve_non_plugin_copy_payload(&make_snap("file:reveal:", "CleanTitle"))
            .expect("fallback");
    assert_ne!(fallback_text, "reveal:");
    let (_, fallback_app, _) =
        resolve_non_plugin_copy_payload(&make_snap("app:quit:", "CleanApp")).expect("fallback");
    assert_ne!(fallback_app, "quit:");

    // 3. Case-insensitive built-in workflow ID prefixes (`CARBON-P2-6`).
    for builtin in [
        "settings:com.apple.BluetoothSettings",
        "SETTINGS:com.apple.wifi-settings-extension",
        "bookmark:https://sparkflow.dev/",
        "BOOKMARK:https://sparkflow.dev/",
        "terminal:run:echo hi",
        "TERMINAL:RUN:pwd",
        "volume:eject:/Volumes/Backup",
        "VOLUME:EJECT:/Volumes/Backup",
        "file_buffer:open",
        "FILE_BUFFER:trash",
        "dir:previous:/Users/alice",
        "DIR:PREVIOUS:/tmp",
        "dict:copy:serendipity",
        "DICT:copy:rust",
        "spell:copy:receive",
        "SPELL:copy:receive",
        "STUDIO:OPEN",
    ] {
        assert!(
            is_direct_builtin_workflow_id(builtin),
            "expected builtin workflow_id `{builtin}` to be recognized"
        );
    }
    assert!(!is_direct_builtin_workflow_id("unknown:foo"));
}

#[test]
fn carbon_p1_11_warm_plugin_batch_and_scheduled_rerun_monotonically_bump_sequence() {
    use super::round7_tests::{platform_interp_and_file, write_script_plugin};

    let (data_dir, plugins_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (interp, file) = platform_interp_and_file();
    let stage2_flag = data_dir.path().join("stage2.flag");
    let flag_str = stage2_flag.to_string_lossy().replace('\\', "/");

    let unix_body = format!(
        "#!/bin/sh\nif [ ! -f \"{flag_str}\" ]; then\n  printf '{{\"rerun\":0.1,\"items\":[{{\"uid\":\"v1\",\"title\":\"Batch One\",\"arg\":\"B1\",\"valid\":true}}]}}'\nelse\n  printf '{{\"items\":[{{\"uid\":\"v2\",\"title\":\"Batch Two\",\"arg\":\"B2\",\"valid\":true}}]}}'\nfi\n"
    );
    let win_body = format!(
        "import os, sys\np = {flag_str:?}\nsys.stdout.write('{{\"rerun\":0.1,\"items\":[{{\"uid\":\"v1\",\"title\":\"Batch One\",\"arg\":\"B1\",\"valid\":true}}]}}' if not os.path.exists(p) else '{{\"items\":[{{\"uid\":\"v2\",\"title\":\"Batch Two\",\"arg\":\"B2\",\"valid\":true}}]}}')\n"
    );
    write_script_plugin(
        plugins_dir.path(),
        "mono-seq",
        "alfred-script.json",
        &format!(
            r#"{{"id":"mono.seq","name":"MonoSeq","keyword":"ms","description":"Monotonic seq","script":"{file}","interpreter":"{interp}","timeout_ms":500}}"#
        ),
        &unix_body,
        &win_body,
    );

    let reg = PluginRegistry::scan_with_wasm_host(plugins_dir.path(), None);
    assert_eq!(reg.len(), 1, "warnings: {:?}", reg.warnings());
    let runtime = KernelRuntime::open_with_executor_and_bridge(
        KernelConfig::new(data_dir.path()),
        Arc::new(RecordingExecutor::new()),
        Arc::new(WarmPluginBridge::with_options(reg, 2, None)),
    )
    .expect("runtime opens");

    // 1. Initial search at seq = 1 publishes local snapshot.
    runtime.dispatch(UiIntent::new(
        1,
        UiIntentKind::SearchChanged {
            query: "ms go".into(),
        },
    ));
    let seq_local = 1_u64;

    // 2. Non-empty warm plugin batch MUST strictly increment snapshot.sequence (> seq_local).
    wait_until(|| {
        collect_result_items(&runtime.snapshot())
            .iter()
            .any(|(_, id)| id == "plugin:mono.seq:v1")
    });
    let seq_batch1 = runtime.snapshot().sequence;
    assert!(
        seq_batch1 > seq_local,
        "non-empty warm plugin batch must strictly bump snapshot.sequence (local={seq_local}, batch1={seq_batch1})"
    );

    // 3. ScheduledRerun publishing updated non-empty batch MUST strictly increment again (> seq_batch1).
    fs::write(&stage2_flag, b"stage2").expect("write stage2 flag");
    wait_until(|| {
        collect_result_items(&runtime.snapshot())
            .iter()
            .any(|(_, id)| id == "plugin:mono.seq:v2")
    });
    let seq_rerun = runtime.snapshot().sequence;
    assert!(
        seq_rerun > seq_batch1,
        "ScheduledRerun non-empty batch must strictly bump snapshot.sequence (batch1={seq_batch1}, rerun={seq_rerun})"
    );

    // 4. Subsequent shell intent at shell's next counter (`seq = 2`) MUST still be accepted
    //    without dropping or regressing `snapshot.sequence`!
    runtime.dispatch(UiIntent::new(
        2,
        UiIntentKind::SearchChanged {
            query: "sqrt(25)".into(),
        },
    ));
    let after_next = runtime.snapshot();
    assert_eq!(after_next.keyboard.search_query, "sqrt(25)");
    assert!(
        after_next.sequence > seq_rerun,
        "subsequent intent must not be dropped or regress sequence (rerun={seq_rerun}, next={})",
        after_next.sequence
    );
}
