//! Round 7 hardening unit & stress tests for `sparkflow-bar` runtime (`M6N-7A`):
//! - `P0-2`: Fail-closed `GrantApprovalSource` enforcement & audit provenance
//! - `P1-5`: Strictly bounded FIFO queue, adjacent-only search coalescing, saturation feedback
//! - `P1-10`: Sequence-bound `pending_hide` & `pending_paste` immunity to stale refreshes
//! - `P1-17`: Empty ScriptFilter rerun clears stale rows; oversized args (> 8 KiB) fail closed
//! - `P1-18`: Zero raw plugin plaintext in SQLite audit logs & loud failure on audit write error

use std::collections::BTreeMap;
use std::fs;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::json;
use sparkflow_core_kernel::{
    ActionError, ActionExecutor, ActionRequest, ClipboardCapture, ClipboardOutcome,
    ExecutionOutcome, GrantApprovalSource, KernelConfig, PermissionChoice, RecordingExecutor,
    SparkflowKernel,
};
use sparkflow_ui_protocol::{Component, UiIntent, UiIntentKind, UiLimits, validate_snapshot};

use super::runtime_plugin_exec::{
    ExternalDispatchResult, MAX_SCRIPT_FILTER_INVOKE_ARG_BYTES, PLUGIN_INVOKE_TIMEOUT,
    PendingPluginInvocation, PreparedPluginAction, authorize_and_execute_plugin,
    execute_authorized_plugin, finish_authorized_plugin, prepare_plugin_invocation,
};
use super::runtime_queue::{
    BoundedWorkQueue, MAX_WORKER_DEQUE_LEN, QueuedIntent, SharedRuntimeState, WorkerCommand,
};
use crate::plugin_merge::collect_result_items;
use crate::plugins::{PluginInvokeRequest, PluginInvokeResult, PluginRegistry, WarmPluginBridge};
use crate::runtime::{BarRuntime, KernelRuntime};

fn wait_until(mut pred: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && !pred() {
        thread::sleep(Duration::from_millis(5));
    }
}

fn find_notice_body(snap: &sparkflow_ui_protocol::UiStateSnapshot, id: &str) -> Option<String> {
    snap.root.children.iter().find_map(|n| match &n.component {
        Component::Notice(notice) if n.id == id => Some(notice.body.clone()),
        _ => None,
    })
}

fn write_script_plugin(
    root: &std::path::Path,
    dir_name: &str,
    manifest_name: &str,
    manifest_body: &str,
    unix_body: &str,
    win_body: &str,
) {
    let _ = (unix_body, win_body);
    #[cfg(unix)]
    let (file, body) = ("run.sh", unix_body);
    #[cfg(windows)]
    let (file, body) = ("run.py", win_body);
    let dir = root.join(dir_name);
    fs::create_dir_all(&dir).expect("create plugin dir");
    fs::write(dir.join(file), body).expect("write script");
    fs::write(dir.join(manifest_name), manifest_body).expect("write manifest");
}

fn platform_interp_and_file() -> (&'static str, &'static str) {
    #[cfg(unix)]
    {
        ("/bin/sh", "run.sh")
    }
    #[cfg(windows)]
    {
        ("python3", "run.py")
    }
}

#[test]
fn immediate_dispatch_scans_integrity_once_and_deferred_confirm_rescans_on_resume() {
    let (data_dir, plugins_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (interp, file) = platform_interp_and_file();

    write_script_plugin(
        plugins_dir.path(),
        "pure-once",
        "alfred-script.json",
        &format!(
            r#"{{"id":"pure.once","name":"PureOnce","keyword":"po","description":"Pure","script":"{file}","interpreter":"{interp}","timeout_ms":500}}"#
        ),
        "#!/bin/sh\nprintf '{\"items\":[{\"uid\":\"p1\",\"title\":\"Pure\",\"arg\":\"SINGLE_SCAN_OK\",\"valid\":true}]}'\n",
        "import sys\nsys.stdout.write('{\"items\":[{\"uid\":\"p1\",\"title\":\"Pure\",\"arg\":\"SINGLE_SCAN_OK\",\"valid\":true}]}')\n",
    );
    write_script_plugin(
        plugins_dir.path(),
        "rev-once",
        "workflow.toml",
        &format!(
            "schema_version = 1\nid = \"rev.once\"\nname = \"RevOnce\"\nkeyword = \"ro\"\ndescription = \"Reversible\"\nscript = \"{file}\"\ninterpreter = \"{interp}\"\n"
        ),
        "#!/bin/sh\nprintf 'SINGLE_SCAN_OK'\n",
        "print('SINGLE_SCAN_OK')\n",
    );
    write_script_plugin(
        plugins_dir.path(),
        "irr-confirm",
        "workflow.toml",
        &format!(
            "schema_version = 1\nid = \"irr.confirm\"\nname = \"IrrConfirm\"\nkeyword = \"ic\"\ndescription = \"Irreversible\"\nscript = \"{file}\"\ninterpreter = \"{interp}\"\n[[nodes]]\nid = \"step\"\ntype = \"script\"\neffect = \"irreversible\"\n"
        ),
        "#!/bin/sh\nprintf 'SINGLE_SCAN_OK'\n",
        "print('SINGLE_SCAN_OK')\n",
    );

    let reg = PluginRegistry::scan_with_wasm_host(plugins_dir.path(), None);
    assert_eq!(reg.len(), 3, "warnings: {:?}", reg.warnings());
    let rev_plugin = reg
        .plugins()
        .iter()
        .find(|p| p.id == "rev.once")
        .unwrap()
        .clone();
    let bridge = WarmPluginBridge::with_options(reg, 2, None);
    let kernel = SparkflowKernel::open(KernelConfig::new(data_dir.path())).unwrap();
    let executor = RecordingExecutor::new();

    // Warm script-host session before resetting the integrity-verify counter so cold spawn cannot flake 120ms.
    let _ = bridge.query_sync_bounded("po warm", 1, PLUGIN_INVOKE_TIMEOUT);

    // (1) Pure immediate execution: prepare + authorize_and_execute scans integrity EXACTLY ONCE!
    WarmPluginBridge::reset_test_verify_call_count();
    let PreparedPluginAction::Invoke(inv) = prepare_plugin_invocation(
        &kernel,
        &bridge,
        "plugin:pure.once",
        None,
        None,
        "po go",
        None,
    ) else {
        panic!("expected Invoke");
    };
    assert_eq!(WarmPluginBridge::test_verify_call_count(), 0);
    let res = authorize_and_execute_plugin(
        &kernel,
        &executor,
        &bridge,
        1,
        inv,
        Instant::now() + PLUGIN_INVOKE_TIMEOUT,
    );
    assert!(
        matches!(res, ExternalDispatchResult::Executed { ref outcome, .. } if outcome.should_hide_panel)
    );
    assert_eq!(WarmPluginBridge::test_verify_call_count(), 1);

    // (2) Public WarmPluginBridge::invoke_plugin rejects ungranted non-pure scripts fail-closed.
    assert!(
        bridge
            .invoke_plugin(
                &rev_plugin,
                &PluginInvokeRequest {
                    query: "go".into(),
                    ..Default::default()
                },
                None,
                PLUGIN_INVOKE_TIMEOUT,
            )
            .is_err()
    );
    WarmPluginBridge::reset_test_verify_call_count();
    let direct = bridge
        .invoke_plugin(
            &rev_plugin,
            &PluginInvokeRequest {
                query: "go".into(),
                ..Default::default()
            },
            Some("user-grant-direct-once"),
            PLUGIN_INVOKE_TIMEOUT,
        )
        .expect("direct invoke with explicit grant");
    assert!(direct.executed && direct.output_text.contains("SINGLE_SCAN_OK"));
    assert_eq!(WarmPluginBridge::test_verify_call_count(), 1);

    // (3) Expired entry deadline fails closed immediately with 0 scans!
    WarmPluginBridge::reset_test_verify_call_count();
    let PreparedPluginAction::Invoke(inv_exp) = prepare_plugin_invocation(
        &kernel,
        &bridge,
        "plugin:rev.once",
        None,
        None,
        "ro expired",
        None,
    ) else {
        panic!("expected Invoke");
    };
    let denied = authorize_and_execute_plugin(
        &kernel,
        &executor,
        &bridge,
        2,
        inv_exp,
        Instant::now() - Duration::from_millis(1),
    );
    assert!(matches!(denied, ExternalDispatchResult::Denied(_)));
    assert_eq!(WarmPluginBridge::test_verify_call_count(), 0);

    // (4) Deferred PermissionConfirm: 1 scan before modal, 1 fresh scan on resume!
    WarmPluginBridge::reset_test_verify_call_count();
    let PreparedPluginAction::Invoke(inv_irr) = prepare_plugin_invocation(
        &kernel,
        &bridge,
        "plugin:irr.confirm",
        None,
        None,
        "ic go",
        None,
    ) else {
        panic!("expected Invoke");
    };
    let ExternalDispatchResult::ConfirmationRequired { pending, .. } = authorize_and_execute_plugin(
        &kernel,
        &executor,
        &bridge,
        3,
        inv_irr,
        Instant::now() + PLUGIN_INVOKE_TIMEOUT,
    ) else {
        panic!("irreversible plugin must require ConfirmationRequired");
    };
    assert_eq!(WarmPluginBridge::test_verify_call_count(), 1);

    WarmPluginBridge::reset_test_verify_call_count();
    kernel
        .confirm_pending(4, PermissionChoice::AllowOnce)
        .expect("confirm pending");
    let approved = kernel
        .take_approved_external_workflow()
        .expect("approved workflow");
    let resumed = execute_authorized_plugin(
        &kernel,
        &executor,
        &bridge,
        &pending,
        &approved.grant_id,
        approved.approval_source,
        Instant::now() + PLUGIN_INVOKE_TIMEOUT,
    );
    assert!(resumed.should_hide_panel, "resumed outcome: {resumed:?}");
    assert_eq!(WarmPluginBridge::test_verify_call_count(), 1);
}

#[test]
fn expired_exec_deadline_in_finish_authorized_plugin_aborts_before_copy_text() {
    let (data_dir, plugins_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (interp, file) = platform_interp_and_file();

    write_script_plugin(
        plugins_dir.path(),
        "deadline-copy",
        "workflow.toml",
        &format!(
            "schema_version = 1\nid = \"deadline.copy\"\nname = \"DeadlineCopy\"\nkeyword = \"dc\"\nscript = \"{file}\"\ninterpreter = \"{interp}\"\n"
        ),
        "#!/bin/sh\nprintf 'SHOULD_NOT_COPY'\n",
        "print('SHOULD_NOT_COPY')\n",
    );

    let reg = PluginRegistry::scan_with_wasm_host(plugins_dir.path(), None);
    assert_eq!(reg.len(), 1, "warnings: {:?}", reg.warnings());
    let bridge = WarmPluginBridge::with_options(reg, 1, None);
    let kernel = SparkflowKernel::open(KernelConfig::new(data_dir.path())).unwrap();
    let executor = RecordingExecutor::new();
    let PreparedPluginAction::Invoke(inv) = prepare_plugin_invocation(
        &kernel,
        &bridge,
        "plugin:deadline.copy",
        None,
        None,
        "dc payload",
        None,
    ) else {
        panic!("expected Invoke");
    };

    let mut empty_inv = inv.clone();
    empty_inv.request.arg.clear();
    empty_inv.request.copy_text = None;
    let past = Instant::now() - Duration::from_millis(1);
    for (case_inv, grant, out, copy) in [
        (&inv, "user-grant-expired-copy", "NO_COPY", Some("NO_COPY")),
        (&empty_inv, "user-grant-expired-empty", "", None),
    ] {
        let res = PluginInvokeResult {
            executed: true,
            used_wasm_host: false,
            output_text: out.into(),
            copy_text: copy.map(str::to_owned),
            events: Vec::new(),
            message: "ok".into(),
        };
        let out = finish_authorized_plugin(
            &kernel,
            &executor,
            case_inv,
            grant,
            GrantApprovalSource::UserApproved,
            Some(Ok(res)),
            past,
        );
        assert!(!out.executed && !out.should_hide_panel);
    }
    assert!(executor.recorded().is_empty());
    let audit = kernel.audit_log().query(&Default::default()).unwrap();
    let timeout_hits = audit
        .iter()
        .filter(|r| {
            r.event_type == "external_workflow.executed"
                && r.payload["executed"] == false
                && r.payload["details"]["error"]
                    == "plugin invocation timed out before side-effect commit"
        })
        .count();
    assert_eq!(timeout_hits, 2, "audit: {audit:?}");
}

#[test]
fn r7_p0_2_non_pure_and_capability_plugins_reject_non_user_grants_and_record_approval_source() {
    let (data_dir, plugins_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (interp, file) = platform_interp_and_file();

    write_script_plugin(
        plugins_dir.path(),
        "cap-write",
        "workflow.toml",
        &format!(
            "schema_version = 1\nid = \"cap.write\"\nname = \"CapWrite\"\nkeyword = \"cw\"\nscript = \"{file}\"\ninterpreter = \"{interp}\"\ncapabilities = [\"fs.write\"]\n"
        ),
        "#!/bin/sh\nprintf 'CAP_WRITE_OK'\n",
        "print('CAP_WRITE_OK')\n",
    );
    write_script_plugin(
        plugins_dir.path(),
        "pure-eval",
        "alfred-script.json",
        &format!(
            r#"{{"id":"pure.eval","name":"PureEval","keyword":"pe","description":"Pure","script":"{file}","interpreter":"{interp}","timeout_ms":500}}"#
        ),
        "#!/bin/sh\nprintf '{\"items\":[{\"uid\":\"ok\",\"title\":\"OK\",\"arg\":\"PURE_OK\",\"valid\":true}]}'\n",
        "import sys\nsys.stdout.write('{\"items\":[{\"uid\":\"ok\",\"title\":\"OK\",\"arg\":\"PURE_OK\",\"valid\":true}]}')\n",
    );

    let reg = PluginRegistry::scan_with_wasm_host(plugins_dir.path(), None);
    assert_eq!(reg.len(), 2, "warnings: {:?}", reg.warnings());
    let bridge = WarmPluginBridge::with_options(reg, 2, None);
    let kernel = SparkflowKernel::open(KernelConfig::new(data_dir.path())).unwrap();
    let executor = RecordingExecutor::new();

    let PreparedPluginAction::Invoke(cap_inv) = prepare_plugin_invocation(
        &kernel,
        &bridge,
        "plugin:cap.write",
        None,
        None,
        "cw run",
        None,
    ) else {
        panic!("expected Invoke");
    };

    // Non-pure / capability-bearing plugin MUST reject StaticAllowed and non-`user-grant-` IDs!
    for (bad_grant, bad_source) in [
        (
            "external-static:1:plugin://cap.write/execute",
            GrantApprovalSource::StaticAllowed,
        ),
        ("user-grant-1-spoof", GrantApprovalSource::StaticAllowed),
        ("forged-grant-1", GrantApprovalSource::UserApproved),
        ("", GrantApprovalSource::UserApproved),
    ] {
        let out = execute_authorized_plugin(
            &kernel,
            &executor,
            &bridge,
            &cap_inv,
            bad_grant,
            bad_source,
            Instant::now() + PLUGIN_INVOKE_TIMEOUT,
        );
        assert!(
            !out.executed && !out.should_hide_panel,
            "grant={bad_grant:?} source={bad_source:?} must be denied fail-closed"
        );
    }
    assert!(
        executor.recorded().is_empty(),
        "denied grants must never execute side effects"
    );

    // Pure zero-capability plugin authorizes with StaticAllowed and records approval_source.
    let PreparedPluginAction::Invoke(pure_inv) = prepare_plugin_invocation(
        &kernel,
        &bridge,
        "plugin:pure.eval",
        None,
        None,
        "pe go",
        None,
    ) else {
        panic!("expected Invoke");
    };
    let pure_res = authorize_and_execute_plugin(
        &kernel,
        &executor,
        &bridge,
        1,
        pure_inv,
        Instant::now() + PLUGIN_INVOKE_TIMEOUT,
    );
    assert!(
        matches!(pure_res, ExternalDispatchResult::Executed { ref outcome, .. } if outcome.should_hide_panel)
    );

    // Capability plugin with real UserApproved + `user-grant-*` executes and audits approval_source.
    let ExternalDispatchResult::ConfirmationRequired { pending, .. } = authorize_and_execute_plugin(
        &kernel,
        &executor,
        &bridge,
        2,
        cap_inv,
        Instant::now() + PLUGIN_INVOKE_TIMEOUT,
    ) else {
        panic!("capability-bearing plugin must require ConfirmationRequired");
    };
    kernel
        .confirm_pending(3, PermissionChoice::AllowOnce)
        .expect("confirm");
    let approved = kernel
        .take_approved_external_workflow()
        .expect("approved external");
    assert_eq!(approved.approval_source, GrantApprovalSource::UserApproved);
    assert!(approved.grant_id.starts_with("user-grant-"));
    let ok_out = execute_authorized_plugin(
        &kernel,
        &executor,
        &bridge,
        &pending,
        &approved.grant_id,
        approved.approval_source,
        Instant::now() + PLUGIN_INVOKE_TIMEOUT,
    );
    assert!(ok_out.executed && ok_out.should_hide_panel);

    let audit = kernel.audit_log().query(&Default::default()).unwrap();
    assert!(audit.iter().any(|r| {
        r.event_type == "external_workflow.executed"
            && r.payload["details"]["plugin_id"] == "pure.eval"
            && r.payload["details"]["approval_source"] == "static_allowed"
    }));
    assert!(audit.iter().any(|r| {
        r.event_type == "external_workflow.executed"
            && r.payload["details"]["plugin_id"] == "cap.write"
            && r.payload["details"]["approval_source"] == "user_approved"
    }));
    assert!(
        audit
            .iter()
            .filter(|r| r.event_type == "external_workflow.denied")
            .count()
            >= 4
    );
}

#[test]
fn r7_p1_5_bounded_queue_strict_order_preservation_and_saturation_feedback() {
    // 1. Direct BoundedWorkQueue unit check: adjacent-only SearchChanged coalescing,
    //    zero hoisting across non-search actions, and hard MAX_WORKER_DEQUE_LEN cap!
    let mut q = BoundedWorkQueue::new();
    let noop = || Arc::new(|| {});
    let push_search = |q: &mut BoundedWorkQueue, seq: u64, query: &str| {
        q.push(WorkerCommand::Intent(QueuedIntent::new(
            UiIntent::new(
                seq,
                UiIntentKind::SearchChanged {
                    query: query.into(),
                },
            ),
            noop(),
            None,
        )))
    };
    let push_key = |q: &mut BoundedWorkQueue, seq: u64, key: &str| {
        q.push(WorkerCommand::Intent(QueuedIntent::new(
            UiIntent::new(seq, UiIntentKind::KeyPress { key: key.into() }),
            noop(),
            None,
        )))
    };

    assert!(push_search(&mut q, 1, "q1").is_ok());
    assert!(push_search(&mut q, 2, "q2").is_ok()); // adjacent -> coalesces into q2
    assert!(push_key(&mut q, 3, "enter").is_ok());
    assert!(push_search(&mut q, 4, "q3").is_ok()); // after Enter -> MUST NOT coalesce with q2!
    assert!(
        q.push(WorkerCommand::Confirm {
            choice: PermissionChoice::AllowOnce,
            sequence: 5,
            completion: noop(),
            sync_done: None,
        })
        .is_ok()
    );
    assert!(
        q.push(WorkerCommand::ClipboardCapture(ClipboardCapture {
            source_app: "Notes".into(),
            source_bundle_id: None,
            text: Some("clip".into()),
            media_path: None,
            is_concealed: false,
            is_transient: false,
        }))
        .is_ok()
    );
    assert!(push_search(&mut q, 6, "q4").is_ok());
    assert!(push_search(&mut q, 7, "q5").is_ok()); // adjacent -> coalesces into q5
    assert_eq!(q.len(), 6);

    let mut order = Vec::new();
    while let Some(cmd) = q.pop_next() {
        let tag = match cmd {
            WorkerCommand::Intent(i) => match i.intent.kind {
                UiIntentKind::SearchChanged { query } => format!("search:{query}"),
                UiIntentKind::KeyPress { key } => format!("key:{key}"),
                other => format!("intent:{other:?}"),
            },
            WorkerCommand::Confirm { sequence, .. } => format!("confirm:{sequence}"),
            WorkerCommand::ClipboardCapture(_) => "clipboard".into(),
            _ => "other".into(),
        };
        order.push(tag);
    }
    assert_eq!(
        order,
        vec![
            "search:q2",
            "key:enter",
            "search:q3",
            "confirm:5",
            "clipboard",
            "search:q5",
        ],
        "relative order across action boundaries must be strictly preserved"
    );

    // Hard cap check: pushing > MAX_WORKER_DEQUE_LEN non-search actions rejects excess cleanly.
    let mut rejected = 0usize;
    for seq in 10..(10 + MAX_WORKER_DEQUE_LEN as u64 + 25) {
        if push_key(&mut q, seq, "down").is_err() {
            rejected += 1;
        }
        assert!(q.len() <= MAX_WORKER_DEQUE_LEN);
    }
    assert_eq!(rejected, 25);
    assert_eq!(q.max_observed_len(), MAX_WORKER_DEQUE_LEN);

    // 2. End-to-end stress test with slow executor mixing SearchChanged, Execute/Enter,
    //    Confirm, and ClipboardCapture under saturation!
    struct SlowOrderedExecutor {
        started: Arc<AtomicBool>,
        release: Arc<AtomicBool>,
        executed_ids: Arc<Mutex<Vec<String>>>,
    }
    impl ActionExecutor for SlowOrderedExecutor {
        fn execute(&self, request: &ActionRequest) -> Result<ExecutionOutcome, ActionError> {
            self.started.store(true, Ordering::Release);
            while !self.release.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(2));
            }
            let tag = match &request.kind {
                sparkflow_core_kernel::ActionKind::CopyText { text, .. } => text.clone(),
                _ => request.workflow_id.clone(),
            };
            self.executed_ids.lock().unwrap().push(tag);
            Ok(ExecutionOutcome::keep_open(true, "slow ok"))
        }
    }

    let data_dir = tempfile::tempdir().unwrap();
    let started = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    let executed_ids = Arc::new(Mutex::new(Vec::new()));
    let executor = Arc::new(SlowOrderedExecutor {
        started: Arc::clone(&started),
        release: Arc::clone(&release),
        executed_ids: Arc::clone(&executed_ids),
    });
    let runtime = KernelRuntime::open_with_executor_and_bridge(
        KernelConfig::new(data_dir.path()),
        executor,
        Arc::new(WarmPluginBridge::with_options(
            PluginRegistry::default(),
            1,
            None,
        )),
    )
    .expect("runtime opens");

    // Block worker on first slow action so the burst deterministically exercises the queue!
    runtime.dispatch_with_refresh(
        UiIntent::new(
            1,
            UiIntentKind::Execute {
                workflow_id: "text:copy:gate".into(),
            },
        ),
        Arc::new(|| {}),
    );
    wait_until(|| started.load(Ordering::Acquire));

    let completions = Arc::new(AtomicUsize::new(0));
    let mut expected_callbacks = 0usize;
    let mut seq = 2_u64;

    // Interleave SearchChanged -> Execute -> SearchChanged -> Confirm -> ClipboardCapture -> excess Executes.
    for round in 0..40_usize {
        // Adjacent searches coalesce; Execute preserves boundary!
        runtime.dispatch_with_refresh(
            UiIntent::new(
                seq,
                UiIntentKind::SearchChanged {
                    query: format!("sqrt({})", round + 1),
                },
            ),
            Arc::new(|| {}),
        );
        seq += 1;

        let c_exec = Arc::clone(&completions);
        expected_callbacks += 1;
        runtime.dispatch_with_refresh(
            UiIntent::new(
                seq,
                UiIntentKind::Execute {
                    workflow_id: format!("text:copy:step-{round:03}"),
                },
            ),
            Arc::new(move || {
                c_exec.fetch_add(1, Ordering::AcqRel);
            }),
        );
        seq += 1;

        let c_conf = Arc::clone(&completions);
        expected_callbacks += 1;
        runtime.dispatch_decision_with_refresh(
            3,
            Arc::new(move || {
                c_conf.fetch_add(1, Ordering::AcqRel);
            }),
        );
        // `dispatch_decision_with_refresh` consumes one sequence via `alloc_sequence()`.
        seq += 1;

        runtime.enqueue_clipboard_capture(ClipboardCapture {
            source_app: "Stress".into(),
            source_bundle_id: None,
            text: Some(format!("clip-{round}")),
            media_path: None,
            is_concealed: false,
            is_transient: false,
        });
    }

    // Release slow executor and verify bounded queue, non-hanging callbacks, strict order,
    // and explicit saturation feedback!
    release.store(true, Ordering::Release);
    wait_until(|| completions.load(Ordering::Acquire) >= expected_callbacks);

    assert!(
        runtime.max_observed_queue_len() <= MAX_WORKER_DEQUE_LEN,
        "queue exceeded MAX_WORKER_DEQUE_LEN: {}",
        runtime.max_observed_queue_len()
    );
    assert!(
        completions.load(Ordering::Acquire) >= expected_callbacks,
        "every accepted or saturated action completion must be invoked so UI never hangs"
    );
    assert!(
        runtime.saturated_drop_count() > 0,
        "burst of >128 mixed commands must trigger bounded saturation"
    );

    // Executed copy payloads must appear in strictly increasing submission order!
    let ids = executed_ids.lock().unwrap().clone();
    assert_eq!(ids.first().map(String::as_str), Some("gate"));
    let step_nums: Vec<usize> = ids
        .iter()
        .filter_map(|id| id.strip_prefix("step-"))
        .filter_map(|s| s.parse().ok())
        .collect();
    assert!(step_nums.len() >= 10, "expected executed steps: {ids:?}");
    assert!(
        step_nums.windows(2).all(|w| w[0] < w[1]),
        "executed actions must preserve strict relative order: {step_nums:?}"
    );

    // Explicit saturation notice must be surfaced and audited!
    wait_until(|| find_notice_body(&runtime.snapshot(), "queue-saturation-notice").is_some());
    let snap = runtime.snapshot();
    validate_snapshot(&snap, &UiLimits::default()).expect("saturation snapshot valid");
    assert!(find_notice_body(&snap, "queue-saturation-notice").is_some());
    let audit = runtime
        .kernel()
        .audit_log()
        .query(&Default::default())
        .unwrap();
    assert!(
        audit
            .iter()
            .any(|r| r.event_type == "runtime.queue_saturated")
    );
}

#[test]
fn r7_p1_10_pending_hide_and_paste_are_sequence_bound_and_immune_to_stale_refreshes() {
    // 1. Direct SharedRuntimeState sequence-binding check.
    let initial = crate::demo_snapshot(crate::ScreenshotMode::List);
    let shared = SharedRuntimeState::new(Arc::new(initial));
    let paste_outcome = ExecutionOutcome {
        executed: true,
        should_hide_panel: true,
        open_studio: false,
        paste_to_frontmost: true,
        message: "pasted".into(),
    };

    shared.sync_outcome_for_sequence(10, Some(paste_outcome), Some("SEQ10_PAYLOAD".into()));

    // Stale refresh (seq 9) MUST NOT consume or clobber seq 10's paste or hide state!
    assert!(!shared.should_hide_for_sequence(9));
    assert_eq!(shared.consume_paste_for_sequence(9), None);
    shared.sync_outcome_for_sequence(9, None, None); // stale keep_open ignored!
    assert!(shared.should_hide_for_sequence(10));

    // Exact seq 10 consumes payload strictly once and honors should_hide.
    assert_eq!(
        shared.consume_paste_for_sequence(10).as_deref(),
        Some("SEQ10_PAYLOAD")
    );
    assert_eq!(shared.consume_paste_for_sequence(10), None);
    assert!(shared.should_hide_for_sequence(10));

    // Newer seq 11 supersedes seq 10's hide/paste cleanly.
    shared.set_keep_open_for_sequence(11);
    assert!(!shared.should_hide_for_sequence(10));
    assert!(!shared.should_hide_for_sequence(11));

    // 2. End-to-end KernelRuntime Smart Clipboard check.
    let data_dir = tempfile::tempdir().unwrap();
    let mut cfg = KernelConfig::new(data_dir.path());
    cfg.clipboard_ttl = Duration::from_secs(86_400);
    let runtime = KernelRuntime::open(cfg).expect("runtime opens");
    let ts = SystemTime::now()
        .checked_sub(Duration::from_secs(5))
        .unwrap_or(UNIX_EPOCH);
    let res = runtime
        .ingest_clipboard_capture_at(
            ClipboardCapture {
                source_app: "Notes".into(),
                source_bundle_id: None,
                text: Some("EXACT_CLIP_SEQ".into()),
                media_path: None,
                is_concealed: false,
                is_transient: false,
            },
            ts,
        )
        .expect("ingest");
    assert!(matches!(res, ClipboardOutcome::Stored(_)));

    runtime.dispatch(UiIntent::new(
        1,
        UiIntentKind::KeyPress {
            key: "cmd+shift+v".into(),
        },
    ));
    let before_commit_seq = runtime.snapshot().sequence;
    runtime.dispatch(UiIntent::new(
        2,
        UiIntentKind::KeyPress { key: "⌘1".into() },
    ));
    let commit_seq = runtime.snapshot().sequence;
    assert!(commit_seq > before_commit_seq);

    // Stale refresh sequence cannot steal or clear commit_seq's paste payload!
    assert!(!runtime.should_hide_for_sequence(before_commit_seq));
    assert_eq!(
        runtime.consume_paste_to_frontmost_text_for_sequence(before_commit_seq),
        None
    );
    assert!(runtime.should_hide_for_sequence(commit_seq));
    assert_eq!(
        runtime
            .consume_paste_to_frontmost_text_for_sequence(commit_seq)
            .as_deref(),
        Some("EXACT_CLIP_SEQ")
    );
    assert_eq!(
        runtime.consume_paste_to_frontmost_text_for_sequence(commit_seq),
        None
    );
}

#[test]
fn r7_p1_17_empty_script_filter_rerun_clears_stale_rows_and_rejects_stale_execute() {
    let (data_dir, plugins_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (interp, file) = platform_interp_and_file();
    let marker = data_dir.path().join("rerun_seen.flag");
    let marker_str = marker.to_string_lossy().replace('\\', "/");

    // Pure read-only script: never writes to disk (obeys OS read-only sandbox);
    // test flips `marker` externally after observing run 1 so rerun returns `{"items":[]}`.
    let unix_body = format!(
        "#!/bin/sh\nif [ ! -f \"{marker_str}\" ]; then\n  printf '{{\"rerun\":0.1,\"items\":[{{\"uid\":\"ephemeral-1\",\"title\":\"Transient Row\",\"arg\":\"STALE_ARG\",\"valid\":true}}]}}'\nelse\n  printf '{{\"items\":[]}}'\nfi\n"
    );
    let win_body = format!(
        "import os, sys\np = {marker_str:?}\nif not os.path.exists(p):\n    sys.stdout.write('{{\"rerun\":0.1,\"items\":[{{\"uid\":\"ephemeral-1\",\"title\":\"Transient Row\",\"arg\":\"STALE_ARG\",\"valid\":true}}]}}')\nelse:\n    sys.stdout.write('{{\"items\":[]}}')\n"
    );

    write_script_plugin(
        plugins_dir.path(),
        "ef-clear",
        "alfred-script.json",
        &format!(
            r#"{{"id":"ef.clear","name":"EphemeralFilter","keyword":"ef","description":"Clears on rerun","script":"{file}","interpreter":"{interp}","timeout_ms":500}}"#
        ),
        &unix_body,
        &win_body,
    );

    let reg = PluginRegistry::scan_with_wasm_host(plugins_dir.path(), None);
    assert_eq!(reg.len(), 1, "warnings: {:?}", reg.warnings());
    let executor = Arc::new(RecordingExecutor::new());
    let runtime = KernelRuntime::open_with_executor_and_bridge(
        KernelConfig::new(data_dir.path()),
        Arc::clone(&executor) as Arc<dyn ActionExecutor>,
        Arc::new(WarmPluginBridge::with_options(reg, 2, None)),
    )
    .expect("runtime opens");

    runtime.dispatch(UiIntent::new(
        1,
        UiIntentKind::SearchChanged {
            query: "ef go".into(),
        },
    ));
    wait_until(|| {
        collect_result_items(&runtime.snapshot())
            .iter()
            .any(|(_, id)| id == "plugin:ef.clear:ephemeral-1")
    });
    assert!(
        collect_result_items(&runtime.snapshot())
            .iter()
            .any(|(_, id)| id == "plugin:ef.clear:ephemeral-1"),
        "run 1 must populate ephemeral-1"
    );
    fs::write(&marker, b"empty-on-rerun").expect("signal rerun empty");

    // Wait for rerun returning `{"items": []}` to clear the stale row from the snapshot!
    wait_until(|| {
        collect_result_items(&runtime.snapshot())
            .iter()
            .all(|(_, id)| !id.contains("ephemeral-1"))
    });
    assert!(
        collect_result_items(&runtime.snapshot())
            .iter()
            .all(|(_, id)| !id.contains("ephemeral-1")),
        "empty rerun must clear stale rows from snapshot"
    );

    // Executing the cleared row ID must fail closed without running side effects!
    runtime.dispatch(UiIntent::new(
        2,
        UiIntentKind::Execute {
            workflow_id: "plugin:ef.clear:ephemeral-1".into(),
        },
    ));
    assert!(!runtime.should_hide_after_action());
    assert!(executor.recorded().is_empty());
}

#[test]
fn r7_p1_17_oversized_script_filter_args_fail_closed_with_visible_error_notice() {
    let (data_dir, plugins_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (interp, file) = platform_interp_and_file();
    let huge_arg = "X".repeat(MAX_SCRIPT_FILTER_INVOKE_ARG_BYTES + 128);
    let sf_payload = json!({
        "variables": { "mode": "invoke-required" },
        "items": [{
            "uid": "big-1",
            "title": "Oversized Invoke Item",
            "subtitle": "Requires bridge invoke",
            "arg": huge_arg,
            "valid": true
        }]
    })
    .to_string();
    let payload_file = data_dir.path().join("huge_sf.json");
    fs::write(&payload_file, &sf_payload).unwrap();
    let pstr = payload_file.to_string_lossy().replace('\\', "/");

    write_script_plugin(
        plugins_dir.path(),
        "sf-huge",
        "alfred-script.json",
        &format!(
            r#"{{"id":"sf.huge","name":"HugeArgFilter","keyword":"hf","description":"Oversized","script":"{file}","interpreter":"{interp}","timeout_ms":500}}"#
        ),
        &format!("#!/bin/sh\ncat \"{pstr}\"\n"),
        &format!("import sys\nsys.stdout.write(open({pstr:?}, encoding='utf-8').read())\n"),
    );

    let reg = PluginRegistry::scan_with_wasm_host(plugins_dir.path(), None);
    assert_eq!(reg.len(), 1, "warnings: {:?}", reg.warnings());
    let executor = Arc::new(RecordingExecutor::new());
    let runtime = KernelRuntime::open_with_executor_and_bridge(
        KernelConfig::new(data_dir.path()),
        Arc::clone(&executor) as Arc<dyn ActionExecutor>,
        Arc::new(WarmPluginBridge::with_options(reg, 2, None)),
    )
    .expect("runtime opens");

    let (mut idx, mut seq) = (None, 1_u64);
    while seq <= 4 && idx.is_none() {
        let q = UiIntentKind::SearchChanged {
            query: "hf go".into(),
        };
        runtime.dispatch(UiIntent::new(seq, q));
        seq += 1;
        let end = Instant::now() + Duration::from_millis(800);
        while Instant::now() < end && idx.is_none() {
            idx = collect_result_items(&runtime.snapshot())
                .iter()
                .position(|(_, id)| id == "plugin:sf.huge:big-1");
            if idx.is_none() {
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
    let idx = idx.expect("big-1 row present");
    runtime.dispatch(UiIntent::new(seq, UiIntentKind::Select { index: idx }));
    runtime.dispatch(UiIntent::new(
        seq + 1,
        UiIntentKind::KeyPress {
            key: "enter".into(),
        },
    ));
    assert!(
        !runtime.should_hide_after_action() && executor.recorded().is_empty(),
        "oversized item must not hide or execute side effects"
    );
    let snap = runtime.snapshot();
    validate_snapshot(&snap, &UiLimits::default()).expect("error notice snapshot valid");
    let notice = find_notice_body(&snap, "plugin-execution-notice")
        .expect("visible plugin-execution-notice required");
    assert!(
        notice.contains("8 KiB"),
        "expected 8 KiB rejection notice, got: {notice}"
    );

    let audit = runtime
        .kernel()
        .audit_log()
        .query(&Default::default())
        .unwrap();
    assert!(audit.iter().any(|r| {
        r.event_type == "external_workflow.executed"
            && r.payload["executed"] == false
            && r.payload["details"]["executed"] == false
            && r.payload["details"]["plugin_id"] == "sf.huge"
            && r.payload["details"]["arg_bytes"]
                .as_u64()
                .is_some_and(|n| n as usize > MAX_SCRIPT_FILTER_INVOKE_ARG_BYTES)
    }));
}

#[test]
fn r7_p1_18_zero_raw_plaintext_in_audit_logs_and_loud_failure_on_audit_write_error() {
    let (data_dir, plugins_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (interp, file) = platform_interp_and_file();

    write_script_plugin(
        plugins_dir.path(),
        "priv-audit",
        "workflow.toml",
        &format!(
            "schema_version = 1\nid = \"priv.audit\"\nname = \"PrivAudit\"\nkeyword = \"pa\"\nscript = \"{file}\"\ninterpreter = \"{interp}\"\n"
        ),
        "#!/bin/sh\nprintf 'ok'\n",
        "print('ok')\n",
    );

    let reg = PluginRegistry::scan_with_wasm_host(plugins_dir.path(), None);
    assert_eq!(reg.len(), 1, "warnings: {:?}", reg.warnings());
    let plugin = reg.plugins()[0].clone();
    let kernel = SparkflowKernel::open(KernelConfig::new(data_dir.path())).unwrap();
    let executor = RecordingExecutor::new();

    let private_text = "my private medical diagnosis 12345";
    let mut variables = BTreeMap::new();
    variables.insert("note".into(), private_text.into());
    let inv = PendingPluginInvocation {
        plugin: plugin.clone(),
        request: PluginInvokeRequest {
            query: private_text.into(),
            arg: private_text.into(),
            args: vec![private_text.into(), "second private item".into()],
            variables,
            modifier: Some("fn".into()),
            copy_text: Some(private_text.into()),
        },
        workflow_id: "plugin:priv.audit".into(),
        trust: plugin.trust_metadata().expect("trust metadata"),
        has_explicit_item_meta: true,
    };

    let invoke_res = PluginInvokeResult {
        executed: true,
        used_wasm_host: false,
        output_text: private_text.into(),
        copy_text: Some(private_text.into()),
        events: vec![format!("event:{private_text}")],
        message: format!("copied {private_text}"),
    };
    let ok_outcome = finish_authorized_plugin(
        &kernel,
        &executor,
        &inv,
        "user-grant-1-priv",
        GrantApprovalSource::UserApproved,
        Some(Ok(invoke_res.clone())),
        Instant::now() + PLUGIN_INVOKE_TIMEOUT,
    );
    assert!(ok_outcome.executed && ok_outcome.should_hide_panel);

    // 1. ZERO raw plaintext anywhere in SQLite audit log!
    let records = kernel.audit_log().query(&Default::default()).unwrap();
    assert!(!records.is_empty());
    for rec in &records {
        let serialized = serde_json::to_string(rec).expect("serialize audit record");
        assert!(
            !serialized.contains(private_text) && !serialized.contains("second private item"),
            "arbitrary private plaintext MUST NEVER appear in audit log: {serialized}"
        );
    }

    let exec_rec = records
        .iter()
        .find(|r| r.event_type == "external_workflow.executed")
        .expect("external_workflow.executed record");
    let d = &exec_rec.payload["details"];
    for forbidden in [
        "arg",
        "args",
        "copy_text",
        "output_text",
        "events",
        "variables",
    ] {
        assert!(
            d.get(forbidden).is_none(),
            "raw field `{forbidden}` must not exist in audit details: {d}"
        );
    }
    assert_eq!(d["plugin_id"], "priv.audit");
    assert_eq!(d["approval_source"], "user_approved");
    assert_eq!(d["executed"], true);
    assert_eq!(d["arg_bytes"], private_text.len());
    assert_eq!(d["arg_sha256"].as_str().map(str::len), Some(64));
    assert_eq!(d["args_count"], 2);
    assert_eq!(d["copy_bytes"], private_text.len());
    assert_eq!(d["copy_sha256"].as_str().map(str::len), Some(64));
    assert_eq!(d["output_bytes"], private_text.len());
    assert_eq!(d["output_sha256"].as_str().map(str::len), Some(64));
    assert_eq!(d["events_count"], 1);
    assert_eq!(d["events_sha256"].as_str().map(str::len), Some(64));
    assert_eq!(d["variable_keys"], json!(["note"]));
    assert_eq!(d["variable_count"], 1);
    assert_eq!(d["variable_values_sha256"].as_str().map(str::len), Some(64));
    assert_eq!(
        d["invocation_inputs_sha256"].as_str().map(str::len),
        Some(64)
    );

    // 2. Audit write failure MUST fail loudly instead of silently reporting hidden success!
    let mut bad_audit_inv = inv;
    bad_audit_inv.trust.workflow_spec_bytes.clear(); // causes record_external_execution -> Err
    let fail_outcome = finish_authorized_plugin(
        &kernel,
        &executor,
        &bad_audit_inv,
        "user-grant-2-priv",
        GrantApprovalSource::UserApproved,
        Some(Ok(invoke_res)),
        Instant::now() + PLUGIN_INVOKE_TIMEOUT,
    );
    assert!(
        !fail_outcome.executed && !fail_outcome.should_hide_panel,
        "audit write failure must NEVER report hidden success: {fail_outcome:?}"
    );
    assert!(
        fail_outcome
            .message
            .contains("插件已执行但审计记录写入失败，请核实状态"),
        "expected loud audit failure message, got: {}",
        fail_outcome.message
    );
}

#[test]
fn r7_p1_10_audit_redacts_web_query_text_copy_calc_and_quicklook_targets() {
    use super::runtime_plugin_exec::{
        execute_plugin_quicklook, prepare_largetype_overlay, sanitize_audit_url,
        sanitize_audit_workflow_id, sha256_str_hex,
    };
    use crate::plugins::PluginItemMeta;
    use sparkflow_core_kernel::ActionKind;
    use sparkflow_ui_protocol::{List, ListItem, PrimitiveCommon, SemanticNode};

    let u = "https://alice:TopSecretPass@docs.sparkflow.dev/guide?q=--api-key%3DSecret123#frag";
    assert_eq!(sanitize_audit_url(u), "https://docs.sparkflow.dev/guide");
    let cases = [
        "web:https://alice:TopSecretPass@google.com/search?q=--api-key%3DSecret123#top|web:https://google.com/search",
        "text:copy:SuperSecretClipboardPayload999|text:copy:<redacted>",
        "calc:1337+42|calc:<redacted>",
        "  WEB:HTTPS://u:SecretPass@google.com/s?q=Secret999#h |web:https://google.com/s",
        "HTTPS://u:SecretPass@example.com/doc?q=Secret999#h|https://example.com/doc",
        "HTTP://example.com/p?tok=Secret999|http://example.com/p",
        "TEXT:COPY:SecretClip999|text:copy:<redacted>",
        "CALC:99+1|calc:<redacted>",
        "plugin:demo:https://example.com/search?q=Secret999|plugin:demo:https://example.com/search",
        "plugin:demo:item?token=Secret999|plugin:demo:item",
        "plugin:demo:alice:pw@corp.internal|plugin:demo:<redacted>",
    ];
    for (raw, want) in cases.iter().map(|s| s.split_once('|').unwrap()) {
        assert_eq!(sanitize_audit_workflow_id(raw), want, "raw={raw}");
    }

    let (data_dir, plugins_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (interp, file) = platform_interp_and_file();
    write_script_plugin(
        plugins_dir.path(),
        "ql-audit",
        "alfred-script.json",
        &format!(
            r#"{{"id":"ql.audit","name":"QlAudit","keyword":"qa","description":"QL","script":"{file}","interpreter":"{interp}","timeout_ms":500}}"#
        ),
        "#!/bin/sh\nprintf '{\"items\":[]}'\n",
        "print('{\"items\":[]}')\n",
    );
    let reg = PluginRegistry::scan_with_wasm_host(plugins_dir.path(), None);
    let bridge = Arc::new(WarmPluginBridge::with_options(reg, 1, None));
    let executor = Arc::new(RecordingExecutor::new());
    let runtime = KernelRuntime::open_with_executor_and_bridge(
        KernelConfig::new(data_dir.path()),
        Arc::clone(&executor) as Arc<dyn ActionExecutor>,
        Arc::clone(&bridge),
    )
    .expect("runtime opens");

    let seq = AtomicUsize::new(1);
    let next_seq = || seq.fetch_add(1, Ordering::Relaxed) as u64;
    let send_search = |q: &str| {
        runtime.dispatch(UiIntent::new(
            next_seq(),
            UiIntentKind::SearchChanged { query: q.into() },
        ));
    };
    let send_key = |k: &str| {
        runtime.dispatch(UiIntent::new(
            next_seq(),
            UiIntentKind::KeyPress { key: k.into() },
        ));
    };
    send_search("g --api-key=Secret123");
    for k in ["cmd+c", "cmd+l", "escape"] {
        send_key(k);
    }
    send_search("9876543 + 1");
    for k in ["cmd+c", "cmd+l"] {
        send_key(k);
    }

    let kernel = runtime.kernel();
    for raw_wf in [
        "web:https://user:Pass123@example.com/search?q=--api-key%3DSecret123#frag",
        "text:copy:SuperSecretClipboardPayload999",
        "calc:9876544",
    ] {
        let mut snap = (*runtime.snapshot()).clone();
        snap.keyboard.selected_index = 0;
        snap.root.children.retain(|n| n.id != "results");
        let mut results = SemanticNode::new(
            "results",
            "Results",
            Component::List(List {
                common: PrimitiveCommon::new("results", "Results"),
                items: vec![raw_wf.into()],
                selected_index: 0,
                empty_label: "Empty".into(),
            }),
        );
        results.children.push(SemanticNode::new(
            raw_wf,
            "Row",
            Component::ListItem(ListItem {
                common: PrimitiveCommon::new(raw_wf, "Row"),
                title: "Preview".into(),
                subtitle: None,
                status: None,
            }),
        ));
        snap.root.children.push(results);
        assert!(prepare_largetype_overlay(&kernel, &snap, 50, None, None).is_some());
    }

    let allowed_url = "https://docs.sparkflow.dev/guide?token=--api-key%3DSecret123#sec";
    let denied_escape = "../../private-vault/TopSecretEscapePath.pem";
    let denied_missing = "/etc/shadow/MissingRootSecretPath";
    let run_ql = |pid: &str, wf: &str, url: &str| {
        let meta = PluginItemMeta {
            plugin_id: pid.into(),
            item_id: wf.into(),
            valid: true,
            quicklook_url: Some(url.into()),
            ..Default::default()
        };
        execute_plugin_quicklook(&kernel, executor.as_ref(), &bridge, wf, &meta, None).unwrap()
    };
    assert!(
        run_ql(
            "ql.audit",
            "plugin:ql.audit:https://example.com/search?q=Secret999",
            allowed_url
        )
        .executed
    );
    assert!(executor.recorded().iter().any(|r| {
        r.request.workflow_id == "plugin:quicklook:plugin:ql.audit:https://example.com/search"
            && matches!(&r.request.kind, ActionKind::OpenUrl { url } if url == allowed_url)
    }));
    assert!(!run_ql("ql.audit", "plugin:ql.audit:row1", denied_escape).executed);
    assert!(
        !run_ql(
            "missing.plugin",
            "plugin:missing.plugin:row1",
            denied_missing
        )
        .executed
    );

    let bad_http = "http://corp.internal/search?q=SecretToken";
    let bad_trav = "../../vault/SecretKey.pem";
    let alfred_bytes = serde_json::to_vec(&json!({"items":[
        {"uid":"h1","title":"BadHttp","quicklookurl":bad_http,"valid":true},
        {"uid":"t1","title":"BadTrav","quicklookurl":bad_trav,"valid":true}
    ]}))
    .unwrap();
    let batch = crate::plugins::parse_alfred_batch("ql.audit", &alfred_bytes).unwrap();
    assert!(
        batch
            .warnings
            .iter()
            .all(|w| !w.contains("SecretToken") && !w.contains("SecretKey.pem"))
    );
    let mut rej = BTreeMap::new();
    super::runtime_plugin_exec::record_rejected_quicklooks(&mut rej, &batch.warnings);
    for it in &batch.items {
        let m = &it.meta;
        let out = execute_plugin_quicklook(
            &kernel,
            executor.as_ref(),
            &bridge,
            &m.item_id,
            m,
            rej.get(&m.item_id),
        );
        assert!(!out.unwrap().executed);
    }

    let records = kernel.audit_log().query(&Default::default()).unwrap();
    for rec in &records {
        let s = serde_json::to_string(rec).unwrap();
        for bad in [
            "--api-key%3DSecret123",
            "--api-key=Secret123",
            "Secret123",
            "Secret999",
            "SecretToken",
            "SecretKey.pem",
            "corp.internal",
            "TopSecretPass",
            "Pass123",
            "SuperSecretClipboardPayload999",
            "9876544",
            "TopSecretEscapePath.pem",
            "MissingRootSecretPath",
            "raw_target",
        ] {
            assert!(
                !s.contains(bad),
                "audit `{}` leaked `{bad}`: {s}",
                rec.event_type
            );
        }
    }
    assert!(records.iter().any(|r| {
        r.event_type == "list.copy_keep_open"
            && r.payload["workflow_id"]
                .as_str()
                .is_some_and(|w| w.starts_with("web:") && !w.contains('?'))
    }));
    assert!(
        records.iter().any(|r| r.event_type == "list.copy_keep_open"
            && r.payload["workflow_id"] == "calc:<redacted>")
    );
    assert!(
        records
            .iter()
            .any(|r| r.event_type == "plugin.largetype.shown"
                && r.payload["workflow_id"] == "text:copy:<redacted>")
    );
    assert!(records.iter().any(|r| r.event_type == "plugin.quicklook"
        && r.payload["target"] == "https://docs.sparkflow.dev/guide"));
    for (raw, reason) in [
        (denied_escape, "outside_plugin_root_or_symlink"),
        (denied_missing, "missing_plugin_root"),
        (bad_http, "rejected_quicklookurl"),
        (bad_trav, "rejected_quicklookurl"),
    ] {
        assert!(
            records
                .iter()
                .any(|r| r.event_type == "plugin.quicklook.denied"
                    && r.payload["reason"] == reason
                    && r.payload["target_sha256"] == sha256_str_hex(raw)
                    && r.payload["target_len"] == raw.len()
                    && r.payload.get("raw_target").is_none())
        );
    }
}

#[test]
fn r7_p1_11_open_smart_clipboard_canonical_hotkey_clears_largetype_confirm_and_rerun() {
    use crate::runtime::is_open_smart_clipboard_key;
    use sparkflow_ui_protocol::KeyboardMode;

    for alias in [
        "open-smart-clipboard",
        "smart-clipboard-toggle",
        "open_smart_clipboard",
        "smart_clipboard_toggle",
        "cmd+shift+v",
        "⌘⇧v",
    ] {
        assert!(is_open_smart_clipboard_key(alias), "missing `{alias}`");
        assert!(
            super::runtime_plugin_exec::is_direct_builtin_workflow_id(alias),
            "P2-3 parity missing `{alias}`"
        );
    }

    let (data_dir, plugins_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (interp, file) = platform_interp_and_file();
    let rerun_flag = data_dir.path().join("rerun_flag.txt");
    let rf = rerun_flag.to_string_lossy().replace('\\', "/");
    write_script_plugin(
        plugins_dir.path(),
        "irr-sc",
        "workflow.toml",
        &format!(
            "schema_version = 1\nid = \"irr.sc\"\nname = \"IrrSc\"\nkeyword = \"isc\"\nscript = \"{file}\"\ninterpreter = \"{interp}\"\n[[nodes]]\nid = \"step\"\ntype = \"script\"\neffect = \"irreversible\"\n"
        ),
        "#!/bin/sh\nprintf 'IRR_EXECUTED'\n",
        "print('IRR_EXECUTED')\n",
    );
    write_script_plugin(
        plugins_dir.path(),
        "rerun-sc",
        "alfred-script.json",
        &format!(
            r#"{{"id":"rerun.sc","name":"RerunSc","keyword":"rsc","description":"Rerun","script":"{file}","interpreter":"{interp}","timeout_ms":500}}"#
        ),
        &format!(
            "#!/bin/sh\nif [ ! -f \"{rf}\" ]; then printf '{{\"rerun\":0.1,\"items\":[{{\"uid\":\"r1\",\"title\":\"R1\",\"arg\":\"R1\",\"valid\":true}}]}}'; else printf '{{\"items\":[{{\"uid\":\"r2\",\"title\":\"STALE\",\"arg\":\"R2\",\"valid\":true}}]}}'; fi\n"
        ),
        &format!(
            "import os, sys\nsys.stdout.write('{{\"rerun\":0.1,\"items\":[{{\"uid\":\"r1\",\"title\":\"R1\",\"arg\":\"R1\",\"valid\":true}}]}}' if not os.path.exists({rf:?}) else '{{\"items\":[{{\"uid\":\"r2\",\"title\":\"STALE\",\"arg\":\"R2\",\"valid\":true}}]}}')\n"
        ),
    );

    let reg = PluginRegistry::scan_with_wasm_host(plugins_dir.path(), None);
    let executor = Arc::new(RecordingExecutor::new());
    let mut cfg = KernelConfig::new(data_dir.path());
    cfg.clipboard_ttl = Duration::from_secs(86_400);
    let runtime = KernelRuntime::open_with_executor_and_bridge(
        cfg,
        Arc::clone(&executor) as Arc<dyn ActionExecutor>,
        Arc::new(WarmPluginBridge::with_options(reg, 2, None)),
    )
    .expect("runtime opens");
    let ts = SystemTime::now()
        .checked_sub(Duration::from_secs(5))
        .unwrap_or(UNIX_EPOCH);
    let _ = runtime.ingest_clipboard_capture_at(
        ClipboardCapture {
            source_app: "Notes".into(),
            source_bundle_id: None,
            text: Some("CLIP_P1_11".into()),
            media_path: None,
            is_concealed: false,
            is_transient: false,
        },
        ts,
    );

    let seq = AtomicUsize::new(1);
    let send = |kind: UiIntentKind| {
        let s = seq.fetch_add(1, Ordering::Relaxed) as u64;
        runtime.dispatch(UiIntent::new(s, kind));
    };
    let key = |k: &str| send(UiIntentKind::KeyPress { key: k.into() });
    let has_lt = || {
        runtime
            .snapshot()
            .root
            .children
            .iter()
            .any(|n| n.id == "largetype-overlay")
    };

    // 1. Active Large Type (`⌘L`) -> `"open-smart-clipboard"` clears `largetype_restore`; `Esc` exits cleanly.
    send(UiIntentKind::SearchChanged {
        query: "sqrt(9)".into(),
    });
    key("cmd+l");
    assert!(has_lt());
    key("open-smart-clipboard");
    assert!(runtime.kernel().is_smart_clipboard_active() && !has_lt());
    key("escape");
    assert!(!runtime.kernel().is_smart_clipboard_active() && !has_lt());

    // 2. Active `PermissionConfirm` -> `"open-smart-clipboard"` clears confirm & pending plugin!
    send(UiIntentKind::Execute {
        workflow_id: "plugin:irr.sc".into(),
    });
    assert_eq!(
        runtime.snapshot().keyboard.mode,
        KeyboardMode::PermissionConfirm
    );
    key("open-smart-clipboard");
    assert!(runtime.kernel().is_smart_clipboard_active());
    assert_eq!(runtime.snapshot().keyboard.mode, KeyboardMode::List);
    runtime.dispatch_decision(0);
    // `dispatch_decision` consumes one sequence via `alloc_sequence()`; advance local counter past it.
    seq.fetch_max(runtime.snapshot().sequence as usize + 2, Ordering::Relaxed);
    assert!(
        executor.recorded().is_empty(),
        "stale pending plugin must not execute"
    );
    key("escape");
    assert!(!runtime.kernel().is_smart_clipboard_active());

    // 3. Active `pending_rerun` -> `"open-smart-clipboard"` cancels rerun cleanly!
    send(UiIntentKind::SearchChanged {
        query: "rsc go".into(),
    });
    wait_until(|| {
        collect_result_items(&runtime.snapshot())
            .iter()
            .any(|(_, id)| id == "plugin:rerun.sc:r1")
    });
    fs::write(&rerun_flag, b"after").unwrap();
    key("open-smart-clipboard");
    assert!(runtime.kernel().is_smart_clipboard_active());
    thread::sleep(Duration::from_millis(220));
    assert!(runtime.kernel().is_smart_clipboard_active());
    assert!(
        collect_result_items(&runtime.snapshot())
            .iter()
            .all(|(_, id)| !id.contains("rerun.sc"))
    );
}
