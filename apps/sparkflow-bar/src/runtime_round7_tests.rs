//! Round 7 hardening unit & stress tests for `sparkflow-bar` runtime (`M6N-7A`):
//! - `P0-2`: Fail-closed `GrantApprovalSource` enforcement & audit provenance
//! - `P1-5`: Strictly bounded FIFO queue, adjacent-only search coalescing, saturation feedback
//! - `P1-10`: Sequence-bound `pending_hide` & `pending_paste` immunity to stale refreshes
//! - `P1-17`: Empty ScriptFilter rerun clears stale rows; oversized args (> 8 KiB) fail closed
//! - `P1-18`: Zero raw plugin plaintext in SQLite audit logs & loud failure on audit write error

use std::fs;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sparkflow_core_kernel::{
    ActionError, ActionExecutor, ActionRequest, ClipboardCapture, ClipboardOutcome,
    ExecutionOutcome, GrantApprovalSource, KernelConfig, PermissionChoice, RecordingExecutor,
    SparkflowKernel,
};
use sparkflow_ui_protocol::{Component, UiIntent, UiIntentKind, UiLimits, validate_snapshot};

use super::runtime_plugin_exec::{
    ExternalDispatchResult, PLUGIN_INVOKE_TIMEOUT, PreparedPluginAction,
    authorize_and_execute_plugin, execute_authorized_plugin, finish_authorized_plugin,
    prepare_plugin_invocation,
};
use super::runtime_queue::{
    BoundedWorkQueue, MAX_WORKER_DEQUE_LEN, QueuedIntent, SharedRuntimeState, WorkerCommand,
};
use crate::plugins::{PluginInvokeRequest, PluginInvokeResult, PluginRegistry, WarmPluginBridge};
use crate::runtime::{BarRuntime, KernelRuntime};

pub(super) fn wait_until(mut pred: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline && !pred() {
        thread::sleep(Duration::from_millis(5));
    }
}

pub(super) fn find_notice_body(
    snap: &sparkflow_ui_protocol::UiStateSnapshot,
    id: &str,
) -> Option<String> {
    snap.root.children.iter().find_map(|n| match &n.component {
        Component::Notice(notice) if n.id == id => Some(notice.body.clone()),
        _ => None,
    })
}

pub(super) fn write_script_plugin(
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

pub(super) fn platform_interp_and_file() -> (&'static str, &'static str) {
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
            is_transient: true,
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
