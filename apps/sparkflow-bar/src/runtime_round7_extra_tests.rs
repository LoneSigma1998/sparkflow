//! Round 7+ extended hardening & Wave 4C regression tests for `sparkflow-bar` runtime
//! (split from `runtime_round7_tests.rs` per `CARBON-P2-8` to keep every file well below the
//! 1,500-line cap):
//! - `P1-17`: Empty ScriptFilter rerun clears stale rows; oversized args (> 8 KiB) fail closed
//! - `P1-18`: Zero raw plugin plaintext in SQLite audit logs & loud failure on audit write error
//! - `P1-10` / `CARBON-P1-10` / `CARBON-P2-6`: Audit redaction, non-plugin copy payloads, builtins
//! - `P1-11` / `CARBON-P1-11`: Smart Clipboard reset & monotonic sequence on warm batches / reruns

use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::json;
use sparkflow_core_kernel::{
    ActionExecutor, ClipboardCapture, GrantApprovalSource, KernelConfig, RecordingExecutor,
    SparkflowKernel,
};
use sparkflow_ui_protocol::{
    Component, List, ListItem, PrimitiveCommon, SemanticNode, UiIntent, UiIntentKind, UiLimits,
    validate_snapshot,
};

use super::round7_tests::{
    find_notice_body, platform_interp_and_file, wait_until, write_script_plugin,
};
use super::runtime_plugin_exec::{
    MAX_SCRIPT_FILTER_INVOKE_ARG_BYTES, PLUGIN_INVOKE_TIMEOUT, PendingPluginInvocation,
    finish_authorized_plugin, is_direct_builtin_workflow_id, sanitize_audit_workflow_id,
};
use crate::plugin_merge::collect_result_items;
use crate::plugins::{PluginInvokeRequest, PluginInvokeResult, PluginRegistry, WarmPluginBridge};
use crate::runtime::{BarRuntime, KernelRuntime};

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
        execute_plugin_quicklook, prepare_largetype_overlay, sanitize_audit_url, sha256_str_hex,
    };
    use crate::plugins::PluginItemMeta;
    use sparkflow_core_kernel::ActionKind;

    let u = "https://alice:TopSecretPass@docs.sparkflow.dev/guide?q=--api-key%3DSecret123#frag";
    assert_eq!(sanitize_audit_url(u), "https://docs.sparkflow.dev/guide");
    let cases = [
        "web:https://alice:TopSecretPass@google.com/search?q=--api-key%3DSecret123#top|web/https/google.com/search",
        "text:copy:SuperSecretClipboardPayload999|clipboard/copy",
        "calc:1337+42|calc/result",
        "  WEB:HTTPS://u:SecretPass@google.com/s?q=Secret999#h |web/https/google.com/s",
        "HTTPS://u:SecretPass@example.com/doc?q=Secret999#h|web/https/example.com/doc",
        "HTTP://example.com/p?tok=Secret999|web/http/example.com/p",
        "TEXT:COPY:SecretClip999|clipboard/copy",
        "CALC:99+1|calc/result",
        "plugin:demo:https://example.com/search?q=Secret999|plugin:demo:https/example.com/search",
        "plugin:demo:item?token=Secret999|plugin:demo:item",
        "plugin:demo:alice:pw@corp.internal|plugin:demo:corp.internal",
    ];
    for (raw, want) in cases.iter().map(|s| s.split_once('|').unwrap()) {
        let got = sanitize_audit_workflow_id(raw);
        assert_eq!(got, want, "raw={raw}");
        assert!(!got.contains("Secret"), "secret leaked in {got}");
        assert!(!got.contains("pw@"), "userinfo leaked in {got}");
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
        r.request.workflow_id == "plugin:quicklook:plugin:ql.audit:https/example.com/search"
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
                .is_some_and(|w| w.starts_with("web/") && !w.contains('?'))
    }));
    assert!(records.iter().any(
        |r| r.event_type == "list.copy_keep_open" && r.payload["workflow_id"] == "calc/result"
    ));
    assert!(
        records
            .iter()
            .any(|r| r.event_type == "plugin.largetype.shown"
                && r.payload["workflow_id"] == "clipboard/copy")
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
            is_direct_builtin_workflow_id(alias),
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
