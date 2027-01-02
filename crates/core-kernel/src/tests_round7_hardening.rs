//! Regression & contract tests for Round 7 audit findings (`M6N-1`):
//! - `P0-2`: Shared capability sensitivity & effect floor + `GrantApprovalSource`.
//! - `P1-19`: Explicit unverified vs verified signer identity on external workflows.
//! - `P1-7`: Bounded wait-only reaper for detached desktop commands (zero zombies, never kills).
//! - `P1-11`: Canonical Smart Clipboard hotkey intents (`open-smart-clipboard`, `smart-clipboard-toggle`).
//! - `P1-12`: Fail-closed expired/unreadable clipboard verification on Enter, keep-open copy, and
//!   `{clipboard}` snippet expansion while `↑`/`↓` navigation stays zero-blob-read.
//! - `P1-13` & `P1-15`: Zero Core `std::fs::metadata` on untrusted media paths, `.bmp` image
//!   classification, and read-only Windows QuickLook extension allowlist.
//! - `P1-16`: Calendar month navigation focus sync, leap/month-end/today clamping, and invalid
//!   `Enter` refusal.
//! - `P1-20`: $O(n)$ structured redaction + precomputed semantic docs (256 × 4,096 B `< 50ms`).

#[cfg(unix)]
use crate::executor_reaper::PipeTeardownReaper;
use crate::smart_clipboard::SmartClipboardSession;
use crate::smart_clipboard_time::days_from_civil;
use crate::{
    ActionError, ActionKind, ActionRequest, ClipboardCapture, ClipboardDateFilter,
    ClipboardItemKind, ClipboardOutcome, ExecutionEffect, ExternalAuthorization,
    GrantApprovalSource, KernelConfig, PermissionChoice, RecordingExecutor, Snippet,
    SparkflowKernel, TargetPlatform, WorkflowTrustMetadata, build_command_spec_for_platform,
    classify_clipboard_kind, redact_sensitive_text,
};
#[cfg(unix)]
use crate::{CommandSpec, LaunchMode, execute_command_spec};
use sparkflow_core_index::ClipboardSourceFlags;
use sparkflow_ui_protocol::{
    Button, Component, SemanticNode, UiIntent, UiIntentKind, UiLimits, validate_snapshot,
};
use std::{
    fs,
    path::Path,
    sync::Arc,
    thread,
    time::{Duration, Instant, SystemTime},
};
use tempfile::tempdir;

fn long_ttl_config(dir: &Path) -> KernelConfig {
    let mut config = KernelConfig::new(dir);
    config.clipboard_ttl = Duration::from_secs(180 * 86_400);
    config
}

fn find_node<'a>(root: &'a SemanticNode, id: &str) -> Option<&'a SemanticNode> {
    if root.id == id {
        return Some(root);
    }
    for child in &root.children {
        if let Some(found) = find_node(child, id) {
            return Some(found);
        }
    }
    None
}

fn list_row_ids(snapshot: &sparkflow_ui_protocol::UiStateSnapshot) -> Vec<String> {
    let Some(list) = find_node(&snapshot.root, "results") else {
        return Vec::new();
    };
    list.children.iter().map(|node| node.id.clone()).collect()
}

// ---------------------------------------------------------------------------
// P0-2: Shared Capability Sensitivity, Effect Floor & GrantApprovalSource
// ---------------------------------------------------------------------------

#[test]
fn r7_p0_2_external_capability_sensitivity_floor_and_approval_source() {
    let dir = tempdir().expect("tempdir");
    let kernel = SparkflowKernel::open(KernelConfig::new(dir.path())).expect("kernel opens");
    let verified = WorkflowTrustMetadata::external(
        "acme.verified",
        "v1",
        b"workflow-spec-v1".to_vec(),
        serde_json::json!({ "lock": "sha256:abc" }),
    )
    .with_verified_signature(true);

    // 1. Pure zero-capability verified workflow gets StaticAllowed with external-static grant_id.
    let pure_auth = kernel
        .authorize_external_workflow(
            1,
            "plugin:acme.pure:eval",
            &verified,
            ExecutionEffect::Pure,
            "plugin://acme.pure/eval",
            serde_json::json!({ "expr": "1+1" }),
        )
        .expect("pure authorizes");
    assert!(matches!(
        pure_auth,
        ExternalAuthorization::Authorized {
            ref grant_id,
            approval_source: GrantApprovalSource::StaticAllowed,
            ..
        } if grant_id.starts_with("external-static:")
    ));

    // 2. `fs.delete` declared with `sensitive: false` + `Pure` MUST floor to `Irreversible`,
    //    NEVER receive `external-static`, and ALWAYS require user confirmation!
    let fs_delete_trust = verified
        .clone()
        .with_sensitive(false)
        .with_capabilities(["fs.delete"]);
    let auth_delete = kernel
        .authorize_external_workflow(
            2,
            "plugin:acme.cleaner:delete",
            &fs_delete_trust,
            ExecutionEffect::Pure,
            "plugin://acme.cleaner/delete",
            serde_json::json!({ "target": "/tmp/demo" }),
        )
        .expect("fs.delete triggers confirmation");
    assert!(matches!(
        auth_delete,
        ExternalAuthorization::ConfirmationRequired { .. }
    ));

    // Confirm with ScopedTrust -> UserApproved with user-grant-* and floored Irreversible effect.
    kernel
        .confirm_pending(3, PermissionChoice::ScopedTrust)
        .expect("confirm fs.delete");
    let approved = kernel
        .take_approved_external_workflow()
        .expect("approved handoff");
    assert_eq!(approved.approval_source, GrantApprovalSource::UserApproved);
    assert!(approved.grant_id.starts_with("user-grant-"));
    assert_eq!(approved.effect, ExecutionEffect::Irreversible);

    // Reusing the ScopedTrust grant reports UserApproved (never StaticAllowed).
    let reused = kernel
        .authorize_external_workflow(
            4,
            "plugin:acme.cleaner:delete",
            &fs_delete_trust,
            ExecutionEffect::Pure,
            "plugin://acme.cleaner/delete",
            serde_json::json!({ "target": "/tmp/demo" }),
        )
        .expect("reused user grant");
    assert!(matches!(
        reused,
        ExternalAuthorization::Authorized {
            ref grant_id,
            approval_source: GrantApprovalSource::UserApproved,
            ..
        } if grant_id.starts_with("user-grant-")
    ));

    // 3. Inherently sensitive capabilities passed ONLY inside raw_parameters also force confirmation.
    for (idx, cap) in [
        "fs.delete.tree",
        "net.http",
        "net.socket.tcp",
        "fs.write",
        "process.exec",
        "shell.exec.bash",
        "clipboard.write",
        "keychain.read",
        "system.lock",
    ]
    .into_iter()
    .enumerate()
    {
        let seq = 10 + (idx as u64) * 2;
        let auth = kernel
            .authorize_external_workflow(
                seq,
                &format!("plugin:acme.cap{idx}:run"),
                &verified,
                ExecutionEffect::Pure,
                &format!("plugin://acme.cap{idx}/{cap}"),
                serde_json::json!({ "capabilities": [cap] }),
            )
            .expect("sensitive capability authorizes into confirmation");
        assert!(
            matches!(auth, ExternalAuthorization::ConfirmationRequired { .. }),
            "capability `{cap}` with sensitive=false MUST require confirmation"
        );
        kernel
            .confirm_pending(seq + 1, PermissionChoice::Reject)
            .expect("reject pending");
    }
}

// ---------------------------------------------------------------------------
// P1-19: Explicit Unverified vs Verified Signer Identity
// ---------------------------------------------------------------------------

#[test]
fn r7_p1_19_unverified_external_signer_is_explicit_and_requires_confirmation() {
    let dir = tempdir().expect("tempdir");
    let kernel = SparkflowKernel::open(KernelConfig::new(dir.path())).expect("kernel opens");

    // Default `WorkflowTrustMetadata::external` has `verified_signature == false`.
    let unverified = WorkflowTrustMetadata::external(
        "spoofed.trusted.vendor",
        "v1",
        b"local-plugin-v1".to_vec(),
        serde_json::json!({ "lock": "local" }),
    );
    assert!(!unverified.verified_signature);

    // 1. Reversible unverified local plugin MUST require explicit user confirmation (never silent).
    let rev = kernel
        .authorize_external_workflow(
            1,
            "plugin:local.rev:run",
            &unverified,
            ExecutionEffect::Reversible,
            "plugin://local.rev/run",
            serde_json::json!({ "op": "edit" }),
        )
        .expect("unverified reversible requires confirm");
    assert!(matches!(
        rev,
        ExternalAuthorization::ConfirmationRequired { .. }
    ));

    // Broker signature must explicitly record `unverified-local` and `"unverified:<signer>"`.
    let sig = kernel
        .external_broker_signature("unverified:spoofed.trusted.vendor", "v1", false)
        .expect("unverified broker created");
    assert_eq!(sig.algorithm, "unverified-local");
    assert_eq!(sig.signer, "unverified:spoofed.trusted.vendor");

    // Confirm with ScopedTrust -> grant bound strictly to unverified identity.
    kernel
        .confirm_pending(2, PermissionChoice::ScopedTrust)
        .expect("confirm unverified");
    let approved = kernel
        .take_approved_external_workflow()
        .expect("approved unverified");
    assert_eq!(approved.approval_source, GrantApprovalSource::UserApproved);

    // 2. Capability-bearing unverified plugin claiming `Pure` MUST ALSO require confirmation!
    let cap_unverified = unverified.clone().with_capabilities(["fs.read"]);
    let cap_auth = kernel
        .authorize_external_workflow(
            3,
            "plugin:local.cap:read",
            &cap_unverified,
            ExecutionEffect::Pure,
            "plugin://local.cap/read",
            serde_json::json!({ "path": "readme" }),
        )
        .expect("capability-bearing unverified requires confirm");
    assert!(matches!(
        cap_auth,
        ExternalAuthorization::ConfirmationRequired { .. }
    ));
    kernel
        .confirm_pending(4, PermissionChoice::Reject)
        .expect("reject");

    // 3. Already-prefixed `unverified:dev.local` is not double-prefixed; invalid forms fail closed.
    let prefixed = WorkflowTrustMetadata::external(
        "unverified:dev.local",
        "v1",
        b"spec".to_vec(),
        serde_json::json!({ "lock": "1" }),
    );
    let _ = kernel
        .authorize_external_workflow(
            5,
            "plugin:local.pref:run",
            &prefixed,
            ExecutionEffect::Pure,
            "plugin://local.pref/run",
            serde_json::json!({}),
        )
        .expect("pure zero-cap unverified");
    let pref_sig = kernel
        .external_broker_signature("unverified:dev.local", "v1", false)
        .expect("prefixed broker");
    assert_eq!(pref_sig.signer, "unverified:dev.local");
    assert_eq!(pref_sig.algorithm, "unverified-local");

    for bad_trust in [
        WorkflowTrustMetadata::external(
            "unverified:",
            "v1",
            b"s".to_vec(),
            serde_json::json!({"k": 1}),
        ),
        WorkflowTrustMetadata::external(
            "unverified:sparkflow.builtin",
            "v1",
            b"s".to_vec(),
            serde_json::json!({"k": 1}),
        ),
        WorkflowTrustMetadata::external(
            "unverified:dev.local",
            "v1",
            b"s".to_vec(),
            serde_json::json!({"k": 1}),
        )
        .with_verified_signature(true),
    ] {
        assert!(
            kernel
                .authorize_external_workflow(
                    6,
                    "plugin:bad:run",
                    &bad_trust,
                    ExecutionEffect::Pure,
                    "plugin://bad/run",
                    serde_json::json!({}),
                )
                .is_err()
        );
    }

    // 4. `record_external_execution` audits explicit unverified signer & flag.
    kernel
        .record_external_execution(
            "plugin:local.rev:run",
            &unverified,
            crate::ExecutionOutcome::hidden("ok"),
            serde_json::json!({}),
        )
        .expect("record unverified execution");
    let records = kernel
        .audit_log()
        .query(&sparkflow_core_audit::AuditQuery::with_event_type(
            "external_workflow.executed",
        ))
        .expect("query audit");
    assert_eq!(
        records[0].payload["signer"],
        "unverified:spoofed.trusted.vendor"
    );
    assert_eq!(records[0].payload["verified_signature"], false);
}

// ---------------------------------------------------------------------------
// P1-7: Bounded Wait-Only Reaper for Detached Desktop Commands
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn r7_p1_7_detached_unix_commands_reap_cleanly_with_zero_zombies_and_never_kill() {
    let dir = tempdir().expect("tempdir");
    let marker = dir.path().join("detached-completed.txt");

    // 1. Short-lived detached commands through `execute_command_spec` return promptly and get reaped.
    let global = PipeTeardownReaper::global().expect("global reaper");
    let before_reaped = global.detached_reaped_count();
    let start = Instant::now();
    for _ in 0..3 {
        let spec = CommandSpec {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), "sleep 0.04".into()],
            stdin: None,
            env: Vec::new(),
            current_dir: None,
            launch_mode: LaunchMode::Detached,
        };
        execute_command_spec(&spec).expect("detached spawn succeeds");
    }
    assert!(
        start.elapsed() < Duration::from_millis(500),
        "detached commands must not block caller waiting for exit"
    );

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if global.detached_reaped_count() >= before_reaped + 3
            && global.detached_pending_count() == 0
        {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        global.detached_reaped_count() >= before_reaped + 3,
        "expected >= {} detached reaped, got {}",
        before_reaped + 3,
        global.detached_reaped_count()
    );
    assert_eq!(global.detached_pending_count(), 0);

    // 2. Wait-only guarantee: a child that sleeps 150ms then writes a marker file MUST NOT
    //    be killed by the reaper, must finish writing its marker, and must leave no zombie.
    let isolated = PipeTeardownReaper::with_capacity(8).expect("isolated reaper");
    let child = std::process::Command::new("/bin/sh")
        .args([
            "-c",
            &format!("sleep 0.15 && printf ok > '{}'", marker.display()),
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn detached child");
    let pid = child.id();
    let reservation = isolated
        .reserve_detached_slot()
        .expect("reserve detached slot");
    reservation.enqueue_detached(child);

    let reap_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < reap_deadline {
        if isolated.detached_reaped_count() >= 1 && isolated.detached_pending_count() == 0 {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(isolated.detached_reaped_count(), 1);
    assert_eq!(isolated.detached_pending_count(), 0);
    assert_eq!(
        fs::read_to_string(&marker).expect("detached child must complete without being killed"),
        "ok"
    );

    // Confirm PID is no longer a zombie (`Z`) in the process table.
    let ps = std::process::Command::new("ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .output()
        .expect("ps check");
    let stat = String::from_utf8_lossy(&ps.stdout);
    assert!(
        !stat.trim().starts_with('Z'),
        "reaped detached pid {pid} must not be a zombie (stat={stat:?})"
    );
}

// ---------------------------------------------------------------------------
// P1-11: Canonical Smart Clipboard Hotkey Intent
// ---------------------------------------------------------------------------

#[test]
fn r7_p1_11_canonical_smart_clipboard_intents_open_reliably() {
    let dir = tempdir().expect("tempdir");
    let kernel = SparkflowKernel::open(long_ttl_config(dir.path())).expect("kernel opens");

    let mut seq = 1_u64;
    for intent in [
        UiIntentKind::KeyPress {
            key: "open-smart-clipboard".into(),
        },
        UiIntentKind::KeyPress {
            key: "smart-clipboard-toggle".into(),
        },
        UiIntentKind::KeyPress {
            key: "OPEN-SMART-CLIPBOARD".into(),
        },
        UiIntentKind::Execute {
            workflow_id: "open-smart-clipboard".into(),
        },
        UiIntentKind::Execute {
            workflow_id: "smart-clipboard-toggle".into(),
        },
    ] {
        kernel
            .dispatch(UiIntent::new(seq, UiIntentKind::Dismiss))
            .expect("dismiss");
        seq += 1;
        assert!(!kernel.is_smart_clipboard_active());

        kernel
            .dispatch(UiIntent::new(seq, intent))
            .expect("canonical intent opens smart clipboard");
        seq += 1;
        assert!(
            kernel.is_smart_clipboard_active(),
            "canonical intent must activate Smart Clipboard"
        );
    }
}

// ---------------------------------------------------------------------------
// P1-12: Fail-Closed Expired/Unreadable Clipboard Across Enter, Copy & Snippet
// ---------------------------------------------------------------------------

#[test]
fn r7_p1_12_expired_and_unreadable_clipboard_fail_closed_with_zero_nav_blob_reads() {
    let dir = tempdir().expect("tempdir");
    let mut cfg = KernelConfig::new(dir.path());
    cfg.clipboard_ttl = Duration::from_secs(2);
    let recorder = Arc::new(RecordingExecutor::new());
    let kernel = SparkflowKernel::open_with_executor(cfg, recorder.clone()).expect("kernel opens");

    let ClipboardOutcome::Stored(rec_enter) = kernel
        .clipboard()
        .capture_text(
            "Notes",
            "ephemeral-enter-secret",
            ClipboardSourceFlags::default(),
        )
        .expect("capture rec_enter")
    else {
        panic!("expected stored");
    };
    let ClipboardOutcome::Stored(rec_copy) = kernel
        .clipboard()
        .capture_text(
            "Notes",
            "ephemeral-copy-secret",
            ClipboardSourceFlags::default(),
        )
        .expect("capture rec_copy")
    else {
        panic!("expected stored");
    };
    let ClipboardOutcome::Stored(rec_pinned_deleted) = kernel
        .clipboard()
        .capture_text(
            "Notes",
            "pinned-blob-deleted",
            ClipboardSourceFlags::default(),
        )
        .expect("capture pinned")
    else {
        panic!("expected stored");
    };
    kernel
        .clipboard()
        .pin(&rec_pinned_deleted.id)
        .expect("pin record");
    kernel
        .add_snippet(Snippet {
            id: "clip_tpl".into(),
            keyword: ":clip".into(),
            group: "work".into(),
            template: "Expanded: {clipboard}".into(),
        })
        .expect("add snippet");

    // Open Smart Clipboard while all entries are still alive.
    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::KeyPress {
                key: "open-smart-clipboard".into(),
            },
        ))
        .expect("open smart clipboard");
    let reads_after_open = kernel.clipboard_blob_read_count();

    // Arrow navigation MUST perform 0 blob reads! (Returns cleanly to row 0 = pinned entry.)
    let mut seq = 2_u64;
    for key in ["Down", "Down", "Up", "Up"] {
        kernel
            .dispatch(UiIntent::new(
                seq,
                UiIntentKind::KeyPress { key: key.into() },
            ))
            .expect("nav");
        seq += 1;
    }
    assert_eq!(
        kernel.clipboard_blob_read_count(),
        reads_after_open,
        "↑/↓ navigation must perform zero blob reads"
    );

    // Wait past the 2s TTL so non-pinned entries expire AND delete the pinned entry's blob on disk!
    thread::sleep(Duration::from_millis(2_150));
    let _ = kernel.blob_store().destroy(&sparkflow_core_index::BlobRef {
        id: rec_pinned_deleted.id.clone(),
        kind: sparkflow_core_index::BlobKind::Original,
        expires_at: None,
    });

    // 1. Keep-open copy (`cmd+c` / `ctrl+c`) on the pinned-but-deleted-blob entry (row 0) fails closed.
    kernel
        .dispatch(UiIntent::new(
            seq,
            UiIntentKind::KeyPress {
                key: "cmd+c".into(),
            },
        ))
        .expect("cmd+c on unreadable blob");
    seq += 1;
    assert!(
        recorder.recorded().is_empty(),
        "must NOT copy stale cached text"
    );
    assert!(kernel.take_pending_paste_text().is_none());
    assert!(
        find_node(&kernel.snapshot().root, "sc-notice").is_some(),
        "must surface honest expired/unavailable notice"
    );
    assert!(
        !list_row_ids(&kernel.snapshot()).contains(&format!("clipboard:{}", rec_pinned_deleted.id)),
        "unreadable pinned record must be evicted from list"
    );

    // Re-seed one short-TTL entry, open Smart Clipboard while live, let it expire, then test Enter.
    let ClipboardOutcome::Stored(rec_enter_2) = kernel
        .clipboard()
        .capture_text(
            "Notes",
            "expires-before-enter",
            ClipboardSourceFlags::default(),
        )
        .expect("capture rec_enter_2")
    else {
        panic!("expected stored");
    };
    kernel
        .dispatch(UiIntent::new(
            seq,
            UiIntentKind::KeyPress {
                key: "open-smart-clipboard".into(),
            },
        ))
        .expect("reopen while live");
    seq += 1;
    assert!(list_row_ids(&kernel.snapshot()).contains(&format!("clipboard:{}", rec_enter_2.id)));
    thread::sleep(Duration::from_millis(2_150));

    // 2. Pressing `Enter` on expired entry fails closed (no paste, no executor call, evicted, notice).
    kernel
        .dispatch(UiIntent::new(
            seq,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("enter on expired entry");
    seq += 1;
    assert!(
        recorder.recorded().is_empty(),
        "Enter must NOT copy expired text"
    );
    assert!(kernel.take_pending_paste_text().is_none());
    assert!(find_node(&kernel.snapshot().root, "sc-notice").is_some());
    assert!(!list_row_ids(&kernel.snapshot()).contains(&format!("clipboard:{}", rec_enter_2.id)));

    // 3. Pressing `Enter` AND `ctrl+shift+c` on `{clipboard}` snippet when all clipboard entries
    //    have expired MUST refuse to expand stale cached clipboard text!
    let _ = (rec_enter, rec_copy);
    let rows = list_row_ids(&kernel.snapshot());
    let snippet_idx = rows
        .iter()
        .position(|id| id == "snippet:clip_tpl")
        .expect("snippet row remains visible");
    kernel
        .dispatch(UiIntent::new(
            seq,
            UiIntentKind::Select { index: snippet_idx },
        ))
        .expect("select snippet");
    seq += 1;
    kernel
        .dispatch(UiIntent::new(
            seq,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("enter on snippet with expired clipboard");
    seq += 1;
    assert!(
        recorder.recorded().is_empty(),
        "Enter on {{clipboard}} snippet must NOT expand expired text"
    );
    assert!(kernel.take_pending_paste_text().is_none());
    assert!(find_node(&kernel.snapshot().root, "sc-notice").is_some());

    kernel
        .dispatch(UiIntent::new(
            seq,
            UiIntentKind::KeyPress {
                key: "ctrl+shift+c".into(),
            },
        ))
        .expect("ctrl+shift+c on snippet with expired clipboard");
    assert!(
        recorder.recorded().is_empty(),
        "keep-open copy on {{clipboard}} snippet must NOT expand expired text"
    );
}

// ---------------------------------------------------------------------------
// P1-13 & P1-15: Zero Core fs::metadata, .bmp Image, Read-Only Windows QuickLook
// ---------------------------------------------------------------------------

#[test]
fn r7_p1_13_and_p1_15_zero_core_metadata_bmp_image_and_readonly_windows_quicklook() {
    let dir = tempdir().expect("tempdir");
    let bmp_file = dir.path().join("capture.bmp");
    fs::write(&bmp_file, vec![0x42_u8; 12_345]).expect("write bmp fixture");

    // 1. `.bmp` classifies as Image and Core MUST NOT call `std::fs::metadata` on the path.
    assert_eq!(
        classify_clipboard_kind("text/plain", None, Some(&bmp_file)),
        ClipboardItemKind::Image
    );
    let kernel = SparkflowKernel::open(long_ttl_config(dir.path())).expect("kernel opens");
    let ClipboardOutcome::Stored(record) = kernel
        .ingest_clipboard_capture(ClipboardCapture {
            source_app: "Preview".into(),
            source_bundle_id: None,
            text: None,
            media_path: Some(bmp_file.clone()),
            is_concealed: false,
            is_transient: false,
        })
        .expect("ingest bmp")
    else {
        panic!("expected stored bmp");
    };
    assert_eq!(record.content_type, "image/bmp");
    assert_ne!(record.byte_len, 12_345);

    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::KeyPress {
                key: "open-smart-clipboard".into(),
            },
        ))
        .expect("open smart clipboard");
    let snap = kernel.snapshot();
    // Detail resource list shows `record.byte_len`, NOT disk file size 12.1 KB (`12_345`).
    let snap_json = serde_json::to_string(&*snap).expect("serialize");
    assert!(snap_json.contains("image/bmp"));
    assert!(
        !snap_json.contains("12.1 KB"),
        "Core must NOT stat untrusted clipboard media path via fs::metadata"
    );

    // 2. Windows QuickLook allows read-only previewable extensions and rejects executables/scripts.
    for safe_path in [
        r"C:\Users\demo\capture.bmp",
        r"C:\Users\demo\photo.png",
        r"C:\Users\demo\report.pdf",
        r"C:\Users\demo\notes.txt",
        r"C:\Users\demo\demo.mp4",
    ] {
        let req = ActionRequest {
            workflow_id: format!("quicklook:{safe_path}"),
            kind: ActionKind::QuickLook {
                path: safe_path.into(),
            },
            effect: ExecutionEffect::Pure,
        };
        assert!(
            build_command_spec_for_platform(&req, TargetPlatform::Windows).is_ok(),
            "safe Windows QuickLook path must succeed: {safe_path}"
        );
    }

    for dangerous_path in [
        r"C:\Users\demo\payload.exe",
        r"C:\Users\demo\shortcut.lnk",
        r"C:\Users\demo\script.bat",
        r"C:\Users\demo\script.cmd",
        r"C:\Users\demo\run.ps1",
        r"C:\Users\demo\macro.vbs",
        r"C:\Users\demo\code.js",
        r"C:\Users\demo\app.hta",
        r"C:\Users\demo\installer.msi",
        r"C:\Users\demo\screensaver.scr",
        r"C:\Users\demo\legacy.com",
        r"C:\Users\demo\link.url",
        r"C:\Users\demo\page.html",
        r"C:\Users\demo\vector.svg",
        r"C:\Users\demo\macros.docm",
        r"C:\Users\demo\README",
        r"C:\Users\demo\photo.png.",
        r"C:\Users\demo\photo.png ",
        r"C:\Users\demo\photo.png:evil.exe",
    ] {
        let req = ActionRequest {
            workflow_id: format!("quicklook:{dangerous_path}"),
            kind: ActionKind::QuickLook {
                path: dangerous_path.into(),
            },
            effect: ExecutionEffect::Pure,
        };
        let err = build_command_spec_for_platform(&req, TargetPlatform::Windows)
            .expect_err("dangerous Windows QuickLook path MUST fail closed");
        assert!(
            matches!(err, ActionError::UnsupportedCommand(_)),
            "expected UnsupportedCommand for `{dangerous_path}`, got {err:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// P1-16: Calendar Month Navigation Focus Sync & Invalid Enter Refusal
// ---------------------------------------------------------------------------

#[test]
fn r7_p1_16_calendar_month_nav_syncs_focus_clamps_and_refuses_invalid_enter() {
    // 1. Unit-level deterministic checks for leap years, month-end clamping, and today clamping.
    // Fix "today" = 2024-03-31 (leap year) -> prev month MUST clamp 31 -> 29 (2024-02-29)!
    let mut session = SmartClipboardSession {
        timezone: crate::smart_clipboard_time::LocalTimezone::FixedOffset(0),
        refreshed_at_secs: (days_from_civil(2024, 3, 31) * 86_400 + 3_600) as u64,
        ..Default::default()
    };
    session.ensure_calendar_initialized();
    assert_eq!(session.calendar_focused_day, Some((2024, 3, 31)));
    session.step_calendar_month(-1);
    assert_eq!((session.calendar_year, session.calendar_month), (2024, 2));
    assert_eq!(session.calendar_focused_day, Some((2024, 2, 29)));

    // Non-leap year: today = 2025-03-31 -> prev month MUST clamp 31 -> 28 (2025-02-28)!
    let mut non_leap = SmartClipboardSession {
        timezone: crate::smart_clipboard_time::LocalTimezone::FixedOffset(0),
        refreshed_at_secs: (days_from_civil(2025, 3, 31) * 86_400 + 3_600) as u64,
        ..Default::default()
    };
    non_leap.ensure_calendar_initialized();
    non_leap.step_calendar_month(-1);
    assert_eq!(non_leap.calendar_focused_day, Some((2025, 2, 28)));

    // Returning to current month clamps focused day to today (never focuses future day)!
    let mut ret_today = SmartClipboardSession {
        timezone: crate::smart_clipboard_time::LocalTimezone::FixedOffset(0),
        refreshed_at_secs: (days_from_civil(2026, 3, 10) * 86_400 + 3_600) as u64,
        calendar_year: 2026,
        calendar_month: 2,
        calendar_focused_day: Some((2026, 2, 25)),
        ..Default::default()
    };
    ret_today.step_calendar_month(1);
    assert_eq!(
        (ret_today.calendar_year, ret_today.calendar_month),
        (2026, 3)
    );
    assert_eq!(ret_today.calendar_focused_day, Some((2026, 3, 10)));

    // Future month clears focus so `valid_visible_focused_day()` returns None.
    ret_today.step_calendar_month(1);
    assert_eq!(
        (ret_today.calendar_year, ret_today.calendar_month),
        (2026, 4)
    );
    assert_eq!(ret_today.calendar_focused_day, None);
    assert_eq!(ret_today.valid_visible_focused_day(), None);

    // 2. End-to-end kernel flow: prev-month -> immediate Enter selects visible month, plus ±1/±7.
    let dir = tempdir().expect("tempdir");
    let kernel = SparkflowKernel::open(long_ttl_config(dir.path())).expect("kernel opens");
    let limits = UiLimits::default();
    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::KeyPress {
                key: "open-smart-clipboard".into(),
            },
        ))
        .expect("open smart clipboard");
    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::Execute {
                workflow_id: "sc:toggle:date".into(),
            },
        ))
        .expect("open calendar");
    let init = kernel.smart_clipboard_state().expect("state");
    let (exp_prev_y, exp_prev_m) = if init.calendar_month == 1 {
        (init.calendar_year - 1, 12)
    } else {
        (init.calendar_year, init.calendar_month - 1)
    };

    // Navigate prev-month (using short alias `sc:cal:prev`) -> focus syncs into visible prev month.
    kernel
        .dispatch(UiIntent::new(
            3,
            UiIntentKind::Execute {
                workflow_id: "sc:cal:prev".into(),
            },
        ))
        .expect("prev month");
    let prev = kernel.smart_clipboard_state().expect("prev state");
    assert_eq!(
        (prev.calendar_year, prev.calendar_month),
        (exp_prev_y, exp_prev_m)
    );
    let (fy, fm, fd) = prev
        .calendar_focused_day
        .expect("synced focus in prev month");
    assert_eq!((fy, fm), (exp_prev_y, exp_prev_m));

    // Snapshot highlights the synced focused button in the visible month.
    let prev_snap = kernel.snapshot();
    validate_snapshot(&prev_snap, &limits).expect("prev snapshot validates");
    let focused_id = format!("sc-cal-day-{fy:04}-{fm:02}-{fd:02}");
    let focused_node = find_node(&prev_snap.root, &focused_id).expect("focused day button");
    assert!(matches!(
        &focused_node.component,
        Component::Button(Button {
            kind: sparkflow_ui_protocol::ButtonKind::Primary,
            ..
        })
    ));

    // Step ±1 / ±7 from synced focus (`alt+left`, `alt+right`, `alt+up`, `alt+down`).
    kernel
        .dispatch(UiIntent::new(
            4,
            UiIntentKind::KeyPress {
                key: "alt+left".into(),
            },
        ))
        .expect("alt+left");
    kernel
        .dispatch(UiIntent::new(
            5,
            UiIntentKind::KeyPress {
                key: "alt+right".into(),
            },
        ))
        .expect("alt+right");
    assert_eq!(
        kernel
            .smart_clipboard_state()
            .expect("s")
            .calendar_focused_day,
        Some((fy, fm, fd))
    );

    // Immediate `Enter` selects the focused day in the visible previous month (never off-screen).
    kernel
        .dispatch(UiIntent::new(
            6,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("enter selects visible month day");
    let after_enter = kernel.smart_clipboard_state().expect("after enter");
    assert!(!after_enter.calendar_visible);
    assert_eq!(
        after_enter.date_filter,
        ClipboardDateFilter::CustomDay {
            year: fy,
            month: fm,
            day: fd,
        }
    );

    // Reopen calendar, advance to future month (`sc:cal:next` twice), and verify Enter refuses!
    kernel
        .dispatch(UiIntent::new(
            7,
            UiIntentKind::Execute {
                workflow_id: "sc:toggle:date".into(),
            },
        ))
        .expect("reopen calendar");
    kernel
        .dispatch(UiIntent::new(
            8,
            UiIntentKind::Execute {
                workflow_id: "sc:cal:next".into(),
            },
        ))
        .expect("back to current month");
    kernel
        .dispatch(UiIntent::new(
            9,
            UiIntentKind::Execute {
                workflow_id: "sc:cal:next".into(),
            },
        ))
        .expect("advance to future month");
    let future_state = kernel.smart_clipboard_state().expect("future state");
    assert_eq!(future_state.calendar_focused_day, None);
    let filter_before = future_state.date_filter;

    kernel
        .dispatch(UiIntent::new(
            10,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("enter on future month refuses cleanly");
    let after_refused = kernel.smart_clipboard_state().expect("after refused");
    assert!(
        after_refused.calendar_visible,
        "calendar stays open on refused Enter"
    );
    assert_eq!(after_refused.date_filter, filter_before);
    assert!(find_node(&kernel.snapshot().root, "sc-notice").is_some());
}

// ---------------------------------------------------------------------------
// P1-20: Sub-50ms Semantic Search Across 256 × 4,096-Byte Single-Line Records
// ---------------------------------------------------------------------------

#[test]
fn r7_p1_20_semantic_search_256x4096_single_line_records_is_fast_and_redacted() {
    // 1. Direct O(n) redaction check on a 4,096-byte single-line string.
    let mut single_line = "alpha beta gamma delta ".repeat(170);
    single_line.push_str("password=TopSecretVaultPass999 Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456 ");
    while single_line.len() < 4_096 {
        single_line.push('x');
    }
    let redact_start = Instant::now();
    let redacted = redact_sensitive_text(&single_line);
    assert!(
        redact_start.elapsed() < Duration::from_millis(20),
        "single-line 4 KiB redaction took {:?}",
        redact_start.elapsed()
    );
    assert!(!redacted.contains("TopSecretVaultPass999"));
    assert!(!redacted.contains("abc123def456"));
    assert!(redacted.contains("[REDACTED]"));

    // 2. Seed 256 × 4,096-byte single-line records into Smart Clipboard.
    let dir = tempdir().expect("tempdir");
    let kernel = SparkflowKernel::open(long_ttl_config(dir.path())).expect("kernel opens");
    let filler = "lorem ipsum dolor sit amet consectetur adipiscing elit ".repeat(73);
    let mut target_id = String::new();
    let now = SystemTime::now();
    for idx in 0..256_u64 {
        let mut text = if idx == 128 {
            format!("quarterly architecture review milestone notes token=HiddenLeakXYZ999 {filler}")
        } else {
            format!("record-{idx:03} routine operational telemetry summary {filler}")
        };
        text.truncate(4_096);
        let ClipboardOutcome::Stored(record) = kernel
            .clipboard()
            .capture_text_at(
                "Notes",
                &text,
                ClipboardSourceFlags::default(),
                now - Duration::from_secs(300 - idx),
            )
            .expect("capture 4k record")
        else {
            panic!("expected stored");
        };
        if idx == 128 {
            target_id = format!("clipboard:{}", record.id);
        }
    }

    // Open Smart Clipboard (hydrates and precomputes all 256 redacted semantic docs).
    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::KeyPress {
                key: "open-smart-clipboard".into(),
            },
        ))
        .expect("open smart clipboard");

    // Measure live semantic search across all 256 × 4,096-byte records -> MUST be `< 50ms` even in debug!
    let search_start = Instant::now();
    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::SearchChanged {
                query: "?quarterly architecture review".into(),
            },
        ))
        .expect("semantic search");
    let elapsed = search_start.elapsed();
    assert!(
        elapsed < Duration::from_millis(50),
        "256 x 4096-byte semantic search took {:?} (budget < 50ms)",
        elapsed
    );
    let ids = list_row_ids(&kernel.snapshot());
    assert_eq!(
        ids.first().map(String::as_str),
        Some(target_id.as_str()),
        "target record must rank #1"
    );

    // Negative control: searching for the redacted secret value MUST yield 0 matches.
    kernel
        .dispatch(UiIntent::new(
            3,
            UiIntentKind::SearchChanged {
                query: "?HiddenLeakXYZ999".into(),
            },
        ))
        .expect("secret search");
    assert!(
        list_row_ids(&kernel.snapshot()).is_empty(),
        "redacted secret value must never match in semantic search"
    );
}

// ---------------------------------------------------------------------------
// P1-4: Normalized Capability Aliases & Expanded Floors (No StaticAllowed)
// ---------------------------------------------------------------------------

#[test]
fn r7_p1_4_normalized_capability_aliases_never_auto_approve_via_static_allowed() {
    let dir = tempdir().expect("tempdir");
    let kernel = SparkflowKernel::open(KernelConfig::new(dir.path())).expect("kernel opens");
    // Verified signature enables `Policy.allow_reversible = true` on external broker.
    let verified = WorkflowTrustMetadata::external(
        "acme.verified.publisher",
        "v1",
        b"workflow-spec-p1-4".to_vec(),
        serde_json::json!({ "lock": "sha256:p1-4" }),
    )
    .with_verified_signature(true)
    .with_sensitive(false);

    let pairs: &[(&str, &str, ExecutionEffect)] = &[
        ("filesystem", "write", ExecutionEffect::Reversible),
        ("filesystem", "delete", ExecutionEffect::Irreversible),
        ("file", "delete", ExecutionEffect::Irreversible),
        ("net", "ws", ExecutionEffect::Irreversible),
        ("net", "tcp", ExecutionEffect::Irreversible),
        ("network", "write", ExecutionEffect::Irreversible),
        ("http", "post", ExecutionEffect::Irreversible),
        ("process", "spawn", ExecutionEffect::Reversible),
        ("shell", "run", ExecutionEffect::Reversible),
        ("secret", "read", ExecutionEffect::Reversible),
        ("payment", "charge", ExecutionEffect::Irreversible),
        ("publish", "package", ExecutionEffect::Irreversible),
    ];

    let mut seq = 1_u64;
    let mut check_confirm = |cap: &str, expected: ExecutionEffect, in_params: bool| {
        let (trust, params) = if in_params {
            (verified.clone(), serde_json::json!({ "capability": cap }))
        } else {
            (
                verified.clone().with_capabilities([cap]),
                serde_json::json!({ "alias": cap }),
            )
        };
        let auth = kernel
            .authorize_external_workflow(
                seq,
                &format!("plugin:acme.a{seq}:run"),
                &trust,
                ExecutionEffect::Pure,
                &format!("plugin://acme.a/c-{seq}"),
                params,
            )
            .expect("aliased cap enters confirmation");
        assert!(
            matches!(auth, ExternalAuthorization::ConfirmationRequired { .. }),
            "`{cap}` must confirm"
        );
        seq += 1;
        kernel
            .confirm_pending(seq, PermissionChoice::AllowOnce)
            .expect("confirm");
        let ok = kernel.take_approved_external_workflow().expect("approved");
        assert_eq!(ok.approval_source, GrantApprovalSource::UserApproved);
        assert_eq!(ok.effect, expected, "floor mismatch for `{cap}`");
        seq += 1;
    };

    for (lhs, rhs, expected) in pairs {
        for sep in ['.', '_', '-', ':', '/'] {
            check_confirm(&format!("{lhs}{sep}{rhs}"), *expected, false);
        }
    }
    for (cap, expected) in [
        ("exfiltrate", ExecutionEffect::Irreversible),
        ("exfiltration.upload", ExecutionEffect::Irreversible),
        ("credential_get", ExecutionEffect::Reversible),
        ("password:read", ExecutionEffect::Reversible),
        ("script/run", ExecutionEffect::Reversible),
    ] {
        check_confirm(cap, expected, true);
    }

    for benign in ["fs.read", "file.read", "filesystem.read", "pure.compute"] {
        let trust = verified.clone().with_capabilities([benign]);
        let auth = kernel
            .authorize_external_workflow(
                seq,
                &format!("plugin:acme.b{seq}:run"),
                &trust,
                ExecutionEffect::Pure,
                &format!("plugin://acme.b/c-{seq}"),
                serde_json::json!({ "cap": benign }),
            )
            .expect("benign verified cap authorizes");
        assert!(matches!(
            auth,
            ExternalAuthorization::Authorized {
                approval_source: GrantApprovalSource::StaticAllowed,
                ..
            }
        ));
        seq += 1;
    }
}
