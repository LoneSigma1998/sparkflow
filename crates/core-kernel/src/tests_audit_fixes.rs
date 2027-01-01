//! Regression tests for Codex GPT 6.3 Max Audit findings:
//! P1-1 (canonical SHA-256 trust binding), P1-2 (Smart Clipboard delete confirmation),
//! P1-5 (shell-free Windows CommandSpec), P1-6 (LaunchMode exit-status & timeout enforcement),
//! P2-1 (minimalist Smart Clipboard placeholder), and P0-2 (bounded in-memory preview cache).

use super::*;
use crate::kernel_helpers::{
    BUILTIN_POLICY_VERSION, BUILTIN_SIGNER, authorization_request_with_metadata,
    build_trust_binding, is_valid_sha256_digest, validate_authorization_request,
};
use crate::smart_clipboard::{MAX_PREVIEW_CACHE_ENTRIES, SmartClipboardPreviewCache};
use sparkflow_core_capability::EffectClass;
use sparkflow_core_index::{BlobKind, BlobRef};
use sparkflow_ui_protocol::{
    Component, KeyboardMode, UiIntent, UiIntentKind, UiLimits, validate_snapshot,
};
use std::time::Duration;
use tempfile::tempdir;

#[test]
fn p1_1_canonical_trust_binding_uses_sha256_and_rejects_empty_fields() {
    let builtin = WorkflowTrustMetadata::builtin();
    let req_trash = authorization_request_with_metadata("system.empty_trash", &builtin)
        .expect("system.empty_trash request");
    let req_trash_again = authorization_request_with_metadata("system.empty_trash", &builtin)
        .expect("deterministic repeat");
    let req_clip_a = authorization_request_with_metadata("clipboard:destroy:rec-a", &builtin)
        .expect("clipboard destroy a");
    let req_clip_b = authorization_request_with_metadata("clipboard:destroy:rec-b", &builtin)
        .expect("clipboard destroy b");

    // Deterministic SHA-256 digests; never hardcoded `"builtin:m1"`.
    assert_eq!(req_trash.workflow_hash, req_trash_again.workflow_hash);
    assert_eq!(
        req_trash.dependency_lock_hash,
        req_trash_again.dependency_lock_hash
    );
    for req in [&req_trash, &req_clip_a, &req_clip_b] {
        assert!(
            is_valid_sha256_digest(&req.workflow_hash),
            "bad workflow_hash: {}",
            req.workflow_hash
        );
        assert!(
            is_valid_sha256_digest(&req.dependency_lock_hash),
            "bad dependency_lock_hash: {}",
            req.dependency_lock_hash
        );
        assert_ne!(req.workflow_hash, "builtin:m1");
        assert_ne!(req.dependency_lock_hash, "builtin:m1");
        assert_eq!(req.signer, BUILTIN_SIGNER);
        assert_eq!(req.policy_version, BUILTIN_POLICY_VERSION);
        assert!(
            matches!(&req.capability.parameters, serde_json::Value::Object(m) if !m.is_empty()),
            "parameters must be a non-empty JSON object: {:?}",
            req.capability.parameters
        );
    }

    // Distinct actions/resources yield distinct canonical SHA-256 workflow hashes.
    assert_ne!(req_trash.workflow_hash, req_clip_a.workflow_hash);
    assert_ne!(req_clip_a.workflow_hash, req_clip_b.workflow_hash);
    assert_eq!(req_clip_a.resource, "clipboard://record/rec-a");
    assert_eq!(req_clip_a.effect, EffectClass::Irreversible);

    // Distinct package lock metadata yields distinct dependency_lock_hash.
    let pkg_meta = WorkflowTrustMetadata {
        signer: "acme.workflows".into(),
        policy_version: "v1".into(),
        dependency_lock_metadata: serde_json::json!({
            "package": "acme.cleanup",
            "version": "1.2.3",
            "lock_digest": "deadbeef"
        }),
    };
    let req_pkg = authorization_request_with_metadata("workflow:cleanup", &pkg_meta)
        .expect("package workflow request");
    assert_ne!(req_pkg.dependency_lock_hash, req_trash.dependency_lock_hash);
    assert_eq!(req_pkg.signer, "acme.workflows");

    // Negative controls: empty/missing/hardcoded trust binding fields MUST fail closed!
    assert!(authorization_request_with_metadata("", &builtin).is_err());
    assert!(authorization_request_with_metadata("clipboard:destroy:../evil", &builtin).is_err());
    assert!(
        authorization_request_with_metadata(
            "workflow:x",
            &WorkflowTrustMetadata {
                signer: " ".into(),
                ..builtin.clone()
            }
        )
        .is_err()
    );
    assert!(
        authorization_request_with_metadata(
            "workflow:x",
            &WorkflowTrustMetadata {
                policy_version: "".into(),
                ..builtin.clone()
            }
        )
        .is_err()
    );
    assert!(
        authorization_request_with_metadata(
            "workflow:x",
            &WorkflowTrustMetadata {
                dependency_lock_metadata: serde_json::json!({}),
                ..builtin.clone()
            }
        )
        .is_err()
    );

    let mut bad = req_trash.clone();
    bad.workflow_hash = "builtin:m1".into();
    assert!(validate_authorization_request(&bad).is_err());
    assert!(build_trust_binding(&bad).is_err());

    let mut bad = req_trash.clone();
    bad.dependency_lock_hash = String::new();
    assert!(validate_authorization_request(&bad).is_err());

    let mut bad = req_trash.clone();
    bad.capability.parameters = serde_json::json!({});
    assert!(validate_authorization_request(&bad).is_err());

    let mut bad = req_trash.clone();
    bad.signer = String::new();
    assert!(validate_authorization_request(&bad).is_err());

    let mut bad = req_trash.clone();
    bad.policy_version = String::new();
    assert!(validate_authorization_request(&bad).is_err());

    let mut bad = req_trash;
    bad.resource = "clipboard://record/*".into();
    assert!(validate_authorization_request(&bad).is_err());
}

#[test]
fn p1_2_smart_clipboard_delete_requires_confirmation_and_isolates_grants_per_record() {
    let dir = tempdir().expect("tempdir");
    let mut config = KernelConfig::new(dir.path());
    config.clipboard_ttl = Duration::from_secs(86_400);
    let kernel = SparkflowKernel::open(config).expect("kernel opens");
    let limits = UiLimits::default();

    let now = std::time::SystemTime::now();
    let ClipboardOutcome::Stored(rec_a) = kernel
        .ingest_clipboard_capture_at(
            ClipboardCapture {
                source_app: "Notes".into(),
                source_bundle_id: None,
                text: Some("first-record-keep-safe".into()),
                media_path: None,
                is_concealed: false,
                is_transient: false,
            },
            now - Duration::from_secs(60),
        )
        .expect("store a")
    else {
        panic!("expected stored a");
    };
    let ClipboardOutcome::Stored(rec_b) = kernel
        .ingest_clipboard_capture_at(
            ClipboardCapture {
                source_app: "Notes".into(),
                source_bundle_id: None,
                text: Some("second-record-delete-target".into()),
                media_path: None,
                is_concealed: false,
                is_transient: false,
            },
            now,
        )
        .expect("store b")
    else {
        panic!("expected stored b");
    };

    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::KeyPress {
                key: "cmd+shift+v".into(),
            },
        ))
        .expect("open smart clipboard");

    // 1. Trigger delete on rec_b -> enters PermissionConfirm without touching vault/blob.
    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::KeyPress {
                key: "delete".into(),
            },
        ))
        .expect("delete triggers confirm");
    assert_eq!(
        kernel.snapshot().keyboard.mode,
        KeyboardMode::PermissionConfirm
    );
    assert_eq!(
        kernel
            .clipboard()
            .paste_plain_text(&rec_b.id)
            .expect("rec_b intact before decision"),
        "second-record-delete-target"
    );

    // 2. Deny via PermissionDecision { allowed: false } -> rec_b & blob stay intact!
    kernel
        .dispatch(UiIntent::new(
            3,
            UiIntentKind::PermissionDecision { allowed: false },
        ))
        .expect("deny delete");
    assert_eq!(kernel.snapshot().keyboard.mode, KeyboardMode::List);
    assert_eq!(
        kernel
            .clipboard()
            .paste_plain_text(&rec_b.id)
            .expect("rec_b intact after deny"),
        "second-record-delete-target"
    );

    // 3. Re-trigger delete on rec_b and grant ScopedTrust -> destroys rec_b + blob.
    kernel
        .dispatch(UiIntent::new(
            4,
            UiIntentKind::KeyPress {
                key: "delete".into(),
            },
        ))
        .expect("re-enter confirm");
    kernel
        .confirm_pending(5, PermissionChoice::ScopedTrust)
        .expect("scoped trust deletes rec_b");
    assert!(kernel.clipboard().paste_plain_text(&rec_b.id).is_err());
    assert!(
        kernel
            .blob_store()
            .get(&BlobRef {
                id: rec_b.id.clone(),
                kind: BlobKind::Original,
                expires_at: Some(rec_b.expires_at),
            })
            .is_err()
    );
    assert_eq!(
        kernel
            .clipboard()
            .paste_plain_text(&rec_a.id)
            .expect("rec_a untouched"),
        "first-record-keep-safe"
    );

    // 4. ScopedTrust bound to `clipboard://record/<rec_b>` MUST NOT auto-approve `rec_a`!
    kernel
        .dispatch(UiIntent::new(
            6,
            UiIntentKind::KeyPress {
                key: "delete".into(),
            },
        ))
        .expect("delete rec_a still requires confirmation");
    assert_eq!(
        kernel.snapshot().keyboard.mode,
        KeyboardMode::PermissionConfirm,
        "grant for rec_b must not authorize rec_a"
    );
    assert_eq!(
        kernel
            .clipboard()
            .paste_plain_text(&rec_a.id)
            .expect("rec_a still intact"),
        "first-record-keep-safe"
    );
    validate_snapshot(&kernel.snapshot(), &limits).expect("confirm snapshot valid");
    kernel
        .audit_log()
        .verify_chain()
        .expect("audit chain valid");
}

#[test]
fn p1_5_windows_command_specs_never_use_cmd_and_block_shell_injection() {
    let windows_requests = [
        ActionRequest {
            workflow_id: "app:C:\\Program Files\\App\\app.exe".into(),
            kind: ActionKind::OpenApp {
                path: "C:\\Program Files\\App\\app.exe".into(),
            },
            effect: ExecutionEffect::Reversible,
        },
        ActionRequest {
            workflow_id: "app:C:\\Tools\\tool.COM".into(),
            kind: ActionKind::OpenApp {
                path: "C:\\Tools\\tool.COM".into(),
            },
            effect: ExecutionEffect::Reversible,
        },
        ActionRequest {
            workflow_id: "app:C:\\Users\\demo\\Shortcut.lnk".into(),
            kind: ActionKind::OpenApp {
                path: "C:\\Users\\demo\\Shortcut.lnk".into(),
            },
            effect: ExecutionEffect::Reversible,
        },
        ActionRequest {
            workflow_id: "file:C:\\Users\\demo\\doc.pdf".into(),
            kind: ActionKind::OpenFile {
                path: "C:\\Users\\demo\\doc.pdf".into(),
            },
            effect: ExecutionEffect::Reversible,
        },
        ActionRequest {
            workflow_id: "quicklook:C:\\Users\\demo\\photo.png".into(),
            kind: ActionKind::QuickLook {
                path: "C:\\Users\\demo\\photo.png".into(),
            },
            effect: ExecutionEffect::Pure,
        },
        ActionRequest {
            workflow_id: "file:reveal:C:\\Users\\demo\\doc.pdf".into(),
            kind: ActionKind::RevealFile {
                path: "C:\\Users\\demo\\doc.pdf".into(),
            },
            effect: ExecutionEffect::Reversible,
        },
        ActionRequest {
            workflow_id: "file:open_terminal:C:\\Users\\demo".into(),
            kind: ActionKind::OpenTerminal {
                dir: "C:\\Users\\demo".into(),
            },
            effect: ExecutionEffect::Reversible,
        },
        ActionRequest {
            workflow_id: "web:https://example.com/search?a=1&calc".into(),
            kind: ActionKind::OpenUrl {
                url: "https://example.com/search?a=1&calc".into(),
            },
            effect: ExecutionEffect::Reversible,
        },
        ActionRequest {
            workflow_id: "file:trash:C:\\Users\\demo\\old.txt".into(),
            kind: ActionKind::TrashFile {
                path: "C:\\Users\\demo\\old.txt".into(),
            },
            effect: ExecutionEffect::Irreversible,
        },
        ActionRequest {
            workflow_id: "text:copy:hello".into(),
            kind: ActionKind::CopyText {
                text: "hello & calc".into(),
                label: "text".into(),
            },
            effect: ExecutionEffect::Pure,
        },
        ActionRequest {
            workflow_id: "system.lock_screen".into(),
            kind: ActionKind::SystemCommand {
                command: "system.lock_screen".into(),
            },
            effect: ExecutionEffect::Reversible,
        },
        ActionRequest {
            workflow_id: "system.sleep".into(),
            kind: ActionKind::SystemCommand {
                command: "system.sleep".into(),
            },
            effect: ExecutionEffect::Reversible,
        },
        ActionRequest {
            workflow_id: "system.toggle_mute".into(),
            kind: ActionKind::SystemCommand {
                command: "system.toggle_mute".into(),
            },
            effect: ExecutionEffect::Reversible,
        },
        ActionRequest {
            workflow_id: "system.empty_trash".into(),
            kind: ActionKind::SystemCommand {
                command: "system.empty_trash".into(),
            },
            effect: ExecutionEffect::Irreversible,
        },
        ActionRequest {
            workflow_id: "system.quit_application".into(),
            kind: ActionKind::SystemCommand {
                command: "system.quit_application".into(),
            },
            effect: ExecutionEffect::Reversible,
        },
    ];

    for req in &windows_requests {
        let spec = build_command_spec_for_platform(req, TargetPlatform::Windows)
            .expect("valid windows spec")
            .expect("command spec");
        let prog_lower = spec.program.to_ascii_lowercase();
        assert!(
            prog_lower != "cmd" && prog_lower != "cmd.exe" && !prog_lower.ends_with("\\cmd.exe"),
            "Windows CommandSpec must never invoke cmd.exe: {spec:?}"
        );
        assert!(
            spec.args.iter().all(|arg| !arg.eq_ignore_ascii_case("cmd")
                && !arg.eq_ignore_ascii_case("cmd.exe")
                && !arg.eq_ignore_ascii_case("/c")),
            "Windows CommandSpec args must never chain cmd /C: {spec:?}"
        );
    }

    // OpenTerminal on Windows uses powershell.exe with current_dir and ZERO user string in argv.
    let term = build_command_spec_for_platform(
        &ActionRequest {
            workflow_id: "file:open_terminal:C:\\Users\\demo".into(),
            kind: ActionKind::OpenTerminal {
                dir: "C:\\Users\\demo".into(),
            },
            effect: ExecutionEffect::Reversible,
        },
        TargetPlatform::Windows,
    )
    .expect("term spec")
    .expect("spec");
    assert_eq!(term.program, "powershell.exe");
    assert_eq!(term.args, vec!["-NoLogo", "-NoExit", "-NoProfile"]);
    assert_eq!(term.current_dir.as_deref(), Some("C:\\Users\\demo"));
    assert_eq!(term.launch_mode, LaunchMode::Detached);

    // OpenUrl on Windows uses explorer.exe directly (never cmd.exe).
    let url_spec = build_command_spec_for_platform(
        &ActionRequest {
            workflow_id: "web:https://example.com/?q=1&calc".into(),
            kind: ActionKind::OpenUrl {
                url: "https://example.com/?q=1&calc".into(),
            },
            effect: ExecutionEffect::Reversible,
        },
        TargetPlatform::Windows,
    )
    .expect("url spec")
    .expect("spec");
    assert_eq!(url_spec.program, "explorer.exe");
    assert_eq!(url_spec.args, vec!["https://example.com/?q=1&calc"]);

    // Shell metacharacters MUST be rejected fail-closed across all Windows path actions!
    for injected in [
        "C:\\Users\\a&calc",
        "C:\\Users\\a|whoami",
        "C:\\Users\\a^b",
        "C:\\Users\\%PATH%\\x",
        "C:\\Users\\a;calc",
        "C:\\Users\\a`id`",
    ] {
        for kind in [
            ActionKind::OpenApp {
                path: injected.into(),
            },
            ActionKind::OpenFile {
                path: injected.into(),
            },
            ActionKind::QuickLook {
                path: injected.into(),
            },
            ActionKind::RevealFile {
                path: injected.into(),
            },
            ActionKind::OpenTerminal {
                dir: injected.into(),
            },
            ActionKind::TrashFile {
                path: injected.into(),
            },
        ] {
            let req = ActionRequest {
                workflow_id: "test".into(),
                kind,
                effect: ExecutionEffect::Reversible,
            };
            assert!(
                build_command_spec_for_platform(&req, TargetPlatform::Windows).is_err(),
                "expected shell injection payload to fail closed: {injected}"
            );
        }
    }
}

#[test]
fn p1_6_launch_mode_surfaces_sync_exit_failures_and_enforces_timeouts() {
    // 1. Verify LaunchMode classification for synchronous vs detached actions across all platforms.
    for platform in [
        TargetPlatform::MacOs,
        TargetPlatform::Windows,
        TargetPlatform::Linux,
    ] {
        let copy = build_command_spec_for_platform(
            &ActionRequest {
                workflow_id: "text:copy:hi".into(),
                kind: ActionKind::CopyText {
                    text: "hi".into(),
                    label: "t".into(),
                },
                effect: ExecutionEffect::Pure,
            },
            platform,
        )
        .expect("copy")
        .expect("spec");
        assert_eq!(
            copy.launch_mode,
            LaunchMode::WaitWithTimeout(DEFAULT_SYNC_TIMEOUT)
        );

        let sys = build_command_spec_for_platform(
            &ActionRequest {
                workflow_id: "system.lock_screen".into(),
                kind: ActionKind::SystemCommand {
                    command: "system.lock_screen".into(),
                },
                effect: ExecutionEffect::Reversible,
            },
            platform,
        )
        .expect("sys")
        .expect("spec");
        assert_eq!(
            sys.launch_mode,
            LaunchMode::WaitWithTimeout(DEFAULT_SYNC_TIMEOUT)
        );

        let trash = build_command_spec_for_platform(
            &ActionRequest {
                workflow_id: "file:trash:/tmp/a.txt".into(),
                kind: ActionKind::TrashFile {
                    path: "/tmp/a.txt".into(),
                },
                effect: ExecutionEffect::Irreversible,
            },
            platform,
        )
        .expect("trash")
        .expect("spec");
        assert_eq!(
            trash.launch_mode,
            LaunchMode::WaitWithTimeout(DEFAULT_SYNC_TIMEOUT)
        );

        let open_url = build_command_spec_for_platform(
            &ActionRequest {
                workflow_id: "web:https://example.com".into(),
                kind: ActionKind::OpenUrl {
                    url: "https://example.com".into(),
                },
                effect: ExecutionEffect::Reversible,
            },
            platform,
        )
        .expect("url")
        .expect("spec");
        assert_eq!(open_url.launch_mode, LaunchMode::Detached);
    }

    // 2. Real process execution: failing synchronous command MUST return Err with stderr/status!
    let failing_spec = if cfg!(windows) {
        CommandSpec {
            program: "powershell.exe".into(),
            args: vec![
                "-NoProfile".into(),
                "-NonInteractive".into(),
                "-Command".into(),
                "[Console]::Error.WriteLine('sync-boom'); exit 1".into(),
            ],
            stdin: None,
            env: Vec::new(),
            current_dir: None,
            launch_mode: LaunchMode::WaitWithTimeout(Duration::from_secs(5)),
        }
    } else {
        CommandSpec {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), "echo sync-boom >&2; exit 1".into()],
            stdin: None,
            env: Vec::new(),
            current_dir: None,
            launch_mode: LaunchMode::WaitWithTimeout(Duration::from_secs(5)),
        }
    };
    let err = execute_command_spec(&failing_spec).expect_err("exit 1 must return Err");
    let msg = err.to_string();
    assert!(
        msg.contains("sync-boom") && msg.contains("exited with status"),
        "expected stderr and status in error, got: {msg}"
    );

    // 3. Succeeding synchronous command returns Ok(()).
    let ok_spec = if cfg!(windows) {
        CommandSpec {
            program: "powershell.exe".into(),
            args: vec!["-NoProfile".into(), "-Command".into(), "exit 0".into()],
            stdin: None,
            env: Vec::new(),
            current_dir: None,
            launch_mode: LaunchMode::WaitWithTimeout(Duration::from_secs(5)),
        }
    } else {
        CommandSpec {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), "exit 0".into()],
            stdin: None,
            env: Vec::new(),
            current_dir: None,
            launch_mode: LaunchMode::WaitWithTimeout(Duration::from_secs(5)),
        }
    };
    execute_command_spec(&ok_spec).expect("exit 0 succeeds");

    // 4. Hanging synchronous command is killed on timeout and returns Err.
    let timeout_spec = if cfg!(windows) {
        CommandSpec {
            program: "powershell.exe".into(),
            args: vec![
                "-NoProfile".into(),
                "-Command".into(),
                "Start-Sleep -Seconds 5".into(),
            ],
            stdin: None,
            env: Vec::new(),
            current_dir: None,
            launch_mode: LaunchMode::WaitWithTimeout(Duration::from_millis(120)),
        }
    } else {
        CommandSpec {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), "sleep 5".into()],
            stdin: None,
            env: Vec::new(),
            current_dir: None,
            launch_mode: LaunchMode::WaitWithTimeout(Duration::from_millis(120)),
        }
    };
    let timeout_err = execute_command_spec(&timeout_spec).expect_err("timeout must return Err");
    assert!(
        timeout_err.to_string().contains("timed out"),
        "expected timeout error, got: {timeout_err}"
    );

    // 5. Detached missing binary surfaces spawn error immediately.
    let missing_spec = CommandSpec {
        program: "/nonexistent/sparkflow-missing-binary-99999".into(),
        args: Vec::new(),
        stdin: None,
        env: Vec::new(),
        current_dir: None,
        launch_mode: LaunchMode::Detached,
    };
    assert!(execute_command_spec(&missing_spec).is_err());
}

#[test]
fn p2_1_and_p0_2_minimalist_placeholder_and_bounded_preview_cache() {
    // 1. Bounded cache eviction check: inserting more than MAX_PREVIEW_CACHE_ENTRIES evicts oldest.
    let mut cache = SmartClipboardPreviewCache::default();
    for idx in 0..(MAX_PREVIEW_CACHE_ENTRIES + 40) {
        let id = format!("rec-{idx:04}");
        cache.insert(
            id.clone(),
            SmartClipboardEntry {
                id: format!("clipboard:{id}"),
                record_id: Some(id),
                kind: ClipboardItemKind::Text,
                title: format!("item-{idx}"),
                preview_text: format!("preview-{idx}"),
                copy_payload: format!("preview-{idx}"),
                source_app: "Notes".into(),
                content_type: "text/plain".into(),
                media_path: None,
                file_size_bytes: 12,
                char_count: 10,
                line_count: 1,
                created_at: idx as u64,
                expires_at: u64::MAX,
                pinned: false,
                score: 0.0,
            },
        );
    }
    assert_eq!(cache.len(), MAX_PREVIEW_CACHE_ENTRIES);
    assert!(cache.get("rec-0000").is_none(), "oldest entry evicted");
    assert!(
        cache
            .get(&format!("rec-{:04}", MAX_PREVIEW_CACHE_ENTRIES + 39))
            .is_some(),
        "newest entry retained"
    );

    // 2. End-to-end kernel check: minimalist placeholder + zero SQLite/BlobStore reads on nav/filter!
    let dir = tempdir().expect("tempdir");
    let mut config = KernelConfig::new(dir.path());
    config.clipboard_ttl = Duration::from_secs(86_400);
    let kernel = SparkflowKernel::open(config).expect("kernel opens");
    for idx in 0..12 {
        kernel
            .ingest_clipboard_capture(ClipboardCapture {
                source_app: "Terminal".into(),
                source_bundle_id: None,
                text: Some(format!("cached-preview-item-{idx}")),
                media_path: None,
                is_concealed: false,
                is_transient: false,
            })
            .expect("ingest");
    }
    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::KeyPress {
                key: "cmd+shift+v".into(),
            },
        ))
        .expect("open smart clipboard");

    let snap = kernel.snapshot();
    let placeholder = snap
        .root
        .children
        .iter()
        .find_map(|node| match &node.component {
            Component::SearchField(field) => Some(field.placeholder.as_str()),
            _ => None,
        })
        .expect("search field");
    assert_eq!(placeholder, "搜索剪贴板历史…");
    for clutter in ["⌘F", "⌘D", "⌘K", "⌘⌫"] {
        assert!(
            !placeholder.contains(clutter),
            "default placeholder must not crowd shortcut label {clutter}"
        );
    }

    // All arrow switches, direct selects, category switches, date filters, and semantic toggles
    // while vault is unchanged MUST execute with ZERO SQLite/BlobStore reads!
    let reads_after_open = kernel.clipboard().storage_read_count();
    let intents = [
        UiIntentKind::KeyPress { key: "Down".into() },
        UiIntentKind::KeyPress { key: "Down".into() },
        UiIntentKind::KeyPress { key: "Up".into() },
        UiIntentKind::Select { index: 5 },
        UiIntentKind::KeyPress {
            key: "cmd+f".into(),
        },
        UiIntentKind::KeyPress {
            key: "cmd+2".into(),
        },
        UiIntentKind::KeyPress {
            key: "cmd+1".into(),
        },
        UiIntentKind::KeyPress {
            key: "cmd+d".into(),
        },
        UiIntentKind::KeyPress {
            key: "cmd+k".into(),
        },
        UiIntentKind::KeyPress {
            key: "cmd+backspace".into(),
        },
    ];
    for (offset, kind) in intents.into_iter().enumerate() {
        kernel
            .dispatch(UiIntent::new((offset + 2) as u64, kind))
            .expect("cached navigation/filter intent");
    }
    assert_eq!(
        kernel.clipboard().storage_read_count(),
        reads_after_open,
        "navigation and filtering with unchanged vault must hit bounded in-memory preview cache"
    );
}
