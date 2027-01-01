//! Regression tests for Codex GPT 6.3 Max Audit findings:
//! P1-1 (canonical SHA-256 trust binding), P1-2 (Smart Clipboard delete confirmation),
//! P1-5 (shell-free Windows CommandSpec), P1-6 (LaunchMode exit-status & timeout enforcement),
//! P2-1 (minimalist Smart Clipboard placeholder), and P0-2 (bounded in-memory preview cache).

use super::*;
use crate::executor::{
    is_under_windows_system_root, resolve_windows_system_root_from, validate_system_executable_path,
};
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
    let pkg_meta = WorkflowTrustMetadata::external(
        "acme.workflows",
        "v1",
        b"workflow cleanup v1".to_vec(),
        serde_json::json!({
            "package": "acme.cleanup",
            "version": "1.2.3",
            "lock_digest": "deadbeef"
        }),
    );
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

fn action_req(kind: ActionKind) -> ActionRequest {
    ActionRequest {
        workflow_id: "audit-test".into(),
        kind,
        effect: ExecutionEffect::Reversible,
    }
}

fn sync_spec(program: impl Into<String>, args: &[&str], timeout: Duration) -> CommandSpec {
    CommandSpec {
        program: program.into(),
        args: args.iter().map(|arg| (*arg).to_owned()).collect(),
        stdin: None,
        env: Vec::new(),
        current_dir: None,
        launch_mode: LaunchMode::WaitWithTimeout(timeout),
    }
}

#[test]
fn p1_5_windows_command_specs_never_use_cmd_and_block_shell_injection() {
    let windows_requests = [
        action_req(ActionKind::OpenApp {
            path: "C:\\Program Files\\App\\app.exe".into(),
        }),
        action_req(ActionKind::OpenApp {
            path: "C:\\Tools\\tool.COM".into(),
        }),
        action_req(ActionKind::OpenApp {
            path: "C:\\Users\\demo\\Shortcut.lnk".into(),
        }),
        action_req(ActionKind::OpenFile {
            path: "C:\\Users\\demo\\doc.pdf".into(),
        }),
        action_req(ActionKind::QuickLook {
            path: "C:\\Users\\demo\\photo.png".into(),
        }),
        action_req(ActionKind::RevealFile {
            path: "C:\\Users\\demo\\doc.pdf".into(),
        }),
        action_req(ActionKind::OpenTerminal {
            dir: "C:\\Users\\demo".into(),
        }),
        action_req(ActionKind::OpenUrl {
            url: "https://example.com/search?a=1&calc".into(),
        }),
        action_req(ActionKind::TrashFile {
            path: "C:\\Users\\demo\\old.txt".into(),
        }),
        action_req(ActionKind::CopyText {
            text: "hello & calc".into(),
            label: "text".into(),
        }),
        action_req(ActionKind::SystemCommand {
            command: "system.lock_screen".into(),
        }),
        action_req(ActionKind::SystemCommand {
            command: "system.sleep".into(),
        }),
        action_req(ActionKind::SystemCommand {
            command: "system.toggle_mute".into(),
        }),
        action_req(ActionKind::SystemCommand {
            command: "system.empty_trash".into(),
        }),
        action_req(ActionKind::SystemCommand {
            command: "system.quit_application".into(),
        }),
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

    // OpenTerminal on Windows uses trusted SystemRoot powershell.exe with current_dir and ZERO user string in argv.
    let term = build_command_spec_for_platform(
        &action_req(ActionKind::OpenTerminal {
            dir: "C:\\Users\\demo".into(),
        }),
        TargetPlatform::Windows,
    )
    .expect("term spec")
    .expect("spec");
    assert_eq!(
        term.program,
        trusted_windows_system_exe("System32\\WindowsPowerShell\\v1.0\\powershell.exe")
    );
    assert_eq!(term.args, vec!["-NoLogo", "-NoExit", "-NoProfile"]);
    assert_eq!(term.current_dir.as_deref(), Some("C:\\Users\\demo"));
    assert_eq!(term.launch_mode, LaunchMode::Detached);

    // OpenUrl on Windows uses trusted SystemRoot explorer.exe directly (never cmd.exe).
    let url_spec = build_command_spec_for_platform(
        &action_req(ActionKind::OpenUrl {
            url: "https://example.com/?q=1&calc".into(),
        }),
        TargetPlatform::Windows,
    )
    .expect("url spec")
    .expect("spec");
    assert_eq!(url_spec.program, trusted_windows_system_exe("explorer.exe"));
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
            assert!(
                build_command_spec_for_platform(&action_req(kind), TargetPlatform::Windows)
                    .is_err(),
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
        for (kind, expected_mode) in [
            (
                ActionKind::CopyText {
                    text: "hi".into(),
                    label: "t".into(),
                },
                LaunchMode::WaitWithTimeout(DEFAULT_SYNC_TIMEOUT),
            ),
            (
                ActionKind::SystemCommand {
                    command: "system.lock_screen".into(),
                },
                LaunchMode::WaitWithTimeout(DEFAULT_SYNC_TIMEOUT),
            ),
            (
                ActionKind::TrashFile {
                    path: "/tmp/a.txt".into(),
                },
                LaunchMode::WaitWithTimeout(DEFAULT_SYNC_TIMEOUT),
            ),
            (
                ActionKind::OpenUrl {
                    url: "https://example.com".into(),
                },
                LaunchMode::Detached,
            ),
        ] {
            let spec = build_command_spec_for_platform(&action_req(kind), platform)
                .expect("spec")
                .expect("some");
            assert_eq!(spec.launch_mode, expected_mode);
        }
    }

    // 2. Real process execution: failing synchronous command MUST return Err with stderr/status!
    let self_bin = std::env::current_exe()
        .expect("current test exe")
        .to_string_lossy()
        .into_owned();
    let failing_spec = if cfg!(windows) {
        sync_spec(
            self_bin.clone(),
            &["--sparkflow-nonexistent-sync-boom"],
            Duration::from_secs(5),
        )
    } else {
        sync_spec(
            "/bin/sh",
            &["-c", "echo sync-boom >&2; exit 1"],
            Duration::from_secs(5),
        )
    };
    let err = execute_command_spec(&failing_spec).expect_err("exit 1 must return Err");
    let msg = err.to_string();
    assert!(
        msg.contains("exited with status")
            && (msg.contains("sync-boom") || msg.contains("Unrecognized option")),
        "expected stderr and status in error, got: {msg}"
    );

    // 3. Succeeding synchronous command returns Ok(()).
    let ok_spec = if cfg!(windows) {
        sync_spec(self_bin, &["--help"], Duration::from_secs(5))
    } else {
        sync_spec("/bin/sh", &["-c", "exit 0"], Duration::from_secs(5))
    };
    execute_command_spec(&ok_spec).expect("exit 0 succeeds");

    // 4. Hanging synchronous command is killed on timeout and returns Err.
    let timeout_spec = if cfg!(windows) {
        sync_spec(
            "ping.exe",
            &["-n", "10", "127.0.0.1"],
            Duration::from_millis(120),
        )
    } else {
        sync_spec("/bin/sh", &["-c", "sleep 5"], Duration::from_millis(120))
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

#[cfg(unix)]
#[test]
fn r2_p1_2_sync_timeout_kills_grandchild_process_tree_and_returns_promptly() {
    let dir = tempdir().expect("tempdir");
    let pid_file = dir.path().join("grandchild.pid");
    let script = format!(
        "(/bin/sleep 30 >&2) & echo $! > '{}'; /bin/sleep 30",
        pid_file.display()
    );
    let spec = sync_spec("/bin/sh", &["-c", &script], Duration::from_millis(160));
    let start = std::time::Instant::now();
    let err = execute_command_spec(&spec).expect_err("grandchild timeout must return Err");
    let elapsed = start.elapsed();
    assert!(err.to_string().contains("timed out"), "got: {err}");
    assert!(elapsed < Duration::from_millis(500), "took {elapsed:?}");

    let gc_pid = std::fs::read_to_string(&pid_file)
        .expect("grandchild pid file written")
        .trim()
        .to_owned();
    assert!(gc_pid.parse::<u32>().is_ok(), "bad pid: {gc_pid:?}");
    let mut alive = true;
    for _ in 0..20 {
        if !std::process::Command::new("/bin/kill")
            .args(["-0", &gc_pid])
            .stderr(std::process::Stdio::null())
            .status()
            .expect("kill -0")
            .success()
        {
            alive = false;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!alive, "grandchild PID {gc_pid} must be terminated");

    // Normal exit with escaped grandchild inheriting stderr must also return promptly (< 300ms).
    let escaped_pid_file = dir.path().join("escaped.pid");
    let escaped_script = format!(
        "(/bin/sleep 10 >&2) & echo $! > '{}'; exit 0",
        escaped_pid_file.display()
    );
    let escaped_spec = sync_spec("/bin/sh", &["-c", &escaped_script], Duration::from_secs(5));
    let start = std::time::Instant::now();
    execute_command_spec(&escaped_spec).expect("normal exit succeeds");
    assert!(start.elapsed() < Duration::from_millis(400));
    if let Ok(pid) = std::fs::read_to_string(&escaped_pid_file) {
        let pid = pid.trim();
        if !pid.is_empty() {
            let _ = std::process::Command::new("/bin/kill")
                .args(["-s", "KILL", "--", pid])
                .status();
        }
    }
}

#[test]
fn r2_p1_9_windows_specs_use_trusted_system_root_exes_and_reject_symlinks() {
    let expected_root = resolve_windows_system_root_from(
        std::env::var("SystemRoot")
            .ok()
            .or_else(|| std::env::var("SYSTEMROOT").ok())
            .as_deref(),
    );
    assert_eq!(
        resolve_windows_system_root_from(Some("D:\\WinSys\\")),
        "D:\\WinSys"
    );
    for invalid in [
        None,
        Some(""),
        Some("Windows"),
        Some("C:\\"),
        Some("C:\\Windows\\..\\Evil"),
        Some("C:\\Windows & calc"),
        Some("/usr/bin"),
    ] {
        assert_eq!(resolve_windows_system_root_from(invalid), "C:\\Windows");
    }

    for subpath in [
        "System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "explorer.exe",
        "System32\\rundll32.exe",
        "System32\\shutdown.exe",
        "System32\\clip.exe",
        "System32\\taskkill.exe",
    ] {
        let resolved = trusted_windows_system_exe(subpath);
        assert_eq!(resolved, format!("{expected_root}\\{subpath}"));
        assert!(is_under_windows_system_root(&resolved, &expected_root));
    }

    let bare_forbidden = [
        "powershell",
        "powershell.exe",
        "explorer.exe",
        "rundll32.exe",
        "shutdown.exe",
        "clip",
        "clip.exe",
        "taskkill.exe",
    ];
    let kinds = [
        ActionKind::OpenApp {
            path: "C:\\Users\\demo\\Shortcut.lnk".into(),
        },
        ActionKind::OpenFile {
            path: "C:\\Users\\demo\\doc.pdf".into(),
        },
        ActionKind::QuickLook {
            path: "C:\\Users\\demo\\photo.png".into(),
        },
        ActionKind::RevealFile {
            path: "C:\\Users\\demo\\doc.pdf".into(),
        },
        ActionKind::OpenTerminal {
            dir: "C:\\Users\\demo".into(),
        },
        ActionKind::TrashFile {
            path: "C:\\Users\\demo\\old.txt".into(),
        },
        ActionKind::CopyText {
            text: "hello".into(),
            label: "text".into(),
        },
        ActionKind::OpenUrl {
            url: "https://example.com".into(),
        },
        ActionKind::SystemCommand {
            command: "system.lock_screen".into(),
        },
        ActionKind::SystemCommand {
            command: "system.sleep".into(),
        },
        ActionKind::SystemCommand {
            command: "system.toggle_mute".into(),
        },
        ActionKind::SystemCommand {
            command: "system.empty_trash".into(),
        },
        ActionKind::SystemCommand {
            command: "system.quit_application".into(),
        },
    ];
    for kind in kinds {
        let spec = build_command_spec_for_platform(&action_req(kind), TargetPlatform::Windows)
            .expect("valid windows spec")
            .expect("some spec");
        assert!(is_under_windows_system_root(&spec.program, &expected_root));
        assert!(spec.program.to_ascii_lowercase().ends_with(".exe"));
        assert!(
            bare_forbidden
                .iter()
                .all(|bare| !spec.program.eq_ignore_ascii_case(bare)),
            "must never be bare executable: {spec:?}"
        );
    }

    let relative_exe = action_req(ActionKind::OpenApp {
        path: "powershell.exe".into(),
    });
    assert!(build_command_spec_for_platform(&relative_exe, TargetPlatform::Windows).is_err());

    let dir = tempdir().expect("tempdir");
    let real_exe = dir.path().join("powershell.exe");
    std::fs::write(&real_exe, b"MZ-stub").expect("write stub");
    validate_system_executable_path(&real_exe).expect("regular file passes");
    assert!(validate_system_executable_path(dir.path()).is_err());
    assert!(validate_system_executable_path(&dir.path().join("missing.exe")).is_err());
    #[cfg(unix)]
    {
        let link_exe = dir.path().join("hijack-link.exe");
        std::os::unix::fs::symlink(&real_exe, &link_exe).expect("create symlink");
        let err = validate_system_executable_path(&link_exe)
            .expect_err("symlinked system executable must fail closed");
        assert!(err.to_string().contains("symlink"));
    }
}

#[test]
fn r2_p1_4_and_p0_1_external_workflow_authorization_trust_and_plugin_fail_closed() {
    // 1. ActionKind::Workflow with `plugin:*` must NEVER silently succeed as Ok(None).
    let plugin_wf = ActionRequest {
        workflow_id: "plugin:acme.deploy:run".into(),
        kind: ActionKind::Workflow {
            workflow_id: "plugin:acme.deploy:run".into(),
        },
        effect: ExecutionEffect::Irreversible,
    };
    for platform in [
        TargetPlatform::MacOs,
        TargetPlatform::Windows,
        TargetPlatform::Linux,
    ] {
        assert!(matches!(
            build_command_spec_for_platform(&plugin_wf, platform),
            Err(ActionError::UnsupportedCommand(_))
        ));
    }
    assert!(matches!(
        NoopExecutor.execute(&plugin_wf),
        Err(ActionError::UnsupportedCommand(_))
    ));
    assert!(matches!(
        RecordingExecutor::new().execute(&plugin_wf),
        Err(ActionError::UnsupportedCommand(_))
    ));

    // 2. External workflow authorization, 4-button confirmation, binding mutation, and audit.
    let dir = tempdir().expect("tempdir");
    let kernel = SparkflowKernel::open(KernelConfig::new(dir.path())).expect("kernel opens");
    let limits = UiLimits::default();
    let base_trust = WorkflowTrustMetadata::external(
        "acme.plugins",
        "v1",
        b"wasm-manifest-v1".to_vec(),
        serde_json::json!({ "plugin": "acme.deploy", "lock_sha256": "aaa111" }),
    );
    let pure_auth = kernel
        .authorize_external_workflow(
            1,
            "plugin:acme.calc:eval",
            &base_trust,
            ExecutionEffect::Pure,
            "plugin://acme.calc/eval",
            serde_json::json!({ "expr": "2+2" }),
        )
        .expect("pure authorizes");
    assert!(matches!(
        pure_auth,
        ExternalAuthorization::Authorized { ref grant_id, ref audit_event_id }
            if !grant_id.is_empty() && !audit_event_id.is_empty()
    ));
    let rev_auth = kernel
        .authorize_external_workflow(
            2,
            "plugin:acme.calc:preview",
            &base_trust,
            ExecutionEffect::Reversible,
            "plugin://acme.calc/preview",
            serde_json::json!({ "expr": "3+3" }),
        )
        .expect("reversible authorizes");
    assert!(matches!(rev_auth, ExternalAuthorization::Authorized { .. }));

    // Negative controls: empty/missing/builtin-spoofed trust, wildcard/traversal resource, stale seq.
    let bad_cases = [
        (
            WorkflowTrustMetadata::external(" ", "v1", b"s".to_vec(), serde_json::json!({"k": 1})),
            "plugin://acme/op",
        ),
        (
            WorkflowTrustMetadata::external(
                BUILTIN_SIGNER,
                "v1",
                b"s".to_vec(),
                serde_json::json!({"k": 1}),
            ),
            "plugin://acme/op",
        ),
        (
            WorkflowTrustMetadata::external(
                "acme.plugins",
                "",
                b"s".to_vec(),
                serde_json::json!({"k": 1}),
            ),
            "plugin://acme/op",
        ),
        (
            WorkflowTrustMetadata::external(
                "acme.plugins",
                "v1",
                Vec::<u8>::new(),
                serde_json::json!({"k": 1}),
            ),
            "plugin://acme/op",
        ),
        (
            WorkflowTrustMetadata::external(
                "acme.plugins",
                "v1",
                b"s".to_vec(),
                serde_json::json!({}),
            ),
            "plugin://acme/op",
        ),
        (base_trust.clone(), "plugin://acme/*"),
        (base_trust.clone(), "plugin://acme/../escape"),
    ];
    for (bad_trust, bad_res) in bad_cases {
        assert!(
            kernel
                .authorize_external_workflow(
                    3,
                    "plugin:acme.deploy:run",
                    &bad_trust,
                    ExecutionEffect::Pure,
                    bad_res,
                    serde_json::json!({ "env": "staging" }),
                )
                .is_err()
        );
    }
    assert!(matches!(
        kernel.authorize_external_workflow(
            2,
            "plugin:acme.calc:eval",
            &base_trust,
            ExecutionEffect::Pure,
            "plugin://acme.calc/eval",
            serde_json::json!({})
        ),
        Err(KernelError::StaleIntent { .. })
    ));

    // Sensitive & batch require confirmation; Reject leaves no approved handoff, AllowOnce hands off once.
    let sens = kernel
        .authorize_external_workflow(
            3,
            "plugin:acme.secrets:read",
            &base_trust.clone().with_sensitive(true),
            ExecutionEffect::Reversible,
            "plugin://acme.secrets/read",
            serde_json::json!({ "key": "api" }),
        )
        .expect("sensitive requires confirm");
    assert!(matches!(
        sens,
        ExternalAuthorization::ConfirmationRequired { .. }
    ));
    kernel
        .dispatch(UiIntent::new(
            4,
            UiIntentKind::PermissionDecision { allowed: false },
        ))
        .expect("reject");
    assert!(kernel.take_approved_external_workflow().is_none());

    let batch = kernel
        .authorize_external_workflow(
            5,
            "plugin:acme.files:batch",
            &base_trust.clone().with_batch(true),
            ExecutionEffect::Reversible,
            "plugin://acme.files/batch",
            serde_json::json!({ "count": 50 }),
        )
        .expect("batch requires confirm");
    assert!(matches!(
        batch,
        ExternalAuthorization::ConfirmationRequired { .. }
    ));
    kernel
        .dispatch(UiIntent::new(
            6,
            UiIntentKind::PermissionDecision { allowed: true },
        ))
        .expect("allow once");
    assert_eq!(
        kernel
            .take_approved_external_workflow()
            .expect("handoff")
            .choice,
        PermissionChoice::AllowOnce
    );
    assert!(kernel.take_approved_external_workflow().is_none());

    // Irreversible + ScopedTrust: 4-button modal, reuse on identical canonical tuple, reject on mutation.
    let ExternalAuthorization::ConfirmationRequired { snapshot } = kernel
        .authorize_external_workflow(
            7,
            "plugin:acme.deploy:prod",
            &base_trust,
            ExecutionEffect::Irreversible,
            "plugin://acme.deploy/prod",
            serde_json::json!({ "target": "eu-west", "dry_run": false }),
        )
        .expect("irreversible requires confirm")
    else {
        panic!("expected ConfirmationRequired");
    };
    validate_snapshot(&snapshot, &limits).expect("confirmation snapshot validates");
    let snap_json = serde_json::to_string(&snapshot).expect("serialize");
    for label in ["AllowOnce", "SessionTTL", "ScopedTrust", "Reject"] {
        assert!(snap_json.contains(label), "missing button {label}");
    }
    kernel
        .confirm_pending(8, PermissionChoice::ScopedTrust)
        .expect("scoped trust");
    let approved = kernel.take_approved_external_workflow().expect("approved");
    assert_eq!(approved.workflow_id, "plugin:acme.deploy:prod");
    assert!(is_valid_sha256_digest(&approved.workflow_hash));
    assert!(is_valid_sha256_digest(&approved.dependency_lock_hash));

    assert!(matches!(
        kernel
            .authorize_external_workflow(
                9,
                "plugin:acme.deploy:prod",
                &base_trust,
                ExecutionEffect::Irreversible,
                "plugin://acme.deploy/prod",
                serde_json::json!({ "dry_run": false, "target": "eu-west" }),
            )
            .expect("identical canonical tuple reuses grant"),
        ExternalAuthorization::Authorized { .. }
    ));

    let mut lock_changed = base_trust.clone();
    lock_changed.dependency_lock_metadata =
        serde_json::json!({ "plugin": "acme.deploy", "lock_sha256": "evil999" });
    let mut spec_changed = base_trust.clone();
    spec_changed.workflow_spec_bytes = b"wasm-manifest-v2-tampered".to_vec();
    let mut policy_changed = base_trust.clone();
    policy_changed.policy_version = "v2".into();
    for (seq, trust, params) in [
        (
            10_u64,
            &lock_changed,
            serde_json::json!({ "target": "eu-west", "dry_run": false }),
        ),
        (
            11,
            &spec_changed,
            serde_json::json!({ "target": "eu-west", "dry_run": false }),
        ),
        (
            12,
            &base_trust,
            serde_json::json!({ "target": "us-east", "dry_run": false }),
        ),
        (
            13,
            &policy_changed,
            serde_json::json!({ "target": "eu-west", "dry_run": false }),
        ),
    ] {
        assert!(
            kernel
                .authorize_external_workflow(
                    seq,
                    "plugin:acme.deploy:prod",
                    trust,
                    ExecutionEffect::Irreversible,
                    "plugin://acme.deploy/prod",
                    params
                )
                .is_err(),
            "mutated trust/params at seq {seq} must reject grant reuse"
        );
    }

    // SessionTtl confirmation, handoff, and reuse on identical tuple.
    assert!(matches!(
        kernel
            .authorize_external_workflow(
                14,
                "plugin:acme.deploy:stage",
                &base_trust,
                ExecutionEffect::Irreversible,
                "plugin://acme.deploy/stage",
                serde_json::json!({ "env": "stage" }),
            )
            .expect("stage requires confirm"),
        ExternalAuthorization::ConfirmationRequired { .. }
    ));
    kernel
        .confirm_pending(15, PermissionChoice::SessionTtl)
        .expect("session ttl approves");
    assert_eq!(
        kernel
            .take_approved_external_workflow()
            .expect("session handoff")
            .choice,
        PermissionChoice::SessionTtl
    );
    assert!(matches!(
        kernel
            .authorize_external_workflow(
                16,
                "plugin:acme.deploy:stage",
                &base_trust,
                ExecutionEffect::Irreversible,
                "plugin://acme.deploy/stage",
                serde_json::json!({ "env": "stage" }),
            )
            .expect("session ttl reuses grant"),
        ExternalAuthorization::Authorized { .. }
    ));

    // Record real execution audit entry and verify last_outcome + tamper-evident hash chain.
    let outcome = ExecutionOutcome::hidden("deployed eu-west");
    kernel
        .record_external_execution(
            "plugin:acme.deploy:prod",
            &base_trust,
            outcome.clone(),
            serde_json::json!({ "duration_ms": 42 }),
        )
        .expect("record external execution");
    assert_eq!(kernel.last_outcome(), Some(outcome));
    let exec_records = kernel
        .audit_log()
        .query(&sparkflow_core_audit::AuditQuery::with_event_type(
            "external_workflow.executed",
        ))
        .expect("query audit");
    assert_eq!(exec_records.len(), 1);
    let payload = &exec_records[0].payload;
    assert_eq!(payload["workflow_id"], "plugin:acme.deploy:prod");
    assert_eq!(payload["signer"], "acme.plugins");
    assert_eq!(payload["policy_version"], "v1");
    assert!(is_valid_sha256_digest(
        payload["workflow_hash"].as_str().unwrap_or("")
    ));
    assert!(is_valid_sha256_digest(
        payload["dependency_lock_hash"].as_str().unwrap_or("")
    ));
    assert_eq!(payload["executed"], true);
    assert_eq!(payload["message"], "deployed eu-west");
    assert_eq!(payload["details"]["duration_ms"], 42);
    kernel
        .audit_log()
        .verify_chain()
        .expect("audit hash chain remains valid");
}
