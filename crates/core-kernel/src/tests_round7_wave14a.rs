//! Regression tests for Wave 14A (`m6o-core`) Round 7 audit fixes:
//! - `P1-10`: Never leak plaintext `web:...?q=...` or `text:copy:<raw>` into `audit.sqlite`.
//! - `P2-14`: Reserve detached-wait slots before `Command::spawn()` without evicting live children.

#[cfg(unix)]
use crate::executor_reaper::PipeTeardownReaper;
use crate::{ActionKind, KernelConfig, RecordingExecutor, SparkflowKernel};
#[cfg(unix)]
use crate::{CommandSpec, LaunchMode, execute_command_spec};
use sparkflow_core_audit::AuditQuery;
use sparkflow_ui_protocol::{UiIntent, UiIntentKind};
use std::{fs, sync::Arc};
#[cfg(unix)]
use std::{
    thread,
    time::{Duration, Instant},
};
use tempfile::tempdir;

// ---------------------------------------------------------------------------
// P1-10: Never Leak Plaintext `web:...?q=...` or `text:copy:<raw>` into `audit.sqlite`
// ---------------------------------------------------------------------------

#[test]
fn r7_p1_10_web_query_and_text_copy_never_leak_plaintext_into_audit_sqlite() {
    let dir = tempdir().expect("tempdir");
    let recorder = Arc::new(RecordingExecutor::new());
    let kernel =
        SparkflowKernel::open_with_executor(KernelConfig::new(dir.path()), recorder.clone())
            .expect("kernel opens");

    let web_url = "https://www.google.com/search?q=--api-key%3DSecret123#frag=HiddenFrag777";
    let web_workflow = format!("web:{web_url}");
    let copy_secret = "TopSecretPayload999";
    let copy_workflow = format!("text:copy:{copy_secret}");
    let calc_workflow = "calc:CalcSecret888";

    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::Execute {
                workflow_id: web_workflow,
            },
        ))
        .expect("execute web search URL");
    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::Execute {
                workflow_id: copy_workflow,
            },
        ))
        .expect("execute text:copy");
    kernel
        .dispatch(UiIntent::new(
            3,
            UiIntentKind::Execute {
                workflow_id: calc_workflow.into(),
            },
        ))
        .expect("execute calc copy");

    // Verify real execution received the intact URL and clipboard text while
    // ActionRequest.workflow_id itself stayed sanitized.
    let recorded = recorder.recorded();
    assert_eq!(recorded.len(), 3);
    assert_eq!(
        recorded[0].request.kind,
        ActionKind::OpenUrl {
            url: web_url.to_owned(),
        }
    );
    assert!(!recorded[0].request.workflow_id.contains("Secret123"));
    assert!(!recorded[0].request.workflow_id.contains("HiddenFrag777"));
    assert_eq!(
        recorded[1].request.kind,
        ActionKind::CopyText {
            text: copy_secret.to_owned(),
            label: "文本".into(),
        }
    );
    assert!(!recorded[1].request.workflow_id.contains(copy_secret));
    assert!(!recorded[2].request.workflow_id.contains("CalcSecret888"));

    // Verify audit.sqlite exports (JSON + JSONL) and raw SQLite file bytes contain
    // ZERO occurrences of any plaintext secret.
    kernel
        .audit_log()
        .verify_chain()
        .expect("audit chain verifies");
    let json_export = kernel
        .audit_log()
        .export_json(&AuditQuery::default())
        .expect("export json");
    let jsonl_export = kernel
        .audit_log()
        .export_json_lines(&AuditQuery::default())
        .expect("export jsonl");
    let audit_records = kernel
        .audit_log()
        .query(&AuditQuery::with_event_type("kernel.execute"))
        .expect("query kernel.execute");
    assert_eq!(audit_records.len(), 3);
    assert_eq!(
        audit_records[0].payload["workflow_id"],
        "web/https/www.google.com/search"
    );
    assert_eq!(audit_records[1].payload["workflow_id"], "clipboard/copy");
    assert_eq!(audit_records[2].payload["workflow_id"], "calc/result");

    for forbidden in [
        "Secret123",
        "HiddenFrag777",
        "TopSecretPayload999",
        "CalcSecret888",
    ] {
        assert!(
            !json_export.contains(forbidden),
            "audit JSON export leaked `{forbidden}`: {json_export}"
        );
        assert!(
            !jsonl_export.contains(forbidden),
            "audit JSONL export leaked `{forbidden}`: {jsonl_export}"
        );
    }

    // Check raw on-disk audit.sqlite bytes (and WAL if present) directly.
    for file_name in [
        "audit.sqlite",
        "audit.sqlite-wal",
        "catalog.sqlite",
        "catalog.sqlite-wal",
    ] {
        let path = dir.path().join(file_name);
        if let Ok(bytes) = fs::read(&path) {
            let lossy = String::from_utf8_lossy(&bytes);
            for forbidden in [
                "Secret123",
                "HiddenFrag777",
                "TopSecretPayload999",
                "CalcSecret888",
            ] {
                assert!(
                    !lossy.contains(forbidden),
                    "on-disk {file_name} leaked `{forbidden}`"
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// P2-14: Pre-Spawn Detached-Wait Slot Reservation (No Live-Handle Eviction)
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn r7_p2_14_detached_slot_reservation_rejects_at_capacity_releases_on_drop_and_never_evicts() {
    let dir = tempdir().expect("tempdir");
    let isolated = PipeTeardownReaper::with_capacity(2).expect("isolated reaper");
    assert_eq!(isolated.detached_occupied_count(), 0);

    // 1. Reservation dropped without enqueuing (simulating `Command::spawn()` failure)
    //    must immediately release the reserved slot.
    {
        let unused = isolated.reserve_detached_slot().expect("reserve slot");
        assert_eq!(isolated.detached_occupied_count(), 1);
        drop(unused);
    }
    assert_eq!(isolated.detached_occupied_count(), 0);

    // 2. Fill both slots with live detached children writing distinct markers.
    let marker_a = dir.path().join("detached-a.txt");
    let marker_b = dir.path().join("detached-b.txt");
    let mut pids = Vec::new();
    for marker in [&marker_a, &marker_b] {
        let reservation = isolated.reserve_detached_slot().expect("reserve live slot");
        let child = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                &format!("sleep 0.25 && printf done > '{}'", marker.display()),
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn live detached child");
        pids.push(child.id());
        reservation.enqueue_detached(child);
    }
    assert_eq!(isolated.detached_occupied_count(), 2);

    // 3. Third reservation MUST fail closed with a clean bounded-capacity error
    //    instead of evicting live child handles via `pop_front()`.
    let err = isolated
        .reserve_detached_slot()
        .err()
        .expect("3rd detached reservation must fail at capacity 2");
    assert!(
        err.to_string().contains("at capacity"),
        "expected bounded-capacity error, got: {err}"
    );
    assert_eq!(isolated.detached_occupied_count(), 2);

    // 4. Both live children MUST still finish, be reaped (zero zombies), and free slots.
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if isolated.detached_reaped_count() >= 2 && isolated.detached_occupied_count() == 0 {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(isolated.detached_reaped_count(), 2);
    assert_eq!(isolated.detached_occupied_count(), 0);
    assert_eq!(isolated.detached_pending_count(), 0);
    assert_eq!(fs::read_to_string(&marker_a).expect("marker a"), "done");
    assert_eq!(fs::read_to_string(&marker_b).expect("marker b"), "done");

    for pid in pids {
        let ps = std::process::Command::new("ps")
            .args(["-o", "stat=", "-p", &pid.to_string()])
            .output()
            .expect("ps check");
        let stat = String::from_utf8_lossy(&ps.stdout);
        assert!(
            !stat.trim().starts_with('Z'),
            "reaped pid {pid} must not be a zombie (stat={stat:?})"
        );
    }

    // 5. After reaping, a new reservation succeeds cleanly.
    let reopened = isolated
        .reserve_detached_slot()
        .expect("slot available after reaping");
    assert_eq!(isolated.detached_occupied_count(), 1);
    drop(reopened);
    assert_eq!(isolated.detached_occupied_count(), 0);

    // 6. Real `execute_command_spec` with `LaunchMode::Detached` releases its slot on spawn failure.
    let global = PipeTeardownReaper::global().expect("global reaper");
    let before = global.detached_occupied_count();
    let bad_spec = CommandSpec {
        program: "/nonexistent/sparkflow-missing-detached-binary".into(),
        args: Vec::new(),
        stdin: None,
        env: Vec::new(),
        current_dir: None,
        launch_mode: LaunchMode::Detached,
    };
    assert!(execute_command_spec(&bad_spec).is_err());
    assert_eq!(
        global.detached_occupied_count(),
        before,
        "failed detached spawn must release its pre-reserved slot"
    );
}
