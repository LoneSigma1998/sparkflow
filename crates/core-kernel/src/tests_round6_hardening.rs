//! Regression & contract tests for Codex Round 6 findings in `sparkflow-core-kernel`:
//! - `P1-2` & `P1-3`: Reaper spawn verification & retry recovery, atomic multi-slot
//!   reservation (concurrent stress never exceeds `MAX_PENDING_PIPE_TEARDOWNS`), and
//!   bounded single-deadline async teardown handoff.
//! - `P1-16`: Strict stdin pipe write completion (partial write + child exit 0 -> `Err`).
//! - `P1-7`: Fail-closed Windows system root (no unverified `C:\Windows` fallback) and
//!   non-`C:` custom root discovery/registration (`D:\Windows`).
//! - `P1-11`: One-shot `take_pending_paste_text()` returned ONLY on real clipboard commit
//!   with 0 blob reads during `ArrowUp`/`ArrowDown` navigation.
//! - `P1-14`: Unified `⌘D` / Date button toggle (no premature filter cycling), `±1`/`±7`
//!   navigation (`Alt+Left/Right/Up/Down`), true weekday column alignment (e.g. Jan 2027
//!   starts on Friday = col 5), and real local timezone + UTC+8 `00:30` + DST 23h/25h bounds.

use crate::executor_reaper::{
    MAX_PENDING_PIPE_TEARDOWNS, PIPE_TEARDOWN_TOTAL_BUDGET, PendingPipeTeardown,
    PipeTeardownReaper, ReaperRegistry, finish_stderr_drainer_with_deadline,
};
use crate::executor_win_root::probe_windows_system_root_with;
use crate::smart_clipboard_time::{
    LocalTimezone, PosixTzRule, TzTransitions, days_from_civil, first_weekday_of_month,
    local_midnight_utc, local_ymd_at, parse_tzif,
};
use crate::{
    ClipboardCapture, ClipboardDateFilter, ClipboardItemKind, ClipboardOutcome, CommandSpec,
    KernelConfig, LaunchMode, RecordingExecutor, SparkflowKernel, execute_command_spec,
};
#[cfg(not(windows))]
use crate::{
    set_verified_windows_system_root, try_trusted_windows_system_exe, verified_windows_system_root,
};
use sparkflow_ui_protocol::{
    Button, Component, SemanticNode, UiIntent, UiIntentKind, UiLimits, validate_snapshot,
};
use std::{
    io,
    path::{Path, PathBuf},
    sync::{
        Arc, Barrier, Condvar, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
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

// ---------------------------------------------------------------------------
// P1-2 & P1-3: Reaper Spawn Verification, Retry Recovery & Atomic Multi-Slot
// ---------------------------------------------------------------------------

#[test]
fn r6_p1_2_reaper_spawn_failure_fails_closed_and_retries_cleanly() {
    let registry = ReaperRegistry::new(8);
    let attempts = AtomicUsize::new(0);

    // Attempt 1: simulate OS thread creation failure on first worker.
    let err1 = registry
        .get_or_spawn_with(|name, _task| {
            attempts.fetch_add(1, Ordering::AcqRel);
            Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                format!("simulated EAGAIN spawning {name}"),
            ))
        })
        .err()
        .expect("spawn failure must fail closed");
    assert!(
        err1.to_string().contains("failed to spawn"),
        "unexpected error: {err1}"
    );
    assert_eq!(attempts.load(Ordering::Acquire), 1);

    // Attempt 2: first worker succeeds, second (`sf-proc-killer`) fails -> cleans up and fails closed!
    let err2 = registry
        .get_or_spawn_with(|name, task| {
            attempts.fetch_add(1, Ordering::AcqRel);
            if name == "sf-proc-killer" {
                Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "simulated second worker EAGAIN",
                ))
            } else {
                thread::Builder::new().name(name.into()).spawn(task)
            }
        })
        .err()
        .expect("second worker failure must fail closed");
    assert!(
        err2.to_string().contains("failed to spawn"),
        "unexpected error: {err2}"
    );

    // Attempt 3: real spawn succeeds cleanly (registry was NEVER permanently poisoned!).
    let reaper = registry
        .get_or_spawn()
        .expect("subsequent retry must succeed after earlier spawn failures");
    assert!(reaper.is_worker_alive());
    assert!(reaper.reserve_slots(3).is_ok());
}

#[test]
fn r6_p1_2_concurrent_multi_slot_reservations_never_exceed_capacity() {
    const CAP: usize = 6;
    const THREADS: usize = 12;
    let reaper = PipeTeardownReaper::with_capacity(CAP).expect("reaper spawns");
    let barrier = Arc::new(Barrier::new(THREADS));
    let active_reserved = Arc::new(AtomicUsize::new(0));
    let peak_reserved = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new((Mutex::new(false), Condvar::new()));

    let mut handles = Vec::with_capacity(THREADS);
    for idx in 0..THREADS {
        let reaper_t = Arc::clone(&reaper);
        let barrier_t = Arc::clone(&barrier);
        let active_t = Arc::clone(&active_reserved);
        let peak_t = Arc::clone(&peak_reserved);
        let gate_t = Arc::clone(&gate);
        handles.push(thread::spawn(move || {
            barrier_t.wait();
            // Each thread tries to atomically reserve 3 slots (worst-case stdin+stderr+kill).
            match reaper_t.reserve_slots(3) {
                Ok(mut reservation) => {
                    assert_eq!(reservation.remaining_slots(), 3);
                    let current = active_t.fetch_add(3, Ordering::AcqRel) + 3;
                    peak_t.fetch_max(current, Ordering::AcqRel);
                    assert!(
                        reaper_t.occupied_slot_count() <= CAP,
                        "occupied slots exceeded capacity: {} > {CAP}",
                        reaper_t.occupied_slot_count()
                    );
                    // Transfer 1 slot to a stalled handle; drop remaining 2 slots automatically!
                    let worker_gate = Arc::clone(&gate_t);
                    let stalled = thread::spawn(move || {
                        let (lock, cvar) = &*worker_gate;
                        let mut done = lock.lock().expect("gate lock");
                        while !*done {
                            done = cvar.wait(done).expect("gate wait");
                        }
                    });
                    reservation.enqueue_pipe(PendingPipeTeardown {
                        handle: stalled,
                        child_pid: 9000 + idx as u32,
                        cancel: Arc::new(AtomicBool::new(false)),
                    });
                    assert_eq!(reservation.remaining_slots(), 2);
                    // Keep reservation alive briefly to maximize overlap.
                    thread::sleep(Duration::from_millis(20));
                    active_t.fetch_sub(3, Ordering::AcqRel);
                    // Dropping `reservation` releases the 2 unused slots, while the 1 transferred
                    // slot stays charged until `stalled` actually finishes and is joined!
                    true
                }
                Err(err) => {
                    assert!(
                        err.to_string().contains("capacity"),
                        "unexpected rejection: {err}"
                    );
                    false
                }
            }
        }));
    }

    let mut admitted = 0_usize;
    for h in handles {
        if h.join().expect("thread join") {
            admitted += 1;
        }
    }
    assert!(
        peak_reserved.load(Ordering::Acquire) <= CAP,
        "concurrent multi-slot reservation peak {} exceeded cap {CAP}",
        peak_reserved.load(Ordering::Acquire)
    );
    assert!(
        admitted >= 2,
        "at least 2 threads (6 slots) should have been admitted, got {admitted}"
    );
    // Unused slots were dropped, while transferred stalled slots remain charged.
    assert_eq!(reaper.occupied_slot_count(), admitted);
    assert_eq!(reaper.pending_count(), admitted);
    assert!(reaper.occupied_slot_count() <= MAX_PENDING_PIPE_TEARDOWNS);

    // Release stalled handles and confirm every single transferred slot drains to 0!
    {
        let (lock, cvar) = &*gate;
        *lock.lock().expect("gate lock") = true;
        cvar.notify_all();
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if reaper.occupied_slot_count() == 0 && reaper.joined_count() >= admitted as u64 {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(reaper.occupied_slot_count(), 0);
    assert_eq!(reaper.pending_count(), 0);
    assert_eq!(reaper.joined_count(), admitted as u64);
}

#[cfg(unix)]
#[test]
fn r6_p1_3_timeout_hands_off_teardown_asynchronously_without_caller_blocking() {
    let spec = CommandSpec {
        program: "/bin/sh".into(),
        args: vec!["-c".into(), "(/bin/sleep 30 >&2) & /bin/sleep 30".into()],
        stdin: Some("z".repeat(256 * 1024)),
        env: Vec::new(),
        current_dir: None,
        launch_mode: LaunchMode::WaitWithTimeout(Duration::from_millis(100)),
    };
    let start = Instant::now();
    let err = execute_command_spec(&spec).expect_err("sleeping command must time out");
    let elapsed = start.elapsed();
    assert!(err.to_string().contains("timed out"), "got: {err}");
    // Caller must return shortly after the 100ms command deadline without synchronously
    // blocking for multi-stage kill/join windows.
    assert!(
        elapsed < Duration::from_millis(400),
        "R6-P1-3: timeout handoff must not synchronously block caller thread, took {elapsed:?}"
    );
}

// ---------------------------------------------------------------------------
// P1-16: Strict Stdin Pipe Write Completion
// ---------------------------------------------------------------------------

#[test]
fn r6_p1_16_partial_stdin_write_fails_even_when_child_exits_zero() {
    // 256 KiB payload exceeds OS pipe buffers on macOS/Linux/Windows, so a child
    // that reads only 4 bytes and exits 0 immediately guarantees partial write + EPIPE.
    let large_payload = "A".repeat(256 * 1024);

    #[cfg(unix)]
    let spec = CommandSpec {
        program: "/bin/sh".into(),
        args: vec![
            "-c".into(),
            "dd bs=4 count=1 >/dev/null 2>&1; exit 0".into(),
        ],
        stdin: Some(large_payload.clone()),
        env: Vec::new(),
        current_dir: None,
        launch_mode: LaunchMode::WaitWithTimeout(Duration::from_secs(3)),
    };

    #[cfg(windows)]
    let spec = CommandSpec {
        // `hostname.exe` is a native System32 binary that exits 0 immediately without
        // draining the 256 KiB stdin pipe, guaranteeing a partial/broken stdin write.
        program: crate::trusted_windows_system_exe(r"System32\hostname.exe"),
        args: Vec::new(),
        stdin: Some(large_payload.clone()),
        env: Vec::new(),
        current_dir: None,
        launch_mode: LaunchMode::WaitWithTimeout(Duration::from_secs(5)),
    };

    let err = execute_command_spec(&spec).expect_err(
        "R6-P1-16: partial stdin write MUST return Err even when child exits with status 0",
    );
    let msg = err.to_string();
    assert!(
        msg.contains("stdin") || msg.contains("bytes"),
        "expected diagnostic stdin failure error, got: {msg}"
    );
}

// ---------------------------------------------------------------------------
// P1-7: Fail-Closed Windows System Root (Zero Unverified C:\Windows Fallback)
// ---------------------------------------------------------------------------

#[test]
fn r6_p1_7_windows_system_root_fails_closed_when_unverified_and_supports_custom_drive() {
    // 1. When every drive candidate fails verification, probe MUST fail closed (never C:\Windows!).
    let err = probe_windows_system_root_with(|_| None)
        .expect_err("all-failed drive probe MUST fail closed without falling back to C:\\Windows");
    assert!(
        err.to_string().contains("refusing unverified"),
        "unexpected error: {err}"
    );

    // 2. When C:\Windows fails verification but D:\Windows verifies, probe returns D:\Windows!
    let discovered = probe_windows_system_root_with(|candidate| {
        if candidate == Path::new(r"D:\Windows") {
            Some(PathBuf::from(r"D:\Windows"))
        } else {
            None
        }
    })
    .expect("verified D:\\Windows candidate must succeed");
    assert_eq!(discovered, Path::new(r"D:\Windows"));

    // 3. Subprocess check: before any registration on non-Windows, `verified_windows_system_root`
    //    and `try_trusted_windows_system_exe` fail closed (never returning unverified C:\Windows),
    //    and after registering `D:\Windows`, both resolve strictly under `D:\Windows`.
    const CHILD_MARKER: &str = "SPARKFLOW_TEST_R6_P1_7_FAIL_CLOSED_CHILD";
    if std::env::var_os(CHILD_MARKER).is_some() {
        #[cfg(not(windows))]
        {
            assert!(
                verified_windows_system_root().is_err(),
                "unregistered verified_windows_system_root must fail closed"
            );
            assert!(
                try_trusted_windows_system_exe(r"System32\taskkill.exe").is_err(),
                "unregistered try_trusted_windows_system_exe must fail closed"
            );
            set_verified_windows_system_root(PathBuf::from(r"D:\Windows"))
                .expect("register custom D:\\Windows root");
            assert_eq!(
                verified_windows_system_root().expect("verified root"),
                Path::new(r"D:\Windows")
            );
            assert_eq!(
                try_trusted_windows_system_exe(r"System32\taskkill.exe")
                    .expect("trusted exe under D:\\Windows"),
                r"D:\Windows\System32\taskkill.exe"
            );
            assert!(
                try_trusted_windows_system_exe(r"..\evil.exe").is_err(),
                "traversal subpath must fail closed"
            );
        }
        return;
    }

    let current_exe = std::env::current_exe().expect("current test executable");
    let output = std::process::Command::new(current_exe)
        .args([
            "--exact",
            "tests_round6_hardening::r6_p1_7_windows_system_root_fails_closed_when_unverified_and_supports_custom_drive",
            "--nocapture",
        ])
        .env(CHILD_MARKER, "1")
        .output()
        .expect("spawn fail-closed root subprocess");
    assert!(
        output.status.success(),
        "fail-closed root subprocess failed: status={:?}\nstdout={}\nstderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

// ---------------------------------------------------------------------------
// P1-11: One-Shot Pending Paste Payload & Zero Blob Reads on Navigation
// ---------------------------------------------------------------------------

#[test]
fn r6_p1_11_zero_blob_reads_on_arrow_nav_and_exact_one_shot_paste_on_commit() {
    let dir = tempdir().expect("tempdir");
    let recorder = Arc::new(RecordingExecutor::new());
    let kernel = SparkflowKernel::open_with_executor(long_ttl_config(dir.path()), recorder)
        .expect("kernel opens");
    let now = SystemTime::now();

    let seed = |offset_secs: u64, text: &str| -> String {
        let ClipboardOutcome::Stored(record) = kernel
            .ingest_clipboard_capture_at(
                ClipboardCapture {
                    source_app: "Notes".into(),
                    source_bundle_id: None,
                    text: Some(text.into()),
                    media_path: None,
                    is_concealed: false,
                    is_transient: false,
                },
                now - Duration::from_secs(offset_secs),
            )
            .expect("ingest")
        else {
            panic!("expected stored record");
        };
        record.id
    };

    let id3 = seed(30, "third-clipboard-payload");
    let id2 = seed(20, "second-clipboard-payload");
    let _id1 = seed(10, "first-clipboard-payload");

    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::KeyPress {
                key: "cmd+shift+v".into(),
            },
        ))
        .expect("open smart clipboard");

    // 1. Consecutive ArrowDown / ArrowUp navigation MUST perform ZERO blob reads
    //    and MUST NOT populate pending_paste_text!
    let reads_before = kernel.clipboard_blob_read_count();
    for (idx, key) in ["ArrowDown", "ArrowDown", "ArrowUp", "ArrowDown", "ArrowUp"]
        .into_iter()
        .enumerate()
    {
        kernel
            .dispatch(UiIntent::new(
                2 + idx as u64,
                UiIntentKind::KeyPress { key: key.into() },
            ))
            .expect("navigate");
        assert_eq!(
            kernel.take_pending_paste_text(),
            None,
            "navigation must never set pending_paste_text"
        );
    }
    assert_eq!(
        kernel.clipboard_blob_read_count(),
        reads_before,
        "R6-P1-11: ArrowUp/ArrowDown navigation must increment clipboard_blob_read_count by 0"
    );

    // 2. Direct quick-select `⌘2` (while selected_index is 0!) MUST read & return
    //    record #2's EXACT text (NOT stale record #1!) and be strictly one-shot!
    kernel
        .dispatch(UiIntent::new(
            10,
            UiIntentKind::KeyPress { key: "⌘2".into() },
        ))
        .expect("quick-select #2");
    assert_eq!(
        kernel.clipboard_blob_read_count(),
        reads_before + 1,
        "committing record #2 should read its exact blob exactly once"
    );
    assert_eq!(
        kernel.take_pending_paste_text().as_deref(),
        Some("second-clipboard-payload")
    );
    assert_eq!(
        kernel.take_pending_paste_text(),
        None,
        "take_pending_paste_text must be strictly one-shot"
    );

    // 3. Direct `Execute { workflow_id: "clipboard:<id3>" }` MUST return record #3's exact text!
    kernel
        .dispatch(UiIntent::new(
            11,
            UiIntentKind::Execute {
                workflow_id: format!("clipboard:{id3}"),
            },
        ))
        .expect("execute record #3 by id");
    assert_eq!(
        kernel.take_pending_paste_text().as_deref(),
        Some("third-clipboard-payload")
    );
    assert_eq!(kernel.take_pending_paste_text(), None);

    // Confirm id2 is still distinct and readable on direct execute.
    kernel
        .dispatch(UiIntent::new(
            12,
            UiIntentKind::Execute {
                workflow_id: format!("clipboard:{id2}"),
            },
        ))
        .expect("execute record #2 by id");
    assert_eq!(
        kernel.take_pending_paste_text().as_deref(),
        Some("second-clipboard-payload")
    );
}

// ---------------------------------------------------------------------------
// P1-14: Calendar Parity, ±1/±7 Navigation, Weekday Alignment & Local TZ/DST
// ---------------------------------------------------------------------------

#[test]
fn r6_p1_14_cmd_d_toggle_without_mutating_filter_and_pm1_pm7_navigation() {
    let dir = tempdir().expect("tempdir");
    let kernel = SparkflowKernel::open(long_ttl_config(dir.path())).expect("kernel opens");
    kernel
        .set_smart_clipboard_tz_offset_secs(0)
        .expect("UTC offset");
    let limits = UiLimits::default();
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let today_start = (now_secs / 86_400) * 86_400;

    for (days_ago, text) in [(0_u64, "day-0"), (1, "day-1"), (7, "day-7"), (8, "day-8")] {
        kernel
            .ingest_clipboard_capture_at(
                ClipboardCapture {
                    source_app: "Notes".into(),
                    source_bundle_id: None,
                    text: Some(text.into()),
                    media_path: None,
                    is_concealed: false,
                    is_transient: false,
                },
                UNIX_EPOCH + Duration::from_secs(today_start - days_ago * 86_400 + 3_600),
            )
            .expect("seed");
    }

    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::KeyPress {
                key: "cmd+shift+v".into(),
            },
        ))
        .expect("open smart clipboard");

    // 1. `⌘D` opens calendar WITHOUT mutating `date_filter`!
    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::KeyPress { key: "⌘D".into() },
        ))
        .expect("cmd+d open");
    let s1 = kernel.smart_clipboard_state().expect("state");
    assert!(s1.calendar_visible);
    assert_eq!(s1.date_filter, ClipboardDateFilter::Off);
    let today_ymd = s1.calendar_focused_day.expect("focused day initialized");

    // 2. Pressing `Ctrl+D` closes calendar, still with `date_filter == Off`!
    kernel
        .dispatch(UiIntent::new(
            3,
            UiIntentKind::KeyPress {
                key: "ctrl+d".into(),
            },
        ))
        .expect("ctrl+d close");
    let s2 = kernel.smart_clipboard_state().expect("state");
    assert!(!s2.calendar_visible);
    assert_eq!(s2.date_filter, ClipboardDateFilter::Off);

    // 3. Clicking Date button (`sc:toggle:date`) behaves IDENTICALLY to `⌘D`!
    kernel
        .dispatch(UiIntent::new(
            4,
            UiIntentKind::Execute {
                workflow_id: "sc:toggle:date".into(),
            },
        ))
        .expect("date button open");
    let s3 = kernel.smart_clipboard_state().expect("state");
    assert!(s3.calendar_visible);
    assert_eq!(s3.date_filter, ClipboardDateFilter::Off);

    // 4. `Alt+Up` (-7 days) and `Alt+Left` (-1 day) move focused calendar day to today - 8
    //    WITHOUT prematurely mutating `date_filter`, then `Alt+Down` (+7) and `Alt+Right` (+1)
    //    verify all 4 directions (`±1` and `±7`)!
    kernel
        .dispatch(UiIntent::new(
            5,
            UiIntentKind::KeyPress {
                key: "alt+up".into(),
            },
        ))
        .expect("alt+up -7");
    let s_minus_7 = kernel.smart_clipboard_state().expect("state");
    assert_eq!(s_minus_7.date_filter, ClipboardDateFilter::Off);
    let f7 = s_minus_7.calendar_focused_day.expect("focused -7");
    assert_eq!(
        days_from_civil(
            i64::from(today_ymd.0),
            i64::from(today_ymd.1),
            i64::from(today_ymd.2)
        ) - days_from_civil(i64::from(f7.0), i64::from(f7.1), i64::from(f7.2)),
        7
    );

    kernel
        .dispatch(UiIntent::new(
            6,
            UiIntentKind::KeyPress {
                key: "alt+left".into(),
            },
        ))
        .expect("alt+left -1 -> -8");
    let s_minus_8 = kernel.smart_clipboard_state().expect("state");
    let f8 = s_minus_8.calendar_focused_day.expect("focused -8");
    assert_eq!(
        days_from_civil(
            i64::from(today_ymd.0),
            i64::from(today_ymd.1),
            i64::from(today_ymd.2)
        ) - days_from_civil(i64::from(f8.0), i64::from(f8.1), i64::from(f8.2)),
        8
    );

    // Step forward +7 (`Alt+Down`) -> -1, then back -7 (`Alt+Up`) -> -8, then Enter confirms `-8`!
    kernel
        .dispatch(UiIntent::new(
            7,
            UiIntentKind::KeyPress {
                key: "alt+down".into(),
            },
        ))
        .expect("alt+down +7 -> -1");
    let f1 = kernel
        .smart_clipboard_state()
        .expect("state")
        .calendar_focused_day
        .expect("focused -1");
    assert_eq!(
        days_from_civil(
            i64::from(today_ymd.0),
            i64::from(today_ymd.1),
            i64::from(today_ymd.2)
        ) - days_from_civil(i64::from(f1.0), i64::from(f1.1), i64::from(f1.2)),
        1
    );

    kernel
        .dispatch(UiIntent::new(
            8,
            UiIntentKind::KeyPress {
                key: "alt+right".into(),
            },
        ))
        .expect("alt+right +1 -> today");
    assert_eq!(
        kernel
            .smart_clipboard_state()
            .expect("state")
            .calendar_focused_day,
        Some(today_ymd)
    );

    // Navigate back -7 (`Alt+Up`) and confirm with `Enter`!
    kernel
        .dispatch(UiIntent::new(
            9,
            UiIntentKind::KeyPress {
                key: "alt+up".into(),
            },
        ))
        .expect("alt+up -7");
    kernel
        .dispatch(UiIntent::new(
            10,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("enter confirms -7");
    let confirmed = kernel.smart_clipboard_state().expect("state");
    assert!(!confirmed.calendar_visible);
    assert_eq!(
        confirmed.date_filter,
        ClipboardDateFilter::CustomDay {
            year: f7.0,
            month: f7.1,
            day: f7.2,
        }
    );
    let snap = kernel.snapshot();
    validate_snapshot(&snap, &limits).expect("confirmed snapshot valid");
    let list = find_node(&snap.root, "results").expect("results");
    assert_eq!(list.children.len(), 1);
}

#[test]
fn r6_p1_14_calendar_true_weekday_alignment_jan_2027_starts_friday() {
    // Jan 1, 2027 is Friday -> column 5 (Sunday=0 .. Saturday=6).
    assert_eq!(first_weekday_of_month(2027, 1), 5);
    // Feb 1, 2027 is Monday -> column 1.
    assert_eq!(first_weekday_of_month(2027, 2), 1);
    // Aug 1, 2027 is Sunday -> column 0.
    assert_eq!(first_weekday_of_month(2027, 8), 0);

    let dir = tempdir().expect("tempdir");
    let kernel = SparkflowKernel::open(long_ttl_config(dir.path())).expect("kernel opens");
    let limits = UiLimits::default();

    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::KeyPress {
                key: "cmd+shift+v".into(),
            },
        ))
        .expect("open smart clipboard");
    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::KeyPress { key: "⌘D".into() },
        ))
        .expect("open calendar");
    // Jump directly to Jan 2027 via `sc:cal:day:2027-01-15`.
    kernel
        .dispatch(UiIntent::new(
            3,
            UiIntentKind::Execute {
                workflow_id: "sc:cal:day:2027-01-15".into(),
            },
        ))
        .expect("select 2027-01-15");

    let snap = kernel.snapshot();
    validate_snapshot(&snap, &limits).expect("Jan 2027 calendar validates");
    let calendar = find_node(&snap.root, "sc-calendar").expect("sc-calendar present");

    // Verify weekday metadata chip carries `first_weekday=5;week_start=sunday`.
    let weekdays_chip = find_node(calendar, "sc-cal-weekdays").expect("sc-cal-weekdays present");
    match &weekdays_chip.component {
        Component::Chip(chip) => {
            assert_eq!(
                chip.common.description.as_deref(),
                Some("first_weekday=5;week_start=sunday")
            );
        }
        other => panic!("expected Chip for sc-cal-weekdays, got {other:?}"),
    }

    // Collect all `sc-cal-day-*` grid buttons in order and verify 5 leading disabled blank cells
    // precede `sc-cal-day-2027-01-01` (placing Jan 1, 2027 strictly in column 5 = Friday!).
    let day_cells: Vec<(&str, &Button)> = calendar
        .children
        .iter()
        .filter_map(|child| match &child.component {
            Component::Button(btn) if child.id.starts_with("sc-cal-day-") => {
                Some((child.id.as_str(), btn))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        day_cells.len(),
        5 + 31,
        "Jan 2027 must have 5 leading pads + 31 days"
    );
    for (col, (id, btn)) in day_cells.iter().take(5).enumerate() {
        assert_eq!(*id, format!("sc-cal-day-pad-{col}"));
        assert!(btn.disabled);
        assert_eq!(btn.action, "sc:cal:noop");
    }
    assert_eq!(day_cells[5].0, "sc-cal-day-2027-01-01");
    assert_eq!(day_cells[5].1.action, "sc:cal:day:2027-01-01");
    assert!(!day_cells[5].1.disabled);
}

#[test]
fn r6_p1_14_utc_plus_8_midnight_cross_month_and_dst_23h_25h_boundaries() {
    // 1. UTC+8 at 2026-03-15 00:30:00 +08:00 (== 2026-03-14 16:30:00 UTC)
    //    Local date MUST be 2026-03-15 (NOT 2026-03-14!), with [2026-03-14 16:00Z, 2026-03-15 16:00Z).
    let tz_plus_8 = LocalTimezone::FixedOffset(8 * 3_600);
    let utc_2026_03_15_0030_plus8 =
        u64::try_from(days_from_civil(2026, 3, 14) * 86_400 + 16 * 3_600 + 30 * 60).unwrap();
    assert_eq!(
        local_ymd_at(utc_2026_03_15_0030_plus8, &tz_plus_8),
        (2026, 3, 15)
    );
    let (start_p8, end_p8) = ClipboardDateFilter::Today
        .bounds_with_tz(utc_2026_03_15_0030_plus8, &tz_plus_8)
        .expect("UTC+8 today bounds");
    assert_eq!(
        start_p8,
        u64::try_from(days_from_civil(2026, 3, 14) * 86_400 + 16 * 3_600).unwrap()
    );
    assert_eq!(end_p8 - start_p8, 86_400);

    // 2. Cross-month boundary at UTC+8: 2027-01-31 23:45 +08:00 vs 2027-02-01 00:15 +08:00.
    let jan31_2345_plus8 =
        u64::try_from(days_from_civil(2027, 1, 31) * 86_400 + 15 * 3_600 + 45 * 60).unwrap();
    let feb01_0015_plus8 =
        u64::try_from(days_from_civil(2027, 1, 31) * 86_400 + 16 * 3_600 + 15 * 60).unwrap();
    assert_eq!(local_ymd_at(jan31_2345_plus8, &tz_plus_8), (2027, 1, 31));
    assert_eq!(local_ymd_at(feb01_0015_plus8, &tz_plus_8), (2027, 2, 1));
    let (jan_start, jan_end) = ClipboardDateFilter::ThisMonth
        .bounds_with_tz(jan31_2345_plus8, &tz_plus_8)
        .expect("Jan 2027 month bounds");
    assert!(jan31_2345_plus8 >= jan_start && jan31_2345_plus8 < jan_end);
    assert!(feb01_0015_plus8 >= jan_end);

    // 3. DST spring-forward (23h = 82,800s) and fall-back (25h = 90,000s) day boundaries
    //    modeled on America/New_York 2026:
    //    - EST (-05:00 = -18,000s) -> EDT (-04:00 = -14,400s) at 2026-03-08 07:00:00 UTC
    //    - EDT (-04:00 = -14,400s) -> EST (-05:00 = -18,000s) at 2026-11-01 06:00:00 UTC
    let spring_ts = days_from_civil(2026, 3, 8) * 86_400 + 7 * 3_600;
    let fall_ts = days_from_civil(2026, 11, 1) * 86_400 + 6 * 3_600;
    let ny_tz = LocalTimezone::CustomTransitions(Arc::new(TzTransitions {
        transitions: vec![(spring_ts, -4 * 3_600), (fall_ts, -5 * 3_600)],
        initial_offset: -5 * 3_600,
        footer: None,
    }));

    // Spring-forward day (2026-03-08): 23 hours!
    let spring_noon_utc = u64::try_from(days_from_civil(2026, 3, 8) * 86_400 + 16 * 3_600).unwrap();
    let (sf_start, sf_end) = ClipboardDateFilter::Today
        .bounds_with_tz(spring_noon_utc, &ny_tz)
        .expect("spring forward bounds");
    assert_eq!(
        sf_start,
        u64::try_from(days_from_civil(2026, 3, 8) * 86_400 + 5 * 3_600).unwrap()
    );
    assert_eq!(
        sf_end,
        u64::try_from(days_from_civil(2026, 3, 9) * 86_400 + 4 * 3_600).unwrap()
    );
    assert_eq!(
        sf_end - sf_start,
        23 * 3_600,
        "spring-forward local day must span exactly 23 hours (82,800s)"
    );

    // Fall-back day (2026-11-01): 25 hours!
    let fall_noon_utc = u64::try_from(days_from_civil(2026, 11, 1) * 86_400 + 17 * 3_600).unwrap();
    let (fb_start, fb_end) = ClipboardDateFilter::Today
        .bounds_with_tz(fall_noon_utc, &ny_tz)
        .expect("fall back bounds");
    assert_eq!(
        fb_start,
        u64::try_from(days_from_civil(2026, 11, 1) * 86_400 + 4 * 3_600).unwrap()
    );
    assert_eq!(
        fb_end,
        u64::try_from(days_from_civil(2026, 11, 2) * 86_400 + 5 * 3_600).unwrap()
    );
    assert_eq!(
        fb_end - fb_start,
        25 * 3_600,
        "fall-back local day must span exactly 25 hours (90,000s)"
    );

    // Adjacent normal day (2026-03-09): 24 hours!
    let next_start = local_midnight_utc(2026, 3, 9, &ny_tz);
    let next_end = local_midnight_utc(2026, 3, 10, &ny_tz);
    assert_eq!(next_end - next_start, 24 * 3_600);

    // 4. Verify real OS LocalTimezone::System resolves cleanly (including on multi-threaded Unix!)
    //    and parses /etc/localtime TZif when present.
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (sys_y, sys_m, sys_d) = local_ymd_at(now_secs, &LocalTimezone::System);
    assert!((2020..=2100).contains(&sys_y));
    assert!((1..=12).contains(&sys_m));
    assert!((1..=31).contains(&sys_d));
    #[cfg(unix)]
    if let Ok(bytes) = std::fs::read("/etc/localtime") {
        let parsed = parse_tzif(&bytes).expect("/etc/localtime must parse cleanly as TZif");
        let tz_off = parsed.offset_secs_at(now_secs as i64);
        assert!((-12 * 3_600..=14 * 3_600).contains(&tz_off));
    }
}

/// Builds a minimal RFC 8536 TZif v2 binary with one historical transition, customizable
/// `ttinfo` entries `(utoff_secs, isdst)`, and an optional trailing `\n<POSIX-TZ>\n` footer.
fn build_synthetic_tzif_v2(
    transition_ts: i64,
    transition_type_idx: u8,
    ttinfos: &[(i32, u8)],
    footer: Option<&str>,
) -> Vec<u8> {
    let mut bytes = Vec::new();
    let push_header = |out: &mut Vec<u8>, timecnt: u32, typecnt: u32, charcnt: u32| {
        out.extend_from_slice(b"TZif2");
        out.extend_from_slice(&[0_u8; 15]);
        out.extend_from_slice(&0_u32.to_be_bytes()); // isutcnt
        out.extend_from_slice(&0_u32.to_be_bytes()); // isstdcnt
        out.extend_from_slice(&0_u32.to_be_bytes()); // leapcnt
        out.extend_from_slice(&timecnt.to_be_bytes());
        out.extend_from_slice(&typecnt.to_be_bytes());
        out.extend_from_slice(&charcnt.to_be_bytes());
    };
    // Empty v1 block (1 dummy ttinfo, 1 NUL abbrev byte) followed by 64-bit v2 block.
    push_header(&mut bytes, 0, 1, 1);
    bytes.extend_from_slice(&0_i32.to_be_bytes());
    bytes.push(0);
    bytes.push(0);
    bytes.push(0);

    // v2 header + 64-bit transition + type index + ttinfos + 1 NUL abbrev byte + footer.
    push_header(&mut bytes, 1, ttinfos.len() as u32, 1);
    bytes.extend_from_slice(&transition_ts.to_be_bytes());
    bytes.push(transition_type_idx);
    for &(utoff, isdst) in ttinfos {
        bytes.extend_from_slice(&utoff.to_be_bytes());
        bytes.push(isdst);
        bytes.push(0);
    }
    bytes.push(0);
    if let Some(f) = footer {
        bytes.push(b'\n');
        bytes.extend_from_slice(f.as_bytes());
        bytes.push(b'\n');
    }
    bytes
}

#[test]
fn carbon_r7_p1_16_posix_tz_rules_and_tzif_v2_footer_2027_dst() {
    // 1. Fixed offsets (remembering POSIX west-positive sign convention!).
    let cst8 = PosixTzRule::parse("CST-8").expect("CST-8 parses");
    assert_eq!(cst8.offset_secs_at(0), 8 * 3_600);
    assert_eq!(cst8.offset_secs_at(1_800_000_000), 8 * 3_600);

    let ist = PosixTzRule::parse("<+0530>-5:30").expect("<+0530>-5:30 parses");
    assert_eq!(ist.offset_secs_at(1_800_000_000), 5 * 3_600 + 30 * 60);

    // Non-POSIX zoneinfo names and incomplete DST specs without rules return None.
    assert!(PosixTzRule::parse("America/New_York").is_none());
    assert!(PosixTzRule::parse("EST5EDT").is_none());
    assert!(PosixTzRule::parse("").is_none());

    // 2. US `EST5EDT,M3.2.0,M11.1.0` across 2027 spring-forward (Mar 14) & fall-back (Nov 7).
    let us_east = PosixTzRule::parse("EST5EDT,M3.2.0,M11.1.0").expect("EST5EDT parses");
    let sf_exact_utc = days_from_civil(2027, 3, 14) * 86_400 + 7 * 3_600;
    assert_eq!(us_east.offset_secs_at(sf_exact_utc - 1), -5 * 3_600);
    assert_eq!(us_east.offset_secs_at(sf_exact_utc), -4 * 3_600);

    let fb_exact_utc = days_from_civil(2027, 11, 7) * 86_400 + 6 * 3_600;
    assert_eq!(us_east.offset_secs_at(fb_exact_utc - 1), -4 * 3_600);
    assert_eq!(us_east.offset_secs_at(fb_exact_utc), -5 * 3_600);

    // 3. Southern Hemisphere (`AEST-10AEDT,M10.1.0,M4.1.0/3`) & Julian (`Jn` / `n`) rules.
    let sydney = PosixTzRule::parse("AEST-10AEDT,M10.1.0,M4.1.0/3").expect("Sydney parses");
    let syd_jan = days_from_civil(2027, 1, 15) * 86_400;
    let syd_jul = days_from_civil(2027, 7, 15) * 86_400;
    assert_eq!(sydney.offset_secs_at(syd_jan), 11 * 3_600);
    assert_eq!(sydney.offset_secs_at(syd_jul), 10 * 3_600);

    // Leap year 2024: J60 skips Feb 29 -> Mar 1 01:30 UTC; zero-based 305 = Nov 1 03:00 DST (02:00 UTC).
    let julian = PosixTzRule::parse("STD0DST,J60/1:30,305/3").expect("Julian rule parses");
    let j_start = days_from_civil(2024, 3, 1) * 86_400 + 90 * 60;
    let j_end = days_from_civil(2024, 11, 1) * 86_400 + 2 * 3_600;
    assert_eq!(julian.offset_secs_at(j_start - 1), 0);
    assert_eq!(julian.offset_secs_at(j_start), 3_600);
    assert_eq!(julian.offset_secs_at(j_end - 1), 3_600);
    assert_eq!(julian.offset_secs_at(j_end), 0);

    // 4. Synthetic TZif v2 (`zic -b slim` style):
    //    - ttinfo[0] is DST (-4h, isdst=1) and ttinfo[1] is STD (-5h, isdst=0) -> initial_offset
    //      MUST pick ttinfo[1] (-5h), NOT blindly ttinfo[0]!
    //    - Last explicit transition is in 2020 -> 2027 timestamps MUST evaluate the trailing footer!
    let last_tx_2020 = days_from_civil(2020, 11, 1) * 86_400 + 6 * 3_600;
    let tzif_bytes = build_synthetic_tzif_v2(
        last_tx_2020,
        1,
        &[(-4 * 3_600, 1), (-5 * 3_600, 0)],
        Some("EST5EDT,M3.2.0,M11.1.0"),
    );
    let parsed = parse_tzif(&tzif_bytes).expect("synthetic TZif v2 parses");
    assert_eq!(parsed.initial_offset, -5 * 3_600);
    assert_eq!(parsed.footer, Some(us_east));
    assert_eq!(parsed.offset_secs_at(last_tx_2020 - 86_400), -5 * 3_600);

    let slim_ny_tz = LocalTimezone::CustomTransitions(Arc::new(parsed));
    let sf_day_len =
        local_midnight_utc(2027, 3, 15, &slim_ny_tz) - local_midnight_utc(2027, 3, 14, &slim_ny_tz);
    assert_eq!(sf_day_len, 23 * 3_600, "2027-03-14 must be a 23h DST day");
    let fb_day_len =
        local_midnight_utc(2027, 11, 8, &slim_ny_tz) - local_midnight_utc(2027, 11, 7, &slim_ny_tz);
    assert_eq!(fb_day_len, 25 * 3_600, "2027-11-07 must be a 25h DST day");
}

#[test]
fn carbon_r7_p1_18_ctrl_digits_switch_clipboard_category_and_never_quick_select() {
    let dir = tempdir().expect("tempdir");
    let recorder = Arc::new(RecordingExecutor::default());
    let kernel = SparkflowKernel::open_with_executor(long_ttl_config(dir.path()), recorder.clone())
        .expect("kernel opens");
    let limits = UiLimits::default();

    // (a) In normal List mode, `ctrl+2` MUST NOT execute row 1!
    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::SearchChanged {
                query: String::new(),
            },
        ))
        .expect("seed default list");
    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::KeyPress {
                key: "ctrl+2".into(),
            },
        ))
        .expect("ctrl+2 in list mode");
    assert!(
        recorder.recorded().is_empty(),
        "ctrl+2 must not execute a row in normal List mode"
    );

    // (b) In Smart Clipboard with `filter_bar_visible == false`, `ctrl+2` MUST switch to
    //     Category 2 (Text) and auto-disclose the filter bar — NOT execute/paste row 1!
    for text in ["first-note-alpha", "second-note-beta"] {
        kernel
            .ingest_clipboard_capture(ClipboardCapture {
                source_app: "Notes".into(),
                source_bundle_id: None,
                text: Some(text.into()),
                media_path: None,
                is_concealed: false,
                is_transient: false,
            })
            .expect("ingest text");
    }
    kernel
        .dispatch(UiIntent::new(
            3,
            UiIntentKind::KeyPress {
                key: "cmd+shift+v".into(),
            },
        ))
        .expect("open smart clipboard");
    let before = kernel.smart_clipboard_state().expect("active");
    assert!(!before.filter_bar_visible);
    assert_eq!(before.category, ClipboardItemKind::All);

    kernel
        .dispatch(UiIntent::new(
            4,
            UiIntentKind::KeyPress {
                key: "ctrl+2".into(),
            },
        ))
        .expect("ctrl+2 switches to Text category");
    let after = kernel.smart_clipboard_state().expect("still active");
    assert_eq!(after.category, ClipboardItemKind::Text);
    assert!(
        after.filter_bar_visible,
        "ctrl+2 must auto-disclose the filter bar so the active category chip is visible"
    );
    assert!(
        kernel.take_pending_paste_text().is_none(),
        "ctrl+2 must NOT paste/execute row 1"
    );
    assert!(
        recorder.recorded().is_empty(),
        "ctrl+2 must NOT invoke executor"
    );
    validate_snapshot(&kernel.snapshot(), &limits).expect("category snapshot valid");
}

#[test]
fn carbon_r7_p1_8_pipe_stall_transfers_child_handle_to_async_killer() {
    let reaper = PipeTeardownReaper::global().expect("global reaper");
    let mut reservation = reaper.reserve_slots(2).expect("reserve 2 slots");

    // Spawn a short-lived isolated child and wait for exit to mirror executor's post-try_wait path.
    let mut cmd = std::process::Command::new(std::env::current_exe().expect("test exe"));
    cmd.arg("--list")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd.spawn().expect("spawn test child");
    let child_pid = child.id();
    let _ = child.wait();
    let mut pending_child = Some(child);

    let cancel = Arc::new(AtomicBool::new(false));
    let (tx, rx) = std::sync::mpsc::sync_channel::<String>(1);
    let stalled_handle = thread::spawn(move || {
        thread::sleep(Duration::from_millis(180));
        let _ = tx.try_send(String::new());
    });

    let mut kill_dispatched = false;
    let deadline = Instant::now() + PIPE_TEARDOWN_TOTAL_BUDGET;
    let _ = finish_stderr_drainer_with_deadline(
        &cancel,
        rx,
        stalled_handle,
        &mut pending_child,
        child_pid,
        deadline,
        &mut kill_dispatched,
        &mut reservation,
    );

    assert!(kill_dispatched, "pipe stall must dispatch async kill");
    assert!(
        pending_child.is_none(),
        "Child HANDLE must be transferred via child.take() into sf-proc-killer, not dropped early"
    );
}
