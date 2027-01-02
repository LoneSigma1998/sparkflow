//! Regression tests for Codex Round 3, Round 4 & Round 5 findings:
//! R3-P1-5 / R4-P1-5 / R5-P1-5 (bounded pipe teardown & ownership-transferring `PipeTeardownReaper`),
//! R4-P1-6 (deadline-bounded chunked stdin writer & guaranteed join),
//! R3-P1-7 (exported `validate_windows_system_executable` helper), and
//! R5-P1-8 (immutable Windows system root ignoring `SystemRoot`/`WINDIR` + handle-based validation).

use crate::executor::{finish_stderr_drainer, finish_stdin_writer};
use crate::executor_reaper::{PendingPipeTeardown, PipeTeardownReaper, StdinWriteReport};
use crate::executor_win_root::verify_windows_root_candidate;
#[cfg(unix)]
use crate::{CommandSpec, LaunchMode, execute_command_spec};
use crate::{
    immutable_windows_system_root, set_verified_windows_system_root, trusted_windows_system_exe,
    validate_windows_system_executable,
};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Condvar, Mutex,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::tempdir;

#[cfg(unix)]
#[test]
fn r3_p1_5_normal_exit_cleans_up_inherited_stderr_grandchild_and_drainer() {
    let dir = tempdir().expect("tempdir");
    let pid_file = dir.path().join("grandchild.pid");
    let script = format!(
        "(/bin/sleep 30 >&2) & printf \"%s\" \"$!\" > '{}'; exit 0",
        pid_file.display()
    );
    let spec = CommandSpec {
        program: "/bin/sh".into(),
        args: vec!["-c".into(), script],
        stdin: None,
        env: Vec::new(),
        current_dir: None,
        launch_mode: LaunchMode::WaitWithTimeout(Duration::from_secs(5)),
    };

    let start = Instant::now();
    execute_command_spec(&spec).expect("normal parent exit should succeed");
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_millis(600),
        "expected prompt return after cleaning up inherited-stderr grandchild, took {elapsed:?}"
    );

    let gc_pid = std::fs::read_to_string(&pid_file)
        .expect("grandchild pid file written")
        .trim()
        .to_owned();
    assert!(
        gc_pid.parse::<u32>().is_ok(),
        "invalid grandchild pid: {gc_pid:?}"
    );

    let mut alive = true;
    for _ in 0..25 {
        let status = std::process::Command::new("/bin/kill")
            .args(["-0", &gc_pid])
            .stderr(std::process::Stdio::null())
            .status()
            .expect("kill -0 runs");
        if !status.success() {
            alive = false;
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        !alive,
        "inherited-stderr grandchild PID {gc_pid} must be terminated so stderr drainer gets EOF"
    );
}

#[test]
fn r3_p1_5_finish_stderr_drainer_joins_reader_thread_on_eof_and_cancel() {
    // 1. Fast path: EOF arrives within initial grace window and drainer thread is joined.
    let cancel_fast = Arc::new(AtomicBool::new(false));
    let exited_fast = Arc::new(AtomicBool::new(false));
    let (tx_fast, rx_fast) = mpsc::sync_channel::<String>(1);
    let exited_fast_worker = Arc::clone(&exited_fast);
    let handle_fast = thread::spawn(move || {
        let _ = tx_fast.try_send("fast-stderr".into());
        exited_fast_worker.store(true, Ordering::Release);
    });
    let text_fast = finish_stderr_drainer(&cancel_fast, rx_fast, handle_fast, 0);
    assert_eq!(text_fast, "fast-stderr");
    assert!(
        exited_fast.load(Ordering::Acquire),
        "stderr drainer thread must be joined and exited on EOF path"
    );

    // 2. Timeout/cancel path: initial 50ms grace expires, cancel flag is set, and thread is joined.
    let cancel_slow = Arc::new(AtomicBool::new(false));
    let exited_slow = Arc::new(AtomicBool::new(false));
    let (tx_slow, rx_slow) = mpsc::sync_channel::<String>(1);
    let cancel_slow_worker = Arc::clone(&cancel_slow);
    let exited_slow_worker = Arc::clone(&exited_slow);
    let handle_slow = thread::spawn(move || {
        while !cancel_slow_worker.load(Ordering::Acquire) {
            thread::sleep(Duration::from_millis(5));
        }
        let _ = tx_slow.try_send("cancelled-stderr".into());
        exited_slow_worker.store(true, Ordering::Release);
    });
    let text_slow = finish_stderr_drainer(&cancel_slow, rx_slow, handle_slow, 0);
    assert!(cancel_slow.load(Ordering::Acquire));
    assert_eq!(text_slow, "cancelled-stderr");
    assert!(
        exited_slow.load(Ordering::Acquire),
        "stderr drainer thread must be joined and exited on cancel/post-kill path"
    );

    // 3. R4-P1-5: even when the drainer finishes AFTER the first 150ms post-kill grace,
    //    finish_stderr_drainer retries kill and ALWAYS joins handle (never silently detaching!).
    let cancel_late = Arc::new(AtomicBool::new(false));
    let exited_late = Arc::new(AtomicBool::new(false));
    let (tx_late, rx_late) = mpsc::sync_channel::<String>(1);
    let cancel_late_worker = Arc::clone(&cancel_late);
    let exited_late_worker = Arc::clone(&exited_late);
    let handle_late = thread::spawn(move || {
        while !cancel_late_worker.load(Ordering::Acquire) {
            thread::sleep(Duration::from_millis(5));
        }
        thread::sleep(Duration::from_millis(100));
        let _ = tx_late.try_send("bounded-late-stderr".into());
        exited_late_worker.store(true, Ordering::Release);
    });
    let text_late = finish_stderr_drainer(&cancel_late, rx_late, handle_late, 0);
    assert!(cancel_late.load(Ordering::Acquire));
    assert_eq!(text_late, "bounded-late-stderr");
    assert!(
        exited_late.load(Ordering::Acquire),
        "R4-P1-5: finish_stderr_drainer must guarantee real handle.join() on timeout/retry path"
    );
}

#[cfg(unix)]
#[test]
fn r4_p1_5_timeout_path_kills_grandchild_and_bounds_stderr() {
    let dir = tempdir().expect("tempdir");
    let pid_file = dir.path().join("timeout-gc.pid");
    let script = format!(
        "(/bin/sleep 30 >&2) & printf \"%s\" \"$!\" > '{}'; printf 'err-chunk%.0s' $(seq 1 800) >&2; /bin/sleep 30",
        pid_file.display()
    );
    let spec = CommandSpec {
        program: "/bin/sh".into(),
        args: vec!["-c".into(), script],
        stdin: None,
        env: Vec::new(),
        current_dir: None,
        launch_mode: LaunchMode::WaitWithTimeout(Duration::from_millis(150)),
    };

    let start = Instant::now();
    let err = execute_command_spec(&spec).expect_err("sleeping child must time out");
    let elapsed = start.elapsed();
    assert!(
        err.to_string().contains("timed out"),
        "expected timeout error, got: {err}"
    );
    assert!(
        elapsed < Duration::from_millis(800),
        "timeout + drainer join took too long: {elapsed:?}"
    );

    if let Ok(raw_pid) = std::fs::read_to_string(&pid_file) {
        let gc_pid = raw_pid.trim();
        if gc_pid.parse::<u32>().is_ok() {
            let mut alive = true;
            for _ in 0..25 {
                let status = std::process::Command::new("/bin/kill")
                    .args(["-0", gc_pid])
                    .stderr(std::process::Stdio::null())
                    .status()
                    .expect("kill -0 runs");
                if !status.success() {
                    alive = false;
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            assert!(
                !alive,
                "grandchild PID {gc_pid} must be terminated on timeout"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn r4_p1_6_stdin_write_respects_deadline_when_child_never_reads_stdin() {
    // 1. Real child that sleeps without reading stdin while receiving a 256 KiB stdin payload
    //    (larger than OS pipe buffers) with a strict 120ms deadline.
    let payload = "x".repeat(256 * 1024);
    let spec = CommandSpec {
        program: "/bin/sleep".into(),
        args: vec!["5".into()],
        stdin: Some(payload.clone()),
        env: Vec::new(),
        current_dir: None,
        launch_mode: LaunchMode::WaitWithTimeout(Duration::from_millis(120)),
    };

    let start = Instant::now();
    let err = execute_command_spec(&spec).expect_err("unreading child must time out");
    let elapsed = start.elapsed();
    assert!(
        err.to_string().contains("timed out"),
        "expected timeout error, got: {err}"
    );
    assert!(
        elapsed < Duration::from_millis(500),
        "R4-P1-6: stdin write must respect 120ms deadline (<500ms total), took {elapsed:?}"
    );

    // 2. Positive control: a child that consumes all 256 KiB from stdin succeeds cleanly.
    let dir = tempdir().expect("tempdir");
    let out_file = dir.path().join("stdin-count.txt");
    let consume_spec = CommandSpec {
        program: "/bin/sh".into(),
        args: vec!["-c".into(), format!("wc -c > '{}'", out_file.display())],
        stdin: Some(payload),
        env: Vec::new(),
        current_dir: None,
        launch_mode: LaunchMode::WaitWithTimeout(Duration::from_secs(3)),
    };
    execute_command_spec(&consume_spec).expect("child consuming 256 KiB stdin should succeed");
    let byte_count: usize = std::fs::read_to_string(&out_file)
        .expect("output written")
        .trim()
        .parse()
        .expect("valid byte count");
    assert_eq!(byte_count, 256 * 1024);
}

#[test]
fn r4_p1_6_finish_stdin_writer_cancels_and_joins_cleanly() {
    let cancel = Arc::new(AtomicBool::new(false));
    let exited = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::sync_channel::<StdinWriteReport>(1);
    let cancel_worker = Arc::clone(&cancel);
    let exited_worker = Arc::clone(&exited);
    let handle = thread::spawn(move || {
        while !cancel_worker.load(Ordering::Acquire) {
            thread::sleep(Duration::from_millis(5));
        }
        let _ = tx.try_send(StdinWriteReport {
            bytes_written: 0,
            expected_bytes: 16,
            cancelled_or_timed_out: true,
            io_result: Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "cancelled",
            )),
        });
        exited_worker.store(true, Ordering::Release);
    });
    let err = finish_stdin_writer(&cancel, rx, handle, 0, 16)
        .expect_err("R6-P1-16: cancelled/incomplete stdin writer must return Err");
    assert!(
        err.to_string().contains("0/16") || err.to_string().contains("cancelled"),
        "unexpected error: {err}"
    );
    assert!(cancel.load(Ordering::Acquire));
    assert!(
        exited.load(Ordering::Acquire),
        "R4-P1-6: stdin writer thread must be joined cleanly"
    );
}

#[test]
fn r3_p1_7_validate_windows_system_executable_enforces_regular_non_symlink_file() {
    let dir = tempdir().expect("tempdir");
    let regular = dir.path().join("taskkill.exe");
    std::fs::write(&regular, b"MZ-stub").expect("write stub executable");

    validate_windows_system_executable(&regular).expect("regular file passes");
    assert!(validate_windows_system_executable(dir.path()).is_err());
    assert!(validate_windows_system_executable(&dir.path().join("missing.exe")).is_err());

    #[cfg(unix)]
    {
        let link = dir.path().join("taskkill-symlink.exe");
        std::os::unix::fs::symlink(&regular, &link).expect("create symlink");
        let err = validate_windows_system_executable(&link)
            .expect_err("symlinked executable must fail closed");
        assert!(err.to_string().contains("symlink"), "got: {err}");
    }
}

#[cfg(unix)]
#[test]
fn r5_p1_5_escaped_descendant_never_blocks_action_path_and_reaper_joins_handle() {
    let dir = tempdir().expect("tempdir");
    let done_file = dir.path().join("escaped-done.txt");
    let reaper = PipeTeardownReaper::global().expect("global reaper");
    let enqueued_before = reaper.enqueued_count();
    let joined_before = reaper.joined_count();

    // Spawn a child that creates a session-escaped (`setsid`) descendant keeping
    // stderr (fd 2) open for ~600ms, then completes a handshake before the parent
    // exits 0 so the descendant has already escaped the process group before teardown.
    let spec = if Path::new("/usr/bin/perl").exists() {
        CommandSpec {
            program: "/usr/bin/perl".into(),
            args: vec![
                "-MPOSIX=setsid".into(),
                "-e".into(),
                r#"
                    my $done = $ARGV[0];
                    pipe(my $r, my $w) or die $!;
                    my $pid = fork();
                    die $! unless defined $pid;
                    if ($pid == 0) {
                        close($r);
                        setsid();
                        syswrite($w, "1");
                        close($w);
                        select(undef, undef, undef, 1.5);
                        open(my $fh, ">", $done) and close($fh);
                        exit 0;
                    }
                    close($w);
                    my $buf = "";
                    sysread($r, $buf, 1);
                    close($r);
                    exit 0;
                "#
                .into(),
                done_file.to_string_lossy().into_owned(),
            ],
            stdin: None,
            env: Vec::new(),
            current_dir: None,
            launch_mode: LaunchMode::WaitWithTimeout(Duration::from_secs(5)),
        }
    } else {
        CommandSpec {
            program: "python3".into(),
            args: vec![
                "-c".into(),
                r#"
import os, sys, time
done = sys.argv[1]
r, w = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(r)
    os.setsid()
    os.write(w, b"1")
    os.close(w)
    time.sleep(1.5)
    with open(done, "w") as fh:
        fh.write("done")
    os._exit(0)
os.close(w)
os.read(r, 1)
os.close(r)
"#
                .into(),
                done_file.to_string_lossy().into_owned(),
            ],
            stdin: None,
            env: Vec::new(),
            current_dir: None,
            launch_mode: LaunchMode::WaitWithTimeout(Duration::from_secs(5)),
        }
    };

    let start = Instant::now();
    execute_command_spec(&spec).expect("normal exit must not hang on setsid descendant");
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_millis(1200),
        "R5-P1-5: escaped setsid descendant must never block action path (<1200ms), took {elapsed:?}"
    );
    assert!(
        !done_file.exists(),
        "action path must return while the 1500ms escaped setsid descendant is still alive"
    );
    assert!(
        reaper.enqueued_count() > enqueued_before,
        "drainer JoinHandle must be transferred to PipeTeardownReaper"
    );

    // Wait for the escaped descendant to finish sleeping and close stderr, then confirm
    // PipeTeardownReaper actually joins the transferred drainer handle.
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if done_file.exists() && reaper.joined_count() > joined_before {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        done_file.exists(),
        "escaped setsid descendant did not finish within timeout"
    );
    assert!(
        reaper.joined_count() > joined_before,
        "PipeTeardownReaper must join the transferred drainer JoinHandle once stderr closes"
    );
}

#[test]
fn r5_p1_5_finish_drainer_and_stdin_writer_hand_off_blocked_threads_to_reaper() {
    let reaper = PipeTeardownReaper::global().expect("global reaper");

    // 1. Simulated blocked stderr drainer staying open for 1200ms (past 250ms bounded teardown).
    let enqueued_stderr_before = reaper.enqueued_count();
    let joined_stderr_before = reaper.joined_count();
    let cancel_stderr = Arc::new(AtomicBool::new(false));
    let exited_stderr = Arc::new(AtomicBool::new(false));
    let (tx_stderr, rx_stderr) = mpsc::sync_channel::<String>(1);
    let exited_stderr_worker = Arc::clone(&exited_stderr);
    let handle_stderr = thread::spawn(move || {
        thread::sleep(Duration::from_millis(1200));
        let _ = tx_stderr.try_send("late-escaped-stderr".into());
        exited_stderr_worker.store(true, Ordering::Release);
    });

    let start_stderr = Instant::now();
    let stderr_out = finish_stderr_drainer(&cancel_stderr, rx_stderr, handle_stderr, 0);
    let elapsed_stderr = start_stderr.elapsed();
    assert!(
        elapsed_stderr < Duration::from_millis(900),
        "finish_stderr_drainer must return promptly (<900ms), took {elapsed_stderr:?}"
    );
    assert!(stderr_out.is_empty());
    assert!(cancel_stderr.load(Ordering::Acquire));
    assert!(
        !exited_stderr.load(Ordering::Acquire),
        "finish_stderr_drainer must return before the 1200ms blocked thread finishes"
    );
    assert!(
        reaper.enqueued_count() > enqueued_stderr_before,
        "stderr handle must be handed off to PipeTeardownReaper"
    );
    assert!(
        reaper.pending_count() >= 1,
        "reaper must retain pending ownership while blocked thread is still running"
    );

    // 2. Simulated blocked stdin writer staying open for 1200ms (past 250ms bounded teardown).
    let enqueued_stdin_before = reaper.enqueued_count();
    let joined_stdin_before = reaper.joined_count();
    let cancel_stdin = Arc::new(AtomicBool::new(false));
    let exited_stdin = Arc::new(AtomicBool::new(false));
    let (tx_stdin, rx_stdin) = mpsc::sync_channel::<StdinWriteReport>(1);
    let exited_stdin_worker = Arc::clone(&exited_stdin);
    let handle_stdin = thread::spawn(move || {
        thread::sleep(Duration::from_millis(1200));
        let _ = tx_stdin.try_send(StdinWriteReport {
            bytes_written: 0,
            expected_bytes: 64,
            cancelled_or_timed_out: true,
            io_result: Ok(()),
        });
        exited_stdin_worker.store(true, Ordering::Release);
    });

    let start_stdin = Instant::now();
    let stdin_res = finish_stdin_writer(&cancel_stdin, rx_stdin, handle_stdin, 0, 64);
    let elapsed_stdin = start_stdin.elapsed();
    assert!(
        elapsed_stdin < Duration::from_millis(900),
        "finish_stdin_writer must return promptly (<900ms), took {elapsed_stdin:?}"
    );
    assert!(
        stdin_res.is_err(),
        "R6-P1-16: timed-out/handed-off stdin writer must return Err"
    );
    assert!(cancel_stdin.load(Ordering::Acquire));
    assert!(
        !exited_stdin.load(Ordering::Acquire),
        "finish_stdin_writer must return before the 1200ms blocked thread finishes"
    );
    assert!(
        reaper.enqueued_count() > enqueued_stdin_before,
        "stdin handle must be handed off to PipeTeardownReaper"
    );

    // Both transferred handles must be joined cleanly by PipeTeardownReaper once unblocked.
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if exited_stderr.load(Ordering::Acquire)
            && exited_stdin.load(Ordering::Acquire)
            && reaper.joined_count() >= joined_stderr_before + 2
            && reaper.joined_count() > joined_stdin_before
        {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        exited_stderr.load(Ordering::Acquire) && exited_stdin.load(Ordering::Acquire),
        "both simulated blocked workers must have completed"
    );
    assert!(
        reaper.joined_count() >= joined_stderr_before + 2,
        "PipeTeardownReaper must join both transferred JoinHandles once unblocked"
    );
}

#[test]
fn r5_p1_8_poisoned_system_root_and_windir_env_cannot_redirect_trusted_exe() {
    const CHILD_MARKER: &str = "SPARKFLOW_TEST_R5_P1_8_POISONED_ENV_CHILD";
    if std::env::var_os(CHILD_MARKER).is_some() {
        assert_eq!(
            std::env::var("SystemRoot").ok().as_deref(),
            Some(r"C:\EvilAttacker")
        );
        assert_eq!(
            std::env::var("WINDIR").ok().as_deref(),
            Some(r"C:\EvilAttacker")
        );
        let resolved = trusted_windows_system_exe(r"System32\taskkill.exe");
        assert!(
            !resolved.to_ascii_lowercase().contains("evilattacker"),
            "R5-P1-8: poisoned SystemRoot/WINDIR redirected trusted_windows_system_exe to {resolved}"
        );
        let root = immutable_windows_system_root();
        let expected = format!(
            "{}\\System32\\taskkill.exe",
            root.to_string_lossy().trim_end_matches(['\\', '/'])
        );
        assert_eq!(resolved, expected);
        assert!(
            resolved
                .to_ascii_lowercase()
                .ends_with(r"\windows\system32\taskkill.exe"),
            "expected immutable Windows system root executable path, got {resolved}"
        );
        return;
    }

    let current_exe = std::env::current_exe().expect("current test executable");
    let mut cmd = std::process::Command::new(current_exe);
    cmd.args([
        "--exact",
        "tests_audit_r3::r5_p1_8_poisoned_system_root_and_windir_env_cannot_redirect_trusted_exe",
        "--nocapture",
    ])
    .env(CHILD_MARKER, "1")
    .env("SystemRoot", r"C:\EvilAttacker")
    .env("WINDIR", r"C:\EvilAttacker");
    #[cfg(not(windows))]
    {
        cmd.env("SYSTEMROOT", r"C:\EvilAttacker");
    }
    let output = cmd.output().expect("spawn poisoned-env subprocess");
    assert!(
        output.status.success(),
        "poisoned-env child test failed: status={:?}\nstdout={}\nstderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn r5_p1_8_validate_windows_system_executable_rejects_relative_traversal_and_symlink_ancestors() {
    let dir = tempdir().expect("tempdir");
    let real_dir = dir.path().join("real_bin");
    std::fs::create_dir_all(&real_dir).expect("create real_bin");
    let regular = real_dir.join("taskkill.exe");
    std::fs::write(&regular, b"MZ-stub").expect("write stub");

    // 1. Valid absolute regular file in real directory passes.
    validate_windows_system_executable(&regular).expect("regular file in real dir passes");

    // 2. Relative path fails closed.
    let rel_err = validate_windows_system_executable(Path::new("taskkill.exe"))
        .expect_err("relative path must fail closed");
    assert!(rel_err.to_string().contains("relative"), "got: {rel_err}");

    // 3. Parent traversal (`..`) fails closed even if target exists.
    let traversal = real_dir.join("..").join("real_bin").join("taskkill.exe");
    let trav_err = validate_windows_system_executable(&traversal)
        .expect_err("parent traversal must fail closed");
    assert!(
        trav_err.to_string().contains("traversal"),
        "got: {trav_err}"
    );

    // 4. Symlinked ancestor directory fails closed on Unix.
    #[cfg(unix)]
    {
        let symlink_dir = dir.path().join("symlink_bin");
        std::os::unix::fs::symlink(&real_dir, &symlink_dir).expect("create symlink dir");
        let via_symlink_dir = symlink_dir.join("taskkill.exe");
        let anc_err = validate_windows_system_executable(&via_symlink_dir)
            .expect_err("symlinked ancestor directory must fail closed");
        assert!(
            anc_err.to_string().contains("symlinked ancestor"),
            "got: {anc_err}"
        );
    }
}

#[test]
fn carbon_r6_p1_1_reaper_overflow_never_blocks_caller_or_detaches_and_admission_fails_closed() {
    let reaper = PipeTeardownReaper::with_capacity(2).expect("reaper spawns");
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let mut exited_flags = Vec::new();

    // Reserve and fill both slots atomically while handles remain blocked (!is_finished()).
    for idx in 0..2_u32 {
        let mut res = reaper
            .reserve_slots(1)
            .expect("slot below capacity reserves atomically");
        let gate_worker = Arc::clone(&gate);
        let exited = Arc::new(AtomicBool::new(false));
        let exited_worker = Arc::clone(&exited);
        let handle = thread::spawn(move || {
            let (lock, cvar) = &*gate_worker;
            let mut released = lock.lock().expect("gate lock");
            while !*released {
                released = cvar.wait(released).expect("gate wait");
            }
            exited_worker.store(true, Ordering::Release);
        });
        exited_flags.push(exited);

        let start = Instant::now();
        res.enqueue_pipe(PendingPipeTeardown {
            handle,
            child_pid: 1000 + idx,
            cancel: Arc::new(AtomicBool::new(false)),
        });
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_millis(50),
            "CARBON-R6-P1-1: enqueue #{idx} must NEVER call unbounded join() on caller thread (<50ms), took {elapsed:?}"
        );
    }

    // At capacity (2/2), any additional reservation MUST fail closed immediately.
    let err = reaper
        .reserve_slots(1)
        .err()
        .expect("reaper at capacity must fail closed");
    assert!(
        err.to_string().contains("pipe teardown reaper at capacity"),
        "unexpected admission error: {err}"
    );

    assert_eq!(
        reaper.pending_count(),
        2,
        "CARBON-R6-P1-1: all 2 stalled handles must remain owned (zero detached JoinHandles)"
    );
    assert_eq!(reaper.joined_count(), 0);
    assert!(
        exited_flags
            .iter()
            .all(|flag| !flag.load(Ordering::Acquire)),
        "both handles should still be stalled before gate release"
    );

    // Unblock all stalled handles and verify the reaper joins every single one cleanly.
    {
        let (lock, cvar) = &*gate;
        *lock.lock().expect("gate lock") = true;
        cvar.notify_all();
    }

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if reaper.joined_count() == 2 && reaper.pending_count() == 0 {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(reaper.joined_count(), 2, "all 2 handles must be joined");
    assert_eq!(reaper.pending_count(), 0, "pending count must drain to 0");
    assert!(
        exited_flags.iter().all(|flag| flag.load(Ordering::Acquire)),
        "every worker must have exited cleanly"
    );
    assert!(
        reaper.reserve_slots(2).is_ok(),
        "drained reaper admits new commands again"
    );
}

#[test]
fn carbon_r6_p1_1_reaper_has_head_of_line_immunity() {
    let reaper = PipeTeardownReaper::with_capacity(4).expect("reaper spawns");
    let gate = Arc::new((Mutex::new(false), Condvar::new()));

    // Handle #1 stays stalled on `gate` at the front of the queue.
    let gate_worker = Arc::clone(&gate);
    let exited_first = Arc::new(AtomicBool::new(false));
    let exited_first_worker = Arc::clone(&exited_first);
    let handle_first = thread::spawn(move || {
        let (lock, cvar) = &*gate_worker;
        let mut released = lock.lock().expect("gate lock");
        while !*released {
            released = cvar.wait(released).expect("gate wait");
        }
        exited_first_worker.store(true, Ordering::Release);
    });
    let mut res = reaper.reserve_slots(2).expect("reserve 2 slots");
    res.enqueue_pipe(PendingPipeTeardown {
        handle: handle_first,
        child_pid: 2001,
        cancel: Arc::new(AtomicBool::new(false)),
    });

    // Handle #2 finishes quickly behind stalled handle #1.
    let exited_second = Arc::new(AtomicBool::new(false));
    let exited_second_worker = Arc::clone(&exited_second);
    let handle_second = thread::spawn(move || {
        thread::sleep(Duration::from_millis(15));
        exited_second_worker.store(true, Ordering::Release);
    });
    res.enqueue_pipe(PendingPipeTeardown {
        handle: handle_second,
        child_pid: 2002,
        cancel: Arc::new(AtomicBool::new(false)),
    });

    let deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < deadline {
        if reaper.joined_count() >= 1 {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        reaper.joined_count(),
        1,
        "CARBON-R6-P1-1: stalled handle #1 must not delay joining finished handle #2"
    );
    assert_eq!(reaper.pending_count(), 1);
    assert!(exited_second.load(Ordering::Acquire));
    assert!(
        !exited_first.load(Ordering::Acquire),
        "handle #1 should still be blocked while handle #2 was already joined"
    );

    // Release handle #1 and confirm it is joined too.
    {
        let (lock, cvar) = &*gate;
        *lock.lock().expect("gate lock") = true;
        cvar.notify_all();
    }
    let deadline = Instant::now() + Duration::from_secs(1);
    while Instant::now() < deadline {
        if reaper.joined_count() == 2 && reaper.pending_count() == 0 {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(reaper.joined_count(), 2);
    assert_eq!(reaper.pending_count(), 0);
    assert!(exited_first.load(Ordering::Acquire));
}

fn write_pe_fixture(path: &Path, total_len: usize, with_pe_signature: bool) {
    let mut data = vec![0_u8; total_len];
    if total_len >= 2 {
        data[0] = b'M';
        data[1] = b'Z';
    }
    if total_len >= 0x84 {
        let pe_offset: u32 = 0x80;
        data[60..64].copy_from_slice(&pe_offset.to_le_bytes());
        if with_pe_signature {
            data[0x80..0x84].copy_from_slice(b"PE\0\0");
        }
    }
    std::fs::write(path, data).expect("write PE fixture");
}

#[test]
fn carbon_r6_p1_6_hardened_probe_rejects_dummy_stubs_and_verifies_os_artifacts() {
    let dir = tempdir().expect("tempdir");
    let win_root = dir.path().join("Windows");
    let system32 = win_root.join("System32");
    let winsxs = win_root.join("WinSxS");
    let config = system32.join("config");
    std::fs::create_dir_all(&config).expect("create System32/config");
    std::fs::create_dir_all(&winsxs).expect("create WinSxS");

    let ntoskrnl = system32.join("ntoskrnl.exe");
    let ntdll = system32.join("ntdll.dll");
    let kernel32 = system32.join("kernel32.dll");
    let system_hive = config.join("SYSTEM");

    // 1. Classic unprivileged attacker dummy stub files on a data drive MUST fail closed.
    std::fs::write(&ntoskrnl, b"MZ-dummy-kernel").expect("dummy ntoskrnl");
    std::fs::write(&ntdll, b"MZ-dummy-ntdll").expect("dummy ntdll");
    std::fs::write(&kernel32, b"MZ-dummy-kernel32").expect("dummy kernel32");
    std::fs::write(&system_hive, b"regf-dummy").expect("dummy hive");
    std::fs::create_dir_all(winsxs.join("Manifests")).expect("Manifests dir");
    assert!(
        verify_windows_root_candidate(&win_root).is_none(),
        "CARBON-R6-P1-6: tiny dummy stub files must fail hardened OS root probe"
    );

    // 2. Full-sized files without valid PE\0\0 header MUST fail closed.
    write_pe_fixture(&ntoskrnl, 1_048_576, false);
    write_pe_fixture(&ntdll, 524_288, false);
    write_pe_fixture(&kernel32, 262_144, false);
    assert!(
        verify_windows_root_candidate(&win_root).is_none(),
        "CARBON-R6-P1-6: MZ files lacking valid PE header must fail hardened probe"
    );

    // 3. Undersized PE binary (1 byte below threshold) MUST fail closed.
    write_pe_fixture(&ntoskrnl, 1_048_575, true);
    write_pe_fixture(&ntdll, 524_288, true);
    write_pe_fixture(&kernel32, 262_144, true);
    assert!(
        verify_windows_root_candidate(&win_root).is_none(),
        "CARBON-R6-P1-6: undersized ntoskrnl.exe must fail hardened probe"
    );

    // 4. Empty WinSxS directory MUST fail closed even with valid PE binaries.
    write_pe_fixture(&ntoskrnl, 1_048_576, true);
    std::fs::remove_dir(winsxs.join("Manifests")).expect("remove Manifests");
    assert!(
        verify_windows_root_candidate(&win_root).is_none(),
        "CARBON-R6-P1-6: empty WinSxS directory must fail hardened probe"
    );
    std::fs::create_dir_all(winsxs.join("Manifests")).expect("restore Manifests");

    // 5. Missing System32/config/SYSTEM hive MUST fail closed.
    std::fs::remove_file(&system_hive).expect("remove SYSTEM hive");
    assert!(
        verify_windows_root_candidate(&win_root).is_none(),
        "CARBON-R6-P1-6: missing System32/config/SYSTEM must fail hardened probe"
    );
    std::fs::write(&system_hive, b"regf-hive").expect("restore SYSTEM hive");

    // 6. Symlinked binary MUST fail closed.
    #[cfg(unix)]
    {
        let external_pe = dir.path().join("external_ntoskrnl.exe");
        write_pe_fixture(&external_pe, 1_048_576, true);
        std::fs::remove_file(&ntoskrnl).expect("remove real ntoskrnl");
        std::os::unix::fs::symlink(&external_pe, &ntoskrnl).expect("symlink ntoskrnl");
        assert!(
            verify_windows_root_candidate(&win_root).is_none(),
            "CARBON-R6-P1-6: symlinked ntoskrnl.exe must fail hardened probe"
        );
        std::fs::remove_file(&ntoskrnl).expect("remove symlink");
        write_pe_fixture(&ntoskrnl, 1_048_576, true);
    }

    // 7. Complete layout check:
    //    - On non-Windows test hosts, the complete fixture validates.
    //    - On Windows, an unprivileged readable dummy SYSTEM hive STILL fails closed,
    //      while the real host OS root passes.
    #[cfg(not(windows))]
    {
        let verified = verify_windows_root_candidate(&win_root)
            .expect("complete non-symlink PE layout should pass on non-Windows fixture");
        assert_eq!(
            verified,
            std::fs::canonicalize(&win_root).expect("canonicalize win_root")
        );
    }
    #[cfg(windows)]
    {
        assert!(
            verify_windows_root_candidate(&win_root).is_none(),
            "CARBON-R6-P1-6: readable non-kernel-locked dummy SYSTEM hive must fail closed on Windows"
        );
        let host_root = immutable_windows_system_root();
        assert!(
            verify_windows_root_candidate(&host_root).is_some(),
            "real Windows OS root {} must pass hardened probe",
            host_root.display()
        );
    }
}

#[test]
fn carbon_r6_p1_6_set_verified_windows_system_root_rejects_invalid_and_seals_valid_root() {
    const CHILD_MARKER: &str = "SPARKFLOW_TEST_CARBON_R6_P1_6_SET_ROOT_CHILD";
    if let Some(root_env) = std::env::var_os(CHILD_MARKER) {
        let valid_root = PathBuf::from(root_env);
        set_verified_windows_system_root(valid_root)
            .expect("valid verified root seals OnceLock on first registration");
        // Idempotent re-registration with the same path succeeds.
        set_verified_windows_system_root(immutable_windows_system_root())
            .expect("idempotent re-registration succeeds");
        // Conflicting second root fails closed.
        assert!(
            set_verified_windows_system_root(PathBuf::from(r"Z:\OtherWindows")).is_err(),
            "conflicting second root must fail closed"
        );
        #[cfg(not(windows))]
        {
            assert_eq!(immutable_windows_system_root(), Path::new(r"D:\Windows"));
            assert_eq!(
                trusted_windows_system_exe(r"System32\taskkill.exe"),
                r"D:\Windows\System32\taskkill.exe"
            );
        }
        return;
    }

    // All relative, traversal, UNC, bare-drive, non-local, empty, and NUL paths must fail closed.
    let invalid_roots = [
        "",
        "Windows",
        r".\Windows",
        r"..\Windows",
        r"C:\Windows\..\Evil",
        "C:/Windows/../Evil",
        r"C:\Windows\.\System32",
        r"\\attacker\share\Windows",
        r"\\?\UNC\attacker\share\Windows",
        r"C:\",
        "/tmp/Windows",
        "C:\\Windows\0evil",
    ];
    for raw in invalid_roots {
        let Err(err) = set_verified_windows_system_root(PathBuf::from(raw)) else {
            panic!("invalid root {raw:?} must be rejected");
        };
        assert!(
            !err.to_string().is_empty(),
            "expected non-empty error for {raw:?}"
        );
    }

    // Run positive OnceLock sealing in an isolated subprocess so sibling tests see the default root.
    #[cfg(not(windows))]
    let child_root = PathBuf::from(r"\\?\d:\Windows\");
    #[cfg(windows)]
    let child_root = immutable_windows_system_root();

    let current_exe = std::env::current_exe().expect("current test executable");
    let output = std::process::Command::new(current_exe)
        .args([
            "--exact",
            "tests_audit_r3::carbon_r6_p1_6_set_verified_windows_system_root_rejects_invalid_and_seals_valid_root",
            "--nocapture",
        ])
        .env(CHILD_MARKER, &child_root)
        .output()
        .expect("spawn set_verified_windows_system_root subprocess");
    assert!(
        output.status.success(),
        "set_verified_windows_system_root subprocess failed: status={:?}\nstdout={}\nstderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
