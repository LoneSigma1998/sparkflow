//! Regression tests for Codex Round 3, Round 4 & Round 5 findings:
//! R3-P1-5 / R4-P1-5 / R5-P1-5 (bounded pipe teardown & ownership-transferring `PipeTeardownReaper`),
//! R4-P1-6 (deadline-bounded chunked stdin writer & guaranteed join),
//! R3-P1-7 (exported `validate_windows_system_executable` helper), and
//! R5-P1-8 (immutable Windows system root ignoring `SystemRoot`/`WINDIR` + handle-based validation).

use crate::executor::{finish_stderr_drainer, finish_stdin_writer};
use crate::executor_reaper::PipeTeardownReaper;
#[cfg(unix)]
use crate::{CommandSpec, LaunchMode, execute_command_spec};
use crate::{
    immutable_windows_system_root, trusted_windows_system_exe, validate_windows_system_executable,
};
use std::path::Path;
use std::sync::{
    Arc,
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
        thread::sleep(Duration::from_millis(165));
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
    let (tx, rx) = mpsc::sync_channel::<std::io::Result<()>>(1);
    let cancel_worker = Arc::clone(&cancel);
    let exited_worker = Arc::clone(&exited);
    let handle = thread::spawn(move || {
        while !cancel_worker.load(Ordering::Acquire) {
            thread::sleep(Duration::from_millis(5));
        }
        let _ = tx.try_send(Ok(()));
        exited_worker.store(true, Ordering::Release);
    });
    assert!(finish_stdin_writer(&cancel, rx, handle, 0).is_none());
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
    let reaper = PipeTeardownReaper::global();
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
    let reaper = PipeTeardownReaper::global();

    // 1. Simulated blocked stderr drainer staying open for 700ms (past 250ms bounded teardown).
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

    // 2. Simulated blocked stdin writer staying open for 700ms (past 250ms bounded teardown).
    let enqueued_stdin_before = reaper.enqueued_count();
    let joined_stdin_before = reaper.joined_count();
    let cancel_stdin = Arc::new(AtomicBool::new(false));
    let exited_stdin = Arc::new(AtomicBool::new(false));
    let (tx_stdin, rx_stdin) = mpsc::sync_channel::<std::io::Result<()>>(1);
    let exited_stdin_worker = Arc::clone(&exited_stdin);
    let handle_stdin = thread::spawn(move || {
        thread::sleep(Duration::from_millis(1200));
        let _ = tx_stdin.try_send(Ok(()));
        exited_stdin_worker.store(true, Ordering::Release);
    });

    let start_stdin = Instant::now();
    let stdin_err = finish_stdin_writer(&cancel_stdin, rx_stdin, handle_stdin, 0);
    let elapsed_stdin = start_stdin.elapsed();
    assert!(
        elapsed_stdin < Duration::from_millis(900),
        "finish_stdin_writer must return promptly (<900ms), took {elapsed_stdin:?}"
    );
    assert!(stdin_err.is_none());
    assert!(cancel_stdin.load(Ordering::Acquire));
    assert!(
        !exited_stdin.load(Ordering::Acquire),
        "finish_stdin_writer must return before the 700ms blocked thread finishes"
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
