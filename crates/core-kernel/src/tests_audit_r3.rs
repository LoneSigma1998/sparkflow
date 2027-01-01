//! Regression tests for Codex Round 3 findings:
//! R3-P1-5 (stderr drainer cancellation & guaranteed worker/fd cleanup) and
//! R3-P1-7 (exported `validate_windows_system_executable` helper).

use crate::executor::finish_stderr_drainer;
use crate::validate_windows_system_executable;
#[cfg(unix)]
use crate::{CommandSpec, LaunchMode, execute_command_spec};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
use std::thread;
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;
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
