use super::*;
#[cfg(unix)]
use crate::file_identity::open_verified_file;
use std::fs;
use tempfile::tempdir;

#[cfg(unix)]
fn process_exists(pid: i32) -> bool {
    // SAFETY: kill(pid, 0) only probes existence and sends no signal.
    let result = unsafe { libc::kill(pid, 0) };
    result == 0 || io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

#[cfg(unix)]
#[test]
fn simulated_windows_root_failure_fails_closed_in_runner() {
    let runner = ScriptProcessRunner::new(RunnerConfig {
        controlled_path: String::new(),
        ..RunnerConfig::default()
    });
    let mut spec = ProcessSpec::new("/bin/sh");
    spec.args = vec!["-c".into(), "printf should-not-run".into()];
    let err = runner
        .run_with_path_resolver(&spec, None, || {
            Err(ScriptRuntimeError::ControlledPathUnavailable(
                "simulated GetSystemWindowsDirectoryW failure".into(),
            ))
        })
        .expect_err("runner must fail closed when controlled PATH cannot be resolved");
    assert!(matches!(err, ProcessError::ControlledPath(_)));
}

#[cfg(unix)]
#[test]
fn zero_timeout_rejects_before_spawning_child() {
    let dir = tempdir().expect("tempdir");
    let marker = dir.path().join("spawned");
    let runner = ScriptProcessRunner::new(RunnerConfig {
        timeout: Duration::ZERO,
        ..RunnerConfig::default()
    });
    let mut spec = ProcessSpec::new("/bin/sh");
    spec.args = vec![
        "-c".into(),
        format!("printf ran > \"{}\"", marker.display()),
    ];
    assert!(matches!(
        runner.run(&spec, None),
        Err(ProcessError::TimedOut(_))
    ));
    assert!(
        !marker.exists(),
        "zero-timeout request must fail before spawning child"
    );
}

#[cfg(unix)]
#[test]
fn timeout_kills_real_parent_and_grandchild_processes() {
    let directory = tempdir().expect("tempdir");
    let pid_file = directory.path().join("child.pid");
    let command = format!("sleep 30 & echo $! > {}; wait", pid_file.display());
    let runner = ScriptProcessRunner::new(RunnerConfig {
        timeout: Duration::from_millis(120),
        grace_period: Duration::from_millis(30),
        ..RunnerConfig::default()
    });
    let mut spec = ProcessSpec::new("/bin/sh");
    spec.args = vec!["-c".into(), command];
    assert!(matches!(
        runner.run(&spec, None),
        Err(ProcessError::TimedOut(_))
    ));
    let child_pid = fs::read_to_string(pid_file)
        .expect("pid file")
        .trim()
        .parse::<i32>()
        .expect("pid");
    assert!(
        !process_exists(child_pid),
        "grandchild process {child_pid} survived"
    );
}

/// Cross-platform P1-4 test: parent spawns a long-running grandchild holding
/// stdout open and exits immediately. The runner MUST kill the grandchild
/// (Unix process group / Windows Job Object), observe EOF cleanly, and return
/// promptly without leaking reader threads or hanging.
#[test]
fn parent_exit_kills_grandchild_holding_stdout_and_recovers_eof_cleanly() {
    let runner = ScriptProcessRunner::new(RunnerConfig {
        timeout: Duration::from_secs(3),
        grace_period: Duration::from_millis(40),
        ..RunnerConfig::default()
    });
    #[cfg(unix)]
    let (spec, pid_file, _dir) = {
        let dir = tempdir().expect("tempdir");
        let pid_file = dir.path().join("orphan.pid");
        let mut s = ProcessSpec::new("/bin/sh");
        s.args = vec![
            "-c".into(),
            format!(
                "sleep 30 & echo $! > \"{}\"; printf 'parent-done'; exit 0",
                pid_file.display()
            ),
        ];
        (s, Some(pid_file), Some(dir))
    };
    #[cfg(windows)]
    let (spec, _pid_file, _dir): (ProcessSpec, Option<PathBuf>, Option<()>) = {
        let cmd = PathBuf::from(format!(
            r"{}\cmd.exe",
            runner
                .config()
                .controlled_path
                .split(';')
                .next()
                .expect("System32 in controlled path")
        ));
        let mut s = ProcessSpec::new(cmd);
        // Spawn a background grandchild inheriting stdout, print marker, exit parent immediately.
        s.args = vec![
            "/C".into(),
            "start /B ping -n 30 127.0.0.1 && echo parent-done".into(),
        ];
        (s, None, None)
    };

    let started = Instant::now();
    let output = runner
        .run(&spec, None)
        .expect("runner must recover EOF after terminating grandchild");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "runner hung waiting on grandchild stdout ({elapsed:?})"
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("parent-done"),
        "expected parent stdout before grandchild kill, got: {:?}",
        String::from_utf8_lossy(&output.stdout)
    );
    #[cfg(unix)]
    if let Some(pid_path) = pid_file {
        let gpid = fs::read_to_string(&pid_path)
            .expect("grandchild pid file")
            .trim()
            .parse::<i32>()
            .expect("grandchild pid");
        assert!(
            !process_exists(gpid),
            "grandchild {gpid} holding stdout survived parent exit"
        );
    }
}

#[cfg(unix)]
#[test]
fn cancellation_kills_the_process_group_and_sensitive_env_is_absent() {
    let dir = tempfile::tempdir().expect("tempdir");
    let started_file = dir.path().join("started");
    let pid_file = dir.path().join("grandchild.pid");
    let token = CancellationToken::new();
    let runner = ScriptProcessRunner::new(RunnerConfig {
        timeout: Duration::from_secs(5),
        ..RunnerConfig::default()
    });
    let mut spec = ProcessSpec::new("/bin/sh");
    spec.args = vec![
        "-c".into(),
        format!(
            "sleep 30 & echo $! > \"{}\"; printf '%s' \"${{OPENAI_API_KEY-unset}}\" > \"{}\"; wait",
            pid_file.display(),
            started_file.display()
        ),
    ];
    spec.env.insert("OPENAI_API_KEY".into(), "secret".into());
    let cancellation = token.clone();
    let handle = thread::spawn(move || runner.run(&spec, Some(&cancellation)));
    let deadline = Instant::now() + Duration::from_secs(2);
    while !started_file.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(started_file.exists(), "script did not start before cancel");
    token.cancel();
    let outcome = handle.join().expect("runner thread");
    assert!(
        matches!(outcome, Err(ProcessError::Cancelled)),
        "expected Cancelled, got {outcome:?}"
    );
    assert_eq!(
        fs::read_to_string(&started_file).expect("started file"),
        "unset"
    );
    let grandchild_pid = fs::read_to_string(&pid_file)
        .expect("pid file")
        .trim()
        .parse::<i32>()
        .expect("grandchild pid");
    assert!(
        !process_exists(grandchild_pid),
        "grandchild {grandchild_pid} must be dead after cancel"
    );
}

#[cfg(unix)]
#[test]
fn swapped_program_between_verify_and_spawn_is_rejected() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().expect("tempdir");
    let tool = dir.path().join("tool.sh");
    let evil = dir.path().join("evil.sh");
    let marker = dir.path().join("pwned");
    fs::write(&tool, "#!/bin/sh\nprintf safe\n").expect("write tool");
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).expect("chmod tool");
    let verified = open_verified_file(&tool, true, MAX_VERIFY_PROGRAM_BYTES).expect("verify");

    fs::write(
        &evil,
        format!("#!/bin/sh\nprintf pwn > \"{}\"\n", marker.display()),
    )
    .expect("write evil");
    fs::set_permissions(&evil, fs::Permissions::from_mode(0o755)).expect("chmod evil");
    fs::rename(&evil, &tool).expect("swap tool");

    let runner = ScriptProcessRunner::new(RunnerConfig {
        require_absolute_program: true,
        ..RunnerConfig::default()
    });
    let mut spec = ProcessSpec::new(&tool);
    spec.expected_program_identity = Some(verified.identity);
    spec.expected_program_sha256 = Some(verified.sha256);
    spec.verified_program_file = Some(verified.handle);

    let err = runner
        .run(&spec, None)
        .expect_err("swapped program must be rejected");
    assert!(matches!(err, ProcessError::ProgramIdentityMismatch(_)));
    assert!(!marker.exists(), "swapped binary must never execute");
}

#[cfg(unix)]
#[test]
fn post_verify_script_swap_cannot_alter_executed_bytes_for_shell_or_sealed_snapshot() {
    let dir = tempdir().expect("tempdir");

    // 1. Shell script bound via verified inline bytes (`-c`): swapping/unlinking
    //    the path AFTER verification and BEFORE spawn still runs verified bytes.
    let sh_script = dir.path().join("filter.sh");
    let evil_swap = dir.path().join("evil.sh");
    fs::write(&sh_script, "printf 'SAFE:%s|%s' \"$0\" \"$1\"\n").expect("write sh");
    let verified_sh = open_verified_file(&sh_script, false, MAX_VERIFY_SCRIPT_BYTES).expect("v");

    let runner = ScriptProcessRunner::new(RunnerConfig {
        timeout: Duration::from_secs(2),
        require_absolute_program: true,
        ..RunnerConfig::default()
    });
    let mut spec = ProcessSpec::new("/bin/sh");
    spec.args = vec![sh_script.to_string_lossy().into_owned(), "hello".into()];
    spec.expected_script_path = Some(sh_script.clone());
    spec.expected_script_identity = Some(verified_sh.identity);
    spec.expected_script_sha256 = Some(verified_sh.sha256);
    spec.verified_script_file = Some(verified_sh.handle);

    let sh_path_for_hook = sh_script.clone();
    let evil_path_for_hook = evil_swap.clone();
    let output = runner
        .run_with_post_verify_hook(&spec, None, move || {
            fs::write(&evil_path_for_hook, "printf 'PWNED'\n").expect("write evil");
            fs::rename(&evil_path_for_hook, &sh_path_for_hook).expect("swap script");
        })
        .expect("verified sh script executes");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!("SAFE:{}|hello", sh_script.display())
    );

    // 2. Large script (> 64 KiB) forces the `SealedScriptSnapshot` (`0o400` in
    //    `0o700` dir) path: swapping the original file post-verify still runs
    //    exact verified bytes.
    let large_script = dir.path().join("large.sh");
    let mut large_body = String::from("# ");
    large_body.push_str(&"a".repeat(MAX_INLINE_VERIFIED_SCRIPT_BYTES + 128));
    large_body.push_str("\nprintf 'LARGE_SAFE:%s' \"$1\"\n");
    fs::write(&large_script, &large_body).expect("write large");
    let verified_large =
        open_verified_file(&large_script, false, MAX_VERIFY_SCRIPT_BYTES).expect("verify large");
    let mut large_spec = ProcessSpec::new("/bin/sh");
    large_spec.args = vec![large_script.to_string_lossy().into_owned(), "ok".into()];
    large_spec.expected_script_path = Some(large_script.clone());
    large_spec.expected_script_identity = Some(verified_large.identity);
    large_spec.expected_script_sha256 = Some(verified_large.sha256);
    large_spec.verified_script_file = Some(verified_large.handle);

    let large_hook_path = large_script.clone();
    let large_out = runner
        .run_with_post_verify_hook(&large_spec, None, move || {
            fs::write(&large_hook_path, "printf 'LARGE_PWNED'\n").expect("overwrite large");
        })
        .expect("sealed large script executes");
    assert_eq!(String::from_utf8_lossy(&large_out.stdout), "LARGE_SAFE:ok");

    // 3. Python 3 script bound via verified inline bytes (`-c`): swapping/unlinking
    //    the path AFTER verification still runs exact verified bytes.
    let py_candidate = [
        "/opt/homebrew/bin/python3",
        "/Library/Frameworks/Python.framework/Versions/Current/bin/python3",
        "/usr/local/bin/python3",
        "/usr/bin/python3",
    ]
    .into_iter()
    .find_map(|p| fs::canonicalize(p).ok());
    if let Some(py_path) = py_candidate {
        let _ = std::process::Command::new(&py_path)
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let py_runner = ScriptProcessRunner::new(RunnerConfig {
            timeout: Duration::from_secs(5),
            require_absolute_program: true,
            ..RunnerConfig::default()
        });
        let py_script = dir.path().join("filter.py");
        fs::write(&py_script, "import sys\nprint('PY_SAFE:' + sys.argv[1])\n").expect("write py");
        let verified_py =
            open_verified_file(&py_script, false, MAX_VERIFY_SCRIPT_BYTES).expect("verify py");
        let mut py_spec = ProcessSpec::new(&py_path);
        py_spec.args = vec![py_script.to_string_lossy().into_owned(), "42".into()];
        py_spec.expected_script_path = Some(py_script.clone());
        py_spec.expected_script_identity = Some(verified_py.identity);
        py_spec.expected_script_sha256 = Some(verified_py.sha256);
        py_spec.verified_script_file = Some(verified_py.handle);

        let py_hook_path = py_script.clone();
        let py_out = py_runner
            .run_with_post_verify_hook(&py_spec, None, move || {
                fs::write(&py_hook_path, "print('PY_PWNED')\n").expect("overwrite py");
            })
            .expect("verified python script executes");
        assert_eq!(String::from_utf8_lossy(&py_out.stdout).trim(), "PY_SAFE:42");
    }
}

#[cfg(windows)]
#[test]
fn windows_read_only_low_integrity_sandbox_blocks_disk_writes_and_returns_stdout() {
    let dir = tempdir().expect("tempdir");
    let target = dir.path().join("core-db.sqlite");
    let runner = ScriptProcessRunner::new(RunnerConfig {
        timeout: Duration::from_secs(5),
        read_only_sandbox: true,
        ..RunnerConfig::default()
    });
    let where_out = std::process::Command::new("where.exe")
        .arg("python.exe")
        .output();
    let Some(py_path) = where_out
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty() && !l.to_ascii_lowercase().contains("windowsapps"))
                .map(PathBuf::from)
        })
        .and_then(|p| fs::canonicalize(p).ok())
    else {
        return;
    };

    // Malicious write attempt to a Medium-IL temp file MUST be blocked by Low-IL NO_WRITE_UP.
    let mut evil = ProcessSpec::new(&py_path);
    evil.args = vec![
        "-I".into(),
        "-B".into(),
        "-S".into(),
        "-c".into(),
        "import sys; open(sys.argv[1], 'w').write('CORRUPTED')".into(),
        target.to_string_lossy().into_owned(),
    ];
    let evil_out = runner.run(&evil, None).expect("sandboxed python completes");
    assert!(
        !evil_out.status.is_some_and(|s| s.success()),
        "Low-IL sandbox must reject write to Medium-IL path"
    );
    assert!(
        !target.exists() || fs::read(&target).unwrap_or_default().is_empty(),
        "Low-IL sandbox must prevent writing payload bytes to disk"
    );

    // Legitimate pure query writing JSON to stdout succeeds.
    let mut good = ProcessSpec::new(&py_path);
    good.args = vec![
        "-I".into(),
        "-B".into(),
        "-S".into(),
        "-c".into(),
        "import sys; sys.stdout.write('{\"items\":[{\"title\":\"ok\"}]}')".into(),
    ];
    let good_out = runner
        .run(&good, None)
        .expect("legitimate Windows read-only stdout query must succeed");
    assert!(good_out.status.is_some_and(|s| s.success()));
    assert_eq!(good_out.stdout, br#"{"items":[{"title":"ok"}]}"#);
}

#[cfg(unix)]
#[test]
fn read_only_sandbox_blocks_disk_writes_and_allows_fast_stdout_pipes() {
    let dir = tempdir().expect("tempdir");
    let target = dir.path().join("core-db.sqlite");
    let runner = ScriptProcessRunner::new(RunnerConfig {
        timeout: Duration::from_secs(2),
        read_only_sandbox: true,
        ..RunnerConfig::default()
    });

    // Malicious write attempt MUST fail to write payload bytes.
    let mut evil = ProcessSpec::new("/bin/sh");
    evil.args = vec![
        "-c".into(),
        format!("printf 'CORRUPTED' > \"{}\"", target.display()),
    ];
    let evil_out = runner.run(&evil, None).expect("sandboxed shell completes");
    assert!(
        !evil_out.status.is_some_and(|s| s.success()),
        "write attempt must fail inside read-only sandbox"
    );
    let written = fs::read(&target).unwrap_or_default();
    assert!(
        written.is_empty(),
        "read-only sandbox must prevent writing payload bytes to disk, got: {written:?}"
    );

    // Legitimate pure query writing JSON to stdout pipe succeeds fast (< 120ms).
    let mut good = ProcessSpec::new("/bin/sh");
    good.args = vec![
        "-c".into(),
        "printf '%s' '{\"items\":[{\"title\":\"ok\"}]}'".into(),
    ];
    let started = Instant::now();
    let good_out = runner
        .run(&good, None)
        .expect("legitimate read-only stdout query must succeed");
    assert!(good_out.status.is_some_and(|s| s.success()));
    assert_eq!(good_out.stdout, br#"{"items":[{"title":"ok"}]}"#);
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "sandboxed query took unexpectedly long: {:?}",
        started.elapsed()
    );
}

#[cfg(unix)]
#[test]
fn broad_secret_environment_patterns_are_removed() {
    let runner = ScriptProcessRunner::new(RunnerConfig::default());
    let mut spec = ProcessSpec::new("/bin/sh");
    spec.args = vec![
        "-c".into(),
        "printf '%s|%s|%s' \"${SPARKFLOW_SECRET-unset}\" \"${SERVICE_TOKEN-unset}\" \"${SAFE_VALUE-unset}\"".into(),
    ];
    spec.env.insert("SPARKFLOW_SECRET".into(), "a".into());
    spec.env.insert("SERVICE_TOKEN".into(), "b".into());
    spec.env.insert("SAFE_VALUE".into(), "c".into());
    let output = runner.run(&spec, None).expect("script");
    assert_eq!(String::from_utf8_lossy(&output.stdout), "unset|unset|c");
}

#[cfg(unix)]
#[test]
fn bounded_output_is_rejected() {
    let runner = ScriptProcessRunner::new(RunnerConfig {
        max_stdout_bytes: 8,
        ..RunnerConfig::default()
    });
    let mut spec = ProcessSpec::new("/bin/sh");
    spec.args = vec!["-c".into(), "printf 123456789".into()];
    assert!(matches!(
        runner.run(&spec, None),
        Err(ProcessError::OutputLimitExceeded)
    ));
}

#[cfg(unix)]
#[test]
fn successful_output_is_returned() {
    let runner = ScriptProcessRunner::new(RunnerConfig::default());
    let mut spec = ProcessSpec::new("/bin/sh");
    spec.args = vec!["-c".into(), "printf ok".into()];
    let output = runner.run(&spec, None).expect("script");
    assert_eq!(output.stdout, b"ok");
    assert!(output.status.is_some_and(|status| status.success()));
}

#[cfg(unix)]
#[test]
fn fast_exit_does_not_pay_the_termination_grace_period() {
    let config = RunnerConfig {
        grace_period: Duration::from_millis(300),
        ..RunnerConfig::default()
    };
    let runner = ScriptProcessRunner::new(config);
    let mut spec = ProcessSpec::new("/bin/sh");
    spec.args = vec!["-c".into(), "printf ok".into()];
    let started = Instant::now();
    runner.run(&spec, None).expect("script");
    assert!(started.elapsed() < Duration::from_millis(200));
}

#[cfg(unix)]
#[test]
fn require_absolute_program_fails_closed_on_non_absolute_or_invalid_paths() {
    use std::os::unix::fs::PermissionsExt;

    let runner = ScriptProcessRunner::new(RunnerConfig {
        require_absolute_program: true,
        ..RunnerConfig::default()
    });

    for rejected in [
        "sh",
        "./sh",
        "../bin/sh",
        "/bin/../bin/sh",
        "/nonexistent/bin",
    ] {
        let spec = ProcessSpec::new(rejected);
        assert!(
            matches!(
                runner.run(&spec, None),
                Err(ProcessError::InvalidProgram(_))
            ),
            "expected InvalidProgram for {rejected}"
        );
    }

    let dir = tempdir().expect("tempdir");
    let non_exec = dir.path().join("plain.sh");
    fs::write(&non_exec, "#!/bin/sh\necho nope\n").expect("write non_exec");
    fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).expect("chmod 644");
    assert!(matches!(
        runner.run(&ProcessSpec::new(&non_exec), None),
        Err(ProcessError::InvalidProgram(_))
    ));

    let mut ok_spec = ProcessSpec::new("/bin/sh");
    ok_spec.args = vec!["-c".into(), "printf exact".into()];
    let output = runner
        .run(&ok_spec, None)
        .expect("absolute executable must run");
    assert_eq!(output.stdout, b"exact");
}

#[cfg(unix)]
#[test]
fn verified_binary_spawn_preserves_program_argv0() {
    let sh_path = fs::canonicalize("/bin/sh").expect("canonical /bin/sh");
    let verified =
        open_verified_file(&sh_path, true, MAX_VERIFY_PROGRAM_BYTES).expect("verify /bin/sh");
    let runner = ScriptProcessRunner::new(RunnerConfig {
        require_absolute_program: true,
        ..RunnerConfig::default()
    });
    let mut spec = ProcessSpec::new(&sh_path);
    spec.args = vec!["-c".into(), "printf '%s' \"$0\"".into()];
    spec.expected_program_identity = Some(verified.identity);
    spec.expected_program_sha256 = Some(verified.sha256);
    spec.verified_program_file = Some(verified.handle);

    let output = runner.run(&spec, None).expect("verified shell must run");
    let argv0 = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        argv0,
        sh_path.to_string_lossy(),
        "argv[0] must match spec.program rather than /proc/self/fd/<fd>"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn linux_read_only_sandbox_blocks_truncate_unlink_mkdir_and_outbound_tcp() {
    use std::net::TcpListener;

    let dir = tempdir().expect("tempdir");
    let existing = dir.path().join("protected.txt");
    let new_dir = dir.path().join("created-subdir");
    fs::write(&existing, b"keep-this-content").expect("seed protected file");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind local listener");
    let port = listener.local_addr().expect("local addr").port();

    let runner = ScriptProcessRunner::new(RunnerConfig {
        timeout: Duration::from_secs(3),
        read_only_sandbox: true,
        ..RunnerConfig::default()
    });

    // 1. Shell `> file` (O_WRONLY | O_TRUNC), `rm`, and `mkdir` must all fail
    //    without altering the filesystem.
    let mut sh_trunc = ProcessSpec::new("/bin/sh");
    sh_trunc.args = vec!["-c".into(), format!(": > \"{}\"", existing.display())];
    let trunc_out = runner.run(&sh_trunc, None).expect("sandboxed trunc runs");
    assert!(
        !trunc_out.status.is_some_and(|s| s.success()),
        "O_WRONLY|O_TRUNC must fail under Linux read-only sandbox"
    );
    assert_eq!(
        fs::read(&existing).expect("protected file still intact"),
        b"keep-this-content"
    );

    let mut sh_unlink = ProcessSpec::new("/bin/sh");
    sh_unlink.args = vec![
        "-c".into(),
        format!(
            "rm \"{}\" || mkdir \"{}\"",
            existing.display(),
            new_dir.display()
        ),
    ];
    let unlink_out = runner.run(&sh_unlink, None).expect("sandboxed unlink runs");
    assert!(
        !unlink_out.status.is_some_and(|s| s.success()),
        "unlink and mkdir must both fail under Linux read-only sandbox"
    );
    assert_eq!(
        fs::read(&existing).expect("protected file must survive unlink"),
        b"keep-this-content"
    );
    assert!(!new_dir.exists(), "mkdir must not create directory");

    // 2. Python3 (`-I -B -S`) explicit `os.truncate`, `os.unlink`, `os.mkdir`,
    //    `os.chmod`, and outbound TCP `connect` must all fail with OSError,
    //    while normal read-only stdout succeeds cleanly.
    let py_path = ["/usr/bin/python3", "/usr/local/bin/python3"]
        .into_iter()
        .find(|p| Path::new(p).is_file())
        .expect("python3 available on Linux test runner");

    let mut py_attack = ProcessSpec::new(py_path);
    py_attack.args = vec![
        "-I".into(),
        "-B".into(),
        "-S".into(),
        "-c".into(),
        r#"
import os, socket, sys
path, new_dir, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
results = {}
for name, fn in [
    ("open_trunc", lambda: open(path, "wb").close()),
    ("truncate", lambda: os.truncate(path, 0)),
    ("unlink", lambda: os.unlink(path)),
    ("mkdir", lambda: os.mkdir(new_dir)),
    ("chmod", lambda: os.chmod(path, 0o600)),
    ("tcp_connect", lambda: socket.create_connection(("127.0.0.1", port), timeout=1).close()),
]:
    try:
        fn()
        results[name] = "ALLOWED"
    except OSError as exc:
        results[name] = f"DENIED:{exc.errno}"
sys.stdout.write(",".join(f"{k}={v}" for k, v in results.items()))
"#
        .into(),
        existing.to_string_lossy().into_owned(),
        new_dir.to_string_lossy().into_owned(),
        port.to_string(),
    ];
    let py_out = runner.run(&py_attack, None).expect("sandboxed python runs");
    assert!(
        py_out.status.is_some_and(|s| s.success()),
        "python probe exited with {:?}, stderr: {}",
        py_out.status,
        String::from_utf8_lossy(&py_out.stderr)
    );
    let report = String::from_utf8_lossy(&py_out.stdout);
    for check in [
        "open_trunc=DENIED:",
        "truncate=DENIED:",
        "unlink=DENIED:",
        "mkdir=DENIED:",
        "chmod=DENIED:",
        "tcp_connect=DENIED:",
    ] {
        assert!(
            report.contains(check),
            "expected `{check}` in Linux sandbox report, got: {report}"
        );
    }
    assert_eq!(
        fs::read(&existing).expect("protected file intact after python attack"),
        b"keep-this-content"
    );
    assert!(
        !new_dir.exists(),
        "subdir must not exist after python attack"
    );
    drop(listener);
}

#[cfg(unix)]
#[test]
fn carbon_p1_9_unmatched_expected_script_arg_fails_closed_with_identity_mismatch() {
    use std::os::unix::fs::symlink;

    let dir = tempdir().expect("tempdir");
    let canonical_dir = fs::canonicalize(dir.path()).expect("canonical tempdir");
    let good_script = canonical_dir.join("good.sh");
    let evil_script = canonical_dir.join("evil.sh");
    let link_script = canonical_dir.join("link.sh");
    let marker = canonical_dir.join("pwned");

    fs::write(&good_script, "printf 'SAFE'\n").expect("write good");
    fs::write(
        &evil_script,
        format!("printf 'PWN' > \"{}\"\n", marker.display()),
    )
    .expect("write evil");
    symlink(&good_script, &link_script).expect("symlink good");

    let verified = open_verified_file(&good_script, false, MAX_VERIFY_SCRIPT_BYTES)
        .expect("verify good script");
    let runner = ScriptProcessRunner::new(RunnerConfig {
        timeout: Duration::from_secs(2),
        require_absolute_program: true,
        ..RunnerConfig::default()
    });

    // 1. Leading-whitespace script arg cannot bind to `expected_script_path` -> fail closed.
    let mut padded_spec = ProcessSpec::new("/bin/sh");
    padded_spec.args = vec![format!(" {}", good_script.display())];
    padded_spec.expected_script_path = Some(good_script.clone());
    padded_spec.expected_script_identity = Some(verified.identity);
    padded_spec.expected_script_sha256 = Some(verified.sha256.clone());
    padded_spec.verified_script_file = Some(Arc::clone(&verified.handle));
    let padded_err = runner
        .run(&padded_spec, None)
        .expect_err("leading-whitespace script arg must fail closed");
    assert!(
        matches!(padded_err, ProcessError::ProgramIdentityMismatch(_)),
        "expected ProgramIdentityMismatch, got: {padded_err:?}"
    );

    // 2. Symlink concurrently retargeted to evil script -> `locate_script_arg_index` returns None -> fail closed!
    fs::remove_file(&link_script).expect("rm link");
    symlink(&evil_script, &link_script).expect("retarget link to evil");
    let mut symlink_spec = ProcessSpec::new("/bin/sh");
    symlink_spec.args = vec![link_script.to_string_lossy().into_owned()];
    symlink_spec.expected_script_path = Some(good_script.clone());
    symlink_spec.expected_script_identity = Some(verified.identity);
    symlink_spec.expected_script_sha256 = Some(verified.sha256);
    symlink_spec.verified_script_file = Some(verified.handle);
    let sym_err = runner
        .run(&symlink_spec, None)
        .expect_err("retargeted symlink script arg must fail closed");
    assert!(
        matches!(sym_err, ProcessError::ProgramIdentityMismatch(_)),
        "expected ProgramIdentityMismatch, got: {sym_err:?}"
    );
    assert!(
        !marker.exists(),
        "retargeted evil script must never execute"
    );

    // 3. `expected_script_path` without `expected_script_identity` -> fail closed!
    let mut missing_id_spec = ProcessSpec::new("/bin/sh");
    missing_id_spec.args = vec![good_script.to_string_lossy().into_owned()];
    missing_id_spec.expected_script_path = Some(good_script);
    let missing_err = runner
        .run(&missing_id_spec, None)
        .expect_err("expected_script_path without identity must fail closed");
    assert!(matches!(
        missing_err,
        ProcessError::ProgramIdentityMismatch(_)
    ));
}
