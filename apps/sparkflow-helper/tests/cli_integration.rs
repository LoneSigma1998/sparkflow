use std::process::Command;

#[test]
fn help_and_version_exit_cleanly_with_zero() {
    let bin = env!("CARGO_BIN_EXE_sparkflow-helper");

    for flag in ["--help", "-h"] {
        let output = Command::new(bin)
            .arg(flag)
            .output()
            .expect("run sparkflow-helper --help");
        assert!(
            output.status.success(),
            "expected exit 0 for {flag}, got {:?}",
            output.status
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("--socket <PATH>"), "stdout: {stdout}");
        assert!(stdout.contains("--hotkey <COMBO>"), "stdout: {stdout}");
    }

    for flag in ["--version", "-V"] {
        let output = Command::new(bin)
            .arg(flag)
            .output()
            .expect("run sparkflow-helper --version");
        assert!(
            output.status.success(),
            "expected exit 0 for {flag}, got {:?}",
            output.status
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.trim().starts_with("sparkflow-helper "),
            "stdout: {stdout}"
        );
    }
}

#[test]
fn invalid_flag_exits_with_code_two() {
    let bin = env!("CARGO_BIN_EXE_sparkflow-helper");
    let output = Command::new(bin)
        .arg("--definitely-invalid-flag")
        .output()
        .expect("run sparkflow-helper invalid");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("unknown option"), "stderr: {stderr}");
}
