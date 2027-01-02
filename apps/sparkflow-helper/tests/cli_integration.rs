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

#[test]
fn self_test_emits_valid_json_report_and_loads_snippets_file() {
    let bin = env!("CARGO_BIN_EXE_sparkflow-helper");
    let tmp = tempfile::tempdir().expect("tempdir");
    let snippets_path = tmp.path().join("snippets.json");
    std::fs::write(
        &snippets_path,
        r#"{"snippets":[{"trigger":":sig","template":"Best,\n{cursor}\n-- {date}"}]}"#,
    )
    .expect("write snippets");

    let output = Command::new(bin)
        .args(["--self-test", "--snippets-file"])
        .arg(&snippets_path)
        .output()
        .expect("run sparkflow-helper --self-test");
    assert!(
        output.status.success(),
        "expected exit 0, stdout={}, stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse self-test json");
    assert_eq!(report["binary"], "sparkflow-helper");
    assert_eq!(report["passed"], true);
    assert_eq!(report["snippets_loaded"], 1);
    assert!(report["tcc"]["accessibility_trusted"].is_boolean());
    assert!(report["tcc"]["secure_input_enabled"].is_boolean());
    let checks = report["checks"].as_array().expect("checks array");
    for name in [
        "secure_input_guard",
        "placeholder_expansion",
        "backspace_and_cursor_offset",
        "snippets_config_load",
        "macos_tcc_probe",
    ] {
        let found = checks
            .iter()
            .find(|c| c["name"] == name)
            .unwrap_or_else(|| panic!("missing check {name}"));
        assert_eq!(found["passed"], true, "check {name} failed: {found}");
    }
}

#[test]
fn self_test_fails_closed_on_invalid_snippets_file() {
    let bin = env!("CARGO_BIN_EXE_sparkflow-helper");
    let tmp = tempfile::tempdir().expect("tempdir");
    let bad_path = tmp.path().join("bad.json");
    std::fs::write(
        &bad_path,
        r#"[{"trigger":":x","template":"y","unknown_field":1}]"#,
    )
    .expect("write bad snippets");

    let output = Command::new(bin)
        .args(["--self-test", "--snippets-file"])
        .arg(&bad_path)
        .output()
        .expect("run sparkflow-helper --self-test bad");
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse self-test json");
    assert_eq!(report["passed"], false);
}
