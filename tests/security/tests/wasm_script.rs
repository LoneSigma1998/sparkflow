use serde_json::json;
use sparkflow_core_capability::{
    AuthorizationDecision, AuthorizationRequest, Capability, CapabilityBroker, EffectClass, Policy,
    Signature,
};
use sparkflow_script_runtime::{ProcessError, ProcessSpec, RunnerConfig, ScriptProcessRunner};
use sparkflow_wasm_runtime::{EngineConfig, ExecutionInput, WasmEngine, WasmError};
use std::time::Duration;

fn spin_module() -> Vec<u8> {
    vec![
        0, 97, 115, 109, 1, 0, 0, 0, 1, 4, 1, 96, 0, 0, 3, 2, 1, 0, 7, 8, 1, 4, 115, 112, 105, 110,
        0, 0, 10, 9, 1, 7, 0, 3, 64, 12, 0, 11, 11,
    ]
}

fn grow_module() -> Vec<u8> {
    vec![
        0, 97, 115, 109, 1, 0, 0, 0, 1, 5, 1, 96, 0, 1, 127, 3, 2, 1, 0, 5, 3, 1, 0, 1, 7, 17, 2,
        6, 109, 101, 109, 111, 114, 121, 2, 0, 4, 103, 114, 111, 119, 0, 0, 10, 8, 1, 6, 0, 65, 1,
        64, 0, 11,
    ]
}

fn output_module() -> Vec<u8> {
    vec![
        0, 97, 115, 109, 1, 0, 0, 0, 1, 12, 2, 96, 1, 127, 1, 127, 96, 2, 127, 127, 1, 126, 3, 3,
        2, 0, 1, 5, 3, 1, 0, 1, 7, 26, 3, 6, 109, 101, 109, 111, 114, 121, 2, 0, 5, 97, 108, 108,
        111, 99, 0, 0, 5, 113, 117, 101, 114, 121, 0, 1, 10, 16, 2, 4, 0, 65, 0, 11, 9, 0, 66, 130,
        128, 128, 128, 128, 8, 11,
    ]
}

#[test]
fn wasm_fuel_memory_and_output_attacks_are_bounded() {
    let engine = WasmEngine::new(EngineConfig {
        max_fuel: 10,
        max_memory_bytes: 65_536,
        max_output_bytes: 1,
        ..EngineConfig::default()
    })
    .expect("engine");
    assert_eq!(
        engine.execute_module(&spin_module(), "spin", &[]),
        Err(WasmError::FuelExhausted)
    );
    assert_eq!(
        engine.execute_module(&grow_module(), "grow", &[]),
        Err(WasmError::MemoryLimitExceeded)
    );
    assert_eq!(
        engine.execute(
            ExecutionInput::query(&output_module(), "attack", 1),
            Duration::from_millis(20),
        ),
        Err(WasmError::OutputLimitExceeded { limit: 1 })
    );
}

#[test]
fn wasm_zero_quotas_malformed_modules_and_undeclared_capabilities_fail_closed() {
    for config in [
        EngineConfig {
            max_fuel: 0,
            ..EngineConfig::default()
        },
        EngineConfig {
            max_memory_bytes: 0,
            ..EngineConfig::default()
        },
        EngineConfig {
            max_output_bytes: 0,
            ..EngineConfig::default()
        },
    ] {
        assert!(matches!(WasmEngine::new(config), Err(WasmError::Engine(_))));
    }

    let engine = WasmEngine::new(EngineConfig::default()).expect("engine");
    assert!(matches!(
        engine.execute_module(&[0, 1, 2], "spin", &[]),
        Err(WasmError::InvalidModule(_))
    ));

    let mut broker = CapabilityBroker::new(
        Signature {
            signer: "test-signer".into(),
            algorithm: "local".into(),
            value: "fixture".into(),
        },
        Policy {
            version: "v1".into(),
            allow_pure: true,
            allow_reversible: true,
            sensitive_capabilities: Vec::new(),
        },
    );
    let request = AuthorizationRequest {
        capability: Capability {
            name: "keychain.read".into(),
            parameters: json!({"path": "~/.ssh/id_rsa"}),
        },
        resource: "~/.ssh/id_rsa".into(),
        effect: EffectClass::Reversible,
        sensitive: true,
        batch: false,
        cross_boundary_write: false,
        workflow_hash: "workflow".into(),
        dependency_lock_hash: "dependencies".into(),
        signer: "test-signer".into(),
        policy_version: "v1".into(),
    };
    assert!(matches!(
        broker.authorize("missing-grant", &request, 0),
        AuthorizationDecision::Denied(_)
    ));
}

#[cfg(target_os = "macos")]
#[test]
fn seatbelt_rejects_unapproved_file_reads_in_a_real_process() {
    use std::fs;
    let sandbox_exec = std::path::PathBuf::from("/usr/bin/sandbox-exec");
    if !sandbox_exec.is_file() {
        return;
    }
    let directory = tempfile::tempdir().expect("tempdir");
    let allowed = directory.path().join("allowed.txt");
    fs::write(&allowed, b"allowed").expect("fixture");
    let directory = fs::canonicalize(directory.path()).expect("canonical dir");
    let allowed = fs::canonicalize(allowed).expect("canonical file");
    let profile = sparkflow_wasm_runtime::SeatbeltProfile::for_executable(
        [directory],
        std::path::PathBuf::from("/private/tmp/sparkflow.sock"),
        fs::canonicalize("/bin/cat").expect("cat"),
    )
    .expect("profile")
    .render();
    let ok = std::process::Command::new(&sandbox_exec)
        .args(["-p", &profile, "/bin/cat", allowed.to_str().expect("path")])
        .output()
        .expect("sandbox process");
    assert!(ok.status.success());
    let denied = std::process::Command::new(&sandbox_exec)
        .args(["-p", &profile, "/bin/cat", "/etc/hosts"])
        .output()
        .expect("sandbox process");
    assert!(!denied.status.success());
}

#[cfg(unix)]
#[test]
fn script_timeout_kills_process_group_and_descendants() {
    use std::fs;
    let marker = tempfile::NamedTempFile::new().expect("marker");
    let mut spec = ProcessSpec::new("/bin/sh");
    spec.args = vec![
        "-c".into(),
        "sleep 30 & echo $! > \"$1\"; wait".into(),
        "sh".into(),
        marker.path().display().to_string(),
    ];
    let runner = ScriptProcessRunner::new(RunnerConfig {
        timeout: Duration::from_millis(250),
        grace_period: Duration::from_millis(50),
        ..RunnerConfig::default()
    });
    assert!(matches!(
        runner.run(&spec, None),
        Err(ProcessError::TimedOut(_))
    ));
    let raw_pid = fs::read_to_string(marker.path()).expect("child pid marker");
    assert!(
        !raw_pid.trim().is_empty(),
        "child pid marker must contain the forked sleep PID, got {raw_pid:?}"
    );
    let pid = raw_pid
        .trim()
        .parse::<i32>()
        .expect("child pid must be an integer");
    let alive = std::process::Command::new("/bin/kill")
        .args(["-0", &pid.to_string()])
        .status()
        .expect("kill probe")
        .success();
    assert!(!alive, "timeout must kill the complete process group");
}

#[test]
fn script_environment_is_clean_and_output_is_bounded() {
    let mut spec = ProcessSpec::new(if cfg!(windows) { "cmd.exe" } else { "/bin/sh" });
    if cfg!(windows) {
        spec.args = vec![
            "/C".into(),
            "echo %OPENAI_API_KEY% & echo %AWS_SECRET_ACCESS_KEY% 1>&2".into(),
        ];
    } else {
        spec.args = vec![
            "-c".into(),
            "printf '%s' \"$OPENAI_API_KEY\"; printf '%s' \"$AWS_SECRET_ACCESS_KEY\" >&2".into(),
        ];
    }
    spec.env
        .insert("OPENAI_API_KEY".into(), "host-secret-openai".into());
    spec.env
        .insert("AWS_SECRET_ACCESS_KEY".into(), "host-secret-aws".into());
    let runner = ScriptProcessRunner::new(RunnerConfig {
        max_stdout_bytes: 32,
        max_stderr_bytes: 32,
        ..RunnerConfig::default()
    });
    let output = runner.run(&spec, None).expect("script completes");
    assert!(!String::from_utf8_lossy(&output.stdout).contains("host-secret"));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("host-secret"));

    let mut noisy = ProcessSpec::new(if cfg!(windows) { "cmd.exe" } else { "/bin/sh" });
    if cfg!(windows) {
        noisy.args = vec!["/C".into(), "for /L %i in (1,1,100000) do @echo x".into()];
    } else {
        noisy.args = vec!["-c".into(), "yes x".into()];
    }
    let runner = ScriptProcessRunner::new(RunnerConfig {
        timeout: Duration::from_secs(2),
        max_stdout_bytes: 1024,
        max_stderr_bytes: 1024,
        ..RunnerConfig::default()
    });
    assert!(matches!(
        runner.run(&noisy, None),
        Err(ProcessError::OutputLimitExceeded)
    ));
}
