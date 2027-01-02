//! Cross-platform (Unix UDS + Windows Named Pipe) end-to-end integration tests
//! for `sparkflow-script-host`.

use sparkflow_core_capability::{EffectClass, GrantApprovalSource};
use sparkflow_script_host::{
    HostConfig, HostError, RequestMode, ScriptHostClient, ScriptHostServer, ScriptSpec,
    build_authorized_execution_spec, build_core_grant_claims, sign_core_grant_token,
};
use std::{
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis().min(u64::MAX as u128) as u64)
}

#[cfg(windows)]
fn locate_windows_python() -> String {
    for candidate in ["python3.exe", "python.exe"] {
        if let Ok(output) = std::process::Command::new("where.exe")
            .arg(candidate)
            .output()
            && output.status.success()
        {
            for line in String::from_utf8_lossy(&output.stdout).lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.to_ascii_lowercase().contains("windowsapps") {
                    continue;
                }
                if let Ok(canon) = std::fs::canonicalize(trimmed) {
                    return canon.to_string_lossy().into_owned();
                }
            }
        }
    }
    panic!("python.exe / python3.exe must be available on Windows test runner");
}

#[cfg(unix)]
fn alfred_query_spec() -> ScriptSpec {
    let mut s = ScriptSpec::new("/bin/sh");
    s.args = vec![
        "-c".into(),
        "printf '%s' '{\"items\":[{\"title\":\"CrossPlatform\",\"arg\":\"ok\"}]}'".into(),
    ];
    s
}

#[cfg(windows)]
fn alfred_query_spec() -> ScriptSpec {
    let mut s = ScriptSpec::new(locate_windows_python());
    s.args = vec![
        "-I".into(),
        "-B".into(),
        "-S".into(),
        "-c".into(),
        "import sys; sys.stdout.write('{\"items\":[{\"title\":\"CrossPlatform\",\"arg\":\"ok\"}]}')"
            .into(),
    ];
    s
}

#[cfg(unix)]
fn granted_invoke_spec() -> ScriptSpec {
    let mut s = ScriptSpec::new("/bin/sh");
    s.args = vec!["-c".into(), "printf 'GRANTED'".into()];
    s
}

#[cfg(windows)]
fn granted_invoke_spec() -> ScriptSpec {
    let mut s = ScriptSpec::new(locate_windows_python());
    s.args = vec![
        "-I".into(),
        "-B".into(),
        "-S".into(),
        "-c".into(),
        "import sys; sys.stdout.write('GRANTED')".into(),
    ];
    s
}

#[test]
fn server_and_client_work_natively_over_local_ipc_on_unix_and_windows() {
    let (server, token) = ScriptHostServer::bind(HostConfig {
        timeout: Duration::from_secs(2),
        ..HostConfig::default()
    })
    .expect("bind native local IPC host");

    #[cfg(windows)]
    {
        let ep = server.socket_path().to_string_lossy();
        let expected_prefix = format!(r"\\.\pipe\sparkflow-script-host-{}-", std::process::id());
        let suffix = ep.strip_prefix(&expected_prefix).expect(
            "Windows host must bind CSPRNG \\\\.\\pipe\\sparkflow-script-host-<pid>-<32hex>",
        );
        assert_eq!(suffix.len(), 32);
        assert!(suffix.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    let endpoint = server.socket_path().to_owned();
    let join = thread::spawn(move || server.serve_once());

    let mut client =
        ScriptHostClient::connect_with_expected_pid(&endpoint, &token, std::process::id())
            .expect("connect with verified server PID");
    client.ping().expect("ping");

    let (output, alfred) = client
        .query_alfred_filter("xplat-alfred", alfred_query_spec())
        .expect("query alfred filter");
    assert_eq!(output.status, Some(0));
    assert_eq!(alfred.items[0].title, "CrossPlatform");

    // Verify signed UserApproved CoreGrantToken works end-to-end on both Unix and Windows.
    let mut invoke = granted_invoke_spec();
    invoke.effect = Some(EffectClass::Reversible);
    invoke.request_mode = Some(RequestMode::Execute);
    let auth = build_authorized_execution_spec(&invoke, Duration::from_secs(2)).expect("auth");
    let claims = build_core_grant_claims(
        "user-grant-xplat",
        GrantApprovalSource::UserApproved,
        &auth,
        unix_now_ms() + 15_000,
        "xplat-n1",
    );
    invoke.grant_token = Some(sign_core_grant_token(&token, claims).expect("sign"));

    let out = client
        .run_oneshot("xplat-invoke", invoke)
        .expect("authorized invoke");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("GRANTED"),
        "got: {:?}",
        String::from_utf8_lossy(&out.stdout)
    );

    // Verify StaticAllowed is rejected fail-closed for non-pure execution over IPC.
    let mut denied_static = granted_invoke_spec();
    denied_static.effect = Some(EffectClass::Reversible);
    denied_static.request_mode = Some(RequestMode::Execute);
    let static_claims = build_core_grant_claims(
        "external-static:xplat",
        GrantApprovalSource::StaticAllowed,
        &auth,
        unix_now_ms() + 15_000,
        "xplat-static-deny",
    );
    denied_static.grant_token = Some(sign_core_grant_token(&token, static_claims).expect("sign"));
    let err = client
        .run_oneshot("xplat-static-denied", denied_static)
        .expect_err("StaticAllowed must be denied for non-pure script");
    assert!(matches!(err, HostError::CapabilityDenied(_)), "got: {err}");

    // Verify cmd.exe and .bat/.cmd scripts are rejected fail-closed over IPC.
    for forbidden in ["cmd.exe", "cmd", "evil.bat", "evil.cmd"] {
        let mut bad = ScriptSpec::new(forbidden);
        bad.effect = Some(EffectClass::Pure);
        bad.request_mode = Some(RequestMode::Query);
        let err = client
            .run_oneshot(format!("deny-{forbidden}"), bad)
            .expect_err("cmd.exe / batch must be denied");
        assert!(matches!(err, HostError::CapabilityDenied(_)), "got: {err}");
    }

    drop(client);
    join.join().expect("server thread").expect("serve_once");
}

#[test]
fn connect_with_expected_pid_rejects_mismatch_before_sending_handshake_token() {
    let (server, token) = ScriptHostServer::bind(HostConfig {
        timeout: Duration::from_secs(2),
        ..HostConfig::default()
    })
    .expect("bind");
    let server = std::sync::Arc::new(server);
    let endpoint = server.socket_path().to_owned();
    let srv = std::sync::Arc::clone(&server);
    let join = thread::spawn(move || srv.serve());

    // Wrong PID must fail BEFORE sending `Request::Handshake { token }`.
    let wrong_pid = std::process::id().wrapping_add(1).max(1);
    let err = ScriptHostClient::connect_with_expected_pid(&endpoint, &token, wrong_pid)
        .expect_err("mismatched server PID must be rejected before handshake");
    assert!(
        matches!(err, HostError::Authentication(_)) && err.to_string().contains("PID mismatch"),
        "expected PID mismatch auth error, got: {err}"
    );

    // Because the token was NEVER sent on the rejected connection, the single-use
    // token is still intact and connecting with the true server PID succeeds!
    // On Windows Named Pipes, give the server accept loop a brief window to
    // re-arm the next `CreateNamedPipeW` instance after the rejected client closes.
    let mut client = None;
    let mut last_err = None;
    for _ in 0..20 {
        match ScriptHostClient::connect_with_expected_pid(&endpoint, &token, std::process::id()) {
            Ok(c) => {
                client = Some(c);
                break;
            }
            Err(HostError::Io(ref e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::WouldBlock
                ) =>
            {
                last_err = Some(e.to_string());
                thread::sleep(Duration::from_millis(25));
            }
            Err(other) => {
                panic!("unexpected error reconnecting with valid PID: {other:?}");
            }
        }
    }
    let mut client = client.unwrap_or_else(|| {
        panic!("single-use token must remain unconsumed after PID mismatch rejection: {last_err:?}")
    });
    client.ping().expect("ping after verified PID connect");

    drop(client);
    server.shutdown();
    join.join().expect("server thread").expect("serve");
}

#[test]
fn pure_query_grandchild_holding_stdout_is_reaped_promptly_over_ipc() {
    let (server, token) = ScriptHostServer::bind(HostConfig {
        timeout: Duration::from_secs(3),
        ..HostConfig::default()
    })
    .expect("bind");
    let endpoint = server.socket_path().to_owned();
    let join = thread::spawn(move || server.serve_once());

    let mut client =
        ScriptHostClient::connect_with_expected_pid(&endpoint, &token, std::process::id())
            .expect("connect");

    #[cfg(unix)]
    let mut orphan_spec = {
        let mut s = ScriptSpec::new("/bin/sh");
        s.args = vec!["-c".into(), "sleep 30 & printf 'done'; exit 0".into()];
        s
    };
    #[cfg(windows)]
    let mut orphan_spec = {
        let mut s = ScriptSpec::new(locate_windows_python());
        s.args = vec![
            "-I".into(),
            "-B".into(),
            "-S".into(),
            "-c".into(),
            "import subprocess, sys; subprocess.Popen([sys.executable, '-I', '-B', '-S', '-c', 'import time; time.sleep(30)'], close_fds=False); sys.stdout.write('done'); sys.stdout.flush()".into(),
        ];
        s
    };
    orphan_spec.effect = Some(EffectClass::Pure);
    orphan_spec.request_mode = Some(RequestMode::Query);

    let started = Instant::now();
    let out = client
        .run_oneshot("orphan-stdout", orphan_spec)
        .expect("grandchild holding stdout must be killed on parent exit");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "IPC request hung on grandchild stdout: {:?}",
        started.elapsed()
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("done"));

    drop(client);
    join.join().expect("server thread").expect("serve_once");
}
