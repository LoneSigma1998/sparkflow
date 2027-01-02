//! Cross-platform (Unix UDS + Windows Named Pipe) end-to-end integration tests
//! for `sparkflow-script-host`.

use sparkflow_core_capability::EffectClass;
use sparkflow_script_host::{
    HostConfig, RequestMode, ScriptHostClient, ScriptHostServer, ScriptSpec,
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

#[cfg(unix)]
fn shell_program_and_echo_json_args() -> (&'static str, Vec<String>) {
    (
        "/bin/sh",
        vec![
            "-c".into(),
            "printf '%s' '{\"items\":[{\"title\":\"CrossPlatform\",\"arg\":\"ok\"}]}'".into(),
        ],
    )
}

#[cfg(windows)]
fn shell_program_and_echo_json_args() -> (&'static str, Vec<String>) {
    // Pass JSON via a non-sensitive env var so `cmd.exe /C echo %SF_XPLAT_JSON%`
    // has zero quote-escaping ambiguity across Win32 CRT quoting vs `cmd.exe`.
    (
        "cmd.exe",
        vec!["/C".into(), "echo".into(), "%SF_XPLAT_JSON%".into()],
    )
}

#[test]
fn server_and_client_work_natively_over_local_ipc_on_unix_and_windows() {
    let (server, token) = ScriptHostServer::bind(HostConfig {
        timeout: Duration::from_secs(2),
        ..HostConfig::default()
    })
    .expect("bind native local IPC host");

    #[cfg(windows)]
    assert!(
        server
            .socket_path()
            .to_string_lossy()
            .starts_with(r"\\.\pipe\sparkflow-"),
        "Windows host must bind hardened \\\\.\\pipe\\sparkflow-* endpoint"
    );

    let endpoint = server.socket_path().to_owned();
    let join = thread::spawn(move || server.serve_once());

    let mut client = ScriptHostClient::connect(&endpoint, &token).expect("connect");
    client.ping().expect("ping");

    let (program, args) = shell_program_and_echo_json_args();
    let mut query_spec = ScriptSpec::new(program);
    query_spec.args = args;
    #[cfg(windows)]
    query_spec.env.insert(
        "SF_XPLAT_JSON".into(),
        r#"{"items":[{"title":"CrossPlatform","arg":"ok"}]}"#.into(),
    );
    let (output, alfred) = client
        .query_alfred_filter("xplat-alfred", query_spec)
        .expect("query alfred filter");
    assert_eq!(output.status, Some(0));
    assert_eq!(alfred.items[0].title, "CrossPlatform");

    // Verify signed CoreGrantToken works end-to-end on both Unix and Windows.
    let mut invoke = ScriptSpec::new(program);
    #[cfg(unix)]
    {
        invoke.args = vec!["-c".into(), "printf 'GRANTED'".into()];
    }
    #[cfg(windows)]
    {
        invoke.args = vec!["/C".into(), "echo GRANTED".into()];
    }
    invoke.effect = Some(EffectClass::Reversible);
    invoke.request_mode = Some(RequestMode::Execute);
    let auth = build_authorized_execution_spec(&invoke, Duration::from_secs(2)).expect("auth");
    let claims = build_core_grant_claims("xplat-grant", &auth, unix_now_ms() + 15_000, "xplat-n1");
    invoke.grant_token = Some(sign_core_grant_token(&token, claims).expect("sign"));

    let out = client
        .run_oneshot("xplat-invoke", invoke)
        .expect("authorized invoke");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("GRANTED"),
        "got: {:?}",
        String::from_utf8_lossy(&out.stdout)
    );

    drop(client);
    join.join().expect("server thread").expect("serve_once");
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

    let mut client = ScriptHostClient::connect(&endpoint, &token).expect("connect");

    #[cfg(unix)]
    let mut orphan_spec = {
        let mut s = ScriptSpec::new("/bin/sh");
        s.args = vec!["-c".into(), "sleep 30 & printf 'done'; exit 0".into()];
        s
    };
    #[cfg(windows)]
    let mut orphan_spec = {
        let mut s = ScriptSpec::new("cmd.exe");
        s.args = vec![
            "/C".into(),
            "start /B ping -n 30 127.0.0.1 && echo done".into(),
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
