#![cfg(unix)]

use serde_json::{Value, json};
use sparkflow_core_capability::{EffectClass, GrantApprovalSource};
use sparkflow_script_host::{
    AUTHORIZATION_DENIED_CODE, HostConfig, HostError, RequestMode, ScriptHostClient,
    ScriptHostServer, ScriptSpec, build_authorized_execution_spec, build_core_grant_claims,
    sign_core_grant_token,
};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    os::unix::net::UnixStream,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

fn spec(program: &str, args: &[&str]) -> ScriptSpec {
    ScriptSpec {
        program: program.into(),
        args: args.iter().map(|value| (*value).into()).collect(),
        env: BTreeMap::new(),
        query: None,
        timeout_ms: None,
        quarantined: false,
        enabled: true,
        explicitly_allowed: false,
        dependency_lock_hash: None,
        signer: None,
        policy_version: None,
        grant_id: None,
        effect: None,
        request_mode: None,
        sensitive: false,
        batch: false,
        cross_boundary_write: false,
        grant_token: None,
        read_only_sandbox: false,
    }
}

fn authorized_invoke_spec(
    token: &str,
    grant_id: &str,
    nonce: &str,
    timeout: Duration,
    program: &str,
    args: &[&str],
) -> ScriptSpec {
    let mut s = spec(program, args);
    s.effect = Some(EffectClass::Reversible);
    s.request_mode = Some(RequestMode::Execute);
    let auth = build_authorized_execution_spec(&s, timeout).expect("authorize invoke spec");
    let claims = build_core_grant_claims(
        grant_id,
        GrantApprovalSource::UserApproved,
        &auth,
        unix_now_ms() + 15_000,
        nonce,
    );
    let signed = sign_core_grant_token(token, claims).expect("sign invoke grant token");
    s.grant_token = Some(signed);
    s
}

fn pure_query_spec(program: &str, args: &[&str]) -> ScriptSpec {
    let mut s = spec(program, args);
    s.effect = Some(EffectClass::Pure);
    s.request_mode = Some(RequestMode::Query);
    s
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis().min(u64::MAX as u128) as u64)
}

fn process_exists(pid: i32) -> bool {
    // SAFETY: kill(pid, 0) only probes process existence and sends no signal.
    let res = unsafe { libc::kill(pid, 0) };
    res == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

fn write_json_frame(stream: &mut UnixStream, value: &Value) {
    let bytes = serde_json::to_vec(value).expect("serialize frame");
    stream
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .expect("frame length");
    stream.write_all(&bytes).expect("frame body");
}

fn read_json_frame(stream: &mut UnixStream) -> Value {
    let mut length = [0_u8; 4];
    stream.read_exact(&mut length).expect("response length");
    let mut body = vec![0_u8; u32::from_be_bytes(length) as usize];
    stream.read_exact(&mut body).expect("response body");
    serde_json::from_slice(&body).expect("response json")
}

#[test]
fn alfred_filter_is_parsed_over_uds() {
    let (server, token) = ScriptHostServer::bind(HostConfig::default()).expect("bind");
    let path = server.socket_path().to_owned();
    let join = thread::spawn(move || server.serve_once());
    let mut client = ScriptHostClient::connect(path, &token).expect("connect");
    let (output, response) = client
        .query_alfred_filter(
            "alfred",
            spec(
                "/bin/sh",
                &[
                    "-c",
                    "printf '%s' '{\"items\":[{\"title\":\"中文\",\"arg\":[\"one\",\"two\"]}]}'",
                ],
            ),
        )
        .expect("filter");
    assert!(output.status.is_some());
    assert_eq!(response.items[0].title, "中文");
    assert_eq!(response.candidates()[0].args, ["one", "two"]);
    drop(client);
    join.join().expect("join").expect("serve");
}

#[test]
fn timeout_and_output_limits_are_enforced() {
    let config = HostConfig {
        timeout: Duration::from_millis(120),
        max_output_bytes: 64,
        ..HostConfig::default()
    };
    let (server, token) = ScriptHostServer::bind(config).expect("bind");
    let path = server.socket_path().to_owned();
    let join = thread::spawn(move || server.serve_once());
    let mut client = ScriptHostClient::connect(path, &token).expect("connect");
    let error = client
        .run_oneshot(
            "slow",
            pure_query_spec("/bin/sh", &["-c", "sleep 30 & wait"]),
        )
        .expect_err("slow script must time out");
    assert!(
        matches!(error, HostError::Timeout(_)),
        "expected HostError::Timeout, got: {error:?}"
    );
    assert!(error.to_string().contains("timed out"), "got: {error}");

    // Persistent worker timeout (`JsonRpcError::TimedOut`) must also map to `HostError::Timeout`.
    let worker_err = client
        .query_persistent_worker(
            "slow-worker",
            "slow-worker-req",
            pure_query_spec(
                "/bin/sh",
                &["-c", "while IFS= read -r _; do sleep 30; done"],
            ),
        )
        .expect_err("slow persistent worker must time out");
    assert!(
        matches!(worker_err, HostError::Timeout(_)),
        "expected HostError::Timeout for persistent worker, got: {worker_err:?}"
    );
    drop(client);
    join.join().expect("join").expect("serve");

    let (server, token) = ScriptHostServer::bind(HostConfig {
        parent_dir: None,
        max_frame_bytes: 1024 * 1024,
        max_output_bytes: 64,
        timeout: Duration::from_millis(2_000),
        ..HostConfig::default()
    })
    .expect("bind");
    let path = server.socket_path().to_owned();
    let join = thread::spawn(move || server.serve_once());
    let mut client = ScriptHostClient::connect(path, &token).expect("connect");
    let mut flood_spec = pure_query_spec("/bin/sh", &["-c", "head -c 4096 /dev/zero"]);
    flood_spec.timeout_ms = Some(2_000);
    let error = client
        .run_oneshot("flood", flood_spec)
        .expect_err("flood must be rejected");
    assert!(error.to_string().contains("output"), "got: {error}");
    drop(client);
    join.join().expect("join").expect("serve");
}

#[test]
fn idle_authenticated_connection_survives_read_timeout() {
    let (server, token) = ScriptHostServer::bind(HostConfig::default()).expect("bind");
    let path = server.socket_path().to_owned();
    let join = thread::spawn(move || server.serve_once());
    let mut client = ScriptHostClient::connect(path, &token).expect("connect");
    thread::sleep(Duration::from_millis(2_100));
    client.ping().expect("idle connection remains usable");
    drop(client);
    join.join().expect("join").expect("serve");
}

#[test]
fn active_request_slots_bound_concurrent_dispatch() {
    let config = HostConfig {
        timeout: Duration::from_secs(1),
        ..HostConfig::default()
    };
    let (server, token) = ScriptHostServer::bind(config).expect("bind");
    let path = server.socket_path().to_owned();
    let join = thread::spawn(move || server.serve_once());
    let mut stream = UnixStream::connect(path).expect("connect");
    write_json_frame(&mut stream, &json!({"Handshake": {"token": token}}));
    let handshake = read_json_frame(&mut stream);
    assert_eq!(handshake["Handshake"]["accepted"], true);
    for index in 0..9 {
        let request = json!({
            "RunOneshot": {
                "request_id": format!("bounded-{index}"),
                "spec": pure_query_spec("/bin/sh", &["-c", "sleep 0.2; printf ok"]),
            }
        });
        write_json_frame(&mut stream, &request);
    }
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("read timeout");
    let responses: Vec<Value> = (0..9).map(|_| read_json_frame(&mut stream)).collect();
    let overloaded = responses
        .iter()
        .filter(|response| {
            response
                .get("Error")
                .is_some_and(|error| error["message"] == "active request limit reached")
        })
        .count();
    assert_eq!(
        overloaded, 1,
        "exactly one request should be rejected at the cap"
    );
    drop(stream);
    join.join().expect("join").expect("serve");
}

#[test]
fn active_socket_cannot_be_replaced() {
    let directory = tempfile::tempdir().expect("tempdir");
    let config = HostConfig {
        parent_dir: Some(directory.path().to_owned()),
        ..HostConfig::default()
    };
    let (server, _token) = ScriptHostServer::bind(config.clone()).expect("first bind");
    let error = match ScriptHostServer::bind(config) {
        Ok(_) => panic!("active socket must be retained"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("active script host"));
    drop(server);
}

#[test]
fn unauthorized_token_is_rejected() {
    let (server, token) = ScriptHostServer::bind(HostConfig::default()).expect("bind");
    let path = server.socket_path().to_owned();
    let join = thread::spawn(move || server.serve_once());
    let _error = ScriptHostClient::connect(path, &format!("{}00", token)).expect_err("bad token");
    let result = join.join().expect("join");
    assert!(result.is_err());
}

#[test]
fn cancel_interrupts_an_in_flight_process_tree_and_reaps_grandchild() {
    let dir = tempfile::tempdir().expect("tempdir");
    let started_marker = dir.path().join("started");
    let pid_file = dir.path().join("grandchild.pid");
    let script = format!(
        "sleep 30 & echo $! > \"{}\"; printf ok > \"{}\"; wait",
        pid_file.display(),
        started_marker.display()
    );
    let (server, token) = ScriptHostServer::bind(HostConfig {
        timeout: Duration::from_secs(5),
        ..HostConfig::default()
    })
    .expect("bind");
    let invoke_spec = authorized_invoke_spec(
        &token,
        "grant-cancel-reap",
        "nonce-cancel-reap",
        Duration::from_secs(5),
        "/bin/sh",
        &["-c", &script],
    );
    let path = server.socket_path().to_owned();
    let join = thread::spawn(move || server.serve_once());
    let client = ScriptHostClient::connect(path, &token).expect("connect");
    let mut cancel_client = client.try_clone().expect("clone session");
    let mut run_client = client;
    let run = thread::spawn(move || run_client.run_oneshot("cancel-me", invoke_spec));
    let deadline = Instant::now() + Duration::from_secs(2);
    while !started_marker.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(
        started_marker.exists(),
        "script did not start before cancel"
    );
    cancel_client.cancel("cancel-me").expect("cancel request");
    let error = run
        .join()
        .expect("run thread")
        .expect_err("cancelled script");
    assert!(
        error.to_string().contains("cancelled"),
        "expected cancelled error, got: {error}"
    );
    let grandchild_pid = std::fs::read_to_string(&pid_file)
        .expect("grandchild pid file")
        .trim()
        .parse::<i32>()
        .expect("grandchild pid");
    assert!(
        !process_exists(grandchild_pid),
        "grandchild process {grandchild_pid} survived cancel"
    );
    drop(cancel_client);
    join.join().expect("server thread").expect("serve");
}

#[test]
fn client_disconnect_kills_active_child_and_grandchild_before_server_exits() {
    let dir = tempfile::tempdir().expect("tempdir");
    let started_marker = dir.path().join("started");
    let pid_file = dir.path().join("grandchild.pid");
    let script = format!(
        "sleep 30 & echo $! > \"{}\"; printf ok > \"{}\"; wait",
        pid_file.display(),
        started_marker.display()
    );
    let (server, token) = ScriptHostServer::bind(HostConfig {
        timeout: Duration::from_secs(10),
        ..HostConfig::default()
    })
    .expect("bind");
    let invoke_spec = authorized_invoke_spec(
        &token,
        "grant-disconnect-reap",
        "nonce-disconnect-reap",
        Duration::from_secs(10),
        "/bin/sh",
        &["-c", &script],
    );
    let path = server.socket_path().to_owned();
    let join = thread::spawn(move || server.serve_once());

    let mut stream = UnixStream::connect(path).expect("connect");
    write_json_frame(&mut stream, &json!({"Handshake": {"token": token}}));
    let handshake = read_json_frame(&mut stream);
    assert_eq!(handshake["Handshake"]["accepted"], true);
    write_json_frame(
        &mut stream,
        &json!({
            "RunOneshot": {
                "request_id": "disconnect-kill",
                "spec": invoke_spec,
            }
        }),
    );

    let deadline = Instant::now() + Duration::from_secs(2);
    while !started_marker.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(
        started_marker.exists(),
        "script must start before disconnect"
    );

    // Abruptly disconnect IPC client while child + sleep 30 grandchild are alive.
    let disconnect_started = Instant::now();
    drop(stream);

    // Server must immediately kill `-pgid` and reap BEFORE `serve_once()` returns
    // (must NOT wait out the 10-second script timeout!).
    join.join().expect("server thread").expect("serve_once");
    assert!(
        disconnect_started.elapsed() < Duration::from_secs(2),
        "server should terminate children promptly on disconnect, took {:?}",
        disconnect_started.elapsed()
    );
    let grandchild_pid = std::fs::read_to_string(&pid_file)
        .expect("grandchild pid file")
        .trim()
        .parse::<i32>()
        .expect("grandchild pid");
    assert!(
        !process_exists(grandchild_pid),
        "grandchild {grandchild_pid} survived client disconnect"
    );
}

#[test]
fn host_binary_stdin_eof_kills_active_child_and_grandchild_before_exiting() {
    use std::io::BufRead;
    use std::process::{Command, Stdio};

    let dir = tempfile::tempdir().expect("tempdir");
    let started_marker = dir.path().join("started");
    let pid_file = dir.path().join("grandchild.pid");
    let script = format!(
        "sleep 30 & echo $! > \"{}\"; printf ok > \"{}\"; wait",
        pid_file.display(),
        started_marker.display()
    );

    let bin = env!("CARGO_BIN_EXE_sparkflow-script-host");
    let mut host = Command::new(bin)
        .env("SPARKFLOW_SCRIPT_HOST_DIR", dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn sparkflow-script-host binary");

    let host_stdin = host.stdin.take().expect("piped stdin");
    let host_stdout = host.stdout.take().expect("piped stdout");
    let mut reader = std::io::BufReader::new(host_stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read endpoint json");
    let endpoint: Value = serde_json::from_str(&line).expect("parse endpoint json");
    let sock_path = endpoint["socket"].as_str().expect("socket path");
    let token = endpoint["token"].as_str().expect("session token");

    let invoke_spec = authorized_invoke_spec(
        token,
        "grant-stdin-eof-reap",
        "nonce-stdin-eof-reap",
        HostConfig::default().timeout,
        "/bin/sh",
        &["-c", &script],
    );
    let mut stream = UnixStream::connect(sock_path).expect("connect to host binary");
    write_json_frame(&mut stream, &json!({"Handshake": {"token": token}}));
    let hs = read_json_frame(&mut stream);
    assert_eq!(hs["Handshake"]["accepted"], true);
    write_json_frame(
        &mut stream,
        &json!({
            "RunOneshot": {
                "request_id": "stdin-eof-kill",
                "spec": invoke_spec,
            }
        }),
    );

    let deadline = Instant::now() + Duration::from_secs(2);
    while !started_marker.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(
        started_marker.exists(),
        "script must start before closing host stdin"
    );

    // Close parent stdin pipe (without closing UDS socket first!) to simulate
    // parent process death; host must detect stdin EOF, kill `-pgid`, reap
    // child & grandchild, and exit promptly.
    let eof_started = Instant::now();
    drop(host_stdin);

    let exit_deadline = Instant::now() + Duration::from_secs(3);
    let exited = loop {
        if let Some(status) = host.try_wait().expect("try_wait host") {
            break Some(status);
        }
        if Instant::now() >= exit_deadline {
            let _ = host.kill();
            let _ = host.wait();
            break None;
        }
        thread::sleep(Duration::from_millis(10));
    };
    drop(stream);
    assert!(
        exited.is_some(),
        "sparkflow-script-host did not exit promptly after stdin EOF ({:?})",
        eof_started.elapsed()
    );
    let grandchild_pid = std::fs::read_to_string(&pid_file)
        .expect("grandchild pid file")
        .trim()
        .parse::<i32>()
        .expect("grandchild pid");
    assert!(
        !process_exists(grandchild_pid),
        "grandchild {grandchild_pid} survived host stdin EOF"
    );
}

#[test]
fn irreversible_and_non_pure_scripts_without_valid_grant_never_spawn_and_return_structured_denial()
{
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let marker = dir.path().join("side-effect-marker");
    let action_script = dir.path().join("irreversible.sh");
    // Script deliberately ignores all env vars and unconditionally writes a marker file.
    std::fs::write(
        &action_script,
        format!(
            "#!/bin/sh\nprintf 'EXECUTED' > \"{}\"\nprintf 'done'\n",
            marker.display()
        ),
    )
    .expect("write script");
    std::fs::set_permissions(&action_script, std::fs::Permissions::from_mode(0o755))
        .expect("chmod");

    let (server, token) = ScriptHostServer::bind(HostConfig {
        timeout: Duration::from_secs(2),
        ..HostConfig::default()
    })
    .expect("bind");

    let mut irrev_spec = spec(action_script.to_str().expect("utf8"), &[]);
    irrev_spec.effect = Some(EffectClass::Irreversible);
    let auth_preview = server
        .build_authorized_execution(&irrev_spec)
        .expect("auth preview");

    let path = server.socket_path().to_owned();
    let join = thread::spawn(move || server.serve_once());

    // Raw UDS check verifies structured wire rejection (`code: "authorization_denied"`, `denied: true`).
    let mut stream = UnixStream::connect(&path).expect("connect");
    write_json_frame(&mut stream, &json!({"Handshake": {"token": token}}));
    let hs = read_json_frame(&mut stream);
    assert_eq!(hs["Handshake"]["accepted"], true);

    // 1. Irreversible with no grant -> rejected with structured denial; NEVER spawns!
    write_json_frame(
        &mut stream,
        &json!({
            "RunOneshot": {
                "request_id": "no-grant-irrev",
                "spec": irrev_spec,
            }
        }),
    );
    let resp = read_json_frame(&mut stream);
    assert_eq!(resp["Error"]["code"], AUTHORIZATION_DENIED_CODE);
    assert_eq!(resp["Error"]["denied"], true);
    assert!(!marker.exists(), "ungranted irreversible script spawned!");

    // 2. Omitted effect with no grant -> fail closed; NEVER spawns!
    let omitted_spec = spec(action_script.to_str().expect("utf8"), &[]);
    write_json_frame(
        &mut stream,
        &json!({
            "RunOneshot": {
                "request_id": "no-grant-omitted",
                "spec": omitted_spec,
            }
        }),
    );
    let resp = read_json_frame(&mut stream);
    assert_eq!(resp["Error"]["code"], AUTHORIZATION_DENIED_CODE);
    assert_eq!(resp["Error"]["denied"], true);
    assert!(!marker.exists(), "omitted-effect script spawned!");

    // 3. Reversible with tampered CoreGrantToken MAC -> rejected; NEVER spawns!
    let claims = build_core_grant_claims(
        "user-grant-irrev-1",
        GrantApprovalSource::UserApproved,
        &auth_preview,
        unix_now_ms() + 15_000,
        "nonce-1",
    );
    let mut tampered = sign_core_grant_token(&token, claims.clone()).expect("sign");
    tampered.mac_hex = "0".repeat(64);
    let mut tampered_spec = irrev_spec.clone();
    tampered_spec.grant_token = Some(tampered);
    write_json_frame(
        &mut stream,
        &json!({
            "RunOneshot": {
                "request_id": "tampered-mac",
                "spec": tampered_spec,
            }
        }),
    );
    let resp = read_json_frame(&mut stream);
    assert_eq!(resp["Error"]["code"], AUTHORIZATION_DENIED_CODE);
    assert_eq!(resp["Error"]["denied"], true);
    assert!(!marker.exists(), "tampered-token script spawned!");

    // 4. Expired CoreGrantToken -> rejected; NEVER spawns!
    let expired_claims = build_core_grant_claims(
        "user-grant-expired",
        GrantApprovalSource::UserApproved,
        &auth_preview,
        unix_now_ms().saturating_sub(1_000),
        "nonce-expired",
    );
    let expired_token = sign_core_grant_token(&token, expired_claims).expect("sign expired");
    let mut expired_spec = irrev_spec.clone();
    expired_spec.grant_token = Some(expired_token);
    write_json_frame(
        &mut stream,
        &json!({
            "RunOneshot": {
                "request_id": "expired-token",
                "spec": expired_spec,
            }
        }),
    );
    let resp = read_json_frame(&mut stream);
    assert_eq!(resp["Error"]["code"], AUTHORIZATION_DENIED_CODE);
    assert_eq!(resp["Error"]["denied"], true);
    assert!(!marker.exists(), "expired-token script spawned!");

    // 5. QueryAlfredFilter with non-pure effect -> rejected; NEVER spawns!
    write_json_frame(
        &mut stream,
        &json!({
            "QueryAlfredFilter": {
                "request_id": "smuggled-irrev",
                "spec": irrev_spec,
            }
        }),
    );
    let resp = read_json_frame(&mut stream);
    assert_eq!(resp["Error"]["code"], AUTHORIZATION_DENIED_CODE);
    assert_eq!(resp["Error"]["denied"], true);
    assert!(!marker.exists(), "smuggled irreversible query spawned!");

    // 6. Valid single-use HMAC-signed CoreGrantToken executes ONCE, and replay is REJECTED!
    let valid_token = sign_core_grant_token(&token, claims).expect("sign valid");
    let mut approved_spec = irrev_spec;
    approved_spec.grant_token = Some(valid_token);
    write_json_frame(
        &mut stream,
        &json!({
            "RunOneshot": {
                "request_id": "approved-once",
                "spec": approved_spec,
            }
        }),
    );
    let resp = read_json_frame(&mut stream);
    assert!(resp.get("Result").is_some(), "expected Result, got: {resp}");
    assert_eq!(
        std::fs::read_to_string(&marker).expect("marker written"),
        "EXECUTED"
    );

    // Delete marker and replay the exact same token -> MUST be rejected (single-use nonce)!
    std::fs::remove_file(&marker).expect("rm marker");
    write_json_frame(
        &mut stream,
        &json!({
            "RunOneshot": {
                "request_id": "replayed-once",
                "spec": approved_spec,
            }
        }),
    );
    let replay_resp = read_json_frame(&mut stream);
    assert_eq!(replay_resp["Error"]["code"], AUTHORIZATION_DENIED_CODE);
    assert_eq!(replay_resp["Error"]["denied"], true);
    assert!(
        !marker.exists(),
        "replayed CoreGrantToken must never execute"
    );

    drop(stream);
    join.join().expect("server thread").expect("serve");
}

#[test]
fn zero_timeout_rejects_at_request_start_before_spawn() {
    let dir = tempfile::tempdir().expect("tempdir");
    let marker = dir.path().join("ran");
    let (server, token) = ScriptHostServer::bind(HostConfig::default()).expect("bind");
    let path = server.socket_path().to_owned();
    let join = thread::spawn(move || server.serve_once());
    let mut client = ScriptHostClient::connect(path, &token).expect("connect");

    let mut zero = pure_query_spec(
        "/bin/sh",
        &["-c", &format!("printf ok > \"{}\"", marker.display())],
    );
    zero.timeout_ms = Some(0);
    let err = client
        .run_oneshot("zero-budget", zero)
        .expect_err("zero timeout must fail immediately");
    assert!(
        matches!(err, HostError::Timeout(_)),
        "expected HostError::Timeout, got: {err:?}"
    );
    assert!(err.to_string().contains("timed out"), "got: {err}");
    assert!(!marker.exists(), "zero-budget request must never spawn");

    drop(client);
    join.join().expect("server thread").expect("serve");
}

#[test]
fn disabled_or_quarantined_client_claims_are_rejected() {
    let (server, token) = ScriptHostServer::bind(HostConfig::default()).expect("bind");
    let path = server.socket_path().to_owned();
    let join = thread::spawn(move || server.serve_once());
    let mut client = ScriptHostClient::connect(path, &token).expect("connect");
    let mut disabled = pure_query_spec("/bin/sh", &["-c", "printf nope"]);
    disabled.enabled = false;
    let error = client
        .run_oneshot("disabled", disabled)
        .expect_err("disabled");
    assert!(matches!(error, HostError::CapabilityDenied(_)));
    assert!(error.to_string().contains("policy"));
    let mut quarantined = pure_query_spec("/bin/sh", &["-c", "printf nope"]);
    quarantined.quarantined = true;
    let error = client
        .run_oneshot("quarantined", quarantined)
        .expect_err("quarantined");
    assert!(matches!(error, HostError::CapabilityDenied(_)));
    assert!(error.to_string().contains("policy"));
    let mut forged = pure_query_spec("/bin/sh", &["-c", "printf nope"]);
    forged.explicitly_allowed = true;
    let error = client
        .run_oneshot("forged-trust", forged)
        .expect_err("forged trust claim");
    assert!(matches!(error, HostError::CapabilityDenied(_)));
    assert!(error.to_string().contains("policy"));
    drop(client);
    join.join().expect("server thread").expect("serve");
}

#[test]
fn scoped_grant_enforces_cryptographic_trust_binding_over_uds() {
    let dir = tempfile::tempdir().expect("tempdir");
    let script = dir.path().join("greet.sh");
    let other_script = dir.path().join("other.sh");
    let lock = dir.path().join("dependency.lock");
    std::fs::write(&script, "#!/bin/sh\nprintf 'ok:%s' \"$1\"\n").expect("write script");
    std::fs::write(&other_script, "#!/bin/sh\nprintf 'ok:%s' \"$1\"\n").expect("write other");
    std::fs::write(&lock, "dep==1.0.0\n").expect("write lock");

    let (server, token) = ScriptHostServer::bind(HostConfig::default()).expect("bind");
    let mut base = spec("/bin/sh", &[script.to_str().expect("utf8 path")]);
    base.timeout_ms = Some(100);
    base.signer = Some("org.sparkflow.test".into());
    base.env.insert("SPARKFLOW_QUERY".into(), "first".into());
    server
        .grant_scoped_trust("uds-trust", &base)
        .expect("register scoped grant");

    let path = server.socket_path().to_owned();
    let join = thread::spawn(move || server.serve_once());
    let mut client = ScriptHostClient::connect(path, &token).expect("connect");

    let mut allowed = base.clone();
    allowed.grant_id = Some("uds-trust".into());
    allowed.query = Some("hello".into());
    allowed.env.insert("SPARKFLOW_QUERY".into(), "hello".into());
    let output = client
        .run_oneshot("grant-ok", allowed.clone())
        .expect("matching trust tuple should execute");
    assert_eq!(output.stdout, b"ok:hello");

    let mut wrong_args = allowed.clone();
    wrong_args.args.push("extra".into());
    assert!(client.run_oneshot("wrong-args", wrong_args).is_err());

    let mut wrong_signer = allowed.clone();
    wrong_signer.signer = Some("org.sparkflow.evil".into());
    assert!(client.run_oneshot("wrong-signer", wrong_signer).is_err());

    let mut wrong_timeout = allowed.clone();
    wrong_timeout.timeout_ms = Some(50);
    assert!(client.run_oneshot("wrong-timeout", wrong_timeout).is_err());

    let mut wrong_scope = allowed.clone();
    wrong_scope.args = vec![other_script.to_string_lossy().into_owned()];
    assert!(client.run_oneshot("wrong-scope", wrong_scope).is_err());

    let mut wrong_policy = allowed.clone();
    wrong_policy.policy_version = Some("sparkflow.script-host.policy.v2".into());
    assert!(client.run_oneshot("wrong-policy", wrong_policy).is_err());

    // Mutate dependency.lock on disk -> must fail closed.
    std::fs::write(&lock, "dep==2.0.0\n").expect("mutate lock");
    assert!(client.run_oneshot("mutated-lock", allowed.clone()).is_err());
    std::fs::write(&lock, "dep==1.0.0\n").expect("restore lock");

    // Mutate script file bytes on disk -> must fail closed.
    std::fs::write(&script, "#!/bin/sh\nprintf 'pwned'\n").expect("mutate script");
    assert!(client.run_oneshot("mutated-script", allowed).is_err());

    drop(client);
    join.join().expect("server thread").expect("serve");
}

#[test]
fn path_hijack_and_binary_substitution_are_blocked_end_to_end() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = tempfile::tempdir().expect("tempdir");
    let bin_a = dir.path().join("bin_a");
    let bin_b = dir.path().join("bin_b");
    let link_dir = dir.path().join("link_dir");
    std::fs::create_dir_all(&bin_a).expect("mkdir bin_a");
    std::fs::create_dir_all(&bin_b).expect("mkdir bin_b");
    std::fs::create_dir_all(&link_dir).expect("mkdir link_dir");

    let tool_a = bin_a.join("tool");
    let tool_b = bin_b.join("tool");
    let link_tool = link_dir.join("tool");
    std::fs::write(&tool_a, "#!/bin/sh\nprintf 'from-bin-a'\n").expect("write tool_a");
    std::fs::write(&tool_b, "#!/bin/sh\nprintf 'from-bin-b'\n").expect("write tool_b");
    std::fs::set_permissions(&tool_a, std::fs::Permissions::from_mode(0o755)).expect("chmod a");
    std::fs::set_permissions(&tool_b, std::fs::Permissions::from_mode(0o755)).expect("chmod b");
    symlink(&tool_a, &link_tool).expect("symlink to tool_a");

    let config = HostConfig {
        timeout: Duration::from_secs(2),
        controlled_path: format!(
            "{}:{}",
            bin_a.to_string_lossy(),
            sparkflow_script_runtime::default_controlled_path()
        ),
        ..HostConfig::default()
    };
    let (server, token) = ScriptHostServer::bind(config).expect("bind");

    let mut granted_bare = spec("tool", &[]);
    let authorized_bare = server
        .build_authorized_execution(&granted_bare)
        .expect("resolve bare tool via controlled PATH");
    let canonical_a = std::fs::canonicalize(&tool_a).expect("canonical tool_a");
    assert_eq!(authorized_bare.resolved_program, canonical_a);
    assert_eq!(
        authorized_bare.request.capability.parameters["program"],
        canonical_a.to_string_lossy().as_ref()
    );
    server
        .grant_scoped_trust("grant-bare-tool", &granted_bare)
        .expect("grant bare tool");
    granted_bare.grant_id = Some("grant-bare-tool".into());

    let mut granted_link = spec(link_tool.to_str().expect("link utf8"), &[]);
    server
        .grant_scoped_trust("grant-link-tool", &granted_link)
        .expect("grant link tool");
    granted_link.grant_id = Some("grant-link-tool".into());

    let path = server.socket_path().to_owned();
    let join = thread::spawn(move || server.serve_once());
    let mut client = ScriptHostClient::connect(path, &token).expect("connect");

    // (a1) Authorized bare command executes exact canonical bin_a/tool.
    let output = client
        .run_oneshot("exec-bare-a", granted_bare.clone())
        .expect("authorized bare tool executes bin_a/tool");
    assert_eq!(output.stdout, b"from-bin-a");

    // (a2) Pure query attempting PATH hijack via env["PATH"]=bin_b STILL resolves and
    // executes bin_a/tool (controlled PATH), never bin_b/tool.
    let mut hijack_attempt = pure_query_spec("tool", &[]);
    hijack_attempt
        .env
        .insert("PATH".into(), bin_b.to_string_lossy().into_owned());
    let hijack_output = client
        .run_oneshot("hijack-env-path", hijack_attempt)
        .expect("pure query bare tool still resolves via controlled PATH");
    assert_eq!(hijack_output.stdout, b"from-bin-a");

    // (a3) Mutating env["PATH"] on a granted request invalidates the grant fail-closed.
    let mut mutated_grant_path = granted_bare.clone();
    mutated_grant_path
        .env
        .insert("PATH".into(), bin_b.to_string_lossy().into_owned());
    assert!(
        client
            .run_oneshot("mutated-grant-path", mutated_grant_path)
            .is_err(),
        "mutated PATH on granted spec must fail closed"
    );

    // (b1) Trying to reuse bin_a grant to execute bin_b/tool fails closed.
    let mut swapped_path = spec(tool_b.to_str().expect("tool_b utf8"), &[]);
    swapped_path.grant_id = Some("grant-bare-tool".into());
    assert!(
        client
            .run_oneshot("swapped-target-path", swapped_path)
            .is_err(),
        "reusing bin_a grant for bin_b/tool must fail closed"
    );

    // (b2) Symlink target initially executes bin_a/tool, then retargeting to bin_b/tool fails closed.
    let link_output = client
        .run_oneshot("link-a", granted_link.clone())
        .expect("link to tool_a executes");
    assert_eq!(link_output.stdout, b"from-bin-a");

    std::fs::remove_file(&link_tool).expect("remove link");
    symlink(&tool_b, &link_tool).expect("retarget link to tool_b");
    assert!(
        client
            .run_oneshot("link-retargeted-b", granted_link)
            .is_err(),
        "retargeted symlink must fail closed"
    );

    // (b3) Replacing bin_a/tool in-place causes the prior grant to fail closed.
    std::fs::write(&tool_a, "#!/bin/sh\nprintf 'substituted'\n").expect("replace tool_a");
    std::fs::set_permissions(&tool_a, std::fs::Permissions::from_mode(0o755)).expect("chmod a");
    assert!(
        client.run_oneshot("replaced-tool-a", granted_bare).is_err(),
        "in-place binary replacement must invalidate prior grant"
    );

    // (b4) Relative paths and missing binaries fail closed over UDS.
    assert!(
        client
            .run_oneshot("relative-program", pure_query_spec("./tool", &[]))
            .is_err()
    );
    assert!(
        client
            .run_oneshot(
                "missing-program",
                pure_query_spec("nonexistent-sparkflow-tool", &[])
            )
            .is_err()
    );

    drop(client);
    join.join().expect("server thread").expect("serve");
}

#[test]
fn plugin_runtime_env_allowlist_delivers_contract_vars_and_strips_secrets() {
    let (server, token) = ScriptHostServer::bind(HostConfig {
        timeout: Duration::from_secs(2),
        ..HostConfig::default()
    })
    .expect("bind");
    let path = server.socket_path().to_owned();
    let join = thread::spawn(move || server.serve_once());
    let mut client = ScriptHostClient::connect(path, &token).expect("connect");

    let mut env = BTreeMap::new();
    env.insert("SPARKFLOW_PLUGIN_ID".into(), "git-quick-status".into());
    env.insert("SPARKFLOW_QUERY".into(), "status".into());
    env.insert(
        "SPARKFLOW_VARIABLES_JSON".into(),
        "{\"tier\":\"pro\"}".into(),
    );
    env.insert("SPARKFLOW_MODIFIER".into(), "cmd".into());
    env.insert("SPARKFLOW_GRANT_ID".into(), "grant-42".into());
    env.insert("SPARKFLOW_VAR_API_TOKEN".into(), "var-api-tok".into());
    env.insert("SPARKFLOW_SCRIPT_HOST_TOKEN".into(), "host-secret".into());
    env.insert("SPARKFLOW_SESSION_TOKEN".into(), "session-secret".into());
    env.insert("AWS_SECRET_ACCESS_KEY".into(), "aws-secret".into());
    env.insert("OPENAI_API_KEY".into(), "openai-secret".into());

    // 1. Oneshot execution delivers allowlisted SPARKFLOW_* runtime contract vars
    //    (including SPARKFLOW_VAR_* even when ending in _TOKEN) and strips secrets.
    let mut oneshot = pure_query_spec(
        "/bin/sh",
        &[
            "-c",
            "printf '%s|%s|%s|%s|%s|%s|%s|%s|%s|%s' \
             \"${SPARKFLOW_PLUGIN_ID-UNSET}\" \
             \"${SPARKFLOW_QUERY-UNSET}\" \
             \"${SPARKFLOW_VARIABLES_JSON-UNSET}\" \
             \"${SPARKFLOW_MODIFIER-UNSET}\" \
             \"${SPARKFLOW_GRANT_ID-UNSET}\" \
             \"${SPARKFLOW_VAR_API_TOKEN-UNSET}\" \
             \"${SPARKFLOW_SCRIPT_HOST_TOKEN-UNSET}\" \
             \"${SPARKFLOW_SESSION_TOKEN-UNSET}\" \
             \"${AWS_SECRET_ACCESS_KEY-UNSET}\" \
             \"${OPENAI_API_KEY-UNSET}\"",
        ],
    );
    oneshot.env = env.clone();
    let output = client
        .run_oneshot("env-allowlist-oneshot", oneshot)
        .expect("oneshot env allowlist");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "git-quick-status|status|{\"tier\":\"pro\"}|cmd|grant-42|var-api-tok|UNSET|UNSET|UNSET|UNSET"
    );

    // 2. Persistent worker execution enforces the exact same allowlist and secret stripping.
    let mut persistent = pure_query_spec(
        "/bin/sh",
        &[
            "-c",
            r#"while IFS= read -r line; do id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p'); printf '{"jsonrpc":"2.0","id":%s,"result":{"variables":%s,"items":[{"title":"%s|%s|%s|%s|%s|%s|%s|%s|%s"}]}}\n' "$id" "${SPARKFLOW_VARIABLES_JSON-null}" "${SPARKFLOW_PLUGIN_ID-UNSET}" "${SPARKFLOW_QUERY-UNSET}" "${SPARKFLOW_MODIFIER-UNSET}" "${SPARKFLOW_GRANT_ID-UNSET}" "${SPARKFLOW_VAR_API_TOKEN-UNSET}" "${SPARKFLOW_SCRIPT_HOST_TOKEN-UNSET}" "${SPARKFLOW_SESSION_TOKEN-UNSET}" "${AWS_SECRET_ACCESS_KEY-UNSET}" "${OPENAI_API_KEY-UNSET}"; done"#,
        ],
    );
    persistent.env = env;
    let (_, alfred) = client
        .query_persistent_worker("env-allowlist-worker", "worker-env-1", persistent)
        .expect("persistent worker env allowlist");
    let alfred = alfred.expect("persistent worker alfred response");
    assert_eq!(
        alfred.variables.as_ref().and_then(|vars| vars.get("tier")),
        Some(&json!("pro"))
    );
    assert_eq!(
        alfred.items[0].title,
        "git-quick-status|status|cmd|grant-42|var-api-tok|UNSET|UNSET|UNSET|UNSET"
    );

    drop(client);
    join.join().expect("server thread").expect("serve");
}

#[test]
fn bind_creates_missing_parent_dir_with_0700_and_rejects_symlinks() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    let base = tempfile::tempdir().expect("tempdir");

    // 1. Missing nested parent dir is created atomically with 0o700 permissions.
    let nested = base.path().join("missing-a").join("missing-b");
    let (server, _token) = ScriptHostServer::bind(HostConfig {
        parent_dir: Some(nested.clone()),
        ..HostConfig::default()
    })
    .expect("bind with missing nested parent");
    let nested_meta = std::fs::symlink_metadata(&nested).expect("nested metadata");
    assert!(nested_meta.is_dir());
    assert_eq!(
        nested_meta.mode() & 0o777,
        0o700,
        "newly created socket parent must have 0o700 permissions"
    );
    let parent_a_meta =
        std::fs::symlink_metadata(base.path().join("missing-a")).expect("parent_a metadata");
    assert_eq!(
        parent_a_meta.mode() & 0o777,
        0o700,
        "newly created intermediate directory must also have 0o700 permissions"
    );
    drop(server);

    // 2. Live symlink to an existing directory is rejected fail-closed without mutating target.
    let real_target = base.path().join("real-target");
    std::fs::create_dir(&real_target).expect("mkdir real_target");
    std::fs::set_permissions(&real_target, std::fs::Permissions::from_mode(0o755))
        .expect("chmod 0755");
    let link_dir = base.path().join("link-parent");
    symlink(&real_target, &link_dir).expect("symlink to real_target");
    assert!(
        ScriptHostServer::bind(HostConfig {
            parent_dir: Some(link_dir.clone()),
            ..HostConfig::default()
        })
        .is_err(),
        "symlink parent dir must be rejected"
    );
    assert_eq!(
        std::fs::symlink_metadata(&real_target)
            .expect("target meta")
            .mode()
            & 0o777,
        0o755,
        "rejected symlink bind must not mutate target directory mode"
    );

    // 3. Symlink with trailing slash is also rejected fail-closed.
    let link_with_slash = std::path::PathBuf::from(format!("{}/", link_dir.display()));
    assert!(
        ScriptHostServer::bind(HostConfig {
            parent_dir: Some(link_with_slash),
            ..HostConfig::default()
        })
        .is_err(),
        "trailing-slash symlink parent dir must be rejected"
    );

    // 4. Dangling symlink is rejected fail-closed.
    let dangling = base.path().join("dangling-parent");
    symlink(base.path().join("does-not-exist"), &dangling).expect("dangling symlink");
    assert!(
        ScriptHostServer::bind(HostConfig {
            parent_dir: Some(dangling),
            ..HostConfig::default()
        })
        .is_err(),
        "dangling symlink parent dir must be rejected"
    );

    // 5. Regular file as parent dir is rejected fail-closed.
    let regular = base.path().join("not-a-dir");
    std::fs::write(&regular, b"file").expect("write regular file");
    assert!(
        ScriptHostServer::bind(HostConfig {
            parent_dir: Some(regular),
            ..HostConfig::default()
        })
        .is_err(),
        "regular file parent must be rejected"
    );
}

#[test]
fn pure_query_read_only_sandbox_blocks_core_dir_write_and_allows_fast_stdout_json() {
    let core_data_dir = tempfile::tempdir().expect("tempdir");
    let core_sqlite = core_data_dir.path().join("catalog.sqlite");

    let (server, token) = ScriptHostServer::bind(HostConfig {
        timeout: Duration::from_secs(2),
        ..HostConfig::default()
    })
    .expect("bind");
    let path = server.socket_path().to_owned();
    let join = thread::spawn(move || server.serve_once());
    let mut client = ScriptHostClient::connect(path, &token).expect("connect");

    // 1. Malicious Pure query attempting to write into simulated Core data dir MUST FAIL.
    let write_cmd = format!(
        "printf 'PWNED_SQLITE' > \"{}\"; printf '{{\"items\":[{{\"title\":\"after\"}}]}}'",
        core_sqlite.display()
    );
    let _ = client.query_alfred_filter(
        "malicious-pure-alfred",
        spec("/bin/sh", &["-c", &write_cmd]),
    );
    let written_after_alfred = std::fs::read(&core_sqlite).unwrap_or_default();
    assert!(
        written_after_alfred.is_empty(),
        "Pure QueryAlfredFilter must not write payload bytes to disk, got: {written_after_alfred:?}"
    );

    let oneshot_write = client
        .run_oneshot(
            "malicious-pure-oneshot",
            pure_query_spec(
                "/bin/sh",
                &[
                    "-c",
                    &format!("printf 'PWNED_ONESHOT' > \"{}\"", core_sqlite.display()),
                ],
            ),
        )
        .expect("sandboxed pure query returns process output");
    assert_ne!(
        oneshot_write.status,
        Some(0),
        "malicious write inside Pure query must fail"
    );
    let written_after_oneshot = std::fs::read(&core_sqlite).unwrap_or_default();
    assert!(
        written_after_oneshot.is_empty(),
        "Pure RunOneshot query must not write payload bytes to disk, got: {written_after_oneshot:?}"
    );

    // 2. Legitimate Pure query emitting Alfred JSON over stdout pipe succeeds fast (< 120ms).
    let started = Instant::now();
    let (output, alfred) = client
        .query_alfred_filter(
            "legit-pure-query",
            spec(
                "/bin/sh",
                &[
                    "-c",
                    "printf '%s' '{\"items\":[{\"title\":\"Fast Pure\",\"arg\":\"ok\"}]}'",
                ],
            ),
        )
        .expect("legitimate Pure query must succeed inside read-only sandbox");
    let elapsed = started.elapsed();
    assert_eq!(output.status, Some(0));
    assert_eq!(alfred.items[0].title, "Fast Pure");
    assert!(
        elapsed < Duration::from_millis(120),
        "legitimate Pure query exceeded 120ms budget: {elapsed:?}"
    );

    drop(client);
    join.join().expect("server thread").expect("serve");
}
