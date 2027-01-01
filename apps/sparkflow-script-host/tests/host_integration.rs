#![cfg(unix)]

use serde_json::{Value, json};
use sparkflow_script_host::{HostConfig, ScriptHostClient, ScriptHostServer, ScriptSpec};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    os::unix::net::UnixStream,
    thread,
    time::Duration,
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
    }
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
        .run_oneshot("slow", spec("/bin/sh", &["-c", "sleep 30 & wait"]))
        .expect_err("slow script must time out");
    assert!(error.to_string().contains("timed out"));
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
    let mut flood_spec = spec("/bin/sh", &["-c", "head -c 4096 /dev/zero"]);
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
                "spec": spec("/bin/sh", &["-c", "sleep 0.2; printf ok"]),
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
fn cancel_interrupts_an_in_flight_process_tree() {
    let dir = tempfile::tempdir().expect("tempdir");
    let started_marker = dir.path().join("started");
    let script = format!(
        "printf ok > \"{}\"; sleep 30 & wait",
        started_marker.display()
    );
    let (server, token) = ScriptHostServer::bind(HostConfig::default()).expect("bind");
    let path = server.socket_path().to_owned();
    let join = thread::spawn(move || server.serve_once());
    let client = ScriptHostClient::connect(path, &token).expect("connect");
    let mut cancel_client = client.try_clone().expect("clone session");
    let mut run_client = client;
    let run = thread::spawn(move || {
        run_client.run_oneshot("cancel-me", spec("/bin/sh", &["-c", &script]))
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while !started_marker.exists() && std::time::Instant::now() < deadline {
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
    drop(cancel_client);
    join.join().expect("server thread").expect("serve");
}

#[test]
fn disabled_or_quarantined_client_claims_are_rejected() {
    let (server, token) = ScriptHostServer::bind(HostConfig::default()).expect("bind");
    let path = server.socket_path().to_owned();
    let join = thread::spawn(move || server.serve_once());
    let mut client = ScriptHostClient::connect(path, &token).expect("connect");
    let mut disabled = spec("/bin/sh", &["-c", "printf nope"]);
    disabled.enabled = false;
    let error = client
        .run_oneshot("disabled", disabled)
        .expect_err("disabled");
    assert!(error.to_string().contains("policy"));
    let mut quarantined = spec("/bin/sh", &["-c", "printf nope"]);
    quarantined.quarantined = true;
    let error = client
        .run_oneshot("quarantined", quarantined)
        .expect_err("quarantined");
    assert!(error.to_string().contains("policy"));
    let mut forged = spec("/bin/sh", &["-c", "printf nope"]);
    forged.explicitly_allowed = true;
    let error = client
        .run_oneshot("forged-trust", forged)
        .expect_err("forged trust claim");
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

    // (a2) Untrusted request attempting PATH hijack via env["PATH"]=bin_b STILL resolves and
    // executes bin_a/tool (controlled PATH), never bin_b/tool.
    let mut hijack_attempt = spec("tool", &[]);
    hijack_attempt
        .env
        .insert("PATH".into(), bin_b.to_string_lossy().into_owned());
    let hijack_output = client
        .run_oneshot("hijack-env-path", hijack_attempt)
        .expect("ungranted bare tool still resolves via controlled PATH");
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
            .run_oneshot("relative-program", spec("./tool", &[]))
            .is_err()
    );
    assert!(
        client
            .run_oneshot("missing-program", spec("nonexistent-sparkflow-tool", &[]))
            .is_err()
    );

    drop(client);
    join.join().expect("server thread").expect("serve");
}
