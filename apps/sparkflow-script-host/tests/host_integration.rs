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
    let (server, token) = ScriptHostServer::bind(HostConfig::default()).expect("bind");
    let path = server.socket_path().to_owned();
    let join = thread::spawn(move || server.serve_once());
    let client = ScriptHostClient::connect(path, &token).expect("connect");
    let mut cancel_client = client.try_clone().expect("clone session");
    let mut run_client = client;
    let run = thread::spawn(move || {
        run_client.run_oneshot("cancel-me", spec("/bin/sh", &["-c", "sleep 30 & wait"]))
    });
    thread::sleep(Duration::from_millis(20));
    cancel_client.cancel("cancel-me").expect("cancel request");
    let error = run
        .join()
        .expect("run thread")
        .expect_err("cancelled script");
    assert!(error.to_string().contains("cancelled"));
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
