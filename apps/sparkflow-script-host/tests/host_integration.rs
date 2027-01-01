#![cfg(unix)]

use sparkflow_script_host::{HostConfig, ScriptHostClient, ScriptHostServer, ScriptSpec};
use std::{collections::BTreeMap, thread, time::Duration};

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
        timeout: Duration::from_millis(120),
    })
    .expect("bind");
    let path = server.socket_path().to_owned();
    let join = thread::spawn(move || server.serve_once());
    let mut client = ScriptHostClient::connect(path, &token).expect("connect");
    let error = client
        .run_oneshot("flood", spec("/bin/sh", &["-c", "head -c 4096 /dev/zero"]))
        .expect_err("flood must be rejected");
    assert!(error.to_string().contains("output"));
    drop(client);
    join.join().expect("join").expect("serve");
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
