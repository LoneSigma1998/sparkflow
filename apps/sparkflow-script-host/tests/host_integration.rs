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
