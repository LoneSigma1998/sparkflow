use super::*;
use sparkflow_plugin_sdk::ExecutionRequest;
use std::time::Duration;

fn tiny_plugin() -> Vec<u8> {
    wat::parse_str(
        r#"(module
            (func (export "query") (result i32) i32.const 42)
            (func (export "execute") (result i32) i32.const 7)
        )"#,
    )
    .expect("test WAT must be valid")
}

#[test]
fn frame_rejects_large_payload_before_write() {
    let result = write_frame(
        &mut UnixStreamCompat::Unix(std::os::unix::net::UnixStream::pair().expect("pair").0),
        &[1, 2, 3],
        2,
    );
    assert!(matches!(result, Err(HostError::FrameTooLarge { .. })));
}

#[cfg(unix)]
#[test]
fn private_socket_parent_and_file_permissions_are_hardened() {
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("private").join("host.sock");
    prepare_socket_parent(&path).expect("parent");
    assert_eq!(
        std::fs::metadata(path.parent().expect("parent"))
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    transport::bind_private_socket(&path).expect("socket");
    assert_eq!(
        std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

#[test]
fn token_decoder_is_strict() {
    assert!(decode_token("bad").is_err());
    assert!(decode_token(&"ab".repeat(32)).is_ok());
}

#[test]
fn query_timeout_is_contract_value() {
    assert_eq!(QUERY_TIMEOUT, Duration::from_millis(120));
}

#[cfg(unix)]
#[test]
fn authenticated_uds_executes_real_wasm_and_reconnects() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("host.sock");
    let (token, validator) = SessionToken::generate_with_expiry(u64::MAX).expect("token");
    let server = WasmHostServer::new(&path, validator).expect("server");
    let handle = server.start().expect("start");
    let mut client = WasmHostClient::connect(&path, &token).expect("connect");
    client.ping().expect("ping");
    client
        .register("demo", tiny_plugin(), None)
        .expect("register");
    let items = client
        .query(
            "demo",
            QueryRequest {
                sequence: 0,
                text: "answer".to_owned(),
                limit: 4,
            },
        )
        .expect("query");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].score, 42.0);
    let events = client
        .invoke(
            "demo",
            ExecutionRequest {
                request_id: "r1".to_owned(),
                capability: "demo.run".to_owned(),
                parameters: Vec::new(),
                cancel_token: None,
            },
        )
        .expect("invoke");
    assert!(matches!(
        events.last(),
        Some(ExecutionEvent::Completed(true))
    ));
    client.stream = None;
    client.ping().expect("session reconnect");
    handle.stop();
}

#[cfg(unix)]
#[test]
fn invalid_token_is_rejected_without_stopping_server() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("host.sock");
    let (_token, validator) = SessionToken::generate_with_expiry(u64::MAX).expect("token");
    let server = WasmHostServer::new(&path, validator).expect("server");
    let handle = server.start().expect("start");
    let bad = "00".repeat(32);
    assert!(WasmHostClient::connect(&path, &bad).is_err());
    handle.stop();
}
