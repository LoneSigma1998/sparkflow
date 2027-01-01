use super::*;
#[cfg(unix)]
use sparkflow_plugin_sdk::{CapabilityClaim, ExecutionRequest, PluginManifest, ResourceQuota};
use std::io::Cursor;
use std::time::Duration;

#[cfg(unix)]
fn tiny_plugin() -> Vec<u8> {
    wat::parse_str(
        r#"(module
            (memory (export "memory") 1)
            (func (export "alloc") (param i32) (result i32) i32.const 0)
            (func (export "query") (result i32) i32.const 42)
            (func (export "execute") (param i32 i32) (result i64)
                local.get 0
                i64.extend_i32_u
                i64.const 32
                i64.shl
                local.get 1
                i64.extend_i32_u
                i64.or)
        )"#,
    )
    .expect("test WAT must be valid")
}

#[cfg(unix)]
fn test_manifest() -> PluginManifest {
    PluginManifest {
        id: "demo".to_owned(),
        version: "1.0.0".to_owned(),
        signer: "test-signer".to_owned(),
        capabilities: vec![CapabilityClaim {
            name: "demo.run".to_owned(),
            parameters: vec![("value".to_owned(), "string".to_owned())],
            sensitive: false,
        }],
        quota: ResourceQuota::standard(),
    }
}

#[test]
fn frame_roundtrip_works_with_cursor_and_rejects_large_payload() {
    let mut cursor = Cursor::new(Vec::new());
    write_frame(&mut cursor, &[1, 2, 3], 3).expect("write");
    cursor.set_position(0);
    assert_eq!(read_frame(&mut cursor, 3).expect("read"), vec![1, 2, 3]);

    let mut rejected = Cursor::new(Vec::new());
    let result = write_frame(&mut rejected, &[1, 2, 3], 2);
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

#[cfg(unix)]
#[test]
fn session_credentials_expire_and_reject_forged_tokens() {
    let (token, credential) = helpers::generate_session(0).expect("entropy");
    assert!(credential.matches(&token, 1));
    assert!(!credential.matches(&token, helpers::SESSION_TTL_MS));
    assert!(!credential.matches(&[0_u8; 32], 1));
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
        .register("demo", tiny_plugin(), test_manifest())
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
                parameters: vec![("value".to_owned(), "hello guest".to_owned())],
                cancel_token: None,
            },
        )
        .expect("invoke");
    assert!(matches!(
        events.last(),
        Some(ExecutionEvent::Completed(true))
    ));
    assert!(events.iter().any(|event| match event {
        ExecutionEvent::Output(value) => value.contains("hello guest"),
        _ => false,
    }));
    let missing_parameter = client.invoke(
        "demo",
        ExecutionRequest {
            request_id: "r-missing".to_owned(),
            capability: "demo.run".to_owned(),
            parameters: Vec::new(),
            cancel_token: None,
        },
    );
    assert!(
        missing_parameter.is_err(),
        "missing claim parameter was accepted"
    );
    let old_session = client.session_id.clone();
    client.stream = None;
    client.ping().expect("session reconnect");

    let stream = std::os::unix::net::UnixStream::connect(&path).expect("replay connect");
    stream
        .set_read_timeout(Some(HANDSHAKE_TIMEOUT))
        .expect("timeout");
    stream
        .set_write_timeout(Some(HANDSHAKE_TIMEOUT))
        .expect("timeout");
    let mut compat = UnixStreamCompat::Unix(stream);
    write_json_frame(
        &mut compat,
        &Handshake::Hello {
            token: Vec::new(),
            session_id: old_session,
        },
        DEFAULT_MAX_FRAME_BYTES,
    )
    .expect("write replay");
    let reply: HandshakeReply =
        read_json_frame(&mut compat, DEFAULT_MAX_FRAME_BYTES).expect("read replay");
    assert!(matches!(reply, HandshakeReply::Rejected { .. }));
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
