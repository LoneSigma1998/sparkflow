//! Versioned Protobuf control-plane server and client over authenticated local IPC.
//!
//! The crate intentionally exposes no TCP or HTTP transport. Unix builds use a
//! hardened Unix domain socket, Windows builds use a local-only Named Pipe
//! (`PIPE_REJECT_REMOTE_CLIENTS` + `FILE_FLAG_FIRST_PIPE_INSTANCE`), and
//! protocol tests can use any `Read + Write` stream through the generic frame
//! helpers.

mod service;
mod session;
mod transport;
#[cfg(unix)]
mod unix;
pub mod windows_pipe;

pub use service::{
    AiAuthoringService, ControlPlaneService, CoreAiAuthoringService, MAX_CONCURRENT_EXECUTIONS,
    MAX_DRAFTS, ServiceError,
};
pub use transport::{
    ControlPlaneClient, ControlPlaneConfig, ControlPlaneError, ControlPlaneServer,
    GenericControlPlaneServer, MAX_CONNECTIONS, MAX_FRAME_BYTES, read_frame, write_frame,
};
#[cfg(windows)]
pub use windows_pipe::NamedPipeStream;
pub use windows_pipe::{
    MAX_WINDOWS_PIPE_NAME_LEN, WINDOWS_PIPE_PREFIX, validate_windows_pipe_name,
};

pub const CRATE_NAME: &str = "sparkflow-core-control-plane";

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;
    use std::io::Cursor;

    #[test]
    fn generic_frames_are_big_endian_and_bounded_before_allocation() {
        let mut bytes = Vec::new();
        write_frame(&mut bytes, b"hello", 16).expect("write");
        assert_eq!(&bytes[..4], &[0, 0, 0, 5]);
        assert_eq!(
            read_frame(&mut Cursor::new(bytes), 16).expect("read"),
            b"hello"
        );
        let oversized = 17_u32.to_be_bytes().to_vec();
        assert!(matches!(
            read_frame(&mut Cursor::new(oversized), 16),
            Err(ControlPlaneError::FrameTooLarge { limit: 16 })
        ));
    }

    #[test]
    fn generic_server_accepts_versioned_handshake_without_unix() {
        struct MemoryStream {
            input: Cursor<Vec<u8>>,
            output: Vec<u8>,
        }
        impl std::io::Read for MemoryStream {
            fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
                self.input.read(bytes)
            }
        }
        impl std::io::Write for MemoryStream {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.output.extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let token = [5_u8; 32];
        let validator =
            sparkflow_core_protocol::SessionToken::from_plaintext_with_expiry(&token, u64::MAX)
                .expect("token");
        let server = GenericControlPlaneServer::new(
            validator,
            std::sync::Arc::new(ControlPlaneService::default()),
            ControlPlaneConfig::default(),
        )
        .expect("server");
        let hello = sparkflow_core_protocol::Hello {
            version: Some(sparkflow_core_protocol::ProtocolVersion {
                major: 1,
                minor: 0,
                revision: String::new(),
            }),
            peer_id: "generic".into(),
            capabilities: Some(ControlPlaneConfig::default().capabilities),
            one_time_session_token: token.to_vec(),
        };
        let mut hello_bytes = Vec::new();
        hello.encode(&mut hello_bytes).expect("encode");
        let mut input = Vec::new();
        write_frame(&mut input, &hello_bytes, MAX_FRAME_BYTES).expect("frame");
        let mut stream = MemoryStream {
            input: Cursor::new(input),
            output: Vec::new(),
        };
        let result = server.serve_stream(&mut stream);
        assert!(matches!(result, Err(ControlPlaneError::TruncatedLength)));
        let ack = read_frame(&mut Cursor::new(stream.output), MAX_FRAME_BYTES).expect("ack");
        let ack = sparkflow_core_protocol::HelloAck::decode(ack.as_slice()).expect("decode");
        assert!(ack.accepted);
    }

    #[test]
    fn protobuf_frame_rejects_unknown_field() {
        let mut hello = sparkflow_core_protocol::Hello {
            version: Some(sparkflow_core_protocol::ProtocolVersion {
                major: sparkflow_core_protocol::PROTOCOL_MAJOR,
                minor: sparkflow_core_protocol::PROTOCOL_MINOR,
                revision: String::new(),
            }),
            peer_id: "test".into(),
            capabilities: None,
            one_time_session_token: vec![7; 32],
        };
        let mut encoded = Vec::new();
        hello.encode(&mut encoded).expect("encode");
        encoded.extend_from_slice(&[0x98, 0x06, 0x01]);
        let error =
            sparkflow_core_protocol::decode_bounded_message::<sparkflow_core_protocol::Hello>(
                &encoded,
                MAX_FRAME_BYTES,
            )
            .expect_err("unknown field must fail closed");
        assert!(error.to_string().contains("unknown"));
        hello.peer_id = "still typed".into();
    }

    #[test]
    fn stateful_ai_requires_ordered_stages_and_explicit_approval_on_every_platform() {
        let service = ControlPlaneService::default();
        let call = |method: &str, payload: serde_json::Value| {
            service
                .call(&sparkflow_core_protocol::ControlPlaneRpcEnvelope {
                    request_id: method.into(),
                    version: Some(sparkflow_core_protocol::ProtocolVersion {
                        major: 1,
                        minor: 0,
                        revision: String::new(),
                    }),
                    session_id: vec![1; 32],
                    session_token: vec![1; 32],
                    method: method.into(),
                    payload: serde_json::to_vec(&payload).expect("payload"),
                    limit: None,
                })
                .expect("reply")
        };
        assert_eq!(
            call(
                "ai.install",
                serde_json::json!({"draft_id":"missing","approved_by_user":true})
            )
            .status_code,
            400
        );
        let draft = call(
            "ai.draft",
            serde_json::json!({"prompt":"create a simple workflow"}),
        );
        assert_eq!(draft.status_code, 200);
        let id = serde_json::from_slice::<serde_json::Value>(&draft.payload).expect("draft body")["draft_id"].as_str().expect("draft id").to_owned();
        assert_eq!(
            call(
                "ai.install",
                serde_json::json!({"draft_id":id,"approved_by_user":true,"stage":"Simulated"})
            )
            .status_code,
            400
        );
        assert_eq!(
            call(
                "ai.install",
                serde_json::json!({"draft_id":id,"approved_by_user":false})
            )
            .status_code,
            400
        );
        assert_eq!(
            call("ai.typecheck", serde_json::json!({"draft_id":id})).status_code,
            200
        );
        assert_eq!(
            call("ai.permission_diff", serde_json::json!({"draft_id":id})).status_code,
            200
        );
        assert_eq!(
            call("ai.simulate", serde_json::json!({"draft_id":id})).status_code,
            200
        );
        assert_eq!(
            call(
                "ai.install",
                serde_json::json!({"draft_id":id,"approved_by_user":true})
            )
            .status_code,
            200
        );
        let workflows = call("workflow.list", serde_json::json!({}));
        assert!(serde_json::from_slice::<serde_json::Value>(&workflows.payload).expect("workflows")["workflows"].as_array().is_some_and(|items| !items.is_empty()));
    }

    #[test]
    fn audit_kill_switch_and_theme_validation_are_fail_closed_on_every_platform() {
        let service = ControlPlaneService::default();
        let envelope = |method: &str, payload: serde_json::Value| {
            sparkflow_core_protocol::ControlPlaneRpcEnvelope {
                request_id: method.into(),
                version: Some(sparkflow_core_protocol::ProtocolVersion {
                    major: 1,
                    minor: 0,
                    revision: String::new(),
                }),
                session_id: vec![1; 32],
                session_token: vec![1; 32],
                method: method.into(),
                payload: serde_json::to_vec(&payload).expect("json"),
                limit: None,
            }
        };
        assert_eq!(
            service
                .call(&envelope(
                    "capability.kill_switch",
                    serde_json::json!({"reason":"test"})
                ))
                .expect("kill switch")
                .status_code,
            200
        );
        assert_eq!(
            service
                .call(&envelope("audit.verify_chain", serde_json::json!({})))
                .expect("verify")
                .status_code,
            200
        );
        assert_eq!(
            service
                .call(&envelope(
                    "theme.set_tokens",
                    serde_json::json!({"tokens":{"colors":{"surface":{"value":"red"}}}})
                ))
                .expect("theme")
                .status_code,
            400
        );
        assert!(service.audit().verify_chain().is_ok());
    }

    #[test]
    fn service_workflow_and_studio_rpc_contracts_run_cross_platform() {
        let service = ControlPlaneService::default();
        let call = |method: &str, payload: serde_json::Value| {
            service
                .call(&sparkflow_core_protocol::ControlPlaneRpcEnvelope {
                    request_id: method.into(),
                    version: Some(sparkflow_core_protocol::ProtocolVersion {
                        major: 1,
                        minor: 0,
                        revision: String::new(),
                    }),
                    session_id: vec![2; 32],
                    session_token: vec![2; 32],
                    method: method.into(),
                    payload: serde_json::to_vec(&payload).expect("payload"),
                    limit: None,
                })
                .expect("reply")
        };
        let workflow_toml = "schema_version = 1\nid = 'wf.contract'\nname = 'Contract'\n\n[[nodes]]\nid = 'start'\nkind = 'start'\n\n[[nodes]]\nid = 'end'\nkind = 'end'\n\n[[edges]]\nfrom = 'start'\nto = 'end'\n";
        let layout_json = "{\"schema_version\":1,\"workflow_id\":\"wf.contract\",\"nodes\":[{\"id\":\"start\",\"x\":0,\"y\":0},{\"id\":\"end\",\"x\":100,\"y\":0}]}";
        let save = call(
            "workflow.save",
            serde_json::json!({"id":"wf.contract","workflow_toml":workflow_toml,"layout_json":layout_json}),
        );
        assert_eq!(save.status_code, 200);
        let saved: serde_json::Value = serde_json::from_slice(&save.payload).expect("save body");
        assert!(saved["valid"].as_bool().is_some_and(|valid| valid));
        assert_eq!(
            call("workflow.list", serde_json::json!({"query":"contract"})).status_code,
            200
        );
        assert_eq!(
            call("workflow.get", serde_json::json!({"id":"wf.contract"})).status_code,
            200
        );
        assert_eq!(
            call(
                "workflow.validate",
                serde_json::json!({"workflow_toml":workflow_toml,"layout_json":layout_json})
            )
            .status_code,
            200
        );
        assert_eq!(
            call(
                "workflow.simulate",
                serde_json::json!({"id":"wf.contract","inputs":{}})
            )
            .status_code,
            200
        );
        let execute = call(
            "workflow.execute",
            serde_json::json!({"id":"wf.contract","dry_run":true}),
        );
        assert_eq!(execute.status_code, 200);
        assert!(serde_json::from_slice::<serde_json::Value>(&execute.payload).expect("execute body")["events"].as_array().is_some());
        let mismatch = call(
            "workflow.execute",
            serde_json::json!({"id":"wf.contract","canonical_workflow_hash":"wrong"}),
        );
        assert_eq!(mismatch.status_code, 409);
        assert_eq!(mismatch.error_code, "hash_mismatch");
        assert_eq!(
            call(
                "workflow.cancel",
                serde_json::json!({"execution_id":"missing"})
            )
            .status_code,
            404
        );
        assert_eq!(
            call("capability.list_grants", serde_json::json!({})).status_code,
            200
        );
        assert_eq!(
            call(
                "capability.revoke",
                serde_json::json!({"grant_id":"missing"})
            )
            .status_code,
            500
        );
        assert_eq!(
            call("audit.query", serde_json::json!({"limit":10})).status_code,
            200
        );
        assert_eq!(
            call("audit.verify_chain", serde_json::json!({})).status_code,
            200
        );
        assert_eq!(
            call("audit.export_jsonl", serde_json::json!({"limit":10})).status_code,
            200
        );
        let tokens = call("theme.get_tokens", serde_json::json!({}));
        assert_eq!(tokens.status_code, 200);
        let theme: serde_json::Value = serde_json::from_slice(&tokens.payload).expect("theme body");
        assert_eq!(
            call(
                "theme.set_tokens",
                serde_json::json!({"mode":theme["mode"],"tokens":theme["tokens"]})
            )
            .status_code,
            200
        );
        assert_eq!(
            call("hotkey.list_leases", serde_json::json!({})).status_code,
            200
        );
        assert_eq!(
            call(
                "hotkey.check_conflicts",
                serde_json::json!({"scope":"global","hotkey":"Ctrl+K"})
            )
            .status_code,
            200
        );
        assert_eq!(
            call(
                "capability.kill_switch",
                serde_json::json!({"reason":"test"})
            )
            .status_code,
            200
        );
        assert_eq!(call("studio.close", serde_json::json!({})).status_code, 200);
    }

    #[test]
    fn windows_pipe_name_validation_enforces_local_sparkflow_allowlist() {
        use std::path::Path;

        for valid in [
            r"\\.\pipe\sparkflow-studio-1234-1",
            r"\\.\pipe\sparkflow-studio-1234-1.sock",
            r"\\.\pipe\sparkflow-test_01.pipe",
            r"\\.\pipe\sparkflow-A9_z-0",
        ] {
            let validated =
                validate_windows_pipe_name(Path::new(valid)).expect("valid sparkflow pipe name");
            assert_eq!(validated, valid);
        }

        let max_suffix_len = MAX_WINDOWS_PIPE_NAME_LEN - WINDOWS_PIPE_PREFIX.len();
        let exact_max = format!("{WINDOWS_PIPE_PREFIX}{}", "a".repeat(max_suffix_len));
        assert!(validate_windows_pipe_name(Path::new(&exact_max)).is_ok());

        let too_long = format!("{WINDOWS_PIPE_PREFIX}{}", "a".repeat(max_suffix_len + 1));
        assert!(matches!(
            validate_windows_pipe_name(Path::new(&too_long)),
            Err(ControlPlaneError::UnsafeSocketPath)
        ));

        for invalid in [
            "",
            r"\\.\pipe\sparkflow-",
            r"\\.\pipe\other-service",
            r"\\remote-host\pipe\sparkflow-studio-1",
            r"\\?\pipe\sparkflow-studio-1",
            "//./pipe/sparkflow-studio-1",
            r"\\.\pipe\sparkflow-../escape",
            r"\\.\pipe\sparkflow-a..b",
            r"\\.\pipe\sparkflow-a\b",
            r"\\.\pipe\sparkflow-a/b",
            r"\\.\pipe\sparkflow-.hidden",
            r"\\.\pipe\sparkflow-trailing.",
            r"\\.\pipe\sparkflow-wild*",
            r"\\.\pipe\sparkflow-has space",
            r"\\.\pipe\sparkflow-colon:1",
            "\\\\.\\pipe\\sparkflow-nul\0byte",
            r"C:\Temp\sparkflow-studio.sock",
        ] {
            assert!(
                matches!(
                    validate_windows_pipe_name(Path::new(invalid)),
                    Err(ControlPlaneError::UnsafeSocketPath)
                ),
                "pipe name must be rejected: {invalid:?}"
            );
        }
    }

    #[test]
    fn windows_pipe_name_validation_accepts_wasm_and_studio_and_rejects_traversal_or_remote() {
        use std::path::Path;

        for valid in [
            r"\\.\pipe\sparkflow-wasm-host-1234",
            r"\\.\pipe\sparkflow-wasm-1234-0",
            r"\\.\pipe\sparkflow-studio-1234-1",
        ] {
            let validated = crate::windows_pipe::validate_windows_pipe_name(Path::new(valid))
                .expect("valid wasm/studio pipe name");
            assert_eq!(validated, valid);
            assert!(validated.starts_with(crate::windows_pipe::WINDOWS_PIPE_PREFIX));
        }

        for invalid in [
            r"\\.\pipe\sparkflow-wasm-..\escape",
            r"\\.\pipe\sparkflow-wasm-../escape",
            r"\\.\pipe\sparkflow-wasm-host..1",
            r"\\remote-host\pipe\sparkflow-wasm-host-1234",
            r"\\127.0.0.1\pipe\sparkflow-wasm-host-1234",
            r"\\?\pipe\sparkflow-wasm-host-1234",
        ] {
            assert!(
                matches!(
                    crate::windows_pipe::validate_windows_pipe_name(Path::new(invalid)),
                    Err(ControlPlaneError::UnsafeSocketPath)
                ),
                "traversal/remote pipe must be rejected: {invalid:?}"
            );
        }
    }

    #[test]
    fn control_plane_server_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<ControlPlaneServer>();
    }

    #[cfg(unix)]
    mod unix_tests {
        use super::*;
        use serde_json::json;
        use sparkflow_core_protocol::SessionToken;
        use std::os::unix::fs::MetadataExt;
        use std::path::PathBuf;
        use std::time::Duration;
        use tempfile::TempDir;

        fn workflow_payload() -> serde_json::Value {
            json!({
                "id": "wf.test",
                "workflow_toml": "schema_version = 1\nid = 'wf.test'\nname = 'Test'\n\n[[nodes]]\nid = 'start'\nkind = 'start'\n\n[[nodes]]\nid = 'end'\nkind = 'end'\n\n[[edges]]\nfrom = 'start'\nto = 'end'\n",
                "layout_json": "{\"schema_version\":1,\"workflow_id\":\"wf.test\",\"nodes\":[{\"id\":\"start\",\"x\":0,\"y\":0},{\"id\":\"end\",\"x\":100,\"y\":0}]}"
            })
        }

        fn socket_path(temp: &TempDir) -> PathBuf {
            temp.path().join("private").join("control.sock")
        }

        fn wait_for_socket(path: &std::path::Path) {
            for _ in 0..50 {
                if path.exists() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            panic!("socket did not appear: {}", path.display());
        }

        #[test]
        fn uds_handshake_routes_rpcs_and_rotates_session() {
            let temp = tempfile::tempdir().expect("tempdir");
            let path = socket_path(&temp);
            let token_bytes = [9_u8; 32];
            let validator =
                SessionToken::from_plaintext_with_expiry(&token_bytes, u64::MAX).expect("token");
            let server = ControlPlaneServer::new(&path, validator).expect("bind");
            let metadata = std::fs::symlink_metadata(&path).expect("socket metadata");
            assert_eq!(metadata.mode() & 0o777, 0o600);
            let first_path = path.clone();
            let join = std::thread::spawn(move || server.serve_connections(2));
            wait_for_socket(&first_path);
            let mut client = ControlPlaneClient::connect(&path, token_bytes).expect("handshake");
            let first_session = client.session_id().to_vec();
            std::thread::sleep(Duration::from_millis(2_100));
            let list = client.call("1", "workflow.list", json!({})).expect("list");
            assert_eq!(list.status_code, 200);
            let saved = client
                .call("2", "workflow.save", workflow_payload())
                .expect("save");
            assert_eq!(saved.status_code, 200);
            let dry_run = client
                .call(
                    "3",
                    "workflow.execute",
                    json!({
                        "id":"wf.test", "dry_run":true, "inputs":{}
                    }),
                )
                .expect("dry run");
            assert_eq!(dry_run.status_code, 200);
            let execute_events = client
                .execute_request(sparkflow_core_protocol::ExecuteRequest {
                    envelope: Some(sparkflow_core_protocol::ControlPlaneRpcEnvelope {
                        request_id: "stream-1".into(),
                        version: None,
                        session_id: Vec::new(),
                        session_token: Vec::new(),
                        method: "workflow.execute".into(),
                        payload: serde_json::to_vec(&json!({"id":"wf.test"})).expect("payload"),
                        limit: None,
                    }),
                    workflow_id: "wf.test".into(),
                    canonical_workflow_hash: Vec::new(),
                    dry_run: true,
                })
                .expect("execute stream");
            assert!(execute_events.len() >= 2);
            assert!(matches!(
                execute_events.last().and_then(|event| event.event.as_ref()),
                Some(sparkflow_core_protocol::execution_event::Event::Completed(completed)) if completed.success
            ));
            drop(client);
            let mut reconnected =
                ControlPlaneClient::connect(&path, first_session).expect("session rotation");
            let got = reconnected
                .call("4", "workflow.get", json!({"id":"wf.test"}))
                .expect("get");
            assert_eq!(got.status_code, 200);
            drop(reconnected);
            join.join().expect("server thread").expect("server result");
        }

        #[test]
        fn token_replay_and_wrong_token_are_rejected() {
            let temp = tempfile::tempdir().expect("tempdir");
            let path = socket_path(&temp);
            let token_bytes = [3_u8; 32];
            let validator =
                SessionToken::from_plaintext_with_expiry(&token_bytes, u64::MAX).expect("token");
            let server = ControlPlaneServer::new(&path, validator).expect("bind");
            let first_path = path.clone();
            let join = std::thread::spawn(move || server.serve_connections(3));
            wait_for_socket(&first_path);
            let client = ControlPlaneClient::connect(&path, token_bytes).expect("first handshake");
            drop(client);
            assert!(ControlPlaneClient::connect(&path, [4_u8; 32]).is_err());
            assert!(ControlPlaneClient::connect(&path, token_bytes).is_err());
            join.join().expect("server thread").expect("server result");
        }

        #[test]
        fn expired_launch_token_is_rejected() {
            let temp = tempfile::tempdir().expect("tempdir");
            let path = socket_path(&temp);
            let token_bytes = [6_u8; 32];
            let validator =
                SessionToken::from_plaintext_with_expiry(&token_bytes, 1).expect("token");
            let server = ControlPlaneServer::new(&path, validator).expect("bind");
            let thread_path = path.clone();
            let join = std::thread::spawn(move || server.serve_connections(1));
            wait_for_socket(&thread_path);
            assert!(ControlPlaneClient::connect(&path, token_bytes).is_err());
            join.join().expect("server thread").expect("server result");
        }

        #[test]
        fn uds_server_stop_unblocks_serve_cleanly() {
            let temp = tempfile::tempdir().expect("tempdir");
            let path = socket_path(&temp);
            let token_bytes = [11_u8; 32];
            let validator =
                SessionToken::from_plaintext_with_expiry(&token_bytes, u64::MAX).expect("token");
            let server =
                std::sync::Arc::new(ControlPlaneServer::bind(&path, validator).expect("bind"));
            assert_eq!(server.socket_path(), path.as_path());
            assert_eq!(server.endpoint(), path.as_path());
            let server_thread = std::sync::Arc::clone(&server);
            let join = std::thread::spawn(move || server_thread.serve());
            wait_for_socket(&path);
            let mut client = ControlPlaneClient::connect(&path, token_bytes).expect("connect");
            let reply = client
                .call("stop-1", "workflow.list", json!({}))
                .expect("list");
            assert_eq!(reply.status_code, 200);
            drop(client);
            server.stop();
            assert!(server.is_stopped());
            join.join().expect("server thread").expect("clean stop");
        }
    }

    #[cfg(windows)]
    mod windows_tests {
        use super::*;
        use serde_json::json;
        use sparkflow_core_protocol::SessionToken;
        use std::path::PathBuf;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::time::Duration;

        static PIPE_COUNTER: AtomicU64 = AtomicU64::new(1);

        fn unique_pipe_path(label: &str) -> PathBuf {
            let pid = std::process::id();
            let seq = PIPE_COUNTER.fetch_add(1, Ordering::Relaxed);
            PathBuf::from(format!(r"\\.\pipe\sparkflow-test-{label}-{pid}-{seq}"))
        }

        fn workflow_payload() -> serde_json::Value {
            json!({
                "id": "wf.win.test",
                "workflow_toml": "schema_version = 1\nid = 'wf.win.test'\nname = 'WinTest'\n\n[[nodes]]\nid = 'start'\nkind = 'start'\n\n[[nodes]]\nid = 'end'\nkind = 'end'\n\n[[edges]]\nfrom = 'start'\nto = 'end'\n",
                "layout_json": "{\"schema_version\":1,\"workflow_id\":\"wf.win.test\",\"nodes\":[{\"id\":\"start\",\"x\":0,\"y\":0},{\"id\":\"end\",\"x\":100,\"y\":0}]}"
            })
        }

        #[test]
        fn named_pipe_handshake_routes_rpcs_and_rotates_session() {
            let pipe_path = unique_pipe_path("rpc");
            let token_bytes = [9_u8; 32];
            let validator =
                SessionToken::from_plaintext_with_expiry(&token_bytes, u64::MAX).expect("token");
            let server = ControlPlaneServer::bind(&pipe_path, validator).expect("bind pipe");
            assert_eq!(server.path(), pipe_path.as_path());
            assert_eq!(server.socket_path(), pipe_path.as_path());
            assert_eq!(server.endpoint(), pipe_path.as_path());
            let join = std::thread::spawn(move || server.serve_connections(2));

            let mut client =
                ControlPlaneClient::connect(&pipe_path, token_bytes).expect("handshake");
            let first_session = client.session_id().to_vec();
            let list = client.call("1", "workflow.list", json!({})).expect("list");
            assert_eq!(list.status_code, 200);
            let saved = client
                .call("2", "workflow.save", workflow_payload())
                .expect("save");
            assert_eq!(saved.status_code, 200);
            let execute_events = client
                .execute_request(sparkflow_core_protocol::ExecuteRequest {
                    envelope: Some(sparkflow_core_protocol::ControlPlaneRpcEnvelope {
                        request_id: "stream-win-1".into(),
                        version: None,
                        session_id: Vec::new(),
                        session_token: Vec::new(),
                        method: "workflow.execute".into(),
                        payload: serde_json::to_vec(&json!({"id":"wf.win.test"})).expect("payload"),
                        limit: None,
                    }),
                    workflow_id: "wf.win.test".into(),
                    canonical_workflow_hash: Vec::new(),
                    dry_run: true,
                })
                .expect("execute stream");
            assert!(execute_events.len() >= 2);
            assert!(matches!(
                execute_events.last().and_then(|event| event.event.as_ref()),
                Some(sparkflow_core_protocol::execution_event::Event::Completed(completed))
                    if completed.success
            ));
            drop(client);

            let mut reconnected = ControlPlaneClient::connect(&pipe_path, first_session)
                .expect("session rotation reconnect");
            let got = reconnected
                .call("3", "workflow.get", json!({"id":"wf.win.test"}))
                .expect("get");
            assert_eq!(got.status_code, 200);
            drop(reconnected);

            join.join().expect("server thread").expect("server result");
        }

        #[test]
        fn named_pipe_supports_std_open_options_client_like_studio_bridge() {
            let pipe_path = unique_pipe_path("openopts");
            let token_bytes = [0x5a_u8; 32];
            let validator =
                SessionToken::from_plaintext_with_expiry(&token_bytes, u64::MAX).expect("token");
            let server = ControlPlaneServer::bind(&pipe_path, validator).expect("bind pipe");
            let join = std::thread::spawn(move || server.serve_connections(1));

            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&pipe_path)
                .expect("open named pipe with OpenOptions");
            let mut client =
                ControlPlaneClient::from_stream(file, token_bytes).expect("studio handshake");
            let list = client
                .call("bridge-1", "workflow.list", json!({}))
                .expect("list via OpenOptions");
            assert_eq!(list.status_code, 200);
            drop(client);

            join.join().expect("server thread").expect("server result");
        }

        #[test]
        fn named_pipe_rejects_invalid_token_replay_and_expired_token() {
            let pipe_path = unique_pipe_path("auth");
            let token_bytes = [3_u8; 32];
            let validator =
                SessionToken::from_plaintext_with_expiry(&token_bytes, u64::MAX).expect("token");
            let server = ControlPlaneServer::bind(&pipe_path, validator).expect("bind pipe");
            let join = std::thread::spawn(move || server.serve_connections(3));

            let client =
                ControlPlaneClient::connect(&pipe_path, token_bytes).expect("first handshake");
            drop(client);
            assert!(ControlPlaneClient::connect(&pipe_path, [4_u8; 32]).is_err());
            assert!(ControlPlaneClient::connect(&pipe_path, token_bytes).is_err());
            join.join().expect("server thread").expect("server result");

            let expired_pipe = unique_pipe_path("expired");
            let expired_token = [6_u8; 32];
            let expired_validator =
                SessionToken::from_plaintext_with_expiry(&expired_token, 1).expect("token");
            let expired_server =
                ControlPlaneServer::bind(&expired_pipe, expired_validator).expect("bind pipe");
            let expired_join = std::thread::spawn(move || expired_server.serve_connections(1));
            assert!(ControlPlaneClient::connect(&expired_pipe, expired_token).is_err());
            expired_join
                .join()
                .expect("expired server thread")
                .expect("expired server result");
        }

        #[test]
        fn named_pipe_prevents_squatting_and_rejects_unsafe_names() {
            let unsafe_token =
                SessionToken::from_plaintext_with_expiry(&[1_u8; 32], u64::MAX).expect("token");
            assert!(matches!(
                ControlPlaneServer::bind(r"\\remote\pipe\sparkflow-evil", unsafe_token),
                Err(ControlPlaneError::UnsafeSocketPath)
            ));

            let pipe_path = unique_pipe_path("squat");
            let first_token =
                SessionToken::from_plaintext_with_expiry(&[2_u8; 32], u64::MAX).expect("token");
            let second_token =
                SessionToken::from_plaintext_with_expiry(&[7_u8; 32], u64::MAX).expect("token");
            let first = ControlPlaneServer::bind(&pipe_path, first_token).expect("first bind");
            assert!(
                ControlPlaneServer::bind(&pipe_path, second_token).is_err(),
                "second bind on active pipe name must fail (FILE_FLAG_FIRST_PIPE_INSTANCE)"
            );
            drop(first);
        }

        #[test]
        fn named_pipe_server_stop_and_teardown_are_prompt() {
            let pipe_path = unique_pipe_path("stop");
            let token_bytes = [8_u8; 32];
            let validator =
                SessionToken::from_plaintext_with_expiry(&token_bytes, u64::MAX).expect("token");
            let server =
                Arc::new(ControlPlaneServer::bind(&pipe_path, validator).expect("bind pipe"));
            let server_thread = Arc::clone(&server);
            let join = std::thread::spawn(move || server_thread.serve());

            let mut client = ControlPlaneClient::connect(&pipe_path, token_bytes).expect("connect");
            let reply = client
                .call("stop-win-1", "workflow.list", json!({}))
                .expect("list");
            assert_eq!(reply.status_code, 200);
            drop(client);

            server.stop();
            assert!(server.is_stopped());
            join.join().expect("server thread").expect("clean stop");
            drop(server);

            // After full teardown, no lingering pipe instance should accept connections.
            std::thread::sleep(Duration::from_millis(20));
            assert!(ControlPlaneClient::connect(&pipe_path, token_bytes).is_err());
        }
    }
}
