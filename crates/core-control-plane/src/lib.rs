//! Versioned Protobuf control-plane server and client over authenticated local IPC.
//!
//! The crate intentionally exposes no TCP or HTTP transport. Unix builds use a
//! hardened Unix domain socket, while protocol tests can use any `Read + Write`
//! stream through the generic frame helpers.

mod service;
mod session;
mod transport;
#[cfg(unix)]
mod unix;

pub use service::{
    AiAuthoringService, ControlPlaneService, OfflineAiAuthoringService, ServiceError,
};
pub use transport::{
    ControlPlaneClient, ControlPlaneConfig, ControlPlaneError, ControlPlaneServer,
    GenericControlPlaneServer, MAX_CONNECTIONS, MAX_FRAME_BYTES, read_frame, write_frame,
};

pub const CRATE_NAME: &str = "sparkflow-core-control-plane";

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;
    use serde_json::json;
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

    #[cfg(unix)]
    mod unix_tests {
        use super::*;
        use sparkflow_core_protocol::SessionToken;
        use std::os::unix::fs::MetadataExt;
        use std::path::PathBuf;
        use std::sync::Arc;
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
            assert_eq!(execute_events.len(), 1);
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
        fn offline_ai_requires_ordered_stages_and_preserves_files() {
            let ai = OfflineAiAuthoringService;
            let base = workflow_payload();
            assert!(ai.typecheck(&base).is_err());
            let draft = ai.draft(&base).expect("draft");
            let typecheck = ai.typecheck(&draft).expect("typecheck");
            let permissions = ai.permission_diff(&typecheck).expect("permission review");
            let simulated = ai.simulate(&permissions).expect("simulation");
            assert_eq!(
                simulated.get("stage").and_then(serde_json::Value::as_str),
                Some("Simulated")
            );
            assert!(simulated.get("workflow_toml").is_some());
            let installed = ai.install(&simulated).expect("install");
            assert_eq!(
                installed.get("stage").and_then(serde_json::Value::as_str),
                Some("LocalInstall")
            );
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
        fn audit_kill_switch_and_theme_validation_are_fail_closed() {
            let service = Arc::new(ControlPlaneService::default());
            let mut envelope = sparkflow_core_protocol::ControlPlaneRpcEnvelope {
                request_id: "1".into(),
                version: Some(sparkflow_core_protocol::ProtocolVersion {
                    major: 1,
                    minor: 0,
                    revision: String::new(),
                }),
                session_id: vec![],
                session_token: vec![1; 32],
                method: "capability.kill_switch".into(),
                payload: serde_json::to_vec(&json!({"reason":"test"})).expect("json"),
                limit: None,
            };
            let reply = service.call(&envelope).expect("kill switch reply");
            assert_eq!(reply.status_code, 200);
            envelope.request_id = "2".into();
            envelope.method = "audit.verify_chain".into();
            envelope.payload = b"{}".to_vec();
            assert_eq!(service.call(&envelope).expect("verify").status_code, 200);
            envelope.request_id = "3".into();
            envelope.method = "theme.set_tokens".into();
            envelope.payload = br#"{"tokens":{"colors":{"surface":{"value":"red"}}}}"#.to_vec();
            assert_eq!(
                service.call(&envelope).expect("theme reply").status_code,
                400
            );
            assert!(service.audit().verify_chain().is_ok());
        }
    }
}
