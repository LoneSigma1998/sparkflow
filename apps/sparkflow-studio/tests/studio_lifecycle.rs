//! Real-process lifecycle and protocol integration tests for the cold-path host.
//!
//! The control-plane fixture deliberately uses the production protobuf messages and
//! four-byte big-endian framing. It never opens a TCP listener. Unix tests are
//! skipped on platforms without Unix domain sockets, while CLI validation tests run
//! everywhere.

use std::process::{Command, Output, Stdio};

#[cfg(unix)]
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::process::Child;
#[cfg(unix)]
use std::time::{Duration, Instant};

use sparkflow_studio::bridge::{BridgeError, decode_frame, encode_frame};

#[cfg(unix)]
use prost::Message;
#[cfg(unix)]
use sparkflow_core_control_plane::{ControlPlaneConfig, ControlPlaneServer, ControlPlaneService};
#[cfg(unix)]
use sparkflow_core_protocol::{
    CapabilitySet, ControlPlaneRpcEnvelope, Hello, HelloAck, PROTOCOL_MAJOR, ProtocolVersion,
    RpcReply, SessionToken,
};
#[cfg(unix)]
use std::sync::Arc;

#[cfg(unix)]
const TEST_TOKEN: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const TOKEN_ENV: &str = "SPARKFLOW_STUDIO_TEST_TOKEN";

fn studio_binary() -> &'static str {
    env!("CARGO_BIN_EXE_sparkflow-studio")
}

fn run_without_token(args: &[&str]) -> Output {
    Command::new(studio_binary())
        .args(args)
        .env_remove(TOKEN_ENV)
        .env_remove("SPARKFLOW_STUDIO_TOKEN")
        .stdin(Stdio::null())
        .output()
        .expect("spawn sparkflow-studio")
}

#[test]
fn missing_token_is_rejected_before_startup() {
    let output = run_without_token(&["--headless-smoke"]);
    assert!(!output.status.success(), "missing token must fail closed");
    assert!(!output.stdout.is_empty() || !output.stderr.is_empty());
}

#[test]
fn malformed_token_is_rejected_before_connecting() {
    let output = Command::new(studio_binary())
        .args(["--headless-smoke", "--token-env", TOKEN_ENV])
        .env(TOKEN_ENV, "not-a-hex-token")
        .stdin(Stdio::null())
        .output()
        .expect("spawn sparkflow-studio");
    assert!(!output.status.success(), "malformed token must fail closed");
}

#[test]
fn protobuf_frame_codec_uses_big_endian_length_and_enforces_bounds() {
    let frame = encode_frame(b"hello", 64).expect("encode frame");
    assert_eq!(&frame[..4], &[0, 0, 0, 5]);
    let mut cursor = std::io::Cursor::new(frame);
    assert_eq!(
        decode_frame(&mut cursor, 64).expect("decode frame"),
        b"hello"
    );

    let oversized = encode_frame(&[0_u8; 65], 64).expect_err("bound must reject");
    assert!(matches!(
        oversized,
        BridgeError::FrameTooLarge {
            length: 65,
            limit: 64
        }
    ));
}

#[cfg(unix)]
mod unix_lifecycle {
    use super::*;
    #[cfg(target_os = "linux")]
    use std::fs;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;
    use std::sync::mpsc::{self, Receiver, Sender};
    use std::thread;

    pub(super) struct Fixture {
        pub(super) socket_path: PathBuf,
        token_seen: Receiver<Vec<u8>>,
        methods: Receiver<Vec<String>>,
        pub(super) payloads: Receiver<Vec<u8>>,
        release_handshake: Option<Sender<()>>,
        join: Option<thread::JoinHandle<io::Result<()>>>,
        dir: tempfile::TempDir,
    }

    impl Fixture {
        pub(super) fn start() -> Self {
            let mut fixture = Self::start_internal();
            fixture
                .release_handshake
                .take()
                .expect("release channel")
                .send(())
                .expect("release handshake");
            fixture
        }

        pub(super) fn start_blocked() -> Self {
            Self::start_internal()
        }

        fn start_internal() -> Self {
            let dir = tempfile::tempdir().expect("tempdir");
            let socket_path = dir.path().join("control.sock");
            let listener = UnixListener::bind(&socket_path).expect("bind UDS");
            let (token_tx, token_seen) = mpsc::channel();
            let (method_tx, methods) = mpsc::channel();
            let (payload_tx, payloads) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let join =
                thread::spawn(move || serve(listener, token_tx, method_tx, payload_tx, release_rx));
            Self {
                socket_path,
                token_seen,
                methods,
                payloads,
                release_handshake: Some(release_tx),
                join: Some(join),
                dir,
            }
        }

        pub(super) fn finish(mut self) {
            if let Some(join) = self.join.take() {
                join.join()
                    .expect("control-plane fixture thread")
                    .expect("control-plane fixture");
            }
            assert!(self.dir.path().exists());
        }
    }

    fn read_frame(stream: &mut UnixStream) -> io::Result<Vec<u8>> {
        let mut prefix = [0_u8; 4];
        stream.read_exact(&mut prefix)?;
        let len = u32::from_be_bytes(prefix) as usize;
        if len == 0 || len > 4 * 1024 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid frame length",
            ));
        }
        let mut payload = vec![0_u8; len];
        stream.read_exact(&mut payload)?;
        Ok(payload)
    }

    fn write_frame(stream: &mut UnixStream, payload: &[u8]) -> io::Result<()> {
        let len = u32::try_from(payload.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too large"))?;
        stream.write_all(&len.to_be_bytes())?;
        stream.write_all(payload)?;
        stream.flush()
    }

    fn serve(
        listener: UnixListener,
        token_tx: Sender<Vec<u8>>,
        method_tx: Sender<Vec<String>>,
        payload_tx: Sender<Vec<u8>>,
        release_rx: Receiver<()>,
    ) -> io::Result<()> {
        let (mut stream, _) = listener.accept()?;
        let hello = Hello::decode(read_frame(&mut stream)?.as_slice())
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        token_tx
            .send(hello.one_time_session_token.clone())
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "token receiver dropped"))?;
        let requested_capabilities = hello
            .capabilities
            .as_ref()
            .map(|capabilities| capabilities.capabilities.as_slice())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing capabilities"))?;
        for capability in ["store.*", "sync.*", "updater.*"] {
            if !requested_capabilities.iter().any(|item| item == capability) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("missing requested capability {capability}"),
                ));
            }
        }
        if hello.one_time_session_token != hex::decode(TEST_TOKEN).expect("fixture token hex") {
            let rejection = HelloAck {
                negotiated_version: hello.version,
                negotiated_capabilities: hello.capabilities,
                session_id: Vec::new(),
                accepted: false,
                rejection_reason: "token mismatch".into(),
            };
            write_frame(&mut stream, &rejection.encode_to_vec())?;
            return Ok(());
        }
        let version = hello.version.unwrap_or(ProtocolVersion {
            major: PROTOCOL_MAJOR,
            minor: 0,
            revision: String::new(),
        });
        release_rx
            .recv()
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "handshake release dropped"))?;
        let ack = HelloAck {
            negotiated_version: Some(version),
            negotiated_capabilities: Some(CapabilitySet {
                capabilities: vec!["workflow.list".into(), "audit.verify_chain".into()],
                max_message_bytes: 4 * 1024 * 1024,
                max_stream_events: 32,
                supports_cancellation: false,
                supports_resume: false,
            }),
            session_id: vec![0x42; 32],
            accepted: true,
            rejection_reason: String::new(),
        };
        write_frame(&mut stream, &ack.encode_to_vec())?;

        let mut seen = Vec::new();
        loop {
            let bytes = match read_frame(&mut stream) {
                Ok(bytes) => bytes,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::UnexpectedEof | io::ErrorKind::BrokenPipe
                    ) =>
                {
                    break;
                }
                Err(error) => return Err(error),
            };
            let envelope = ControlPlaneRpcEnvelope::decode(bytes.as_slice())
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            seen.push(envelope.method.clone());
            payload_tx.send(envelope.payload.clone()).map_err(|_| {
                io::Error::new(io::ErrorKind::BrokenPipe, "payload receiver dropped")
            })?;
            let reply = RpcReply {
                request_id: envelope.request_id,
                status_code: 200,
                error_code: String::new(),
                error_message: String::new(),
                payload: match envelope.method.as_str() {
                    "workflow.list" => br#"[{"id":"fixture"}]"#.to_vec(),
                    "audit.verify_chain" => br#"{"valid":true}"#.to_vec(),
                    "studio.close" => br#"{"closed":true}"#.to_vec(),
                    _ => Vec::new(),
                },
            };
            write_frame(&mut stream, &reply.encode_to_vec())?;
            if envelope.method == "studio.close" {
                break;
            }
        }
        method_tx
            .send(seen)
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "method receiver dropped"))
    }

    fn spawn_smoke(fixture: &Fixture) -> Child {
        Command::new(studio_binary())
            .args([
                "--socket",
                fixture.socket_path.to_str().expect("socket path utf8"),
                "--token-env",
                TOKEN_ENV,
                "--headless-smoke",
                "--close-after-ms",
                "5000",
            ])
            .env(TOKEN_ENV, TEST_TOKEN)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sparkflow-studio")
    }

    pub(super) fn wait_for_exit(child: &mut Child) -> Output {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = child.try_wait().expect("poll child") {
                let mut stdout = Vec::new();
                let mut stderr = Vec::new();
                if let Some(mut pipe) = child.stdout.take() {
                    pipe.read_to_end(&mut stdout).expect("read stdout");
                }
                if let Some(mut pipe) = child.stderr.take() {
                    pipe.read_to_end(&mut stderr).expect("read stderr");
                }
                return Output {
                    status,
                    stdout,
                    stderr,
                };
            }
            assert!(Instant::now() < deadline, "studio process did not exit");
            thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn headless_smoke_round_trips_protocol_and_exits_cleanly() {
        let fixture = Fixture::start();
        let mut child = spawn_smoke(&fixture);
        let pid = child.id();
        let output = wait_for_exit(&mut child);
        assert!(
            output.status.success(),
            "stdout={:?} stderr={:?}",
            output.stdout,
            output.stderr
        );
        assert_eq!(
            fixture
                .token_seen
                .recv_timeout(Duration::from_secs(2))
                .expect("hello token"),
            hex::decode(TEST_TOKEN).expect("token hex")
        );
        let methods = fixture
            .methods
            .recv_timeout(Duration::from_secs(2))
            .expect("rpc methods");
        assert_eq!(
            methods,
            vec!["workflow.list", "audit.verify_chain", "studio.close"]
        );
        assert_pid_gone(pid);
        fixture.finish();
    }

    pub(super) fn assert_pid_gone(pid: u32) {
        let result = unsafe { libc::kill(pid as libc::pid_t, 0) };
        assert_eq!(result, -1, "studio child process still exists");
    }

    #[test]
    fn wrong_token_is_rejected_and_does_not_complete_handshake() {
        let fixture = Fixture::start();
        let mut child = Command::new(studio_binary())
            .args([
                "--socket",
                fixture.socket_path.to_str().expect("socket path utf8"),
                "--token-env",
                TOKEN_ENV,
                "--headless-smoke",
            ])
            .env(
                TOKEN_ENV,
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            )
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sparkflow-studio");
        let output = wait_for_exit(&mut child);
        assert!(!output.status.success(), "wrong token must fail closed");
        let _ = fixture.token_seen.recv_timeout(Duration::from_millis(200));
        fixture.finish();
    }

    #[test]
    fn argv_does_not_contain_session_token() {
        let mut fixture = Fixture::start_blocked();
        let mut child = spawn_smoke(&fixture);
        fixture
            .token_seen
            .recv_timeout(Duration::from_secs(2))
            .expect("handshake reached server");
        #[cfg(target_os = "linux")]
        {
            let cmdline = fs::read(format!("/proc/{}/cmdline", child.id())).expect("read cmdline");
            assert!(
                !cmdline.is_empty(),
                "child cmdline must be observable while handshake is blocked"
            );
            assert!(!String::from_utf8_lossy(&cmdline).contains(TEST_TOKEN));
        }
        fixture
            .release_handshake
            .take()
            .expect("release channel")
            .send(())
            .expect("release handshake");
        let _ = wait_for_exit(&mut child);
        let _ = fixture.methods.recv_timeout(Duration::from_secs(2));
        fixture.finish();
    }

    #[test]
    fn unsafe_asset_path_is_rejected_without_connecting() {
        let output = Command::new(studio_binary())
            .args([
                "--assets-dir",
                "../../etc/passwd",
                "--token-env",
                TOKEN_ENV,
                "--headless-smoke",
            ])
            .env(TOKEN_ENV, TEST_TOKEN)
            .stdin(Stdio::null())
            .output()
            .expect("spawn sparkflow-studio");
        assert!(
            !output.status.success(),
            "unsafe socket path must fail closed"
        );
    }
}

#[test]
fn frontend_bridge_rejects_methods_outside_control_plane_allowlist() {
    assert!(!sparkflow_studio::FrontendBridge::is_allowed_method(
        "filesystem.read"
    ));
    assert!(sparkflow_studio::FrontendBridge::is_allowed_method(
        "workflow.list"
    ));
}

#[test]
fn frontend_bridge_has_exact_control_plane_allowlist() {
    let allowed = [
        "workflow.list",
        "workflow.get",
        "workflow.save",
        "workflow.validate",
        "workflow.simulate",
        "workflow.execute",
        "workflow.cancel",
        "ai.draft",
        "ai.typecheck",
        "ai.permission_diff",
        "ai.simulate",
        "ai.install",
        "ai.rewrite_platform",
        "capability.list_grants",
        "capability.revoke",
        "capability.kill_switch",
        "audit.query",
        "audit.verify_chain",
        "audit.export_jsonl",
        "theme.get_tokens",
        "theme.set_tokens",
        "hotkey.list_leases",
        "hotkey.check_conflicts",
        "studio.close",
        "store.list_sources",
        "store.search",
        "store.preview_upgrade",
        "store.install",
        "store.rollback",
        "sync.status",
        "sync.list_conflicts",
        "sync.resolve_conflict",
        "sync.trigger_sync",
        "updater.check",
        "updater.stage_and_apply",
        "updater.rollback",
    ];
    for method in allowed {
        assert!(
            sparkflow_studio::FrontendBridge::is_allowed_method(method),
            "{method}"
        );
    }
    for method in [
        "workflow.list_extra",
        "workflow.list/evil",
        "filesystem.read",
        "studio.open",
    ] {
        assert!(
            !sparkflow_studio::FrontendBridge::is_allowed_method(method),
            "{method}"
        );
    }
}

#[cfg(unix)]
#[test]
fn frontend_bridge_normalizes_missing_and_null_params_to_json_objects() {
    let fixture = unix_lifecycle::Fixture::start();
    let mut child = Command::new(studio_binary())
        .args([
            "--socket",
            fixture.socket_path.to_str().expect("socket path utf8"),
            "--token-env",
            TOKEN_ENV,
        ])
        .env(TOKEN_ENV, TEST_TOKEN)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn studio stdio host");
    {
        let stdin = child.stdin.as_mut().expect("stdin pipe");
        writeln!(stdin, r#"{{"id":1,"method":"workflow.list"}}"#).expect("missing params");
        writeln!(
            stdin,
            r#"{{"id":2,"method":"workflow.list","params":null}}"#
        )
        .expect("null params");
        writeln!(stdin, r#"{{"id":3,"method":"studio.close","params":{{}}}}"#).expect("close");
    }
    drop(child.stdin.take());
    let output = unix_lifecycle::wait_for_exit(&mut child);
    assert!(output.status.success(), "stderr={:?}", output.stderr);
    let payloads: Vec<serde_json::Value> = (0..3)
        .map(|_| {
            serde_json::from_slice(
                &fixture
                    .payloads
                    .recv_timeout(std::time::Duration::from_secs(2))
                    .expect("payload"),
            )
            .expect("JSON object payload")
        })
        .collect();
    assert_eq!(
        payloads,
        vec![
            serde_json::json!({}),
            serde_json::json!({}),
            serde_json::json!({})
        ]
    );
    fixture.finish();
}

#[cfg(unix)]
#[test]
fn control_client_rotates_short_ttl_session_and_rejects_old_id() {
    let directory = tempfile::tempdir().expect("tempdir");
    let socket_path = directory.path().join("private").join("control.sock");
    let launch_token = [0x2a_u8; 32];
    let validator =
        SessionToken::from_plaintext_with_expiry(&launch_token, u64::MAX).expect("launch token");
    let config = ControlPlaneConfig {
        session_ttl: Duration::from_millis(900),
        ..ControlPlaneConfig::default()
    };
    let server = ControlPlaneServer::bind_with_config(
        &socket_path,
        validator,
        Arc::new(ControlPlaneService::default()),
        config,
    )
    .expect("bind control plane");
    let join = std::thread::spawn(move || server.serve_connections(3));
    let mut client = sparkflow_studio::StudioControlClient::connect(&socket_path, &launch_token)
        .expect("initial handshake");
    let old_session = client.session_id().to_vec();
    std::thread::sleep(Duration::from_millis(450));
    client.rotate_session().expect("explicit session rotation");
    assert_ne!(client.session_id(), old_session.as_slice());
    std::thread::sleep(Duration::from_millis(550));
    let reply = client
        .call("workflow.list", br"{}")
        .expect("rotated session");
    assert_eq!(reply.status_code, 200);
    assert_ne!(client.session_id(), old_session.as_slice());
    assert!(sparkflow_studio::StudioControlClient::connect(&socket_path, &old_session).is_err());
    drop(client);
    let _ = join.join().expect("control-plane thread");
}

#[cfg(unix)]
#[test]
fn real_control_plane_rejects_non_object_json_payloads() {
    let envelope = ControlPlaneRpcEnvelope {
        request_id: "negative-payload".into(),
        version: Some(ProtocolVersion {
            major: PROTOCOL_MAJOR,
            minor: 0,
            revision: String::new(),
        }),
        session_id: vec![0x11; 32],
        session_token: vec![0x22; 32],
        method: "workflow.list".into(),
        payload: b"null".to_vec(),
        limit: None,
    };
    let reply = sparkflow_core_control_plane::ControlPlaneService::default()
        .call(&envelope)
        .expect("service reply");
    assert!(
        reply.status_code >= 400,
        "non-object payload must fail closed"
    );
}

#[cfg(unix)]
#[test]
fn real_studio_binary_headless_smoke_succeeds_against_real_control_plane() {
    let directory = tempfile::tempdir().expect("tempdir");
    let socket_path = directory.path().join("private").join("control.sock");
    let assets_dir = directory.path().join("dist");
    std::fs::create_dir_all(&assets_dir).expect("assets dir");
    std::fs::write(
        assets_dir.join("index.html"),
        "<!doctype html><title>Sparkflow Studio</title>",
    )
    .expect("index.html");
    let launch_token = hex::decode(TEST_TOKEN).expect("test token hex");
    let validator =
        SessionToken::from_plaintext_with_expiry(&launch_token, u64::MAX).expect("launch token");
    let server = ControlPlaneServer::with_service(
        &socket_path,
        validator,
        Arc::new(ControlPlaneService::default()),
    )
    .expect("bind real control plane");
    let server_thread = std::thread::spawn(move || server.serve_connections(1));

    let mut child = Command::new(studio_binary())
        .args([
            "--socket",
            socket_path.to_str().expect("socket utf8"),
            "--token-env",
            TOKEN_ENV,
            "--assets-dir",
            assets_dir.to_str().expect("assets utf8"),
            "--headless-smoke",
        ])
        .env(TOKEN_ENV, TEST_TOKEN)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn studio binary");
    let pid = child.id();
    let output = unix_lifecycle::wait_for_exit(&mut child);
    assert!(
        output.status.success(),
        "real control plane smoke failed: stdout={:?} stderr={:?}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    unix_lifecycle::assert_pid_gone(pid);
    server_thread.join().expect("server thread").expect("serve");
}
