use super::*;
use sparkflow_plugin_sdk::{CapabilityClaim, ExecutionRequest, PluginManifest, ResourceQuota};
use std::io::Write;
use std::sync::mpsc;

const TEST_TOKEN_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[cfg(unix)]
fn temp_endpoint(name: &str) -> (Option<tempfile::TempDir>, PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join(format!("{name}.sock"));
    (Some(dir), path)
}

#[cfg(windows)]
fn temp_endpoint(name: &str) -> (Option<tempfile::TempDir>, PathBuf) {
    let unique = unix_now_ms();
    let pid = std::process::id();
    (
        None,
        PathBuf::from(format!(
            r"\\.\pipe\sparkflow-wasm-deadline-{name}-{pid}-{unique}"
        )),
    )
}

fn sample_query() -> QueryRequest {
    QueryRequest {
        sequence: 0,
        text: "deadline-check".to_owned(),
        limit: 4,
    }
}

fn sample_invoke() -> ExecutionRequest {
    ExecutionRequest {
        request_id: "deadline-req".to_owned(),
        capability: "demo.run".to_owned(),
        parameters: vec![("value".to_owned(), "stalled".to_owned())],
        cancel_token: None,
    }
}

fn sample_manifest() -> PluginManifest {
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

fn assert_timed_out(error: HostError) {
    match error {
        HostError::Io(io_error) => assert_eq!(
            io_error.kind(),
            io::ErrorKind::TimedOut,
            "expected TimedOut I/O error, got {io_error:?}"
        ),
        other => panic!("expected HostError::Io(TimedOut), got {other:?}"),
    }
}

#[derive(Clone, Copy)]
enum StallBehavior {
    /// Complete handshake, read the first request frame, then stay silent until release.
    StallAfterRequest,
    /// Complete handshake on connection 1, then stall before replying to Hello on connection 2+.
    StallOnReconnectHandshake,
    /// Complete handshake on connection 1, then immediately close every connection without replying.
    ImmediateDropEveryRequest,
    /// Complete handshake, read request, then drip 1 byte every 35ms of a 100-byte frame.
    SlowDripReply,
}

struct MockStalledServer {
    path: PathBuf,
    stop: Arc<AtomicBool>,
    release_tx: Option<mpsc::Sender<()>>,
    join: Option<thread::JoinHandle<()>>,
}

impl MockStalledServer {
    fn start(path: PathBuf, behavior: StallBehavior) -> Self {
        let mut listener = bind_listener(&path).expect("bind mock listener");
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let release_rx = Arc::new(Mutex::new(release_rx));
        let cleanup_path = path.clone();

        let join = thread::spawn(move || {
            let mut connection_index: usize = 0;
            let mut held_streams = Vec::new();
            while !worker_stop.load(Ordering::Acquire) {
                let Ok(Some(mut stream)) = listener.accept(&worker_stop) else {
                    break;
                };
                if worker_stop.load(Ordering::Acquire) {
                    break;
                }
                connection_index += 1;
                let _ =
                    stream.set_timeouts(Some(Duration::from_secs(2)), Some(Duration::from_secs(2)));

                match behavior {
                    StallBehavior::StallAfterRequest => {
                        if accept_handshake(&mut stream).is_ok() {
                            let _ = read_frame(&mut stream, DEFAULT_MAX_FRAME_BYTES);
                            held_streams.push(stream);
                        }
                    }
                    StallBehavior::StallOnReconnectHandshake => {
                        if connection_index == 1 {
                            if accept_handshake(&mut stream).is_ok() {
                                held_streams.push(stream);
                            }
                        } else {
                            let _ = read_frame(&mut stream, DEFAULT_MAX_FRAME_BYTES);
                            held_streams.push(stream);
                        }
                    }
                    StallBehavior::ImmediateDropEveryRequest => {
                        if connection_index == 1 && accept_handshake(&mut stream).is_ok() {
                            let _ = read_frame(&mut stream, DEFAULT_MAX_FRAME_BYTES);
                        }
                        drop(stream);
                    }
                    StallBehavior::SlowDripReply => {
                        if accept_handshake(&mut stream).is_ok() {
                            let _ = read_frame(&mut stream, DEFAULT_MAX_FRAME_BYTES);
                            let length = 100_u32.to_be_bytes();
                            if stream.write_all(&length).is_ok() {
                                let _ = stream.flush();
                                for _ in 0..20 {
                                    if worker_stop.load(Ordering::Acquire) {
                                        break;
                                    }
                                    thread::sleep(Duration::from_millis(35));
                                    if stream.write_all(b"x").is_err() || stream.flush().is_err() {
                                        break;
                                    }
                                }
                            }
                            held_streams.push(stream);
                        }
                    }
                }
            }
            if let Ok(rx) = release_rx.lock() {
                let _ = rx.recv_timeout(Duration::from_millis(50));
            }
            drop(held_streams);
            cleanup_endpoint(&cleanup_path);
        });

        Self {
            path,
            stop,
            release_tx: Some(release_tx),
            join: Some(join),
        }
    }
}

impl Drop for MockStalledServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        wake_listener(&self.path);
        if let Some(tx) = self.release_tx.take() {
            let _ = tx.send(());
        }
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
        cleanup_endpoint(&self.path);
    }
}

fn accept_handshake(stream: &mut HostStream) -> Result<(), HostError> {
    let _hello: Handshake = read_json_frame(stream, DEFAULT_MAX_FRAME_BYTES)?;
    write_json_frame(
        stream,
        &HandshakeReply::Accepted {
            session_id: vec![0xAB; 32],
        },
        DEFAULT_MAX_FRAME_BYTES,
    )
}

#[test]
fn max_invoke_timeout_and_client_clamping_enforce_120ms_ceiling() {
    assert_eq!(MAX_INVOKE_TIMEOUT_MS, 120);
    assert_eq!(MAX_INVOKE_TIMEOUT_MS, u64::from(MAX_QUERY_DURATION_MS));
    assert_eq!(INVOKE_TIMEOUT, Duration::from_millis(120));

    assert_eq!(
        clamp_client_timeout(Duration::ZERO, MAX_INVOKE_TIMEOUT_MS),
        Duration::from_millis(1)
    );
    assert_eq!(
        clamp_client_timeout(Duration::from_micros(500), MAX_INVOKE_TIMEOUT_MS),
        Duration::from_millis(1)
    );
    assert_eq!(
        clamp_client_timeout(Duration::from_millis(45), MAX_INVOKE_TIMEOUT_MS),
        Duration::from_millis(45)
    );
    assert_eq!(
        clamp_client_timeout(Duration::from_secs(30), MAX_INVOKE_TIMEOUT_MS),
        Duration::from_millis(120)
    );
}

#[cfg(any(unix, windows))]
#[test]
fn stalled_server_bounds_invoke_and_query_to_120ms_deadline() {
    let (_guard, path) = temp_endpoint("stalled-invoke-query");
    let _server = MockStalledServer::start(path.clone(), StallBehavior::StallAfterRequest);

    // 1. Default invoke() must time out promptly at the 120ms deadline (never 2s).
    let mut invoke_client = WasmHostClient::connect(&path, TEST_TOKEN_HEX).expect("connect invoke");
    let start = Instant::now();
    let invoke_err = invoke_client
        .invoke("demo", sample_invoke())
        .expect_err("stalled invoke must time out");
    let invoke_elapsed = start.elapsed();
    assert_timed_out(invoke_err);
    assert!(
        invoke_elapsed < Duration::from_millis(350),
        "invoke exceeded 350ms bound: {invoke_elapsed:?}"
    );
    assert!(
        invoke_elapsed >= Duration::from_millis(80),
        "invoke returned too early ({invoke_elapsed:?}); expected ~120ms deadline wait"
    );

    // 2. Default query() must time out promptly at the 120ms deadline (never 2s).
    let mut query_client = WasmHostClient::connect(&path, TEST_TOKEN_HEX).expect("connect query");
    let start = Instant::now();
    let query_err = query_client
        .query("demo", sample_query())
        .expect_err("stalled query must time out");
    let query_elapsed = start.elapsed();
    assert_timed_out(query_err);
    assert!(
        query_elapsed < Duration::from_millis(350),
        "query exceeded 350ms bound: {query_elapsed:?}"
    );
    assert!(
        query_elapsed >= Duration::from_millis(80),
        "query returned too early ({query_elapsed:?}); expected ~120ms deadline wait"
    );

    // 3. invoke_with_authorization() is bounded to 120ms.
    let mut auth_client = WasmHostClient::connect(&path, TEST_TOKEN_HEX).expect("connect auth");
    let start = Instant::now();
    let auth_err = auth_client
        .invoke_with_authorization("demo", sample_invoke(), CapabilityAuthorization::default())
        .expect_err("stalled invoke_with_authorization must time out");
    let auth_elapsed = start.elapsed();
    assert_timed_out(auth_err);
    assert!(
        auth_elapsed < Duration::from_millis(350),
        "invoke_with_authorization exceeded 350ms bound: {auth_elapsed:?}"
    );

    // 4. Inflated caller-supplied timeouts (30s) are strictly clamped to 120ms.
    let mut clamped_invoke_client =
        WasmHostClient::connect(&path, TEST_TOKEN_HEX).expect("connect clamped invoke");
    let start = Instant::now();
    let err = clamped_invoke_client
        .invoke_with_timeout("demo", sample_invoke(), Duration::from_secs(30))
        .expect_err("clamped invoke_with_timeout must time out");
    assert_timed_out(err);
    assert!(
        start.elapsed() < Duration::from_millis(350),
        "clamped invoke_with_timeout exceeded 350ms bound"
    );

    let mut clamped_query_client =
        WasmHostClient::connect(&path, TEST_TOKEN_HEX).expect("connect clamped query");
    let start = Instant::now();
    let err = clamped_query_client
        .query_with_timeout("demo", sample_query(), Duration::from_secs(30))
        .expect_err("clamped query_with_timeout must time out");
    assert_timed_out(err);
    assert!(
        start.elapsed() < Duration::from_millis(350),
        "clamped query_with_timeout exceeded 350ms bound"
    );

    // 5. Shorter caller-supplied timeout (30ms) completes promptly below 120ms ceiling.
    let mut short_client = WasmHostClient::connect(&path, TEST_TOKEN_HEX).expect("connect short");
    let start = Instant::now();
    let err = short_client
        .invoke_with_timeout("demo", sample_invoke(), Duration::from_millis(30))
        .expect_err("short invoke_with_timeout must time out");
    let short_elapsed = start.elapsed();
    assert_timed_out(err);
    assert!(
        short_elapsed < Duration::from_millis(250),
        "short invoke_with_timeout exceeded 250ms bound: {short_elapsed:?}"
    );
}

#[cfg(any(unix, windows))]
#[test]
fn reconnect_handshake_and_retry_backoff_share_single_120ms_deadline() {
    // 1. Stalled handshake during reconnect shares the single 120ms deadline (never 2s).
    let (_guard1, path1) = temp_endpoint("stalled-reconnect");
    let _server1 =
        MockStalledServer::start(path1.clone(), StallBehavior::StallOnReconnectHandshake);
    let mut client = WasmHostClient::connect(&path1, TEST_TOKEN_HEX).expect("initial connect");
    client.stream = None;
    let start = Instant::now();
    let err = client
        .invoke("demo", sample_invoke())
        .expect_err("stalled reconnect handshake must time out");
    let elapsed = start.elapsed();
    assert_timed_out(err);
    assert!(
        elapsed < Duration::from_millis(350),
        "stalled reconnect handshake exceeded 350ms bound: {elapsed:?}"
    );

    // 2. Repeated disconnects with high retry_limit (16) cap backoff sleep to remaining budget.
    let (_guard2, path2) = temp_endpoint("retry-backoff-cap");
    let _server2 =
        MockStalledServer::start(path2.clone(), StallBehavior::ImmediateDropEveryRequest);
    let mut retry_client = WasmHostClient::connect(&path2, TEST_TOKEN_HEX)
        .expect("connect retry client")
        .with_retry_limit(16);
    let start = Instant::now();
    let err = retry_client
        .query("demo", sample_query())
        .expect_err("repeated disconnects must abort at deadline");
    let elapsed = start.elapsed();
    assert_timed_out(err);
    assert!(
        elapsed < Duration::from_millis(350),
        "retry backoff exceeded 350ms bound: {elapsed:?}"
    );
}

#[cfg(any(unix, windows))]
#[test]
fn slow_drip_reply_and_expired_register_deadline_fail_closed() {
    let (_guard, path) = temp_endpoint("slow-drip");
    let _server = MockStalledServer::start(path.clone(), StallBehavior::SlowDripReply);

    let mut client = WasmHostClient::connect(&path, TEST_TOKEN_HEX).expect("connect slow drip");
    let start = Instant::now();
    let err = client
        .invoke("demo", sample_invoke())
        .expect_err("slow-drip frame must time out at single deadline");
    let elapsed = start.elapsed();
    assert_timed_out(err);
    assert!(
        elapsed < Duration::from_millis(350),
        "slow-drip frame exceeded 350ms bound: {elapsed:?}"
    );

    // Already-expired deadline on register_with_deadline aborts immediately without blocking.
    let expired = Instant::now()
        .checked_sub(Duration::from_millis(1))
        .unwrap_or_else(Instant::now);
    let start = Instant::now();
    let err = client
        .register_with_deadline(
            "demo",
            vec![0, 97, 115, 109],
            sample_manifest(),
            PluginRegistrationMetadata::default(),
            expired,
        )
        .expect_err("expired register deadline must fail immediately");
    assert_timed_out(err);
    assert!(
        start.elapsed() < Duration::from_millis(50),
        "expired register deadline should abort immediately"
    );
}
