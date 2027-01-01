use serde_json::{Value, json};
use sparkflow_core_audit::AuditLog;
use sparkflow_core_capability::{
    AuthorizationRequest, Capability, CapabilityBroker, EffectClass, Policy, Signature,
};
use sparkflow_mcp_runtime::protocol::{
    self, JsonRpcResponse, METHOD_INITIALIZE, METHOD_TOOLS_CALL, RequestId,
};
use sparkflow_mcp_runtime::{
    ClientPolicy, HttpResponse, HttpTransport, McpClient, McpServer, McpTransport,
    PublishedWorkflow, PublishedWorkflowRegistry, StreamableHttpTransport, ToolContent,
    ToolsCallResult,
};
use std::{
    collections::VecDeque,
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |value| value.as_millis().try_into().unwrap_or(u64::MAX))
}

fn broker() -> CapabilityBroker {
    CapabilityBroker::new(
        Signature {
            signer: "sparkflow-mcp-client".into(),
            algorithm: "test".into(),
            value: "test".into(),
        },
        Policy {
            version: "mcp-v1".into(),
            allow_pure: true,
            allow_reversible: true,
            sensitive_capabilities: Vec::new(),
        },
    )
}

fn response(id: i64, result: Value) -> Vec<u8> {
    serde_json::to_vec(&JsonRpcResponse::success(
        Some(RequestId::Number(id)),
        result,
    ))
    .expect("response")
}

struct QueueTransport {
    frames: VecDeque<Vec<u8>>,
}

struct FakeHttp {
    seen_headers: Arc<Mutex<Vec<(String, String)>>>,
    ips: Vec<IpAddr>,
    redirects: bool,
}

impl HttpTransport for FakeHttp {
    fn post(
        &mut self,
        _endpoint: &str,
        headers: &[(String, String)],
        _body: &[u8],
        _max_response_bytes: usize,
    ) -> Result<HttpResponse, sparkflow_mcp_runtime::client::ClientError> {
        *self.seen_headers.lock().expect("headers lock") = headers.to_vec();
        Ok(HttpResponse {
            status: 200,
            headers: vec![("Mcp-Session-Id".into(), "session-1".into())],
            body: response(1, json!({})),
        })
    }

    fn resolved_ips(
        &mut self,
        _endpoint: &str,
    ) -> Result<Vec<IpAddr>, sparkflow_mcp_runtime::client::ClientError> {
        Ok(self.ips.clone())
    }

    fn redirects_enabled(&self) -> bool {
        self.redirects
    }
}
impl McpTransport for QueueTransport {
    fn send_frame(
        &mut self,
        _frame: &[u8],
        _limit: usize,
    ) -> Result<Vec<u8>, sparkflow_mcp_runtime::client::ClientError> {
        Ok(self.frames.pop_front().unwrap_or_default())
    }
    fn send_notification(
        &mut self,
        _frame: &[u8],
        _limit: usize,
    ) -> Result<(), sparkflow_mcp_runtime::client::ClientError> {
        Ok(())
    }
    fn receive_frame(
        &mut self,
        _limit: usize,
    ) -> Result<Vec<u8>, sparkflow_mcp_runtime::client::ClientError> {
        Ok(self.frames.pop_front().unwrap_or_default())
    }
}

fn init_and_list_frames() -> VecDeque<Vec<u8>> {
    VecDeque::from([
        response(
            1,
            json!({"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"s","version":"1"}}),
        ),
        response(
            2,
            json!({"tools":[{"name":"echo","inputSchema":{"type":"object"}}]}),
        ),
    ])
}

#[test]
fn streamable_http_uses_bounded_offline_transport_contract() {
    let seen_headers = Arc::new(Mutex::new(Vec::new()));
    let fake = FakeHttp {
        seen_headers: Arc::clone(&seen_headers),
        ips: vec!["93.184.216.34".parse().expect("public IP")],
        redirects: false,
    };
    let mut client = McpClient::with_broker(
        StreamableHttpTransport::new("https://example.test/mcp", fake),
        ClientPolicy {
            allowed_domains: vec!["example.test".into()],
            ..ClientPolicy::default()
        },
        broker(),
        Arc::new(AuditLog::open_in_memory().expect("audit")),
    )
    .expect("client");
    let frame =
        protocol::serialize_request(&protocol::request(1, "ping", None), 4096).expect("request");
    let response = client
        .transport_mut()
        .send_frame(&frame, 4096)
        .expect("response");
    assert!(!response.is_empty());
    assert_eq!(client.transport().session_id(), Some("session-1"));
    let headers = seen_headers.lock().expect("headers lock");
    assert!(
        headers
            .iter()
            .any(|(name, value)| name == "MCP-Protocol-Version" && value == "2025-06-18")
    );
}

#[test]
fn streamable_http_rejects_redirects_and_private_resolution() {
    let private = FakeHttp {
        seen_headers: Arc::new(Mutex::new(Vec::new())),
        ips: vec!["169.254.169.254".parse().expect("metadata IP")],
        redirects: false,
    };
    let private_result = McpClient::with_broker(
        StreamableHttpTransport::new("https://example.test/mcp", private),
        ClientPolicy {
            allowed_domains: vec!["example.test".into()],
            ..ClientPolicy::default()
        },
        broker(),
        Arc::new(AuditLog::open_in_memory().expect("audit")),
    );
    assert!(matches!(
        private_result,
        Err(sparkflow_mcp_runtime::client::ClientError::Policy(
            sparkflow_mcp_runtime::policy::PolicyError::PrivateAddress(_)
        ))
    ));
    let rebound = FakeHttp {
        seen_headers: Arc::new(Mutex::new(Vec::new())),
        ips: vec!["127.0.0.1".parse().expect("loopback IP")],
        redirects: false,
    };
    let rebound_result = McpClient::with_broker(
        StreamableHttpTransport::new("https://example.test/mcp", rebound),
        ClientPolicy {
            allow_loopback: true,
            allowed_domains: vec!["example.test".into()],
            ..ClientPolicy::default()
        },
        broker(),
        Arc::new(AuditLog::open_in_memory().expect("audit")),
    );
    assert!(matches!(
        rebound_result,
        Err(sparkflow_mcp_runtime::client::ClientError::Policy(
            sparkflow_mcp_runtime::policy::PolicyError::PrivateAddress(_)
        ))
    ));
    let redirects = FakeHttp {
        seen_headers: Arc::new(Mutex::new(Vec::new())),
        ips: vec!["93.184.216.34".parse().expect("public IP")],
        redirects: true,
    };
    let redirects_result = McpClient::with_broker(
        StreamableHttpTransport::new("https://example.test/mcp", redirects),
        ClientPolicy {
            allowed_domains: vec!["example.test".into()],
            ..ClientPolicy::default()
        },
        broker(),
        Arc::new(AuditLog::open_in_memory().expect("audit")),
    );
    assert!(matches!(
        redirects_result,
        Err(sparkflow_mcp_runtime::client::ClientError::RedirectsEnabled)
    ));
}

#[test]
fn client_rejects_expired_millisecond_session_ttl() {
    let capability = Capability {
        name: "echo".into(),
        parameters: json!({"tool":"echo"}),
    };
    let mut broker = broker();
    broker.register_capability(capability.clone());
    let policy = ClientPolicy {
        tool_allowlist: vec!["echo".into()],
        ..ClientPolicy::default()
    };
    let request = AuthorizationRequest {
        capability,
        resource: "echo".into(),
        effect: EffectClass::Reversible,
        sensitive: false,
        batch: false,
        cross_boundary_write: false,
        workflow_hash: policy.workflow_hash.clone(),
        dependency_lock_hash: policy.dependency_lock_hash.clone(),
        signer: policy.signer.clone(),
        policy_version: policy.policy_version.clone(),
    };
    let now = now_ms();
    broker
        .grant_session_ttl_bound(
            "expired",
            now - 1,
            now - 2,
            request.grant_binding().expect("binding"),
        )
        .expect("grant");
    let audit = Arc::new(AuditLog::open_in_memory().expect("audit"));
    let transport = QueueTransport {
        frames: init_and_list_frames(),
    };
    let mut client = McpClient::with_broker(transport, policy, broker, audit).expect("client");
    client.set_grant_id("expired");
    client
        .initialize(protocol::InitializeParams {
            protocol_version: "2025-06-18".into(),
            capabilities: json!({}),
            client_info: Default::default(),
        })
        .expect("init");
    assert!(matches!(
        client.call_tool("echo", None),
        Err(sparkflow_mcp_runtime::client::ClientError::CapabilityDenied(_))
    ));
}

#[test]
fn server_rejects_expired_millisecond_session_ttl_without_execution() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_for_handler = Arc::clone(&calls);
    let capability = Capability {
        name: "echo".into(),
        parameters: json!({}),
    };
    let mut workflow = PublishedWorkflow::new(
        "echo",
        json!({"type":"object"}),
        capability.clone(),
        Arc::new(move |_| {
            calls_for_handler.fetch_add(1, Ordering::SeqCst);
            Ok(ToolsCallResult {
                content: vec![ToolContent::Text {
                    text: "executed".into(),
                }],
                is_error: false,
            })
        }),
    );
    workflow.grant_id = "expired".into();
    let now = now_ms();
    let request = AuthorizationRequest {
        capability: capability.clone(),
        resource: workflow.resource.clone(),
        effect: workflow.effect,
        sensitive: workflow.sensitive,
        batch: workflow.batch,
        cross_boundary_write: workflow.cross_boundary_write,
        workflow_hash: workflow.workflow_hash.clone(),
        dependency_lock_hash: workflow.dependency_lock_hash.clone(),
        signer: workflow.signer.clone(),
        policy_version: workflow.policy_version.clone(),
    };
    let mut broker = broker();
    broker.register_capability(capability);
    broker
        .grant_session_ttl_bound(
            "expired",
            now - 1,
            now - 2,
            request.grant_binding().expect("binding"),
        )
        .expect("grant");
    let mut registry = PublishedWorkflowRegistry::new();
    registry.register(workflow).expect("publish");
    let audit = Arc::new(AuditLog::open_in_memory().expect("audit"));
    let mut server = McpServer::new(registry, Arc::new(Mutex::new(broker)), audit).expect("server");
    let init = protocol::request(
        1,
        METHOD_INITIALIZE,
        Some(
            json!({"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}),
        ),
    );
    server
        .handle_message(&serde_json::to_vec(&init).expect("init"))
        .expect("init response");
    let call = protocol::request(
        2,
        METHOD_TOOLS_CALL,
        Some(json!({"name":"echo","arguments":{}})),
    );
    let bytes = server
        .handle_message(&serde_json::to_vec(&call).expect("call"))
        .expect("call response")
        .expect("response");
    let response: JsonRpcResponse = serde_json::from_slice(&bytes).expect("response");
    assert!(response.error.is_some());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn server_rejects_unconfirmed_irreversible_workflow() {
    let capability = Capability {
        name: "danger".into(),
        parameters: json!({}),
    };
    let mut workflow = PublishedWorkflow::new(
        "danger",
        json!({"type":"object"}),
        capability.clone(),
        Arc::new(|_| {
            Ok(ToolsCallResult {
                content: vec![ToolContent::Text {
                    text: "executed".into(),
                }],
                is_error: false,
            })
        }),
    );
    workflow.effect = EffectClass::Irreversible;
    let mut registry = PublishedWorkflowRegistry::new();
    registry.register(workflow).expect("publish");
    let mut capability_broker = broker();
    capability_broker.register_capability(capability);
    let audit = Arc::new(AuditLog::open_in_memory().expect("audit"));
    let mut server =
        McpServer::new(registry, Arc::new(Mutex::new(capability_broker)), audit).expect("server");
    let init = protocol::request(
        1,
        METHOD_INITIALIZE,
        Some(
            json!({"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}),
        ),
    );
    server
        .handle_message(&serde_json::to_vec(&init).expect("init"))
        .expect("init response");
    let call = protocol::request(
        2,
        METHOD_TOOLS_CALL,
        Some(json!({"name":"danger","arguments":{}})),
    );
    let bytes = server
        .handle_message(&serde_json::to_vec(&call).expect("call"))
        .expect("call response")
        .expect("response");
    let response: JsonRpcResponse = serde_json::from_slice(&bytes).expect("response");
    assert!(response.error.is_some());
}

#[test]
fn client_skips_bounded_server_notifications_before_response() {
    let notification = serde_json::to_vec(&protocol::notification(
        "progress",
        Some(json!({"value":1})),
    ))
    .expect("notification");
    let mut frames = init_and_list_frames();
    frames.push_back(notification);
    frames.push_back(response(
        3,
        json!({"content":[{"type":"text","text":"ok"}]}),
    ));
    let capability = Capability {
        name: "echo".into(),
        parameters: json!({"tool":"echo"}),
    };
    let mut broker = broker();
    broker.register_capability(capability);
    let audit = Arc::new(AuditLog::open_in_memory().expect("audit"));
    let mut client = McpClient::with_broker(
        QueueTransport { frames },
        ClientPolicy {
            tool_allowlist: vec!["echo".into()],
            ..ClientPolicy::default()
        },
        broker,
        audit,
    )
    .expect("client");
    client
        .initialize(protocol::InitializeParams {
            protocol_version: "2025-06-18".into(),
            capabilities: json!({}),
            client_info: Default::default(),
        })
        .expect("init");
    let result = client.call_tool("echo", None).expect("call");
    assert!(matches!(result.content.first(), Some(ToolContent::Text { text }) if text == "ok"));
}

#[test]
fn client_rejects_notification_flood() {
    let notification =
        serde_json::to_vec(&protocol::notification("progress", None)).expect("notification");
    let mut frames = init_and_list_frames();
    frames.extend((0..65).map(|_| notification.clone()));
    let capability = Capability {
        name: "echo".into(),
        parameters: json!({"tool":"echo"}),
    };
    let mut broker = broker();
    broker.register_capability(capability);
    let audit = Arc::new(AuditLog::open_in_memory().expect("audit"));
    let mut client = McpClient::with_broker(
        QueueTransport { frames },
        ClientPolicy {
            tool_allowlist: vec!["echo".into()],
            ..ClientPolicy::default()
        },
        broker,
        audit,
    )
    .expect("client");
    client
        .initialize(protocol::InitializeParams {
            protocol_version: "2025-06-18".into(),
            capabilities: json!({}),
            client_info: Default::default(),
        })
        .expect("init");
    assert!(
        matches!(client.call_tool("echo", None), Err(sparkflow_mcp_runtime::client::ClientError::Transport(message)) if message.contains("notifications"))
    );
}

#[test]
fn server_stdio_returns_parse_error_and_continues() {
    let audit = Arc::new(AuditLog::open_in_memory().expect("audit"));
    let mut server = McpServer::new(
        PublishedWorkflowRegistry::new(),
        Arc::new(Mutex::new(broker())),
        audit,
    )
    .expect("server");
    let input = b"{bad\n{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"ping\",\"extra\":true}\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},\"clientInfo\":{\"name\":\"t\",\"version\":\"1\"}}}\n";
    let mut output = Vec::new();
    server
        .run_stdio(&input[..], &mut output)
        .expect("stdio loop");
    let text = String::from_utf8(output).expect("utf8");
    let lines = text.lines().map(str::as_bytes).collect::<Vec<_>>();
    assert!(lines.len() >= 3);
    let parse_error: JsonRpcResponse = serde_json::from_slice(lines[0]).expect("parse response");
    assert_eq!(parse_error.error.expect("error").code, -32700);
    let invalid_request: JsonRpcResponse =
        serde_json::from_slice(lines[1]).expect("invalid request response");
    assert_eq!(invalid_request.error.expect("error").code, -32600);
    let initialize_response: JsonRpcResponse =
        serde_json::from_slice(lines[2]).expect("initialize response");
    assert_eq!(initialize_response.id, Some(RequestId::Number(1)));
}

#[test]
fn server_stdio_rejects_oversized_frame_and_continues() {
    let audit = Arc::new(AuditLog::open_in_memory().expect("audit"));
    let mut server = McpServer::new(
        PublishedWorkflowRegistry::new(),
        Arc::new(Mutex::new(broker())),
        audit,
    )
    .expect("server")
    .with_limits(256, 256)
    .expect("limits");
    let mut input = vec![b'x'; 257];
    input.push(b'\n');
    input.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},\"clientInfo\":{\"name\":\"t\",\"version\":\"1\"}}}\n");
    let mut output = Vec::new();
    server
        .run_stdio(&input[..], &mut output)
        .expect("stdio loop");
    let text = String::from_utf8(output).expect("utf8");
    let lines = text.lines().map(str::as_bytes).collect::<Vec<_>>();
    let oversized: JsonRpcResponse = serde_json::from_slice(lines[0]).expect("oversized response");
    assert_eq!(oversized.error.expect("error").code, -32600);
    let initialize: JsonRpcResponse = serde_json::from_slice(lines[1]).expect("initialize");
    assert_eq!(initialize.id, Some(RequestId::Number(1)));
}
