//! MCP client flow with outbound policy, capability authorization, rate limits, and audit.

use crate::{
    policy::{ClientPolicy, PolicyError, SlidingWindowRateLimiter},
    protocol::{
        self, DEFAULT_MAX_RESULT_BYTES, InitializeParams, InitializeResult, JsonRpcResponse,
        METHOD_INITIALIZE, METHOD_INITIALIZED, METHOD_PING, METHOD_TOOLS_CALL, METHOD_TOOLS_LIST,
        RequestId, Tool, ToolsCallParams, ToolsCallResult, ToolsListResult,
    },
    stdio::{StdioError, StdioMcpTransport},
};
use serde_json::{Value, json};
use sparkflow_core_audit::AuditLog;
use sparkflow_core_capability::{
    AuthorizationDecision, AuthorizationRequest, Capability, CapabilityBroker, EffectClass,
};
use std::{
    sync::{Arc, Mutex},
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("client policy rejected request: {0}")]
    Policy(#[from] PolicyError),
    #[error("protocol error: {0}")]
    Protocol(#[from] protocol::ProtocolError),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("transport error: {0}")]
    Transport(String),
    #[error("HTTP transport error: {0}")]
    Http(String),
    #[error("MCP server returned error {code}: {message}")]
    Remote { code: i64, message: String },
    #[error("Capability Broker denied MCP tool call: {0}")]
    CapabilityDenied(String),
    #[error("audit logging failed: {0}")]
    Audit(String),
    #[error("client is not initialized")]
    NotInitialized,
    #[error("MCP server did not return a response")]
    MissingResponse,
    #[error("unexpected response id")]
    UnexpectedResponseId,
}

impl From<StdioError> for ClientError {
    fn from(error: StdioError) -> Self {
        Self::Transport(error.to_string())
    }
}

pub trait McpTransport {
    fn send_frame(
        &mut self,
        frame: &[u8],
        max_response_bytes: usize,
    ) -> Result<Vec<u8>, ClientError>;
    fn endpoint(&self) -> Option<&str> {
        None
    }

    fn send_notification(
        &mut self,
        frame: &[u8],
        max_response_bytes: usize,
    ) -> Result<(), ClientError> {
        self.send_frame(frame, max_response_bytes).map(|_| ())
    }
}

impl McpTransport for StdioMcpTransport {
    fn send_frame(
        &mut self,
        frame: &[u8],
        _max_response_bytes: usize,
    ) -> Result<Vec<u8>, ClientError> {
        Ok(self.send_frame(frame)?)
    }

    fn send_notification(
        &mut self,
        frame: &[u8],
        _max_response_bytes: usize,
    ) -> Result<(), ClientError> {
        Ok(self.send_notification(frame)?)
    }
}

#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub trait HttpTransport {
    fn post(
        &mut self,
        endpoint: &str,
        headers: &[(String, String)],
        body: &[u8],
        max_response_bytes: usize,
    ) -> Result<HttpResponse, ClientError>;
}

pub struct StreamableHttpTransport<H> {
    endpoint: String,
    http: H,
    session_id: Option<String>,
    protocol_version: String,
}

impl<H> std::fmt::Debug for StreamableHttpTransport<H> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StreamableHttpTransport")
            .field("endpoint", &self.endpoint)
            .field(
                "session_id",
                &self.session_id.as_deref().map(|_| "[REDACTED]"),
            )
            .field("protocol_version", &self.protocol_version)
            .finish_non_exhaustive()
    }
}

impl<H: HttpTransport> StreamableHttpTransport<H> {
    pub fn new(endpoint: impl Into<String>, http: H) -> Self {
        Self {
            endpoint: endpoint.into(),
            http,
            session_id: None,
            protocol_version: "2025-06-18".to_owned(),
        }
    }

    pub fn session_id(&self) -> Option<&str> {
        self.session_id.as_deref()
    }
}

impl<H: HttpTransport> McpTransport for StreamableHttpTransport<H> {
    fn send_frame(
        &mut self,
        frame: &[u8],
        max_response_bytes: usize,
    ) -> Result<Vec<u8>, ClientError> {
        if frame.len() > max_response_bytes {
            return Err(ClientError::Protocol(
                protocol::ProtocolError::FrameTooLarge {
                    limit: max_response_bytes,
                },
            ));
        }
        let mut headers = vec![
            ("Content-Type".to_owned(), "application/json".to_owned()),
            (
                "Accept".to_owned(),
                "application/json, text/event-stream".to_owned(),
            ),
            (
                "MCP-Protocol-Version".to_owned(),
                self.protocol_version.clone(),
            ),
        ];
        if let Some(session_id) = &self.session_id {
            headers.push(("Mcp-Session-Id".to_owned(), session_id.clone()));
        }
        let response = self
            .http
            .post(&self.endpoint, &headers, frame, max_response_bytes)?;
        if response.body.len() > max_response_bytes {
            return Err(ClientError::Policy(PolicyError::ResponseTooLarge {
                limit: max_response_bytes,
            }));
        }
        if !(200..300).contains(&response.status) {
            return Err(ClientError::Http(format!(
                "HTTP status {}",
                response.status
            )));
        }
        let is_event_stream = response.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("content-type")
                && value.to_ascii_lowercase().contains("text/event-stream")
        });
        for (name, value) in &response.headers {
            if name.eq_ignore_ascii_case("mcp-session-id") {
                self.session_id = Some(value.clone());
            }
        }
        if is_event_stream {
            decode_sse_body(&response.body)
        } else {
            Ok(response.body)
        }
    }

    fn endpoint(&self) -> Option<&str> {
        Some(&self.endpoint)
    }
}

fn decode_sse_body(body: &[u8]) -> Result<Vec<u8>, ClientError> {
    let text = std::str::from_utf8(body)
        .map_err(|_| ClientError::Http("invalid SSE response".to_owned()))?;
    let mut data = Vec::new();
    for line in text.lines() {
        let Some(value) = line.strip_prefix("data:") else {
            continue;
        };
        let value = value.strip_prefix(' ').unwrap_or(value);
        if value == "[DONE]" {
            continue;
        }
        if !data.is_empty() {
            data.push(b'\n');
        }
        data.extend_from_slice(value.as_bytes());
    }
    if data.is_empty() {
        return Err(ClientError::Http(
            "SSE response has no data event".to_owned(),
        ));
    }
    Ok(data)
}

pub struct McpClient<T> {
    transport: T,
    policy: ClientPolicy,
    limiter: SlidingWindowRateLimiter,
    broker: Arc<Mutex<CapabilityBroker>>,
    audit: Arc<AuditLog>,
    grant_id: String,
    capability_name: Option<String>,
    initialized: bool,
    next_id: i64,
    tools: Vec<Tool>,
    max_frame_bytes: usize,
    max_result_bytes: usize,
}

impl<T: McpTransport> std::fmt::Debug for McpClient<T> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("McpClient")
            .field("initialized", &self.initialized)
            .field("grant_id_set", &!self.grant_id.is_empty())
            .field("tools", &self.tools.len())
            .finish_non_exhaustive()
    }
}

impl<T: McpTransport> McpClient<T> {
    pub fn new(
        transport: T,
        policy: ClientPolicy,
        broker: Arc<Mutex<CapabilityBroker>>,
        audit: Arc<AuditLog>,
    ) -> Result<Self, ClientError> {
        policy.validate()?;
        if let Some(endpoint) = transport.endpoint() {
            policy.validate_endpoint(endpoint)?;
        }
        Ok(Self {
            max_frame_bytes: policy.max_frame_bytes,
            max_result_bytes: policy.max_response_bytes.min(DEFAULT_MAX_RESULT_BYTES),
            transport,
            policy,
            limiter: SlidingWindowRateLimiter::default(),
            broker,
            audit,
            grant_id: String::new(),
            capability_name: None,
            initialized: false,
            next_id: 1,
            tools: Vec::new(),
        })
    }

    pub fn with_broker(
        transport: T,
        policy: ClientPolicy,
        broker: CapabilityBroker,
        audit: Arc<AuditLog>,
    ) -> Result<Self, ClientError> {
        Self::new(transport, policy, Arc::new(Mutex::new(broker)), audit)
    }

    pub fn set_grant_id(&mut self, grant_id: impl Into<String>) {
        self.grant_id = grant_id.into();
    }
    pub fn set_capability_name(&mut self, name: impl Into<String>) {
        self.capability_name = Some(name.into());
    }
    pub fn tools(&self) -> &[Tool] {
        &self.tools
    }
    pub fn transport(&self) -> &T {
        &self.transport
    }
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    pub fn initialize(
        &mut self,
        params: InitializeParams,
    ) -> Result<InitializeResult, ClientError> {
        let response =
            self.send_request(METHOD_INITIALIZE, Some(protocol::result_value(&params)?))?;
        let result: InitializeResult = self.decode_result(response)?;
        if !matches!(
            result.protocol_version.as_str(),
            "2025-06-18" | "2024-11-05"
        ) {
            return Err(ClientError::Protocol(
                protocol::ProtocolError::InvalidVersion,
            ));
        }
        self.send_notification(METHOD_INITIALIZED, None)?;
        self.initialized = true;
        self.tools = self.fetch_tools()?;
        Ok(result)
    }

    pub fn list_tools(&mut self) -> Result<Vec<Tool>, ClientError> {
        if !self.initialized {
            return Err(ClientError::NotInitialized);
        }
        self.fetch_tools()
    }

    fn fetch_tools(&mut self) -> Result<Vec<Tool>, ClientError> {
        let response = self.send_request(
            METHOD_TOOLS_LIST,
            Some(protocol::result_value(
                &protocol::ToolsListParams::default(),
            )?),
        )?;
        let result: ToolsListResult = self.decode_result(response)?;
        Ok(result
            .tools
            .into_iter()
            .filter(|tool| self.policy.allows_tool(&tool.name))
            .collect())
    }

    pub fn ping(&mut self) -> Result<(), ClientError> {
        let response = self.send_request(METHOD_PING, None)?;
        let _: Value = self.decode_result(response)?;
        Ok(())
    }

    pub fn call_tool(
        &mut self,
        name: &str,
        arguments: Option<Value>,
    ) -> Result<ToolsCallResult, ClientError> {
        if !self.initialized {
            return Err(ClientError::NotInitialized);
        }
        if !self.policy.allows_tool(name) {
            self.audit_attempt(name, &arguments, false, "tool_not_allowed")?;
            return Err(ClientError::Policy(PolicyError::ToolNotAllowed(
                name.to_owned(),
            )));
        }
        if let Some(endpoint) = self.transport.endpoint()
            && let Err(error) = self.policy.validate_endpoint(endpoint)
        {
            self.audit_attempt(name, &arguments, false, &error.to_string())?;
            return Err(error.into());
        }
        if let Err(error) = self
            .limiter
            .check_and_record(self.policy.max_calls_per_minute, Instant::now())
        {
            self.audit_attempt(name, &arguments, false, &error.to_string())?;
            return Err(error.into());
        }
        let request = self.authorization_request(name);
        let decision = self
            .broker
            .lock()
            .map_err(|_| ClientError::CapabilityDenied("broker lock poisoned".to_owned()))?
            .authorize(&self.grant_id, &request, unix_seconds());
        let decision_text = format!("{decision:?}");
        self.audit_attempt(
            name,
            &arguments,
            matches!(decision, AuthorizationDecision::Allowed),
            &decision_text,
        )?;
        if !matches!(decision, AuthorizationDecision::Allowed) {
            return Err(ClientError::CapabilityDenied(format!("{decision:?}")));
        }
        let params = ToolsCallParams {
            name: name.to_owned(),
            arguments,
        };
        let response =
            self.send_request(METHOD_TOOLS_CALL, Some(protocol::result_value(&params)?))?;
        self.decode_result(response)
    }

    fn audit_attempt(
        &self,
        name: &str,
        arguments: &Option<Value>,
        allowed: bool,
        decision: &str,
    ) -> Result<(), ClientError> {
        let argument_bytes = arguments
            .as_ref()
            .map(serde_json::to_vec)
            .transpose()
            .map_err(ClientError::Serialization)?
            .map_or(0, |value| value.len());
        self.audit
            .append_value(
                "mcp.client.call",
                json!({
                    "tool": name,
                    "allowed": allowed,
                    "decision": decision,
                    "resource": name,
                    "arguments_present": arguments.is_some(),
                    "argument_bytes": argument_bytes,
                    "endpoint": self.transport.endpoint().map_or_else(|| "stdio".to_owned(), ToOwned::to_owned),
                    "grant_id_set": !self.grant_id.is_empty(),
                    "workflow_hash": &self.policy.workflow_hash,
                    "policy_version": &self.policy.policy_version,
                }),
            )
            .map_err(|error| ClientError::Audit(error.to_string()))?;
        Ok(())
    }

    fn authorization_request(&self, name: &str) -> AuthorizationRequest {
        AuthorizationRequest {
            capability: Capability {
                name: self
                    .capability_name
                    .clone()
                    .unwrap_or_else(|| name.to_owned()),
                parameters: json!({"tool":name}),
            },
            resource: name.to_owned(),
            effect: EffectClass::Reversible,
            sensitive: false,
            batch: false,
            cross_boundary_write: false,
            workflow_hash: self.policy.workflow_hash.clone(),
            dependency_lock_hash: self.policy.dependency_lock_hash.clone(),
            signer: self.policy.signer.clone(),
            policy_version: self.policy.policy_version.clone(),
        }
    }

    fn send_request(
        &mut self,
        method: &str,
        params: Option<Value>,
    ) -> Result<JsonRpcResponse, ClientError> {
        let id = self.next_id;
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or(ClientError::Transport("request id exhausted".to_owned()))?;
        let request = protocol::request(id, method, params);
        let frame = protocol::serialize_request(&request, self.max_frame_bytes)?;
        let bytes = self.transport.send_frame(&frame, self.max_frame_bytes)?;
        self.policy.check_response_size(bytes.len())?;
        if bytes.len() > self.max_result_bytes {
            return Err(ClientError::Policy(PolicyError::ResponseTooLarge {
                limit: self.max_result_bytes,
            }));
        }
        if bytes.is_empty() {
            return Err(ClientError::MissingResponse);
        }
        let response: JsonRpcResponse = serde_json::from_slice(&bytes)?;
        response.validate()?;
        if response.id != Some(RequestId::Number(id)) {
            return Err(ClientError::UnexpectedResponseId);
        }
        Ok(response)
    }

    fn send_notification(
        &mut self,
        method: &str,
        params: Option<Value>,
    ) -> Result<(), ClientError> {
        let request = protocol::notification(method, params);
        let frame = protocol::serialize_request(&request, self.max_frame_bytes)?;
        self.transport
            .send_notification(&frame, self.max_frame_bytes)?;
        Ok(())
    }

    fn decode_result<R: serde::de::DeserializeOwned>(
        &self,
        response: JsonRpcResponse,
    ) -> Result<R, ClientError> {
        if let Some(error) = response.error {
            return Err(ClientError::Remote {
                code: error.code,
                message: error.message,
            });
        }
        let result = response.result.ok_or(ClientError::MissingResponse)?;
        Ok(serde_json::from_value(result)?)
    }
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{DEFAULT_MAX_FRAME_BYTES, JsonRpcRequest, METHOD_TOOLS_LIST};
    use crate::stdio::StdioConfig;
    use sparkflow_core_capability::{Capability, Policy, Signature};
    use std::collections::VecDeque;

    struct FakeTransport {
        responses: VecDeque<Vec<u8>>,
        requests: Vec<JsonRpcRequest>,
    }
    impl McpTransport for FakeTransport {
        fn send_frame(&mut self, frame: &[u8], _max: usize) -> Result<Vec<u8>, ClientError> {
            self.requests.push(
                protocol::parse_frame(frame, DEFAULT_MAX_FRAME_BYTES)
                    .map_err(ClientError::Protocol)?,
            );
            Ok(self.responses.pop_front().unwrap_or_default())
        }
    }

    fn response(id: i64, value: Value) -> Vec<u8> {
        serde_json::to_vec(&JsonRpcResponse::success(
            Some(RequestId::Number(id)),
            value,
        ))
        .expect("response")
    }

    #[test]
    fn initialize_filters_tools_and_allowlist_blocks_call() {
        let transport = FakeTransport {
            responses: VecDeque::from([
                response(
                    1,
                    json!({"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"s","version":"1"}}),
                ),
                Vec::new(),
                response(
                    2,
                    json!({"tools":[{"name":"allowed","inputSchema":{}},{"name":"blocked","inputSchema":{}}]}),
                ),
            ]),
            requests: Vec::new(),
        };
        let mut broker = CapabilityBroker::new(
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
        );
        broker.register_capability(Capability {
            name: "allowed".into(),
            parameters: json!({"tool":"allowed"}),
        });
        let policy = ClientPolicy {
            tool_allowlist: vec!["allowed".into()],
            ..ClientPolicy::default()
        };
        let audit = Arc::new(AuditLog::open_in_memory().expect("audit"));
        let mut client =
            McpClient::with_broker(transport, policy, broker, audit.clone()).expect("client");
        client
            .initialize(InitializeParams {
                protocol_version: "2025-06-18".into(),
                capabilities: json!({}),
                client_info: Default::default(),
            })
            .expect("init");
        assert_eq!(client.tools().len(), 1);
        assert!(matches!(
            client.call_tool("blocked", None),
            Err(ClientError::Policy(PolicyError::ToolNotAllowed(_)))
        ));
        audit.verify_chain().expect("chain");
        assert!(
            client
                .transport()
                .transport_requests_contains(METHOD_TOOLS_LIST)
        );
    }

    trait RequestInspection {
        fn transport_requests_contains(&self, method: &str) -> bool;
    }
    impl RequestInspection for FakeTransport {
        fn transport_requests_contains(&self, method: &str) -> bool {
            self.requests.iter().any(|request| request.method == method)
        }
    }

    struct FakeHttp {
        headers: Vec<(String, String)>,
    }

    impl HttpTransport for FakeHttp {
        fn post(
            &mut self,
            _endpoint: &str,
            headers: &[(String, String)],
            _body: &[u8],
            _max_response_bytes: usize,
        ) -> Result<HttpResponse, ClientError> {
            self.headers = headers.to_vec();
            Ok(HttpResponse {
                status: 200,
                headers: vec![("Mcp-Session-Id".into(), "session-1".into())],
                body: response(1, json!({})),
            })
        }
    }

    #[test]
    fn streamable_http_injects_protocol_and_session_headers() {
        let fake = FakeHttp {
            headers: Vec::new(),
        };
        let mut transport = StreamableHttpTransport::new("https://example.test/mcp", fake);
        let bytes = transport
            .send_frame(
                br#"{"jsonrpc":"2.0","id":1,"method":"ping"}
"#,
                4096,
            )
            .expect("http response");
        assert!(!bytes.is_empty());
        assert_eq!(transport.session_id(), Some("session-1"));
        let headers = &transport.http.headers;
        assert!(
            headers
                .iter()
                .any(|(name, value)| { name == "MCP-Protocol-Version" && value == "2025-06-18" })
        );
        assert!(
            headers
                .iter()
                .any(|(name, value)| name == "Content-Type" && value == "application/json")
        );
    }

    #[test]
    fn response_limit_is_enforced_without_network() {
        let transport = FakeTransport {
            responses: VecDeque::from([vec![b'x'; 32]]),
            requests: Vec::new(),
        };
        let broker = CapabilityBroker::new(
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
        );
        let policy = ClientPolicy {
            max_response_bytes: 8,
            ..ClientPolicy::default()
        };
        let audit = Arc::new(AuditLog::open_in_memory().expect("audit"));
        let mut client = McpClient::with_broker(transport, policy, broker, audit).expect("client");
        assert!(matches!(
            client.initialize(InitializeParams {
                protocol_version: "2025-06-18".into(),
                capabilities: json!({}),
                client_info: Default::default(),
            }),
            Err(ClientError::Policy(PolicyError::ResponseTooLarge { .. }))
        ));
    }

    #[test]
    fn streamable_http_decodes_bounded_sse_data_event() {
        let body =
            decode_sse_body(b"event: message\ndata: {\"jsonrpc\":\"2.0\"}\n\n").expect("SSE data");
        assert_eq!(body, br#"{"jsonrpc":"2.0"}"#);
    }

    #[cfg(unix)]
    #[test]
    fn local_stdio_client_server_flow_uses_real_child_process() {
        use std::{env, fs, time::Duration};
        use tempfile::tempdir;

        let directory = tempdir().expect("tempdir");
        let script = directory.path().join("mcp_server.py");
        fs::write(
            &script,
            r#"import json,sys
for line in sys.stdin:
    request=json.loads(line)
    method=request.get("method")
    if method == "notifications/initialized":
        continue
    if method == "initialize":
        result={"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"local","version":"1"}}
    elif method == "tools/list":
        result={"tools":[{"name":"echo","description":"echo","inputSchema":{"type":"object"}}]}
    elif method == "tools/call":
        result={"content":[{"type":"text","text":"pong"}]}
    elif method == "ping":
        result={}
    else:
        continue
    print(json.dumps({"jsonrpc":"2.0","id":request["id"],"result":result}),flush=True)
"#,
        )
        .expect("script");
        let mut config = StdioConfig::new("python3");
        config.args = vec![script.to_string_lossy().into_owned()];
        config.environment = vec![("PATH".to_owned(), env::var("PATH").unwrap_or_default())];
        config.timeout = Duration::from_secs(3);
        let transport = StdioMcpTransport::spawn(config).expect("spawn");
        let mut broker = CapabilityBroker::new(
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
        );
        broker.register_capability(Capability {
            name: "echo".into(),
            parameters: json!({"tool":"echo"}),
        });
        let audit = Arc::new(AuditLog::open_in_memory().expect("audit"));
        let policy = ClientPolicy {
            tool_allowlist: vec!["echo".into()],
            ..ClientPolicy::default()
        };
        let mut client =
            McpClient::with_broker(transport, policy, broker, audit.clone()).expect("client");
        client
            .initialize(InitializeParams {
                protocol_version: "2025-06-18".into(),
                capabilities: json!({}),
                client_info: Default::default(),
            })
            .expect("initialize");
        let result = client
            .call_tool("echo", Some(json!({"value":"hello"})))
            .expect("call");
        assert!(
            matches!(result.content.first(), Some(crate::protocol::ToolContent::Text { text }) if text == "pong")
        );
        audit.verify_chain().expect("audit chain");
    }
}
