//! MCP server exposing only explicitly published, capability-gated workflows.

use crate::{
    policy::is_sensitive_capability,
    protocol::{
        self, DEFAULT_MAX_FRAME_BYTES, DEFAULT_MAX_RESULT_BYTES, InitializeResult, JsonRpcError,
        JsonRpcResponse, METHOD_INITIALIZE, METHOD_INITIALIZED, METHOD_PING, METHOD_TOOLS_CALL,
        METHOD_TOOLS_LIST, Tool, ToolsCallParams, ToolsCallResult, ToolsListResult,
    },
};
use serde_json::{Value, json};
use sparkflow_core_audit::AuditLog;
use sparkflow_core_capability::{
    AuthorizationDecision, AuthorizationRequest, Capability, CapabilityBroker, EffectClass,
};
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Read, Write},
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ServerError {
    #[error("protocol error: {0}")]
    Protocol(#[from] protocol::ProtocolError),
    #[error("invalid workflow publication: {0}")]
    InvalidWorkflow(String),
    #[error("workflow is not published: {0}")]
    NotPublished(String),
    #[error("sensitive capability cannot be exposed to an external agent")]
    SensitiveExposure,
    #[error("Capability Broker rejected workflow call: {0}")]
    CapabilityDenied(String),
    #[error("audit logging failed: {0}")]
    Audit(String),
    #[error("server is not initialized")]
    NotInitialized,
    #[error("frame exceeds {0} bytes")]
    FrameTooLarge(usize),
    #[error("IO failed: {0}")]
    Io(#[source] std::io::Error),
}

pub trait WorkflowHandler: Send + Sync {
    fn execute(&self, arguments: Value) -> Result<ToolsCallResult, ServerError>;
}

impl<F> WorkflowHandler for F
where
    F: Fn(Value) -> Result<ToolsCallResult, ServerError> + Send + Sync,
{
    fn execute(&self, arguments: Value) -> Result<ToolsCallResult, ServerError> {
        self(arguments)
    }
}

pub struct PublishedWorkflow {
    pub name: String,
    pub description: Option<String>,
    pub input_schema: Value,
    pub capability: Capability,
    pub resource: String,
    pub effect: EffectClass,
    pub sensitive: bool,
    pub batch: bool,
    pub cross_boundary_write: bool,
    pub workflow_hash: String,
    pub dependency_lock_hash: String,
    pub signer: String,
    pub policy_version: String,
    pub grant_id: String,
    pub handler: Arc<dyn WorkflowHandler>,
}

impl std::fmt::Debug for PublishedWorkflow {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PublishedWorkflow")
            .field("name", &self.name)
            .field("resource", &self.resource)
            .field("effect", &self.effect)
            .field("sensitive", &self.sensitive)
            .field("grant_id_set", &!self.grant_id.is_empty())
            .finish_non_exhaustive()
    }
}

impl PublishedWorkflow {
    pub fn new(
        name: impl Into<String>,
        input_schema: Value,
        capability: Capability,
        handler: Arc<dyn WorkflowHandler>,
    ) -> Self {
        let name = name.into();
        Self {
            resource: name.clone(),
            name,
            description: None,
            input_schema,
            capability,
            effect: EffectClass::Pure,
            sensitive: false,
            batch: false,
            cross_boundary_write: false,
            workflow_hash: "workflow".to_owned(),
            dependency_lock_hash: "dependencies".to_owned(),
            signer: "sparkflow-core".to_owned(),
            policy_version: "mcp-v1".to_owned(),
            grant_id: String::new(),
            handler,
        }
    }

    pub fn tool(&self) -> Tool {
        Tool {
            name: self.name.clone(),
            description: self.description.clone(),
            input_schema: self.input_schema.clone(),
        }
    }

    pub fn is_sensitive(&self) -> bool {
        self.sensitive
            || is_sensitive_capability(&self.capability.name, &self.resource)
            || is_sensitive_capability(&self.name, &self.resource)
    }

    fn validate(&self) -> Result<(), ServerError> {
        if self.name.trim().is_empty()
            || !self.input_schema.is_object()
            || self.capability.name.trim().is_empty()
            || self.resource.trim().is_empty()
        {
            return Err(ServerError::InvalidWorkflow(
                "name, capability, resource, and object input schema are required".to_owned(),
            ));
        }
        if self.workflow_hash.trim().is_empty()
            || self.dependency_lock_hash.trim().is_empty()
            || self.signer.trim().is_empty()
            || self.policy_version.trim().is_empty()
        {
            return Err(ServerError::InvalidWorkflow(
                "workflow trust binding fields must be present".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct PublishedWorkflowRegistry {
    workflows: BTreeMap<String, PublishedWorkflow>,
    allow_sensitive_override: bool,
}

impl PublishedWorkflowRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_sensitive_override(allow: bool) -> Self {
        Self {
            workflows: BTreeMap::new(),
            allow_sensitive_override: allow,
        }
    }

    pub fn register(&mut self, workflow: PublishedWorkflow) -> Result<(), ServerError> {
        workflow.validate()?;
        if workflow.is_sensitive() && !self.allow_sensitive_override {
            return Err(ServerError::SensitiveExposure);
        }
        if self.workflows.contains_key(&workflow.name) {
            return Err(ServerError::InvalidWorkflow(
                "duplicate workflow name".to_owned(),
            ));
        }
        self.workflows.insert(workflow.name.clone(), workflow);
        Ok(())
    }

    pub fn unregister(&mut self, name: &str) -> Result<PublishedWorkflow, ServerError> {
        self.workflows
            .remove(name)
            .ok_or_else(|| ServerError::NotPublished(name.to_owned()))
    }

    pub fn get(&self, name: &str) -> Option<&PublishedWorkflow> {
        self.workflows.get(name)
    }
    pub fn len(&self) -> usize {
        self.workflows.len()
    }
    pub fn is_empty(&self) -> bool {
        self.workflows.is_empty()
    }
    pub fn tools(&self) -> Vec<Tool> {
        self.workflows
            .values()
            .map(PublishedWorkflow::tool)
            .collect()
    }
    pub fn iter(&self) -> impl Iterator<Item = &PublishedWorkflow> {
        self.workflows.values()
    }
}

pub struct McpServer {
    registry: PublishedWorkflowRegistry,
    broker: Arc<Mutex<CapabilityBroker>>,
    audit: Arc<AuditLog>,
    initialized: bool,
    max_frame_bytes: usize,
    max_result_bytes: usize,
}

impl std::fmt::Debug for McpServer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("McpServer")
            .field("published_workflows", &self.registry.len())
            .field("initialized", &self.initialized)
            .finish()
    }
}

impl McpServer {
    pub fn new(
        registry: PublishedWorkflowRegistry,
        broker: Arc<Mutex<CapabilityBroker>>,
        audit: Arc<AuditLog>,
    ) -> Result<Self, ServerError> {
        {
            let mut broker_guard = broker
                .lock()
                .map_err(|_| ServerError::CapabilityDenied("broker lock poisoned".to_owned()))?;
            for workflow in registry.iter() {
                broker_guard.register_capability(workflow.capability.clone());
            }
        }
        Ok(Self {
            registry,
            broker,
            audit,
            initialized: false,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            max_result_bytes: DEFAULT_MAX_RESULT_BYTES,
        })
    }

    pub fn with_limits(
        mut self,
        max_frame_bytes: usize,
        max_result_bytes: usize,
    ) -> Result<Self, ServerError> {
        if max_frame_bytes == 0 || max_result_bytes == 0 {
            return Err(ServerError::FrameTooLarge(1));
        }
        self.max_frame_bytes = max_frame_bytes;
        self.max_result_bytes = max_result_bytes;
        Ok(self)
    }

    pub fn registry(&self) -> &PublishedWorkflowRegistry {
        &self.registry
    }

    pub fn handle_message(&mut self, bytes: &[u8]) -> Result<Option<Vec<u8>>, ServerError> {
        let request = protocol::parse_frame(bytes, self.max_frame_bytes)?;
        let id = request.id.clone();
        let response = match request.method.as_str() {
            METHOD_INITIALIZE => self.initialize(request.typed_params()?),
            METHOD_INITIALIZED => {
                if !self.initialized {
                    return Err(ServerError::NotInitialized);
                }
                Ok(None)
            }
            METHOD_TOOLS_LIST => self.tools_list(request.typed_params()?),
            METHOD_TOOLS_CALL => self.tools_call(request.typed_params()?),
            METHOD_PING => Ok(Some(protocol::result_value(&json!({}))?)),
            method => Err(ServerError::Protocol(
                protocol::ProtocolError::UnsupportedMethod(method.to_owned()),
            )),
        };
        match response {
            Ok(None) => Ok(None),
            Ok(Some(result)) => {
                if id.is_none() {
                    return Ok(None);
                }
                let response = JsonRpcResponse::success(id, result);
                Ok(Some(protocol::serialize_response(
                    &response,
                    self.max_frame_bytes,
                    self.max_result_bytes,
                )?))
            }
            Err(error) => {
                if id.is_none() {
                    return Ok(None);
                }
                let response = JsonRpcResponse::error(id, map_server_error(&error));
                Ok(Some(protocol::serialize_response(
                    &response,
                    self.max_frame_bytes,
                    self.max_result_bytes,
                )?))
            }
        }
    }

    pub fn run_stdio<R: Read, W: Write>(
        &mut self,
        reader: R,
        mut writer: W,
    ) -> Result<(), ServerError> {
        let mut reader = BufReader::new(reader);
        loop {
            let Some(line) = read_bounded_frame(&mut reader, self.max_frame_bytes)? else {
                return Ok(());
            };
            if let Some(response) = self.handle_message(&line)? {
                writer.write_all(&response).map_err(ServerError::Io)?;
                writer.flush().map_err(ServerError::Io)?;
            }
        }
    }

    fn initialize(
        &mut self,
        params: crate::protocol::InitializeParams,
    ) -> Result<Option<Value>, ServerError> {
        if !matches!(
            params.protocol_version.as_str(),
            "2025-06-18" | "2024-11-05"
        ) {
            return Err(ServerError::Protocol(
                protocol::ProtocolError::InvalidVersion,
            ));
        }
        self.initialized = true;
        let result = InitializeResult {
            protocol_version: params.protocol_version,
            capabilities: json!({"tools":{}}),
            server_info: crate::protocol::Implementation {
                name: "sparkflow-mcp-server".to_owned(),
                version: env!("CARGO_PKG_VERSION").to_owned(),
            },
        };
        Ok(Some(protocol::result_value(&result)?))
    }

    fn tools_list(
        &self,
        _params: crate::protocol::ToolsListParams,
    ) -> Result<Option<Value>, ServerError> {
        if !self.initialized {
            return Err(ServerError::NotInitialized);
        }
        Ok(Some(protocol::result_value(&ToolsListResult {
            tools: self.registry.tools(),
            next_cursor: None,
        })?))
    }

    fn tools_call(&self, params: ToolsCallParams) -> Result<Option<Value>, ServerError> {
        if !self.initialized {
            return Err(ServerError::NotInitialized);
        }
        let Some(workflow) = self.registry.get(&params.name) else {
            self.audit_server_attempt(&params.name, &params.arguments, false, "not_published")?;
            return Err(ServerError::NotPublished(params.name));
        };
        if workflow.is_sensitive() && !self.registry.allow_sensitive_override {
            self.audit_server_attempt(
                &workflow.name,
                &params.arguments,
                false,
                "sensitive_exposure",
            )?;
            return Err(ServerError::SensitiveExposure);
        }
        let arguments = params
            .arguments
            .clone()
            .unwrap_or(Value::Object(Default::default()));
        if let Err(error) = validate_arguments(&workflow.input_schema, &arguments) {
            self.audit_server_attempt(
                &workflow.name,
                &Some(arguments.clone()),
                false,
                &error.to_string(),
            )?;
            return Err(error);
        }
        let request = AuthorizationRequest {
            capability: workflow.capability.clone(),
            resource: workflow.resource.clone(),
            effect: workflow.effect,
            sensitive: workflow.is_sensitive(),
            batch: workflow.batch,
            cross_boundary_write: workflow.cross_boundary_write,
            workflow_hash: workflow.workflow_hash.clone(),
            dependency_lock_hash: workflow.dependency_lock_hash.clone(),
            signer: workflow.signer.clone(),
            policy_version: workflow.policy_version.clone(),
        };
        let decision = self
            .broker
            .lock()
            .map_err(|_| ServerError::CapabilityDenied("broker lock poisoned".to_owned()))?
            .authorize(&workflow.grant_id, &request, unix_seconds());
        let decision_text = format!("{decision:?}");
        self.audit_server_attempt(
            &workflow.name,
            &Some(arguments.clone()),
            matches!(decision, AuthorizationDecision::Allowed),
            &decision_text,
        )?;
        if !matches!(decision, AuthorizationDecision::Allowed) {
            return Err(ServerError::CapabilityDenied(format!("{decision:?}")));
        }
        let result = workflow.handler.execute(arguments)?;
        let result_value = protocol::result_value(&result)?;
        if serde_json::to_vec(&result_value)
            .map_err(|error| ServerError::Protocol(protocol::ProtocolError::Json(error)))?
            .len()
            > self.max_result_bytes
        {
            return Err(ServerError::Protocol(
                protocol::ProtocolError::ResultTooLarge {
                    limit: self.max_result_bytes,
                },
            ));
        }
        Ok(Some(result_value))
    }

    fn audit_server_attempt(
        &self,
        name: &str,
        arguments: &Option<Value>,
        allowed: bool,
        decision: &str,
    ) -> Result<(), ServerError> {
        let argument_bytes = arguments
            .as_ref()
            .map(serde_json::to_vec)
            .transpose()
            .map_err(|error| ServerError::Protocol(protocol::ProtocolError::Json(error)))?
            .map_or(0, |value| value.len());
        self.audit
            .append_value(
                "mcp.server.call",
                json!({
                    "workflow": name,
                    "allowed": allowed,
                    "decision": decision,
                    "arguments_present": arguments.is_some(),
                    "argument_bytes": argument_bytes,
                    "workflow_hash": self.registry.get(name).map(|workflow| workflow.workflow_hash.clone()),
                    "policy_version": self.registry.get(name).map(|workflow| workflow.policy_version.clone()),
                    "grant_id_set": self.registry.get(name).is_some_and(|workflow| !workflow.grant_id.is_empty()),
                }),
            )
            .map_err(|error| ServerError::Audit(error.to_string()))?;
        Ok(())
    }
}

fn validate_arguments(schema: &Value, arguments: &Value) -> Result<(), ServerError> {
    let Some(object) = arguments.as_object() else {
        return Err(ServerError::InvalidWorkflow(
            "tool arguments must be a JSON object".to_owned(),
        ));
    };
    let Some(schema_object) = schema.as_object() else {
        return Err(ServerError::InvalidWorkflow(
            "input schema must be a JSON object".to_owned(),
        ));
    };
    if schema_object
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(|kind| kind != "object")
    {
        return Err(ServerError::InvalidWorkflow(
            "input schema root must have type object".to_owned(),
        ));
    }
    if let Some(required) = schema_object.get("required") {
        let Some(required) = required.as_array() else {
            return Err(ServerError::InvalidWorkflow(
                "schema required must be an array".to_owned(),
            ));
        };
        for field in required {
            let Some(field) = field.as_str() else {
                return Err(ServerError::InvalidWorkflow(
                    "schema required entries must be strings".to_owned(),
                ));
            };
            if !object.contains_key(field) {
                return Err(ServerError::InvalidWorkflow(format!(
                    "missing required argument {field}"
                )));
            }
        }
    }
    let Some(properties) = schema_object.get("properties").and_then(Value::as_object) else {
        return Ok(());
    };
    let additional = schema_object
        .get("additionalProperties")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    if !additional {
        for key in object.keys() {
            if !properties.contains_key(key) {
                return Err(ServerError::InvalidWorkflow(format!(
                    "unknown argument {key}"
                )));
            }
        }
    }
    for (name, property_schema) in properties {
        let Some(value) = object.get(name) else {
            continue;
        };
        if let Some(kind) = property_schema.get("type").and_then(Value::as_str) {
            let valid = match kind {
                "string" => value.is_string(),
                "number" => value.is_number(),
                "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
                "boolean" => value.is_boolean(),
                "object" => value.is_object(),
                "array" => value.is_array(),
                "null" => value.is_null(),
                _ => false,
            };
            if !valid {
                return Err(ServerError::InvalidWorkflow(format!(
                    "argument {name} has an invalid JSON type"
                )));
            }
        }
    }
    Ok(())
}

fn read_bounded_frame<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, ServerError> {
    let mut frame = Vec::new();
    loop {
        let available = reader.fill_buf().map_err(ServerError::Io)?;
        if available.is_empty() {
            return if frame.is_empty() {
                Ok(None)
            } else {
                Ok(Some(frame))
            };
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let take = newline.map_or(available.len(), |index| index + 1);
        if frame.len().saturating_add(take) > max_bytes {
            return Err(ServerError::FrameTooLarge(max_bytes));
        }
        frame.extend_from_slice(&available[..take]);
        reader.consume(take);
        if newline.is_some() {
            return Ok(Some(frame));
        }
    }
}

fn map_server_error(error: &ServerError) -> JsonRpcError {
    match error {
        ServerError::Protocol(protocol::ProtocolError::UnsupportedMethod(_)) => {
            JsonRpcError::new(-32601, error.to_string())
        }
        ServerError::Protocol(_) => JsonRpcError::new(-32602, error.to_string()),
        ServerError::NotPublished(_)
        | ServerError::SensitiveExposure
        | ServerError::CapabilityDenied(_) => JsonRpcError::new(-32001, error.to_string()),
        ServerError::NotInitialized => JsonRpcError::new(-32002, error.to_string()),
        _ => JsonRpcError::new(-32603, error.to_string()),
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
    use crate::protocol::{JsonRpcResponse, RequestId};
    use sparkflow_core_capability::{Capability, Policy, Signature};

    fn broker() -> CapabilityBroker {
        CapabilityBroker::new(
            Signature {
                signer: "sparkflow-core".into(),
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

    fn workflow(name: &str) -> PublishedWorkflow {
        PublishedWorkflow::new(
            name,
            json!({"type":"object"}),
            Capability {
                name: name.into(),
                parameters: json!({}),
            },
            Arc::new(|_| {
                Ok(ToolsCallResult {
                    content: vec![crate::protocol::ToolContent::Text { text: "ok".into() }],
                    is_error: false,
                })
            }),
        )
    }

    #[test]
    fn default_registry_exposes_nothing_and_unpublished_call_is_rejected() {
        let registry = PublishedWorkflowRegistry::new();
        assert!(registry.is_empty());
        let audit = Arc::new(AuditLog::open_in_memory().expect("audit"));
        let mut server = McpServer::new(registry, Arc::new(Mutex::new(broker())), audit.clone())
            .expect("server");
        let initialize = serde_json::to_vec(&crate::protocol::request(1, METHOD_INITIALIZE, Some(json!({"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}})))).expect("request");
        assert!(server.handle_message(&initialize).expect("init").is_some());
        let list = serde_json::to_vec(&crate::protocol::request(
            2,
            METHOD_TOOLS_LIST,
            Some(json!({})),
        ))
        .expect("request");
        let list_response = server
            .handle_message(&list)
            .expect("list")
            .expect("response");
        let response: JsonRpcResponse = serde_json::from_slice(&list_response).expect("response");
        let result: ToolsListResult =
            serde_json::from_value(response.result.expect("result")).expect("tools");
        assert!(result.tools.is_empty());
        audit.verify_chain().expect("audit");
        assert_eq!(response.id, Some(RequestId::Number(2)));
    }

    #[test]
    fn sensitive_workflow_is_rejected_at_registration_by_default() {
        let mut registry = PublishedWorkflowRegistry::new();
        let error = registry.register(workflow("clipboard.read"));
        assert!(matches!(error, Err(ServerError::SensitiveExposure)));
    }

    #[test]
    fn published_workflow_call_requires_confirmation_for_irreversible_effect() {
        let mut item = workflow("danger");
        item.effect = EffectClass::Irreversible;
        let mut registry = PublishedWorkflowRegistry::new();
        registry.register(item).expect("register");
        let audit = Arc::new(AuditLog::open_in_memory().expect("audit"));
        let mut server =
            McpServer::new(registry, Arc::new(Mutex::new(broker())), audit).expect("server");
        let init = crate::protocol::request(
            1,
            METHOD_INITIALIZE,
            Some(
                json!({"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}),
            ),
        );
        server
            .handle_message(&serde_json::to_vec(&init).expect("init"))
            .expect("init response");
        let call = crate::protocol::request(
            2,
            METHOD_TOOLS_CALL,
            Some(json!({"name":"danger","arguments":{}})),
        );
        let response = server
            .handle_message(&serde_json::to_vec(&call).expect("call"))
            .expect("call response")
            .expect("response");
        let response: JsonRpcResponse = serde_json::from_slice(&response).expect("response");
        assert!(response.error.is_some());
    }

    #[test]
    fn published_workflow_schema_rejects_missing_required_argument() {
        let mut item = workflow("typed");
        item.input_schema =
            json!({"type":"object","required":["value"],"properties":{"value":{"type":"string"}}});
        let mut registry = PublishedWorkflowRegistry::new();
        registry.register(item).expect("register");
        let audit = Arc::new(AuditLog::open_in_memory().expect("audit"));
        let mut server =
            McpServer::new(registry, Arc::new(Mutex::new(broker())), audit).expect("server");
        let init = crate::protocol::request(
            1,
            METHOD_INITIALIZE,
            Some(
                json!({"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}),
            ),
        );
        server
            .handle_message(&serde_json::to_vec(&init).expect("init"))
            .expect("init response");
        let call = crate::protocol::request(
            2,
            METHOD_TOOLS_CALL,
            Some(json!({"name":"typed","arguments":{}})),
        );
        let response = server
            .handle_message(&serde_json::to_vec(&call).expect("call"))
            .expect("call response")
            .expect("response");
        let response: JsonRpcResponse = serde_json::from_slice(&response).expect("response");
        assert!(response.error.is_some());
    }

    #[test]
    fn published_workflow_call_returns_structured_result_and_audits() {
        let mut registry = PublishedWorkflowRegistry::new();
        registry.register(workflow("echo")).expect("register");
        let audit = Arc::new(AuditLog::open_in_memory().expect("audit"));
        let mut server = McpServer::new(registry, Arc::new(Mutex::new(broker())), audit.clone())
            .expect("server");
        let init = crate::protocol::request(
            1,
            METHOD_INITIALIZE,
            Some(
                json!({"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}),
            ),
        );
        server
            .handle_message(&serde_json::to_vec(&init).expect("init"))
            .expect("init response");
        let call = crate::protocol::request(
            2,
            METHOD_TOOLS_CALL,
            Some(json!({"name":"echo","arguments":{"x":1}})),
        );
        let bytes = server
            .handle_message(&serde_json::to_vec(&call).expect("call"))
            .expect("call response")
            .expect("response");
        let response: JsonRpcResponse = serde_json::from_slice(&bytes).expect("response");
        let result: ToolsCallResult =
            serde_json::from_value(response.result.expect("result")).expect("tool result");
        assert!(
            matches!(result.content.first(), Some(crate::protocol::ToolContent::Text { text }) if text == "ok")
        );
        audit.verify_chain().expect("audit chain");
    }
}
