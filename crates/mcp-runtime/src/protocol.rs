//! Strict MCP JSON-RPC 2.0 protocol types and bounded framing helpers.

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use thiserror::Error;

pub const DEFAULT_MAX_FRAME_BYTES: usize = 256 * 1024;
pub const DEFAULT_MAX_RESULT_BYTES: usize = 256 * 1024;

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("frame exceeds {limit} bytes")]
    FrameTooLarge { limit: usize },
    #[error("invalid UTF-8 frame")]
    InvalidUtf8,
    #[error("invalid JSON-RPC JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("JSON-RPC version must be 2.0")]
    InvalidVersion,
    #[error("JSON-RPC method is empty")]
    EmptyMethod,
    #[error("JSON-RPC response must contain exactly one of result or error")]
    InvalidResponseShape,
    #[error("result exceeds {limit} bytes")]
    ResultTooLarge { limit: usize },
    #[error("unsupported JSON-RPC method: {0}")]
    UnsupportedMethod(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RequestId {
    Number(i64),
    String(String),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<RequestId>,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

impl JsonRpcRequest {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.jsonrpc != "2.0" {
            return Err(ProtocolError::InvalidVersion);
        }
        if self.method.trim().is_empty() {
            return Err(ProtocolError::EmptyMethod);
        }
        Ok(())
    }

    pub fn typed_params<T: DeserializeOwned>(&self) -> Result<T, ProtocolError> {
        let value = self
            .params
            .clone()
            .unwrap_or_else(|| Value::Object(Default::default()));
        Ok(serde_json::from_value(value)?)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JsonRpcError {
    pub code: i64,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl JsonRpcError {
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    pub fn with_data(mut self, data: Value) -> Self {
        self.data = Some(data);
        self
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Option<RequestId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    pub fn success(id: Option<RequestId>, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_owned(),
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn error(id: Option<RequestId>, error: JsonRpcError) -> Self {
        Self {
            jsonrpc: "2.0".to_owned(),
            id,
            result: None,
            error: Some(error),
        }
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.jsonrpc != "2.0" {
            return Err(ProtocolError::InvalidVersion);
        }
        if self.result.is_some() == self.error.is_some() {
            return Err(ProtocolError::InvalidResponseShape);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Implementation {
    pub name: String,
    pub version: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InitializeParams {
    #[serde(rename = "protocolVersion")]
    pub protocol_version: String,
    #[serde(default)]
    pub capabilities: Value,
    #[serde(rename = "clientInfo")]
    pub client_info: Implementation,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InitializeResult {
    #[serde(rename = "protocolVersion")]
    pub protocol_version: String,
    #[serde(default)]
    pub capabilities: Value,
    #[serde(rename = "serverInfo")]
    pub server_info: Implementation,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolsListParams {
    #[serde(default)]
    pub cursor: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tool {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolsListResult {
    pub tools: Vec<Tool>,
    #[serde(
        rename = "nextCursor",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolsCallParams {
    pub name: String,
    #[serde(default)]
    pub arguments: Option<Value>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum ToolContent {
    Text {
        text: String,
    },
    Image {
        data: String,
        #[serde(rename = "mimeType")]
        mime_type: String,
    },
    Resource {
        resource: Value,
    },
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolsCallResult {
    pub content: Vec<ToolContent>,
    #[serde(rename = "isError", default, skip_serializing_if = "is_false")]
    pub is_error: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

pub const METHOD_INITIALIZE: &str = "initialize";
pub const METHOD_INITIALIZED: &str = "notifications/initialized";
pub const METHOD_TOOLS_LIST: &str = "tools/list";
pub const METHOD_TOOLS_CALL: &str = "tools/call";
pub const METHOD_PING: &str = "ping";
pub const PROTOCOL_VERSION: &str = "2025-06-18";

pub fn parse_frame(bytes: &[u8], max_bytes: usize) -> Result<JsonRpcRequest, ProtocolError> {
    if bytes.len() > max_bytes {
        return Err(ProtocolError::FrameTooLarge { limit: max_bytes });
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ProtocolError::InvalidUtf8)?;
    let request: JsonRpcRequest = serde_json::from_str(text.trim_end_matches(['\r', '\n']))?;
    request.validate()?;
    Ok(request)
}

pub fn serialize_response(
    response: &JsonRpcResponse,
    max_frame_bytes: usize,
    max_result_bytes: usize,
) -> Result<Vec<u8>, ProtocolError> {
    response.validate()?;
    if let Some(result) = &response.result {
        let result_bytes = serde_json::to_vec(result)?;
        if result_bytes.len() > max_result_bytes {
            return Err(ProtocolError::ResultTooLarge {
                limit: max_result_bytes,
            });
        }
    }
    let mut bytes = serde_json::to_vec(response)?;
    if bytes.len() > max_frame_bytes {
        return Err(ProtocolError::FrameTooLarge {
            limit: max_frame_bytes,
        });
    }
    bytes.push(b'\n');
    Ok(bytes)
}

pub fn request(id: i64, method: impl Into<String>, params: Option<Value>) -> JsonRpcRequest {
    JsonRpcRequest {
        jsonrpc: "2.0".to_owned(),
        id: Some(RequestId::Number(id)),
        method: method.into(),
        params,
    }
}

pub fn notification(method: impl Into<String>, params: Option<Value>) -> JsonRpcRequest {
    JsonRpcRequest {
        jsonrpc: "2.0".to_owned(),
        id: None,
        method: method.into(),
        params,
    }
}

pub fn serialize_request(
    request: &JsonRpcRequest,
    max_frame_bytes: usize,
) -> Result<Vec<u8>, ProtocolError> {
    request.validate()?;
    let mut bytes = serde_json::to_vec(request)?;
    if bytes.len() > max_frame_bytes {
        return Err(ProtocolError::FrameTooLarge {
            limit: max_frame_bytes,
        });
    }
    bytes.push(b'\n');
    Ok(bytes)
}

pub fn result_value<T: Serialize>(value: &T) -> Result<Value, ProtocolError> {
    Ok(serde_json::to_value(value)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn unknown_fields_fail_closed() {
        let error = parse_frame(
            br#"{"jsonrpc":"2.0","id":1,"method":"ping","extra":true}"#,
            1024,
        );
        assert!(matches!(error, Err(ProtocolError::Json(_))));
    }

    #[test]
    fn result_and_frame_limits_are_enforced() {
        let response = JsonRpcResponse::success(Some(RequestId::Number(1)), json!({"x":"1234"}));
        assert!(matches!(
            serialize_response(&response, 1000, 3),
            Err(ProtocolError::ResultTooLarge { .. })
        ));
    }

    #[test]
    fn typed_params_reject_unknown_fields() {
        let request = request(1, METHOD_TOOLS_CALL, Some(json!({"name":"x","unknown":1})));
        assert!(request.typed_params::<ToolsCallParams>().is_err());
    }
}
