//! Prost bindings for `protocols/control-plane/current/control-plane.proto`.

use prost::Message;
use serde::{Deserialize, Serialize};

#[derive(Clone, PartialEq, Eq, Message, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolVersion {
    #[prost(uint32, tag = "1")]
    pub major: u32,
    #[prost(uint32, tag = "2")]
    pub minor: u32,
    #[prost(string, tag = "3")]
    pub revision: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionRange {
    pub min: Option<ProtocolVersion>,
    pub max: Option<ProtocolVersion>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityAdvertisement {
    pub capabilities: Vec<String>,
    pub max_in_flight: u32,
    pub max_payload_bytes: u64,
}

#[derive(Clone, PartialEq, Message, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilitySet {
    #[prost(string, repeated, tag = "1")]
    pub capabilities: Vec<String>,
    #[prost(uint32, tag = "2")]
    pub max_message_bytes: u32,
    #[prost(uint32, tag = "3")]
    pub max_stream_events: u32,
    #[prost(bool, tag = "4")]
    pub supports_cancellation: bool,
    #[prost(bool, tag = "5")]
    pub supports_resume: bool,
}

#[derive(Clone, PartialEq, Message, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    #[prost(message, optional, tag = "1")]
    pub version: Option<ProtocolVersion>,
    #[prost(string, tag = "2")]
    pub peer_id: String,
    #[prost(message, optional, tag = "3")]
    pub capabilities: Option<CapabilitySet>,
    #[prost(bytes = "vec", tag = "4")]
    pub one_time_session_token: Vec<u8>,
}

#[derive(Clone, PartialEq, Message, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelloAck {
    #[prost(message, optional, tag = "1")]
    pub negotiated_version: Option<ProtocolVersion>,
    #[prost(message, optional, tag = "2")]
    pub negotiated_capabilities: Option<CapabilitySet>,
    #[prost(bytes = "vec", tag = "3")]
    pub session_id: Vec<u8>,
    #[prost(bool, tag = "4")]
    pub accepted: bool,
    #[prost(string, tag = "5")]
    pub rejection_reason: String,
}

/// Wire representation of one-time token metadata. Secret validation is implemented by
/// [`crate::SessionToken`], which never serializes its secret digest.
#[derive(Clone, PartialEq, Message, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionToken {
    #[prost(bytes = "vec", tag = "1")]
    pub token: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub issued_at_unix_ms: u64,
    #[prost(uint64, tag = "3")]
    pub expires_at_unix_ms: u64,
    #[prost(bool, tag = "4")]
    pub one_time: bool,
}

#[derive(Clone, PartialEq, Message, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceLimit {
    #[prost(uint64, tag = "1")]
    pub max_bytes: u64,
    #[prost(uint32, tag = "2")]
    pub max_items: u32,
    #[prost(uint32, tag = "3")]
    pub timeout_ms: u32,
}

/// Exact prost binding for the proto envelope. Higher-level validation lives in
/// [`crate::RpcEnvelope`] so transports can use typed process roles and JSON data.
#[derive(Clone, PartialEq, Message, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlPlaneRpcEnvelope {
    #[prost(string, tag = "1")]
    pub request_id: String,
    #[prost(message, optional, tag = "2")]
    pub version: Option<ProtocolVersion>,
    #[prost(bytes = "vec", tag = "3")]
    pub session_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub session_token: Vec<u8>,
    #[prost(string, tag = "5")]
    pub method: String,
    #[prost(bytes = "vec", tag = "6")]
    pub payload: Vec<u8>,
    #[prost(message, optional, tag = "7")]
    pub limit: Option<ResourceLimit>,
}

#[derive(Clone, PartialEq, Message, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcReply {
    #[prost(string, tag = "1")]
    pub request_id: String,
    #[prost(uint32, tag = "2")]
    pub status_code: u32,
    #[prost(string, tag = "3")]
    pub error_code: String,
    #[prost(string, tag = "4")]
    pub error_message: String,
    #[prost(bytes = "vec", tag = "5")]
    pub payload: Vec<u8>,
}

#[derive(Clone, PartialEq, Message, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecuteRequest {
    #[prost(message, optional, tag = "1")]
    pub envelope: Option<ControlPlaneRpcEnvelope>,
    #[prost(string, tag = "2")]
    pub workflow_id: String,
    #[prost(bytes = "vec", tag = "3")]
    pub canonical_workflow_hash: Vec<u8>,
    #[prost(bool, tag = "4")]
    pub dry_run: bool,
}

#[derive(Clone, PartialEq, Message, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CancelToken {
    #[prost(string, tag = "1")]
    pub token_id: String,
    #[prost(string, tag = "2")]
    pub request_id: String,
    #[prost(string, tag = "3")]
    pub reason: String,
}

#[derive(Clone, PartialEq, Message, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionStarted {
    #[prost(string, tag = "1")]
    pub execution_id: String,
    #[prost(uint64, tag = "2")]
    pub started_at_unix_ms: u64,
}

#[derive(Clone, PartialEq, Message, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionProgress {
    #[prost(string, tag = "1")]
    pub execution_id: String,
    #[prost(uint32, tag = "2")]
    pub completed: u32,
    #[prost(uint32, tag = "3")]
    pub total: u32,
    #[prost(string, tag = "4")]
    pub message: String,
}

#[derive(Clone, PartialEq, Message, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionOutput {
    #[prost(string, tag = "1")]
    pub execution_id: String,
    #[prost(string, tag = "2")]
    pub stream: String,
    #[prost(bytes = "vec", tag = "3")]
    pub data: Vec<u8>,
    #[prost(bool, tag = "4")]
    pub final_chunk: bool,
}

#[derive(Clone, PartialEq, Message, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionCompleted {
    #[prost(string, tag = "1")]
    pub execution_id: String,
    #[prost(bool, tag = "2")]
    pub success: bool,
    #[prost(string, tag = "3")]
    pub error_code: String,
    #[prost(string, tag = "4")]
    pub summary: String,
}

#[derive(Clone, PartialEq, Message, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionEvent {
    #[prost(string, tag = "1")]
    pub execution_id: String,
    #[prost(uint64, tag = "2")]
    pub sequence: u64,
    #[prost(oneof = "execution_event::Event", tags = "3, 4, 5, 6, 7")]
    pub event: Option<execution_event::Event>,
}

pub mod execution_event {
    use super::{
        CancelToken, ExecutionCompleted, ExecutionOutput, ExecutionProgress, ExecutionStarted,
    };
    use serde::{Deserialize, Serialize};

    #[derive(Clone, PartialEq, prost::Oneof, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub enum Event {
        #[prost(message, tag = "3")]
        Started(ExecutionStarted),
        #[prost(message, tag = "4")]
        Progress(ExecutionProgress),
        #[prost(message, tag = "5")]
        Output(ExecutionOutput),
        #[prost(message, tag = "6")]
        Completed(ExecutionCompleted),
        #[prost(message, tag = "7")]
        Cancelled(CancelToken),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn execution_event_round_trips_protobuf() {
        let event = ExecutionEvent {
            execution_id: "e1".into(),
            sequence: 4,
            event: Some(execution_event::Event::Output(ExecutionOutput {
                execution_id: "e1".into(),
                stream: "stdout".into(),
                data: b"ok".to_vec(),
                final_chunk: true,
            })),
        };
        let mut bytes = Vec::new();
        event.encode(&mut bytes).expect("encode");
        let decoded = ExecutionEvent::decode(bytes.as_slice()).expect("decode");
        assert_eq!(decoded, event);
    }
}
