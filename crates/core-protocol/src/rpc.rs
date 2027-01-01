use crate::{CapabilityAdvertisement, ControlPlaneRpcEnvelope, ProtocolVersion, VersionRange};
use prost::Message;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

const DEFAULT_MAX_PAYLOAD: u64 = 4 * 1024 * 1024;
const DEFAULT_MAX_IN_FLIGHT: u32 = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessRole {
    SparkflowBar,
    WasmHost,
    Helper,
    Studio,
    ScriptHost,
    McpGate,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcLimits {
    pub max_payload_bytes: u64,
    pub max_in_flight: u32,
}

impl Default for RpcLimits {
    fn default() -> Self {
        Self {
            max_payload_bytes: DEFAULT_MAX_PAYLOAD,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcEnvelope {
    pub request_id: String,
    pub sender: ProcessRole,
    pub receiver: ProcessRole,
    pub protocol: ProtocolVersion,
    pub method: String,
    pub payload: Value,
    pub cancellation_token: Option<String>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RpcError {
    #[error("request id is required")]
    MissingRequestId,
    #[error("method is required")]
    MissingMethod,
    #[error("payload exceeds {limit} bytes")]
    PayloadTooLarge { limit: u64 },
    #[error("in-flight request count {count} exceeds {limit}")]
    TooManyInFlight { count: u32, limit: u32 },
    #[error("unsupported protocol version {major}.{minor}")]
    UnsupportedVersion { major: u32, minor: u32 },
    #[error("sender and receiver must be different")]
    SameEndpoint,
    #[error("frame exceeds {limit} bytes")]
    FrameTooLarge { limit: usize },
    #[error("frame decode failed: {0}")]
    DecodeFailed(String),
}

pub fn decode_bounded_message<T: Message + Default>(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<T, RpcError> {
    if bytes.len() > max_bytes {
        return Err(RpcError::FrameTooLarge { limit: max_bytes });
    }
    let message = T::decode(bytes).map_err(|error| RpcError::DecodeFailed(error.to_string()))?;
    let mut canonical = Vec::with_capacity(bytes.len());
    message
        .encode(&mut canonical)
        .map_err(|error| RpcError::DecodeFailed(error.to_string()))?;
    if canonical != bytes {
        return Err(RpcError::DecodeFailed(
            "unknown or non-canonical protobuf field".into(),
        ));
    }
    Ok(message)
}

pub fn decode_bounded_json<T: DeserializeOwned>(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<T, RpcError> {
    if bytes.len() > max_bytes {
        return Err(RpcError::FrameTooLarge { limit: max_bytes });
    }
    serde_json::from_slice(bytes).map_err(|error| RpcError::DecodeFailed(error.to_string()))
}

impl RpcEnvelope {
    pub fn validate(&self, limits: &RpcLimits) -> Result<(), RpcError> {
        if self.request_id.trim().is_empty() {
            return Err(RpcError::MissingRequestId);
        }
        if self.method.trim().is_empty() {
            return Err(RpcError::MissingMethod);
        }
        if self.sender == self.receiver {
            return Err(RpcError::SameEndpoint);
        }
        if self.protocol.major != crate::PROTOCOL_MAJOR
            || self.protocol.minor > crate::PROTOCOL_MINOR
        {
            return Err(RpcError::UnsupportedVersion {
                major: self.protocol.major,
                minor: self.protocol.minor,
            });
        }
        let bytes = serde_json::to_vec(&self.payload)
            .map(|value| value.len())
            .unwrap_or(usize::MAX);
        if bytes as u64 > limits.max_payload_bytes {
            return Err(RpcError::PayloadTooLarge {
                limit: limits.max_payload_bytes,
            });
        }
        Ok(())
    }

    pub fn validate_in_flight(count: u32, limits: &RpcLimits) -> Result<(), RpcError> {
        if count > limits.max_in_flight {
            return Err(RpcError::TooManyInFlight {
                count,
                limit: limits.max_in_flight,
            });
        }
        Ok(())
    }
}

impl ControlPlaneRpcEnvelope {
    /// Validates the wire envelope through the same bounded checks as the JSON
    /// envelope. This keeps transports from accidentally skipping token and
    /// payload limits when they use the generated protobuf type directly.
    pub fn validate(&self, limits: &RpcLimits) -> Result<(), RpcError> {
        if self.request_id.trim().is_empty() {
            return Err(RpcError::MissingRequestId);
        }
        if self.method.trim().is_empty() {
            return Err(RpcError::MissingMethod);
        }
        let version = self
            .version
            .as_ref()
            .ok_or(RpcError::UnsupportedVersion { major: 0, minor: 0 })?;
        if version.major != crate::PROTOCOL_MAJOR || version.minor > crate::PROTOCOL_MINOR {
            return Err(RpcError::UnsupportedVersion {
                major: version.major,
                minor: version.minor,
            });
        }
        if self.session_token.len() != 32 {
            return Err(RpcError::DecodeFailed(
                "session token must be exactly 32 bytes".into(),
            ));
        }
        if self.payload.len() as u64 > limits.max_payload_bytes {
            return Err(RpcError::PayloadTooLarge {
                limit: limits.max_payload_bytes,
            });
        }
        if let Some(limit) = &self.limit
            && limit.max_bytes > limits.max_payload_bytes
        {
            return Err(RpcError::PayloadTooLarge {
                limit: limits.max_payload_bytes,
            });
        }
        Ok(())
    }
}

pub fn negotiate_version(
    local: &VersionRange,
    remote: &VersionRange,
    local_capabilities: &CapabilityAdvertisement,
    remote_capabilities: &CapabilityAdvertisement,
) -> Option<(ProtocolVersion, CapabilityAdvertisement)> {
    let local_min = local.min.as_ref()?;
    let local_max = local.max.as_ref()?;
    let remote_min = remote.min.as_ref()?;
    let remote_max = remote.max.as_ref()?;
    let first_major = local_min.major.max(remote_min.major);
    let last_major = local_max.major.min(remote_max.major);
    if first_major > last_major {
        return None;
    }
    let major = last_major;
    let lower_minor = if local_min.major == major {
        local_min.minor
    } else {
        0
    }
    .max(if remote_min.major == major {
        remote_min.minor
    } else {
        0
    });
    let upper_minor = if local_max.major == major {
        local_max.minor
    } else {
        u32::MAX
    }
    .min(if remote_max.major == major {
        remote_max.minor
    } else {
        u32::MAX
    });
    if lower_minor > upper_minor {
        return None;
    }
    let minor = upper_minor;
    let capabilities = local_capabilities
        .capabilities
        .iter()
        .filter(|capability| remote_capabilities.capabilities.contains(*capability))
        .cloned()
        .collect();
    Some((
        ProtocolVersion {
            major,
            minor,
            revision: String::new(),
        },
        CapabilityAdvertisement {
            capabilities,
            max_in_flight: local_capabilities
                .max_in_flight
                .min(remote_capabilities.max_in_flight),
            max_payload_bytes: local_capabilities
                .max_payload_bytes
                .min(remote_capabilities.max_payload_bytes),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiation_uses_highest_intersecting_major() {
        let local = VersionRange {
            min: Some(ProtocolVersion {
                major: 1,
                minor: 0,
                revision: String::new(),
            }),
            max: Some(ProtocolVersion {
                major: 3,
                minor: 2,
                revision: String::new(),
            }),
        };
        let remote = VersionRange {
            min: Some(ProtocolVersion {
                major: 2,
                minor: 1,
                revision: String::new(),
            }),
            max: Some(ProtocolVersion {
                major: 4,
                minor: 0,
                revision: String::new(),
            }),
        };
        let caps = CapabilityAdvertisement {
            capabilities: vec![],
            max_in_flight: 1,
            max_payload_bytes: 1,
        };
        let (version, _) = negotiate_version(&local, &remote, &caps, &caps).expect("overlap");
        assert_eq!((version.major, version.minor), (3, 2));
    }

    #[test]
    fn frame_limits_apply_before_protobuf_and_json_decoding() {
        assert!(matches!(
            decode_bounded_message::<crate::Hello>(&[0; 9], 8),
            Err(RpcError::FrameTooLarge { limit: 8 })
        ));
        assert!(decode_bounded_json::<crate::Hello>(br#"{"unknown":true}"#, 128).is_err());
    }

    #[test]
    fn protobuf_unknown_fields_fail_closed() {
        let hello = crate::Hello {
            version: Some(ProtocolVersion {
                major: 1,
                minor: 0,
                revision: String::new(),
            }),
            peer_id: "peer".into(),
            capabilities: None,
            one_time_session_token: vec![1; 32],
        };
        let mut bytes = Vec::new();
        hello.encode(&mut bytes).expect("encode");
        bytes.extend_from_slice(&[0x98, 0x06, 0x01]);
        assert!(matches!(
            decode_bounded_message::<crate::Hello>(&bytes, 1024),
            Err(RpcError::DecodeFailed(_))
        ));
    }

    #[test]
    fn negotiation_intersects_versions_and_capabilities() {
        let range = VersionRange {
            min: Some(ProtocolVersion {
                major: 1,
                minor: 0,
                revision: String::new(),
            }),
            max: Some(ProtocolVersion {
                major: 1,
                minor: 2,
                revision: String::new(),
            }),
        };
        let a = CapabilityAdvertisement {
            capabilities: vec!["stream".into(), "cancel".into()],
            max_in_flight: 10,
            max_payload_bytes: 100,
        };
        let b = CapabilityAdvertisement {
            capabilities: vec!["stream".into()],
            max_in_flight: 5,
            max_payload_bytes: 80,
        };
        let (version, caps) = negotiate_version(&range, &range, &a, &b).expect("intersection");
        assert_eq!(version.minor, 2);
        assert_eq!(caps.capabilities, vec!["stream"]);
        assert_eq!(caps.max_in_flight, 5);
    }
}
