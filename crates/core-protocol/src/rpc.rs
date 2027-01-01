use crate::{CapabilityAdvertisement, ProtocolVersion, VersionRange};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

const DEFAULT_MAX_PAYLOAD: u64 = 4 * 1024 * 1024;
const DEFAULT_MAX_IN_FLIGHT: u32 = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProcessRole {
    SparkflowBar,
    WasmHost,
    Helper,
    Studio,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
    if local_min.major != remote_min.major || local_max.major != remote_max.major {
        return None;
    }
    let major = local_max.major;
    let minor = local_max.minor.min(remote_max.minor);
    if minor < local_min.minor || minor < remote_min.minor {
        return None;
    }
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
