//! Versioned, authenticated control-plane contracts shared by Sparkflow processes.
//!
//! This crate contains only data contracts and validation. Transport implementations
//! belong to the process that owns the Unix socket or named pipe.

mod control_plane;
mod rpc;
mod token;

pub use control_plane::{
    CancelToken, CapabilityAdvertisement, CapabilitySet, ControlPlaneRpcEnvelope, ExecuteRequest,
    ExecutionCompleted, ExecutionEvent, ExecutionOutput, ExecutionProgress, ExecutionStarted,
    Hello, HelloAck, ProtocolVersion, ResourceLimit, RpcReply, SessionToken as WireSessionToken,
    VersionRange, execution_event,
};
pub use rpc::*;
pub use token::{SessionToken, TokenError};

/// Current wire protocol major and minor version.
pub const PROTOCOL_MAJOR: u32 = 1;
pub const PROTOCOL_MINOR: u32 = 0;
