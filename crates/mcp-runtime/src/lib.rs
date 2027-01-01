//! Bidirectional MCP security gateway for Sparkflow.

pub mod client;
pub mod policy;
pub mod protocol;
pub mod server;
pub mod stdio;

pub use client::{HttpResponse, HttpTransport, McpClient, McpTransport, StreamableHttpTransport};
pub use policy::{ClientPolicy, Endpoint, PolicyError, SlidingWindowRateLimiter};
pub use protocol::{
    JsonRpcError, JsonRpcRequest, JsonRpcResponse, RequestId, Tool, ToolContent, ToolsCallResult,
};
pub use server::{
    McpServer, PublishedWorkflow, PublishedWorkflowRegistry, ServerError, WorkflowHandler,
};
pub use stdio::{StdioConfig, StdioError, StdioMcpTransport};
