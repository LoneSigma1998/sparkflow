//! Cold-path Sparkflow Studio host process.
//!
//! The host intentionally owns no web server. It speaks the versioned protobuf
//! control-plane protocol over a local Unix socket or named pipe and exits on
//! every close path so its resident memory is reclaimed by the operating system.

pub mod assets;
pub mod bridge;
pub mod lifecycle;

pub use assets::{Asset, AssetError, AssetLoader, CONTENT_SECURITY_POLICY};
pub use bridge::{BridgeError, FrontendBridge, RpcResponse, StudioControlClient};
pub type StudioBridgeClient = StudioControlClient;
pub use lifecycle::{CliOptions, StudioCommand, StudioError, StudioHost, StudioState};
pub type StudioLifecycle = StudioHost;

pub const APP_NAME: &str = "sparkflow-studio";
