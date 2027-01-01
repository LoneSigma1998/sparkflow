//! Isolated privileged helper for global input and cross-application actions.
//!
//! The modules in this crate are intentionally usable by both the signed
//! helper binary and the supervising bar process. OS-specific work is kept
//! behind traits so protocol and policy tests remain deterministic on CI.

pub mod focus_and_selection;
pub mod hotkey;
pub mod ipc;
pub mod snippet_expander;
pub mod supervisor;

pub use focus_and_selection::{
    AccessibilityPermission, BackendRestoreResult, FocusBackend, FocusController, FocusError,
    FocusRestoreStatus, FocusSnapshot, MacOsAccessibilityBridge, MacOsFocusBackend,
    MockFocusBackend, SelectionSnapshot, WindowMetadata,
};
pub use hotkey::{
    Hotkey, HotkeyError, HotkeyEvent, HotkeyLease, HotkeyLeaseRegistry, HotkeyOwner, HotkeyScope,
    MAX_HOTKEY_LEASES, MacOsHotkeyBackend, MockOsBackend, OsHotkeyBackend,
};
pub use ipc::{
    AuthenticatedConnection, DEFAULT_MAX_FRAME_BYTES, IpcConfig, IpcError, IpcListener, IpcStream,
    accept_authenticated, connect, read_frame, write_frame,
};
pub use snippet_expander::{
    MAX_BUFFER_CHARS, PlaceholderContext, SecureInputGuard, SnippetError, SnippetExpander,
    expand_placeholders,
};
pub use supervisor::{
    FnConnector, HealthStatus, ReconnectPolicy, SupervisorClient, SupervisorConnector,
    SupervisorError, SupervisorTransport,
};

/// Errors emitted while starting the standalone helper binary.
#[derive(Debug, thiserror::Error)]
pub enum HelperStartupError {
    #[error("SPARKFLOW_HELPER_SOCKET is not set")]
    MissingSocketPath,
    #[error("SPARKFLOW_HELPER_SESSION_TOKEN is not set")]
    MissingSessionToken,
    #[error("session token setup failed: {0}")]
    Token(#[from] sparkflow_core_protocol::TokenError),
    #[error("helper IPC setup failed: {0}")]
    Ipc(#[from] IpcError),
}

/// Starts the helper listener for one authenticated local client.
///
/// The launcher supplies the socket and one-time token through the process
/// environment. The function accepts one handshake and then returns so the
/// The authenticated stream stays alive until the peer closes it. Each inbound
/// frame remains bounded by the negotiated transport limit. Higher-level action
/// dispatch can be layered on the reusable connection API without changing the
/// process boundary.
pub fn run() -> Result<(), HelperStartupError> {
    let socket =
        std::env::var_os("SPARKFLOW_HELPER_SOCKET").ok_or(HelperStartupError::MissingSocketPath)?;
    let token = std::env::var("SPARKFLOW_HELPER_SESSION_TOKEN")
        .map_err(|_| HelperStartupError::MissingSessionToken)?;
    let validator = std::sync::Arc::new(sparkflow_core_protocol::SessionToken::from_hex(&token)?);
    let listener = IpcListener::bind(socket, IpcConfig::default())?;
    let mut connection = accept_authenticated(&listener, &validator)?;
    while connection.recv_frame().is_ok() {}
    Ok(())
}
