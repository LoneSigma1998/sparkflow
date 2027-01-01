//! Isolated privileged helper for global input and cross-application actions.
//!
//! The modules in this crate are intentionally usable by both the signed
//! helper binary and the supervising bar process. OS-specific work is kept
//! behind traits so protocol and policy tests remain deterministic on CI.

pub mod control;
pub mod focus_and_selection;
pub mod hotkey;
pub mod ipc;
pub mod macos;
pub mod snippet_expander;
pub mod supervisor;

pub use control::{ControlError, HelperControlPlane, serve_connection};
pub use focus_and_selection::{
    AccessibilityPermission, BackendRestoreResult, FocusBackend, FocusController, FocusError,
    FocusRestoreStatus, FocusSnapshot, MacOsAccessibilityBridge, MacOsFocusBackend,
    MockFocusBackend, SelectionSnapshot, WindowMetadata,
};
pub use hotkey::{
    Hotkey, HotkeyError, HotkeyEvent, HotkeyLease, HotkeyLeaseRegistry, HotkeyOwner, HotkeyScope,
    MAX_HOTKEY_LEASES, MacOsHotkeyBackend, MockOsBackend, MockOsHotkeyBackend, OsHotkeyBackend,
};
pub use ipc::{
    AuthenticatedConnection, DEFAULT_MAX_FRAME_BYTES, IpcConfig, IpcError, IpcListener, IpcStream,
    accept_authenticated, connect, read_frame, write_frame,
};
pub use macos::{
    CarbonHotkeyBackend, MacOsSecureInputDetector, MacOsSystemFocusBridge, accessibility_permission,
};
pub use snippet_expander::{
    MAX_BUFFER_CHARS, PlaceholderContext, SecureInputDetector, SecureInputGuard, SnippetError,
    SnippetExpander, expand_placeholders,
};
pub use supervisor::{
    FnConnector, HealthStatus, ReconnectCancellation, ReconnectPolicy, SupervisorClient,
    SupervisorConnector, SupervisorError, SupervisorTransport,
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
    #[error("helper control plane failed: {0}")]
    Control(#[from] ControlError),
}

/// Starts the helper listener for one authenticated local client.
///
/// Invalid probes are discarded and the listener keeps accepting until a valid
/// session is served and closed by its peer.
pub fn run() -> Result<(), HelperStartupError> {
    let socket =
        std::env::var_os("SPARKFLOW_HELPER_SOCKET").ok_or(HelperStartupError::MissingSocketPath)?;
    let token = std::env::var("SPARKFLOW_HELPER_SESSION_TOKEN")
        .map_err(|_| HelperStartupError::MissingSessionToken)?;
    let validator = std::sync::Arc::new(sparkflow_core_protocol::SessionToken::from_hex(&token)?);
    let listener = IpcListener::bind(socket, IpcConfig::default())?;
    let focus = MacOsFocusBackend::new(MacOsSystemFocusBridge);
    let mut service = HelperControlPlane::new(focus);
    service.set_secure_input_detector(Box::new(MacOsSecureInputDetector::new()));
    loop {
        match accept_authenticated(&listener, &validator) {
            Ok(mut connection) => {
                serve_connection(&mut connection, &mut service)?;
                return Ok(());
            }
            Err(
                IpcError::Authentication(_)
                | IpcError::HandshakeRejected(_)
                | IpcError::UnsupportedVersion { .. }
                | IpcError::Decode(_)
                | IpcError::TruncatedLength
                | IpcError::TruncatedFrame { .. },
            ) => continue,
            Err(IpcError::Io(error))
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::UnexpectedEof
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error.into()),
        }
    }
}
