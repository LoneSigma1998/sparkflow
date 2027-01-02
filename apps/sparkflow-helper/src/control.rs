//! Versioned helper control-plane routing over an authenticated local stream.

use crate::focus_and_selection::{FocusBackend, FocusController};
use crate::hotkey::{Hotkey, HotkeyLease, HotkeyLeaseRegistry, HotkeyScope, OsHotkeyBackend};
use crate::ipc::{AuthenticatedConnection, IpcError};
use crate::macos::{CarbonHotkeyBackend, inspect_macos_tcc_status};
use crate::snippet_expander::{
    SecureInputDetector, SecureInputGuard, SnippetError, SnippetExpander,
};
use prost::Message;
use serde::Deserialize;
use serde_json::{Value, json};
use sparkflow_core_protocol::{
    ControlPlaneRpcEnvelope, RpcError, RpcLimits, RpcReply, decode_bounded_json,
    decode_bounded_message,
};
use std::collections::HashMap;
use std::path::Path;
use thiserror::Error;

const MAX_RPC_PAYLOAD_BYTES: usize = 64 * 1024;

#[derive(Debug, Error)]
pub enum ControlError {
    #[error("IPC: {0}")]
    Ipc(#[from] IpcError),
    #[error("protobuf: {0}")]
    Decode(String),
    #[error("JSON: {0}")]
    Json(String),
    #[error("RPC rejected: {0}")]
    Request(String),
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonRpcRequest {
    #[serde(default)]
    jsonrpc: Option<String>,
    id: Value,
    method: String,
    #[serde(default)]
    params: Value,
}

pub struct HelperControlPlane<B> {
    hotkeys: HotkeyLeaseRegistry,
    leases: HashMap<u64, HotkeyLease>,
    hotkey_backend: Box<dyn OsHotkeyBackend>,
    snippets: SnippetExpander,
    focus: FocusController<B>,
    secure_input_detector: Option<Box<dyn SecureInputDetector>>,
}

impl<B> HelperControlPlane<B>
where
    B: FocusBackend,
{
    pub fn new(focus_backend: B) -> Self {
        Self::with_hotkey_backend(focus_backend, Box::new(CarbonHotkeyBackend::default()))
    }

    pub fn with_hotkey_backend(focus_backend: B, hotkey_backend: Box<dyn OsHotkeyBackend>) -> Self {
        Self {
            hotkeys: HotkeyLeaseRegistry::new(),
            leases: HashMap::new(),
            hotkey_backend,
            snippets: SnippetExpander::with_guard(SecureInputGuard::native()),
            focus: FocusController::new(focus_backend),
            secure_input_detector: None,
        }
    }

    #[must_use]
    pub fn hotkeys(&self) -> &HotkeyLeaseRegistry {
        &self.hotkeys
    }

    pub fn set_secure_input_detector(&mut self, detector: Box<dyn SecureInputDetector>) {
        self.secure_input_detector = Some(detector);
    }

    pub fn load_snippets_file(&mut self, path: &Path) -> Result<usize, SnippetError> {
        self.snippets.load_from_file(path)
    }

    pub fn load_snippets_from_data_dir(&mut self, data_dir: &Path) -> Result<usize, SnippetError> {
        self.snippets.load_from_data_dir(data_dir)
    }

    #[must_use]
    pub fn snippet_count(&self) -> usize {
        self.snippets.snippet_count()
    }

    /// Registers a hotkey lease and installs it on the OS backend if this is the first lease.
    pub fn register_hotkey(
        &mut self,
        scope: HotkeyScope,
        hotkey: Hotkey,
        owner: &str,
    ) -> Result<u64, ControlError> {
        let lease = self
            .hotkeys
            .register(scope, hotkey, owner)
            .map_err(|error| ControlError::Request(error.to_string()))?;
        let id = lease.id();
        if self
            .hotkeys
            .count_for(lease.hotkey())
            .map_err(|error| ControlError::Request(error.to_string()))?
            == 1
            && let Err(error) = self.hotkey_backend.register(lease.hotkey())
        {
            let _ = lease.release();
            return Err(ControlError::Request(error.to_string()));
        }
        self.leases.insert(id, lease);
        Ok(id)
    }

    fn refresh_secure_input(&mut self) {
        if let Some(detector) = self.secure_input_detector.as_ref() {
            self.snippets
                .set_secure_input(detector.is_secure_input_enabled());
        } else if self.snippets.secure_input_guard().is_secure_input_enabled() {
            self.snippets.clear();
        }
    }

    pub fn handle_envelope(&mut self, envelope: &ControlPlaneRpcEnvelope) -> RpcReply {
        let request_id = envelope.request_id.clone();
        let result = self.dispatch(&envelope.method, &envelope.payload);
        match result {
            Ok(payload) => RpcReply {
                request_id,
                status_code: 200,
                error_code: String::new(),
                error_message: String::new(),
                payload,
            },
            Err(error) => RpcReply {
                request_id,
                status_code: 400,
                error_code: "helper_rpc_error".to_owned(),
                error_message: error.to_string(),
                payload: Vec::new(),
            },
        }
    }

    fn dispatch(&mut self, method: &str, payload: &[u8]) -> Result<Vec<u8>, ControlError> {
        if method == "ping" || method == "health.ping" {
            return encode_json(&json!({"status": "ok"}));
        }
        let params: Value = if payload.is_empty() {
            Value::Object(Default::default())
        } else {
            decode_bounded_json(payload, MAX_RPC_PAYLOAD_BYTES)
                .map_err(|error| ControlError::Decode(error.to_string()))?
        };
        match method {
            "hotkey.register" => {
                let hotkey = parse_hotkey(&params)?;
                let scope = parse_scope(&params)?;
                let owner = params
                    .get("owner")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ControlError::Request("owner is required".into()))?;
                let id = self.register_hotkey(scope, hotkey, owner)?;
                encode_json(&json!({"lease_id": id}))
            }
            "hotkey.release" => {
                let id = params
                    .get("lease_id")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| ControlError::Request("lease_id is required".into()))?;
                let lease = self
                    .leases
                    .remove(&id)
                    .ok_or_else(|| ControlError::Request("unknown lease".into()))?;
                let hotkey = lease.hotkey().clone();
                let last_lease = self
                    .hotkeys
                    .count_for(&hotkey)
                    .map_err(|error| ControlError::Request(error.to_string()))?
                    == 1;
                if last_lease && let Err(error) = self.hotkey_backend.unregister(&hotkey) {
                    self.leases.insert(id, lease);
                    return Err(ControlError::Request(error.to_string()));
                }
                lease
                    .release()
                    .map_err(|error| ControlError::Request(error.to_string()))?;
                encode_json(&json!({"released": true}))
            }
            "hotkey.resolve" => {
                let hotkey = parse_hotkey(&params)?;
                let workspace = params.get("workspace").and_then(Value::as_str);
                let owner = self.hotkeys.resolve(workspace, &hotkey);
                encode_json(
                    &json!({"owner": owner.as_ref().map(|value| value.owner.clone()), "lease_id": owner.map(|value| value.lease_id)}),
                )
            }
            "snippet.register" => {
                let trigger = params
                    .get("trigger")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ControlError::Request("trigger is required".into()))?;
                let template = params
                    .get("template")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ControlError::Request("template is required".into()))?;
                self.snippets
                    .register_snippet(trigger, template)
                    .map_err(|error| ControlError::Request(error.to_string()))?;
                encode_json(&json!({"registered": true}))
            }
            "snippet.feed" => {
                self.refresh_secure_input();
                let key = params
                    .get("key")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ControlError::Request("key is required".into()))?;
                let mut chars = key.chars();
                let character = chars
                    .next()
                    .ok_or_else(|| ControlError::Request("key cannot be empty".into()))?;
                if chars.next().is_some() {
                    return Err(ControlError::Request("key must be one character".into()));
                }
                let expansion = self.snippets.feed_key_detailed(character);
                encode_json(&json!({
                    "expanded": expansion.as_ref().map(|item| item.text.as_str()),
                    "backspace_count": expansion.as_ref().map_or(0, |item| item.backspace_count),
                    "cursor_offset": expansion.as_ref().map(|item| item.cursor_offset),
                    "cursor_back_steps": expansion.as_ref().map_or(0, |item| item.cursor_back_steps),
                    "buffer": self.snippets.buffer_contents(),
                }))
            }
            "snippet.state" => {
                self.refresh_secure_input();
                encode_json(&json!({
                    "buffer": self.snippets.buffer_contents(),
                    "secure_input": self.snippets.secure_input_guard().is_secure_input_enabled(),
                    "snippet_count": self.snippets.snippet_count(),
                }))
            }
            "tcc.status" => {
                let report = inspect_macos_tcc_status();
                serde_json::to_vec(&report).map_err(|error| ControlError::Json(error.to_string()))
            }
            "focus.capture" => {
                self.snippets.reset_for_window_change();
                let snapshot = self
                    .focus
                    .capture()
                    .map_err(|error| ControlError::Request(error.to_string()))?;
                serde_json::to_vec(&snapshot).map_err(|error| ControlError::Json(error.to_string()))
            }
            "focus.restore" => {
                self.snippets.reset_for_window_change();
                let status = self
                    .focus
                    .restore()
                    .map_err(|error| ControlError::Request(error.to_string()))?;
                encode_json(&json!({"status": status}))
            }
            _ => Err(ControlError::Request(format!("unknown method {method}"))),
        }
    }
}

pub fn serve_connection<B>(
    connection: &mut AuthenticatedConnection,
    service: &mut HelperControlPlane<B>,
) -> Result<usize, ControlError>
where
    B: FocusBackend,
{
    let mut handled = 0;
    loop {
        let frame = match connection.recv_frame() {
            Ok(frame) => frame,
            Err(IpcError::Io(error)) if error.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(IpcError::TruncatedLength | IpcError::TruncatedFrame { .. }) => break,
            Err(error) => return Err(error.into()),
        };
        let reply = match decode_bounded_message::<ControlPlaneRpcEnvelope>(
            &frame,
            MAX_RPC_PAYLOAD_BYTES,
        ) {
            Ok(envelope) => {
                match envelope.validate(&RpcLimits {
                    max_payload_bytes: MAX_RPC_PAYLOAD_BYTES as u64,
                    max_in_flight: 32,
                }) {
                    Ok(()) => service.handle_envelope(&envelope),
                    Err(error) => RpcReply {
                        request_id: envelope.request_id,
                        status_code: if matches!(error, RpcError::UnsupportedVersion { .. }) {
                            426
                        } else {
                            400
                        },
                        error_code: "invalid_rpc_envelope".into(),
                        error_message: error.to_string(),
                        payload: Vec::new(),
                    },
                }
            }
            Err(_) => {
                let request: JsonRpcRequest = decode_bounded_json(&frame, MAX_RPC_PAYLOAD_BYTES)
                    .map_err(|error| ControlError::Decode(error.to_string()))?;
                if let Some(version) = request.jsonrpc.as_deref()
                    && version != "2.0"
                {
                    return Err(ControlError::Request("unsupported JSON-RPC version".into()));
                }
                let payload = serde_json::to_vec(&request.params)
                    .map_err(|error| ControlError::Json(error.to_string()))?;
                let result = service.dispatch(&request.method, &payload);
                let response = match result {
                    Ok(bytes) => {
                        json!({"jsonrpc":"2.0","id":request.id,"result":serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null)})
                    }
                    Err(error) => {
                        json!({"jsonrpc":"2.0","id":request.id,"error":{"code":-32000,"message":error.to_string()}})
                    }
                };
                connection.send_frame(
                    &serde_json::to_vec(&response)
                        .map_err(|error| ControlError::Json(error.to_string()))?,
                )?;
                handled += 1;
                continue;
            }
        };
        let mut encoded = Vec::new();
        reply
            .encode(&mut encoded)
            .map_err(|error| ControlError::Decode(error.to_string()))?;
        connection.send_frame(&encoded)?;
        handled += 1;
    }
    Ok(handled)
}

fn parse_hotkey(params: &Value) -> Result<Hotkey, ControlError> {
    params
        .get("hotkey")
        .and_then(Value::as_str)
        .ok_or_else(|| ControlError::Request("hotkey is required".into()))
        .and_then(|value| {
            Hotkey::parse(value).map_err(|error| ControlError::Request(error.to_string()))
        })
}

fn parse_scope(params: &Value) -> Result<HotkeyScope, ControlError> {
    match params
        .get("scope")
        .and_then(Value::as_str)
        .unwrap_or("global")
    {
        "global" => Ok(HotkeyScope::Global),
        value if value.starts_with("workspace:") => {
            let workspace = value.trim_start_matches("workspace:").trim();
            if workspace.is_empty() {
                Err(ControlError::Request("workspace id is required".into()))
            } else {
                Ok(HotkeyScope::workspace(workspace))
            }
        }
        _ => Err(ControlError::Request("invalid scope".into())),
    }
}

impl<B> Drop for HelperControlPlane<B> {
    fn drop(&mut self) {
        let mut registered = std::collections::HashSet::new();
        for lease in self.leases.values() {
            if registered.insert(lease.hotkey().clone()) {
                let _ = self.hotkey_backend.unregister(lease.hotkey());
            }
        }
    }
}

fn encode_json(value: &Value) -> Result<Vec<u8>, ControlError> {
    serde_json::to_vec(value).map_err(|error| ControlError::Json(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::focus_and_selection::{BackendRestoreResult, FocusSnapshot, MockFocusBackend};
    #[cfg(unix)]
    use crate::hotkey::MockOsHotkeyBackend;
    use crate::hotkey::OsHotkeyBackend;
    #[cfg(unix)]
    use crate::ipc::{IpcConfig, IpcListener, accept_authenticated, connect};
    #[cfg(unix)]
    use sparkflow_core_protocol::{PROTOCOL_MAJOR, PROTOCOL_MINOR, ProtocolVersion, SessionToken};
    use std::sync::{Arc, Mutex};
    #[cfg(unix)]
    use std::thread;

    #[derive(Debug)]
    struct CountingBackend {
        registers: Arc<Mutex<Vec<Hotkey>>>,
        unregisters: Arc<Mutex<Vec<Hotkey>>>,
        fail_register: bool,
    }

    impl OsHotkeyBackend for CountingBackend {
        fn preflight(&self) -> Result<(), crate::hotkey::HotkeyError> {
            Ok(())
        }

        fn register(&mut self, hotkey: &Hotkey) -> Result<(), crate::hotkey::HotkeyError> {
            if self.fail_register {
                return Err(crate::hotkey::HotkeyError::Backend(
                    "register failed".into(),
                ));
            }
            self.registers
                .lock()
                .map_err(|_| crate::hotkey::HotkeyError::RegistryPoisoned)?
                .push(hotkey.clone());
            Ok(())
        }

        fn unregister(&mut self, hotkey: &Hotkey) -> Result<(), crate::hotkey::HotkeyError> {
            self.unregisters
                .lock()
                .map_err(|_| crate::hotkey::HotkeyError::RegistryPoisoned)?
                .push(hotkey.clone());
            Ok(())
        }

        fn next_event(
            &mut self,
        ) -> Result<Option<crate::hotkey::HotkeyEvent>, crate::hotkey::HotkeyError> {
            Ok(None)
        }
    }

    #[cfg(unix)]
    fn request(id: &str, method: &str, params: Value) -> ControlPlaneRpcEnvelope {
        ControlPlaneRpcEnvelope {
            request_id: id.to_owned(),
            version: Some(ProtocolVersion {
                major: PROTOCOL_MAJOR,
                minor: PROTOCOL_MINOR,
                revision: String::new(),
            }),
            session_id: Vec::new(),
            session_token: vec![7; 32],
            method: method.to_owned(),
            payload: serde_json::to_vec(&params).unwrap_or_default(),
            limit: None,
        }
    }

    #[cfg(unix)]
    #[test]
    fn local_uds_control_plane_routes_all_helper_paths() {
        let directory = tempfile::tempdir().expect("tempdir");
        let private = directory.path().join("private");
        std::fs::create_dir(&private).expect("private dir");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700))
            .expect("private mode");
        let path = private.join("control.sock");
        let config = IpcConfig::default();
        let token = vec![7_u8; 32];
        let validator =
            Arc::new(SessionToken::from_plaintext_with_expiry(&token, u64::MAX).expect("token"));
        let listener = IpcListener::bind(&path, config.clone()).expect("bind");
        let client_path = path.clone();
        let client_token = token.clone();
        let worker = thread::spawn(move || {
            let mut client = connect(client_path, &client_token, config).expect("connect");
            let mut call = |request: ControlPlaneRpcEnvelope| {
                let mut bytes = Vec::new();
                request.encode(&mut bytes).expect("encode");
                client.send_frame(&bytes).expect("send");
                let reply = client.recv_frame().expect("reply");
                decode_bounded_message::<RpcReply>(&reply, MAX_RPC_PAYLOAD_BYTES)
                    .expect("decode reply")
            };
            let ping = call(request("1", "ping", json!({})));
            assert_eq!(ping.status_code, 200);
            assert_eq!(
                serde_json::from_slice::<Value>(&ping.payload).expect("ping payload"),
                json!({"status":"ok"})
            );
            let registered = call(request(
                "2",
                "hotkey.register",
                json!({"scope":"global", "hotkey":"cmd+p", "owner":"test"}),
            ));
            let lease_id = serde_json::from_slice::<Value>(&registered.payload)
                .expect("register payload")["lease_id"]
                .as_u64()
                .expect("lease id");
            let resolved = call(request("3", "hotkey.resolve", json!({"hotkey":"cmd+p"})));
            assert_eq!(resolved.status_code, 200);
            let resolved_payload =
                serde_json::from_slice::<Value>(&resolved.payload).expect("resolve payload");
            assert_eq!(resolved_payload["owner"], "test");
            assert_eq!(resolved_payload["lease_id"].as_u64(), Some(lease_id));
            assert_eq!(
                call(request("4", "hotkey.release", json!({"lease_id":lease_id}))).status_code,
                200
            );
            assert_eq!(
                call(request(
                    "5",
                    "snippet.register",
                    json!({"trigger":":hi", "template":"Hello {cursor}"})
                ))
                .status_code,
                200
            );
            assert_eq!(
                call(request("6", "snippet.feed", json!({"key":":"}))).status_code,
                200
            );
            assert_eq!(
                call(request("6b", "snippet.feed", json!({"key":"h"}))).status_code,
                200
            );
            let expanded = call(request("6c", "snippet.feed", json!({"key":"i"})));
            assert_eq!(expanded.status_code, 200);
            assert_eq!(
                serde_json::from_slice::<Value>(&expanded.payload).expect("snippet payload")["expanded"],
                "Hello "
            );
            assert_eq!(
                call(request("7", "snippet.state", json!({}))).status_code,
                200
            );
            let captured = call(request("8", "focus.capture", json!({})));
            assert_eq!(captured.status_code, 200);
            assert!(serde_json::from_slice::<Value>(&captured.payload)
                .expect("focus payload")["window"]
                .is_object());
            let restored = call(request("9", "focus.restore", json!({})));
            assert_eq!(restored.status_code, 200);
            assert_eq!(
                serde_json::from_slice::<Value>(&restored.payload).expect("restore payload")["status"],
                "restored"
            );

            let json_rpc = serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "health.ping",
                "params": {}
            }))
            .expect("json-rpc request");
            client.send_frame(&json_rpc).expect("json-rpc send");
            let response =
                serde_json::from_slice::<Value>(&client.recv_frame().expect("json-rpc response"))
                    .expect("json-rpc payload");
            assert_eq!(response["result"]["status"], "ok");
        });
        let snapshot = FocusSnapshot::default();
        let backend = MockFocusBackend::successful(snapshot, BackendRestoreResult::Restored);
        let mut service =
            HelperControlPlane::with_hotkey_backend(backend, Box::new(MockOsHotkeyBackend::new()));
        service.set_secure_input_detector(Box::new(SecureInputGuard::new(false)));
        let mut connection = accept_authenticated(&listener, &validator).expect("accept");
        serve_connection(&mut connection, &mut service).expect("serve");
        worker.join().expect("worker");
    }

    #[test]
    fn snippet_feed_is_suppressed_when_secure_input_is_active() {
        let mut service = HelperControlPlane::with_hotkey_backend(
            MockFocusBackend::successful(FocusSnapshot::default(), BackendRestoreResult::Restored),
            Box::new(CountingBackend {
                registers: Arc::new(Mutex::new(Vec::new())),
                unregisters: Arc::new(Mutex::new(Vec::new())),
                fail_register: false,
            }),
        );
        service.set_secure_input_detector(Box::new(SecureInputGuard::new(true)));
        service
            .dispatch(
                "snippet.register",
                br#"{"trigger":":hi","template":"Hello "}"#,
            )
            .expect("register snippet");
        for key in [":", "h", "i"] {
            let reply = service
                .dispatch("snippet.feed", format!(r#"{{"key":"{key}"}}"#).as_bytes())
                .expect("feed key");
            let payload: Value = serde_json::from_slice(&reply).expect("decode reply");
            assert_eq!(payload["expanded"], Value::Null);
            assert_eq!(payload["buffer"], "");
        }
        let state: Value = serde_json::from_slice(
            &service
                .dispatch("snippet.state", b"{}")
                .expect("snippet state"),
        )
        .expect("decode state");
        assert_eq!(state["secure_input"], Value::Bool(true));
    }

    #[test]
    fn hotkey_backend_tracks_first_and_last_lease() {
        let registers = Arc::new(Mutex::new(Vec::new()));
        let unregisters = Arc::new(Mutex::new(Vec::new()));
        let backend = CountingBackend {
            registers: Arc::clone(&registers),
            unregisters: Arc::clone(&unregisters),
            fail_register: false,
        };
        let mut service = HelperControlPlane::with_hotkey_backend(
            MockFocusBackend::successful(FocusSnapshot::default(), BackendRestoreResult::Restored),
            Box::new(backend),
        );
        let first = service
            .dispatch(
                "hotkey.register",
                br#"{"scope":"global","hotkey":"cmd+p","owner":"global"}"#,
            )
            .expect("first lease");
        let first_id = serde_json::from_slice::<Value>(&first).expect("first payload")["lease_id"]
            .as_u64()
            .expect("first id");
        let second = service
            .dispatch(
                "hotkey.register",
                br#"{"scope":"workspace:alpha","hotkey":"cmd+p","owner":"workspace"}"#,
            )
            .expect("workspace lease");
        let second_id =
            serde_json::from_slice::<Value>(&second).expect("second payload")["lease_id"]
                .as_u64()
                .expect("second id");
        assert_eq!(registers.lock().expect("register mutex").len(), 1);
        service
            .dispatch(
                "hotkey.release",
                serde_json::to_string(&json!({"lease_id": first_id}))
                    .expect("release request")
                    .as_bytes(),
            )
            .expect("first release");
        assert!(unregisters.lock().expect("unregister mutex").is_empty());
        service
            .dispatch(
                "hotkey.release",
                serde_json::to_string(&json!({"lease_id": second_id}))
                    .expect("release request")
                    .as_bytes(),
            )
            .expect("last release");
        assert_eq!(unregisters.lock().expect("unregister mutex").len(), 1);
    }

    #[test]
    fn hotkey_backend_failure_rolls_back_lease_and_empty_workspace_is_rejected() {
        let backend = CountingBackend {
            registers: Arc::new(Mutex::new(Vec::new())),
            unregisters: Arc::new(Mutex::new(Vec::new())),
            fail_register: true,
        };
        let mut service = HelperControlPlane::with_hotkey_backend(
            MockFocusBackend::successful(FocusSnapshot::default(), BackendRestoreResult::Restored),
            Box::new(backend),
        );
        assert!(
            service
                .dispatch(
                    "hotkey.register",
                    br#"{"scope":"global","hotkey":"cmd+p","owner":"test"}"#,
                )
                .is_err()
        );
        assert!(service.hotkeys().is_empty());
        assert!(
            service
                .dispatch(
                    "hotkey.register",
                    br#"{"scope":"workspace:   ","hotkey":"cmd+p","owner":"test"}"#,
                )
                .is_err()
        );
    }

    #[test]
    fn focus_capture_and_restore_clear_snippet_buffer() {
        let mut service = HelperControlPlane::with_hotkey_backend(
            MockFocusBackend::successful(FocusSnapshot::default(), BackendRestoreResult::Restored),
            Box::new(CountingBackend {
                registers: Arc::new(Mutex::new(Vec::new())),
                unregisters: Arc::new(Mutex::new(Vec::new())),
                fail_register: false,
            }),
        );
        service.set_secure_input_detector(Box::new(SecureInputGuard::new(false)));
        service
            .dispatch(
                "snippet.register",
                br#"{"trigger":":sig","template":"Best regards"}"#,
            )
            .expect("register snippet");

        for key in [":", "s"] {
            service
                .dispatch("snippet.feed", format!(r#"{{"key":"{key}"}}"#).as_bytes())
                .expect("feed");
        }
        service
            .dispatch("focus.capture", b"{}")
            .expect("focus capture");
        let state: Value =
            serde_json::from_slice(&service.dispatch("snippet.state", b"{}").expect("state"))
                .expect("decode state");
        assert_eq!(state["buffer"], "");

        // Completing "ig" after focus.capture must not expand ":sig".
        for key in ["i", "g"] {
            let reply: Value = serde_json::from_slice(
                &service
                    .dispatch("snippet.feed", format!(r#"{{"key":"{key}"}}"#).as_bytes())
                    .expect("feed"),
            )
            .expect("decode");
            assert_eq!(reply["expanded"], Value::Null);
        }

        // Repeat for focus.restore.
        service
            .dispatch("snippet.feed", br#"{"key":"\u0015"}"#)
            .expect("ctrl+u");
        for key in [":", "s"] {
            service
                .dispatch("snippet.feed", format!(r#"{{"key":"{key}"}}"#).as_bytes())
                .expect("feed");
        }
        service
            .dispatch("focus.restore", b"{}")
            .expect("focus restore");
        let state: Value =
            serde_json::from_slice(&service.dispatch("snippet.state", b"{}").expect("state"))
                .expect("decode state");
        assert_eq!(state["buffer"], "");
        for key in ["i", "g"] {
            let reply: Value = serde_json::from_slice(
                &service
                    .dispatch("snippet.feed", format!(r#"{{"key":"{key}"}}"#).as_bytes())
                    .expect("feed"),
            )
            .expect("decode");
            assert_eq!(reply["expanded"], Value::Null);
        }
    }

    #[test]
    fn secure_input_transition_via_state_clears_buffer_without_password_keystrokes() {
        let guard = SecureInputGuard::new(false);
        let mut service = HelperControlPlane::with_hotkey_backend(
            MockFocusBackend::successful(FocusSnapshot::default(), BackendRestoreResult::Restored),
            Box::new(CountingBackend {
                registers: Arc::new(Mutex::new(Vec::new())),
                unregisters: Arc::new(Mutex::new(Vec::new())),
                fail_register: false,
            }),
        );
        service.set_secure_input_detector(Box::new(guard.clone()));
        service
            .dispatch(
                "snippet.register",
                br#"{"trigger":":sig","template":"Best regards"}"#,
            )
            .expect("register snippet");

        for key in [":", "s"] {
            service
                .dispatch("snippet.feed", format!(r#"{{"key":"{key}"}}"#).as_bytes())
                .expect("feed");
        }
        // Enter password field; only snippet.state runs (no keystrokes fed).
        guard.pause();
        let state_secure: Value =
            serde_json::from_slice(&service.dispatch("snippet.state", b"{}").expect("state"))
                .expect("decode");
        assert_eq!(state_secure["secure_input"], Value::Bool(true));
        assert_eq!(state_secure["buffer"], "");

        // Leave password field and type "ig" — buffer must stay cleared.
        guard.resume();
        for key in ["i", "g"] {
            let reply: Value = serde_json::from_slice(
                &service
                    .dispatch("snippet.feed", format!(r#"{{"key":"{key}"}}"#).as_bytes())
                    .expect("feed"),
            )
            .expect("decode");
            assert_eq!(reply["expanded"], Value::Null);
        }
    }
}
