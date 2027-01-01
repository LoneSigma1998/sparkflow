use super::{PROTOCOLS, protocols_root};
use serde_json::Value;
use sparkflow_core_ir::{Workflow, parse_workflow};
use sparkflow_core_protocol::{
    ControlPlaneRpcEnvelope, ExecutionEvent, ExecutionStarted, Hello, ProtocolVersion,
    ResourceLimit, RpcLimits,
};
use sparkflow_core_sync::EncryptedBlob;
use sparkflow_plugin_sdk::{parse_manifest_json, validate_manifest};
use sparkflow_ui_protocol::{UiLimits, UiStateSnapshot, validate_snapshot};
use std::fs;
use std::path::{Path, PathBuf};

#[test]
fn every_current_conformance_and_golden_fixture_is_loaded() {
    let root = protocols_root();
    for protocol in PROTOCOLS {
        for class in ["current", "conformance", "golden"] {
            let directory = root.join(protocol).join(class);
            assert!(
                directory.is_dir(),
                "missing fixture directory {directory:?}"
            );
            let files = sorted_files(&directory);
            assert!(
                !files.is_empty(),
                "fixture directory {directory:?} is empty"
            );
            for path in files {
                load_fixture(&path);
            }
        }
    }
}

fn load_fixture(path: &Path) {
    let bytes = fs::read(path).unwrap_or_else(|error| panic!("read {path:?}: {error}"));
    assert!(!bytes.is_empty(), "empty fixture {path:?}");
    match path.extension().and_then(|extension| extension.to_str()) {
        Some("json") => {
            serde_json::from_slice::<Value>(&bytes)
                .unwrap_or_else(|error| panic!("invalid JSON fixture {path:?}: {error}"));
        }
        Some("toml") => {
            let text = String::from_utf8(bytes).expect("TOML fixture is UTF-8");
            toml::from_str::<toml::Value>(&text)
                .unwrap_or_else(|error| panic!("invalid TOML fixture {path:?}: {error}"));
        }
        Some("proto" | "wit" | "md" | "schema") => {
            assert!(std::str::from_utf8(&bytes).is_ok(), "text fixture is UTF-8");
        }
        extension => panic!("unknown fixture extension {extension:?} in {path:?}"),
    }
}

#[test]
fn all_positive_golden_fixtures_parse_with_production_types() {
    let root = protocols_root();
    for path in sorted_files(&root.join("workflow-schema/golden")) {
        match path.extension().and_then(|extension| extension.to_str()) {
            Some("json") => {
                let workflow: Workflow = serde_json::from_value(read_json_value(&path))
                    .unwrap_or_else(|error| panic!("decode {path:?}: {error}"));
                workflow.validate().expect("workflow golden validates");
            }
            Some("toml") => {
                let workflow = parse_workflow(&read_text(&path)).expect("workflow TOML parses");
                workflow.validate().expect("workflow TOML validates");
            }
            extension => panic!("unexpected workflow golden extension {extension:?}"),
        }
    }

    for path in sorted_files(&root.join("ui-schema/golden")) {
        let snapshot: UiStateSnapshot = serde_json::from_value(read_json_value(&path))
            .unwrap_or_else(|error| panic!("decode {path:?}: {error}"));
        validate_snapshot(&snapshot, &UiLimits::default()).expect("UI golden validates");
    }

    for path in sorted_files(&root.join("control-plane/golden")) {
        match path.file_name().and_then(|name| name.to_str()) {
            Some("hello-v1.json") => {
                let mut value = read_json_value(&path);
                let token = value
                    .get("one_time_session_token")
                    .and_then(Value::as_str)
                    .expect("base64 session token");
                value["one_time_session_token"] = Value::Array(
                    decode_base64(token)
                        .expect("valid base64 session token")
                        .into_iter()
                        .map(|byte| Value::from(u64::from(byte)))
                        .collect(),
                );
                let hello: Hello = serde_json::from_value(value).expect("hello decodes");
                assert_eq!(hello.version.as_ref().map(|v| v.major), Some(1));
                assert!(!hello.peer_id.is_empty());
            }
            Some("execution-event-v1.json") => {
                let value = read_json_value(&path);
                let started: ExecutionStarted =
                    serde_json::from_value(value.get("started").cloned().expect("started event"))
                        .expect("started payload decodes");
                let event = ExecutionEvent {
                    execution_id: value["execution_id"].as_str().unwrap_or_default().into(),
                    sequence: value["sequence"].as_u64().unwrap_or_default(),
                    event: Some(sparkflow_core_protocol::execution_event::Event::Started(
                        started,
                    )),
                };
                assert!(!event.execution_id.is_empty());
                assert!(event.event.is_some());
            }
            name => panic!("unexpected control-plane golden {name:?}"),
        }
    }

    for path in sorted_files(&root.join("sync-schema/golden")) {
        let blob: EncryptedBlob = serde_json::from_value(read_json_value(&path))
            .unwrap_or_else(|error| panic!("decode {path:?}: {error}"));
        assert_eq!(blob.schema_version, sparkflow_core_sync::SCHEMA_VERSION);
    }

    for path in sorted_files(&root.join("plugin-wit/golden")) {
        let manifest = parse_manifest_json(&read_text(&path)).expect("WIT manifest parses");
        validate_manifest(&manifest).expect("WIT manifest golden validates");
    }
}

#[test]
fn plugin_manifest_zero_quota_is_rejected_by_the_sdk() {
    let manifest = parse_manifest_json(
        r#"{"id":"zero.quota","version":"1.0.0","signer":"test","capabilities":[],"quota":{"max-memory-bytes":0,"max-fuel":1000,"max-output-bytes":1024,"max-duration-ms":120,"max-concurrent-requests":1}}"#,
    )
    .expect("zero-quota manifest should still be structurally typed");
    assert!(validate_manifest(&manifest).is_err());
}

#[test]
fn positive_conformance_fixtures_parse_and_negative_fixtures_fail_closed() {
    let root = protocols_root();
    for protocol in PROTOCOLS {
        for path in sorted_files(&root.join(protocol).join("conformance")) {
            let name = path
                .file_name()
                .and_then(|value| value.to_str())
                .unwrap_or_default();
            let result = parse_conformance(protocol, &path);
            let accepted = match name {
                "valid.json" => result.is_ok(),
                _ => result.is_err(),
            };
            assert!(
                accepted,
                "unexpected conformance result for {protocol}/{name}: {result:?}"
            );
        }
    }
}

fn parse_conformance(protocol: &str, path: &Path) -> Result<(), String> {
    match protocol {
        "workflow-schema" => {
            let workflow: Workflow =
                serde_json::from_value(read_json_value(path)).map_err(|e| e.to_string())?;
            workflow.validate().map_err(|e| e.to_string())
        }
        "ui-schema" => {
            let snapshot: UiStateSnapshot =
                serde_json::from_str(&read_text(path)).map_err(|error| error.to_string())?;
            let limits = UiLimits {
                max_nodes: snapshot.capabilities.max_nodes as usize,
                max_text_bytes: snapshot.capabilities.max_text_bytes as usize,
                max_depth: snapshot.capabilities.max_depth as usize,
                max_image_pixels: snapshot.capabilities.max_image_pixels,
                max_stream_events: snapshot.capabilities.max_stream_events as usize,
            };
            validate_snapshot(&snapshot, &limits).map_err(|e| e.to_string())
        }
        "control-plane" => {
            let value = read_json_value(path);
            match value.get("kind").and_then(Value::as_str) {
                Some("hello") => parse_hello_fixture(value),
                Some("rpc") => parse_rpc_fixture(value),
                Some(kind) => Err(format!("unknown control-plane fixture kind {kind}")),
                None => Err("control-plane fixture kind is required".into()),
            }
        }
        "plugin-wit" => {
            let manifest =
                parse_manifest_json(&read_text(path)).map_err(|error| error.to_string())?;
            validate_manifest(&manifest).map_err(|error| error.to_string())
        }
        "sync-schema" => serde_json::from_str::<EncryptedBlob>(&read_text(path))
            .map(|_| ())
            .map_err(|error| error.to_string()),
        _ => Err("unknown protocol".into()),
    }
}

fn parse_hello_fixture(mut value: Value) -> Result<(), String> {
    value
        .as_object_mut()
        .expect("control-plane fixture is an object")
        .remove("kind");
    if let Some(version) = value.get_mut("version").and_then(Value::as_object_mut)
        && version.get("revision").is_none()
    {
        version.insert("revision".into(), Value::String(String::new()));
    }
    if value.get("one_time_session_token").is_none() {
        value["one_time_session_token"] = Value::Array(Vec::new());
    }
    if let Some(capabilities) = value.get_mut("capabilities").and_then(Value::as_object_mut)
        && capabilities.get("supports_resume").is_none()
    {
        capabilities.insert("supports_resume".into(), Value::Bool(false));
    }
    let hello: Hello = serde_json::from_value(value).map_err(|error| error.to_string())?;
    let version = hello
        .version
        .ok_or_else(|| "missing protocol version".to_owned())?;
    if version.major != sparkflow_core_protocol::PROTOCOL_MAJOR
        || version.minor > sparkflow_core_protocol::PROTOCOL_MINOR
    {
        return Err("unsupported protocol version".into());
    }
    if hello.peer_id.trim().is_empty() {
        return Err("peer id is required".into());
    }
    if let Some(capabilities) = hello.capabilities
        && (capabilities.max_message_bytes == 0 || capabilities.max_stream_events == 0)
    {
        return Err("invalid capability limits".into());
    }
    Ok(())
}

fn parse_rpc_fixture(value: Value) -> Result<(), String> {
    let object = value
        .as_object()
        .ok_or_else(|| "RPC fixture must be an object".to_owned())?;
    reject_unknown_fields(object, ["kind", "request_id", "limit", "payload_bytes"])?;
    if object.get("kind").and_then(Value::as_str) != Some("rpc") {
        return Err("RPC fixture kind mismatch".into());
    }
    let request_id = object
        .get("request_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "RPC request_id must be a string".to_owned())?;
    let limit = object
        .get("limit")
        .and_then(Value::as_object)
        .ok_or_else(|| "RPC limit must be an object".to_owned())?;
    reject_unknown_fields(limit, ["max_bytes", "max_items", "timeout_ms"])?;
    let max_bytes = limit
        .get("max_bytes")
        .and_then(Value::as_u64)
        .ok_or_else(|| "RPC max_bytes must be an unsigned integer".to_owned())?;
    let max_items = limit
        .get("max_items")
        .and_then(Value::as_u64)
        .ok_or_else(|| "RPC max_items must be an unsigned integer".to_owned())?
        .try_into()
        .map_err(|_| "RPC max_items does not fit in u32".to_owned())?;
    let timeout_ms = limit
        .get("timeout_ms")
        .and_then(Value::as_u64)
        .ok_or_else(|| "RPC timeout_ms must be an unsigned integer".to_owned())?
        .try_into()
        .map_err(|_| "RPC timeout_ms does not fit in u32".to_owned())?;
    let payload_bytes = object
        .get("payload_bytes")
        .and_then(Value::as_u64)
        .ok_or_else(|| "RPC payload_bytes must be an unsigned integer".to_owned())?;
    let payload_len = payload_bytes
        .try_into()
        .map_err(|_| "RPC payload size does not fit in usize".to_owned())?;
    let envelope = ControlPlaneRpcEnvelope {
        request_id: request_id.into(),
        version: Some(ProtocolVersion {
            major: sparkflow_core_protocol::PROTOCOL_MAJOR,
            minor: sparkflow_core_protocol::PROTOCOL_MINOR,
            revision: String::new(),
        }),
        session_id: vec![0; 32],
        session_token: vec![0; 32],
        method: "fixture.rpc".into(),
        payload: vec![0; payload_len],
        limit: Some(ResourceLimit {
            max_bytes,
            max_items,
            timeout_ms,
        }),
    };
    envelope
        .validate(&RpcLimits {
            max_payload_bytes: 1024 * 1024,
            max_in_flight: 32,
        })
        .map_err(|error| error.to_string())?;
    if payload_bytes > max_bytes {
        return Err("RPC payload exceeds its declared resource limit".into());
    }
    Ok(())
}

fn reject_unknown_fields<T: AsRef<str>>(
    object: &serde_json::Map<String, Value>,
    allowed: impl IntoIterator<Item = T>,
) -> Result<(), String> {
    let allowed = allowed
        .into_iter()
        .map(|key| key.as_ref().to_owned())
        .collect::<std::collections::BTreeSet<_>>();
    if let Some(key) = object.keys().find(|key| !allowed.contains(*key)) {
        return Err(format!("unknown field {key}"));
    }
    Ok(())
}

fn sorted_files(directory: &Path) -> Vec<PathBuf> {
    let mut files = fs::read_dir(directory)
        .unwrap_or_else(|error| panic!("read {directory:?}: {error}"))
        .map(|entry| entry.expect("fixture directory entry").path())
        .collect::<Vec<_>>();
    files.sort();
    files
}

fn read_text(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|error| panic!("read {path:?}: {error}"))
}

fn read_json_value(path: &Path) -> Value {
    serde_json::from_str(&read_text(path)).unwrap_or_else(|error| panic!("parse {path:?}: {error}"))
}

fn decode_base64(value: &str) -> Result<Vec<u8>, String> {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = Vec::new();
    let mut chunk = [0_u8; 4];
    let mut count = 0;
    for byte in value.bytes() {
        if byte == b'=' {
            break;
        }
        let Some(index) = alphabet.iter().position(|candidate| *candidate == byte) else {
            return Err("invalid base64 character".into());
        };
        chunk[count] = index as u8;
        count += 1;
        if count == 4 {
            output.push((chunk[0] << 2) | (chunk[1] >> 4));
            output.push((chunk[1] << 4) | (chunk[2] >> 2));
            output.push((chunk[2] << 6) | chunk[3]);
            count = 0;
        }
    }
    match count {
        0 => {}
        2 => output.push((chunk[0] << 2) | (chunk[1] >> 4)),
        3 => {
            output.push((chunk[0] << 2) | (chunk[1] >> 4));
            output.push((chunk[1] << 4) | (chunk[2] >> 2));
        }
        _ => return Err("invalid base64 length".into()),
    }
    Ok(output)
}
