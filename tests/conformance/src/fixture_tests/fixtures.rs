use super::{PROTOCOLS, protocols_root};
use serde_json::Value;
use sparkflow_core_ir::{Workflow, parse_workflow};
use sparkflow_core_protocol::{ExecutionEvent, ExecutionStarted, Hello};
use sparkflow_core_sync::EncryptedBlob;
use sparkflow_ui_protocol::{UiLimits, UiStateSnapshot, validate_snapshot};
use std::collections::BTreeSet;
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
        validate_plugin_manifest(&read_json_value(&path)).expect("WIT manifest golden validates");
    }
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
            let mut value = read_json_value(path);
            if let Some(object) = value.as_object_mut() {
                object.remove("kind");
            }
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
            let hello: Hello = serde_json::from_value(value).map_err(|e| e.to_string())?;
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
        "plugin-wit" => validate_plugin_manifest(&read_json_value(path)),
        "sync-schema" => serde_json::from_str::<EncryptedBlob>(&read_text(path))
            .map(|_| ())
            .map_err(|error| error.to_string()),
        _ => Err("unknown protocol".into()),
    }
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

fn validate_plugin_manifest(value: &Value) -> Result<(), String> {
    let object = value
        .as_object()
        .ok_or_else(|| "manifest is not an object".to_owned())?;
    reject_keys(object, ["id", "version", "signer", "capabilities", "quota"])?;
    let id = object.get("id").and_then(Value::as_str).unwrap_or_default();
    let version = object
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let signer = object
        .get("signer")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if id.is_empty() || signer.is_empty() || !is_semver(version) {
        return Err("invalid plugin identity".into());
    }
    let capabilities = object
        .get("capabilities")
        .and_then(Value::as_array)
        .ok_or_else(|| "capabilities must be an array".to_owned())?;
    for capability in capabilities {
        let capability = capability
            .as_object()
            .ok_or_else(|| "invalid capability".to_owned())?;
        reject_keys(capability, ["name", "parameters", "sensitive"])?;
        if capability
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .is_empty()
        {
            return Err("capability name is required".into());
        }
        let parameters = capability
            .get("parameters")
            .and_then(Value::as_array)
            .ok_or_else(|| "capability parameters must be an array".to_owned())?;
        for pair in parameters {
            let pair = pair
                .as_array()
                .ok_or_else(|| "parameter must be a pair".to_owned())?;
            if pair.len() != 2 || !pair.iter().all(Value::is_string) {
                return Err("parameter pair must contain two strings".into());
            }
        }
    }
    let quota = object
        .get("quota")
        .and_then(Value::as_object)
        .ok_or_else(|| "quota is required".to_owned())?;
    reject_keys(
        quota,
        [
            "max-memory-bytes",
            "max-fuel",
            "max-output-bytes",
            "max-duration-ms",
            "max-concurrent-requests",
        ],
    )?;
    let memory = quota
        .get("max-memory-bytes")
        .and_then(Value::as_u64)
        .ok_or_else(|| "invalid memory quota".to_owned())?;
    let fuel = quota
        .get("max-fuel")
        .and_then(Value::as_u64)
        .ok_or_else(|| "invalid fuel quota".to_owned())?;
    let output = quota
        .get("max-output-bytes")
        .and_then(Value::as_u64)
        .ok_or_else(|| "invalid output quota".to_owned())?;
    let duration = quota
        .get("max-duration-ms")
        .and_then(Value::as_u64)
        .ok_or_else(|| "invalid duration quota".to_owned())?;
    let concurrent = quota
        .get("max-concurrent-requests")
        .and_then(Value::as_u64)
        .ok_or_else(|| "invalid concurrency quota".to_owned())?;
    if memory == 0
        || memory > 64 * 1024 * 1024
        || fuel == 0
        || fuel > 1_000_000
        || output == 0
        || output > 1024 * 1024
        || duration == 0
        || duration > 120
        || concurrent == 0
        || concurrent > 64
    {
        return Err("quota exceeds host limits".into());
    }
    Ok(())
}

fn reject_keys<T: AsRef<str>>(
    object: &serde_json::Map<String, Value>,
    allowed: impl IntoIterator<Item = T>,
) -> Result<(), String> {
    let allowed = allowed
        .into_iter()
        .map(|key| key.as_ref().to_owned())
        .collect::<BTreeSet<_>>();
    if let Some(key) = object.keys().find(|key| !allowed.contains(*key)) {
        return Err(format!("unknown field {key}"));
    }
    Ok(())
}

fn is_semver(value: &str) -> bool {
    let mut parts = value.split('.');
    let valid = parts.clone().count() == 3
        && parts.all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()));
    valid && value.starts_with("1.")
}
