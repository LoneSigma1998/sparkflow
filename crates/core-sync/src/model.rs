use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Error)]
pub enum SyncError {
    #[error("object is blacklisted from synchronization: {0}")]
    Blacklisted(String),
    #[error("clipboard synchronization is disabled by default")]
    ClipboardDisabled,
    #[error("invalid object: {0}")]
    InvalidObject(String),
    #[error("encryption failed")]
    Encryption,
    #[error("decryption failed or ciphertext was corrupted")]
    Decryption,
    #[error("transport error: {0}")]
    Transport(String),
    #[error("remote endpoint rejected: {0}")]
    EndpointRejected(String),
    #[error("offline queue is full")]
    QueueFull,
    #[error("conflict record not found: {0}")]
    ConflictNotFound(String),
    #[error("unsupported transport operation: {0}")]
    Unsupported(String),
    #[error("conflict: {0}")]
    Conflict(String),
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SyncObjectKind {
    Workflow,
    WorkflowLayout,
    Snippet,
    UiTheme,
    Settings,
    ClipboardEntry,
}

impl SyncObjectKind {
    pub fn is_clipboard(&self) -> bool {
        matches!(self, Self::ClipboardEntry)
    }
}
impl TryFrom<String> for SyncObjectKind {
    type Error = SyncError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::try_from(value.as_str())
    }
}
impl std::str::FromStr for SyncObjectKind {
    type Err = SyncError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "workflow" => Ok(Self::Workflow),
            "workflow_layout" => Ok(Self::WorkflowLayout),
            "snippet" => Ok(Self::Snippet),
            "ui_theme" => Ok(Self::UiTheme),
            "settings" => Ok(Self::Settings),
            "clipboard" | "clipboard_entry" => Ok(Self::ClipboardEntry),
            _ => Err(SyncError::InvalidObject(format!(
                "unknown sync object kind: {value}"
            ))),
        }
    }
}
impl TryFrom<&str> for SyncObjectKind {
    type Error = SyncError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ObjectFormat {
    Json,
    Toml,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct VersionVector(pub BTreeMap<String, u64>);
impl VersionVector {
    pub fn increment(&mut self, device: &str) -> u64 {
        let next = self.0.get(device).copied().unwrap_or(0).saturating_add(1);
        self.0.insert(device.to_owned(), next);
        next
    }
    pub fn merge(&mut self, other: &Self) {
        for (device, version) in &other.0 {
            self.0
                .entry(device.clone())
                .and_modify(|v| *v = (*v).max(*version))
                .or_insert(*version);
        }
    }
    pub fn dominates(&self, other: &Self) -> bool {
        let mut strictly_greater = false;
        let devices: BTreeSet<_> = self.0.keys().chain(other.0.keys()).collect();
        for device in devices {
            let a = self.0.get(device).copied().unwrap_or(0);
            let b = other.0.get(device).copied().unwrap_or(0);
            if a < b {
                return false;
            }
            if a > b {
                strictly_greater = true;
            }
        }
        strictly_greater
    }
    pub fn concurrent(&self, other: &Self) -> bool {
        !self.dominates(other) && !other.dominates(self) && self != other
    }
    pub fn max_version(&self) -> u64 {
        self.0.values().copied().max().unwrap_or(0)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SyncObject {
    pub id: String,
    pub kind: SyncObjectKind,
    pub format: ObjectFormat,
    pub payload: Value,
    pub version_vector: VersionVector,
    pub device_id: String,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}
impl SyncObject {
    pub fn new<K: Into<SyncObjectKind>>(
        id: impl Into<String>,
        kind: K,
        payload: Value,
        version: u64,
        device_id: impl Into<String>,
    ) -> Self {
        let device_id = device_id.into();
        let mut vector = VersionVector::default();
        vector.0.insert(device_id.clone(), version);
        Self {
            id: id.into(),
            kind: kind.into(),
            format: ObjectFormat::Json,
            payload,
            version_vector: vector,
            device_id,
            metadata: BTreeMap::new(),
        }
    }
    pub fn with_format(mut self, format: ObjectFormat) -> Self {
        self.format = format;
        self
    }
    pub fn with_version_vector(mut self, version_vector: VersionVector) -> Self {
        self.version_vector = version_vector;
        self
    }
    pub fn version(&self) -> u64 {
        self.version_vector.max_version()
    }
    pub fn clipboard(mut self, enabled: bool) -> Self {
        if enabled {
            self.kind = SyncObjectKind::ClipboardEntry;
        }
        self
    }
    pub fn validate(&self, clipboard_enabled: bool) -> Result<(), SyncError> {
        if self.id.trim().is_empty()
            || self.kind.is_clipboard() && !clipboard_enabled
            || self.device_id.trim().is_empty()
        {
            return if self.kind.is_clipboard() && !clipboard_enabled {
                Err(SyncError::ClipboardDisabled)
            } else {
                Err(SyncError::InvalidObject(
                    "id and device_id are required".into(),
                ))
            };
        }
        if self.id.contains("..") || self.id.contains('/') || self.id.contains('\\') {
            return Err(SyncError::Blacklisted("path traversal".into()));
        }
        if let Some(term) = blacklist_path(&self.id).or_else(|| {
            self.metadata
                .iter()
                .find_map(|(key, value)| blacklist_path(key).or_else(|| blacklist_path(value)))
        }) {
            return Err(SyncError::Blacklisted(term));
        }
        if contains_sensitive_value(&self.payload) {
            return Err(SyncError::Blacklisted("plaintext secret".into()));
        }
        if self.kind.is_clipboard()
            && self
                .metadata
                .keys()
                .any(|k| matches!(k.as_str(), "raw_text" | "raw_bytes" | "content"))
        {
            return Err(SyncError::Blacklisted("clipboard raw content".into()));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(try_from = "EncryptedBlobWire")]
pub struct EncryptedBlob {
    pub schema_version: u32,
    pub object_id: String,
    pub object_type: SyncObjectKind,
    pub format: ObjectFormat,
    pub version_vector: VersionVector,
    pub key_id: String,
    pub algorithm: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub aad_sha256: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EncryptedBlobWire {
    schema_version: u32,
    object_id: String,
    object_type: SyncObjectKind,
    format: ObjectFormat,
    version_vector: VersionVector,
    key_id: String,
    algorithm: String,
    nonce_b64: String,
    ciphertext_b64: String,
    aad_sha256: String,
}

impl TryFrom<EncryptedBlobWire> for EncryptedBlob {
    type Error = String;

    fn try_from(value: EncryptedBlobWire) -> Result<Self, Self::Error> {
        if value.schema_version != SCHEMA_VERSION {
            return Err("unsupported encrypted blob schema version".into());
        }
        if !valid_object_id(&value.object_id) || !valid_identifier(&value.key_id) {
            return Err("invalid encrypted blob identifier".into());
        }
        if value.algorithm != "xchacha20poly1305" {
            return Err("unsupported encrypted blob algorithm".into());
        }
        if value.version_vector.0.is_empty() || value.version_vector.0.len() > 64 {
            return Err("invalid encrypted blob version vector".into());
        }
        if transfer_key_is_allowed(&value.object_id).is_err() {
            return Err("encrypted blob object is blacklisted".into());
        }
        if value.nonce_b64.len() != 32
            || STANDARD
                .decode(&value.nonce_b64)
                .map_or(true, |nonce| nonce.len() != 24)
        {
            return Err("encrypted blob nonce must be 24-byte standard base64".into());
        }
        if value.ciphertext_b64.is_empty()
            || value.ciphertext_b64.len() > 5_592_408
            || STANDARD.decode(&value.ciphertext_b64).is_err()
        {
            return Err("invalid encrypted blob ciphertext".into());
        }
        if value.aad_sha256.len() != 64
            || !value
                .aad_sha256
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            return Err("invalid encrypted blob AAD hash".into());
        }
        Ok(Self {
            schema_version: value.schema_version,
            object_id: value.object_id,
            object_type: value.object_type,
            format: value.format,
            version_vector: value.version_vector,
            key_id: value.key_id,
            algorithm: value.algorithm,
            nonce_b64: value.nonce_b64,
            ciphertext_b64: value.ciphertext_b64,
            aad_sha256: value.aad_sha256,
        })
    }
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'~'))
}
fn valid_object_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && !value.chars().any(char::is_control)
        && !value.contains('/')
        && !value.contains('\\')
        && !value.contains("..")
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema_version: u32,
    pub manifest_id: String,
    pub objects: Vec<String>,
    pub root_hash: String,
}
impl Manifest {
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            manifest_id: id.into(),
            objects: Vec::new(),
            root_hash: String::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DeviceKeyEnvelope {
    pub device_id: String,
    pub key_id: String,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub wrapped_key_b64: String,
}

pub(crate) fn blacklist_path(value: &str) -> Option<String> {
    let lower = value.to_ascii_lowercase();
    [".db", ".sqlite", ".wal", ".shm", ".pem", ".key", ".env"]
        .iter()
        .find(|term| has_sensitive_suffix(&lower, term))
        .map(|term| (*term).to_owned())
        .or_else(|| {
            ["-wal", "-shm", "-journal"]
                .iter()
                .find(|term| lower.contains(**term))
                .map(|term| (*term).to_owned())
        })
}
fn has_sensitive_suffix(value: &str, marker: &str) -> bool {
    let mut offset = 0;
    while let Some(index) = value[offset..].find(marker) {
        let end = offset + index + marker.len();
        if end == value.len() || matches!(value.as_bytes()[end], b'-' | b'.') {
            return true;
        }
        offset += index + marker.len();
    }
    false
}
pub(crate) fn contains_forbidden_database_bytes(value: &[u8]) -> bool {
    value.starts_with(b"SQLite format 3\0")
        || value.starts_with(&[0x37, 0x7f, 0x06, 0x82])
        || value.starts_with(&[0x37, 0x7f, 0x06, 0x83])
}
pub(crate) fn transfer_key_is_allowed(value: &str) -> Result<(), SyncError> {
    if let Some(term) = blacklist_path(value) {
        return Err(SyncError::Blacklisted(term));
    }
    let lower = value.to_ascii_lowercase();
    if [
        "keychain",
        "dpapi",
        "api_key",
        "apikey",
        "api-key",
        "secret_key",
        "private_key",
    ]
    .iter()
    .any(|term| lower.contains(term))
        || contains_secret(value)
    {
        return Err(SyncError::Blacklisted("secret object identifier".into()));
    }
    Ok(())
}
pub(crate) fn contains_secret(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    [
        "sk-proj-",
        "sk-ant-",
        "sk_live_",
        "github_pat_",
        "xoxb-",
        "xoxa-",
        "xoxp-",
        "xoxr-",
        "xoxs-",
        "basic ",
        "--api-key=",
        "--api-key ",
    ]
    .iter()
    .any(|prefix| lower.contains(prefix))
        || contains_jwt_prefix(value)
        || (lower.contains("://") && lower.contains('@') && lower.contains(':'))
        || value.contains("SQLite format 3\0")
        || contains_forbidden_database_bytes(value.as_bytes())
        || (value.starts_with("ASIA") && value.len() >= 20)
}

fn contains_jwt_prefix(value: &str) -> bool {
    value.match_indices("eyJ").any(|(offset, _)| {
        let candidate = &value[offset..];
        let mut segments = candidate.splitn(3, '.');
        let Some(header) = segments.next() else {
            return false;
        };
        let Some(payload) = segments.next() else {
            return false;
        };
        let Some(signature) = segments.next() else {
            return false;
        };
        let signature = signature
            .split(|character: char| {
                !(character.is_ascii_alphanumeric() || matches!(character, '_' | '-'))
            })
            .next()
            .unwrap_or_default();
        header.len() >= 11
            && payload.len() >= 8
            && !signature.is_empty()
            && [header, payload, signature].iter().all(|segment| {
                segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
            })
    })
}
fn contains_sensitive_value(value: &Value) -> bool {
    match value {
        Value::String(text) => blacklist_path(text).is_some() || contains_secret(text),
        Value::Array(items) => items.iter().any(contains_sensitive_value),
        Value::Object(map) => map.iter().any(|(key, child)| {
            blacklist_path(key).is_some() || contains_secret(key) || contains_sensitive_value(child)
        }),
        _ => false,
    }
}
