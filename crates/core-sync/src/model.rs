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
impl From<String> for SyncObjectKind {
    fn from(value: String) -> Self {
        Self::from(value.as_str())
    }
}
impl From<&str> for SyncObjectKind {
    fn from(value: &str) -> Self {
        match value {
            "workflow_layout" => Self::WorkflowLayout,
            "snippet" => Self::Snippet,
            "ui_theme" => Self::UiTheme,
            "settings" => Self::Settings,
            "clipboard" | "clipboard_entry" => Self::ClipboardEntry,
            _ => Self::Workflow,
        }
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
            blacklist_path(
                &self
                    .metadata
                    .values()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(" "),
            )
        }) {
            return Err(SyncError::Blacklisted(term));
        }
        if contains_secret_value(&self.payload) {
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
#[serde(deny_unknown_fields)]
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
    [".sqlite", ".wal", ".shm"]
        .iter()
        .find(|term| lower.contains(**term))
        .map(|term| (*term).to_owned())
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
        "eyj",
        "basic ",
        "--api-key=",
        "--api-key ",
    ]
    .iter()
    .any(|prefix| lower.contains(prefix))
        || (lower.contains("://") && lower.contains('@') && lower.contains(':'))
        || value.contains("SQLite format 3\0")
        || value.as_bytes().starts_with(b"SQLite format 3\0")
        || (value.starts_with("ASIA") && value.len() >= 20)
}
fn contains_secret_value(value: &Value) -> bool {
    match value {
        Value::String(text) => contains_secret(text),
        Value::Array(items) => items.iter().any(contains_secret_value),
        Value::Object(map) => map
            .iter()
            .any(|(key, child)| contains_secret(key) || contains_secret_value(child)),
        _ => false,
    }
}
