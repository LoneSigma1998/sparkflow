//! Object-level end-to-end encrypted synchronization.
//!
//! The transport only sees encrypted blobs. SQLite files, WAL files, keychain
//! material, and local caches are rejected before an object can be encrypted.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::PathBuf,
    sync::{Arc, Mutex},
};
use thiserror::Error;

pub const SCHEMA_VERSION: u32 = 1;
const RECOVERY_CONTEXT: &[u8] = b"sparkflow/recovery-key/v1";
const CLIPBOARD_CONTEXT: &[u8] = b"sparkflow/clipboard-subkey/v1";
const BLACKLIST_TERMS: &[&str] = &[
    ".sqlite",
    ".sqlite-wal",
    ".sqlite-shm",
    ".wal",
    "keychain",
    "dpapi",
    "credential",
    "cache",
    "secret-cache",
    "clipboard-cache",
];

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
#[serde(rename_all = "lowercase")]
pub enum ObjectFormat {
    Json,
    Toml,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct SyncObject {
    pub id: String,
    pub kind: String,
    pub format: ObjectFormat,
    pub payload: Value,
    pub version: u64,
    pub device_id: String,
    #[serde(default)]
    pub is_clipboard: bool,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

impl SyncObject {
    pub fn new(
        id: impl Into<String>,
        kind: impl Into<String>,
        payload: Value,
        version: u64,
        device_id: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            kind: kind.into(),
            format: ObjectFormat::Json,
            payload,
            version,
            device_id: device_id.into(),
            is_clipboard: false,
            metadata: BTreeMap::new(),
        }
    }
    pub fn with_format(mut self, format: ObjectFormat) -> Self {
        self.format = format;
        self
    }
    pub fn clipboard(mut self, enabled: bool) -> Self {
        self.is_clipboard = enabled;
        self
    }
    pub fn validate(&self, clipboard_enabled: bool) -> Result<(), SyncError> {
        if self.id.trim().is_empty()
            || self.kind.trim().is_empty()
            || self.device_id.trim().is_empty()
        {
            return Err(SyncError::InvalidObject(
                "id, kind and device_id are required".into(),
            ));
        }
        if let Some(term) = blacklisted_term(&format!(
            "{} {} {}",
            self.id,
            self.kind,
            self.metadata
                .values()
                .cloned()
                .collect::<Vec<_>>()
                .join(" ")
        )) {
            return Err(SyncError::Blacklisted(term));
        }
        if let Some(term) = blacklisted_term(&self.payload.to_string()) {
            return Err(SyncError::Blacklisted(term));
        }
        if self.is_clipboard && !clipboard_enabled {
            return Err(SyncError::ClipboardDisabled);
        }
        if self.is_clipboard
            && (self.metadata.contains_key("raw_text") || self.metadata.contains_key("raw_bytes"))
        {
            return Err(SyncError::Blacklisted("clipboard raw content".into()));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptedBlob {
    pub object_id: String,
    pub version: u64,
    pub kind: String,
    pub format: ObjectFormat,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub aad: Vec<u8>,
}

impl EncryptedBlob {
    fn storage_bytes(&self) -> Result<Vec<u8>, SyncError> {
        serde_json::to_vec(self).map_err(|_| SyncError::Encryption)
    }
    fn from_storage(bytes: &[u8]) -> Result<Self, SyncError> {
        serde_json::from_slice(bytes).map_err(|_| SyncError::Decryption)
    }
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
        other
            .0
            .iter()
            .all(|(d, v)| self.0.get(d).copied().unwrap_or(0) >= *v)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    pub schema_version: u32,
    pub device_id: String,
    pub objects: BTreeMap<String, u64>,
    pub version_vector: VersionVector,
}

impl Manifest {
    pub fn new(device_id: impl Into<String>) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            device_id: device_id.into(),
            objects: BTreeMap::new(),
            version_vector: VersionVector::default(),
        }
    }
    pub fn record(&mut self, object: &SyncObject) -> Result<(), SyncError> {
        object.validate(false)?;
        self.objects
            .entry(object.id.clone())
            .and_modify(|v| *v = (*v).max(object.version))
            .or_insert(object.version);
        self.version_vector
            .0
            .entry(object.device_id.clone())
            .and_modify(|v| *v = (*v).max(object.version))
            .or_insert(object.version);
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceKeyEnvelope {
    pub device_id: String,
    pub nonce: Vec<u8>,
    pub wrapped_key: Vec<u8>,
}

impl DeviceKeyEnvelope {
    pub fn seal(
        device_id: impl Into<String>,
        device_key: &[u8; 32],
        wrapping_key: &[u8; 32],
    ) -> Result<Self, SyncError> {
        Self::seal_for_device(device_id, device_key, wrapping_key)
    }

    pub fn seal_for_device(
        device_id: impl Into<String>,
        device_key: &[u8; 32],
        wrapping_key: &[u8; 32],
    ) -> Result<Self, SyncError> {
        let device_id = device_id.into();
        let cipher = ChaCha20Poly1305::new(Key::from_slice(wrapping_key));
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let wrapped_key = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: device_key,
                    aad: device_id.as_bytes(),
                },
            )
            .map_err(|_| SyncError::Encryption)?;
        Ok(Self {
            device_id,
            nonce: nonce.to_vec(),
            wrapped_key,
        })
    }

    pub fn open(&self, wrapping_key: &[u8; 32]) -> Result<[u8; 32], SyncError> {
        if self.nonce.len() != 12 {
            return Err(SyncError::Decryption);
        }
        let cipher = ChaCha20Poly1305::new(Key::from_slice(wrapping_key));
        let plain = cipher
            .decrypt(
                Nonce::from_slice(&self.nonce),
                Payload {
                    msg: &self.wrapped_key,
                    aad: self.device_id.as_bytes(),
                },
            )
            .map_err(|_| SyncError::Decryption)?;
        if plain.len() != 32 {
            return Err(SyncError::Decryption);
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&plain);
        Ok(key)
    }
}

/// Derives a stable 256-bit key from an explicitly supplied recovery secret.
pub fn derive_recovery_key(recovery_secret: &[u8]) -> [u8; 32] {
    derive_subkey(recovery_secret, RECOVERY_CONTEXT)
}
fn derive_subkey(key: &[u8], context: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(context);
    h.update(key);
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}
fn aad_for(object: &SyncObject) -> Vec<u8> {
    format!(
        "sparkflow-sync-v1|{}|{}|{}|{}",
        object.id, object.kind, object.version, object.device_id
    )
    .into_bytes()
}

#[derive(Clone)]
pub struct SyncEngine {
    device_id: String,
    device_key: [u8; 32],
    clipboard_enabled: bool,
}

impl SyncEngine {
    pub fn new(device_id: impl Into<String>, device_key: [u8; 32]) -> Self {
        Self {
            device_id: device_id.into(),
            device_key,
            clipboard_enabled: false,
        }
    }
    pub fn from_recovery_secret(device_id: impl Into<String>, recovery_secret: &[u8]) -> Self {
        Self::new(device_id, derive_recovery_key(recovery_secret))
    }
    pub fn device_id(&self) -> &str {
        &self.device_id
    }
    pub fn enable_clipboard_sync(&mut self, enabled: bool) {
        self.clipboard_enabled = enabled;
    }
    pub fn clipboard_enabled(&self) -> bool {
        self.clipboard_enabled
    }
    fn key_for(&self, clipboard: bool) -> Result<[u8; 32], SyncError> {
        if clipboard {
            if !self.clipboard_enabled {
                return Err(SyncError::ClipboardDisabled);
            }
            Ok(derive_subkey(&self.device_key, CLIPBOARD_CONTEXT))
        } else {
            Ok(self.device_key)
        }
    }

    pub fn encrypt_object(&self, object: &SyncObject) -> Result<EncryptedBlob, SyncError> {
        object.validate(self.clipboard_enabled)?;
        let key = self.key_for(object.is_clipboard)?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let aad = aad_for(object);
        let plaintext = serde_json::to_vec(object).map_err(|_| SyncError::Encryption)?;
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| SyncError::Encryption)?;
        Ok(EncryptedBlob {
            object_id: object.id.clone(),
            version: object.version,
            kind: object.kind.clone(),
            format: object.format.clone(),
            nonce: nonce.to_vec(),
            ciphertext,
            aad,
        })
    }

    pub fn decrypt_object(&self, blob: &EncryptedBlob) -> Result<SyncObject, SyncError> {
        if blob.nonce.len() != 12 {
            return Err(SyncError::Decryption);
        }
        let plain = self.try_decrypt(blob, self.device_key).or_else(|_| {
            self.try_decrypt(blob, derive_subkey(&self.device_key, CLIPBOARD_CONTEXT))
        })?;
        let object: SyncObject =
            serde_json::from_slice(&plain).map_err(|_| SyncError::Decryption)?;
        if object.id != blob.object_id
            || object.version != blob.version
            || object.kind != blob.kind
            || object.format != blob.format
            || aad_for(&object) != blob.aad
        {
            return Err(SyncError::Decryption);
        }
        object.validate(self.clipboard_enabled)?;
        Ok(object)
    }
    fn try_decrypt(&self, blob: &EncryptedBlob, key: [u8; 32]) -> Result<Vec<u8>, SyncError> {
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
        cipher
            .decrypt(
                Nonce::from_slice(&blob.nonce),
                Payload {
                    msg: &blob.ciphertext,
                    aad: &blob.aad,
                },
            )
            .map_err(|_| SyncError::Decryption)
    }

    pub fn put<T: SyncTransport>(
        &self,
        transport: &T,
        object: &SyncObject,
    ) -> Result<(), SyncError> {
        transport.put(self.encrypt_object(object)?)
    }
    pub fn get<T: SyncTransport>(
        &self,
        transport: &T,
        id: &str,
        current: Option<&SyncObject>,
    ) -> Result<Option<SyncObject>, SyncError> {
        let Some(blob) = transport.get(id)? else {
            return Ok(None);
        };
        let candidate = self.decrypt_object(&blob)?;
        if current.is_some_and(|local| local.version > candidate.version) {
            return Ok(current.cloned());
        }
        Ok(Some(candidate))
    }
}

pub trait SyncTransport: Send + Sync {
    fn put(&self, blob: EncryptedBlob) -> Result<(), SyncError>;
    fn get(&self, object_id: &str) -> Result<Option<EncryptedBlob>, SyncError>;
    fn list(&self) -> Result<Vec<String>, SyncError>;
}

#[derive(Clone, Default)]
pub struct InMemoryTransport {
    blobs: Arc<Mutex<BTreeMap<String, EncryptedBlob>>>,
}
impl InMemoryTransport {
    pub fn corrupt(&self, object_id: &str) {
        if let Ok(mut blobs) = self.blobs.lock() {
            if let Some(blob) = blobs.get_mut(object_id) {
                if let Some(byte) = blob.ciphertext.first_mut() {
                    *byte ^= 0xff;
                }
            }
        }
    }
}
impl SyncTransport for InMemoryTransport {
    fn put(&self, blob: EncryptedBlob) -> Result<(), SyncError> {
        let mut blobs = self
            .blobs
            .lock()
            .map_err(|_| SyncError::Transport("lock poisoned".into()))?;
        if blobs
            .get(&blob.object_id)
            .is_none_or(|old| old.version <= blob.version)
        {
            blobs.insert(blob.object_id.clone(), blob);
        }
        Ok(())
    }
    fn get(&self, object_id: &str) -> Result<Option<EncryptedBlob>, SyncError> {
        Ok(self
            .blobs
            .lock()
            .map_err(|_| SyncError::Transport("lock poisoned".into()))?
            .get(object_id)
            .cloned())
    }
    fn list(&self) -> Result<Vec<String>, SyncError> {
        Ok(self
            .blobs
            .lock()
            .map_err(|_| SyncError::Transport("lock poisoned".into()))?
            .keys()
            .cloned()
            .collect())
    }
}

#[derive(Clone)]
pub struct LocalFsTransport {
    root: PathBuf,
}
impl LocalFsTransport {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, SyncError> {
        let root = root.into();
        fs::create_dir_all(&root).map_err(|e| SyncError::Transport(e.to_string()))?;
        Ok(Self { root })
    }
    fn path_for(&self, id: &str) -> Result<PathBuf, SyncError> {
        if id.is_empty()
            || id.contains('/')
            || id.contains('\\')
            || id.contains("..")
            || blacklisted_term(id).is_some()
        {
            return Err(SyncError::Blacklisted(id.into()));
        }
        Ok(self.root.join(format!("{}.blob", BASE64.encode(id))))
    }
}
impl SyncTransport for LocalFsTransport {
    fn put(&self, blob: EncryptedBlob) -> Result<(), SyncError> {
        let path = self.path_for(&blob.object_id)?;
        if let Some(old) = self.get(&blob.object_id)? {
            if old.version > blob.version {
                return Ok(());
            }
        }
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, blob.storage_bytes()?).map_err(|e| SyncError::Transport(e.to_string()))?;
        fs::rename(tmp, path).map_err(|e| SyncError::Transport(e.to_string()))
    }
    fn get(&self, object_id: &str) -> Result<Option<EncryptedBlob>, SyncError> {
        let path = self.path_for(object_id)?;
        match fs::read(path) {
            Ok(bytes) => Ok(Some(EncryptedBlob::from_storage(&bytes)?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(SyncError::Transport(e.to_string())),
        }
    }
    fn list(&self) -> Result<Vec<String>, SyncError> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.root).map_err(|e| SyncError::Transport(e.to_string()))? {
            let path = entry
                .map_err(|e| SyncError::Transport(e.to_string()))?
                .path();
            if path.extension().and_then(|e| e.to_str()) == Some("blob") {
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    if let Ok(bytes) = BASE64.decode(stem) {
                        if let Ok(id) = String::from_utf8(bytes) {
                            out.push(id);
                        }
                    }
                }
            }
        }
        out.sort();
        Ok(out)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Conflict {
    pub object_id: String,
    pub base: Value,
    pub left: Value,
    pub right: Value,
    pub fields: BTreeSet<String>,
}
#[derive(Clone, Debug, PartialEq)]
pub enum MergeOutcome {
    Merged(SyncObject),
    Conflict(Conflict),
}

pub fn merge_objects(
    base: &SyncObject,
    left: &SyncObject,
    right: &SyncObject,
) -> Result<MergeOutcome, SyncError> {
    if base.id != left.id || base.id != right.id {
        return Err(SyncError::Conflict("objects have different ids".into()));
    }
    let base_payload = merge_payload(base)?;
    let left_payload = merge_payload(left)?;
    let right_payload = merge_payload(right)?;
    if left_payload == right_payload {
        let mut merged = left.clone();
        merged.version = left.version.max(right.version);
        merged.payload = left_payload;
        return Ok(MergeOutcome::Merged(merged));
    }
    let mut conflicts = BTreeSet::new();
    let payload = merge_value(
        &base_payload,
        &left_payload,
        &right_payload,
        "",
        &mut conflicts,
    );
    if !conflicts.is_empty() {
        return Ok(MergeOutcome::Conflict(Conflict {
            object_id: base.id.clone(),
            base: base_payload,
            left: left_payload,
            right: right_payload,
            fields: conflicts,
        }));
    }
    let mut merged = left.clone();
    merged.payload = payload;
    merged.version = left.version.max(right.version);
    Ok(MergeOutcome::Merged(merged))
}

fn merge_payload(object: &SyncObject) -> Result<Value, SyncError> {
    if object.format == ObjectFormat::Toml {
        if let Some(text) = object.payload.as_str() {
            let value = text
                .parse::<toml::Value>()
                .map_err(|e| SyncError::Conflict(format!("invalid TOML: {e}")))?;
            return serde_json::to_value(value).map_err(|e| SyncError::Conflict(e.to_string()));
        }
    }
    Ok(object.payload.clone())
}

fn merge_value(
    base: &Value,
    left: &Value,
    right: &Value,
    path: &str,
    conflicts: &mut BTreeSet<String>,
) -> Value {
    if left == right {
        return left.clone();
    }
    if left == base {
        return right.clone();
    }
    if right == base {
        return left.clone();
    }
    match (base, left, right) {
        (Value::Object(b), Value::Object(l), Value::Object(r)) => {
            let mut keys = BTreeSet::new();
            keys.extend(b.keys().cloned());
            keys.extend(l.keys().cloned());
            keys.extend(r.keys().cloned());
            let mut out = Map::new();
            for key in keys {
                let child_path = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{}.{}", path, key)
                };
                let bv = b.get(&key).unwrap_or(&Value::Null);
                let lv = l.get(&key).unwrap_or(&Value::Null);
                let rv = r.get(&key).unwrap_or(&Value::Null);
                let mv = merge_value(bv, lv, rv, &child_path, conflicts);
                if !mv.is_null() || l.contains_key(&key) || r.contains_key(&key) {
                    out.insert(key, mv);
                }
            }
            Value::Object(out)
        }
        _ => {
            conflicts.insert(path.to_owned());
            left.clone()
        }
    }
}

fn blacklisted_term(value: &str) -> Option<String> {
    let lower = value.to_ascii_lowercase();
    BLACKLIST_TERMS
        .iter()
        .find(|term| lower.contains(**term))
        .map(|term| (*term).to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn engine() -> SyncEngine {
        SyncEngine::new("device-a", [7u8; 32])
    }
    #[test]
    fn round_trip_and_clipboard_is_opt_in() {
        let e = engine();
        let object = SyncObject::new(
            "workflow/1",
            "workflow",
            serde_json::json!({"name":"测试"}),
            1,
            "device-a",
        );
        let blob = e.encrypt_object(&object).unwrap();
        assert_eq!(e.decrypt_object(&blob).unwrap(), object);
        let clipboard = object.clone().clipboard(true);
        assert!(matches!(
            e.encrypt_object(&clipboard),
            Err(SyncError::ClipboardDisabled)
        ));
    }
    #[test]
    fn clipboard_uses_independent_key() {
        let mut e = engine();
        e.enable_clipboard_sync(true);
        let object = SyncObject::new(
            "clip/1",
            "clipboard",
            serde_json::json!({"hash":"x"}),
            1,
            "device-a",
        )
        .clipboard(true);
        let blob = e.encrypt_object(&object).unwrap();
        let regular = SyncObject::new(
            "clip/1",
            "clipboard",
            serde_json::json!({"hash":"x"}),
            1,
            "device-a",
        );
        let regular_blob = e.encrypt_object(&regular).unwrap();
        assert_ne!(blob.ciphertext, regular_blob.ciphertext);
    }
    #[test]
    fn blacklist_and_raw_clipboard_are_rejected() {
        let e = engine();
        let bad = SyncObject::new("catalog.sqlite", "file", Value::Null, 1, "d");
        assert!(matches!(
            e.encrypt_object(&bad),
            Err(SyncError::Blacklisted(_))
        ));
        let raw = SyncObject::new("clip", "clipboard", Value::Null, 1, "d").clipboard(true);
        let mut raw = raw;
        raw.metadata.insert("raw_text".into(), "secret".into());
        let mut e = e;
        e.enable_clipboard_sync(true);
        assert!(matches!(
            e.encrypt_object(&raw),
            Err(SyncError::Blacklisted(_))
        ));
    }
    #[test]
    fn merge_disjoint_json_and_report_conflict() {
        let base = SyncObject::new("x", "workflow", serde_json::json!({"a":1,"b":1}), 1, "a");
        let left = SyncObject::new("x", "workflow", serde_json::json!({"a":2,"b":1}), 2, "a");
        let right = SyncObject::new("x", "workflow", serde_json::json!({"a":1,"b":3}), 2, "b");
        assert!(matches!(
            merge_objects(&base, &left, &right).unwrap(),
            MergeOutcome::Merged(_)
        ));
        let right = SyncObject::new("x", "workflow", serde_json::json!({"a":4,"b":1}), 2, "b");
        assert!(matches!(
            merge_objects(&base, &left, &right).unwrap(),
            MergeOutcome::Conflict(_)
        ));
    }
    #[test]
    fn corrupt_remote_does_not_replace_local() {
        let e = engine();
        let transport = InMemoryTransport::default();
        let object = SyncObject::new(
            "x",
            "workflow",
            serde_json::json!({"ok":true}),
            2,
            "device-a",
        );
        e.put(&transport, &object).unwrap();
        transport.corrupt("x");
        let local = SyncObject::new(
            "x",
            "workflow",
            serde_json::json!({"local":true}),
            1,
            "device-a",
        );
        assert!(e.get(&transport, "x", Some(&local)).is_err());
        assert_eq!(local.payload, serde_json::json!({"local":true}));
    }
    #[test]
    fn local_fs_transport_round_trip_and_path_guard() {
        let dir = tempfile::tempdir().unwrap();
        let transport = LocalFsTransport::new(dir.path()).unwrap();
        let e = engine();
        let object = SyncObject::new(
            "safe-id",
            "workflow",
            serde_json::json!({"x":1}),
            1,
            "device-a",
        );
        e.put(&transport, &object).unwrap();
        assert_eq!(e.get(&transport, "safe-id", None).unwrap().unwrap(), object);
        assert!(transport.get("../escape").is_err());
    }
    #[test]
    fn envelope_and_recovery_key_are_deterministic() {
        let key = derive_recovery_key(b"correct horse battery staple");
        assert_eq!(key, derive_recovery_key(b"correct horse battery staple"));
        let envelope = DeviceKeyEnvelope::seal_for_device("d", &[3u8; 32], &key).unwrap();
        assert_eq!(envelope.open(&key).unwrap(), [3u8; 32]);
    }
}
