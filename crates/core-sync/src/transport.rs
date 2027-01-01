use crate::model::{EncryptedBlob, SyncError};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    sync::{Arc, Mutex},
};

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
        if let Ok(mut blobs) = self.blobs.lock()
            && let Some(blob) = blobs.get_mut(object_id)
        {
            let mut bytes = blob.ciphertext_b64.as_bytes().to_vec();
            if let Some(ch) = bytes.first_mut() {
                *ch = if *ch == b'A' { b'B' } else { b'A' };
                blob.ciphertext_b64 = String::from_utf8(bytes).unwrap_or_default();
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
        if let Some(old) = blobs.get(&blob.object_id) {
            if old.version_vector == blob.version_vector
                || old.version_vector.dominates(&blob.version_vector)
            {
                return Ok(());
            }
            if old.version_vector.concurrent(&blob.version_vector) {
                return Err(SyncError::Conflict(
                    "concurrent transport write requires merge".into(),
                ));
            }
        }
        blobs.insert(blob.object_id.clone(), blob);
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
        if id.is_empty() || id.contains("..") || id.contains('/') || id.contains('\\') {
            return Err(SyncError::Blacklisted("path traversal".into()));
        }
        Ok(self
            .root
            .join(format!("{}.blob", URL_SAFE_NO_PAD.encode(id.as_bytes()))))
    }
}
impl SyncTransport for LocalFsTransport {
    fn put(&self, blob: EncryptedBlob) -> Result<(), SyncError> {
        let path = self.path_for(&blob.object_id)?;
        if let Some(old) = self.get(&blob.object_id)? {
            if old.version_vector == blob.version_vector
                || old.version_vector.dominates(&blob.version_vector)
            {
                return Ok(());
            }
            if old.version_vector.concurrent(&blob.version_vector) {
                return Err(SyncError::Conflict(
                    "concurrent transport write requires merge".into(),
                ));
            }
        }
        let suffix = format!("tmp-{}", std::process::id());
        let tmp = path.with_extension(suffix);
        fs::write(
            &tmp,
            serde_json::to_vec(&blob).map_err(|_| SyncError::Encryption)?,
        )
        .map_err(|e| SyncError::Transport(e.to_string()))?;
        fs::rename(tmp, path).map_err(|e| SyncError::Transport(e.to_string()))
    }
    fn get(&self, object_id: &str) -> Result<Option<EncryptedBlob>, SyncError> {
        let path = self.path_for(object_id)?;
        match fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|_| SyncError::Decryption),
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
            if path.extension().and_then(|v| v.to_str()) == Some("blob")
                && let Some(stem) = path.file_stem().and_then(|v| v.to_str())
                && let Ok(bytes) = URL_SAFE_NO_PAD.decode(stem)
                && let Ok(id) = String::from_utf8(bytes)
            {
                out.push(id);
            }
        }
        out.sort();
        Ok(out)
    }
}
