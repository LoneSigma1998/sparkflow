use crate::model::{EncryptedBlob, Manifest, SyncError, contains_forbidden_database_bytes};
use crate::{model::transfer_key_is_allowed, policy::RemoteEndpointPolicy};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

pub trait SyncTransport: Send + Sync {
    fn put(&self, blob: EncryptedBlob) -> Result<(), SyncError>;
    fn get(&self, object_id: &str) -> Result<Option<EncryptedBlob>, SyncError>;
    fn list(&self) -> Result<Vec<String>, SyncError>;

    fn delete_object(&self, object_id: &str) -> Result<(), SyncError> {
        transfer_key_is_allowed(object_id)?;
        Err(SyncError::Unsupported("object deletes".into()))
    }

    fn put_object(&self, blob: EncryptedBlob) -> Result<(), SyncError> {
        ensure_blob_allowed(&blob)?;
        self.put(blob)
    }
    fn get_object(&self, object_id: &str) -> Result<Option<EncryptedBlob>, SyncError> {
        transfer_key_is_allowed(object_id)?;
        self.get(object_id)
    }
    fn put_blob(&self, blob_id: &str, bytes: &[u8]) -> Result<(), SyncError> {
        validate_blob_id(blob_id, bytes)?;
        Err(SyncError::Unsupported("blob writes".into()))
    }
    fn get_blob(&self, blob_id: &str) -> Result<Option<Vec<u8>>, SyncError> {
        transfer_key_is_allowed(blob_id)?;
        Err(SyncError::Unsupported("blob reads".into()))
    }
    fn put_manifest(&self, manifest: &Manifest) -> Result<(), SyncError> {
        transfer_key_is_allowed(&manifest.manifest_id)?;
        Err(SyncError::Unsupported("manifest writes".into()))
    }
    fn get_manifest(&self) -> Result<Option<Manifest>, SyncError> {
        Err(SyncError::Unsupported("manifest reads".into()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}
impl HttpResponse {
    pub fn new(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            headers: BTreeMap::new(),
            body: body.into(),
        }
    }
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers
            .insert(name.into().to_ascii_lowercase(), value.into());
        self
    }
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

pub trait HttpTransport: Send + Sync {
    fn request(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: &[u8],
        timeout: Duration,
    ) -> Result<HttpResponse, SyncError>;
}
pub use HttpTransport as HttpClient;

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
        ensure_blob_allowed(&blob)?;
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
        transfer_key_is_allowed(object_id)?;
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
    fn delete_object(&self, object_id: &str) -> Result<(), SyncError> {
        transfer_key_is_allowed(object_id)?;
        self.blobs
            .lock()
            .map_err(|_| SyncError::Transport("lock poisoned".into()))?
            .remove(object_id);
        Ok(())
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
        transfer_key_is_allowed(id)?;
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
        ensure_blob_allowed(&blob)?;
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
        let tmp = path.with_extension(format!(
            "tmp-{}-{}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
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
                && transfer_key_is_allowed(&id).is_ok()
            {
                out.push(id);
            }
        }
        out.sort();
        Ok(out)
    }
    fn delete_object(&self, object_id: &str) -> Result<(), SyncError> {
        let path = self.path_for(object_id)?;
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(SyncError::Transport("local object delete failed".into())),
        }
    }
}

pub(crate) fn ensure_blob_allowed(blob: &EncryptedBlob) -> Result<(), SyncError> {
    transfer_key_is_allowed(&blob.object_id)?;
    if blob.ciphertext_b64.len() > 5_592_408 {
        return Err(SyncError::Blacklisted(
            "encrypted object is too large".into(),
        ));
    }
    Ok(())
}
pub(crate) fn validate_blob_id(blob_id: &str, bytes: &[u8]) -> Result<(), SyncError> {
    transfer_key_is_allowed(blob_id)?;
    if blob_id.is_empty() || blob_id.contains('/') || blob_id.contains('\\') {
        return Err(SyncError::Blacklisted("invalid blob identifier".into()));
    }
    if contains_forbidden_database_bytes(bytes) {
        return Err(SyncError::Blacklisted("SQLite content".into()));
    }
    Ok(())
}
pub(crate) fn validate_http_response(
    response: HttpResponse,
    policy: &RemoteEndpointPolicy,
) -> Result<HttpResponse, SyncError> {
    if response.body.len() > policy.max_response_bytes() {
        return Err(SyncError::Transport(
            "response exceeds configured limit".into(),
        ));
    }
    Ok(response)
}
pub(crate) fn etag_headers(etag: Option<&str>) -> Vec<(String, String)> {
    etag.map_or_else(Vec::new, |value| vec![("If-Match".into(), value.into())])
}
pub(crate) fn decode_object_key(value: &str) -> Option<String> {
    URL_SAFE_NO_PAD
        .decode(value)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .filter(|id| transfer_key_is_allowed(id).is_ok())
}
pub(crate) fn unique_sorted(values: impl IntoIterator<Item = String>) -> Vec<String> {
    values
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}
