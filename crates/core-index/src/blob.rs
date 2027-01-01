use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Key, Nonce,
};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use thiserror::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlobKind {
    Original,
    Thumbnail,
}
impl BlobKind {
    fn directory(self) -> &'static str {
        match self {
            Self::Original => "original",
            Self::Thumbnail => "thumbnail",
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlobRef {
    pub id: String,
    pub kind: BlobKind,
    pub expires_at: Option<u64>,
}
#[derive(Debug, Error)]
pub enum BlobError {
    #[error("invalid blob identifier")]
    InvalidIdentifier,
    #[error("blob has expired")]
    Expired,
    #[error("blob not found")]
    NotFound,
    #[error("blob encryption failed")]
    Encryption,
    #[error("blob I/O: {0}")]
    Io(#[from] std::io::Error),
}
/// External, authenticated encrypted blob storage. SQLite only stores the returned BlobRef.
pub struct BlobStore {
    root: PathBuf,
    cipher: ChaCha20Poly1305,
}
impl BlobStore {
    pub fn new(root: impl AsRef<Path>, key: [u8; 32]) -> Result<Self, BlobError> {
        let root = root.as_ref().to_path_buf();
        std::fs::create_dir_all(root.join(BlobKind::Original.directory()))?;
        std::fs::create_dir_all(root.join(BlobKind::Thumbnail.directory()))?;
        Ok(Self {
            root,
            cipher: ChaCha20Poly1305::new(Key::from_slice(&key)),
        })
    }
    fn validate_id(id: &str) -> bool {
        !id.is_empty()
            && id.len() <= 128
            && id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
    }
    fn path(&self, kind: BlobKind, id: &str) -> Result<PathBuf, BlobError> {
        if !Self::validate_id(id) {
            return Err(BlobError::InvalidIdentifier);
        }
        let base = self.root.join(kind.directory());
        let path = base.join(format!("{id}.blob"));
        if path.parent() != Some(base.as_path()) {
            return Err(BlobError::InvalidIdentifier);
        }
        Ok(path)
    }
    pub fn put(
        &self,
        kind: BlobKind,
        id: &str,
        plaintext: &[u8],
        ttl: Option<Duration>,
    ) -> Result<BlobRef, BlobError> {
        let path = self.path(kind, id)?;
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let ciphertext = self
            .cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
            .map_err(|_| BlobError::Encryption)?;
        let mut encoded = nonce_bytes.to_vec();
        encoded.extend_from_slice(&ciphertext);
        let temp = path.with_extension("tmp");
        std::fs::write(&temp, encoded)?;
        std::fs::rename(temp, path)?;
        let expires_at = ttl.map(|duration| now().saturating_add(duration.as_secs()));
        Ok(BlobRef {
            id: id.to_string(),
            kind,
            expires_at,
        })
    }
    pub fn get(&self, reference: &BlobRef) -> Result<Vec<u8>, BlobError> {
        if reference.expires_at.is_some_and(|expiry| expiry <= now()) {
            let _ = self.destroy(reference);
            return Err(BlobError::Expired);
        }
        let path = self.path(reference.kind, &reference.id)?;
        let encoded = std::fs::read(path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                BlobError::NotFound
            } else {
                BlobError::Io(error)
            }
        })?;
        if encoded.len() < 12 {
            return Err(BlobError::Encryption);
        }
        self.cipher
            .decrypt(Nonce::from_slice(&encoded[..12]), &encoded[12..])
            .map_err(|_| BlobError::Encryption)
    }
    pub fn destroy(&self, reference: &BlobRef) -> Result<(), BlobError> {
        let path = self.path(reference.kind, &reference.id)?;
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
    /// Remove expired references. Since expiry is metadata, callers pass the refs indexed in clipboard.sqlite.
    pub fn cleanup_expired<'a>(
        &self,
        references: impl IntoIterator<Item = &'a BlobRef>,
        at: SystemTime,
    ) -> Result<usize, BlobError> {
        let stamp = at.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let mut removed = 0;
        for reference in references {
            if reference.expires_at.is_some_and(|expiry| expiry <= stamp) {
                self.destroy(reference)?;
                removed += 1;
            }
        }
        Ok(removed)
    }
    pub fn digest(plaintext: &[u8]) -> [u8; 32] {
        Sha256::digest(plaintext).into()
    }
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    #[test]
    fn encrypts_original_and_thumbnail_separately() {
        let dir = tempdir().unwrap();
        let store = BlobStore::new(dir.path(), [7; 32]).unwrap();
        let original = store
            .put(BlobKind::Original, "item", b"secret", None)
            .unwrap();
        let thumbnail = store
            .put(BlobKind::Thumbnail, "item", b"small", None)
            .unwrap();
        assert_eq!(store.get(&original).unwrap(), b"secret");
        assert_eq!(store.get(&thumbnail).unwrap(), b"small");
        assert_ne!(
            std::fs::read(dir.path().join("original/item.blob")).unwrap(),
            b"secret"
        );
    }
    #[test]
    fn rejects_path_traversal_and_expires() {
        let dir = tempdir().unwrap();
        let store = BlobStore::new(dir.path(), [1; 32]).unwrap();
        assert!(matches!(
            store.put(BlobKind::Original, "../escape", b"x", None),
            Err(BlobError::InvalidIdentifier)
        ));
        let reference = store
            .put(
                BlobKind::Original,
                "short",
                b"x",
                Some(Duration::from_secs(0)),
            )
            .unwrap();
        assert!(matches!(store.get(&reference), Err(BlobError::Expired)));
    }
}
